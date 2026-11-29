//! OpenAI-compatible classifier client (spec §8).
//!
//! `LlmClient` posts the prompt from [`crate::llm::prompt::build_prompt`] to
//! `{base_url}/chat/completions` via `ureq`, negotiates the richest
//! `response_format` the endpoint accepts (json_schema → json_object →
//! prompt-only), enforces the response size cap, retries 429/5xx/transport
//! failures twice with 1 s/3 s backoff, repairs invalid model output once,
//! and then tries the first configured fallback model once. Results are kept
//! in the LRU [`Cache`].
//!
//! The API key (resolved from `LlmConfig::api_key_env`, or from
//! `LlmConfig::api_key_cmd` via [`crate::secrets::resolve`] when the env name
//! is absent, at construction) is only ever sent as a `Bearer` header and
//! never logged.

use std::fmt;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde_json::json;
use ureq::{Agent, config};

use crate::categories::CategorySet;
use crate::config::LlmConfig;
use crate::journal::ProjectSummary;
use crate::llm::prompt::{build_prompt, normalize_project, validate};
use crate::model::{Classification, Extracted, ResponseFormat};
use crate::store::cache::Cache;

/// LRU cap of the classification cache (spec §8).
const CACHE_CAP: usize = 5000;

/// Hard bound on the tokens the model may emit (spec §8: bounded
/// `max_tokens`). The output contract is a small JSON object — category,
/// confidence, optional project and project confidence, reason of at most 200
/// chars, and a few optional facts — so 512 tokens is a generous ceiling.
const MAX_OUTPUT_TOKENS: u32 = 512;

/// Backoff sleeps before the two transport retries (spec §8).
const RETRY_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(3)];
/// Consecutive failed endpoint calls that open the circuit.
const CIRCUIT_FAILURE_THRESHOLD: u32 = 5;
/// How long the circuit stays open before another endpoint attempt.
const CIRCUIT_OPEN_FOR: Duration = Duration::from_secs(60);
/// Marker the pipeline uses to avoid counting circuit-open rejections.
const CIRCUIT_UNAVAILABLE: &str = "LLM temporarily unavailable (circuit open)";

/// Whether `err` was produced because the LLM circuit is open. The pipeline
/// retries the message without burning a per-message attempt.
pub fn is_temporarily_unavailable(err: &anyhow::Error) -> bool {
    if err
        .to_string()
        .to_ascii_lowercase()
        .contains("temporarily unavailable")
    {
        return true;
    }
    let mut link = err.source();
    while let Some(e) = link {
        if e.to_string()
            .to_ascii_lowercase()
            .contains("temporarily unavailable")
        {
            return true;
        }
        link = e.source();
    }
    false
}

/// A tiny consecutive-failure circuit breaker.
#[derive(Debug, Default)]
struct CircuitBreaker {
    failures: u32,
    open_until: Option<Instant>,
}

impl CircuitBreaker {
    fn allows(&self, now: Instant) -> bool {
        self.open_until.is_none_or(|until| now >= until)
    }

    fn record_success(&mut self) {
        self.failures = 0;
        self.open_until = None;
    }

    /// Count a failed endpoint call; `true` when this failure opened the
    /// circuit.
    fn record_failure(&mut self, now: Instant) -> bool {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= CIRCUIT_FAILURE_THRESHOLD {
            self.failures = 0;
            self.open_until = Some(now + CIRCUIT_OPEN_FOR);
            true
        } else {
            false
        }
    }
}

/// The classification step of the pipeline.
///
/// `caps` reports the negotiated `response_format` so the daemon can persist
/// it in `state.json` (spec §8/§12); a client without negotiation reports
/// `None`.
pub trait Classifier {
    fn classify(&mut self, ex: &Extracted) -> anyhow::Result<Classification>;
    fn caps(&self) -> Option<ResponseFormat> {
        None
    }
    /// Whether the cache changed since the last successful save.
    fn cache_changed(&self) -> bool {
        false
    }
    /// Persist the classification cache to `path` (the runtime does this
    /// after a poll that changed it). Fakes and cache-less classifiers are
    /// no-ops.
    fn save_cache(&mut self, _path: &Path) -> anyhow::Result<()> {
        Ok(())
    }
}

/// One OpenAI-compatible chat-completions client, per endpoint.
pub struct LlmClient {
    agent: Agent,
    /// `{base_url}/chat/completions`.
    url: String,
    cfg: LlmConfig,
    cats: CategorySet,
    /// The enabled projects the model may name (design §3); empty preserves
    /// the classification-only prompt.
    projects: Vec<ProjectSummary>,
    cache: Cache,
    /// The richest `response_format` the endpoint accepted so far; a 400
    /// that rejects `response_format` steps this down (sticky).
    format: ResponseFormat,
    /// Bearer token from `cfg.api_key_env` or `cfg.api_key_cmd`, `None` when
    /// neither supplies one. Never logged.
    api_key: Option<String>,
    /// Whether a classification was inserted since the last `save_cache`.
    cache_dirty: bool,
    /// Consecutive transport-failure circuit breaker.
    circuit: CircuitBreaker,
}

/// `Debug` must never leak the API key.
impl fmt::Debug for LlmClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LlmClient")
            .field("url", &self.url)
            .field("model", &self.cfg.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .field("response_format", &self.format)
            .finish_non_exhaustive()
    }
}

/// Error from one logical call: model-side output problems (repairable) vs
/// endpoint-side problems (fatal for this classify).
enum RequestError {
    /// 2xx, but the output failed JSON parsing or [`validate`]: model-side
    /// problem, repairable by re-asking with the error (spec §8).
    InvalidOutput(String),
    /// A transport or HTTP problem that will not heal within this classify.
    Fatal(String),
    /// The endpoint is unavailable (transport failures exhausted, or the
    /// circuit is open).
    Unavailable(String),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::InvalidOutput(msg) => write!(f, "invalid model output: {msg}"),
            RequestError::Fatal(msg) | RequestError::Unavailable(msg) => f.write_str(msg),
        }
    }
}

/// What one HTTP round trip produced; [`LlmClient::request_json`] drives the
/// retry state machine over these.
enum RoundTrip {
    /// 2xx with a JSON object parsed from the completion content.
    Done(serde_json::Value),
    /// 2xx with unusable output; the message is model-facing (it goes into
    /// the repair prompt for classification).
    InvalidOutput(String),
    /// 400 whose body mentions `response_format`: step the caps down.
    FormatRejected,
    /// 429, 5xx, or a transport failure (timeout, connect, ...): retryable.
    Retryable,
    /// Anything else that will not heal within this logical call.
    Fatal(String),
}

/// Which `response_format` contract a logical call asks for.
#[derive(Clone, Copy)]
enum PromptKind {
    /// The classifier: the strict classification schema at the top cap.
    Classification,
    /// A generic JSON object (the journal editor): strictness comes from the
    /// caller's serde type, not from a named schema.
    Generic,
}

impl LlmClient {
    /// Build a client for `cfg`'s endpoint.
    ///
    /// The API key is read once, here: from `cfg.api_key_env` when set, or
    /// otherwise from `cfg.api_key_cmd`. An unset or empty environment
    /// variable (with no command) means the request goes out without an
    /// `Authorization` header (allowed for local endpoints, spec §6).
    pub fn new(cfg: LlmConfig, cats: CategorySet, projects: Vec<ProjectSummary>) -> Result<Self> {
        let api_key = match &cfg.api_key_env {
            Some(var) => {
                let key = std::env::var(var).unwrap_or_default();
                if key.is_empty() {
                    None
                } else {
                    // The variable name is fine to log; the value never is.
                    log::debug!("using API key from env {var}");
                    Some(key)
                }
            }
            None if !cfg.api_key_cmd.is_empty() => {
                let key = crate::secrets::resolve(&cfg.api_key_cmd)
                    .with_context(|| "resolving llm.api_key_cmd")?;
                let key = key.trim();
                if key.is_empty() {
                    bail!("llm.api_key_cmd produced an empty API key");
                }
                // Log only that a command supplied the key; never its output.
                log::debug!("using API key from llm.api_key_cmd");
                Some(key.to_owned())
            }
            None => None,
        };
        Self::new_with_api_key(cfg, cats, projects, api_key)
    }

    /// Build a client with an already-resolved API key.
    ///
    /// This never runs `cfg.api_key_env` or `cfg.api_key_cmd`; `api_key` is
    /// used as given (`None` sends no `Authorization` header). The wizard
    /// resolves the key through its secret step and passes the value here so
    /// the probe does not execute the command a second time. The key is never
    /// logged.
    pub fn new_with_api_key(
        cfg: LlmConfig,
        cats: CategorySet,
        projects: Vec<ProjectSummary>,
        api_key: Option<String>,
    ) -> Result<Self> {
        let url = format!(
            "{}{}",
            cfg.base_url.trim_end_matches('/'),
            "/chat/completions"
        );
        url::Url::parse(&url).with_context(|| format!("invalid chat completions URL {url:?}"))?;
        let agent = Agent::new_with_config(
            config::Config::builder()
                .timeout_global(Some(Duration::from_secs(cfg.timeout_seconds)))
                // 4xx/5xx arrive as responses, not errors: the client reads
                // error bodies (e.g. to detect a `response_format` rejection).
                .http_status_as_error(false)
                .build(),
        );
        Ok(LlmClient {
            agent,
            url,
            cfg,
            cats,
            projects,
            cache: Cache::new(CACHE_CAP),
            format: ResponseFormat::JsonSchema,
            api_key,
            cache_dirty: false,
            circuit: CircuitBreaker::default(),
        })
    }

    /// The negotiated `response_format` cap (the daemon persists it).
    pub fn response_format(&self) -> ResponseFormat {
        self.format.clone()
    }

    /// Override the negotiated cap (the daemon restores it from
    /// `state.json`).
    pub fn set_response_format(&mut self, f: ResponseFormat) {
        self.format = f;
    }

    /// Load the cache snapshot from `path`.
    ///
    /// A missing file is a first run: the cache stays empty. A corrupt file
    /// is an error (the daemon decides what to do with a broken snapshot).
    pub fn load_cache(&mut self, path: &Path) -> Result<()> {
        match Cache::load(path) {
            Ok(cache) => self.cache = cache,
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => {}
            Err(err) => return Err(err),
        }
        Ok(())
    }

    /// Persist the cache snapshot to `path` (atomic, mode `0600`).
    pub fn save_cache(&mut self, path: &Path) -> Result<()> {
        self.cache.save(path)?;
        self.cache_dirty = false;
        Ok(())
    }

    /// Whether a classification was cached since the last save.
    pub fn cache_changed(&self) -> bool {
        self.cache_dirty
    }

    /// The prompt version used in the cache key.
    ///
    /// With no projects this is exactly the categories `prompt_version`, so
    /// pre-journal cache entries keep working. With projects it also
    /// fingerprints the list: enabling, disabling, or editing a project must
    /// reclassify rather than serve a project-less (or stale-label) answer.
    fn cache_prompt_version(&self) -> String {
        if self.projects.is_empty() {
            return self.cats.prompt_version.clone();
        }
        let mut version = self.cats.prompt_version.clone();
        for project in &self.projects {
            for field in [
                project.slug.as_str(),
                project.name.as_str(),
                project.description.as_str(),
            ] {
                version.push('\0');
                version.push_str(field);
            }
            for alias in &project.aliases {
                version.push('\0');
                version.push_str(alias);
            }
        }
        version
    }

    /// A copy of `cfg` with its model replaced by `model`, unless `model` is
    /// empty.
    ///
    /// The journal editor uses this with `[journal] model`: an empty override
    /// keeps `[llm] model`. Everything else (endpoint, key, timeouts, caps,
    /// fallbacks) is shared with the classifier.
    pub fn with_model(
        mut cfg: LlmConfig,
        cats: CategorySet,
        projects: Vec<ProjectSummary>,
        model: &str,
    ) -> Result<Self> {
        if !model.trim().is_empty() {
            cfg.model = model.to_owned();
        }
        Self::new(cfg, cats, projects)
    }

    /// The effective model name of this client (`[journal] model` when set,
    /// otherwise `[llm] model`). Audit records use it.
    pub fn model_name(&self) -> &str {
        &self.cfg.model
    }

    /// One generic strict-JSON completion with a custom system/user prompt.
    ///
    /// This is the journal editor's call (design §4): it reuses the same
    /// endpoint negotiation, response size cap, timeouts, retries, circuit
    /// breaker, and API-key handling as [`Classifier::classify`], but it does
    /// not validate against the classification contract and never touches the
    /// classification cache. A malformed completion is returned as an error;
    /// the caller decides whether to re-ask.
    pub fn complete_json(
        &mut self,
        system: &str,
        user: &str,
        max_tokens: u32,
    ) -> Result<serde_json::Value> {
        let model = self.cfg.model.clone();
        match self.request_json(&model, system, user, max_tokens, PromptKind::Generic) {
            Ok(value) => Ok(value),
            Err(err) => bail!("{err}"),
        }
    }

    /// One logical classification call to `model` with the given prompt.
    ///
    /// Transport-level failures (429, 5xx, timeout, connect error) are
    /// retried twice with [`RETRY_BACKOFF`] sleeps (spec §8). A 400 whose
    /// body mentions `response_format` steps [`Self::format`] down one level
    /// and re-asks — at most until the prompt-only level, where a further
    /// rejection is fatal.
    fn request(
        &mut self,
        model: &str,
        system: &str,
        user: &str,
    ) -> Result<Classification, RequestError> {
        let value = self.request_json(
            model,
            system,
            user,
            MAX_OUTPUT_TOKENS,
            PromptKind::Classification,
        )?;
        self.parse_classification(value)
            .map_err(RequestError::InvalidOutput)
    }

    /// The shared request/retry/negotiation state machine.
    fn request_json(
        &mut self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        kind: PromptKind,
    ) -> Result<serde_json::Value, RequestError> {
        let now = Instant::now();
        if !self.circuit.allows(now) {
            return Err(RequestError::Unavailable(CIRCUIT_UNAVAILABLE.to_string()));
        }
        let mut retries = 0;
        loop {
            match self.round_trip(model, system, user, max_tokens, kind) {
                RoundTrip::Done(value) => {
                    self.circuit.record_success();
                    return Ok(value);
                }
                RoundTrip::InvalidOutput(msg) => {
                    self.circuit.record_success();
                    return Err(RequestError::InvalidOutput(msg));
                }
                RoundTrip::FormatRejected => {
                    self.circuit.record_success();
                    let lower = match step_down_for(kind, &self.format) {
                        Some(lower) => lower,
                        None => {
                            return Err(RequestError::Fatal(format!(
                                "endpoint rejected response_format; prompt-only mode already in use: model {model}"
                            )));
                        }
                    };
                    log::debug!(
                        "endpoint {} rejected {:?}; stepping down to {lower:?}",
                        self.url,
                        self.format
                    );
                    self.format = lower;
                }
                RoundTrip::Retryable => {
                    if self.circuit.record_failure(Instant::now()) {
                        return Err(RequestError::Unavailable(format!(
                            "{CIRCUIT_UNAVAILABLE}: endpoint {url} failed {n} consecutive transport attempts: model {model}",
                            url = self.url,
                            n = CIRCUIT_FAILURE_THRESHOLD
                        )));
                    }
                    if retries == RETRY_BACKOFF.len() {
                        return Err(RequestError::Unavailable(format!(
                            "{CIRCUIT_UNAVAILABLE}: endpoint {url} kept failing (429/5xx/transport) after {n} retries: model {model}",
                            url = self.url,
                            n = RETRY_BACKOFF.len()
                        )));
                    }
                    let delay = RETRY_BACKOFF[retries];
                    log::warn!(
                        "LLM endpoint unreliable (model {model}); retry {} in {delay:?}",
                        retries + 1
                    );
                    std::thread::sleep(delay);
                    retries += 1;
                }
                RoundTrip::Fatal(msg) => {
                    self.circuit.record_success();
                    return Err(RequestError::Fatal(msg));
                }
            }
        }
    }

    /// One HTTP round trip.
    fn round_trip(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        kind: PromptKind,
    ) -> RoundTrip {
        let bytes = match serde_json::to_vec(&self.payload(model, system, user, max_tokens, kind)) {
            Ok(bytes) => bytes,
            Err(e) => return RoundTrip::Fatal(format!("serializing request: {e}")),
        };
        let mut req = self
            .agent
            .post(self.url.as_str())
            .header("Content-Type", "application/json");
        if let Some(key) = &self.api_key {
            req = req.header("Authorization", format!("Bearer {key}"));
        }
        let mut resp = match req.send(bytes) {
            Ok(resp) => resp,
            // Timeouts, connect failures, protocol errors: all retryable
            // within this call's budget.
            Err(e) => {
                log::warn!("LLM request transport error (model {model}): {e}");
                return RoundTrip::Retryable;
            }
        };
        let status = resp.status();
        if (200..300).contains(&status.as_u16()) {
            let body = match read_capped(resp.body_mut(), self.cfg.max_response_bytes) {
                Ok(body) => body,
                Err(msg) => return RoundTrip::Fatal(msg),
            };
            match self.parse_content(&body) {
                Ok(value) => RoundTrip::Done(value),
                Err(msg) => RoundTrip::InvalidOutput(msg),
            }
        } else if status.as_u16() == 400 {
            let body = read_capped_lossy(resp.body_mut(), self.cfg.max_response_bytes);
            if body.contains("response_format") {
                RoundTrip::FormatRejected
            } else {
                RoundTrip::Fatal(format!("endpoint returned 400 for model {model}: {body}"))
            }
        } else if status.as_u16() == 429 || (500..600).contains(&status.as_u16()) {
            log::debug!("endpoint returned {status} for model {model}");
            RoundTrip::Retryable
        } else {
            let body = read_capped_lossy(resp.body_mut(), self.cfg.max_response_bytes);
            RoundTrip::Fatal(format!(
                "endpoint returned {status} for model {model}: {body}"
            ))
        }
    }

    /// The request JSON (spec §8): model, messages, temperature, bounded
    /// `max_tokens`, and `response_format` per the negotiated caps.
    fn payload(
        &self,
        model: &str,
        system: &str,
        user: &str,
        max_tokens: u32,
        kind: PromptKind,
    ) -> serde_json::Value {
        let mut payload = json!({
            "model": model,
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user },
            ],
            "temperature": self.cfg.temperature,
            "max_tokens": max_tokens,
        });
        if let Some(f) = response_format_for(kind, &self.format, !self.projects.is_empty()) {
            payload["response_format"] = f;
        }
        payload
    }

    /// Parse a 2xx chat-completions body into the JSON object the model
    /// emitted; every failure here is model-side and repairable.
    fn parse_content(&self, body: &[u8]) -> Result<serde_json::Value, String> {
        let envelope: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("response is not valid JSON: {e}"))?;
        let content = envelope
            .get("choices")
            .and_then(|choices| choices.get(0))
            .and_then(|choice| choice.get("message"))
            .and_then(|message| message.get("content"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "response has no choices[0].message.content string".to_string())?;
        let output = strip_code_fences(content);
        serde_json::from_str(&output).map_err(|e| format!("model output is not valid JSON: {e}"))
    }

    /// Turn a parsed JSON object into a validated [`Classification`].
    fn parse_classification(&self, value: serde_json::Value) -> Result<Classification, String> {
        let mut cls: Classification = serde_json::from_value(value)
            .map_err(|e| format!("model output does not match the classification schema: {e}"))?;
        validate(&cls, &self.cats).map_err(|e| format!("model output failed validation: {e}"))?;
        normalize_project(&mut cls, &self.projects);
        Ok(cls)
    }
}

impl Classifier for LlmClient {
    fn classify(&mut self, ex: &Extracted) -> Result<Classification> {
        let (system, user) = build_prompt(
            &self.cats,
            &self.projects,
            ex,
            self.cfg.send_body,
            self.cfg.max_input_chars,
        );
        // Owned copies: `request` mutably borrows the client while the call
        // arguments are in flight.
        let model = self.cfg.model.clone();
        let prompt_version = self.cache_prompt_version();
        let primary_key = Cache::key(&user, &prompt_version, &model);
        if let Some(cls) = self.cache.get(&primary_key) {
            log::debug!("cache hit for message {}", ex.message_id);
            // Defensive: an entry written by an older client could name a
            // project that is no longer offered.
            let mut cls = cls.clone();
            normalize_project(&mut cls, &self.projects);
            return Ok(cls);
        }

        // Attempt 1: the configured model.
        match self.request(&model, &system, &user) {
            Ok(cls) => {
                self.cache.put(primary_key, cls.clone());
                self.cache_dirty = true;
                Ok(cls)
            }
            Err(RequestError::Unavailable(err)) => {
                bail!("{err}");
            }
            Err(RequestError::InvalidOutput(err)) => {
                // Repair: one re-ask with the error appended (spec §8).
                let repaired = format!("{user}\n\nyour previous output was invalid: {err}");
                match self.request(&model, &system, &repaired) {
                    Ok(cls) => {
                        self.cache.put(primary_key, cls.clone());
                        self.cache_dirty = true;
                        Ok(cls)
                    }
                    Err(second) => {
                        if let RequestError::Unavailable(err) = &second {
                            bail!("{err}");
                        }
                        // Then the first fallback model, once (spec §8).
                        if let Some(fb) = self.cfg.fallback_models.first().cloned() {
                            match self.request(&fb, &system, &user) {
                                Ok(cls) => {
                                    let key = Cache::key(&user, &prompt_version, &fb);
                                    self.cache.put(key, cls.clone());
                                    self.cache_dirty = true;
                                    return Ok(cls);
                                }
                                Err(third) => match third {
                                    RequestError::Unavailable(err) => bail!("{err}"),
                                    _ => bail!(
                                        "classification failed: repair and fallback model {fb} both failed: {second}"
                                    ),
                                },
                            }
                        }
                        bail!("classification failed after one repair: {second}")
                    }
                }
            }
            Err(RequestError::Fatal(err)) => bail!("classification failed: {err}"),
        }
    }

    /// This client negotiates: report the current cap so the daemon can
    /// persist it in `state.json` (spec §8/§12).
    fn caps(&self) -> Option<ResponseFormat> {
        Some(self.format.clone())
    }

    /// The runtime persists the cache through the trait (it holds a
    /// `Box<dyn Classifier>`); delegate to the concrete method.
    fn cache_changed(&self) -> bool {
        LlmClient::cache_changed(self)
    }

    fn save_cache(&mut self, path: &Path) -> Result<()> {
        LlmClient::save_cache(self, path)
    }
}

/// Step the classification caps down one level; `None` at the prompt-only
/// floor.
fn step_down(f: &ResponseFormat) -> Option<ResponseFormat> {
    match f {
        ResponseFormat::JsonSchema => Some(ResponseFormat::JsonObject),
        ResponseFormat::JsonObject => Some(ResponseFormat::Plain),
        ResponseFormat::Plain => None,
    }
}

/// Step a logical call's caps down one level; `None` at the prompt-only floor.
///
/// The generic contract is `json_object -> plain`: it already asks for
/// `json_object` at the top cap, so a rejection must not re-send the identical
/// request. Classification keeps its three-step ladder.
fn step_down_for(kind: PromptKind, format: &ResponseFormat) -> Option<ResponseFormat> {
    match kind {
        PromptKind::Classification => step_down(format),
        PromptKind::Generic => match format {
            ResponseFormat::JsonSchema | ResponseFormat::JsonObject => Some(ResponseFormat::Plain),
            ResponseFormat::Plain => None,
        },
    }
}

/// The `response_format` object for a logical call at the current cap.
///
/// The journal editor has no fixed schema, so its generic contract asks for a
/// JSON object at both structured levels and nothing at the prompt-only floor.
/// Negotiation is `json_object -> plain` (see [`step_down_for`]).
fn response_format_for(
    kind: PromptKind,
    format: &ResponseFormat,
    has_projects: bool,
) -> Option<serde_json::Value> {
    match kind {
        PromptKind::Classification => response_format_json(format.clone(), has_projects),
        PromptKind::Generic => match format {
            ResponseFormat::JsonSchema | ResponseFormat::JsonObject => {
                Some(json!({ "type": "json_object" }))
            }
            ResponseFormat::Plain => None,
        },
    }
}

/// The classification `response_format` object per caps; `None` at the
/// prompt-only level.
///
/// `has_projects` adds the two optional project properties so a strict
/// `json_schema` endpoint does not force the model to drop the label. With no
/// projects the schema is exactly the pre-journal one.
fn response_format_json(f: ResponseFormat, has_projects: bool) -> Option<serde_json::Value> {
    match f {
        ResponseFormat::JsonSchema => {
            let mut format = json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "classification",
                    "strict": true,
                    "schema": {
                        "type": "object",
                        "properties": {
                            "category": { "type": "string" },
                            "confidence": { "type": "number" },
                            "reason": { "type": "string" },
                            "facts": { "type": "object" }
                        },
                        "required": ["category", "confidence", "reason"],
                        "additionalProperties": false
                    }
                }
            });
            if has_projects {
                format["json_schema"]["schema"]["properties"]["project"] =
                    json!({ "type": ["string", "null"] });
                format["json_schema"]["schema"]["properties"]["project_confidence"] =
                    json!({ "type": "number" });
            }
            Some(format)
        }
        ResponseFormat::JsonObject => Some(json!({ "type": "json_object" })),
        ResponseFormat::Plain => None,
    }
}

/// Read at most `max` bytes of the response body; `max + 1` is enough to
/// prove an overflow, which is a hard error (spec §8/§14).
fn read_capped(body: &mut ureq::Body, max: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let n = body
        .as_reader()
        .take((max as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("reading response body: {e}"))?;
    if n > max {
        return Err(format!("response body exceeds max_response_bytes ({max})"));
    }
    Ok(buf)
}

/// Like `read_capped` but lossy: for error bodies the text is only
/// diagnostic, so an overflow degrades to the truncated text.
fn read_capped_lossy(body: &mut ureq::Body, max: usize) -> String {
    let mut buf = Vec::new();
    let _ = body.as_reader().take(max as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).chars().take(500).collect()
}

/// Models sometimes wrap the JSON in a Markdown fence despite the prompt;
/// strip one leading fence (and its info line) plus the trailing fence if
/// present.
fn strip_code_fences(content: &str) -> String {
    let t = content.trim();
    if let Some(rest) = t.strip_prefix("```") {
        let (info, tail) = match rest.split_once('\n') {
            Some(pair) => pair,
            None => (rest, ""),
        };
        let info = info.trim();
        if (info.is_empty() || info.eq_ignore_ascii_case("json"))
            && let Some(tail) = tail.strip_suffix("```")
        {
            return tail.trim().to_string();
        }
    }
    t.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn circuit_opens_after_five_transport_failures_and_closes_after_a_minute() {
        let start = Instant::now();
        let mut breaker = CircuitBreaker::default();
        for n in 1..=CIRCUIT_FAILURE_THRESHOLD {
            let opened = breaker.record_failure(start);
            assert_eq!(
                opened,
                n == CIRCUIT_FAILURE_THRESHOLD,
                "unexpected open state after {n} failures"
            );
        }
        assert!(!breaker.allows(start), "the circuit must be open");
        assert!(!breaker.allows(start + Duration::from_secs(59)));
        assert!(
            breaker.allows(start + CIRCUIT_OPEN_FOR),
            "the circuit must close after 60 s"
        );
        breaker.record_success();
        assert!(breaker.allows(start));
    }

    #[test]
    fn circuit_marker_is_detected_through_context() {
        let err = anyhow::anyhow!("{}", CIRCUIT_UNAVAILABLE).context("classification failed");
        assert!(is_temporarily_unavailable(&err));
    }

    // --- API key from a secret command ---

    fn test_cats() -> CategorySet {
        CategorySet::parse(include_str!("../../testdata/categories/basic.md")).unwrap()
    }

    fn test_cfg(base_url: &str) -> LlmConfig {
        LlmConfig {
            base_url: base_url.into(),
            model: "test-model".into(),
            api_key_env: None,
            api_key_cmd: Vec::new(),
            timeout_seconds: 5,
            max_input_chars: 1000,
            max_response_bytes: 65536,
            temperature: 0.0,
            fallback_models: vec![],
            send_body: true,
        }
    }

    fn extracted() -> Extracted {
        Extracted {
            message_id: "<m1@example.org>".into(),
            from: "Alice <alice@example.org>".into(),
            to: String::new(),
            cc: None,
            reply_to: None,
            subject: "Invoice 2026-11".into(),
            date: "Sun, 28 Nov 2026 09:00:00 +0100".into(),
            list_id: None,
            text: "Please find the attached invoice.".into(),
            ics: None,
            attachments: Vec::new(),
            smime: Default::default(),
        }
    }

    fn fake_command(dir: &std::path::Path, body: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("api-key.sh");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).unwrap();
        path.to_string_lossy().into_owned()
    }

    fn completion(content: &str) -> wiremock::ResponseTemplate {
        wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "cmpl-1",
            "object": "chat.completion",
            "created": 0,
            "model": "test-model",
            "choices": [{
                "index": 0,
                "message": { "role": "assistant", "content": content },
                "finish_reason": "stop",
            }],
        }))
    }

    #[tokio::test]
    // The fake-tool lock is a std mutex by design (the documented guard shared
    // with the S/MIME unit tests); it must stay held for the whole test.
    #[allow(clippy::await_holding_lock)]
    async fn api_key_from_command_is_sent_as_bearer() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let script = fake_command(dir.path(), "printf 'cmd-secret\\n'");
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/chat/completions"))
            .respond_with(completion(
                r#"{"category":"invoice","confidence":0.9,"reason":"r"}"#,
            ))
            .mount(&server)
            .await;

        let mut cfg = test_cfg(&server.uri());
        cfg.api_key_cmd = vec![script];
        let mut client = LlmClient::new(cfg, test_cats(), vec![]).unwrap();
        client.classify(&extracted()).unwrap();

        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0]
                .headers
                .get("Authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer cmd-secret"
        );
    }

    #[tokio::test]
    // The fake-tool lock is a std mutex by design (the documented guard shared
    // with the S/MIME unit tests); it must stay held for the whole test.
    #[allow(clippy::await_holding_lock)]
    async fn new_with_api_key_uses_the_given_key_and_never_runs_the_command() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("runs.txt");
        let script = fake_command(
            dir.path(),
            &format!(
                "printf '%s\\n' run >> '{}'\nprintf 'cmd-secret\\n'",
                count.display()
            ),
        );
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/chat/completions"))
            .respond_with(completion(
                r#"{"category":"invoice","confidence":0.9,"reason":"r"}"#,
            ))
            .mount(&server)
            .await;

        let mut cfg = test_cfg(&server.uri());
        cfg.api_key_cmd = vec![script];
        let mut client =
            LlmClient::new_with_api_key(cfg, test_cats(), vec![], Some("given-key".into()))
                .unwrap();
        client.classify(&extracted()).unwrap();

        assert!(
            !count.exists(),
            "the pre-resolved client must not run api_key_cmd"
        );
        let reqs = server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0]
                .headers
                .get("Authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer given-key"
        );
    }

    #[tokio::test]
    async fn whitespace_only_command_output_is_an_error() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let script = fake_command(dir.path(), "printf '   \\n'");
        let mut cfg = test_cfg("http://127.0.0.1:1");
        cfg.api_key_cmd = vec![script];
        let err = LlmClient::new(cfg, test_cats(), vec![]).unwrap_err();
        assert!(
            format!("{err:#}").contains("empty"),
            "unexpected error: {err:#}"
        );
    }

    #[tokio::test]
    async fn failing_command_is_contextual_and_does_not_leak_output() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let script = fake_command(dir.path(), "printf 'leaky-secret\\n'; exit 7");
        let mut cfg = test_cfg("http://127.0.0.1:1");
        cfg.api_key_cmd = vec![script];
        let err = LlmClient::new(cfg, test_cats(), vec![]).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("resolving llm.api_key_cmd"), "{msg}");
        assert!(
            !msg.contains("leaky-secret"),
            "command output leaked: {msg}"
        );
    }
}
