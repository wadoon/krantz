//! TOML configuration: loading and validation (spec §6).
//!
//! `Config::parse` deserializes, applies the `poll_interval_seconds` clamp,
//! and runs `validate`, so a parsed config is always valid. `validate` is
//! public so callers can re-check a config they mutated in memory.
//!
//! Produced interface for the later tasks (secrets, daemon, actions): not
//! read by the binary yet.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use anyhow::{Context, Result, bail};

/// `poll_interval_seconds` is clamped to `[10, 3600]` (spec §6).
const MIN_POLL_INTERVAL_SECONDS: u64 = 10;
const MAX_POLL_INTERVAL_SECONDS: u64 = 3600;

/// `smime.openssl_timeout_seconds` is validated in `[1, 300]` (spec §2).
const MIN_SMIME_TIMEOUT_SECONDS: u64 = 1;
const MAX_SMIME_TIMEOUT_SECONDS: u64 = 300;

/// The TLS mode of an IMAP connection (spec §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// `tls = "implicit"`: TLS from the start of the connection.
    Implicit,
    /// `tls = "starttls"`: plaintext connection upgraded with STARTTLS.
    Starttls,
    /// `tls = "none"`: no encryption — rejected at validation; this build
    /// supports only implicit TLS or STARTTLS.
    None,
}

/// `[general]` settings.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct General {
    pub timezone: String,
    pub dry_run: bool,
    pub log_level: String,
    /// Opt-in; bodies go to a separate `0600` file (spec §13).
    pub log_message_bodies: bool,
    #[serde(default = "default_poll_interval_seconds")]
    pub poll_interval_seconds: u64,
    /// Opt in to non-HTTPS calendar URLs and `tls = "none"` accounts.
    #[serde(default)]
    pub allow_insecure: bool,
    /// Opt in to literal `password` keys on accounts and calendars.
    #[serde(default)]
    pub allow_plaintext: bool,
}

/// `[llm]` settings: the OpenAI-compatible endpoint.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Must start with `http` (validated); the example points at a local endpoint.
    pub base_url: String,
    pub model: String,
    /// Name of the environment variable holding the API key; `None` is
    /// allowed for local endpoints.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Program + argv whose stdout is the API key; empty means none. Mutually
    /// exclusive with `api_key_env`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_key_cmd: Vec<String>,
    #[serde(default = "default_llm_timeout_seconds")]
    pub timeout_seconds: u64,
    pub max_input_chars: usize,
    pub max_response_bytes: usize,
    pub temperature: f32,
    pub fallback_models: Vec<String>,
    pub send_body: bool,
}

/// One IMAP account (`[account.NAME]`).
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AccountConfig {
    pub host: String,
    pub port: u16,
    pub tls: TlsMode,
    pub username: String,
    /// Plaintext password; only accepted with `general.allow_plaintext = true`.
    /// Never serialized: generated configs write only `password_cmd` (§5).
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    /// Program + argv run for the password; no shell, stdout trimmed.
    pub password_cmd: Vec<String>,
    /// Folders polled; every one must exist per IMAP `LIST` (checked at runtime).
    pub watch: Vec<String>,
    #[serde(default = "default_trash_folder")]
    pub trash_folder: String,
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    /// S/MIME decrypt/verify settings; absent means plain-mail handling.
    #[serde(default)]
    pub smime: Option<SmimeConfig>,
}

/// `[account.NAME.smime]` settings (spec §2).
///
/// The config holds commands, never the NSS password itself: `password_cmd`
/// is an argv array whose stdout supplies the password.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmimeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_nss_db")]
    pub nss_db: String,
    #[serde(default)]
    pub identity: String,
    /// Program + argv whose stdout is the NSS DB password; empty means none.
    #[serde(default)]
    pub password_cmd: Vec<String>,
    #[serde(default = "default_openssl")]
    pub openssl: String,
    #[serde(default = "default_certutil")]
    pub certutil: String,
    #[serde(default = "default_pk12util")]
    pub pk12util: String,
    #[serde(default = "default_openssl_timeout_seconds")]
    pub openssl_timeout_seconds: u64,
    /// Optional PEM trust bundle; empty means derive trust from NSS.
    #[serde(default)]
    pub trusted_ca_file: String,
    /// A failed or unverifiable signature must route to review, not action.
    #[serde(default = "default_true")]
    pub queue_dangerous_on_bad_signature: bool,
}

/// The documented defaults, shared by the loader's field defaults and the
/// setup wizard's initial S/MIME section.
impl Default for SmimeConfig {
    fn default() -> Self {
        SmimeConfig {
            enabled: false,
            nss_db: default_nss_db(),
            identity: String::new(),
            password_cmd: Vec::new(),
            openssl: default_openssl(),
            certutil: default_certutil(),
            pk12util: default_pk12util(),
            openssl_timeout_seconds: default_openssl_timeout_seconds(),
            trusted_ca_file: String::new(),
            queue_dangerous_on_bad_signature: true,
        }
    }
}

/// Debug without the plaintext password: the field prints `Some("<redacted>")`
/// when set and `None` otherwise, so a `{:?}` on `Config` never leaks it.
impl fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("tls", &self.tls)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_cmd", &self.password_cmd)
            .field("watch", &self.watch)
            .field("trash_folder", &self.trash_folder)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("smime", &self.smime)
            .finish()
    }
}

/// One CalDAV calendar (`[calendar.NAME]`).
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarConfig {
    /// URL of the calendar collection; must end with `/` (event hrefs are
    /// `{url}{uid}.ics`) and be `https` unless `general.allow_insecure`.
    pub url: String,
    pub username: String,
    /// Plaintext password; only accepted with `general.allow_plaintext = true`.
    /// Never serialized: generated configs write only `password_cmd` (§5).
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    pub password_cmd: Vec<String>,
    pub display_name: String,
    /// Search window padding around the event range, in days.
    #[serde(default = "default_search_pad_days")]
    pub search_pad_days: i64,
}

/// Debug without the plaintext password: the field prints `Some("<redacted>")`
/// when set and `None` otherwise, so a `{:?}` on `Config` never leaks it.
impl fmt::Debug for CalendarConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalendarConfig")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("password_cmd", &self.password_cmd)
            .field("display_name", &self.display_name)
            .field("search_pad_days", &self.search_pad_days)
            .finish()
    }
}

/// The notification backend (`[notify] backend`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyBackend {
    /// `notify-send`.
    Desktop,
    /// Run `[notify] command_path` with the text as JSON on stdin.
    Command,
    None,
}

/// `[notify]` settings.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyConfig {
    pub backend: NotifyBackend,
    /// Token-bucket rate for notifications (spec §10).
    #[serde(default = "default_max_per_minute")]
    pub max_per_minute: u32,
    /// Used by `backend = "command"`.
    #[serde(default)]
    pub command_path: Option<String>,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        NotifyConfig {
            backend: NotifyBackend::None,
            max_per_minute: default_max_per_minute(),
            command_path: None,
        }
    }
}

/// One user command (`[actions.command.NAME]`).
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandConfig {
    /// Program path; args are passed verbatim, no shell (spec §10).
    pub path: String,
    pub args: Vec<String>,
    #[serde(default = "default_command_timeout_seconds")]
    pub timeout_seconds: u64,
    pub send_body: bool,
}

/// `[limits]` settings: hourly budget and burst breaker (spec §9).
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    #[serde(default = "default_max_actions_per_hour")]
    pub max_actions_per_hour: u32,
    #[serde(default = "default_burst_threshold")]
    pub burst_threshold: u32,
    #[serde(default = "default_burst_window_seconds")]
    pub burst_window_seconds: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        LimitsConfig {
            max_actions_per_hour: default_max_actions_per_hour(),
            burst_threshold: default_burst_threshold(),
            burst_window_seconds: default_burst_window_seconds(),
        }
    }
}

/// `[actions]` settings.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActionsConfig {
    /// Named commands, keyed by the table name.
    pub command: BTreeMap<String, CommandConfig>,
}

/// The documented default journal root (design §11).
///
/// `Paths::journal_root` resolves this value to `Paths::data_dir/journal`, so
/// a sandbox layout keeps the default under its sandbox root.
pub const DEFAULT_JOURNAL_ROOT: &str = "~/.local/share/krantz/journal";

/// `[journal]` settings (design §11).
///
/// Every field has a default, so an absent table keeps the journal off and a
/// partial table fills the rest. Nothing here touches the filesystem; the
/// `root` string is resolved at startup by `Paths::journal_root`.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct JournalConfig {
    /// Opt-in: journal updates run only when true.
    pub enabled: bool,
    /// Journal directory; `~` is expanded at use, not during validation.
    pub root: String,
    /// A mail is journaled only at or above this classifier confidence.
    pub min_confidence: f64,
    /// Model override for journal calls; empty means `llm.model`.
    pub model: String,
    /// Largest journal file the model may produce.
    pub max_file_bytes: usize,
    /// A rewrite shrinking a page by more than this percent trips the guard.
    pub shrink_guard_percent: u8,
    /// Snapshots kept per thread.
    pub history_limit: usize,
    /// Store extracted attachment text as a `.txt` sidecar (design §6).
    pub store_extracted_text: bool,
    /// Send capped attachment excerpts to the model (design §12).
    pub send_attachment_text: bool,
    /// Largest single attachment stored, in bytes (design §6).
    pub max_attachment_bytes: usize,
    /// Largest total attachment bytes per mail, in bytes (design §6).
    pub max_mail_attachment_bytes: usize,
    /// Largest number of attachments stored per mail (design §6).
    pub max_attachments_per_mail: usize,
    /// Cap on characters kept from one extracted attachment text.
    pub max_extract_chars: usize,
    /// PATH-resolved `pdftotext` binary used for PDF text (design §6).
    pub pdftotext: String,
}

impl Default for JournalConfig {
    fn default() -> Self {
        JournalConfig {
            enabled: false,
            root: DEFAULT_JOURNAL_ROOT.into(),
            min_confidence: 0.6,
            model: String::new(),
            max_file_bytes: 65536,
            shrink_guard_percent: 40,
            history_limit: 100,
            store_extracted_text: true,
            send_attachment_text: true,
            max_attachment_bytes: 10 * 1024 * 1024,
            max_mail_attachment_bytes: 25 * 1024 * 1024,
            max_attachments_per_mail: 20,
            max_extract_chars: 200_000,
            pdftotext: "pdftotext".into(),
        }
    }
}

/// The whole krantz configuration (`config.toml`).
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub llm: LlmConfig,
    /// `[account.NAME]` tables.
    #[serde(rename = "account", default)]
    pub accounts: BTreeMap<String, AccountConfig>,
    /// `[calendar.NAME]` tables.
    #[serde(rename = "calendar", default)]
    pub calendars: BTreeMap<String, CalendarConfig>,
    pub notify: NotifyConfig,
    pub limits: LimitsConfig,
    /// `[journal]` settings; absent means the journal is disabled.
    #[serde(default)]
    pub journal: JournalConfig,
    /// `[actions.command.NAME]` tables.
    #[serde(rename = "actions", default)]
    pub actions: ActionsConfig,
}

/// Reject a non-empty command vector whose first element cannot name a
/// program; a later argument may legitimately be empty.
fn validate_command(label: &str, cmd: &[String]) -> Result<()> {
    if let Some(program) = cmd.first() {
        if program.trim().is_empty() {
            bail!("{label}: the command must not start with an empty program");
        }
        if program.trim() != program {
            bail!("{label}: the command program must not have leading or trailing whitespace");
        }
    }
    Ok(())
}

/// `scheme://host[:port]/path`, without any userinfo, query, or fragment.
fn redacted_url(parsed: &url::Url) -> String {
    let host = parsed.host_str().unwrap_or("<host>");
    let port = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    format!("{}://{host}{port}{}", parsed.scheme(), parsed.path())
}

/// Parse an `http`/`https` URL and reject embedded credentials, a query, or a
/// fragment. Error messages name `label` and echo only a redacted URL.
fn validate_http_url(label: &str, raw: &str) -> Result<url::Url> {
    let parsed =
        url::Url::parse(raw).map_err(|_| anyhow::anyhow!("{label} must be a valid URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!(
            "{label} must use http:// or https://, got {}",
            redacted_url(&parsed)
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!(
            "{label} must not contain a username or password: {}",
            redacted_url(&parsed)
        );
    }
    if parsed.query().is_some() {
        bail!(
            "{label} must not have a query string: {}",
            redacted_url(&parsed)
        );
    }
    if parsed.fragment().is_some() {
        bail!(
            "{label} must not have a fragment: {}",
            redacted_url(&parsed)
        );
    }
    Ok(parsed)
}

impl Config {
    /// Read and parse the config file at `path`.
    ///
    /// The result is clamped and validated; any error is fatal with a
    /// precise message (spec §6).
    pub fn load(path: &Path) -> Result<Config> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading config file {}", path.display()))?;
        Self::parse(&raw).with_context(|| format!("loading configuration from {}", path.display()))
    }

    /// Parse a config from TOML text: deserialize, clamp bounds, validate.
    ///
    /// `parse` is the testable entry point; `load` is for callers.
    pub fn parse(s: &str) -> Result<Config> {
        let mut config: Config = toml::from_str(s).map_err(|err| toml_error(s, &err))?;
        config.clamp_poll_interval();
        config.validate().context("validating configuration")?;
        Ok(config)
    }

    /// Check every cross-field rule from spec §6.
    ///
    /// `parse` already ran this; call it again after mutating a config in
    /// memory.
    pub fn validate(&self) -> Result<()> {
        self.validate_general()?;
        self.validate_journal()?;
        for (name, account) in &self.accounts {
            self.validate_account(name, account)?;
        }
        for (name, calendar) in &self.calendars {
            self.validate_calendar(name, calendar)?;
        }
        validate_http_url("llm.base_url", &self.llm.base_url)?;
        validate_command("llm.api_key_cmd", &self.llm.api_key_cmd)?;
        if self.llm.api_key_env.is_some() && !self.llm.api_key_cmd.is_empty() {
            bail!(
                "llm.api_key_env and llm.api_key_cmd are mutually exclusive; set only one of them"
            );
        }
        Ok(())
    }

    /// Apply the `poll_interval_seconds` clamp: `[10, 3600]` (spec §6).
    fn clamp_poll_interval(&mut self) {
        self.general.poll_interval_seconds = self
            .general
            .poll_interval_seconds
            .clamp(MIN_POLL_INTERVAL_SECONDS, MAX_POLL_INTERVAL_SECONDS);
    }

    fn validate_general(&self) -> Result<()> {
        if !(MIN_POLL_INTERVAL_SECONDS..=MAX_POLL_INTERVAL_SECONDS)
            .contains(&self.general.poll_interval_seconds)
        {
            bail!(
                "general.poll_interval_seconds {} is outside [{}; {}]",
                self.general.poll_interval_seconds,
                MIN_POLL_INTERVAL_SECONDS,
                MAX_POLL_INTERVAL_SECONDS
            );
        }
        match self.general.log_level.as_str() {
            "debug" | "info" | "warn" | "error" => {}
            other => bail!("general.log_level {other:?} is not one of debug, info, warn, error"),
        }
        Ok(())
    }

    /// Check the `[journal]` ranges (design §11) without touching the
    /// filesystem: `root` is only checked for emptiness here; `~` expansion
    /// and existence checks happen at use.
    fn validate_journal(&self) -> Result<()> {
        let journal = &self.journal;
        if journal.root.trim().is_empty() {
            bail!("journal.root must not be empty");
        }
        if !(0.0..=1.0).contains(&journal.min_confidence) {
            bail!(
                "journal.min_confidence {} is outside [0; 1]",
                journal.min_confidence
            );
        }
        if journal.shrink_guard_percent > 100 {
            bail!(
                "journal.shrink_guard_percent {} is above 100",
                journal.shrink_guard_percent
            );
        }
        if journal.max_file_bytes == 0 {
            bail!("journal.max_file_bytes must be greater than 0");
        }
        if journal.history_limit == 0 {
            bail!("journal.history_limit must be greater than 0");
        }
        for (field, value) in [
            ("max_attachment_bytes", journal.max_attachment_bytes),
            (
                "max_mail_attachment_bytes",
                journal.max_mail_attachment_bytes,
            ),
            ("max_attachments_per_mail", journal.max_attachments_per_mail),
            ("max_extract_chars", journal.max_extract_chars),
        ] {
            if value == 0 {
                bail!("journal.{field} must be greater than 0");
            }
        }
        if journal.pdftotext.trim().is_empty() {
            bail!("journal.pdftotext must not be empty");
        }
        Ok(())
    }

    fn validate_account(&self, name: &str, account: &AccountConfig) -> Result<()> {
        validate_command(
            &format!("account {name}: password_cmd"),
            &account.password_cmd,
        )?;
        if account.watch.is_empty() {
            bail!("account {name}: watch must not be empty");
        }
        if account.password.is_some() {
            if self.general.allow_plaintext {
                log::warn!(
                    "account {name}: using a literal plaintext password (general.allow_plaintext = true)"
                );
            } else {
                bail!(
                    "account {name}: a literal password is not allowed; use password_cmd, or set general.allow_plaintext = true"
                );
            }
        }
        if account.tls == TlsMode::None {
            bail!(
                "account {name}: tls = \"none\" (plaintext IMAP) is not supported in this \
                 build; use tls = \"implicit\" or tls = \"starttls\""
            );
        }
        if let Some(smime) = &account.smime {
            self.validate_smime(name, smime)?;
        }
        Ok(())
    }

    /// Check the `[account.NAME.smime]` rules that need no filesystem access.
    ///
    /// Whether `nss_db` exists and holds a matching identity is checked at
    /// startup by the NSS bridge, never from config validation.
    fn validate_smime(&self, name: &str, smime: &SmimeConfig) -> Result<()> {
        if !smime.enabled {
            return Ok(());
        }
        validate_command(
            &format!("account {name}: smime.password_cmd"),
            &smime.password_cmd,
        )?;
        for (field, value) in [
            ("identity", &smime.identity),
            ("nss_db", &smime.nss_db),
            ("openssl", &smime.openssl),
            ("certutil", &smime.certutil),
            ("pk12util", &smime.pk12util),
        ] {
            if value.trim().is_empty() {
                bail!("account {name}: smime.{field} must not be empty when smime.enabled");
            }
        }
        if !(MIN_SMIME_TIMEOUT_SECONDS..=MAX_SMIME_TIMEOUT_SECONDS)
            .contains(&smime.openssl_timeout_seconds)
        {
            bail!(
                "account {name}: smime.openssl_timeout_seconds {} is outside [{}; {}]",
                smime.openssl_timeout_seconds,
                MIN_SMIME_TIMEOUT_SECONDS,
                MAX_SMIME_TIMEOUT_SECONDS
            );
        }
        Ok(())
    }

    fn validate_calendar(&self, name: &str, calendar: &CalendarConfig) -> Result<()> {
        validate_command(
            &format!("calendar {name}: password_cmd"),
            &calendar.password_cmd,
        )?;
        let label = format!("calendar {name}: url");
        let parsed = validate_http_url(&label, &calendar.url)?;
        if !parsed.path().ends_with('/') {
            bail!(
                "calendar {name}: url must end with a trailing slash: {}",
                redacted_url(&parsed)
            );
        }
        if parsed.scheme() != "https" && !self.general.allow_insecure {
            bail!(
                "calendar {name}: url must use https:// unless general.allow_insecure = true: {}",
                redacted_url(&parsed)
            );
        }
        if calendar.password.is_some() {
            if self.general.allow_plaintext {
                log::warn!(
                    "calendar {name}: using a literal plaintext password (general.allow_plaintext = true)"
                );
            } else {
                bail!(
                    "calendar {name}: a literal password is not allowed; use password_cmd, or set general.allow_plaintext = true"
                );
            }
        }
        Ok(())
    }
}

/// A TOML error with line/column and no source snippet.
///
/// `toml::de::Error`'s Display includes the offending source line, which
/// can be `password = "..."`. The structured `message()` plus `span()` gives
/// the same position information without echoing the source.
fn toml_error(input: &str, err: &toml::de::Error) -> anyhow::Error {
    let message = redact_sensitive_lines(err.message());
    match err.span() {
        Some(span) => {
            let upto = input.get(..span.start.min(input.len())).unwrap_or(input);
            let line = upto.matches('\n').count() + 1;
            let column = upto
                .rsplit('\n')
                .next()
                .map(|s| s.chars().count() + 1)
                .unwrap_or(1);
            anyhow::anyhow!(
                "parsing configuration as TOML at line {line}, column {column}: {message}"
            )
        }
        None => anyhow::anyhow!("parsing configuration as TOML: {message}"),
    }
}

/// Defense in depth: even if a parser message carries a source line, hide
/// lines naming a credential.
fn redact_sensitive_lines(message: &str) -> String {
    message
        .lines()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            if ["password", "api_key", "token", "secret"]
                .iter()
                .any(|needle| lower.contains(needle))
            {
                "<redacted>"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn default_poll_interval_seconds() -> u64 {
    60
}
fn default_trash_folder() -> String {
    "Trash".into()
}

fn default_max_message_bytes() -> usize {
    1048576
}

fn default_search_pad_days() -> i64 {
    1
}

fn default_nss_db() -> String {
    "~/.pki/nssdb".into()
}

fn default_openssl() -> String {
    "openssl".into()
}

fn default_certutil() -> String {
    "certutil".into()
}

fn default_pk12util() -> String {
    "pk12util".into()
}

fn default_openssl_timeout_seconds() -> u64 {
    30
}

fn default_true() -> bool {
    true
}

fn default_llm_timeout_seconds() -> u64 {
    60
}

fn default_command_timeout_seconds() -> u64 {
    20
}

fn default_max_per_minute() -> u32 {
    6
}

fn default_max_actions_per_hour() -> u32 {
    60
}

fn default_burst_threshold() -> u32 {
    20
}

fn default_burst_window_seconds() -> u64 {
    60
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_toml() -> &'static str {
        include_str!("../testdata/config/full.toml")
    }

    #[test]
    fn parses_spec_example() {
        let c = Config::parse(full_toml()).unwrap();
        assert_eq!(c.accounts["work"].port, 993);
        assert_eq!(c.general.poll_interval_seconds, 60);
    }

    #[test]
    fn parses_and_round_trips_api_key_cmd() {
        let toml = full_toml().replace(
            "api_key_env = \"KRANTZ_API_KEY\"     # empty allowed for local endpoints",
            "api_key_cmd = [\"secret-tool\", \"lookup\", \"service\", \"krantz\", \"llm\"]",
        );
        let c = Config::parse(&toml).unwrap();
        assert_eq!(c.llm.api_key_env, None);
        assert_eq!(
            c.llm.api_key_cmd,
            vec!["secret-tool", "lookup", "service", "krantz", "llm"]
        );

        let serialized = toml::to_string(&c).unwrap();
        assert!(serialized.contains("api_key_cmd"), "{serialized}");
        assert_eq!(Config::parse(&serialized).unwrap(), c);
    }

    #[test]
    fn empty_api_key_cmd_is_omitted_from_serialized_toml() {
        let c = Config::parse(full_toml()).unwrap();
        assert!(c.llm.api_key_cmd.is_empty());
        let serialized = toml::to_string(&c).unwrap();
        assert!(
            !serialized.contains("api_key_cmd"),
            "empty api_key_cmd must be omitted: {serialized}"
        );
    }

    #[test]
    fn rejects_both_api_key_sources() {
        let toml = full_toml().replace(
            "api_key_env = \"KRANTZ_API_KEY\"     # empty allowed for local endpoints",
            "api_key_env = \"KRANTZ_API_KEY\"\napi_key_cmd = [\"secret-tool\", \"lookup\"]",
        );
        let err = parse_error(&toml);
        assert!(err.contains("api_key_env"), "unexpected error: {err}");
        assert!(err.contains("api_key_cmd"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_command_vectors_with_an_empty_program() {
        let mut llm = Config::parse(full_toml()).unwrap();
        llm.llm.api_key_cmd = vec!["  ".into(), "lookup".into()];
        let err = format!("{:#}", llm.validate().unwrap_err());
        assert!(err.contains("api_key_cmd"), "unexpected error: {err}");

        let mut account = Config::parse(full_toml()).unwrap();
        account.accounts.get_mut("work").unwrap().password_cmd =
            vec![String::new(), "lookup".into()];
        let err = format!("{:#}", account.validate().unwrap_err());
        assert!(err.contains("password_cmd"), "unexpected error: {err}");
        assert!(err.contains("work"), "unexpected error: {err}");

        let mut calendar = Config::parse(full_toml()).unwrap();
        calendar.calendars.get_mut("personal").unwrap().password_cmd =
            vec!["\t".into(), "lookup".into()];
        let err = format!("{:#}", calendar.validate().unwrap_err());
        assert!(err.contains("password_cmd"), "unexpected error: {err}");
        assert!(err.contains("personal"), "unexpected error: {err}");

        let mut smime = Config::parse(full_toml()).unwrap();
        smime
            .accounts
            .get_mut("work")
            .unwrap()
            .smime
            .as_mut()
            .unwrap()
            .password_cmd = vec![" ".into(), "lookup".into()];
        let err = format!("{:#}", smime.validate().unwrap_err());
        assert!(
            err.contains("smime.password_cmd"),
            "unexpected error: {err}"
        );
        assert!(err.contains("work"), "unexpected error: {err}");
    }

    #[test]
    fn an_empty_first_argument_after_the_program_is_allowed() {
        let mut c = Config::parse(full_toml()).unwrap();
        c.accounts.get_mut("work").unwrap().password_cmd =
            vec!["secret-tool".into(), String::new()];
        c.validate().unwrap();
    }

    #[test]
    fn rejects_a_command_program_with_surrounding_whitespace() {
        for cmd in [
            vec![" secret-tool".into(), "lookup".into()],
            vec!["secret-tool ".into(), "lookup".into()],
        ] {
            let mut c = Config::parse(full_toml()).unwrap();
            c.llm.api_key_cmd = cmd;
            let err = format!("{:#}", c.validate().unwrap_err());
            assert!(err.contains("whitespace"), "unexpected error: {err}");
        }
    }

    #[test]
    fn a_disabled_smime_section_does_not_validate_its_command() {
        let toml = with_smime(
            "[account.work.smime]\nenabled = false\npassword_cmd = [\" \", \"lookup\"]\n",
        );
        Config::parse(&toml).expect("a disabled S/MIME section must not be rejected");
    }

    #[test]
    fn env_only_api_key_config_still_parses() {
        let c = Config::parse(full_toml()).unwrap();
        assert_eq!(c.llm.api_key_env.as_deref(), Some("KRANTZ_API_KEY"));
        assert!(c.llm.api_key_cmd.is_empty());
    }

    #[test]
    fn clamps_poll_interval() {
        let c = Config::parse(
            &full_toml().replace("poll_interval_seconds = 60", "poll_interval_seconds = 5"),
        )
        .unwrap();
        c.validate().unwrap();
        assert_eq!(c.general.poll_interval_seconds, 10);
    }

    /// The full error chain of a failed `Config::parse` (anyhow's plain
    /// `Display` only shows the outermost context).
    fn parse_error(toml: &str) -> String {
        format!("{:#}", Config::parse(toml).unwrap_err())
    }

    #[test]
    fn rejects_calendar_url_without_slash() {
        let mut c = Config::parse(full_toml()).unwrap();
        c.calendars.get_mut("personal").unwrap().url.pop(); // drop the trailing '/'
        let err = format!("{:#}", c.validate().unwrap_err());
        assert!(err.contains("trailing slash"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_llm_base_url_with_credentials_query_or_fragment_without_echoing_them() {
        for (url, expected) in [
            (
                "https://user:hunter2@api.example.org/v1",
                "username or password",
            ),
            ("https://api.example.org/v1?api_key=hunter2", "query string"),
            ("https://api.example.org/v1#hunter2", "fragment"),
        ] {
            let mut c = Config::parse(full_toml()).unwrap();
            c.llm.base_url = url.into();
            let err = format!("{:#}", c.validate().unwrap_err());
            assert!(err.contains("llm.base_url"), "unexpected error: {err}");
            assert!(err.contains(expected), "unexpected error: {err}");
            assert!(
                !err.contains("hunter2"),
                "the error leaked the URL credential: {err}"
            );
            assert!(
                err.contains("https://api.example.org/"),
                "the redacted URL should stay actionable: {err}"
            );
        }
    }

    #[test]
    fn rejects_calendar_url_with_credentials_query_or_fragment_without_echoing_them() {
        for (url, expected) in [
            (
                "https://user:hunter2@cloud.example.org/dav/?x=1",
                "username or password",
            ),
            (
                "https://cloud.example.org/dav/?api_key=hunter2",
                "query string",
            ),
            ("https://cloud.example.org/dav/#hunter2", "fragment"),
        ] {
            let mut c = Config::parse(full_toml()).unwrap();
            c.calendars.get_mut("personal").unwrap().url = url.into();
            let err = format!("{:#}", c.validate().unwrap_err());
            assert!(err.contains("calendar personal"), "unexpected error: {err}");
            assert!(err.contains(expected), "unexpected error: {err}");
            assert!(
                !err.contains("hunter2"),
                "the error leaked the URL credential: {err}"
            );
            assert!(
                err.contains("https://cloud.example.org/"),
                "the redacted URL should stay actionable: {err}"
            );
        }
    }

    #[test]
    fn accepts_an_uppercase_http_scheme_in_a_base_url() {
        let mut c = Config::parse(full_toml()).unwrap();
        c.llm.base_url = "HTTPS://API.EXAMPLE.ORG/v1".into();
        c.validate().unwrap();
    }

    #[test]
    fn rejects_unknown_key() {
        assert!(Config::parse("[general]\nbogus = 1\n").is_err());
    }

    #[test]
    fn rejects_literal_password_without_optin() {
        let toml = full_toml().replace(
            "[account.work]\n",
            "[account.work]\npassword = \"hunter2\"\n",
        );
        let err = parse_error(&toml);
        assert!(err.contains("password"), "unexpected error: {err}");
    }

    #[test]
    fn malformed_password_line_does_not_leak_the_secret() {
        // The TOML parser's Display would echo this unterminated line; the
        // mapped error must not.
        let toml =
            full_toml().replace("[account.work]\n", "[account.work]\npassword = \"hunter2\n");
        let err = parse_error(&toml);
        assert!(
            !err.contains("hunter2"),
            "secret leaked into TOML error: {err}"
        );
        assert!(err.contains("line "), "no position in error: {err}");
    }

    #[test]
    fn rejects_unknown_log_level() {
        let toml = full_toml().replace("log_level = \"info\"", "log_level = \"verbose\"");
        let err = parse_error(&toml);
        assert!(err.contains("log_level"), "unexpected error: {err}");
    }

    // --- supplementary coverage for the spec §6 rules the five brief tests
    // do not pin down (opt-in acceptance, tls, https, empty watch) ---

    #[test]
    fn allows_literal_password_with_optin() {
        let toml = full_toml()
            .replace("[general]\n", "[general]\nallow_plaintext = true\n")
            .replace(
                "[account.work]\n",
                "[account.work]\npassword = \"hunter2\"\n",
            );
        let c = Config::parse(&toml).unwrap();
        assert_eq!(c.accounts["work"].password.as_deref(), Some("hunter2"));
    }

    #[test]
    fn debug_output_redacts_plaintext_password() {
        let toml = full_toml()
            .replace("[general]\n", "[general]\nallow_plaintext = true\n")
            .replace(
                "[account.work]\n",
                "[account.work]\npassword = \"hunter2\"\n",
            )
            .replace(
                "password_cmd = [\"secret-tool\", \"lookup\", \"service\", \"krantz\", \"calendar\", \"personal\"]",
                "password = \"s3cret\"\npassword_cmd = [\"secret-tool\", \"lookup\", \"service\", \"krantz\", \"calendar\", \"personal\"]",
            );
        let c = Config::parse(&toml).unwrap();
        let dbg = format!("{c:?}");
        assert!(
            !dbg.contains("hunter2") && !dbg.contains("s3cret"),
            "secret leaked in Debug output: {dbg}"
        );
        assert!(
            dbg.contains(r#"password: Some("<redacted>")"#),
            "missing redaction in Debug output: {dbg}"
        );
        let plain = Config::parse(full_toml()).unwrap();
        assert!(format!("{plain:?}").contains("password: None"));
    }

    #[test]
    fn rejects_tls_none_plaintext_is_not_supported() {
        // Plaintext IMAP is rejected outright ...
        let toml = full_toml().replace("tls = \"implicit\"", "tls = \"none\"");
        let err = parse_error(&toml);
        assert!(err.contains("not supported"), "unexpected error: {err}");
        assert!(
            err.contains("starttls"),
            "error must name the supported modes: {err}"
        );
        // ... and `general.allow_insecure` does not change that (it only
        // affects CalDAV URLs).
        let toml = full_toml()
            .replace("[general]\n", "[general]\nallow_insecure = true\n")
            .replace("tls = \"implicit\"", "tls = \"none\"");
        let err = parse_error(&toml);
        assert!(err.contains("not supported"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_http_calendar_url_without_optin() {
        let toml = full_toml().replace("https://cloud.example.org/", "http://cloud.example.org/");
        let err = parse_error(&toml);
        assert!(err.contains("https"), "unexpected error: {err}");
    }

    #[test]
    fn allows_http_calendar_url_with_optin() {
        let toml = full_toml()
            .replace("[general]\n", "[general]\nallow_insecure = true\n")
            .replace("https://cloud.example.org/", "http://cloud.example.org/");
        let c = Config::parse(&toml).unwrap();
        assert!(c.calendars["personal"].url.starts_with("http://"));
    }

    #[test]
    fn rejects_empty_watch() {
        let toml = full_toml().replace("watch = [\"INBOX\", \"INBOX/Newsletters\"]", "watch = []");
        let err = parse_error(&toml);
        assert!(err.contains("watch"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_unknown_top_level_table() {
        assert!(Config::parse("[bogus]\nx = 1\n").is_err());
    }

    #[test]
    fn rejects_missing_required_field() {
        assert!(Config::parse("[general]\ntimezone = \"Europe/Berlin\"\n").is_err());
    }

    #[test]
    fn load_reads_file_and_reports_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, full_toml()).unwrap();
        let c = Config::load(&path).unwrap();
        assert_eq!(c.accounts["work"].port, 993);
        assert!(Config::load(&tmp.path().join("missing.toml")).is_err());
    }

    // --- S/MIME configuration (spec §2) ---

    /// `full_toml()` with its `[account.work.smime]` table replaced by
    /// `block` (a leading `[account.work.smime]` line included).
    fn with_smime(block: &str) -> String {
        let full = full_toml();
        let start = full.find("[account.work.smime]").unwrap();
        let end = full[start..]
            .find("\n\n")
            .map(|i| start + i + 1)
            .unwrap_or(full.len());
        format!("{}{}\n{}", &full[..start], block.trim_end(), &full[end..])
    }

    /// `full_toml()` without its `[account.work.smime]` table.
    fn without_smime() -> String {
        let full = full_toml();
        let start = full.find("[account.work.smime]").unwrap();
        let end = full[start..]
            .find("\n\n")
            .map(|i| start + i + 2)
            .unwrap_or(full.len());
        format!("{}{}", &full[..start], &full[end..])
    }

    #[test]
    fn parses_smime_block() {
        let c = Config::parse(full_toml()).unwrap();
        let smime = c.accounts["work"].smime.as_ref().expect("smime block");
        assert!(smime.enabled);
        assert_eq!(smime.identity, "me@example.org");
        assert_eq!(smime.nss_db, "~/.pki/nssdb");
    }

    #[test]
    fn smime_defaults_are_safe() {
        let toml =
            with_smime("[account.work.smime]\nenabled = true\nidentity = \"me@example.org\"\n");
        let c = Config::parse(&toml).unwrap();
        let smime = c.accounts["work"].smime.as_ref().unwrap();
        assert!(smime.queue_dangerous_on_bad_signature);
        assert_eq!(smime.openssl_timeout_seconds, 30);
        assert_eq!(smime.openssl, "openssl");
        assert_eq!(smime.certutil, "certutil");
        assert_eq!(smime.pk12util, "pk12util");
        assert_eq!(smime.nss_db, "~/.pki/nssdb");
        assert!(smime.password_cmd.is_empty());
        assert_eq!(smime.trusted_ca_file, "");
    }

    #[test]
    fn rejects_smime_without_identity() {
        let toml = full_toml().replace("identity = \"me@example.org\"", "identity = \"\"");
        let err = parse_error(&toml);
        assert!(err.contains("identity"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_smime_timeout_out_of_range() {
        for timeout in ["0", "301"] {
            let toml = full_toml().replace(
                "openssl_timeout_seconds = 30",
                &format!("openssl_timeout_seconds = {timeout}"),
            );
            let err = parse_error(&toml);
            assert!(
                err.contains("openssl_timeout_seconds"),
                "unexpected error for {timeout}: {err}"
            );
        }
    }

    #[test]
    fn smime_is_optional() {
        let c = Config::parse(&without_smime()).unwrap();
        assert!(c.accounts["work"].smime.is_none());
    }

    #[test]
    fn disabled_smime_skips_enabled_rules() {
        let toml =
            with_smime("[account.work.smime]\nenabled = false\nidentity = \"\"\nopenssl = \"\"\n");
        let c = Config::parse(&toml).unwrap();
        assert!(!c.accounts["work"].smime.as_ref().unwrap().enabled);
    }

    // --- journal configuration (design §11) ---

    /// `full_toml()` without its trailing `[journal]` table.
    fn without_journal() -> String {
        let full = full_toml();
        let start = full.find("[journal]").expect("journal block in full.toml");
        format!("{}\n", full[..start].trim_end())
    }

    #[test]
    fn parses_journal_block() {
        let c = Config::parse(full_toml()).unwrap();
        let journal = &c.journal;
        assert!(journal.enabled);
        assert_eq!(journal.root, "~/.local/share/krantz/journal");
        assert_eq!(journal.min_confidence, 0.6);
        assert_eq!(journal.model, "");
        assert_eq!(journal.max_file_bytes, 65536);
        assert_eq!(journal.shrink_guard_percent, 40);
        assert_eq!(journal.history_limit, 100);
        assert!(journal.store_extracted_text);
        assert!(journal.send_attachment_text);
        assert_eq!(journal.max_attachment_bytes, 10485760);
        assert_eq!(journal.max_mail_attachment_bytes, 26214400);
        assert_eq!(journal.max_attachments_per_mail, 20);
        assert_eq!(journal.max_extract_chars, 200000);
        assert_eq!(journal.pdftotext, "pdftotext");
    }

    #[test]
    fn journal_is_optional_and_disabled_by_default() {
        let c = Config::parse(&without_journal()).unwrap();
        assert!(!c.journal.enabled);
        assert_eq!(c.journal.root, "~/.local/share/krantz/journal");
        assert_eq!(c.journal.min_confidence, 0.6);
        assert_eq!(c.journal.model, "");
        assert_eq!(c.journal.max_file_bytes, 65536);
        assert_eq!(c.journal.shrink_guard_percent, 40);
        assert_eq!(c.journal.history_limit, 100);
        assert!(c.journal.store_extracted_text);
        assert!(c.journal.send_attachment_text);
        assert_eq!(c.journal.max_attachment_bytes, 10485760);
        assert_eq!(c.journal.max_mail_attachment_bytes, 26214400);
        assert_eq!(c.journal.max_attachments_per_mail, 20);
        assert_eq!(c.journal.max_extract_chars, 200000);
        assert_eq!(c.journal.pdftotext, "pdftotext");
    }

    #[test]
    fn journal_defaults_fill_a_partial_block() {
        let toml = format!("{}[journal]\nenabled = true\n", without_journal());
        let c = Config::parse(&toml).unwrap();
        assert!(c.journal.enabled);
        assert_eq!(c.journal.root, "~/.local/share/krantz/journal");
        assert_eq!(c.journal.min_confidence, 0.6);
        assert_eq!(c.journal.max_file_bytes, 65536);
        assert_eq!(c.journal.shrink_guard_percent, 40);
        assert_eq!(c.journal.history_limit, 100);
        assert!(c.journal.store_extracted_text);
        assert!(c.journal.send_attachment_text);
        assert_eq!(c.journal.max_attachment_bytes, 10485760);
        assert_eq!(c.journal.max_mail_attachment_bytes, 26214400);
        assert_eq!(c.journal.max_attachments_per_mail, 20);
        assert_eq!(c.journal.max_extract_chars, 200000);
        assert_eq!(c.journal.pdftotext, "pdftotext");
    }

    #[test]
    fn rejects_journal_confidence_out_of_range() {
        for value in ["-0.1", "1.1", "nan"] {
            let toml =
                full_toml().replace("min_confidence = 0.6", &format!("min_confidence = {value}"));
            let err = parse_error(&toml);
            assert!(
                err.contains("min_confidence"),
                "unexpected error for {value}: {err}"
            );
        }
    }

    #[test]
    fn rejects_journal_shrink_guard_above_100() {
        let toml = full_toml().replace("shrink_guard_percent = 40", "shrink_guard_percent = 101");
        let err = parse_error(&toml);
        assert!(
            err.contains("shrink_guard_percent"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_journal_zero_sizes() {
        for (field, current, zero) in [
            (
                "max_file_bytes",
                "max_file_bytes = 65536",
                "max_file_bytes = 0",
            ),
            ("history_limit", "history_limit = 100", "history_limit = 0"),
            (
                "max_attachment_bytes",
                "max_attachment_bytes = 10485760",
                "max_attachment_bytes = 0",
            ),
            (
                "max_mail_attachment_bytes",
                "max_mail_attachment_bytes = 26214400",
                "max_mail_attachment_bytes = 0",
            ),
            (
                "max_attachments_per_mail",
                "max_attachments_per_mail = 20",
                "max_attachments_per_mail = 0",
            ),
            (
                "max_extract_chars",
                "max_extract_chars = 200000",
                "max_extract_chars = 0",
            ),
        ] {
            let toml = full_toml().replace(current, zero);
            let err = parse_error(&toml);
            assert!(err.contains(field), "unexpected error for {field}: {err}");
        }
    }

    #[test]
    fn rejects_empty_journal_pdftotext() {
        for value in ["\"\"", "\"   \""] {
            let toml =
                full_toml().replace("pdftotext = \"pdftotext\"", &format!("pdftotext = {value}"));
            let err = parse_error(&toml);
            assert!(
                err.contains("journal.pdftotext"),
                "unexpected error for {value}: {err}"
            );
        }
    }

    #[test]
    fn parses_old_journal_block_with_attachment_defaults() {
        let toml = format!(
            "{}[journal]\nenabled = true\nroot = \"~/.local/share/krantz/journal\"\n\
             min_confidence = 0.6\nmodel = \"\"\nmax_file_bytes = 65536\n\
             shrink_guard_percent = 40\nhistory_limit = 100\n",
            without_journal()
        );
        let c = Config::parse(&toml).unwrap();
        assert!(c.journal.enabled);
        assert_eq!(c.journal.history_limit, 100);
        assert!(c.journal.store_extracted_text);
        assert_eq!(c.journal.max_attachment_bytes, 10485760);
        assert_eq!(c.journal.pdftotext, "pdftotext");
    }

    /// The `[journal]` block from design §11, verbatim.
    #[test]
    fn accepts_spec_journal_block_verbatim() {
        let toml = format!(
            "{}[journal]\nenabled = true\nroot = \"~/.local/share/krantz/journal\"\n\
             min_confidence = 0.6\nmodel = \"\"                       # optional override\n\
             max_file_bytes = 65536\nshrink_guard_percent = 40\nhistory_limit = 100\n\
             store_extracted_text = true\nmax_attachment_bytes = 10485760\n\
             max_mail_attachment_bytes = 26214400\nmax_attachments_per_mail = 20\n\
             max_extract_chars = 200000\npdftotext = \"pdftotext\"          # PATH-resolved, bounded\n",
            without_journal()
        );
        let c = Config::parse(&toml).unwrap();
        assert!(c.journal.enabled);
        assert!(c.journal.store_extracted_text);
        assert_eq!(c.journal.max_mail_attachment_bytes, 26214400);
    }

    #[test]
    fn journal_attachment_switches_accept_false() {
        let toml = full_toml()
            .replace(
                "store_extracted_text = true",
                "store_extracted_text = false",
            )
            .replace(
                "send_attachment_text = true",
                "send_attachment_text = false",
            );
        let c = Config::parse(&toml).unwrap();
        assert!(!c.journal.store_extracted_text);
        assert!(!c.journal.send_attachment_text);
    }

    #[test]
    fn rejects_empty_journal_root() {
        for value in ["\"\"", "\"   \""] {
            let toml = full_toml().replace(
                "root = \"~/.local/share/krantz/journal\"",
                &format!("root = {value}"),
            );
            let err = parse_error(&toml);
            assert!(
                err.contains("journal.root"),
                "unexpected error for {value}: {err}"
            );
        }
    }

    #[test]
    fn rejects_unknown_journal_key() {
        let toml = format!("{}[journal]\nbogus = 1\n", without_journal());
        assert!(Config::parse(&toml).is_err());
    }

    #[test]
    fn accepts_journal_boundary_values() {
        for confidence in ["0.0", "1.0"] {
            let toml = full_toml()
                .replace(
                    "min_confidence = 0.6",
                    &format!("min_confidence = {confidence}"),
                )
                .replace("shrink_guard_percent = 40", "shrink_guard_percent = 100")
                .replace("max_file_bytes = 65536", "max_file_bytes = 1")
                .replace("history_limit = 100", "history_limit = 1")
                .replace(
                    "max_attachment_bytes = 10485760",
                    "max_attachment_bytes = 1",
                )
                .replace(
                    "max_mail_attachment_bytes = 26214400",
                    "max_mail_attachment_bytes = 1",
                )
                .replace(
                    "max_attachments_per_mail = 20",
                    "max_attachments_per_mail = 1",
                )
                .replace("max_extract_chars = 200000", "max_extract_chars = 1");
            let c = Config::parse(&toml).unwrap();
            assert_eq!(c.journal.min_confidence, confidence.parse::<f64>().unwrap());
            assert_eq!(c.journal.shrink_guard_percent, 100);
            assert_eq!(c.journal.max_file_bytes, 1);
            assert_eq!(c.journal.history_limit, 1);
            assert_eq!(c.journal.max_attachment_bytes, 1);
            assert_eq!(c.journal.max_mail_attachment_bytes, 1);
            assert_eq!(c.journal.max_attachments_per_mail, 1);
            assert_eq!(c.journal.max_extract_chars, 1);
        }
    }
}
