//! wiremock tests for the OpenAI-compatible classifier client (Task 8).
//!
//! Covers the brief's five cases — happy path, `response_format` rejection
//! step-down, 429 retries, oversized response, malformed-JSON repair — plus
//! the cache, API-key header, caps, and fallback behaviours.

use std::time::Duration;

use krantz::categories::CategorySet;
use krantz::config::LlmConfig;
use krantz::journal::ProjectSummary;
use krantz::llm::client::{Classifier, LlmClient};
use krantz::model::{Extracted, ResponseFormat};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SRC: &str = include_str!("../testdata/categories/basic.md");

/// A valid model output for the `basic.md` category set.
const VALID: &str = r#"{"category":"invoice","confidence":0.9,"reason":"r"}"#;

fn cats() -> CategorySet {
    CategorySet::parse(SRC).unwrap()
}

fn projects() -> Vec<ProjectSummary> {
    vec![ProjectSummary {
        slug: "krantz".into(),
        name: "Krantz".into(),
        description: "Mail triage agent.".into(),
        aliases: vec!["mail agent".into()],
    }]
}

fn cfg(base_url: &str) -> LlmConfig {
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

/// A 200 chat-completions envelope carrying `content` as the model output.
fn completion(content: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({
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

async fn received(server: &MockServer) -> Vec<wiremock::Request> {
    server.received_requests().await.unwrap()
}

// --- brief tests ---

#[tokio::test]
async fn returns_valid_classification() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.category, "invoice");
    assert_eq!(cls.confidence, 0.9);
    assert_eq!(cls.reason, "r");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1);
    let body = reqs[0].body_json::<serde_json::Value>().unwrap();
    assert_eq!(body["model"], "test-model");
    assert_eq!(body["temperature"], json!(0.0));
    assert!(body["max_tokens"].is_u64(), "max_tokens must be bounded");
    // The client starts at the richest cap (spec §8).
    assert_eq!(body["response_format"]["type"], "json_schema");
    assert_eq!(body["messages"][0]["role"], "system");
    assert_eq!(body["messages"][1]["role"], "user");
    let user = body["messages"][1]["content"].as_str().unwrap();
    assert!(user.starts_with("<email>\n"), "user: {user}");
    // No api_key_env configured → no Authorization header.
    assert!(reqs[0].headers.get("Authorization").is_none());
    assert_eq!(client.caps(), Some(ResponseFormat::JsonSchema));
}

#[tokio::test]
async fn falls_back_when_json_schema_is_rejected() {
    let server = MockServer::start().await;
    // First request: 400 mentioning `response_format`; then a plain 200.
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": { "message": "Unsupported response_format: json_schema" }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.category, "invoice");
    // The negotiation is sticky: the client now runs at the lower cap.
    assert_eq!(client.response_format(), ResponseFormat::JsonObject);
    assert_eq!(client.caps(), Some(ResponseFormat::JsonObject));

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 2);
    let b0 = reqs[0].body_json::<serde_json::Value>().unwrap();
    let b1 = reqs[1].body_json::<serde_json::Value>().unwrap();
    assert_eq!(b0["response_format"]["type"], "json_schema");
    assert_eq!(b1["response_format"]["type"], "json_object");
}

#[tokio::test]
async fn retries_429_then_succeeds() {
    let server = MockServer::start().await;
    // Two 429s, then a 200: the client must sleep 1 s and 3 s (spec §8).
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(429).set_body_json(json!({
            "error": { "message": "rate limited" }
        })))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.category, "invoice");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 3, "429, 429, then 200");
}

#[tokio::test]
async fn oversized_response_is_an_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut cfg = cfg(&server.uri());
    cfg.max_response_bytes = 16; // any real completion is far larger
    let mut client = LlmClient::new(cfg, cats(), vec![]).unwrap();
    let err = client.classify(&extracted()).unwrap_err();
    assert!(
        err.to_string().contains("max_response_bytes"),
        "error should name the cap: {err}"
    );

    // A size-capped body is not model output: no repair round trips.
    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1);
}

#[tokio::test]
async fn malformed_json_triggers_one_repair_then_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion("surely this is not JSON"))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let err = client.classify(&extracted()).unwrap_err();
    assert!(err.to_string().contains("invalid model output"), "{err}");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 2, "one original ask plus exactly one repair");
    let b1 = reqs[1].body_json::<serde_json::Value>().unwrap();
    let user = b1["messages"][1]["content"].as_str().unwrap();
    assert!(
        user.contains("your previous output was invalid: "),
        "repair must append the error: {user}"
    );
}

// --- supplementary tests (beyond the brief) ---

#[tokio::test]
async fn validation_failure_triggers_one_repair_then_fails() {
    let server = MockServer::start().await;
    // Structurally valid JSON, but `bogus` is not a known slug.
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(
            r#"{"category":"bogus","confidence":0.9,"reason":"r"}"#,
        ))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let err = client.classify(&extracted()).unwrap_err();
    assert!(err.to_string().contains("not a known slug"), "{err}");

    let reqs = received(&server).await;
    assert_eq!(
        reqs.len(),
        2,
        "validation failures take the same repair path"
    );
}

#[tokio::test]
async fn fallback_model_is_tried_after_failed_repair() {
    let server = MockServer::start().await;
    // Original ask + repair both come back malformed (the primary is bad).
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion("not json"))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    // The fallback model answers well.
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut cfg = cfg(&server.uri());
    cfg.fallback_models = vec!["fb-model".into()];
    let mut client = LlmClient::new(cfg, cats(), vec![]).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.category, "invoice");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 3, "original + repair + one fallback");
    let b2 = reqs[2].body_json::<serde_json::Value>().unwrap();
    assert_eq!(b2["model"], "fb-model");
}

#[tokio::test]
async fn steps_down_to_plain_when_structured_formats_are_rejected() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": { "message": "Unsupported response_format: json_schema" }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": { "message": "Unsupported response_format: json_object" }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.category, "invoice");
    assert_eq!(client.response_format(), ResponseFormat::Plain);

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 3);
    let b0 = reqs[0].body_json::<serde_json::Value>().unwrap();
    let b1 = reqs[1].body_json::<serde_json::Value>().unwrap();
    let b2 = reqs[2].body_json::<serde_json::Value>().unwrap();
    assert_eq!(b0["response_format"]["type"], "json_schema");
    assert_eq!(b1["response_format"]["type"], "json_object");
    assert!(b2.get("response_format").is_none(), "{b2}");
}

#[tokio::test]
async fn cache_hit_skips_the_api() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let ex = extracted();
    let a = client.classify(&ex).unwrap();
    let b = client.classify(&ex).unwrap();
    assert_eq!(a.category, b.category);

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1, "the second classify must be a cache hit");
}

#[tokio::test]
async fn save_and_load_cache_round_trip() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .up_to_n_times(1)
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("cache.json");
    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let ex = extracted();
    client.classify(&ex).unwrap();
    assert!(
        client.cache_changed(),
        "a new classification dirties the cache"
    );
    client.save_cache(&path).unwrap();
    assert!(
        !client.cache_changed(),
        "saving clears the cache dirty flag"
    );

    // A fresh client loads the snapshot and serves from cache: no new API call.
    let mut client2 = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    client2.load_cache(&path).unwrap();
    let cls = client2.classify(&ex).unwrap();
    assert_eq!(cls.category, "invoice");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1);
}

#[tokio::test]
async fn enabling_projects_does_not_reuse_a_projectless_cache_entry() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(
            r#"{"category":"invoice","confidence":0.9,"reason":"r","project":"krantz","project_confidence":0.81}"#,
        ))
        .mount(&server)
        .await;

    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("cache.json");
    let ex = extracted();

    // A pre-journal client classifies and saves without a project.
    let mut without = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    assert_eq!(without.classify(&ex).unwrap().project, None);
    without.save_cache(&path).unwrap();

    // Enabling the journal changes the prompt, so the old entry is not reused.
    let mut with = LlmClient::new(cfg(&server.uri()), cats(), projects()).unwrap();
    with.load_cache(&path).unwrap();
    let cls = with.classify(&ex).unwrap();
    assert_eq!(cls.project.as_deref(), Some("krantz"));

    let reqs = received(&server).await;
    assert_eq!(
        reqs.len(),
        2,
        "the project list invalidates the cached entry"
    );
}

#[tokio::test]
async fn load_cache_missing_file_is_empty() {
    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("missing.json");
    let mut client = LlmClient::new(cfg("http://127.0.0.1:1"), cats(), vec![]).unwrap();
    client.load_cache(&missing).unwrap();

    // An empty cache saves an empty entry list.
    let out = tmp.path().join("out.json");
    client.save_cache(&out).unwrap();
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(saved["entries"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn bearer_header_sent_only_when_env_is_nonempty() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    // Unique variable names keep parallel tests isolated.
    let set_var = "KRANTZ_TEST_API_KEY_SET";
    unsafe { std::env::set_var(set_var, "sekrit") };
    let empty_var = "KRANTZ_TEST_API_KEY_EMPTY";
    unsafe { std::env::set_var(empty_var, "") };

    let mut c1 = cfg(&server.uri());
    c1.api_key_env = Some(set_var.into());
    let mut client = LlmClient::new(c1, cats(), vec![]).unwrap();
    client.classify(&extracted()).unwrap();

    let mut c2 = cfg(&server.uri());
    c2.api_key_env = Some(empty_var.into());
    let mut client2 = LlmClient::new(c2, cats(), vec![]).unwrap();
    client2.classify(&extracted()).unwrap();

    let mut c3 = cfg(&server.uri());
    c3.api_key_env = Some("KRANTZ_TEST_API_KEY_UNSET".into());
    let mut client3 = LlmClient::new(c3, cats(), vec![]).unwrap();
    client3.classify(&extracted()).unwrap();

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 3);
    assert_eq!(
        reqs[0]
            .headers
            .get("Authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        "Bearer sekrit"
    );
    assert!(reqs[1].headers.get("Authorization").is_none());
    assert!(reqs[2].headers.get("Authorization").is_none());

    unsafe {
        std::env::remove_var(set_var);
        std::env::remove_var(empty_var);
    }
}

#[tokio::test]
async fn transport_failures_exhaust_the_retry_budget() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": { "message": "boom" }
        })))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let err = client.classify(&extracted()).unwrap_err();
    assert!(err.to_string().contains("after 2 retries"), "{err}");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 3, "original + two retries, then give up");
}

// --- project label (design §3) ---

#[tokio::test]
async fn client_sends_the_project_list_in_the_system_prompt() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), projects()).unwrap();
    client.classify(&extracted()).unwrap();

    let reqs = received(&server).await;
    let body = reqs[0].body_json::<serde_json::Value>().unwrap();
    let system = body["messages"][0]["content"].as_str().unwrap();
    assert!(system.contains("## Projects"), "system: {system}");
    assert!(
        system.contains("- krantz — Krantz: Mail triage agent. (aliases: mail agent)"),
        "system: {system}"
    );
    assert!(
        body["response_format"]["json_schema"]["schema"]["properties"]
            .get("project")
            .is_some(),
        "the json_schema cap must allow the label: {body}"
    );
}

#[tokio::test]
async fn known_project_is_returned() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(
            r#"{"category":"invoice","confidence":0.9,"reason":"r","project":"krantz","project_confidence":0.81}"#,
        ))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), projects()).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.project.as_deref(), Some("krantz"));
    assert_eq!(cls.project_confidence, 0.81);
}

#[tokio::test]
async fn old_response_without_project_still_parses() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(VALID))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), projects()).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.project, None);
    assert_eq!(cls.project_confidence, 0.0);
}

#[tokio::test]
async fn unknown_project_from_the_model_is_nulled() {
    // Prompt injection can at worst name a slug; validation drops it instead
    // of failing the mail.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(
            r#"{"category":"invoice","confidence":0.9,"reason":"r","project":"evil","project_confidence":0.99}"#,
        ))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), projects()).unwrap();
    let cls = client.classify(&extracted()).unwrap();
    assert_eq!(cls.project, None);
    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1, "an unknown slug is not a repair round trip");
}

#[tokio::test]
async fn project_confidence_out_of_range_triggers_one_repair_then_fails() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(
            r#"{"category":"invoice","confidence":0.9,"reason":"r","project":"krantz","project_confidence":1.2}"#,
        ))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), projects()).unwrap();
    let err = client.classify(&extracted()).unwrap_err();
    assert!(err.to_string().contains("project_confidence"), "{err}");
    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 2, "validation failures take the repair path");
}

// --- generic JSON completion (journal editor, design §4) ---

#[tokio::test]
async fn complete_json_returns_parsed_json_and_honours_max_tokens() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new","ok":true}"#))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let value = client
        .complete_json("journal system", "journal user", 4096)
        .unwrap();
    assert_eq!(value["thread"], "new");
    assert_eq!(value["ok"], true);

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1);
    let body = reqs[0].body_json::<serde_json::Value>().unwrap();
    assert_eq!(body["model"], "test-model");
    assert_eq!(body["max_tokens"], 4096);
    assert_eq!(body["messages"][0]["content"], "journal system");
    assert_eq!(body["messages"][1]["content"], "journal user");
    // The generic contract asks for a JSON object; no classification schema.
    assert_eq!(body["response_format"]["type"], "json_object");
}

#[tokio::test]
async fn complete_json_retries_429_then_succeeds() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(429).set_body_json(json!({
            "error": { "message": "rate limited" }
        })))
        .up_to_n_times(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let value = client.complete_json("s", "u", 1024).unwrap();
    assert_eq!(value["thread"], "new");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 3, "429, 429, then 200");
}

#[tokio::test]
async fn complete_json_steps_the_format_down() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "error": { "message": "Unsupported response_format: json_object" }
        })))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    client.complete_json("s", "u", 1024).unwrap();
    // The generic ladder is json_object -> plain; it never re-sends the same
    // json_object request after a rejection.
    assert_eq!(client.response_format(), ResponseFormat::Plain);

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 2);
    let b0 = reqs[0].body_json::<serde_json::Value>().unwrap();
    assert_eq!(b0["response_format"]["type"], "json_object");
    let b1 = reqs[1].body_json::<serde_json::Value>().unwrap();
    assert!(
        b1.get("response_format").is_none(),
        "the retry must be prompt-only: {b1}"
    );
}

#[tokio::test]
async fn complete_json_opens_the_shared_circuit_breaker() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": { "message": "boom" }
        })))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let err = client.complete_json("s", "u", 1024).unwrap_err();
    assert!(err.to_string().contains("after 2 retries"), "{err}");
    assert_eq!(received(&server).await.len(), 3);

    // The same circuit breaker state machine: three failures left it below
    // the threshold, but the next call opens it mid-retry.
    let err = client.complete_json("s", "u", 1024).unwrap_err();
    assert!(err.to_string().contains("circuit open"), "{err}");
    assert_eq!(received(&server).await.len(), 5, "one initial + one retry");

    // An open circuit rejects without another HTTP call.
    let err = client.complete_json("s", "u", 1024).unwrap_err();
    assert!(err.to_string().contains("circuit open"), "{err}");
    assert_eq!(received(&server).await.len(), 5);
}

#[tokio::test]
async fn complete_json_malformed_output_is_an_error_without_a_repair() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion("not JSON at all"))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    let err = client.complete_json("s", "u", 1024).unwrap_err();
    assert!(err.to_string().contains("invalid model output"), "{err}");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1, "generic completion does not repair");
}

#[tokio::test]
async fn complete_json_keeps_the_response_size_cap() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#))
        .mount(&server)
        .await;

    let mut cfg = cfg(&server.uri());
    cfg.max_response_bytes = 16;
    let mut client = LlmClient::new(cfg, cats(), vec![]).unwrap();
    let err = client.complete_json("s", "u", 1024).unwrap_err();
    assert!(err.to_string().contains("max_response_bytes"), "{err}");

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 1);
}

#[tokio::test]
async fn complete_json_does_not_use_the_classification_cache() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#))
        .mount(&server)
        .await;

    let mut client = LlmClient::new(cfg(&server.uri()), cats(), vec![]).unwrap();
    client.complete_json("s", "same user", 1024).unwrap();
    client.complete_json("s", "same user", 1024).unwrap();

    let reqs = received(&server).await;
    assert_eq!(reqs.len(), 2, "generic completions are never cached");
    assert!(!client.cache_changed());
}

#[tokio::test]
async fn complete_json_times_out_and_uses_the_retry_budget() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#).set_delay(Duration::from_millis(1_500)))
        .mount(&server)
        .await;

    let mut cfg = cfg(&server.uri());
    cfg.timeout_seconds = 1;
    let mut client = LlmClient::new(cfg, cats(), vec![]).unwrap();
    let err = client.complete_json("s", "u", 1024).unwrap_err();
    assert!(err.to_string().contains("after 2 retries"), "{err}");
    assert_eq!(received(&server).await.len(), 3, "original + two timeouts");
}

#[tokio::test]
async fn with_model_overrides_the_configured_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#))
        .mount(&server)
        .await;

    let mut client =
        LlmClient::with_model(cfg(&server.uri()), cats(), vec![], "journal-model").unwrap();
    client.complete_json("s", "u", 1024).unwrap();

    let reqs = received(&server).await;
    let body = reqs[0].body_json::<serde_json::Value>().unwrap();
    assert_eq!(body["model"], "journal-model");
}

#[tokio::test]
async fn with_model_empty_override_keeps_the_llm_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(r#"{"thread":"new"}"#))
        .mount(&server)
        .await;

    let mut client = LlmClient::with_model(cfg(&server.uri()), cats(), vec![], "").unwrap();
    client.complete_json("s", "u", 1024).unwrap();

    let reqs = received(&server).await;
    let body = reqs[0].body_json::<serde_json::Value>().unwrap();
    assert_eq!(body["model"], "test-model");
}
