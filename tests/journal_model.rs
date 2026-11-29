//! wiremock tests for the journal editor model (design §4).
//!
//! Covers the strict proposal schema, the prompt contents and caps, the
//! existing/new thread rule, malformed output, the `[journal] model` override,
//! and the fake-model trait boundary.

use std::path::PathBuf;

use anyhow::Result;
use krantz::categories::CategorySet;
use krantz::config::LlmConfig;
use krantz::journal::model::{
    JournalModel, JournalProposal, JournalRequest, LlmJournalModel, MailDigest,
};
use krantz::journal::{Project, ThreadMeta, ThreadStatus};
use krantz::model::{Facts, SmimeFacts};
use serde_json::json;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SRC: &str = include_str!("../testdata/categories/basic.md");

fn cats() -> CategorySet {
    CategorySet::parse(SRC).unwrap()
}

fn cfg(base_url: &str) -> LlmConfig {
    LlmConfig {
        base_url: base_url.into(),
        model: "test-model".into(),
        api_key_env: None,
        timeout_seconds: 5,
        max_input_chars: 1000,
        max_response_bytes: 1_000_000,
        temperature: 0.0,
        fallback_models: vec![],
        send_body: true,
    }
}

fn project() -> Project {
    Project {
        slug: "krantz".into(),
        name: "Krantz".into(),
        description: "Mail triage agent.".into(),
        aliases: vec!["mail agent".into()],
        keywords: vec!["imap".into()],
        enabled: true,
        dir: PathBuf::from("/nonexistent/journal/krantz"),
        notes: "SECRET HUMAN NOTES".into(),
    }
}

fn thread(id: &str, title: &str, markdown: &str) -> ThreadMeta {
    ThreadMeta {
        id: id.into(),
        title: title.into(),
        status: ThreadStatus::Active,
        created: "2026-11-01".into(),
        last_touched: "2026-11-27".into(),
        next_action: Some("Review the fixture".into()),
        deadline: None,
        people: vec!["alice@example.org".into()],
        awaiting: None,
        path: PathBuf::from(format!("/nonexistent/journal/krantz/threads/{id}.md")),
        markdown: markdown.into(),
    }
}

fn mail() -> MailDigest {
    MailDigest {
        subject: "MAIL-SUBJECT-MARKER".into(),
        from: "Alice <alice@example.org>".into(),
        date: "Sun, 28 Nov 2026 09:00:00 +0100".into(),
        category: "invoice".into(),
        confidence: 0.92,
        body: "MAIL-BODY-MARKER\nPlease review the fixture.".into(),
        facts: Facts {
            needs_reply: Some(true),
            ..Facts::default()
        },
        smime: SmimeFacts {
            signed: true,
            signer: Some("Alice <alice@example.org>".into()),
            ..SmimeFacts::default()
        },
    }
}

fn request() -> JournalRequest {
    JournalRequest {
        project: project(),
        summary: "# Krantz\n\n## Status\n\nSUMMARY-MARKER\n\n## Focus\n\nFocus text.\n".into(),
        index: "# Krantz — INDEX-MARKER\n\n| thread | status |\n".into(),
        threads: vec![thread(
            "2026-11-28-imap-timeouts",
            "IMAP timeout hardening",
            "+++\nid = \"2026-11-28-imap-timeouts\"\n+++\n# IMAP timeout hardening\n\nTHREAD-BODY-MARKER\n",
        )],
        mail: mail(),
    }
}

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

/// A complete, structurally valid proposal for a new thread.
fn new_thread_proposal() -> String {
    json!({
        "thread": "new",
        "thread_title": "IMAP timeout hardening",
        "thread_markdown": "+++\nid = \"new\"\ntitle = \"IMAP timeout hardening\"\nstatus = \"active\"\ncreated = \"2026-11-28\"\nlast_touched = \"2026-11-28\"\n+++\n# IMAP timeout hardening\n\n## Summary\nNew discussion.\n\n## Log\n- 2026-11-28 — mail received.\n\n## Links\n- none\n",
        "summary_markdown": "# Krantz\n\n## Status\nNew thread opened.\n\n## Focus\nReview the timeout fixture.\n",
        "note": "opened a new thread"
    })
    .to_string()
}

fn model(server: &MockServer, override_model: &str) -> LlmJournalModel {
    LlmJournalModel::from_config(cfg(&server.uri()), cats(), vec![], override_model).unwrap()
}

async fn request_body(server: &MockServer) -> serde_json::Value {
    server.received_requests().await.unwrap()[0]
        .body_json()
        .unwrap()
}

async fn system_and_user(server: &MockServer) -> (String, String) {
    let body = request_body(server).await;
    (
        body["messages"][0]["content"].as_str().unwrap().to_owned(),
        body["messages"][1]["content"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn propose_returns_the_parsed_proposal() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&new_thread_proposal()))
        .mount(&server)
        .await;

    let proposal = model(&server, "journal-model").propose(&request()).unwrap();
    assert_eq!(proposal.thread, "new");
    assert_eq!(
        proposal.thread_title.as_deref(),
        Some("IMAP timeout hardening")
    );
    assert!(proposal.thread_markdown.contains("## Log"));
    assert!(proposal.summary_markdown.contains("## Focus"));
    assert_eq!(proposal.note.as_deref(), Some("opened a new thread"));

    let body = request_body(&server).await;
    assert_eq!(body["model"], "journal-model");
}

#[tokio::test]
async fn prompt_carries_project_summary_index_threads_and_mail() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&new_thread_proposal()))
        .mount(&server)
        .await;

    model(&server, "journal-model").propose(&request()).unwrap();
    let (system, user) = system_and_user(&server).await;

    assert!(user.contains("krantz"), "{user}");
    assert!(user.contains("Krantz"), "{user}");
    assert!(user.contains("Mail triage agent."), "{user}");
    assert!(user.contains("SUMMARY-MARKER"), "{user}");
    assert!(user.contains("INDEX-MARKER"), "{user}");
    assert!(user.contains("2026-11-28-imap-timeouts"), "{user}");
    assert!(user.contains("THREAD-BODY-MARKER"), "{user}");
    assert!(user.contains("MAIL-SUBJECT-MARKER"), "{user}");
    assert!(user.contains("MAIL-BODY-MARKER"), "{user}");
    assert!(user.contains("invoice"), "{user}");
    assert!(user.contains("0.92"), "{user}");

    // The human-owned PROJECT.md body never reaches the model.
    assert!(!system.contains("SECRET HUMAN NOTES"), "{system}");
    assert!(!user.contains("SECRET HUMAN NOTES"), "{user}");

    // The contract is in the system message: untrusted mail, strict JSON,
    // full files, required headings, no invented links, one thread.
    assert!(system.contains("untrusted"), "{system}");
    assert!(system.contains("ONLY one JSON object"), "{system}");
    assert!(system.contains("## Summary"), "{system}");
    assert!(system.contains("## Log"), "{system}");
    assert!(system.contains("## Links"), "{system}");
    assert!(system.contains("one thread"), "{system}");
    assert!(system.to_lowercase().contains("never invent"), "{system}");
}

#[tokio::test]
async fn prompt_contains_at_most_eight_candidate_threads() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&new_thread_proposal()))
        .mount(&server)
        .await;

    let mut req = request();
    req.threads = (0..10)
        .map(|n| thread(&format!("t{n}"), &format!("Thread {n}"), "body"))
        .collect();
    model(&server, "journal-model").propose(&req).unwrap();

    let (_, user) = system_and_user(&server).await;
    for n in 0..8 {
        assert!(
            user.contains(&format!("id=\"t{n}\"")),
            "missing t{n}: {user}"
        );
    }
    assert!(!user.contains("id=\"t8\""), "{user}");
    assert!(!user.contains("id=\"t9\""), "{user}");
}

#[tokio::test]
async fn existing_thread_proposal_is_accepted_without_a_title() {
    let server = MockServer::start().await;
    let proposal = json!({
        "thread": "2026-11-28-imap-timeouts",
        "thread_markdown": "+++\nid = \"2026-11-28-imap-timeouts\"\n+++\n# IMAP timeout hardening\n\n## Summary\nUpdated.\n\n## Log\n- 2026-11-28 — update.\n\n## Links\n- none\n",
        "summary_markdown": "# Krantz\n\n## Status\nUpdated.\n\n## Focus\nReview.\n"
    })
    .to_string();
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&proposal))
        .mount(&server)
        .await;

    let result = model(&server, "journal-model").propose(&request()).unwrap();
    assert_eq!(result.thread, "2026-11-28-imap-timeouts");
    assert_eq!(result.thread_title, None);
}

#[tokio::test]
async fn malformed_json_is_an_error_without_a_repair() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion("still not JSON"))
        .mount(&server)
        .await;

    let err = model(&server, "journal-model")
        .propose(&request())
        .unwrap_err();
    assert!(err.to_string().contains("invalid model output"), "{err}");

    let reqs = server.received_requests().await.unwrap();
    assert_eq!(reqs.len(), 1, "the journal model does not repair");
}

#[tokio::test]
async fn unknown_output_fields_are_rejected() {
    let server = MockServer::start().await;
    let mut value: serde_json::Value = serde_json::from_str(&new_thread_proposal()).unwrap();
    value["attachments"] = json!([]);
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&value.to_string()))
        .mount(&server)
        .await;

    let err = model(&server, "journal-model")
        .propose(&request())
        .unwrap_err();
    assert!(err.to_string().contains("unknown field"), "{err}");
}

#[tokio::test]
async fn unknown_thread_id_is_rejected() {
    let server = MockServer::start().await;
    let mut value: serde_json::Value = serde_json::from_str(&new_thread_proposal()).unwrap();
    value["thread"] = json!("does-not-exist");
    value["thread_title"] = json!("Whatever");
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&value.to_string()))
        .mount(&server)
        .await;

    let err = model(&server, "journal-model")
        .propose(&request())
        .unwrap_err();
    assert!(err.to_string().contains("does-not-exist"), "{err}");
    assert!(err.to_string().contains("new"), "{err}");
}

#[tokio::test]
async fn new_thread_requires_a_nonempty_title() {
    let server = MockServer::start().await;
    let mut value: serde_json::Value = serde_json::from_str(&new_thread_proposal()).unwrap();
    value["thread_title"] = json!("   ");
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&value.to_string()))
        .mount(&server)
        .await;

    let err = model(&server, "journal-model")
        .propose(&request())
        .unwrap_err();
    assert!(err.to_string().contains("thread_title"), "{err}");
}

#[tokio::test]
async fn an_empty_markdown_file_is_rejected() {
    let server = MockServer::start().await;
    let mut value: serde_json::Value = serde_json::from_str(&new_thread_proposal()).unwrap();
    value["summary_markdown"] = json!("  \n");
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&value.to_string()))
        .mount(&server)
        .await;

    let err = model(&server, "journal-model")
        .propose(&request())
        .unwrap_err();
    assert!(err.to_string().contains("summary_markdown"), "{err}");
}

#[tokio::test]
async fn prompt_sections_and_the_total_are_capped() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&new_thread_proposal()))
        .mount(&server)
        .await;

    let mut req = request();
    req.summary = format!("# Krantz\n\n## Status\n{}\n", "S".repeat(100_000));
    req.index = "I".repeat(100_000);
    req.mail.body = format!("MAIL-BODY-START{}", "B".repeat(100_000));
    req.threads = (0..8)
        .map(|n| {
            thread(
                &format!("t{n}"),
                &format!("Thread {n}"),
                &format!("THREAD-{n}-START{}", "T".repeat(100_000)),
            )
        })
        .collect();
    model(&server, "journal-model").propose(&req).unwrap();

    let (_, user) = system_and_user(&server).await;
    assert!(user.contains("[truncated]"), "a cap must be visible");
    assert!(
        user.chars().count() <= 48_000,
        "prompt is {} chars",
        user.chars().count()
    );
}

#[tokio::test]
async fn empty_model_override_keeps_the_llm_model() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/chat/completions"))
        .respond_with(completion(&new_thread_proposal()))
        .mount(&server)
        .await;

    model(&server, "").propose(&request()).unwrap();
    let body = request_body(&server).await;
    assert_eq!(body["model"], "test-model");
}

/// The trait boundary the pipeline tests will use.
struct Fake {
    calls: usize,
}

impl JournalModel for Fake {
    fn propose(&mut self, _req: &JournalRequest) -> Result<JournalProposal> {
        self.calls += 1;
        Ok(JournalProposal {
            thread: "new".into(),
            thread_title: Some("Fake thread".into()),
            thread_markdown: "# Fake thread\n".into(),
            summary_markdown: "# Krantz\n".into(),
            note: None,
        })
    }
}

#[test]
fn fake_journal_model_satisfies_the_trait() {
    let mut fake = Fake { calls: 0 };
    let proposal = fake.propose(&request()).unwrap();
    assert_eq!(proposal.thread, "new");
    assert_eq!(fake.calls, 1);
}
