//! End-to-end journal assets (design §6, §7, §10, Task 10).
//!
//! Each test drives one or more raw mails through the real
//! [`JournalService`](krantz::journal::JournalService) — the real MIME
//! collector, text extractor, staging, versioning, link validation, indexes,
//! and audit — while the journal model is a scripted fake. The tests prove:
//!
//! 1. a mail with a text attachment and a link opens a thread, files `v1`,
//!    selects the link, and writes `ATTACHMENTS.md`, `LINKS.md`, and the audit;
//! 2. a second mail with the same filename and different bytes becomes `v2`,
//!    while identical bytes are only recorded as another reference;
//! 3. a URL the mail never carried queues the proposal;
//! 4. a guard-tripped update leaves the bytes under `.unfiled/`, and accepting
//!    the proposal files them;
//! 5. a PDF whose `pdftotext` is missing is stored with "text unavailable".

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use krantz::audit::Audit;
use krantz::config::Config;
use krantz::journal::{
    JournalModel, JournalProposal, JournalRegistry, JournalRequest, JournalService, JournalStore,
    MailDigest, UpdateOutcome,
};
use krantz::model::{Facts, SmimeFacts};

// --- fake journal model --------------------------------------------------

/// A scripted model: pops one proposal per call and records every request, so
/// the test can prove the mail's attachment excerpt and links reached it.
struct ScriptedModel {
    proposals: Rc<RefCell<VecDeque<JournalProposal>>>,
    requests: Rc<RefCell<Vec<JournalRequest>>>,
}

impl JournalModel for ScriptedModel {
    fn model_name(&self) -> &str {
        "scripted-journal"
    }

    fn propose(&mut self, req: &JournalRequest) -> anyhow::Result<JournalProposal> {
        self.requests.borrow_mut().push(req.clone());
        self.proposals
            .borrow_mut()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("the test did not queue a journal proposal"))
    }
}

// --- fixture -------------------------------------------------------------

const NOW: &str = "2026-12-02T10:00:00Z";
const LATER: &str = "2026-12-02T10:05:00Z";
const NEW_THREAD_ID: &str = "2026-12-02-attachment-notes";
const DESIGN_URL: &str = "https://example.org/design";
const ATTACHED_URL: &str = "https://example.org/attached";

const PROJECT_MD: &str = r#"+++
slug = "krantz"
name = "Krantz"
description = "Mail triage agent."
aliases = ["mail agent"]
keywords = ["imap"]
enabled = true
+++
# Krantz

Human notes stay local.
"#;

fn config(pdftotext: Option<&str>) -> Config {
    let mut journal = String::from(
        "[journal]\nenabled = true\nmin_confidence = 0.6\nstore_extracted_text = true\n",
    );
    if let Some(tool) = pdftotext {
        journal.push_str(&format!("pdftotext = \"{tool}\"\n"));
    }
    let text = format!(
        r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "warn"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 8000
max_response_bytes = 10000
temperature = 0.0
fallback_models = []
send_body = true

[notify]
backend = "none"

[limits]

{journal}"#
    );
    Config::parse(&text).expect("the test config is valid")
}

struct Harness {
    _tmp: tempfile::TempDir,
    project_dir: PathBuf,
    proposals: Rc<RefCell<VecDeque<JournalProposal>>>,
    requests: Rc<RefCell<Vec<JournalRequest>>>,
    service: JournalService,
}

impl Harness {
    fn new(pdftotext: Option<&str>) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("journal");
        let project_dir = root.join("krantz");
        std::fs::create_dir_all(&project_dir).unwrap();
        std::fs::write(project_dir.join("PROJECT.md"), PROJECT_MD).unwrap();

        let cfg = config(pdftotext);
        let registry = JournalRegistry::discover(&root).unwrap();
        let store = JournalStore::new(root.clone());
        let audit = Audit::open(&tmp.path().join("audit.jsonl"), 10_000_000, 2).unwrap();
        let proposals = Rc::new(RefCell::new(VecDeque::new()));
        let requests = Rc::new(RefCell::new(Vec::new()));
        let model = ScriptedModel {
            proposals: Rc::clone(&proposals),
            requests: Rc::clone(&requests),
        };
        let service =
            JournalService::new(registry, store, Box::new(model), cfg.journal.clone(), audit);
        Harness {
            _tmp: tmp,
            project_dir,
            proposals,
            requests,
            service,
        }
    }

    fn queue(&self, proposal: JournalProposal) {
        self.proposals.borrow_mut().push_back(proposal);
    }

    fn update(&mut self, digest: &MailDigest, raw: &[u8], now: &str) -> UpdateOutcome {
        self.service
            .update("krantz", digest, raw, now)
            .expect("the service accepts a known project")
    }

    fn project_path(&self, rel: &str) -> PathBuf {
        self.project_dir.join(rel)
    }

    fn read_project(&self, rel: &str) -> String {
        std::fs::read_to_string(self.project_path(rel))
            .unwrap_or_else(|err| panic!("reading {rel}: {err}"))
    }

    fn thread(&self, id: &str) -> String {
        self.read_project(&format!("threads/{id}.md"))
    }

    fn audit_records(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self._tmp.path().join("audit.jsonl"))
            .expect("the audit log exists")
            .lines()
            .map(|line| serde_json::from_str(line).expect("every audit line is JSON"))
            .collect()
    }

    fn unfiled_files(&self) -> Vec<PathBuf> {
        let mut files = Vec::new();
        let dir = self.project_path(".unfiled");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return files;
        };
        for entry in entries {
            let entry = entry.unwrap();
            if entry.path().is_dir() {
                for file in std::fs::read_dir(entry.path()).unwrap() {
                    let file = file.unwrap();
                    if file.path().is_file() {
                        files.push(file.path());
                    }
                }
            }
        }
        files
    }

    fn link_records(&self) -> Vec<serde_json::Value> {
        self.read_project("links.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).expect("every link line is JSON"))
            .collect()
    }
}

fn digest(message_id: &str, subject: &str, body: &str) -> MailDigest {
    MailDigest {
        account: "work".into(),
        message_id: message_id.into(),
        subject: subject.into(),
        from: "Alice <alice@example.org>".into(),
        date: NOW.into(),
        category: "support".into(),
        confidence: 0.92,
        body: body.into(),
        facts: Facts::default(),
        smime: SmimeFacts::default(),
    }
}

/// One raw RFC 822 mail with a plain-text body and one 8-bit attachment.
fn raw_mail(
    message_id: &str,
    subject: &str,
    body: &str,
    attachment: Option<(&str, &str, &[u8])>,
) -> Vec<u8> {
    let mut raw = Vec::new();
    raw.extend_from_slice(
        format!(
            "From: Alice <alice@example.org>\r\nTo: me@example.org\r\n\
             Subject: {subject}\r\nMessage-ID: {message_id}\r\n\
             Date: Sat, 02 Dec 2026 10:00:00 +0100\r\nMIME-Version: 1.0\r\n"
        )
        .as_bytes(),
    );
    match attachment {
        None => {
            raw.extend_from_slice(b"Content-Type: text/plain; charset=utf-8\r\n\r\n");
            raw.extend_from_slice(body.as_bytes());
            raw.extend_from_slice(b"\r\n");
        }
        Some((name, mime, bytes)) => {
            raw.extend_from_slice(
                b"Content-Type: multipart/mixed; boundary=\"krantz-boundary\"\r\n\r\n",
            );
            raw.extend_from_slice(
                b"--krantz-boundary\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n",
            );
            raw.extend_from_slice(body.as_bytes());
            raw.extend_from_slice(b"\r\n");
            raw.extend_from_slice(
                format!(
                    "--krantz-boundary\r\nContent-Type: {mime}\r\n\
                     Content-Disposition: attachment; filename=\"{name}\"\r\n\
                     Content-Transfer-Encoding: 8bit\r\n\r\n"
                )
                .as_bytes(),
            );
            raw.extend_from_slice(bytes);
            raw.extend_from_slice(b"\r\n--krantz-boundary--\r\n");
        }
    }
    raw
}

fn thread_markdown(id: &str, title: &str, log: &str, links: &str) -> String {
    format!(
        "+++\nid = \"{id}\"\ntitle = \"{title}\"\nstatus = \"active\"\n\
         created = \"2026-12-02\"\nlast_touched = \"2026-12-02\"\n+++\n\
         # {title}\n\n## Summary\n\nAttachment handling.\n\n## Log\n\n{log}\n\n\
         ## Links\n\n{links}\n"
    )
}

fn summary(status: &str) -> String {
    format!("# Krantz\n\n## Status\n\n{status}\n\n## Focus\n\nAttachment handling.\n")
}

/// Append one log line to an existing page, keeping it valid.
fn with_log(markdown: &str, line: &str) -> String {
    markdown.replace("## Links", &format!("- {line}\n\n## Links"))
}

fn new_proposal(attachments: &[&str], links: &str, log: &str) -> JournalProposal {
    JournalProposal {
        thread: "new".into(),
        thread_title: Some("Attachment notes".into()),
        thread_markdown: thread_markdown("new", "Attachment notes", log, links),
        summary_markdown: summary("Attachment handling is open."),
        attachments: attachments.iter().map(|name| (*name).into()).collect(),
        note: Some("opened from mail".into()),
    }
}

fn existing_proposal(thread: &str, markdown: String, attachments: &[&str]) -> JournalProposal {
    JournalProposal {
        thread: thread.into(),
        thread_title: None,
        thread_markdown: markdown,
        summary_markdown: summary("Attachment handling continues."),
        attachments: attachments.iter().map(|name| (*name).into()).collect(),
        note: Some("merged the follow-up".into()),
    }
}

fn applied(outcome: UpdateOutcome) -> (String, bool) {
    match outcome {
        UpdateOutcome::Applied { thread, new_thread } => (thread, new_thread),
        other => panic!("expected an applied update, got {other:?}"),
    }
}

fn queued(outcome: UpdateOutcome) -> (String, String) {
    match outcome {
        UpdateOutcome::Queued { id, reason } => (id, reason),
        other => panic!("expected a queued update, got {other:?}"),
    }
}

fn last_event<'a>(
    records: &'a [serde_json::Value],
    kind: &str,
    event: &str,
) -> &'a serde_json::Value {
    records
        .iter()
        .rev()
        .find(|record| record["kind"] == kind && record["event"] == event)
        .unwrap_or_else(|| panic!("no {kind}/{event} audit record: {records:?}"))
}

fn manifest(project: &Path, thread: &str, document: &str) -> serde_json::Value {
    let path = project
        .join("attachments")
        .join(thread)
        .join(document)
        .join("MANIFEST.json");
    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
}

// --- 1) a mail with an attachment and a link opens a thread ---------------

#[test]
fn mail_with_text_attachment_and_link_files_v1_and_selects_the_link() {
    let mut h = Harness::new(Some("pdftotext"));
    h.queue(new_proposal(
        &["notes.txt"],
        &format!("- <{DESIGN_URL}> — design doc"),
        "- 2026-12-02: opened from mail.",
    ));
    let body = format!("Please read {DESIGN_URL} and the attachment.");
    let raw = raw_mail(
        "<assets-1@example.org>",
        "Design notes",
        &body,
        Some((
            "notes.txt",
            "text/plain",
            format!("Attachment body.\nSee {ATTACHED_URL}\n").as_bytes(),
        )),
    );

    let (thread, new_thread) = applied(h.update(
        &digest("<assets-1@example.org>", "Design notes", &body),
        &raw,
        NOW,
    ));
    assert!(new_thread, "the first mail opens a thread");
    assert_eq!(thread, NEW_THREAD_ID);

    // The model saw the attachment metadata and its extracted excerpt, plus
    // both the body link and the link found in the attachment text.
    let requests = h.requests.borrow();
    let request = requests.last().expect("the model was called");
    assert_eq!(request.attachments.len(), 1);
    assert_eq!(request.attachments[0].name, "notes.txt");
    assert_eq!(request.attachments[0].mime, "text/plain");
    let excerpt = request.attachments[0]
        .text_excerpt
        .as_deref()
        .expect("text was extracted");
    assert!(excerpt.contains("Attachment body."), "{excerpt}");
    for url in [DESIGN_URL, ATTACHED_URL] {
        assert!(
            request.links.iter().any(|link| link.canonical == url),
            "the model did not receive {url}: {:?}",
            request.links
        );
    }
    drop(requests);

    // v1 bytes and the `.txt` sidecar are filed under the selected thread.
    let filed = h.project_path(&format!("attachments/{thread}/notes/v1-notes.txt"));
    assert_eq!(
        std::fs::read(&filed).unwrap(),
        b"Attachment body.\nSee https://example.org/attached\n"
    );
    let sidecar = PathBuf::from(format!("{}.txt", filed.display()));
    assert!(sidecar.is_file(), "the text sidecar was not written");
    assert!(
        std::fs::read_to_string(&sidecar)
            .unwrap()
            .contains("Attachment body.")
    );

    // The page keeps the full URL, and the generated indexes exist.
    let page = h.thread(&thread);
    assert!(page.contains(DESIGN_URL), "{page}");
    assert!(h.project_path("ATTACHMENTS.md").is_file());
    assert!(
        h.project_path(&format!("attachments/{thread}/INDEX.md"))
            .is_file()
    );
    let attachments_index = h.read_project("ATTACHMENTS.md");
    assert!(attachments_index.contains(&thread), "{attachments_index}");
    assert!(attachments_index.contains("notes"), "{attachments_index}");
    let links_index = h.read_project("LINKS.md");
    assert!(
        links_index.contains(&format!("threads/{thread}.md")),
        "{links_index}"
    );
    assert!(links_index.contains(DESIGN_URL), "{links_index}");
    assert!(!links_index.contains(ATTACHED_URL), "{links_index}");

    // Every staged byte was filed; nothing is left under `.unfiled/`.
    assert!(
        h.unfiled_files().is_empty(),
        "filed bytes must not stay staged: {:?}",
        h.unfiled_files()
    );

    // The audit records the filing and the link selection.
    let records = h.audit_records();
    let versioned = last_event(&records, "journal.attachment", "versioned");
    assert_eq!(versioned["document"], "notes");
    assert_eq!(versioned["version"], 1);
    assert_eq!(versioned["thread"], thread);
    last_event(&records, "journal.attachment", "filed");
    let links = last_event(&records, "journal.link", "recorded");
    assert_eq!(links["links_selected"], 1);
    assert!(links["links_extracted"].as_u64().unwrap() >= 2, "{links}");
    assert!(!links.to_string().contains("http"), "{links}");

    let audit_md = h.read_project("AUDIT.md");
    assert!(audit_md.contains("attachment filed"), "{audit_md}");
    assert!(audit_md.contains("links recorded"), "{audit_md}");

    // links.jsonl records every extracted link, selected or not.
    let recorded = h.link_records();
    assert_eq!(recorded.len(), 2, "{recorded:?}");
    let design = recorded
        .iter()
        .find(|record| record["canonical"] == DESIGN_URL)
        .expect("the body link is recorded");
    assert_eq!(design["selected"], true);
    assert_eq!(design["thread"], thread);
    let attached = recorded
        .iter()
        .find(|record| record["canonical"] == ATTACHED_URL)
        .expect("the attachment link is recorded");
    assert_eq!(attached["selected"], false);
}

// --- 2) versions and duplicates ------------------------------------------

#[test]
fn same_filename_different_bytes_is_v2_and_identical_bytes_are_a_reference() {
    let mut h = Harness::new(Some("pdftotext"));
    let first_bytes = b"first version\n";
    h.queue(new_proposal(
        &["notes.txt"],
        "- none",
        "- 2026-12-02: opened from mail.",
    ));
    let first_raw = raw_mail(
        "<version-1@example.org>",
        "Version one",
        "see attachment",
        Some(("notes.txt", "text/plain", first_bytes)),
    );
    let (thread, _) = applied(h.update(
        &digest("<version-1@example.org>", "Version one", "see attachment"),
        &first_raw,
        NOW,
    ));

    // Same filename, different bytes: the next version of the same document.
    let second_bytes = b"second version, longer than the first\n";
    let page = h.thread(&thread);
    h.queue(existing_proposal(
        &thread,
        with_log(&page, "2026-12-02: second mail with updated notes."),
        &["notes.txt"],
    ));
    let second_raw = raw_mail(
        "<version-2@example.org>",
        "Version two",
        "see the updated attachment",
        Some(("notes.txt", "text/plain", second_bytes)),
    );
    let (same_thread, new_thread) = applied(h.update(
        &digest("<version-2@example.org>", "Version two", "see updated"),
        &second_raw,
        LATER,
    ));
    assert_eq!(same_thread, thread);
    assert!(!new_thread);

    let v1 = h.project_path(&format!("attachments/{thread}/notes/v1-notes.txt"));
    let v2 = h.project_path(&format!("attachments/{thread}/notes/v2-notes.txt"));
    assert_eq!(std::fs::read(&v1).unwrap(), first_bytes);
    assert_eq!(std::fs::read(&v2).unwrap(), second_bytes);
    let first_manifest = manifest(&h.project_dir, &thread, "notes");
    assert_eq!(first_manifest["versions"].as_array().unwrap().len(), 2);
    assert_eq!(first_manifest["versions"][1]["version"], 2);

    // Identical bytes from another mail are a duplicate reference, not v3.
    let page = h.thread(&thread);
    h.queue(existing_proposal(
        &thread,
        with_log(
            &page,
            "2026-12-02: the first attachment was forwarded again.",
        ),
        &["notes.txt"],
    ));
    let duplicate_raw = raw_mail(
        "<version-3@example.org>",
        "Forwarded original",
        "the original attachment",
        Some(("notes.txt", "text/plain", first_bytes)),
    );
    let (same_thread, _) = applied(h.update(
        &digest("<version-3@example.org>", "Forwarded original", "original"),
        &duplicate_raw,
        "2026-12-02T10:10:00Z",
    ));
    assert_eq!(same_thread, thread);

    assert!(
        !h.project_path(&format!("attachments/{thread}/notes/v3-notes.txt"))
            .exists(),
        "a duplicate must not create a version file"
    );
    let duplicate_manifest = manifest(&h.project_dir, &thread, "notes");
    assert_eq!(duplicate_manifest["versions"].as_array().unwrap().len(), 2);
    let references = duplicate_manifest["references"].as_array().unwrap();
    assert_eq!(references.len(), 1, "{duplicate_manifest}");
    assert_eq!(references[0]["version"], 1);

    let records = h.audit_records();
    let duplicate = last_event(&records, "journal.attachment", "duplicate");
    assert_eq!(duplicate["version"], 1);
}

// --- 3) invented links queue the proposal --------------------------------

#[test]
fn a_link_the_mail_never_carried_queues_the_update() {
    let mut h = Harness::new(Some("pdftotext"));
    h.queue(new_proposal(
        &["notes.txt"],
        "- <https://evil.example/invented> — invented",
        "- 2026-12-02: opened from mail.",
    ));
    let raw = raw_mail(
        "<invented-1@example.org>",
        "Invented link",
        &format!("Only {DESIGN_URL} is real."),
        Some(("notes.txt", "text/plain", b"attachment body\n")),
    );

    let (id, reason) = queued(h.update(
        &digest("<invented-1@example.org>", "Invented link", "see the link"),
        &raw,
        NOW,
    ));
    assert!(reason.to_lowercase().contains("link"), "{reason}");

    // Nothing was published, but the bytes are staged for a reviewer.
    assert!(
        !h.project_path(&format!("threads/{NEW_THREAD_ID}.md"))
            .exists()
    );
    assert!(!h.project_path("ATTACHMENTS.md").exists());
    let staged = h.unfiled_files();
    assert_eq!(staged.len(), 1, "{staged:?}");
    assert_eq!(std::fs::read(&staged[0]).unwrap(), b"attachment body\n");

    // The pending proposal and its guard audit are present.
    let pending_path = h.project_path(&format!("pending/{id}.json"));
    assert!(pending_path.is_file(), "the proposal was not queued");
    let pending: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&pending_path).unwrap()).unwrap();
    assert_eq!(pending["attachments"][0]["name"], "notes.txt");
    assert_eq!(pending["attachments"][0]["assigned"], true);

    let records = h.audit_records();
    let guard = last_event(&records, "journal.update", "guard_tripped");
    assert_eq!(guard["pending_id"], id.as_str());
    let unfiled = last_event(&records, "journal.attachment", "unfiled");
    assert_eq!(unfiled["document"], "notes");
}

// --- 4) a guard trip stages the bytes; accept files them -----------------

#[test]
fn a_guard_trip_leaves_bytes_unfiled_and_accept_files_them() {
    let mut h = Harness::new(Some("pdftotext"));
    // The first accepted page is deliberately long, so a minimal rewrite
    // trips the shrink guard instead of a structural check.
    let mut log = String::new();
    for index in 0..30 {
        log.push_str(&format!("- 2026-12-02: detail line {index} from Alice.\n"));
    }
    h.queue(new_proposal(&["notes.txt"], "- none", &log));
    let first_bytes = b"accepted first version\n";
    let first_raw = raw_mail(
        "<guard-1@example.org>",
        "Guard subject",
        "the first mail",
        Some(("notes.txt", "text/plain", first_bytes)),
    );
    let (thread, _) = applied(h.update(
        &digest("<guard-1@example.org>", "Guard subject", "the first mail"),
        &first_raw,
        NOW,
    ));

    // A much smaller (but valid) rewrite trips the shrink guard.
    let minimal = thread_markdown(
        &thread,
        "Attachment notes",
        "- 2026-12-02: brief.",
        "- none",
    );
    let second_bytes = b"guarded second version\n";
    h.queue(existing_proposal(&thread, minimal, &["notes.txt"]));
    let second_raw = raw_mail(
        "<guard-2@example.org>",
        "Guard subject two",
        "the second mail",
        Some(("notes.txt", "text/plain", second_bytes)),
    );
    let (id, reason) = queued(h.update(
        &digest(
            "<guard-2@example.org>",
            "Guard subject two",
            "the second mail",
        ),
        &second_raw,
        LATER,
    ));
    assert!(
        reason.contains("shrank") || reason.to_lowercase().contains("shrink"),
        "expected the shrink guard: {reason}"
    );

    // No v2 yet; the new bytes wait under `.unfiled/`.
    assert!(
        !h.project_path(&format!("attachments/{thread}/notes/v2-notes.txt"))
            .exists()
    );
    let staged = h.unfiled_files();
    assert_eq!(staged.len(), 1, "{staged:?}");
    assert_eq!(std::fs::read(&staged[0]).unwrap(), second_bytes);

    // Accepting with the explicit force override (the shrink guard is the
    // only failure) files the staged bytes and rebuilds the indexes.
    let outcome = h
        .service
        .accept_pending(&h.project_dir, &id, "2026-12-02T10:06:00Z", true)
        .expect("the forced accept applies");
    let (accepted_thread, _) = applied(outcome);
    assert_eq!(accepted_thread, thread);

    let v2 = h.project_path(&format!("attachments/{thread}/notes/v2-notes.txt"));
    assert_eq!(std::fs::read(&v2).unwrap(), second_bytes);
    assert!(
        h.unfiled_files().is_empty(),
        "accepted bytes must leave `.unfiled/`: {:?}",
        h.unfiled_files()
    );
    let index = h.read_project("ATTACHMENTS.md");
    assert!(index.contains("v2-notes.txt"), "{index}");
    let records = h.audit_records();
    last_event(&records, "journal.review", "accept");
    let filed = records
        .iter()
        .rev()
        .find(|record| {
            record["kind"] == "journal.attachment"
                && record["event"] == "versioned"
                && record["version"] == 2
        })
        .expect("the accepted v2 is audited");
    assert_eq!(filed["thread"], thread);
}

// --- 5) a PDF without pdftotext is stored, text unavailable --------------

#[test]
fn a_pdf_without_pdftotext_is_stored_with_text_unavailable() {
    let mut h = Harness::new(Some("/nonexistent/krantz-pdftotext"));
    let pdf = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n";
    h.queue(new_proposal(
        &["report.pdf"],
        "- none",
        "- 2026-12-02: opened from mail.",
    ));
    let raw = raw_mail(
        "<pdf-1@example.org>",
        "PDF report",
        "the report is attached",
        Some(("report.pdf", "application/pdf", pdf)),
    );

    let (thread, _) = applied(h.update(
        &digest(
            "<pdf-1@example.org>",
            "PDF report",
            "the report is attached",
        ),
        &raw,
        NOW,
    ));

    let filed = h.project_path(&format!("attachments/{thread}/report/v1-report.pdf"));
    assert_eq!(std::fs::read(&filed).unwrap(), pdf);
    assert!(
        !PathBuf::from(format!("{}.txt", filed.display())).exists(),
        "no sidecar is written when extraction failed"
    );

    let pdf_manifest = manifest(&h.project_dir, &thread, "report");
    assert_eq!(pdf_manifest["versions"][0]["text"], false);
    assert_eq!(pdf_manifest["versions"][0]["mime"], "application/pdf");

    let index = h.read_project("ATTACHMENTS.md");
    assert!(index.contains("report"), "{index}");

    let records = h.audit_records();
    let failed = last_event(&records, "journal.attachment", "extract_failed");
    assert_eq!(failed["mime"], "application/pdf");
    assert!(
        failed["error"]
            .as_str()
            .is_some_and(|error| error.contains("pdftotext")),
        "{failed}"
    );
    let audit_md = h.read_project("AUDIT.md");
    assert!(audit_md.contains("attachment extract failed"), "{audit_md}");
    assert!(audit_md.contains("attachment filed"), "{audit_md}");
}
