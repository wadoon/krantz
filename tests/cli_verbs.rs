//! Task 22: CLI inspection and mutation verbs.
//!
//! Mutations write only decision/control files (the daemon executes);
//! inspection verbs are read-only.

use std::path::{Path, PathBuf};
use std::process::Output;

use krantz::journal::{JournalStore, PendingJournal, write_pending};
use krantz::model::{Action, MessageRef, Mode, PlanItem};
use krantz::store::queue::{PendingItem, Queue};

fn run(tmp: &Path, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_krantz"))
        .env("XDG_CONFIG_HOME", tmp.join("config"))
        .env("XDG_STATE_HOME", tmp.join("state"))
        .env("XDG_DATA_HOME", tmp.join("data"))
        .args(args)
        .output()
        .unwrap()
}

/// The binary's state directory under the test sandbox
/// (`$XDG_STATE_HOME/krantz`).
fn state_dir(tmp: &Path) -> PathBuf {
    tmp.join("state").join("krantz")
}

fn seed_pending(tmp: &Path, id: &str, subject: &str) {
    let q = Queue::new(state_dir(tmp));
    q.enqueue(&PendingItem {
        id: id.into(),
        created_at: "2026-11-28T09:00:00Z".into(),
        msg: MessageRef {
            account: "work".into(),
            folder: "INBOX".into(),
            uid: 4711,
            uidvalidity: 1,
            message_id: "<m1@example.org>".into(),
        },
        subject: subject.into(),
        from: "Alice <alice@example.org>".into(),
        category: "invoice".into(),
        confidence: 0.9,
        project: None,
        project_confidence: 0.0,
        facts: Default::default(),
        smime: Default::default(),
        plan: vec![PlanItem {
            action: Action::ImapMove {
                folder: "Receipts".into(),
            },
            mode: Mode::Queue,
        }],
        reason: "test".into(),
    })
    .unwrap();
}

// --- brief tests ---

#[test]
fn approve_writes_a_decision_file() {
    let tmp = tempfile::tempdir().unwrap();
    seed_pending(tmp.path(), "abc123", "Invoice 7");

    let out = run(tmp.path(), &["approve", "abc123"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let decision = state_dir(tmp.path()).join("decisions").join("abc123.json");
    let raw = std::fs::read_to_string(&decision).unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["id"], "abc123");
    assert_eq!(v["decision"], "approve");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&decision).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn approve_unknown_id_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["approve", "ghost"]);
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no pending item"), "{err}");
    // No decision file may be written for an unknown id.
    assert!(
        !state_dir(tmp.path())
            .join("decisions")
            .join("ghost.json")
            .exists()
    );
}

#[test]
fn pause_writes_a_control_file() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["pause"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let files = control_files(tmp.path());
    assert_eq!(files.len(), 1, "{files:?}");
    let raw = std::fs::read_to_string(&files[0]).unwrap();
    assert_eq!(raw, r#"{"cmd":"pause"}"#);
}

#[test]
fn review_lists_pending_titles() {
    let tmp = tempfile::tempdir().unwrap();
    seed_pending(tmp.path(), "abc123", "Invoice 7");

    let out = run(tmp.path(), &["review"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("abc123"), "{stdout}");
    assert!(stdout.contains("Invoice 7"), "{stdout}");
    assert!(stdout.contains("invoice"), "{stdout}");
    assert!(stdout.contains("1 pending item(s)"), "{stdout}");
}

#[test]
fn status_reports_paused_and_counts() {
    let tmp = tempfile::tempdir().unwrap();

    // No state yet: not paused, all counts zero.
    let out = run(tmp.path(), &["status"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("paused: false"), "{stdout}");
    assert!(stdout.contains("pending: 0"), "{stdout}");

    // A queued item is counted.
    seed_pending(tmp.path(), "abc123", "Invoice 7");
    let out = run(tmp.path(), &["status"]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("pending: 1"), "{stdout}");
}

#[test]
fn undo_requires_the_daemon() {
    // The CLI only queues the undo: it writes a control file and says so.
    // The daemon (not the CLI) performs the reversal on its next tick.
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["undo", "u-1"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("queued"), "{stdout}");
    let files = control_files(tmp.path());
    assert_eq!(files.len(), 1, "{files:?}");
    let raw = std::fs::read_to_string(&files[0]).unwrap();
    assert!(raw.contains(r#""cmd":"undo""#), "{raw}");
    assert!(raw.contains(r#""undo_id":"u-1""#), "{raw}");
}

// --- supplementary tests (beyond the brief) ---

fn control_files(tmp: &Path) -> Vec<PathBuf> {
    let dir = state_dir(tmp).join("control");
    std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect()
}

#[test]
fn why_reports_pending_and_failed_items() {
    let tmp = tempfile::tempdir().unwrap();
    seed_pending(tmp.path(), "abc123", "Invoice 7");

    let out = run(tmp.path(), &["why", "abc123"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("id: abc123"), "{stdout}");
    assert!(stdout.contains("category: invoice"), "{stdout}");
    assert!(stdout.contains("reason: test"), "{stdout}");
    assert!(stdout.contains("queue: imap.move"), "{stdout}");
    assert!(!stdout.contains("error:"), "{stdout}");

    // The same id in failed/ also explains, and adds the error.
    let q = Queue::new(state_dir(tmp.path()));
    q.mark_inflight("abc123").unwrap();
    q.fail("abc123", "imap timeout").unwrap();

    let out = run(tmp.path(), &["why", "abc123"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("error: imap timeout"), "{stdout}");

    // An unknown id fails cleanly.
    let out = run(tmp.path(), &["why", "ghost"]);
    assert!(!out.status.success());
}

#[test]
fn review_failed_lists_failed_items() {
    let tmp = tempfile::tempdir().unwrap();
    seed_pending(tmp.path(), "abc123", "Invoice 7");
    let q = Queue::new(state_dir(tmp.path()));
    q.mark_inflight("abc123").unwrap();
    q.fail("abc123", "imap timeout").unwrap();

    let out = run(tmp.path(), &["review", "--failed"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Invoice 7"), "{stdout}");
    assert!(stdout.contains("1 failed item(s)"), "{stdout}");
}

#[test]
fn reject_writes_a_reject_decision() {
    let tmp = tempfile::tempdir().unwrap();
    seed_pending(tmp.path(), "abc123", "Invoice 7");

    let out = run(tmp.path(), &["reject", "abc123"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let raw = std::fs::read_to_string(state_dir(tmp.path()).join("decisions").join("abc123.json"))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["id"], "abc123");
    assert_eq!(v["decision"], "reject");
}

#[test]
fn clean_deletes_only_stale_failed_items() {
    let tmp = tempfile::tempdir().unwrap();
    let failed = state_dir(tmp.path()).join("failed");
    std::fs::create_dir_all(&failed).unwrap();
    let stale = failed.join("stale.json");
    std::fs::write(&stale, "{}").unwrap();
    let fresh = failed.join("fresh.json");
    std::fs::write(&fresh, "{}").unwrap();

    // Backdate the stale file by two days.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let past = now.as_secs() - 2 * 86_400;
    let buf = libc::utimbuf {
        actime: past as libc::time_t,
        modtime: past as libc::time_t,
    };
    // `utime` takes a NUL-terminated C string; `str::as_ptr` is not one.
    let stale_path = std::ffi::CString::new(stale.to_str().unwrap()).unwrap();
    let rc = unsafe { libc::utime(stale_path.as_ptr(), &buf) };
    assert_eq!(rc, 0);

    let out = run(tmp.path(), &["clean", "--older-than", "1d"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("deleted 1"), "{stdout}");
    assert!(!stale.exists(), "the stale item must be gone");
    assert!(fresh.exists(), "the fresh item must remain");
}

// --- journal verbs (design §10, task 12) ---

const PROJECT_MD: &str = "+++\nslug = \"krantz\"\nname = \"Krantz\"\n\
                          description = \"Mail triage agent.\"\n+++\n# Krantz\n";

const SUMMARY_MD: &str = "# Krantz\n\n## Status\n\nOn track.\n\n## Focus\n\nIMAP.\n";

const ACTIVE_THREAD: &str = "2026-11-28-imap-timeouts";
const DONE_THREAD: &str = "2026-11-20-caldav-sync";

fn journal_root(tmp: &Path) -> PathBuf {
    tmp.join("journal")
}

fn journal_dir(tmp: &Path) -> PathBuf {
    journal_root(tmp).join("krantz")
}

fn thread_md(id: &str, title: &str, status: &str, last_touched: &str, summary: &str) -> String {
    format!(
        "+++\nid = \"{id}\"\ntitle = \"{title}\"\nstatus = \"{status}\"\n\
         created = \"2026-11-20\"\nlast_touched = \"{last_touched}\"\n\
         next_action = \"Review the fixture\"\npeople = [\"alice@example.org\"]\n+++\n\
         # {title}\n\n## Summary\n\n{summary}\n\n## Log\n\n\
         - 2026-11-20: opened.\n\n## Links\n\n- none\n"
    )
}

fn write_text(dir: &Path, rel: &str, content: &str) {
    let path = dir.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

/// Write a config whose journal is enabled at `<tmp>/journal`, then seed one
/// project with a summary, an index, an active thread, and a done thread.
fn seed_journal(tmp: &Path) {
    let root = journal_root(tmp);
    let config = format!(
        r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "warn"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 10000
temperature = 0.0
fallback_models = []
send_body = false

[notify]
backend = "none"

[limits]

[journal]
enabled = true
root = "{}"
"#,
        root.display()
    );
    write_text(tmp, "config/krantz/config.toml", &config);

    let dir = journal_dir(tmp);
    write_text(&dir, "PROJECT.md", PROJECT_MD);
    write_text(&dir, "SUMMARY.md", SUMMARY_MD);
    write_text(&dir, "INDEX.md", "# Krantz\n\nIndex fixture.\n");
    write_text(
        &dir,
        &format!("threads/{ACTIVE_THREAD}.md"),
        &thread_md(
            ACTIVE_THREAD,
            "IMAP timeout hardening",
            "active",
            "2026-11-28",
            "The client stalls.",
        ),
    );
    write_text(
        &dir,
        &format!("threads/{DONE_THREAD}.md"),
        &thread_md(
            DONE_THREAD,
            "CalDAV sync",
            "done",
            "2026-11-20",
            "Sync settled.",
        ),
    );
}

fn disable_journal(tmp: &Path) {
    let config = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "warn"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 10000
temperature = 0.0
fallback_models = []
send_body = false

[notify]
backend = "none"

[limits]

[journal]
enabled = false
"#;
    write_text(tmp, "config/krantz/config.toml", config);
}

fn pending_for(id: &str, path: &str, thread: String, summary: String) -> PendingJournal {
    PendingJournal {
        id: id.into(),
        project: "krantz".into(),
        created_at: "2026-11-29T10:00:00Z".into(),
        thread_path: path.into(),
        summary_path: "SUMMARY.md".into(),
        thread_markdown: thread,
        summary_markdown: summary,
        reason: "missing required heading `## Log`".into(),
        note: Some("fixture note".into()),
        model: None,
        prompt_version: None,
        mail_id_hash: None,
        base_thread_hash: None,
        base_summary_hash: None,
        attachments: Vec::new(),
        links: Vec::new(),
    }
}

/// Lowercase hex SHA-256, matching the journal store's base hashes.
fn text_hash(text: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

/// The summary hash a queued proposal would pin at write time.
fn summary_base(tmp: &Path) -> Option<String> {
    std::fs::read_to_string(journal_dir(tmp).join("SUMMARY.md"))
        .ok()
        .map(|text| text_hash(&text))
}

fn seed_pending_new_thread(tmp: &Path) -> PendingJournal {
    let mut p = pending_for(
        "imap-1",
        "threads/2026-11-29-imap-timeouts.md",
        thread_md(
            "2026-11-29-imap-timeouts",
            "IMAP timeouts",
            "active",
            "2026-11-29",
            "A queued proposal.",
        ),
        "# Krantz\n\n## Status\n\nQueued.\n\n## Focus\n\nIMAP.\n".into(),
    );
    p.base_summary_hash = summary_base(tmp);
    write_pending(&journal_dir(tmp), &p).unwrap();
    p
}

fn assert_success(out: &Output) {
    assert!(
        out.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Every JSONL audit record the CLI wrote (`$XDG_STATE_HOME/krantz`).
fn audit_records(tmp: &Path) -> Vec<serde_json::Value> {
    let raw = std::fs::read_to_string(state_dir(tmp).join("audit.jsonl")).unwrap_or_default();
    raw.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn journal_list_counts_open_threads_and_pending() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_pending_new_thread(tmp.path());

    let out = run(tmp.path(), &["journal", "list"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("krantz"), "{text}");
    assert!(
        text.contains("open: 1"),
        "the done thread is not open: {text}"
    );
    assert!(text.contains("pending: 1"), "{text}");
}

#[test]
fn journal_show_prints_summary_index_and_thread_list() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());

    let out = run(tmp.path(), &["journal", "show", "krantz"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("On track."), "summary missing: {text}");
    assert!(text.contains("Index fixture."), "index missing: {text}");
    assert!(text.contains(ACTIVE_THREAD), "thread list missing: {text}");
    assert!(text.contains("active"), "{text}");
}

#[test]
fn journal_show_named_thread_prints_its_markdown() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());

    let out = run(tmp.path(), &["journal", "show", "krantz", ACTIVE_THREAD]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("IMAP timeout hardening"), "{text}");
    assert!(text.contains("## Log"), "{text}");
    assert!(!text.contains("Index fixture."), "{text}");
}

#[test]
fn journal_pending_lists_reason_and_created() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_pending_new_thread(tmp.path());

    let out = run(tmp.path(), &["journal", "pending", "krantz"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("imap-1"), "{text}");
    assert!(text.contains("2026-11-29T10:00:00Z"), "{text}");
    assert!(text.contains("missing required heading"), "{text}");
    assert!(text.contains("1 pending proposal(s)"), "{text}");

    // Without a project the same proposal is listed.
    let out = run(tmp.path(), &["journal", "pending"]);
    assert_success(&out);
    assert!(stdout(&out).contains("imap-1"), "{}", stdout(&out));
}

#[test]
fn journal_diff_prints_the_proposed_unified_diff() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_pending_new_thread(tmp.path());

    let out = run(tmp.path(), &["journal", "diff", "krantz", "imap-1"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(
        text.contains("--- a/threads/2026-11-29-imap-timeouts.md"),
        "{text}"
    );
    assert!(
        text.contains("+++ b/threads/2026-11-29-imap-timeouts.md"),
        "{text}"
    );
    assert!(text.contains("@@ "), "{text}");
}

#[test]
fn journal_accept_applies_the_proposal_and_audits_it() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_pending_new_thread(tmp.path());

    let out = run(tmp.path(), &["journal", "accept", "krantz", "imap-1"]);
    assert_success(&out);
    assert!(stdout(&out).contains("accepted"), "{}", stdout(&out));

    let dir = journal_dir(tmp.path());
    let thread = std::fs::read_to_string(dir.join("threads/2026-11-29-imap-timeouts.md")).unwrap();
    assert!(thread.contains("A queued proposal."), "{thread}");
    let summary = std::fs::read_to_string(dir.join("SUMMARY.md")).unwrap();
    assert!(summary.contains("Queued."), "{summary}");
    let index = std::fs::read_to_string(dir.join("INDEX.md")).unwrap();
    assert!(index.contains("2026-11-29-imap-timeouts"), "{index}");

    assert!(!dir.join("pending/imap-1.json").exists());
    assert!(!dir.join("pending/imap-1.diff").exists());

    let audit_md = std::fs::read_to_string(dir.join("AUDIT.md")).unwrap();
    assert!(audit_md.contains("review accepted"), "{audit_md}");
    let audit_jsonl = std::fs::read_to_string(tmp.path().join("state/krantz/audit.jsonl")).unwrap();
    assert!(
        audit_jsonl.contains("\"event\":\"accept\""),
        "{audit_jsonl}"
    );
    assert!(
        audit_jsonl.contains("\"decision_source\":\"cli\""),
        "{audit_jsonl}"
    );
}

#[test]
fn journal_accept_force_overrides_a_stale_proposal_and_audits_it() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let mut p = pending_for(
        "stale-1",
        &format!("threads/{ACTIVE_THREAD}.md"),
        thread_md(
            ACTIVE_THREAD,
            "IMAP timeout hardening",
            "active",
            "2026-11-29",
            "Forced text.",
        ),
        SUMMARY_MD.into(),
    );
    // The proposal was computed against a page that is no longer there.
    p.base_thread_hash = Some(text_hash("a different old page"));
    p.base_summary_hash = summary_base(tmp.path());
    write_pending(&journal_dir(tmp.path()), &p).unwrap();

    let out = run(tmp.path(), &["journal", "accept", "krantz", "stale-1"]);
    assert!(
        !out.status.success(),
        "default accept must refuse a stale base"
    );
    assert!(stderr(&out).contains("stale proposal"), "{}", stderr(&out));
    assert!(
        journal_dir(tmp.path())
            .join("pending/stale-1.json")
            .is_file()
    );

    let out = run(
        tmp.path(),
        &["journal", "accept", "krantz", "stale-1", "--force"],
    );
    assert_success(&out);
    assert!(stdout(&out).contains("forced"), "{}", stdout(&out));
    let thread = std::fs::read_to_string(
        journal_dir(tmp.path()).join(format!("threads/{ACTIVE_THREAD}.md")),
    )
    .unwrap();
    assert!(thread.contains("Forced text."), "{thread}");

    let records = audit_records(tmp.path());
    let update = records
        .iter()
        .find(|record| record["kind"] == "journal.update" && record["event"] == "accepted")
        .expect("the forced update is audited");
    assert_eq!(update["decision_source"], "cli");
    assert_eq!(update["forced"], true);
    assert_eq!(update["pending_id"], "stale-1");
}

#[test]
fn journal_reject_discards_the_proposal_without_writing() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let original = thread_md(
        ACTIVE_THREAD,
        "IMAP timeout hardening",
        "active",
        "2026-11-28",
        "The client stalls.",
    );
    let changed = thread_md(
        ACTIVE_THREAD,
        "IMAP timeout hardening",
        "active",
        "2026-11-29",
        "Rejected text.",
    );
    let p = pending_for(
        "imap-2",
        &format!("threads/{ACTIVE_THREAD}.md"),
        changed,
        SUMMARY_MD.replace("On track.", "Rejected summary."),
    );
    write_pending(&journal_dir(tmp.path()), &p).unwrap();

    let out = run(tmp.path(), &["journal", "reject", "krantz", "imap-2"]);
    assert_success(&out);
    assert!(stdout(&out).contains("rejected"), "{}", stdout(&out));

    let dir = journal_dir(tmp.path());
    assert_eq!(
        std::fs::read_to_string(dir.join(format!("threads/{ACTIVE_THREAD}.md"))).unwrap(),
        original,
        "reject must not write the thread"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("SUMMARY.md")).unwrap(),
        SUMMARY_MD,
        "reject must not write the summary"
    );
    assert!(!dir.join("pending/imap-2.json").exists());
    assert!(!dir.join("pending/imap-2.diff").exists());
    let audit_md = std::fs::read_to_string(dir.join("AUDIT.md")).unwrap();
    assert!(audit_md.contains("review rejected"), "{audit_md}");
}

#[test]
fn journal_history_and_undo_restore_summary_and_threads() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let dir = journal_dir(tmp.path());
    let store = JournalStore::new(journal_root(tmp.path()));

    // Summary: v1 is snapshotted, v2 is current.
    std::fs::write(
        dir.join("SUMMARY.md"),
        "# Krantz\n\n## Status\n\nv1.\n\n## Focus\n\nx.\n",
    )
    .unwrap();
    store.snapshot("krantz", Path::new("SUMMARY.md")).unwrap();
    std::fs::write(
        dir.join("SUMMARY.md"),
        "# Krantz\n\n## Status\n\nv2.\n\n## Focus\n\nx.\n",
    )
    .unwrap();

    let out = run(tmp.path(), &["journal", "history", "krantz"]);
    assert_success(&out);
    assert!(stdout(&out).contains("SUMMARY.md"), "{}", stdout(&out));

    let out = run(tmp.path(), &["journal", "undo", "krantz"]);
    assert_success(&out);
    let summary = std::fs::read_to_string(dir.join("SUMMARY.md")).unwrap();
    assert!(
        summary.contains("v1."),
        "undo must restore the snapshot: {summary}"
    );
    let audit_md = std::fs::read_to_string(dir.join("AUDIT.md")).unwrap();
    assert!(audit_md.contains("— undo"), "{audit_md}");

    // Thread: same restore path, selected by the optional thread argument.
    let thread_rel = format!("threads/{ACTIVE_THREAD}.md");
    std::fs::write(
        dir.join(&thread_rel),
        thread_md(
            ACTIVE_THREAD,
            "IMAP timeout hardening",
            "active",
            "2026-11-20",
            "v1.",
        ),
    )
    .unwrap();
    store.snapshot("krantz", Path::new(&thread_rel)).unwrap();
    std::fs::write(
        dir.join(&thread_rel),
        thread_md(
            ACTIVE_THREAD,
            "IMAP timeout hardening",
            "active",
            "2026-11-29",
            "v2.",
        ),
    )
    .unwrap();

    let out = run(tmp.path(), &["journal", "history", "krantz", ACTIVE_THREAD]);
    assert_success(&out);
    assert!(stdout(&out).contains(&thread_rel), "{}", stdout(&out));

    let out = run(tmp.path(), &["journal", "undo", "krantz", ACTIVE_THREAD]);
    assert_success(&out);
    let thread = std::fs::read_to_string(dir.join(&thread_rel)).unwrap();
    assert!(thread.contains("v1."), "thread undo failed: {thread}");
    let index = std::fs::read_to_string(dir.join("INDEX.md")).unwrap();
    assert!(
        index.contains(ACTIVE_THREAD),
        "a thread undo must rebuild the index: {index}"
    );
}

#[test]
fn journal_audit_tails_the_audit_markdown() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let dir = journal_dir(tmp.path());
    let mut audit = String::new();
    for index in 1..=25 {
        audit.push_str(&format!("- line{index:02}\n"));
    }
    write_text(&dir, "AUDIT.md", &audit);

    let out = run(tmp.path(), &["journal", "audit", "krantz"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("line25"), "{text}");
    assert!(!text.contains("line01"), "only the tail is shown: {text}");
}

#[test]
fn journal_reindex_rebuilds_the_generated_index() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let dir = journal_dir(tmp.path());
    std::fs::write(dir.join("INDEX.md"), "stale index\n").unwrap();

    let out = run(tmp.path(), &["journal", "reindex", "krantz"]);
    assert_success(&out);
    let index = std::fs::read_to_string(dir.join("INDEX.md")).unwrap();
    assert!(index.starts_with("# Krantz"), "{index}");
    assert!(
        index.contains(&format!("(threads/{ACTIVE_THREAD}.md)")),
        "{index}"
    );
    assert!(!index.contains("stale index"), "{index}");

    // Without a project, every discovered project is rebuilt.
    std::fs::write(dir.join("INDEX.md"), "stale again\n").unwrap();
    let out = run(tmp.path(), &["journal", "reindex"]);
    assert_success(&out);
    let index = std::fs::read_to_string(dir.join("INDEX.md")).unwrap();
    assert!(!index.contains("stale again"), "{index}");
}

#[test]
fn journal_accept_preserves_the_queued_provenance() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let mut p = pending_for(
        "provenance-1",
        "threads/2026-11-29-provenance.md",
        thread_md(
            "2026-11-29-provenance",
            "Provenance",
            "active",
            "2026-11-29",
            "Queued with provenance.",
        ),
        "# Krantz\n\n## Status\n\nQueued.\n\n## Focus\n\nx.\n".into(),
    );
    // Values from the model that queued the proposal, not the CLI's null model
    // and not the current prompt version.
    p.model = Some("queued-model".into());
    p.prompt_version = Some("2026-01-01".into());
    p.mail_id_hash = Some("0123456789abcdef".into());
    p.base_summary_hash = summary_base(tmp.path());
    write_pending(&journal_dir(tmp.path()), &p).unwrap();

    let out = run(tmp.path(), &["journal", "accept", "krantz", "provenance-1"]);
    assert_success(&out);

    let records = audit_records(tmp.path());
    let update = records
        .iter()
        .find(|record| record["kind"] == "journal.update" && record["event"] == "accepted")
        .expect("the accepted update is audited");
    assert_eq!(update["model"], "queued-model");
    assert_eq!(update["prompt_version"], "2026-01-01");
    assert_eq!(update["mail_id_hash"], "0123456789abcdef");
    assert_eq!(update["decision_source"], "cli");
}

#[test]
fn journal_undo_and_reindex_write_audit_records() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let dir = journal_dir(tmp.path());
    let store = JournalStore::new(journal_root(tmp.path()));

    let v1 = "# Krantz\n\n## Status\n\nv1.\n\n## Focus\n\nx.\n";
    let v2 = "# Krantz\n\n## Status\n\nv2.\n\n## Focus\n\nx.\n";
    std::fs::write(dir.join("SUMMARY.md"), v1).unwrap();
    store.snapshot("krantz", Path::new("SUMMARY.md")).unwrap();
    std::fs::write(dir.join("SUMMARY.md"), v2).unwrap();

    let out = run(tmp.path(), &["journal", "undo", "krantz"]);
    assert_success(&out);
    let records = audit_records(tmp.path());
    let undo = records
        .iter()
        .find(|record| record["kind"] == "journal.undo")
        .expect("undo is audited");
    assert_eq!(undo["event"], "undo");
    assert_eq!(undo["project"], "krantz");
    assert_eq!(undo["path"], "SUMMARY.md");
    assert!(
        undo["snapshot"]
            .as_str()
            .is_some_and(|snapshot| snapshot.starts_with("history/")),
        "{undo}"
    );

    let out = run(tmp.path(), &["journal", "reindex", "krantz"]);
    assert_success(&out);
    let records = audit_records(tmp.path());
    let reindex = records
        .iter()
        .find(|record| record["kind"] == "journal.reindex")
        .expect("reindex is audited");
    assert_eq!(reindex["event"], "reindex");
    assert_eq!(reindex["project"], "krantz");
}

#[test]
fn journal_history_and_undo_distinguish_unknown_and_empty_threads() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());

    // An existing thread with no snapshots is not an error.
    let out = run(tmp.path(), &["journal", "history", "krantz", ACTIVE_THREAD]);
    assert_success(&out);
    assert!(
        stdout(&out).contains(&format!("no history for threads/{ACTIVE_THREAD}.md")),
        "{}",
        stdout(&out)
    );

    // A nonexistent thread is.
    for verb in ["history", "undo"] {
        let out = run(tmp.path(), &["journal", verb, "krantz", "ghost-thread"]);
        assert!(
            !out.status.success(),
            "{verb} must fail for an unknown thread"
        );
        assert!(
            stderr(&out).contains("unknown journal thread"),
            "{verb}: {}",
            stderr(&out)
        );
    }
}

#[test]
fn journal_history_and_undo_recover_a_malformed_thread() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let dir = journal_dir(tmp.path());
    let store = JournalStore::new(journal_root(tmp.path()));
    let id = "2026-11-28-broken-thread";
    let rel = format!("threads/{id}.md");
    let original = "this is not a valid thread\n";
    write_text(&dir, &rel, original);
    store.snapshot("krantz", Path::new(&rel)).unwrap();
    write_text(&dir, &rel, "still not a valid thread\n");

    // `store.threads()` skips the malformed file, but a recovery command must
    // still see the file and its snapshots.
    let out = run(tmp.path(), &["journal", "history", "krantz", id]);
    assert_success(&out);
    assert!(stdout(&out).contains(&rel), "{}", stdout(&out));

    let out = run(tmp.path(), &["journal", "undo", "krantz", id]);
    assert_success(&out);
    assert_eq!(
        std::fs::read_to_string(dir.join(&rel)).unwrap(),
        original,
        "undo must restore the malformed thread's snapshot"
    );
}

#[test]
fn journal_undo_restores_a_deleted_thread_with_history() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let dir = journal_dir(tmp.path());
    let store = JournalStore::new(journal_root(tmp.path()));
    let rel = format!("threads/{ACTIVE_THREAD}.md");
    let original = std::fs::read_to_string(dir.join(&rel)).unwrap();
    store.snapshot("krantz", Path::new(&rel)).unwrap();
    std::fs::remove_file(dir.join(&rel)).unwrap();

    let out = run(tmp.path(), &["journal", "history", "krantz", ACTIVE_THREAD]);
    assert_success(&out);
    assert!(stdout(&out).contains(&rel), "{}", stdout(&out));

    let out = run(tmp.path(), &["journal", "undo", "krantz", ACTIVE_THREAD]);
    assert_success(&out);
    assert_eq!(
        std::fs::read_to_string(dir.join(&rel)).unwrap(),
        original,
        "undo must restore a deleted thread from its history"
    );
}

#[test]
fn journal_accept_old_pending_without_provenance_omits_the_fields() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    // A pending JSON written before provenance was persisted: no `model`,
    // `prompt_version`, or `mail_id_hash` keys at all.
    let old = serde_json::json!({
        "id": "old-1",
        "project": "krantz",
        "created_at": "2026-11-29T10:00:00Z",
        "thread_path": "threads/2026-11-29-old-provenance.md",
        "summary_path": "SUMMARY.md",
        "thread_markdown": thread_md(
            "2026-11-29-old-provenance",
            "Old provenance",
            "active",
            "2026-11-29",
            "Queued before provenance.",
        ),
        "summary_markdown": "# Krantz\n\n## Status\n\nQueued.\n\n## Focus\n\nx.\n",
        "reason": "missing heading",
        "note": "old note",
    });
    write_text(
        &journal_dir(tmp.path()),
        "pending/old-1.json",
        &serde_json::to_string_pretty(&old).unwrap(),
    );

    // The legacy file has no base hashes, so the strict stale check asks for
    // the explicit override. Parsing itself still works.
    let out = run(
        tmp.path(),
        &["journal", "accept", "krantz", "old-1", "--force"],
    );
    assert_success(&out);

    let records = audit_records(tmp.path());
    let update = records
        .iter()
        .find(|record| record["kind"] == "journal.update" && record["event"] == "accepted")
        .expect("the accepted update is audited");
    assert_eq!(update["decision_source"], "cli");
    for field in ["model", "prompt_version", "mail_id_hash"] {
        assert!(
            update.get(field).is_none(),
            "an old proposal must not invent {field}: {update}"
        );
    }
}

#[test]
fn journal_unknown_project_thread_and_pending_ids_fail() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());

    let out = run(tmp.path(), &["journal", "show", "ghost"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown journal project"),
        "{}",
        stderr(&out)
    );

    let out = run(tmp.path(), &["journal", "show", "krantz", "ghost-thread"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown journal thread"),
        "{}",
        stderr(&out)
    );

    let out = run(tmp.path(), &["journal", "diff", "krantz", "ghost"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("no pending proposal"),
        "{}",
        stderr(&out)
    );

    let out = run(tmp.path(), &["journal", "accept", "krantz", "ghost"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("no pending proposal"),
        "{}",
        stderr(&out)
    );

    // Reject must refuse an unknown id too; it must not silently "clean up"
    // nothing and report success.
    let out = run(tmp.path(), &["journal", "reject", "krantz", "ghost"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("no pending proposal"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn journal_verbs_error_clearly_when_disabled_or_missing() {
    let tmp = tempfile::tempdir().unwrap();
    disable_journal(tmp.path());
    let out = run(tmp.path(), &["journal", "list"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("disabled"), "{}", stderr(&out));

    // An enabled journal with a missing root is also a clear error.
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    std::fs::remove_dir_all(journal_root(tmp.path())).unwrap();
    let out = run(tmp.path(), &["journal", "list"]);
    assert!(!out.status.success());
    assert!(stderr(&out).contains("journal root"), "{}", stderr(&out));
}

#[test]
fn journal_read_only_verbs_never_write_state() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_pending_new_thread(tmp.path());

    for args in [
        vec!["journal", "list"],
        vec!["journal", "show", "krantz"],
        vec!["journal", "show", "krantz", ACTIVE_THREAD],
        vec!["journal", "pending", "krantz"],
        vec!["journal", "diff", "krantz", "imap-1"],
        vec!["journal", "history", "krantz"],
        vec!["journal", "audit", "krantz"],
    ] {
        let out = run(tmp.path(), &args);
        assert_success(&out);
    }

    assert!(
        !state_dir(tmp.path()).join("state.json").exists(),
        "journal read-only verbs must not write state.json"
    );
    assert_eq!(
        std::fs::read_to_string(journal_dir(tmp.path()).join("SUMMARY.md")).unwrap(),
        SUMMARY_MD,
        "read-only verbs must not touch the journal"
    );
    assert!(journal_dir(tmp.path()).join("pending/imap-1.json").exists());
}

// --- journal asset verbs (design §10, task 10) ---

use krantz::config::JournalConfig;
use krantz::journal::attach::{
    AttachmentData, AttachmentSource, file_attachment, write_attachment_indexes,
};
use krantz::journal::{LinkCandidate, append_links_jsonl};

/// Seed one filed attachment under `attachments/<thread>/<doc>/`.
fn seed_filed(
    tmp: &Path,
    thread: &str,
    name: &str,
    mime: &str,
    bytes: &[u8],
    message: &str,
    text: Option<&str>,
) {
    use sha2::Digest;
    let store = JournalStore::new(journal_root(tmp));
    let registry = krantz::journal::JournalRegistry::discover(&journal_root(tmp)).unwrap();
    let project = registry.get("krantz").unwrap();
    let data = AttachmentData {
        name: name.into(),
        mime: mime.into(),
        size: bytes.len(),
        sha256: hex::encode(sha2::Sha256::digest(bytes)),
        bytes: bytes.to_vec(),
    };
    let source = AttachmentSource {
        account: "work".into(),
        message_id: format!("<{message}@example.org>"),
        mail_id_hash: format!("mail{message}"),
        received_at: "2026-11-29T10:00:00Z".into(),
        thread: thread.into(),
    };
    file_attachment(
        &store,
        project,
        &source,
        &data,
        text,
        &JournalConfig::default(),
    )
    .unwrap();
    write_attachment_indexes(&store, project).unwrap();
}

const ATTACHED_TXT: &str = "manual attachment body\n";

#[test]
fn journal_attachments_lists_filed_documents_and_unfiled_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_filed(
        tmp.path(),
        ACTIVE_THREAD,
        "report.pdf",
        "application/pdf",
        b"first",
        "1",
        Some("first report text"),
    );
    seed_filed(
        tmp.path(),
        ACTIVE_THREAD,
        "report_v2.pdf",
        "application/pdf",
        b"second",
        "2",
        None,
    );
    seed_filed(
        tmp.path(),
        ACTIVE_THREAD,
        "notes.txt",
        "text/plain",
        b"notes",
        "3",
        Some("notes"),
    );

    let out = run(tmp.path(), &["journal", "attachments", "krantz"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains(ACTIVE_THREAD), "{text}");
    assert!(text.contains("report"), "{text}");
    assert!(text.contains("v2"), "latest version missing: {text}");
    assert!(text.contains("notes"), "{text}");
    assert!(
        text.contains("attachments/") && text.contains("v2-report_v2.pdf"),
        "latest file path missing: {text}"
    );
    assert!(text.contains("2 document(s)"), "{text}");

    let out = run(
        tmp.path(),
        &[
            "journal",
            "attachments",
            "krantz",
            "--thread",
            ACTIVE_THREAD,
        ],
    );
    assert_success(&out);
    assert!(stdout(&out).contains("report"), "{}", stdout(&out));

    let out = run(
        tmp.path(),
        &[
            "journal",
            "attachments",
            "krantz",
            "--thread",
            "ghost-thread",
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown journal thread"),
        "{}",
        stderr(&out)
    );

    // A staged attachment that was never filed is only shown by --unfiled.
    write_text(
        &journal_dir(tmp.path()),
        ".unfiled/mailhash9/draft.txt",
        "staged draft\n",
    );
    let out = run(
        tmp.path(),
        &["journal", "attachments", "krantz", "--unfiled"],
    );
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("draft.txt"), "{text}");
    assert!(text.contains("mailhash9"), "{text}");
    assert!(text.contains("1 unfiled file(s)"), "{text}");

    // --thread and --unfiled are mutually exclusive.
    let out = run(
        tmp.path(),
        &[
            "journal",
            "attachments",
            "krantz",
            "--thread",
            ACTIVE_THREAD,
            "--unfiled",
        ],
    );
    assert!(!out.status.success());

    assert!(
        !state_dir(tmp.path()).join("state.json").exists(),
        "read-only attachment listing must not write state.json"
    );
}

#[test]
fn journal_attachment_shows_metadata_sidecar_and_text_excerpt() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    seed_filed(
        tmp.path(),
        ACTIVE_THREAD,
        "report.pdf",
        "application/pdf",
        b"the report bytes",
        "1",
        Some("Quarterly numbers: 42.\n"),
    );

    let out = run(
        tmp.path(),
        &["journal", "attachment", "krantz", "report", "1"],
    );
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("thread: "), "{text}");
    assert!(text.contains(ACTIVE_THREAD), "{text}");
    assert!(text.contains("document: report"), "{text}");
    assert!(text.contains("version: 1"), "{text}");
    assert!(text.contains("file: v1-report.pdf"), "{text}");
    assert!(text.contains("sha256: "), "{text}");
    assert!(text.contains("mime: application/pdf"), "{text}");
    assert!(text.contains("size: 16 B"), "{text}");
    assert!(
        text.contains("v1-report.pdf.txt"),
        "sidecar path missing: {text}"
    );
    assert!(
        text.contains("Quarterly numbers: 42."),
        "text excerpt missing: {text}"
    );

    // A document that exists but not at that version is a clear error.
    let out = run(
        tmp.path(),
        &["journal", "attachment", "krantz", "report", "9"],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("no version 9"), "{}", stderr(&out));

    // Traversal in the document name is refused.
    let out = run(
        tmp.path(),
        &["journal", "attachment", "krantz", "../report", "1"],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("document") || stderr(&out).contains("path"),
        "{}",
        stderr(&out)
    );

    assert!(!state_dir(tmp.path()).join("state.json").exists());
}

#[test]
fn journal_attach_files_a_manual_file_and_audits_it() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let file = tmp.path().join("manual.txt");
    std::fs::write(&file, ATTACHED_TXT).unwrap();

    let out = run(
        tmp.path(),
        &[
            "journal",
            "attach",
            "krantz",
            file.to_str().unwrap(),
            "--thread",
            ACTIVE_THREAD,
        ],
    );
    assert_success(&out);
    assert!(stdout(&out).contains("manual"), "{}", stdout(&out));

    let dir = journal_dir(tmp.path());
    let filed = dir.join(format!("attachments/{ACTIVE_THREAD}/manual/v1-manual.txt"));
    assert!(filed.is_file(), "the attachment was not filed");
    assert_eq!(std::fs::read(&filed).unwrap(), ATTACHED_TXT.as_bytes());
    let sidecar = dir.join(format!(
        "attachments/{ACTIVE_THREAD}/manual/v1-manual.txt.txt"
    ));
    assert_eq!(std::fs::read_to_string(&sidecar).unwrap(), ATTACHED_TXT);

    let manifest: serde_json::Value = serde_json::from_slice(
        &std::fs::read(filed.parent().unwrap().join("MANIFEST.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["document"], "manual");
    assert_eq!(manifest["versions"][0]["version"], 1);
    assert_eq!(manifest["versions"][0]["text"], true);

    assert!(dir.join("ATTACHMENTS.md").is_file());
    assert!(
        dir.join(format!("attachments/{ACTIVE_THREAD}/INDEX.md"))
            .is_file()
    );
    let audit_md = std::fs::read_to_string(dir.join("AUDIT.md")).unwrap();
    assert!(audit_md.contains("attachment versioned"), "{audit_md}");
    assert!(audit_md.contains("attachment filed"), "{audit_md}");
    assert!(audit_md.contains("attachment extracted"), "{audit_md}");

    let records = audit_records(tmp.path());
    let filed_record = records
        .iter()
        .find(|record| record["kind"] == "journal.attachment" && record["event"] == "filed")
        .expect("manual attach is audited");
    assert_eq!(filed_record["document"], "manual");
    assert_eq!(filed_record["version"], 1);
    assert_eq!(filed_record["mime"], "text/plain");
    assert!(
        filed_record["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("v1-manual.txt")),
        "{filed_record}"
    );

    // The same bytes again are a duplicate, not a new version.
    let out = run(
        tmp.path(),
        &[
            "journal",
            "attach",
            "krantz",
            file.to_str().unwrap(),
            "--thread",
            ACTIVE_THREAD,
        ],
    );
    assert_success(&out);
    assert!(
        !dir.join(format!("attachments/{ACTIVE_THREAD}/manual/v2-manual.txt"))
            .exists()
    );

    // Different bytes for the same document become v2.
    std::fs::write(&file, "second manual body\n").unwrap();
    let out = run(
        tmp.path(),
        &[
            "journal",
            "attach",
            "krantz",
            file.to_str().unwrap(),
            "--thread",
            ACTIVE_THREAD,
        ],
    );
    assert_success(&out);
    assert!(
        dir.join(format!("attachments/{ACTIVE_THREAD}/manual/v2-manual.txt"))
            .is_file()
    );

    assert!(
        !state_dir(tmp.path()).join("state.json").exists(),
        "attach must not write state.json"
    );
}

#[test]
fn journal_attach_refuses_unknown_threads_symlinks_and_executables() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    let file = tmp.path().join("notes.txt");
    std::fs::write(&file, "notes\n").unwrap();

    let out = run(
        tmp.path(),
        &[
            "journal",
            "attach",
            "krantz",
            file.to_str().unwrap(),
            "--thread",
            "ghost-thread",
        ],
    );
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("unknown journal thread"),
        "{}",
        stderr(&out)
    );

    #[cfg(unix)]
    {
        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let out = run(
            tmp.path(),
            &[
                "journal",
                "attach",
                "krantz",
                link.to_str().unwrap(),
                "--thread",
                ACTIVE_THREAD,
            ],
        );
        assert!(!out.status.success());
        assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    }

    let exe = tmp.path().join("evil.exe");
    std::fs::write(&exe, b"MZ").unwrap();
    let out = run(
        tmp.path(),
        &[
            "journal",
            "attach",
            "krantz",
            exe.to_str().unwrap(),
            "--thread",
            ACTIVE_THREAD,
        ],
    );
    assert!(!out.status.success());
    assert!(stderr(&out).contains("storable"), "{}", stderr(&out));
}

#[test]
fn journal_links_prints_selected_thread_links_or_the_full_record() {
    let tmp = tempfile::tempdir().unwrap();
    seed_journal(tmp.path());
    // The active thread selected one URL; the record also holds an unselected one.
    let selected_thread = thread_md(
        ACTIVE_THREAD,
        "IMAP timeout hardening",
        "active",
        "2026-11-28",
        "The client stalls.",
    )
    .replace(
        "## Links\n\n- none\n",
        "## Links\n\n- <https://example.org/design> — design doc\n",
    );
    write_text(
        &journal_dir(tmp.path()),
        &format!("threads/{ACTIVE_THREAD}.md"),
        &selected_thread,
    );
    let candidates = vec![
        LinkCandidate {
            url: "https://example.org/design".into(),
            canonical: "https://example.org/design".into(),
            label: Some("design doc".into()),
            source: "mail".into(),
            context: "the design".into(),
        },
        LinkCandidate {
            url: "https://example.org/other".into(),
            canonical: "https://example.org/other".into(),
            label: None,
            source: "mail".into(),
            context: "something else".into(),
        },
    ];
    append_links_jsonl(
        &journal_dir(tmp.path()),
        &candidates,
        &["https://example.org/design".to_string()],
        Some(ACTIVE_THREAD),
        Some("mailhash1"),
        "2026-11-29T10:00:00Z",
    )
    .unwrap();

    let out = run(tmp.path(), &["journal", "links", "krantz"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("https://example.org/design"), "{text}");
    assert!(!text.contains("https://example.org/other"), "{text}");
    assert!(text.contains(ACTIVE_THREAD), "{text}");
    assert!(text.contains("1 selected link(s)"), "{text}");

    let out = run(
        tmp.path(),
        &["journal", "links", "krantz", "--thread", ACTIVE_THREAD],
    );
    assert_success(&out);
    assert!(
        stdout(&out).contains("https://example.org/design"),
        "{}",
        stdout(&out)
    );

    let out = run(
        tmp.path(),
        &["journal", "links", "krantz", "--thread", DONE_THREAD],
    );
    assert_success(&out);
    assert!(
        stdout(&out).contains("no selected links"),
        "{}",
        stdout(&out)
    );

    // --all reads every extracted record, selected or not.
    let out = run(tmp.path(), &["journal", "links", "krantz", "--all"]);
    assert_success(&out);
    let text = stdout(&out);
    assert!(text.contains("https://example.org/design"), "{text}");
    assert!(text.contains("https://example.org/other"), "{text}");
    assert!(text.contains("selected"), "{text}");
    assert!(text.contains("2 link record(s)"), "{text}");

    let out = run(
        tmp.path(),
        &[
            "journal",
            "links",
            "krantz",
            "--all",
            "--thread",
            ACTIVE_THREAD,
        ],
    );
    assert!(!out.status.success());

    assert!(!state_dir(tmp.path()).join("state.json").exists());
}

#[test]
fn setup_help_describes_the_wizard_flow() {
    let tmp = tempfile::tempdir().unwrap();
    let out = run(tmp.path(), &["setup", "--help"]);
    assert_success(&out);
    let help = stdout(&out);
    for needle in ["IMAP", "CalDAV", "LLM", "S/MIME", "journal"] {
        assert!(
            help.contains(needle),
            "setup --help must mention {needle:?}: {help}"
        );
    }
    assert!(
        help.contains("krantz init"),
        "setup --help must name the non-interactive alternative: {help}"
    );
    assert!(
        help.contains("terminal"),
        "setup --help must say it needs a terminal: {help}"
    );
}
