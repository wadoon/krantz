//! Task 22: CLI inspection and mutation verbs.
//!
//! Mutations write only decision/control files (the daemon executes);
//! inspection verbs are read-only.

use std::path::{Path, PathBuf};
use std::process::Output;

use krantz::model::{Action, MessageRef, Mode, PlanItem};
use krantz::store::queue::{PendingItem, Queue};

fn run(tmp: &Path, args: &[&str]) -> Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_krantz"))
        .env("XDG_CONFIG_HOME", tmp.join("config"))
        .env("XDG_STATE_HOME", tmp.join("state"))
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
