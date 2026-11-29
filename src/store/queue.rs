//! The file-backed action queue (spec §12): `pending/`, `failed/`,
//! `decisions/` and `control/` under the state directory.
//!
//! Files are the source of truth; the queue holds no state in memory.
//! Execution protocol: `enqueue` writes `pending/<id>.json`, `mark_inflight`
//! renames it to `pending/<id>.inflight` before execution, `finish` removes
//! the file on success, and `fail` moves the item to `failed/<id>.json`
//! with its error.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::model::{Facts, MessageRef, PlanItem, SmimeFacts};

const PENDING: &str = "pending";
const FAILED: &str = "failed";
const DECISIONS: &str = "decisions";
const CONTROL: &str = "control";

/// One queued plan awaiting approval (`pending/<id>.json`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PendingItem {
    pub id: String,
    pub created_at: String,
    pub msg: MessageRef,
    /// Subject line, for `krantz review` titles. The body itself is never
    /// queued (privacy); command actions of an approved plan therefore run
    /// without a body even with `send_body = true`.
    ///
    /// `default` keeps queue files written before these fields existed
    /// parseable (they show an empty title in `review`).
    #[serde(default)]
    pub subject: String,
    #[serde(default)]
    pub from: String,
    pub category: String,
    pub confidence: f64,
    /// The classifier's project slug (design §3); `default` keeps queue
    /// files written before the journal feature parseable.
    #[serde(default)]
    pub project: Option<String>,
    /// The model's confidence in `project`, in `[0, 1]`.
    #[serde(default)]
    pub project_confidence: f64,
    pub facts: Facts,
    /// S/MIME facts of the message (spec §5); `default` keeps queue files
    /// written before S/MIME parseable.
    #[serde(default)]
    pub smime: SmimeFacts,
    pub plan: Vec<PlanItem>,
    pub reason: String,
}

/// The outcome of `krantz approve|reject`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Approve,
    Reject,
}

/// A `decisions/<id>.json` file, written by `krantz approve|reject`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Decision {
    pub id: String,
    pub decision: DecisionKind,
    pub at: String,
}

/// A `control/<uuid>.json` file, written by `krantz pause|resume|undo`.
///
/// The daemon consumes and deletes these on its next tick, so the CLI never
/// writes state itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlCmd {
    Pause,
    Resume,
    Undo { undo_id: String },
}

/// A `failed/<id>.json` envelope: the item plus the error that killed it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FailedItem {
    pub item: PendingItem,
    pub error: String,
}

/// A file-backed queue rooted at the state directory (spec §12).
pub struct Queue {
    pub root: PathBuf,
}

impl Queue {
    /// A queue rooted at the state directory; no I/O happens here.
    pub fn new(root: PathBuf) -> Self {
        Queue { root }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn ensure_dir(&self, name: &str) -> Result<()> {
        crate::paths::create_dir_all_0700(&self.dir(name))
            .with_context(|| format!("creating directory {}", self.dir(name).display()))
    }

    fn pending_path(&self, id: &str) -> PathBuf {
        self.dir(PENDING).join(format!("{id}.json"))
    }

    fn inflight_path(&self, id: &str) -> PathBuf {
        self.dir(PENDING).join(format!("{id}.inflight"))
    }

    fn failed_path(&self, id: &str) -> PathBuf {
        self.dir(FAILED).join(format!("{id}.json"))
    }

    /// Write a new `pending/<id>.json` atomically (mode `0600`).
    pub fn enqueue(&self, item: &PendingItem) -> Result<()> {
        self.ensure_dir(PENDING)?;
        let path = self.pending_path(&item.id);
        let json = serde_json::to_string_pretty(item).context("serializing pending item")?;
        crate::store::atomic::write_atomic(&path, json.as_bytes())
            .with_context(|| format!("writing {}", path.display()))
    }

    /// All pending items, sorted by filename.
    pub fn pending(&self) -> Result<Vec<PendingItem>> {
        list_json::<PendingItem>(&self.dir(PENDING))
            .map(|pairs| pairs.into_iter().map(|(_, value)| value).collect())
    }

    /// Rename `pending/<id>.json` to `pending/<id>.inflight` before execution.
    pub fn mark_inflight(&self, id: &str) -> Result<()> {
        let src = self.pending_path(id);
        let dst = self.inflight_path(id);
        fs::rename(&src, &dst).with_context(|| format!("marking {} inflight", src.display()))
    }

    /// Remove `pending/<id>.inflight` after successful execution.
    ///
    /// Idempotent: a missing file is not an error (a double finish cannot
    /// execute twice).
    pub fn finish(&self, id: &str) -> Result<()> {
        self.delete(&self.inflight_path(id))
    }

    /// Move the inflight item to `failed/<id>.json` with its error.
    pub fn fail(&self, id: &str, error: &str) -> Result<()> {
        let inflight = self.inflight_path(id);
        let raw = fs::read_to_string(&inflight)
            .with_context(|| format!("reading inflight item {}", inflight.display()))?;
        let item: PendingItem = serde_json::from_str(&raw)
            .with_context(|| format!("parsing inflight item {}", inflight.display()))?;
        self.record_failed(&item, error)?;
        fs::remove_file(&inflight).with_context(|| format!("removing {}", inflight.display()))
    }

    /// Write a `failed/<id>.json` envelope for an item that never entered
    /// the approval queue (a poll failure), atomically and mode `0600`.
    pub fn record_failed(&self, item: &PendingItem, error: &str) -> Result<()> {
        self.ensure_dir(FAILED)?;
        let envelope = FailedItem {
            item: item.clone(),
            error: error.to_string(),
        };
        let json = serde_json::to_string_pretty(&envelope).context("serializing failed item")?;
        let path = self.failed_path(&item.id);
        crate::store::atomic::write_atomic(&path, json.as_bytes())
            .with_context(|| format!("writing {}", path.display()))
    }

    /// Whether `failed/<id>.json` already exists.
    pub fn failed_exists(&self, id: &str) -> bool {
        self.failed_path(id).is_file()
    }

    /// All failed items, sorted by filename.
    pub fn failed(&self) -> Result<Vec<FailedItem>> {
        list_json::<FailedItem>(&self.dir(FAILED))
            .map(|pairs| pairs.into_iter().map(|(_, value)| value).collect())
    }

    /// All decision files, sorted by filename, with their paths.
    ///
    /// Malformed files are not fatal: each is logged and quarantined as
    /// `<name>.json.bad`, and the remaining decisions are returned (a
    /// corrupt file must never wedge the tick).
    pub fn decisions_lossy(&self) -> Result<Vec<(PathBuf, Decision)>> {
        list_json_lossy(&self.dir(DECISIONS))
    }

    /// All control files, sorted by filename, with their paths.
    ///
    /// Malformed files are logged and quarantined like
    /// [`Queue::decisions_lossy`].
    pub fn controls_lossy(&self) -> Result<Vec<(PathBuf, ControlCmd)>> {
        list_json_lossy(&self.dir(CONTROL))
    }

    /// All decision files, sorted by filename, with their paths.
    pub fn decisions(&self) -> Result<Vec<(PathBuf, Decision)>> {
        list_json(&self.dir(DECISIONS))
    }

    /// All control files, sorted by filename, with their paths.
    pub fn controls(&self) -> Result<Vec<(PathBuf, ControlCmd)>> {
        list_json(&self.dir(CONTROL))
    }

    /// Remove `path`; a missing file is not an error (consumption is
    /// idempotent, spec §12).
    pub fn delete(&self, path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err).with_context(|| format!("removing {}", path.display())),
        }
    }
}

/// A fresh id: 16 random bytes, 32 lowercase hex characters.
pub fn new_id() -> String {
    hex::encode(rand::random::<[u8; 16]>())
}

/// Read every `*.json` file in `dir`, sorted by filename.
///
/// A missing directory is empty; `.inflight` and temp files are skipped
/// (only `*.json` is read).
fn list_json<T: for<'de> Deserialize<'de>>(dir: &Path) -> Result<Vec<(PathBuf, T)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading directory {}", dir.display()));
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".json"))
        })
        .collect();
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let raw =
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        let value =
            serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
        out.push((path, value));
    }
    Ok(out)
}

/// Like [`list_json`], but a malformed or unreadable file is logged and
/// quarantined as `<name>.bad` instead of failing the whole listing.
///
/// The daemon uses this for `decisions/` and `control/`: one corrupt file
/// must not wedge the tick or prevent the remaining files from being
/// processed and the state from being saved.
fn list_json_lossy<T: for<'de> Deserialize<'de>>(dir: &Path) -> Result<Vec<(PathBuf, T)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading directory {}", dir.display()));
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".json"))
        })
        .collect();
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) => {
                log::warn!("cannot read {}; quarantining it: {err}", path.display());
                quarantine(&path);
                continue;
            }
        };
        match serde_json::from_str(&raw) {
            Ok(value) => out.push((path, value)),
            Err(err) => {
                log::warn!("malformed file {}; quarantining it: {err}", path.display());
                quarantine(&path);
            }
        }
    }
    Ok(out)
}

/// Rename `path` to `<name>.bad` so the daemon stops retrying it while the
/// bad input stays around for inspection. A failed quarantine is logged.
fn quarantine(path: &Path) {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let bad = path.with_file_name(format!("{file_name}.bad"));
    match fs::rename(path, &bad) {
        Ok(()) => log::warn!("quarantined {} as {}", path.display(), bad.display()),
        Err(err) => log::error!(
            "failed to quarantine {} as {}: {err}",
            path.display(),
            bad.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::model::{Action, Mode};

    fn item(id: &str) -> PendingItem {
        PendingItem {
            id: id.into(),
            created_at: "2026-11-28T09:00:00Z".into(),
            msg: MessageRef {
                account: "work".into(),
                folder: "INBOX".into(),
                uid: 42,
                uidvalidity: 7,
                message_id: "<m1@example.org>".into(),
            },
            subject: "Invoice 7".into(),
            from: "Alice <alice@example.org>".into(),
            category: "invoice".into(),
            confidence: 0.92,
            project: None,
            project_confidence: 0.0,
            facts: Facts {
                deadline: None,
                amount: None,
                event: None,
                needs_reply: None,
                language: None,
            },
            smime: SmimeFacts::default(),
            plan: vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into(),
                },
                mode: Mode::Queue,
            }],
            reason: "r".into(),
        }
    }

    fn queue() -> (tempfile::TempDir, Queue) {
        let tmp = tempfile::tempdir().unwrap();
        let q = Queue::new(tmp.path().to_path_buf());
        (tmp, q)
    }

    // --- brief tests ---

    #[test]
    fn enqueue_then_list() {
        let (_tmp, q) = queue();
        let it = item("abc123");
        q.enqueue(&it).unwrap();
        assert_eq!(q.pending().unwrap(), vec![it.clone()]);
        let path = q.root.join("pending").join("abc123.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn inflight_rename_and_finish() {
        let (_tmp, q) = queue();
        q.enqueue(&item("abc123")).unwrap();
        q.mark_inflight("abc123").unwrap();
        // The pending listing skips `.inflight`; the file was renamed in place.
        assert!(q.pending().unwrap().is_empty());
        assert!(q.root.join("pending").join("abc123.inflight").exists());
        q.finish("abc123").unwrap();
        assert!(!q.root.join("pending").join("abc123.inflight").exists());
        assert!(q.pending().unwrap().is_empty());
    }

    #[test]
    fn fail_moves_to_failed_dir_with_error() {
        let (_tmp, q) = queue();
        let it = item("abc123");
        q.enqueue(&it).unwrap();
        q.mark_inflight("abc123").unwrap();
        q.fail("abc123", "imap timeout").unwrap();
        assert!(!q.root.join("pending").join("abc123.inflight").exists());
        assert_eq!(
            q.failed().unwrap(),
            vec![FailedItem {
                item: it,
                error: "imap timeout".into()
            }]
        );
        let raw = std::fs::read_to_string(q.root.join("failed").join("abc123.json")).unwrap();
        assert!(raw.contains("\"error\": \"imap timeout\""), "{raw}");
    }

    #[test]
    fn decisions_are_parsed_and_deletable() {
        let (_tmp, q) = queue();
        let dir = q.root.join("decisions");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("abc123.json");
        std::fs::write(
            &path,
            r#"{"id":"abc123","decision":"approve","at":"2026-11-28T10:00:00Z"}"#,
        )
        .unwrap();
        let decisions = q.decisions().unwrap();
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].0, path);
        assert_eq!(decisions[0].1.id, "abc123");
        assert_eq!(decisions[0].1.decision, DecisionKind::Approve);
        assert_eq!(decisions[0].1.at, "2026-11-28T10:00:00Z");
        q.delete(&path).unwrap();
        assert!(q.decisions().unwrap().is_empty());
    }

    #[test]
    fn control_parses_pause_and_undo() {
        let (_tmp, q) = queue();
        let dir = q.root.join("control");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("c1.json"), r#"{"cmd":"pause"}"#).unwrap();
        std::fs::write(dir.join("c2.json"), r#"{"cmd":"undo","undo_id":"u-1"}"#).unwrap();
        std::fs::write(dir.join("c3.json"), r#"{"cmd":"resume"}"#).unwrap();
        let controls = q.controls().unwrap();
        assert_eq!(controls.len(), 3);
        assert_eq!(controls[0].1, ControlCmd::Pause);
        assert_eq!(
            controls[1].1,
            ControlCmd::Undo {
                undo_id: "u-1".into()
            }
        );
        assert_eq!(controls[2].1, ControlCmd::Resume);
    }

    #[test]
    fn ids_are_32_hex_and_unique() {
        let mut seen = HashSet::new();
        for _ in 0..1000 {
            let id = new_id();
            assert_eq!(id.len(), 32);
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            );
            assert!(seen.insert(id));
        }
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn control_and_decision_serialization_contract() {
        assert_eq!(
            serde_json::to_string(&ControlCmd::Pause).unwrap(),
            r#"{"cmd":"pause"}"#
        );
        assert_eq!(
            serde_json::to_string(&ControlCmd::Resume).unwrap(),
            r#"{"cmd":"resume"}"#
        );
        assert_eq!(
            serde_json::to_string(&ControlCmd::Undo {
                undo_id: "u-1".into()
            })
            .unwrap(),
            r#"{"cmd":"undo","undo_id":"u-1"}"#
        );
        let decision = Decision {
            id: "abc123".into(),
            decision: DecisionKind::Reject,
            at: "2026-11-28T10:00:00Z".into(),
        };
        assert_eq!(
            serde_json::to_string(&decision).unwrap(),
            r#"{"id":"abc123","decision":"reject","at":"2026-11-28T10:00:00Z"}"#
        );
        let failed = FailedItem {
            item: item("abc123"),
            error: "boom".into(),
        };
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&failed).unwrap()).unwrap();
        assert_eq!(v["item"]["id"], "abc123");
        assert_eq!(v["error"], "boom");
    }

    #[test]
    fn listers_skip_temp_and_inflight_files() {
        let (_tmp, q) = queue();
        q.enqueue(&item("abc123")).unwrap();
        std::fs::write(q.root.join("pending").join(".tmpZx9Q1a"), "{}").unwrap();
        std::fs::write(q.root.join("pending").join("other.inflight"), "{}").unwrap();
        let pending = q.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "abc123");
    }

    #[test]
    fn mark_inflight_and_fail_require_the_file() {
        let (_tmp, q) = queue();
        assert!(q.mark_inflight("absent").is_err());
        assert!(q.fail("absent", "boom").is_err());
    }

    #[test]
    fn finish_and_delete_are_idempotent() {
        let (_tmp, q) = queue();
        q.enqueue(&item("abc123")).unwrap();
        q.mark_inflight("abc123").unwrap();
        q.finish("abc123").unwrap();
        q.finish("abc123").unwrap(); // missing is ok
        q.delete(&q.root.join("decisions").join("never.json"))
            .unwrap();
    }

    #[test]
    fn pending_is_empty_when_dir_is_missing() {
        let (_tmp, q) = queue();
        assert!(q.pending().unwrap().is_empty());
        assert!(q.failed().unwrap().is_empty());
        assert!(q.decisions().unwrap().is_empty());
        assert!(q.controls().unwrap().is_empty());
    }

    #[test]
    fn decisions_lossy_quarantines_a_corrupt_file_and_keeps_the_valid_one() {
        let (_tmp, q) = queue();
        let dir = q.root.join("decisions");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bad.json"), "{not json").unwrap();
        std::fs::write(
            dir.join("good.json"),
            r#"{"id":"abc123","decision":"approve","at":"2026-11-28T10:00:00Z"}"#,
        )
        .unwrap();

        let decisions = q.decisions_lossy().unwrap();

        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].1.id, "abc123");
        assert!(!dir.join("bad.json").exists());
        assert!(dir.join("bad.json.bad").exists());
        // The strict lister still reports corrupt input (used by read-only
        // inspection paths).
        std::fs::write(dir.join("bad2.json"), "{also bad").unwrap();
        assert!(q.decisions().is_err());
    }

    #[test]
    fn controls_lossy_quarantines_a_corrupt_file_and_keeps_the_valid_one() {
        let (_tmp, q) = queue();
        let dir = q.root.join("control");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bad.json"), "{not json").unwrap();
        std::fs::write(dir.join("good.json"), r#"{"cmd":"pause"}"#).unwrap();

        let controls = q.controls_lossy().unwrap();

        assert_eq!(controls.len(), 1);
        assert_eq!(controls[0].1, ControlCmd::Pause);
        assert!(!dir.join("bad.json").exists());
        assert!(dir.join("bad.json.bad").exists());
    }

    #[test]
    fn old_pending_item_without_smime_parses() {
        let (tmp, q) = queue();
        let path = q.root.join("pending").join("abc123.json");
        std::fs::create_dir_all(tmp.path().join("pending")).unwrap();
        std::fs::write(
            &path,
            r#"{
                "id": "abc123",
                "created_at": "2026-11-28T09:00:00Z",
                "msg": {
                    "account": "work",
                    "folder": "INBOX",
                    "uid": 42,
                    "uidvalidity": 7,
                    "message_id": "<m1@example.org>"
                },
                "subject": "Invoice 7",
                "from": "Alice <alice@example.org>",
                "category": "invoice",
                "confidence": 0.92,
                "facts": {},
                "plan": [],
                "reason": "r"
            }"#,
        )
        .unwrap();
        let pending = q.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].smime, SmimeFacts::default());
    }

    #[test]
    fn old_pending_files_without_subject_or_from_still_parse() {
        let (tmp, q) = queue();
        let path = q.root.join("pending").join("abc123.json");
        std::fs::create_dir_all(tmp.path().join("pending")).unwrap();
        std::fs::write(
            &path,
            r#"{
                "id": "abc123",
                "created_at": "2026-11-28T09:00:00Z",
                "msg": {
                    "account": "work",
                    "folder": "INBOX",
                    "uid": 42,
                    "uidvalidity": 7,
                    "message_id": "<m1@example.org>"
                },
                "category": "invoice",
                "confidence": 0.92,
                "facts": {},
                "plan": [{"action": {"action": "imap.move", "params": {"folder": "Receipts"}}, "mode": "queue"}],
                "reason": "r"
            }"#,
        )
        .unwrap();
        let pending = q.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "abc123");
        assert_eq!(pending[0].subject, "");
        assert_eq!(pending[0].from, "");
    }

    #[test]
    fn pending_item_round_trips_smime() {
        let (_tmp, q) = queue();
        let mut it = item("abc123");
        it.smime = SmimeFacts {
            encrypted: true,
            decryption: crate::model::SmimeDecryption::Ok,
            signed: true,
            signer: Some("Alice <alice@example.org>".into()),
            signature: crate::model::SmimeSignature::Valid,
            trust: crate::model::SmimeTrust::Untrusted,
            error: None,
        };

        q.enqueue(&it).unwrap();

        let raw = std::fs::read_to_string(q.root.join("pending").join("abc123.json")).unwrap();
        assert!(raw.contains("\"smime\""), "smime must be serialized: {raw}");
        assert!(raw.contains("\"signature\": \"valid\""), "{raw}");
        assert!(raw.contains("\"trust\": \"untrusted\""), "{raw}");
        // Only facts: no certificate or key material in the queue file.
        assert!(!raw.contains("BEGIN CERTIFICATE"), "{raw}");
        assert!(!raw.contains("PRIVATE KEY"), "{raw}");

        let pending = q.pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0], it);
        assert_eq!(pending[0].smime, it.smime);
    }
}
