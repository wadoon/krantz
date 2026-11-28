//! The persistent `state.json` store (spec §12).
//!
//! `state.json` is written atomically via [`crate::store::atomic::write_atomic`]
//! (mode `0600`, directory fsync) with a `.bak` copy of the previous snapshot.
//! Load falls back to `.bak`; if both the primary and the backup fail to
//! parse, load returns an error — never a panic — and the daemon starts empty
//! and reconciles from IMAP.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::model::ResponseFormat;

/// The IMAP position of one folder: the last UID processed, valid only for
/// the `uidvalidity` it was recorded under.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FolderCursor {
    pub uidvalidity: u32,
    pub last_uid: u32,
}

/// The record that one message was already processed (keyed by
/// `sha256(account|message-id)`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SeenEntry {
    pub at: String,
    pub folder: String,
    pub uid: u32,
    pub category: String,
    pub confidence: f64,
    pub action_ids: Vec<String>,
}

/// The inverse of an executed action.
///
/// Internally tagged (`"kind"` field): `move` is the reverse of
/// `imap.move`/`imap.trash` (the UID lives in `folder` and belongs back in
/// `to`), `flag` is the inverse store of `imap.flag`/`imap.unflag` (the
/// message stays in `folder`; applying `flag` with `add` reverses it).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Undo {
    Move {
        account: String,
        /// The destination folder the message was moved to; `uid` is the
        /// source UID kept for diagnostics, `dest_uid` the UID the
        /// destination assigned.
        folder: String,
        uid: u32,
        /// The UID the destination mailbox assigned to the moved message.
        #[serde(default)]
        dest_uid: u32,
        /// The destination mailbox's UIDVALIDITY at move time. An entry
        /// written before this field existed defaults to 0, so its undo
        /// fails safe instead of targeting a possibly reused UID.
        #[serde(default)]
        uidvalidity: u32,
        to: String,
    },
    Flag {
        account: String,
        folder: String,
        uid: u32,
        /// The mailbox's UIDVALIDITY at flag time; 0 for entries written
        /// before this field existed, which makes the undo fail safe.
        #[serde(default)]
        uidvalidity: u32,
        flag: String,
        add: bool,
    },
}

/// One reversible action, stored until pruned or undone.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UndoEntry {
    pub id: String,
    pub action_id: String,
    pub action: String,
    pub reverse: Undo,
    pub at: String,
}

/// Rate-limit bookkeeping for the hourly action budget.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Counters {
    pub hour_started: String,
    pub actions_this_hour: u32,
    pub paused_until: Option<String>,
}

/// The on-disk `state.json` (spec §12).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    pub paused: bool,
    pub folders: BTreeMap<String, FolderCursor>,
    pub seen: BTreeMap<String, SeenEntry>,
    /// Failed processing attempts per dedupe key, so one permanent or
    /// repeatedly failing message cannot wedge the folder cursor forever.
    #[serde(default)]
    pub attempts: BTreeMap<String, u32>,
    /// RFC 3339 timestamp of the last counted attempt for each key. Attempts
    /// are spaced, so a long outage does not burn the cap in a few polls.
    #[serde(default)]
    pub attempt_times: BTreeMap<String, String>,
    pub undo: Vec<UndoEntry>,
    pub counters: Counters,
    pub llm_caps: ResponseFormat,
}

impl Default for State {
    fn default() -> Self {
        State {
            version: 1,
            paused: false,
            folders: BTreeMap::new(),
            seen: BTreeMap::new(),
            attempts: BTreeMap::new(),
            attempt_times: BTreeMap::new(),
            undo: Vec::new(),
            counters: Counters {
                hour_started: Utc::now().to_rfc3339(),
                actions_this_hour: 0,
                paused_until: None,
            },
            llm_caps: ResponseFormat::JsonObject,
        }
    }
}

impl State {
    /// Load state from `path`, falling back to the `.bak` copy when the
    /// primary is missing or corrupt. An error only when both fail — never a
    /// panic.
    pub fn load(path: &Path) -> Result<State> {
        match parse_state_file(path) {
            Ok(state) => Ok(state),
            Err(primary_err) => match backup_path(path) {
                Some(backup) => {
                    log::warn!(
                        "state file {} unreadable or corrupt, falling back to {}: {primary_err}",
                        path.display(),
                        backup.display()
                    );
                    parse_state_file(&backup).map_err(|_| primary_err)
                }
                None => Err(primary_err),
            },
        }
    }

    /// Persist to `path` atomically, keeping a `.bak` copy of the previous
    /// snapshot.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(backup) = backup_path(path)
            && path.exists()
        {
            std::fs::copy(path, &backup).with_context(|| {
                format!("copying {} to backup {}", path.display(), backup.display())
            })?;
        }
        let json = serde_json::to_string_pretty(self).context("serializing state")?;
        crate::store::atomic::write_atomic(path, json.as_bytes())
            .with_context(|| format!("saving state file {}", path.display()))
    }

    /// Drop `seen` and `undo` entries older than `days`, and reset the
    /// hourly counter when its hour is that old.
    pub fn prune(&mut self, now: DateTime<Utc>, days: i64) {
        let cutoff = now - Duration::days(days);
        self.seen.retain(|_, entry| !is_old(&entry.at, cutoff));
        self.undo.retain(|entry| !is_old(&entry.at, cutoff));
        if let Some(hour_started) = parse_rfc3339(&self.counters.hour_started)
            && hour_started < cutoff
        {
            self.counters.actions_this_hour = 0;
        }
    }

    /// The cursor for `key`, if any.
    pub fn cursor(&self, key: &str) -> Option<&FolderCursor> {
        self.folders.get(key)
    }

    /// Record (or replace) the cursor for `key`.
    pub fn set_cursor(&mut self, key: String, uidvalidity: u32, last_uid: u32) {
        self.folders.insert(
            key,
            FolderCursor {
                uidvalidity,
                last_uid,
            },
        );
    }

    /// Whether `key` is already in `seen`.
    pub fn is_seen(&self, key: &str) -> bool {
        self.seen.contains_key(key)
    }

    /// Record (or replace) the seen entry for `key`.
    pub fn mark_seen(&mut self, key: String, entry: SeenEntry) {
        self.seen.insert(key, entry);
    }

    /// Count one failed processing attempt for `key` and return the new
    /// count.
    pub fn bump_attempt(&mut self, key: &str) -> u32 {
        let attempts = self.attempts.entry(key.to_string()).or_insert(0);
        *attempts = attempts.saturating_add(1);
        *attempts
    }

    /// Count a failed attempt only when the previous counted attempt is at
    /// least `min_interval` old. Returns the current count otherwise.
    pub fn bump_attempt_if_due(
        &mut self,
        key: &str,
        now: DateTime<Utc>,
        min_interval: Duration,
    ) -> u32 {
        let due = match self.attempt_times.get(key) {
            None => true,
            Some(stamp) => parse_rfc3339(stamp).is_none_or(|last| now - last >= min_interval),
        };
        if !due {
            return self.attempts.get(key).copied().unwrap_or(0);
        }
        self.attempt_times.insert(key.to_string(), now.to_rfc3339());
        self.bump_attempt(key)
    }

    /// Forget the failed-attempt counter of `key` after it succeeds.
    pub fn clear_attempt(&mut self, key: &str) {
        self.attempts.remove(key);
        self.attempt_times.remove(key);
    }

    /// Forget every attempt counter whose key starts with `prefix`. Used when
    /// a mailbox's UIDVALIDITY changes: its per-UID keys are meaningless.
    pub fn clear_attempts_with_prefix(&mut self, prefix: &str) {
        self.attempts.retain(|key, _| !key.starts_with(prefix));
        self.attempt_times.retain(|key, _| !key.starts_with(prefix));
    }

    /// Append executed action ids to the seen entry for `key`, if present.
    pub fn record_actions(&mut self, key: &str, ids: &[String]) {
        if let Some(entry) = self.seen.get_mut(key) {
            entry.action_ids.extend(ids.iter().cloned());
        }
    }

    /// Append an undo entry.
    pub fn push_undo(&mut self, entry: UndoEntry) {
        self.undo.push(entry);
    }

    /// Remove and return the undo entry with `id`.
    pub fn take_undo(&mut self, id: &str) -> Option<UndoEntry> {
        let pos = self.undo.iter().position(|e| e.id == id)?;
        Some(self.undo.remove(pos))
    }
}

/// The `.bak` companion of `path` (`state.json` -> `state.json.bak`), or
/// `None` when `path` has no file name.
fn backup_path(path: &Path) -> Option<PathBuf> {
    let mut name = path.file_name()?.to_os_string();
    name.push(".bak");
    Some(path.with_file_name(name))
}

/// Read and parse one state file, rejecting any version but 1.
fn parse_state_file(path: &Path) -> Result<State> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading state file {}", path.display()))?;
    let state: State = serde_json::from_str(&raw)
        .with_context(|| format!("parsing state file {}", path.display()))?;
    if state.version != 1 {
        bail!("state file version must be 1, got {}", state.version);
    }
    Ok(state)
}

/// Parse `s` as an RFC 3339 timestamp in UTC.
fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Whether `timestamp` is strictly older than `cutoff`.
///
/// Unparseable timestamps count as not old: pruning must never drop entries
/// it cannot date.
fn is_old(timestamp: &str, cutoff: DateTime<Utc>) -> bool {
    parse_rfc3339(timestamp).is_some_and(|t| t < cutoff)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen_entry(at: &str) -> SeenEntry {
        SeenEntry {
            at: at.into(),
            folder: "INBOX".into(),
            uid: 42,
            category: "invoice".into(),
            confidence: 0.9,
            action_ids: vec!["a1".into()],
        }
    }

    fn undo_entry(id: &str, at: &str) -> UndoEntry {
        UndoEntry {
            id: id.into(),
            action_id: "act-1".into(),
            action: "imap.move".into(),
            reverse: Undo::Move {
                account: "work".into(),
                folder: "Receipts".into(),
                uid: 7,
                dest_uid: 9001,
                uidvalidity: 1,
                to: "INBOX".into(),
            },
            at: at.into(),
        }
    }

    fn rfc3339(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    // --- brief tests ---

    #[test]
    fn save_load_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        let mut state = State::default();
        state.set_cursor("work/INBOX".into(), 1234, 5678);
        state.mark_seen("k1".into(), seen_entry("2026-11-28T09:00:00Z"));
        state.push_undo(undo_entry("u1", "2026-11-28T09:00:01Z"));
        state.paused = true;
        state.save(&path).unwrap();
        let loaded = State::load(&path).unwrap();
        assert_eq!(loaded, state);
    }

    #[test]
    fn recovers_from_backup_when_primary_is_corrupt() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        let mut state = State::default();
        state.mark_seen("k1".into(), seen_entry("2026-11-28T09:00:00Z"));
        state.save(&path).unwrap(); // primary = state1 (no .bak yet)
        state.paused = true;
        state.save(&path).unwrap(); // .bak = state1, primary = state2
        std::fs::write(&path, "{corrupt").unwrap();
        let loaded = State::load(&path).unwrap();
        assert!(!loaded.paused);
        assert!(loaded.is_seen("k1"));
        assert_ne!(loaded, state); // the backup is the earlier snapshot
    }

    #[test]
    fn both_corrupt_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        std::fs::write(&path, "{corrupt").unwrap();
        let mut bak = path.as_os_str().to_os_string();
        bak.push(".bak");
        std::fs::write(path.with_file_name(bak), "{also corrupt").unwrap();
        let err = State::load(&path).unwrap_err();
        assert!(err.to_string().contains("state file"), "{err}");
    }

    #[test]
    fn prune_drops_old_seen_and_undo() {
        let now = rfc3339("2026-11-28T09:00:00Z");
        let mut state = State::default();
        state.mark_seen("old".into(), seen_entry("2026-08-20T09:00:00Z")); // ~100 days
        state.mark_seen("new".into(), seen_entry("2026-11-27T09:00:00Z")); // 1 day
        state.push_undo(undo_entry("u-old", "2026-08-20T09:00:01Z"));
        state.push_undo(undo_entry("u-new", "2026-11-27T09:00:01Z"));
        state.prune(now, 90);
        assert!(!state.is_seen("old"));
        assert!(state.is_seen("new"));
        assert!(state.take_undo("u-old").is_none());
        assert!(state.take_undo("u-new").is_some());
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn load_missing_file_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(State::load(&tmp.path().join("state.json")).is_err());
    }

    #[test]
    fn load_without_file_name_is_an_error_not_a_panic() {
        // No file name means no `.bak` companion to fall back to.
        assert!(State::load(Path::new("")).is_err());
    }

    #[test]
    fn load_rejects_wrong_version() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        let state = State {
            version: 2,
            ..Default::default()
        };
        state.save(&path).unwrap();
        // The backup is still version 2 as well, so recovery cannot help.
        let err = State::load(&path).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");
    }

    #[test]
    fn save_keeps_backup_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        let mut state = State::default();
        state.save(&path).unwrap();
        state.paused = true;
        state.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&path, &path.with_file_name("state.json.bak")] {
                let mode = std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{}", p.display());
            }
        }
    }

    #[test]
    fn prune_resets_stale_hourly_counter() {
        let now = rfc3339("2026-11-28T09:00:00Z");
        let mut state = State::default();
        state.counters.hour_started = "2026-08-20T09:00:00Z".into();
        state.counters.actions_this_hour = 7;
        state.prune(now, 90);
        assert_eq!(state.counters.actions_this_hour, 0);
        state.counters.hour_started = "2026-11-28T08:00:00Z".into();
        state.counters.actions_this_hour = 3;
        state.prune(now, 90);
        assert_eq!(state.counters.actions_this_hour, 3);
    }

    #[test]
    fn prune_keeps_entries_with_unparseable_timestamps() {
        let now = rfc3339("2026-11-28T09:00:00Z");
        let mut state = State::default();
        state.mark_seen("bad".into(), seen_entry("not a timestamp"));
        state.prune(now, 90);
        assert!(state.is_seen("bad"));
    }

    #[test]
    fn cursor_seen_and_undo_accessors() {
        let mut state = State::default();
        assert!(state.cursor("work/INBOX").is_none());
        assert!(!state.is_seen("k1"));
        state.set_cursor("work/INBOX".into(), 1, 10);
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 10);
        state.set_cursor("work/INBOX".into(), 1, 20); // replace
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 20);
        state.mark_seen("k1".into(), seen_entry("2026-11-28T09:00:00Z"));
        assert!(state.is_seen("k1"));
        state.record_actions("k1", &["a2".into(), "a3".into()]);
        assert_eq!(state.seen["k1"].action_ids, vec!["a1", "a2", "a3"]);
        state.record_actions("absent", &["a4".into()]); // no-op
        state.push_undo(undo_entry("u1", "2026-11-28T09:00:00Z"));
        state.push_undo(undo_entry("u2", "2026-11-28T09:00:01Z"));
        assert!(state.take_undo("nope").is_none());
        assert_eq!(state.take_undo("u1").unwrap().id, "u1");
        assert_eq!(state.undo.len(), 1);
        assert_eq!(state.take_undo("u2").unwrap().id, "u2");
        assert!(state.undo.is_empty());
    }

    #[test]
    fn attempts_are_spaced_so_a_ten_minute_outage_does_not_exhaust_them() {
        let mut state = State::default();
        let start = rfc3339("2026-11-28T09:00:00Z");
        let interval = Duration::minutes(5);
        assert_eq!(state.bump_attempt_if_due("k", start, interval), 1);
        assert_eq!(
            state.bump_attempt_if_due("k", start + Duration::minutes(1), interval),
            1
        );
        assert_eq!(
            state.bump_attempt_if_due("k", start + Duration::minutes(4), interval),
            1
        );
        assert_eq!(
            state.bump_attempt_if_due("k", start + Duration::minutes(6), interval),
            2
        );
        assert_eq!(
            state.bump_attempt_if_due("k", start + Duration::minutes(11), interval),
            3
        );
        assert!(
            state.attempts["k"] < 5,
            "ten minutes of outage must not exhaust the five-attempt cap"
        );
    }

    #[test]
    fn undo_move_round_trips_with_kind_tag() {
        let u = Undo::Move {
            account: "work".into(),
            folder: "Receipts".into(),
            uid: 7,
            dest_uid: 9001,
            uidvalidity: 1,
            to: "INBOX".into(),
        };
        let v = serde_json::to_value(&u).unwrap();
        assert_eq!(v["kind"], "move");
        assert_eq!(v["to"], "INBOX");
        assert_eq!(v["dest_uid"], 9001);
        assert_eq!(v["uidvalidity"], 1);
        let back: Undo = serde_json::from_value(v).unwrap();
        assert_eq!(back, u);
    }

    #[test]
    fn undo_flag_round_trips_with_kind_tag() {
        let u = Undo::Flag {
            account: "work".into(),
            folder: "INBOX".into(),
            uid: 7,
            uidvalidity: 1,
            flag: r"\Flagged".into(),
            add: true,
        };
        let v = serde_json::to_value(&u).unwrap();
        assert_eq!(v["kind"], "flag");
        assert_eq!(v["flag"], r"\Flagged");
        assert_eq!(v["add"], true);
        assert_eq!(v["uidvalidity"], 1);
        let back: Undo = serde_json::from_value(v).unwrap();
        assert_eq!(back, u);
    }

    #[test]
    fn undo_rejects_unknown_kind() {
        let v = serde_json::json!({
            "kind": "expunge",
            "account": "work",
            "folder": "INBOX",
            "uid": 7
        });
        assert!(serde_json::from_value::<Undo>(v).is_err());
    }

    #[test]
    fn old_undo_entries_without_new_fields_load_fail_safe() {
        // state.json written before UIDVALIDITY/dest_uid existed must still
        // parse; undo then refuses (0 != actual UIDVALIDITY) instead of
        // moving a possibly unrelated UID.
        let old_move = serde_json::json!({
            "kind": "move",
            "account": "work",
            "folder": "Receipts",
            "uid": 7,
            "to": "INBOX"
        });
        match serde_json::from_value::<Undo>(old_move).unwrap() {
            Undo::Move {
                dest_uid,
                uidvalidity,
                ..
            } => {
                assert_eq!(dest_uid, 0);
                assert_eq!(uidvalidity, 0);
            }
            other => panic!("unexpected undo: {other:?}"),
        }
        let old_flag = serde_json::json!({
            "kind": "flag",
            "account": "work",
            "folder": "INBOX",
            "uid": 7,
            "flag": "\\Flagged",
            "add": true
        });
        match serde_json::from_value::<Undo>(old_flag).unwrap() {
            Undo::Flag { uidvalidity, .. } => assert_eq!(uidvalidity, 0),
            other => panic!("unexpected undo: {other:?}"),
        }
    }
}
