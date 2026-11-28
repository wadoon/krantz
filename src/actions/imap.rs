//! `imap.*` actions (design spec §10): move, copy, flag, unflag, seen and
//! trash, executed UID-scoped on the account's single session.
//!
//! No global `EXPUNGE` is ever issued: the [`MailSource`] trait does not
//! even offer one, and `move_uid` itself only ever performs UID-scoped
//! steps (copy, store `\Deleted`, targeted expunge, or `UID MOVE`).
//!
//! `imap.move` and `imap.trash` are undoable: the outcome carries an
//! [`UndoEntry`] whose reverse move targets the message's source folder
//! (`Undo::Move { to: source }`). A move assigns a new destination UID, so
//! the entry records that UID (resolved by Message-ID) and the destination
//! mailbox's UIDVALIDITY; `undo` selects the destination folder, verifies the
//! UIDVALIDITY, and moves the destination UID back. Every `imap.*` action
//! first selects the message's own folder and verifies its UIDVALIDITY, so an
//! approved action can never hit the same UID in whatever folder the session
//! last had selected. `imap.flag`/`imap.unflag` are recorded as `Undo::Flag`
//! with the inverse `add` value and the mailbox UIDVALIDITY (spec §10).
//! `imap.copy` has no undo, and `imap.seen` is not undone automatically.
//! Non-IMAP actions are skipped with a reason, for the dispatcher to route.
//!
//! Produced interface for the later tasks (daemon): not read by the binary
//! yet.
#![allow(dead_code)]

use chrono::{SecondsFormat, Utc};
use serde_json::json;
use sha2::Digest;

use crate::actions::Outcome;
use crate::config::Config;
use crate::imapx::MailSource;
use crate::model::{Action, MessageRef};
use crate::store::queue::new_id;
use crate::store::state::{Undo, UndoEntry};
use anyhow::{Context, Result};

/// Execute one `imap.*` action on `msg` via `mail`.
///
/// `cfg` provides the account's `trash_folder` for `imap.trash`. The
/// returned [`Outcome::Done`] detail is audit-safe (uid, folder, flag —
/// never a body or a secret).
pub fn execute_imap(
    action: &Action,
    msg: &MessageRef,
    mail: &mut dyn MailSource,
    cfg: &Config,
) -> Result<Outcome> {
    match action {
        Action::ImapMove { folder } => {
            select_message_folder(mail, msg)?;
            let reverse = move_msg(mail, msg, folder)?;
            Ok(move_done(msg, folder, action.name(), reverse))
        }
        Action::ImapTrash => {
            let trash = trash_folder(cfg, &msg.account)?;
            select_message_folder(mail, msg)?;
            let reverse = move_msg(mail, msg, &trash)?;
            Ok(move_done(msg, &trash, action.name(), reverse))
        }
        Action::ImapCopy { folder } => {
            select_message_folder(mail, msg)?;
            mail.copy_uid(msg.uid, folder)
                .with_context(|| format!("copying uid {} to {folder:?}", msg.uid))
                .map(|()| Outcome::Done {
                    undo: None,
                    detail: json!({ "uid": msg.uid, "folder": folder }),
                })
        }
        Action::ImapFlag { flag } => {
            select_message_folder(mail, msg)?;
            store_flag_undo(mail, msg, flag, true, action.name())
        }
        Action::ImapUnflag { flag } => {
            select_message_folder(mail, msg)?;
            store_flag_undo(mail, msg, flag, false, action.name())
        }
        Action::ImapSeen { value } => {
            select_message_folder(mail, msg)?;
            store_flag(mail, msg, "\\Seen", *value)
        }
        // Calendar, notify and command actions are executed by their own
        // executors (integration batch); this one declines them. The arm
        // lists them explicitly so a new `Action` variant cannot slip
        // through as a silent skip.
        Action::CalendarTentativeHold { .. }
        | Action::CalendarCreateEvent
        | Action::Notify { .. }
        | Action::Command { .. } => Ok(Outcome::Skipped {
            reason: "not an IMAP action".into(),
        }),
    }
}

/// Select the message's own folder before any UID-scoped operation: the
/// session keeps whatever folder it last selected, and a UID only means
/// something inside one mailbox. A changed UIDVALIDITY means the mailbox was
/// reset/rebuilt and the UID may name an unrelated message.
fn select_message_folder(mail: &mut dyn MailSource, msg: &MessageRef) -> Result<()> {
    let uidvalidity = mail
        .select(&msg.folder)
        .with_context(|| format!("selecting {:?} for uid {}", msg.folder, msg.uid))?;
    if uidvalidity != msg.uidvalidity {
        anyhow::bail!(
            "mailbox was reset: {:?} UIDVALIDITY changed from {} to {}; refusing uid {}",
            msg.folder,
            msg.uidvalidity,
            uidvalidity,
            msg.uid
        );
    }
    Ok(())
}

/// The outcome of a completed move.
///
/// A successful side effect is never reported as a failure: when the
/// destination UID cannot be resolved (a message without a usable
/// Message-ID, or a transient search error), the move still reports
/// [`Outcome::Done`] with no undo and an audit-safe reason.
fn move_done(msg: &MessageRef, dest: &str, action_name: &str, reverse: Option<Undo>) -> Outcome {
    match reverse {
        Some(reverse) => Outcome::Done {
            undo: Some(undo_entry(msg, action_name, reverse)),
            detail: json!({ "uid": msg.uid, "folder": dest }),
        },
        None => Outcome::Done {
            undo: None,
            detail: json!({
                "uid": msg.uid,
                "folder": dest,
                "undo_unavailable": "moved, undo unavailable",
            }),
        },
    }
}

/// Move `msg`'s UID to `dest` and, when possible, resolve the UID the
/// destination assigned for the reverse move.
///
/// Only the move itself can fail this function. A copy/move assigns a new UID
/// in the destination, so the reverse move must target that UID, never the
/// source UID (which may name another message there). If the destination
/// UID cannot be resolved — a synthesized Message-ID matches nothing, or the
/// post-move search has a transient error — the completed move stands and
/// `None` is returned; losing undo is preferable to failing a side effect
/// that already happened.
fn move_msg(mail: &mut dyn MailSource, msg: &MessageRef, dest: &str) -> Result<Option<Undo>> {
    mail.move_uid(msg.uid, dest)
        .with_context(|| format!("moving uid {} of {} to {dest:?}", msg.uid, msg.message_id))?;
    match resolve_moved_uid(mail, msg, dest) {
        Ok(undo) => Ok(Some(undo)),
        Err(err) => {
            log::warn!(
                "moved uid {} to {dest:?}, but resolving the destination uid failed: \
                 {err:#}; moved, undo unavailable",
                msg.uid
            );
            Ok(None)
        }
    }
}

/// Resolve the destination UID and UIDVALIDITY after a successful move.
fn resolve_moved_uid(mail: &mut dyn MailSource, msg: &MessageRef, dest: &str) -> Result<Undo> {
    let uidvalidity = mail
        .select(dest)
        .with_context(|| format!("selecting destination {dest:?} after the move"))?;
    let dest_uid = mail
        .find_uid_by_message_id(dest, &msg.message_id)
        .with_context(|| {
            format!(
                "resolving the destination uid of Message-ID {:?} in {dest:?}",
                msg.message_id
            )
        })?
        .with_context(|| {
            format!(
                "no message with Message-ID {:?} is in {dest:?}",
                msg.message_id
            )
        })?;
    Ok(Undo::Move {
        account: msg.account.clone(),
        folder: dest.to_string(),
        uid: msg.uid,
        dest_uid,
        uidvalidity,
        to: msg.folder.clone(),
    })
}

/// Store (or clear) `flag` on `msg`'s UID without an undo entry.
///
/// Used only by `imap.seen`, which is not undone automatically (spec §10).
fn store_flag(
    mail: &mut dyn MailSource,
    msg: &MessageRef,
    flag: &str,
    add: bool,
) -> Result<Outcome> {
    mail.store_flag(msg.uid, flag, add)
        .with_context(|| format!("storing flag {flag:?} on uid {} (add = {add})", msg.uid))
        .map(|()| Outcome::Done {
            undo: None,
            detail: json!({ "uid": msg.uid, "flag": flag, "add": add }),
        })
}

/// Store (or clear) `flag` on `msg`'s UID and record its inverse as an undo
/// entry: `Undo::Flag { add: !add }` (spec §10: flag/unflag are reversible
/// by the inverse operation).
fn store_flag_undo(
    mail: &mut dyn MailSource,
    msg: &MessageRef,
    flag: &str,
    add: bool,
    action_name: &str,
) -> Result<Outcome> {
    mail.store_flag(msg.uid, flag, add)
        .with_context(|| format!("storing flag {flag:?} on uid {} (add = {add})", msg.uid))?;
    let undo = undo_entry(
        msg,
        action_name,
        Undo::Flag {
            account: msg.account.clone(),
            folder: msg.folder.clone(),
            uid: msg.uid,
            uidvalidity: msg.uidvalidity,
            flag: flag.to_string(),
            add: !add,
        },
    );
    Ok(Outcome::Done {
        undo: Some(undo),
        detail: json!({ "uid": msg.uid, "flag": flag, "add": add }),
    })
}

/// The account's configured trash folder (spec §10: trash moves, never
/// hard-deletes).
fn trash_folder(cfg: &Config, account: &str) -> Result<String> {
    cfg.accounts
        .get(account)
        .map(|a| a.trash_folder.clone())
        .ok_or_else(|| anyhow::anyhow!("no [account.{account}] table configured"))
}

/// The undo entry for one executed action: a fresh entry id, the stable
/// per-(message, action) action id, and the given reverse operation.
fn undo_entry(msg: &MessageRef, action_name: &str, reverse: Undo) -> UndoEntry {
    UndoEntry {
        id: new_id(),
        action_id: action_id(msg, action_name),
        action: action_name.to_string(),
        reverse,
        at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
    }
}

/// A stable id for one action on one message: the first 16 hex chars of
/// `sha256(account|message-id|action|uid)`, so re-executing the same action
/// (crash reconciliation, approval re-run) produces the same id.
fn action_id(msg: &MessageRef, action_name: &str) -> String {
    let digest = sha2::Sha256::digest(format!(
        "{}|{}|{}|{}",
        msg.account, msg.message_id, action_name, msg.uid
    ));
    hex::encode(&digest[..8])
}

/// Reverse one recorded undo entry on `mail`.
///
/// The session may have any folder selected, so the entry's folder — where
/// the message currently lives — is selected before the inverse operation,
/// and its UIDVALIDITY must still match the recorded one (a reset mailbox
/// reuses UIDs for unrelated messages). A "UID not found" from the server
/// (the message was deleted, or the folder was reset) becomes a clear error
/// naming the uid and folder; every other error passes through.
pub fn undo(entry: &UndoEntry, mail: &mut dyn MailSource) -> Result<()> {
    match &entry.reverse {
        Undo::Move {
            account: _,
            folder,
            uid,
            dest_uid,
            uidvalidity,
            to,
        } => {
            select_for_undo(mail, entry, folder, *uidvalidity, *uid)?;
            mail.move_uid(*dest_uid, to)
                .map_err(|err| {
                    if is_uid_not_found(&err) {
                        anyhow::anyhow!(
                            "cannot undo {} of uid {dest_uid} in {folder:?}: the uid no longer \
                             exists there (the message was deleted, or the folder was reset)",
                            entry.action
                        )
                    } else {
                        err
                    }
                })
                .with_context(|| {
                    format!(
                        "undoing {} for uid {uid} (destination uid {dest_uid}) in {} -> {}",
                        entry.action, folder, to
                    )
                })
        }
        Undo::Flag {
            account: _,
            folder,
            uid,
            uidvalidity,
            flag,
            add,
        } => {
            select_for_undo(mail, entry, folder, *uidvalidity, *uid)?;
            mail.store_flag(*uid, flag, *add).with_context(|| {
                format!(
                    "undoing {} for uid {} in {folder:?}: storing flag {flag:?} (add = {add})",
                    entry.action, uid
                )
            })
        }
    }
}

/// The inverse operation must run on the folder where the message currently
/// lives (`entry.reverse.folder`): the session's current selection is
/// unknown here, so select it first and verify it is still the same mailbox.
fn select_for_undo(
    mail: &mut dyn MailSource,
    entry: &UndoEntry,
    folder: &str,
    expected_uidvalidity: u32,
    uid: u32,
) -> Result<()> {
    let actual = mail.select(folder).with_context(|| {
        format!(
            "selecting {folder:?} to undo {} for uid {uid}",
            entry.action
        )
    })?;
    if actual != expected_uidvalidity {
        anyhow::bail!(
            "mailbox was reset: {folder:?} UIDVALIDITY changed from {expected_uidvalidity} to \
             {actual}; refusing to undo {} for uid {uid}",
            entry.action
        );
    }
    Ok(())
}

/// Whether the error or its source chain reports a missing UID (a server
/// "UID not found" style response).
fn is_uid_not_found(err: &anyhow::Error) -> bool {
    if err.to_string().to_ascii_lowercase().contains("not found") {
        return true;
    }
    let mut link = err.source();
    while let Some(e) = link {
        if e.to_string().to_ascii_lowercase().contains("not found") {
            return true;
        }
        link = e.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::actions::Outcome;
    use crate::config::Config;
    use crate::imapx::{Capabilities, MailSource};
    use crate::model::{Action, MessageRef, Urgency};
    use crate::store::state::{Undo, UndoEntry};

    use super::*;

    // --- fakes ---

    /// A `MailSource` that records every call.
    ///
    /// `move_uid` models the `ImapSession` fallback (no `MOVE` capability):
    /// copy, store `+\Deleted`, targeted expunge — never a global
    /// `EXPUNGE` (the trait has no such method).
    struct FakeMail {
        calls: Vec<String>,
        /// When set, `move_uid` fails with this message instead of moving.
        move_error: Option<String>,
        /// Per-folder UIDVALIDITY; absent folders report 1.
        uidvalidity: std::collections::BTreeMap<String, u32>,
        /// The UID `find_uid_by_message_id` resolves in the destination.
        dest_uid: Option<u32>,
        /// When set, `find_uid_by_message_id` fails with this message.
        find_error: Option<String>,
    }

    impl FakeMail {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                move_error: None,
                uidvalidity: std::collections::BTreeMap::new(),
                dest_uid: Some(9001),
                find_error: None,
            }
        }

        fn with_uidvalidity(mut self, folder: &str, uidvalidity: u32) -> Self {
            self.uidvalidity.insert(folder.to_string(), uidvalidity);
            self
        }
    }

    impl MailSource for FakeMail {
        fn list(&mut self) -> Result<Vec<String>> {
            Ok(vec!["INBOX".to_string()])
        }

        fn select(&mut self, folder: &str) -> Result<u32> {
            self.calls.push(format!("select {folder}"));
            Ok(self.uidvalidity.get(folder).copied().unwrap_or(1))
        }

        fn search_new(&mut self, last_uid: u32) -> Result<Vec<u32>> {
            self.calls.push(format!("search_new {last_uid}"));
            Ok(Vec::new())
        }

        fn search_since(&mut self, days: u32) -> Result<Vec<u32>> {
            self.calls.push(format!("search_since {days}"));
            Ok(Vec::new())
        }

        fn fetch(&mut self, uid: u32, max_bytes: usize) -> Result<Vec<u8>> {
            self.calls.push(format!("fetch {uid} {max_bytes}"));
            Ok(Vec::new())
        }

        fn move_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
            if let Some(err) = self.move_error.clone() {
                self.calls.push(format!("move {uid} -> {dest} FAILED"));
                return Err(anyhow::anyhow!(err));
            }
            self.calls.push(format!("copy {uid} -> {dest}"));
            self.calls.push(format!("store {uid} +\\Deleted"));
            self.calls.push(format!("expunge {uid}"));
            Ok(())
        }

        fn copy_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
            self.calls.push(format!("copy {uid} -> {dest}"));
            Ok(())
        }

        fn store_flag(&mut self, uid: u32, flag: &str, add: bool) -> Result<()> {
            let op = if add { "+" } else { "-" };
            self.calls.push(format!("store {uid} {op}{flag}"));
            Ok(())
        }

        fn expunge_uid(&mut self, uid: u32) -> Result<()> {
            self.calls.push(format!("expunge {uid}"));
            Ok(())
        }

        fn contains(&mut self, folder: &str, message_id: &str) -> Result<bool> {
            self.calls.push(format!("contains {folder} {message_id}"));
            Ok(false)
        }

        fn find_uid_by_message_id(
            &mut self,
            folder: &str,
            message_id: &str,
        ) -> Result<Option<u32>> {
            self.calls.push(format!("find {folder} {message_id}"));
            if let Some(err) = &self.find_error {
                anyhow::bail!("{err}");
            }
            Ok(self.dest_uid)
        }

        fn caps(&self) -> Capabilities {
            Capabilities {
                move_: false,
                uidplus: true,
                idle: false,
            }
        }
    }

    // --- fixtures ---

    const CONFIG_TOML: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:0/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"
username = "me@example.org"
password_cmd = ["true"]
watch = ["INBOX"]
trash_folder = "Trash"

[notify]
backend = "none"

[limits]
"#;

    fn cfg() -> Config {
        Config::parse(CONFIG_TOML).unwrap()
    }

    fn msg() -> MessageRef {
        MessageRef {
            account: "work".into(),
            folder: "INBOX".into(),
            uid: 4711,
            uidvalidity: 1,
            message_id: "m1@example.org".into(),
        }
    }

    fn move_undo_entry() -> UndoEntry {
        UndoEntry {
            id: "u1".into(),
            action_id: "a1".into(),
            action: "imap.move".into(),
            reverse: Undo::Move {
                account: "work".into(),
                folder: "Receipts".into(),
                uid: 4711,
                dest_uid: 4711,
                uidvalidity: 1,
                to: "INBOX".into(),
            },
            at: "2026-11-28T09:00:01Z".into(),
        }
    }

    fn flag_undo_entry(add: bool) -> UndoEntry {
        UndoEntry {
            id: "u2".into(),
            action_id: "a2".into(),
            action: "imap.flag".into(),
            reverse: Undo::Flag {
                account: "work".into(),
                folder: "INBOX".into(),
                uid: 4711,
                uidvalidity: 1,
                flag: r"\Flagged".into(),
                add,
            },
            at: "2026-11-28T09:00:02Z".into(),
        }
    }

    // --- brief tests ---

    #[test]
    fn move_uses_copy_store_expunge_in_order() {
        let mut mail = FakeMail::new();
        let outcome = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Done { .. }));
        assert_eq!(
            mail.calls,
            vec![
                "select INBOX",
                "copy 4711 -> Receipts",
                "store 4711 +\\Deleted",
                "expunge 4711",
                "select Receipts",
                "find Receipts m1@example.org"
            ]
        );
    }

    #[test]
    fn move_never_calls_global_expunge() {
        // The MailSource trait has no global-expunge method, so no executor
        // can issue one (a compile-time guarantee); this additionally pins
        // the recorded sequence to the three UID-scoped steps, nothing else.
        let mut mail = FakeMail::new();
        let _ = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        let move_steps: Vec<&String> = mail
            .calls
            .iter()
            .filter(|c| {
                c.starts_with("copy ") || c.starts_with("store ") || c.starts_with("expunge")
            })
            .collect();
        assert_eq!(
            move_steps,
            vec![
                "copy 4711 -> Receipts",
                "store 4711 +\\Deleted",
                "expunge 4711"
            ]
        );
        assert!(
            !mail.calls.iter().any(|c| c == "expunge" || c == "EXPUNGE"),
            "calls: {:?}",
            mail.calls
        );
    }

    #[test]
    fn expunge_targets_only_the_uid() {
        let mut mail = FakeMail::new();
        let _ = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        let expunges: Vec<&String> = mail
            .calls
            .iter()
            .filter(|c| c.starts_with("expunge"))
            .collect();
        assert_eq!(expunges, vec!["expunge 4711"]);
    }

    #[test]
    fn trash_moves_to_configured_folder() {
        let mut mail = FakeMail::new();
        let outcome = execute_imap(&Action::ImapTrash, &msg(), &mut mail, &cfg()).unwrap();
        assert_eq!(
            mail.calls,
            vec![
                "select INBOX",
                "copy 4711 -> Trash",
                "store 4711 +\\Deleted",
                "expunge 4711",
                "select Trash",
                "find Trash m1@example.org"
            ]
        );
        match outcome {
            Outcome::Done { undo: Some(u), .. } => {
                assert_eq!(
                    u.reverse,
                    Undo::Move {
                        account: "work".into(),
                        folder: "Trash".into(),
                        uid: 4711,
                        dest_uid: 9001,
                        uidvalidity: 1,
                        to: "INBOX".into(),
                    }
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn move_produces_reverse_undo() {
        let mut mail = FakeMail::new();
        let outcome = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        match outcome {
            Outcome::Done {
                undo: Some(entry), ..
            } => {
                assert_eq!(entry.action, "imap.move");
                assert_eq!(
                    entry.reverse,
                    Undo::Move {
                        account: "work".into(),
                        folder: "Receipts".into(),
                        uid: 4711,
                        dest_uid: 9001,
                        uidvalidity: 1,
                        to: "INBOX".into(),
                    }
                );
                // A fresh 16-byte hex entry id, a stable 16-hex action id,
                // and an RFC 3339 timestamp.
                assert_eq!(entry.id.len(), 32);
                assert_eq!(entry.action_id.len(), 16);
                assert!(chrono::DateTime::parse_from_rfc3339(&entry.at).is_ok());
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn flag_and_unflag_are_inverse() {
        let mut mail = FakeMail::new();
        let flag = r"\Flagged";
        let _ = execute_imap(
            &Action::ImapFlag { flag: flag.into() },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        let _ = execute_imap(
            &Action::ImapUnflag { flag: flag.into() },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        assert_eq!(
            mail.calls,
            vec![
                "select INBOX".to_string(),
                format!("store 4711 +{flag}"),
                "select INBOX".to_string(),
                format!("store 4711 -{flag}")
            ]
        );
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn copy_has_no_undo() {
        let mut mail = FakeMail::new();
        let outcome = execute_imap(
            &Action::ImapCopy {
                folder: "Archive".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        assert_eq!(mail.calls, vec!["select INBOX", "copy 4711 -> Archive"]);
        assert!(
            matches!(outcome, Outcome::Done { undo: None, .. }),
            "{outcome:?}"
        );
    }

    #[test]
    fn seen_action_stores_the_seen_flag_without_undo() {
        let mut mail = FakeMail::new();
        let outcome =
            execute_imap(&Action::ImapSeen { value: true }, &msg(), &mut mail, &cfg()).unwrap();
        assert_eq!(mail.calls, vec!["select INBOX", r"store 4711 +\Seen"]);
        // imap.seen is never undone automatically (spec §10).
        assert!(
            matches!(outcome, Outcome::Done { undo: None, .. }),
            "{outcome:?}"
        );
        let outcome = execute_imap(
            &Action::ImapSeen { value: false },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        assert_eq!(
            mail.calls,
            vec![
                "select INBOX",
                r"store 4711 +\Seen",
                "select INBOX",
                r"store 4711 -\Seen"
            ]
        );
        assert!(
            matches!(outcome, Outcome::Done { undo: None, .. }),
            "{outcome:?}"
        );
    }

    #[test]
    fn non_imap_actions_are_skipped_without_side_effects() {
        let mut mail = FakeMail::new();
        let actions = [
            Action::CalendarCreateEvent,
            Action::CalendarTentativeHold {
                duration_minutes: 30,
            },
            Action::Notify {
                urgency: Urgency::Normal,
            },
            Action::Command {
                name: "cleanup".into(),
            },
        ];
        for action in &actions {
            let outcome = execute_imap(action, &msg(), &mut mail, &cfg()).unwrap();
            assert_eq!(
                outcome,
                Outcome::Skipped {
                    reason: "not an IMAP action".into(),
                }
            );
        }
        assert!(mail.calls.is_empty(), "calls: {:?}", mail.calls);
    }

    #[test]
    fn undo_moves_the_message_back_to_the_source_folder() {
        let mut mail = FakeMail::new();
        undo(&move_undo_entry(), &mut mail).unwrap();
        // The folder the message lives in is selected before the move: a
        // real session may have any other folder selected.
        assert_eq!(
            mail.calls,
            vec![
                "select Receipts",
                "copy 4711 -> INBOX",
                "store 4711 +\\Deleted",
                "expunge 4711"
            ]
        );
    }

    #[test]
    fn flag_produces_inverse_undo() {
        let mut mail = FakeMail::new();
        let outcome = execute_imap(
            &Action::ImapFlag {
                flag: r"\Flagged".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        match outcome {
            Outcome::Done {
                undo: Some(entry), ..
            } => {
                // Adding the flag is reversed by removing it.
                assert_eq!(
                    entry.reverse,
                    Undo::Flag {
                        account: "work".into(),
                        folder: "INBOX".into(),
                        uid: 4711,
                        uidvalidity: 1,
                        flag: r"\Flagged".into(),
                        add: false,
                    }
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn unflag_produces_inverse_undo() {
        let mut mail = FakeMail::new();
        let outcome = execute_imap(
            &Action::ImapUnflag {
                flag: r"\Flagged".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        match outcome {
            Outcome::Done {
                undo: Some(entry), ..
            } => {
                // Removing the flag is reversed by adding it back.
                assert_eq!(
                    entry.reverse,
                    Undo::Flag {
                        account: "work".into(),
                        folder: "INBOX".into(),
                        uid: 4711,
                        uidvalidity: 1,
                        flag: r"\Flagged".into(),
                        add: true,
                    }
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn undo_of_flag_is_select_then_store_flag() {
        let mut mail = FakeMail::new();
        // The inverse of adding the flag: select the folder, remove it.
        undo(&flag_undo_entry(false), &mut mail).unwrap();
        assert_eq!(mail.calls, vec!["select INBOX", r"store 4711 -\Flagged"]);
        // The inverse of removing the flag: select the folder, add it back.
        undo(&flag_undo_entry(true), &mut mail).unwrap();
        assert_eq!(
            mail.calls,
            vec![
                "select INBOX",
                r"store 4711 -\Flagged",
                "select INBOX",
                r"store 4711 +\Flagged"
            ]
        );
    }

    #[test]
    fn undo_of_a_missing_uid_is_a_clear_error() {
        let mut mail = FakeMail::new();
        mail.move_error = Some("NO (UID not found)".into());
        let err = format!("{:#}", undo(&move_undo_entry(), &mut mail).unwrap_err());
        // The raw server text is translated into a clear, actionable error.
        assert!(err.contains("4711"), "{err}");
        assert!(err.contains("Receipts"), "{err}");
        assert!(err.contains("no longer"), "{err}");
    }

    #[test]
    fn move_action_id_is_stable_across_runs() {
        let mut a = FakeMail::new();
        let mut b = FakeMail::new();
        let action = Action::ImapMove {
            folder: "Receipts".into(),
        };
        let o1 = execute_imap(&action, &msg(), &mut a, &cfg()).unwrap();
        let o2 = execute_imap(&action, &msg(), &mut b, &cfg()).unwrap();
        match (o1, o2) {
            (Outcome::Done { undo: Some(e1), .. }, Outcome::Done { undo: Some(e2), .. }) => {
                // The same action on the same message re-executes
                // idempotently: same action_id, fresh entry id.
                assert_eq!(e1.action_id, e2.action_id);
                assert_ne!(e1.id, e2.id);
            }
            _ => panic!("expected Done with undo"),
        }
    }

    #[test]
    fn trash_without_a_configured_account_is_an_error() {
        let mut mail = FakeMail::new();
        let mut config = cfg();
        config.accounts.remove("work");
        let err = execute_imap(&Action::ImapTrash, &msg(), &mut mail, &config).unwrap_err();
        assert!(err.to_string().contains("work"), "{err}");
        assert!(mail.calls.is_empty(), "calls: {:?}", mail.calls);
    }

    // --- correctness-review regressions ---

    #[test]
    fn action_selects_the_messages_own_folder_first() {
        // The session may still have `INBOX` selected from the previous
        // message; an approved action on a message in `Archive` must select
        // `Archive` before touching its UID.
        let mut mail = FakeMail::new().with_uidvalidity("Archive", 2);
        let mut m = msg();
        m.folder = "Archive".into();
        m.uidvalidity = 2;
        let outcome =
            execute_imap(&Action::ImapSeen { value: true }, &m, &mut mail, &cfg()).unwrap();
        assert!(matches!(outcome, Outcome::Done { .. }));
        assert_eq!(
            mail.calls,
            vec!["select Archive", r"store 4711 +\Seen"],
            "the message's folder must be selected before the UID operation"
        );
    }

    #[test]
    fn action_refuses_a_reset_mailbox() {
        let mut mail = FakeMail::new().with_uidvalidity("INBOX", 99);
        let err = execute_imap(&Action::ImapSeen { value: true }, &msg(), &mut mail, &cfg())
            .unwrap_err()
            .to_string();
        assert!(err.contains("INBOX"), "{err}");
        assert!(err.contains("mailbox was reset"), "{err}");
        assert_eq!(mail.calls, vec!["select INBOX"]);
    }

    #[test]
    fn undo_moves_the_destination_uid_not_the_source_uid() {
        // Source UID 4711 becomes UID 9001 in Receipts. Undoing with 4711
        // would move an unrelated message that happens to own that UID.
        let mut mail = FakeMail::new();
        mail.dest_uid = Some(9001);
        let outcome = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .unwrap();
        let entry = match outcome {
            Outcome::Done {
                undo: Some(entry), ..
            } => entry,
            other => panic!("unexpected outcome: {other:?}"),
        };
        match &entry.reverse {
            Undo::Move {
                uid,
                dest_uid,
                uidvalidity,
                ..
            } => {
                assert_eq!(*uid, 4711, "the source UID is kept for diagnostics");
                assert_eq!(*dest_uid, 9001, "the destination UID must be recorded");
                assert_eq!(*uidvalidity, 1);
            }
            other => panic!("unexpected reverse: {other:?}"),
        }

        mail.calls.clear();
        undo(&entry, &mut mail).unwrap();
        assert_eq!(
            mail.calls,
            vec![
                "select Receipts",
                "copy 9001 -> INBOX",
                "store 9001 +\\Deleted",
                "expunge 9001"
            ],
            "undo must move the destination UID 9001, not the source UID 4711"
        );
    }

    #[test]
    fn undo_refuses_a_reset_destination_mailbox() {
        let mut mail = FakeMail::new().with_uidvalidity("Receipts", 42);
        let err = format!("{:#}", undo(&move_undo_entry(), &mut mail).unwrap_err());
        assert!(err.contains("Receipts"), "{err}");
        assert!(err.contains("mailbox was reset"), "{err}");
        assert_eq!(mail.calls, vec!["select Receipts"]);
    }

    #[test]
    fn move_with_a_synthesized_message_id_succeeds_without_undo() {
        // A message without a Message-ID header gets a synthesized
        // `sha256:...` id; the destination cannot be searched by it.
        let mut mail = FakeMail::new();
        mail.dest_uid = None;
        let mut m = msg();
        m.message_id = "sha256:0123456789abcdef".into();

        let outcome = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &m,
            &mut mail,
            &cfg(),
        )
        .expect("a completed move must not be reported as a failure");

        match outcome {
            Outcome::Done { undo: None, detail } => {
                assert_eq!(detail["undo_unavailable"], "moved, undo unavailable");
                assert_eq!(detail["folder"], "Receipts");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(
            mail.calls.iter().any(|c| c == "copy 4711 -> Receipts"),
            "the move itself must have run: {:?}",
            mail.calls
        );
    }

    #[test]
    fn move_with_a_transient_lookup_error_succeeds_without_undo() {
        let mut mail = FakeMail::new();
        mail.find_error = Some("SEARCH failed: connection reset".into());

        let outcome = execute_imap(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut mail,
            &cfg(),
        )
        .expect("a failed post-move lookup must not fail the completed move");

        assert!(
            matches!(outcome, Outcome::Done { undo: None, .. }),
            "{outcome:?}"
        );
        assert!(
            mail.calls.iter().any(|c| c == "copy 4711 -> Receipts"),
            "the move itself must have run: {:?}",
            mail.calls
        );
    }

    #[test]
    fn undo_of_a_flag_refuses_a_reset_mailbox() {
        let mut mail = FakeMail::new().with_uidvalidity("INBOX", 42);
        let err = format!(
            "{:#}",
            undo(&flag_undo_entry(false), &mut mail).unwrap_err()
        );
        assert!(err.contains("INBOX"), "{err}");
        assert!(err.contains("mailbox was reset"), "{err}");
        assert_eq!(mail.calls, vec!["select INBOX"]);
    }
}
