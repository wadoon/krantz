//! `imap.*` actions (design spec §10): move, copy, flag, unflag, seen and
//! trash, executed UID-scoped on the account's single session.
//!
//! No global `EXPUNGE` is ever issued: the [`MailSource`] trait does not
//! even offer one, and `move_uid` itself only ever performs UID-scoped
//! steps (copy, store `\Deleted`, targeted expunge, or `UID MOVE`).
//!
//! `imap.move` and `imap.trash` are undoable: the outcome carries an
//! [`UndoEntry`] whose reverse move targets the message's source folder
//! (`Undo::Move { to: source }`). `imap.flag`/`imap.unflag` are recorded as
//! `Undo::Flag` with the inverse `add` value (spec §10). `imap.copy` has no
//! undo, and `imap.seen` is not undone automatically. `undo` selects the
//! entry's folder before the inverse operation, since the session's current
//! selection is unknown. Non-IMAP actions are skipped with a reason, for
//! the dispatcher to route.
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
        Action::ImapMove { folder } => move_msg(mail, msg, folder).map(|()| Outcome::Done {
            undo: Some(move_undo(msg, folder, action.name())),
            detail: json!({ "uid": msg.uid, "folder": folder }),
        }),
        Action::ImapTrash => {
            let trash = trash_folder(cfg, &msg.account)?;
            move_msg(mail, msg, &trash).map(|()| Outcome::Done {
                undo: Some(move_undo(msg, &trash, action.name())),
                detail: json!({ "uid": msg.uid, "folder": trash }),
            })
        }
        Action::ImapCopy { folder } => mail
            .copy_uid(msg.uid, folder)
            .with_context(|| format!("copying uid {} to {folder:?}", msg.uid))
            .map(|()| Outcome::Done {
                undo: None,
                detail: json!({ "uid": msg.uid, "folder": folder }),
            }),
        Action::ImapFlag { flag } => store_flag_undo(mail, msg, flag, true, action.name()),
        Action::ImapUnflag { flag } => store_flag_undo(mail, msg, flag, false, action.name()),
        Action::ImapSeen { value } => store_flag(mail, msg, "\\Seen", *value),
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

/// Move `msg`'s UID to `dest` via the UID-scoped `move_uid`.
fn move_msg(mail: &mut dyn MailSource, msg: &MessageRef, dest: &str) -> Result<()> {
    mail.move_uid(msg.uid, dest)
        .with_context(|| format!("moving uid {} of {} to {dest:?}", msg.uid, msg.message_id))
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

/// The undo entry for a move: the reverse move targets the message's source
/// folder (`Undo::Move { to: source }`, spec §10/§12).
fn move_undo(msg: &MessageRef, dest: &str, action_name: &str) -> UndoEntry {
    undo_entry(
        msg,
        action_name,
        Undo::Move {
            account: msg.account.clone(),
            folder: dest.to_string(),
            uid: msg.uid,
            to: msg.folder.clone(),
        },
    )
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
/// the message currently lives — is selected before the inverse operation.
/// A "UID not found" from the server (the message was deleted, or the
/// folder was reset) becomes a clear error naming the uid and folder;
/// every other error passes through.
pub fn undo(entry: &UndoEntry, mail: &mut dyn MailSource) -> Result<()> {
    match &entry.reverse {
        Undo::Move {
            account: _,
            folder,
            uid,
            to,
        } => {
            select_for_undo(mail, entry, folder, *uid)?;
            mail.move_uid(*uid, to)
                .map_err(|err| {
                    if is_uid_not_found(&err) {
                        anyhow::anyhow!(
                            "cannot undo {} of uid {uid} in {folder:?}: the uid no longer \
                             exists there (the message was deleted, or the folder was reset)",
                            entry.action
                        )
                    } else {
                        err
                    }
                })
                .with_context(|| {
                    format!(
                        "undoing {} for uid {} in {} -> {}",
                        entry.action, uid, folder, to
                    )
                })
        }
        Undo::Flag {
            account: _,
            folder,
            uid,
            flag,
            add,
        } => {
            select_for_undo(mail, entry, folder, *uid)?;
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
/// unknown here, so select it first. The returned UIDVALIDITY is discarded:
/// undo does not record a cursor.
fn select_for_undo(
    mail: &mut dyn MailSource,
    entry: &UndoEntry,
    folder: &str,
    uid: u32,
) -> Result<()> {
    mail.select(folder).map(|_| ()).with_context(|| {
        format!(
            "selecting {folder:?} to undo {} for uid {uid}",
            entry.action
        )
    })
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
    }

    impl FakeMail {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                move_error: None,
            }
        }
    }

    impl MailSource for FakeMail {
        fn list(&mut self) -> Result<Vec<String>> {
            Ok(vec!["INBOX".to_string()])
        }

        fn select(&mut self, folder: &str) -> Result<u32> {
            self.calls.push(format!("select {folder}"));
            Ok(1)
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
                "copy 4711 -> Receipts",
                "store 4711 +\\Deleted",
                "expunge 4711"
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
        assert_eq!(mail.calls.len(), 3);
        assert!(
            mail.calls.iter().all(|c| c.starts_with("copy ")
                || c == "store 4711 +\\Deleted"
                || c == "expunge 4711"),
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
                "copy 4711 -> Trash",
                "store 4711 +\\Deleted",
                "expunge 4711"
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
            vec![format!("store 4711 +{flag}"), format!("store 4711 -{flag}")]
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
        assert_eq!(mail.calls, vec!["copy 4711 -> Archive"]);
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
        assert_eq!(mail.calls, vec![r"store 4711 +\Seen"]);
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
        assert_eq!(mail.calls, vec![r"store 4711 +\Seen", r"store 4711 -\Seen"]);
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
}
