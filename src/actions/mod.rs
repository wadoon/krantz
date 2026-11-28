//! Action execution: turn a classified action into a concrete effect.
//!
//! Ships the calendar, command, and IMAP executors plus the cross-action
//! dispatcher [`execute_action`]: `imap.*` → `imap::execute_imap`,
//! `calendar.*` → `calendar::execute_calendar`, `notify` → the (rate
//! limiting) notifier, `command.<name>` → `command::run_with_retries`.
//! Unknown command names are `Skipped` — nothing runs that the config did
//! not declare.

pub mod calendar;
pub mod command;
pub mod imap;

use chrono::{DateTime, Utc};
use serde_json::json;
use sha2::Digest;

use crate::caldav::CalendarStore;
use crate::categories::CategorySet;
use crate::config::Config;
use crate::imapx::MailSource;
use crate::model::{Action, Facts, MessageRef};
use crate::notify::{Notification, Notifier};
use anyhow::Result;

/// What executing one action achieved.
#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
pub enum Outcome {
    /// The action ran to completion.
    Done {
        /// How to reverse the action, if it is reversible.
        undo: Option<crate::store::UndoEntry>,
        /// Free-form result detail for the audit record.
        detail: serde_json::Value,
    },
    /// The action is held for a human decision; `reason` is shown in `review`.
    Queued { reason: String },
    /// The action was dropped without an effect; `reason` is audited.
    Skipped { reason: String },
}

/// Everything the dispatcher needs to run one plan item for one message.
///
/// All fields are borrowed from the runtime for the duration of one
/// `execute_action` call; the runtime assembles a fresh context per action.
pub struct ActionCtx<'a> {
    /// The account's mail session (`imap.*` actions).
    pub mail: &'a mut dyn MailSource,
    /// The calendar backend; `None` when no `[calendar.NAME]` is
    /// configured — calendar actions are then `Skipped`, not failed.
    pub cal: Option<&'a mut dyn CalendarStore>,
    /// The notification sink (already wrapped in `Service` by the runtime).
    pub notifier: &'a mut dyn Notifier,
    /// The daemon configuration (trash folder, command tables, calendar pad).
    pub cfg: &'a Config,
    /// The category set; the notification title is the category's display
    /// name (spec §10).
    pub cats: &'a CategorySet,
    /// Current time (calendar actions).
    pub now: DateTime<Utc>,
    pub subject: &'a str,
    pub from: &'a str,
    pub category: &'a str,
    pub confidence: f64,
    pub facts: &'a Facts,
    /// The extracted message body; handed to `command.<name>` actions whose
    /// config sets `send_body = true` (the executor enforces the flag).
    pub body: Option<&'a str>,
    /// True when this execution is a human approval of a queued item:
    /// calendar conflicts may then be created explicitly (exact-UID dedupe
    /// still applies).
    pub approved: bool,
}

/// The notification body: `From — Subject` (spec §10).
const NOTIFY_BODY_MAX_CHARS: usize = 120;

/// Execute one plan item through the matching executor (integration batch).
///
/// `imap.*` actions run on `ctx.mail`; calendar actions require
/// `ctx.cal` to be present (otherwise `Skipped`); `notify` delivers a
/// [`Notification`] with the category display name as title and
/// `From — Subject` as body; `command.<name>` runs the declared command
/// with retries. A command name without a `[actions.command.NAME]` table is
/// `Skipped` (unknown actions never run, spec §10/§14).
pub fn execute_action(action: &Action, msg: &MessageRef, ctx: &mut ActionCtx) -> Result<Outcome> {
    match action {
        Action::ImapMove { .. }
        | Action::ImapCopy { .. }
        | Action::ImapFlag { .. }
        | Action::ImapUnflag { .. }
        | Action::ImapSeen { .. }
        | Action::ImapTrash => imap::execute_imap(action, msg, ctx.mail, ctx.cfg),
        Action::CalendarTentativeHold { .. } | Action::CalendarCreateEvent => {
            let Some(cal) = &mut ctx.cal else {
                return Ok(Outcome::Skipped {
                    reason: "no [calendar.NAME] table configured".into(),
                });
            };
            calendar::execute_calendar(
                action,
                msg,
                ctx.facts,
                &mut **cal,
                ctx.cfg,
                ctx.now,
                ctx.approved,
            )
        }
        Action::Notify { urgency } => {
            let title = ctx
                .cats
                .get(ctx.category)
                .map(|c| c.name.clone())
                .unwrap_or_else(|| ctx.category.to_string());
            let body = truncate_chars(
                &format!("{} — {}", ctx.from, ctx.subject),
                NOTIFY_BODY_MAX_CHARS,
            );
            let n = Notification {
                title,
                body,
                urgency: urgency.clone(),
            };
            ctx.notifier.notify(&n).map(|()| Outcome::Done {
                undo: None,
                detail: json!({ "urgency": serde_json::to_value(urgency).unwrap() }),
            })
        }
        Action::Command { name } => {
            let Some(cmd) = ctx.cfg.actions.command.get(name) else {
                return Ok(Outcome::Skipped {
                    reason: format!("unknown command {name:?} (no [actions.command.{name}] table)"),
                });
            };
            let params = json!({});
            let payload = command::Payload {
                msg,
                subject: ctx.subject,
                from: ctx.from,
                category: ctx.category,
                confidence: ctx.confidence,
                facts: ctx.facts,
                params: &params,
                body: ctx.body,
            };
            command::run_with_retries(cmd, &payload).map(|out| Outcome::Done {
                undo: None,
                detail: json!({ "command": name, "status": out.status }),
            })
        }
    }
}

/// A stable id for one action on one message: the first 16 hex chars of
/// `sha256(account|message-id|<wire tag>|uid)`, where the wire tag is the
/// full dotted name (`command.<name>` for commands). Re-executing the same
/// action (crash reconciliation, approval re-run) produces the same id, so
/// `seen` action ids and audit records stay comparable across runs.
/// The full dotted wire tag of `action` (e.g. `"imap.move"`,
/// `"command.cleanup"`); the name the audit log records.
pub fn wire_name(action: &Action) -> String {
    match action {
        Action::Command { name } => format!("command.{name}"),
        other => other.name().to_string(),
    }
}

pub fn stable_action_id(msg: &MessageRef, action: &Action) -> String {
    let digest = sha2::Sha256::digest(format!(
        "{}|{}|{}|{}",
        msg.account,
        msg.message_id,
        wire_name(action),
        msg.uid
    ));
    hex::encode(&digest[..8])
}

/// Take at most `max` characters (char-boundary safe).
fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use crate::caldav::{CalendarStore, ExistingEvent};
    use crate::categories::{Category, CategorySet};
    use crate::config::Config;
    use crate::imapx::{Capabilities, MailSource};
    use crate::model::{Action, MessageRef, Urgency};
    use crate::notify::Notification;

    use super::*;

    // --- fakes ---

    struct RecMail {
        calls: Vec<String>,
    }

    impl MailSource for RecMail {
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
            self.calls.push(format!("move {uid} -> {dest}"));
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
            Ok(Some(4711))
        }
        fn caps(&self) -> Capabilities {
            Capabilities {
                move_: false,
                uidplus: true,
                idle: false,
            }
        }
    }

    struct RecCal {
        created: Vec<String>,
    }

    impl CalendarStore for RecCal {
        fn search(&mut self, _s: DateTime<Utc>, _e: DateTime<Utc>) -> Result<Vec<ExistingEvent>> {
            Ok(Vec::new())
        }
        fn create(&mut self, uid: &str, _ics: &str) -> Result<()> {
            self.created.push(uid.to_string());
            Ok(())
        }
    }

    #[derive(Default)]
    struct RecNotifier {
        notes: Vec<Notification>,
    }

    impl Notifier for RecNotifier {
        fn notify(&mut self, n: &Notification) -> Result<()> {
            self.notes.push(n.clone());
            Ok(())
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

[calendar.personal]
url = "https://cloud.example.org/dav/personal/"
username = "me@example.org"
password_cmd = ["true"]
display_name = "Personal"
search_pad_days = 1

[notify]
backend = "none"

[limits]

[actions.command.cleanup]
path = "/nonexistent/krantz-cleanup"
args = []
timeout_seconds = 5
send_body = false
"#;

    fn cfg() -> Config {
        Config::parse(CONFIG_TOML).unwrap()
    }

    fn cats() -> CategorySet {
        CategorySet {
            version: 1,
            default_category: "needs-review".into(),
            confidence_threshold: 0.75,
            model: None,
            categories: vec![
                Category {
                    name: "Invoice".into(),
                    slug: "invoice".into(),
                    prose: "A bill.".into(),
                    auto: Vec::new(),
                    queue: Vec::new(),
                    never: Vec::new(),
                    allow_dangerous_auto: false,
                },
                Category {
                    name: "Needs review".into(),
                    slug: "needs-review".into(),
                    prose: "Fallback.".into(),
                    auto: Vec::new(),
                    queue: Vec::new(),
                    never: Vec::new(),
                    allow_dangerous_auto: false,
                },
            ],
            prompt_version: "test".into(),
        }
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

    fn event_facts() -> Facts {
        Facts {
            deadline: None,
            amount: None,
            event: Some(crate::model::EventFacts {
                summary: "Re: Kickoff".into(),
                start: "2026-12-01T10:00:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            needs_reply: None,
            language: None,
        }
    }

    fn ctx<'a>(
        mail: &'a mut RecMail,
        cal: Option<&'a mut RecCal>,
        notifier: &'a mut RecNotifier,
        cfg: &'a Config,
        cats: &'a CategorySet,
        facts: &'a Facts,
    ) -> ActionCtx<'a> {
        ActionCtx {
            mail,
            cal: cal.map(|c| c as &mut dyn CalendarStore),
            notifier,
            cfg,
            cats,
            now: DateTime::parse_from_rfc3339("2026-11-28T08:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            subject: "Invoice 7",
            from: "Alice <alice@example.org>",
            category: "invoice",
            confidence: 0.9,
            facts,
            body: Some("Please pay."),
            approved: false,
        }
    }

    // --- brief-equivalent tests (the dispatcher itself) ---

    #[test]
    fn dispatches_imap_actions_to_the_imap_executor() {
        let mut mail = RecMail { calls: vec![] };
        let mut cal = RecCal { created: vec![] };
        let mut note = RecNotifier::default();
        let c = cfg();
        let k = cats();
        let f = event_facts();
        let outcome = execute_action(
            &Action::ImapMove {
                folder: "Receipts".into(),
            },
            &msg(),
            &mut ctx(&mut mail, Some(&mut cal), &mut note, &c, &k, &f),
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Done { undo: Some(_), .. }));
        assert_eq!(mail.calls[0], "select INBOX");
        assert!(
            mail.calls.iter().any(|c| c == "move 4711 -> Receipts"),
            "calls: {:?}",
            mail.calls
        );
        assert!(cal.created.is_empty());
        assert!(note.notes.is_empty());
    }

    #[test]
    fn dispatches_calendar_actions_to_the_calendar_executor() {
        let mut mail = RecMail { calls: vec![] };
        let mut cal = RecCal { created: vec![] };
        let mut note = RecNotifier::default();
        let c = cfg();
        let k = cats();
        let f = event_facts();
        let outcome = execute_action(
            &Action::CalendarTentativeHold {
                duration_minutes: 30,
            },
            &msg(),
            &mut ctx(&mut mail, Some(&mut cal), &mut note, &c, &k, &f),
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Done { .. }));
        assert_eq!(cal.created.len(), 1);
        assert!(mail.calls.is_empty());
    }

    #[test]
    fn calendar_action_without_calendar_config_is_skipped() {
        let mut mail = RecMail { calls: vec![] };
        let mut note = RecNotifier::default();
        let c = cfg();
        let k = cats();
        let f = event_facts();
        let outcome = execute_action(
            &Action::CalendarCreateEvent,
            &msg(),
            &mut ctx(&mut mail, None, &mut note, &c, &k, &f),
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Skipped { .. }), "{outcome:?}");
        assert!(mail.calls.is_empty());
    }

    #[test]
    fn notify_uses_category_display_name_and_from_subject() {
        let mut mail = RecMail { calls: vec![] };
        let mut cal = RecCal { created: vec![] };
        let mut note = RecNotifier::default();
        let c = cfg();
        let k = cats();
        let f = event_facts();
        let outcome = execute_action(
            &Action::Notify {
                urgency: Urgency::Critical,
            },
            &msg(),
            &mut ctx(&mut mail, Some(&mut cal), &mut note, &c, &k, &f),
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Done { undo: None, .. }));
        assert_eq!(
            note.notes,
            vec![Notification {
                // The display name, not the slug (spec §10).
                title: "Invoice".into(),
                body: "Alice <alice@example.org> — Invoice 7".into(),
                urgency: Urgency::Critical,
            }]
        );
    }

    #[test]
    fn notify_body_is_truncated_to_120_chars() {
        let mut mail = RecMail { calls: vec![] };
        let mut cal = RecCal { created: vec![] };
        let mut note = RecNotifier::default();
        let c = cfg();
        let k = cats();
        let f = event_facts();
        let long = "x".repeat(200);
        let mut ctx = ctx(&mut mail, Some(&mut cal), &mut note, &c, &k, &f);
        ctx.subject = &long;
        execute_action(
            &Action::Notify {
                urgency: Urgency::Normal,
            },
            &msg(),
            &mut ctx,
        )
        .unwrap();
        // Truncated to 120 characters (the em-dash is 3 bytes, so the byte
        // length is larger; spec §10 counts characters).
        assert_eq!(note.notes[0].body.chars().count(), 120);
        assert!(note.notes[0].body.ends_with('x'));
    }

    #[test]
    fn unknown_command_is_skipped_without_running() {
        let mut mail = RecMail { calls: vec![] };
        let mut cal = RecCal { created: vec![] };
        let mut note = RecNotifier::default();
        let c = cfg();
        let k = cats();
        let f = event_facts();
        let outcome = execute_action(
            &Action::Command {
                name: "nope".into(),
            },
            &msg(),
            &mut ctx(&mut mail, Some(&mut cal), &mut note, &c, &k, &f),
        )
        .unwrap();
        match outcome {
            Outcome::Skipped { reason } => assert!(reason.contains("nope"), "{reason}"),
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(mail.calls.is_empty());
    }

    #[test]
    fn declared_command_runs_with_retries_and_payload() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("stdin.json");
        let script = tmp.path().join("capture.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nread -r line\nprintf '%s\\n' \"$line\" > \"{}\"\nexit 0\n",
                out.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&script).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&script, p).unwrap();
        }
        let mut c = cfg();
        c.actions.command.get_mut("cleanup").unwrap().path = script.to_string_lossy().into_owned();

        let mut mail = RecMail { calls: vec![] };
        let mut cal = RecCal { created: vec![] };
        let mut note = RecNotifier::default();
        let k = cats();
        let f = event_facts();
        let outcome = execute_action(
            &Action::Command {
                name: "cleanup".into(),
            },
            &msg(),
            &mut ctx(&mut mail, Some(&mut cal), &mut note, &c, &k, &f),
        )
        .unwrap();
        match outcome {
            Outcome::Done { detail, .. } => {
                assert_eq!(detail["command"], "cleanup");
                assert_eq!(detail["status"], json!(Some(0)));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
        assert_eq!(v["message_id"], "m1@example.org");
        // send_body = false in the command table: no body key.
        assert!(v.get("body").is_none(), "{v}");
    }

    #[test]
    fn stable_action_ids_are_stable_and_distinct() {
        let m = msg();
        let move_a = Action::ImapMove { folder: "A".into() };
        let move_b = Action::ImapMove { folder: "B".into() };
        let flag = Action::ImapFlag {
            flag: r"\Flagged".into(),
        };
        let cmd = Action::Command {
            name: "cleanup".into(),
        };
        // Same action kind + message: same id (params are not part of the id,
        // matching imap.rs's action_id so seen action-ids link to undo entries).
        assert_eq!(stable_action_id(&m, &move_a), stable_action_id(&m, &move_a));
        assert_eq!(stable_action_id(&m, &move_a), stable_action_id(&m, &move_b));
        // A different action kind on the same message: different id.
        assert_ne!(stable_action_id(&m, &move_a), stable_action_id(&m, &flag));
        assert_ne!(stable_action_id(&m, &move_a), stable_action_id(&m, &cmd));
        let id = stable_action_id(&m, &cmd);
        assert_eq!(id.len(), 16);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
