//! The poll pipeline (spec §3): fetch new mail from one folder, dedupe,
//! classify and resolve a plan — pure with respect to actions.
//!
//! `poll_folder` is the unit the daemon loop (integration batch) calls once
//! per watched folder per cycle. It performs no IMAP side effects beyond
//! `SELECT`, `UID SEARCH` and `UID FETCH`, enqueues nothing, and executes
//! nothing: it returns one [`ClassifiedMessage`] per new message, with its
//! resolved plan, and leaves the in-memory [`State`] updated (cursor plus
//! `seen` entries). Persisting `state.json` happens once per folder, in the
//! runtime, right after the call.
//!
//! Cursor: keyed `account/folder` (spec §12). A missing cursor or a
//! UIDVALIDITY mismatch (the mailbox was reset or rebuilt) rescan the last
//! 7 days (`search_since`); otherwise the poll continues from the stored
//! `last_uid` (`search_new`). The cursor only advances as far as the oldest
//! failed UID, so a fetch/classify failure is retried on the next poll; a
//! folder with no results sets no cursor (a first run with an empty 7-day
//! window stays a rescan).
//!
//! Dedupe: a message is "seen" under `sha256(account|message-id)`; seen
//! messages are skipped, including duplicates that arrive in the same poll.
//!
//! Produced interface for the later tasks (daemon): not read by the binary
//! yet.
#![allow(dead_code)]

use chrono::{SecondsFormat, Utc};
use sha2::Digest;

use crate::categories::CategorySet;
use crate::config::{AccountConfig, Config};
use crate::extract;
use crate::imapx::MailSource;
use crate::llm::Classifier;
use crate::model::{Classification, Facts, MessageRef, PlanItem};
use crate::policy::{self, PolicyCtx};
use crate::store::state::{SeenEntry, State};
use anyhow::{Context, Result};

/// Days of history rescanned when the cursor is missing or stale (spec §12:
/// "reconciles from IMAP over the last 7 days").
const RESCAN_DAYS: u32 = 7;

/// The inputs of one `poll_folder` call, all owned by the runtime loop.
pub struct PollDeps<'a> {
    pub mail: &'a mut dyn MailSource,
    pub classifier: &'a mut dyn Classifier,
    pub state: &'a mut State,
    pub cats: &'a CategorySet,
    pub cfg: &'a Config,
    /// Gating state for this poll cycle (pause, hourly budget, burst).
    pub policy: PolicyCtx,
}

/// What one folder poll did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PollStats {
    /// New messages fetched, classified and planned.
    pub fetched: usize,
    /// Messages skipped because their dedupe key was already seen.
    pub skipped: usize,
    /// Messages that failed to fetch, extract or classify (retried next
    /// poll: the cursor does not advance past them).
    pub errors: usize,
}

/// One new message, fully classified and planned (spec §3).
///
/// `category` is the model's answer, not the policy's effective category:
/// the plan already reflects the policy's decision (unknown/low confidence
/// falls back to the default category's plan).
#[derive(Clone, Debug, PartialEq)]
pub struct ClassifiedMessage {
    /// The dedupe key: hex `sha256(account|message-id)`.
    pub seen_key: String,
    pub msg: MessageRef,
    pub subject: String,
    pub from: String,
    pub category: String,
    pub confidence: f64,
    pub facts: Facts,
    pub plan: Vec<PlanItem>,
    /// The extracted text body (used only for `log_message_bodies`).
    pub body: String,
}

/// Poll `folder` of `account` once: fetch new UIDs, dedupe, classify, and
/// resolve the plan for every new message.
///
/// See the module docs for the cursor and dedupe rules. `deps.state` is
/// updated in place (cursor and `seen`); the runtime persists it.
pub fn poll_folder(
    deps: &mut PollDeps,
    account: &str,
    folder: &str,
    acct: &AccountConfig,
) -> Result<(PollStats, Vec<ClassifiedMessage>)> {
    let uidvalidity = deps
        .mail
        .select(folder)
        .with_context(|| format!("selecting {folder:?} on account {account}"))?;
    let key = cursor_key(account, folder);
    // A missing cursor or a UIDVALIDITY mismatch (the mailbox was reset or
    // rebuilt) means the stored last_uid is untrustworthy: rescan the last
    // 7 days instead.
    let (rescanned, uids) = match deps.state.cursor(&key) {
        Some(cursor) if cursor.uidvalidity == uidvalidity => (
            false,
            deps.mail.search_new(cursor.last_uid).with_context(|| {
                format!(
                    "searching for uids newer than {} in {folder:?} on account {account}",
                    cursor.last_uid
                )
            })?,
        ),
        _ => (
            true,
            deps.mail
                .search_since(RESCAN_DAYS)
                .with_context(|| format!("rescanning {folder:?} on account {account}"))?,
        ),
    };
    log::debug!(
        "polling {account}/{folder}: uidvalidity {uidvalidity}, {} uids ({})",
        uids.len(),
        if rescanned { "rescan" } else { "incremental" }
    );

    let mut stats = PollStats {
        fetched: 0,
        skipped: 0,
        errors: 0,
    };
    let mut out: Vec<ClassifiedMessage> = Vec::new();
    let mut max_uid: Option<u32> = None;
    let mut fail_min: Option<u32> = None;

    for uid in uids {
        max_uid = max_uid.max(Some(uid));
        let raw = match deps.mail.fetch(uid, acct.max_message_bytes) {
            Ok(raw) => raw,
            Err(err) => {
                stats.errors += 1;
                record_failure(&mut fail_min, uid);
                log::warn!("{account}/{folder}: fetching uid {uid} failed: {err}");
                continue;
            }
        };
        let ex = match extract::extract(&raw, deps.cfg.llm.max_input_chars) {
            Ok(ex) => ex,
            Err(err) => {
                stats.errors += 1;
                record_failure(&mut fail_min, uid);
                log::warn!("{account}/{folder}: extracting uid {uid} failed: {err}");
                continue;
            }
        };
        let skey = seen_key(account, &ex.message_id);
        if deps.state.is_seen(&skey) {
            stats.skipped += 1;
            continue;
        }
        let cls: Classification = match deps.classifier.classify(&ex) {
            Ok(cls) => cls,
            Err(err) => {
                stats.errors += 1;
                record_failure(&mut fail_min, uid);
                log::warn!("{account}/{folder}: classifying uid {uid} failed: {err}");
                continue;
            }
        };
        let plan = policy::resolve(deps.cats, &cls, &deps.policy);
        deps.state.mark_seen(
            skey.clone(),
            SeenEntry {
                at: now_rfc3339(),
                folder: folder.to_string(),
                uid,
                category: cls.category.clone(),
                confidence: cls.confidence,
                action_ids: Vec::new(),
            },
        );
        stats.fetched += 1;
        out.push(ClassifiedMessage {
            seen_key: skey,
            msg: MessageRef {
                account: account.to_string(),
                folder: folder.to_string(),
                uid,
                uidvalidity,
                message_id: ex.message_id,
            },
            subject: ex.subject,
            from: ex.from,
            category: cls.category,
            confidence: cls.confidence,
            facts: cls.facts,
            plan,
            body: ex.text,
        });
    }

    // Record the cursor only when the search returned UIDs: an empty first
    // run (empty 7-day window) must stay a rescan, and a clean incremental
    // poll with no new mail leaves the stored cursor untouched. The cursor
    // advances only as far as the oldest failed UID, so failures are
    // retried on the next poll.
    if let Some(max_uid) = max_uid {
        let last = fail_min.map(|f| f.saturating_sub(1)).unwrap_or(max_uid);
        deps.state.set_cursor(key, uidvalidity, last);
    }
    Ok((stats, out))
}

/// The dedupe key of one message: hex `sha256(account|message-id)` (spec
/// §12). Public so the runtime can recompute the key of a queued item from
/// its [`MessageRef`] (for `seen` bookkeeping and audit hashes).
pub fn seen_key(account: &str, message_id: &str) -> String {
    hex::encode(sha2::Sha256::digest(format!("{account}|{message_id}")))
}

/// The folder cursor key: `account/folder` (spec §12).
fn cursor_key(account: &str, folder: &str) -> String {
    format!("{account}/{folder}")
}

/// The RFC 3339 `at` stamp of a `seen` entry, whole seconds, UTC.
fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Record `uid` as the smallest failed UID so far (`None` until the first
/// failure).
fn record_failure(fail_min: &mut Option<u32>, uid: u32) {
    *fail_min = Some(fail_min.map_or(uid, |f| f.min(uid)));
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::DateTime;
    use sha2::Digest;

    use crate::categories::{Category, CategorySet};
    use crate::config::Config;
    use crate::imapx::{Capabilities, MailSource};
    use crate::llm::Classifier;
    use crate::model::{Action, Classification, Extracted, Facts, Mode, PlanItem};
    use crate::policy::PolicyCtx;
    use crate::store::state::State;

    use super::*;

    // --- fakes ---

    /// A `MailSource` that serves canned messages and records every call.
    ///
    /// `move_uid` models the `ImapSession` fallback (no `MOVE` capability):
    /// copy, store `+\Deleted`, targeted expunge.
    struct FakeMail {
        /// uid -> (message-id, raw bytes).
        messages: BTreeMap<u32, Vec<u8>>,
        uidvalidity: u32,
        calls: Vec<String>,
    }

    impl FakeMail {
        fn new(uidvalidity: u32) -> Self {
            Self {
                messages: BTreeMap::new(),
                uidvalidity,
                calls: Vec::new(),
            }
        }

        fn add(&mut self, uid: u32, message_id: &str, subject: &str, body: &str) {
            let raw = format!(
                "From: Alice <alice@example.org>\r\nTo: me@example.org\r\n\
                 Subject: {subject}\r\nMessage-ID: {message_id}\r\n\
                 Date: Sat, 28 Nov 2026 09:00:00 +0100\r\n\r\n{body}\r\n"
            );
            self.messages.insert(uid, raw.into_bytes());
        }
    }

    impl MailSource for FakeMail {
        fn list(&mut self) -> Result<Vec<String>> {
            Ok(vec!["INBOX".to_string()])
        }

        fn select(&mut self, folder: &str) -> Result<u32> {
            self.calls.push(format!("select {folder}"));
            Ok(self.uidvalidity)
        }

        fn search_new(&mut self, last_uid: u32) -> Result<Vec<u32>> {
            self.calls.push(format!("search_new {last_uid}"));
            Ok(self
                .messages
                .keys()
                .copied()
                .filter(|uid| *uid > last_uid)
                .collect())
        }

        fn search_since(&mut self, days: u32) -> Result<Vec<u32>> {
            self.calls.push(format!("search_since {days}"));
            Ok(self.messages.keys().copied().collect())
        }

        fn fetch(&mut self, uid: u32, max_bytes: usize) -> Result<Vec<u8>> {
            self.calls.push(format!("fetch {uid} {max_bytes}"));
            let raw = self
                .messages
                .get(&uid)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no message with uid {uid}"))?;
            if raw.len() > max_bytes {
                anyhow::bail!(
                    "message uid {uid} is {} bytes, exceeding max_message_bytes {max_bytes}",
                    raw.len()
                );
            }
            Ok(raw)
        }

        fn move_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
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

    /// A `Classifier` that returns one canned classification; `fail_for`
    /// makes `classify` error for that one Message-ID.
    struct FakeClassifier {
        category: String,
        confidence: f64,
        fail_for: Option<String>,
        calls: Vec<String>,
    }

    impl FakeClassifier {
        fn new(category: &str, confidence: f64) -> Self {
            Self {
                category: category.to_string(),
                confidence,
                fail_for: None,
                calls: Vec::new(),
            }
        }

        fn failing(category: &str, message_id: &str) -> Self {
            Self {
                fail_for: Some(message_id.to_string()),
                ..Self::new(category, 0.9)
            }
        }
    }

    impl Classifier for FakeClassifier {
        fn classify(&mut self, ex: &Extracted) -> Result<Classification> {
            self.calls.push(ex.message_id.clone());
            if self.fail_for.as_deref() == Some(ex.message_id.as_str()) {
                anyhow::bail!("LLM endpoint kept failing (fake)");
            }
            Ok(Classification {
                category: self.category.clone(),
                confidence: self.confidence,
                reason: "fake classifier".to_string(),
                facts: Facts::default(),
            })
        }
    }

    // --- fixtures ---

    /// Hand-built set (bypassing `parse`, whose default-category rule would
    /// reject a non-notify auto entry in the default): `needs-review`
    /// carries `imap.move` so a forced-queue plan is non-empty and
    /// notify-free.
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
                    auto: vec![Action::ImapMove {
                        folder: "Receipts".into(),
                    }],
                    queue: Vec::new(),
                    never: Vec::new(),
                    allow_dangerous_auto: false,
                },
                Category {
                    name: "Needs review".into(),
                    slug: "needs-review".into(),
                    prose: "Fallback.".into(),
                    auto: vec![Action::ImapMove {
                        folder: "Unsorted".into(),
                    }],
                    queue: Vec::new(),
                    never: Vec::new(),
                    allow_dangerous_auto: false,
                },
            ],
            prompt_version: "test".into(),
        }
    }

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
max_message_bytes = 500

[notify]
backend = "none"

[limits]
"#;

    fn cfg() -> Config {
        Config::parse(CONFIG_TOML).unwrap()
    }

    fn ctx() -> PolicyCtx {
        PolicyCtx {
            paused: false,
            actions_this_hour: 0,
            max_actions_per_hour: 60,
            burst_tripped: false,
        }
    }

    /// Three small invoice-like messages with distinct Message-IDs.
    fn mail_three(uidvalidity: u32) -> FakeMail {
        let mut mail = FakeMail::new(uidvalidity);
        mail.add(1, "<m1@example.org>", "Invoice 7", "Please pay.");
        mail.add(2, "<m2@example.org>", "Invoice 8", "Please pay.");
        mail.add(3, "<m3@example.org>", "Invoice 9", "Please pay.");
        mail
    }

    fn run_poll(
        mut mail: FakeMail,
        mut classifier: FakeClassifier,
        mut state: State,
        config: Config,
    ) -> (PollStats, Vec<ClassifiedMessage>, State) {
        let cats = cats();
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
        };
        let (stats, msgs) =
            poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
        (stats, msgs, state)
    }

    fn key(message_id: &str) -> String {
        hex::encode(sha2::Sha256::digest(format!("work|{message_id}")))
    }

    // --- brief tests ---

    #[test]
    fn first_poll_returns_three_messages() {
        let (stats, msgs, state) = run_poll(
            mail_three(1),
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );
        assert_eq!(
            stats,
            PollStats {
                fetched: 3,
                skipped: 0,
                errors: 0
            }
        );
        assert_eq!(msgs.len(), 3);
        assert_eq!(msgs[0].msg.uid, 1);
        assert_eq!(msgs[0].msg.uidvalidity, 1);
        // mail-parser normalizes Message-ID to the bare value (no brackets).
        assert_eq!(msgs[0].msg.message_id, "m1@example.org");
        assert_eq!(msgs[0].msg.account, "work");
        assert_eq!(msgs[0].msg.folder, "INBOX");
        assert_eq!(msgs[0].subject, "Invoice 7");
        assert_eq!(msgs[0].from, "Alice <alice@example.org>");
        assert_eq!(msgs[0].category, "invoice");
        assert_eq!(msgs[0].confidence, 0.9);
        // Confident known category: the category's auto plan, un-gated.
        assert_eq!(
            msgs[0].plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into()
                },
                mode: Mode::Auto,
            }]
        );
        // The dedupe key is sha256(account|message-id).
        let k1 = key("m1@example.org");
        assert_eq!(msgs[0].seen_key, k1);
        // Cursor and seen bookkeeping.
        let cursor = state.cursor("work/INBOX").expect("cursor recorded");
        assert_eq!(cursor.uidvalidity, 1);
        assert_eq!(cursor.last_uid, 3);
        assert_eq!(state.seen.len(), 3);
        let entry = &state.seen[&k1];
        assert_eq!(entry.folder, "INBOX");
        assert_eq!(entry.uid, 1);
        assert_eq!(entry.category, "invoice");
        assert_eq!(entry.confidence, 0.9);
        assert!(entry.action_ids.is_empty());
        assert!(DateTime::parse_from_rfc3339(&entry.at).is_ok());
    }

    #[test]
    fn second_poll_returns_zero() {
        let mut mail = mail_three(1);
        let mut classifier = FakeClassifier::new("invoice", 0.9);
        let mut state = State::default();
        let cats = cats();
        let config = cfg();
        {
            let mut deps = PollDeps {
                mail: &mut mail,
                classifier: &mut classifier,
                state: &mut state,
                cats: &cats,
                cfg: &config,
                policy: ctx(),
            };
            let (first, _) =
                poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
            assert_eq!(first.fetched, 3);
        }
        {
            let mut deps = PollDeps {
                mail: &mut mail,
                classifier: &mut classifier,
                state: &mut state,
                cats: &cats,
                cfg: &config,
                policy: ctx(),
            };
            let (stats, msgs) =
                poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
            assert_eq!(stats.fetched, 0);
            assert!(msgs.is_empty());
        }
        // The first poll (no cursor) rescans the 7-day window; the second
        // poll continued from the stored cursor instead of rescanning again.
        let rescans = mail
            .calls
            .iter()
            .filter(|c| c.starts_with("search_since"))
            .count();
        assert_eq!(rescans, 1, "calls: {:?}", mail.calls);
        assert!(
            mail.calls.iter().any(|c| c == "search_new 3"),
            "calls: {:?}",
            mail.calls
        );
        let fetches = mail.calls.iter().filter(|c| c.starts_with("fetch")).count();
        assert_eq!(fetches, 3, "calls: {:?}", mail.calls);
        // Nothing new was classified.
        assert_eq!(classifier.calls.len(), 3);
    }

    #[test]
    fn uidvalidity_change_triggers_rescan() {
        let mut mail = mail_three(1);
        let mut classifier = FakeClassifier::new("invoice", 0.9);
        let mut state = State::default();
        let cats = cats();
        let config = cfg();
        {
            let mut deps = PollDeps {
                mail: &mut mail,
                classifier: &mut classifier,
                state: &mut state,
                cats: &cats,
                cfg: &config,
                policy: ctx(),
            };
            let (first, _) =
                poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
            assert_eq!(first.fetched, 3);
        }
        mail.uidvalidity = 2; // the mailbox was reset/rebuilt
        {
            let mut deps = PollDeps {
                mail: &mut mail,
                classifier: &mut classifier,
                state: &mut state,
                cats: &cats,
                cfg: &config,
                policy: ctx(),
            };
            let (stats, msgs) =
                poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
            assert!(
                mail.calls.iter().any(|c| c == "search_since 7"),
                "calls: {:?}",
                mail.calls
            );
            // All UIDs are re-fetched but deduped as seen.
            assert_eq!(
                stats,
                PollStats {
                    fetched: 0,
                    skipped: 3,
                    errors: 0
                }
            );
            assert!(msgs.is_empty());
        }
        // The cursor is re-anchored under the new UIDVALIDITY.
        let cursor = state.cursor("work/INBOX").expect("cursor re-anchored");
        assert_eq!(cursor.uidvalidity, 2);
        assert_eq!(cursor.last_uid, 3);
    }

    #[test]
    fn duplicate_message_id_is_skipped() {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<same@example.org>", "Delivered", "first copy");
        mail.add(2, "<same@example.org>", "Delivered", "second copy");
        let (stats, msgs, state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );
        assert_eq!(
            stats,
            PollStats {
                fetched: 1,
                skipped: 1,
                errors: 0
            }
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].msg.uid, 1, "the first UID wins");
        assert_eq!(state.seen.len(), 1);
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 2);
        // Only the first copy was classified.
    }

    #[test]
    fn low_confidence_plan_is_queued() {
        let (stats, msgs, _state) = run_poll(
            mail_three(1),
            FakeClassifier::new("invoice", 0.5),
            State::default(),
            cfg(),
        );
        assert_eq!(stats.fetched, 3);
        for m in &msgs {
            // The model's answer is kept ...
            assert_eq!(m.category, "invoice");
            // ... but the plan comes from the default category, with every
            // non-notify action forced to Queue.
            assert!(!m.plan.is_empty(), "plan must not be empty");
            assert!(
                m.plan.iter().all(|p| p.mode == Mode::Queue),
                "plan: {:?}",
                m.plan
            );
            assert_eq!(
                m.plan,
                vec![PlanItem {
                    action: Action::ImapMove {
                        folder: "Unsorted".into()
                    },
                    mode: Mode::Queue,
                }]
            );
        }
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn fetch_error_is_counted_and_cursor_holds_at_failed_uid() {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "Small", "fine");
        mail.add(2, "<big@example.org>", "Big", &"x".repeat(900)); // > 500 bytes
        let (stats, msgs, state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );
        assert_eq!(
            stats,
            PollStats {
                fetched: 1,
                skipped: 0,
                errors: 1
            }
        );
        assert_eq!(msgs.len(), 1);
        // The cursor must not advance past the failed UID: it is retried on
        // the next poll, while the good one stays deduped as seen.
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 1);
        assert_eq!(state.seen.len(), 1);
        assert!(state.is_seen(&key("m1@example.org")));
        assert!(!state.is_seen(&key("big@example.org")));
    }

    #[test]
    fn classify_error_is_counted_and_message_not_seen() {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "A", "a");
        mail.add(2, "<m2@example.org>", "B", "b");
        let classifier = FakeClassifier::failing("invoice", "m2@example.org");
        let (stats, msgs, state) = run_poll(mail, classifier, State::default(), cfg());
        assert_eq!(
            stats,
            PollStats {
                fetched: 1,
                skipped: 0,
                errors: 1
            }
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(state.seen.len(), 1);
        assert!(!state.is_seen(&key("m2@example.org")));
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 1);
    }

    #[test]
    fn empty_folder_first_run_sets_no_cursor() {
        let (stats, msgs, state) = run_poll(
            FakeMail::new(1),
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );
        assert_eq!(
            stats,
            PollStats {
                fetched: 0,
                skipped: 0,
                errors: 0
            }
        );
        assert!(msgs.is_empty());
        // No cursor: the next poll rescans the 7-day window again instead
        // of searching from UID 0 and re-fetching the whole folder.
        assert!(state.cursor("work/INBOX").is_none());
    }

    #[test]
    fn cursor_key_uses_account_and_folder() {
        let (stats, _msgs, state) = run_poll(
            mail_three(1),
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );
        assert_eq!(stats.fetched, 3);
        assert!(state.cursor("work/INBOX").is_some());
        assert!(state.cursor("INBOX").is_none());
        assert!(state.cursor("other/INBOX").is_none());
    }

    #[test]
    fn unknown_category_is_kept_but_planned_from_default() {
        let (stats, msgs, _state) = run_poll(
            mail_three(1),
            FakeClassifier::new("no-such-category", 0.99),
            State::default(),
            cfg(),
        );
        assert_eq!(stats.fetched, 3);
        for m in &msgs {
            assert_eq!(m.category, "no-such-category");
            assert!(
                m.plan.iter().all(|p| p.mode == Mode::Queue),
                "plan: {:?}",
                m.plan
            );
        }
    }
}
