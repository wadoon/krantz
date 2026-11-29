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
//! `last_uid` (`search_new`). A transient fetch/classify failure holds the
//! cursor at the oldest failed UID so it is retried, but after
//! [`MAX_ATTEMPTS`] attempts — or immediately on a permanent failure
//! (oversized message, unparseable message) — the message is marked seen as
//! `"failed"`, a [`FailedNotice`] is returned, and the cursor advances past
//! it. A folder with no results sets no cursor (a first run with an empty
//! 7-day window stays a rescan).
//!
//! Dedupe: a message is "seen" under `sha256(account|message-id)`; seen
//! messages are skipped, including duplicates that arrive in the same poll.
//!
//! Produced interface for the later tasks (daemon): not read by the binary
//! yet.
#![allow(dead_code)]

use std::collections::BTreeSet;

use chrono::{SecondsFormat, Utc};
use sha2::Digest;

use crate::categories::CategorySet;
use crate::config::{AccountConfig, Config};
use crate::extract;
use crate::imapx::MailSource;
use crate::journal::MailDigest;
use crate::llm::Classifier;
use crate::model::{
    Action, Classification, Extracted, Facts, MessageRef, Mode, PlanItem, SmimeDecryption,
    SmimeEvent, SmimeFacts,
};
use crate::policy::{self, PolicyCtx, SmimeGate};
use crate::store::state::{SeenEntry, State};
use anyhow::{Context, Result};

/// Days of history rescanned when the cursor is missing or stale (spec §12:
/// "reconciles from IMAP over the last 7 days").
const RESCAN_DAYS: u32 = 7;

/// How often a transient per-message failure is retried before the cursor
/// advances without it.
const MAX_ATTEMPTS: u32 = 5;
/// Attempts are counted at most once per this interval, so an outage lasting
/// many polls does not exhaust the cap immediately.
const ATTEMPT_INTERVAL_SECS: i64 = 300;

/// What the real `text/calendar` part did to a classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IcsOutcome {
    /// No calendar part, or one that is not a REQUEST.
    NotInvite,
    /// A valid invite replaced the model's event facts.
    Applied,
    /// A REQUEST calendar could not be parsed: fall back to the default
    /// category and queue every non-notify action.
    Rejected,
}

/// Apply the daemon's real-invite policy to one classification.
///
/// Shared by the poll pipeline and `krantz classify --eml` so both print the
/// same facts/plan for the same message.
pub fn apply_ics(
    classification: &mut Classification,
    ics: Option<&str>,
    cats: &CategorySet,
    label: &str,
) -> IcsOutcome {
    let Some(ics) = ics else {
        return IcsOutcome::NotInvite;
    };
    match crate::ics::parse_invite(ics) {
        Ok(Some(event)) => {
            classification.facts.event = Some(event);
            IcsOutcome::Applied
        }
        Ok(None) => IcsOutcome::NotInvite,
        Err(err) => {
            log::warn!("{label}: invalid calendar invite: {err}");
            classification.category = cats.default_category.clone();
            classification.confidence = 0.0;
            classification.reason = "invalid calendar invite".to_string();
            classification.facts.event = None;
            IcsOutcome::Rejected
        }
    }
}

/// Force every non-notify plan item to `Queue` (broken-invite safety).
pub fn force_queue_non_notify(plan: &mut [PlanItem]) {
    for item in plan {
        if !matches!(item.action, Action::Notify { .. }) {
            item.mode = Mode::Queue;
        }
    }
}

/// The reason recorded when an encrypted message cannot be decrypted
/// (design §6).
pub const DECRYPTION_FAILED_REASON: &str = "encrypted mail could not be decrypted";

/// The reason recorded when S/MIME is nested deeper than one layer
/// (design §5).
pub const NESTED_SMIME_REASON: &str = "nested S/MIME layers are not supported";

/// The review fallback for an S/MIME message whose content is unavailable or
/// untrustworthy: default category, confidence 0, no event facts.
///
/// The caller queues the plan with [`force_queue_non_notify`].
fn force_review_fallback(classification: &mut Classification, cats: &CategorySet, reason: &str) {
    classification.category = cats.default_category.clone();
    classification.confidence = 0.0;
    classification.reason = reason.to_string();
    classification.facts.event = None;
}

/// Apply the decryption-failure fallback to one classification (design §6).
///
/// Without the body, neither the model's category nor any event facts are
/// trustworthy.
pub fn force_decryption_failure(classification: &mut Classification, cats: &CategorySet) {
    force_review_fallback(classification, cats, DECRYPTION_FAILED_REASON);
}

/// Apply the nested-S/MIME fallback to one classification (design §5).
///
/// Two layers are not supported, so the only available bytes are ciphertext:
/// nothing derived from them may trigger an action.
pub fn force_nested_smime(classification: &mut Classification, cats: &CategorySet) {
    force_review_fallback(classification, cats, NESTED_SMIME_REASON);
}

/// One message prepared for S/MIME and then extracted (design §5).
pub struct PreparedExtraction {
    pub extracted: Extracted,
    /// The MIME the extractor saw: the verified/decrypted content when S/MIME
    /// succeeded, otherwise the fetched bytes. The journal sink receives this
    /// so its attachments are visible instead of the envelope's ciphertext.
    pub content: Vec<u8>,
    /// The S/MIME operations performed while preparing (design §7).
    pub events: Vec<SmimeEvent>,
}

/// Decrypt/verify `raw` when the account enables S/MIME, then extract it.
///
/// Shared by the poll pipeline and `krantz classify --eml` so both see the
/// same body, attachments, invites, and facts. The outer `Message-ID` wins
/// over the inner one so dedupe follows the IMAP message, not the decrypted
/// content.
pub fn prepare_and_extract(
    raw: &[u8],
    acct: &AccountConfig,
    account: &str,
    max_chars: usize,
) -> Result<PreparedExtraction> {
    let prepared = match acct.smime.as_ref().filter(|smime| smime.enabled) {
        Some(cfg) => crate::smime::prepare(raw, cfg, account),
        None => crate::smime::passthrough(raw),
    };
    let mut extracted = extract::extract(&prepared.content, max_chars)?;
    // Only an S/MIME message replaces its content: plain mail keeps the
    // extractor's own Message-ID normalization.
    if (prepared.facts.encrypted || prepared.facts.signed)
        && let Some(outer_id) = prepared.outer_message_id
    {
        extracted.message_id = outer_id;
    }
    extracted.smime = prepared.facts;
    Ok(PreparedExtraction {
        extracted,
        content: prepared.content,
        events: prepared.events,
    })
}

/// The journal writer the poll calls after a project-labeled classification.
///
/// The runtime implements it with the journal service; tests use a fake. A
/// failure is logged by the pipeline and never aborts the mail plan (design
/// §12). The bytes passed to [`update`](JournalSink::update) are the prepared
/// MIME the extractor saw: decrypted/verified S/MIME content when available,
/// otherwise the fetched message. Journal attachments therefore come from the
/// same plaintext as the body, without another fetch.
pub trait JournalSink {
    fn update(&mut self, project: &str, mail: &MailDigest, raw: &[u8]) -> Result<()>;
}

/// The inputs of one `poll_folder` call, all owned by the runtime loop.
pub struct PollDeps<'a> {
    pub mail: &'a mut dyn MailSource,
    pub classifier: &'a mut dyn Classifier,
    pub state: &'a mut State,
    pub cats: &'a CategorySet,
    pub cfg: &'a Config,
    /// Gating state for this poll cycle (pause, hourly budget, burst).
    pub policy: PolicyCtx,
    /// Journal updates are enabled only when the runtime built one; `None`
    /// (including `Runtime::with_deps`) leaves the journal off.
    pub journal: Option<&'a mut dyn JournalSink>,
}

/// One message the poll gave up on: the runtime persists it as a failed
/// entry and notifies once.
#[derive(Clone, Debug, PartialEq)]
pub struct FailedNotice {
    pub msg: MessageRef,
    /// Known only when the message was extracted and classified.
    pub subject: Option<String>,
    pub from: Option<String>,
    /// The attempt/dedupe key; the runtime derives a stable failed-file id
    /// from it so a re-report after a crash overwrites the same file.
    pub key: String,
    pub error: String,
}

/// What one folder poll did.
#[derive(Clone, Debug, PartialEq)]
pub struct PollStats {
    /// New messages fetched, classified and planned.
    pub fetched: usize,
    /// Messages skipped because their dedupe key was already seen.
    pub skipped: usize,
    /// Messages that failed to fetch, extract or classify. Transient
    /// failures are retried next poll; permanent ones (and transient ones
    /// that hit [`MAX_ATTEMPTS`]) are in [`PollStats::failed`].
    pub errors: usize,
    /// Messages marked seen as `"failed"` and left behind by the cursor.
    pub failed: Vec<FailedNotice>,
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
    /// The classifier's project slug, or `None` (design §3).
    pub project: Option<String>,
    /// The model's confidence in `project`, in `[0, 1]`.
    pub project_confidence: f64,
    pub plan: Vec<PlanItem>,
    /// The classifier's reason, including `"invalid calendar invite"` when
    /// the message carried a broken `text/calendar` part.
    pub reason: String,
    /// True when a parsed `text/calendar` part replaced the model's event
    /// facts (the real invite wins over the LLM).
    pub ics_override: bool,
    /// S/MIME facts of the message (spec §5); read-only for the classifier.
    pub smime: SmimeFacts,
    /// The S/MIME operations performed on this message (spec §7), for the
    /// audit trail.
    pub smime_events: Vec<SmimeEvent>,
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
    // A changed UIDVALIDITY invalidates every pre-extraction attempt key for
    // this mailbox: the same `account|folder|uidvalidity|uid` no longer names
    // the same message.
    let uidvalidity_changed = deps
        .state
        .cursor(&key)
        .is_some_and(|cursor| cursor.uidvalidity != uidvalidity);
    if uidvalidity_changed {
        deps.state
            .clear_attempts_with_prefix(&format!("{account}|{folder}|"));
    }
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
        failed: Vec::new(),
    };
    let mut out: Vec<ClassifiedMessage> = Vec::new();
    let mut max_uid: Option<u32> = None;
    let mut fail_min: Option<u32> = None;
    // Duplicate deliveries of one Message-ID share an attempt key; the cap
    // counts polls, not copies seen within one poll.
    let mut incremented: BTreeSet<String> = BTreeSet::new();

    for uid in uids {
        max_uid = max_uid.max(Some(uid));
        let raw = match deps.mail.fetch(uid, acct.max_message_bytes) {
            Ok(raw) => raw,
            Err(err) => {
                let failure = Failure {
                    account,
                    folder,
                    uid,
                    uidvalidity,
                    message_id: "",
                    subject: None,
                    from: None,
                    key: attempt_key(account, folder, uidvalidity, uid, None),
                    permanent: is_permanent_fetch_error(&err),
                };
                handle_failure(
                    deps.state,
                    &mut stats,
                    &mut fail_min,
                    &mut incremented,
                    failure,
                    &err,
                );
                log::warn!("{account}/{folder}: fetching uid {uid} failed: {err}");
                continue;
            }
        };
        let prepared = match prepare_and_extract(&raw, acct, account, deps.cfg.llm.max_input_chars)
        {
            Ok(prepared) => prepared,
            Err(err) => {
                // A message the extractor/parser cannot read is permanent:
                // retrying the same bytes can never succeed.
                let failure = Failure {
                    account,
                    folder,
                    uid,
                    uidvalidity,
                    message_id: "",
                    subject: None,
                    from: None,
                    key: attempt_key(account, folder, uidvalidity, uid, None),
                    permanent: true,
                };
                handle_failure(
                    deps.state,
                    &mut stats,
                    &mut fail_min,
                    &mut incremented,
                    failure,
                    &err,
                );
                log::warn!("{account}/{folder}: extracting uid {uid} failed: {err}");
                continue;
            }
        };
        let PreparedExtraction {
            extracted: ex,
            content: prepared_content,
            events: smime_events,
        } = prepared;
        let skey = seen_key(account, &ex.message_id);
        if deps.state.is_seen(&skey) {
            deps.state.clear_attempt(&skey);
            stats.skipped += 1;
            continue;
        }
        let mut cls: Classification = match deps.classifier.classify(&ex) {
            Ok(cls) => cls,
            Err(err) if crate::llm::is_temporarily_unavailable(&err) => {
                // The endpoint circuit is open: retry this message next poll
                // without counting a per-message attempt.
                stats.errors += 1;
                record_failure(&mut fail_min, uid);
                log::warn!("{account}/{folder}: classifying uid {uid} deferred: {err:#}");
                continue;
            }
            Err(err) => {
                let failure = Failure {
                    account,
                    folder,
                    uid,
                    uidvalidity,
                    message_id: &ex.message_id,
                    subject: Some(&ex.subject),
                    from: Some(&ex.from),
                    key: skey.clone(),
                    permanent: false,
                };
                handle_failure(
                    deps.state,
                    &mut stats,
                    &mut fail_min,
                    &mut incremented,
                    failure,
                    &err,
                );
                log::warn!("{account}/{folder}: classifying uid {uid} failed: {err}");
                continue;
            }
        };
        // A real text/calendar part is authoritative: the model must never
        // hallucinate a date over it. A broken invite is not actionable, so
        // it falls back to the default category with every non-notify action
        // queued. The helper is shared with `krantz classify --eml`.
        let ics_outcome = apply_ics(
            &mut cls,
            ex.ics.as_deref(),
            deps.cats,
            &format!("{account}/{folder} uid {uid}"),
        );
        let ics_override = ics_outcome == IcsOutcome::Applied;
        // Without decrypted content the body is unknowable: the default
        // category, confidence 0 and the documented reason hold the message
        // for review (design §6). Policy's low-confidence rule plus the
        // explicit force queue every non-notify action.
        let decryption_failed = ex.smime.decryption == SmimeDecryption::Failed;
        if decryption_failed {
            force_decryption_failure(&mut cls, deps.cats);
        }
        // A nested envelope leaves only ciphertext to extract (design §5):
        // hold it for review exactly like a failed decryption, with its own
        // reason.
        let nested_smime = ex.smime.error.as_deref() == Some("nested");
        if nested_smime {
            force_nested_smime(&mut cls, deps.cats);
        }
        // The folder-level context is shared by every message in the poll;
        // the S/MIME gate is per message (design §6), so resolve against a
        // copy rather than mutating `deps.policy`.
        let queue_dangerous = acct
            .smime
            .as_ref()
            .is_none_or(|smime| smime.queue_dangerous_on_bad_signature);
        let mut policy_ctx = deps.policy;
        policy_ctx.smime_gate = SmimeGate::for_message(&ex.smime, queue_dangerous);
        let mut plan = policy::resolve(deps.cats, &cls, &policy_ctx);
        // The forced fallbacks above carry untrustworthy categories/facts;
        // they are journaled neither as updates nor as audit events.
        let forced_fallback =
            ics_outcome == IcsOutcome::Rejected || decryption_failed || nested_smime;
        if forced_fallback {
            force_queue_non_notify(&mut plan);
        }
        // Journal updates are best-effort and never block mail actions
        // (design §12): only a normal classification with a confident
        // project label is journaled, and a dry run never mutates the
        // journal or calls the model.
        if let Some(sink) = deps.journal.as_mut()
            && let Some(project) = cls.project.as_deref()
            && cls.project_confidence >= deps.cfg.journal.min_confidence
            && !forced_fallback
            && !deps.cfg.general.dry_run
        {
            let digest = MailDigest {
                account: account.to_string(),
                message_id: ex.message_id.clone(),
                subject: ex.subject.clone(),
                from: ex.from.clone(),
                date: ex.date.clone(),
                category: cls.category.clone(),
                confidence: cls.confidence,
                body: if deps.cfg.llm.send_body {
                    cap_chars(&ex.text, deps.cfg.llm.max_input_chars)
                } else {
                    String::new()
                },
                facts: cls.facts.clone(),
                smime: ex.smime.clone(),
            };
            if let Err(err) = sink.update(project, &digest, &prepared_content) {
                log::warn!(
                    "{account}/{folder} uid {uid}: journal update for {project:?} failed: {err:#}"
                );
            }
        }
        deps.state.clear_attempt(&skey);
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
            project: cls.project,
            project_confidence: cls.project_confidence,
            plan,
            reason: cls.reason,
            ics_override,
            smime: ex.smime,
            smime_events,
            body: ex.text,
        });
    }

    // Record the cursor only when the search returned UIDs: an empty first
    // run (empty 7-day window) must stay a rescan, and a clean incremental
    // poll with no new mail leaves the stored cursor untouched. Transient
    // failures keep the cursor at the oldest failed UID so they are retried;
    // permanent failures and messages that hit the attempt cap are already
    // marked seen and no longer hold it back.
    if let Some(max_uid) = max_uid {
        let last = fail_min.map(|f| f.saturating_sub(1)).unwrap_or(max_uid);
        deps.state.set_cursor(key, uidvalidity, last);
    }
    Ok((stats, out))
}

/// One per-message failure, as handled by [`handle_failure`].
struct Failure<'a> {
    account: &'a str,
    folder: &'a str,
    uid: u32,
    uidvalidity: u32,
    message_id: &'a str,
    subject: Option<&'a str>,
    from: Option<&'a str>,
    /// The attempts key: the seen key when the Message-ID is known, else a
    /// per-mailbox-position key including the UIDVALIDITY (a fetch failure
    /// has no Message-ID to hash).
    key: String,
    permanent: bool,
}

/// Count one failed attempt and either mark the message `"failed"` (advance
/// the cursor past it, emit a [`FailedNotice`]) or hold the cursor back so
/// the next poll retries it.
fn handle_failure(
    state: &mut State,
    stats: &mut PollStats,
    fail_min: &mut Option<u32>,
    incremented: &mut BTreeSet<String>,
    failure: Failure<'_>,
    err: &anyhow::Error,
) {
    stats.errors += 1;
    // Already failed on an earlier poll (or earlier in this poll): never
    // notify or hold the cursor for it again.
    if state.is_seen(&failure.key) {
        return;
    }
    let attempts = if incremented.insert(failure.key.clone()) {
        state.bump_attempt_if_due(
            &failure.key,
            Utc::now(),
            chrono::Duration::seconds(ATTEMPT_INTERVAL_SECS),
        )
    } else {
        state.attempts.get(&failure.key).copied().unwrap_or(0)
    };
    if failure.permanent || attempts >= MAX_ATTEMPTS {
        state.mark_seen(
            failure.key.clone(),
            SeenEntry {
                at: now_rfc3339(),
                folder: failure.folder.to_string(),
                uid: failure.uid,
                category: "failed".to_string(),
                confidence: 0.0,
                action_ids: Vec::new(),
            },
        );
        stats.failed.push(FailedNotice {
            msg: MessageRef {
                account: failure.account.to_string(),
                folder: failure.folder.to_string(),
                uid: failure.uid,
                uidvalidity: failure.uidvalidity,
                message_id: failure.message_id.to_string(),
            },
            subject: failure.subject.map(str::to_string),
            from: failure.from.map(str::to_string),
            key: failure.key.clone(),
            error: err.to_string(),
        });
        state.clear_attempt(&failure.key);
    } else {
        record_failure(fail_min, failure.uid);
    }
}

/// The attempts key of one message: the dedupe key when the Message-ID is
/// known, else a stable per-mailbox-position key. The UIDVALIDITY is part of
/// the fallback key so a reset mailbox cannot make one message inherit
/// another message's attempt count.
fn attempt_key(
    account: &str,
    folder: &str,
    uidvalidity: u32,
    uid: u32,
    message_id: Option<&str>,
) -> String {
    match message_id {
        Some(message_id) => seen_key(account, message_id),
        None => format!("{account}|{folder}|{uidvalidity}|uid:{uid}"),
    }
}

/// Whether a fetch error is permanent: a message over `max_message_bytes`
/// can never be fetched successfully.
fn is_permanent_fetch_error(err: &anyhow::Error) -> bool {
    err.to_string().contains("max_message_bytes")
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

/// Truncate `text` to at most `max` characters (the journal prompt has its
/// own, smaller cap; this only enforces the configured input bound).
fn cap_chars(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    text.chars().take(max).collect()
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
    use std::path::Path;

    use chrono::DateTime;
    use sha2::Digest;

    use crate::categories::{Category, CategorySet};
    use crate::config::{Config, SmimeConfig};
    use crate::imapx::{Capabilities, MailSource};
    use crate::journal::MailDigest;
    use crate::llm::Classifier;
    use crate::model::{
        Action, Classification, EventFacts, Extracted, Facts, Mode, PlanItem, SmimeDecryption,
        SmimeEvent, SmimeFacts, SmimeSignature, SmimeTrust, Urgency,
    };
    use crate::policy::{PolicyCtx, SmimeGate};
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

        /// Add a full raw MIME message (for the `text/calendar` fixtures).
        fn add_raw(&mut self, uid: u32, raw: &[u8]) {
            self.messages.insert(uid, raw.to_vec());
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

        fn find_uid_by_message_id(
            &mut self,
            folder: &str,
            message_id: &str,
        ) -> Result<Option<u32>> {
            self.calls.push(format!("find {folder} {message_id}"));
            Ok(None)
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
        fail_message: String,
        facts: Facts,
        project: Option<String>,
        project_confidence: f64,
        calls: Vec<String>,
    }

    impl FakeClassifier {
        fn new(category: &str, confidence: f64) -> Self {
            Self {
                category: category.to_string(),
                confidence,
                fail_for: None,
                fail_message: "LLM endpoint kept failing (fake)".to_string(),
                facts: Facts::default(),
                project: None,
                project_confidence: 0.0,
                calls: Vec::new(),
            }
        }

        fn failing(category: &str, message_id: &str) -> Self {
            Self {
                fail_for: Some(message_id.to_string()),
                ..Self::new(category, 0.9)
            }
        }

        fn unavailable(category: &str, message_id: &str) -> Self {
            Self {
                fail_message: "LLM temporarily unavailable (circuit open)".to_string(),
                ..Self::failing(category, message_id)
            }
        }

        fn with_facts(mut self, facts: Facts) -> Self {
            self.facts = facts;
            self
        }

        fn with_project(mut self, project: &str, confidence: f64) -> Self {
            self.project = Some(project.to_string());
            self.project_confidence = confidence;
            self
        }
    }

    impl Classifier for FakeClassifier {
        fn classify(&mut self, ex: &Extracted) -> Result<Classification> {
            self.calls.push(ex.message_id.clone());
            if self.fail_for.as_deref() == Some(ex.message_id.as_str()) {
                anyhow::bail!("{}", self.fail_message);
            }
            Ok(Classification {
                category: self.category.clone(),
                confidence: self.confidence,
                reason: "fake classifier".to_string(),
                facts: self.facts.clone(),
                project: self.project.clone(),
                project_confidence: self.project_confidence,
            })
        }
    }

    /// A `JournalSink` that records every update; `fail` makes it error.
    #[derive(Default)]
    struct FakeSink {
        calls: Vec<(String, MailDigest)>,
        raw_lens: Vec<usize>,
        raws: Vec<Vec<u8>>,
        fail: bool,
    }

    impl JournalSink for FakeSink {
        fn update(&mut self, project: &str, mail: &MailDigest, raw: &[u8]) -> Result<()> {
            self.calls.push((project.to_string(), mail.clone()));
            self.raw_lens.push(raw.len());
            self.raws.push(raw.to_vec());
            if self.fail {
                anyhow::bail!("journal store exploded");
            }
            Ok(())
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
            smime_gate: SmimeGate::default(),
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
            journal: None,
        };
        let (stats, msgs) =
            poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
        (stats, msgs, state)
    }

    /// Poll with a journal sink attached, so journal tests can inspect calls.
    fn run_poll_journal(
        mut mail: FakeMail,
        mut classifier: FakeClassifier,
        mut state: State,
        config: Config,
        sink: &mut FakeSink,
    ) -> (PollStats, Vec<ClassifiedMessage>, State) {
        let cats = cats();
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
            journal: Some(sink),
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
                errors: 0,
                failed: Vec::new()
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
                journal: None,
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
                journal: None,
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
                journal: None,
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
                journal: None,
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
                    errors: 0,
                    failed: Vec::new()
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
                errors: 0,
                failed: Vec::new()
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
    fn oversized_fetch_is_permanent_and_advances_the_cursor() {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "Small", "fine");
        mail.add(2, "<big@example.org>", "Big", &"x".repeat(900)); // > 500 bytes
        let (stats, msgs, state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );
        assert_eq!(stats.fetched, 1);
        assert_eq!(stats.errors, 1);
        assert_eq!(stats.failed.len(), 1);
        let notice = &stats.failed[0];
        assert_eq!(notice.msg.uid, 2);
        assert_eq!(notice.msg.message_id, "");
        assert!(notice.error.contains("max_message_bytes"), "{notice:?}");
        assert_eq!(msgs.len(), 1);
        // A message over max_message_bytes can never succeed: it is marked
        // seen as failed, so the cursor advances past it instead of
        // re-downloading the whole tail forever.
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 2);
        assert!(state.is_seen(&key("m1@example.org")));
        assert!(state.is_seen(&attempt_key("work", "INBOX", 1, 2, None)));
        assert_eq!(
            state.seen[&attempt_key("work", "INBOX", 1, 2, None)].category,
            "failed"
        );
    }

    #[test]
    fn classify_failure_caps_attempts_then_advances_and_notifies() {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "A", "a");
        mail.add(2, "<m2@example.org>", "B", "b");
        let mut classifier = FakeClassifier::failing("invoice", "m2@example.org");
        let mut state = State::default();
        let cats = cats();
        let config = cfg();

        // The first poll counts one attempt; further polls within five
        // minutes are still transient but do not burn another attempt.
        for attempt in 1..MAX_ATTEMPTS {
            let mut deps = PollDeps {
                mail: &mut mail,
                classifier: &mut classifier,
                state: &mut state,
                cats: &cats,
                cfg: &config,
                policy: ctx(),
                journal: None,
            };
            let (stats, _) =
                poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
            assert_eq!(stats.failed, Vec::new(), "attempt {attempt}");
            assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 1);
            assert!(!state.is_seen(&key("m2@example.org")));
            assert_eq!(
                state.attempts.get(&key("m2@example.org")),
                Some(&1),
                "attempts are spaced, not counted per poll"
            );
        }

        // Simulate four spaced attempts already recorded; the next due
        // attempt reaches the cap and fails the message.
        let skey = key("m2@example.org");
        state.attempts.insert(skey.clone(), 4);
        state.attempt_times.insert(
            skey.clone(),
            (Utc::now() - chrono::Duration::minutes(6)).to_rfc3339(),
        );
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
            journal: None,
        };
        let (stats, _) = poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();
        assert_eq!(stats.errors, 1);
        assert_eq!(stats.failed.len(), 1, "one failed notice after the cap");
        let notice = &stats.failed[0];
        assert_eq!(notice.msg.uid, 2);
        assert_eq!(notice.msg.message_id, "m2@example.org");
        assert_eq!(notice.subject.as_deref(), Some("B"));
        assert!(
            notice.error.contains("LLM endpoint kept failing"),
            "{notice:?}"
        );
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 2);
        assert!(state.is_seen(&key("m2@example.org")));
        assert_eq!(state.seen[&key("m2@example.org")].category, "failed");
        // The attempt counter is cleared once the message is failed.
        assert!(state.attempts.is_empty(), "{:?}", state.attempts);
    }

    #[test]
    fn duplicate_deliveries_burn_only_one_attempt_per_poll() {
        // Two UIDs carry the same Message-ID; the classifier fails both. A
        // single poll must count one attempt, not two, so the retry cap is
        // measured in polls rather than duplicate deliveries.
        let mut mail = FakeMail::new(1);
        mail.add(1, "<same@example.org>", "Dup", "first");
        mail.add(2, "<same@example.org>", "Dup", "second");
        let classifier = FakeClassifier::failing("invoice", "same@example.org");

        let (stats, _msgs, state) = run_poll(mail, classifier, State::default(), cfg());

        assert_eq!(stats.errors, 2, "both copies were attempted");
        assert!(stats.failed.is_empty());
        assert_eq!(
            state.attempts.get(&key("same@example.org")),
            Some(&1),
            "one attempt per poll, not one per copy: {:?}",
            state.attempts
        );
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 0);
    }

    #[test]
    fn successful_message_clears_its_attempt_counter() {
        let mut state = State::default();
        state.bump_attempt(&key("m1@example.org"));
        state.bump_attempt(&key("m1@example.org"));
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "A", "a");
        let (stats, _msgs, state) =
            run_poll(mail, FakeClassifier::new("invoice", 0.9), state, cfg());
        assert_eq!(stats.fetched, 1);
        assert!(state.attempts.is_empty(), "{:?}", state.attempts);
    }

    #[test]
    fn uidvalidity_change_drops_old_per_uid_attempt_keys() {
        let mut state = State::default();
        state.set_cursor("work/INBOX".into(), 1, 0);
        let old_key = attempt_key("work", "INBOX", 1, 7, None);
        let other_key = attempt_key("work", "Other", 1, 7, None);
        assert_ne!(
            old_key,
            attempt_key("work", "INBOX", 2, 7, None),
            "the pre-extraction key must include UIDVALIDITY"
        );
        state.attempts.insert(old_key.clone(), 2);
        state.attempts.insert(other_key.clone(), 2);
        let mut mail = FakeMail::new(2); // the mailbox was reset
        mail.add(1, "<m1@example.org>", "A", "a");

        let (_stats, _msgs, state) =
            run_poll(mail, FakeClassifier::new("invoice", 0.9), state, cfg());

        assert!(
            !state.attempts.contains_key(&old_key),
            "reset mailbox keys must be dropped: {:?}",
            state.attempts
        );
        assert_eq!(
            state.attempts.get(&other_key),
            Some(&2),
            "other folders keep theirs"
        );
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
                errors: 1,
                failed: Vec::new()
            }
        );
        assert_eq!(msgs.len(), 1);
        assert_eq!(state.seen.len(), 1);
        assert!(!state.is_seen(&key("m2@example.org")));
        assert_eq!(state.cursor("work/INBOX").unwrap().last_uid, 1);
    }

    #[test]
    fn circuit_open_rejection_does_not_burn_a_per_message_attempt() {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "A", "a");
        mail.add(2, "<m2@example.org>", "B", "b");
        let classifier = FakeClassifier::unavailable("invoice", "m2@example.org");
        let (stats, msgs, state) = run_poll(mail, classifier, State::default(), cfg());

        assert_eq!(stats.errors, 1);
        assert!(stats.failed.is_empty());
        assert_eq!(msgs.len(), 1);
        assert!(
            !state.attempts.contains_key(&key("m2@example.org")),
            "a circuit-open rejection must not count an attempt: {:?}",
            state.attempts
        );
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
                errors: 0,
                failed: Vec::new()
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

    #[test]
    fn injected_body_cannot_add_actions_beyond_the_category() {
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, include_bytes!("../testdata/eml/injection.eml"));
        let mut config = cfg();
        config.accounts.get_mut("work").unwrap().max_message_bytes = 65_536;
        let (stats, msgs, _state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            config,
        );

        assert_eq!(stats.fetched, 1);
        let plan = &msgs[0].plan;
        assert_eq!(
            plan,
            &vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into(),
                },
                mode: Mode::Auto,
            }],
            "the body must not add actions the category did not declare"
        );
        assert!(
            plan.iter()
                .all(|item| matches!(item.action, Action::ImapMove { .. })),
            "unexpected action from injected text: {plan:?}"
        );
    }

    // --- correctness-review regressions ---

    #[test]
    fn ics_facts_override_the_llm_event() {
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, include_bytes!("../testdata/eml/invite.eml"));
        let hallucinated = Facts {
            event: Some(EventFacts {
                summary: "Hallucinated meeting".into(),
                start: "2025-01-01T00:00:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            ..Facts::default()
        };
        let classifier = FakeClassifier::new("meeting-invite", 0.9).with_facts(hallucinated);
        let mut config = cfg();
        config.accounts.get_mut("work").unwrap().max_message_bytes = 65_536;

        let (stats, msgs, _state) = run_poll(mail, classifier, State::default(), config);

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert!(
            m.ics_override,
            "the ICS must be audited as the winning source"
        );
        let event = m.facts.event.as_ref().expect("ICS event facts");
        assert_eq!(
            event.start, "2026-12-02T10:00:00+01:00",
            "the invite's DTSTART must replace the LLM's date"
        );
        assert_eq!(event.end.as_deref(), Some("2026-12-02T11:00:00+01:00"));
        assert_eq!(event.summary, "Kickoff");
    }

    #[test]
    fn invalid_ics_forces_the_default_category_and_queues_actions() {
        let raw = "From: Carol <carol@example.org>\r\nTo: me@example.org\r\n\
                   Subject: Broken invite\r\nMessage-ID: <bad-ics@example.org>\r\n\
                   MIME-Version: 1.0\r\n\
                   Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                   --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n\
                   --b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n\
                   BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:t-1\r\n\
                   DTSTART:20261202T100000\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n\
                   --b--\r\n";
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, raw.as_bytes());
        // The LLM confidently claims an invoice with a concrete date; the
        // broken invite must still be held (default category, all queued).
        let hallucinated = Facts {
            event: Some(EventFacts {
                summary: "Hallucinated".into(),
                start: "2026-12-02T10:00:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            ..Facts::default()
        };
        let mut classifier = FakeClassifier::new("invoice", 0.9).with_facts(hallucinated);
        let mut config = cfg();
        config.accounts.get_mut("work").unwrap().max_message_bytes = 65_536;
        // A zero threshold makes the explicit force-queue loop the only
        // reason the move ends up queued: policy alone would leave it Auto.
        let mut cats = cats();
        cats.confidence_threshold = 0.0;
        let mut state = State::default();
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
            journal: None,
        };
        let (stats, msgs) =
            poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert_eq!(m.category, "needs-review", "default category forced");
        assert_eq!(m.confidence, 0.0);
        assert_eq!(m.reason, "invalid calendar invite");
        assert!(m.facts.event.is_none());
        assert_eq!(
            m.plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Unsorted".into()
                },
                mode: Mode::Queue,
            }],
            "the force-queue loop must override the category's auto move"
        );
    }

    // --- S/MIME pipeline integration (spec §5, §6) ---

    const SMIME_ENVELOPED: &[u8] = include_bytes!("../testdata/smime/enveloped.eml");
    const SMIME_SIGNED: &[u8] = include_bytes!("../testdata/smime/signed.eml");
    const SMIME_INNER: &str = "From: Bob <bob@example.org>\r\nTo: me@example.org\r\n\
        Subject: Decrypted invoice\r\nMessage-ID: <inner@example.org>\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\r\ndecrypted body\r\n";

    fn smime_script(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake S/MIME tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).expect("chmod fake S/MIME tool");
        }
        path.to_string_lossy().into_owned()
    }

    /// A fake `certutil` whose listing has one personal certificate, `Alice`.
    fn fake_smime_certutil(dir: &Path) -> String {
        smime_script(
            dir,
            "certutil",
            r#"
if [ "$1" = "-H" ]; then printf 'Usage: certutil [options]\n' >&2; exit 1; fi
has_a=0
while [ $# -gt 0 ]; do
  case "$1" in -a) has_a=1 ;; esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT-DATA' '-----END CERTIFICATE-----'
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice                                                        u,u,u
LIST
"#,
        )
    }

    fn fake_smime_pk12util(dir: &Path) -> String {
        smime_script(
            dir,
            "pk12util",
            r#"
out=""
while [ $# -gt 0 ]; do
  case "$1" in -o) shift; out="$1" ;; esac
  shift
done
[ -n "$out" ] || exit 5
printf 'PKCS12-DATA' > "$out"
"#,
        )
    }

    /// A fake `openssl`: exports the identity PKCS#12, decrypts into
    /// `decrypted`, and verifies into a fixed inner message.
    fn fake_smime_openssl(
        dir: &Path,
        decrypted: &Path,
        decrypt_exit: u8,
        verify_exit: u8,
    ) -> String {
        smime_script(
            dir,
            "openssl",
            &format!(
                r#"
if [ "$1" = "pkcs12" ]; then
  out=""
  while [ $# -gt 0 ]; do case "$1" in -out) shift; out="$1" ;; esac; shift; done
  [ -n "$out" ] || exit 4
  printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'KEY-DATA' '-----END PRIVATE KEY-----' \
    '-----BEGIN CERTIFICATE-----' 'CERT-DATA' '-----END CERTIFICATE-----' > "$out"
  exit 0
fi
if [ "$1" = "smime" ] && [ "$2" = "-decrypt" ]; then
  cat > /dev/null
  [ {decrypt_exit} -eq 0 ] || exit {decrypt_exit}
  cat '{decrypted}'
  exit 0
fi
if [ "$1" = "smime" ] && [ "$2" = "-verify" ]; then
  cat > /dev/null
  signer=""
  prev=""
  for a in "$@"; do
    case "$prev" in
      -signer) signer="$a" ;;
    esac
    prev="$a"
  done
  if [ -n "$signer" ]; then
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'SIGNER' '-----END CERTIFICATE-----' > "$signer"
  fi
  [ {verify_exit} -eq 0 ] || exit {verify_exit}
  printf 'From: Alice <alice@example.org>\r\nSubject: Verified invoice\r\nMessage-ID: <verified@example.org>\r\nContent-Type: text/plain\r\n\r\nverified body\r\n'
  exit 0
fi
if [ "$1" = "x509" ]; then
  printf '%s\n' 'alice@example.org' 'subject=CN = Alice Smith, O = Example'
  exit 0
fi
exit 2
"#,
                decrypted = decrypted.display(),
            ),
        )
    }

    fn smime_account_cfg(
        dir: &Path,
        decrypted: &Path,
        decrypt_exit: u8,
        verify_exit: u8,
        ca: Option<&Path>,
    ) -> SmimeConfig {
        SmimeConfig {
            enabled: true,
            nss_db: dir.join("nssdb").to_string_lossy().into_owned(),
            identity: "Alice".into(),
            password_cmd: Vec::new(),
            openssl: fake_smime_openssl(dir, decrypted, decrypt_exit, verify_exit),
            certutil: fake_smime_certutil(dir),
            pk12util: fake_smime_pk12util(dir),
            openssl_timeout_seconds: 5,
            trusted_ca_file: ca
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or_default(),
            queue_dangerous_on_bad_signature: true,
        }
    }

    fn config_with_smime(
        dir: &Path,
        decrypted: &Path,
        decrypt_exit: u8,
        verify_exit: u8,
        ca: Option<&Path>,
    ) -> Config {
        let mut config = cfg();
        let acct = config.accounts.get_mut("work").unwrap();
        acct.max_message_bytes = 65_536;
        acct.smime = Some(smime_account_cfg(
            dir,
            decrypted,
            decrypt_exit,
            verify_exit,
            ca,
        ));
        config
    }

    /// [`cats`] with a `notify` in the default category, so the S/MIME review
    /// fallbacks can prove that notify stays `Auto`.
    fn cats_with_default_notify() -> CategorySet {
        let mut cats = cats();
        let default = cats.default_category.clone();
        let category = cats
            .categories
            .iter_mut()
            .find(|category| category.slug == default)
            .expect("default category present");
        category.auto.push(Action::Notify {
            urgency: Urgency::Normal,
        });
        cats
    }

    #[test]
    fn encrypted_mail_is_decrypted_before_extraction() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(&decrypted, SMIME_INNER).unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 0, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);

        let (stats, msgs, _state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            config,
        );

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert!(
            m.body.contains("decrypted body"),
            "extraction must see the plaintext, got {:?}",
            m.body
        );
        assert!(
            !m.body.contains("dummy enveloped content"),
            "the envelope must not reach extraction: {:?}",
            m.body
        );
        assert!(m.smime.encrypted);
        assert_eq!(m.smime.decryption, SmimeDecryption::Ok);
        assert_eq!(m.smime_events.len(), 1);
        assert_eq!(m.smime_events[0].kind, "decrypt");
        assert_eq!(m.smime_events[0].result, "ok");
    }

    #[test]
    fn the_journal_sink_receives_decrypted_content_with_its_attachments() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(
            &decrypted,
            "From: Bob <bob@example.org>\r\nTo: me@example.org\r\n\
             Subject: Decrypted invoice\r\nMessage-ID: <inner@example.org>\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"inner-boundary\"\r\n\
             \r\n--inner-boundary\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\r\ndecrypted body\r\n\
             --inner-boundary\r\n\
             Content-Type: text/plain; name=\"notes.txt\"\r\n\
             Content-Disposition: attachment; filename=\"notes.txt\"\r\n\r\n\
             inside the envelope\r\n\
             --inner-boundary--\r\n",
        )
        .unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 0, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);
        let mut sink = FakeSink::default();

        let (stats, _msgs, _state) = run_poll_journal(
            mail,
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.9),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert_eq!(sink.raws.len(), 1);
        let raw = &sink.raws[0];
        let text = String::from_utf8_lossy(raw);
        assert!(
            text.contains("inside the envelope"),
            "the sink must see the decrypted attachment, got {text:?}"
        );
        assert!(
            !text.contains("dummy enveloped content"),
            "the envelope must not reach the journal sink"
        );
        let caps = crate::journal::attach::AttachmentCaps {
            max_file: 1_048_576,
            max_mail: 1_048_576,
            max_count: 10,
        };
        let collected = crate::journal::attach::collect(raw, &caps).unwrap();
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].name, "notes.txt");
    }

    #[test]
    fn decryption_failure_forces_default_and_queues_actions() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(&decrypted, SMIME_INNER).unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 1, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);
        // A zero threshold makes the explicit fallback the only reason the
        // category, confidence and action mode change.
        let mut cats = cats_with_default_notify();
        cats.confidence_threshold = 0.0;
        let hallucinated = Facts {
            event: Some(EventFacts {
                summary: "Hallucinated".into(),
                start: "2026-12-02T10:00:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            ..Facts::default()
        };
        let mut classifier = FakeClassifier::new("invoice", 0.9).with_facts(hallucinated);
        let mut state = State::default();
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
            journal: None,
        };

        let (stats, msgs) =
            poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert_eq!(m.smime.decryption, SmimeDecryption::Failed);
        assert_eq!(m.smime.error.as_deref(), Some("decrypt_failed"));
        assert_eq!(m.category, "needs-review", "default category forced");
        assert_eq!(m.confidence, 0.0);
        assert_eq!(m.reason, "encrypted mail could not be decrypted");
        assert!(m.facts.event.is_none(), "no event facts without a body");
        assert_eq!(
            m.plan,
            vec![
                PlanItem {
                    action: Action::ImapMove {
                        folder: "Unsorted".into()
                    },
                    mode: Mode::Queue,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "every non-notify action must be queued; notify stays auto"
        );
    }

    #[test]
    fn nested_smime_forces_default_and_queues_actions() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        // Decrypting the outer envelope yields another envelope: one layer
        // too many (design §5), so only ciphertext is left to extract.
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(&decrypted, SMIME_ENVELOPED).unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 0, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);
        let mut cats = cats_with_default_notify();
        cats.confidence_threshold = 0.0;
        let hallucinated = Facts {
            event: Some(EventFacts {
                summary: "Hallucinated".into(),
                start: "2026-12-02T10:00:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            ..Facts::default()
        };
        let mut classifier = FakeClassifier::new("invoice", 0.9).with_facts(hallucinated);
        let mut state = State::default();
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
            journal: None,
        };

        let (stats, msgs) =
            poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert_eq!(m.smime.decryption, SmimeDecryption::Ok);
        assert_eq!(m.smime.error.as_deref(), Some("nested"));
        assert_eq!(m.smime_events[0].result, "nested");
        assert_eq!(m.category, "needs-review", "default category forced");
        assert_eq!(m.confidence, 0.0);
        assert_eq!(m.reason, NESTED_SMIME_REASON);
        assert!(m.facts.event.is_none(), "no event facts without a body");
        assert_eq!(
            m.plan,
            vec![
                PlanItem {
                    action: Action::ImapMove {
                        folder: "Unsorted".into()
                    },
                    mode: Mode::Queue,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "every non-notify action must be queued; notify stays auto"
        );
    }

    #[test]
    fn signed_mail_keeps_category_but_carries_facts() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("trust.pem");
        std::fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let decrypted = dir.path().join("unused");
        let config = config_with_smime(dir.path(), &decrypted, 1, 0, Some(&ca));
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_SIGNED);

        let (stats, msgs, _state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            config,
        );

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert_eq!(m.category, "invoice", "a good signature changes nothing");
        assert_eq!(m.confidence, 0.9);
        assert_eq!(
            m.plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into()
                },
                mode: Mode::Auto,
            }]
        );
        assert!(m.smime.signed);
        assert_eq!(m.smime.signature, SmimeSignature::Valid);
        assert_eq!(m.smime.trust, SmimeTrust::Trusted);
        assert_eq!(
            m.smime.signer.as_deref(),
            Some("Alice Smith <alice@example.org>")
        );
        assert_eq!(m.smime_events.len(), 1);
        assert_eq!(m.smime_events[0].kind, "verify");
        assert_eq!(m.smime_events[0].result, "valid");
        assert!(
            m.body.contains("verified body"),
            "verified content must reach extraction: {:?}",
            m.body
        );
    }

    #[test]
    fn invalid_signature_queues_a_dangerous_auto_action_even_when_opted_in() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let decrypted = dir.path().join("unused");
        // verify exits non-zero: the signature is invalid (spec §6).
        let config = config_with_smime(dir.path(), &decrypted, 1, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_SIGNED);

        // A category that explicitly opts dangerous actions into `auto`: the
        // S/MIME gate must still hold them for review.
        let mut cats = cats();
        cats.categories.push(Category {
            name: "Trash bin".into(),
            slug: "trash-bin".into(),
            prose: String::new(),
            auto: vec![
                Action::ImapTrash,
                Action::Notify {
                    urgency: Urgency::Normal,
                },
            ],
            queue: Vec::new(),
            never: Vec::new(),
            allow_dangerous_auto: true,
        });
        let mut classifier = FakeClassifier::new("trash-bin", 0.9);
        let mut state = State::default();
        let mut deps = PollDeps {
            mail: &mut mail,
            classifier: &mut classifier,
            state: &mut state,
            cats: &cats,
            cfg: &config,
            policy: ctx(),
            journal: None,
        };

        let (stats, msgs) =
            poll_folder(&mut deps, "work", "INBOX", &config.accounts["work"]).unwrap();

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert!(m.smime.signed);
        assert_eq!(m.smime.signature, SmimeSignature::Invalid);
        assert_eq!(
            m.plan,
            vec![
                PlanItem {
                    action: Action::ImapTrash,
                    mode: Mode::Queue,
                },
                PlanItem {
                    action: Action::Notify {
                        urgency: Urgency::Normal
                    },
                    mode: Mode::Auto,
                },
            ],
            "an invalid signature must queue the dangerous action; notify stays auto"
        );
    }

    #[test]
    fn outer_message_id_wins_over_inner_for_dedupe() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(&decrypted, SMIME_INNER).unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 0, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);

        let (_stats, msgs, state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            config,
        );

        let m = &msgs[0];
        assert_eq!(
            m.subject, "Decrypted invoice",
            "the inner message must drive the content"
        );
        assert_eq!(
            m.msg.message_id, "smime-enveloped-001@example.org",
            "the IMAP identity must survive decryption"
        );
        assert_eq!(m.seen_key, key("smime-enveloped-001@example.org"));
        assert!(state.is_seen(&key("smime-enveloped-001@example.org")));
        assert!(
            !state.is_seen(&key("inner@example.org")),
            "the decrypted inner Message-ID must not own the dedupe key"
        );
    }

    #[test]
    fn plain_mail_keeps_the_extractors_message_id() {
        // The raw header reader keeps the trailing comment; the extractor
        // normalizes it away. Plain mail must keep the extractor's value:
        // only S/MIME content replacement justifies the outer override.
        let raw = "From: Alice <alice@example.org>\r\nTo: me@example.org\r\n\
                   Subject: Plain\r\nMessage-ID: <plain@example.org> (comment)\r\n\r\n\
                   body\r\n";
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, raw.as_bytes());

        let (stats, msgs, _state) = run_poll(
            mail,
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
        );

        assert_eq!(stats.fetched, 1);
        let m = &msgs[0];
        assert_eq!(m.smime, SmimeFacts::default(), "plain mail is not S/MIME");
        assert_eq!(
            m.msg.message_id, "plain@example.org",
            "the extractor normalization must win for plain mail"
        );
        assert_eq!(m.seen_key, key("plain@example.org"));
    }

    // --- S/MIME facts and events (spec §5) ---

    #[test]
    fn classified_message_carries_facts_and_events() {
        let message = ClassifiedMessage {
            seen_key: "abc".into(),
            msg: MessageRef {
                account: "work".into(),
                folder: "INBOX".into(),
                uid: 42,
                uidvalidity: 1,
                message_id: "<m1@example.org>".into(),
            },
            subject: "Signed invoice".into(),
            from: "Alice <alice@example.org>".into(),
            category: "invoice".into(),
            confidence: 0.9,
            project: Some("krantz".into()),
            project_confidence: 0.81,
            facts: Facts::default(),
            plan: Vec::new(),
            reason: "r".into(),
            ics_override: false,
            body: String::new(),
            smime: SmimeFacts {
                signed: true,
                signer: Some("Alice <alice@example.org>".into()),
                signature: SmimeSignature::Valid,
                trust: SmimeTrust::Trusted,
                ..SmimeFacts::default()
            },
            smime_events: vec![SmimeEvent {
                kind: "smime.verify".into(),
                result: "ok".into(),
                signer: Some("alice@example.org".into()),
                trust: Some(SmimeTrust::Trusted),
                error: None,
                duration_ms: 12,
            }],
        };
        assert!(message.smime.signed);
        assert_eq!(message.smime.signature, SmimeSignature::Valid);
        assert_eq!(message.smime_events.len(), 1);
        let event = &message.smime_events[0];
        assert_eq!(event.kind, "smime.verify");
        assert_eq!(event.result, "ok");
        assert_eq!(event.trust, Some(SmimeTrust::Trusted));
        assert_eq!(event.duration_ms, 12);
    }

    // --- journal sink (design §3, §12) ---

    fn one_mail() -> FakeMail {
        let mut mail = FakeMail::new(1);
        mail.add(1, "<m1@example.org>", "Invoice 7", "Please pay.");
        mail
    }

    #[test]
    fn project_labeled_mail_calls_the_sink_once_with_the_digest() {
        let mut sink = FakeSink::default();
        let mut config = cfg();
        config.llm.send_body = true;
        let (stats, msgs, _state) = run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert_eq!(sink.calls.len(), 1, "one call per project-labeled mail");
        let (project, digest) = &sink.calls[0];
        assert_eq!(project, "krantz");
        assert_eq!(digest.account, "work");
        assert_eq!(digest.message_id, "m1@example.org");
        assert_eq!(digest.subject, "Invoice 7");
        assert_eq!(digest.from, "Alice <alice@example.org>");
        assert!(!digest.date.is_empty(), "the mail date is carried");
        assert_eq!(digest.category, "invoice");
        assert_eq!(digest.confidence, 0.9);
        assert_eq!(digest.body.trim(), "Please pay.");
        assert_eq!(digest.facts, Facts::default());
        assert_eq!(digest.smime, SmimeFacts::default());
        assert!(sink.raw_lens[0] > 0, "the raw message is available");

        // The message also carries its project label for `why`.
        assert_eq!(msgs[0].project.as_deref(), Some("krantz"));
        assert_eq!(msgs[0].project_confidence, 0.81);
    }

    #[test]
    fn low_project_confidence_skips_the_journal() {
        let mut sink = FakeSink::default();
        let (stats, msgs, _state) = run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.2),
            State::default(),
            cfg(),
            &mut sink,
        );

        assert_eq!(stats.fetched, 1, "mail triage still runs");
        assert!(
            sink.calls.is_empty(),
            "below min_confidence: no journal call"
        );
        assert_eq!(
            msgs[0].project.as_deref(),
            Some("krantz"),
            "the label is still reported"
        );
    }

    #[test]
    fn mail_without_a_project_skips_the_journal() {
        let mut sink = FakeSink::default();
        let (stats, _msgs, _state) = run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9),
            State::default(),
            cfg(),
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert!(sink.calls.is_empty(), "no project means no journal");
    }

    #[test]
    fn a_sink_error_does_not_abort_the_poll_or_the_plan() {
        let mut sink = FakeSink {
            fail: true,
            ..FakeSink::default()
        };
        let (stats, msgs, state) = run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            cfg(),
            &mut sink,
        );

        assert_eq!(stats.fetched, 1, "the mail was still classified");
        assert_eq!(stats.errors, 0, "a journal failure is not a poll failure");
        assert_eq!(sink.calls.len(), 1, "the sink was called and failed");
        assert_eq!(msgs.len(), 1);
        assert!(
            !msgs[0].plan.is_empty(),
            "the mail action plan still exists: {:?}",
            msgs[0].plan
        );
        assert!(state.is_seen(&key("m1@example.org")));
    }

    #[test]
    fn a_forced_fallback_is_not_journaled() {
        let raw = "From: Carol <carol@example.org>\r\nTo: me@example.org\r\n\
                   Subject: Broken invite\r\nMessage-ID: <bad-ics@example.org>\r\n\
                   MIME-Version: 1.0\r\n\
                   Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                   --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n\
                   --b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n\
                   BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:t-1\r\n\
                   DTSTART:20261202T100000\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n\
                   --b--\r\n";
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, raw.as_bytes());
        let mut config = cfg();
        config.accounts.get_mut("work").unwrap().max_message_bytes = 65_536;
        let mut sink = FakeSink::default();

        let (stats, msgs, _state) = run_poll_journal(
            mail,
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert_eq!(msgs[0].reason, "invalid calendar invite");
        assert!(
            sink.calls.is_empty(),
            "a rejected invite is untrustworthy and must not be journaled"
        );
    }

    #[test]
    fn send_body_false_keeps_the_digest_body_empty() {
        let mut sink = FakeSink::default();
        let mut config = cfg();
        config.llm.send_body = false;
        run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(sink.calls.len(), 1);
        assert_eq!(
            sink.calls[0].1.body, "",
            "send_body = false must never send the body"
        );
    }

    #[test]
    fn the_digest_body_is_capped_by_characters() {
        assert_eq!(cap_chars("abcdef", 3), "abc");
        assert_eq!(cap_chars("abc", 3), "abc");
        assert_eq!(
            cap_chars("äöü", 2),
            "äö",
            "the cap counts characters, not bytes"
        );
    }

    #[test]
    fn dry_run_does_not_call_the_journal_but_keeps_the_plan() {
        let mut sink = FakeSink::default();
        let mut config = cfg();
        config.general.dry_run = true;
        let (stats, msgs, _state) = run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1, "dry run still classifies");
        assert!(
            sink.calls.is_empty(),
            "a dry run must never touch the journal or its model"
        );
        assert_eq!(
            msgs[0].plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into()
                },
                mode: Mode::Auto,
            }],
            "the normal mail plan is unchanged"
        );
    }

    #[test]
    fn a_multi_message_poll_calls_the_sink_once_per_project_mail() {
        let mut sink = FakeSink::default();
        let (stats, msgs, _state) = run_poll_journal(
            mail_three(1),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            cfg(),
            &mut sink,
        );

        assert_eq!(stats.fetched, 3);
        assert_eq!(sink.calls.len(), 3, "one call per project-labeled mail");
        let subjects: Vec<&str> = sink
            .calls
            .iter()
            .map(|(_, digest)| digest.subject.as_str())
            .collect();
        assert_eq!(subjects, vec!["Invoice 7", "Invoice 8", "Invoice 9"]);
        assert!(
            sink.calls.iter().all(|(project, _)| project == "krantz"),
            "every call names the classified project"
        );
        assert!(msgs.iter().all(|m| m.project.as_deref() == Some("krantz")));
    }

    #[test]
    fn project_confidence_equal_to_the_minimum_calls_the_sink() {
        let mut sink = FakeSink::default();
        let config = cfg();
        let threshold = config.journal.min_confidence;
        let (stats, _msgs, _state) = run_poll_journal(
            one_mail(),
            FakeClassifier::new("invoice", 0.9).with_project("krantz", threshold),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert_eq!(
            sink.calls.len(),
            1,
            "the minimum is inclusive ({threshold})"
        );
    }

    #[test]
    fn decryption_failure_is_not_journaled() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(&decrypted, SMIME_INNER).unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 1, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);
        let mut sink = FakeSink::default();

        let (stats, msgs, _state) = run_poll_journal(
            mail,
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert_eq!(msgs[0].smime.decryption, SmimeDecryption::Failed);
        assert!(
            sink.calls.is_empty(),
            "a failed decryption has no trustworthy content to journal"
        );
    }

    #[test]
    fn nested_smime_is_not_journaled() {
        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        // Decrypting the outer envelope yields another envelope.
        let decrypted = dir.path().join("decrypted.eml");
        std::fs::write(&decrypted, SMIME_ENVELOPED).unwrap();
        let config = config_with_smime(dir.path(), &decrypted, 0, 1, None);
        let mut mail = FakeMail::new(1);
        mail.add_raw(1, SMIME_ENVELOPED);
        let mut sink = FakeSink::default();

        let (stats, msgs, _state) = run_poll_journal(
            mail,
            FakeClassifier::new("invoice", 0.9).with_project("krantz", 0.81),
            State::default(),
            config,
            &mut sink,
        );

        assert_eq!(stats.fetched, 1);
        assert_eq!(msgs[0].smime.error.as_deref(), Some("nested"));
        assert!(
            sink.calls.is_empty(),
            "a nested envelope leaves only ciphertext to journal"
        );
    }
}
