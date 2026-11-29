//! The daemon runtime (spec §3, §12, §15): one process, one thread, one
//! writer.
//!
//! [`Runtime`] owns every mutable piece of state the loop needs: the
//! in-memory [`State`] (persisted as `state.json`), the file-backed
//! [`Queue`], the [`Audit`] log, one [`MailSource`] per account (lazy
//! connect with backoff), the [`CalendarStore`], the rate-limiting
//! [`Notifier`], and the [`Classifier`]. The loop is single-threaded and
//! blocking:
//!
//! - [`Runtime::tick`] consumes `control/` and `decisions/` files, then
//!   persists state once;
//! - [`Runtime::poll_due`] polls every watched folder when due, dispatches
//!   auto actions, enqueues review plans, and persists per folder;
//! - [`Runtime::reconcile`] resolves `pending/*.inflight` leftovers against
//!   server state at startup (spec §12 crash windows);
//! - [`run`] loads config and categories, takes the PID `flock`, installs
//!   `SIGTERM`/`SIGINT`, and drives the 1 s loop until shutdown.
//!
//! Persist ordering (critical, spec §12): after `poll_folder` returns, the
//! runtime dispatches every plan item, writes `pending/` files for queued
//! items, and only then records the action ids on the seen entry and saves
//! `state.json` — once per folder. Seen entries are never persisted before
//! auto actions have been dispatched.

use std::collections::BTreeMap;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::json;
use sha2::Digest;

use crate::actions::{self, ActionCtx, Outcome, execute_action};
use crate::audit::{Audit, message_id_hash};
use crate::caldav::{CalDavClient, CalendarStore, vevent};
use crate::categories::CategorySet;
use crate::config::{Config, NotifyBackend};
use crate::folders;
use crate::imapx::{ImapSession, MailSource};
use crate::journal::{
    JournalRegistry, JournalService, JournalStore, LlmJournalModel, MailDigest, ProjectSummary,
};
use crate::llm::{Classifier, LlmClient};
use crate::model::{Action, Facts, MessageRef, Mode, PlanItem, SmimeFacts};
use crate::notify::{
    CommandNotifier, DesktopNotifier, Notification, Notifier, NullNotifier, Service,
};
use crate::paths::Paths;
use crate::pipeline::{self, ClassifiedMessage, PollDeps};
use crate::policy::{PolicyCtx, SmimeGate};
use crate::secrets;
use crate::store::queue::{ControlCmd, DecisionKind, PendingItem, Queue, new_id};
use crate::store::state::{State, Undo};
use anyhow::{Context, Result, bail};

/// The reconnect backoff schedule: 5 s → 5 min, doubling (spec §15).
#[allow(dead_code)]
const BACKOFF_MIN_SECONDS: u64 = 5;
#[allow(dead_code)]
const BACKOFF_MAX_SECONDS: u64 = 300;
/// The audit log rotation: 50 MB, five generations (spec §13).
#[allow(dead_code)]
pub(crate) const AUDIT_MAX_BYTES: u64 = 50 * 1024 * 1024;
#[allow(dead_code)]
pub(crate) const AUDIT_GENERATIONS: u8 = 5;
/// The seen/undo retention (spec §12).
#[allow(dead_code)]
const PRUNE_DAYS: i64 = 90;

/// The daemon: every mutable piece of state the single loop owns (spec §2).
pub struct Runtime {
    cfg: Config,
    cats: CategorySet,
    paths: Paths,
    state: State,
    queue: Queue,
    audit: Audit,
    /// One lazy slot per configured account: `None` until connected (or
    /// after a dropped session).
    mail: BTreeMap<String, Option<Box<dyn MailSource>>>,
    /// `(current delay, retry allowed at)` per account in backoff.
    mail_backoff: BTreeMap<String, (u64, DateTime<Utc>)>,
    /// The calendar backend; `None` when no `[calendar.NAME]` is configured.
    cal: Option<Box<dyn CalendarStore>>,
    /// The notification sink (`Service` wrapping the configured backend).
    notifier: Box<dyn Notifier>,
    classifier: Box<dyn Classifier>,
    /// The journal updater; built only when `[journal] enabled`, and left
    /// `None` by `with_deps` (tests inject fakes at the pipeline level).
    journal: Option<JournalService>,
    /// When the next poll cycle runs; `None` = poll immediately.
    next_poll: Option<DateTime<Utc>>,
    /// Timestamps of new messages in the burst window (spec §9 burst breaker).
    recent_messages: Vec<DateTime<Utc>>,
    /// When the burst breaker last notified (at most once per window).
    burst_notified_at: Option<DateTime<Utc>>,
    /// Whether in-memory state changed since the last durable save.
    dirty: bool,
}

impl Runtime {
    /// Build the runtime around injected dependencies (tests). `mail` is
    /// associated with the first configured account; the other accounts
    /// have no session.
    pub fn with_deps(
        cfg: Config,
        cats: CategorySet,
        paths: Paths,
        mail: Box<dyn MailSource>,
        cal: Box<dyn CalendarStore>,
        notifier: Box<dyn Notifier>,
        classifier: Box<dyn Classifier>,
    ) -> Result<Self> {
        paths.ensure()?;
        let first_account = cfg
            .accounts
            .keys()
            .next()
            .context("no [account.NAME] table configured")?
            .clone();
        let mut slots = BTreeMap::new();
        slots.insert(first_account.clone(), Some(mail));
        for account in cfg.accounts.keys() {
            slots.entry(account.clone()).or_insert(None);
        }

        let state = match State::load(&paths.state_file) {
            Ok(state) => state,
            Err(err) => {
                log::warn!("starting with empty state: {err:#}");
                State::default()
            }
        };
        let audit = Audit::open(&paths.audit_file, AUDIT_MAX_BYTES, AUDIT_GENERATIONS)
            .with_context(|| format!("opening audit log {}", paths.audit_file.display()))?;
        let state_dir = paths.state_dir.clone();

        Ok(Runtime {
            cfg,
            cats,
            paths,
            state,
            queue: Queue::new(state_dir),
            audit,
            mail: slots,
            mail_backoff: BTreeMap::new(),
            cal: Some(cal),
            notifier,
            classifier,
            journal: None,
            next_poll: None,
            recent_messages: Vec::new(),
            burst_notified_at: None,
            dirty: false,
        })
    }

    /// Build the runtime with real clients (the `run` entry point): connect
    /// and verify every account up front (fail-fast), the CalDAV client when
    /// a calendar is configured, the configured notification backend, and
    /// the LLM classifier. Loads `state.json` (missing or corrupt starts
    /// empty, spec §12) and opens the audit log.
    pub fn new(cfg: Config, cats: CategorySet, paths: Paths) -> Result<Self> {
        paths.ensure()?;
        let state = match State::load(&paths.state_file) {
            Ok(state) => state,
            Err(err) => {
                // Both primary and backup unreadable: start empty and let
                // the cursor logic rescan from IMAP (spec §12).
                log::error!("starting with empty state: {err:#}");
                State::default()
            }
        };
        let audit = Audit::open(&paths.audit_file, AUDIT_MAX_BYTES, AUDIT_GENERATIONS)
            .with_context(|| format!("opening audit log {}", paths.audit_file.display()))?;

        // Startup fail-fast (spec §6/§15): every configured account must
        // authenticate, connect, and expose every watched folder. A typo in
        // a folder name or a broken login must stop the daemon now, not
        // surface as a poll error hours later. `with_deps` deliberately
        // skips this (tests inject a `MailSource`).
        let mut mail: BTreeMap<String, Option<Box<dyn MailSource>>> = BTreeMap::new();
        for (account, acct) in &cfg.accounts {
            let password = resolve_password(acct.password.as_deref(), &acct.password_cmd)
                .with_context(|| format!("resolving the password for account {account:?}"))?;
            let mut session = ImapSession::connect(acct, &password)
                .with_context(|| format!("connecting and logging in to account {account:?}"))?;
            verify_watched_folders(account, &cats, &cfg, &mut session)
                .with_context(|| format!("checking account {account:?}"))?;
            // Keep the verified session: the first poll reuses it.
            mail.insert(account.clone(), Some(Box::new(session)));
        }

        // One calendar per daemon (spec §11): the first configured table.
        let mut cal: Option<Box<dyn CalendarStore>> = None;
        if let Some((name, calendar_cfg)) = cfg.calendars.iter().next() {
            let password =
                resolve_password(calendar_cfg.password.as_deref(), &calendar_cfg.password_cmd)
                    .with_context(|| format!("resolving the password for calendar {name:?}"))?;
            let client = CalDavClient::new(calendar_cfg, &password)
                .with_context(|| format!("building the CalDAV client for calendar {name:?}"))?;
            cal = Some(Box::new(client));
        }

        let notifier = build_notifier(&cfg)?;

        let projects = crate::journal::classifier_projects(&cfg, &paths)
            .context("loading journal projects for the classifier")?;
        let journal = build_journal(&cfg, &cats, &paths, projects.clone())?;
        let mut classifier = LlmClient::new(cfg.llm.clone(), cats.clone(), projects)
            .with_context(|| "building the LLM client")?;
        // Restore the negotiated caps from the previous run (spec §8/§12).
        classifier.set_response_format(state.llm_caps.clone());
        if let Err(err) = classifier.load_cache(&paths.cache_file) {
            log::warn!("starting with an empty LLM cache: {err:#}");
        }

        let state_dir = paths.state_dir.clone();
        Ok(Runtime {
            cfg,
            cats,
            paths,
            state,
            queue: Queue::new(state_dir),
            audit,
            mail,
            mail_backoff: BTreeMap::new(),
            cal,
            notifier,
            classifier: Box::new(classifier),
            journal,
            next_poll: None,
            recent_messages: Vec::new(),
            burst_notified_at: None,
            dirty: false,
        })
    }

    // --- the loop ---------------------------------------------------------

    /// One 1 s loop iteration (spec §3): consume `control/` files
    /// (pause/resume/undo), then `decisions/` files (approve/reject), then
    /// persist `state.json` once.
    pub fn tick(&mut self, now: DateTime<Utc>) -> Result<()> {
        self.roll_hour(now);
        self.process_controls(now)?;
        self.process_decisions(now)?;
        if self.dirty {
            self.save_state()
                .context("persisting state at the end of the tick")?;
        }
        Ok(())
    }

    /// Poll every watched folder when due, dispatch auto actions, and
    /// enqueue review plans (spec §3).
    pub fn poll_due(&mut self, now: DateTime<Utc>) -> Result<()> {
        if let Some(next) = self.next_poll
            && now < next
        {
            return Ok(());
        }
        let interval = self.cfg.general.poll_interval_seconds;
        self.next_poll = Some(now + chrono::Duration::seconds(secs_of(interval)));
        self.roll_hour(now);

        // Collect the targets first: the loop body needs `&mut self`, which
        // cannot coexist with an iterator over `&self.cfg.accounts`.
        let targets: Vec<(String, Vec<String>)> = self
            .cfg
            .accounts
            .iter()
            .map(|(account, acct)| (account.clone(), acct.watch.clone()))
            .collect();
        for (account, watch) in targets {
            for folder in watch {
                match self.poll_one_folder(now, &account, &folder) {
                    Ok(()) => {
                        self.mail_backoff.remove(&account);
                    }
                    Err(err) => {
                        log::warn!("{account}/{folder}: poll failed: {err:#}");
                        self.mark_mail_down(&account, now);
                    }
                }
            }
        }
        // Persist the LLM cache only when a classification was actually
        // cached; most polls re-fetch nothing.
        if self.classifier.cache_changed() {
            self.classifier
                .save_cache(&self.paths.cache_file)
                .context("saving the LLM cache")?;
        }
        Ok(())
    }

    /// Reconcile every `pending/*.inflight` leftover against server state
    /// (spec §12 crash windows). Called at startup.
    pub fn reconcile(&mut self) -> Result<()> {
        let entries = match fs::read_dir(&self.paths.pending_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err).with_context(|| {
                    format!("reading directory {}", self.paths.pending_dir.display())
                });
            }
        };
        let ids: Vec<String> = entries
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".inflight"))
            })
            .filter_map(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.trim_end_matches(".inflight").to_string())
            })
            .collect();
        for id in ids {
            self.reconcile_one(&id);
        }
        Ok(())
    }

    /// Replace the configuration and categories after a successful SIGHUP
    /// reload.
    ///
    /// Dependent components (notifier and LLM client) are built before
    /// anything is replaced, so a failure leaves the previous version fully
    /// intact. IMAP sessions for accounts that still exist stay in place;
    /// sessions for accounts removed by the reload are dropped. The queue,
    /// state, and calendar stay in place.
    pub fn reload(&mut self, cfg: Config, cats: CategorySet) -> Result<()> {
        let notifier = build_notifier(&cfg).context("rebuilding the notifier")?;
        let projects = crate::journal::classifier_projects(&cfg, &self.paths)
            .context("reloading journal projects for the classifier")?;
        let journal = build_journal(&cfg, &cats, &self.paths, projects.clone())
            .context("rebuilding the journal service")?;
        let mut classifier = LlmClient::new(cfg.llm.clone(), cats.clone(), projects)
            .context("rebuilding the LLM client")?;
        classifier.set_response_format(self.state.llm_caps.clone());
        if let Err(err) = classifier.load_cache(&self.paths.cache_file) {
            log::warn!("reload: starting with an empty LLM cache: {err:#}");
        }
        self.cfg = cfg;
        self.cats = cats;
        self.notifier = notifier;
        self.classifier = Box::new(classifier);
        self.journal = journal;
        // The new config may point at a different NSS DB, identity, tools, or
        // trusted CA file; drop the process-local S/MIME caches only after the
        // swap succeeded. A failed reload above returns before this point and
        // keeps the old config and its cache.
        crate::smime::clear_identity_cache();
        let accounts: std::collections::BTreeSet<String> =
            self.cfg.accounts.keys().cloned().collect();
        self.mail.retain(|account, _| accounts.contains(account));
        self.mail_backoff
            .retain(|account, _| accounts.contains(account));
        let interval = secs_of(self.cfg.general.poll_interval_seconds);
        self.next_poll = Some(Utc::now() + chrono::Duration::seconds(interval));
        warn_plaintext_passwords(&self.cfg);
        warn_insecure_calendars(&self.cfg);
        Ok(())
    }

    /// Persist `state.json` (atomic) plus the LLM cache.
    pub fn persist(&mut self) -> Result<()> {
        self.save_state()?;
        if self.classifier.cache_changed() {
            self.classifier
                .save_cache(&self.paths.cache_file)
                .context("saving the LLM cache")?;
        }
        Ok(())
    }

    /// Whether polling is currently paused (for `status`).
    #[allow(dead_code)]
    pub fn is_paused(&self) -> bool {
        self.state.paused
    }

    // --- controls ---------------------------------------------------------

    /// Consume every `control/` file: `pause`/`resume` set the state flag,
    /// `undo` reverses one recorded undo entry on its account.
    fn process_controls(&mut self, now: DateTime<Utc>) -> Result<()> {
        let controls = self.queue.controls_lossy()?;
        for (path, cmd) in controls {
            match &cmd {
                ControlCmd::Pause => {
                    log::info!("control: pause");
                    self.state.paused = true;
                }
                ControlCmd::Resume => {
                    log::info!("control: resume");
                    self.state.paused = false;
                }
                ControlCmd::Undo { undo_id } => self.apply_undo(undo_id, now),
            }
            self.dirty = true;
            self.queue.delete(&path)?;
        }
        Ok(())
    }

    /// Reverse one undo entry (spec §12): the entry is removed before the
    /// inverse operation; on failure it is re-pushed so the user can retry,
    /// and the control file is consumed either way.
    fn apply_undo(&mut self, undo_id: &str, now: DateTime<Utc>) {
        let Some(entry) = self.state.take_undo(undo_id) else {
            log::warn!("undo {undo_id}: no such undo entry");
            let _ = self.audit.log(&json!({
                "ts": rfc3339(now),
                "kind": "undo",
                "undo_id": undo_id,
                "status": "unknown",
            }));
            return;
        };
        let account = match &entry.reverse {
            Undo::Move { account, .. } | Undo::Flag { account, .. } => account.clone(),
        };
        let result: Result<()> = (|| {
            let slot = self.ensure_mail(&account, now)?;
            crate::actions::imap::undo(&entry, &mut **slot)
        })();
        match result {
            Ok(()) => {
                log::info!("undo {}: reversed {}", entry.id, entry.action);
                let _ = self.audit.log(&json!({
                    "ts": rfc3339(now),
                    "kind": "undo",
                    "undo_id": entry.id,
                    "action": entry.action,
                    "status": "ok",
                }));
            }
            Err(err) => {
                log::error!("undo {undo_id} failed: {err:#}");
                self.state.push_undo(entry);
                let _ = self.audit.log(&json!({
                    "ts": rfc3339(now),
                    "kind": "undo",
                    "undo_id": undo_id,
                    "status": "error",
                    "error": err.to_string(),
                }));
            }
        }
    }

    // --- decisions --------------------------------------------------------

    /// Consume every `decisions/` file. A decision naming an absent pending
    /// id is deleted and ignored; approving twice cannot execute twice
    /// (the `mark_inflight` rename is the single gate, spec §12).
    fn process_decisions(&mut self, now: DateTime<Utc>) -> Result<()> {
        let decisions = self.queue.decisions_lossy()?;
        for (path, decision) in decisions {
            let id = decision.id.clone();
            // Consume the decision first: a crash after this point leaves
            // the item in `inflight` (reconciled at startup), never a
            // decision that could re-execute.
            self.queue.delete(&path)?;
            self.dirty = true;

            let item = match self.read_pending(&id) {
                Some(Ok(item)) => item,
                Some(Err(err)) => {
                    log::error!("decision {id}: reading pending item failed: {err:#}");
                    continue;
                }
                None => {
                    log::info!("decision {id}: no pending item, ignoring");
                    continue;
                }
            };

            if decision.decision == DecisionKind::Reject {
                let _ = self.queue.delete(&self.pending_path(&id));
                log::info!("decision {id}: rejected");
                continue;
            }

            self.execute_pending(&item, now);
        }
        Ok(())
    }

    /// Execute one approved pending item: mark it inflight, run the plan in
    /// order, record undo entries and seen action ids, then `finish` (all
    /// items done or skipped) or `fail` (a queued outcome or an error).
    fn execute_pending(&mut self, item: &PendingItem, now: DateTime<Utc>) {
        // Gate first: the rename is the double-approval guard, and it also
        // makes `fail` valid on every later error path. The old order called
        // `fail` (which reads `<id>.inflight`) while the item was still
        // `pending/`, so an IMAP outage stranded the item with its decision
        // already consumed.
        if let Err(err) = self.queue.mark_inflight(&item.id) {
            log::warn!("decision {}: item already consumed: {err:#}", item.id);
            return;
        }
        // The item's account must have a usable session before anything is
        // executed; a failure here now moves the inflight item to `failed/`.
        if let Err(err) = self.ensure_mail(&item.msg.account, now) {
            let msg = format!(
                "no usable session for account {}: {err:#}",
                item.msg.account
            );
            self.queue
                .fail(&item.id, &msg)
                .unwrap_or_else(|e| log::error!("failing item {}: {e:#}", item.id));
            return;
        }

        let mut action_ids: Vec<String> = Vec::new();
        let mut failure: Option<String> = None;
        for plan_item in &item.plan {
            let aid = actions::stable_action_id(&item.msg, &plan_item.action);
            let exec = ExecMsg {
                msg: &item.msg,
                subject: &item.subject,
                from: &item.from,
                category: &item.category,
                confidence: item.confidence,
                facts: &item.facts,
                body: None,
            };
            let outcome = self.run_plan_item(&exec, &plan_item.action, now, true);
            match outcome {
                Ok(Outcome::Done { undo, detail }) => {
                    if let Some(undo) = undo {
                        self.state.push_undo(undo);
                    }
                    self.counters_bump();
                    self.audit_action(&item.msg, &aid, &plan_item.action, "ok", &detail, now);
                    action_ids.push(aid);
                }
                Ok(Outcome::Skipped { reason }) => {
                    // Dropped by design (duplicate, not applicable): the
                    // item is still complete.
                    let detail = json!({ "reason": reason });
                    self.audit_action(&item.msg, &aid, &plan_item.action, "skipped", &detail, now);
                }
                Ok(Outcome::Queued { reason }) => {
                    // The executor wants another round of human review
                    // (e.g. a calendar conflict surfaced during execution):
                    // the approved item cannot be re-queued in place, so it
                    // fails with the reason for inspection.
                    failure = Some(reason);
                    break;
                }
                Err(err) => {
                    if is_imap_action(&plan_item.action) {
                        self.mark_mail_down(&item.msg.account, now);
                    }
                    failure = Some(format!("{err:#}"));
                    break;
                }
            }
        }

        match failure {
            None => {
                self.queue
                    .finish(&item.id)
                    .unwrap_or_else(|e| log::error!("finishing item {}: {e:#}", item.id));
                let skey = pipeline::seen_key(&item.msg.account, &item.msg.message_id);
                self.state.record_actions(&skey, &action_ids);
                log::info!("pending {}: executed", item.id);
            }
            Some(err) => {
                self.queue
                    .fail(&item.id, &err)
                    .unwrap_or_else(|e| log::error!("failing item {}: {e:#}", item.id));
                log::warn!("pending {}: failed: {err}", item.id);
            }
        }
    }

    // --- poll -------------------------------------------------------------

    /// Poll one folder once: fetch/classify via the pipeline, dispatch the
    /// plan of every new message, and persist state once per folder
    /// (spec §3, §12).
    fn poll_one_folder(&mut self, now: DateTime<Utc>, account: &str, folder: &str) -> Result<()> {
        self.ensure_mail(account, now)?;
        let policy = self.policy_ctx(now);
        // The journal sink borrows the service and the runtime audit handle
        // for this poll; both fields are disjoint.
        let service = self.journal.as_mut();
        let audit = &mut self.audit;
        let mut journal = service.map(|service| RuntimeJournal { service, audit });
        let (stats, msgs) = {
            let acct = self
                .cfg
                .accounts
                .get(account)
                .expect("polling a configured account");
            let slot = self
                .mail
                .get_mut(account)
                .and_then(|s| s.as_mut())
                .expect("session ensured above");
            let mut deps = PollDeps {
                mail: &mut **slot,
                classifier: &mut *self.classifier,
                state: &mut self.state,
                cats: &self.cats,
                cfg: &self.cfg,
                policy,
                journal: journal
                    .as_mut()
                    .map(|j| j as &mut dyn crate::pipeline::JournalSink),
            };
            pipeline::poll_folder(&mut deps, account, folder, acct)
        }?;
        log::debug!(
            "{account}/{folder}: fetched {}, skipped {}, errors {}",
            stats.fetched,
            stats.skipped,
            stats.errors
        );
        if !self.cfg.general.dry_run {
            self.report_failures(account, &stats.failed, now);
        }

        // Mirror the negotiated caps into state (spec §8/§12).
        if let Some(caps) = self.classifier.caps() {
            self.state.llm_caps = caps;
        }

        for cm in msgs {
            self.dispatch_message(&cm, now)?;
        }
        self.state.prune(now, PRUNE_DAYS);
        // Once per folder, not once per message: the whole batch (seen
        // entries, action ids, counters) is durable in one atomic write.
        self.save_state()
            .with_context(|| format!("saving state after {account}/{folder}"))?;
        Ok(())
    }

    /// Persist poll failures as `failed/<id>.json` and notify once per
    /// distinct failure (a message the pipeline gave up on). The notice
    /// carries the error, never a body or a secret.
    fn report_failures(
        &mut self,
        account: &str,
        failed: &[pipeline::FailedNotice],
        now: DateTime<Utc>,
    ) {
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for notice in failed {
            let distinct = if notice.msg.message_id.is_empty() {
                format!("{}|{}", notice.msg.folder, notice.msg.uid)
            } else {
                format!("{}|{}", notice.msg.folder, notice.msg.message_id)
            };
            if !seen.insert(distinct) {
                continue;
            }
            // Derive the failed-file id from the failure key instead of a
            // random id: a crash between the file write and the state save
            // re-reports the same failure and overwrites the same file.
            let id = failed_item_id(&notice.key, "poll");
            let already_reported = self.queue.failed_exists(&id);
            let item = PendingItem {
                id,
                created_at: rfc3339(now),
                msg: notice.msg.clone(),
                subject: notice.subject.clone().unwrap_or_default(),
                from: notice.from.clone().unwrap_or_default(),
                category: "failed".into(),
                confidence: 0.0,
                project: None,
                project_confidence: 0.0,
                facts: Facts::default(),
                smime: SmimeFacts::default(),
                plan: Vec::new(),
                reason: notice.error.clone(),
            };
            if let Err(err) = self.queue.record_failed(&item, &notice.error) {
                log::error!(
                    "{account}/{}: recording failed uid {} failed: {err:#}",
                    notice.msg.folder,
                    notice.msg.uid
                );
            }
            // At most one notification per distinct failure: the file
            // already existing means a previous run reported it.
            if already_reported {
                continue;
            }
            let label = if notice.msg.message_id.is_empty() {
                format!("uid {}", notice.msg.uid)
            } else {
                notice.msg.message_id.clone()
            };
            let n = Notification {
                title: "krantz: message failed".into(),
                body: format!("{label} in {:?}: {}", notice.msg.folder, notice.error),
                urgency: crate::model::Urgency::Normal,
            };
            let _ = self.notifier.notify(&n);
            let _ = self.audit.log(&json!({
                "ts": rfc3339(now),
                "kind": "failed",
                "account": account,
                "folder": notice.msg.folder,
                "uid": notice.msg.uid,
                "message_id_hash": if notice.msg.message_id.is_empty() {
                    String::new()
                } else {
                    message_id_hash(account, &notice.msg.message_id)
                },
                "error": notice.error,
            }));
        }
    }

    /// Persist one failed auto action and notify once per distinct
    /// (message, action, error) failure. The item is written even though the
    /// message is already marked seen, matching the approval failure path.
    fn report_auto_failure(
        &mut self,
        cm: &ClassifiedMessage,
        action: &Action,
        error: &str,
        now: DateTime<Utc>,
    ) {
        let id = failed_item_id(&cm.seen_key, &actions::wire_name(action));
        let already_reported = self.queue.failed_exists(&id);
        let item = PendingItem {
            id,
            created_at: rfc3339(now),
            msg: cm.msg.clone(),
            subject: cm.subject.clone(),
            from: cm.from.clone(),
            category: cm.category.clone(),
            confidence: cm.confidence,
            project: cm.project.clone(),
            project_confidence: cm.project_confidence,
            facts: cm.facts.clone(),
            smime: cm.smime.clone(),
            plan: vec![PlanItem {
                action: action.clone(),
                mode: Mode::Auto,
            }],
            reason: error.to_string(),
        };
        if let Err(err) = self.queue.record_failed(&item, error) {
            log::error!(
                "{}/{}: recording failed auto action {} failed: {err:#}",
                cm.msg.account,
                cm.msg.uid,
                actions::wire_name(action)
            );
        }
        if already_reported {
            return;
        }
        let n = Notification {
            title: "krantz: action failed".into(),
            body: format!(
                "{} — {}: {}",
                cm.from,
                cm.subject,
                actions::wire_name(action)
            ),
            urgency: crate::model::Urgency::Normal,
        };
        let _ = self.notifier.notify(&n);
        let _ = self.audit.log(&json!({
            "ts": rfc3339(now),
            "kind": "failed",
            "account": cm.msg.account,
            "folder": cm.msg.folder,
            "uid": cm.msg.uid,
            "message_id_hash": message_id_hash(&cm.msg.account, &cm.msg.message_id),
            "action": actions::wire_name(action),
            "error": error,
        }));
    }

    /// Dispatch one new message: audit the classification, run the plan
    /// (auto now, queue for review), and record the executed action ids on
    /// the seen entry (spec §3).
    ///
    /// `dry_run` audits every plan item and executes nothing (no action, no
    /// pending file, no notification); the message is still seen and
    /// persisted, so the next poll does not reclassify it.
    fn dispatch_message(&mut self, cm: &ClassifiedMessage, now: DateTime<Utc>) -> Result<()> {
        self.recent_messages.push(now);
        self.audit_classification(cm, now)?;
        self.audit_smime(cm, now);
        if self.cfg.general.log_message_bodies {
            self.log_body(cm, now);
        }
        if self.cfg.general.dry_run {
            for plan_item in &cm.plan {
                let reason = self.dry_run_reason(cm, plan_item);
                self.audit_dry_run(cm, plan_item, &reason, now)?;
            }
            return Ok(());
        }
        let mut action_ids: Vec<String> = Vec::new();
        for plan_item in &cm.plan {
            let aid = actions::stable_action_id(&cm.msg, &plan_item.action);
            match plan_item.mode {
                Mode::Auto => {
                    // The policy snapshot is per folder; budget and burst
                    // are re-checked per action so a batch cannot overrun
                    // the limit midway through. `notify` is never gated.
                    if !matches!(plan_item.action, Action::Notify { .. })
                        && let Some(reason) = self.dispatch_hold(now)
                    {
                        self.enqueue_plan(cm, &plan_item.action, reason, &aid, now);
                        continue;
                    }
                    let exec = ExecMsg {
                        msg: &cm.msg,
                        subject: &cm.subject,
                        from: &cm.from,
                        category: &cm.category,
                        confidence: cm.confidence,
                        facts: &cm.facts,
                        body: Some(&cm.body),
                    };
                    let outcome = self.run_plan_item(&exec, &plan_item.action, now, false);
                    match outcome {
                        Ok(Outcome::Done { undo, detail }) => {
                            if let Some(undo) = undo {
                                self.state.push_undo(undo);
                            }
                            self.counters_bump();
                            self.audit_action(&cm.msg, &aid, &plan_item.action, "ok", &detail, now);
                            action_ids.push(aid);
                        }
                        Ok(Outcome::Queued { reason }) => {
                            // This action is held for review. The rest of the
                            // plan still runs (a later `notify` should fire),
                            // so this arm deliberately does not `break`.
                            let why = format!("auto action held: {reason}");
                            self.enqueue_plan(cm, &plan_item.action, &why, &aid, now);
                            let n = Notification {
                                title: "krantz: review needed".into(),
                                body: reason.clone(),
                                urgency: crate::model::Urgency::Normal,
                            };
                            let _ = self.notifier.notify(&n);
                        }
                        Ok(Outcome::Skipped { reason }) => {
                            let detail = json!({ "reason": reason });
                            self.audit_action(
                                &cm.msg,
                                &aid,
                                &plan_item.action,
                                "skipped",
                                &detail,
                                now,
                            );
                        }
                        Err(err) => {
                            log::warn!(
                                "{}/{}/{}: auto action {} failed: {err:#}",
                                cm.msg.account,
                                cm.msg.folder,
                                cm.msg.uid,
                                plan_item.action.name()
                            );
                            if is_imap_action(&plan_item.action) {
                                self.mark_mail_down(&cm.msg.account, now);
                            }
                            let message = format!("{err:#}");
                            self.report_auto_failure(cm, &plan_item.action, &message, now);
                            let detail = json!({ "error": message });
                            self.audit_action(
                                &cm.msg,
                                &aid,
                                &plan_item.action,
                                "error",
                                &detail,
                                now,
                            );
                        }
                    }
                }
                Mode::Queue => {
                    let reason = self.queue_reason(cm, plan_item);
                    self.enqueue_plan(cm, &plan_item.action, &reason, &aid, now);
                }
                Mode::Never => {
                    // The policy drops `never` actions; this is defensive.
                    self.audit_action(&cm.msg, &aid, &plan_item.action, "never", &json!({}), now);
                }
            }
        }
        self.state.record_actions(&cm.seen_key, &action_ids);
        Ok(())
    }

    /// The intended disposition of one plan item in dry-run mode (recorded
    /// in the audit so the operator can see what the daemon *would* do).
    fn dry_run_reason(&self, cm: &ClassifiedMessage, plan_item: &PlanItem) -> String {
        match plan_item.mode {
            Mode::Auto => "dry run: auto action not executed".to_string(),
            Mode::Queue => self.queue_reason(cm, plan_item),
            Mode::Never => "dry run: dropped by policy (never)".to_string(),
        }
    }

    /// Run one plan item through the dispatcher on the message's account.
    fn run_plan_item(
        &mut self,
        m: &ExecMsg<'_>,
        action: &Action,
        now: DateTime<Utc>,
        approved: bool,
    ) -> Result<Outcome> {
        self.ensure_mail(&m.msg.account, now)
            .with_context(|| format!("no usable session for account {}", m.msg.account))?;
        let outcome: Result<Outcome> = {
            let mail = self
                .mail
                .get_mut(&m.msg.account)
                .and_then(|s| s.as_mut())
                .expect("session ensured above");
            let mut ctx = ActionCtx {
                mail: &mut **mail,
                // Built inline: a `let`-bound `Option<&mut _>` would tie its
                // region to `'static` under inference (invariance of `&mut`).
                cal: match self.cal.as_mut() {
                    Some(c) => Some(&mut **c),
                    None => None,
                },
                notifier: &mut *self.notifier,
                cfg: &self.cfg,
                cats: &self.cats,
                now,
                subject: m.subject,
                from: m.from,
                category: m.category,
                confidence: m.confidence,
                facts: m.facts,
                body: m.body,
                approved,
            };
            execute_action(action, m.msg, &mut ctx)
        };
        if is_calendar_action(action) {
            self.audit_calendar(m.msg, action, &outcome, now);
        }
        outcome
    }

    /// Enqueue one pending item for a held plan action and audit it.
    fn enqueue_plan(
        &mut self,
        cm: &ClassifiedMessage,
        action: &Action,
        reason: &str,
        action_id: &str,
        now: DateTime<Utc>,
    ) {
        let id = new_id();
        let item = PendingItem {
            id: id.clone(),
            created_at: rfc3339(now),
            msg: cm.msg.clone(),
            subject: cm.subject.clone(),
            from: cm.from.clone(),
            category: cm.category.clone(),
            confidence: cm.confidence,
            project: cm.project.clone(),
            project_confidence: cm.project_confidence,
            facts: cm.facts.clone(),
            smime: cm.smime.clone(),
            plan: vec![PlanItem {
                action: action.clone(),
                mode: Mode::Queue,
            }],
            reason: reason.to_string(),
        };
        match self.queue.enqueue(&item) {
            Ok(()) => {
                let _ = self.audit.log(&json!({
                    "ts": rfc3339(now),
                    "kind": "queue",
                    "pending_id": id,
                    "action_id": action_id,
                    "action": actions::wire_name(action),
                    "reason": reason,
                }));
            }
            Err(err) => log::error!("enqueuing pending item for {}: {err:#}", cm.msg.message_id),
        }
    }

    /// Why a plan action is held for review (shown by `krantz review` and
    /// `krantz why`).
    fn queue_reason(&self, cm: &ClassifiedMessage, plan_item: &PlanItem) -> String {
        let unknown = self.cats.get(&cm.category).is_none() || cm.category == "unknown";
        if unknown || cm.confidence < self.cats.confidence_threshold {
            format!(
                "low confidence or unknown category ({}): held by policy",
                cm.category
            )
        } else if plan_item.action.is_dangerous() {
            "dangerous action: held by policy".to_string()
        } else if self.state.paused {
            "paused: held by control".to_string()
        } else if self.state.counters.actions_this_hour >= self.cfg.limits.max_actions_per_hour {
            "hourly action budget exhausted: held by policy".to_string()
        } else {
            "category declares the action as queued".to_string()
        }
    }

    // --- reconciliation ---------------------------------------------------

    /// Reconcile one `pending/<id>.inflight` against server state (spec
    /// §12): moves verify the destination contains the Message-ID, flags
    /// verify the message is still in its folder (the store is idempotent),
    /// calendar items verify the derived UID exists, and commands are never
    /// re-run (their side effects are unknowable) — they fail.
    fn reconcile_one(&mut self, id: &str) {
        let path = self.paths.pending_dir.join(format!("{id}.inflight"));
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(err) => {
                log::error!("reconcile {id}: reading inflight file failed: {err}");
                return;
            }
        };
        let item: PendingItem = match serde_json::from_str(&raw) {
            Ok(item) => item,
            Err(err) => {
                // The file is quarantined in place (unreadable) and
                // reported; it cannot be moved to failed/ because `fail`
                // must re-read it.
                log::error!("reconcile {id}: inflight file is unreadable: {err}");
                return;
            }
        };

        // Get the account's session before deciding; without it nothing can
        // be verified and the item fails for inspection.
        let now = Utc::now();
        if let Err(err) = self.ensure_mail(&item.msg.account, now) {
            let _ = self.queue.fail(
                id,
                &format!(
                    "cannot reconcile {}: no session ({err:#})",
                    item.msg.account
                ),
            );
            return;
        }

        match self.reconcile_plan(&item, now) {
            ReconcileVerdict::Done => {
                let _ = self.queue.finish(id);
                log::info!("reconcile {id}: completed (server confirms)");
            }
            ReconcileVerdict::Failed(why) => {
                let _ = self.queue.fail(id, &why);
                log::warn!("reconcile {id}: {why}");
            }
        }
    }

    /// The verdict for one inflight plan: `Done` only when every item is
    /// verified complete on the server.
    fn reconcile_plan(&mut self, item: &PendingItem, now: DateTime<Utc>) -> ReconcileVerdict {
        for plan_item in &item.plan {
            if let ReconcileVerdict::Failed(why) =
                self.reconcile_plan_item(item, &plan_item.action, now)
            {
                return ReconcileVerdict::Failed(why);
            }
        }
        ReconcileVerdict::Done
    }

    fn reconcile_plan_item(
        &mut self,
        item: &PendingItem,
        action: &Action,
        now: DateTime<Utc>,
    ) -> ReconcileVerdict {
        let msg = &item.msg;
        match action {
            Action::ImapMove { .. } | Action::ImapCopy { .. } | Action::ImapTrash => {
                let dest = match action {
                    Action::ImapTrash => self
                        .cfg
                        .accounts
                        .get(&msg.account)
                        .map(|a| a.trash_folder.clone())
                        .unwrap_or_default(),
                    Action::ImapMove { folder } | Action::ImapCopy { folder } => folder.clone(),
                    _ => unreachable!("matched above"),
                };
                let slot = match self.ensure_mail(&msg.account, now) {
                    Ok(slot) => slot,
                    Err(err) => {
                        return ReconcileVerdict::Failed(format!(
                            "no session for account {}: {err:#}",
                            msg.account
                        ));
                    }
                };
                let found = slot.contains(&dest, &msg.message_id).unwrap_or_else(|err| {
                    log::warn!("reconcile {}: contains({dest}) failed: {err:#}", item.id);
                    false
                });
                if found {
                    ReconcileVerdict::Done
                } else {
                    ReconcileVerdict::Failed(format!(
                        "move to {dest:?} not confirmed: the destination does not contain {} (the message may still be in {:?})",
                        msg.message_id, msg.folder
                    ))
                }
            }
            Action::ImapFlag { .. } | Action::ImapUnflag { .. } | Action::ImapSeen { .. } => {
                // Flags are idempotent but presence in the folder is not
                // proof they were applied: select the folder and re-apply
                // the intended value, then the item is genuinely done.
                let (flag, add) = match action {
                    Action::ImapFlag { flag } => (flag.as_str(), true),
                    Action::ImapUnflag { flag } => (flag.as_str(), false),
                    Action::ImapSeen { value } => ("\\Seen", *value),
                    _ => unreachable!("matched above"),
                };
                let slot = match self.ensure_mail(&msg.account, now) {
                    Ok(slot) => slot,
                    Err(err) => {
                        return ReconcileVerdict::Failed(format!(
                            "no session for account {}: {err:#}",
                            msg.account
                        ));
                    }
                };
                let applied = slot
                    .select(&msg.folder)
                    .with_context(|| format!("selecting {:?}", msg.folder))
                    .and_then(|uidvalidity| {
                        if uidvalidity != msg.uidvalidity {
                            anyhow::bail!(
                                "mailbox was reset: {:?} UIDVALIDITY changed from {} to {}",
                                msg.folder,
                                msg.uidvalidity,
                                uidvalidity
                            );
                        }
                        slot.store_flag(msg.uid, flag, add)
                            .with_context(|| format!("storing flag {flag:?} on uid {}", msg.uid))
                    });
                match applied {
                    Ok(()) => ReconcileVerdict::Done,
                    Err(err) => ReconcileVerdict::Failed(format!(
                        "could not re-apply flag {flag:?} to uid {} in {:?}: {err:#}",
                        msg.uid, msg.folder
                    )),
                }
            }
            Action::CalendarTentativeHold { .. } | Action::CalendarCreateEvent => {
                let Some(cal) = self.cal.as_mut() else {
                    return ReconcileVerdict::Failed(
                        "no calendar configured: cannot confirm the event".into(),
                    );
                };
                let Some(event) = &item.facts.event else {
                    return ReconcileVerdict::Failed(
                        "no event facts: cannot search for the derived UID".into(),
                    );
                };
                let uid = vevent::derive_uid(&msg.account, &msg.message_id);
                let window = crate::caldav::similar::range(event)
                    .map_err(|err| format!("parsing the event window failed: {err}"))
                    .and_then(|(start, end)| {
                        let pad = self
                            .cfg
                            .calendars
                            .values()
                            .next()
                            .map(|c| chrono::Duration::days(c.search_pad_days))
                            .unwrap_or_default();
                        cal.search(start - pad, end + pad)
                            .map(|events| events.into_iter().any(|e| e.uid == uid))
                            .map_err(|err| format!("calendar search failed: {err}"))
                    });
                match window {
                    Ok(true) => ReconcileVerdict::Done,
                    Ok(false) => ReconcileVerdict::Failed(format!(
                        "calendar search found no event with uid {uid}: the write may not have completed"
                    )),
                    Err(err) => ReconcileVerdict::Failed(err),
                }
            }
            Action::Notify { .. } => {
                // Best-effort delivery with no server state to check.
                ReconcileVerdict::Done
            }
            Action::Command { name } => ReconcileVerdict::Failed(format!(
                "command {name:?} was inflight at shutdown and is never re-run: its side effects are unknowable"
            )),
        }
    }

    // --- mail sessions ----------------------------------------------------

    /// The usable session for `account`, connecting lazily (with backoff)
    /// when needed.
    fn ensure_mail(
        &mut self,
        account: &str,
        now: DateTime<Utc>,
    ) -> Result<&mut Box<dyn MailSource>> {
        if !self.mail.contains_key(account) {
            bail!("no mail source for account {account:?}");
        }
        let needs_connect = matches!(self.mail.get(account), None | Some(None));
        if needs_connect {
            if let Some((_, retry_at)) = self.mail_backoff.get(account)
                && now < *retry_at
            {
                bail!("account {account} is in reconnect backoff until {retry_at:?}");
            }
            let acct = self
                .cfg
                .accounts
                .get(account)
                .ok_or_else(|| anyhow::anyhow!("no [account.{account}] table configured"))?;
            let password = resolve_password(acct.password.as_deref(), &acct.password_cmd)
                .with_context(|| format!("resolving the password for account {account:?}"))?;
            let session = ImapSession::connect(acct, &password)
                .with_context(|| format!("connecting to account {account}"))?;
            self.mail_backoff.remove(account);
            self.mail
                .insert(account.to_string(), Some(Box::new(session)));
        }
        // The returned borrow is taken in the final statement only: an
        // earlier `return` through `get_mut`/`and_then` would tie its region
        // to the whole function and conflict with the connect above.
        match self.mail.get_mut(account) {
            Some(Some(slot)) => Ok(slot),
            _ => bail!("no session for account {account:?}"),
        }
    }

    /// Drop the session for `account` and schedule the next retry
    /// (exponential backoff 5 s → 5 min, spec §15).
    fn mark_mail_down(&mut self, account: &str, now: DateTime<Utc>) {
        self.mail.insert(account.to_string(), None);
        let delay = match self.mail_backoff.get(account) {
            Some((d, _)) => (*d * 2).min(BACKOFF_MAX_SECONDS),
            None => BACKOFF_MIN_SECONDS,
        };
        self.mail_backoff.insert(
            account.to_string(),
            (delay, now + chrono::Duration::seconds(secs_of(delay))),
        );
        log::warn!("account {account}: session dropped, retrying in {delay}s");
    }

    // --- policy helpers ---------------------------------------------------

    /// The gating state for one poll cycle (spec §9).
    fn policy_ctx(&mut self, now: DateTime<Utc>) -> PolicyCtx {
        let burst_tripped = self.burst_state(now);
        PolicyCtx {
            paused: self.state.paused,
            actions_this_hour: self.state.counters.actions_this_hour,
            max_actions_per_hour: self.cfg.limits.max_actions_per_hour,
            burst_tripped,
            smime_gate: SmimeGate::default(),
        }
    }

    /// The burst breaker (spec §9): more than `burst_threshold` new messages
    /// in `burst_window_seconds` pauses actions (not classification) for
    /// the window and notifies once.
    fn burst_state(&mut self, now: DateTime<Utc>) -> bool {
        let window = chrono::Duration::seconds(secs_of(self.cfg.limits.burst_window_seconds));
        self.recent_messages.retain(|t| *t > now - window);
        let tripped = self.recent_messages.len() as u64 > self.cfg.limits.burst_threshold as u64;
        if tripped
            && self
                .burst_notified_at
                .is_none_or(|last| now - last >= window)
        {
            let n = Notification {
                title: "krantz".into(),
                body: format!(
                    "mail burst: {} messages in the last {}s; actions paused",
                    self.recent_messages.len(),
                    self.cfg.limits.burst_window_seconds
                ),
                urgency: crate::model::Urgency::Critical,
            };
            let _ = self.notifier.notify(&n);
            self.burst_notified_at = Some(now);
        }
        tripped
    }

    /// Re-check the per-action gates at dispatch time (spec §9): the policy
    /// snapshot was taken once per folder, so a batch of auto actions must
    /// re-evaluate the hourly budget and the burst breaker for each one.
    /// `notify` bypasses this (checked by the caller).
    fn dispatch_hold(&mut self, now: DateTime<Utc>) -> Option<&'static str> {
        if self.state.counters.actions_this_hour >= self.cfg.limits.max_actions_per_hour {
            return Some("hourly action budget exhausted at dispatch: held by policy");
        }
        if self.burst_state(now) {
            return Some("burst breaker tripped at dispatch: held by policy");
        }
        None
    }

    /// Reset the hourly counter when the hour has rolled.
    fn roll_hour(&mut self, now: DateTime<Utc>) {
        let hour = |t: DateTime<Utc>| t.format("%Y%m%d%H").to_string();
        let started = DateTime::parse_from_rfc3339(&self.state.counters.hour_started)
            .ok()
            .map(|t| t.with_timezone(&Utc));
        if started.is_none_or(|t| hour(t) != hour(now)) {
            self.state.counters.hour_started = rfc3339(now);
            self.state.counters.actions_this_hour = 0;
            self.dirty = true;
        }
    }

    /// Bump the hourly action budget (one executed action).
    fn counters_bump(&mut self) {
        self.state.counters.actions_this_hour =
            self.state.counters.actions_this_hour.saturating_add(1);
        self.dirty = true;
    }

    // --- audit and logs ---------------------------------------------------

    fn save_state(&mut self) -> Result<()> {
        self.state
            .save(&self.paths.state_file)
            .with_context(|| format!("saving state file {}", self.paths.state_file.display()))?;
        self.dirty = false;
        Ok(())
    }

    fn pending_path(&self, id: &str) -> std::path::PathBuf {
        self.paths.pending_dir.join(format!("{id}.json"))
    }

    /// Read one pending item; `None` when the file is absent.
    fn read_pending(&self, id: &str) -> Option<Result<PendingItem>> {
        let path = self.pending_path(id);
        let raw = fs::read_to_string(&path).ok()?;
        Some(
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing pending item {}", path.display())),
        )
    }

    /// Audit the classification of one message (spec §13).
    fn audit_classification(&mut self, cm: &ClassifiedMessage, now: DateTime<Utc>) -> Result<()> {
        self.audit
            .log(&json!({
                "ts": rfc3339(now),
                "kind": "classification",
                "account": cm.msg.account,
                "folder": cm.msg.folder,
                "uid": cm.msg.uid,
                "message_id_hash": message_id_hash(&cm.msg.account, &cm.msg.message_id),
                "category": cm.category,
                "confidence": cm.confidence,
                "reason": cm.reason,
                "ics_override": cm.ics_override,
                "prompt_version": self.cats.prompt_version,
            }))
            .with_context(|| "auditing the classification")
    }

    /// Audit every S/MIME operation of one message (spec §7).
    ///
    /// Each event records only the outcome: the kind, the result, the
    /// signer, the trust verdict, the duration, and the error. It never
    /// records the body, the decrypted content, key material, or a signer
    /// certificate.
    fn audit_smime(&mut self, cm: &ClassifiedMessage, now: DateTime<Utc>) {
        for event in &cm.smime_events {
            let mut line = json!({
                "ts": rfc3339(now),
                "kind": format!("smime.{}", event.kind),
                "account": cm.msg.account,
                "folder": cm.msg.folder,
                "uid": cm.msg.uid,
                "message_id_hash": message_id_hash(&cm.msg.account, &cm.msg.message_id),
                "result": event.result,
                "duration_ms": event.duration_ms,
            });
            if let serde_json::Value::Object(map) = &mut line {
                if let Some(signer) = &event.signer {
                    map.insert("signer".into(), json!(signer));
                }
                if let Some(trust) = &event.trust {
                    map.insert("trust".into(), json!(trust));
                }
                if let Some(error) = &event.error {
                    map.insert("error".into(), json!(error));
                }
            }
            let _ = self.audit.log(&line);
        }
    }

    /// Audit one executed (or dropped) action (spec §13). The `detail`
    /// carries the per-status payload (e.g. `{"reason": ...}` when skipped).
    fn audit_action(
        &mut self,
        msg: &MessageRef,
        action_id: &str,
        action: &Action,
        status: &str,
        detail: &serde_json::Value,
        now: DateTime<Utc>,
    ) {
        let event = json!({
            "ts": rfc3339(now),
            "kind": "action",
            "action_id": action_id,
            "action": actions::wire_name(action),
            "message_id_hash": message_id_hash(&msg.account, &msg.message_id),
            "status": status,
            "detail": detail,
        });
        let _ = self.audit.log(&event);
    }

    /// Audit one plan item in dry-run mode (spec §13): what the daemon
    /// *would* have done, including the action, its policy mode, and the
    /// reason. Nothing is executed or enqueued.
    fn audit_dry_run(
        &mut self,
        cm: &ClassifiedMessage,
        plan_item: &PlanItem,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        self.audit
            .log(&json!({
                "ts": rfc3339(now),
                "kind": "dry_run",
                "account": cm.msg.account,
                "folder": cm.msg.folder,
                "uid": cm.msg.uid,
                "message_id_hash": message_id_hash(&cm.msg.account, &cm.msg.message_id),
                "category": cm.category,
                "confidence": cm.confidence,
                "action": actions::wire_name(&plan_item.action),
                "mode": mode_name(&plan_item.mode),
                "reason": reason,
            }))
            .with_context(|| "auditing the dry-run plan")
    }

    /// Audit one calendar action with its outcome (spec §13 `calendar` kind).
    fn audit_calendar(
        &mut self,
        msg: &MessageRef,
        action: &Action,
        outcome: &Result<Outcome>,
        now: DateTime<Utc>,
    ) {
        let (result, extra) = match outcome {
            Ok(Outcome::Done { detail, .. }) => ("ok".to_string(), json!({ "detail": detail })),
            Ok(Outcome::Skipped { reason }) => (
                if reason.starts_with("duplicate") {
                    "duplicate".to_string()
                } else {
                    "skipped".to_string()
                },
                json!({ "reason": reason }),
            ),
            Ok(Outcome::Queued { reason }) => (
                if reason.starts_with("busy") {
                    "busy".to_string()
                } else if reason.starts_with("duplicate-like") {
                    "duplicate-like".to_string()
                } else {
                    "conflict".to_string()
                },
                json!({ "reason": reason }),
            ),
            Err(err) => ("error".to_string(), json!({ "error": err.to_string() })),
        };
        let mut event = json!({
            "ts": rfc3339(now),
            "kind": "calendar",
            "action": actions::wire_name(action),
            "message_id_hash": message_id_hash(&msg.account, &msg.message_id),
            "result": result,
        });
        if let (serde_json::Value::Object(event), serde_json::Value::Object(extra)) =
            (&mut event, &extra)
        {
            for (key, value) in extra {
                event.insert(key.clone(), value.clone());
            }
        }
        let _ = self.audit.log(&event);
    }

    /// Append one message to `bodies.log` (`0600`, opt-in, spec §13).
    fn log_body(&self, cm: &ClassifiedMessage, now: DateTime<Utc>) {
        let path = self.paths.state_dir.join("bodies.log");
        let mut entry = format!(
            "=== {} {} uid={} mid_hash={} subject={} from={} ===\n",
            rfc3339(now),
            cm.msg.message_id,
            cm.msg.uid,
            message_id_hash(&cm.msg.account, &cm.msg.message_id),
            cm.subject,
            cm.from
        );
        entry.push_str(&cm.body);
        entry.push('\n');
        if let Err(err) = append_0600(&path, entry.as_bytes()) {
            log::warn!("appending to bodies.log failed: {err}");
        }
    }
}

/// The verdict of reconciling one inflight plan (spec §12).
enum ReconcileVerdict {
    /// Every item is verified complete on the server.
    Done,
    /// The plan cannot be confirmed complete; the item goes to `failed/`.
    Failed(String),
}

/// The message-side inputs of one plan-item execution: everything the
/// dispatcher needs beyond the action itself.
struct ExecMsg<'a> {
    msg: &'a MessageRef,
    subject: &'a str,
    from: &'a str,
    category: &'a str,
    confidence: f64,
    facts: &'a Facts,
    /// The extracted body; present for auto execution off a fresh message,
    /// absent for approvals of pending items (which carry no body).
    body: Option<&'a str>,
}

/// The audit name of a policy mode.
fn mode_name(mode: &Mode) -> &'static str {
    match mode {
        Mode::Auto => "auto",
        Mode::Queue => "queue",
        Mode::Never => "never",
    }
}

fn is_imap_action(action: &Action) -> bool {
    matches!(
        action,
        Action::ImapMove { .. }
            | Action::ImapCopy { .. }
            | Action::ImapFlag { .. }
            | Action::ImapUnflag { .. }
            | Action::ImapSeen { .. }
            | Action::ImapTrash
    )
}

fn is_calendar_action(action: &Action) -> bool {
    matches!(
        action,
        Action::CalendarTentativeHold { .. } | Action::CalendarCreateEvent
    )
}

/// The RFC 3339 stamp of `now`, whole seconds, UTC.
fn rfc3339(now: DateTime<Utc>) -> String {
    now.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// A deterministic `failed/<id>` id for one poll failure: 32 hex characters
/// of `sha256(failure key|action)`. Re-reporting the same failure (e.g. after
/// a crash before the state save) rewrites the same file.
fn failed_item_id(failure_key: &str, action: &str) -> String {
    let digest = sha2::Sha256::digest(format!("{failure_key}|{action}"));
    hex::encode(&digest[..16])
}

/// `n` as `i64` seconds for `chrono::Duration` (capped: absurd config
/// values must not overflow, just delay forever).
fn secs_of(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// The account's or calendar's password: a literal when configured,
/// otherwise the trimmed stdout of `password_cmd` (spec §6).
fn resolve_password(plain: Option<&str>, cmd: &[String]) -> Result<String> {
    match plain {
        Some(plain) => Ok(plain.to_string()),
        None => secrets::resolve(cmd),
    }
}

/// Startup fail-fast helper (spec §6): LIST the account's folders once and
/// verify every watched folder exists. Missing action/trash destinations are
/// only warned about at startup (the action will fail later if used); watched
/// folders remain fatal. Takes a [`MailSource`] so it is unit-testable without
/// a network; `Runtime::new` calls it with a real `ImapSession` right after
/// login.
fn verify_watched_folders(
    account: &str,
    cats: &CategorySet,
    cfg: &Config,
    mail: &mut dyn MailSource,
) -> Result<()> {
    let folders = mail
        .list()
        .with_context(|| format!("listing folders for account {account:?}"))?;
    for missing in folders::missing_folders(cfg, cats, account, &folders) {
        if missing.watched {
            bail!(
                "account {account:?}: watched folder {:?} does not exist on the server \
                 (LIST returned {:?})",
                missing.folder,
                folders
            );
        }
        log::warn!(
            "account {account:?}: action/trash folder {:?} does not exist on the server \
             (the action will fail if it runs)",
            missing.folder
        );
    }
    Ok(())
}

/// Build the configured notification backend wrapped in `Service` (spec
/// §10). `backend = "command"` requires `command_path`.
fn build_notifier(cfg: &Config) -> Result<Box<dyn Notifier>> {
    let max = cfg.notify.max_per_minute;
    let inner: Box<dyn Notifier> = match cfg.notify.backend {
        NotifyBackend::Desktop => Box::new(DesktopNotifier::new()),
        NotifyBackend::Command => {
            let path = cfg
                .notify
                .command_path
                .clone()
                .context("notify.backend = \"command\" requires notify.command_path")?;
            Box::new(CommandNotifier::new(path))
        }
        NotifyBackend::None => Box::new(NullNotifier),
    };
    Ok(Box::new(Service::new(inner, max)))
}

/// Build the journal service when `[journal] enabled`; `None` otherwise.
///
/// Discovery is fatal on a broken root (design §11/§12), so startup and a
/// SIGHUP reload refuse a misconfigured journal instead of silently
/// disabling it. The service gets its own `Audit` handle on the existing
/// audit log and a journal-only LLM client (`[journal] model` may override
/// `[llm] model`).
fn build_journal(
    cfg: &Config,
    cats: &CategorySet,
    paths: &Paths,
    projects: Vec<ProjectSummary>,
) -> Result<Option<JournalService>> {
    if !cfg.journal.enabled {
        return Ok(None);
    }
    let root = paths
        .journal_root(&cfg.journal)
        .context("resolving journal.root")?;
    let registry = JournalRegistry::discover(&root)
        .with_context(|| format!("discovering journal projects under {}", root.display()))?;
    let store = JournalStore::new(root);
    let model =
        LlmJournalModel::from_config(cfg.llm.clone(), cats.clone(), projects, &cfg.journal.model)
            .context("building the journal model")?;
    let audit = Audit::open(&paths.audit_file, AUDIT_MAX_BYTES, AUDIT_GENERATIONS)
        .with_context(|| format!("opening audit log {}", paths.audit_file.display()))?;
    Ok(Some(JournalService::new(
        registry,
        store,
        Box::new(model),
        cfg.journal.clone(),
        audit,
    )))
}

/// The poll pipeline's best-effort journal writer.
///
/// The service already audits most model, guard, and I/O failures. An `Err`
/// that escapes its own audit (for example an unknown project or an
/// unreadable clock) is logged and recorded here through the runtime's audit
/// handle. Either way the pipeline gets `Ok` and the mail plan continues
/// (design §12).
struct RuntimeJournal<'a> {
    service: &'a mut JournalService,
    audit: &'a mut Audit,
}

impl crate::pipeline::JournalSink for RuntimeJournal<'_> {
    fn update(&mut self, project: &str, mail: &MailDigest, raw: &[u8]) -> Result<()> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        match JournalService::update(self.service, project, mail, raw, &now) {
            Ok(outcome) => {
                log::debug!("journal update for {project:?}: {outcome:?}");
            }
            Err(err) => {
                let note = format!("journal service failed: {err:#}").replace(['\r', '\n'], " ");
                log::warn!("journal update for {project:?} failed: {note}");
                // The service failed before its own `journal.error`; record
                // only the project and the error text (never content).
                if let Err(audit_err) = self.audit.log(&json!({
                    "ts": now,
                    "kind": "journal.error",
                    "event": "error",
                    "project": project,
                    "note": note,
                    "guard": "error",
                    "decision_source": "auto",
                })) {
                    log::warn!("journal error audit failed: {audit_err:#}");
                }
            }
        }
        Ok(())
    }
}

/// Append `bytes` to `path` (creating it with mode `0600`).
fn append_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::paths::create_dir_all_0700(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // The mode applies at creation; an existing file keeps its mode.
        opts.mode(0o600);
    }
    let mut file = opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    file.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}

/// The exclusive PID `flock` guard (spec §2): a second `krantz run` exits
/// with a clear error; stale PID files are harmless (the lock dies with the
/// process).
struct PidLock {
    #[allow(dead_code)]
    file: fs::File,
}

impl PidLock {
    fn acquire(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            crate::paths::create_dir_all_0700(parent)
                .with_context(|| format!("creating parent directory {}", parent.display()))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            // A stale pid may predate us; it is cleared after the flock.
            .truncate(false)
            .open(path)
            .with_context(|| format!("opening pid file {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| format!("setting 0600 on {}", path.display()))?;
        }
        // SAFETY: the fd is valid (just opened) and no other thread exists
        // (spec §2: one process, one thread).
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                bail!(
                    "krantz is already running (the pid file {} is locked)",
                    path.display()
                );
            }
            return Err(err).with_context(|| format!("locking pid file {}", path.display()));
        }
        file.set_len(0)
            .with_context(|| format!("truncating pid file {}", path.display()))?;
        let _ = writeln!(file, "{}", std::process::id());
        Ok(PidLock { file })
    }
}

/// Re-emit the literal-password warning after logging is initialized.
fn warn_plaintext_passwords(cfg: &Config) {
    if !cfg.general.allow_plaintext {
        return;
    }
    for name in cfg
        .accounts
        .iter()
        .filter(|(_, account)| account.password.is_some())
        .map(|(name, _)| name)
    {
        log::warn!(
            "account {name}: using a literal plaintext password (general.allow_plaintext = true)"
        );
    }
    for name in cfg
        .calendars
        .iter()
        .filter(|(_, calendar)| calendar.password.is_some())
        .map(|(name, _)| name)
    {
        log::warn!(
            "calendar {name}: using a literal plaintext password (general.allow_plaintext = true)"
        );
    }
}

/// Re-emit the non-HTTPS CalDAV warning after logging is initialized.
fn warn_insecure_calendars(cfg: &Config) {
    if !cfg.general.allow_insecure {
        return;
    }
    for (name, calendar) in &cfg.calendars {
        if !calendar.url.starts_with("https://") {
            log::warn!("calendar {name}: using non-https url (general.allow_insecure = true)");
        }
    }
}

/// Re-read the config and categories from the normal paths for SIGHUP.
/// Both are parsed before either is returned, so a bad file never yields a
/// half-updated pair.
fn reload_config(paths: &Paths) -> Result<(Config, CategorySet)> {
    let cfg = Config::load(&paths.config_file)?;
    let cats_src = fs::read_to_string(&paths.categories_file).with_context(|| {
        format!(
            "reading categories file {}",
            paths.categories_file.display()
        )
    })?;
    let cats = CategorySet::parse(&cats_src).with_context(|| {
        format!(
            "parsing categories file {}",
            paths.categories_file.display()
        )
    })?;
    Ok((cfg, cats))
}

/// The daemon entry point (spec §3): load config and categories, take the
/// PID lock, install `SIGTERM`/`SIGINT`, reconcile crash leftovers, and run
/// the 1 s loop until shutdown. Errors from a single iteration are logged
/// and the loop continues (the daemon must not crash-loop, spec §12/§15).
pub fn run(paths: Paths) -> Result<()> {
    let cfg = Config::load(&paths.config_file)?;
    crate::logging::init(&cfg.general.log_level);
    // Config validation ran before the logger existed; re-emit the
    // security-relevant warnings so they are visible at the default level.
    warn_plaintext_passwords(&cfg);
    warn_insecure_calendars(&cfg);
    let cats_src = fs::read_to_string(&paths.categories_file).with_context(|| {
        format!(
            "reading categories file {}",
            paths.categories_file.display()
        )
    })?;
    let cats = CategorySet::parse(&cats_src).with_context(|| {
        format!(
            "parsing categories file {}",
            paths.categories_file.display()
        )
    })?;

    paths.ensure()?;
    let _lock = PidLock::acquire(&paths.pid_file)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    for sig in [
        signal_hook::consts::signal::SIGTERM,
        signal_hook::consts::signal::SIGINT,
    ] {
        signal_hook::flag::register(sig, shutdown.clone())
            .with_context(|| "registering the shutdown signal")?;
    }
    let reload = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::signal::SIGHUP, reload.clone())
        .with_context(|| "registering the reload signal")?;

    let mut rt = Runtime::new(cfg, cats, paths.clone())?;
    log::info!("krantz started; reconciling inflight items");
    if let Err(err) = rt.reconcile() {
        log::error!("reconcile failed: {err:#}");
    }

    while !shutdown.load(Ordering::Relaxed) {
        if reload.swap(false, Ordering::Relaxed) {
            match reload_config(&paths) {
                Ok((cfg, cats)) => match rt.reload(cfg, cats) {
                    Ok(()) => log::info!("configuration and categories reloaded"),
                    Err(err) => {
                        log::error!("reload failed; keeping the previous configuration: {err:#}")
                    }
                },
                Err(err) => {
                    log::error!("reload failed; keeping the previous configuration: {err:#}")
                }
            }
        }
        let now = Utc::now();
        if let Err(err) = rt.tick(now) {
            log::error!("tick failed: {err:#}");
        }
        if let Err(err) = rt.poll_due(now) {
            log::error!("poll failed: {err:#}");
        }
        std::thread::sleep(Duration::from_secs(1));
    }

    log::info!("shutdown signal received; persisting and exiting");
    rt.persist()?;
    log::info!("krantz stopped");
    Ok(())
}

#[allow(unused_imports)]
#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::path::{Path, PathBuf};

    use chrono::DateTime;
    use sha2::Digest;

    use crate::caldav::{CalendarStore, ExistingEvent};
    use crate::categories::{Category, CategorySet};
    use crate::config::Config;
    use crate::imapx::{Capabilities, MailSource};
    use crate::llm::Classifier;
    use crate::model::{
        Action, Classification, Extracted, Facts, MessageRef, Mode, PlanItem, SmimeEvent,
        SmimeSignature, SmimeTrust,
    };
    use crate::notify::{Notification, Notifier};
    use crate::paths::Paths;
    use crate::store::queue::{Decision, DecisionKind, PendingItem};
    use crate::store::state::State;

    use super::*;

    // --- fakes ---

    /// A `MailSource` that serves canned messages and appends every call
    /// (one per line) to `log`; `contains` is answered from `contains`.
    struct FakeMail {
        messages: BTreeMap<u32, Vec<u8>>,
        uidvalidity: u32,
        log: PathBuf,
        contains: BTreeMap<String, bool>,
        /// The names returned by `list`.
        folders: Vec<String>,
        /// When set, every server operation returns this error (a simulated
        /// IMAP outage).
        fail: Option<String>,
    }

    impl FakeMail {
        fn new(log: PathBuf) -> Self {
            Self {
                messages: BTreeMap::new(),
                uidvalidity: 1,
                log,
                contains: BTreeMap::new(),
                folders: vec!["INBOX".to_string()],
                fail: None,
            }
        }

        fn check(&self) -> Result<()> {
            match &self.fail {
                Some(msg) => anyhow::bail!("{msg}"),
                None => Ok(()),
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

        fn record(&self, call: &str) {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
                .unwrap();
            let _ = writeln!(f, "{call}");
        }
    }

    impl MailSource for FakeMail {
        fn list(&mut self) -> Result<Vec<String>> {
            self.check()?;
            Ok(self.folders.clone())
        }
        fn select(&mut self, folder: &str) -> Result<u32> {
            self.record(&format!("select {folder}"));
            self.check()?;
            Ok(self.uidvalidity)
        }
        fn search_new(&mut self, last_uid: u32) -> Result<Vec<u32>> {
            self.record(&format!("search_new {last_uid}"));
            Ok(self
                .messages
                .keys()
                .copied()
                .filter(|uid| *uid > last_uid)
                .collect())
        }
        fn search_since(&mut self, days: u32) -> Result<Vec<u32>> {
            self.record(&format!("search_since {days}"));
            Ok(self.messages.keys().copied().collect())
        }
        fn fetch(&mut self, uid: u32, max_bytes: usize) -> Result<Vec<u8>> {
            self.record(&format!("fetch {uid} {max_bytes}"));
            let raw = self
                .messages
                .get(&uid)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("no message with uid {uid}"))?;
            if raw.len() > max_bytes {
                anyhow::bail!("message uid {uid} exceeds max_message_bytes");
            }
            Ok(raw)
        }
        fn move_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
            self.record(&format!("move {uid} -> {dest}"));
            self.check()
        }
        fn copy_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
            self.record(&format!("copy {uid} -> {dest}"));
            self.check()
        }
        fn store_flag(&mut self, uid: u32, flag: &str, add: bool) -> Result<()> {
            let op = if add { "+" } else { "-" };
            self.record(&format!("store {uid} {op}{flag}"));
            self.check()
        }
        fn expunge_uid(&mut self, uid: u32) -> Result<()> {
            self.record(&format!("expunge {uid}"));
            Ok(())
        }
        fn contains(&mut self, folder: &str, message_id: &str) -> Result<bool> {
            self.record(&format!("contains {folder} {message_id}"));
            Ok(self
                .contains
                .get(&format!("{folder}|{message_id}"))
                .copied()
                .unwrap_or(false))
        }
        fn find_uid_by_message_id(
            &mut self,
            folder: &str,
            message_id: &str,
        ) -> Result<Option<u32>> {
            self.record(&format!("find {folder} {message_id}"));
            // The destination assigns a new UID; the daemon test uses 9001 so
            // an undo that targets the source UID 4711 stands out.
            Ok(Some(9001))
        }
        fn caps(&self) -> Capabilities {
            Capabilities {
                move_: false,
                uidplus: true,
                idle: false,
            }
        }
    }

    /// A `Classifier` with per-Message-ID canned classifications (bare
    /// Message-IDs, as the extractor normalizes them).
    struct FakeClassifier {
        by_id: BTreeMap<String, (String, f64)>,
        default: (String, f64),
    }

    impl FakeClassifier {
        fn new() -> Self {
            Self {
                by_id: BTreeMap::new(),
                default: ("invoice".to_string(), 0.9),
            }
        }

        fn with(mut self, message_id: &str, category: &str, confidence: f64) -> Self {
            self.by_id
                .insert(message_id.to_string(), (category.to_string(), confidence));
            self
        }
    }

    impl Classifier for FakeClassifier {
        fn classify(&mut self, ex: &Extracted) -> Result<Classification> {
            let (category, confidence) = self
                .by_id
                .get(&ex.message_id)
                .cloned()
                .unwrap_or_else(|| self.default.clone());
            Ok(Classification {
                category,
                confidence,
                reason: "fake classifier".into(),
                facts: Facts::default(),
                project: None,
                project_confidence: 0.0,
            })
        }
    }

    /// A `CalendarStore` that serves `events` for any search and records
    /// creations to `log`.
    struct FakeCal {
        events: Vec<ExistingEvent>,
        log: PathBuf,
    }

    impl CalendarStore for FakeCal {
        fn search(&mut self, _s: DateTime<Utc>, _e: DateTime<Utc>) -> Result<Vec<ExistingEvent>> {
            Ok(self.events.clone())
        }
        fn create(&mut self, uid: &str, _ics: &str) -> Result<()> {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
                .unwrap();
            let _ = writeln!(f, "create {uid}");
            Ok(())
        }
    }

    /// A `Notifier` that records every delivery to `log`.
    struct RecNotifier {
        log: PathBuf,
    }

    impl Notifier for RecNotifier {
        fn notify(&mut self, n: &Notification) -> Result<()> {
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.log)
                .unwrap();
            let _ = writeln!(f, "notify {} | {}", n.title, n.body);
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
max_message_bytes = 500

[calendar.personal]
url = "https://dav.example.org/calendars/me/personal/"
username = "me@example.org"
password_cmd = ["true"]
display_name = "Personal"
search_pad_days = 1

[notify]
backend = "none"

[limits]
"#;

    fn cfg() -> Config {
        Config::parse(CONFIG_TOML).unwrap()
    }

    /// A journal-enabled config whose root holds one `krantz` project.
    fn journal_cfg(root: &Path) -> Config {
        let dir = root.join("krantz");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("PROJECT.md"),
            "+++\nslug = \"krantz\"\nname = \"Krantz\"\ndescription = \"Test.\"\nenabled = true\n+++\n# Krantz\n",
        )
        .unwrap();
        let mut config = cfg();
        config.journal.enabled = true;
        config.journal.root = root.display().to_string();
        config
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

    /// The bare Message-ID (mail-parser strips the brackets).
    fn key(message_id: &str) -> String {
        hex::encode(sha2::Sha256::digest(format!("work|{message_id}")))
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-28T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn make_runtime(
        tmp: &tempfile::TempDir,
        mail: FakeMail,
        classifier: FakeClassifier,
    ) -> (Runtime, Paths) {
        make_runtime_with_events(tmp, mail, classifier, Vec::new())
    }

    fn make_runtime_with_events(
        tmp: &tempfile::TempDir,
        mail: FakeMail,
        classifier: FakeClassifier,
        events: Vec<ExistingEvent>,
    ) -> (Runtime, Paths) {
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let rt = Runtime::with_deps(
            cfg(),
            cats(),
            paths.clone(),
            Box::new(mail),
            Box::new(FakeCal {
                events,
                log: tmp.path().join("cal.log"),
            }),
            Box::new(RecNotifier {
                log: tmp.path().join("notify.log"),
            }),
            Box::new(classifier),
        )
        .unwrap();
        (rt, paths)
    }

    fn classified(plan: Vec<PlanItem>, facts: Facts) -> ClassifiedMessage {
        ClassifiedMessage {
            seen_key: key("m1@example.org"),
            msg: MessageRef {
                account: "work".into(),
                folder: "INBOX".into(),
                uid: 4711,
                uidvalidity: 1,
                message_id: "m1@example.org".into(),
            },
            subject: "Invoice 7".into(),
            from: "Alice <alice@example.org>".into(),
            category: "invoice".into(),
            confidence: 0.9,
            project: None,
            project_confidence: 0.0,
            facts,
            plan,
            reason: "test".into(),
            ics_override: false,
            smime: SmimeFacts::default(),
            smime_events: Vec::new(),
            body: String::new(),
        }
    }

    fn pending_item(
        id: &str,
        uid: u32,
        message_id: &str,
        subject: &str,
        plan: Vec<PlanItem>,
    ) -> PendingItem {
        PendingItem {
            id: id.into(),
            created_at: "2026-11-28T09:00:00Z".into(),
            msg: MessageRef {
                account: "work".into(),
                folder: "INBOX".into(),
                uid,
                uidvalidity: 1,
                message_id: message_id.into(),
            },
            subject: subject.into(),
            from: "Alice <alice@example.org>".into(),
            category: "invoice".into(),
            confidence: 0.9,
            project: None,
            project_confidence: 0.0,
            facts: Facts::default(),
            smime: SmimeFacts::default(),
            plan,
            reason: "test".into(),
        }
    }

    fn move_plan(folder: &str) -> Vec<PlanItem> {
        vec![PlanItem {
            action: Action::ImapMove {
                folder: folder.into(),
            },
            mode: Mode::Queue,
        }]
    }

    #[test]
    fn queued_items_carry_smime_facts() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, _paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let mut cm = classified(
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into(),
                },
                mode: Mode::Queue,
            }],
            Facts::default(),
        );
        cm.smime = SmimeFacts {
            signed: true,
            signer: Some("Alice <alice@example.org>".into()),
            signature: SmimeSignature::Valid,
            trust: SmimeTrust::Trusted,
            ..SmimeFacts::default()
        };

        rt.dispatch_message(&cm, now()).unwrap();

        let pending = rt.queue.pending().unwrap();
        assert_eq!(pending.len(), 1, "the review plan must be queued");
        assert_eq!(
            pending[0].smime, cm.smime,
            "the queued item must carry the message's S/MIME facts"
        );
    }

    #[test]
    fn daemon_logs_smime_events_without_content() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let mut cm = classified(Vec::new(), Facts::default());
        cm.body = "TOP SECRET plaintext body".into();
        cm.smime_events = vec![
            SmimeEvent {
                kind: "decrypt".into(),
                result: "ok".into(),
                signer: None,
                trust: None,
                error: None,
                duration_ms: 12,
            },
            SmimeEvent {
                kind: "verify".into(),
                result: "valid".into(),
                signer: Some("Alice <alice@example.org>".into()),
                trust: Some(SmimeTrust::Trusted),
                error: None,
                duration_ms: 34,
            },
        ];

        rt.dispatch_message(&cm, now()).unwrap();

        let audit = std::fs::read_to_string(&paths.audit_file).unwrap();
        let lines: Vec<serde_json::Value> = audit
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let decrypt = lines
            .iter()
            .find(|line| line["kind"] == "smime.decrypt")
            .unwrap_or_else(|| panic!("no smime.decrypt line: {audit}"));
        assert_eq!(decrypt["account"], "work");
        assert_eq!(decrypt["folder"], "INBOX");
        assert_eq!(decrypt["uid"], 4711);
        assert_eq!(
            decrypt["message_id_hash"],
            message_id_hash("work", "m1@example.org")
        );
        assert_eq!(decrypt["result"], "ok");
        assert_eq!(decrypt["duration_ms"], 12);
        assert!(decrypt.get("signer").is_none(), "{decrypt}");
        assert!(decrypt.get("trust").is_none(), "{decrypt}");

        let verify = lines
            .iter()
            .find(|line| line["kind"] == "smime.verify")
            .unwrap_or_else(|| panic!("no smime.verify line: {audit}"));
        assert_eq!(verify["result"], "valid");
        assert_eq!(verify["signer"], "Alice <alice@example.org>");
        assert_eq!(verify["trust"], "trusted");
        assert_eq!(verify["duration_ms"], 34);

        // No content, ever: the body is not an audit field and not present.
        assert!(!audit.contains("TOP SECRET"), "{audit}");
        assert!(!audit.contains("BEGIN CERTIFICATE"), "{audit}");
        for line in &lines {
            assert!(line.get("body").is_none(), "{line}");
            assert!(line.get("content").is_none(), "{line}");
            assert!(line.get("text").is_none(), "{line}");
        }
    }

    fn write_decision(paths: &Paths, file: &str, id: &str, kind: DecisionKind) {
        std::fs::create_dir_all(&paths.decisions_dir).unwrap();
        let d = Decision {
            id: id.into(),
            decision: kind,
            at: "2026-11-28T10:00:00Z".into(),
        };
        std::fs::write(
            paths.decisions_dir.join(file),
            serde_json::to_string(&d).unwrap(),
        )
        .unwrap();
    }

    fn write_control(paths: &Paths, file: &str, body: &str) {
        std::fs::create_dir_all(&paths.control_dir).unwrap();
        std::fs::write(paths.control_dir.join(file), body).unwrap();
    }

    fn calls(log: &Path) -> Vec<String> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|l| l.to_string())
            .collect()
    }

    fn saved_state(root: &Path) -> State {
        State::load(&root.join("state").join("state.json")).unwrap()
    }

    // --- brief tests ---

    #[test]
    fn approve_executes_and_clears_pending() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);

        rt.tick(now()).unwrap();

        assert!(
            calls(&tmp.path().join("mail.log"))
                .iter()
                .any(|c| c == "move 4711 -> Receipts"),
            "the move must have been executed: {:?}",
            calls(&tmp.path().join("mail.log"))
        );
        assert!(
            !paths.pending_dir.join("abc123.json").exists(),
            "the pending file must be gone"
        );
        assert!(!paths.decisions_dir.join("d1.json").exists());
        let st = saved_state(tmp.path());
        assert_eq!(st.undo.len(), 1, "an undo entry must be recorded");
        assert_eq!(st.undo[0].action, "imap.move");
    }

    #[test]
    fn reject_discards_without_execution() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Reject);

        rt.tick(now()).unwrap();

        assert!(
            !paths.pending_dir.join("abc123.json").exists(),
            "the pending file must be deleted on reject"
        );
        // No mail operation at all: reject never executes.
        assert!(calls(&tmp.path().join("mail.log")).is_empty());
        assert!(saved_state(tmp.path()).undo.is_empty());
        let _ = &paths;
    }

    #[test]
    fn decision_for_missing_pending_is_deleted_without_error() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        write_decision(&paths, "d1.json", "ghost", DecisionKind::Approve);

        // Must not error, and the decision file is consumed.
        rt.tick(now()).unwrap();
        assert!(!paths.decisions_dir.join("d1.json").exists());
    }

    #[test]
    fn double_approval_executes_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);
        write_decision(&paths, "d2.json", "abc123", DecisionKind::Approve);

        rt.tick(now()).unwrap();

        let moves = calls(&tmp.path().join("mail.log"))
            .iter()
            .filter(|c| c.starts_with("move "))
            .count();
        assert_eq!(
            moves,
            1,
            "the plan must execute exactly once: {:?}",
            calls(&tmp.path().join("mail.log"))
        );
    }

    #[test]
    fn pause_control_sets_state_and_blocks_auto_actions() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<m1@example.org>", "Invoice 7", "Please pay.");
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());

        write_control(&paths, "c1.json", r#"{"cmd":"pause"}"#);
        rt.tick(now()).unwrap();
        assert!(
            saved_state(tmp.path()).paused,
            "pause must persist to state.json"
        );

        // A new auto-classified message is queued, not executed: the
        // invoice's own auto action (move to Receipts) is held by the
        // pause (policy §9 step 5).
        rt.poll_due(now()).unwrap();
        assert!(
            !calls(&tmp.path().join("mail.log"))
                .iter()
                .any(|c| c.starts_with("move ")),
            "paused auto actions must not run: {:?}",
            calls(&tmp.path().join("mail.log"))
        );
        let pending = rt.queue.pending().unwrap();
        assert_eq!(pending.len(), 1, "the auto action must be queued");
        assert_eq!(pending[0].msg.uid, 1);
        assert_eq!(
            pending[0].plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into()
                },
                mode: Mode::Queue,
            }]
        );
    }

    #[test]
    fn undo_control_reverses_a_move() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);
        rt.tick(now()).unwrap();
        let undo_id = saved_state(tmp.path()).undo[0].clone().id;

        write_control(
            &paths,
            "c1.json",
            &format!(r#"{{"cmd":"undo","undo_id":"{undo_id}"}}"#),
        );
        rt.tick(now()).unwrap();

        let log = calls(&tmp.path().join("mail.log"));
        assert!(
            log.iter().any(|c| c == "select Receipts"),
            "undo must select the destination folder first: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "move 9001 -> INBOX"),
            "undo must move the destination uid back to the source folder: {log:?}"
        );
        assert!(
            saved_state(tmp.path()).undo.is_empty(),
            "the undo entry is consumed"
        );
        assert!(!paths.control_dir.join("c1.json").exists());
    }

    #[test]
    fn poll_dispatches_auto_and_queues_review_plans() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<auto@example.org>", "Invoice 7", "Please pay.");
        mail.add(2, "<queue@example.org>", "Invoice 8", "Please pay.");
        let classifier = FakeClassifier::new().with("queue@example.org", "invoice", 0.5);
        let (mut rt, paths) = make_runtime(&tmp, mail, classifier);

        rt.poll_due(now()).unwrap();

        // The confident message was auto-moved ...
        let log = calls(&tmp.path().join("mail.log"));
        assert!(
            log.iter().any(|c| c == "move 1 -> Receipts"),
            "the auto action must run: {log:?}"
        );
        // ... and the low-confidence one was queued for review (the default
        // category's plan, forced to Queue).
        let pending = rt.queue.pending().unwrap();
        assert_eq!(pending.len(), 1, "one pending item expected: {pending:?}");
        assert_eq!(pending[0].msg.uid, 2);
        assert_eq!(
            pending[0].plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Unsorted".into()
                },
                mode: Mode::Queue,
            }]
        );
        // Both are seen, the cursor advanced to the last uid, and only the
        // executed action is recorded on the seen entry.
        let st = saved_state(tmp.path());
        assert!(st.is_seen(&key("auto@example.org")));
        assert!(st.is_seen(&key("queue@example.org")));
        assert_eq!(st.seen[&key("auto@example.org")].action_ids.len(), 1);
        assert!(st.seen[&key("queue@example.org")].action_ids.is_empty());
        assert_eq!(st.cursor("work/INBOX").unwrap().last_uid, 2);
        // One classification audit line per new message.
        let audit = std::fs::read_to_string(paths.audit_file).unwrap();
        let classifications = audit
            .lines()
            .filter(|l| l.contains("\"kind\":\"classification\""))
            .count();
        assert_eq!(classifications, 2);
    }

    #[test]
    fn inflight_move_reconciles_when_uid_is_gone_and_dest_has_message() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.contains.insert("Receipts|m1@example.org".into(), true);
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());

        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Invoice 7",
            move_plan("Receipts"),
        );
        std::fs::create_dir_all(&paths.pending_dir).unwrap();
        std::fs::write(
            paths.pending_dir.join("abc123.inflight"),
            serde_json::to_string(&item).unwrap(),
        )
        .unwrap();

        rt.reconcile().unwrap();

        assert!(!paths.pending_dir.join("abc123.inflight").exists());
        assert!(
            !paths.failed_dir.join("abc123.json").exists(),
            "a confirmed move must finish, not fail"
        );
    }

    #[test]
    fn inflight_command_is_failed_not_rerun() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );

        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Run it",
            vec![PlanItem {
                action: Action::Command {
                    name: "cleanup".into(),
                },
                mode: Mode::Queue,
            }],
        );
        std::fs::create_dir_all(&paths.pending_dir).unwrap();
        std::fs::write(
            paths.pending_dir.join("abc123.inflight"),
            serde_json::to_string(&item).unwrap(),
        )
        .unwrap();

        rt.reconcile().unwrap();

        assert!(!paths.pending_dir.join("abc123.inflight").exists());
        let failed = std::fs::read_to_string(paths.failed_dir.join("abc123.json")).unwrap();
        assert!(
            failed.contains("never re-run"),
            "the command must be failed, not re-run: {failed}"
        );
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn inflight_move_without_confirmation_is_failed() {
        let tmp = tempfile::tempdir().unwrap();
        // No `contains` entries: the destination does not have the message.
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Invoice 7",
            move_plan("Receipts"),
        );
        std::fs::create_dir_all(&paths.pending_dir).unwrap();
        std::fs::write(
            paths.pending_dir.join("abc123.inflight"),
            serde_json::to_string(&item).unwrap(),
        )
        .unwrap();

        rt.reconcile().unwrap();

        assert!(!paths.pending_dir.join("abc123.inflight").exists());
        assert!(
            paths.failed_dir.join("abc123.json").exists(),
            "an unconfirmed move must land in failed/"
        );
    }

    #[test]
    fn poll_due_respects_the_interval() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<m1@example.org>", "Invoice 7", "Please pay.");
        let (mut rt, _paths) = make_runtime(&tmp, mail, FakeClassifier::new());

        rt.poll_due(now()).unwrap();
        // The default interval is 60 s: a poll 5 s later must be a no-op.
        rt.poll_due(now() + chrono::Duration::seconds(5)).unwrap();
        let searches = calls(&tmp.path().join("mail.log"))
            .iter()
            .filter(|c| c.starts_with("search_"))
            .count();
        assert_eq!(
            searches,
            1,
            "only one poll may run: {:?}",
            calls(&tmp.path().join("mail.log"))
        );

        // After the interval the folder is polled again (incrementally: no
        // new uids, so no second move).
        rt.poll_due(now() + chrono::Duration::seconds(61)).unwrap();
        assert_eq!(
            calls(&tmp.path().join("mail.log"))
                .iter()
                .filter(|c| c.starts_with("move "))
                .count(),
            1
        );
    }

    #[test]
    fn bodies_are_logged_only_when_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<m1@example.org>", "Invoice 7", "Secret body text.");
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.cfg.general.log_message_bodies = true;
        rt.poll_due(now()).unwrap();
        let bodies = paths.state_dir.join("bodies.log");
        assert!(bodies.exists(), "bodies.log must exist when enabled");
        let raw = std::fs::read_to_string(&bodies).unwrap();
        assert!(raw.contains("Secret body text."), "{raw}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bodies).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn bodies_are_not_logged_by_default() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<m1@example.org>", "Invoice 7", "Secret body text.");
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.poll_due(now()).unwrap();
        assert!(!paths.state_dir.join("bodies.log").exists());
    }

    #[test]
    fn approve_of_a_failed_item_is_ignored() {
        // A decision for an id that is in `failed/` (not `pending/`) is
        // deleted and ignored: the item cannot be re-executed by approval.
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Invoice 7",
            move_plan("Receipts"),
        );
        rt.queue.enqueue(&item).unwrap();
        rt.queue.mark_inflight("abc123").unwrap();
        rt.queue.fail("abc123", "imap timeout").unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);

        rt.tick(now()).unwrap();

        assert!(!paths.decisions_dir.join("d1.json").exists());
        assert!(
            !calls(&tmp.path().join("mail.log"))
                .iter()
                .any(|c| c.starts_with("move ")),
            "a failed item must not be executed by a late approval"
        );
    }

    // --- review fixes ---

    #[test]
    fn dry_run_audits_the_plan_and_touches_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<m1@example.org>", "Invoice 7", "Please pay.");
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.cfg.general.dry_run = true;

        rt.poll_due(now()).unwrap();

        let log = calls(&tmp.path().join("mail.log"));
        assert!(
            !log.iter().any(|c| c.starts_with("move ")),
            "dry run must execute no action: {log:?}"
        );
        assert!(
            rt.queue.pending().unwrap().is_empty(),
            "dry run must write no pending file"
        );
        assert!(
            !tmp.path().join("notify.log").exists(),
            "dry run must send no notification"
        );
        // The message is still recorded as seen (and persisted), so the
        // next poll does not reclassify it.
        assert!(
            saved_state(tmp.path()).is_seen(&key("m1@example.org")),
            "the dry-run message must still be seen"
        );
        let audit = std::fs::read_to_string(&paths.audit_file).unwrap();
        let line = audit
            .lines()
            .find(|l| l.contains("\"kind\":\"dry_run\""))
            .unwrap_or_else(|| panic!("no dry_run audit line: {audit}"));
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(v["action"], "imap.move", "{v}");
        assert_eq!(v["mode"], "auto", "{v}");
        assert!(v["reason"].as_str().unwrap().contains("dry run"), "{v}");
    }

    #[test]
    fn approve_during_an_imap_outage_fails_the_item_instead_of_stranding_it() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.fail = Some("connection lost".into());
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);

        rt.tick(now()).unwrap();

        assert!(
            !paths.pending_dir.join("abc123.json").exists(),
            "the pending file must not be stranded"
        );
        assert!(
            !paths.pending_dir.join("abc123.inflight").exists(),
            "the inflight file must be consumed"
        );
        let failed = std::fs::read_to_string(paths.failed_dir.join("abc123.json"))
            .expect("the item must land in failed/");
        assert!(failed.contains("connection lost"), "{failed}");
    }

    #[test]
    fn approve_without_a_session_fails_the_item_instead_of_stranding_it() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        // No usable session for the account (an outage before reconnect).
        rt.mail.remove("work");
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);

        rt.tick(now()).unwrap();

        assert!(!paths.pending_dir.join("abc123.json").exists());
        assert!(!paths.pending_dir.join("abc123.inflight").exists());
        let failed = std::fs::read_to_string(paths.failed_dir.join("abc123.json"))
            .expect("the item must land in failed/");
        assert!(failed.contains("no usable session"), "{failed}");
    }

    #[test]
    fn inflight_flag_reapplies_the_flag_and_finishes() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Invoice 7",
            vec![PlanItem {
                action: Action::ImapFlag {
                    flag: "\\Flagged".into(),
                },
                mode: Mode::Queue,
            }],
        );
        std::fs::create_dir_all(&paths.pending_dir).unwrap();
        std::fs::write(
            paths.pending_dir.join("abc123.inflight"),
            serde_json::to_string(&item).unwrap(),
        )
        .unwrap();

        rt.reconcile().unwrap();

        let log = calls(&tmp.path().join("mail.log"));
        assert!(
            log.iter().any(|c| c == "select INBOX"),
            "the folder must be selected: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "store 4711 +\\Flagged"),
            "the intended flag must be re-applied: {log:?}"
        );
        assert!(!paths.pending_dir.join("abc123.inflight").exists());
        assert!(
            !paths.failed_dir.join("abc123.json").exists(),
            "a re-applied flag must finish, not fail"
        );
    }

    #[test]
    fn inflight_seen_reapplies_seen_and_finishes() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Invoice 7",
            vec![PlanItem {
                action: Action::ImapSeen { value: true },
                mode: Mode::Queue,
            }],
        );
        std::fs::create_dir_all(&paths.pending_dir).unwrap();
        std::fs::write(
            paths.pending_dir.join("abc123.inflight"),
            serde_json::to_string(&item).unwrap(),
        )
        .unwrap();

        rt.reconcile().unwrap();

        let log = calls(&tmp.path().join("mail.log"));
        assert!(
            log.iter().any(|c| c == "select INBOX"),
            "the folder must be selected: {log:?}"
        );
        assert!(
            log.iter().any(|c| c == "store 4711 +\\Seen"),
            "the intended seen value must be re-applied: {log:?}"
        );
        assert!(!paths.pending_dir.join("abc123.inflight").exists());
        assert!(!paths.failed_dir.join("abc123.json").exists());
    }

    #[test]
    fn hourly_budget_is_enforced_per_auto_action() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<a@example.org>", "Invoice 7", "Please pay.");
        mail.add(2, "<b@example.org>", "Invoice 8", "Please pay.");
        let (mut rt, _paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.cfg.limits.max_actions_per_hour = 1;

        rt.poll_due(now()).unwrap();

        let moves = calls(&tmp.path().join("mail.log"))
            .iter()
            .filter(|c| c.starts_with("move "))
            .count();
        assert_eq!(moves, 1, "only one auto action fits the hourly budget");
        let pending = rt.queue.pending().unwrap();
        assert_eq!(pending.len(), 1, "the second auto action must be queued");
        assert_eq!(pending[0].msg.uid, 2);
        assert_eq!(
            saved_state(tmp.path()).counters.actions_this_hour,
            1,
            "the executed action must be counted"
        );
    }

    #[test]
    fn burst_breaker_is_rechecked_at_dispatch() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<a@example.org>", "Invoice 7", "Please pay.");
        mail.add(2, "<b@example.org>", "Invoice 8", "Please pay.");
        let (mut rt, _paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.cfg.limits.burst_threshold = 1;

        rt.poll_due(now()).unwrap();

        let moves = calls(&tmp.path().join("mail.log"))
            .iter()
            .filter(|c| c.starts_with("move "))
            .count();
        assert_eq!(moves, 1, "the burst sends the second auto action to review");
        assert_eq!(rt.queue.pending().unwrap().len(), 1);
    }

    #[test]
    fn corrupt_decision_is_quarantined_and_the_valid_one_executes() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        rt.queue
            .enqueue(&pending_item(
                "abc123",
                4711,
                "m1@example.org",
                "Invoice 7",
                move_plan("Receipts"),
            ))
            .unwrap();
        write_decision(&paths, "d1.json", "abc123", DecisionKind::Approve);
        std::fs::write(paths.decisions_dir.join("bad.json"), "{not json").unwrap();

        // The tick must not abort on the corrupt file ...
        rt.tick(now()).unwrap();

        // ... the valid decision still executes ...
        assert!(
            calls(&tmp.path().join("mail.log"))
                .iter()
                .any(|c| c == "move 4711 -> Receipts"),
            "the valid decision must execute"
        );
        assert!(!paths.pending_dir.join("abc123.json").exists());
        assert!(!paths.decisions_dir.join("d1.json").exists());
        // ... and the corrupt one is quarantined.
        assert!(!paths.decisions_dir.join("bad.json").exists());
        assert!(
            paths.decisions_dir.join("bad.json.bad").exists(),
            "the corrupt decision must be quarantined"
        );
    }

    #[test]
    fn startup_folder_verification_checks_every_watched_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        let mut config = cfg();
        let cats = cats();
        verify_watched_folders("work", &cats, &config, &mut mail).unwrap();

        config.accounts.get_mut("work").unwrap().watch = vec!["INBOX".into(), "Missing".into()];
        let err = verify_watched_folders("work", &cats, &config, &mut mail).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("Missing"), "unexpected error: {msg}");
    }

    #[test]
    fn startup_warns_but_does_not_fail_on_a_missing_action_destination() {
        // The fake LIST returns only INBOX; the categories move to Receipts
        // and Unsorted and the trash folder is Trash, all absent. Startup
        // warns (visible via logging) but keeps the watched folder check.
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        let config = cfg();
        let cats = cats();
        verify_watched_folders("work", &cats, &config, &mut mail)
            .expect("a missing action destination must not block startup");
    }

    // --- correctness-review regressions ---

    #[test]
    fn permanent_poll_failure_is_persisted_and_notified_once() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<big@example.org>", "Big", &"x".repeat(900)); // > 500 bytes
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());

        rt.poll_due(now()).unwrap();

        let failed = rt.queue.failed().unwrap();
        assert_eq!(failed.len(), 1, "one failed envelope: {failed:?}");
        assert_eq!(failed[0].item.category, "failed");
        assert_eq!(failed[0].item.msg.uid, 1);
        assert!(
            failed[0].error.contains("max_message_bytes"),
            "{:?}",
            failed[0]
        );
        assert_eq!(
            saved_state(tmp.path())
                .cursor("work/INBOX")
                .unwrap()
                .last_uid,
            1,
            "the cursor must advance past the permanent failure"
        );
        let notes = calls(&tmp.path().join("notify.log"));
        assert_eq!(
            notes
                .iter()
                .filter(|n| n.contains("message failed"))
                .count(),
            1,
            "exactly one failure notification: {notes:?}"
        );
        let audit = std::fs::read_to_string(paths.audit_file).unwrap();
        assert!(
            audit.lines().any(|l| l.contains("\"kind\":\"failed\"")),
            "the failure must be audited: {audit}"
        );
    }

    #[test]
    fn inflight_flag_reconcile_refuses_a_reset_mailbox() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.uidvalidity = 2; // stored msg.uidvalidity is 1
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        let item = pending_item(
            "abc123",
            4711,
            "m1@example.org",
            "Invoice 7",
            vec![PlanItem {
                action: Action::ImapFlag {
                    flag: "\\Flagged".into(),
                },
                mode: Mode::Queue,
            }],
        );
        std::fs::create_dir_all(&paths.pending_dir).unwrap();
        std::fs::write(
            paths.pending_dir.join("abc123.inflight"),
            serde_json::to_string(&item).unwrap(),
        )
        .unwrap();

        rt.reconcile().unwrap();

        let log = calls(&tmp.path().join("mail.log"));
        assert!(
            !log.iter().any(|c| c.starts_with("store ")),
            "a reset mailbox must not replay the flag: {log:?}"
        );
        let failed = std::fs::read_to_string(paths.failed_dir.join("abc123.json"))
            .expect("the item must land in failed/");
        assert!(failed.contains("mailbox was reset"), "{failed}");
    }

    #[test]
    fn dry_run_writes_no_failed_entries_or_failure_notifications() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.add(1, "<big@example.org>", "Big", &"x".repeat(900)); // > 500 bytes
        let (mut rt, _paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        rt.cfg.general.dry_run = true;

        rt.poll_due(now()).unwrap();

        assert!(
            rt.queue.failed().unwrap().is_empty(),
            "dry run must write no failed/ entry"
        );
        assert!(
            !tmp.path().join("notify.log").exists(),
            "dry run must send no failure notification"
        );
        assert_eq!(
            saved_state(tmp.path())
                .cursor("work/INBOX")
                .unwrap()
                .last_uid,
            1,
            "the pipeline still advances past the permanent failure"
        );
    }

    #[test]
    fn failed_notice_file_is_idempotent_and_notifies_once() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let notice = crate::pipeline::FailedNotice {
            msg: MessageRef {
                account: "work".into(),
                folder: "INBOX".into(),
                uid: 1,
                uidvalidity: 1,
                message_id: String::new(),
            },
            subject: None,
            from: None,
            key: "work|INBOX|1|uid:1".into(),
            error: "message exceeds max_message_bytes".into(),
        };

        rt.report_failures("work", std::slice::from_ref(&notice), now());
        rt.report_failures("work", std::slice::from_ref(&notice), now());

        let failed = rt.queue.failed().unwrap();
        assert_eq!(
            failed.len(),
            1,
            "the same failure must reuse one file: {failed:?}"
        );
        let expected = failed_item_id(&notice.key, "poll");
        assert_eq!(failed[0].item.id, expected);
        assert!(paths.failed_dir.join(format!("{expected}.json")).is_file());
        let notes = calls(&tmp.path().join("notify.log"));
        assert_eq!(
            notes
                .iter()
                .filter(|n| n.contains("message failed"))
                .count(),
            1,
            "one notification per distinct failure: {notes:?}"
        );
    }

    #[test]
    fn noop_tick_does_not_rewrite_state() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        // Align the hour so `roll_hour` is also a no-op.
        rt.state.counters.hour_started = rfc3339(now());
        rt.tick(now()).unwrap();
        assert!(
            !paths.state_file.exists(),
            "a tick with no changes must not write state.json"
        );
    }

    #[test]
    fn reload_config_parses_both_files_or_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        std::fs::write(&paths.config_file, CONFIG_TOML).unwrap();
        std::fs::write(&paths.categories_file, RELOAD_CATEGORIES).unwrap();
        let (cfg, cats) = reload_config(&paths).unwrap();
        assert_eq!(cfg.accounts.len(), 1);
        assert!(cats.get("needs-review").is_some());

        std::fs::write(&paths.categories_file, "+++\nversion = 2\n+++\n").unwrap();
        assert!(
            reload_config(&paths).is_err(),
            "a bad categories file must fail the reload"
        );
    }

    #[test]
    fn reload_keeps_the_previous_configuration_on_error() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, _paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        let before = rt.cfg.clone();
        let mut bad = cfg();
        bad.notify.backend = NotifyBackend::Command;
        bad.notify.command_path = None;

        let err = rt.reload(bad, cats()).unwrap_err();

        assert!(format!("{err:#}").contains("notify"), "{err:#}");
        assert_eq!(rt.cfg, before, "a failed reload must keep the old config");
    }

    #[test]
    fn reload_drops_removed_account_sessions_and_reschedules_poll() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, _paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        rt.mail.insert("gone".into(), None);
        rt.next_poll = None;

        rt.reload(cfg(), cats()).unwrap();

        assert!(!rt.mail.contains_key("gone"), "removed account kept a slot");
        assert!(rt.mail.contains_key("work"));
        assert!(rt.next_poll.is_some(), "reload must reschedule the poll");
        assert!(!rt.dirty, "reload itself must not force a state save");
    }

    #[test]
    fn successful_reload_clears_the_smime_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, _paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        crate::smime::clear_identity_cache();
        crate::smime::seed_cache_for_test();
        assert_eq!(crate::smime::cache_entries_for_test(), 2);

        rt.reload(cfg(), cats()).unwrap();

        assert_eq!(
            crate::smime::cache_entries_for_test(),
            0,
            "a successful reload must invalidate the S/MIME identity cache"
        );
    }

    #[test]
    fn failed_reload_keeps_the_smime_cache() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, _paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        crate::smime::clear_identity_cache();
        crate::smime::seed_cache_for_test();
        assert_eq!(crate::smime::cache_entries_for_test(), 2);

        let mut bad = cfg();
        bad.notify.backend = NotifyBackend::Command;
        bad.notify.command_path = None;
        rt.reload(bad, cats()).unwrap_err();

        assert_eq!(
            crate::smime::cache_entries_for_test(),
            2,
            "a failed reload must keep the old config and its cache"
        );
    }

    const RELOAD_CATEGORIES: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Needs review
Fallback.
"#;

    #[test]
    fn journal_service_is_not_built_when_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        assert!(
            build_journal(&cfg(), &cats(), &paths, Vec::new())
                .unwrap()
                .is_none(),
            "with_deps and a disabled journal leave the sink off"
        );
    }

    #[test]
    fn journal_service_is_built_when_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        let config = journal_cfg(&root);

        let service = build_journal(&config, &cats(), &paths, Vec::new()).unwrap();
        assert!(service.is_some(), "an enabled journal builds a service");
    }

    #[test]
    fn a_broken_journal_root_is_fatal_at_startup() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut config = cfg();
        config.journal.enabled = true;
        config.journal.root = tmp.path().join("missing").display().to_string();

        let err = match build_journal(&config, &cats(), &paths, Vec::new()) {
            Ok(_) => panic!("a broken root must be fatal"),
            Err(err) => err,
        };
        assert!(
            format!("{err:#}").contains("journal root"),
            "a broken root must be named: {err:#}"
        );
    }

    #[test]
    fn reload_builds_and_keeps_the_journal_service() {
        let tmp = tempfile::tempdir().unwrap();
        let (mut rt, _paths) = make_runtime(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
        );
        assert!(rt.journal.is_none(), "with_deps starts disabled");

        let root = tmp.path().join("journal");
        let config = journal_cfg(&root);
        rt.reload(config, cats()).unwrap();
        assert!(
            rt.journal.is_some(),
            "a successful reload builds the service"
        );

        // A broken root fails the reload and keeps the previous service.
        let mut bad = cfg();
        bad.journal.enabled = true;
        bad.journal.root = tmp.path().join("gone").display().to_string();
        rt.reload(bad, cats()).unwrap_err();
        assert!(
            rt.journal.is_some(),
            "a failed reload must keep the old journal service"
        );
    }

    #[test]
    fn journal_service_errors_are_audited_through_the_runtime() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        // An empty root discovers no project, so `update("krantz", …)` is the
        // service error that escapes its own `journal.error`.
        let root = tmp.path().join("journal");
        std::fs::create_dir_all(&root).unwrap();
        let mut config = cfg();
        config.journal.enabled = true;
        config.journal.root = root.display().to_string();
        let mut service = build_journal(&config, &cats(), &paths, Vec::new())
            .unwrap()
            .expect("empty root still builds a service");
        let mut audit = Audit::open(&paths.audit_file, AUDIT_MAX_BYTES, AUDIT_GENERATIONS).unwrap();
        let digest = MailDigest {
            account: "work".into(),
            message_id: "m1@example.org".into(),
            subject: "VerySecretSubject".into(),
            from: "Alice <alice@example.org>".into(),
            date: "2026-11-28T09:00:00Z".into(),
            category: "invoice".into(),
            confidence: 0.9,
            body: "TOP SECRET BODY".into(),
            facts: Facts::default(),
            smime: SmimeFacts::default(),
        };

        let mut sink = RuntimeJournal {
            service: &mut service,
            audit: &mut audit,
        };
        crate::pipeline::JournalSink::update(&mut sink, "krantz", &digest, b"raw mail")
            .expect("a journal failure is non-fatal");

        let log = std::fs::read_to_string(&paths.audit_file).unwrap();
        assert!(log.contains("\"kind\":\"journal.error\""), "{log}");
        assert!(log.contains("\"project\":\"krantz\""), "{log}");
        assert!(log.contains("unknown journal project"), "{log}");
        assert!(
            !log.contains("VerySecretSubject") && !log.contains("TOP SECRET BODY"),
            "the audit record carries no content: {log}"
        );
    }

    #[test]
    fn failed_auto_action_is_persisted_and_notified() {
        let tmp = tempfile::tempdir().unwrap();
        let mut mail = FakeMail::new(tmp.path().join("mail.log"));
        mail.fail = Some("connection lost".into());
        let (mut rt, paths) = make_runtime(&tmp, mail, FakeClassifier::new());
        let cm = classified(
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into(),
                },
                mode: Mode::Auto,
            }],
            Facts::default(),
        );

        rt.dispatch_message(&cm, now()).unwrap();

        let failed = rt.queue.failed().unwrap();
        assert_eq!(failed.len(), 1, "one failed auto action: {failed:?}");
        assert_eq!(failed[0].item.msg.uid, 4711);
        assert_eq!(failed[0].item.plan[0].action, cm.plan[0].action);
        assert!(failed[0].error.contains("connection lost"), "{failed:?}");
        assert!(
            paths
                .failed_dir
                .join(format!("{}.json", failed[0].item.id))
                .is_file(),
            "failed/<id>.json must exist"
        );
        let notes = calls(&tmp.path().join("notify.log"));
        assert_eq!(
            notes.iter().filter(|n| n.contains("action failed")).count(),
            1,
            "one notification for the auto failure: {notes:?}"
        );
    }

    #[test]
    fn auto_calendar_conflict_notifies_with_the_conflicting_event() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = ExistingEvent {
            uid: "dentist@krantz.local".into(),
            summary: "Dentist".into(),
            start: DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            end: DateTime::parse_from_rfc3339("2026-12-01T11:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
            organizer: None,
        };
        let (mut rt, _paths) = make_runtime_with_events(
            &tmp,
            FakeMail::new(tmp.path().join("mail.log")),
            FakeClassifier::new(),
            vec![existing],
        );
        let facts = Facts {
            event: Some(crate::model::EventFacts {
                summary: "Re: Kickoff".into(),
                start: "2026-12-01T10:15:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            ..Facts::default()
        };
        let cm = classified(
            vec![PlanItem {
                action: Action::CalendarCreateEvent,
                mode: Mode::Auto,
            }],
            facts,
        );

        rt.dispatch_message(&cm, now()).unwrap();

        assert_eq!(rt.queue.pending().unwrap().len(), 1, "conflict must queue");
        let notes = calls(&tmp.path().join("notify.log"));
        assert_eq!(
            notes.iter().filter(|n| n.contains("review needed")).count(),
            1,
            "one queue notification: {notes:?}"
        );
        assert!(
            notes.iter().any(|n| n.contains("Dentist")),
            "the notification must name the conflicting event: {notes:?}"
        );
    }
}
