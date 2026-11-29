//! Journal updater: apply one model proposal or queue it for review
//! (design §4, §8, §9).
//!
//! [`JournalService::update`] is the journal transaction. It builds the
//! request from the project, the current summary (empty when the file is
//! missing), the generated index, and the current threads; asks the journal
//! model for a proposal; resolves the target thread (`new` becomes a
//! Krantz-generated `YYYY-MM-DD-<slug>` id); guards the thread and summary;
//! snapshots the files it will replace; writes them atomically; rebuilds the
//! index; and audits the result.
//!
//! A guard refusal writes nothing: the proposal lands in `pending/<id>.json`
//! for review. A disabled journal or project is refused before any model call
//! or write. A model or I/O error is audited as `journal.error` and returned
//! as [`UpdateOutcome::Failed`], never panicking. The only `Err` is a caller
//! mistake (an unknown project or an unusable timestamp), because there is no
//! project directory to audit against.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, NaiveDate};
use sha2::Digest;

use crate::audit::{Audit, message_id_hash};
use crate::config::JournalConfig;
use crate::journal::audit::{DecisionSource, JournalAudit, JournalDetail, JournalEvent};
use crate::journal::guard::{GuardFailure, GuardLimits, GuardMode, check_summary, check_thread};
use crate::journal::model::{
    JOURNAL_PROMPT_VERSION, JournalModel, JournalProposal, JournalRequest, MailDigest,
};
use crate::journal::pending::{
    PendingJournal, pending_thread_id, read_pending, remove_pending, write_pending,
};
use crate::journal::registry::{JournalRegistry, Project};
use crate::journal::store::{JournalStore, render_index};
use crate::journal::types::ThreadMeta;

/// Thread files live here, relative to the project directory.
const THREADS_DIR: &str = "threads";
/// The project status page.
const SUMMARY: &str = "SUMMARY.md";
/// Guard verdict recorded for an accepted update.
const GUARD_PASSED: &str = "passed";
/// Longest generated thread slug, in characters.
const MAX_SLUG_CHARS: usize = 80;
/// Above this many line pairs the audit line counts use a cheap estimate
/// instead of the quadratic LCS.
const MAX_LCS_CELLS: usize = 4_000_000;
/// Candidate threads shown to the journal model (design §4).
const MAX_CANDIDATE_THREADS: usize = 8;

/// What one journal update did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// The proposal was validated and written.
    Applied { thread: String, new_thread: bool },
    /// A guard refused the proposal; it is waiting in `pending/`.
    Queued { id: String, reason: String },
    /// A model or I/O error stopped the update, or the journal/project is
    /// disabled and the update was refused before any work.
    Failed,
}

/// One proposal after target resolution, ready for the shared
/// validate-snapshot-write transaction.
struct Proposal<'a> {
    /// Thread file the proposal targets.
    thread_id: &'a str,
    /// Complete proposed thread Markdown.
    thread_markdown: &'a str,
    /// Complete proposed `SUMMARY.md`.
    summary_markdown: &'a str,
    /// The summary currently on disk (empty when the file is missing).
    current_summary: &'a str,
    /// The model's audit note, when it supplied one.
    note: Option<&'a str>,
    /// Model that produced the proposal, when known.
    model: Option<String>,
    /// Journal prompt version that produced the proposal, when known.
    prompt_version: Option<String>,
    /// Who decided the update.
    source: DecisionSource,
    /// Privacy-preserving mail id, when the update came from mail.
    mail_id_hash: Option<&'a str>,
    /// Pending proposal resolved by this update, when it came from review.
    pending_id: Option<&'a str>,
    /// True when a human explicitly forced a review past the shrink/stale
    /// checks.
    forced: bool,
}

/// Result of the shared validate-snapshot-write transaction.
enum ApplyOutcome {
    /// The proposal was written, indexed, and audited.
    Applied { new_thread: bool },
    /// A guard refused the proposal; nothing was written.
    Refused { failure: GuardFailure },
    /// An I/O failure occurred; it was audited and nothing is published.
    Failed,
}

/// A model used by review-only services and never called.
///
/// `accept_pending` and `reject_pending` re-validate and apply already stored
/// proposals; they never ask a model for one. The CLI therefore builds its
/// [`JournalService`] with this model, so `krantz journal accept|reject` needs
/// no LLM endpoint, API key, or network access.
struct NullJournalModel;

impl JournalModel for NullJournalModel {
    fn propose(&mut self, _req: &JournalRequest) -> Result<JournalProposal> {
        bail!("the journal model is not available for review operations")
    }

    fn model_name(&self) -> &str {
        "none"
    }
}

/// The transaction around one journal update.
pub struct JournalService {
    registry: JournalRegistry,
    store: JournalStore,
    model: Box<dyn JournalModel>,
    /// The `[journal]` settings, including the enable switch.
    cfg: JournalConfig,
    limits: GuardLimits,
    audit: Audit,
}

impl JournalService {
    /// Build the updater from its already-configured parts.
    pub fn new(
        registry: JournalRegistry,
        store: JournalStore,
        model: Box<dyn JournalModel>,
        cfg: JournalConfig,
        audit: Audit,
    ) -> Self {
        let limits = GuardLimits {
            max_file_bytes: cfg.max_file_bytes,
            shrink_guard_percent: cfg.shrink_guard_percent,
        };
        Self {
            registry,
            store,
            model,
            cfg,
            limits,
            audit,
        }
    }

    /// Build a service for CLI review operations only.
    ///
    /// Accept and reject never call a model, so the CLI does not need an LLM
    /// client (or even a reachable endpoint) to resolve a queue. The service
    /// uses a `NullJournalModel`, which refuses a proposal call.
    pub fn for_review(
        registry: JournalRegistry,
        store: JournalStore,
        cfg: JournalConfig,
        audit: Audit,
    ) -> Self {
        Self::new(registry, store, Box::new(NullJournalModel), cfg, audit)
    }

    /// Apply or queue one journal update for `project_slug`.
    ///
    /// See the module documentation for the full transaction. Model and I/O
    /// failures are audited and returned as [`UpdateOutcome::Failed`]; guard
    /// failures are queued as [`UpdateOutcome::Queued`].
    pub fn update(
        &mut self,
        project_slug: &str,
        mail: &MailDigest,
        now: &str,
    ) -> Result<UpdateOutcome> {
        let Some(project) = self.registry.get(project_slug).cloned() else {
            bail!("unknown journal project {project_slug:?}");
        };
        // A disabled journal or project is refused before any model call,
        // snapshot, audit, or journal write.
        if !self.cfg.enabled || !project.enabled {
            return Ok(UpdateOutcome::Failed);
        }
        let date = journal_date(now)?;
        let mail_id_hash = message_id_hash(&mail.account, &mail.message_id);

        let summary = match self.store.read_summary(project_slug) {
            Ok(summary) => summary,
            Err(err) => {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("reading SUMMARY.md: {err:#}"),
                );
            }
        };
        let threads = match self.store.threads(project_slug) {
            Ok(threads) => threads,
            Err(err) => {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("reading journal threads: {err:#}"),
                );
            }
        };
        let index = render_index(&project, &threads, now);
        let request = JournalRequest {
            project: project.clone(),
            summary: summary.clone(),
            index,
            threads: rank_threads(&threads, mail),
            mail: mail.clone(),
            attachments: Vec::new(),
            links: Vec::new(),
        };
        let proposal = match self.model.propose(&request) {
            Ok(proposal) => proposal,
            Err(err) => {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("journal model failed: {err:#}"),
                );
            }
        };

        let new_thread = proposal.thread == "new";
        let (thread_id, thread_markdown) = if new_thread {
            let title = proposal.thread_title.as_deref().unwrap_or_default();
            if title.trim().is_empty() {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    "a new thread needs a non-empty title",
                );
            }
            let slug = slugify(title);
            if slug.is_empty() {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    "the new thread title has no usable slug characters",
                );
            }
            let id = unique_thread_id(&project.dir, &threads, &date, &slug);
            let markdown = assign_thread_id(&proposal.thread_markdown, &id);
            (id, markdown)
        } else {
            let id = proposal.thread.clone();
            if !super::guard::is_safe_thread_id(&id) {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("the model returned an unsafe thread id {id:?}"),
                );
            }
            if !threads.iter().any(|thread| thread.id == id) {
                return self.queue(
                    &project,
                    now,
                    &mail_id_hash,
                    &threads,
                    &id,
                    &proposal.thread_markdown,
                    &proposal.summary_markdown,
                    &summary,
                    GuardFailure::UnknownThread,
                    proposal.note.as_deref(),
                );
            }
            (id, proposal.thread_markdown.clone())
        };

        match self.apply_proposal(
            &project,
            now,
            &threads,
            Proposal {
                thread_id: &thread_id,
                thread_markdown: &thread_markdown,
                summary_markdown: &proposal.summary_markdown,
                current_summary: &summary,
                note: proposal.note.as_deref(),
                model: Some(self.model.model_name().to_owned()),
                prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
                source: DecisionSource::Auto,
                mail_id_hash: Some(&mail_id_hash),
                pending_id: None,
                forced: false,
            },
        ) {
            ApplyOutcome::Applied { new_thread } => Ok(UpdateOutcome::Applied {
                thread: thread_id,
                new_thread,
            }),
            ApplyOutcome::Refused { failure } => self.queue(
                &project,
                now,
                &mail_id_hash,
                &threads,
                &thread_id,
                &thread_markdown,
                &proposal.summary_markdown,
                &summary,
                failure,
                proposal.note.as_deref(),
            ),
            ApplyOutcome::Failed => Ok(UpdateOutcome::Failed),
        }
    }

    /// Accept a queued proposal: re-validate it against the current journal,
    /// apply it through the same transaction as [`update`](Self::update),
    /// audit the review, and remove the pending JSON and diff.
    ///
    /// Default review (`force = false`) is strict: the thread and summary must
    /// still hash to the values stored when the proposal was queued, and the
    /// shrink heuristic still applies. A changed base is a
    /// `stale proposal` error; a structural, size, or shrink failure leaves
    /// the pending files intact.
    ///
    /// `force = true` is the explicit human override used by
    /// `krantz journal accept --force`: it skips the shrink heuristic and
    /// allows a stale base, but front matter, required headings, title/id,
    /// path safety, size, the enabled switch, and project ownership are still
    /// enforced. The override is audited (`forced: true`, decision source
    /// `cli`) and the current files are snapshotted before the write.
    ///
    /// A disabled journal or project is refused: accepting is a manual write
    /// and must not bypass the same enable switch as the automatic path.
    /// Rejecting remains allowed so a disabled project's queue can be cleaned.
    ///
    /// Once the update is published, the review audit is written before the
    /// pending files are removed. A cleanup failure is logged and does not
    /// turn a successful write into a reported failure.
    pub fn accept_pending(
        &mut self,
        project_dir: &Path,
        id: &str,
        now: &str,
        force: bool,
    ) -> Result<UpdateOutcome> {
        let pending = read_pending(project_dir, id)?;
        let project = self.project_for_pending_dir(&pending.project, project_dir)?;
        if !self.cfg.enabled || !project.enabled {
            bail!(
                "journal project {:?} is disabled; refusing to accept pending proposal {id:?}",
                project.slug
            );
        }
        let thread_id = pending_thread_id(&pending)?;
        journal_date(now)?;

        let summary = match self.store.read_summary(&project.slug) {
            Ok(summary) => summary,
            Err(err) => {
                let _ = self.fail_source(
                    DecisionSource::Cli,
                    &project,
                    now,
                    None,
                    &format!("reading SUMMARY.md: {err:#}"),
                );
                return Ok(UpdateOutcome::Failed);
            }
        };
        let threads = match self.store.threads(&project.slug) {
            Ok(threads) => threads,
            Err(err) => {
                let _ = self.fail_source(
                    DecisionSource::Cli,
                    &project,
                    now,
                    None,
                    &format!("reading journal threads: {err:#}"),
                );
                return Ok(UpdateOutcome::Failed);
            }
        };

        // Never replace a thread file the store could not parse: it is absent
        // from `threads`, so the shared transaction would not snapshot it.
        let thread_rel = PathBuf::from(THREADS_DIR).join(format!("{thread_id}.md"));
        if project.dir.join(&thread_rel).exists()
            && !threads.iter().any(|thread| thread.id == thread_id)
        {
            bail!(
                "pending proposal {id:?} targets a thread that cannot be read; refusing to overwrite it"
            );
        }

        // A proposal is stale when the page it was computed against changed
        // after queue time. Nothing is applied until a human either re-runs
        // the update or explicitly forces it.
        let current_thread_hash = threads
            .iter()
            .find(|thread| thread.id == thread_id)
            .map(|thread| content_hash(&thread.markdown));
        let current_summary_hash = project
            .dir
            .join(SUMMARY)
            .exists()
            .then(|| content_hash(&summary));
        if !force
            && (current_thread_hash != pending.base_thread_hash
                || current_summary_hash != pending.base_summary_hash)
        {
            bail!(
                "pending proposal {id:?} is a stale proposal: the thread or summary changed since it was queued; re-run the update or pass --force to apply it anyway"
            );
        }

        match self.apply_proposal(
            &project,
            now,
            &threads,
            Proposal {
                thread_id: &thread_id,
                thread_markdown: &pending.thread_markdown,
                summary_markdown: &pending.summary_markdown,
                current_summary: &summary,
                note: pending.note.as_deref(),
                model: pending.model.clone(),
                prompt_version: pending.prompt_version.clone(),
                source: DecisionSource::Cli,
                mail_id_hash: pending.mail_id_hash.as_deref(),
                pending_id: Some(&pending.id),
                forced: force,
            },
        ) {
            ApplyOutcome::Applied { new_thread } => {
                let detail = JournalDetail {
                    decision_source: Some(DecisionSource::Cli),
                    pending_id: Some(pending.id.clone()),
                    forced: force,
                    path: Some(pending.thread_path.clone()),
                    ..JournalDetail::default()
                };
                if let Err(err) = self.log(
                    &project,
                    now,
                    JournalEvent::ReviewAccepted,
                    Some(&thread_id),
                    pending.note.as_deref().unwrap_or_default(),
                    &detail,
                ) {
                    log::warn!("journal review audit failed after accepting: {err:#}");
                }
                // The update is published and audited; cleanup is best-effort
                // so a leftover file cannot turn success into an error.
                if let Err(err) = remove_pending(project_dir, &pending.id) {
                    log::warn!(
                        "journal pending cleanup failed after accepting {:?}: {err:#}",
                        pending.id
                    );
                }
                Ok(UpdateOutcome::Applied {
                    thread: thread_id,
                    new_thread,
                })
            }
            ApplyOutcome::Refused { failure } => {
                let hint = if force {
                    "even with --force"
                } else {
                    "without --force"
                };
                Err(anyhow!(
                    "pending proposal {id:?} no longer validates {hint}: {failure}; it was left in place"
                ))
            }
            ApplyOutcome::Failed => Ok(UpdateOutcome::Failed),
        }
    }

    /// Reject a queued proposal: delete the pending JSON and diff, audit the
    /// review, and touch no journal file.
    ///
    /// This is the only public reject path; the CLI must call it (not a
    /// file-level helper) so the `journal.review` event carries `cli`. Reject
    /// is allowed even when the journal or project is disabled: cleaning a
    /// queue is not a journal write.
    pub fn reject_pending(&mut self, project_dir: &Path, id: &str, now: &str) -> Result<()> {
        let pending = read_pending(project_dir, id)?;
        let project = self.project_for_pending_dir(&pending.project, project_dir)?;
        let thread_id = pending_thread_id(&pending)?;
        journal_date(now)?;

        remove_pending(project_dir, &pending.id)?;

        let detail = JournalDetail {
            decision_source: Some(DecisionSource::Cli),
            pending_id: Some(pending.id.clone()),
            path: Some(pending.thread_path.clone()),
            ..JournalDetail::default()
        };
        if let Err(err) = self.log(
            &project,
            now,
            JournalEvent::ReviewRejected,
            Some(&thread_id),
            pending.note.as_deref().unwrap_or_default(),
            &detail,
        ) {
            log::warn!("journal review audit failed after rejecting: {err:#}");
        }
        Ok(())
    }

    /// Resolve the project a pending proposal names and require it to be the
    /// directory the pending file was read from.
    fn project_for_pending_dir(&self, slug: &str, project_dir: &Path) -> Result<Project> {
        let Some(project) = self.registry.get(slug).cloned() else {
            bail!("unknown journal project {slug:?}");
        };
        let expected = fs::canonicalize(&project.dir).with_context(|| {
            format!(
                "resolving journal project directory {}",
                project.dir.display()
            )
        })?;
        let actual = fs::canonicalize(project_dir)
            .with_context(|| format!("resolving journal directory {}", project_dir.display()))?;
        if expected != actual {
            bail!(
                "pending proposal belongs to project {slug:?} at {}, not {}",
                project.dir.display(),
                project_dir.display()
            );
        }
        Ok(project)
    }

    /// Validate, snapshot, write, index, and audit one resolved proposal.
    ///
    /// This is the single transaction shared by the automatic path and the
    /// accepted-review path. A guard failure returns [`ApplyOutcome::Refused`]
    /// before anything is written; an I/O failure is rolled back, audited as
    /// `journal.error`, and returned as [`ApplyOutcome::Failed`].
    fn apply_proposal(
        &mut self,
        project: &Project,
        now: &str,
        threads: &[ThreadMeta],
        proposal: Proposal<'_>,
    ) -> ApplyOutcome {
        let previous_thread = threads
            .iter()
            .find(|thread| thread.id == proposal.thread_id)
            .map(|thread| thread.markdown.as_str());
        let new_thread = previous_thread.is_none();
        let had_summary = project.dir.join(SUMMARY).exists();
        let previous_summary = had_summary.then_some(proposal.current_summary);

        let mode = if proposal.forced {
            GuardMode::FORCE
        } else {
            GuardMode::STRICT
        };
        if let Err(failure) = check_thread(
            proposal.thread_markdown,
            previous_thread,
            proposal.thread_id,
            &self.limits,
            mode,
        ) {
            return ApplyOutcome::Refused { failure };
        }
        if let Err(failure) = check_summary(
            proposal.summary_markdown,
            previous_summary,
            project,
            &self.limits,
            mode,
        ) {
            return ApplyOutcome::Refused { failure };
        }

        let thread_rel = PathBuf::from(THREADS_DIR).join(format!("{}.md", proposal.thread_id));
        let summary_rel = Path::new(SUMMARY);

        // Snapshot every file that is replaced; a new thread has no previous
        // version and so no snapshot.
        if previous_thread.is_some()
            && let Err(err) = self.store.snapshot(&project.slug, &thread_rel)
        {
            let _ = self.fail_source(
                proposal.source,
                project,
                now,
                proposal.mail_id_hash,
                &format!("snapshotting the thread: {err:#}"),
            );
            return ApplyOutcome::Failed;
        }
        if had_summary && let Err(err) = self.store.snapshot(&project.slug, summary_rel) {
            let _ = self.fail_source(
                proposal.source,
                project,
                now,
                proposal.mail_id_hash,
                &format!("snapshotting SUMMARY.md: {err:#}"),
            );
            return ApplyOutcome::Failed;
        }

        if let Err(err) = self.store.write_atomic(
            &project.slug,
            &thread_rel,
            proposal.thread_markdown.as_bytes(),
        ) {
            // The atomic rename may have published despite the error; restore
            // and rebuild the index so the visible state is consistent.
            self.rollback(
                project,
                now,
                &thread_rel,
                summary_rel,
                previous_thread,
                had_summary,
                proposal.current_summary,
                false,
            );
            let _ = self.fail_source(
                proposal.source,
                project,
                now,
                proposal.mail_id_hash,
                &format!("writing the thread: {err:#}"),
            );
            return ApplyOutcome::Failed;
        }
        if let Err(err) = self.store.write_atomic(
            &project.slug,
            summary_rel,
            proposal.summary_markdown.as_bytes(),
        ) {
            self.rollback(
                project,
                now,
                &thread_rel,
                summary_rel,
                previous_thread,
                had_summary,
                proposal.current_summary,
                true,
            );
            let _ = self.fail_source(
                proposal.source,
                project,
                now,
                proposal.mail_id_hash,
                &format!("writing SUMMARY.md: {err:#}"),
            );
            return ApplyOutcome::Failed;
        }
        if let Err(err) = self.store.rebuild_index(project, now) {
            self.rollback(
                project,
                now,
                &thread_rel,
                summary_rel,
                previous_thread,
                had_summary,
                proposal.current_summary,
                true,
            );
            let _ = self.fail_source(
                proposal.source,
                project,
                now,
                proposal.mail_id_hash,
                &format!("rebuilding INDEX.md: {err:#}"),
            );
            return ApplyOutcome::Failed;
        }

        let (added, removed) = line_changes(previous_thread, proposal.thread_markdown);
        let detail = JournalDetail {
            added,
            removed,
            model: proposal.model.clone(),
            prompt_version: proposal.prompt_version.clone(),
            mail_id_hash: proposal.mail_id_hash.map(str::to_owned),
            content_hash_before: previous_thread.map(content_hash),
            content_hash_after: Some(content_hash(proposal.thread_markdown)),
            guard: Some(GUARD_PASSED.to_owned()),
            decision_source: Some(proposal.source),
            pending_id: proposal.pending_id.map(str::to_owned),
            forced: proposal.forced,
            ..JournalDetail::default()
        };
        if let Err(err) = self.log(
            project,
            now,
            JournalEvent::UpdateAccepted,
            Some(proposal.thread_id),
            proposal.note.unwrap_or_default(),
            &detail,
        ) {
            log::warn!("journal update audit failed after applying: {err:#}");
        }

        ApplyOutcome::Applied { new_thread }
    }

    /// Restore the thread and summary after a failed apply and rebuild the
    /// index so it reflects the restored files.
    ///
    /// `summary_maybe_written` is false when the thread write itself failed
    /// (the summary was never attempted) and true after a summary/index
    /// failure. A failed rollback rebuild is logged as a possible inconsistency.
    #[allow(clippy::too_many_arguments)]
    fn rollback(
        &self,
        project: &Project,
        now: &str,
        thread_rel: &Path,
        summary_rel: &Path,
        previous_thread: Option<&str>,
        had_summary: bool,
        previous_summary: &str,
        summary_maybe_written: bool,
    ) {
        self.restore_thread(project, thread_rel, previous_thread);
        if summary_maybe_written {
            self.restore_summary(project, summary_rel, had_summary, previous_summary);
        }
        if let Err(err) = self.store.rebuild_index(project, now) {
            log::warn!(
                "journal index rebuild after rollback failed; INDEX.md may be inconsistent: {err:#}"
            );
        }
    }

    /// Restore the thread file after a later step failed, or remove a newly
    /// created thread. A rollback failure is logged: the original error is the
    /// one returned to the caller.
    fn restore_thread(&self, project: &Project, rel: &Path, previous: Option<&str>) {
        let result = match previous {
            Some(text) => self.store.write_atomic(&project.slug, rel, text.as_bytes()),
            None => remove_if_exists(&project.dir.join(rel)),
        };
        if let Err(err) = result {
            log::warn!("journal rollback of {} failed: {err:#}", rel.display());
        }
    }

    /// Restore `SUMMARY.md` after a later step failed, or remove it when this
    /// update created it.
    fn restore_summary(&self, project: &Project, rel: &Path, existed: bool, previous: &str) {
        let result = if existed {
            self.store
                .write_atomic(&project.slug, rel, previous.as_bytes())
        } else {
            remove_if_exists(&project.dir.join(rel))
        };
        if let Err(err) = result {
            log::warn!("journal rollback of {} failed: {err:#}", rel.display());
        }
    }

    /// Keep a guard-refused proposal for review; write no journal file.
    #[allow(clippy::too_many_arguments)]
    fn queue(
        &mut self,
        project: &Project,
        now: &str,
        mail_id_hash: &str,
        threads: &[ThreadMeta],
        thread_id: &str,
        thread_markdown: &str,
        summary_markdown: &str,
        current_summary: &str,
        failure: GuardFailure,
        note: Option<&str>,
    ) -> Result<UpdateOutcome> {
        let id = next_pending_id(&project.dir, thread_id);
        let previous = threads
            .iter()
            .find(|thread| thread.id == thread_id)
            .map(|thread| thread.markdown.as_str());
        // The hashes pin the page the proposal was computed against. Accept
        // compares them and refuses a stale base unless forced.
        let base_thread_hash = previous.map(content_hash);
        let base_summary_hash = project
            .dir
            .join(SUMMARY)
            .exists()
            .then(|| content_hash(current_summary));
        let pending = PendingJournal {
            id: id.clone(),
            project: project.slug.clone(),
            created_at: now.to_owned(),
            thread_path: format!("{THREADS_DIR}/{thread_id}.md"),
            summary_path: SUMMARY.to_owned(),
            thread_markdown: thread_markdown.to_owned(),
            summary_markdown: summary_markdown.to_owned(),
            reason: failure.to_string(),
            note: note.map(str::to_owned),
            model: Some(self.model.model_name().to_owned()),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
            mail_id_hash: Some(mail_id_hash.to_owned()),
            base_thread_hash,
            base_summary_hash,
        };
        if let Err(err) = write_pending(&project.dir, &pending) {
            return self.fail(
                project,
                now,
                Some(mail_id_hash),
                &format!("writing the pending proposal: {err:#}"),
            );
        }

        let reason = failure.to_string();
        let detail = JournalDetail {
            model: Some(self.model.model_name().to_owned()),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
            mail_id_hash: Some(mail_id_hash.to_owned()),
            content_hash_before: previous.map(content_hash),
            content_hash_after: Some(content_hash(thread_markdown)),
            guard: Some(reason.clone()),
            decision_source: Some(DecisionSource::Auto),
            pending_id: Some(id.clone()),
            ..JournalDetail::default()
        };
        if let Err(err) = self.log(
            project,
            now,
            JournalEvent::GuardTripped,
            Some(thread_id),
            note.unwrap_or_default(),
            &detail,
        ) {
            log::warn!("journal guard audit failed: {err:#}");
        }
        Ok(UpdateOutcome::Queued { id, reason })
    }

    /// Audit a model or I/O failure and turn it into `Failed`.
    fn fail(
        &mut self,
        project: &Project,
        now: &str,
        mail_id_hash: Option<&str>,
        message: &str,
    ) -> Result<UpdateOutcome> {
        self.fail_source(DecisionSource::Auto, project, now, mail_id_hash, message)
    }

    /// Audit a failure attributed to `source` and turn it into `Failed`.
    fn fail_source(
        &mut self,
        source: DecisionSource,
        project: &Project,
        now: &str,
        mail_id_hash: Option<&str>,
        message: &str,
    ) -> Result<UpdateOutcome> {
        let detail = JournalDetail {
            model: Some(self.model.model_name().to_owned()),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
            mail_id_hash: mail_id_hash.map(str::to_owned),
            guard: Some("error".to_owned()),
            decision_source: Some(source),
            ..JournalDetail::default()
        };
        if let Err(err) = self.log(project, now, JournalEvent::Error, None, message, &detail) {
            log::warn!("journal error audit failed: {err:#}");
        }
        Ok(UpdateOutcome::Failed)
    }

    /// Append one event to the JSONL log and the project's `AUDIT.md`.
    fn log(
        &mut self,
        project: &Project,
        now: &str,
        event: JournalEvent,
        thread: Option<&str>,
        note: &str,
        detail: &JournalDetail,
    ) -> Result<()> {
        let mut journal = JournalAudit {
            audit: &mut self.audit,
            project_dir: project.dir.clone(),
        };
        journal.log_with(now, event, thread, note, detail)
    }
}

/// The `YYYY-MM-DD` date of an update timestamp.
///
/// Accepts exactly a 10-character `YYYY-MM-DD` date or a full RFC 3339
/// timestamp; a date-shaped prefix of a longer string is not accepted.
fn journal_date(now: &str) -> Result<String> {
    let invalid = || anyhow!("journal timestamp {now:?} is not RFC 3339");
    if now.len() == 10 {
        NaiveDate::parse_from_str(now, "%Y-%m-%d").map_err(|_| invalid())?;
        return Ok(now.to_owned());
    }
    let parsed = DateTime::parse_from_rfc3339(now).map_err(|_| invalid())?;
    Ok(parsed.date_naive().format("%Y-%m-%d").to_string())
}

/// Remove `path`, treating an already-missing file as success.
fn remove_if_exists(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(anyhow!("removing {}: {err}", path.display())),
    }
}

/// Rank candidate threads for the route prompt (design §4).
///
/// Score is the number of distinct tokens shared by the mail's subject/from
/// and the thread's title/people/next action; ties fall back to
/// `last_touched` descending. The model only ever sees
/// [`MAX_CANDIDATE_THREADS`] candidates, so ranking must happen before the
/// request is built or an older relevant thread could never be merged.
fn rank_threads(threads: &[ThreadMeta], mail: &MailDigest) -> Vec<ThreadMeta> {
    let mail_tokens = tokens(&format!("{} {}", mail.subject, mail.from));
    let mut scored: Vec<(usize, &ThreadMeta)> = threads
        .iter()
        .map(|thread| {
            let mut text = String::new();
            text.push_str(&thread.title);
            text.push(' ');
            text.push_str(&thread.people.join(" "));
            text.push(' ');
            if let Some(next_action) = &thread.next_action {
                text.push_str(next_action);
            }
            let thread_tokens = tokens(&text);
            (mail_tokens.intersection(&thread_tokens).count(), thread)
        })
        .collect();
    scored.sort_by(|(left_score, left), (right_score, right)| {
        right_score
            .cmp(left_score)
            .then_with(|| right.last_touched.cmp(&left.last_touched))
            .then_with(|| left.id.cmp(&right.id))
    });
    scored
        .into_iter()
        .take(MAX_CANDIDATE_THREADS)
        .map(|(_, thread)| thread.clone())
        .collect()
}

/// Distinct lowercase alphanumeric tokens of `text`.
fn tokens(text: &str) -> HashSet<String> {
    text.split(|ch: char| !ch.is_alphanumeric())
        .filter(|token| token.chars().count() > 1)
        .map(str::to_lowercase)
        .collect()
}

/// Lowercase `[a-z0-9-]` slug of a thread title, at most
/// [`MAX_SLUG_CHARS`] characters and never ending in `-`.
fn slugify(title: &str) -> String {
    let mut out = String::new();
    let mut separator = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            // Reserve room for both the separator and the next character so a
            // cut cannot leave a trailing `-`.
            if separator && !out.is_empty() && out.len() + 2 <= MAX_SLUG_CHARS {
                out.push('-');
            }
            separator = false;
            if out.len() < MAX_SLUG_CHARS {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            separator = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// The `date-slug` id, or the first free `date-slug-2`, `date-slug-3`, ...
///
/// A collision suffix is subtracted from the slug budget, so the slug part
/// stays within [`MAX_SLUG_CHARS`] and never ends in `-`.
fn unique_thread_id(project_dir: &Path, threads: &[ThreadMeta], date: &str, slug: &str) -> String {
    let dir = project_dir.join(THREADS_DIR);
    let mut attempt = 1u32;
    loop {
        let suffix = if attempt == 1 {
            String::new()
        } else {
            format!("-{attempt}")
        };
        let room = MAX_SLUG_CHARS.saturating_sub(suffix.len());
        let mut stem: String = slug.chars().take(room).collect();
        while stem.ends_with('-') {
            stem.pop();
        }
        let id = if stem.is_empty() {
            format!("{date}{suffix}")
        } else {
            format!("{date}-{stem}{suffix}")
        };
        let listed = threads.iter().any(|thread| thread.id == id);
        let on_disk = dir.join(format!("{id}.md")).exists();
        if !listed && !on_disk {
            return id;
        }
        attempt += 1;
    }
}

/// Replace the front-matter `id` of a new thread with the generated id.
///
/// Krantz owns paths and ids (design §4); the model writes `id = "new"`. If
/// the front matter has no `id` line the input is returned unchanged and the
/// guard refuses it, rather than inventing a field.
fn assign_thread_id(markdown: &str, id: &str) -> String {
    let mut out = String::with_capacity(markdown.len() + id.len());
    let mut in_front = false;
    let mut closed = false;
    let mut replaced = false;
    for line in markdown.split_inclusive('\n') {
        let trimmed = line.trim();
        if !in_front {
            if trimmed == "+++" {
                in_front = true;
            }
            out.push_str(line);
            continue;
        }
        if !closed {
            if trimmed == "+++" {
                closed = true;
                out.push_str(line);
                continue;
            }
            let is_id = trimmed
                .split_once('=')
                .is_some_and(|(key, _)| key.trim() == "id");
            if !replaced && is_id {
                let ending = if line.ends_with("\r\n") {
                    "\r\n"
                } else if line.ends_with('\n') {
                    "\n"
                } else {
                    ""
                };
                out.push_str(&format!("id = \"{id}\"{ending}"));
                replaced = true;
                continue;
            }
        }
        out.push_str(line);
    }
    if replaced { out } else { markdown.to_owned() }
}

/// SHA-256 of a file's text, lowercase hex (design §9 content hashes).
fn content_hash(text: &str) -> String {
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

/// Line counts added and removed between `previous` and `current`.
///
/// For a new thread every line is added. For an existing thread this is the
/// shortest-edit-script count from a line LCS, capped so a pathological page
/// cannot make the audit quadratic.
fn line_changes(previous: Option<&str>, current: &str) -> (usize, usize) {
    let old: Vec<&str> = previous
        .map(|text| text.lines().collect())
        .unwrap_or_default();
    let new: Vec<&str> = current.lines().collect();
    if old.is_empty() {
        return (new.len(), 0);
    }
    if new.is_empty() {
        return (0, old.len());
    }
    if old.len().saturating_mul(new.len()) > MAX_LCS_CELLS {
        return (
            new.len().saturating_sub(old.len()),
            old.len().saturating_sub(new.len()),
        );
    }

    let mut previous_row = vec![0usize; new.len() + 1];
    let mut current_row = vec![0usize; new.len() + 1];
    for old_line in &old {
        for (index, new_line) in new.iter().enumerate() {
            current_row[index + 1] = if old_line == new_line {
                previous_row[index] + 1
            } else {
                previous_row[index + 1].max(current_row[index])
            };
        }
        std::mem::swap(&mut previous_row, &mut current_row);
        current_row.fill(0);
    }
    let common = previous_row[new.len()];
    (new.len() - common, old.len() - common)
}

/// The first unused `<thread_id>-<n>` pending review id.
fn next_pending_id(project_dir: &Path, thread_id: &str) -> String {
    let dir = project_dir.join("pending");
    let mut suffix = 1u32;
    loop {
        let id = format!("{thread_id}-{suffix}");
        if !dir.join(format!("{id}.json")).exists() {
            return id;
        }
        suffix += 1;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;
    use std::rc::Rc;

    use serde_json::Value;
    use tempfile::TempDir;

    use super::*;
    use crate::audit::message_id_hash;
    use crate::journal::{
        JournalModel, JournalProposal, JournalRequest, MailDigest, PendingJournal, write_pending,
    };
    use crate::model::{Facts, SmimeFacts};

    const NOW: &str = "2026-11-29T12:00:00Z";
    const EXISTING: &str = "2026-11-28-caldav-sync";
    const NEW_ID: &str = "2026-11-29-imap-timeouts";

    struct Fixture {
        _tmp: TempDir,
        root: PathBuf,
        dir: PathBuf,
        audit_path: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().to_path_buf();
            let dir = root.join("krantz");
            fs::create_dir(&dir).unwrap();
            fs::write(
                dir.join("PROJECT.md"),
                "+++\nslug = \"krantz\"\nname = \"Krantz\"\n\
                 description = \"Mail triage agent.\"\n+++\n\nNotes.\n",
            )
            .unwrap();
            let audit_path = root.join("audit.jsonl");
            Self {
                _tmp: tmp,
                root,
                dir,
                audit_path,
            }
        }

        fn registry(&self) -> JournalRegistry {
            JournalRegistry::discover(&self.root).unwrap()
        }

        fn store(&self) -> JournalStore {
            JournalStore::new(self.root.clone())
        }

        fn cfg(&self) -> JournalConfig {
            JournalConfig {
                enabled: true,
                ..JournalConfig::default()
            }
        }

        fn service(&self, model: Box<dyn JournalModel>) -> JournalService {
            self.service_with_cfg(model, self.cfg())
        }

        fn service_with_cfg(
            &self,
            model: Box<dyn JournalModel>,
            cfg: JournalConfig,
        ) -> JournalService {
            let audit = Audit::open(&self.audit_path, 10_000_000, 2).unwrap();
            JournalService::new(self.registry(), self.store(), model, cfg, audit)
        }

        fn disable_project(&self) {
            fs::write(
                self.dir.join("PROJECT.md"),
                "+++\nslug = \"krantz\"\nname = \"Krantz\"\n\
                 description = \"Mail triage agent.\"\nenabled = false\n+++\n\nNotes.\n",
            )
            .unwrap();
        }

        fn put(&self, rel: &str, content: &str) {
            let path = self.dir.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, content).unwrap();
        }

        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.dir.join(rel)).unwrap()
        }

        fn exists(&self, rel: &str) -> bool {
            self.dir.join(rel).exists()
        }

        fn records(&self) -> Vec<Value> {
            fs::read_to_string(&self.audit_path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }

        /// Every `history/<stamp>/<rel>` copy, oldest first.
        fn snapshots(&self, rel: &str) -> Vec<PathBuf> {
            let history = self.dir.join("history");
            let Ok(entries) = fs::read_dir(history) else {
                return Vec::new();
            };
            let mut stamps: Vec<PathBuf> = entries
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.is_dir())
                .collect();
            stamps.sort();
            stamps
                .into_iter()
                .map(|stamp| stamp.join(rel))
                .filter(|path| path.is_file())
                .collect()
        }
    }

    fn thread_markdown(id: &str, title: &str, summary: &str) -> String {
        thread_markdown_on(id, title, summary, "2026-11-29")
    }

    fn thread_markdown_on(id: &str, title: &str, summary: &str, last_touched: &str) -> String {
        format!(
            "+++\nid = \"{id}\"\ntitle = \"{title}\"\nstatus = \"active\"\n\
             created = \"2026-11-28\"\nlast_touched = \"{last_touched}\"\n\
             next_action = \"Review the fixture\"\npeople = [\"alice@example.org\"]\n+++\n\
             # {title}\n\n## Summary\n\n{summary}\n\n## Log\n\n\
             - 2026-11-28: opened.\n\n## Links\n\n- none\n"
        )
    }

    fn summary_markdown(status: &str) -> String {
        format!("# Krantz\n\n## Status\n\n{status}\n\n## Focus\n\nIMAP timeouts.\n")
    }

    fn mail() -> MailDigest {
        MailDigest {
            account: "work".into(),
            message_id: "<imap-timeouts@example.org>".into(),
            subject: "IMAP timeouts".into(),
            from: "Alice <alice@example.org>".into(),
            date: "Sun, 29 Nov 2026 09:00:00 +0100".into(),
            category: "support".into(),
            confidence: 0.92,
            body: "The IMAP client stalls.".into(),
            facts: Facts::default(),
            smime: SmimeFacts::default(),
        }
    }

    struct FakeModel {
        reply: std::result::Result<JournalProposal, String>,
        seen: Option<Rc<RefCell<Vec<Vec<String>>>>>,
    }

    impl FakeModel {
        fn ok(proposal: JournalProposal) -> Self {
            Self {
                reply: Ok(proposal),
                seen: None,
            }
        }

        fn observing(proposal: JournalProposal) -> (Self, Rc<RefCell<Vec<Vec<String>>>>) {
            let seen = Rc::new(RefCell::new(Vec::new()));
            (
                Self {
                    reply: Ok(proposal),
                    seen: Some(Rc::clone(&seen)),
                },
                seen,
            )
        }

        fn err(message: &str) -> Self {
            Self {
                reply: Err(message.into()),
                seen: None,
            }
        }
    }

    impl JournalModel for FakeModel {
        fn model_name(&self) -> &str {
            "fake-model"
        }

        fn propose(&mut self, req: &JournalRequest) -> Result<JournalProposal> {
            if let Some(seen) = &self.seen {
                seen.borrow_mut()
                    .push(req.threads.iter().map(|thread| thread.id.clone()).collect());
            }
            match &self.reply {
                Ok(proposal) => Ok(proposal.clone()),
                Err(message) => Err(anyhow::anyhow!("{message}")),
            }
        }
    }

    fn proposal(
        thread: &str,
        title: Option<&str>,
        thread_markdown: String,
        summary_markdown: String,
    ) -> JournalProposal {
        JournalProposal {
            thread: thread.into(),
            thread_title: title.map(str::to_owned),
            thread_markdown,
            summary_markdown,
            attachments: Vec::new(),
            note: Some("fixture".into()),
        }
    }

    fn last_record(fx: &Fixture) -> Value {
        fx.records().pop().expect("an audit record")
    }

    /// Pin a pending proposal to the pages it was queued against.
    fn with_base(
        mut pending: PendingJournal,
        thread: Option<&str>,
        summary: Option<&str>,
    ) -> PendingJournal {
        pending.base_thread_hash = thread.map(content_hash);
        pending.base_summary_hash = summary.map(content_hash);
        pending
    }

    fn pending_proposal(
        id: &str,
        thread_path: &str,
        thread_markdown: String,
        summary_markdown: String,
    ) -> PendingJournal {
        PendingJournal {
            id: id.into(),
            project: "krantz".into(),
            created_at: "2026-11-29T10:00:00Z".into(),
            thread_path: thread_path.into(),
            summary_path: "SUMMARY.md".into(),
            thread_markdown,
            summary_markdown,
            reason: "missing required heading `## Log`".into(),
            note: Some("fixture note".into()),
            model: Some("fake-model".into()),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.into()),
            mail_id_hash: Some("fixture-hash".into()),
            base_thread_hash: None,
            base_summary_hash: None,
        }
    }

    #[test]
    fn a_new_thread_is_written_with_the_generated_id_and_audited() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let model = FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
        let written = fx.read(&format!("threads/{NEW_ID}.md"));
        assert!(
            written.contains(&format!("id = \"{NEW_ID}\"")),
            "the generated id must replace `new`: {written}"
        );
        assert!(!written.contains("id = \"new\""), "{written}");
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("After."));
        let index = fx.read("INDEX.md");
        assert!(index.contains(&format!("(threads/{NEW_ID}.md)")), "{index}");

        // The pre-existing summary is snapshotted; a new thread has no previous.
        assert_eq!(fx.snapshots("SUMMARY.md").len(), 1);
        assert!(fx.snapshots(&format!("threads/{NEW_ID}.md")).is_empty());

        let record = last_record(&fx);
        assert_eq!(record["kind"], "journal.update");
        assert_eq!(record["event"], "accepted");
        assert_eq!(record["project"], "krantz");
        assert_eq!(record["thread"], NEW_ID);
        assert_eq!(record["model"], "fake-model");
        assert_eq!(
            record["mail_id_hash"],
            message_id_hash("work", "<imap-timeouts@example.org>")
        );
        assert_eq!(record["decision_source"], "auto");
        assert_eq!(record["guard"], "passed");
        assert!(
            record["prompt_version"]
                .as_str()
                .is_some_and(|v| !v.is_empty())
        );
        assert!(record["added"].as_u64().unwrap() > 0);
        assert_eq!(record["removed"], 0);
        assert!(record["content_hash_after"].as_str().is_some());
        assert!(record.get("content_hash_before").is_none());
    }

    #[test]
    fn an_existing_thread_is_replaced_and_both_files_are_snapshotted() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let new_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.\n\nNew detail.");
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            new_thread.clone(),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), new_thread);
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("After."));
        let thread_snapshots = fx.snapshots(&format!("threads/{EXISTING}.md"));
        let summary_snapshots = fx.snapshots("SUMMARY.md");
        assert_eq!(thread_snapshots.len(), 1);
        assert_eq!(summary_snapshots.len(), 1);
        assert_eq!(
            fs::read_to_string(&thread_snapshots[0]).unwrap(),
            old_thread
        );
        assert_eq!(
            fs::read_to_string(&summary_snapshots[0]).unwrap(),
            old_summary
        );

        let record = last_record(&fx);
        assert_eq!(record["event"], "accepted");
        assert_eq!(record["thread"], EXISTING);
        assert!(record["added"].as_u64().unwrap() > 0);
        assert!(record["content_hash_before"].as_str().is_some());
        assert!(record["content_hash_after"].as_str().is_some());
    }

    #[test]
    fn a_guard_failure_queues_and_leaves_the_journal_untouched() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let broken =
            thread_markdown(EXISTING, "CalDAV sync", "New text.").replace("## Log", "## Diary");
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            broken.clone(),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        let UpdateOutcome::Queued { id, reason } = outcome else {
            panic!("expected a queued proposal, got {outcome:?}");
        };
        assert!(reason.contains("## Log"), "{reason}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(fx.snapshots(&format!("threads/{EXISTING}.md")).is_empty());
        assert!(fx.snapshots("SUMMARY.md").is_empty());
        assert!(!fx.exists("INDEX.md"));

        let pending_path = format!("pending/{id}.json");
        assert!(fx.exists(&pending_path), "missing {pending_path}");
        let pending: PendingJournal = serde_json::from_str(&fx.read(&pending_path)).unwrap();
        assert_eq!(pending.id, id);
        assert_eq!(pending.project, "krantz");
        assert_eq!(pending.created_at, NOW);
        assert_eq!(pending.thread_path, format!("threads/{EXISTING}.md"));
        assert_eq!(pending.summary_path, "SUMMARY.md");
        assert_eq!(pending.thread_markdown, broken);
        assert_eq!(pending.summary_markdown, summary_markdown("After."));
        assert!(pending.reason.contains("## Log"));
        assert_eq!(pending.note.as_deref(), Some("fixture"));
        assert_eq!(pending.model.as_deref(), Some("fake-model"));
        assert_eq!(
            pending.prompt_version.as_deref(),
            Some(JOURNAL_PROMPT_VERSION)
        );
        assert_eq!(
            pending.mail_id_hash.as_deref(),
            Some(message_id_hash("work", "<imap-timeouts@example.org>").as_str())
        );
        assert_eq!(
            pending.base_thread_hash,
            Some(content_hash(&old_thread)),
            "the queued proposal pins the thread it was computed against"
        );
        assert_eq!(
            pending.base_summary_hash,
            Some(content_hash(&old_summary)),
            "the queued proposal pins the summary it was computed against"
        );

        let diff_path = format!("pending/{id}.diff");
        assert!(fx.exists(&diff_path), "missing {diff_path}");
        let diff = fx.read(&diff_path);
        assert!(diff.contains("--- a/threads/"), "{diff}");
        assert!(diff.contains("+++ b/threads/"), "{diff}");
        assert!(diff.contains("@@ "), "{diff}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(fx.dir.join(&pending_path))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let record = last_record(&fx);
        assert_eq!(record["kind"], "journal.update");
        assert_eq!(record["event"], "guard_tripped");
        assert_eq!(record["thread"], EXISTING);
        assert_eq!(record["pending_id"], id);
        assert_eq!(record["decision_source"], "auto");
        assert!(
            record["guard"].as_str().unwrap().contains("## Log"),
            "{record}"
        );
        assert!(
            fx.read("AUDIT.md").contains("## Log"),
            "AUDIT.md must carry the guard reason, not only the model note"
        );
    }

    #[test]
    fn a_shrinking_thread_is_queued() {
        let fx = Fixture::new();
        let padded = thread_markdown(
            EXISTING,
            "CalDAV sync",
            &format!("Old text. {}", "x".repeat(8_000)),
        );
        fx.put(&format!("threads/{EXISTING}.md"), &padded);
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "Short."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        match outcome {
            UpdateOutcome::Queued { reason, .. } => {
                assert!(reason.contains("shrank"), "{reason}")
            }
            other => panic!("expected a queued shrink, got {other:?}"),
        }
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), padded);
    }

    #[test]
    fn a_summary_missing_a_heading_is_queued() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let bad_summary = summary_markdown("After.").replace("## Focus", "## Plans");
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "New text."),
            bad_summary,
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        match outcome {
            UpdateOutcome::Queued { reason, .. } => {
                assert!(reason.contains("## Focus"), "{reason}")
            }
            other => panic!("expected a queued summary guard, got {other:?}"),
        }
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("Before."));
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
    }

    #[test]
    fn a_summary_only_update_still_snapshots_the_unchanged_thread() {
        let fx = Fixture::new();
        let unchanged = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        fx.put(&format!("threads/{EXISTING}.md"), &unchanged);
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            unchanged.clone(),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(fx.snapshots(&format!("threads/{EXISTING}.md")).len(), 1);
        assert_eq!(fx.snapshots("SUMMARY.md").len(), 1);
        let record = last_record(&fx);
        assert_eq!(record["added"], 0);
        assert_eq!(record["removed"], 0);
    }

    #[test]
    fn an_unusable_timestamp_is_an_error_before_any_write() {
        let fx = Fixture::new();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        assert!(
            service
                .update("krantz", &mail(), "not a timestamp")
                .is_err()
        );
        assert!(!fx.exists("INDEX.md"));
        assert!(fx.records().is_empty());
    }

    #[test]
    fn a_first_update_without_a_summary_creates_it() {
        let fx = Fixture::new();
        let model = FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("First update."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("First update."));
        assert!(fx.snapshots("SUMMARY.md").is_empty());
        assert!(fx.exists(&format!("threads/{NEW_ID}.md")));
        assert!(fx.exists("INDEX.md"));
    }

    #[cfg(unix)]
    #[test]
    fn an_io_error_is_failed_and_audited() {
        use std::os::unix::fs::symlink;

        let fx = Fixture::new();
        let outside = fx.root.join("outside-threads");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, fx.dir.join("threads")).unwrap();
        let model = FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(outcome, UpdateOutcome::Failed);
        assert!(!fx.exists("SUMMARY.md"));
        assert!(fx.records().iter().any(|record| {
            record["kind"] == "journal.error"
                && record["note"]
                    .as_str()
                    .is_some_and(|note| note.contains("symlink"))
        }));
    }

    #[test]
    fn an_unknown_project_is_an_error_and_writes_nothing() {
        let fx = Fixture::new();
        let model = FakeModel::err("must not be called");
        let mut service = fx.service(Box::new(model));

        let result = service.update("missing", &mail(), NOW);

        assert!(result.is_err(), "unknown project must not be a no-op");
        assert!(!fx.exists("INDEX.md"));
        assert!(fx.records().is_empty());
    }

    #[test]
    fn a_generated_slug_collision_gets_a_numeric_suffix() {
        let fx = Fixture::new();
        let occupied = thread_markdown(NEW_ID, "IMAP timeouts", "Already here.");
        fx.put(&format!("threads/{NEW_ID}.md"), &occupied);
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let model = FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: format!("{NEW_ID}-2"),
                new_thread: true,
            }
        );
        assert_eq!(fx.read(&format!("threads/{NEW_ID}.md")), occupied);
        let written = fx.read(&format!("threads/{NEW_ID}-2.md"));
        assert!(
            written.contains(&format!("id = \"{NEW_ID}-2\"")),
            "{written}"
        );
    }

    #[test]
    fn a_model_error_is_failed_and_audited_not_propagated() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let mut service = fx.service(Box::new(FakeModel::err("model exploded")));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(outcome, UpdateOutcome::Failed);
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("Before."));
        assert!(!fx.exists("INDEX.md"));
        assert!(
            fx.snapshots("SUMMARY.md").is_empty(),
            "a failed model call must not snapshot"
        );
        let record = last_record(&fx);
        assert_eq!(record["kind"], "journal.error");
        assert_eq!(record["event"], "error");
        assert_eq!(record["project"], "krantz");
        assert!(
            record["note"].as_str().unwrap().contains("model exploded"),
            "{record}"
        );
        assert_eq!(record["decision_source"], "auto");
    }

    #[test]
    fn an_existing_thread_outside_the_candidates_is_queued() {
        let fx = Fixture::new();
        fx.put(
            &format!("threads/{EXISTING}.md"),
            &thread_markdown(EXISTING, "CalDAV sync", "Old text."),
        );
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let model = FakeModel::ok(proposal(
            "2026-01-01-ghost",
            None,
            thread_markdown("2026-01-01-ghost", "Ghost", "Not a candidate."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        match outcome {
            UpdateOutcome::Queued { reason, .. } => {
                assert!(reason.contains("unknown thread"), "{reason}")
            }
            other => panic!("expected an unknown-thread queue, got {other:?}"),
        }
    }

    #[test]
    fn a_disabled_journal_refuses_without_a_model_call_or_write() {
        let fx = Fixture::new();
        let mut cfg = fx.cfg();
        cfg.enabled = false;
        let mut service = fx.service_with_cfg(Box::new(FakeModel::err("must not be called")), cfg);

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(outcome, UpdateOutcome::Failed);
        assert!(!fx.exists("SUMMARY.md"));
        assert!(!fx.exists("INDEX.md"));
        assert!(fx.records().is_empty(), "a refusal must not be audited");
    }

    #[test]
    fn a_disabled_project_refuses_without_a_model_call_or_write() {
        let fx = Fixture::new();
        fx.disable_project();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(outcome, UpdateOutcome::Failed);
        assert!(!fx.exists("SUMMARY.md"));
        assert!(!fx.exists("INDEX.md"));
        assert!(fx.records().is_empty(), "a refusal must not be audited");
    }

    #[test]
    fn an_older_relevant_thread_is_ranked_first() {
        let fx = Fixture::new();
        let relevant = "2026-01-01-imap-timeouts";
        fx.put(
            &format!("threads/{relevant}.md"),
            &thread_markdown_on(relevant, "IMAP timeouts", "Old but relevant.", "2026-01-01"),
        );
        for index in 0..9 {
            let id = format!("2026-11-29-unrelated-{index}");
            fx.put(
                &format!("threads/{id}.md"),
                &thread_markdown_on(
                    &id,
                    &format!("Quarterly report {index}"),
                    "New but unrelated.",
                    "2026-11-29",
                ),
            );
        }
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let (model, seen) = FakeModel::observing(proposal(
            "new",
            Some("Something new"),
            thread_markdown("new", "Something new", "Unrelated mail."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert!(matches!(outcome, UpdateOutcome::Applied { .. }));
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].len(), MAX_CANDIDATE_THREADS);
        assert_eq!(
            seen[0][0], relevant,
            "the older relevant thread must outrank newer unrelated ones: {:?}",
            seen[0]
        );
    }

    #[test]
    fn an_index_failure_restores_the_thread_and_summary() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        fs::create_dir(fx.dir.join("INDEX.md")).unwrap();
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "New text."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), NOW).unwrap();

        assert_eq!(outcome, UpdateOutcome::Failed);
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        let index = fx.dir.join("INDEX.md");
        assert!(index.is_dir(), "the index path must not be replaced");
        assert!(
            fs::read_to_string(&index).is_err(),
            "no stale generated index may remain"
        );
        let record = last_record(&fx);
        assert_eq!(record["kind"], "journal.error");
        assert!(
            record["note"].as_str().unwrap().contains("INDEX.md"),
            "{record}"
        );
    }

    #[test]
    fn accepting_a_pending_proposal_applies_it_and_audits_the_review() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let new_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.\n\nNew detail.");
        let pending = with_base(
            pending_proposal(
                "review-1",
                &format!("threads/{EXISTING}.md"),
                new_thread.clone(),
                summary_markdown("After."),
            ),
            Some(&old_thread),
            Some(&old_summary),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let outcome =
            crate::journal::pending::accept_pending(&mut service, &fx.dir, "review-1", NOW, false)
                .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), new_thread);
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("After."));
        assert!(fx.exists("INDEX.md"));
        assert_eq!(fx.snapshots(&format!("threads/{EXISTING}.md")).len(), 1);
        assert_eq!(fx.snapshots("SUMMARY.md").len(), 1);
        assert!(!fx.exists("pending/review-1.json"));
        assert!(!fx.exists("pending/review-1.diff"));

        let records = fx.records();
        let update = records
            .iter()
            .find(|record| record["kind"] == "journal.update")
            .expect("the applied update is audited");
        assert_eq!(update["event"], "accepted");
        assert_eq!(update["decision_source"], "cli");
        assert_eq!(update["pending_id"], "review-1");
        assert_eq!(update["thread"], EXISTING);
        assert_eq!(update["model"], "fake-model");
        assert_eq!(update["prompt_version"], JOURNAL_PROMPT_VERSION);
        assert_eq!(update["mail_id_hash"], "fixture-hash");

        let review = last_record(&fx);
        assert_eq!(review["kind"], "journal.review");
        assert_eq!(review["event"], "accept");
        assert_eq!(review["project"], "krantz");
        assert_eq!(review["thread"], EXISTING);
        assert_eq!(review["pending_id"], "review-1");
        assert_eq!(review["decision_source"], "cli");
        assert!(fx.read("AUDIT.md").contains("review accepted"));
    }

    #[test]
    fn a_stale_pending_requires_force_and_audits_the_override() {
        let fx = Fixture::new();
        let queued_against = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let current = thread_markdown(EXISTING, "CalDAV sync", "Changed after queueing.");
        let summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &queued_against);
        fx.put("SUMMARY.md", &summary);
        let proposed = thread_markdown(EXISTING, "CalDAV sync", "Old text.\n\nReviewed.");
        let pending = with_base(
            pending_proposal(
                "review-1",
                &format!("threads/{EXISTING}.md"),
                proposed.clone(),
                summary.clone(),
            ),
            Some(&queued_against),
            Some(&summary),
        );
        write_pending(&fx.dir, &pending).unwrap();
        // The page changed after the proposal was queued.
        fx.put(&format!("threads/{EXISTING}.md"), &current);
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let error = service
            .accept_pending(&fx.dir, "review-1", NOW, false)
            .expect_err("a stale proposal must not apply by default");
        assert!(error.to_string().contains("stale proposal"), "{error}");
        assert!(fx.exists("pending/review-1.json"));
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), current);
        assert!(fx.records().is_empty(), "a stale refusal writes no audit");

        let outcome = service
            .accept_pending(&fx.dir, "review-1", NOW, true)
            .unwrap();
        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), proposed);
        assert_eq!(fx.snapshots(&format!("threads/{EXISTING}.md")).len(), 1);
        let records = fx.records();
        let update = records
            .iter()
            .find(|record| record["kind"] == "journal.update")
            .expect("the forced update is audited");
        assert_eq!(update["event"], "accepted");
        assert_eq!(update["decision_source"], "cli");
        assert_eq!(update["forced"], true);
        let review = records.last().unwrap();
        assert_eq!(review["kind"], "journal.review");
        assert_eq!(review["forced"], true);
        assert!(fx.read("AUDIT.md").contains("forced"));
    }

    #[test]
    fn force_skips_only_the_shrink_guard_not_structure() {
        let fx = Fixture::new();
        let padded = thread_markdown(
            EXISTING,
            "CalDAV sync",
            &format!("Old text. {}", "x".repeat(8_000)),
        );
        let summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &padded);
        fx.put("SUMMARY.md", &summary);
        let short = thread_markdown(EXISTING, "CalDAV sync", "Short.");
        let broken = short.replace("## Log", "## Diary");
        let pending = with_base(
            pending_proposal(
                "review-1",
                &format!("threads/{EXISTING}.md"),
                short.clone(),
                summary.clone(),
            ),
            Some(&padded),
            Some(&summary),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let error = service
            .accept_pending(&fx.dir, "review-1", NOW, false)
            .expect_err("default review still applies the shrink guard");
        assert!(error.to_string().contains("shrank"), "{error}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), padded);

        // Structure still has veto power even when the shrink guard is off.
        let mut invalid = pending.clone();
        invalid.thread_markdown = broken;
        fs::write(
            fx.dir.join("pending/review-1.json"),
            serde_json::to_vec_pretty(&invalid).unwrap(),
        )
        .unwrap();
        let error = service
            .accept_pending(&fx.dir, "review-1", NOW, true)
            .expect_err("--force must not bypass required headings");
        assert!(error.to_string().contains("## Log"), "{error}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), padded);
        assert!(fx.exists("pending/review-1.json"));

        // Restore the valid condensation and force it through.
        fs::write(
            fx.dir.join("pending/review-1.json"),
            serde_json::to_vec_pretty(&pending).unwrap(),
        )
        .unwrap();
        let outcome = service
            .accept_pending(&fx.dir, "review-1", NOW, true)
            .unwrap();
        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), short);
    }

    #[test]
    fn accepting_an_invalid_pending_proposal_leaves_it_untouched() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let broken =
            thread_markdown(EXISTING, "CalDAV sync", "New text.").replace("## Log", "## Diary");
        let pending = with_base(
            pending_proposal(
                "review-1",
                &format!("threads/{EXISTING}.md"),
                broken,
                summary_markdown("After."),
            ),
            Some(&old_thread),
            Some(&old_summary),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let error =
            crate::journal::pending::accept_pending(&mut service, &fx.dir, "review-1", NOW, false)
                .expect_err("an invalid proposal must not be forced");

        assert!(error.to_string().contains("## Log"), "{error}");
        assert!(fx.exists("pending/review-1.json"));
        assert!(fx.exists("pending/review-1.diff"));
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(!fx.exists("INDEX.md"));
        assert!(!fx.exists("history"));
        assert!(
            fx.records().is_empty(),
            "a refused accept is not an applied update"
        );
    }

    #[test]
    fn accepting_a_pending_new_thread_creates_it() {
        let fx = Fixture::new();
        let pending = pending_proposal(
            "review-1",
            &format!("threads/{NEW_ID}.md"),
            thread_markdown(NEW_ID, "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let outcome =
            crate::journal::pending::accept_pending(&mut service, &fx.dir, "review-1", NOW, false)
                .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
        assert!(fx.exists(&format!("threads/{NEW_ID}.md")));
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("After."));
        assert!(fx.exists("INDEX.md"));
        assert!(
            fx.snapshots(&format!("threads/{NEW_ID}.md")).is_empty(),
            "a new thread has no previous version to snapshot"
        );
        assert!(!fx.exists("pending/review-1.json"));
    }

    #[test]
    fn a_cleanup_failure_after_accept_still_returns_applied_and_audits() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let new_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.\n\nNew detail.");
        let pending = with_base(
            pending_proposal(
                "review-1",
                &format!("threads/{EXISTING}.md"),
                new_thread.clone(),
                summary_markdown("After."),
            ),
            Some(&old_thread),
            Some(&old_summary),
        );
        write_pending(&fx.dir, &pending).unwrap();
        // A directory where the diff file was makes its removal fail, even
        // for a root test runner.
        fs::remove_file(fx.dir.join("pending/review-1.diff")).unwrap();
        fs::create_dir(fx.dir.join("pending/review-1.diff")).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let outcome = service
            .accept_pending(&fx.dir, "review-1", NOW, false)
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), new_thread);
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("After."));
        assert!(!fx.exists("pending/review-1.json"));
        assert!(
            fx.dir.join("pending/review-1.diff").is_dir(),
            "the unremovable diff is left in place"
        );

        let review = last_record(&fx);
        assert_eq!(review["kind"], "journal.review");
        assert_eq!(review["event"], "accept");
        assert_eq!(review["decision_source"], "cli");
        assert_eq!(review["pending_id"], "review-1");
    }

    #[test]
    fn accepting_on_a_disabled_project_is_refused_but_rejecting_is_allowed() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        fx.disable_project();
        let pending = pending_proposal(
            "review-1",
            &format!("threads/{EXISTING}.md"),
            thread_markdown(EXISTING, "CalDAV sync", "New text."),
            summary_markdown("After."),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        let error = service
            .accept_pending(&fx.dir, "review-1", NOW, false)
            .expect_err("a disabled project must not accept");
        assert!(error.to_string().contains("disabled"), "{error}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(!fx.exists("INDEX.md"));
        assert!(fx.exists("pending/review-1.json"));
        assert!(fx.records().is_empty());

        service.reject_pending(&fx.dir, "review-1", NOW).unwrap();
        assert!(!fx.exists("pending/review-1.json"));
        assert_eq!(last_record(&fx)["event"], "reject");
    }

    #[test]
    fn accepting_with_the_journal_disabled_is_refused_but_rejecting_is_allowed() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let pending = pending_proposal(
            "review-1",
            &format!("threads/{EXISTING}.md"),
            thread_markdown(EXISTING, "CalDAV sync", "New text."),
            summary_markdown("After."),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut cfg = fx.cfg();
        cfg.enabled = false;
        let mut service = fx.service_with_cfg(Box::new(FakeModel::err("must not be called")), cfg);

        let error = service
            .accept_pending(&fx.dir, "review-1", NOW, false)
            .expect_err("a disabled journal must not accept");
        assert!(error.to_string().contains("disabled"), "{error}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(fx.exists("pending/review-1.json"));
        assert!(fx.records().is_empty());

        service.reject_pending(&fx.dir, "review-1", NOW).unwrap();
        assert!(!fx.exists("pending/review-1.json"));
        assert_eq!(last_record(&fx)["event"], "reject");
    }

    #[test]
    fn rejecting_a_pending_proposal_deletes_it_and_audits_without_writing() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let pending = pending_proposal(
            "review-1",
            &format!("threads/{EXISTING}.md"),
            thread_markdown(EXISTING, "CalDAV sync", "New text."),
            summary_markdown("After."),
        );
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        service.reject_pending(&fx.dir, "review-1", NOW).unwrap();

        assert!(!fx.exists("pending/review-1.json"));
        assert!(!fx.exists("pending/review-1.diff"));
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(!fx.exists("INDEX.md"));
        assert!(!fx.exists("history"));

        let review = last_record(&fx);
        assert_eq!(review["kind"], "journal.review");
        assert_eq!(review["event"], "reject");
        assert_eq!(review["thread"], EXISTING);
        assert_eq!(review["pending_id"], "review-1");
        assert_eq!(review["decision_source"], "cli");
        assert!(fx.read("AUDIT.md").contains("review rejected"));
    }

    #[test]
    fn accepting_a_pending_that_names_another_project_is_refused() {
        let fx = Fixture::new();
        let other = fx.root.join("other");
        fs::create_dir(&other).unwrap();
        fs::write(
            other.join("PROJECT.md"),
            "+++\nslug = \"other\"\nname = \"Other\"\n\
             description = \"Another project.\"\n+++\n\nNotes.\n",
        )
        .unwrap();
        let mut pending = pending_proposal(
            "review-1",
            &format!("threads/{NEW_ID}.md"),
            thread_markdown(NEW_ID, "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        );
        pending.project = "other".into();
        write_pending(&fx.dir, &pending).unwrap();
        let mut service = fx.service(Box::new(FakeModel::err("must not be called")));

        assert!(
            service
                .accept_pending(&fx.dir, "review-1", NOW, false)
                .is_err(),
            "a pending proposal must not apply to a different project directory"
        );
        assert!(
            service.reject_pending(&fx.dir, "review-1", NOW).is_err(),
            "reject must also refuse a mismatched project"
        );
        assert!(fx.exists("pending/review-1.json"));
        assert!(!fx.exists(&format!("threads/{NEW_ID}.md")));
        assert!(!fx.exists("SUMMARY.md"));
        assert!(!fx.exists("INDEX.md"));
        assert!(fx.records().is_empty());
    }

    #[test]
    fn journal_date_accepts_only_a_whole_date_or_rfc3339() {
        assert_eq!(journal_date("2026-11-29").unwrap(), "2026-11-29");
        assert_eq!(journal_date("2026-11-29T12:00:00Z").unwrap(), "2026-11-29");
        assert_eq!(
            journal_date("2026-11-29T12:00:00+01:00").unwrap(),
            "2026-11-29"
        );
        assert!(journal_date("2026-11-29garbage").is_err());
        assert!(journal_date("2026-13-99").is_err());
    }

    #[test]
    fn slugs_do_not_end_in_a_dash() {
        assert_eq!(slugify("IMAP timeouts"), "imap-timeouts");
        assert_eq!(slugify("trailing ---"), "trailing");
        let capped = slugify(&format!("{} tail", "a".repeat(MAX_SLUG_CHARS - 1)));
        assert_eq!(capped.len(), MAX_SLUG_CHARS);
        assert!(!capped.ends_with('-'), "{capped}");
    }

    #[test]
    fn collision_suffixes_respect_the_slug_cap() {
        let slug = "a".repeat(MAX_SLUG_CHARS);
        let first = unique_thread_id(
            std::path::Path::new("/nonexistent-project"),
            &[],
            "2026-11-29",
            &slug,
        );
        let first_slug = first.strip_prefix("2026-11-29-").unwrap();
        assert_eq!(first_slug.len(), MAX_SLUG_CHARS);
        assert!(!first_slug.ends_with('-'));

        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join("threads")).unwrap();
        fs::write(tmp.path().join(format!("threads/{first}.md")), "x").unwrap();
        let second = unique_thread_id(tmp.path(), &[], "2026-11-29", &slug);
        let second_slug = second.strip_prefix("2026-11-29-").unwrap();
        assert!(second_slug.ends_with("-2"), "{second}");
        assert_eq!(second_slug.len(), MAX_SLUG_CHARS);
        assert!(!second_slug.trim_end_matches("-2").ends_with('-'));
    }
}
