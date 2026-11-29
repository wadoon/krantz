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

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, NaiveDate};
use sha2::Digest;

use crate::audit::{Audit, message_id_hash};
use crate::config::JournalConfig;
use crate::journal::attach::{
    AttachmentCaps, AttachmentData, AttachmentSource, extract_text, file_attachment,
    normalize_doc_stem, stage_unfiled, write_attachment_indexes,
};
use crate::journal::audit::{DecisionSource, JournalAudit, JournalDetail, JournalEvent};
use crate::journal::guard::{GuardFailure, GuardLimits, GuardMode, check_summary, check_thread};
use crate::journal::links::{
    LinkCandidate, MAX_LINKS_PER_THREAD, SeenWindow, append_links_jsonl, canonicalize,
    cap_mail_links, extract_links, read_link_seen, render_links_md, selected_links,
    validate_selected,
};
use crate::journal::model::{
    AttachmentInput, JOURNAL_PROMPT_VERSION, JournalModel, JournalProposal, JournalRequest,
    MailDigest,
};
use crate::journal::pending::{
    PendingAttachment, PendingJournal, pending_thread_id, read_pending, remove_pending,
    write_pending,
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

/// One attachment collected from the raw mail, staged under `.unfiled/`.
///
/// The bytes live in [`AttachmentData`]; `staged` is the project-relative
/// path the bytes were written to. Text is extracted once, before the model
/// call, and reused for the sidecar on filing.
struct StagedAttachment {
    data: AttachmentData,
    /// Project-relative `.unfiled/<mail-hash>/<safe-name>` path.
    staged: String,
    text: Option<String>,
    extractor: String,
    error: Option<String>,
    account: String,
    message_id: String,
    received_at: String,
}

impl StagedAttachment {
    /// The model-facing digest of this attachment.
    ///
    /// Excerpts are omitted when `[journal] send_attachment_text = false`;
    /// metadata is always included.
    fn input(&self, cfg: &JournalConfig) -> AttachmentInput {
        AttachmentInput {
            name: self.data.name.clone(),
            mime: self.data.mime.clone(),
            size: self.data.size,
            sha256: self.data.sha256.clone(),
            text_excerpt: if cfg.send_attachment_text {
                self.text.clone()
            } else {
                None
            },
        }
    }

    /// The pending record for this attachment.
    fn pending(&self, assigned: bool) -> PendingAttachment {
        PendingAttachment {
            name: self.data.name.clone(),
            mime: self.data.mime.clone(),
            size: self.data.size,
            sha256: self.data.sha256.clone(),
            staged_path: self.staged.clone(),
            account: self.account.clone(),
            message_id: self.message_id.clone(),
            received_at: self.received_at.clone(),
            assigned,
        }
    }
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
    /// Attachments staged for this update.
    attachments: &'a [StagedAttachment],
    /// Names of the staged attachments the proposal assigned to the thread.
    assigned: &'a [String],
    /// Link candidates extracted from this mail and its attachments.
    links: &'a [LinkCandidate],
    /// Timestamp recorded as `seen_at` for newly appended link records. For a
    /// queued proposal this is its original `created_at`, not the accept time.
    link_seen_at: &'a str,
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
        raw: &[u8],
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

        // Bytes are staged before the model runs. A model or guard failure
        // leaves them under `.unfiled/`; only an accepted update files and
        // removes them.
        let staged = match self.stage_attachments(&project, mail, raw, &mail_id_hash, now) {
            Ok(staged) => staged,
            Err(err) => {
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("staging attachments: {err:#}"),
                );
            }
        };
        let links = collect_link_candidates(mail, &staged, &mail_id_hash, &self.cfg);

        let index = render_index(&project, &threads, now);
        let request = JournalRequest {
            project: project.clone(),
            summary: summary.clone(),
            index,
            threads: rank_threads(&threads, mail),
            mail: mail.clone(),
            attachments: staged.iter().map(|a| a.input(&self.cfg)).collect(),
            links: links.clone(),
        };
        let proposal = match self.model.propose(&request) {
            Ok(proposal) => proposal,
            Err(err) => {
                self.audit_unfiled(&project, now, &staged, &mail_id_hash);
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("journal model failed: {err:#}"),
                );
            }
        };

        let assigned = match assigned_names(&staged, &proposal.attachments) {
            Ok(assigned) => assigned,
            Err(err) => {
                self.audit_unfiled(&project, now, &staged, &mail_id_hash);
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    &format!("the model assigned an unknown attachment: {err:#}"),
                );
            }
        };

        let new_thread = proposal.thread == "new";
        let (thread_id, thread_markdown) = if new_thread {
            let title = proposal.thread_title.as_deref().unwrap_or_default();
            if title.trim().is_empty() {
                self.audit_unfiled(&project, now, &staged, &mail_id_hash);
                return self.fail(
                    &project,
                    now,
                    Some(&mail_id_hash),
                    "a new thread needs a non-empty title",
                );
            }
            let slug = slugify(title);
            if slug.is_empty() {
                self.audit_unfiled(&project, now, &staged, &mail_id_hash);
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
                self.audit_unfiled(&project, now, &staged, &mail_id_hash);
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
                    &staged,
                    &assigned,
                    &links,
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
                attachments: &staged,
                assigned: &assigned,
                links: &links,
                link_seen_at: now,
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
                &staged,
                &assigned,
                &links,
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

        // A queued proposal may have staged attachments. The page they were
        // extracted for is only applied when every one of them can still be
        // read back and verified; otherwise nothing is written and the queue
        // stays resolvable.
        let staged = self.restore_pending_attachments(&project, &pending)?;
        let assigned: Vec<String> = staged
            .iter()
            .map(|attachment| attachment.data.name.clone())
            .collect();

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
                attachments: &staged,
                assigned: &assigned,
                links: &pending.links,
                link_seen_at: &pending.created_at,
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

    /// Collect and stage this mail's attachments before the model runs.
    ///
    /// Nothing is ever deleted here: bytes land under `.unfiled/` and only an
    /// accepted update files and removes them. An empty `raw` (a synthetic
    /// `journal add` update) has no attachments to collect.
    fn stage_attachments(
        &mut self,
        project: &Project,
        mail: &MailDigest,
        raw: &[u8],
        mail_id_hash: &str,
        now: &str,
    ) -> Result<Vec<StagedAttachment>> {
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let caps = AttachmentCaps {
            max_file: self.cfg.max_attachment_bytes,
            max_mail: self.cfg.max_mail_attachment_bytes,
            max_count: self.cfg.max_attachments_per_mail,
        };
        let collected = crate::journal::attach::collect(raw, &caps)?;
        let mut staged = Vec::with_capacity(collected.len());
        for data in collected {
            let path = stage_unfiled(&self.store, project, mail_id_hash, &data)
                .with_context(|| format!("staging attachment {:?}", data.name))?;
            let relative = project_relative(project, &path)?;

            let detail = attachment_detail(&data, &relative, Some(mail_id_hash));
            if let Err(err) = self.log(
                project,
                now,
                JournalEvent::AttachmentStored,
                None,
                "staged before the journal model",
                &detail,
            ) {
                log::warn!("journal attachment audit failed after staging: {err:#}");
            }

            let extract = extract_text(&data, &self.cfg);
            let mut extract_detail = attachment_detail(&data, &relative, Some(mail_id_hash));
            extract_detail.extractor = Some(extract.extractor.clone());
            if let Some(error) = &extract.error {
                extract_detail.error = Some(error.clone());
                if let Err(err) = self.log(
                    project,
                    now,
                    JournalEvent::AttachmentExtractFailed,
                    None,
                    "text extraction failed",
                    &extract_detail,
                ) {
                    log::warn!("journal extraction audit failed: {err:#}");
                }
            } else if let Some(text) = &extract.text {
                extract_detail.text_chars = Some(text.chars().count());
                if let Err(err) = self.log(
                    project,
                    now,
                    JournalEvent::AttachmentExtracted,
                    None,
                    "text extracted",
                    &extract_detail,
                ) {
                    log::warn!("journal extraction audit failed: {err:#}");
                }
            }

            staged.push(StagedAttachment {
                data,
                staged: relative,
                text: extract.text,
                extractor: extract.extractor,
                error: extract.error,
                account: mail.account.clone(),
                message_id: mail.message_id.clone(),
                received_at: now.to_owned(),
            });
        }
        Ok(staged)
    }

    /// Record that every staged attachment is still unfiled.
    fn audit_unfiled(
        &mut self,
        project: &Project,
        now: &str,
        staged: &[StagedAttachment],
        mail_id_hash: &str,
    ) {
        for attachment in staged {
            let detail =
                attachment_detail(&attachment.data, &attachment.staged, Some(mail_id_hash));
            if let Err(err) = self.log(
                project,
                now,
                JournalEvent::AttachmentUnfiled,
                None,
                "left under .unfiled for a later update",
                &detail,
            ) {
                log::warn!("journal unfiled audit failed: {err:#}");
            }
        }
    }

    /// Read and verify the staged attachments a queued proposal assigned.
    ///
    /// A staged file that vanished or changed is an error: accepting must not
    /// write a page while silently dropping the bytes it was computed with.
    fn restore_pending_attachments(
        &self,
        project: &Project,
        pending: &PendingJournal,
    ) -> Result<Vec<StagedAttachment>> {
        let mut restored = Vec::new();
        for record in pending.attachments.iter().filter(|record| record.assigned) {
            ensure_staged_parents(project, &record.staged_path)?;
            let path = project.dir.join(&record.staged_path);
            let metadata = fs::symlink_metadata(&path).with_context(|| {
                format!(
                    "reading staged attachment {} for pending proposal {}",
                    path.display(),
                    pending.id
                )
            })?;
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked staged attachment {}", path.display());
            }
            if !metadata.is_file() {
                bail!("staged attachment path {} is not a file", path.display());
            }
            let bytes = fs::read(&path)
                .with_context(|| format!("reading staged attachment {}", path.display()))?;
            if bytes.len() != record.size {
                bail!(
                    "staged attachment {} changed size ({} bytes, expected {})",
                    path.display(),
                    bytes.len(),
                    record.size
                );
            }
            let sha256 = hex::encode(sha2::Sha256::digest(&bytes));
            if !sha256.eq_ignore_ascii_case(&record.sha256) {
                bail!(
                    "staged attachment {} no longer matches its recorded SHA-256",
                    path.display()
                );
            }
            let data = AttachmentData {
                name: record.name.clone(),
                mime: record.mime.clone(),
                size: bytes.len(),
                sha256: record.sha256.clone(),
                bytes,
            };
            let extract = extract_text(&data, &self.cfg);
            restored.push(StagedAttachment {
                data,
                staged: record.staged_path.clone(),
                text: extract.text,
                extractor: extract.extractor,
                error: extract.error,
                account: record.account.clone(),
                message_id: record.message_id.clone(),
                received_at: record.received_at.clone(),
            });
        }
        Ok(restored)
    }

    /// File assigned attachments, rebuild generated indexes, record links,
    /// and audit the asset events of one accepted update.
    ///
    /// This runs only after the page has been published. Every failure here
    /// is audited and logged, never rolled back: the page is already the
    /// durable result, and a staged attachment is left under `.unfiled/`
    /// rather than deleted.
    #[allow(clippy::too_many_arguments)]
    fn publish_assets(
        &mut self,
        project: &Project,
        now: &str,
        thread_id: &str,
        thread_markdown: &str,
        attachments: &[StagedAttachment],
        assigned: &[String],
        links: &[LinkCandidate],
        mail_id_hash: Option<&str>,
        link_seen_at: &str,
    ) {
        for attachment in attachments
            .iter()
            .filter(|attachment| assigned.iter().any(|name| name == &attachment.data.name))
        {
            let source = AttachmentSource {
                account: attachment.account.clone(),
                message_id: attachment.message_id.clone(),
                mail_id_hash: mail_id_hash.unwrap_or_default().to_owned(),
                received_at: attachment.received_at.clone(),
                thread: thread_id.to_owned(),
            };
            match file_attachment(
                &self.store,
                project,
                &source,
                &attachment.data,
                attachment.text.as_deref(),
                &self.cfg,
            ) {
                Ok(filed) => {
                    let relative = project_relative(project, &filed.path).ok();
                    let event = if filed.duplicate {
                        JournalEvent::AttachmentDuplicate
                    } else {
                        JournalEvent::AttachmentVersioned
                    };
                    let mut detail =
                        attachment_detail(&attachment.data, &attachment.staged, mail_id_hash);
                    detail.document = Some(filed.document.clone());
                    detail.version = Some(filed.version);
                    detail.path = relative.clone();
                    detail.extractor = Some(attachment.extractor.clone());
                    detail.text_chars = attachment.text.as_ref().map(|text| text.chars().count());
                    let note = if filed.duplicate {
                        "identical bytes already recorded"
                    } else {
                        "filed under the selected thread"
                    };
                    if let Err(err) = self.log(project, now, event, Some(thread_id), note, &detail)
                    {
                        log::warn!("journal attachment audit failed after filing: {err:#}");
                    }
                    let mut filed_detail = detail.clone();
                    filed_detail.path = relative;
                    if let Err(err) = self.log(
                        project,
                        now,
                        JournalEvent::AttachmentFiled,
                        Some(thread_id),
                        "filed from the accepted update",
                        &filed_detail,
                    ) {
                        log::warn!("journal attachment audit failed after filing: {err:#}");
                    }
                    // The bytes are filed and recorded; only now is the
                    // staged copy safe to remove.
                    let staged_path = project.dir.join(&attachment.staged);
                    if let Err(err) = remove_if_exists(&staged_path) {
                        let note = format!(
                            "removing staged attachment {} failed",
                            staged_path.display()
                        );
                        self.log_publish_error(
                            project,
                            now,
                            Some(thread_id),
                            mail_id_hash,
                            &note,
                            &format!("{err:#}"),
                        );
                    }
                }
                Err(err) => {
                    let mut detail =
                        attachment_detail(&attachment.data, &attachment.staged, mail_id_hash);
                    detail.error = Some(format!("{err:#}"));
                    let note = format!("filing attachment {:?}: {err:#}", attachment.data.name);
                    if let Err(audit_err) = self.log(
                        project,
                        now,
                        JournalEvent::Error,
                        Some(thread_id),
                        &note,
                        &detail,
                    ) {
                        log::warn!("journal attachment error audit failed: {audit_err:#}");
                    }
                    log::warn!(
                        "journal attachment {:?} was not filed and stays staged: {err:#}",
                        attachment.data.name
                    );
                }
            }
        }

        // An attachment the proposal did not assign to the selected thread
        // stays under `.unfiled/` for a later update. It is never deleted,
        // and the audit says why.
        for attachment in attachments
            .iter()
            .filter(|attachment| !assigned.iter().any(|name| name == &attachment.data.name))
        {
            let detail = attachment_detail(&attachment.data, &attachment.staged, mail_id_hash);
            if let Err(err) = self.log(
                project,
                now,
                JournalEvent::AttachmentUnfiled,
                Some(thread_id),
                "not assigned to this thread; left under .unfiled",
                &detail,
            ) {
                log::warn!("journal unfiled audit failed: {err:#}");
            }
        }

        if let Err(err) = write_attachment_indexes(&self.store, project) {
            let detail = JournalDetail {
                error: Some(format!("{err:#}")),
                mail_id_hash: mail_id_hash.map(str::to_owned),
                ..JournalDetail::default()
            };
            if let Err(audit_err) = self.log(
                project,
                now,
                JournalEvent::Error,
                Some(thread_id),
                "writing attachment indexes failed",
                &detail,
            ) {
                log::warn!("journal index error audit failed: {audit_err:#}");
            }
            log::warn!("journal attachment indexes failed after filing: {err:#}");
        }

        let selected = selected_links(thread_markdown);
        if !links.is_empty()
            && let Err(err) = append_links_jsonl(
                &project.dir,
                links,
                &selected,
                Some(thread_id),
                mail_id_hash,
                link_seen_at,
            )
        {
            let detail = JournalDetail {
                error: Some(format!("{err:#}")),
                mail_id_hash: mail_id_hash.map(str::to_owned),
                ..JournalDetail::default()
            };
            if let Err(audit_err) = self.log(
                project,
                now,
                JournalEvent::Error,
                Some(thread_id),
                "appending links.jsonl failed",
                &detail,
            ) {
                log::warn!("journal link error audit failed: {audit_err:#}");
            }
            log::warn!("journal links.jsonl append failed: {err:#}");
        }

        // LINKS.md is generated from the pages themselves, so a record
        // failure above cannot make the index claim a different selection.
        let seen = match read_link_seen(&project.dir) {
            Ok(seen) => seen,
            Err(err) => {
                self.log_publish_error(
                    project,
                    now,
                    Some(thread_id),
                    mail_id_hash,
                    "reading links.jsonl for LINKS.md failed",
                    &format!("{err:#}"),
                );
                BTreeMap::<String, SeenWindow>::new()
            }
        };
        match self.store.threads(&project.slug) {
            Ok(threads) => {
                let text = render_links_md(project, &threads, &seen);
                if let Err(err) =
                    self.store
                        .write_atomic(&project.slug, Path::new("LINKS.md"), text.as_bytes())
                {
                    self.log_publish_error(
                        project,
                        now,
                        Some(thread_id),
                        mail_id_hash,
                        "writing LINKS.md failed",
                        &format!("{err:#}"),
                    );
                }
            }
            Err(err) => self.log_publish_error(
                project,
                now,
                Some(thread_id),
                mail_id_hash,
                "reading threads for LINKS.md failed",
                &format!("{err:#}"),
            ),
        }

        if !links.is_empty() || !selected.is_empty() {
            let detail = JournalDetail {
                links_extracted: Some(links.len()),
                links_selected: Some(selected.len()),
                mail_id_hash: mail_id_hash.map(str::to_owned),
                ..JournalDetail::default()
            };
            if let Err(err) = self.log(
                project,
                now,
                JournalEvent::LinksRecorded,
                Some(thread_id),
                "",
                &detail,
            ) {
                log::warn!("journal link audit failed: {err:#}");
            }
        }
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
        // Every URL in `## Links` must be one this mail or its attachments
        // actually carried, or a link the thread already selected. The
        // existing page's links are added with a `thread:<id>` source so a
        // model that preserves them is not refused; an invented URL still is.
        // The union is never truncated: dropping a candidate here would make
        // a legitimate 500-link page fail when it rotates one link.
        let mut candidates = proposal.links.to_vec();
        if let Some(existing) = previous_thread {
            candidates.extend(thread_link_candidates(existing, proposal.thread_id));
        }
        let selected = match validate_selected(proposal.thread_markdown, &candidates) {
            Ok(selected) => selected,
            Err(failure) => return ApplyOutcome::Refused { failure },
        };
        // The cap applies to the number of distinct links the page keeps,
        // not to the candidate set used to validate it.
        if selected > MAX_LINKS_PER_THREAD {
            return ApplyOutcome::Refused {
                failure: GuardFailure::TooManyLinks,
            };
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

        // The page and INDEX.md are now published. Assets are filed and their
        // generated indexes/records rebuilt here; a later failure is audited
        // but does not turn a durable page into a rollback.
        self.publish_assets(
            project,
            now,
            proposal.thread_id,
            proposal.thread_markdown,
            proposal.attachments,
            proposal.assigned,
            proposal.links,
            proposal.mail_id_hash,
            proposal.link_seen_at,
        );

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
        staged: &[StagedAttachment],
        assigned: &[String],
        links: &[LinkCandidate],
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
            attachments: staged
                .iter()
                .map(|attachment| {
                    attachment.pending(assigned.iter().any(|name| name == &attachment.data.name))
                })
                .collect(),
            links: links.to_vec(),
        };
        if let Err(err) = write_pending(&project.dir, &pending) {
            return self.fail(
                project,
                now,
                Some(mail_id_hash),
                &format!("writing the pending proposal: {err:#}"),
            );
        }

        self.audit_unfiled(project, now, staged, mail_id_hash);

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

    /// Audit a post-publish asset failure and log it.
    ///
    /// The page is already durable, so these failures are never rolled back;
    /// they must still leave a `journal.error` record instead of a bare log
    /// line.
    fn log_publish_error(
        &mut self,
        project: &Project,
        now: &str,
        thread: Option<&str>,
        mail_id_hash: Option<&str>,
        note: &str,
        error: &str,
    ) {
        let detail = JournalDetail {
            error: Some(error.to_owned()),
            mail_id_hash: mail_id_hash.map(str::to_owned),
            ..JournalDetail::default()
        };
        if let Err(audit_err) = self.log(project, now, JournalEvent::Error, thread, note, &detail) {
            log::warn!("journal error audit failed: {audit_err:#}");
        }
        log::warn!("{note}: {error}");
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

/// Audit detail shared by every attachment event.
fn attachment_detail(
    data: &AttachmentData,
    path: &str,
    mail_id_hash: Option<&str>,
) -> JournalDetail {
    JournalDetail {
        document: Some(normalize_doc_stem(&data.name)),
        sha: Some(data.sha256.clone()),
        mime: Some(data.mime.clone()),
        size: Some(data.size as u64),
        path: Some(path.to_owned()),
        mail_id_hash: mail_id_hash.map(str::to_owned),
        ..JournalDetail::default()
    }
}

/// Require every directory between the project and a staged file to be a
/// real directory, never a symlink.
///
/// The staged path itself is checked when read; this closes the window in
/// which an intermediate `.unfiled/<hash>` directory is swapped for a
/// symlink after the proposal was queued.
fn ensure_staged_parents(project: &Project, staged_path: &str) -> Result<()> {
    let parent = Path::new(staged_path)
        .parent()
        .ok_or_else(|| anyhow!("staged attachment path {staged_path:?} has no directory"))?;
    let mut current = project.dir.clone();
    for component in parent.components() {
        let std::path::Component::Normal(name) = component else {
            bail!("staged attachment path {staged_path:?} has a non-normal component");
        };
        current.push(name);
        let metadata = fs::symlink_metadata(&current)
            .with_context(|| format!("reading metadata of {}", current.display()))?;
        if metadata.file_type().is_symlink() {
            bail!("refusing symlinked staged directory {}", current.display());
        }
        if !metadata.is_dir() {
            bail!("staged path {} is not a directory", current.display());
        }
    }
    Ok(())
}

/// The project-relative string of a generated absolute journal path.
fn project_relative(project: &Project, path: &Path) -> Result<String> {
    let relative = path.strip_prefix(&project.dir).with_context(|| {
        format!(
            "generated path {} is outside project {}",
            path.display(),
            project.dir.display()
        )
    })?;
    relative
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("generated path {} is not UTF-8", path.display()))
}

/// The URLs a thread's page already selects, as validation candidates.
///
/// A later update may legitimately keep an older link that this mail did not
/// repeat. Its source is marked `thread:<id>` so audits and `links.jsonl`
/// distinguish it from a link extracted from the current mail.
fn thread_link_candidates(markdown: &str, thread_id: &str) -> Vec<LinkCandidate> {
    selected_links(markdown)
        .into_iter()
        .filter_map(|raw| {
            let canonical = canonicalize(&raw)?;
            Some(LinkCandidate {
                url: raw,
                canonical,
                label: None,
                source: format!("thread:{thread_id}"),
                context: String::new(),
            })
        })
        .collect()
}

/// Extract links from the mail body and every attachment's text.
///
/// Body text is the digest the model sees, so `send_body = false` (empty
/// body) also keeps body links out of the prompt. Attachment text is the same
/// text used for the sidecar; a failed or unsupported extraction contributes
/// no links.
fn collect_link_candidates(
    mail: &MailDigest,
    staged: &[StagedAttachment],
    mail_id_hash: &str,
    cfg: &JournalConfig,
) -> Vec<LinkCandidate> {
    let source = format!("mail:{mail_id_hash}");
    let mut candidates = extract_links(&mail.body, None, &source);
    // `send_attachment_text = false` means no attachment-derived text reaches
    // the endpoint, including the context snippets carried with links.
    if cfg.send_attachment_text {
        for attachment in staged {
            if let Some(text) = &attachment.text {
                candidates.extend(extract_links(
                    text,
                    None,
                    &format!("attachment:{}", attachment.data.name),
                ));
            }
        }
    }
    cap_mail_links(candidates)
}

/// Normalize the model's attachment names against the staged set.
///
/// An unknown name is an error rather than silently dropped: the model meant
/// to file an attachment, and silently ignoring it would strand the bytes
/// without telling anyone why.
fn assigned_names(staged: &[StagedAttachment], requested: &[String]) -> Result<Vec<String>> {
    let mut assigned = Vec::new();
    for raw in requested {
        let name = raw.trim();
        if name.is_empty() {
            bail!("attachment names must not be empty");
        }
        if !staged.iter().any(|attachment| attachment.data.name == name) {
            bail!("unknown attachment {name:?}: it was not collected from this mail");
        }
        if !assigned.iter().any(|seen: &String| seen == name) {
            assigned.push(name.to_owned());
        }
    }
    Ok(assigned)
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

        /// Parsed `links.jsonl` records.
        fn links(&self) -> Vec<Value> {
            fs::read_to_string(self.dir.join("links.jsonl"))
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

    fn thread_markdown_with_links(id: &str, title: &str, summary: &str, links: &[&str]) -> String {
        let base = thread_markdown_on(id, title, summary, "2026-11-29");
        let replaced = base.replace("## Links\n\n- none\n", "");
        let mut links_section = String::from("## Links\n\n");
        if links.is_empty() {
            links_section.push_str("- none\n");
        } else {
            for url in links {
                links_section.push_str(&format!("- <{url}>\n"));
            }
        }
        format!("{replaced}{links_section}")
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

    fn mail_with(message_id: &str, body: &str) -> MailDigest {
        MailDigest {
            message_id: message_id.into(),
            body: body.into(),
            ..mail()
        }
    }

    /// A raw MIME message with an optional text body and attachments.
    ///
    /// `attachments` are `(name, mime, contents)` and are all valid MIME
    /// parts; contents are inserted verbatim so tests can use text, HTML or
    /// arbitrary bytes.
    fn raw_mail(body: &str, attachments: &[(&str, &str, &str)]) -> Vec<u8> {
        let mut raw = String::from(
            "From: Alice <alice@example.org>\r\n\
             To: me@example.org\r\n\
             Subject: IMAP timeouts\r\n\
             Message-ID: <imap-timeouts@example.org>\r\n\
             Date: Sun, 29 Nov 2026 09:00:00 +0100\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"fixture-boundary\"\r\n\
             \r\n",
        );
        raw.push_str("--fixture-boundary\r\n");
        raw.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
        raw.push_str(body);
        raw.push_str("\r\n");
        for (name, mime, contents) in attachments {
            raw.push_str("--fixture-boundary\r\n");
            raw.push_str(&format!("Content-Type: {mime}; name=\"{name}\"\r\n"));
            raw.push_str(&format!(
                "Content-Disposition: attachment; filename=\"{name}\"\r\n\r\n"
            ));
            raw.push_str(contents);
            raw.push_str("\r\n");
        }
        raw.push_str("--fixture-boundary--\r\n");
        raw.into_bytes()
    }

    struct FakeModel {
        reply: std::result::Result<JournalProposal, String>,
        seen: Option<Rc<RefCell<Vec<Vec<String>>>>>,
        requests: Option<Rc<RefCell<Vec<JournalRequest>>>>,
    }

    impl FakeModel {
        fn ok(proposal: JournalProposal) -> Self {
            Self {
                reply: Ok(proposal),
                seen: None,
                requests: None,
            }
        }

        fn observing(proposal: JournalProposal) -> (Self, Rc<RefCell<Vec<Vec<String>>>>) {
            let seen = Rc::new(RefCell::new(Vec::new()));
            (
                Self {
                    reply: Ok(proposal),
                    seen: Some(Rc::clone(&seen)),
                    requests: None,
                },
                seen,
            )
        }

        /// A model that answers with `proposal` and records every request it
        /// saw, so tests can inspect the attachment/link digest.
        fn capturing(proposal: JournalProposal) -> (Self, Rc<RefCell<Vec<JournalRequest>>>) {
            let requests = Rc::new(RefCell::new(Vec::new()));
            (
                Self {
                    reply: Ok(proposal),
                    seen: None,
                    requests: Some(Rc::clone(&requests)),
                },
                requests,
            )
        }

        fn err(message: &str) -> Self {
            Self {
                reply: Err(message.into()),
                seen: None,
                requests: None,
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
            if let Some(requests) = &self.requests {
                requests.borrow_mut().push(req.clone());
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
            attachments: Vec::new(),
            links: Vec::new(),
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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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
                .update("krantz", &mail(), b"", "not a timestamp")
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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let result = service.update("missing", &mail(), b"", NOW);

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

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
    fn an_accepted_update_files_attachments_and_records_links() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let body = "The client stalls at https://example.org/design.";
        let raw = raw_mail(
            body,
            &[(
                "notes.txt",
                "text/plain",
                "see https://example.org/notes for details",
            )],
        );
        let mut p = proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown_with_links(
                "new",
                "IMAP timeouts",
                "The client stalls.",
                &["https://example.org/design"],
            ),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", body),
                &raw,
                NOW,
            )
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
        let doc = format!("attachments/{NEW_ID}/notes");
        let version = format!("{doc}/v1-notes.txt");
        assert_eq!(
            fx.read(&version),
            "see https://example.org/notes for details"
        );
        let sidecar = format!("{version}.txt");
        assert!(fx.read(&sidecar).contains("https://example.org/notes"));
        let manifest: Value =
            serde_json::from_str(&fx.read(&format!("{doc}/MANIFEST.json"))).unwrap();
        assert_eq!(manifest["versions"][0]["version"], 1);
        assert_eq!(manifest["versions"][0]["text"], true);
        assert!(fx.exists(&format!("attachments/{NEW_ID}/INDEX.md")));
        assert!(fx.exists("ATTACHMENTS.md"));
        assert!(fx.exists("LINKS.md"));
        let links_md = fx.read("LINKS.md");
        assert!(
            links_md.contains("https://example.org/design"),
            "{links_md}"
        );
        assert!(links_md.contains(NEW_ID), "{links_md}");
        assert!(
            links_md.contains("first seen") && links_md.contains("last seen"),
            "{links_md}"
        );

        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        let links = fx.links();
        assert_eq!(links.len(), 2, "{links:?}");
        let design = links
            .iter()
            .find(|link| link["canonical"] == "https://example.org/design")
            .expect("the body link was recorded");
        assert_eq!(design["selected"], true);
        assert_eq!(design["thread"], NEW_ID);
        let notes = links
            .iter()
            .find(|link| link["canonical"] == "https://example.org/notes")
            .expect("the attachment link was recorded");
        assert_eq!(notes["selected"], false);
        assert_eq!(notes["source"], "attachment:notes.txt");
        assert_eq!(
            notes["mail_id_hash"], mail_hash,
            "attachment-sourced links carry the mail hash too"
        );
        assert_eq!(design["mail_id_hash"], mail_hash);
        assert_eq!(design["seen_at"], NOW);

        assert!(
            !fx.exists(&format!(".unfiled/{mail_hash}/notes.txt")),
            "staged bytes are removed only after a successful filing"
        );

        let records = fx.records();
        assert!(
            records.iter().any(|record| {
                record["kind"] == "journal.attachment" && record["event"] == "stored"
            }),
            "{records:?}"
        );
        assert!(
            records.iter().any(|record| {
                record["kind"] == "journal.attachment"
                    && record["event"] == "versioned"
                    && record["document"] == "notes"
            }),
            "{records:?}"
        );
        let link_record = records
            .iter()
            .find(|record| record["kind"] == "journal.link")
            .expect("links are audited");
        assert_eq!(link_record["links_extracted"], 2);
        assert_eq!(link_record["links_selected"], 1);
        assert!(
            !link_record.to_string().contains("example.org"),
            "the link audit carries counts, never URLs: {link_record}"
        );
    }

    #[test]
    fn a_second_mail_with_the_same_name_files_v2() {
        let fx = Fixture::new();
        fx.put(
            &format!("threads/{EXISTING}.md"),
            &thread_markdown(EXISTING, "CalDAV sync", "Old text."),
        );
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let mut p = proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "Old text.\n\nNew detail."),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        service
            .update(
                "krantz",
                &mail_with("<first@example.org>", "no links"),
                &raw_mail("no links", &[("notes.txt", "text/plain", "version one")]),
                NOW,
            )
            .unwrap();
        service
            .update(
                "krantz",
                &mail_with("<second@example.org>", "no links"),
                &raw_mail("no links", &[("notes.txt", "text/plain", "version two")]),
                NOW,
            )
            .unwrap();

        let doc = format!("attachments/{EXISTING}/notes");
        assert_eq!(fx.read(&format!("{doc}/v1-notes.txt")), "version one");
        assert_eq!(fx.read(&format!("{doc}/v2-notes.txt")), "version two");
    }

    #[test]
    fn a_duplicate_attachment_records_a_reference_without_a_new_version() {
        let fx = Fixture::new();
        fx.put(
            &format!("threads/{EXISTING}.md"),
            &thread_markdown(EXISTING, "CalDAV sync", "Old text."),
        );
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let mut p = proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "Old text.\n\nNew detail."),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        for message_id in ["<first@example.org>", "<second@example.org>"] {
            service
                .update(
                    "krantz",
                    &mail_with(message_id, "no links"),
                    &raw_mail("no links", &[("notes.txt", "text/plain", "same bytes")]),
                    NOW,
                )
                .unwrap();
        }

        let doc = format!("attachments/{EXISTING}/notes");
        assert_eq!(fx.read(&format!("{doc}/v1-notes.txt")), "same bytes");
        assert!(
            !fx.exists(&format!("{doc}/v2-notes.txt")),
            "a duplicate must not create a version"
        );
        let manifest: Value =
            serde_json::from_str(&fx.read(&format!("{doc}/MANIFEST.json"))).unwrap();
        assert_eq!(manifest["versions"].as_array().unwrap().len(), 1);
        assert_eq!(manifest["references"].as_array().unwrap().len(), 1);
        assert!(
            fx.records().iter().any(|record| {
                record["kind"] == "journal.attachment" && record["event"] == "duplicate"
            }),
            "{:?}",
            fx.records()
        );
    }

    #[test]
    fn an_existing_selected_link_survives_a_later_update() {
        let fx = Fixture::new();
        let old_thread = thread_markdown_with_links(
            EXISTING,
            "CalDAV sync",
            "Old text.",
            &["https://example.org/old"],
        );
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let body = "The new design is at https://example.org/new.";
        let raw = raw_mail(body, &[]);
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            thread_markdown_with_links(
                EXISTING,
                "CalDAV sync",
                "Old text.\n\nNew detail.",
                &["https://example.org/old", "https://example.org/new"],
            ),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", body),
                &raw,
                NOW,
            )
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            },
            "a preserved link from the same thread must validate"
        );
        let page = fx.read(&format!("threads/{EXISTING}.md"));
        assert!(page.contains("https://example.org/old"), "{page}");
        assert!(page.contains("https://example.org/new"), "{page}");
        let links = fx.links();
        assert!(
            links
                .iter()
                .any(|link| link["canonical"] == "https://example.org/new"),
            "{links:?}"
        );
        assert!(
            !links
                .iter()
                .any(|link| link["canonical"] == "https://example.org/old"),
            "the old link is not re-extracted from this mail: {links:?}"
        );
    }

    #[test]
    fn an_invented_link_queues_and_accept_refuses_it() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(EXISTING, "CalDAV sync", "Old text.");
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let body = "The design is at https://example.org/design.";
        let raw = raw_mail(body, &[("notes.txt", "text/plain", "attachment notes")]);
        let mut p = proposal(
            EXISTING,
            None,
            thread_markdown_with_links(
                EXISTING,
                "CalDAV sync",
                "New text.",
                &["https://invented.example/x"],
            ),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", body),
                &raw,
                NOW,
            )
            .unwrap();

        let UpdateOutcome::Queued { id, reason } = outcome else {
            panic!("an invented link must queue, got {outcome:?}");
        };
        assert!(reason.to_lowercase().contains("link"), "{reason}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        let staged = format!(".unfiled/{mail_hash}/notes.txt");
        assert!(fx.exists(&staged), "the attachment must stay staged");

        let pending: PendingJournal =
            serde_json::from_str(&fx.read(&format!("pending/{id}.json"))).unwrap();
        assert_eq!(pending.attachments.len(), 1);
        assert_eq!(pending.attachments[0].name, "notes.txt");
        assert_eq!(pending.attachments[0].staged_path, staged);
        assert!(pending.attachments[0].assigned);
        assert!(
            pending
                .links
                .iter()
                .any(|link| link.canonical == "https://example.org/design"),
            "{:?}",
            pending.links
        );

        let mut review = fx.service(Box::new(FakeModel::err("must not be called")));
        let error = review
            .accept_pending(&fx.dir, &id, NOW, false)
            .expect_err("the invented link must still be refused on accept");
        assert!(error.to_string().contains("link"), "{error}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(fx.exists(&format!("pending/{id}.json")));
        assert!(fx.exists(&staged));
    }

    #[test]
    fn a_preserved_thread_link_survives_a_later_update() {
        let fx = Fixture::new();
        fx.put(
            &format!("threads/{EXISTING}.md"),
            &thread_markdown_with_links(
                EXISTING,
                "CalDAV sync",
                "Old text.",
                &["https://example.org/old"],
            ),
        );
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let body = "The new design is at https://example.org/new.";
        let p = proposal(
            EXISTING,
            None,
            thread_markdown_with_links(
                EXISTING,
                "CalDAV sync",
                "New text.",
                &["https://example.org/old", "https://example.org/new"],
            ),
            summary_markdown("After."),
        );
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        let outcome = service
            .update("krantz", &mail_with("<later@example.org>", body), b"", NOW)
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        let page = fx.read(&format!("threads/{EXISTING}.md"));
        assert!(page.contains("https://example.org/old"), "{page}");
        assert!(page.contains("https://example.org/new"), "{page}");

        // A URL in neither the mail nor the page is still invented.
        let p = proposal(
            EXISTING,
            None,
            thread_markdown_with_links(
                EXISTING,
                "CalDAV sync",
                "Newer text.",
                &[
                    "https://example.org/old",
                    "https://example.org/new",
                    "https://evil.example/x",
                ],
            ),
            summary_markdown("After."),
        );
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<invented@example.org>", body),
                b"",
                NOW,
            )
            .unwrap();

        let UpdateOutcome::Queued { reason, .. } = outcome else {
            panic!("an invented link must still queue, got {outcome:?}");
        };
        assert!(reason.to_lowercase().contains("link"), "{reason}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), page);
    }

    #[test]
    fn accepting_a_queued_update_files_its_attachments_and_selected_links() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(
            EXISTING,
            "CalDAV sync",
            &format!("Old text. {}", "x".repeat(8_000)),
        );
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let body = "The design is at https://example.org/design.";
        let raw = raw_mail(body, &[("notes.txt", "text/plain", "attachment notes")]);
        let shorter = thread_markdown_with_links(
            EXISTING,
            "CalDAV sync",
            "New text.",
            &["https://example.org/design"],
        );
        let mut p = proposal(EXISTING, None, shorter, summary_markdown("After."));
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", body),
                &raw,
                NOW,
            )
            .unwrap();
        let UpdateOutcome::Queued { id, .. } = outcome else {
            panic!("expected a shrink queue, got {outcome:?}");
        };
        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        let staged = format!(".unfiled/{mail_hash}/notes.txt");
        assert!(fx.exists(&staged));

        // Accept must stamp the link with the queued proposal's time, not the
        // later human review time.
        let pending_path = format!("pending/{id}.json");
        let mut pending: PendingJournal = serde_json::from_str(&fx.read(&pending_path)).unwrap();
        pending.created_at = "2026-11-28T10:00:00Z".into();
        fs::write(
            fx.dir.join(&pending_path),
            serde_json::to_vec_pretty(&pending).unwrap(),
        )
        .unwrap();

        // The shrink heuristic is the only objection accept still has; the
        // explicit human override applies it and files the queued bytes.
        let mut review = fx.service(Box::new(FakeModel::err("must not be called")));
        let outcome = review.accept_pending(&fx.dir, &id, NOW, true).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            }
        );
        assert_eq!(
            fx.read(&format!("attachments/{EXISTING}/notes/v1-notes.txt")),
            "attachment notes"
        );
        assert!(fx.exists("ATTACHMENTS.md"));
        assert!(fx.exists("LINKS.md"));
        assert!(fx.read("LINKS.md").contains("https://example.org/design"));
        let selected = fx
            .links()
            .into_iter()
            .find(|link| link["canonical"] == "https://example.org/design")
            .expect("the selected link is recorded on accept");
        assert_eq!(selected["selected"], true);
        assert_eq!(selected["thread"], EXISTING);
        assert_eq!(
            selected["seen_at"], "2026-11-28T10:00:00Z",
            "accept uses the pending proposal's created_at"
        );
        assert!(!fx.exists(&staged), "filed bytes are no longer staged");
        assert!(!fx.exists(&format!("pending/{id}.json")));
        assert!(
            fx.records().iter().any(|record| {
                record["kind"] == "journal.attachment"
                    && record["event"] == "versioned"
                    && record["document"] == "notes"
            }),
            "{:?}",
            fx.records()
        );
    }

    #[test]
    fn an_unassigned_attachment_stays_unfiled_and_is_audited() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let raw = raw_mail("no links", &[("notes.txt", "text/plain", "kept")]);
        let mut service = fx.service(Box::new(FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ))));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();

        assert!(matches!(outcome, UpdateOutcome::Applied { .. }));
        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        assert_eq!(fx.read(&format!(".unfiled/{mail_hash}/notes.txt")), "kept");
        assert!(
            fx.records().iter().any(|record| {
                record["kind"] == "journal.attachment" && record["event"] == "unfiled"
            }),
            "{:?}",
            fx.records()
        );
    }

    #[test]
    fn a_model_error_leaves_staged_attachments_and_touches_no_page() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let raw = raw_mail("no links", &[("notes.txt", "text/plain", "kept")]);
        let mut service = fx.service(Box::new(FakeModel::err("model exploded")));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();

        assert_eq!(outcome, UpdateOutcome::Failed);
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("Before."));
        assert!(!fx.exists("INDEX.md"));
        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        assert_eq!(fx.read(&format!(".unfiled/{mail_hash}/notes.txt")), "kept");
        assert_eq!(last_record(&fx)["kind"], "journal.error");
    }

    #[test]
    fn send_attachment_text_false_hides_excerpts_but_still_files_the_attachment() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let raw = raw_mail(
            "no links",
            &[(
                "files.html",
                "text/html",
                "<p>secret body https://example.org/attachment</p>",
            )],
        );
        let mut p = proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        );
        p.attachments = vec!["files.html".into()];
        let (model, requests) = FakeModel::capturing(p);
        let mut cfg = fx.cfg();
        cfg.send_attachment_text = false;
        let mut service = fx.service_with_cfg(Box::new(model), cfg);

        service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();

        let requests = requests.borrow();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].attachments.len(), 1);
        assert_eq!(requests[0].attachments[0].name, "files.html");
        assert!(
            requests[0].attachments[0].text_excerpt.is_none(),
            "excerpts are disabled"
        );
        assert!(
            requests[0].links.is_empty(),
            "attachment-derived links and contexts are disabled too: {:?}",
            requests[0].links
        );
        assert_eq!(
            fx.read(&format!("attachments/{NEW_ID}/files/v1-files.html")),
            "<p>secret body https://example.org/attachment</p>"
        );
        assert!(
            fx.exists(&format!("attachments/{NEW_ID}/files/v1-files.html.txt")),
            "the sidecar is independent of send_attachment_text"
        );
    }

    #[test]
    fn store_extracted_text_false_still_sends_an_excerpt_but_writes_no_sidecar() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let raw = raw_mail("no links", &[("notes.txt", "text/plain", "body text")]);
        let mut p = proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let (model, requests) = FakeModel::capturing(p);
        let mut cfg = fx.cfg();
        cfg.store_extracted_text = false;
        let mut service = fx.service_with_cfg(Box::new(model), cfg);

        service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();

        let requests = requests.borrow();
        assert_eq!(
            requests[0].attachments[0].text_excerpt.as_deref(),
            Some("body text")
        );
        assert_eq!(
            fx.read(&format!("attachments/{NEW_ID}/notes/v1-notes.txt")),
            "body text"
        );
        assert!(
            !fx.exists(&format!("attachments/{NEW_ID}/notes/v1-notes.txt.txt")),
            "no sidecar when store_extracted_text is false"
        );
    }

    #[test]
    fn a_mail_without_attachments_or_links_updates_as_before() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let (model, requests) = FakeModel::capturing(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "No links here."),
                &raw_mail("No links here.", &[]),
                NOW,
            )
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
        let requests = requests.borrow();
        assert!(requests[0].attachments.is_empty());
        assert!(requests[0].links.is_empty());
        assert!(!fx.exists(".unfiled"));
        assert!(!fx.exists("links.jsonl"));
    }

    #[test]
    fn a_synthetic_update_without_raw_bytes_still_applies() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        let mut service = fx.service(Box::new(FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ))));

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
    }

    #[test]
    fn a_filing_error_after_the_page_write_keeps_the_page_and_the_staged_bytes() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        // A file where the attachments directory belongs makes filing fail
        // after the page has already been published.
        fs::write(fx.dir.join("attachments"), "not a directory").unwrap();
        let raw = raw_mail("no links", &[("notes.txt", "text/plain", "kept")]);
        let mut p = proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            },
            "a filing failure must not roll the page back"
        );
        assert!(fx.exists(&format!("threads/{NEW_ID}.md")));
        assert_eq!(fx.read("SUMMARY.md"), summary_markdown("After."));
        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        assert_eq!(fx.read(&format!(".unfiled/{mail_hash}/notes.txt")), "kept");
        let records = fx.records();
        assert!(
            records.iter().any(|record| {
                record["kind"] == "journal.error"
                    && record["note"]
                        .as_str()
                        .is_some_and(|note| note.contains("attachment"))
            }),
            "{records:?}"
        );
    }

    #[test]
    fn a_links_index_failure_is_audited_without_rolling_back_the_page() {
        let fx = Fixture::new();
        fx.put("SUMMARY.md", &summary_markdown("Before."));
        // A directory where LINKS.md belongs makes the generated-index write
        // fail after the page is already published.
        fs::create_dir(fx.dir.join("LINKS.md")).unwrap();
        let mut service = fx.service(Box::new(FakeModel::ok(proposal(
            "new",
            Some("IMAP timeouts"),
            thread_markdown("new", "IMAP timeouts", "The client stalls."),
            summary_markdown("After."),
        ))));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw_mail("no links", &[]),
                NOW,
            )
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: NEW_ID.into(),
                new_thread: true,
            }
        );
        assert!(fx.exists(&format!("threads/{NEW_ID}.md")));
        assert!(fx.records().iter().any(|record| {
            record["kind"] == "journal.error"
                && record["note"]
                    .as_str()
                    .is_some_and(|note| note.contains("LINKS.md"))
        }));
    }

    #[test]
    fn a_changed_staged_attachment_blocks_accept_before_any_write() {
        let fx = Fixture::new();
        let old_thread = thread_markdown(
            EXISTING,
            "CalDAV sync",
            &format!("Old text. {}", "x".repeat(8_000)),
        );
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let raw = raw_mail(
            "no links",
            &[("notes.txt", "text/plain", "attachment notes")],
        );
        let mut p = proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "Short."),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));
        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();
        let UpdateOutcome::Queued { id, .. } = outcome else {
            panic!("expected a shrink queue, got {outcome:?}");
        };
        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        let staged = fx.dir.join(format!(".unfiled/{mail_hash}/notes.txt"));
        // Same length, different bytes: the size check cannot catch it.
        fs::write(&staged, "attachment NOTEE").unwrap();

        let mut review = fx.service(Box::new(FakeModel::err("must not be called")));
        let error = review
            .accept_pending(&fx.dir, &id, NOW, true)
            .expect_err("changed staged bytes must refuse accept");

        assert!(error.to_string().contains("SHA-256"), "{error}");
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert_eq!(fx.read("SUMMARY.md"), old_summary);
        assert!(fx.exists(&format!("pending/{id}.json")));
        assert_eq!(fs::read_to_string(&staged).unwrap(), "attachment NOTEE");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_staged_parent_blocks_accept() {
        use std::os::unix::fs::symlink;

        let fx = Fixture::new();
        let old_thread = thread_markdown(
            EXISTING,
            "CalDAV sync",
            &format!("Old text. {}", "x".repeat(8_000)),
        );
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let raw = raw_mail(
            "no links",
            &[("notes.txt", "text/plain", "attachment notes")],
        );
        let mut p = proposal(
            EXISTING,
            None,
            thread_markdown(EXISTING, "CalDAV sync", "Short."),
            summary_markdown("After."),
        );
        p.attachments = vec!["notes.txt".into()];
        let mut service = fx.service(Box::new(FakeModel::ok(p)));
        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", "no links"),
                &raw,
                NOW,
            )
            .unwrap();
        let UpdateOutcome::Queued { id, .. } = outcome else {
            panic!("expected a shrink queue, got {outcome:?}");
        };

        let mail_hash = message_id_hash("work", "<imap-timeouts@example.org>");
        let outside = fx.root.join("outside-unfiled");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("notes.txt"), "attachment notes").unwrap();
        let mail_dir = fx.dir.join(format!(".unfiled/{mail_hash}"));
        fs::remove_dir_all(&mail_dir).unwrap();
        symlink(&outside, &mail_dir).unwrap();

        let mut review = fx.service(Box::new(FakeModel::err("must not be called")));
        let error = review
            .accept_pending(&fx.dir, &id, NOW, true)
            .expect_err("a symlinked staged parent must refuse accept");
        assert!(
            error.to_string().contains("symlinked staged directory"),
            "{error}"
        );
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
        assert!(fx.exists(&format!("pending/{id}.json")));
    }

    #[test]
    fn a_full_thread_can_rotate_one_link_and_stay_within_the_cap() {
        let fx = Fixture::new();
        let old_urls: Vec<String> = (0..crate::journal::MAX_LINKS_PER_THREAD)
            .map(|index| format!("https://example.org/link-{index}"))
            .collect();
        let old_refs: Vec<&str> = old_urls.iter().map(String::as_str).collect();
        let old_thread =
            thread_markdown_with_links(EXISTING, "CalDAV sync", "Old text.", &old_refs);
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);

        let body = "The replacement is https://example.org/new-link.";
        let mut new_refs: Vec<&str> = old_urls.iter().skip(1).map(String::as_str).collect();
        new_refs.push("https://example.org/new-link");
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            thread_markdown_with_links(EXISTING, "CalDAV sync", "Old text.", &new_refs),
            old_summary.clone(),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service
            .update(
                "krantz",
                &mail_with("<imap-timeouts@example.org>", body),
                &raw_mail(body, &[]),
                NOW,
            )
            .unwrap();

        assert_eq!(
            outcome,
            UpdateOutcome::Applied {
                thread: EXISTING.into(),
                new_thread: false,
            },
            "dropping one old link and adding one new link stays at the cap"
        );
        let page = fx.read(&format!("threads/{EXISTING}.md"));
        assert!(!page.contains("https://example.org/link-0>"), "{page}");
        assert!(page.contains("https://example.org/link-1>"), "{page}");
        assert!(page.contains("https://example.org/link-499>"), "{page}");
        assert!(page.contains("https://example.org/new-link"), "{page}");
    }

    #[test]
    fn a_thread_link_beyond_the_cap_is_not_silently_accepted() {
        let fx = Fixture::new();
        let urls: Vec<String> = (0..=crate::journal::MAX_LINKS_PER_THREAD)
            .map(|index| format!("https://example.org/link-{index}"))
            .collect();
        let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
        let old_thread = thread_markdown_with_links(EXISTING, "CalDAV sync", "Old text.", &refs);
        let old_summary = summary_markdown("Before.");
        fx.put(&format!("threads/{EXISTING}.md"), &old_thread);
        fx.put("SUMMARY.md", &old_summary);
        let model = FakeModel::ok(proposal(
            EXISTING,
            None,
            thread_markdown_with_links(EXISTING, "CalDAV sync", "Old text.", &refs),
            summary_markdown("Before."),
        ));
        let mut service = fx.service(Box::new(model));

        let outcome = service.update("krantz", &mail(), b"", NOW).unwrap();

        match outcome {
            UpdateOutcome::Queued { reason, .. } => {
                assert!(reason.to_lowercase().contains("link"), "{reason}")
            }
            other => panic!("a page beyond the thread link cap must queue, got {other:?}"),
        }
        assert_eq!(fx.read(&format!("threads/{EXISTING}.md")), old_thread);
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
