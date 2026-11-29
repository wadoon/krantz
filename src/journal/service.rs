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
//! for review. A model or I/O error is audited as `journal.error` and returned
//! as [`UpdateOutcome::Failed`], never panicking. The only `Err` is a caller
//! mistake (an unknown project or an unusable timestamp), because there is no
//! project directory to audit against.

use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow, bail};
use chrono::NaiveDate;
use sha2::Digest;

use crate::audit::Audit;
use crate::config::JournalConfig;
use crate::journal::audit::{DecisionSource, JournalAudit, JournalDetail, JournalEvent};
use crate::journal::guard::{GuardFailure, GuardLimits, check_summary, check_thread};
use crate::journal::model::{JOURNAL_PROMPT_VERSION, JournalModel, JournalRequest, MailDigest};
use crate::journal::pending::{PendingJournal, write_pending};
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

/// What one journal update did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// The proposal was validated and written.
    Applied { thread: String, new_thread: bool },
    /// A guard refused the proposal; it is waiting in `pending/`.
    Queued { id: String, reason: String },
    /// A model or I/O error stopped the update.
    Failed,
}

/// The transaction around one journal update.
pub struct JournalService {
    registry: JournalRegistry,
    store: JournalStore,
    model: Box<dyn JournalModel>,
    cfg: JournalConfig,
    limits: GuardLimits,
    audit: Audit,
    /// The configured journal model override, for audit records.
    model_name: Option<String>,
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
        let model_name = {
            let name = cfg.model.trim();
            (!name.is_empty()).then(|| name.to_owned())
        };
        Self {
            registry,
            store,
            model,
            cfg,
            limits,
            audit,
            model_name,
        }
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
        let date = journal_date(now)?;

        let summary = match self.store.read_summary(project_slug) {
            Ok(summary) => summary,
            Err(err) => {
                return self.fail(&project, now, &format!("reading SUMMARY.md: {err:#}"));
            }
        };
        let threads = match self.store.threads(project_slug) {
            Ok(threads) => threads,
            Err(err) => {
                return self.fail(&project, now, &format!("reading journal threads: {err:#}"));
            }
        };
        let index = render_index(&project, &threads, now);
        let request = JournalRequest {
            project: project.clone(),
            summary: summary.clone(),
            index,
            threads: threads.clone(),
            mail: mail.clone(),
        };
        let proposal = match self.model.propose(&request) {
            Ok(proposal) => proposal,
            Err(err) => {
                return self.fail(&project, now, &format!("journal model failed: {err:#}"));
            }
        };

        let new_thread = proposal.thread == "new";
        let (thread_id, thread_markdown) = if new_thread {
            let title = proposal.thread_title.as_deref().unwrap_or_default();
            if title.trim().is_empty() {
                return self.fail(&project, now, "a new thread needs a non-empty title");
            }
            let slug = slugify(title);
            if slug.is_empty() {
                return self.fail(
                    &project,
                    now,
                    "the new thread title has no usable slug characters",
                );
            }
            let base = format!("{date}-{slug}");
            let id = unique_thread_id(&project.dir, &threads, &base);
            let markdown = assign_thread_id(&proposal.thread_markdown, &id);
            (id, markdown)
        } else {
            let id = proposal.thread.clone();
            if !super::guard::is_safe_thread_id(&id) {
                return self.fail(
                    &project,
                    now,
                    &format!("the model returned an unsafe thread id {id:?}"),
                );
            }
            if !threads.iter().any(|thread| thread.id == id) {
                return self.queue(
                    &project,
                    now,
                    &threads,
                    &id,
                    &proposal.thread_markdown,
                    &proposal.summary_markdown,
                    GuardFailure::UnknownThread,
                    proposal.note.as_deref(),
                );
            }
            (id, proposal.thread_markdown.clone())
        };

        let previous_thread = threads
            .iter()
            .find(|thread| thread.id == thread_id)
            .map(|thread| thread.markdown.as_str());
        let had_summary = project.dir.join(SUMMARY).exists();
        let previous_summary = had_summary.then_some(summary.as_str());

        if let Err(failure) =
            check_thread(&thread_markdown, previous_thread, &thread_id, &self.limits)
        {
            return self.queue(
                &project,
                now,
                &threads,
                &thread_id,
                &thread_markdown,
                &proposal.summary_markdown,
                failure,
                proposal.note.as_deref(),
            );
        }
        if let Err(failure) = check_summary(
            &proposal.summary_markdown,
            previous_summary,
            &project,
            &self.limits,
        ) {
            return self.queue(
                &project,
                now,
                &threads,
                &thread_id,
                &thread_markdown,
                &proposal.summary_markdown,
                failure,
                proposal.note.as_deref(),
            );
        }

        let thread_rel = PathBuf::from(THREADS_DIR).join(format!("{thread_id}.md"));
        let summary_rel = Path::new(SUMMARY);

        // Snapshot every file that is replaced; a new thread has no previous
        // version and so no snapshot.
        if previous_thread.is_some()
            && let Err(err) = self.store.snapshot(&project.slug, &thread_rel)
        {
            return self.fail(&project, now, &format!("snapshotting the thread: {err:#}"));
        }
        if had_summary && let Err(err) = self.store.snapshot(&project.slug, summary_rel) {
            return self.fail(&project, now, &format!("snapshotting SUMMARY.md: {err:#}"));
        }

        if let Err(err) =
            self.store
                .write_atomic(&project.slug, &thread_rel, thread_markdown.as_bytes())
        {
            return self.fail(&project, now, &format!("writing the thread: {err:#}"));
        }
        if let Err(err) = self.store.write_atomic(
            &project.slug,
            summary_rel,
            proposal.summary_markdown.as_bytes(),
        ) {
            self.restore_thread(&project, &thread_rel, previous_thread);
            return self.fail(&project, now, &format!("writing SUMMARY.md: {err:#}"));
        }
        if let Err(err) = self.store.rebuild_index(&project, now) {
            self.restore_summary(&project, summary_rel, had_summary, &summary);
            self.restore_thread(&project, &thread_rel, previous_thread);
            return self.fail(&project, now, &format!("rebuilding INDEX.md: {err:#}"));
        }

        let (added, removed) = line_changes(previous_thread, &thread_markdown);
        let detail = JournalDetail {
            added,
            removed,
            model: self.model_name.clone(),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
            content_hash_before: previous_thread.map(content_hash),
            content_hash_after: Some(content_hash(&thread_markdown)),
            guard: Some(GUARD_PASSED.to_owned()),
            decision_source: Some(DecisionSource::Auto),
            ..JournalDetail::default()
        };
        if let Err(err) = self.log(
            &project,
            now,
            JournalEvent::UpdateAccepted,
            Some(&thread_id),
            proposal.note.as_deref().unwrap_or_default(),
            &detail,
        ) {
            log::warn!("journal update audit failed after applying: {err:#}");
        }

        Ok(UpdateOutcome::Applied {
            thread: thread_id,
            new_thread,
        })
    }

    /// Restore the thread file after a later step failed, or remove a newly
    /// created thread. A rollback failure is logged: the original error is the
    /// one returned to the caller.
    fn restore_thread(&self, project: &Project, rel: &Path, previous: Option<&str>) {
        let result = match previous {
            Some(text) => self.store.write_atomic(&project.slug, rel, text.as_bytes()),
            None => std::fs::remove_file(project.dir.join(rel)).map_err(|err| {
                anyhow!(
                    "removing the new thread {}: {err}",
                    project.dir.join(rel).display()
                )
            }),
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
            std::fs::remove_file(project.dir.join(rel)).map_err(|err| {
                anyhow!(
                    "removing the new summary {}: {err}",
                    project.dir.join(rel).display()
                )
            })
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
        threads: &[ThreadMeta],
        thread_id: &str,
        thread_markdown: &str,
        summary_markdown: &str,
        failure: GuardFailure,
        note: Option<&str>,
    ) -> Result<UpdateOutcome> {
        let id = next_pending_id(&project.dir, thread_id);
        let previous = threads
            .iter()
            .find(|thread| thread.id == thread_id)
            .map(|thread| thread.markdown.as_str());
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
        };
        if let Err(err) = write_pending(&project.dir, &pending) {
            return self.fail(
                project,
                now,
                &format!("writing the pending proposal: {err:#}"),
            );
        }

        let reason = failure.to_string();
        let detail = JournalDetail {
            model: self.model_name.clone(),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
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
    fn fail(&mut self, project: &Project, now: &str, message: &str) -> Result<UpdateOutcome> {
        let detail = JournalDetail {
            model: self.model_name.clone(),
            prompt_version: Some(JOURNAL_PROMPT_VERSION.to_owned()),
            guard: Some("error".to_owned()),
            decision_source: Some(DecisionSource::Auto),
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

/// The `YYYY-MM-DD` prefix of an RFC 3339 update timestamp.
fn journal_date(now: &str) -> Result<String> {
    let date = now
        .get(..10)
        .ok_or_else(|| anyhow!("journal timestamp {now:?} is not RFC 3339"))?;
    NaiveDate::parse_from_str(date, "%Y-%m-%d")
        .map_err(|_| anyhow!("journal timestamp {now:?} is not RFC 3339"))?;
    Ok(date.to_owned())
}

/// Lowercase `[a-z0-9-]` slug of a thread title, at most
/// [`MAX_SLUG_CHARS`] characters.
fn slugify(title: &str) -> String {
    let mut out = String::new();
    let mut separator = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            if separator && !out.is_empty() && out.len() < MAX_SLUG_CHARS {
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
    out
}

/// `base`, or the first free `base-2`, `base-3`, ... not already on disk.
fn unique_thread_id(project_dir: &Path, threads: &[ThreadMeta], base: &str) -> String {
    let dir = project_dir.join(THREADS_DIR);
    let mut id = base.to_owned();
    let mut suffix = 2;
    loop {
        let listed = threads.iter().any(|thread| thread.id == id);
        let on_disk = dir.join(format!("{id}.md")).exists();
        if !listed && !on_disk {
            return id;
        }
        id = format!("{base}-{suffix}");
        suffix += 1;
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
    use std::fs;
    use std::path::PathBuf;

    use serde_json::Value;
    use tempfile::TempDir;

    use super::*;
    use crate::journal::{
        JournalModel, JournalProposal, JournalRequest, MailDigest, PendingJournal,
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
                model: "fake-model".into(),
                ..JournalConfig::default()
            }
        }

        fn service(&self, model: Box<dyn JournalModel>) -> JournalService {
            let audit = Audit::open(&self.audit_path, 10_000_000, 2).unwrap();
            JournalService::new(self.registry(), self.store(), model, self.cfg(), audit)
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
        format!(
            "+++\nid = \"{id}\"\ntitle = \"{title}\"\nstatus = \"active\"\n\
             created = \"2026-11-28\"\nlast_touched = \"2026-11-29\"\n\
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
    }

    impl FakeModel {
        fn ok(proposal: JournalProposal) -> Self {
            Self {
                reply: Ok(proposal),
            }
        }

        fn err(message: &str) -> Self {
            Self {
                reply: Err(message.into()),
            }
        }
    }

    impl JournalModel for FakeModel {
        fn propose(&mut self, _req: &JournalRequest) -> Result<JournalProposal> {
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
            note: Some("fixture".into()),
        }
    }

    fn last_record(fx: &Fixture) -> Value {
        fx.records().pop().expect("an audit record")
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
}
