//! Pending journal proposals (design §8).
//!
//! A proposal that trips a guard is never written into the journal. It is kept
//! as `pending/<id>.json` (proposal plus review metadata) so a human can
//! inspect, accept, or reject it later. Writes are atomic and `0600`; the
//! directory is `0700` and symlinks are refused, exactly like the journal
//! store.
//!
//! A proposal is stored together with `pending/<id>.diff`, a human-readable
//! unified diff against the files that existed when it was queued, and the
//! SHA-256 of those files (`base_thread_hash`, `base_summary_hash`). The diff
//! is only for review: accepting re-validates the stored Markdown and applies
//! it through the service's normal transaction, never by patching. A changed
//! base is refused as stale; `accept --force` is the explicit human override
//! that skips the shrink heuristic and the stale check.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, FixedOffset, NaiveDate};
use serde::{Deserialize, Serialize};

use super::diff::{DEFAULT_CONTEXT, unified_diff_named};
use super::links::LinkCandidate;
use super::service::{JournalService, UpdateOutcome};
use crate::store::atomic;

/// Proposals waiting for a human decision.
const PENDING_DIR: &str = "pending";

/// One guard-refused proposal waiting for review (design §8, §10).
///
/// Paths are journal-relative (`threads/<id>.md` and `SUMMARY.md`), never
/// absolute: a reviewer applies the proposal through the same validated store
/// path rules as the automatic update.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingJournal {
    /// Review id, unique inside the project's `pending/` directory.
    pub id: String,
    /// Project slug.
    pub project: String,
    /// The update timestamp (RFC 3339) the proposal was produced at.
    pub created_at: String,
    /// Relative thread path the proposal targets.
    pub thread_path: String,
    /// Relative summary path; always `SUMMARY.md`.
    pub summary_path: String,
    /// The complete proposed thread file.
    pub thread_markdown: String,
    /// The complete proposed `SUMMARY.md`.
    pub summary_markdown: String,
    /// Why the guard refused the proposal (content-free).
    pub reason: String,
    /// The model's one-line audit note, when it supplied one.
    pub note: Option<String>,
    /// The model that produced the proposal, when known.
    ///
    /// Absent in pending files written before provenance was persisted; an
    /// accepted old proposal then omits the field instead of inventing one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The journal prompt version that produced the proposal, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_version: Option<String>,
    /// Privacy-preserving mail id the proposal came from, when it came from
    /// mail (design §9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_id_hash: Option<String>,
    /// SHA-256 of the thread file at queue time; `None` when the thread did
    /// not exist yet. Accept refuses a stale base unless `--force` is given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_thread_hash: Option<String>,
    /// SHA-256 of `SUMMARY.md` at queue time; `None` when there was no
    /// summary yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_summary_hash: Option<String>,
    /// Attachments staged under `.unfiled/` when the proposal was queued.
    /// Accept files the ones the proposal assigned to its thread; the rest
    /// stay staged. Absent in pending files written before attachments were
    /// journaled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<PendingAttachment>,
    /// Link candidates extracted from the mail and its attachments. Accept
    /// validates the stored `## Links` against this list.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<LinkCandidate>,
}

/// One staged attachment recorded in a pending proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingAttachment {
    /// Sanitized attachment name.
    pub name: String,
    /// Attachment MIME type.
    pub mime: String,
    /// Size in bytes.
    pub size: usize,
    /// SHA-256 of the staged bytes.
    pub sha256: String,
    /// Project-relative `.unfiled/<mail-hash>/<safe-name>` path.
    pub staged_path: String,
    /// Account that delivered the mail.
    pub account: String,
    /// Account-specific message id.
    pub message_id: String,
    /// RFC 3339 timestamp the attachment arrived at.
    pub received_at: String,
    /// True when the queued proposal assigned this attachment to the thread.
    /// Accept files only assigned attachments; the others stay staged.
    #[serde(default)]
    pub assigned: bool,
}

impl PendingJournal {
    /// Validate every staged path a queued attachment names.
    ///
    /// Paths are engine-generated and project-relative; a tampered pending
    /// file must not be able to point accept at a file outside `.unfiled/`.
    fn validate_assets(&self) -> Result<()> {
        for attachment in &self.attachments {
            validate_staged_path(&attachment.staged_path)?;
        }
        Ok(())
    }
}

/// A staged path must be a safe project-relative path under `.unfiled/`.
pub(crate) fn validate_staged_path(path: &str) -> Result<()> {
    let rel = Path::new(path);
    super::store::validate_rel(rel)?;
    let mut components = rel.components();
    match components.next() {
        Some(Component::Normal(name)) if name == ".unfiled" => {}
        _ => bail!("staged attachment path {path:?} is not under `.unfiled/`"),
    }
    if components.next().is_none() {
        bail!("staged attachment path {path:?} has no staged file");
    }
    Ok(())
}

/// Write `p` to `<project_dir>/pending/<id>.json` and its unified diff to
/// `<id>.diff`, both atomically as `0600`.
///
/// The diff compares the proposed Markdown with the files that exist now; a
/// missing target (a new thread or a first summary) reads as empty. The
/// targets must not be symlinks and the pending directory chain must be real
/// directories; a failure leaves no partially written file behind.
pub fn write_pending(project_dir: &Path, p: &PendingJournal) -> Result<()> {
    if !super::guard::is_safe_thread_id(&p.id) {
        bail!("pending id {:?} is not a safe path component", p.id);
    }
    pending_thread_id(p)?;
    p.validate_assets()?;

    let dir = ensure_pending_dir(project_dir)?;
    let json_path = dir.join(format!("{}.json", p.id));
    let diff_path = dir.join(format!("{}.diff", p.id));
    check_file_target(&json_path)?;
    check_file_target(&diff_path)?;

    let old_thread = read_existing(project_dir, &p.thread_path)?;
    let old_summary = read_existing(project_dir, &p.summary_path)?;
    let mut diff = unified_diff_named(
        &old_thread,
        &p.thread_markdown,
        DEFAULT_CONTEXT,
        &format!("a/{}", p.thread_path),
        &format!("b/{}", p.thread_path),
    );
    diff.push_str(&unified_diff_named(
        &old_summary,
        &p.summary_markdown,
        DEFAULT_CONTEXT,
        &format!("a/{}", p.summary_path),
        &format!("b/{}", p.summary_path),
    ));

    let mut bytes = serde_json::to_vec_pretty(p)
        .with_context(|| format!("serializing pending proposal {}", p.id))?;
    bytes.push(b'\n');

    // The diff is written first so a listed JSON always has one. If the JSON
    // write fails, remove that diff: a half-written pending pair is never
    // published.
    atomic::write_atomic(&diff_path, diff.as_bytes())?;
    if let Err(err) = atomic::write_atomic(&json_path, &bytes) {
        if let Err(cleanup) = fs::remove_file(&diff_path)
            && cleanup.kind() != ErrorKind::NotFound
        {
            log::warn!(
                "removing orphaned pending diff {} failed: {cleanup:#}",
                diff_path.display()
            );
        }
        return Err(err)
            .with_context(|| format!("writing pending proposal {}", json_path.display()));
    }
    Ok(())
}

/// Every pending proposal in `project_dir`, oldest `created_at` first.
///
/// A missing `pending/` directory means "nothing waiting"; any other read or
/// parse failure is returned so a corrupt proposal is never silently hidden
/// from the reviewer. Only `*.json` entries are proposals; temp and diff
/// files are skipped.
pub fn list_pending(project_dir: &Path) -> Result<Vec<PendingJournal>> {
    let Some(dir) = existing_pending_dir(project_dir)? else {
        return Ok(Vec::new());
    };
    let mut listed = Vec::new();
    for entry in fs::read_dir(&dir)
        .with_context(|| format!("reading pending directory {}", dir.display()))?
    {
        let entry =
            entry.with_context(|| format!("reading pending directory {}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading metadata of {}", path.display()))?;
        if file_type.is_symlink() {
            if path.extension().and_then(|ext| ext.to_str()) == Some("json") {
                bail!("refusing symlinked pending proposal {}", path.display());
            }
            continue;
        }
        if !file_type.is_file() || path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading pending proposal {}", path.display()))?;
        let pending: PendingJournal = serde_json::from_str(&text)
            .with_context(|| format!("parsing pending proposal {}", path.display()))?;
        let stem = path.file_stem().and_then(|stem| stem.to_str());
        if stem != Some(pending.id.as_str()) {
            bail!(
                "pending file {} contains id {:?}",
                path.display(),
                pending.id
            );
        }
        if !super::guard::is_safe_thread_id(&pending.id) {
            bail!("pending id {:?} is not a safe path component", pending.id);
        }
        pending_thread_id(&pending)?;
        pending.validate_assets()?;
        listed.push(pending);
    }
    // Sort by the instant `created_at` denotes, not by the text: RFC 3339
    // offsets (including `+02:00`) would otherwise order two timestamps
    // wrongly. The id breaks exact ties deterministically.
    let mut keyed = Vec::with_capacity(listed.len());
    for pending in listed {
        let created = pending_created_at(&pending)?;
        keyed.push((created, pending.id.clone(), pending));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok(keyed.into_iter().map(|(_, _, pending)| pending).collect())
}

/// The instant a proposal's `created_at` denotes.
///
/// Task 9's service accepts either a full RFC 3339 timestamp or a bare
/// `YYYY-MM-DD` (which it also accepts for the date prefix), so listing must
/// parse both. A bare date sorts as midnight UTC.
fn pending_created_at(p: &PendingJournal) -> Result<DateTime<FixedOffset>> {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(&p.created_at) {
        return Ok(timestamp);
    }
    let date = NaiveDate::parse_from_str(&p.created_at, "%Y-%m-%d").with_context(|| {
        format!(
            "pending proposal {} has an invalid created_at {:?}",
            p.id, p.created_at
        )
    })?;
    let midnight = date
        .and_hms_opt(0, 0, 0)
        .ok_or_else(|| anyhow!("pending proposal {} has no valid midnight", p.id))?;
    Ok(midnight.and_utc().fixed_offset())
}

/// Read one pending proposal by review id.
///
/// The id must be a safe path component and must match the `id` stored inside
/// the JSON, so a renamed or tampered file is refused.
pub fn read_pending(project_dir: &Path, id: &str) -> Result<PendingJournal> {
    if !super::guard::is_safe_thread_id(id) {
        bail!("pending id {id:?} is not a safe path component");
    }
    let Some(dir) = existing_pending_dir(project_dir)? else {
        bail!("no pending proposal {id:?}");
    };
    let path = dir.join(format!("{id}.json"));
    check_file_target(&path)?;
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!("no pending proposal {id:?}")
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("reading pending proposal {}", path.display()));
        }
    };
    let pending: PendingJournal = serde_json::from_str(&text)
        .with_context(|| format!("parsing pending proposal {}", path.display()))?;
    if pending.id != id {
        bail!(
            "pending file {} contains id {:?}, not {id:?}",
            path.display(),
            pending.id
        );
    }
    pending_thread_id(&pending)?;
    pending.validate_assets()?;
    Ok(pending)
}

/// Delete `pending/<id>.json` and `pending/<id>.diff`, independently.
///
/// A missing file is not an error: a crashed writer may have left only one of
/// the pair. If one removal fails the other is still attempted, and the
/// collected failures are returned so the caller can log them.
pub(crate) fn remove_pending(project_dir: &Path, id: &str) -> Result<()> {
    if !super::guard::is_safe_thread_id(id) {
        bail!("pending id {id:?} is not a safe path component");
    }
    let Some(dir) = existing_pending_dir(project_dir)? else {
        return Ok(());
    };
    let mut failures = Vec::new();
    for extension in ["json", "diff"] {
        let path = dir.join(format!("{id}.{extension}"));
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => failures.push(format!("{}: {err}", path.display())),
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("could not remove pending files: {}", failures.join("; "))
    }
}

/// The `threads/<id>.md` id a proposal targets.
///
/// Both stored paths are validated before any read or write so a tampered
/// proposal cannot point outside the project or at a non-summary file.
pub(crate) fn pending_thread_id(p: &PendingJournal) -> Result<String> {
    if p.summary_path != "SUMMARY.md" {
        bail!(
            "pending summary path {:?} is not exactly `SUMMARY.md`",
            p.summary_path
        );
    }
    let rest = p.thread_path.strip_prefix("threads/").ok_or_else(|| {
        anyhow!(
            "pending thread path {:?} is not under `threads/`",
            p.thread_path
        )
    })?;
    let id = rest.strip_suffix(".md").ok_or_else(|| {
        anyhow!(
            "pending thread path {:?} does not end in `.md`",
            p.thread_path
        )
    })?;
    if !super::guard::is_safe_thread_id(id) {
        bail!("pending thread id {id:?} is not a safe path component");
    }
    Ok(id.to_owned())
}

/// Accept the pending proposal `id`: re-validate it, apply it through the
/// service transaction, audit the review, and remove the pending files.
pub fn accept_pending(
    service: &mut JournalService,
    project_dir: &Path,
    id: &str,
    now: &str,
    force: bool,
) -> Result<UpdateOutcome> {
    service.accept_pending(project_dir, id, now, force)
}

/// The project directory must be a real directory, never a symlink.
fn check_project_dir(project_dir: &Path) -> Result<()> {
    let project = fs::symlink_metadata(project_dir)
        .with_context(|| format!("reading metadata of {}", project_dir.display()))?;
    if project.file_type().is_symlink() {
        bail!(
            "refusing symlinked journal project directory {}",
            project_dir.display()
        );
    }
    if !project.is_dir() {
        bail!(
            "journal project path {} is not a directory",
            project_dir.display()
        );
    }
    Ok(())
}

/// `<project_dir>/pending`, creating it `0700` when missing.
fn ensure_pending_dir(project_dir: &Path) -> Result<PathBuf> {
    check_project_dir(project_dir)?;
    let dir = project_dir.join(PENDING_DIR);
    match fs::symlink_metadata(&dir) {
        Ok(metadata) => check_pending_dir_metadata(&dir, &metadata)?,
        Err(err) if err.kind() == ErrorKind::NotFound => create_dir_0700(&dir)?,
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", dir.display()));
        }
    }
    Ok(dir)
}

/// `<project_dir>/pending` when it exists, or `None` when nothing is queued.
fn existing_pending_dir(project_dir: &Path) -> Result<Option<PathBuf>> {
    check_project_dir(project_dir)?;
    let dir = project_dir.join(PENDING_DIR);
    match fs::symlink_metadata(&dir) {
        Ok(metadata) => {
            check_pending_dir_metadata(&dir, &metadata)?;
            Ok(Some(dir))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err).with_context(|| format!("reading metadata of {}", dir.display())),
    }
}

/// The pending path must be a real directory, never a symlink or a file.
fn check_pending_dir_metadata(dir: &Path, metadata: &fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        bail!("refusing symlinked pending directory {}", dir.display());
    }
    if !metadata.is_dir() {
        bail!("pending path {} is not a directory", dir.display());
    }
    Ok(())
}

/// Create one pending directory `0700`; its parent must already exist.
fn create_dir_0700(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("creating pending directory {}", path.display()))
}

/// A pending file target must not be a symlink or a directory.
fn check_file_target(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked pending file {}", path.display());
            }
            if metadata.is_dir() {
                bail!("pending path {} is a directory", path.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }
    Ok(())
}

/// Read a journal file the proposal is diffed against; missing means empty.
fn read_existing(project_dir: &Path, rel: &str) -> Result<String> {
    let path = project_dir.join(rel);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked journal file {}", path.display());
            }
            if !metadata.is_file() {
                bail!("journal path {} is not a file", path.display());
            }
            fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(err) => Err(err).with_context(|| format!("reading metadata of {}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use tempfile::TempDir;

    use super::*;

    fn fixture() -> (TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("krantz");
        fs::create_dir(&dir).unwrap();
        (tmp, dir)
    }

    fn pending(id: &str) -> PendingJournal {
        PendingJournal {
            id: id.into(),
            project: "krantz".into(),
            created_at: "2026-11-29T12:00:00Z".into(),
            thread_path: "threads/2026-11-28-imap-timeouts.md".into(),
            summary_path: "SUMMARY.md".into(),
            thread_markdown: "+++\nid = \"x\"\n+++\n# X\n".into(),
            summary_markdown: "# Krantz\n\n## Status\n\nok\n\n## Focus\n\nx\n".into(),
            reason: "missing required heading `## Log`".into(),
            note: Some("one line".into()),
            model: Some("qwen3:32b".into()),
            prompt_version: Some("2026-11-28".into()),
            mail_id_hash: Some("ab12cd34ef567890".into()),
            base_thread_hash: None,
            base_summary_hash: None,
            attachments: Vec::new(),
            links: Vec::new(),
        }
    }

    #[test]
    fn writes_a_0600_json_file_in_a_0700_directory_that_round_trips() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending("2026-11-28-imap-timeouts-1")).unwrap();

        let path = dir.join("pending/2026-11-28-imap-timeouts-1.json");
        let parsed: PendingJournal =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(parsed, pending("2026-11-28-imap-timeouts-1"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            let mode = fs::metadata(dir.join("pending"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn unsafe_ids_are_refused() {
        let (_tmp, dir) = fixture();
        for id in ["", "..", "a/b", "a\\b", "a\u{7}b"] {
            assert!(
                write_pending(&dir, &pending(id)).is_err(),
                "id {id:?} was accepted"
            );
        }
        assert!(!dir.join("pending").exists());
    }

    #[test]
    fn an_overwrite_replaces_the_previous_file() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending("same-1")).unwrap();
        let mut second = pending("same-1");
        second.reason = "second reason".into();
        write_pending(&dir, &second).unwrap();
        let parsed: PendingJournal =
            serde_json::from_str(&fs::read_to_string(dir.join("pending/same-1.json")).unwrap())
                .unwrap();
        assert_eq!(parsed.reason, "second reason");
    }

    #[test]
    fn a_pending_file_without_provenance_still_parses() {
        let (_tmp, dir) = fixture();
        fs::create_dir(dir.join("pending")).unwrap();
        // A proposal written before `model`, `prompt_version`, and
        // `mail_id_hash` existed.
        let old = serde_json::json!({
            "id": "old-1",
            "project": "krantz",
            "created_at": "2026-11-29T12:00:00Z",
            "thread_path": "threads/2026-11-28-imap-timeouts.md",
            "summary_path": "SUMMARY.md",
            "thread_markdown": "+++\nid = \"x\"\n+++\n# X\n",
            "summary_markdown": "# Krantz\n\n## Status\n\nok\n\n## Focus\n\nx\n",
            "reason": "missing heading",
            "note": "old note",
        });
        fs::write(
            dir.join("pending/old-1.json"),
            serde_json::to_vec_pretty(&old).unwrap(),
        )
        .unwrap();

        let parsed = read_pending(&dir, "old-1").unwrap();

        assert_eq!(parsed.id, "old-1");
        assert_eq!(parsed.note.as_deref(), Some("old note"));
        assert!(parsed.model.is_none());
        assert!(parsed.prompt_version.is_none());
        assert!(parsed.mail_id_hash.is_none());
        assert!(
            parsed.base_thread_hash.is_none(),
            "a legacy proposal has no pinned base"
        );
        assert!(parsed.base_summary_hash.is_none());
        assert!(parsed.attachments.is_empty());
        assert!(parsed.links.is_empty());
    }

    #[test]
    fn staged_attachments_and_link_candidates_round_trip() {
        let (_tmp, dir) = fixture();
        let mut p = pending("review-1");
        p.attachments = vec![PendingAttachment {
            name: "notes.txt".into(),
            mime: "text/plain".into(),
            size: 12,
            sha256: "a".repeat(64),
            staged_path: ".unfiled/ab12cd34/notes.txt".into(),
            account: "work".into(),
            message_id: "<m@example.org>".into(),
            received_at: "2026-11-29T12:00:00Z".into(),
            assigned: true,
        }];
        p.links = vec![LinkCandidate {
            url: "https://example.org/design".into(),
            canonical: "https://example.org/design".into(),
            label: Some("design".into()),
            source: "mail:ab12cd34".into(),
            context: "the design".into(),
        }];
        write_pending(&dir, &p).unwrap();

        let parsed = read_pending(&dir, "review-1").unwrap();
        assert_eq!(parsed.attachments, p.attachments);
        assert_eq!(parsed.links, p.links);
    }

    #[test]
    fn a_staged_path_outside_unfiled_is_refused() {
        let (_tmp, dir) = fixture();
        for staged_path in [
            ".unfiled",
            ".unfiled-x/notes.txt",
            "notes.txt",
            ".unfiled/../outside.txt",
            "/tmp/notes.txt",
            ".unfiled/nested/../../outside.txt",
        ] {
            let mut p = pending("review-1");
            let mut record = pending_attachment();
            record.staged_path = staged_path.into();
            p.attachments = vec![record];
            assert!(
                write_pending(&dir, &p).is_err(),
                "staged path {staged_path:?} was accepted"
            );
        }
        assert!(!dir.join("pending").exists());
    }

    fn pending_attachment() -> PendingAttachment {
        PendingAttachment {
            name: "notes.txt".into(),
            mime: "text/plain".into(),
            size: 4,
            sha256: "a".repeat(64),
            staged_path: ".unfiled/ab12cd34/notes.txt".into(),
            account: "work".into(),
            message_id: "<m@example.org>".into(),
            received_at: "2026-11-29T12:00:00Z".into(),
            assigned: true,
        }
    }

    #[test]
    fn base_hashes_round_trip_and_are_omitted_when_absent() {
        let (_tmp, dir) = fixture();
        let mut p = pending("review-1");
        p.base_thread_hash = Some("a".repeat(64));
        p.base_summary_hash = Some("b".repeat(64));
        write_pending(&dir, &p).unwrap();

        let parsed = read_pending(&dir, "review-1").unwrap();
        assert_eq!(parsed.base_thread_hash, Some("a".repeat(64)));
        assert_eq!(parsed.base_summary_hash, Some("b".repeat(64)));

        let mut legacy = pending("legacy-1");
        legacy.base_thread_hash = None;
        legacy.base_summary_hash = None;
        write_pending(&dir, &legacy).unwrap();
        let raw = fs::read_to_string(dir.join("pending/legacy-1.json")).unwrap();
        assert!(!raw.contains("base_thread_hash"), "{raw}");
        assert!(!raw.contains("base_summary_hash"), "{raw}");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_a_symlinked_pending_directory() {
        use std::os::unix::fs::symlink;

        let (tmp, dir) = fixture();
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(&outside, dir.join("pending")).unwrap();

        assert!(write_pending(&dir, &pending("x-1")).is_err());
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    fn pending_at(id: &str, created_at: &str) -> PendingJournal {
        let mut p = pending(id);
        p.created_at = created_at.into();
        p
    }

    #[test]
    fn write_pending_writes_a_diff_next_to_the_json() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending("review-1")).unwrap();

        let diff_path = dir.join("pending/review-1.diff");
        let diff = fs::read_to_string(&diff_path).unwrap();
        assert!(diff.contains("--- "), "{diff}");
        assert!(diff.contains("+++ "), "{diff}");
        assert!(diff.contains("@@ "), "{diff}");
        assert!(diff.contains("+# X"), "{diff}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&diff_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn list_pending_is_sorted_by_created_at() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending_at("later-1", "2026-11-29T12:00:00Z")).unwrap();
        write_pending(&dir, &pending_at("earlier-1", "2026-11-29T09:00:00Z")).unwrap();

        let listed = list_pending(&dir).unwrap();

        let ids: Vec<&str> = listed.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["earlier-1", "later-1"]);
    }

    #[test]
    fn list_pending_sorts_by_parsed_time_not_text() {
        let (_tmp, dir) = fixture();
        // 12:00+02:00 is 10:00Z, chronologically before 11:00Z, but
        // lexicographically after it.
        write_pending(&dir, &pending_at("utc-eleven", "2026-11-29T11:00:00Z")).unwrap();
        write_pending(&dir, &pending_at("local-noon", "2026-11-29T12:00:00+02:00")).unwrap();

        let listed = list_pending(&dir).unwrap();

        let ids: Vec<&str> = listed.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["local-noon", "utc-eleven"]);
    }

    #[test]
    fn list_pending_accepts_a_date_only_created_at() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending_at("later-1", "2026-11-29T00:00:01Z")).unwrap();
        write_pending(&dir, &pending_at("earlier-1", "2026-11-28")).unwrap();

        let listed = list_pending(&dir).unwrap();

        let ids: Vec<&str> = listed.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["earlier-1", "later-1"]);
    }

    #[test]
    fn list_pending_rejects_an_invalid_created_at() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending_at("bad-1", "not a time")).unwrap();

        assert!(list_pending(&dir).is_err());
    }

    #[test]
    fn list_pending_is_empty_without_a_pending_directory() {
        let (_tmp, dir) = fixture();
        assert!(list_pending(&dir).unwrap().is_empty());
    }

    #[test]
    fn list_pending_skips_non_json_entries() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending("review-1")).unwrap();
        fs::write(dir.join("pending/notes.txt"), "not a proposal").unwrap();
        fs::write(dir.join("pending/.tmp123"), "partial").unwrap();

        let listed = list_pending(&dir).unwrap();

        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "review-1");
    }

    #[test]
    fn list_pending_rejects_malformed_json() {
        let (_tmp, dir) = fixture();
        fs::create_dir(dir.join("pending")).unwrap();
        fs::write(dir.join("pending/broken-1.json"), "{").unwrap();

        assert!(list_pending(&dir).is_err());
    }

    #[test]
    fn read_pending_refuses_a_mismatched_id() {
        let (_tmp, dir) = fixture();
        write_pending(&dir, &pending("review-1")).unwrap();
        let file = dir.join("pending/review-1.json");
        let text = fs::read_to_string(&file)
            .unwrap()
            .replace("review-1", "other-1");
        fs::write(&file, text).unwrap();

        assert!(read_pending(&dir, "review-1").is_err());
    }

    #[test]
    fn remove_pending_removes_the_json_and_diff_and_touches_nothing_else() {
        let (_tmp, dir) = fixture();
        let thread = "+++\nid = \"x\"\n+++\n# X\n";
        let summary = "# Krantz\n\n## Status\n\nok\n\n## Focus\n\nx\n";
        fs::create_dir(dir.join("threads")).unwrap();
        fs::write(dir.join("threads/2026-11-28-imap-timeouts.md"), thread).unwrap();
        fs::write(dir.join("SUMMARY.md"), summary).unwrap();
        write_pending(&dir, &pending("review-1")).unwrap();
        assert!(dir.join("pending/review-1.json").exists());
        assert!(dir.join("pending/review-1.diff").exists());

        remove_pending(&dir, "review-1").unwrap();

        assert!(!dir.join("pending/review-1.json").exists());
        assert!(!dir.join("pending/review-1.diff").exists());
        assert_eq!(
            fs::read_to_string(dir.join("threads/2026-11-28-imap-timeouts.md")).unwrap(),
            thread
        );
        assert_eq!(fs::read_to_string(dir.join("SUMMARY.md")).unwrap(), summary);
        assert!(!dir.join("INDEX.md").exists());
        assert!(!dir.join("history").exists());
    }

    #[test]
    fn remove_pending_is_idempotent_for_a_missing_pair() {
        let (_tmp, dir) = fixture();
        remove_pending(&dir, "missing-1").unwrap();
    }

    #[test]
    fn a_rejected_pending_target_leaves_no_diff() {
        let (_tmp, dir) = fixture();
        fs::create_dir(dir.join("pending")).unwrap();
        fs::create_dir(dir.join("pending/review-1.json")).unwrap();

        assert!(write_pending(&dir, &pending("review-1")).is_err());
        assert!(!dir.join("pending/review-1.diff").exists());
    }
}
