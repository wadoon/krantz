//! Journal audit trail: JSONL records plus the human-readable `AUDIT.md`
//! (design §9).
//!
//! Every journal event is written twice: one JSON object to the rotating
//! [`Audit`](crate::audit::Audit) log and one bullet to
//! `<project>/AUDIT.md`, which is created `0600` and only ever appended to.
//! Records carry no mail bodies, attachment contents, or URLs.
//!
//! The caller supplies the timestamp; this layer never invents fields. A
//! write failure (either sink) is returned, never panicked: callers decide
//! whether a failed audit line should abort the operation.

use std::fs;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

use crate::audit::Audit;

/// The project-local, append-only human-readable audit log.
const AUDIT_MD: &str = "AUDIT.md";
/// Longest sanitized field, in characters, kept in `AUDIT.md` and the JSONL.
const TEXT_LIMIT: usize = 200;

/// One audited journal event (design §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JournalEvent {
    /// An update was validated and applied.
    UpdateAccepted,
    /// An update failed validation and became a pending proposal.
    GuardTripped,
    /// A pending proposal was accepted from the CLI.
    ReviewAccepted,
    /// A pending proposal was rejected from the CLI.
    ReviewRejected,
    /// A snapshot was restored.
    Undo,
    /// Generated indexes were rebuilt.
    Reindex,
    /// A model, guard, or I/O failure was recorded.
    Error,
    /// Attachment bytes were staged before the model ran.
    AttachmentStored,
    /// A new attachment version was filed.
    AttachmentVersioned,
    /// An identical attachment hash was recorded as a reference.
    AttachmentDuplicate,
    /// Attachment bytes stay under `.unfiled/`.
    AttachmentUnfiled,
    /// Staged or new bytes were filed under `attachments/`.
    AttachmentFiled,
    /// Text was extracted from an attachment.
    AttachmentExtracted,
    /// Text extraction was attempted and failed.
    AttachmentExtractFailed,
    /// Extracted and selected link counts were recorded (no URLs).
    LinksRecorded,
}

impl JournalEvent {
    /// The JSONL record kind.
    fn kind(self) -> &'static str {
        match self {
            Self::UpdateAccepted | Self::GuardTripped => "journal.update",
            Self::ReviewAccepted | Self::ReviewRejected => "journal.review",
            Self::Undo => "journal.undo",
            Self::Reindex => "journal.reindex",
            Self::Error => "journal.error",
            Self::AttachmentStored
            | Self::AttachmentVersioned
            | Self::AttachmentDuplicate
            | Self::AttachmentUnfiled
            | Self::AttachmentFiled
            | Self::AttachmentExtracted
            | Self::AttachmentExtractFailed => "journal.attachment",
            Self::LinksRecorded => "journal.link",
        }
    }

    /// The `event` field inside the record.
    fn as_str(self) -> &'static str {
        match self {
            Self::UpdateAccepted => "accepted",
            Self::GuardTripped => "guard_tripped",
            Self::ReviewAccepted => "accept",
            Self::ReviewRejected => "reject",
            Self::Undo => "undo",
            Self::Reindex => "reindex",
            Self::Error => "error",
            Self::AttachmentStored => "stored",
            Self::AttachmentVersioned => "versioned",
            Self::AttachmentDuplicate => "duplicate",
            Self::AttachmentUnfiled => "unfiled",
            Self::AttachmentFiled => "filed",
            Self::AttachmentExtracted => "extracted",
            Self::AttachmentExtractFailed => "extract_failed",
            Self::LinksRecorded => "recorded",
        }
    }

    /// The human-readable event phrase used in `AUDIT.md`.
    fn phrase(self) -> &'static str {
        match self {
            Self::UpdateAccepted => "update accepted",
            Self::GuardTripped => "guard tripped",
            Self::ReviewAccepted => "review accepted",
            Self::ReviewRejected => "review rejected",
            Self::Undo => "undo",
            Self::Reindex => "reindex",
            Self::Error => "error",
            Self::AttachmentStored => "attachment stored",
            Self::AttachmentVersioned => "attachment versioned",
            Self::AttachmentDuplicate => "attachment duplicate",
            Self::AttachmentUnfiled => "attachment unfiled",
            Self::AttachmentFiled => "attachment filed",
            Self::AttachmentExtracted => "attachment extracted",
            Self::AttachmentExtractFailed => "attachment extract failed",
            Self::LinksRecorded => "links recorded",
        }
    }

    /// Whether the event is a `journal.update` carrying line counts.
    fn is_update(self) -> bool {
        matches!(self, Self::UpdateAccepted | Self::GuardTripped)
    }

    /// Whether the event is a `journal.attachment` carrying attachment detail.
    fn is_attachment(self) -> bool {
        self.kind() == "journal.attachment"
    }

    /// Whether the event is a `journal.link` carrying extracted/selected
    /// counts.
    fn is_link(self) -> bool {
        self.kind() == "journal.link"
    }
}

/// Who decided an update (design §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecisionSource {
    /// The daemon applied it on its own.
    Auto,
    /// A human accepted it from the CLI.
    Cli,
}

impl DecisionSource {
    /// The lowercase record spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Cli => "cli",
        }
    }
}

/// Optional fields of a journal record (design §9).
///
/// Only fields that a caller actually has are emitted; an absent field is
/// omitted from the JSON object rather than written as `null`.
#[derive(Clone, Debug, Default)]
pub struct JournalDetail {
    /// Lines added by an update.
    pub added: usize,
    /// Lines removed by an update.
    pub removed: usize,
    /// Model that produced the update.
    pub model: Option<String>,
    /// Version of the classifier prompt.
    pub prompt_version: Option<String>,
    /// Privacy-preserving mail id (`audit::message_id_hash`).
    pub mail_id_hash: Option<String>,
    /// Content hash of the written file before the update.
    pub content_hash_before: Option<String>,
    /// Content hash of the written file after the update.
    pub content_hash_after: Option<String>,
    /// Guard verdict (`passed` or the failure reason).
    pub guard: Option<String>,
    /// Who decided the update.
    pub decision_source: Option<DecisionSource>,
    /// Id of the pending proposal a review resolved.
    pub pending_id: Option<String>,
    /// True when a human explicitly overrode the shrink/stale checks.
    pub forced: bool,
    /// Relative path an undo restored.
    pub path: Option<String>,
    /// Snapshot an undo restored from.
    pub snapshot: Option<String>,
    /// Attachment document slug.
    pub document: Option<String>,
    /// Attachment version number, starting at 1.
    pub version: Option<u32>,
    /// Attachment SHA-256 (hex).
    pub sha: Option<String>,
    /// Attachment MIME type.
    pub mime: Option<String>,
    /// Attachment size in bytes.
    pub size: Option<u64>,
    /// Characters of extracted text (never the text itself).
    pub text_chars: Option<usize>,
    /// Extractor that produced the text (`text`, `html`, `docx`, `odt`, `pdftotext`).
    pub extractor: Option<String>,
    /// Extraction or filing error.
    pub error: Option<String>,
    /// Links extracted from the mail and its attachments.
    pub links_extracted: Option<usize>,
    /// Links the accepted page selected in `## Links`.
    pub links_selected: Option<usize>,
}

/// Writes journal events to the shared JSONL audit and the project's
/// `AUDIT.md`.
pub struct JournalAudit<'a> {
    /// The daemon's rotating JSONL audit log.
    pub audit: &'a mut Audit,
    /// The journal project directory the events belong to.
    pub project_dir: PathBuf,
}

impl JournalAudit<'_> {
    /// Record one journal event.
    ///
    /// This is the compact entry point: it carries the fields every caller
    /// has. Use [`log_with`](Self::log_with) for model, hash, and guard
    /// details.
    pub fn log(
        &mut self,
        ts: &str,
        event: JournalEvent,
        thread: Option<&str>,
        note: &str,
        added: usize,
        removed: usize,
    ) -> Result<()> {
        let detail = JournalDetail {
            added,
            removed,
            ..JournalDetail::default()
        };
        self.log_with(ts, event, thread, note, &detail)
    }

    /// Record one journal event with optional detail fields.
    ///
    /// The JSONL record is written first; the `AUDIT.md` bullet is appended
    /// only after it succeeds, so a Markdown failure never hides a machine
    /// record. Either failure is returned to the caller, which may log it.
    pub fn log_with(
        &mut self,
        ts: &str,
        event: JournalEvent,
        thread: Option<&str>,
        note: &str,
        detail: &JournalDetail,
    ) -> Result<()> {
        self.check_project_dir()?;
        let ts = one_line(ts);
        let note = one_line(note);
        let record = self.record(&ts, event, thread, &note, detail)?;
        self.audit.log(&record)?;
        let line = self.markdown_line(&ts, event, thread, &note, detail);
        self.append_markdown(&line)
    }

    /// Require the project directory to be a real directory, never a symlink
    /// (design §12), before anything is written for the event.
    fn check_project_dir(&self) -> Result<()> {
        let path = &self.project_dir;
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("reading metadata of {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            bail!(
                "refusing symlinked journal project directory {}",
                path.display()
            );
        }
        if !metadata.is_dir() {
            bail!("journal project path {} is not a directory", path.display());
        }
        Ok(())
    }

    /// The project slug, derived from the project directory name.
    fn project(&self) -> Result<String> {
        self.project_dir
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .map(one_line)
            .ok_or_else(|| {
                anyhow!(
                    "journal project directory {} has no usable name",
                    self.project_dir.display()
                )
            })
    }

    /// Build the one JSON object appended to `audit.jsonl`.
    fn record(
        &self,
        ts: &str,
        event: JournalEvent,
        thread: Option<&str>,
        note: &str,
        detail: &JournalDetail,
    ) -> Result<serde_json::Value> {
        let mut fields = serde_json::Map::new();
        fields.insert("ts".into(), serde_json::json!(ts));
        fields.insert("kind".into(), serde_json::json!(event.kind()));
        fields.insert("event".into(), serde_json::json!(event.as_str()));
        fields.insert("project".into(), serde_json::json!(self.project()?));
        fields.insert("note".into(), serde_json::json!(note));
        if let Some(thread) = thread {
            fields.insert("thread".into(), serde_json::json!(one_line(thread)));
        }
        if event.is_update() {
            fields.insert("added".into(), serde_json::json!(detail.added));
            fields.insert("removed".into(), serde_json::json!(detail.removed));
        }
        for (key, value) in [
            ("model", &detail.model),
            ("prompt_version", &detail.prompt_version),
            ("mail_id_hash", &detail.mail_id_hash),
            ("content_hash_before", &detail.content_hash_before),
            ("content_hash_after", &detail.content_hash_after),
            ("guard", &detail.guard),
            ("pending_id", &detail.pending_id),
            ("path", &detail.path),
            ("snapshot", &detail.snapshot),
            ("document", &detail.document),
            ("sha", &detail.sha),
            ("mime", &detail.mime),
            ("extractor", &detail.extractor),
            ("error", &detail.error),
        ] {
            if let Some(value) = value {
                fields.insert(key.into(), serde_json::json!(one_line(value)));
            }
        }
        if let Some(version) = detail.version {
            fields.insert("version".into(), serde_json::json!(version));
        }
        if let Some(size) = detail.size {
            fields.insert("size".into(), serde_json::json!(size));
        }
        if let Some(chars) = detail.text_chars {
            fields.insert("text_chars".into(), serde_json::json!(chars));
        }
        if let Some(count) = detail.links_extracted {
            fields.insert("links_extracted".into(), serde_json::json!(count));
        }
        if let Some(count) = detail.links_selected {
            fields.insert("links_selected".into(), serde_json::json!(count));
        }
        if detail.forced {
            fields.insert("forced".into(), serde_json::json!(true));
        }
        if let Some(source) = detail.decision_source {
            fields.insert("decision_source".into(), serde_json::json!(source.as_str()));
        }
        Ok(serde_json::Value::Object(fields))
    }

    /// Render the single `AUDIT.md` bullet for an event (design §9).
    fn markdown_line(
        &self,
        ts: &str,
        event: JournalEvent,
        thread: Option<&str>,
        note: &str,
        detail: &JournalDetail,
    ) -> String {
        let mut line = format!("- {ts} — {}", event.phrase());
        if let Some(thread) = thread {
            line.push_str(&format!(" — thread {}", inline_code(thread)));
        }
        if let Some(hash) = &detail.mail_id_hash {
            line.push_str(&format!(" — mail {}", inline_code(hash)));
        }
        if let Some(id) = &detail.pending_id {
            line.push_str(&format!(" — pending {}", inline_code(id)));
        }
        if event.is_attachment() {
            if let Some(document) = &detail.document {
                line.push_str(&format!(" — document {}", inline_code(document)));
            }
            if let Some(version) = detail.version {
                line.push_str(&format!(" — v{version}"));
            }
            if let Some(sha) = &detail.sha {
                line.push_str(&format!(" — sha {}", inline_code(sha)));
            }
            if let Some(size) = detail.size {
                line.push_str(&format!(" — {}", human_size(size)));
            }
            if let Some(mime) = &detail.mime {
                line.push_str(&format!(" — mime {}", inline_code(mime)));
            }
        }
        if let Some(path) = &detail.path {
            line.push_str(&format!(" — {}", inline_code(path)));
        }
        if let Some(snapshot) = &detail.snapshot {
            line.push_str(&format!(" — snapshot {}", inline_code(snapshot)));
        }
        if event.is_attachment() {
            if let Some(chars) = detail.text_chars {
                line.push_str(&format!(" — {chars} chars"));
            }
            if let Some(extractor) = &detail.extractor {
                line.push_str(&format!(" — extractor {}", inline_code(extractor)));
            }
            if let Some(error) = &detail.error {
                line.push_str(&format!(" — error {}", inline_code(error)));
            }
        }
        if event.is_update() {
            line.push_str(&format!(" — +{}/−{}", detail.added, detail.removed));
        }
        if let Some(guard) = &detail.guard
            && event == JournalEvent::GuardTripped
        {
            line.push_str(&format!(" — guard {}", inline_code(guard)));
        }
        if event.is_link() {
            if let Some(count) = detail.links_extracted {
                line.push_str(&format!(" — extracted {count}"));
            }
            if let Some(count) = detail.links_selected {
                line.push_str(&format!(" — selected {count}"));
            }
        }
        if detail.forced {
            line.push_str(" — forced");
        }
        if !note.is_empty() {
            line.push_str(&format!(" — \"{note}\""));
        }
        line
    }

    /// Append one bullet to `<project>/AUDIT.md`, creating it `0600`.
    ///
    /// The file is only ever opened for append; existing content is never
    /// rewritten or truncated. A symlinked `AUDIT.md` is refused.
    fn append_markdown(&self, line: &str) -> Result<()> {
        let path = self.project_dir.join(AUDIT_MD);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!("refusing symlinked journal audit file {}", path.display());
                }
                if metadata.is_dir() {
                    bail!("journal audit path {} is a directory", path.display());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
            }
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("opening journal audit file {}", path.display()))?;
        set_0600(&file, &path)?;
        writeln!(file, "{line}")
            .with_context(|| format!("appending to journal audit file {}", path.display()))?;
        file.flush()
            .with_context(|| format!("flushing journal audit file {}", path.display()))
    }
}

/// Render a byte count in the `AUDIT.md` human-readable unit.
pub(crate) fn human_size(size: u64) -> String {
    if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        format!("{} KiB", size / 1024)
    } else {
        format!("{} MiB", size / (1024 * 1024))
    }
}

/// Collapse `text` to one line and cap it at [`TEXT_LIMIT`] characters.
///
/// Control characters (including newlines and tabs) become spaces, runs of
/// spaces collapse, and an over-long text is cut with an ellipsis.
fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut after_space = false;
    for character in text.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if character == ' ' {
            if after_space {
                continue;
            }
            after_space = true;
        } else {
            after_space = false;
        }
        out.push(character);
    }
    let trimmed = out.trim();
    if trimmed.chars().count() <= TEXT_LIMIT {
        return trimmed.to_string();
    }
    let mut capped: String = trimmed.chars().take(TEXT_LIMIT - 1).collect();
    capped.push('…');
    capped
}

/// A backtick-quoted, one-line Markdown code span; backticks are replaced so
/// a crafted field cannot open a code span.
fn inline_code(text: &str) -> String {
    let text = one_line(text).replace('`', "'");
    format!("`{text}`")
}

/// Set `file` to mode `0600`.
#[cfg(unix)]
fn set_0600(file: &fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting 0600 on {}", path.display()))
}

#[cfg(not(unix))]
fn set_0600(_file: &fs::File, _path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::*;

    /// A temp root containing a project directory.
    fn project(name: &str) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(name);
        fs::create_dir(&dir).unwrap();
        (tmp, dir)
    }

    fn read_jsonl(path: &Path) -> Vec<serde_json::Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn read_markdown(dir: &Path) -> String {
        fs::read_to_string(dir.join("AUDIT.md")).unwrap()
    }

    /// Every key a record may carry; anything else (bodies, URLs, contents)
    /// is a privacy leak (design §9).
    const ALLOWED_KEYS: &[&str] = &[
        "ts",
        "kind",
        "event",
        "project",
        "thread",
        "added",
        "removed",
        "note",
        "model",
        "prompt_version",
        "mail_id_hash",
        "content_hash_before",
        "content_hash_after",
        "guard",
        "decision_source",
        "pending_id",
        "path",
        "snapshot",
        "document",
        "version",
        "sha",
        "mime",
        "size",
        "text_chars",
        "extractor",
        "error",
        "links_extracted",
        "links_selected",
    ];

    fn assert_only_allowed_keys(record: &serde_json::Value) {
        for key in record.as_object().unwrap().keys() {
            assert!(
                ALLOWED_KEYS.contains(&key.as_str()),
                "unexpected audit key {key:?} in {record}"
            );
        }
    }

    #[test]
    fn accepted_update_writes_jsonl_record_and_markdown_bullet() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                Some("imap-timeouts"),
                "merged two mails",
                12,
                3,
            )
            .unwrap();

        let records = read_jsonl(&path);
        assert_eq!(records.len(), 1, "one JSONL record per event");
        let record = &records[0];
        assert_only_allowed_keys(record);
        assert_eq!(record["kind"], "journal.update");
        assert_eq!(record["event"], "accepted");
        assert_eq!(record["ts"], "2026-11-28T14:03:12Z");
        assert_eq!(record["project"], "alpha");
        assert_eq!(record["thread"], "imap-timeouts");
        assert_eq!(record["added"], 12);
        assert_eq!(record["removed"], 3);
        assert_eq!(record["note"], "merged two mails");

        let markdown = read_markdown(&dir);
        assert_eq!(markdown.lines().count(), 1);
        assert_eq!(
            markdown,
            "- 2026-11-28T14:03:12Z — update accepted — thread `imap-timeouts` — +12/−3 — \"merged two mails\"\n"
        );
    }

    #[test]
    fn guard_trip_is_a_journal_update_event() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        journal
            .log(
                "2026-11-28T14:07:40Z",
                JournalEvent::GuardTripped,
                Some("caldav-sync"),
                "summary lost required heading",
                0,
                0,
            )
            .unwrap();

        let records = read_jsonl(&path);
        assert_eq!(records[0]["kind"], "journal.update");
        assert_eq!(records[0]["event"], "guard_tripped");
        assert_eq!(records[0]["project"], "alpha");
        assert_eq!(records[0]["thread"], "caldav-sync");

        let markdown = read_markdown(&dir);
        assert_eq!(
            markdown,
            "- 2026-11-28T14:07:40Z — guard tripped — thread `caldav-sync` — +0/−0 — \"summary lost required heading\"\n"
        );
    }

    #[test]
    fn guard_reason_is_rendered_in_the_markdown_line() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let detail = JournalDetail {
            guard: Some("missing required heading `## Log`".into()),
            ..JournalDetail::default()
        };

        journal
            .log_with(
                "2026-11-28T14:07:40Z",
                JournalEvent::GuardTripped,
                Some("caldav-sync"),
                "model note",
                &detail,
            )
            .unwrap();

        let markdown = read_markdown(&dir);
        assert!(
            markdown.contains("guard `missing required heading '## Log'`"),
            "{markdown}"
        );
        assert!(markdown.contains("model note"), "{markdown}");
        assert_eq!(
            read_jsonl(&path)[0]["guard"],
            "missing required heading `## Log`"
        );
    }

    #[test]
    fn every_event_maps_to_its_kind_and_event_name() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let cases = [
            (JournalEvent::UpdateAccepted, "journal.update", "accepted"),
            (
                JournalEvent::GuardTripped,
                "journal.update",
                "guard_tripped",
            ),
            (JournalEvent::ReviewAccepted, "journal.review", "accept"),
            (JournalEvent::ReviewRejected, "journal.review", "reject"),
            (JournalEvent::Undo, "journal.undo", "undo"),
            (JournalEvent::Reindex, "journal.reindex", "reindex"),
            (JournalEvent::Error, "journal.error", "error"),
        ];
        for (event, kind, name) in cases {
            journal
                .log("2026-11-28T15:00:00Z", event, None, "", 0, 0)
                .unwrap();
            let records = read_jsonl(&path);
            let record = records.last().unwrap();
            assert_only_allowed_keys(record);
            assert_eq!(record["kind"], kind, "kind for {event:?}");
            assert_eq!(record["event"], name, "event for {event:?}");
            if event.is_update() {
                assert_eq!(record["added"], 0);
                assert_eq!(record["removed"], 0);
            } else {
                assert!(record.get("added").is_none(), "{event:?} has counts");
                assert!(record.get("removed").is_none(), "{event:?} has counts");
            }
        }

        // One bullet per event, in order, with no dangling separator.
        let markdown = read_markdown(&dir);
        let lines: Vec<&str> = markdown.lines().collect();
        assert_eq!(lines.len(), 7);
        assert_eq!(lines[2], "- 2026-11-28T15:00:00Z — review accepted");
        assert_eq!(lines[4], "- 2026-11-28T15:00:00Z — undo");
        assert_eq!(lines[5], "- 2026-11-28T15:00:00Z — reindex");
        assert_eq!(lines[6], "- 2026-11-28T15:00:00Z — error");
    }

    #[test]
    fn detail_fields_reach_jsonl_and_mail_hash_reaches_markdown() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let detail = JournalDetail {
            added: 5,
            removed: 1,
            model: Some("qwen3:32b".into()),
            prompt_version: Some("2026-11-28".into()),
            mail_id_hash: Some("ab12cd34ef567890".into()),
            content_hash_before: Some("aa11".into()),
            content_hash_after: Some("bb22".into()),
            guard: Some("passed".into()),
            decision_source: Some(DecisionSource::Auto),
            ..JournalDetail::default()
        };

        journal
            .log_with(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                Some("imap-timeouts"),
                "",
                &detail,
            )
            .unwrap();

        let records = read_jsonl(&path);
        let record = &records[0];
        assert_only_allowed_keys(record);
        assert_eq!(record["model"], "qwen3:32b");
        assert_eq!(record["prompt_version"], "2026-11-28");
        assert_eq!(record["mail_id_hash"], "ab12cd34ef567890");
        assert_eq!(record["content_hash_before"], "aa11");
        assert_eq!(record["content_hash_after"], "bb22");
        assert_eq!(record["guard"], "passed");
        assert_eq!(record["decision_source"], "auto");
        assert_eq!(record["added"], 5);
        assert_eq!(record["removed"], 1);

        let markdown = read_markdown(&dir);
        assert!(
            markdown.contains("mail `ab12cd34ef567890`"),
            "markdown missing mail hash: {markdown}"
        );
        assert!(markdown.contains("+5/−1"), "{markdown}");
    }

    #[test]
    fn absent_details_are_omitted_not_null() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                None,
                "",
                1,
                0,
            )
            .unwrap();

        let records = read_jsonl(&path);
        let record = &records[0];
        for key in [
            "thread",
            "model",
            "prompt_version",
            "mail_id_hash",
            "content_hash_before",
            "content_hash_after",
            "guard",
            "decision_source",
            "pending_id",
            "path",
            "snapshot",
            "document",
            "version",
            "sha",
            "mime",
            "size",
            "text_chars",
            "extractor",
            "error",
        ] {
            assert!(
                record.get(key).is_none(),
                "absent detail {key:?} was written: {record}"
            );
        }
    }

    #[test]
    fn review_undo_and_error_details_are_rendered() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        journal
            .log_with(
                "2026-11-28T14:08:00Z",
                JournalEvent::ReviewAccepted,
                None,
                "applied after re-validation",
                &JournalDetail {
                    pending_id: Some("caldav-sync-1".into()),
                    decision_source: Some(DecisionSource::Cli),
                    ..JournalDetail::default()
                },
            )
            .unwrap();
        journal
            .log_with(
                "2026-11-28T14:09:00Z",
                JournalEvent::Undo,
                Some("imap-timeouts"),
                "",
                &JournalDetail {
                    path: Some("threads/imap-timeouts.md".into()),
                    snapshot: Some(
                        "history/20261128T140812.000000000Z/threads/imap-timeouts.md".into(),
                    ),
                    ..JournalDetail::default()
                },
            )
            .unwrap();

        let records = read_jsonl(&path);
        assert_eq!(records[0]["kind"], "journal.review");
        assert_eq!(records[0]["event"], "accept");
        assert_eq!(records[0]["pending_id"], "caldav-sync-1");
        assert_eq!(records[0]["decision_source"], "cli");
        assert_eq!(records[1]["kind"], "journal.undo");
        assert_eq!(records[1]["path"], "threads/imap-timeouts.md");
        assert_eq!(
            records[1]["snapshot"],
            "history/20261128T140812.000000000Z/threads/imap-timeouts.md"
        );

        let markdown = read_markdown(&dir);
        let lines: Vec<&str> = markdown.lines().collect();
        assert_eq!(
            lines[0],
            "- 2026-11-28T14:08:00Z — review accepted — pending `caldav-sync-1` — \"applied after re-validation\""
        );
        assert!(lines[1].contains("— undo — thread `imap-timeouts` — `threads/imap-timeouts.md` — snapshot `history/20261128T140812.000000000Z/threads/imap-timeouts.md`"), "{}", lines[1]);
    }

    #[test]
    fn audit_md_is_append_only_and_always_0600() {
        let (tmp, dir) = project("alpha");
        let md_path = dir.join("AUDIT.md");
        fs::write(&md_path, "- 2026-11-01T00:00:00Z — added by hand\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&md_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                Some("imap-timeouts"),
                "first",
                1,
                0,
            )
            .unwrap();
        journal
            .log(
                "2026-11-28T14:07:40Z",
                JournalEvent::GuardTripped,
                Some("caldav-sync"),
                "second",
                0,
                0,
            )
            .unwrap();

        let markdown = read_markdown(&dir);
        let lines: Vec<&str> = markdown.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "pre-existing content must be kept: {markdown}"
        );
        assert_eq!(lines[0], "- 2026-11-01T00:00:00Z — added by hand");
        assert!(lines[1].contains("update accepted"));
        assert!(lines[2].contains("guard tripped"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&md_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "AUDIT.md must be private");
        }
    }

    #[test]
    fn note_is_sanitized_to_one_line_and_capped() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let note = format!("first line\nsecond\tline\u{7} {}", "x".repeat(400));

        journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                None,
                &note,
                1,
                0,
            )
            .unwrap();

        let records = read_jsonl(&path);
        let stored = records[0]["note"].as_str().unwrap();
        assert!(!stored.contains('\n'), "note kept a newline: {stored:?}");
        assert!(
            !stored.chars().any(char::is_control),
            "note kept a control character: {stored:?}"
        );
        assert!(stored.starts_with("first line second line "), "{stored:?}");
        assert_eq!(stored.chars().count(), 200, "note must be capped");
        assert!(stored.ends_with('…'), "{stored:?}");

        let markdown = read_markdown(&dir);
        assert_eq!(markdown.lines().count(), 1, "{markdown:?}");
        assert_eq!(markdown.chars().filter(|c| *c == '\n').count(), 1);
    }

    #[test]
    fn audit_md_write_failure_is_returned_after_the_jsonl_record() {
        let (tmp, dir) = project("alpha");
        // A directory in the way makes the Markdown append fail.
        fs::create_dir(dir.join("AUDIT.md")).unwrap();
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        let err = journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                None,
                "x",
                1,
                0,
            )
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("AUDIT.md"),
            "error should name the file: {err:#}"
        );
        // The JSONL event precedes the Markdown bullet and survives.
        assert_eq!(read_jsonl(&path).len(), 1);
        // The caller may log the failure without panicking.
        let message = format!("journal audit failed: {err:#}");
        assert!(message.contains("journal audit failed"));
    }

    #[cfg(unix)]
    #[test]
    fn jsonl_write_failure_is_returned_without_touching_audit_md() {
        let (_root, dir) = project("alpha");
        let audit_dir = tempfile::tempdir().unwrap();
        let path = audit_dir.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        // Removing the log's parent makes `Audit::log` fail at stat time.
        fs::remove_dir_all(audit_dir.path()).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        let err = journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                None,
                "x",
                1,
                0,
            )
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("audit log"),
            "error should name the audit log: {err:#}"
        );
        assert!(
            !dir.join("AUDIT.md").exists(),
            "AUDIT.md must not be written when the JSONL record failed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_audit_md() {
        let (tmp, dir) = project("alpha");
        let target = tmp.path().join("elsewhere.md");
        fs::write(&target, "keep me\n").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("AUDIT.md")).unwrap();

        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        let err = journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                None,
                "x",
                1,
                0,
            )
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("symlink"),
            "error should refuse the symlink: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "keep me\n",
            "the symlink target must not be written"
        );
    }

    #[test]
    fn a_link_event_records_counts_without_urls() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let detail = JournalDetail {
            links_extracted: Some(7),
            links_selected: Some(2),
            mail_id_hash: Some("ab12cd34ef567890".into()),
            ..JournalDetail::default()
        };

        journal
            .log_with(
                "2026-12-02T10:00:00Z",
                JournalEvent::LinksRecorded,
                Some("2026-12-01-report"),
                "",
                &detail,
            )
            .unwrap();

        let record = &read_jsonl(&path)[0];
        assert_only_allowed_keys(record);
        assert_eq!(record["kind"], "journal.link");
        assert_eq!(record["event"], "recorded");
        assert_eq!(record["links_extracted"], 7);
        assert_eq!(record["links_selected"], 2);
        assert!(
            !record.to_string().contains("http"),
            "the audit record carries no URLs: {record}"
        );
        let markdown = read_markdown(&dir);
        assert!(markdown.contains("links recorded"), "{markdown}");
        assert!(markdown.contains("extracted 7"), "{markdown}");
        assert!(markdown.contains("selected 2"), "{markdown}");
        assert!(!markdown.contains("http"), "{markdown}");
    }

    #[test]
    fn every_attachment_event_is_a_journal_attachment() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let cases = [
            (JournalEvent::AttachmentStored, "stored"),
            (JournalEvent::AttachmentVersioned, "versioned"),
            (JournalEvent::AttachmentDuplicate, "duplicate"),
            (JournalEvent::AttachmentUnfiled, "unfiled"),
            (JournalEvent::AttachmentFiled, "filed"),
            (JournalEvent::AttachmentExtracted, "extracted"),
            (JournalEvent::AttachmentExtractFailed, "extract_failed"),
        ];

        for (event, name) in cases {
            journal
                .log(
                    "2026-12-02T10:00:00Z",
                    event,
                    Some("2026-12-01-report"),
                    "",
                    0,
                    0,
                )
                .unwrap();
            let records = read_jsonl(&path);
            let record = records.last().unwrap();
            assert_only_allowed_keys(record);
            assert_eq!(record["kind"], "journal.attachment", "kind for {event:?}");
            assert_eq!(record["event"], name, "event for {event:?}");
            assert_eq!(record["thread"], "2026-12-01-report");
            assert!(
                record.get("added").is_none(),
                "{event:?} must not carry update counts"
            );
            assert!(
                record.get("removed").is_none(),
                "{event:?} must not carry update counts"
            );
        }

        let markdown = read_markdown(&dir);
        let lines: Vec<&str> = markdown.lines().collect();
        assert_eq!(lines.len(), 7, "{markdown}");
        for (line, phrase) in lines.iter().zip([
            "attachment stored",
            "attachment versioned",
            "attachment duplicate",
            "attachment unfiled",
            "attachment filed",
            "attachment extracted",
            "attachment extract failed",
        ]) {
            assert!(line.contains(phrase), "missing {phrase:?} in {line:?}");
        }
    }

    #[test]
    fn attachment_details_reach_jsonl_and_markdown_without_content() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let detail = JournalDetail {
            document: Some("report".into()),
            version: Some(2),
            sha: Some("9f86d081884c7d659a2feaa0c55ad015".into()),
            mime: Some("application/pdf".into()),
            size: Some(86_016),
            path: Some("attachments/2026-12-01-report/report/v2-report.pdf".into()),
            ..JournalDetail::default()
        };

        journal
            .log_with(
                "2026-12-02T10:00:00Z",
                JournalEvent::AttachmentVersioned,
                Some("2026-12-01-report"),
                "filed after accept",
                &detail,
            )
            .unwrap();

        let record = &read_jsonl(&path)[0];
        assert_only_allowed_keys(record);
        assert_eq!(record["kind"], "journal.attachment");
        assert_eq!(record["event"], "versioned");
        assert_eq!(record["document"], "report");
        assert_eq!(record["version"], 2);
        assert_eq!(record["sha"], "9f86d081884c7d659a2feaa0c55ad015");
        assert_eq!(record["mime"], "application/pdf");
        assert_eq!(record["size"], 86_016);
        assert_eq!(
            record["path"],
            "attachments/2026-12-01-report/report/v2-report.pdf"
        );

        let markdown = read_markdown(&dir);
        assert!(markdown.contains("attachment versioned"), "{markdown}");
        assert!(
            markdown.contains("thread `2026-12-01-report`"),
            "{markdown}"
        );
        assert!(markdown.contains("document `report`"), "{markdown}");
        assert!(markdown.contains("v2"), "{markdown}");
        assert!(
            markdown.contains("sha `9f86d081884c7d659a2feaa0c55ad015`"),
            "{markdown}"
        );
        assert!(markdown.contains("84 KiB"), "{markdown}");
        assert!(markdown.contains("mime `application/pdf`"), "{markdown}");
        assert!(
            markdown.contains("`attachments/2026-12-01-report/report/v2-report.pdf`"),
            "{markdown}"
        );
        assert!(markdown.contains("filed after accept"), "{markdown}");
        // No attachment content, only metadata.
        for forbidden in ["text", "excerpt", "content", "bytes"] {
            assert!(
                record.get(forbidden).is_none(),
                "record leaked {forbidden:?}: {record}"
            );
        }
    }

    #[test]
    fn extracted_event_records_the_sidecar_path_and_text_char_count() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let detail = JournalDetail {
            document: Some("report".into()),
            version: Some(1),
            path: Some("attachments/2026-12-01-report/report/v1-report.pdf.txt".into()),
            text_chars: Some(4_321),
            extractor: Some("pdftotext".into()),
            ..JournalDetail::default()
        };

        journal
            .log_with(
                "2026-12-02T10:00:01Z",
                JournalEvent::AttachmentExtracted,
                Some("2026-12-01-report"),
                "",
                &detail,
            )
            .unwrap();

        let record = &read_jsonl(&path)[0];
        assert_eq!(record["event"], "extracted");
        assert_eq!(
            record["path"],
            "attachments/2026-12-01-report/report/v1-report.pdf.txt"
        );
        assert_eq!(record["text_chars"], 4_321);
        assert_eq!(record["extractor"], "pdftotext");
        assert!(
            record.get("text").is_none(),
            "only the character count may be recorded"
        );

        let markdown = read_markdown(&dir);
        assert!(markdown.contains("attachment extracted"), "{markdown}");
        assert!(markdown.contains("4321 chars"), "{markdown}");
        assert!(markdown.contains("extractor `pdftotext`"), "{markdown}");
        assert!(
            markdown.contains("`attachments/2026-12-01-report/report/v1-report.pdf.txt`"),
            "{markdown}"
        );
    }

    #[test]
    fn extract_failure_is_recorded_as_a_single_sanitized_line() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };
        let detail = JournalDetail {
            document: Some("report".into()),
            mime: Some("application/pdf".into()),
            extractor: Some("pdftotext".into()),
            error: Some("pdftotext failed: first line\nsecond\tline".into()),
            ..JournalDetail::default()
        };

        journal
            .log_with(
                "2026-12-02T10:00:02Z",
                JournalEvent::AttachmentExtractFailed,
                Some("2026-12-01-report"),
                "",
                &detail,
            )
            .unwrap();

        let record = &read_jsonl(&path)[0];
        assert_eq!(record["event"], "extract_failed");
        assert_eq!(record["error"], "pdftotext failed: first line second line");
        assert_eq!(record["extractor"], "pdftotext");

        let markdown = read_markdown(&dir);
        assert_eq!(markdown.lines().count(), 1, "{markdown:?}");
        assert!(markdown.contains("attachment extract failed"), "{markdown}");
        assert!(
            markdown.contains("error `pdftotext failed: first line second line`"),
            "{markdown}"
        );
    }

    #[test]
    fn attachment_size_renders_human_readable_units() {
        let (tmp, dir) = project("alpha");
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: dir.clone(),
        };

        for (size, expected) in [
            (9_u64, "9 B"),
            (1_024, "1 KiB"),
            (86_016, "84 KiB"),
            (3 * 1_024 * 1_024, "3 MiB"),
        ] {
            journal
                .log_with(
                    "2026-12-02T10:00:00Z",
                    JournalEvent::AttachmentFiled,
                    Some("t"),
                    "",
                    &JournalDetail {
                        size: Some(size),
                        ..JournalDetail::default()
                    },
                )
                .unwrap();
            let markdown = read_markdown(&dir);
            assert!(
                markdown.lines().last().unwrap().contains(expected),
                "size {size} did not render as {expected}: {markdown}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_project_directory_before_any_write() {
        let (tmp, _unused) = project("alpha");
        let real = tmp.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = tmp.path().join("linked");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100_000, 2).unwrap();
        let mut journal = JournalAudit {
            audit: &mut audit,
            project_dir: link,
        };

        let err = journal
            .log(
                "2026-11-28T14:03:12Z",
                JournalEvent::UpdateAccepted,
                None,
                "x",
                1,
                0,
            )
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("symlink"),
            "error should refuse the symlinked project: {err:#}"
        );
        assert!(
            read_jsonl(&path).is_empty(),
            "no JSONL record may precede the refusal"
        );
        assert!(
            !real.join("AUDIT.md").exists(),
            "nothing may be written through the link"
        );
    }
}
