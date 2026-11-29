//! `krantz journal …`: inspect and review project journals (design §10).
//!
//! The road rules are the same as the daemon's: the journal root is resolved
//! from `[journal] root`, discovery failures are fatal, and a disabled journal
//! is a clear error. Read-only verbs (`list`, `show`, `pending`, `diff`,
//! `history`, `audit`) never write anything.
//!
//! `accept` and `reject` go through [`JournalService`], so re-validation and
//! the `journal.review` audit are shared with the daemon and a rejection has
//! no free file-level path. The service is built with a review-only model:
//! resolving a queue never calls an LLM, so no endpoint or API key is needed.
//!
//! `undo` and `reindex` use the store directly. `undo <project>` restores
//! `SUMMARY.md`; `undo <project> <thread>` restores that thread file. Both are
//! audited as `journal.undo`/`journal.reindex`.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use sha2::Digest;

use crate::audit::Audit;
use crate::config::Config;
use crate::daemon::{AUDIT_GENERATIONS, AUDIT_MAX_BYTES};
use crate::journal::attach::store::{
    list_unfiled, project_base, read_document_versions, read_thread_documents, validate_thread,
};
use crate::journal::attach::{
    AttachmentData, AttachmentSource, extract_text, file_attachment, is_storable, safe_name,
    write_attachment_indexes,
};
use crate::journal::audit::{JournalAudit, JournalDetail, JournalEvent, human_size};
use crate::journal::guard::is_safe_thread_id;
use crate::journal::links::{read_link_records, selected_links};
use crate::journal::{
    JournalRegistry, JournalService, JournalStore, Project, ThreadStatus, UpdateOutcome,
    list_pending, read_pending,
};
use crate::paths::Paths;

use super::{JournalCmd, now_rfc3339};

/// Lines of `AUDIT.md` printed by `journal audit`.
const AUDIT_TAIL_LINES: usize = 20;
/// Characters of extracted attachment text printed by `journal attachment`.
const EXCERPT_CHARS: usize = 2_000;

const SUMMARY: &str = "SUMMARY.md";
const INDEX: &str = "INDEX.md";
const AUDIT_MD: &str = "AUDIT.md";
const THREADS_DIR: &str = "threads";

/// Run one `krantz journal` verb.
pub fn journal(paths: &Paths, cmd: JournalCmd) -> Result<()> {
    let ctx = open(paths)?;
    match cmd {
        JournalCmd::List => list(&ctx),
        JournalCmd::Show { project, thread } => show(&ctx, &project, thread.as_deref()),
        JournalCmd::Pending { project } => pending(&ctx, project.as_deref()),
        JournalCmd::Diff { project, id } => diff(&ctx, &project, &id),
        JournalCmd::Accept { project, id, force } => accept(paths, &ctx, &project, &id, force),
        JournalCmd::Reject { project, id } => reject(paths, &ctx, &project, &id),
        JournalCmd::History { project, thread } => history(&ctx, &project, thread.as_deref()),
        JournalCmd::Attachments {
            project,
            thread,
            unfiled,
        } => attachments(&ctx, &project, thread.as_deref(), unfiled),
        JournalCmd::Attachment {
            project,
            document,
            version,
        } => attachment(&ctx, &project, &document, version),
        JournalCmd::Attach {
            project,
            file,
            thread,
        } => attach(paths, &ctx, &project, &file, &thread),
        JournalCmd::Links {
            project,
            all,
            thread,
        } => links(&ctx, &project, all, thread.as_deref()),
        JournalCmd::Undo { project, thread } => undo(paths, &ctx, &project, thread.as_deref()),
        JournalCmd::Audit { project } => audit(&ctx, &project),
        JournalCmd::Reindex { project } => reindex(paths, &ctx, project.as_deref()),
    }
}

/// The journal context shared by every verb: the config, the discovered
/// projects, and the store rooted exactly as the daemon roots it.
struct JournalCtx {
    cfg: Config,
    registry: JournalRegistry,
    store: JournalStore,
}

/// Load the config and require an enabled journal with a discoverable root.
fn open(paths: &Paths) -> Result<JournalCtx> {
    let cfg = Config::load(&paths.config_file)
        .with_context(|| format!("loading configuration from {}", paths.config_file.display()))?;
    if !cfg.journal.enabled {
        bail!(
            "the journal is disabled; set [journal] enabled = true in {}",
            paths.config_file.display()
        );
    }
    let root = paths
        .journal_root(&cfg.journal)
        .context("resolving journal.root")?;
    let registry = JournalRegistry::discover(&root)
        .with_context(|| format!("discovering journal projects under {}", root.display()))?;
    let store = JournalStore::new(root);
    Ok(JournalCtx {
        cfg,
        registry,
        store,
    })
}

impl JournalCtx {
    /// A known project, including a disabled one.
    fn project(&self, slug: &str) -> Result<&Project> {
        self.registry
            .get(slug)
            .ok_or_else(|| anyhow!("unknown journal project {slug:?}"))
    }

    /// A review-only service: no model, no network.
    fn service(&self, paths: &Paths) -> Result<JournalService> {
        let audit = Audit::open(&paths.audit_file, AUDIT_MAX_BYTES, AUDIT_GENERATIONS)
            .with_context(|| format!("opening audit log {}", paths.audit_file.display()))?;
        Ok(JournalService::for_review(
            self.registry.clone(),
            self.store.clone(),
            self.cfg.journal.clone(),
            audit,
        ))
    }
}

/// `journal list`: one line per project with its open-thread and pending
/// counts; disabled projects are marked.
fn list(ctx: &JournalCtx) -> Result<()> {
    for project in ctx.registry.projects.values() {
        let threads = ctx.store.threads(&project.slug)?;
        let open = threads
            .iter()
            .filter(|thread| thread.status != ThreadStatus::Done)
            .count();
        let pending = list_pending(&project.dir)?.len();
        let disabled = if project.enabled { "" } else { "  (disabled)" };
        println!(
            "{}  {}  open: {open}  pending: {pending}{disabled}",
            project.slug, project.name
        );
    }
    println!("{} project(s)", ctx.registry.projects.len());
    Ok(())
}

/// `journal show <project> [thread]`: a thread's Markdown, or the summary,
/// generated index, and thread list.
fn show(ctx: &JournalCtx, slug: &str, thread: Option<&str>) -> Result<()> {
    let project = ctx.project(slug)?;
    if let Some(id) = thread {
        validate_thread_id(id)?;
        let threads = ctx.store.threads(slug)?;
        let meta = threads
            .iter()
            .find(|meta| meta.id == id)
            .ok_or_else(|| anyhow!("unknown journal thread {id:?} in project {slug:?}"))?;
        print!("{}", meta.markdown);
        return Ok(());
    }

    println!("=== summary ===");
    let summary = ctx.store.read_summary(slug)?;
    if summary.trim().is_empty() {
        println!("(no SUMMARY.md)");
    } else {
        print!("{summary}");
        if !summary.ends_with('\n') {
            println!();
        }
    }

    println!("=== index ===");
    match read_journal_file(project, INDEX)? {
        Some(text) => {
            print!("{text}");
            if !text.ends_with('\n') {
                println!();
            }
        }
        None => println!("(no INDEX.md)"),
    }

    println!("=== threads ===");
    let threads = ctx.store.threads(slug)?;
    if threads.is_empty() {
        println!("(no threads)");
    }
    for thread in threads {
        println!("{}  {}  {}", thread.id, thread.status, thread.title);
    }
    Ok(())
}

/// `journal pending [project]`: guard-tripped proposals with their creation
/// time and reason.
fn pending(ctx: &JournalCtx, slug: Option<&str>) -> Result<()> {
    let projects: Vec<&Project> = match slug {
        Some(slug) => vec![ctx.project(slug)?],
        None => ctx.registry.projects.values().collect(),
    };
    let mut total = 0usize;
    for project in projects {
        for proposal in list_pending(&project.dir)? {
            println!(
                "{}  {}  {}  {}",
                proposal.id, project.slug, proposal.created_at, proposal.reason
            );
            total += 1;
        }
    }
    println!("{total} pending proposal(s)");
    Ok(())
}

/// `journal diff <project> <id>`: the stored unified diff of one proposal.
fn diff(ctx: &JournalCtx, slug: &str, id: &str) -> Result<()> {
    let project = ctx.project(slug)?;
    // `read_pending` validates the id, the stored JSON, and that the proposal
    // exists and belongs to this project directory.
    let _ = read_pending(&project.dir, id)?;
    let path = project.dir.join("pending").join(format!("{id}.diff"));
    let text = match read_checked_file(&path) {
        Ok(text) => text,
        Err(err) if is_not_found(&err) => bail!("no diff for pending proposal {id:?}"),
        Err(err) => return Err(err),
    };
    print!("{text}");
    if !text.ends_with('\n') {
        println!();
    }
    Ok(())
}

/// `journal accept <project> <id> [--force]`: re-validate and apply a
/// proposal through the audited service path.
fn accept(paths: &Paths, ctx: &JournalCtx, slug: &str, id: &str, force: bool) -> Result<()> {
    let project = ctx.project(slug)?;
    let mut service = ctx.service(paths)?;
    let now = now_rfc3339();
    match service.accept_pending(&project.dir, id, &now, force)? {
        UpdateOutcome::Applied { thread, new_thread } => {
            let kind = if new_thread { "new" } else { "existing" };
            let forced = if force { " (forced)" } else { "" };
            println!("accepted {id}: {kind} thread {thread}{forced}");
            Ok(())
        }
        UpdateOutcome::Queued { reason, .. } => {
            bail!("pending proposal {id:?} was queued instead of applied: {reason}")
        }
        UpdateOutcome::Failed => {
            bail!("applying pending proposal {id:?} failed; see the audit log for details")
        }
    }
}

/// `journal reject <project> <id>`: discard a proposal through the audited
/// service path, writing no journal file.
fn reject(paths: &Paths, ctx: &JournalCtx, slug: &str, id: &str) -> Result<()> {
    let project = ctx.project(slug)?;
    let mut service = ctx.service(paths)?;
    service.reject_pending(&project.dir, id, &now_rfc3339())?;
    println!("rejected {id}");
    Ok(())
}

/// `journal history <project> [thread]`: snapshot paths, oldest first.
fn history(ctx: &JournalCtx, slug: &str, thread: Option<&str>) -> Result<()> {
    let project = ctx.project(slug)?;
    require_thread(ctx, slug, thread)?;
    let rel = snapshot_rel(thread)?;
    let snapshots = ctx.store.history(slug, &rel)?;
    if snapshots.is_empty() {
        println!("no history for {}", rel.display());
        return Ok(());
    }
    for snapshot in snapshots {
        println!("{}", project_relative(project, &snapshot));
    }
    Ok(())
}

/// `journal undo <project> [thread]`: restore the latest snapshot of
/// `SUMMARY.md`, or of the named thread.
fn undo(paths: &Paths, ctx: &JournalCtx, slug: &str, thread: Option<&str>) -> Result<()> {
    let project = ctx.project(slug)?;
    require_thread(ctx, slug, thread)?;
    let rel = snapshot_rel(thread)?;
    let snapshot = ctx.store.undo(slug, &rel)?;
    // A restored thread can change status, deadlines, or next actions, so the
    // generated index must reflect the file again. A summary undo does not
    // affect the index.
    if thread.is_some()
        && let Err(err) = ctx.store.rebuild_index(project, &now_rfc3339())
    {
        log::warn!("journal index rebuild after undo failed: {err:#}");
    }
    let detail = JournalDetail {
        path: Some(rel.display().to_string()),
        snapshot: Some(project_relative(project, &snapshot)),
        ..JournalDetail::default()
    };
    let event = JournalEvent::Undo;
    let thread = thread.map(str::to_owned);
    if let Err(err) = audit_event(paths, project, event, thread.as_deref(), "", &detail) {
        log::warn!("journal undo audit failed: {err:#}");
    }
    println!(
        "restored {} from {}",
        rel.display(),
        project_relative(project, &snapshot)
    );
    Ok(())
}

/// `journal audit <project>`: the last [`AUDIT_TAIL_LINES`] lines of
/// `AUDIT.md`.
fn audit(ctx: &JournalCtx, slug: &str) -> Result<()> {
    let project = ctx.project(slug)?;
    let Some(text) = read_journal_file(project, AUDIT_MD)? else {
        println!("no audit entries for {slug}");
        return Ok(());
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(AUDIT_TAIL_LINES);
    for line in &lines[start..] {
        println!("{line}");
    }
    Ok(())
}

/// `journal reindex [project]`: rebuild generated indexes, for one project or
/// every discovered one.
fn reindex(paths: &Paths, ctx: &JournalCtx, slug: Option<&str>) -> Result<()> {
    let projects: Vec<&Project> = match slug {
        Some(slug) => vec![ctx.project(slug)?],
        None => ctx.registry.projects.values().collect(),
    };
    let now = now_rfc3339();
    for project in projects {
        ctx.store.rebuild_index(project, &now)?;
        if let Err(err) = audit_event(
            paths,
            project,
            JournalEvent::Reindex,
            None,
            "",
            &JournalDetail::default(),
        ) {
            log::warn!("journal reindex audit failed: {err:#}");
        }
        println!("reindexed {}", project.slug);
    }
    Ok(())
}

/// `journal attachments <project> [--thread <id>|--unfiled]`: filed documents
/// (latest version, count, size, date, path) or the bytes still staged.
fn attachments(ctx: &JournalCtx, slug: &str, thread: Option<&str>, unfiled: bool) -> Result<()> {
    let project = ctx.project(slug)?;
    let base = project_base(&ctx.store, project)?;
    if unfiled {
        let files = list_unfiled(&base)?;
        for file in &files {
            println!("{}  {}", file.path, human_size(file.size));
        }
        println!("{} unfiled file(s)", files.len());
        return Ok(());
    }

    let threads = ctx.store.threads(slug)?;
    if let Some(id) = thread {
        validate_thread_id(id)?;
        if !threads.iter().any(|meta| meta.id == id) {
            bail!("unknown journal thread {id:?} in project {slug:?}");
        }
    }

    let mut documents = 0usize;
    let mut groups = 0usize;
    for meta in &threads {
        if let Some(id) = thread
            && meta.id != id
        {
            continue;
        }
        let docs = read_thread_documents(&base, &meta.id)?;
        if docs.is_empty() {
            continue;
        }
        groups += 1;
        println!("=== {} — {} ===", meta.id, meta.title.trim());
        for doc in &docs {
            documents += 1;
            println!(
                "{}  v{}  versions: {}  {}  {}  attachments/{}/{}/{}",
                doc.document,
                doc.latest_version,
                doc.version_count,
                human_size(doc.latest_size),
                doc.latest_date,
                meta.id,
                doc.document,
                doc.latest_file,
            );
        }
    }
    println!("{documents} document(s) in {groups} thread(s)");
    Ok(())
}

/// `journal attachment <project> <document> <version>`: metadata plus the
/// stored text sidecar or an excerpt of it.
fn attachment(ctx: &JournalCtx, slug: &str, document: &str, version: u32) -> Result<()> {
    let project = ctx.project(slug)?;
    let base = project_base(&ctx.store, project)?;
    let threads = ctx.store.threads(slug)?;
    let mut matches = 0usize;

    for meta in &threads {
        let versions = read_document_versions(&base, &meta.id, document)
            .with_context(|| format!("reading document {document:?}"))?;
        let Some(versions) = versions else {
            continue;
        };
        let Some(info) = versions.iter().find(|info| info.version == version) else {
            continue;
        };
        if matches > 0 {
            println!();
        }
        matches += 1;
        println!("=== {} — {} ===", meta.id, meta.title.trim());
        println!("thread: {}", info.thread);
        println!("document: {}", info.document);
        println!("version: {}", info.version);
        println!("file: {}", info.file);
        println!("sha256: {}", info.sha256);
        println!("mime: {}", info.mime);
        println!("size: {}", human_size(info.size));
        println!("received: {}", info.received_at);
        println!("mail: {}", info.mail_id_hash);

        let sidecar = format!(
            "attachments/{}/{}/{}.txt",
            info.thread, info.document, info.file
        );
        match read_checked_file(&project.dir.join(&sidecar)) {
            Ok(text) => {
                println!("text: {sidecar}");
                println!("--- text ---");
                print_excerpt(&text);
            }
            Err(err) if is_not_found(&err) => {
                if info.text {
                    println!("text: not stored");
                } else {
                    println!("text: unavailable");
                }
            }
            Err(err) => return Err(err),
        }
    }

    if matches == 0 {
        bail!("no version {version} of document {document:?} in project {slug:?}");
    }
    Ok(())
}

/// Print the first [`EXCERPT_CHARS`] characters of an extracted sidecar.
fn print_excerpt(text: &str) {
    let total = text.chars().count();
    let shown: String = text.chars().take(EXCERPT_CHARS).collect();
    print!("{shown}");
    if !shown.ends_with('\n') {
        println!();
    }
    if total > EXCERPT_CHARS {
        println!("… ({total} chars total)");
    }
}

/// `journal attach <project> <file> --thread <id>`: file one local regular
/// file as an attachment, extract its text, rebuild the indexes, and audit it.
///
/// The store owns the path and name rules; this verb only reads the named
/// regular file (never a symlink), refuses a file over the configured cap and
/// an executable type, and never writes `state.json`.
fn attach(paths: &Paths, ctx: &JournalCtx, slug: &str, file: &Path, thread: &str) -> Result<()> {
    let project = ctx.project(slug)?;
    validate_thread(thread).with_context(|| format!("invalid journal thread {thread:?}"))?;
    let threads = ctx.store.threads(slug)?;
    if !threads.iter().any(|meta| meta.id == thread) {
        bail!("unknown journal thread {thread:?} in project {slug:?}");
    }

    let metadata = fs::symlink_metadata(file)
        .with_context(|| format!("reading attachment {}", file.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("refusing symlinked attachment {}", file.display());
    }
    if !metadata.is_file() {
        bail!("attachment {} is not a regular file", file.display());
    }
    let bytes = fs::read(file).with_context(|| format!("reading attachment {}", file.display()))?;
    for (cap, label) in [
        (
            ctx.cfg.journal.max_attachment_bytes,
            "per-file attachment cap",
        ),
        (
            ctx.cfg.journal.max_mail_attachment_bytes,
            "per-mail attachment cap",
        ),
    ] {
        if bytes.len() > cap {
            bail!(
                "attachment {} is {} bytes, over the {cap} byte {label}",
                file.display(),
                bytes.len()
            );
        }
    }

    let raw_name = file
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("attachment {} has no UTF-8 file name", file.display()))?;
    let name = safe_name(raw_name);
    if name == "attachment" && raw_name != "attachment" {
        bail!("attachment file name {raw_name:?} has no usable characters");
    }
    let mime = mime_for(&name);
    if !is_storable(mime, &name) {
        bail!("attachment {name:?} ({mime}) is not storable");
    }

    let data = AttachmentData {
        name,
        mime: mime.to_owned(),
        size: bytes.len(),
        sha256: hex::encode(sha2::Sha256::digest(&bytes)),
        bytes,
    };
    let now = now_rfc3339();
    let source = AttachmentSource {
        account: "manual".to_owned(),
        message_id: format!("manual-{}", data.sha256),
        mail_id_hash: data.sha256.clone(),
        received_at: now.clone(),
        thread: thread.to_owned(),
    };
    let extract = extract_text(&data, &ctx.cfg.journal);
    let filed = file_attachment(
        &ctx.store,
        project,
        &source,
        &data,
        extract.text.as_deref(),
        &ctx.cfg.journal,
    )
    .with_context(|| format!("filing attachment {:?}", data.name))?;
    write_attachment_indexes(&ctx.store, project).context("rebuilding the attachment indexes")?;

    let relative = project_relative(project, &filed.path);
    let detail = JournalDetail {
        document: Some(filed.document.clone()),
        version: Some(filed.version),
        sha: Some(data.sha256.clone()),
        mime: Some(data.mime.clone()),
        size: Some(data.size as u64),
        path: Some(relative.clone()),
        mail_id_hash: Some(data.sha256.clone()),
        extractor: Some(extract.extractor.clone()),
        text_chars: extract.text.as_ref().map(|text| text.chars().count()),
        ..JournalDetail::default()
    };
    let sidecar = PathBuf::from(format!("{}.txt", filed.path.display()));
    if let Some(error) = &extract.error {
        let mut failed = detail.clone();
        failed.error = Some(error.clone());
        warn_audit(
            paths,
            project,
            JournalEvent::AttachmentExtractFailed,
            thread,
            "manual attach: text extraction failed",
            &failed,
        );
    } else if extract.text.is_some() && sidecar.is_file() {
        let mut extracted = detail.clone();
        extracted.path = Some(format!("{relative}.txt"));
        warn_audit(
            paths,
            project,
            JournalEvent::AttachmentExtracted,
            thread,
            "manual attach: text extracted",
            &extracted,
        );
    }
    let event = if filed.duplicate {
        JournalEvent::AttachmentDuplicate
    } else {
        JournalEvent::AttachmentVersioned
    };
    let note = if filed.duplicate {
        "manual attach: identical bytes already recorded"
    } else {
        "manual attach: filed a new version"
    };
    warn_audit(paths, project, event, thread, note, &detail);
    warn_audit(
        paths,
        project,
        JournalEvent::AttachmentFiled,
        thread,
        "manual attach",
        &detail,
    );

    println!(
        "filed {} v{} as {}{}",
        filed.document,
        filed.version,
        relative,
        if filed.duplicate {
            " (identical bytes already recorded)"
        } else {
            ""
        }
    );
    Ok(())
}

/// Best-effort audit for a manual attach: the bytes are already filed, so a
/// failed audit line is logged instead of turning success into an error.
fn warn_audit(
    paths: &Paths,
    project: &Project,
    event: JournalEvent,
    thread: &str,
    note: &str,
    detail: &JournalDetail,
) {
    if let Err(err) = audit_event(paths, project, event, Some(thread), note, detail) {
        log::warn!("journal attach audit failed: {err:#}");
    }
}

/// MIME type for a manual attachment, by file extension.
fn mime_for(name: &str) -> &'static str {
    let extension = name
        .rsplit_once('.')
        .map(|(_, extension)| extension.to_ascii_lowercase())
        .unwrap_or_default();
    match extension.as_str() {
        "txt" => "text/plain",
        "md" | "markdown" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "odt" => "application/vnd.oasis.opendocument.text",
        "json" => "application/json",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    }
}

/// `journal links <project> [--all|--thread <id>]`: the links selected in
/// `## Links`, or every record from `links.jsonl`.
fn links(ctx: &JournalCtx, slug: &str, all: bool, thread: Option<&str>) -> Result<()> {
    let project = ctx.project(slug)?;
    if all {
        let records = read_link_records(&project.dir)?;
        for record in &records {
            let state = if record.selected {
                "selected"
            } else {
                "extracted"
            };
            let mut line = format!("{state}  {}", record.canonical);
            if !record.source.is_empty() {
                line.push_str(&format!("  source={}", record.source));
            }
            if let Some(id) = &record.thread {
                line.push_str(&format!("  thread={id}"));
            }
            if let Some(label) = &record.label {
                line.push_str(&format!("  label={}", label.replace('\n', " ")));
            }
            if let Some(mail) = &record.mail_id_hash {
                line.push_str(&format!("  mail={mail}"));
            }
            println!("{line}");
        }
        println!("{} link record(s)", records.len());
        return Ok(());
    }

    let threads = ctx.store.threads(slug)?;
    if let Some(id) = thread {
        validate_thread_id(id)?;
        if !threads.iter().any(|meta| meta.id == id) {
            bail!("unknown journal thread {id:?} in project {slug:?}");
        }
    }

    let mut total = 0usize;
    for meta in &threads {
        if let Some(id) = thread
            && meta.id != id
        {
            continue;
        }
        let selected = selected_links(&meta.markdown);
        if selected.is_empty() {
            continue;
        }
        println!("=== {} — {} ===", meta.id, meta.title.trim());
        for url in &selected {
            total += 1;
            println!("- <{url}>");
        }
    }
    if total == 0 {
        println!("no selected links");
    } else {
        println!("{total} selected link(s)");
    }
    Ok(())
}

/// Write one audit event, both to the shared JSONL log and the project's
/// `AUDIT.md`.
fn audit_event(
    paths: &Paths,
    project: &Project,
    event: JournalEvent,
    thread: Option<&str>,
    note: &str,
    detail: &JournalDetail,
) -> Result<()> {
    let mut audit = Audit::open(&paths.audit_file, AUDIT_MAX_BYTES, AUDIT_GENERATIONS)
        .with_context(|| format!("opening audit log {}", paths.audit_file.display()))?;
    let mut journal = JournalAudit {
        audit: &mut audit,
        project_dir: project.dir.clone(),
    };
    journal.log_with(&now_rfc3339(), event, thread, note, detail)
}

/// The journal-relative file `undo`/`history` operate on.
fn snapshot_rel(thread: Option<&str>) -> Result<PathBuf> {
    match thread {
        Some(id) => {
            validate_thread_id(id)?;
            Ok(PathBuf::from(THREADS_DIR).join(format!("{id}.md")))
        }
        None => Ok(PathBuf::from(SUMMARY)),
    }
}

/// Require an explicitly named thread to be recoverable.
///
/// A thread is known when it parses, when its file exists (possibly malformed:
/// `undo` is the recovery path for a bad file), or when snapshots exist for a
/// file that was manually deleted. The store's parsed list alone would reject
/// both recovery cases.
fn require_thread(ctx: &JournalCtx, slug: &str, thread: Option<&str>) -> Result<()> {
    let Some(id) = thread else {
        return Ok(());
    };
    validate_thread_id(id)?;
    let project = ctx.project(slug)?;
    let rel = PathBuf::from(THREADS_DIR).join(format!("{id}.md"));
    let parsed = ctx.store.threads(slug)?.iter().any(|meta| meta.id == id);
    let known = parsed
        || real_file_exists(&project.dir.join(&rel))?
        || !ctx.store.history(slug, &rel)?.is_empty();
    if !known {
        bail!("unknown journal thread {id:?} in project {slug:?}");
    }
    Ok(())
}

/// Whether `path` is an existing regular, non-symlinked file.
///
/// A symlink is refused rather than reported as absent: the store never reads
/// or writes one, and silently calling it "unknown" would hide the problem.
fn real_file_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked journal file {}", path.display());
            }
            Ok(metadata.is_file())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("reading metadata of {}", path.display())),
    }
}

/// A thread id must be one safe filename component.
fn validate_thread_id(id: &str) -> Result<()> {
    if !is_safe_thread_id(id) {
        bail!("invalid journal thread id {id:?}: expected one safe path component");
    }
    Ok(())
}

/// `path` relative to the project directory, for compact output.
fn project_relative(project: &Project, path: &Path) -> String {
    path.strip_prefix(&project.dir)
        .unwrap_or(path)
        .display()
        .to_string()
}

/// Read an optional journal file, refusing a symlink or a non-file.
fn read_journal_file(project: &Project, rel: &str) -> Result<Option<String>> {
    let path = project.dir.join(rel);
    match read_checked_file(&path) {
        Ok(text) => Ok(Some(text)),
        Err(err) if is_not_found(&err) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Read a regular, non-symlinked UTF-8 file.
fn read_checked_file(path: &Path) -> Result<String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked journal file {}", path.display());
            }
            if !metadata.is_file() {
                bail!("journal path {} is not a file", path.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(err).with_context(|| format!("reading {}", path.display()));
        }
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }
    fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
}

/// Whether an error chain ends in `NotFound`.
fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
        .any(|io| io.kind() == ErrorKind::NotFound)
}
