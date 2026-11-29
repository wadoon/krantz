//! The journal filesystem store: threads, snapshots, history, undo, and the
//! generated index (design §2, §5, §8).
//!
//! The store is the only writer. It never trusts [`ThreadMeta::path`]: every
//! path is built from the project slug plus a validated relative path and is
//! checked to stay inside the project directory. Files are written atomically
//! as `0600` and directories are created `0700`. [`JournalStore::snapshot`]
//! copies a file into `history/<timestamp>/<relative path>`; callers take the
//! snapshot before replacing a model-written file (`write_atomic` itself does
//! not snapshot).

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};

use crate::store::atomic;

use super::Project;
use super::types::{ThreadMeta, ThreadStatus};

/// The living status page written by the model.
const SUMMARY: &str = "SUMMARY.md";
/// The generated index; never hand-edited.
const INDEX: &str = "INDEX.md";
/// One Markdown file per discussion.
const THREADS_DIR: &str = "threads";
/// Snapshots of every replaced file, keyed by a UTC timestamp.
const HISTORY_DIR: &str = "history";

/// A journal root containing one directory per project (design §2).
#[derive(Clone, Debug)]
pub struct JournalStore {
    /// The configured journal root.
    pub root: PathBuf,
}

impl JournalStore {
    /// A store rooted at `root`; no filesystem access is performed.
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// The project directory for `slug` (unvalidated: use the I/O methods,
    /// which resolve and validate the path before touching the filesystem).
    pub fn project_dir(&self, slug: &str) -> PathBuf {
        self.root.join(slug)
    }

    /// Read `<project>/SUMMARY.md`.
    ///
    /// A missing summary is the first-update case and yields an empty string;
    /// any other I/O or encoding failure is returned.
    pub fn read_summary(&self, slug: &str) -> Result<String> {
        let project = self.resolve_project(slug)?;
        let path = project.join(SUMMARY);
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(String::new()),
            Err(err) => {
                return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
            }
        }
        let bytes = read_file(&project, &path)?;
        String::from_utf8(bytes).with_context(|| format!("reading {} as UTF-8", path.display()))
    }

    /// Every valid thread in `<project>/threads`, newest id first.
    ///
    /// A file that cannot be read, is not UTF-8, or does not parse is skipped
    /// with a warning: one bad thread must not make the whole index fail
    /// (design §11).
    pub fn threads(&self, slug: &str) -> Result<Vec<ThreadMeta>> {
        self.read_threads(slug, false)
    }

    /// Validate every thread in `<project>/threads` and return the count.
    ///
    /// Unlike [`threads`](Self::threads), the first broken thread is an error
    /// naming its path: `krantz check` must report a bad file instead of
    /// silently ignoring it (design §11). Read-only.
    pub fn validate_threads(&self, slug: &str) -> Result<usize> {
        Ok(self.read_threads(slug, true)?.len())
    }

    /// Read threads, either strict (for `check`) or skip-and-warn (index).
    fn read_threads(&self, slug: &str, strict: bool) -> Result<Vec<ThreadMeta>> {
        let project = self.resolve_project(slug)?;
        let dir = project.join(THREADS_DIR);
        let metadata = match fs::symlink_metadata(&dir) {
            Ok(metadata) => metadata,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(err).with_context(|| format!("reading metadata of {}", dir.display()));
            }
        };
        if metadata.file_type().is_symlink() {
            bail!("refusing symlinked journal directory {}", dir.display());
        }
        if !metadata.is_dir() {
            bail!("journal path {} is not a directory", dir.display());
        }

        let entries = fs::read_dir(&dir)
            .with_context(|| format!("listing journal threads {}", dir.display()))?;
        let mut files = Vec::new();
        for entry in entries {
            let entry =
                entry.with_context(|| format!("listing journal threads {}", dir.display()))?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("reading file type of {}", path.display()))?;
            if file_type.is_symlink() {
                if strict {
                    bail!("refusing symlinked journal thread {}", path.display());
                }
                log::warn!("skipping symlinked journal thread {}", path.display());
                continue;
            }
            if path.extension().and_then(|extension| extension.to_str()) == Some("md") {
                files.push(path);
            }
        }
        // read_dir order is unspecified; sorting keeps listings deterministic.
        files.sort();

        let mut threads = Vec::new();
        for path in files {
            let bytes = match read_file(&project, &path) {
                Ok(bytes) => bytes,
                Err(err) if strict => return Err(err),
                Err(err) => {
                    log::warn!("skipping journal thread {}: {err:#}", path.display());
                    continue;
                }
            };
            let text = match String::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) if strict => bail!("{} is not UTF-8", path.display()),
                Err(_) => {
                    log::warn!("skipping journal thread {}: not UTF-8", path.display());
                    continue;
                }
            };
            let meta = match super::types::parse_thread(&text, &path) {
                Ok(meta) => meta,
                Err(err) if strict => return Err(err),
                Err(err) => {
                    log::warn!("skipping journal thread {}: {err:#}", path.display());
                    continue;
                }
            };
            if !super::guard::is_safe_thread_id(&meta.id) {
                if strict {
                    bail!("{}: thread id is not a safe path component", path.display());
                }
                log::warn!(
                    "skipping journal thread {}: id is not a safe path component",
                    path.display()
                );
                continue;
            }
            threads.push(meta);
        }
        threads.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(threads)
    }

    /// Copy the current `rel` file into `history/<timestamp>/<rel>`.
    ///
    /// Must be called before replacing a file so [`undo`](Self::undo) can
    /// restore the previous content.
    pub fn snapshot(&self, slug: &str, rel: &Path) -> Result<PathBuf> {
        validate_rel(rel)?;
        let project = self.resolve_project(slug)?;
        let source = project.join(rel);
        let bytes = read_file(&project, &source)?;

        let history = project.join(HISTORY_DIR);
        walk_dirs(&project, &history, true)?;
        let stamp = next_stamp(&history)?;
        let target = history.join(&stamp).join(rel);
        write_file(&project, &target, &bytes)?;
        Ok(target)
    }

    /// Atomically write `bytes` to `rel`, creating parent directories `0700`.
    ///
    /// This is the low-level writer: callers snapshot the previous content
    /// first (design §8). The write itself is a temp file in the destination
    /// directory, fsync, rename, and directory fsync, published `0600`.
    pub fn write_atomic(&self, slug: &str, rel: &Path, bytes: &[u8]) -> Result<()> {
        validate_rel(rel)?;
        let project = self.resolve_project(slug)?;
        write_file(&project, &project.join(rel), bytes)
    }

    /// Rebuild `<project>/INDEX.md` from the threads visible on disk.
    pub fn rebuild_index(&self, project: &Project, now: &str) -> Result<()> {
        let threads = self.threads(&project.slug)?;
        let text = render_index(project, &threads, now);

        let dir = self.resolve_project(&project.slug)?;
        let rel = Path::new(INDEX);
        if fs::symlink_metadata(dir.join(rel)).is_ok() {
            self.snapshot(&project.slug, rel)?;
        }
        self.write_atomic(&project.slug, rel, text.as_bytes())
    }

    /// Snapshots of `rel`, oldest first.
    pub fn history(&self, slug: &str, rel: &Path) -> Result<Vec<PathBuf>> {
        validate_rel(rel)?;
        let project = self.resolve_project(slug)?;
        self.history_in(&project, rel)
    }

    /// Restore the latest snapshot of `rel` and return the snapshot used.
    ///
    /// Undo does not take a new snapshot and does not delete history, so a
    /// repeated undo restores the same content (design §8).
    pub fn undo(&self, slug: &str, rel: &Path) -> Result<PathBuf> {
        validate_rel(rel)?;
        let project = self.resolve_project(slug)?;
        let snapshots = self.history_in(&project, rel)?;
        let snapshot = snapshots
            .last()
            .cloned()
            .ok_or_else(|| anyhow!("no history for {}", rel.display()))?;
        let bytes = read_file(&project, &snapshot)?;
        write_file(&project, &project.join(rel), &bytes)?;
        Ok(snapshot)
    }

    /// Keep only the `limit` newest snapshot directories for the project.
    pub fn prune_history(&self, slug: &str, limit: usize) -> Result<()> {
        let project = self.resolve_project(slug)?;
        let history = project.join(HISTORY_DIR);
        match fs::symlink_metadata(&history) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!("refusing symlinked journal directory {}", history.display());
                }
                if !metadata.is_dir() {
                    bail!("journal path {} is not a directory", history.display());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading metadata of {}", history.display()));
            }
        }

        let mut stamps = snapshot_stamps(&history)?;
        stamps.sort();
        let remove = stamps.len().saturating_sub(limit);
        for stamp in stamps.into_iter().take(remove) {
            let dir = history.join(&stamp);
            fs::remove_dir_all(&dir)
                .with_context(|| format!("removing snapshot {}", dir.display()))?;
        }
        Ok(())
    }

    /// Snapshot paths for `rel` inside an already resolved project.
    fn history_in(&self, project: &Path, rel: &Path) -> Result<Vec<PathBuf>> {
        let history = project.join(HISTORY_DIR);
        match fs::symlink_metadata(&history) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!("refusing symlinked journal directory {}", history.display());
                }
                if !metadata.is_dir() {
                    bail!("journal path {} is not a directory", history.display());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading metadata of {}", history.display()));
            }
        }

        let mut stamps = snapshot_stamps(&history)?;
        stamps.sort();
        let mut paths = Vec::new();
        for stamp in stamps {
            let target = history.join(stamp).join(rel);
            if let Some(parent) = target.parent()
                && let Err(err) = walk_dirs(project, parent, false)
            {
                log::warn!("skipping snapshot {}: {err:#}", target.display());
                continue;
            }
            match fs::symlink_metadata(&target) {
                Ok(metadata) => {
                    if !metadata.is_file() || metadata.file_type().is_symlink() {
                        continue;
                    }
                    let resolved = target
                        .canonicalize()
                        .with_context(|| format!("resolving snapshot {}", target.display()))?;
                    if !resolved.starts_with(project) {
                        log::warn!(
                            "skipping snapshot {} outside the project directory",
                            target.display()
                        );
                        continue;
                    }
                    paths.push(target);
                }
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("reading metadata of {}", target.display()));
                }
            }
        }
        Ok(paths)
    }

    /// Canonicalize the project directory and require it to be exactly
    /// `<root>/<slug>` with no symlink in the way.
    fn resolve_project(&self, slug: &str) -> Result<PathBuf> {
        validate_slug(slug)?;
        let root = self
            .root
            .canonicalize()
            .with_context(|| format!("reading journal root {}", self.root.display()))?;
        let project = root.join(slug);
        let resolved = project
            .canonicalize()
            .with_context(|| format!("reading project directory {}", project.display()))?;
        if resolved != project {
            bail!(
                "project directory {} is a symlink or escapes the journal root",
                project.display()
            );
        }
        Ok(resolved)
    }
}

/// Render a deterministic `INDEX.md` for `project` (design §5).
///
/// Open threads are newest-touched first, deadlines are sorted by date, and
/// done threads remain under `## Recently closed` for 30 days after
/// `last_touched`. An unparseable `now` yields an empty recently-closed
/// section rather than a guess.
pub fn render_index(project: &Project, threads: &[ThreadMeta], now: &str) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# {}\n\n_Updated: {}_\n\n",
        project.name.trim(),
        cell(now)
    ));

    out.push_str("## Open threads\n\n");
    let mut open: Vec<&ThreadMeta> = threads
        .iter()
        .filter(|thread| thread.status != ThreadStatus::Done)
        .collect();
    open.sort_by(|a, b| {
        b.last_touched
            .cmp(&a.last_touched)
            .then_with(|| a.id.cmp(&b.id))
    });
    if open.is_empty() {
        out.push_str("- none\n\n");
    } else {
        out.push_str("| Thread | Status | Next action | Deadline | Last touched | People |\n");
        out.push_str("| --- | --- | --- | --- | --- | --- |\n");
        for thread in open {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                thread_link(thread),
                thread.status,
                cell(thread.next_action.as_deref().unwrap_or("—")),
                cell(thread.deadline.as_deref().unwrap_or("—")),
                cell(&thread.last_touched),
                cell(&thread.people.join(", ")),
            ));
        }
        out.push('\n');
    }

    out.push_str("## Deadlines\n\n");
    let mut deadlines: Vec<&ThreadMeta> = threads
        .iter()
        .filter(|thread| thread.status != ThreadStatus::Done && thread.deadline.is_some())
        .collect();
    deadlines.sort_by(|a, b| a.deadline.cmp(&b.deadline).then_with(|| a.id.cmp(&b.id)));
    if deadlines.is_empty() {
        out.push_str("- none\n\n");
    } else {
        out.push_str("| Deadline | Thread | Status |\n| --- | --- | --- |\n");
        for thread in deadlines {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                cell(thread.deadline.as_deref().unwrap_or("—")),
                thread_link(thread),
                thread.status,
            ));
        }
        out.push('\n');
    }

    out.push_str("## Recently closed\n\n");
    let cutoff = recent_cutoff(now);
    let mut closed: Vec<&ThreadMeta> = threads
        .iter()
        .filter(|thread| thread.status == ThreadStatus::Done)
        .filter(|thread| {
            cutoff
                .as_deref()
                .is_some_and(|cutoff| thread.last_touched.as_str() >= cutoff)
        })
        .collect();
    closed.sort_by(|a, b| {
        b.last_touched
            .cmp(&a.last_touched)
            .then_with(|| a.id.cmp(&b.id))
    });
    if closed.is_empty() {
        out.push_str("- none\n\n");
    } else {
        out.push_str("| Thread | Last touched | People |\n| --- | --- | --- |\n");
        for thread in closed {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                thread_link(thread),
                cell(&thread.last_touched),
                cell(&thread.people.join(", ")),
            ));
        }
        out.push('\n');
    }

    out.push_str("## Project files\n\n");
    out.push_str("- [ATTACHMENTS.md](ATTACHMENTS.md)\n");
    out.push_str("- [LINKS.md](LINKS.md)\n");
    out.push_str("- [AUDIT.md](AUDIT.md)\n");
    out
}

/// A Markdown link to a thread file, relative to `INDEX.md`.
fn thread_link(thread: &ThreadMeta) -> String {
    format!(
        "[{}]({}/{}.md)",
        cell_label(&thread.title),
        THREADS_DIR,
        link_destination(&thread.id)
    )
}

/// Percent-encode every byte outside the URL-unreserved set.
///
/// Engine-generated ids never need this, but a hand-placed file or a mail
/// attachment name may contain `#`, `?`, `%`, brackets, spaces or non-ASCII
/// bytes; leaving them raw makes the Markdown link point somewhere else (or
/// nowhere). Unreserved bytes stay literal, every other UTF-8 byte becomes
/// `%XX`, so the destination resolves back to the real file.
pub(crate) fn link_destination(id: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut escaped = String::with_capacity(id.len());
    for byte in id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            escaped.push(byte as char);
        } else {
            escaped.push('%');
            escaped.push(HEX[(byte >> 4) as usize] as char);
            escaped.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    escaped
}

/// Escape one table cell: newlines become spaces and `|` is escaped.
fn cell(text: &str) -> String {
    let flattened: String = text
        .chars()
        .map(|ch| if matches!(ch, '\n' | '\r') { ' ' } else { ch })
        .collect();
    flattened.trim().replace('|', "\\|")
}

/// Escape a link label inside a table cell.
pub(crate) fn cell_label(text: &str) -> String {
    cell(text).replace('[', "\\[").replace(']', "\\]")
}

/// The oldest `last_touched` date still shown under `## Recently closed`.
fn recent_cutoff(now: &str) -> Option<String> {
    let now = DateTime::parse_from_rfc3339(now).ok()?;
    Some(
        (now - chrono::Duration::days(30))
            .date_naive()
            .format("%Y-%m-%d")
            .to_string(),
    )
}

/// Validate a project slug: exactly one `[a-z0-9-]` path component.
fn validate_slug(slug: &str) -> Result<()> {
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("project slug {slug:?} must be a single [a-z0-9-] path component");
    }
    Ok(())
}

/// Validate a journal-relative path: non-empty, relative, UTF-8, no `..`,
/// no `.` component, no root/prefix component, no backslash or control
/// character.
pub(crate) fn validate_rel(rel: &Path) -> Result<()> {
    let text = rel
        .to_str()
        .ok_or_else(|| anyhow!("journal path is not UTF-8"))?;
    if text.is_empty() {
        bail!("journal path must not be empty");
    }
    if rel.is_absolute() {
        bail!("journal path {text:?} must be relative");
    }
    if text.chars().any(char::is_control) {
        bail!("journal path {text:?} contains a control character");
    }
    if text.contains('\\') {
        bail!("journal path {text:?} must use `/` separators");
    }
    let mut components = 0;
    for component in rel.components() {
        match component {
            Component::Normal(name) => {
                if name.is_empty() {
                    bail!("journal path {text:?} has an empty component");
                }
                components += 1;
            }
            _ => {
                bail!(
                    "journal path {text:?} must not contain `{}`",
                    component.as_os_str().to_string_lossy()
                );
            }
        }
    }
    if components == 0 {
        bail!("journal path {text:?} has no file component");
    }
    Ok(())
}

/// Walk from `project` down to `dir`, checking that every existing component
/// is a real directory — never a symlink.
///
/// With `create`, missing components are created one by one as `0700`; without
/// it the walk stops at the first missing component. `create_dir_all` is never
/// used, so an existing symlink is always seen and refused (design §12).
fn walk_dirs(project: &Path, dir: &Path, create: bool) -> Result<()> {
    let relative = dir.strip_prefix(project).with_context(|| {
        format!(
            "journal directory {} is outside the project directory {}",
            dir.display(),
            project.display()
        )
    })?;
    let mut current = project.to_path_buf();
    check_real_dir(&current)?;
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!(
                "journal directory {} has a non-normal path component",
                dir.display()
            );
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => check_real_dir_at(&current, &metadata)?,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create {
                    return Ok(());
                }
                create_dir_0700(&current)?;
            }
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading metadata of {}", current.display()));
            }
        }
    }
    Ok(())
}

/// Check that `path` is an existing real directory.
fn check_real_dir(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading metadata of {}", path.display()))?;
    check_real_dir_at(path, &metadata)
}

/// Check already-read metadata: a directory and not a symlink.
fn check_real_dir_at(path: &Path, metadata: &fs::Metadata) -> Result<()> {
    if metadata.file_type().is_symlink() {
        bail!("refusing symlinked journal directory {}", path.display());
    }
    if !metadata.is_dir() {
        bail!("journal path {} is not a directory", path.display());
    }
    Ok(())
}

/// Create one journal directory `0700`; its parent must already exist.
fn create_dir_0700(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("creating journal directory {}", path.display()))
}

/// Write `bytes` to `target` after ensuring the parent chain is a set of real
/// directories inside `project` and the target is not a symlink.
fn write_file(project: &Path, target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("journal path {} has no parent directory", target.display()))?;
    walk_dirs(project, parent, true)?;
    let resolved = parent
        .canonicalize()
        .with_context(|| format!("resolving journal directory {}", parent.display()))?;
    if !resolved.starts_with(project) {
        bail!(
            "journal path {} escapes the project directory",
            target.display()
        );
    }
    match fs::symlink_metadata(target) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!(
                    "refusing to replace symlinked journal file {}",
                    target.display()
                );
            }
            if metadata.is_dir() {
                bail!("journal path {} is a directory", target.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", target.display()));
        }
    }
    atomic::write_atomic(target, bytes)
}

/// Read a regular, non-symlinked file whose parent chain is real and whose
/// canonical path stays inside `project`.
fn read_file(project: &Path, path: &Path) -> Result<Vec<u8>> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("journal path {} has no parent directory", path.display()))?;
    walk_dirs(project, parent, false)?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading metadata of {}", path.display()))?;
    if metadata.file_type().is_symlink() {
        bail!("refusing symlinked journal file {}", path.display());
    }
    if !metadata.is_file() {
        bail!("journal path {} is not a file", path.display());
    }
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolving journal file {}", path.display()))?;
    if !resolved.starts_with(project) {
        bail!(
            "journal file {} escapes the project directory",
            path.display()
        );
    }
    fs::read(path).with_context(|| format!("reading journal file {}", path.display()))
}

/// The next `YYYYMMDDTHHMMSS.nnnnnnnnnZ` snapshot directory name.
///
/// The timestamp advances by a nanosecond if the name is already taken, so
/// two snapshots in the same instant never share a directory.
fn next_stamp(history: &Path) -> Result<String> {
    let mut now = Utc::now();
    loop {
        let stamp = now.format("%Y%m%dT%H%M%S%.9fZ").to_string();
        match fs::symlink_metadata(history.join(&stamp)) {
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(stamp),
            Ok(_) => {
                now = now
                    .checked_add_signed(chrono::Duration::nanoseconds(1))
                    .ok_or_else(|| anyhow!("timestamp overflow while taking a snapshot"))?;
            }
            Err(err) => {
                return Err(err).with_context(|| format!("reading snapshot path for {stamp}"));
            }
        }
    }
}

/// Whether `name` has the exact snapshot timestamp shape.
fn is_snapshot_stamp(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 26
        && bytes[8] == b'T'
        && bytes[15] == b'.'
        && bytes[25] == b'Z'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 8 | 15 | 25) || byte.is_ascii_digit())
}

/// Timestamp directory names inside `history`, ignoring anything else.
fn snapshot_stamps(history: &Path) -> Result<Vec<String>> {
    let entries = fs::read_dir(history)
        .with_context(|| format!("listing journal history {}", history.display()))?;
    let mut stamps = Vec::new();
    for entry in entries {
        let entry =
            entry.with_context(|| format!("listing journal history {}", history.display()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !is_snapshot_stamp(&name) {
            continue;
        }
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading file type of {}", entry.path().display()))?;
        if file_type.is_symlink() {
            log::warn!(
                "skipping symlinked history entry {}",
                entry.path().display()
            );
            continue;
        }
        if !file_type.is_dir() {
            continue;
        }
        stamps.push(name);
    }
    Ok(stamps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{Project, ThreadStatus};
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    const NOW: &str = "2026-11-29T12:00:00Z";

    struct Fixture {
        /// Keeps the temporary root alive.
        _tmp: TempDir,
        /// The journal root.
        root: PathBuf,
        store: JournalStore,
        /// The `krantz` project directory.
        dir: PathBuf,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let dir = root.join("krantz");
        fs::create_dir_all(&dir).unwrap();
        let store = JournalStore::new(root.clone());
        Fixture {
            _tmp: tmp,
            root,
            store,
            dir,
        }
    }

    fn project() -> Project {
        Project {
            slug: "krantz".to_owned(),
            name: "Krantz".to_owned(),
            description: "Mail triage agent.".to_owned(),
            aliases: Vec::new(),
            keywords: Vec::new(),
            enabled: true,
            dir: PathBuf::from("/journal/krantz"),
            notes: String::new(),
        }
    }

    /// Write a fixture file, creating its parent directories.
    fn put(dir: &Path, rel: &str, content: impl AsRef<[u8]>) {
        let path = dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn thread(id: &str, status: &str, last_touched: &str, deadline: Option<&str>) -> String {
        let mut text = format!(
            "+++\nid = \"{id}\"\ntitle = \"Thread {id}\"\nstatus = \"{status}\"\n\
             created = \"2026-01-01\"\nlast_touched = \"{last_touched}\"\n\
             next_action = \"Next {id}\"\n"
        );
        if let Some(deadline) = deadline {
            text.push_str(&format!("deadline = \"{deadline}\"\n"));
        }
        text.push_str("people = [\"alice@example.org\"]\n+++\n");
        text.push_str(&format!(
            "# Thread {id}\n\n## Summary\n\nText.\n\n## Log\n\n- 2026-01-01: opened.\n\n\
             ## Links\n\n- none\n"
        ));
        text
    }

    /// The `YYYYMMDDTHHMMSS.nnnnnnnnnZ` snapshot directory shape.
    fn is_snapshot_stamp(name: &str) -> bool {
        let bytes = name.as_bytes();
        bytes.len() == 26
            && bytes[8] == b'T'
            && bytes[15] == b'.'
            && bytes[25] == b'Z'
            && bytes
                .iter()
                .enumerate()
                .all(|(index, byte)| matches!(index, 8 | 15 | 25) || byte.is_ascii_digit())
    }

    #[test]
    fn project_dir_is_the_root_plus_the_slug() {
        let fx = fixture();
        assert_eq!(fx.store.project_dir("krantz"), fx.root.join("krantz"));
    }

    #[test]
    fn read_summary_returns_the_file() {
        let fx = fixture();
        put(
            &fx.dir,
            "SUMMARY.md",
            "# Krantz\n\n## Status\n\nOn track.\n\n## Focus\n\nIMAP.\n",
        );
        let summary = fx.store.read_summary("krantz").unwrap();
        assert!(summary.starts_with("# Krantz"), "{summary}");
        assert!(summary.contains("## Status"), "{summary}");
    }

    #[test]
    fn read_summary_is_empty_when_the_file_is_missing() {
        let fx = fixture();
        assert_eq!(fx.store.read_summary("krantz").unwrap(), "");
    }

    #[test]
    fn read_summary_still_fails_when_the_path_is_not_a_file() {
        let fx = fixture();
        fs::create_dir_all(fx.dir.join("SUMMARY.md")).unwrap();
        assert!(fx.store.read_summary("krantz").is_err());
    }

    #[test]
    fn unsafe_slugs_are_refused() {
        let fx = fixture();
        for slug in [
            "",
            ".",
            "..",
            "../krantz",
            "a/b",
            "a\\b",
            "Krantz",
            "a\u{7}b",
        ] {
            assert!(
                fx.store.read_summary(slug).is_err(),
                "slug {slug:?} was accepted"
            );
        }
    }

    #[test]
    fn threads_are_loaded_newest_first() {
        let fx = fixture();
        put(
            &fx.dir,
            "threads/2026-10-02-caldav-sync.md",
            thread("2026-10-02-caldav-sync", "waiting", "2026-10-02", None),
        );
        put(
            &fx.dir,
            "threads/2026-11-28-imap-timeouts.md",
            thread(
                "2026-11-28-imap-timeouts",
                "active",
                "2026-11-28",
                Some("2026-12-05"),
            ),
        );
        let threads = fx.store.threads("krantz").unwrap();
        let ids: Vec<&str> = threads.iter().map(|meta| meta.id.as_str()).collect();
        assert_eq!(ids, ["2026-11-28-imap-timeouts", "2026-10-02-caldav-sync"]);
        assert_eq!(threads[0].status, ThreadStatus::Active);
        assert_eq!(threads[0].deadline.as_deref(), Some("2026-12-05"));
        assert!(threads.iter().all(|meta| meta.path.starts_with(&fx.dir)));
    }

    #[test]
    fn a_bad_thread_file_is_skipped_not_fatal() {
        let fx = fixture();
        put(
            &fx.dir,
            "threads/2026-11-28-imap-timeouts.md",
            thread("2026-11-28-imap-timeouts", "active", "2026-11-28", None),
        );
        put(&fx.dir, "threads/broken.md", "not a thread");
        put(&fx.dir, "threads/bad-utf8.md", [0xff, 0xfe, 0xfd]);
        put(
            &fx.dir,
            "threads/a..b.md",
            thread("a..b", "active", "2026-11-28", None),
        );
        put(&fx.dir, "threads/README.txt", "ignored");
        fs::create_dir_all(fx.dir.join("threads/nested")).unwrap();

        let threads = fx.store.threads("krantz").unwrap();
        assert_eq!(threads.len(), 1, "{threads:#?}");
        assert_eq!(threads[0].id, "2026-11-28-imap-timeouts");
    }

    #[test]
    fn a_project_without_a_threads_directory_has_no_threads() {
        let fx = fixture();
        assert!(fx.store.threads("krantz").unwrap().is_empty());
        assert_eq!(fx.store.validate_threads("krantz").unwrap(), 0);
    }

    #[test]
    fn validate_threads_is_strict_and_names_the_broken_file() {
        let fx = fixture();
        put(
            &fx.dir,
            "threads/2026-11-28-imap-timeouts.md",
            thread("2026-11-28-imap-timeouts", "active", "2026-11-28", None),
        );
        assert_eq!(fx.store.validate_threads("krantz").unwrap(), 1);

        let broken = fx.dir.join("threads/broken.md");
        put(&fx.dir, "threads/broken.md", "not a thread");
        let err = fx.store.validate_threads("krantz").unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(&broken.display().to_string()),
            "the strict walk must name the broken file: {message}"
        );
        // The lenient index path still skips it.
        assert_eq!(fx.store.threads("krantz").unwrap().len(), 1);
    }

    #[test]
    fn write_atomic_writes_0600_and_creates_0700_parents() {
        let fx = fixture();
        fx.store
            .write_atomic("krantz", Path::new("threads/x.md"), b"hello")
            .unwrap();
        assert_eq!(fs::read(fx.dir.join("threads/x.md")).unwrap(), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(fx.dir.join("threads/x.md"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
            let mode = fs::metadata(fx.dir.join("threads"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn write_atomic_replaces_existing_content() {
        let fx = fixture();
        fx.store
            .write_atomic("krantz", Path::new("SUMMARY.md"), b"first")
            .unwrap();
        fx.store
            .write_atomic("krantz", Path::new("SUMMARY.md"), b"second")
            .unwrap();
        assert_eq!(fs::read(fx.dir.join("SUMMARY.md")).unwrap(), b"second");
    }

    #[test]
    fn escaping_relative_paths_are_refused() {
        let fx = fixture();
        for rel in [
            "",
            ".",
            "..",
            "../escape-task5.md",
            "/tmp/escape-task5.md",
            "a/../b",
            "a\\b",
            "a\u{7}b",
            "a\nb",
            "threads/../../escape-task5.md",
        ] {
            assert!(
                fx.store
                    .write_atomic("krantz", Path::new(rel), b"x")
                    .is_err(),
                "relative path {rel:?} was accepted"
            );
        }
        assert!(
            !fx.root.join("escape-task5.md").exists(),
            "an escaping write created a file"
        );
    }

    #[test]
    fn snapshot_preserves_the_previous_content() {
        let fx = fixture();
        put(&fx.dir, "SUMMARY.md", "version one");
        let snapshot = fx
            .store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap();
        assert_eq!(fs::read_to_string(&snapshot).unwrap(), "version one");
        assert!(snapshot.starts_with(fx.dir.join("history")), "{snapshot:?}");
        let stamp = snapshot
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        assert!(is_snapshot_stamp(stamp), "unexpected timestamp {stamp:?}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(snapshot.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[test]
    fn snapshot_of_a_missing_file_fails() {
        let fx = fixture();
        assert!(
            fx.store
                .snapshot("krantz", Path::new("SUMMARY.md"))
                .is_err()
        );
    }

    #[test]
    fn snapshot_refuses_escaping_paths() {
        let fx = fixture();
        put(&fx.root, "outside.md", "outside");
        for rel in ["../outside.md", "/tmp/outside.md", ".."] {
            assert!(
                fx.store.snapshot("krantz", Path::new(rel)).is_err(),
                "relative path {rel:?} was accepted"
            );
        }
    }

    #[test]
    fn history_lists_snapshots_oldest_first() {
        let fx = fixture();
        put(&fx.dir, "SUMMARY.md", "v1");
        let first = fx
            .store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap();
        put(&fx.dir, "SUMMARY.md", "v2");
        let second = fx
            .store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap();

        let history = fx.store.history("krantz", Path::new("SUMMARY.md")).unwrap();
        assert_eq!(history, vec![first.clone(), second.clone()]);
        assert_eq!(fs::read_to_string(&first).unwrap(), "v1");
        assert_eq!(fs::read_to_string(&second).unwrap(), "v2");

        assert!(
            fx.store
                .history("krantz", Path::new("threads/x.md"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn undo_restores_the_latest_snapshot() {
        let fx = fixture();
        put(&fx.dir, "SUMMARY.md", "v1");
        let _first = fx
            .store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap();
        put(&fx.dir, "SUMMARY.md", "v2");
        let second = fx
            .store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap();
        put(&fx.dir, "SUMMARY.md", "v3");

        let used = fx.store.undo("krantz", Path::new("SUMMARY.md")).unwrap();
        assert_eq!(used, second);
        assert_eq!(fs::read_to_string(fx.dir.join("SUMMARY.md")).unwrap(), "v2");
        assert_eq!(
            fx.store
                .history("krantz", Path::new("SUMMARY.md"))
                .unwrap()
                .len(),
            2,
            "undo must not add or delete snapshots"
        );
    }

    #[test]
    fn undo_without_history_fails() {
        let fx = fixture();
        put(&fx.dir, "SUMMARY.md", "v1");
        assert!(fx.store.undo("krantz", Path::new("SUMMARY.md")).is_err());
    }

    #[test]
    fn prune_history_keeps_the_newest_n() {
        let fx = fixture();
        for version in ["v1", "v2", "v3", "v4"] {
            put(&fx.dir, "SUMMARY.md", version);
            fx.store
                .snapshot("krantz", Path::new("SUMMARY.md"))
                .unwrap();
        }
        fx.store.prune_history("krantz", 2).unwrap();
        let history = fx.store.history("krantz", Path::new("SUMMARY.md")).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(fs::read_to_string(&history[0]).unwrap(), "v3");
        assert_eq!(fs::read_to_string(&history[1]).unwrap(), "v4");

        fx.store.prune_history("krantz", 0).unwrap();
        assert!(
            fx.store
                .history("krantz", Path::new("SUMMARY.md"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn render_index_lists_open_threads_deadlines_and_recently_closed() {
        let threads = vec![
            parse(thread(
                "2026-11-28-imap-timeouts",
                "active",
                "2026-11-28",
                Some("2026-12-05"),
            )),
            parse(thread("2026-11-20-done-recent", "done", "2026-11-20", None)),
            parse(thread("2026-09-01-done-old", "done", "2026-09-01", None)),
        ];
        let text = render_index(&project(), &threads, NOW);

        assert!(text.starts_with("# Krantz\n"), "{text}");
        assert!(text.contains("_Updated: 2026-11-29T12:00:00Z_"), "{text}");
        assert!(
            text.contains("[Thread 2026-11-28-imap-timeouts](threads/2026-11-28-imap-timeouts.md)"),
            "{text}"
        );
        assert!(text.contains("## Deadlines"), "{text}");
        assert!(text.contains("## Recently closed"), "{text}");
        assert!(
            text.contains("- [ATTACHMENTS.md](ATTACHMENTS.md)"),
            "{text}"
        );
        assert!(text.contains("- [LINKS.md](LINKS.md)"), "{text}");
        assert!(text.contains("- [AUDIT.md](AUDIT.md)"), "{text}");

        let (open, closed) = text.split_once("## Recently closed").unwrap();
        assert!(open.contains("2026-11-28-imap-timeouts"), "{open}");
        assert!(!open.contains("2026-11-20-done-recent"), "{open}");
        assert!(!open.contains("2026-09-01-done-old"), "{open}");
        assert!(closed.contains("2026-11-20-done-recent"), "{closed}");
        assert!(!closed.contains("2026-09-01-done-old"), "{closed}");

        let deadlines = text
            .split_once("## Deadlines")
            .unwrap()
            .1
            .split_once("## Recently closed")
            .unwrap()
            .0;
        assert!(deadlines.contains("2026-12-05"), "{deadlines}");
        assert!(!deadlines.contains("2026-09-01"), "{deadlines}");
    }

    #[test]
    fn render_index_is_deterministic() {
        let threads = vec![
            parse(thread(
                "2026-11-28-imap-timeouts",
                "active",
                "2026-11-28",
                None,
            )),
            parse(thread(
                "2026-10-02-caldav-sync",
                "blocked",
                "2026-10-02",
                None,
            )),
        ];
        let mut reversed = threads.clone();
        reversed.reverse();
        assert_eq!(
            render_index(&project(), &threads, NOW),
            render_index(&project(), &reversed, NOW)
        );
        assert_eq!(
            render_index(&project(), &threads, NOW),
            render_index(&project(), &threads, NOW)
        );
    }

    #[test]
    fn render_index_escapes_table_cells() {
        let mut threads = vec![parse(thread(
            "2026-11-28-imap-timeouts",
            "active",
            "2026-11-28",
            None,
        ))];
        threads[0].title = "A | B".to_owned();
        threads[0].next_action = Some("do | this".to_owned());
        let text = render_index(&project(), &threads, NOW);
        assert!(text.contains("A \\| B"), "{text}");
        assert!(text.contains("do \\| this"), "{text}");
    }

    #[test]
    fn render_index_handles_a_project_without_threads() {
        let text = render_index(&project(), &[], NOW);
        assert!(text.contains("## Open threads"), "{text}");
        assert!(text.contains("- none"), "{text}");
        assert!(text.contains("## Deadlines"), "{text}");
        assert!(text.contains("## Recently closed"), "{text}");
    }

    #[test]
    fn rebuild_index_is_idempotent() {
        let fx = fixture();
        put(
            &fx.dir,
            "threads/2026-11-28-imap-timeouts.md",
            thread(
                "2026-11-28-imap-timeouts",
                "active",
                "2026-11-28",
                Some("2026-12-05"),
            ),
        );
        fx.store.rebuild_index(&project(), NOW).unwrap();
        let first = fs::read(fx.dir.join("INDEX.md")).unwrap();
        fx.store.rebuild_index(&project(), NOW).unwrap();
        let second = fs::read(fx.dir.join("INDEX.md")).unwrap();
        assert_eq!(first, second);
        assert!(!first.is_empty());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(fx.dir.join("INDEX.md"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn write_refuses_a_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        let outside = fx.root.join("outside");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, fx.dir.join("threads")).unwrap();

        assert!(
            fx.store
                .write_atomic("krantz", Path::new("threads/x.md"), b"x")
                .is_err()
        );
        assert!(!outside.join("x.md").exists());
    }

    #[cfg(unix)]
    #[test]
    fn read_summary_refuses_a_symlinked_file() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        put(&fx.root, "outside.md", "# Secret");
        symlink(fx.root.join("outside.md"), fx.dir.join("SUMMARY.md")).unwrap();
        assert!(fx.store.read_summary("krantz").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_refuses_a_symlinked_history_directory() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        put(&fx.dir, "SUMMARY.md", "v1");
        let outside = fx.root.join("outside-history");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, fx.dir.join("history")).unwrap();

        let err = fx
            .store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "the snapshot escaped the project"
        );
    }

    #[cfg(unix)]
    #[test]
    fn history_listing_and_pruning_refuse_a_symlinked_history_directory() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        let outside = fx.root.join("outside-history");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, fx.dir.join("history")).unwrap();

        assert!(fx.store.history("krantz", Path::new("SUMMARY.md")).is_err());
        assert!(fx.store.prune_history("krantz", 1).is_err());
        assert!(
            fs::read_dir(&outside).unwrap().next().is_none(),
            "history operations touched the symlink target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_thread_file_is_not_listed() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        let outside = fx.root.join("outside-thread.md");
        fs::write(
            &outside,
            thread("2026-11-28-imap-timeouts", "active", "2026-11-28", None),
        )
        .unwrap();
        fs::create_dir_all(fx.dir.join("threads")).unwrap();
        symlink(&outside, fx.dir.join("threads/2026-11-28-imap-timeouts.md")).unwrap();

        let threads = fx.store.threads("krantz").unwrap();
        assert!(
            threads.is_empty(),
            "a symlinked thread was read: {threads:#?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_refuses_a_symlinked_project_directory() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        fs::remove_dir_all(&fx.dir).unwrap();
        let outside = fx.root.join("outside-project");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &fx.dir).unwrap();

        let err = fx
            .store
            .write_atomic("krantz", Path::new("SUMMARY.md"), b"x")
            .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert!(!outside.join("SUMMARY.md").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_refuses_a_symlinked_parent_even_inside_the_project() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        let real = fx.dir.join("real-threads");
        fs::create_dir_all(&real).unwrap();
        symlink(&real, fx.dir.join("threads")).unwrap();

        let err = fx
            .store
            .write_atomic("krantz", Path::new("threads/x.md"), b"x")
            .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert!(!real.join("x.md").exists(), "a partial write escaped");
    }

    #[cfg(unix)]
    #[test]
    fn undo_refuses_a_symlinked_target() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        put(&fx.dir, "SUMMARY.md", "v1");
        fx.store
            .snapshot("krantz", Path::new("SUMMARY.md"))
            .unwrap();
        let outside = fx.root.join("outside.md");
        fs::write(&outside, "outside").unwrap();
        fs::remove_file(fx.dir.join("SUMMARY.md")).unwrap();
        symlink(&outside, fx.dir.join("SUMMARY.md")).unwrap();

        let err = fx
            .store
            .undo("krantz", Path::new("SUMMARY.md"))
            .unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");
        assert_eq!(fs::read_to_string(&outside).unwrap(), "outside");
    }

    #[cfg(unix)]
    #[test]
    fn history_skips_a_snapshot_with_a_symlinked_parent() {
        use std::os::unix::fs::symlink;

        let fx = fixture();
        put(&fx.dir, "threads/x.md", "v1");
        let snapshot = fx
            .store
            .snapshot("krantz", Path::new("threads/x.md"))
            .unwrap();
        let stamp = snapshot.parent().unwrap().parent().unwrap();
        fs::remove_dir_all(stamp.join("threads")).unwrap();
        let outside = fx.root.join("outside-snapshot-threads");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("x.md"), "outside").unwrap();
        symlink(&outside, stamp.join("threads")).unwrap();

        let history = fx
            .store
            .history("krantz", Path::new("threads/x.md"))
            .unwrap();
        assert!(
            history.is_empty(),
            "a symlinked snapshot was listed: {history:?}"
        );
    }

    /// Parse a fixture thread with the store's real relative-path shape.
    fn parse(markdown: String) -> ThreadMeta {
        let id = markdown
            .lines()
            .find_map(|line| line.strip_prefix("id = \""))
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap();
        crate::journal::parse_thread(
            &markdown,
            &PathBuf::from("threads").join(format!("{id}.md")),
        )
        .unwrap()
    }
}
