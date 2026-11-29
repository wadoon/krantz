//! Attachment staging, versioning and filing (design §6).
//!
//! Bytes are staged under `.unfiled/<mail-hash>/<safe-name>` before the
//! journal model runs and are copied into
//! `attachments/<thread>/<document>/vN-<safe-name>` only when the update is
//! accepted. A document is `(project, thread, normalized filename stem)`; a
//! new SHA-256 for an existing document becomes the next version, while an
//! identical hash is recorded as a duplicate reference without a new file.
//!
//! Every write goes through [`JournalStore::write_atomic`], which creates
//! missing directories `0700`, publishes files `0600`, refuses symlinked
//! paths and validates the project-relative path. This module never builds a
//! path from a mail-supplied string: names are sanitized by
//! [`safe_name`](super::collect::safe_name), document directories are slugified
//! and the thread and mail-hash components are validated before use.
//!
//! Hardlink choice: bytes are **copied** through an atomic write, never
//! hardlinked. The same content in another thread or document therefore has
//! its own inode, so deleting, replacing or re-permissioning one version can
//! never affect another (design §6).

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::config::JournalConfig;
use crate::journal::Project;
use crate::journal::store::JournalStore;

use super::collect::{AttachmentData, is_storable, safe_name};
use super::text::cap_chars;

/// Directory holding filed attachments, relative to the project.
const ATTACHMENTS_DIR: &str = "attachments";
/// Directory holding bytes not yet filed, relative to the project.
const UNFILED_DIR: &str = ".unfiled";
/// Per-document version manifest.
const MANIFEST: &str = "MANIFEST.json";
/// Longest accepted thread or mail-hash component, in bytes.
const MAX_COMPONENT_BYTES: usize = 128;
/// Longest generated document slug, in bytes.
const MAX_DOC_CHARS: usize = 64;

/// Where a stored attachment came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentSource {
    /// The account that delivered the mail.
    pub account: String,
    /// The account-specific message id.
    pub message_id: String,
    /// Hash of the mail identity, used for `.unfiled/` and the manifest.
    pub mail_id_hash: String,
    /// RFC 3339 receive timestamp.
    pub received_at: String,
    /// The thread the update assigned the attachment to.
    pub thread: String,
}

/// The result of filing one attachment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FiledVersion {
    /// Normalized document slug.
    pub document: String,
    /// Version number, starting at 1.
    pub version: u32,
    /// True when the hash already existed and no version file was created.
    pub duplicate: bool,
    /// The version file on disk.
    pub path: PathBuf,
}

/// One recorded version in a document manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ManifestVersion {
    version: u32,
    file: String,
    sha256: String,
    size: u64,
    mime: String,
    received_at: String,
    mail_id_hash: String,
    account: String,
    message_id: String,
    /// Whether text was extracted (not whether a sidecar was stored).
    text: bool,
}

/// Another mail that carried an already-known hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ManifestReference {
    sha256: String,
    version: u32,
    received_at: String,
    mail_id_hash: String,
    account: String,
    message_id: String,
}

/// `MANIFEST.json` for one `(thread, document)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Manifest {
    document: String,
    thread: String,
    #[serde(default)]
    versions: Vec<ManifestVersion>,
    #[serde(default)]
    references: Vec<ManifestReference>,
}

impl Manifest {
    fn new(document: &str, thread: &str) -> Self {
        Self {
            document: document.to_string(),
            thread: thread.to_string(),
            versions: Vec::new(),
            references: Vec::new(),
        }
    }
}

/// Normalize a filename to its document slug (design §6).
///
/// The extension is dropped; the remainder is lowercased, trailing
/// version/date/copy suffixes are removed, separators are collapsed and the
/// result is slugified. `report-2026-03.pdf`, `report_v2.pdf` and
/// `report (1).pdf` all normalize to `report`. An input that leaves nothing
/// usable becomes `attachment`.
pub fn normalize_doc_stem(name: &str) -> String {
    let safe = safe_name(name);
    // Drop the final extension; a lone dot or empty remainder stays as is.
    let mut stem = match safe.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => stem.to_string(),
        _ => safe,
    };
    stem.make_ascii_lowercase();

    // Strip suffixes until nothing changes: `report_v2`, `report (1)`,
    // `report copy`, `report-2026-03` all reduce to `report`.
    loop {
        let trimmed = stem.trim_end_matches(['-', '_', ' ', '.']);
        if trimmed.len() != stem.len() {
            stem.truncate(trimmed.len());
            continue;
        }
        if let Some(cut) = trailing_version_len(&stem) {
            stem.truncate(cut);
            continue;
        }
        if let Some(cut) = trailing_date_len(&stem) {
            stem.truncate(cut);
            continue;
        }
        if let Some(cut) = trailing_copy_len(&stem) {
            stem.truncate(cut);
            continue;
        }
        break;
    }

    slugify(&stem)
}

/// Index at which a trailing `v2` / `-v2` / `_v2` suffix begins.
fn trailing_version_len(stem: &str) -> Option<usize> {
    let bytes = stem.as_bytes();
    let mut start = bytes.len();
    while start > 0 && bytes[start - 1].is_ascii_digit() {
        start -= 1;
    }
    if start == bytes.len() || start == 0 || bytes[start - 1] != b'v' {
        return None;
    }
    let version_start = start - 1;
    cut_before(stem, version_start)
}

/// Index at which a trailing `2026`, `2026-03` or `2026-03-01` date begins.
fn trailing_date_len(stem: &str) -> Option<usize> {
    for len in [10usize, 7, 4] {
        let Some(start) = stem.len().checked_sub(len) else {
            continue;
        };
        if !stem.is_char_boundary(start) {
            continue;
        }
        let tail = &stem[start..];
        let plausible = match len {
            10 => is_date(tail, 2),
            7 => is_date(tail, 1),
            4 => {
                tail.bytes().all(|byte| byte.is_ascii_digit()) && matches!(&tail[..2], "19" | "20")
            }
            _ => false,
        };
        if plausible && let Some(cut) = cut_before(stem, start) {
            return Some(cut);
        }
    }
    None
}

/// Whether `tail` is `YYYY` followed by `parts` `-MM` groups.
fn is_date(tail: &str, parts: usize) -> bool {
    let bytes = tail.as_bytes();
    if bytes.len() != 4 + 3 * parts
        || !bytes[..4].iter().all(u8::is_ascii_digit)
        || !matches!(&tail[..2], "19" | "20")
    {
        return false;
    }
    for part in 0..parts {
        let offset = 4 + part * 3;
        if bytes[offset] != b'-' || !bytes[offset + 1..offset + 3].iter().all(u8::is_ascii_digit) {
            return false;
        }
    }
    true
}

/// Index at which a trailing ` copy`, `-copy`, ` (1)` or `(copy)` begins.
fn trailing_copy_len(stem: &str) -> Option<usize> {
    if stem.ends_with(')')
        && let Some(open) = stem.rfind('(')
    {
        let inner = &stem[open + 1..stem.len() - 1];
        if !inner.is_empty()
            && (inner.eq_ignore_ascii_case("copy")
                || inner.bytes().all(|byte| byte.is_ascii_digit()))
            && let Some(cut) = cut_before(stem, open)
        {
            return Some(cut);
        }
    }
    if let Some(prefix) = stem.strip_suffix("copy") {
        let start = prefix.len();
        return cut_before(stem, start);
    }
    None
}

/// The index before a suffix starting at `start`, consuming one separator.
///
/// A suffix that starts at the beginning of the stem consumes the whole stem;
/// a suffix glued to a word (`reportcopy`) is not a suffix at all.
fn cut_before(stem: &str, start: usize) -> Option<usize> {
    if start == 0 {
        return Some(0);
    }
    matches!(stem.as_bytes()[start - 1], b'-' | b'_' | b' ').then_some(start - 1)
}

/// Lowercase `[a-z0-9-]` slug, at most [`MAX_DOC_CHARS`] bytes, never empty.
fn slugify(stem: &str) -> String {
    let mut out = String::new();
    let mut separator = false;
    for ch in stem.chars() {
        if ch.is_ascii_alphanumeric() {
            if separator && !out.is_empty() && out.len() < MAX_DOC_CHARS {
                out.push('-');
            }
            separator = false;
            if out.len() < MAX_DOC_CHARS {
                out.push(ch.to_ascii_lowercase());
            }
        } else {
            separator = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "attachment".to_owned()
    } else {
        out
    }
}

/// Stage `data` under `.unfiled/<mail-hash>/<safe-name>`.
///
/// The bytes remain on disk whether or not the journal update is accepted;
/// this function never deletes anything. A second, different attachment with
/// the same name in one mail gets a hash-qualified name instead of
/// overwriting the first.
pub fn stage_unfiled(
    store: &JournalStore,
    project: &Project,
    mail_hash: &str,
    data: &AttachmentData,
) -> Result<PathBuf> {
    let sha256 = verify_attachment(data)?;
    let hash = normalize_mail_hash(mail_hash)?;
    let base = project_base(store, project)?;

    let dir_rel = Path::new(UNFILED_DIR).join(&hash);
    // Refuse a symlinked or non-directory `.unfiled` chain before looking at
    // any candidate file; `write_atomic` repeats the check when publishing.
    let _ = real_dir(&base, &dir_rel)?;

    // Keep two different attachments that share a name from overwriting each
    // other. Identical bytes are idempotent and reuse the first path.
    for attempt in 0..128usize {
        let name = if attempt == 0 {
            data.name.clone()
        } else {
            alternate_name(&data.name, &sha256, attempt)
        };
        let rel = dir_rel.join(&name);
        let path = base.join(&rel);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!("refusing symlinked staged attachment {}", path.display());
                }
                if !metadata.is_file() {
                    bail!("staged attachment path {} is not a file", path.display());
                }
                if fs::read(&path)
                    .with_context(|| format!("reading staged attachment {}", path.display()))?
                    == data.bytes
                {
                    return Ok(path);
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                store.write_atomic(&project.slug, &rel, &data.bytes)?;
                return Ok(path);
            }
            Err(err) => {
                return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
            }
        }
    }
    bail!(
        "could not stage attachment {:?}: too many same-named files",
        data.name
    )
}

/// A name for a second, different attachment that shares `name`.
fn alternate_name(name: &str, sha256: &str, attempt: usize) -> String {
    let short = &sha256[..sha256.len().min(8)];
    let suffix = if attempt <= 1 {
        short.to_owned()
    } else {
        format!("{short}-{attempt}")
    };
    match name.rsplit_once('.') {
        Some((stem, extension)) if !stem.is_empty() && !extension.is_empty() => {
            format!("{stem}-{suffix}.{extension}")
        }
        _ => format!("{name}-{suffix}"),
    }
}

/// File one attachment into `attachments/<thread>/<document>/`.
///
/// Creates `vN-<safe-name>` and a `.txt` sidecar when text is present and
/// `cfg.store_extracted_text` is true, then atomically rewrites
/// `MANIFEST.json`. An identical hash under the same document records a
/// reference and returns the existing version with `duplicate = true`.
pub fn file_attachment(
    store: &JournalStore,
    project: &Project,
    src: &AttachmentSource,
    data: &AttachmentData,
    text: Option<&str>,
    cfg: &JournalConfig,
) -> Result<FiledVersion> {
    let sha256 = verify_attachment(data)?;
    validate_thread(&src.thread)?;
    let document = normalize_doc_stem(&data.name);
    let base = project_base(store, project)?;
    let dir_rel = doc_rel(&src.thread, &document);
    let dir_exists = real_dir(&base, &dir_rel)?;

    let mut manifest = read_manifest(&base, &src.thread, &document)?
        .unwrap_or_else(|| Manifest::new(&document, &src.thread));

    // An identical hash under the same document is a duplicate: record the
    // source mail as another reference and return the existing version.
    if let Some(existing) = manifest
        .versions
        .iter()
        .find(|version| version.sha256.eq_ignore_ascii_case(&sha256))
    {
        let version = existing.version;
        let file = existing.file.clone();
        let path = base.join(&dir_rel).join(&file);
        check_version_file(&base, &path)?;
        let same_mail = existing.account == src.account
            && existing.message_id == src.message_id
            && existing.mail_id_hash == src.mail_id_hash;
        let known_reference = manifest.references.iter().any(|reference| {
            reference.sha256.eq_ignore_ascii_case(&sha256)
                && reference.account == src.account
                && reference.message_id == src.message_id
                && reference.mail_id_hash == src.mail_id_hash
        });
        if !same_mail && !known_reference {
            manifest.references.push(ManifestReference {
                sha256: sha256.clone(),
                version,
                received_at: src.received_at.clone(),
                mail_id_hash: src.mail_id_hash.clone(),
                account: src.account.clone(),
                message_id: src.message_id.clone(),
            });
            write_manifest(store, project, &dir_rel, &manifest)?;
        }
        return Ok(FiledVersion {
            document,
            version,
            duplicate: true,
            path,
        });
    }

    // Manifest entries and any version files already on disk both bound the
    // next number, so a lost manifest cannot make us overwrite a file.
    let manifest_max = manifest
        .versions
        .iter()
        .map(|version| version.version)
        .max()
        .unwrap_or(0);
    let scan_max = if dir_exists {
        max_existing_version(&base.join(&dir_rel))?
    } else {
        0
    };
    let version = manifest_max
        .max(scan_max)
        .checked_add(1)
        .ok_or_else(|| anyhow!("attachment version number overflow"))?;

    let file_name = format!("v{version}-{}", data.name);
    let file_rel = dir_rel.join(&file_name);
    let path = base.join(&file_rel);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked attachment {}", path.display());
            }
            bail!(
                "refusing to overwrite existing attachment version {}",
                path.display()
            );
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }

    // Sidecar first: if it fails, no unrecorded version file exists yet. The
    // version file then becomes visible, and the manifest records it last.
    if let Some(text) = text
        && cfg.store_extracted_text
    {
        let sidecar = dir_rel.join(format!("{file_name}.txt"));
        let text = cap_chars(text.to_owned(), cfg.max_extract_chars);
        store.write_atomic(&project.slug, &sidecar, text.as_bytes())?;
    }
    store.write_atomic(&project.slug, &file_rel, &data.bytes)?;

    manifest.versions.push(ManifestVersion {
        version,
        file: file_name,
        sha256,
        size: data.bytes.len() as u64,
        mime: data.mime.clone(),
        received_at: src.received_at.clone(),
        mail_id_hash: src.mail_id_hash.clone(),
        account: src.account.clone(),
        message_id: src.message_id.clone(),
        text: text.is_some(),
    });
    write_manifest(store, project, &dir_rel, &manifest)?;

    Ok(FiledVersion {
        document,
        version,
        duplicate: false,
        path,
    })
}

/// Validate an attachment and return the SHA-256 of its actual bytes.
fn verify_attachment(data: &AttachmentData) -> Result<String> {
    if safe_name(&data.name) != data.name {
        bail!(
            "attachment name {:?} is not a safe single file name",
            data.name
        );
    }
    if !is_storable(&data.mime, &data.name) {
        bail!("attachment {:?} ({}) is not storable", data.name, data.mime);
    }
    let sha256 = hex::encode(sha2::Sha256::digest(&data.bytes));
    if !data.sha256.eq_ignore_ascii_case(&sha256) {
        bail!(
            "attachment {:?} has a SHA-256 that does not match its bytes",
            data.name
        );
    }
    if data.size != data.bytes.len() {
        bail!(
            "attachment {:?} declares {} bytes but carries {}",
            data.name,
            data.size,
            data.bytes.len()
        );
    }
    Ok(sha256)
}

/// The project-relative directory of one document's versions.
fn doc_rel(thread: &str, document: &str) -> PathBuf {
    PathBuf::from(ATTACHMENTS_DIR).join(thread).join(document)
}

/// Resolve and canonicalize `<root>/<slug>` exactly like the store does.
pub(crate) fn project_base(store: &JournalStore, project: &Project) -> Result<PathBuf> {
    validate_slug(&project.slug)?;
    let root = store
        .root
        .canonicalize()
        .with_context(|| format!("reading journal root {}", store.root.display()))?;
    let base = root.join(&project.slug);
    let resolved = base
        .canonicalize()
        .with_context(|| format!("reading project directory {}", base.display()))?;
    if resolved != base {
        bail!(
            "project directory {} is a symlink or escapes the journal root",
            base.display()
        );
    }
    Ok(resolved)
}

/// Validate a project slug: one `[a-z0-9-]` component.
fn validate_slug(slug: &str) -> Result<()> {
    if slug.is_empty()
        || !slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("project slug {slug:?} must be a single [a-z0-9-] component");
    }
    Ok(())
}

/// Validate a thread id used as one directory component.
pub(crate) fn validate_thread(thread: &str) -> Result<()> {
    if thread.is_empty()
        || thread.len() > MAX_COMPONENT_BYTES
        || thread.starts_with('-')
        || thread.ends_with('-')
        || !thread
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("journal thread {thread:?} is not a safe directory name");
    }
    Ok(())
}

/// Validate a mail-hash directory component.
fn normalize_mail_hash(mail_hash: &str) -> Result<String> {
    let hash = mail_hash.trim();
    if hash.is_empty()
        || hash.len() > MAX_COMPONENT_BYTES
        || !hash
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        bail!("mail hash {mail_hash:?} is not a safe directory name");
    }
    Ok(hash.to_ascii_lowercase())
}

/// Walk `rel` below the canonical `base`, refusing symlinks and non-directories.
///
/// Returns `false` at the first missing component; creation is left to
/// [`JournalStore::write_atomic`], which repeats the walk with `create`.
fn real_dir(base: &Path, rel: &Path) -> Result<bool> {
    let mut current = base.to_path_buf();
    for component in rel.components() {
        let Component::Normal(name) = component else {
            bail!(
                "journal directory {} has a non-normal component",
                rel.display()
            );
        };
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    bail!("refusing symlinked journal directory {}", current.display());
                }
                if !metadata.is_dir() {
                    bail!("journal path {} is not a directory", current.display());
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("reading metadata of {}", current.display()));
            }
        }
    }
    Ok(true)
}

/// Read `MANIFEST.json`, or `None` when the document directory is new.
fn read_manifest(base: &Path, thread: &str, document: &str) -> Result<Option<Manifest>> {
    let dir_rel = doc_rel(thread, document);
    if !real_dir(base, &dir_rel)? {
        return Ok(None);
    }
    let path = base.join(&dir_rel).join(MANIFEST);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked attachment manifest {}", path.display());
            }
            if !metadata.is_file() {
                bail!("attachment manifest {} is not a file", path.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolving attachment manifest {}", path.display()))?;
    if !resolved.starts_with(base) {
        bail!(
            "attachment manifest {} escapes the project directory",
            path.display()
        );
    }
    let bytes = fs::read(&resolved)
        .with_context(|| format!("reading attachment manifest {}", path.display()))?;
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing attachment manifest {}", path.display()))?;
    if manifest.document != document || manifest.thread != thread {
        bail!(
            "attachment manifest {} names {}/{} instead of {thread}/{document}",
            path.display(),
            manifest.document,
            manifest.thread
        );
    }
    for version in &manifest.versions {
        if version.version == 0 {
            bail!("attachment manifest {} has version 0", path.display());
        }
        validate_manifest_filename(&version.file)?;
    }
    Ok(Some(manifest))
}

/// Read the document summaries of one thread for the generated indexes.
///
/// `base` must be the canonical project directory. Documents are sorted by
/// slug; a thread without an `attachments/<thread>/` directory has none.
/// Symlinked document directories and files are refused exactly like the
/// filing paths, so an index can never describe content outside the project.
pub(crate) fn read_thread_documents(
    base: &Path,
    thread: &str,
) -> Result<Vec<super::index::DocSummary>> {
    validate_thread(thread)?;
    let dir_rel = Path::new(ATTACHMENTS_DIR).join(thread);
    if !real_dir(base, &dir_rel)? {
        return Ok(Vec::new());
    }
    let dir = base.join(&dir_rel);
    let entries = fs::read_dir(&dir)
        .with_context(|| format!("listing attachment documents {}", dir.display()))?;
    let mut documents = Vec::new();
    for entry in entries {
        let entry =
            entry.with_context(|| format!("listing attachment documents {}", dir.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("reading file type of {}", path.display()))?;
        if file_type.is_symlink() {
            bail!("refusing symlinked attachment document {}", path.display());
        }
        if !file_type.is_dir() {
            continue;
        }
        let Some(document) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(manifest) = (match read_manifest(base, thread, &document) {
            Ok(manifest) => manifest,
            Err(err) => {
                // One damaged document must not abort the whole index rebuild.
                log::warn!("skipping attachment document {thread}/{document}: {err:#}");
                continue;
            }
        }) else {
            continue;
        };
        let Some(latest) = manifest
            .versions
            .iter()
            .max_by_key(|version| version.version)
        else {
            log::warn!(
                "skipping attachment document {thread}/{document}: manifest has no versions"
            );
            continue;
        };
        let mut mails = BTreeSet::new();
        for version in &manifest.versions {
            mails.insert(version.mail_id_hash.clone());
        }
        for reference in &manifest.references {
            mails.insert(reference.mail_id_hash.clone());
        }
        documents.push(super::index::DocSummary {
            document: manifest.document.clone(),
            latest_version: latest.version,
            version_count: manifest.versions.len() as u32,
            latest_size: latest.size,
            latest_date: latest.received_at.clone(),
            latest_file: latest.file.clone(),
            source_mails: mails.into_iter().collect(),
        });
    }
    documents.sort_by(|a, b| a.document.cmp(&b.document));
    Ok(documents)
}

/// One recorded version of a document, for `krantz journal attachment`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VersionInfo {
    pub(crate) thread: String,
    pub(crate) document: String,
    pub(crate) version: u32,
    pub(crate) file: String,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) mime: String,
    pub(crate) received_at: String,
    pub(crate) mail_id_hash: String,
    pub(crate) account: String,
    pub(crate) message_id: String,
    pub(crate) text: bool,
}

/// Read every recorded version of one document, or `None` when it is unknown.
///
/// `document` must be a single normal path component; the manifest directory
/// is still walked through [`real_dir`], so a symlinked document directory is
/// refused rather than described. Read-only.
pub(crate) fn read_document_versions(
    base: &Path,
    thread: &str,
    document: &str,
) -> Result<Option<Vec<VersionInfo>>> {
    validate_thread(thread)?;
    validate_manifest_filename(document)?;
    let Some(manifest) = read_manifest(base, thread, document)? else {
        return Ok(None);
    };
    Ok(Some(
        manifest
            .versions
            .into_iter()
            .map(|version| VersionInfo {
                thread: thread.to_owned(),
                document: manifest.document.clone(),
                version: version.version,
                file: version.file,
                sha256: version.sha256,
                size: version.size,
                mime: version.mime,
                received_at: version.received_at,
                mail_id_hash: version.mail_id_hash,
                account: version.account,
                message_id: version.message_id,
                text: version.text,
            })
            .collect(),
    ))
}

/// One byte file staged under `.unfiled/<mail-hash>/`, for `journal attachments`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnfiledFile {
    pub(crate) size: u64,
    pub(crate) path: String,
}

/// List every file still staged under `.unfiled/`, sorted deterministically.
///
/// A missing `.unfiled/` means nothing is staged. Symlinked directories or
/// files are refused: the CLI must never describe bytes outside the project.
pub(crate) fn list_unfiled(base: &Path) -> Result<Vec<UnfiledFile>> {
    let rel = Path::new(UNFILED_DIR);
    if !real_dir(base, rel)? {
        return Ok(Vec::new());
    }
    let dir = base.join(rel);
    let mut files = Vec::new();
    for hash_entry in fs::read_dir(&dir)
        .with_context(|| format!("listing staged attachments {}", dir.display()))?
    {
        let hash_entry =
            hash_entry.with_context(|| format!("listing staged attachments {}", dir.display()))?;
        let hash_path = hash_entry.path();
        let hash_type = hash_entry
            .file_type()
            .with_context(|| format!("reading file type of {}", hash_path.display()))?;
        if hash_type.is_symlink() {
            bail!(
                "refusing symlinked staged directory {}",
                hash_path.display()
            );
        }
        if !hash_type.is_dir() {
            continue;
        }
        let Some(mail_hash) = hash_entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        for file_entry in fs::read_dir(&hash_path)
            .with_context(|| format!("listing staged attachments {}", hash_path.display()))?
        {
            let file_entry = file_entry
                .with_context(|| format!("listing staged attachments {}", hash_path.display()))?;
            let path = file_entry.path();
            let file_type = file_entry
                .file_type()
                .with_context(|| format!("reading file type of {}", path.display()))?;
            if file_type.is_symlink() {
                bail!("refusing symlinked staged attachment {}", path.display());
            }
            if !file_type.is_file() {
                continue;
            }
            let Some(name) = file_entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let size = file_entry
                .metadata()
                .with_context(|| format!("reading metadata of {}", path.display()))?
                .len();
            files.push(UnfiledFile {
                size,
                path: Path::new(UNFILED_DIR)
                    .join(&mail_hash)
                    .join(&name)
                    .display()
                    .to_string(),
            });
        }
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}

/// Atomically rewrite the document manifest.
fn write_manifest(
    store: &JournalStore,
    project: &Project,
    dir_rel: &Path,
    manifest: &Manifest,
) -> Result<()> {
    let mut bytes =
        serde_json::to_vec_pretty(manifest).context("serializing attachment manifest")?;
    bytes.push(b'\n');
    store.write_atomic(&project.slug, &dir_rel.join(MANIFEST), &bytes)
}

/// Require a manifest-supplied file name to be one normal path component.
fn validate_manifest_filename(file: &str) -> Result<()> {
    if file.is_empty() || file.contains('\\') || file.chars().any(char::is_control) {
        bail!("manifest file name {file:?} is not a safe path component");
    }
    let mut components = Path::new(file).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => bail!("manifest file name {file:?} is not a single path component"),
    }
}

/// Check that a duplicate's version file is still a real file.
fn check_version_file(base: &Path, path: &Path) -> Result<()> {
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolving attachment version {}", path.display()))?;
    if !resolved.starts_with(base) {
        bail!(
            "attachment version {} escapes the project directory",
            path.display()
        );
    }
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("reading metadata of {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!(
            "attachment version {} is not a regular file",
            path.display()
        );
    }
    Ok(())
}

/// Highest `vN-…` number already present in the document directory.
fn max_existing_version(dir: &Path) -> Result<u32> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("listing attachment versions {}", dir.display()))?;
    let mut max = 0;
    for entry in entries {
        let entry =
            entry.with_context(|| format!("listing attachment versions {}", dir.display()))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if let Some(version) = version_prefix(&name) {
            max = max.max(version);
        }
    }
    Ok(max)
}

/// Parse the `N` of a `vN-…` filename.
fn version_prefix(name: &str) -> Option<u32> {
    let rest = name.strip_prefix('v')?;
    let (digits, _) = rest.split_once('-')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok().filter(|version| *version > 0)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    use super::*;

    struct Fixture {
        _tmp: TempDir,
        root: PathBuf,
        store: JournalStore,
        project: Project,
    }

    fn fixture() -> Fixture {
        let tmp = tempfile::tempdir().expect("temp dir");
        let root = tmp.path().to_path_buf();
        let dir = root.join("krantz");
        fs::create_dir_all(&dir).expect("project dir");
        let store = JournalStore::new(root.clone());
        let project = Project {
            slug: "krantz".to_owned(),
            name: "Krantz".to_owned(),
            description: "Mail triage agent.".to_owned(),
            aliases: Vec::new(),
            keywords: Vec::new(),
            enabled: true,
            dir,
            notes: String::new(),
        };
        Fixture {
            _tmp: tmp,
            root,
            store,
            project,
        }
    }

    fn data(name: &str, mime: &str, bytes: &[u8]) -> AttachmentData {
        AttachmentData {
            name: name.to_owned(),
            mime: mime.to_owned(),
            size: bytes.len(),
            sha256: hex::encode(Sha256::digest(bytes)),
            bytes: bytes.to_vec(),
        }
    }

    fn source(thread: &str, message: &str) -> AttachmentSource {
        AttachmentSource {
            account: "alice@example.org".to_owned(),
            message_id: format!("message-{message}"),
            mail_id_hash: format!("mailhash{message}"),
            received_at: "2026-12-02T10:00:00Z".to_owned(),
            thread: thread.to_owned(),
        }
    }

    fn cfg() -> JournalConfig {
        JournalConfig::default()
    }

    fn manifest_of(version_path: &Path) -> serde_json::Value {
        let bytes = fs::read(version_path.parent().unwrap().join(MANIFEST)).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn sidecar(path: &Path) -> PathBuf {
        PathBuf::from(format!("{}.txt", path.display()))
    }

    #[test]
    fn report_pdf_then_report_v2_becomes_v1_and_v2() {
        let f = fixture();
        let first = data("report.pdf", "application/pdf", b"first body");
        let one = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &first,
            None,
            &cfg(),
        )
        .unwrap();
        assert_eq!(one.document, "report");
        assert_eq!(one.version, 1);
        assert!(!one.duplicate);
        assert!(
            one.path
                .ends_with("attachments/2026-12-01-report/report/v1-report.pdf")
        );

        let second = data("report_v2.pdf", "application/pdf", b"second body");
        let two = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "2"),
            &second,
            Some("second body"),
            &cfg(),
        )
        .unwrap();
        assert_eq!(two.document, "report");
        assert_eq!(two.version, 2);
        assert!(!two.duplicate);
        assert!(
            two.path
                .ends_with("attachments/2026-12-01-report/report/v2-report_v2.pdf")
        );
        assert_eq!(fs::read(&one.path).unwrap(), b"first body");
        assert_eq!(fs::read(&two.path).unwrap(), b"second body");

        let manifest = manifest_of(&two.path);
        assert_eq!(manifest["versions"].as_array().unwrap().len(), 2);
        assert_eq!(manifest["versions"][0]["version"], 1);
        assert_eq!(manifest["versions"][1]["version"], 2);
    }

    #[test]
    fn identical_hash_is_a_duplicate_reference() {
        let f = fixture();
        let bytes = b"same bytes";
        let first = data("report.pdf", "application/pdf", bytes);
        let one = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &first,
            None,
            &cfg(),
        )
        .unwrap();

        let again = data("report (1).pdf", "application/pdf", bytes);
        let two = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "2"),
            &again,
            None,
            &cfg(),
        )
        .unwrap();
        assert!(two.duplicate);
        assert_eq!(two.version, 1);
        assert_eq!(two.path, one.path);
        assert!(!two.path.with_file_name("v2-report (1).pdf").exists());

        let manifest = manifest_of(&one.path);
        assert_eq!(manifest["versions"].as_array().unwrap().len(), 1);
        let refs = manifest["references"].as_array().unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["version"], 1);
        assert_eq!(refs[0]["mail_id_hash"], "mailhash2");
    }

    #[test]
    fn same_hash_in_another_thread_is_separate() {
        let f = fixture();
        let bytes = b"shared bytes";
        let first = data("report.pdf", "application/pdf", bytes);
        let one = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &first,
            None,
            &cfg(),
        )
        .unwrap();
        let two = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-02-other", "1"),
            &first,
            None,
            &cfg(),
        )
        .unwrap();
        assert!(!two.duplicate);
        assert_eq!(two.version, 1);
        assert_ne!(one.path, two.path);
        assert!(
            two.path
                .ends_with("attachments/2026-12-02-other/report/v1-report.pdf")
        );
        assert_eq!(fs::read(&one.path).unwrap(), bytes);
        assert_eq!(fs::read(&two.path).unwrap(), bytes);
    }

    #[test]
    fn same_hash_under_another_document_is_separate() {
        let f = fixture();
        let bytes = b"shared bytes";
        let report = data("report.pdf", "application/pdf", bytes);
        let notes = data("notes.pdf", "application/pdf", bytes);
        let one = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &report,
            None,
            &cfg(),
        )
        .unwrap();
        let two = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "2"),
            &notes,
            None,
            &cfg(),
        )
        .unwrap();
        assert_eq!(two.document, "notes");
        assert_eq!(two.version, 1);
        assert!(!two.duplicate);
        assert_ne!(one.path, two.path);
    }

    #[test]
    fn report_parenthesis_one_groups_with_report() {
        let f = fixture();
        let one = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &data("report.pdf", "application/pdf", b"one"),
            None,
            &cfg(),
        )
        .unwrap();
        let two = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "2"),
            &data("report (1).pdf", "application/pdf", b"two"),
            None,
            &cfg(),
        )
        .unwrap();
        assert_eq!(one.document, "report");
        assert_eq!(two.document, "report");
        assert_eq!(two.version, 2);
    }

    #[test]
    fn traversal_executables_and_bad_threads_are_refused() {
        let f = fixture();
        let traversal = data("../../etc/passwd.pdf", "application/pdf", b"x");
        assert!(
            file_attachment(
                &f.store,
                &f.project,
                &source("2026-12-01-report", "1"),
                &traversal,
                None,
                &cfg(),
            )
            .is_err()
        );
        assert!(!f.root.join("etc").exists());

        let exe = data("evil.exe", "application/pdf", b"x");
        assert!(
            file_attachment(
                &f.store,
                &f.project,
                &source("2026-12-01-report", "1"),
                &exe,
                None,
                &cfg(),
            )
            .is_err()
        );

        let exe_mime = data("report.pdf", "application/x-msdownload", b"x");
        assert!(
            file_attachment(
                &f.store,
                &f.project,
                &source("2026-12-01-report", "1"),
                &exe_mime,
                None,
                &cfg(),
            )
            .is_err()
        );

        let good = data("report.pdf", "application/pdf", b"x");
        assert!(
            file_attachment(
                &f.store,
                &f.project,
                &source("../escape", "1"),
                &good,
                None,
                &cfg(),
            )
            .is_err()
        );
        assert!(stage_unfiled(&f.store, &f.project, "../escape", &good).is_err());
    }

    #[test]
    fn sidecar_data_and_manifest_are_0600() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let f = fixture();
        let filed = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &data("report.pdf", "application/pdf", b"pdf bytes"),
            Some("extracted text\n"),
            &cfg(),
        )
        .unwrap();
        let side = sidecar(&filed.path);
        assert_eq!(fs::read_to_string(&side).unwrap(), "extracted text\n");
        #[cfg(unix)]
        {
            for path in [&filed.path, &side, &filed.path.with_file_name(MANIFEST)] {
                let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{} is not 0600", path.display());
            }
        }
    }

    #[test]
    fn manifest_records_the_version_metadata() {
        let f = fixture();
        let filed = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &data("report.pdf", "application/pdf", b"pdf bytes"),
            Some("text"),
            &cfg(),
        )
        .unwrap();
        let manifest = manifest_of(&filed.path);
        assert_eq!(manifest["document"], "report");
        assert_eq!(manifest["thread"], "2026-12-01-report");
        let version = &manifest["versions"][0];
        assert_eq!(version["version"], 1);
        assert_eq!(version["file"], "v1-report.pdf");
        assert_eq!(version["sha256"], hex::encode(Sha256::digest(b"pdf bytes")));
        assert_eq!(version["size"], 9);
        assert_eq!(version["mime"], "application/pdf");
        assert_eq!(version["received_at"], "2026-12-02T10:00:00Z");
        assert_eq!(version["mail_id_hash"], "mailhash1");
        assert_eq!(version["account"], "alice@example.org");
        assert_eq!(version["message_id"], "message-1");
        assert_eq!(version["text"], true);

        let dir = filed.path.parent().unwrap();
        for entry in fs::read_dir(dir).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().starts_with(".tmp"),
                "atomic write left a temp file behind"
            );
        }
    }

    #[test]
    fn unfiled_bytes_survive_a_failed_update() {
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt;

        let f = fixture();
        let attachment = data("report.pdf", "application/pdf", b"staged bytes");
        let staged = stage_unfiled(&f.store, &f.project, "abc123", &attachment).unwrap();
        assert!(
            staged.ends_with(".unfiled/abc123/report.pdf"),
            "unexpected stage path {}",
            staged.display()
        );
        assert_eq!(fs::read(&staged).unwrap(), b"staged bytes");
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&staged).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // A failing filing attempt must not remove the staged copy.
        let err = file_attachment(
            &f.store,
            &f.project,
            &source("../bad", "1"),
            &attachment,
            None,
            &cfg(),
        );
        assert!(err.is_err());
        assert_eq!(fs::read(&staged).unwrap(), b"staged bytes");
    }

    #[test]
    fn staging_same_name_with_different_bytes_does_not_overwrite() {
        let f = fixture();
        let first = data("report.pdf", "application/pdf", b"first");
        let second = data("report.pdf", "application/pdf", b"second");
        let one = stage_unfiled(&f.store, &f.project, "abc123", &first).unwrap();
        let two = stage_unfiled(&f.store, &f.project, "abc123", &second).unwrap();
        assert_ne!(one, two);
        assert_eq!(fs::read(&one).unwrap(), b"first");
        assert_eq!(fs::read(&two).unwrap(), b"second");

        // Staging the same bytes again is idempotent, not a third file.
        let again = stage_unfiled(&f.store, &f.project, "abc123", &first).unwrap();
        assert_eq!(again, one);
    }

    #[cfg(unix)]
    #[test]
    fn cross_thread_versions_are_copies_not_hardlinks() {
        use std::os::unix::fs::MetadataExt;

        let f = fixture();
        let attachment = data("report.pdf", "application/pdf", b"shared");
        let one = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &attachment,
            None,
            &cfg(),
        )
        .unwrap();
        let two = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-02-other", "1"),
            &attachment,
            None,
            &cfg(),
        )
        .unwrap();
        let a = fs::metadata(&one.path).unwrap();
        let b = fs::metadata(&two.path).unwrap();
        assert_eq!(a.nlink(), 1);
        assert_eq!(b.nlink(), 1);
        assert_ne!(a.ino(), b.ino());
        assert_eq!(a.dev(), b.dev());
    }

    #[test]
    fn sidecar_is_skipped_when_disabled_but_text_is_recorded() {
        let f = fixture();
        let cfg = JournalConfig {
            store_extracted_text: false,
            ..JournalConfig::default()
        };
        let filed = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &data("report.pdf", "application/pdf", b"pdf bytes"),
            Some("extracted"),
            &cfg,
        )
        .unwrap();
        assert!(!sidecar(&filed.path).exists());
        assert_eq!(manifest_of(&filed.path)["versions"][0]["text"], true);
    }

    #[test]
    fn sidecar_text_is_capped_at_the_configured_limit() {
        let f = fixture();
        let cfg = JournalConfig {
            max_extract_chars: 5,
            ..JournalConfig::default()
        };
        let filed = file_attachment(
            &f.store,
            &f.project,
            &source("2026-12-01-report", "1"),
            &data("report.pdf", "application/pdf", b"pdf bytes"),
            Some("0123456789"),
            &cfg,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(sidecar(&filed.path)).unwrap(), "01234");
    }

    #[test]
    fn normalize_doc_stem_strips_versions_dates_and_copies() {
        assert_eq!(normalize_doc_stem("report.pdf"), "report");
        assert_eq!(normalize_doc_stem("report_v2.pdf"), "report");
        assert_eq!(normalize_doc_stem("report-v2.pdf"), "report");
        assert_eq!(normalize_doc_stem("report (1).pdf"), "report");
        assert_eq!(normalize_doc_stem("report-2026-03.pdf"), "report");
        assert_eq!(normalize_doc_stem("report_2026-03-01.pdf"), "report");
        assert_eq!(normalize_doc_stem("Report Copy.PDF"), "report");
        assert_eq!(
            normalize_doc_stem("Quarterly Report (2).docx"),
            "quarterly-report"
        );
        assert_eq!(normalize_doc_stem("no-extension"), "no-extension");
        assert_eq!(normalize_doc_stem(""), "attachment");
        assert_eq!(normalize_doc_stem("..."), "attachment");
    }
}
