//! Pending journal proposals (design §8).
//!
//! A proposal that trips a guard is never written into the journal. It is kept
//! as `pending/<id>.json` (proposal plus review metadata) so a human can
//! inspect, accept, or reject it later. Writes are atomic and `0600`; the
//! directory is `0700` and symlinks are refused, exactly like the journal
//! store.
//!
//! Task 9 only writes pending proposals. Diff generation and the
//! list/accept/reject verbs are added by the review task.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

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
}

/// Write `p` to `<project_dir>/pending/<id>.json` atomically, `0600`.
///
/// The target must not be a symlink and the pending directory chain must be
/// real directories; a failure leaves no partially written JSON behind.
pub fn write_pending(project_dir: &Path, p: &PendingJournal) -> Result<()> {
    if !super::guard::is_safe_thread_id(&p.id) {
        bail!("pending id {:?} is not a safe path component", p.id);
    }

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

    let dir = project_dir.join(PENDING_DIR);
    match fs::symlink_metadata(&dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked pending directory {}", dir.display());
            }
            if !metadata.is_dir() {
                bail!("pending path {} is not a directory", dir.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => create_dir_0700(&dir)?,
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", dir.display()));
        }
    }

    let path = dir.join(format!("{}.json", p.id));
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!(
                    "refusing to replace symlinked pending file {}",
                    path.display()
                );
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

    let mut bytes = serde_json::to_vec_pretty(p)
        .with_context(|| format!("serializing pending proposal {}", p.id))?;
    bytes.push(b'\n');
    atomic::write_atomic(&path, &bytes)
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
}
