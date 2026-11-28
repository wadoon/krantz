//! Atomic file writes with directory fsync (spec §12).
//!
//! Every file the store publishes is written as: temp file in the same
//! directory, mode `0600`, fsync, rename over the destination, fsync of the
//! directory. Distinct from [`crate::paths::write_atomic`], which predates
//! the directory-fsync requirement; the daemon-facing store APIs use this
//! one.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use tempfile::NamedTempFile;

/// Write `bytes` to `path` atomically: a temp file in the same directory,
/// mode `0600`, file fsync, rename over `path`, directory fsync.
///
/// A temp file left behind is impossible on failure: it is removed with the
/// dropped [`NamedTempFile`].
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("path {} has no parent directory", path.display()))?;
    let tmp = NamedTempFile::new_in(dir)
        .with_context(|| format!("creating temp file in {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 on temp file in {}", dir.display()))?;
    }
    tmp.as_file()
        .write_all(bytes)
        .with_context(|| format!("writing temp file for {}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("fsyncing temp file for {}", path.display()))?;
    tmp.persist(path)
        .with_context(|| format!("renaming temp file to {}", path.display()))?;
    // Durability of the rename itself.
    let dir_file = File::open(dir)
        .with_context(|| format!("opening directory {} for fsync", dir.display()))?;
    dir_file
        .sync_all()
        .with_context(|| format!("fsyncing directory {}", dir.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_no_temp_files(dir: &Path) {
        let leftovers: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn write_atomic_writes_0600_and_replaces_existing() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        write_atomic(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        write_atomic(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        assert_no_temp_files(tmp.path());
    }

    #[test]
    fn atomic_write_leaves_no_temp_files() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        write_atomic(&path, b"hello").unwrap();
        let entries: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["state.json".to_string()]);
    }
}
