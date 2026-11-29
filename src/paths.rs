//! Filesystem layout for krantz: config, state, and queue locations.
//!
//! Directories are created with mode `0700`; files with `0600`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};

use crate::config::{DEFAULT_JOURNAL_ROOT, JournalConfig};

/// Every file location krantz reads or writes, resolved from one layout.
#[derive(Clone)]
pub struct Paths {
    /// Config directory: `$XDG_CONFIG_HOME/krantz` (or `root/config` under a
    /// sandbox root).
    pub config_dir: PathBuf,
    /// State directory: `$XDG_STATE_HOME/krantz` (or `root/state` under a
    /// sandbox root).
    pub state_dir: PathBuf,
    /// Data directory: `$XDG_DATA_HOME/krantz` (or `root/data` under a
    /// sandbox root); the default journal root lives under it.
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub categories_file: PathBuf,
    // Produced interface for the later subcommands (status, run, ...): not
    // read by the binary yet.
    #[allow(dead_code)]
    pub state_file: PathBuf,
    #[allow(dead_code)]
    pub audit_file: PathBuf,
    #[allow(dead_code)]
    pub cache_file: PathBuf,
    pub pending_dir: PathBuf,
    pub decisions_dir: PathBuf,
    pub control_dir: PathBuf,
    pub failed_dir: PathBuf,
    #[allow(dead_code)]
    pub pid_file: PathBuf,
}

impl Paths {
    /// Resolve the standard XDG layout from the environment.
    ///
    /// Falls back to `~/.config` / `~/.local/state` / `~/.local/share` when
    /// `XDG_CONFIG_HOME`, `XDG_STATE_HOME` or `XDG_DATA_HOME` is unset or
    /// empty.
    pub fn from_env() -> Result<Paths> {
        let home = || home_dir().context("HOME is not set and no XDG directory is configured");
        let config_base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            Some(v) => PathBuf::from(v),
            None => home()?.join(".config"),
        };
        let state_base = match std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            Some(v) => PathBuf::from(v),
            None => home()?.join(".local").join("state"),
        };
        let data_base = match std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            Some(v) => PathBuf::from(v),
            None => home()?.join(".local").join("share"),
        };
        Ok(Paths::new(
            config_base.join("krantz"),
            state_base.join("krantz"),
            data_base.join("krantz"),
        ))
    }

    /// Layout under a single sandbox root: `root/config`, `root/state` and
    /// `root/data`.
    ///
    /// Produced interface: exercised by the unit tests below and consumed by
    /// later subcommands that operate on a sandbox root.
    #[allow(dead_code)]
    pub fn under(root: &Path) -> Paths {
        Paths::new(root.join("config"), root.join("state"), root.join("data"))
    }

    fn new(config_dir: PathBuf, state_dir: PathBuf, data_dir: PathBuf) -> Paths {
        Paths {
            config_file: config_dir.join("config.toml"),
            categories_file: config_dir.join("categories.md"),
            state_file: state_dir.join("state.json"),
            audit_file: state_dir.join("audit.jsonl"),
            cache_file: state_dir.join("cache.json"),
            pending_dir: state_dir.join("pending"),
            decisions_dir: state_dir.join("decisions"),
            control_dir: state_dir.join("control"),
            failed_dir: state_dir.join("failed"),
            pid_file: state_dir.join("krantz.pid"),
            config_dir,
            state_dir,
            data_dir,
        }
    }

    /// Resolve `[journal] root` to a concrete directory, expanding `~`.
    ///
    /// The documented default resolves to `data_dir/journal`, so a sandbox
    /// layout keeps it inside the sandbox. Called at startup, never from
    /// config validation: it reads `HOME` but creates and stats nothing.
    pub fn journal_root(&self, journal: &JournalConfig) -> Result<PathBuf> {
        if journal.root == DEFAULT_JOURNAL_ROOT {
            return Ok(self.data_dir.join("journal"));
        }
        let root = journal.root.as_str();
        if root.trim().is_empty() {
            bail!("journal.root must not be empty");
        }
        let expanded = if root == "~" {
            home_dir().context("journal.root is \"~\" but HOME is not set")?
        } else if let Some(rest) = root.strip_prefix("~/") {
            if rest.starts_with('/') {
                bail!("journal.root {root:?} must not escape HOME");
            }
            home_dir()
                .context("journal.root starts with \"~/\" but HOME is not set")?
                .join(rest)
        } else {
            PathBuf::from(root)
        };
        if !expanded.is_absolute() {
            bail!("journal.root must be an absolute path, got {root:?}");
        }
        Ok(expanded)
    }

    /// Create every directory in the layout with mode `0700`. Idempotent.
    pub fn ensure(&self) -> Result<()> {
        for dir in [
            &self.config_dir,
            &self.state_dir,
            &self.data_dir,
            &self.pending_dir,
            &self.decisions_dir,
            &self.control_dir,
            &self.failed_dir,
        ] {
            create_dir_all_0700(dir)
                .with_context(|| format!("creating directory {}", dir.display()))?;
        }
        Ok(())
    }
}

/// `HOME` as a path, or `None` when it is unset or empty.
fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Create `dir` and any missing parents, each with mode `0700`.
pub(crate) fn create_dir_all_0700(dir: &Path) -> std::io::Result<()> {
    match dir.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a directory", dir.display()),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_all_0700(parent)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Create `dir` and any missing parents, each with mode `0700`, following an
/// existing symlink that resolves to a directory.
///
/// Unlike [`create_dir_all_0700`], an existing symlink-to-directory is
/// accepted; every other non-directory (including a dangling symlink) is
/// refused.
pub(crate) fn create_dir_all_0700_follow(dir: &Path) -> std::io::Result<()> {
    match fs::metadata(dir) {
        Ok(metadata) if metadata.is_dir() => return Ok(()),
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a directory", dir.display()),
            ));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    if fs::symlink_metadata(dir).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("{} is a dangling symlink", dir.display()),
        ));
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_all_0700_follow(parent)?;
    }
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

/// Write `contents` to `path` atomically: a temp file in the same directory,
/// mode `0600`, fsync, then rename over the destination.
pub(crate) fn write_atomic(path: &Path, contents: &str) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("path {} has no parent directory", path.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| anyhow!("path {} has no file name", path.display()))?;
    let tmp = dir.join(format!(".{}.tmp", file_name.to_string_lossy()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&tmp)
        .with_context(|| format!("creating temp file {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 on {}", tmp.display()))?;
    }
    if let Err(err) = file
        .write_all(contents.as_bytes())
        .with_context(|| format!("writing {}", tmp.display()))
        .and_then(|()| {
            file.sync_all()
                .with_context(|| format!("fsyncing {}", tmp.display()))
        })
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path)
        .with_context(|| format!("renaming {} to {}", tmp.display(), path.display()))
    {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Write a new file without replacing anything: mode `0600`, `create_new`,
/// fsync, no rename. An existing path fails with `AlreadyExists` and is left
/// untouched; a failure after creation removes the partial file.
pub(crate) fn write_new(path: &Path, contents: &str) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 on {}", path.display()))
        {
            drop(file);
            let _ = fs::remove_file(path);
            return Err(err);
        }
    }
    if let Err(err) = file
        .write_all(contents.as_bytes())
        .with_context(|| format!("writing {}", path.display()))
        .and_then(|()| {
            file.sync_all()
                .with_context(|| format!("fsyncing {}", path.display()))
        })
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_mode(path: &Path, expected: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, expected, "{}", path.display());
        }
        #[cfg(not(unix))]
        let _ = (path, expected);
    }

    #[test]
    fn under_lays_out_all_files() {
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        assert_eq!(paths.config_dir, PathBuf::from("/tmp/krantz-test/config"));
        assert_eq!(paths.state_dir, PathBuf::from("/tmp/krantz-test/state"));
        assert_eq!(paths.data_dir, PathBuf::from("/tmp/krantz-test/data"));
        assert_eq!(
            paths.config_file,
            PathBuf::from("/tmp/krantz-test/config/config.toml")
        );
        assert_eq!(
            paths.categories_file,
            PathBuf::from("/tmp/krantz-test/config/categories.md")
        );
        assert_eq!(
            paths.state_file,
            PathBuf::from("/tmp/krantz-test/state/state.json")
        );
        assert_eq!(
            paths.audit_file,
            PathBuf::from("/tmp/krantz-test/state/audit.jsonl")
        );
        assert_eq!(
            paths.cache_file,
            PathBuf::from("/tmp/krantz-test/state/cache.json")
        );
        assert_eq!(
            paths.pending_dir,
            PathBuf::from("/tmp/krantz-test/state/pending")
        );
        assert_eq!(
            paths.decisions_dir,
            PathBuf::from("/tmp/krantz-test/state/decisions")
        );
        assert_eq!(
            paths.control_dir,
            PathBuf::from("/tmp/krantz-test/state/control")
        );
        assert_eq!(
            paths.failed_dir,
            PathBuf::from("/tmp/krantz-test/state/failed")
        );
        assert_eq!(
            paths.pid_file,
            PathBuf::from("/tmp/krantz-test/state/krantz.pid")
        );
    }

    #[test]
    fn ensure_creates_directories_0700_and_is_idempotent() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        paths.ensure().unwrap();
        for dir in [
            &paths.config_dir,
            &paths.state_dir,
            &paths.data_dir,
            &paths.pending_dir,
            &paths.decisions_dir,
            &paths.control_dir,
            &paths.failed_dir,
        ] {
            assert!(dir.is_dir(), "{}", dir.display());
            assert_mode(dir, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_0700_follow_accepts_a_symlinked_directory() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();

        create_dir_all_0700_follow(&link).unwrap();
        let nested = link.join("nested/deeper");
        create_dir_all_0700_follow(&nested).unwrap();

        assert!(nested.is_dir());
        assert_eq!(
            fs::canonicalize(&nested).unwrap(),
            target.join("nested/deeper")
        );
        assert_mode(&target.join("nested"), 0o700);
        assert_mode(&target.join("nested/deeper"), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn create_dir_all_0700_follow_refuses_a_non_directory_and_a_dangling_symlink() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("file");
        fs::write(&file, "not a directory").unwrap();
        let err = create_dir_all_0700_follow(&file).unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");

        let dangling = tmp.path().join("dangling");
        symlink(tmp.path().join("missing-target"), &dangling).unwrap();
        let err = create_dir_all_0700_follow(&dangling).unwrap_err();
        assert!(err.to_string().contains("dangling symlink"), "{err}");
    }

    #[test]
    fn create_dir_all_0700_refuses_a_symlinked_directory() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            let tmp = tempfile::tempdir().unwrap();
            let target = tmp.path().join("target");
            fs::create_dir(&target).unwrap();
            let link = tmp.path().join("link");
            symlink(&target, &link).unwrap();
            assert!(
                create_dir_all_0700(&link).is_err(),
                "the non-following helper must refuse a symlink"
            );
        }
    }

    #[test]
    fn write_atomic_writes_0600_and_replaces_existing() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("data.txt");
        write_atomic(&target, "first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");
        assert_mode(&target, 0o600);
        write_atomic(&target, "second").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "second");
        let leftovers: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    #[test]
    fn write_new_creates_0600_and_refuses_to_replace() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("new.txt");
        write_new(&target, "first").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");
        assert_mode(&target, 0o600);

        let err = write_new(&target, "second").unwrap_err();
        assert!(
            err.root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|err| err.kind() == std::io::ErrorKind::AlreadyExists),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "first",
            "write_new must never overwrite a concurrent creator's file"
        );
    }

    // --- journal root (design §11) ---

    fn journal_with_root(root: &str) -> JournalConfig {
        JournalConfig {
            root: root.into(),
            ..JournalConfig::default()
        }
    }

    #[test]
    fn journal_root_uses_a_concrete_path() {
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        assert_eq!(
            paths
                .journal_root(&journal_with_root("/var/lib/krantz/journal"))
                .unwrap(),
            PathBuf::from("/var/lib/krantz/journal")
        );
    }

    #[test]
    fn journal_root_expands_tilde_via_home() {
        let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
            return;
        };
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        assert_eq!(
            paths.journal_root(&journal_with_root("~/journal")).unwrap(),
            PathBuf::from(&home).join("journal")
        );
        assert_eq!(
            paths.journal_root(&journal_with_root("~")).unwrap(),
            PathBuf::from(&home)
        );
    }

    #[test]
    fn journal_root_default_resolves_under_data_dir() {
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        assert_eq!(
            paths.journal_root(&JournalConfig::default()).unwrap(),
            PathBuf::from("/tmp/krantz-test/data/journal")
        );
        // An explicit copy of the documented default stays sandboxed too.
        assert_eq!(
            paths
                .journal_root(&journal_with_root(DEFAULT_JOURNAL_ROOT))
                .unwrap(),
            PathBuf::from("/tmp/krantz-test/data/journal")
        );
    }

    #[test]
    fn journal_root_rejects_relative_root() {
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        for root in ["journal", "./journal", "../journal", "~other/journal"] {
            let err = paths.journal_root(&journal_with_root(root)).unwrap_err();
            assert!(
                format!("{err:#}").contains("absolute"),
                "unexpected error for {root:?}: {err:#}"
            );
        }
    }

    #[test]
    fn journal_root_rejects_tilde_path_that_escapes_home() {
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        for root in ["~//etc", "~///tmp/journal"] {
            let err = paths.journal_root(&journal_with_root(root)).unwrap_err();
            assert!(
                format!("{err:#}").contains("escape"),
                "unexpected error for {root:?}: {err:#}"
            );
        }
    }

    #[test]
    fn journal_root_rejects_empty_root() {
        let paths = Paths::under(Path::new("/tmp/krantz-test"));
        assert!(paths.journal_root(&journal_with_root("   ")).is_err());
    }
}
