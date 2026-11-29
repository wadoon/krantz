//! Typed config builder and atomic install for the setup wizard (design §7, §9).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use chrono::Utc;

use crate::config::{
    AccountConfig, ActionsConfig, CalendarConfig, Config, General, JournalConfig, LimitsConfig,
    LlmConfig, NotifyConfig,
};
use crate::paths::{Paths, write_atomic, write_new};

use super::optional_step::JournalProject;

/// A config being assembled by the wizard.
pub struct Draft {
    pub general: General,
    pub llm: LlmConfig,
    pub accounts: BTreeMap<String, AccountConfig>,
    pub calendars: BTreeMap<String, CalendarConfig>,
    pub notify: NotifyConfig,
    pub limits: LimitsConfig,
    pub actions: ActionsConfig,
    pub journal: JournalConfig,
    /// The optional first project; Task 8 writes it after `install`.
    pub journal_project: Option<JournalProject>,
}

impl Draft {
    /// A valid starting point: every value the wizard would accept unchanged.
    pub fn new() -> Self {
        Draft {
            general: General {
                timezone: detect_timezone(),
                dry_run: true,
                log_level: "info".into(),
                log_message_bodies: false,
                poll_interval_seconds: 60,
                allow_insecure: false,
                allow_plaintext: false,
            },
            llm: LlmConfig {
                base_url: "http://127.0.0.1:11434/v1".into(),
                model: "qwen2.5:7b-instruct".into(),
                api_key_env: None,
                api_key_cmd: Vec::new(),
                timeout_seconds: 60,
                max_input_chars: 6000,
                max_response_bytes: 65536,
                temperature: 0.0,
                fallback_models: Vec::new(),
                send_body: true,
            },
            accounts: BTreeMap::new(),
            calendars: BTreeMap::new(),
            notify: NotifyConfig::default(),
            limits: LimitsConfig::default(),
            actions: ActionsConfig::default(),
            journal: JournalConfig::default(),
            journal_project: None,
        }
    }

    /// Validate the draft and force `general.dry_run = true`.
    ///
    /// The returned `Config` is never written by this method; a validation
    /// error therefore leaves every file untouched.
    pub fn build(&self) -> Result<Config> {
        let mut general = self.general.clone();
        general.dry_run = true;
        let config = Config {
            general,
            llm: self.llm.clone(),
            accounts: self.accounts.clone(),
            calendars: self.calendars.clone(),
            notify: self.notify.clone(),
            limits: self.limits.clone(),
            journal: self.journal.clone(),
            actions: self.actions.clone(),
        };
        config
            .validate()
            .context("validating the drafted configuration")?;
        Ok(config)
    }

    /// Serialize the validated config as pretty TOML.
    ///
    /// Serializing a `Config` (not the `Draft`) keeps the field names, table
    /// names and secret redaction identical to the loaded config format.
    pub fn to_toml(&self) -> Result<String> {
        let config = self.build()?;
        toml::to_string_pretty(&config).context("serializing the configuration as TOML")
    }
}

impl Default for Draft {
    fn default() -> Self {
        Draft::new()
    }
}

/// Detect the local IANA timezone: `TZ`, then `/etc/timezone`, then `UTC`.
fn detect_timezone() -> String {
    let tz = std::env::var("TZ").ok();
    let etc = std::fs::read_to_string("/etc/timezone").ok();
    timezone_from(tz.as_deref(), etc.as_deref())
}

/// The pure timezone choice behind [`detect_timezone`]: the first trimmed,
/// non-empty candidate wins, and `UTC` is the fallback.
fn timezone_from(tz_env: Option<&str>, etc_timezone: Option<&str>) -> String {
    for candidate in [tz_env, etc_timezone].into_iter().flatten() {
        let candidate = candidate.trim();
        if !candidate.is_empty() {
            return candidate.to_string();
        }
    }
    "UTC".into()
}

/// What `install` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub config: PathBuf,
    /// The previous config's backup, when one existed.
    pub backup: Option<PathBuf>,
    pub categories: PathBuf,
}

/// Write the config and the starter categories atomically, backing up any
/// previous config.
///
/// Validation and serialization run before the first filesystem call, so a
/// rejected draft leaves no config, backup or directory behind. An existing
/// config is refused without `force` before any directory is created; with
/// `force` its exact contents are first copied to
/// `config.toml.bak.<UTC timestamp>` (mode `0600`, `-1`, `-2`, … on a name
/// collision). A missing categories file is written before the new config, so
/// a categories failure leaves an existing config untouched. Existing
/// categories are never rewritten.
pub fn install(paths: &Paths, draft: &Draft, force: bool) -> Result<InstallReport> {
    let config_text = draft.to_toml()?;
    let config = paths.config_file.clone();
    let config_existed = config.exists();
    if config_existed && !force {
        bail!(
            "refusing to overwrite existing {} (re-run with --force to replace it; \
             the old file is backed up first)",
            config.display()
        );
    }
    paths.ensure()?;

    let backup = if config_existed {
        let old = std::fs::read_to_string(&config)
            .with_context(|| format!("reading the existing config {}", config.display()))?;
        let timestamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let path = available_backup_path(&config, &timestamp);
        write_atomic(&path, &old)
            .with_context(|| format!("backing up {} to {}", config.display(), path.display()))?;
        Some(path)
    } else {
        None
    };

    let categories = paths.categories_file.clone();
    if !categories.exists() {
        // `write_new` never replaces a file a concurrent creator made.
        write_new(&categories, starter_categories())
            .with_context(|| format!("writing {}", categories.display()))?;
    }

    write_atomic(&config, &config_text).with_context(|| format!("writing {}", config.display()))?;

    Ok(InstallReport {
        config,
        backup,
        categories,
    })
}

/// The starter `categories.md` text, shared with `krantz init`.
pub fn starter_categories() -> &'static str {
    crate::cli::setup::starter_categories()
}

/// `config.toml` -> `config.toml.bak.<timestamp>`.
fn backup_path(config_file: &Path, timestamp: &str) -> PathBuf {
    let mut name = config_file.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".bak.{timestamp}"));
    config_file.with_file_name(name)
}

/// The first free `config.toml.bak.<timestamp>[-N]` path.
fn available_backup_path(config_file: &Path, timestamp: &str) -> PathBuf {
    let base = backup_path(config_file, timestamp);
    if !base.exists() {
        return base;
    }
    for suffix in 1_u64.. {
        let mut name = config_file.file_name().unwrap_or_default().to_os_string();
        name.push(format!(".bak.{timestamp}-{suffix}"));
        let candidate = config_file.with_file_name(name);
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!("an unused backup suffix always exists")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CalendarConfig, TlsMode};

    fn account(password: Option<&str>) -> AccountConfig {
        AccountConfig {
            host: "imap.example.org".into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@example.org".into(),
            password: password.map(str::to_string),
            password_cmd: vec![
                "secret-tool".into(),
                "lookup".into(),
                "service".into(),
                "krantz".into(),
                "account".into(),
                "work".into(),
            ],
            watch: vec!["INBOX".into()],
            trash_folder: "Trash".into(),
            max_message_bytes: 1048576,
            smime: None,
        }
    }

    fn calendar(password: Option<&str>) -> CalendarConfig {
        CalendarConfig {
            url: "https://cloud.example.org/remote.php/dav/calendars/me/personal/".into(),
            username: "me@example.org".into(),
            password: password.map(str::to_string),
            password_cmd: vec![
                "secret-tool".into(),
                "lookup".into(),
                "service".into(),
                "krantz".into(),
                "calendar".into(),
                "personal".into(),
            ],
            display_name: "Personal".into(),
            search_pad_days: 1,
        }
    }

    fn draft_with_password(password: Option<&str>) -> Draft {
        let mut draft = Draft::new();
        // A literal password is only accepted with the explicit opt-in.
        draft.general.allow_plaintext = true;
        draft.accounts.insert("work".into(), account(password));
        draft
            .calendars
            .insert("personal".into(), calendar(password));
        draft
    }

    #[test]
    fn new_round_trips_through_the_real_loader() {
        let draft = Draft::new();
        let toml = draft.to_toml().unwrap();
        let parsed = Config::parse(&toml).unwrap();
        assert_eq!(parsed, draft.build().unwrap());
    }

    #[test]
    fn populated_draft_round_trips_with_names() {
        let draft = draft_with_password(None);
        let toml = draft.to_toml().unwrap();
        let parsed = Config::parse(&toml).unwrap();
        assert_eq!(parsed, draft.build().unwrap());
        assert!(parsed.accounts.contains_key("work"));
        assert!(parsed.calendars.contains_key("personal"));
    }

    #[test]
    fn build_forces_dry_run_true() {
        let mut draft = Draft::new();
        draft.general.dry_run = false;
        assert!(draft.build().unwrap().general.dry_run);
        assert!(draft.to_toml().unwrap().contains("dry_run = true"));
        // The draft itself is not mutated.
        assert!(!draft.general.dry_run);
    }

    #[test]
    fn timezone_detection_prefers_tz_then_etc_then_utc() {
        assert_eq!(
            timezone_from(Some(" Europe/Berlin "), Some("America/New_York\n")),
            "Europe/Berlin"
        );
        assert_eq!(
            timezone_from(Some("   "), Some("America/New_York\n")),
            "America/New_York"
        );
        assert_eq!(timezone_from(None, Some("  \n")), "UTC");
        assert_eq!(timezone_from(None, None), "UTC");
    }

    #[test]
    fn literal_passwords_are_never_serialized() {
        let draft = draft_with_password(Some("hunter2"));
        let toml = draft.to_toml().unwrap();
        assert!(
            !toml.contains("hunter2"),
            "the plaintext password leaked into the TOML:\n{toml}"
        );
        assert!(
            toml.contains("password_cmd"),
            "password_cmd must still be written:\n{toml}"
        );
        let parsed = Config::parse(&toml).unwrap();
        assert!(parsed.accounts["work"].password.is_none());
        assert!(parsed.calendars["personal"].password.is_none());
    }

    #[test]
    fn backup_name_appends_a_compact_utc_timestamp() {
        assert_eq!(
            backup_path(Path::new("/etc/krantz/config.toml"), "20261129T141500Z"),
            PathBuf::from("/etc/krantz/config.toml.bak.20261129T141500Z")
        );
    }

    #[test]
    fn backup_names_avoid_existing_collisions() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config.toml");
        let timestamp = "20261129T141500Z";
        let first = available_backup_path(&config, timestamp);
        assert_eq!(first, tmp.path().join("config.toml.bak.20261129T141500Z"));
        std::fs::write(&first, "first").unwrap();

        let second = available_backup_path(&config, timestamp);
        assert_eq!(
            second,
            tmp.path().join("config.toml.bak.20261129T141500Z-1")
        );
        std::fs::write(&second, "second").unwrap();

        let third = available_backup_path(&config, timestamp);
        assert_eq!(third, tmp.path().join("config.toml.bak.20261129T141500Z-2"));
    }

    #[test]
    fn install_without_force_refuses_an_existing_config_untouched() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        std::fs::write(&paths.config_file, "original = true\n").unwrap();

        let err = install(&paths, &Draft::new(), false).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(&paths.config_file.display().to_string()),
            "the refusal must name the config path: {message}"
        );
        assert!(
            message.contains("--force"),
            "the refusal must name the escape hatch: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(&paths.config_file).unwrap(),
            "original = true\n"
        );
        assert!(backup_files(&paths.config_dir).is_empty());
        assert!(!paths.categories_file.exists());
    }

    #[test]
    fn install_refuses_before_creating_any_other_layout_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        std::fs::create_dir_all(&paths.config_dir).unwrap();
        std::fs::write(&paths.config_file, "original = true\n").unwrap();

        let err = install(&paths, &Draft::new(), false).unwrap_err();

        assert!(
            format!("{err:#}").contains("--force"),
            "unexpected error: {err:#}"
        );
        assert!(
            !paths.state_dir.exists(),
            "the refusal created the state dir"
        );
        assert!(!paths.data_dir.exists(), "the refusal created the data dir");
        assert!(!paths.pending_dir.exists());
        assert_eq!(
            std::fs::read_to_string(&paths.config_file).unwrap(),
            "original = true\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_categories_failure_leaves_the_existing_config_untouched() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let old = "original = true\n";
        std::fs::write(&paths.config_file, old).unwrap();
        // `exists()` follows the link, so a dangling target looks missing; the
        // no-replace create still refuses the symlink and fails the write.
        symlink(
            paths.config_dir.join("missing-categories-target"),
            &paths.categories_file,
        )
        .unwrap();

        let err = install(&paths, &Draft::new(), true).unwrap_err();

        assert!(
            format!("{err:#}").contains("categories.md"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            std::fs::read_to_string(&paths.config_file).unwrap(),
            old,
            "the new config must not replace the old one when categories fail"
        );
    }

    #[test]
    fn install_overwrites_with_a_backup_and_0600_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let old = "old = true\n"; // deliberately valid-looking, no trailing newline games
        std::fs::write(&paths.config_file, old).unwrap();

        let report = install(&paths, &Draft::new(), true).unwrap();

        assert_eq!(report.config, paths.config_file);
        let backup = report.backup.expect("an existing config must be backed up");
        let backup_name = backup.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            backup_name.starts_with("config.toml.bak."),
            "unexpected backup name: {backup_name}"
        );
        assert!(backup_name.ends_with('Z'), "{backup_name}");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), old);
        assert_mode(&backup, 0o600);
        assert_mode(&paths.config_file, 0o600);

        let written = std::fs::read_to_string(&paths.config_file).unwrap();
        let parsed = Config::parse(&written).unwrap();
        assert!(parsed.general.dry_run);
        assert!(written.contains("dry_run = true"));
    }

    #[test]
    fn install_without_an_existing_config_has_no_backup() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());

        let report = install(&paths, &Draft::new(), false).unwrap();

        assert_eq!(report.backup, None);
        assert_eq!(report.categories, paths.categories_file);
        assert!(paths.config_file.is_file());
    }

    #[test]
    fn categories_are_written_when_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());

        let report = install(&paths, &Draft::new(), false).unwrap();

        let written = std::fs::read_to_string(&report.categories).unwrap();
        assert_eq!(written, starter_categories());
        assert!(written.starts_with("+++"), "front matter missing");
        assert_mode(&report.categories, 0o600);
    }

    #[test]
    fn existing_categories_are_left_byte_identical() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let edited = "+++\nversion = 1\n+++\n\n## Mine\nmy notes\n";
        std::fs::write(&paths.categories_file, edited).unwrap();

        let report = install(&paths, &Draft::new(), true).unwrap();

        assert_eq!(report.categories, paths.categories_file);
        assert_eq!(
            std::fs::read_to_string(&paths.categories_file).unwrap(),
            edited,
            "human edits to categories.md must survive"
        );
    }

    #[test]
    fn a_validation_failure_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut draft = Draft::new();
        draft.general.log_level = "verbose".into();

        let err = install(&paths, &draft, false).unwrap_err();
        assert!(
            format!("{err:#}").contains("log_level"),
            "unexpected error: {err:#}"
        );
        assert!(!paths.config_file.exists());
        assert!(!paths.categories_file.exists());
        assert!(
            !paths.config_dir.exists(),
            "validation must run before any filesystem call"
        );
    }

    #[test]
    fn install_leaves_no_temp_files_behind() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        std::fs::write(&paths.config_file, "old = true\n").unwrap();

        install(&paths, &Draft::new(), true).unwrap();

        let leftovers = hidden_files(&paths.config_dir);
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
    }

    fn backup_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().contains(".bak."))
            })
            .collect()
    }

    fn hidden_files(dir: &Path) -> Vec<PathBuf> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with('.'))
            })
            .collect()
    }

    fn assert_mode(path: &Path, expected: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, expected, "{}", path.display());
        }
        #[cfg(not(unix))]
        let _ = (path, expected);
    }
}
