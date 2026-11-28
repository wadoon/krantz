//! `krantz check`: verify configuration and connectivity (spec §17).
//!
//! The checks run in a fixed order and the first failure stops the run with
//! a non-zero exit: config, categories, state-directory writability,
//! notification backend, IMAP accounts, CalDAV calendars, LLM endpoint.
//! Each step prints one `ok: …` or `fail: …` line.
//!
//! The network-dependent steps sit behind the [`Probes`] trait, so the
//! ordering/aggregation logic is unit-tested with fakes and no real
//! network. Secrets (passwords, tokens, `password_cmd` arguments) are never
//! part of any success or failure line.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};

use crate::caldav::{CalDavClient, CalendarStore};
use crate::categories::CategorySet;
use crate::config::{Config, NotifyBackend};
use crate::folders;
use crate::imapx::{ImapSession, MailSource};
use crate::llm::{Classifier, LlmClient};
use crate::model::Extracted;
use crate::paths::Paths;
use crate::secrets;

/// The checks, one method per step, in execution order.
trait Probes {
    fn config(&mut self) -> Result<String>;
    fn categories(&mut self) -> Result<String>;
    fn state_dir(&mut self) -> Result<String>;
    fn notifications(&mut self) -> Result<String>;
    fn accounts(&mut self) -> Result<String>;
    fn calendars(&mut self) -> Result<String>;
    fn llm(&mut self) -> Result<String>;
}

/// `krantz check`: run every check against the real filesystem and network.
pub fn check(paths: &Paths) -> Result<()> {
    let mut probes = RealProbes::new(paths);
    run_checks(&mut probes, &mut std::io::stdout())
}

/// Run every check in order, printing `ok:`/`fail:` lines, and return an
/// error at the first failure (nothing after it runs).
fn run_checks(probes: &mut dyn Probes, out: &mut dyn Write) -> Result<()> {
    check_step(out, "config", probes.config())?;
    check_step(out, "categories", probes.categories())?;
    check_step(out, "state directory", probes.state_dir())?;
    check_step(out, "notifications", probes.notifications())?;
    check_step(out, "accounts", probes.accounts())?;
    check_step(out, "calendars", probes.calendars())?;
    check_step(out, "llm", probes.llm())?;
    Ok(())
}

/// Print one check line and turn a failure into an early return.
fn check_step(out: &mut dyn Write, label: &str, result: Result<String>) -> Result<()> {
    match result {
        Ok(detail) if detail.is_empty() => writeln!(out, "ok: {label}")?,
        Ok(detail) => writeln!(out, "ok: {label}: {detail}")?,
        Err(err) => {
            writeln!(out, "fail: {label}: {err:#}")?;
            bail!("{label} failed");
        }
    }
    Ok(())
}

/// The real probes: config and category files, the state directory, the
/// notification program, and one connection per account/calendar plus one
/// LLM request.
struct RealProbes<'a> {
    paths: &'a Paths,
    cfg: Option<Config>,
    cats: Option<CategorySet>,
    now: DateTime<Utc>,
}

impl<'a> RealProbes<'a> {
    fn new(paths: &'a Paths) -> Self {
        Self {
            paths,
            cfg: None,
            cats: None,
            now: Utc::now(),
        }
    }

    fn cfg(&self) -> Result<&Config> {
        self.cfg
            .as_ref()
            .context("the configuration was not loaded (the config check must run first)")
    }

    fn cats(&self) -> Result<&CategorySet> {
        self.cats
            .as_ref()
            .context("the categories were not loaded (the categories check must run first)")
    }
}

impl Probes for RealProbes<'_> {
    fn config(&mut self) -> Result<String> {
        let cfg = Config::load(&self.paths.config_file)
            .with_context(|| format!("loading {}", self.paths.config_file.display()))?;
        let detail = format!(
            "{} account(s), {} calendar(s)",
            cfg.accounts.len(),
            cfg.calendars.len()
        );
        self.cfg = Some(cfg);
        Ok(detail)
    }

    fn categories(&mut self) -> Result<String> {
        let raw = std::fs::read_to_string(&self.paths.categories_file)
            .with_context(|| format!("reading {}", self.paths.categories_file.display()))?;
        let cats = CategorySet::parse(&raw)
            .with_context(|| format!("parsing {}", self.paths.categories_file.display()))?;
        let detail = format!(
            "{} categories, default {:?}",
            cats.categories.len(),
            cats.default_category
        );
        self.cats = Some(cats);
        Ok(detail)
    }

    /// Create, read back, and remove a `0600` probe file in the state
    /// directory (which also proves the directory is readable).
    fn state_dir(&mut self) -> Result<String> {
        self.paths.ensure()?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let probe = self
            .paths
            .state_dir
            .join(format!(".check-{}-{nanos}", std::process::id()));

        let attempt = (|| -> Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&probe).with_context(|| {
                format!(
                    "creating a probe file in {}",
                    self.paths.state_dir.display()
                )
            })?;
            file.write_all(b"krantz check\n")
                .with_context(|| format!("writing {}", probe.display()))?;
            file.sync_all()
                .with_context(|| format!("syncing {}", probe.display()))?;
            let read_back =
                std::fs::read(&probe).with_context(|| format!("reading {}", probe.display()))?;
            if read_back != b"krantz check\n" {
                bail!("the probe file read back different contents");
            }
            Ok(())
        })();

        match attempt {
            Ok(()) => {
                std::fs::remove_file(&probe)
                    .with_context(|| format!("removing the probe file {}", probe.display()))?;
                Ok(self.paths.state_dir.display().to_string())
            }
            Err(err) => {
                let _ = std::fs::remove_file(&probe);
                Err(err)
            }
        }
    }

    /// The configured notification backend must be runnable: `notify-send`
    /// for `desktop`, an existing program for `command`, nothing for
    /// `none`.
    fn notifications(&mut self) -> Result<String> {
        let cfg = self.cfg()?;
        match cfg.notify.backend {
            NotifyBackend::Desktop => {
                let output = std::process::Command::new("notify-send")
                    .arg("--version")
                    .output()
                    .context("running notify-send --version")?;
                if !output.status.success() {
                    bail!("notify-send --version exited with {}", output.status);
                }
                let version = String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                Ok(if version.is_empty() {
                    "notify-send".to_string()
                } else {
                    version
                })
            }
            NotifyBackend::Command => {
                let path = cfg
                    .notify
                    .command_path
                    .as_deref()
                    .context("notify.backend = \"command\" requires notify.command_path")?;
                if !Path::new(path).is_file() {
                    bail!("notify.command_path {path:?} is not a file");
                }
                Ok(format!("command backend {path}"))
            }
            NotifyBackend::None => Ok("disabled (backend = none)".to_string()),
        }
    }

    /// Every account: resolve `password_cmd`, connect, `LIST`, and verify
    /// every watched folder and action/trash destination exists (spec §6).
    fn accounts(&mut self) -> Result<String> {
        let cfg = self.cfg()?;
        if cfg.accounts.is_empty() {
            return Ok("no accounts configured".to_string());
        }
        let cats = self.cats()?;
        let mut details = Vec::with_capacity(cfg.accounts.len());
        for (name, account) in &cfg.accounts {
            let password = resolve_password(account.password.as_deref(), &account.password_cmd)
                .with_context(|| format!("account {name:?}: resolving password_cmd"))?;
            let mut session = ImapSession::connect(account, &password)
                .with_context(|| format!("account {name:?}: connecting to {}", account.host))?;
            let folders = session
                .list()
                .with_context(|| format!("account {name:?}: listing folders"))?;
            verify_account_folders(name, cfg, cats, &folders)?;
            details.push(format!("{name}: {} folder(s)", folders.len()));
        }
        Ok(details.join("; "))
    }

    /// Every calendar: resolve `password_cmd` and search today's window.
    fn calendars(&mut self) -> Result<String> {
        let cfg = self.cfg()?;
        if cfg.calendars.is_empty() {
            return Ok("no calendars configured".to_string());
        }
        let (start, end) = today(self.now);
        let mut details = Vec::with_capacity(cfg.calendars.len());
        let warnings = insecure_calendar_warnings(cfg);
        for (name, calendar) in &cfg.calendars {
            let password = resolve_password(calendar.password.as_deref(), &calendar.password_cmd)
                .with_context(|| format!("calendar {name:?}: resolving password_cmd"))?;
            let mut client = CalDavClient::new(calendar, &password)
                .with_context(|| format!("calendar {name:?}: building the CalDAV client"))?;
            let events = client
                .search(start, end)
                .with_context(|| format!("calendar {name:?}: searching today"))?;
            details.push(format!("{name}: {} event(s) today", events.len()));
        }
        let details = details.join("; ");
        if warnings.is_empty() {
            Ok(details)
        } else {
            Ok(format!("{}; {details}", warnings.join("; ")))
        }
    }

    /// One minimal classification request: authentication, negotiation, and
    /// validation all run exactly as they would for real mail.
    fn llm(&mut self) -> Result<String> {
        let model = self.cfg()?.llm.model.clone();
        let cfg = self.cfg()?;
        let cats = self.cats()?;
        let mut client =
            LlmClient::new(cfg.llm.clone(), cats.clone()).context("building the LLM client")?;
        let classification = client
            .classify(&check_message())
            .with_context(|| format!("classifying a check message with model {model:?}"))?;
        Ok(format!(
            "model {model:?} answered {:?} ({:.2})",
            classification.category, classification.confidence
        ))
    }
}

/// The synthetic message used for the LLM reachability check. It never
/// leaves the machine except as the configured endpoint's prompt.
fn check_message() -> Extracted {
    Extracted {
        message_id: "check@krantz.invalid".to_string(),
        from: "krantz check <check@krantz.invalid>".to_string(),
        to: String::new(),
        cc: None,
        reply_to: None,
        subject: "krantz check".to_string(),
        date: "2026-01-01T00:00:00Z".to_string(),
        list_id: None,
        text: "Connectivity check. Classify this message with any category.".to_string(),
        ics: None,
        attachments: Vec::new(),
        smime: Default::default(),
    }
}

/// Non-HTTPS calendars accepted via `general.allow_insecure`; `check`
/// reports them alongside the calendar result.
fn insecure_calendar_warnings(cfg: &Config) -> Vec<String> {
    cfg.calendars
        .iter()
        .filter(|(_, calendar)| cfg.general.allow_insecure && !calendar.url.starts_with("https://"))
        .map(|(name, _)| {
            format!("warning: calendar {name} uses a non-https url (general.allow_insecure = true)")
        })
        .collect()
}

/// Every folder the account needs — watched, trash, and action
/// destinations — must exist for `check` to pass.
fn verify_account_folders(
    name: &str,
    cfg: &Config,
    cats: &CategorySet,
    folders: &[String],
) -> Result<()> {
    let missing = folders::missing_folders(cfg, cats, name, folders);
    if !missing.is_empty() {
        let list = missing
            .iter()
            .map(|m| {
                format!(
                    "{:?} ({})",
                    m.folder,
                    if m.watched { "watched" } else { "action/trash" }
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        bail!(
            "account {name:?}: missing folder(s) {list} (LIST returned {} folder(s))",
            folders.len()
        );
    }
    Ok(())
}

/// The UTC day containing `now`, as a `[start, end)` search window.
fn today(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = now
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .expect("midnight always exists")
        .and_utc();
    (start, start + chrono::Duration::days(1))
}

/// The account's or calendar's password: a literal when configured,
/// otherwise the trimmed stdout of `password_cmd` (spec §6).
fn resolve_password(plain: Option<&str>, cmd: &[String]) -> Result<String> {
    match plain {
        Some(plain) => Ok(plain.to_string()),
        None => secrets::resolve(cmd),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A probe set that records the call order and can fail at one step.
    #[derive(Default)]
    struct FakeProbes {
        fail_at: Option<&'static str>,
        calls: Vec<&'static str>,
    }

    impl FakeProbes {
        fn enter(&mut self, name: &'static str) -> Result<String> {
            self.calls.push(name);
            if self.fail_at == Some(name) {
                bail!("simulated failure");
            }
            Ok(format!("{name} detail"))
        }
    }

    impl Probes for FakeProbes {
        fn config(&mut self) -> Result<String> {
            self.enter("config")
        }
        fn categories(&mut self) -> Result<String> {
            self.enter("categories")
        }
        fn state_dir(&mut self) -> Result<String> {
            self.enter("state directory")
        }
        fn notifications(&mut self) -> Result<String> {
            self.enter("notifications")
        }
        fn accounts(&mut self) -> Result<String> {
            self.enter("accounts")
        }
        fn calendars(&mut self) -> Result<String> {
            self.enter("calendars")
        }
        fn llm(&mut self) -> Result<String> {
            self.enter("llm")
        }
    }

    fn lines(out: &[u8]) -> Vec<String> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    const ORDER: [&str; 7] = [
        "config",
        "categories",
        "state directory",
        "notifications",
        "accounts",
        "calendars",
        "llm",
    ];

    #[test]
    fn runs_every_check_in_order_on_success() {
        let mut probes = FakeProbes::default();
        let mut out = Vec::new();
        run_checks(&mut probes, &mut out).unwrap();

        assert_eq!(probes.calls, ORDER);
        let lines = lines(&out);
        assert_eq!(lines.len(), ORDER.len());
        for (line, label) in lines.iter().zip(ORDER) {
            assert!(line.starts_with(&format!("ok: {label}:")), "{line}");
        }
    }

    #[test]
    fn stops_at_the_first_failure() {
        let mut probes = FakeProbes {
            fail_at: Some("accounts"),
            ..FakeProbes::default()
        };
        let mut out = Vec::new();
        let err = run_checks(&mut probes, &mut out).unwrap_err();

        assert_eq!(
            probes.calls,
            [
                "config",
                "categories",
                "state directory",
                "notifications",
                "accounts"
            ],
            "nothing after the failure may run"
        );
        assert!(err.to_string().contains("accounts"), "{err}");
        let lines = lines(&out);
        assert_eq!(lines.len(), 5);
        assert!(lines[4].starts_with("fail: accounts:"), "{}", lines[4]);
        assert!(lines[4].contains("simulated failure"));
    }

    #[test]
    fn a_failing_first_check_stops_immediately() {
        let mut probes = FakeProbes {
            fail_at: Some("config"),
            ..FakeProbes::default()
        };
        let mut out = Vec::new();
        run_checks(&mut probes, &mut out).unwrap_err();

        assert_eq!(probes.calls, ["config"]);
        let lines = lines(&out);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with("fail: config:"), "{}", lines[0]);
    }

    #[test]
    fn state_dir_probe_writes_reads_and_removes_a_file() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut probes = RealProbes::new(&paths);

        let detail = probes.state_dir().unwrap();
        assert_eq!(detail, paths.state_dir.display().to_string());
        // The probe file is gone; only the layout directories remain.
        let leftovers: Vec<_> = std::fs::read_dir(&paths.state_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(leftovers.is_empty(), "leftovers: {leftovers:?}");
    }

    #[test]
    fn notifications_none_is_ok_without_running_a_program() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(Config::parse(NOTIFY_NONE).unwrap());

        assert_eq!(probes.notifications().unwrap(), "disabled (backend = none)");
    }

    const NOTIFY_NONE: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[notify]
backend = "none"

[limits]
"#;

    const WITH_ACCOUNT: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"
username = "me@example.org"
password_cmd = ["true"]
watch = ["INBOX"]
trash_folder = "Trash"

[notify]
backend = "none"

[limits]
"#;

    fn cats_with_move(folder: &str) -> CategorySet {
        use crate::categories::Category;
        use crate::model::Action;
        CategorySet {
            version: 1,
            default_category: "invoice".into(),
            confidence_threshold: 0.75,
            model: None,
            categories: vec![Category {
                name: "Invoice".into(),
                slug: "invoice".into(),
                prose: String::new(),
                auto: vec![Action::ImapMove {
                    folder: folder.into(),
                }],
                queue: Vec::new(),
                never: Vec::new(),
                allow_dangerous_auto: false,
            }],
            prompt_version: "test".into(),
        }
    }

    #[test]
    fn account_folders_include_action_destinations() {
        let cfg = Config::parse(WITH_ACCOUNT).unwrap();
        let cats = cats_with_move("Missing");
        let folders = vec!["INBOX".to_string(), "Trash".to_string()];
        let err = verify_account_folders("work", &cfg, &cats, &folders).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("Missing"), "unexpected error: {msg}");
        assert!(msg.contains("action/trash"), "unexpected error: {msg}");

        let folders = vec![
            "INBOX".to_string(),
            "Trash".to_string(),
            "Missing".to_string(),
        ];
        verify_account_folders("work", &cfg, &cats, &folders).unwrap();
    }

    const INSECURE_CALENDAR: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false
allow_insecure = true

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[calendar.personal]
url = "http://127.0.0.1:9/dav/personal/"
username = "me@example.org"
password_cmd = ["true"]
display_name = "Personal"
search_pad_days = 1

[notify]
backend = "none"

[limits]
"#;

    #[test]
    fn check_reports_insecure_calendar_warnings() {
        let cfg = Config::parse(INSECURE_CALENDAR).unwrap();
        let warnings = insecure_calendar_warnings(&cfg);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("personal"), "{warnings:?}");
        assert!(warnings[0].contains("non-https"), "{warnings:?}");
    }
}
