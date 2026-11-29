//! `krantz check`: verify configuration and connectivity (spec §17).
//!
//! The checks run in a fixed order and the first failure stops the run with
//! a non-zero exit: config, categories, journal, state-directory writability,
//! notification backend, IMAP accounts, S/MIME tools/identity, CalDAV
//! calendars, LLM endpoint.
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
use crate::config::{
    AccountConfig, CalendarConfig, Config, JournalConfig, LlmConfig, NotifyBackend, NotifyConfig,
};
use crate::folders;
use crate::imapx::{ImapSession, MailSource};
use crate::journal::{JournalRegistry, JournalStore, ProjectSummary};
use crate::llm::{Classifier, LlmClient};
use crate::model::Extracted;
use crate::paths::Paths;
use crate::secrets;
use crate::smime;

/// The checks, one method per step, in execution order.
trait Probes {
    fn config(&mut self) -> Result<String>;
    fn categories(&mut self) -> Result<String>;
    fn journal(&mut self) -> Result<String>;
    fn state_dir(&mut self) -> Result<String>;
    fn notifications(&mut self) -> Result<String>;
    fn accounts(&mut self) -> Result<String>;
    fn smime(&mut self) -> Result<String>;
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
    check_step(out, "journal", probes.journal())?;
    check_step(out, "state directory", probes.state_dir())?;
    check_step(out, "notifications", probes.notifications())?;
    check_step(out, "accounts", probes.accounts())?;
    check_step(out, "S/MIME", probes.smime())?;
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

/// The real probes: config and category files, the journal registry and
/// threads, the state directory, the notification program, and one
/// connection per account/calendar plus one LLM request.
struct RealProbes<'a> {
    paths: &'a Paths,
    cfg: Option<Config>,
    cats: Option<CategorySet>,
}

impl<'a> RealProbes<'a> {
    fn new(paths: &'a Paths) -> Self {
        Self {
            paths,
            cfg: None,
            cats: None,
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

    /// Discover every project and validate each thread file. A disabled
    /// journal is an empty, filesystem-free success; when it is enabled a
    /// discovery or thread failure names the offending path. Nothing is
    /// written.
    fn journal(&mut self) -> Result<String> {
        probe_journal(&self.cfg()?.journal, self.paths)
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
        probe_notifications(&self.cfg()?.notify)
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
            details.push(probe_account(name, account, cfg, cats)?);
        }
        Ok(details.join("; "))
    }

    /// Every S/MIME-enabled account: the OpenSSL and NSS tools must run, the
    /// configured identity must resolve to one certificate with a private
    /// key, and the trust bundle must load. Nothing is decrypted and no
    /// password or key is printed.
    fn smime(&mut self) -> Result<String> {
        let cfg = self.cfg()?;
        let mut details = Vec::new();
        for (name, account) in &cfg.accounts {
            let detail = probe_smime(account).with_context(|| format!("account {name:?}"))?;
            if !detail.is_empty() {
                details.push(format!("{name}: {detail}"));
            }
        }
        Ok(details.join("; "))
    }

    /// Every calendar: resolve `password_cmd` and search today's window.
    fn calendars(&mut self) -> Result<String> {
        let cfg = self.cfg()?;
        if cfg.calendars.is_empty() {
            return Ok("no calendars configured".to_string());
        }
        let mut details = Vec::with_capacity(cfg.calendars.len());
        let warnings = insecure_calendar_warnings(cfg);
        for (name, calendar) in &cfg.calendars {
            let password = resolve_password(calendar.password.as_deref(), &calendar.password_cmd)
                .with_context(|| format!("calendar {name:?}: resolving password_cmd"))?;
            let detail = probe_calendar(calendar, &password)
                .with_context(|| format!("calendar {name:?}"))?;
            details.push(format!("{name}: {detail}"));
        }
        let details = details.join("; ");
        if warnings.is_empty() {
            Ok(details)
        } else {
            Ok(format!("{}; {details}", warnings.join("; ")))
        }
    }

    /// One minimal classification request: authentication, negotiation, and
    /// validation all run exactly as they would for real mail. When the
    /// journal is enabled the prompt and schema carry the same project
    /// summaries as production, so this cannot green-light a broken registry.
    fn llm(&mut self) -> Result<String> {
        let cfg = self.cfg()?;
        let cats = self.cats()?;
        let projects = llm_projects(cfg, self.paths)?;
        probe_llm(&cfg.llm, cats, &projects)
    }
}

/// Connect to one account and return its IMAP `LIST` result.
///
/// The wizard deliberately calls [`probe_imap`] and then this function: two
/// connections, so the first proves the summary probe and the second obtains
/// the folder list it needs. No session is shared between them.
pub(crate) fn imap_folders(acct: &AccountConfig, password: &str) -> Result<Vec<String>> {
    let mut session = ImapSession::connect(acct, password)
        .with_context(|| format!("connecting to {}", acct.host))?;
    session.list().context("listing folders")
}

/// One account's connectivity probe: resolve the password, connect, and
/// `LIST`. Folder verification is [`probe_account`]'s job; the wizard needs
/// the list before it can choose watch folders.
pub(crate) fn probe_imap(acct: &AccountConfig, password: &str) -> Result<String> {
    let folders = imap_folders(acct, password)?;
    Ok(format!("{} folder(s)", folders.len()))
}

/// One configured account: resolve `password_cmd`, connect, `LIST`, and
/// verify every watched folder and action/trash destination exists (spec §6).
pub(crate) fn probe_account(
    name: &str,
    acct: &AccountConfig,
    cfg: &Config,
    cats: &CategorySet,
) -> Result<String> {
    let password = resolve_password(acct.password.as_deref(), &acct.password_cmd)
        .with_context(|| format!("account {name:?}: resolving password_cmd"))?;
    let folders = imap_folders(acct, &password).with_context(|| format!("account {name:?}"))?;
    verify_account_folders(name, cfg, cats, &folders)?;
    Ok(format!("{name}: {} folder(s)", folders.len()))
}

/// One calendar: build the real client and search today's window. The
/// insecure-URL warning stays with the caller because it is a config-wide
/// concern, not a calendar result.
pub(crate) fn probe_calendar(cal: &CalendarConfig, password: &str) -> Result<String> {
    let (start, end) = today(Utc::now());
    let mut client = CalDavClient::new(cal, password).context("building the CalDAV client")?;
    let events = client.search(start, end).context("searching today")?;
    Ok(format!("{} event(s) today", events.len()))
}

/// One minimal classification request through the production client: the
/// same authentication, negotiation, prompt, and schema as real mail. The API
/// key is resolved from the config.
pub(crate) fn probe_llm(
    cfg: &LlmConfig,
    cats: &CategorySet,
    projects: &[ProjectSummary],
) -> Result<String> {
    let mut client = LlmClient::new(cfg.clone(), cats.clone(), projects.to_vec())
        .context("building the LLM client")?;
    classify_for_probe(&mut client, cfg)
}

/// Like [`probe_llm`], but with an already-resolved API key.
///
/// `Some` uses [`LlmClient::new_with_api_key`] and never runs `api_key_cmd` or
/// reads `api_key_env`; `None` behaves exactly like [`probe_llm`] (the config
/// is the source, so a local endpoint without a key works unchanged).
pub(crate) fn probe_llm_with_key(
    cfg: &LlmConfig,
    cats: &CategorySet,
    projects: &[ProjectSummary],
    api_key: Option<&str>,
) -> Result<String> {
    let mut client = match api_key {
        Some(key) => LlmClient::new_with_api_key(
            cfg.clone(),
            cats.clone(),
            projects.to_vec(),
            Some(key.to_owned()),
        ),
        None => LlmClient::new(cfg.clone(), cats.clone(), projects.to_vec()),
    }
    .context("building the LLM client")?;
    classify_for_probe(&mut client, cfg)
}

/// Run the synthetic classification and render the one-line result.
fn classify_for_probe(client: &mut LlmClient, cfg: &LlmConfig) -> Result<String> {
    let model = cfg.model.clone();
    let classification = client
        .classify(&check_message())
        .with_context(|| format!("classifying a check message with model {model:?}"))?;
    Ok(format!(
        "model {model:?} answered {:?} ({:.2})",
        classification.category, classification.confidence
    ))
}

/// The configured notification backend must be runnable: `notify-send` for
/// `desktop`, an existing program for `command`, nothing for `none`.
pub(crate) fn probe_notifications(cfg: &NotifyConfig) -> Result<String> {
    match cfg.backend {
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

/// One S/MIME-enabled account: the OpenSSL and NSS tools must run, the
/// configured identity must resolve to one certificate with a private key,
/// and the trust bundle must load. Nothing is decrypted and no password or
/// key is printed. A plain or disabled account yields the empty string. The
/// NSS database password is resolved from the config.
pub(crate) fn probe_smime(acct: &AccountConfig) -> Result<String> {
    probe_smime_with(acct, smime::key_present)
}

/// Like [`probe_smime`], but with an already-resolved NSS database password.
///
/// `Some` is the resolved value and `None` means the database has no
/// password; neither triggers a `password_cmd` lookup. The wizard resolves
/// the password through its secret step and passes it here so the probe does
/// not run the command again.
pub(crate) fn probe_smime_with_password(
    acct: &AccountConfig,
    password: Option<&str>,
) -> Result<String> {
    probe_smime_with(acct, |cfg, identity| {
        smime::key_present_with_password(cfg, identity, password)
    })
}

/// The shared probe body, parameterized by how the private key is checked.
fn probe_smime_with<F>(acct: &AccountConfig, key_check: F) -> Result<String>
where
    F: FnOnce(&crate::config::SmimeConfig, &smime::NssIdentity) -> Result<Option<bool>>,
{
    let Some(smime_cfg) = acct.smime.as_ref().filter(|smime| smime.enabled) else {
        return Ok(String::new());
    };
    let tools = smime::tool_version(smime_cfg)
        .context("probing the S/MIME tools (install nss-tools for certutil and pk12util)")?;
    let identity = smime::resolve_identity(smime_cfg)
        .with_context(|| format!("resolving the S/MIME identity {:?}", smime_cfg.identity))?;
    let key = key_check(smime_cfg, &identity).context("checking the S/MIME private key")?;
    let key_note = match key {
        Some(true) => "private key present".to_string(),
        Some(false) => bail!(
            "the S/MIME private key for {:?} is missing from {}",
            identity.nickname,
            smime::expand_path(&smime_cfg.nss_db).display()
        ),
        None => "key not verified".to_string(),
    };
    let openssl = smime::version(smime_cfg).context("probing OpenSSL")?;
    let trust = smime::trusted_ca_bundle(smime_cfg).context("loading the S/MIME trust bundle")?;
    let tools = tools.lines().collect::<Vec<_>>().join(", ");
    let trust = match trust {
        Some(bundle) => format!("{} bytes of trusted signer certs", bundle.len()),
        None => "no trusted signer certs".to_string(),
    };
    Ok(format!(
        "identity {:?}; {tools}; openssl {}: {openssl}; {key_note}; {trust}",
        identity.nickname, smime_cfg.openssl
    ))
}

/// Prove that a journal directory accepts a new file. The probe is a unique
/// `0600` file that is always removed; a failure names the directory and says
/// it is not writable.
fn probe_journal_directory_writable(dir: &Path) -> Result<()> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe = dir.join(format!(".check-{}-{nanos}", std::process::id()));

    let attempt = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&probe)
            .with_context(|| format!("creating a probe file in {}", dir.display()))?;
        file.write_all(b"krantz check\n")
            .with_context(|| format!("writing the probe file {}", probe.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing the probe file {}", probe.display()))?;
        Ok(())
    })();

    match attempt {
        Ok(()) => {
            std::fs::remove_file(&probe)
                .with_context(|| format!("removing the probe file {}", probe.display()))?;
            Ok(())
        }
        Err(err) => {
            let _ = std::fs::remove_file(&probe);
            Err(err.context(format!(
                "the journal directory {} is not writable",
                dir.display()
            )))
        }
    }
}

/// Discover every journal project and validate each thread file. A disabled
/// journal is an empty, filesystem-free success; when it is enabled a
/// discovery, writability, or thread failure names the offending path. The
/// only write is the transient `.check-*` probe file, created and removed
/// immediately in the root and in every enabled project directory; a disabled
/// project is never written, so its permissions are not probed.
pub(crate) fn probe_journal(cfg: &JournalConfig, paths: &Paths) -> Result<String> {
    if !cfg.enabled {
        return Ok(String::new());
    }
    let root = paths.journal_root(cfg).context("resolving journal.root")?;
    if root.exists() {
        probe_journal_directory_writable(&root)?;
    }
    let registry = JournalRegistry::discover(&root)
        .with_context(|| format!("discovering journal projects under {}", root.display()))?;
    let store = JournalStore::new(root);
    let mut threads = 0;
    for project in registry.projects.values() {
        // A disabled project is never written, so it must not fail the check
        // for being read-only; only its thread files are validated.
        if project.enabled {
            probe_journal_directory_writable(&project.dir)
                .with_context(|| format!("probing journal project {:?}", project.slug))?;
        }
        threads += store
            .validate_threads(&project.slug)
            .with_context(|| format!("validating journal project {:?}", project.slug))?;
    }
    let projects = registry.projects.len();
    let enabled = registry
        .projects
        .values()
        .filter(|project| project.enabled)
        .count();
    let project_noun = if projects == 1 { "project" } else { "projects" };
    let thread_noun = if threads == 1 { "thread" } else { "threads" };
    Ok(format!(
        "{projects} {project_noun} ({enabled} enabled), {threads} {thread_noun}"
    ))
}

/// The enabled project summaries the production classifier prompt carries.
///
/// A disabled journal is the empty list; an enabled one discovers the
/// registry exactly as `classify` and the daemon do, so a broken `PROJECT.md`
/// fails the LLM check before any request is sent.
fn llm_projects(cfg: &Config, paths: &Paths) -> Result<Vec<ProjectSummary>> {
    crate::journal::classifier_projects(cfg, paths)
        .context("discovering journal projects for the LLM prompt")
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
    use std::path::PathBuf;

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
        fn journal(&mut self) -> Result<String> {
            self.enter("journal")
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
        fn smime(&mut self) -> Result<String> {
            self.enter("S/MIME")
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

    const ORDER: [&str; 9] = [
        "config",
        "categories",
        "journal",
        "state directory",
        "notifications",
        "accounts",
        "S/MIME",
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
                "journal",
                "state directory",
                "notifications",
                "accounts"
            ],
            "nothing after the failure may run"
        );
        assert!(err.to_string().contains("accounts"), "{err}");
        let lines = lines(&out);
        assert_eq!(lines.len(), 6);
        assert!(lines[5].starts_with("fail: accounts:"), "{}", lines[5]);
        assert!(lines[5].contains("simulated failure"));
    }

    #[test]
    fn check_runs_journal_right_after_categories() {
        let mut probes = FakeProbes::default();
        let mut out = Vec::new();
        run_checks(&mut probes, &mut out).unwrap();

        assert_eq!(probes.calls[1], "categories");
        assert_eq!(probes.calls[2], "journal");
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
    fn check_runs_smime_after_accounts() {
        let mut probes = FakeProbes::default();
        let mut out = Vec::new();
        run_checks(&mut probes, &mut out).unwrap();

        let accounts = probes
            .calls
            .iter()
            .position(|call| *call == "accounts")
            .expect("the accounts check must run");
        let smime = probes
            .calls
            .iter()
            .position(|call| *call == "S/MIME")
            .expect("the S/MIME check must run");
        let calendars = probes
            .calls
            .iter()
            .position(|call| *call == "calendars")
            .expect("the calendars check must run");
        assert_eq!(smime, accounts + 1, "S/MIME must run right after accounts");
        assert_eq!(calendars, smime + 1, "S/MIME must run before calendars");
    }

    #[test]
    fn smime_without_enabled_accounts_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(Config::parse(WITH_ACCOUNT).unwrap());

        assert_eq!(probes.smime().unwrap(), "");
    }

    const JOURNAL_PROJECT: &str = r#"+++
slug = "krantz"
name = "Krantz"
description = "Mail triage agent."
aliases = ["mail agent"]
+++
# Krantz
Anything here is yours; Krantz only reads it.
"#;

    const JOURNAL_DISABLED_PROJECT: &str = r#"+++
slug = "side"
name = "Side project"
description = "Disabled sample."
enabled = false
+++
# Side project
"#;

    const JOURNAL_THREAD: &str = r#"+++
id = "2026-11-28-imap-timeouts"
title = "IMAP timeout hardening"
status = "active"
created = "2026-11-28"
last_touched = "2026-11-28"
+++
# IMAP timeout hardening

## Summary

The IMAP client times out when the server stalls.

## Log

- 2026-11-28: opened.

## Links

- none
"#;

    const JOURNAL_ENABLED: &str = r#"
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

[journal]
enabled = true

[limits]
"#;

    /// Write `<root>/<slug>/PROJECT.md` and return the project directory.
    fn journal_project(root: &Path, slug: &str, text: &str) -> PathBuf {
        let dir = root.join(slug);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("PROJECT.md"), text).unwrap();
        dir
    }

    /// Write `<project>/threads/<id>.md`.
    fn journal_thread(project: &Path, id: &str, text: &str) {
        let dir = project.join("threads");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{id}.md")), text).unwrap();
    }

    /// The default journal root for a sandbox layout.
    fn journal_root(paths: &Paths) -> PathBuf {
        paths
            .journal_root(&crate::config::JournalConfig::default())
            .unwrap()
    }

    /// Every path below `root`, sorted, for proving a probe wrote nothing.
    fn tree(root: &Path) -> Vec<PathBuf> {
        fn walk(dir: &Path, paths: &mut Vec<PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                paths.push(path.clone());
                if path.is_dir() {
                    walk(&path, paths);
                }
            }
        }
        let mut paths = Vec::new();
        walk(root, &mut paths);
        paths.sort();
        paths
    }

    #[test]
    fn journal_probe_reports_projects_and_threads_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        let project = journal_project(&root, "krantz", JOURNAL_PROJECT);
        journal_project(&root, "side", JOURNAL_DISABLED_PROJECT);
        journal_thread(&project, "2026-11-28-imap-timeouts", JOURNAL_THREAD);
        let before = tree(&root);

        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(Config::parse(JOURNAL_ENABLED).unwrap());

        let detail = probes.journal().unwrap();
        assert_eq!(
            detail, "2 projects (1 enabled), 1 thread",
            "the probe reports exact counts, including disabled projects"
        );
        assert_eq!(tree(&root), before, "the journal probe must not write");
    }

    #[test]
    fn journal_probe_reports_a_broken_project_with_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        let project = journal_project(
            &root,
            "krantz",
            "+++\nslug = \"krantz\"\nname = \"Krantz\"\ndescription = \"x\"\n",
        );
        let broken = project.join("PROJECT.md");

        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(Config::parse(JOURNAL_ENABLED).unwrap());

        let err = probes.journal().unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(&broken.display().to_string()),
            "the error must name the broken project file: {message}"
        );
    }

    #[test]
    fn journal_probe_reports_a_broken_thread_with_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        let project = journal_project(&root, "krantz", JOURNAL_PROJECT);
        journal_thread(
            &project,
            "2026-11-28-imap-timeouts",
            "This is not a thread.\n",
        );
        let broken = project.join("threads/2026-11-28-imap-timeouts.md");

        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(Config::parse(JOURNAL_ENABLED).unwrap());

        let err = probes.journal().unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(&broken.display().to_string()),
            "the error must name the broken thread file: {message}"
        );
    }

    #[test]
    fn journal_probe_is_empty_when_the_journal_is_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(Config::parse(NOTIFY_NONE).unwrap());

        assert_eq!(probes.journal().unwrap(), "");
        assert!(
            !journal_root(&paths).exists(),
            "a disabled journal must not touch the filesystem"
        );
    }

    #[cfg(unix)]
    #[test]
    fn journal_probe_rejects_a_read_only_root_without_leaving_a_file() {
        // SAFETY: `geteuid` takes no arguments and reads process credentials.
        if unsafe { libc::geteuid() } == 0 {
            // Root ignores mode bits, so the read-only premise does not hold.
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = dir.path().join("read-only-journal");
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mut cfg = Config::parse(JOURNAL_ENABLED).unwrap();
        cfg.journal.root = root.to_string_lossy().into_owned();
        let before = tree(&root);

        let err = probe_journal(&cfg.journal, &paths).unwrap_err();

        let message = format!("{err:#}");
        assert!(
            message.contains(&root.display().to_string()),
            "the error must name the root: {message}"
        );
        assert!(
            message.contains("not writable"),
            "the error must say the root is not writable: {message}"
        );
        assert_eq!(tree(&root), before, "the failed probe must leave no file");

        // Restore write permission so the tempdir can be removed.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn journal_probe_rejects_a_read_only_project_directory() {
        // SAFETY: `geteuid` takes no arguments and reads process credentials.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        let project = journal_project(&root, "krantz", JOURNAL_PROJECT);
        std::fs::set_permissions(&project, std::fs::Permissions::from_mode(0o500)).unwrap();
        let mut cfg = Config::parse(JOURNAL_ENABLED).unwrap();
        cfg.journal.root = root.to_string_lossy().into_owned();
        let before = tree(&project);

        let err = probe_journal(&cfg.journal, &paths).unwrap_err();

        let message = format!("{err:#}");
        assert!(
            message.contains(&project.display().to_string()),
            "the error must name the project directory: {message}"
        );
        assert!(
            message.contains("not writable"),
            "the error must say the directory is not writable: {message}"
        );
        assert_eq!(
            tree(&project),
            before,
            "the failed probe must leave no file"
        );

        std::fs::set_permissions(&project, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn journal_probe_skips_writability_for_a_read_only_disabled_project() {
        // SAFETY: `geteuid` takes no arguments and reads process credentials.
        if unsafe { libc::geteuid() } == 0 {
            // Root ignores mode bits, so the read-only premise does not hold.
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        journal_project(&root, "krantz", JOURNAL_PROJECT);
        let disabled = journal_project(&root, "side", JOURNAL_DISABLED_PROJECT);
        std::fs::set_permissions(&disabled, std::fs::Permissions::from_mode(0o500)).unwrap();

        let cfg = Config::parse(JOURNAL_ENABLED).unwrap();
        let detail = probe_journal(&cfg.journal, &paths)
            .expect("a disabled project is never written, so its mode must not fail the probe");
        assert_eq!(detail, "2 projects (1 enabled), 0 threads");

        std::fs::set_permissions(&disabled, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn llm_projects_carry_the_enabled_registry() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        journal_project(&root, "krantz", JOURNAL_PROJECT);
        journal_project(&root, "side", JOURNAL_DISABLED_PROJECT);

        let cfg = Config::parse(JOURNAL_ENABLED).unwrap();
        let projects = llm_projects(&cfg, &paths).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].slug, "krantz");
        assert_eq!(projects[0].name, "Krantz");

        let disabled = Config::parse(NOTIFY_NONE).unwrap();
        assert!(
            llm_projects(&disabled, &paths).unwrap().is_empty(),
            "a disabled journal must produce the empty prompt"
        );
    }

    /// A fake `certutil` that answers `-H`, lists one personal certificate,
    /// exports it, and answers `-K` with `key_listing` (shell body).
    fn certutil_script(key_listing: &str) -> String {
        format!(
            r#"
if [ "$1" = "-H" ]; then
  printf '%s\n' 'certutil usage line' >&2
  exit 1
fi
if [ "$1" = "-K" ]; then
{key_listing}
fi
has_a=0
has_n=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1"; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' '    Subject: "CN=Alice,E=alice@example.org"'
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice                                                        u,u,u
LIST
"#
        )
    }

    const OPENSSL_VERSION_SCRIPT: &str = r#"
if [ "$1" = "version" ]; then
  printf '%s\n' 'OpenSSL 3.0.13 30 Jan 2024'
  exit 0
fi
exit 2
"#;

    const KEY_LISTING_ALICE: &str = r#"cat <<'KEYS'
certutil: Checking token "NSS Certificate DB" in slot "NSS User Private Key and Certificate Services"
< 0> rsa      0123456789abcdef   Alice
KEYS
exit 0"#;

    /// A config whose `work` account has S/MIME enabled with the given fake
    /// tools; `pk12util` is a minimal working fake.
    fn smime_config(dir: &Path, certutil: String, openssl: String) -> Config {
        let pk12util = script(
            dir,
            "pk12util",
            "if [ \"$1\" = \"-H\" ]; then printf '%s\\n' 'pk12util usage line' >&2; exit 2; fi\nexit 9",
        );
        let mut cfg = Config::parse(WITH_SMIME_ACCOUNT).unwrap();
        let smime = cfg
            .accounts
            .get_mut("work")
            .unwrap()
            .smime
            .as_mut()
            .unwrap();
        smime.certutil = certutil;
        smime.pk12util = pk12util;
        smime.openssl = openssl;
        cfg
    }

    #[test]
    fn check_reports_identity_and_tools() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = script(dir.path(), "certutil", &certutil_script(KEY_LISTING_ALICE));
        let openssl = script(dir.path(), "openssl", OPENSSL_VERSION_SCRIPT);
        let cfg = smime_config(dir.path(), certutil, openssl);

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);

        let detail = probes.smime().unwrap();
        assert!(detail.contains("Alice"), "detail: {detail}");
        assert!(detail.contains("certutil:"), "detail: {detail}");
        assert!(detail.contains("OpenSSL 3.0.13"), "detail: {detail}");
        assert!(detail.contains("private key present"), "detail: {detail}");
        assert!(detail.contains("work"), "detail: {detail}");
    }

    #[test]
    fn probe_smime_with_password_does_not_run_the_password_command() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let count = dir.path().join("password-runs.txt");
        let password = script(
            dir.path(),
            "nss-password",
            &format!("printf '%s\\n' run >> '{}'", count.display()),
        );
        let certutil = script(dir.path(), "certutil", &certutil_script(KEY_LISTING_ALICE));
        let openssl = script(dir.path(), "openssl", OPENSSL_VERSION_SCRIPT);
        let mut cfg = smime_config(dir.path(), certutil, openssl);
        cfg.accounts
            .get_mut("work")
            .unwrap()
            .smime
            .as_mut()
            .unwrap()
            .password_cmd = vec![password];

        let detail =
            probe_smime_with_password(cfg.accounts.get("work").unwrap(), Some("nss-secret"))
                .unwrap();

        assert!(detail.contains("private key present"), "detail: {detail}");
        assert!(
            !count.exists(),
            "the pre-resolved probe must not run password_cmd"
        );
    }

    #[test]
    fn check_fails_when_the_private_key_is_missing() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = script(
            dir.path(),
            "certutil",
            &certutil_script(
                r#"printf '%s\n' '< 0> rsa      0123456789abcdef   Bob'
exit 0"#,
            ),
        );
        let openssl = script(dir.path(), "openssl", OPENSSL_VERSION_SCRIPT);
        let cfg = smime_config(dir.path(), certutil, openssl);

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);

        let err = probes.smime().unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("private key"), "error: {message}");
        assert!(message.contains("Alice"), "error: {message}");
        assert!(message.contains("work"), "error: {message}");
    }

    #[test]
    fn check_warns_when_the_key_listing_is_unreadable() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = script(
            dir.path(),
            "certutil",
            &certutil_script("printf '%s\\n' 'SEC_ERROR_BAD_PASSWORD' >&2\nexit 1"),
        );
        let openssl = script(dir.path(), "openssl", OPENSSL_VERSION_SCRIPT);
        let cfg = smime_config(dir.path(), certutil, openssl);

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);

        let detail = probes.smime().unwrap();
        assert!(detail.contains("key not verified"), "detail: {detail}");
    }

    #[test]
    fn check_fails_when_openssl_is_broken() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = script(dir.path(), "certutil", &certutil_script(KEY_LISTING_ALICE));
        let cfg = smime_config(dir.path(), certutil, "/bin/false".to_owned());

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);

        let err = probes.smime().unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("OpenSSL"), "error: {message}");
        assert!(message.contains("/bin/false"), "error: {message}");
    }

    #[test]
    fn missing_certutil_fails_with_remedy() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::parse(WITH_SMIME_ACCOUNT).unwrap();
        let smime = cfg
            .accounts
            .get_mut("work")
            .unwrap()
            .smime
            .as_mut()
            .unwrap();
        smime.certutil = dir
            .path()
            .join("missing-certutil")
            .to_string_lossy()
            .into_owned();

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);

        let err = probes.smime().unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("nss-tools"), "error: {message}");
        assert!(message.contains("work"), "error: {message}");
        assert!(
            !message.contains("password"),
            "the error must not mention secrets: {message}"
        );
    }

    /// Write a POSIX-shell fake tool and return its path.
    fn script(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).expect("chmod fake tool");
        }
        path.to_string_lossy().into_owned()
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

    /// A config with the command notification backend and the given path.
    fn command_notify(command_path: Option<&str>) -> Config {
        let mut cfg = Config::parse(NOTIFY_NONE).unwrap();
        cfg.notify.backend = NotifyBackend::Command;
        cfg.notify.command_path = command_path.map(str::to_string);
        cfg
    }

    #[test]
    fn probe_notifications_none_is_disabled() {
        let cfg = Config::parse(NOTIFY_NONE).unwrap();
        assert_eq!(
            probe_notifications(&cfg.notify).unwrap(),
            "disabled (backend = none)"
        );
    }

    #[test]
    fn notifications_delegates_to_the_free_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let cfg = Config::parse(NOTIFY_NONE).unwrap();
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg.clone());

        assert_eq!(
            probes.notifications().unwrap(),
            probe_notifications(&cfg.notify).unwrap()
        );
    }

    #[test]
    fn probe_notifications_command_requires_a_path() {
        let cfg = command_notify(None);
        let err = probe_notifications(&cfg.notify).unwrap_err();
        assert!(
            format!("{err:#}").contains("requires notify.command_path"),
            "unexpected error: {err:#}"
        );

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        let delegated = probes.notifications().unwrap_err();
        assert_eq!(format!("{delegated:#}"), format!("{err:#}"));
    }

    #[test]
    fn probe_notifications_command_rejects_a_missing_file() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing-notifier");
        let cfg = command_notify(missing.to_str());
        let err = probe_notifications(&cfg.notify).unwrap_err();
        assert!(
            format!("{err:#}").contains("is not a file"),
            "unexpected error: {err:#}"
        );

        let paths = Paths::under(tmp.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        let delegated = probes.notifications().unwrap_err();
        assert_eq!(format!("{delegated:#}"), format!("{err:#}"));
    }

    /// The `PATH` mutation runs in a child test process for the same reason
    /// as `notify::tests::missing_notify_send_is_logged_not_fatal`: a
    /// process-global `PATH` change would race with parallel tests.
    #[test]
    fn probe_notifications_reports_the_fake_notify_send_version() {
        if std::env::var_os("KRANTZ_SELFTEST_NOTIFY_PROBE").is_none() {
            let _lock = crate::smime::test_support::lock_fake_tools();
            let dir = tempfile::tempdir().unwrap();
            let fake = script(
                dir.path(),
                "notify-send",
                "printf '%s\\n' 'notify-send 9.9.9' 'ignored'",
            );
            assert!(Path::new(&fake).is_file());
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .env("KRANTZ_SELFTEST_NOTIFY_PROBE", "1")
                .env("KRANTZ_FAKE_NOTIFY_DIR", dir.path())
                .args([
                    "--exact",
                    "check::tests::probe_notifications_reports_the_fake_notify_send_version",
                ])
                .status()
                .unwrap();
            assert!(status.success(), "child test process failed: {status}");
            return;
        }

        let dir = std::env::var_os("KRANTZ_FAKE_NOTIFY_DIR").unwrap();
        // SAFETY: this is a dedicated child test process; nothing else here
        // reads PATH concurrently.
        unsafe { std::env::set_var("PATH", &dir) };
        let cfg = Config::parse(NOTIFY_NONE).unwrap();
        let mut desktop = cfg.notify.clone();
        desktop.backend = NotifyBackend::Desktop;

        let detail = probe_notifications(&desktop).unwrap();
        assert_eq!(detail, "notify-send 9.9.9");

        let paths = Paths::under(std::path::Path::new(&dir));
        let mut probes = RealProbes::new(&paths);
        let mut real_cfg = cfg;
        real_cfg.notify = desktop;
        probes.cfg = Some(real_cfg);
        assert_eq!(probes.notifications().unwrap(), detail);
    }

    #[test]
    fn probe_journal_is_empty_when_the_journal_is_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let cfg = Config::parse(NOTIFY_NONE).unwrap();

        assert_eq!(probe_journal(&cfg.journal, &paths).unwrap(), "");
        assert!(
            !journal_root(&paths).exists(),
            "a disabled journal must not touch the filesystem"
        );

        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        assert_eq!(probes.journal().unwrap(), "");
    }

    #[test]
    fn journal_probe_delegates_to_the_free_probe() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let root = journal_root(&paths);
        let project = journal_project(&root, "krantz", JOURNAL_PROJECT);
        journal_project(&root, "side", JOURNAL_DISABLED_PROJECT);
        journal_thread(&project, "2026-11-28-imap-timeouts", JOURNAL_THREAD);
        let cfg = Config::parse(JOURNAL_ENABLED).unwrap();

        let free = probe_journal(&cfg.journal, &paths).unwrap();
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        assert_eq!(probes.journal().unwrap(), free);
    }

    #[test]
    fn accounts_delegates_to_the_free_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing-secret-command");
        let mut cfg = Config::parse(WITH_ACCOUNT).unwrap();
        let account = cfg.accounts.get_mut("work").unwrap();
        account.password = None;
        account.password_cmd = vec![missing.to_string_lossy().into_owned()];
        let cats = cats_with_move("Missing");

        let free = probe_account("work", &cfg.accounts["work"], &cfg, &cats).unwrap_err();
        assert!(
            format!("{free:#}").contains("resolving password_cmd"),
            "unexpected error: {free:#}"
        );

        let paths = Paths::under(tmp.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        probes.cats = Some(cats);
        let delegated = probes.accounts().unwrap_err();
        assert_eq!(format!("{delegated:#}"), format!("{free:#}"));
    }

    #[test]
    fn calendars_delegates_to_the_free_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::parse(INSECURE_CALENDAR).unwrap();
        let calendar = cfg.calendars.get_mut("personal").unwrap();
        // Rejected by `CalDavClient::new` before any socket is opened.
        calendar.url = "http://127.0.0.1:9/dav/personal".to_string();
        calendar.password = Some("secret".to_string());
        calendar.password_cmd = Vec::new();
        let calendar = calendar.clone();
        let password = resolve_password(calendar.password.as_deref(), &calendar.password_cmd)
            .expect("the literal password resolves");

        let free = probe_calendar(&calendar, &password).unwrap_err();
        assert!(
            format!("{free:#}").contains("trailing slash"),
            "unexpected error: {free:#}"
        );

        let paths = Paths::under(tmp.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        let delegated = probes.calendars().unwrap_err();
        assert_eq!(
            format!("{delegated:#}"),
            format!("calendar \"personal\": {free:#}"),
            "the caller must render the wrapped probe error with {{:#}}"
        );
    }

    #[test]
    fn llm_delegates_to_the_free_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let cfg = Config::parse(NOTIFY_NONE).unwrap();
        let cats = cats_with_move("Missing");
        let projects = llm_projects(&cfg, &paths).unwrap();

        let free = probe_llm(&cfg.llm, &cats, &projects).unwrap_err();
        assert!(
            format!("{free:#}").contains("classifying a check message"),
            "unexpected error: {free:#}"
        );

        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        probes.cats = Some(cats);
        let delegated = probes.llm().unwrap_err();
        assert_eq!(format!("{delegated:#}"), format!("{free:#}"));
    }

    #[test]
    fn probe_smime_is_empty_when_absent_or_disabled() {
        let absent = Config::parse(WITH_ACCOUNT).unwrap();
        let account = absent.accounts.get("work").unwrap();
        assert_eq!(probe_smime(account).unwrap(), "");

        let mut disabled = Config::parse(WITH_SMIME_ACCOUNT).unwrap();
        disabled
            .accounts
            .get_mut("work")
            .unwrap()
            .smime
            .as_mut()
            .unwrap()
            .enabled = false;
        let account = disabled.accounts.get("work").unwrap();
        assert_eq!(probe_smime(account).unwrap(), "");

        let paths = Paths::under(tempfile::tempdir().unwrap().path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(disabled);
        assert_eq!(probes.smime().unwrap(), "");
    }

    #[test]
    fn smime_probe_delegates_to_the_free_probe() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = script(dir.path(), "certutil", &certutil_script(KEY_LISTING_ALICE));
        let openssl = script(dir.path(), "openssl", OPENSSL_VERSION_SCRIPT);
        let cfg = smime_config(dir.path(), certutil, openssl);
        let account = cfg.accounts.get("work").unwrap();

        let free = probe_smime(account).unwrap();
        assert!(free.starts_with("identity "), "detail: {free}");

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        assert_eq!(probes.smime().unwrap(), format!("work: {free}"));
    }

    #[test]
    fn smime_probe_errors_carry_the_account_wrapper() {
        let _fake_tool_lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = script(
            dir.path(),
            "certutil",
            &certutil_script(
                r#"printf '%s\n' '< 0> rsa      0123456789abcdef   Bob'
exit 0"#,
            ),
        );
        let openssl = script(dir.path(), "openssl", OPENSSL_VERSION_SCRIPT);
        let cfg = smime_config(dir.path(), certutil, openssl);

        let free = probe_smime(cfg.accounts.get("work").unwrap()).unwrap_err();
        assert!(
            format!("{free:#}").starts_with("the S/MIME private key"),
            "the free probe must not carry the account name: {free:#}"
        );

        let paths = Paths::under(dir.path());
        let mut probes = RealProbes::new(&paths);
        probes.cfg = Some(cfg);
        let delegated = probes.smime().unwrap_err();
        assert_eq!(
            format!("{delegated:#}"),
            format!("account \"work\": {free:#}"),
            "the caller must render the wrapped probe error with {{:#}}"
        );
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

    const WITH_SMIME_ACCOUNT: &str = r#"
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

[account.work.smime]
enabled = true
nss_db = "/nonexistent/nssdb"
identity = "alice@example.org"
password_cmd = []
openssl = "/bin/false"
certutil = "/bin/false"
pk12util = "/bin/false"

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
