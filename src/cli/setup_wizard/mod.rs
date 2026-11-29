//! `krantz setup`: the interactive setup wizard (design §3).

mod draft;
mod imap_step;
mod optional_step;
mod prompt;
mod review;
mod secrets;
mod services_step;

pub use prompt::{Prompter, TerminalPrompter};
// Shared by the IMAP, calendar, LLM, S/MIME, and journal steps.
pub use secrets::resolve_choice;
use secrets::{SecretChoice, ask_backend, store_with_terminal};

use std::io::IsTerminal;

use anyhow::{Context, Result, bail};

use crate::categories::CategorySet;
use crate::config::{
    AccountConfig, CalendarConfig, JournalConfig, LlmConfig, NotifyConfig, SmimeConfig,
};
use crate::journal::ProjectSummary;
use crate::paths::Paths;

/// The connection checks the wizard shares with `krantz check` (design §6).
///
/// Object-safe on purpose: every step takes `&mut dyn WizardProbes`, so tests
/// can script failures and successes without touching the network.
pub(crate) trait WizardProbes {
    fn probe_imap(&mut self, acct: &AccountConfig, password: &str) -> Result<String>;
    fn imap_folders(&mut self, acct: &AccountConfig, password: &str) -> Result<Vec<String>>;
    fn probe_calendar(&mut self, cal: &CalendarConfig, password: &str) -> Result<String>;
    fn probe_llm(
        &mut self,
        cfg: &LlmConfig,
        cats: &CategorySet,
        projects: &[ProjectSummary],
        api_key: Option<&str>,
    ) -> Result<String>;
    fn probe_notifications(&mut self, cfg: &NotifyConfig) -> Result<String>;
    fn probe_smime(&mut self, acct: &AccountConfig, password: Option<&str>) -> Result<String>;
    fn probe_smime_tools(&mut self, cfg: &SmimeConfig) -> Result<String>;
    fn list_smime_identities(&mut self, cfg: &SmimeConfig) -> Result<Vec<String>>;
    fn probe_journal(&mut self, cfg: &JournalConfig, paths: &Paths) -> Result<String>;
}

/// The production adapter: each method delegates to the matching `check`
/// probe, so the wizard and `krantz check` cannot disagree.
pub(crate) struct RealWizardProbes;

impl WizardProbes for RealWizardProbes {
    fn probe_imap(&mut self, acct: &AccountConfig, password: &str) -> Result<String> {
        crate::cli::check::probe_imap(acct, password)
    }

    fn imap_folders(&mut self, acct: &AccountConfig, password: &str) -> Result<Vec<String>> {
        crate::cli::check::imap_folders(acct, password)
    }

    fn probe_calendar(&mut self, cal: &CalendarConfig, password: &str) -> Result<String> {
        crate::cli::check::probe_calendar(cal, password)
    }

    fn probe_llm(
        &mut self,
        cfg: &LlmConfig,
        cats: &CategorySet,
        projects: &[ProjectSummary],
        api_key: Option<&str>,
    ) -> Result<String> {
        crate::cli::check::probe_llm_with_key(cfg, cats, projects, api_key)
    }

    fn probe_notifications(&mut self, cfg: &NotifyConfig) -> Result<String> {
        crate::cli::check::probe_notifications(cfg)
    }

    fn probe_smime(&mut self, acct: &AccountConfig, password: Option<&str>) -> Result<String> {
        crate::cli::check::probe_smime_with_password(acct, password)
    }

    fn probe_smime_tools(&mut self, cfg: &SmimeConfig) -> Result<String> {
        let tools = crate::smime::tool_version(cfg)?;
        let openssl = crate::smime::version(cfg)?;
        Ok(format!("{tools}\nopenssl: {openssl}"))
    }

    fn list_smime_identities(&mut self, cfg: &SmimeConfig) -> Result<Vec<String>> {
        crate::smime::list_identities(cfg)
    }

    fn probe_journal(&mut self, cfg: &JournalConfig, paths: &Paths) -> Result<String> {
        crate::cli::check::probe_journal(cfg, paths)
    }
}

/// What to do after a failed probe.
pub(super) enum FailureChoice {
    Retry,
    Edit,
    Abort,
}

/// Report a failed probe attempt and ask how to proceed. Abort keeps the
/// current error, so its `{:#}` chain survives to the caller.
///
/// Shared by the IMAP, calendar, LLM, S/MIME, and notification steps so a
/// failure offers the same three ways forward everywhere.
pub(super) fn failure_choice(
    p: &mut dyn Prompter,
    what: &str,
    err: &anyhow::Error,
) -> Result<FailureChoice> {
    println!("fail: {what}: {err:#}");
    let options = vec![
        "Retry".to_string(),
        "Edit settings".to_string(),
        "Abort".to_string(),
    ];
    Ok(match p.select("What now?", &options)? {
        0 => FailureChoice::Retry,
        1 => FailureChoice::Edit,
        _ => FailureChoice::Abort,
    })
}

/// Ask for a secret through the chosen backend and resolve it, retrying either
/// a failed acquisition or a failed resolution with the shared
/// retry/edit/abort menu.
///
/// Retry runs the same backend and its lookup again; Edit re-asks which
/// backend to use; Abort returns the original error. Errors name the backend
/// and the non-secret label, never the secret value. The value is resolved
/// inside this helper; the store path may already have verified it, so a
/// `pass` entry or a user command can run twice per secret step. The returned
/// choice has already been verified to resolve to a non-empty secret, and the
/// resolved value is returned alongside it for the caller's first live probe;
/// the final check resolves it again when it needs the value.
pub(super) fn ask_secret(
    p: &mut dyn Prompter,
    kind: &str,
    name: &str,
) -> Result<(SecretChoice, String)> {
    loop {
        let backend = ask_backend(p)?;
        loop {
            let resolved = store_with_terminal(backend, kind, name, p)
                .and_then(|choice| resolve_choice(&choice).map(|secret| (choice, secret)));
            match resolved {
                Ok(resolved) => return Ok(resolved),
                Err(err) => match failure_choice(p, "secret", &err)? {
                    FailureChoice::Retry => continue,
                    FailureChoice::Edit => break,
                    FailureChoice::Abort => return Err(err),
                },
            }
        }
    }
}

/// The systemd user-unit commands the wizard prints but never runs (design
/// §8). Kept verbatim so the documentation and the printed text cannot drift.
const SYSTEMD_COMMANDS: &str = "\
mkdir -p ~/.config/systemd/user
install -m0644 deploy/krantz.service ~/.config/systemd/user/krantz.service
systemctl --user daemon-reload
systemctl --user enable --now krantz
journalctl --user -u krantz -f";

/// Run the interactive wizard.
pub fn setup(paths: &Paths, force: bool) -> Result<()> {
    require_tty(std::io::stdin().is_terminal() && std::io::stdout().is_terminal())?;
    let mut prompter = TerminalPrompter;
    let mut probes = RealWizardProbes;
    let mut final_check = |paths: &Paths| super::check::check(paths);
    setup_with(paths, force, &mut prompter, &mut probes, &mut final_check)
}

/// The wizard flow behind the TTY guard, with every input and connection
/// check injected so a test can run the whole conversation offline.
///
/// No config, backup, categories, or journal file is written before the final
/// confirmation; the exceptions are a keyring/pass entry created while
/// collecting a secret and the transient `.check-*` file that an existing
/// journal root or project directory is probed with (created and removed
/// immediately). After the confirmation, `install` owns the atomic
/// config/backup/categories write, and the final check runs against the
/// written config, just like `krantz check`.
fn setup_with(
    paths: &Paths,
    force: bool,
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    final_check: &mut dyn FnMut(&Paths) -> Result<()>,
) -> Result<()> {
    let mut force = force;
    if paths.config_file.exists() && !force {
        let replace = p.confirm(
            &format!(
                "A config already exists at {}. Replace it (a timestamped backup is made)?",
                paths.config_file.display()
            ),
            false,
        )?;
        if !replace {
            report_nothing_written(paths);
            return Ok(());
        }
        force = true;
    }

    println!("Config file: {}", paths.config_file.display());
    println!("Config directory: {}", paths.config_dir.display());
    println!("Categories: {}", paths.categories_file.display());
    println!("State directory: {}", paths.state_dir.display());
    println!("Data directory: {}", paths.data_dir.display());
    if !p.confirm("Create these directories and continue?", true)? {
        report_nothing_written(paths);
        return Ok(());
    }

    let mut draft = draft::Draft::new();
    // Probe with the categories `install` will preserve: an existing file is
    // already the user's truth, and only a missing one becomes the starter
    // text.
    let categories_text = if paths.categories_file.exists() {
        std::fs::read_to_string(&paths.categories_file)
            .with_context(|| format!("reading {}", paths.categories_file.display()))?
    } else {
        draft::starter_categories().to_string()
    };
    let categories = CategorySet::parse(&categories_text)
        .context("parsing the categories for the wizard probes")?;

    imap_step::run(p, probes, &mut draft, &categories)?;
    services_step::calendar(p, probes, &mut draft)?;
    services_step::llm(p, probes, &mut draft, &categories)?;
    services_step::notifications(p, probes, &mut draft)?;
    optional_step::smime(p, probes, &mut draft)?;
    optional_step::journal(p, probes, &mut draft, paths)?;

    println!("\n{}", review::summary(&draft));
    if !p.confirm("Write this configuration?", true)? {
        report_nothing_written(paths);
        return Ok(());
    }

    let report = draft::install(paths, &draft, force)?;
    println!("wrote {}", report.config.display());
    if let Some(backup) = &report.backup {
        println!("backup: {}", backup.display());
    }
    println!("categories: {}", report.categories.display());

    match optional_step::write_journal_project(paths, &draft) {
        Ok(Some(project)) => println!("wrote {}", project.display()),
        Ok(None) => {}
        Err(err) => {
            // The config is already installed: warn and keep going so the
            // final check and the systemd instructions still run.
            println!("warning: the journal project was not written: {err:#}");
            println!(
                "The configuration is written at {}; fix the journal root, then re-run `krantz check`.",
                report.config.display()
            );
        }
    }

    match final_check(paths) {
        Ok(()) => println!("ok: the final check passed"),
        Err(err) => {
            println!("warning: the final check failed: {err:#}");
            println!(
                "Fix the problem above, then re-run `krantz check`. \
                 The configuration is written and can be edited at {}.",
                report.config.display()
            );
        }
    }

    println!("\nNext: install the systemd user unit (the wizard does not run these):");
    println!("{SYSTEMD_COMMANDS}");
    println!(
        "\nKeep dry_run = true for the first day. Inspect `krantz status` and \
         `krantz review` (and the audit log) before turning dry_run off, and \
         follow the daemon with `journalctl --user -u krantz -f`."
    );
    Ok(())
}

/// The one message every abort before the write prints. A fresh setup has no
/// config to leave unchanged, so it says nothing was created instead.
fn nothing_written_message(paths: &Paths, config_existed: bool) -> String {
    if config_existed {
        format!(
            "Nothing written; {} is unchanged.",
            paths.config_file.display()
        )
    } else {
        format!(
            "Nothing written; no configuration was created at {}.",
            paths.config_file.display()
        )
    }
}

fn report_nothing_written(paths: &Paths) {
    println!(
        "{}",
        nothing_written_message(paths, paths.config_file.exists())
    );
}

/// Refuse a non-interactive invocation and name the non-interactive
/// alternative. Pure so a unit test needs no real terminal.
fn require_tty(interactive: bool) -> Result<()> {
    if !interactive {
        bail!(
            "`krantz setup` needs an interactive terminal; \
             use `krantz init` to write starter files non-interactively"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{JournalConfig, NotifyConfig};

    #[test]
    fn real_wizard_probes_delegate_to_the_check_functions() {
        let mut probes = RealWizardProbes;
        // The trait must be object-safe: every step receives this form.
        let probes: &mut dyn WizardProbes = &mut probes;

        let notify = NotifyConfig::default();
        let expected = crate::cli::check::probe_notifications(&notify).unwrap();
        assert_eq!(probes.probe_notifications(&notify).unwrap(), expected);
        assert_eq!(expected, "disabled (backend = none)");

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let journal = JournalConfig::default();
        let expected = crate::cli::check::probe_journal(&journal, &paths).unwrap();
        assert_eq!(probes.probe_journal(&journal, &paths).unwrap(), expected);
        assert_eq!(expected, "");

        let account = AccountConfig {
            host: "imap.example.org".into(),
            port: 993,
            tls: crate::config::TlsMode::Implicit,
            username: "me@example.org".into(),
            password: None,
            password_cmd: Vec::new(),
            watch: vec!["INBOX".into()],
            trash_folder: "Trash".into(),
            max_message_bytes: 1_048_576,
            smime: None,
        };
        assert_eq!(probes.probe_smime(&account, None).unwrap(), "");
        assert_eq!(
            probes.probe_smime(&account, None).unwrap(),
            crate::cli::check::probe_smime(&account).unwrap()
        );
    }

    #[test]
    fn real_wizard_probes_list_smime_identities_delegates() {
        use crate::config::SmimeConfig;

        let _lock = crate::smime::test_support::lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let certutil = dir.path().join("certutil");
        std::fs::write(
            &certutil,
            "#!/bin/sh\ncat <<'LIST'\n\
             Certificate Nickname                                         Trust Attributes\n\
             \x20                                                            SSL,S/MIME,JAR/XPI\n\
             \n\
             Alice                                                        u,u,u\n\
             Root CA                                                      C,C,C\n\
             LIST\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&certutil).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&certutil, perms).unwrap();
        }
        let cfg = SmimeConfig {
            certutil: certutil.to_string_lossy().into_owned(),
            ..SmimeConfig::default()
        };

        let mut probes = RealWizardProbes;
        let identities = probes.list_smime_identities(&cfg).unwrap();
        assert_eq!(identities, ["Alice"]);
        assert_eq!(
            crate::smime::list_identities(&cfg).unwrap(),
            identities,
            "the adapter must delegate to the shared listing"
        );
    }

    #[test]
    fn setup_without_a_tty_errors_and_names_krantz_init() {
        let err = require_tty(false).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("krantz init"),
            "the refusal must point at the non-interactive alternative: {message}"
        );
    }

    #[test]
    fn setup_with_a_tty_passes_the_guard() {
        require_tty(true).unwrap();
    }

    // --- the full flow (Task 8) ---

    use std::path::Path;

    use super::draft::Draft;
    use super::optional_step::JournalProject;
    use super::prompt::{Answer, ScriptedPrompter};
    use crate::config::{CalendarConfig, Config, SmimeConfig, TlsMode};

    #[derive(Default)]
    struct FakeProbes {
        imap_calls: usize,
        folder_calls: usize,
        llm_calls: usize,
        llm_failures: usize,
        llm_prompt_versions: Vec<String>,
        journal_calls: usize,
    }

    impl WizardProbes for FakeProbes {
        fn probe_imap(&mut self, _acct: &AccountConfig, _password: &str) -> Result<String> {
            self.imap_calls += 1;
            Ok("simulated IMAP session".into())
        }

        fn imap_folders(&mut self, _acct: &AccountConfig, _password: &str) -> Result<Vec<String>> {
            self.folder_calls += 1;
            // `Receipts` is the starter categories' action destination, so the
            // IMAP step has no missing-destination confirmation to ask.
            Ok(vec!["INBOX".into(), "Trash".into(), "Receipts".into()])
        }

        fn probe_calendar(&mut self, _cal: &CalendarConfig, _password: &str) -> Result<String> {
            Ok("simulated calendar".into())
        }

        fn probe_llm(
            &mut self,
            _cfg: &LlmConfig,
            cats: &CategorySet,
            _projects: &[ProjectSummary],
            _api_key: Option<&str>,
        ) -> Result<String> {
            self.llm_calls += 1;
            self.llm_prompt_versions.push(cats.prompt_version.clone());
            if self.llm_calls <= self.llm_failures {
                anyhow::bail!("simulated LLM probe failure");
            }
            Ok("simulated classification".into())
        }

        fn probe_notifications(&mut self, _cfg: &NotifyConfig) -> Result<String> {
            Ok("simulated notification".into())
        }

        fn probe_smime(
            &mut self,
            _acct: &AccountConfig,
            _password: Option<&str>,
        ) -> Result<String> {
            Ok("simulated S/MIME".into())
        }

        fn probe_smime_tools(&mut self, _cfg: &SmimeConfig) -> Result<String> {
            Ok("simulated tools".into())
        }

        fn list_smime_identities(&mut self, _cfg: &SmimeConfig) -> Result<Vec<String>> {
            Ok(vec!["Alice".into()])
        }

        fn probe_journal(&mut self, _cfg: &JournalConfig, _paths: &Paths) -> Result<String> {
            self.journal_calls += 1;
            Ok("simulated journal".into())
        }
    }

    /// An executable that prints a fixed secret, so the `command` backend can
    /// be verified without a keyring.
    fn secret_script(dir: &Path) -> String {
        let path = dir.join("fake-secret");
        std::fs::write(&path, "#!/bin/sh\nprintf '%s\\n' 'hunter2'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        path.to_string_lossy().into_owned()
    }

    /// Every answer for a fresh run: one account, no calendar, default LLM, no
    /// notifications, no S/MIME, no journal, and a final yes.
    fn happy_answers(secret_program: &str) -> Vec<Answer> {
        vec![
            Answer::Text(String::new()),             // create the directories
            Answer::Text(String::new()),             // account name: work
            Answer::Text("imap.example.org".into()), // host
            Answer::Text(String::new()),             // port: 993
            Answer::Index(0),                        // implicit TLS
            Answer::Text("me@example.org".into()),   // username
            Answer::Index(2),                        // secret backend: command
            Answer::Text(secret_program.into()),     // secret program
            Answer::Text(String::new()),             // no secret arguments
            Answer::Text(String::new()),             // watch: INBOX
            Answer::Text(String::new()),             // trash: Trash
            Answer::Text(String::new()),             // no second account
            Answer::Text(String::new()),             // no calendar
            Answer::Text(String::new()),             // LLM base URL: default
            Answer::Text(String::new()),             // LLM model: default
            Answer::Text(String::new()),             // no API key
            Answer::Index(2),                        // notifications: none
            Answer::Text(String::new()),             // no S/MIME
            Answer::Text(String::new()),             // no journal
            Answer::Text(String::new()),             // write the configuration
        ]
    }

    fn backup_files(dir: &Path) -> Vec<std::path::PathBuf> {
        if !dir.is_dir() {
            return Vec::new();
        }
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

    #[test]
    fn the_full_run_writes_the_config_and_calls_the_final_check_once() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let secret = secret_script(tmp.path());
        let mut p = ScriptedPrompter::new(happy_answers(&secret));
        let mut probes = FakeProbes::default();
        let mut checks = 0_usize;

        let expected_config = paths.config_file.clone();
        let mut final_check = |paths: &Paths| -> Result<()> {
            checks += 1;
            assert!(
                paths.config_file.is_file(),
                "the final check must run after the config is written"
            );
            assert_eq!(paths.config_file, expected_config);
            Ok(())
        };
        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert_eq!(checks, 1, "the final check runs exactly once");
        assert_eq!(probes.imap_calls, 1);
        assert_eq!(probes.folder_calls, 1);
        assert_eq!(probes.llm_calls, 1);

        let written = std::fs::read_to_string(&paths.config_file).unwrap();
        assert!(written.contains("dry_run = true"));
        assert!(paths.categories_file.is_file());

        let cfg = Config::load(&paths.config_file).unwrap();
        assert!(cfg.general.dry_run, "a wizard config always starts dry");
        assert_eq!(cfg.accounts.len(), 1);
        let account = &cfg.accounts["work"];
        assert_eq!(account.host, "imap.example.org");
        assert_eq!(account.username, "me@example.org");
        assert_eq!(account.watch, ["INBOX"]);
        assert!(!written.contains("hunter2"));
        assert!(!written.contains("password ="), "no literal password key");

        // The systemd instructions are printed, never run.
        for command in [
            "mkdir -p ~/.config/systemd/user",
            "install -m0644 deploy/krantz.service ~/.config/systemd/user/krantz.service",
            "systemctl --user daemon-reload",
            "systemctl --user enable --now krantz",
            "journalctl --user -u krantz -f",
        ] {
            assert!(
                SYSTEMD_COMMANDS.contains(command),
                "missing systemd command {command:?}"
            );
        }
    }

    #[test]
    fn setup_probes_the_existing_categories_file() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let text = super::draft::starter_categories().replace(
            "A bill, receipt, payment request, or tax document from a vendor.",
            "A vendor bill or receipt.",
        );
        std::fs::write(&paths.categories_file, &text).unwrap();
        let expected = CategorySet::parse(&text).unwrap();
        let secret = secret_script(tmp.path());
        let mut p = ScriptedPrompter::new(happy_answers(&secret));
        let mut probes = FakeProbes::default();
        let mut final_check = |_: &Paths| -> Result<()> { Ok(()) };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert_eq!(
            probes.llm_prompt_versions,
            [expected.prompt_version],
            "the LLM probe must use the categories `install` preserves"
        );
        assert_eq!(
            std::fs::read_to_string(&paths.categories_file).unwrap(),
            text,
            "an existing categories file must never be rewritten"
        );
    }

    #[test]
    fn declining_at_the_review_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let secret = secret_script(tmp.path());
        let mut answers = happy_answers(&secret);
        answers[19] = Answer::Text("n".into());
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut checks = 0_usize;
        let mut final_check = |_: &Paths| -> Result<()> {
            checks += 1;
            Ok(())
        };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert_eq!(checks, 0);
        assert!(!paths.config_file.exists());
        assert!(!paths.categories_file.exists());
        assert!(backup_files(&paths.config_dir).is_empty());
    }

    #[test]
    fn a_declined_replacement_leaves_the_existing_config_byte_identical() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let old = "original = true\n";
        std::fs::write(&paths.config_file, old).unwrap();
        let mut p = ScriptedPrompter::new([Answer::Text("n".into())]);
        let mut probes = FakeProbes::default();
        let mut final_check = |_: &Paths| -> Result<()> { Ok(()) };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert_eq!(std::fs::read_to_string(&paths.config_file).unwrap(), old);
        assert!(backup_files(&paths.config_dir).is_empty());
        assert!(!paths.categories_file.exists());
    }

    #[test]
    fn force_backs_up_the_existing_config_before_replacing_it() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let old = "original = true\n";
        std::fs::write(&paths.config_file, old).unwrap();
        let secret = secret_script(tmp.path());
        let mut p = ScriptedPrompter::new(happy_answers(&secret));
        let mut probes = FakeProbes::default();
        let mut final_check = |_: &Paths| -> Result<()> { Ok(()) };

        setup_with(&paths, true, &mut p, &mut probes, &mut final_check).unwrap();

        let backups = backup_files(&paths.config_dir);
        assert_eq!(backups.len(), 1, "exactly one timestamped backup");
        assert_eq!(std::fs::read_to_string(&backups[0]).unwrap(), old);
        let name = backups[0].file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("config.toml.bak."), "{name}");
        assert!(
            std::fs::read_to_string(&paths.config_file).unwrap() != old,
            "the new config replaces the old one"
        );
    }

    #[test]
    fn accepting_the_replacement_prompt_backs_up_and_replaces_the_config() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        let old = "original = true\n";
        std::fs::write(&paths.config_file, old).unwrap();
        let secret = secret_script(tmp.path());
        let mut answers = vec![Answer::Text("y".into())]; // replace it
        answers.extend(happy_answers(&secret));
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut final_check = |_: &Paths| -> Result<()> { Ok(()) };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        let backups = backup_files(&paths.config_dir);
        assert_eq!(backups.len(), 1, "exactly one timestamped backup");
        assert_eq!(std::fs::read_to_string(&backups[0]).unwrap(), old);
        let name = backups[0].file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("config.toml.bak."), "{name}");
        let written = std::fs::read_to_string(&paths.config_file).unwrap();
        assert_ne!(written, old, "the accepted prompt replaces the config");
        assert!(Config::load(&paths.config_file).is_ok());
    }

    #[test]
    fn aborting_a_failed_step_mid_flow_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let secret = secret_script(tmp.path());
        let mut answers = happy_answers(&secret);
        answers.truncate(16); // through the LLM API-key question
        answers.push(Answer::Index(2)); // abort at the failed LLM probe
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            llm_failures: 1,
            ..Default::default()
        };
        let mut checks = 0_usize;
        let mut final_check = |_: &Paths| -> Result<()> {
            checks += 1;
            Ok(())
        };

        let err = setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap_err();

        assert!(
            format!("{err:#}").contains("simulated LLM probe failure"),
            "{err:#}"
        );
        assert_eq!(probes.llm_calls, 1);
        assert_eq!(checks, 0, "the final check must not run after an abort");
        assert!(!paths.config_file.exists());
        assert!(!paths.categories_file.exists());
        assert!(backup_files(&paths.config_dir).is_empty());
    }

    #[test]
    fn the_nothing_written_message_distinguishes_fresh_from_existing() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());

        let fresh = nothing_written_message(&paths, false);
        assert!(fresh.contains("no configuration was created"), "{fresh}");
        assert!(!fresh.contains("unchanged"), "{fresh}");

        let existing = nothing_written_message(&paths, true);
        assert!(existing.contains("is unchanged"), "{existing}");
        assert!(
            existing.contains(&paths.config_file.display().to_string()),
            "{existing}"
        );
    }

    #[test]
    fn a_failed_final_check_keeps_the_config_and_still_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let secret = secret_script(tmp.path());
        let mut p = ScriptedPrompter::new(happy_answers(&secret));
        let mut probes = FakeProbes::default();
        let mut checks = 0_usize;
        let mut final_check = |_: &Paths| -> Result<()> {
            checks += 1;
            anyhow::bail!("simulated final check failure")
        };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert_eq!(checks, 1);
        assert!(
            paths.config_file.is_file(),
            "the config is written before the check"
        );
        assert!(Config::load(&paths.config_file).is_ok());
    }

    #[test]
    fn an_enabled_journal_writes_the_first_project_after_install() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let secret = secret_script(tmp.path());
        let root = tmp.path().join("missing-journal-root");
        assert!(!root.exists(), "the root starts absent");
        let root_text = root.to_string_lossy().into_owned();

        let mut answers = happy_answers(&secret);
        answers.truncate(18); // keep everything through the S/MIME answer
        answers.extend([
            Answer::Text("y".into()),            // enable journals
            Answer::Text(root_text),             // journal root
            Answer::Text("y".into()),            // create a first project
            Answer::Text(String::new()),         // slug: journal
            Answer::Text("Krantz".into()),       // project name
            Answer::Text("Mail triage.".into()), // description
            Answer::Text(String::new()),         // write the configuration
        ]);
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let project_md = root.join("journal").join("PROJECT.md");
        let mut final_check = |_: &Paths| -> Result<()> {
            assert!(
                project_md.is_file(),
                "the project must exist before the final check"
            );
            Ok(())
        };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert!(project_md.is_file());
        let cfg = Config::load(&paths.config_file).unwrap();
        assert!(cfg.journal.enabled);
        let text = std::fs::read_to_string(&project_md).unwrap();
        assert!(text.contains("name = \"Krantz\""));
    }

    #[test]
    fn a_failed_secret_acquisition_can_be_retried_and_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let program = secret_script(tmp.path());
        let mut p = ScriptedPrompter::new([
            Answer::Index(2), // secret backend: command
            Answer::Text("/definitely/missing/secret-command".into()),
            Answer::Text(String::new()), // no arguments
            Answer::Index(0),            // What now? Retry
            Answer::Text(program.clone()),
            Answer::Text(String::new()), // no arguments
        ]);

        let (choice, secret) = ask_secret(&mut p, "account", "work").unwrap();

        assert_eq!(choice.password_cmd, [program]);
        assert_eq!(secret, "hunter2");
    }

    #[test]
    fn a_failed_secret_lookup_can_be_retried_after_a_successful_store() {
        let tmp = tempfile::tempdir().unwrap();
        let program = tmp.path().join("flaky-secret");
        let runs = tmp.path().join("runs.txt");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\n\
                 count='{}'\n\
                 n=0\n\
                 [ -f \"$count\" ] && n=$(cat \"$count\")\n\
                 n=$((n + 1))\n\
                 printf '%s\\n' \"$n\" > \"$count\"\n\
                 [ \"$n\" -eq 2 ] && exit 1\n\
                 printf '%s\\n' 'hunter2'\n",
                runs.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&program).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&program, perms).unwrap();
        }
        let program = program.to_string_lossy().into_owned();
        let mut p = ScriptedPrompter::new([
            Answer::Index(2), // secret backend: command
            Answer::Text(program.clone()),
            Answer::Text(String::new()), // no arguments
            Answer::Index(0),            // the second run failed; Retry
            Answer::Text(program.clone()),
            Answer::Text(String::new()), // no arguments
        ]);

        let (choice, secret) = ask_secret(&mut p, "account", "work").unwrap();

        assert_eq!(choice.password_cmd, [program]);
        assert_eq!(secret, "hunter2");
        assert_eq!(
            std::fs::read_to_string(&runs).unwrap().trim(),
            "4",
            "the first run stored, the second failed, and Retry ran both again"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_journal_project_write_warns_and_still_runs_the_final_check() {
        // SAFETY: `geteuid` takes no arguments and reads process credentials.
        if unsafe { libc::geteuid() } == 0 {
            // Root ignores mode bits, so the read-only premise does not hold.
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let secret = secret_script(tmp.path());
        let root = tmp.path().join("read-only-journal");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o500)).unwrap();
        let root_text = root.to_string_lossy().into_owned();

        let mut answers = happy_answers(&secret);
        answers.truncate(18); // keep everything through the S/MIME answer
        answers.extend([
            Answer::Text("y".into()),            // enable journals
            Answer::Text(root_text),             // journal root (exists, read-only)
            Answer::Text("y".into()),            // create a first project
            Answer::Text(String::new()),         // slug: journal
            Answer::Text("Krantz".into()),       // project name
            Answer::Text("Mail triage.".into()), // description
            Answer::Text(String::new()),         // write the configuration
        ]);
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut checks = 0_usize;
        let mut final_check = |paths: &Paths| -> Result<()> {
            checks += 1;
            assert!(
                paths.config_file.is_file(),
                "the final check must still run after a journal failure"
            );
            Ok(())
        };

        setup_with(&paths, false, &mut p, &mut probes, &mut final_check).unwrap();

        assert_eq!(checks, 1, "the final check runs exactly once");
        assert!(
            paths.config_file.is_file(),
            "the installed config must stay after a journal failure"
        );
        assert!(
            !root.join("journal").exists(),
            "the read-only root must not receive a project directory"
        );

        // Restore write permission so the tempdir can be removed.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn the_review_summary_names_values_but_never_secrets_or_arguments() {
        let mut draft = Draft::new();
        draft.general.timezone = "Europe/Berlin".into();
        draft.general.allow_insecure = true;

        let mut account = AccountConfig {
            host: "imap.example.org".into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@example.org".into(),
            password: Some("hunter2".into()),
            password_cmd: vec![
                "/opt/keyring/secret-tool".into(),
                "lookup".into(),
                "service".into(),
                "krantz".into(),
                "account".into(),
                "work".into(),
                "--token=supersecret-arg".into(),
            ],
            watch: vec!["INBOX".into()],
            trash_folder: "Trash".into(),
            max_message_bytes: 1_048_576,
            smime: Some(SmimeConfig {
                enabled: true,
                identity: "Alice".into(),
                password_cmd: vec![
                    "/opt/keyring/secret-tool".into(),
                    "lookup".into(),
                    "service".into(),
                    "krantz".into(),
                    "nss".into(),
                    "nss".into(),
                ],
                ..SmimeConfig::default()
            }),
        };
        account.smime.as_mut().unwrap().nss_db = "/srv/nssdb".into();

        draft.accounts.insert("work".into(), account);
        draft.calendars.insert(
            "personal".into(),
            CalendarConfig {
                url: "https://cloud.example.org/remote.php/dav/calendars/me/personal/".into(),
                username: "me@example.org".into(),
                password: None,
                password_cmd: vec![
                    "/opt/keyring/secret-tool".into(),
                    "lookup".into(),
                    "service".into(),
                    "krantz".into(),
                    "calendar".into(),
                    "personal".into(),
                    "--password=calendar-secret".into(),
                ],
                display_name: "Personal".into(),
                search_pad_days: 1,
            },
        );
        draft.llm.api_key_env = Some("KRANTZ_API_KEY".into());
        draft.notify.backend = crate::config::NotifyBackend::Command;
        draft.notify.command_path = Some("/usr/local/bin/krantz-notify".into());
        draft.journal.enabled = true;
        draft.journal.root = "/srv/journal".into();
        draft.journal_project = Some(JournalProject {
            slug: "krantz".into(),
            name: "Krantz".into(),
            description: "Mail triage.".into(),
        });

        let summary = review::summary(&draft);

        for secret in [
            "hunter2",
            "supersecret-arg",
            "calendar-secret",
            "password =",
        ] {
            assert!(
                !summary.contains(secret),
                "the review leaked {secret:?}:\n{summary}"
            );
        }
        for expected in [
            "Europe/Berlin",
            "dry_run = true",
            "allow_insecure = true",
            "imap.example.org",
            "https://cloud.example.org/remote.php/dav/calendars/me/personal/",
            "/usr/local/bin/krantz-notify",
            "/srv/journal",
            "/srv/nssdb",
            "env KRANTZ_API_KEY",
            "command (secret-tool)",
            "literal (not recommended)",
            "Alice",
            "Mail triage.",
        ] {
            assert!(
                summary.contains(expected),
                "the review must mention {expected:?}:\n{summary}"
            );
        }
    }

    #[test]
    fn systemd_commands_are_the_five_spec_commands() {
        let expected = "\
mkdir -p ~/.config/systemd/user
install -m0644 deploy/krantz.service ~/.config/systemd/user/krantz.service
systemctl --user daemon-reload
systemctl --user enable --now krantz
journalctl --user -u krantz -f";
        assert_eq!(SYSTEMD_COMMANDS, expected);
    }
}
