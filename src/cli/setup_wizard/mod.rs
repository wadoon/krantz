//! `krantz setup`: the interactive setup wizard (design §3).

mod draft;
mod imap_step;
mod optional_step;
mod prompt;
mod secrets;
mod services_step;

pub use prompt::{Prompter, TerminalPrompter};
// Consumed by the IMAP, calendar, LLM, S/MIME, and journal steps. The
// `verify_choice` re-export has no caller in the wizard yet.
#[allow(unused_imports)]
pub use secrets::{
    SecretBackend, SecretChoice, ask_backend, resolve_choice, store_with_terminal, verify_choice,
};

use std::io::IsTerminal;

use anyhow::{Result, bail};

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
// The wizard flow (Task 8) is the first non-test caller.
#[allow(dead_code)]
pub(crate) trait WizardProbes {
    fn probe_imap(&mut self, acct: &AccountConfig, password: &str) -> Result<String>;
    fn imap_folders(&mut self, acct: &AccountConfig, password: &str) -> Result<Vec<String>>;
    fn probe_calendar(&mut self, cal: &CalendarConfig, password: &str) -> Result<String>;
    fn probe_llm(
        &mut self,
        cfg: &LlmConfig,
        cats: &CategorySet,
        projects: &[ProjectSummary],
    ) -> Result<String>;
    fn probe_notifications(&mut self, cfg: &NotifyConfig) -> Result<String>;
    fn probe_smime(&mut self, acct: &AccountConfig) -> Result<String>;
    fn probe_smime_tools(&mut self, cfg: &SmimeConfig) -> Result<String>;
    fn list_smime_identities(&mut self, cfg: &SmimeConfig) -> Result<Vec<String>>;
    fn probe_journal(&mut self, cfg: &JournalConfig, paths: &Paths) -> Result<String>;
}

/// The production adapter: each method delegates to the matching `check`
/// probe, so the wizard and `krantz check` cannot disagree.
#[allow(dead_code)]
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
    ) -> Result<String> {
        crate::cli::check::probe_llm(cfg, cats, projects)
    }

    fn probe_notifications(&mut self, cfg: &NotifyConfig) -> Result<String> {
        crate::cli::check::probe_notifications(cfg)
    }

    fn probe_smime(&mut self, acct: &AccountConfig) -> Result<String> {
        crate::cli::check::probe_smime(acct)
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

/// Run the interactive wizard. Task 1 only establishes the TTY guard; the
/// flow is added by later tasks and nothing is written here.
pub fn setup(paths: &Paths, force: bool) -> Result<()> {
    require_tty(std::io::stdin().is_terminal() && std::io::stdout().is_terminal())?;
    let _ = (paths, force);
    bail!("the setup wizard flow is not implemented yet")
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
        assert_eq!(probes.probe_smime(&account).unwrap(), "");
        assert_eq!(
            probes.probe_smime(&account).unwrap(),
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
}
