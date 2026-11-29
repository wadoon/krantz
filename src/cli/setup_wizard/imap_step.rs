//! The interactive IMAP account step (design §3, §6).
//!
//! The step asks for connection details and a secret, proves the connection
//! twice (a `probe_imap` check and then a `LIST` for folder selection), and
//! stores only the secret command in the draft. It never creates folders:
//! the IMAP layer exposes connect/list/select only, so a missing destination
//! is a warning the user must fix before `krantz check`.

use anyhow::{Context, Result, bail};

use crate::categories::CategorySet;
use crate::config::{AccountConfig, TlsMode};
use crate::folders;

use super::draft::Draft;
use super::{FailureChoice, Prompter, WizardProbes, ask_secret, failure_choice};

/// The default size limit written for a wizard-created account.
const MAX_MESSAGE_BYTES: usize = 1_048_576;

/// Ask for one or more IMAP accounts and add them to the draft. `cats` is the
/// category set `install` will preserve, used for the destination check.
pub fn run(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
    cats: &CategorySet,
) -> Result<()> {
    loop {
        add_account(p, probes, draft, cats)?;
        if !p.confirm("Add another account?", false)? {
            return Ok(());
        }
    }
}

/// One account, from the first prompt through the folder checks.
fn add_account(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
    cats: &CategorySet,
) -> Result<()> {
    let name = ask_name(p, draft)?;
    let host = p.ask("IMAP host", None)?;
    let port = ask_port(p)?;
    let tls = ask_tls(p)?;
    let username = p.ask("IMAP username", None)?;

    let (choice, password) = ask_secret(p, "account", &name)?;

    let mut acct = AccountConfig {
        host,
        port,
        tls,
        username,
        password: None,
        password_cmd: choice.password_cmd,
        // Chosen after the live probe; the probe needs only the connection
        // fields, so these stay empty until then.
        watch: Vec::new(),
        trash_folder: String::new(),
        max_message_bytes: MAX_MESSAGE_BYTES,
        smime: None,
    };

    let detail = connect(p, probes, &mut acct, &password)?;
    println!("ok: IMAP connection: {detail}");

    // A second connection: the wizard needs the LIST result to offer the
    // folders, and `probe_imap` intentionally returns only a summary.
    let folders = list_folders(p, probes, &mut acct, &password)
        .with_context(|| format!("listing folders for account {name:?}"))?;

    acct.watch = ask_watch(p, &folders)?;
    acct.trash_folder = ask_trash(p, &folders)?;

    draft.accounts.insert(name.clone(), acct);
    if let Err(err) = warn_missing_destinations(p, draft, &name, &folders, cats) {
        // A declined confirmation aborts the account; do not leave a partial
        // entry behind for a later step or a final write.
        draft.accounts.remove(&name);
        return Err(err);
    }

    println!("added account {name:?}");
    Ok(())
}

/// Probe the connection. Retry reuses the same settings; Edit re-prompts the
/// connection fields (the stored secret is kept) and tries again.
fn connect(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    acct: &mut AccountConfig,
    password: &str,
) -> Result<String> {
    loop {
        match probes.probe_imap(acct, password) {
            Ok(detail) => return Ok(detail),
            Err(err) => match failure_choice(p, "IMAP connection", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => edit_connection(p, acct)?,
                FailureChoice::Abort => return Err(err),
            },
        }
    }
}

/// List the folders, with the same retry/edit/abort choice as the probe.
fn list_folders(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    acct: &mut AccountConfig,
    password: &str,
) -> Result<Vec<String>> {
    loop {
        match probes.imap_folders(acct, password) {
            Ok(folders) => return Ok(folders),
            Err(err) => match failure_choice(p, "IMAP folder listing", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => edit_connection(p, acct)?,
                FailureChoice::Abort => return Err(err),
            },
        }
    }
}

/// Re-prompt the four connection fields; the secret command is unchanged.
fn edit_connection(p: &mut dyn Prompter, acct: &mut AccountConfig) -> Result<()> {
    acct.host = p.ask("IMAP host", None)?;
    acct.port = ask_port(p)?;
    acct.tls = ask_tls(p)?;
    acct.username = p.ask("IMAP username", None)?;
    Ok(())
}

/// An account name: non-empty, `[A-Za-z0-9_-]+`, not leading `-`, and unused
/// in the draft.
fn ask_name(p: &mut dyn Prompter, draft: &Draft) -> Result<String> {
    loop {
        let name = p.ask("Account name", Some("work"))?;
        if !is_valid_account_name(&name) {
            println!(
                "The account name must match [A-Za-z0-9_-]+ and must not start with '-': {name:?}"
            );
            continue;
        }
        if draft.accounts.contains_key(&name) {
            println!("An account named {name:?} already exists");
            continue;
        }
        return Ok(name);
    }
}

fn is_valid_account_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// A decimal port in `1..=65535`; invalid answers re-ask with the range.
fn ask_port(p: &mut dyn Prompter) -> Result<u16> {
    loop {
        let answer = p.ask("IMAP port", Some("993"))?;
        match answer.parse::<u16>() {
            Ok(0) => println!("The IMAP port must be between 1 and 65535: {answer:?}"),
            Ok(port) => return Ok(port),
            Err(_) => println!("The IMAP port must be between 1 and 65535: {answer:?}"),
        }
    }
}

/// `implicit` or `starttls`; `TlsMode::None` is not offered.
fn ask_tls(p: &mut dyn Prompter) -> Result<TlsMode> {
    let options = vec!["implicit".to_string(), "starttls".to_string()];
    match p.select("TLS mode", &options)? {
        0 => Ok(TlsMode::Implicit),
        _ => Ok(TlsMode::Starttls),
    }
}

/// One comma-separated answer; at least one name, every name must be in the
/// `LIST` result, and duplicates are collapsed. A missing name re-asks with
/// the missing list. Accepted names are stored with their `LIST` spelling so
/// `krantz check` (which compares exactly) agrees with the wizard.
fn ask_watch(p: &mut dyn Prompter, folders: &[String]) -> Result<Vec<String>> {
    loop {
        println!("Available IMAP folders: {}", folders.join(", "));
        let answer = p.ask("Watch folders (comma-separated)", Some("INBOX"))?;
        let names: Vec<&str> = answer
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .collect();
        if names.is_empty() {
            println!("At least one watched folder is required");
            continue;
        }
        let missing: Vec<&str> = names
            .iter()
            .copied()
            .filter(|name| canonical_folder(folders, name).is_none())
            .collect();
        if !missing.is_empty() {
            println!(
                "These watched folder(s) are not in the IMAP LIST: {}",
                quoted_list(&missing)
            );
            continue;
        }
        let mut watch: Vec<String> = Vec::new();
        for name in names {
            // Every name was checked above.
            let folder = canonical_folder(folders, name).expect("all names were checked");
            if !watch.contains(&folder) {
                watch.push(folder);
            }
        }
        return Ok(watch);
    }
}

/// The trash folder; an absent name warns and needs confirmation, because it
/// is only needed when Krantz deletes something.
fn ask_trash(p: &mut dyn Prompter, folders: &[String]) -> Result<String> {
    loop {
        println!("Available IMAP folders: {}", folders.join(", "));
        let trash = p.ask("Trash folder", Some("Trash"))?;
        if let Some(folder) = canonical_folder(folders, &trash) {
            return Ok(folder);
        }
        println!(
            "warning: the trash folder {trash:?} is not in the IMAP LIST; \
             create it before running `krantz check`"
        );
        if p.confirm("Continue with this trash folder anyway?", false)? {
            return Ok(trash);
        }
    }
}

/// Warn about action destinations from the starter categories that `LIST`
/// does not contain. Missing destinations never fail the step on their own;
/// declining the confirmation stops the step with the folder names.
fn warn_missing_destinations(
    p: &mut dyn Prompter,
    draft: &Draft,
    name: &str,
    folders: &[String],
    cats: &CategorySet,
) -> Result<()> {
    let cfg = draft.build()?;
    let trash = draft.accounts[name].trash_folder.as_str();
    let missing: Vec<String> = folders::required_folders(&cfg, cats, name)
        .into_iter()
        .filter(|(folder, watched)| {
            !*watched
                && folder.as_str() != trash
                && canonical_folder(folders, folder.as_str()).is_none()
        })
        .map(|(folder, _)| folder)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let missing: Vec<&str> = missing.iter().map(String::as_str).collect();
    println!(
        "warning: action destination(s) {} are not in the IMAP LIST; \
         create them before running `krantz check`",
        quoted_list(&missing)
    );
    if !p.confirm("Continue anyway?", true)? {
        bail!(
            "missing action destination(s) {}: create them before running `krantz check`",
            quoted_list(&missing)
        );
    }
    Ok(())
}

/// The `LIST` spelling of `name`, or `None` when it is absent.
///
/// `INBOX` is the one case-insensitive name (RFC 3501 reserves it); every
/// other folder name must match exactly. Returning the `LIST` spelling keeps
/// the stored config in sync with `krantz check`, which compares exactly.
fn canonical_folder(folders: &[String], name: &str) -> Option<String> {
    if name.eq_ignore_ascii_case("INBOX") {
        folders
            .iter()
            .find(|folder| folder.eq_ignore_ascii_case("INBOX"))
            .cloned()
    } else {
        folders
            .iter()
            .find(|folder| folder.as_str() == name)
            .cloned()
    }
}

/// `"a", "b"` for user-facing lists.
fn quoted_list(names: &[&str]) -> String {
    names
        .iter()
        .map(|name| format!("{name:?}"))
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CalendarConfig, JournalConfig, LlmConfig, NotifyConfig, SmimeConfig};
    use crate::journal::ProjectSummary;
    use crate::paths::Paths;

    use crate::cli::setup_wizard::prompt::{Answer, ScriptedPrompter};

    fn categories() -> CategorySet {
        CategorySet::parse(crate::cli::setup::starter_categories()).unwrap()
    }

    /// A probe set that records the IMAP calls and can fail the first one.
    #[derive(Default)]
    struct FakeProbes {
        folders: Vec<String>,
        fail_first_imap: bool,
        fail_first_folders: bool,
        imap_calls: usize,
        imap_passwords: Vec<String>,
        imap_accounts: Vec<AccountConfig>,
        folder_calls: usize,
        folder_passwords: Vec<String>,
    }

    impl WizardProbes for FakeProbes {
        fn probe_imap(&mut self, acct: &AccountConfig, password: &str) -> Result<String> {
            self.imap_calls += 1;
            self.imap_passwords.push(password.to_string());
            self.imap_accounts.push(acct.clone());
            if self.fail_first_imap && self.imap_calls == 1 {
                bail!("connecting to {}: simulated LOGIN failure", acct.host);
            }
            Ok(format!("{} folder(s)", self.folders.len()))
        }

        fn imap_folders(&mut self, acct: &AccountConfig, password: &str) -> Result<Vec<String>> {
            self.folder_calls += 1;
            self.folder_passwords.push(password.to_string());
            if self.fail_first_folders && self.folder_calls == 1 {
                bail!("listing {}: simulated LIST failure", acct.host);
            }
            Ok(self.folders.clone())
        }

        fn probe_calendar(&mut self, _cal: &CalendarConfig, _password: &str) -> Result<String> {
            unreachable!("the IMAP step must not probe calendars")
        }

        fn probe_llm(
            &mut self,
            _cfg: &LlmConfig,
            _cats: &CategorySet,
            _projects: &[ProjectSummary],
            _api_key: Option<&str>,
        ) -> Result<String> {
            unreachable!("the IMAP step must not probe the LLM")
        }

        fn probe_notifications(&mut self, _cfg: &NotifyConfig) -> Result<String> {
            unreachable!("the IMAP step must not probe notifications")
        }

        fn probe_smime(
            &mut self,
            _acct: &AccountConfig,
            _password: Option<&str>,
        ) -> Result<String> {
            unreachable!("the IMAP step must not probe S/MIME")
        }

        fn probe_smime_tools(&mut self, _cfg: &SmimeConfig) -> Result<String> {
            unreachable!("the IMAP step must not probe the S/MIME tools")
        }

        fn list_smime_identities(&mut self, _cfg: &SmimeConfig) -> Result<Vec<String>> {
            unreachable!("the IMAP step must not list S/MIME identities")
        }

        fn probe_journal(&mut self, _cfg: &JournalConfig, _paths: &Paths) -> Result<String> {
            unreachable!("the IMAP step must not probe the journal")
        }
    }

    /// Write a POSIX-shell fake secret command and return its absolute path.
    ///
    /// The guard serializes the write/exec with every other fake-tool test:
    /// a concurrent fork while the script is still open can make `exec` fail
    /// with `ETXTBSY`. Callers must keep the guard alive for the whole test.
    fn secret_script(
        dir: &std::path::Path,
        secret: &str,
    ) -> (std::sync::MutexGuard<'static, ()>, String) {
        let lock = crate::smime::test_support::lock_fake_tools();
        let path = dir.join("secret-command");
        std::fs::write(&path, format!("#!/bin/sh\nprintf '%s\\n' '{secret}'\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
        }
        (lock, path.to_string_lossy().into_owned())
    }

    /// The prompts for one account using the `command` secret backend.
    fn account_answers(name: &str, host: &str, program: &str) -> Vec<Answer> {
        vec![
            Answer::Text(name.into()),          // Account name
            Answer::Text(host.into()),          // IMAP host
            Answer::Text(String::new()),        // port: default 993
            Answer::Index(0),                   // TLS: implicit
            Answer::Text(format!("me@{host}")), // username
            Answer::Index(2),                   // secret backend: command
            Answer::Text(program.into()),       // secret program
            Answer::Text(String::new()),        // secret arguments
            Answer::Text(String::new()),        // watch: default INBOX
            Answer::Text(String::new()),        // trash: default Trash
        ]
    }

    fn happy_folders() -> Vec<String> {
        vec![
            "INBOX".to_string(),
            "Trash".to_string(),
            "Receipts".to_string(),
        ]
    }

    fn fake_with_folders(folders: Vec<String>) -> FakeProbes {
        FakeProbes {
            folders,
            ..FakeProbes::default()
        }
    }

    #[test]
    fn happy_path_adds_an_account_with_the_secret_command() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("", "imap.example.org", &program);
        answers.push(Answer::Text(String::new())); // Add another account? default no
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(happy_folders());
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts.len(), 1);
        let account = &draft.accounts["work"];
        assert_eq!(account.host, "imap.example.org");
        assert_eq!(account.port, 993);
        assert_eq!(account.tls, TlsMode::Implicit);
        assert_eq!(account.username, "me@imap.example.org");
        assert_eq!(account.password, None);
        assert_eq!(account.password_cmd, [program]);
        assert_eq!(account.watch, ["INBOX"]);
        assert_eq!(account.trash_folder, "Trash");
        assert_eq!(account.max_message_bytes, 1_048_576);
        assert_eq!(account.smime, None);

        assert_eq!(probes.imap_calls, 1);
        assert_eq!(probes.imap_passwords, ["s3cret"]);
        assert_eq!(probes.imap_accounts[0].host, "imap.example.org");
        assert_eq!(probes.imap_accounts[0].port, 993);
        assert_eq!(probes.imap_accounts[0].tls, TlsMode::Implicit);
        assert_eq!(probes.imap_accounts[0].username, "me@imap.example.org");
        assert_eq!(probes.folder_calls, 1);
        assert_eq!(probes.folder_passwords, ["s3cret"]);
    }

    #[test]
    fn a_failed_probe_is_retried_with_the_same_settings() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.insert(8, Answer::Index(0)); // What now? Retry
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_imap: true,
            ..fake_with_folders(happy_folders())
        };
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(probes.imap_calls, 2, "the first failure must be retried");
        assert_eq!(probes.imap_passwords, ["s3cret", "s3cret"]);
        assert_eq!(
            probes.imap_accounts[0], probes.imap_accounts[1],
            "a retry must reuse the same connection settings"
        );
        assert_eq!(draft.accounts["work"].host, "imap.example.org");
    }

    #[test]
    fn editing_the_connection_then_retrying_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.insert(8, Answer::Index(1)); // What now? Edit connection settings
        answers.insert(9, Answer::Text("imap.example.net".into()));
        answers.insert(10, Answer::Text(String::new())); // port: default 993
        answers.insert(11, Answer::Index(1)); // TLS: starttls
        answers.insert(12, Answer::Text("me2@imap.example.net".into()));
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_imap: true,
            ..fake_with_folders(happy_folders())
        };
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(probes.imap_calls, 2);
        assert_eq!(probes.imap_accounts[0].host, "imap.example.org");
        assert_eq!(probes.imap_accounts[1].host, "imap.example.net");
        assert_eq!(probes.imap_accounts[1].tls, TlsMode::Starttls);
        assert_eq!(probes.imap_accounts[1].username, "me2@imap.example.net");
        assert_eq!(
            probes.imap_passwords,
            ["s3cret", "s3cret"],
            "the stored secret must survive an edit"
        );
        let account = &draft.accounts["work"];
        assert_eq!(account.host, "imap.example.net");
        assert_eq!(account.tls, TlsMode::Starttls);
        assert_eq!(account.username, "me2@imap.example.net");
        assert_eq!(account.password_cmd, [program]);
    }

    #[test]
    fn aborting_the_retry_returns_the_original_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.insert(8, Answer::Index(2)); // What now? Abort
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_imap: true,
            ..fake_with_folders(happy_folders())
        };
        let mut draft = Draft::new();

        let err = run(&mut p, &mut probes, &mut draft, &categories()).unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("simulated LOGIN failure"), "{message}");
        assert!(message.contains("imap.example.org"), "{message}");
        assert!(draft.accounts.is_empty());
    }

    #[test]
    fn a_list_failure_is_retried_and_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.insert(8, Answer::Index(0)); // What now? Retry the LIST
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_folders: true,
            ..fake_with_folders(happy_folders())
        };
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(probes.folder_calls, 2, "the LIST failure must be retried");
        assert_eq!(probes.folder_passwords, ["s3cret", "s3cret"]);
        assert_eq!(draft.accounts["work"].watch, ["INBOX"]);
    }

    #[test]
    fn aborting_a_list_failure_returns_the_original_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.insert(8, Answer::Index(2)); // What now? Abort
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_folders: true,
            ..fake_with_folders(happy_folders())
        };
        let mut draft = Draft::new();

        let err = run(&mut p, &mut probes, &mut draft, &categories()).unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("simulated LIST failure"), "{message}");
        assert!(message.contains("listing folders"), "{message}");
        assert!(draft.accounts.is_empty());
    }

    #[test]
    fn a_missing_watch_folder_is_reported_and_reasked() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        // Replace the default watch answer with a missing folder, then fix it.
        answers[8] = Answer::Text("INBOX, Missing".into());
        answers.insert(9, Answer::Text("INBOX, Projects".into()));
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec![
            "INBOX".into(),
            "Trash".into(),
            "Receipts".into(),
            "Projects".into(),
        ]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts["work"].watch, ["INBOX", "Projects"]);
        assert_eq!(
            probes.folder_calls, 1,
            "the LIST result must be reused for the re-ask"
        );
    }

    #[test]
    fn lowercase_inbox_is_stored_with_the_list_spelling() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers[8] = Answer::Text("inbox".into());
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec!["INBOX".into(), "Trash".into(), "Receipts".into()]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(
            draft.accounts["work"].watch,
            ["INBOX"],
            "the stored name must match LIST exactly so `krantz check` passes"
        );
    }

    #[test]
    fn a_wrong_case_non_inbox_folder_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers[8] = Answer::Text("INBOX, projects".into());
        answers.insert(9, Answer::Text("INBOX, Projects".into())); // re-ask
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec![
            "INBOX".into(),
            "Trash".into(),
            "Receipts".into(),
            "Projects".into(),
        ]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts["work"].watch, ["INBOX", "Projects"]);
    }

    #[test]
    fn duplicate_watch_names_are_collapsed() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers[8] = Answer::Text("INBOX, Projects, INBOX, Projects".into());
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec![
            "INBOX".into(),
            "Trash".into(),
            "Receipts".into(),
            "Projects".into(),
        ]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts["work"].watch, ["INBOX", "Projects"]);
    }

    #[test]
    fn an_invalid_name_and_port_are_reasked() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let answers = vec![
            Answer::Text("-work".into()),    // rejected: leading dash
            Answer::Text("bad name".into()), // rejected: space
            Answer::Text("work".into()),     // accepted name
            Answer::Text("imap.example.org".into()),
            Answer::Text("not-a-port".into()), // rejected: not a u16
            Answer::Text("0".into()),          // rejected: reserved
            Answer::Text("993".into()),        // accepted port
            Answer::Index(0),                  // TLS: implicit
            Answer::Text("me@imap.example.org".into()),
            Answer::Index(2), // secret backend: command
            Answer::Text(program),
            Answer::Text(String::new()), // secret arguments
            Answer::Text(String::new()), // watch: default INBOX
            Answer::Text(String::new()), // trash: default Trash
            Answer::Text(String::new()), // Add another account?
        ];
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(happy_folders());
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts.len(), 1);
        assert_eq!(draft.accounts["work"].host, "imap.example.org");
        assert_eq!(draft.accounts["work"].port, 993);
    }

    #[test]
    fn account_names_reject_a_leading_dash_and_other_characters() {
        for name in ["-work", "--work", "bad name", "bad/name", ""] {
            assert!(!is_valid_account_name(name), "{name:?} must be rejected");
        }
        for name in ["work", "work-2", "_work", "Work"] {
            assert!(is_valid_account_name(name), "{name:?} must be accepted");
        }
    }

    #[test]
    fn a_duplicate_account_name_is_reasked() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.insert(1, Answer::Text("personal".into())); // after the duplicate
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(happy_folders());
        let mut draft = Draft::new();
        draft
            .accounts
            .insert("work".into(), existing_account("imap.example.org"));

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts.len(), 2);
        assert_eq!(draft.accounts["work"].host, "imap.example.org");
        assert_eq!(draft.accounts["personal"].host, "imap.example.org");
    }

    #[test]
    fn trash_defaults_to_trash_and_a_missing_trash_honors_continue() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.push(Answer::Text("y".into())); // Continue with this trash folder?
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec!["INBOX".into(), "Receipts".into()]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts["work"].trash_folder, "Trash");
    }

    #[test]
    fn declining_a_missing_trash_reasks_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.push(Answer::Text("n".into())); // Continue with this trash folder?
        answers.push(Answer::Text("Archive".into())); // re-ask, present in LIST
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes =
            fake_with_folders(vec!["INBOX".into(), "Archive".into(), "Receipts".into()]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts["work"].trash_folder, "Archive");
    }

    #[test]
    fn a_missing_action_destination_warns_and_continues() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.push(Answer::Text("y".into())); // Continue anyway?
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec!["INBOX".into(), "Trash".into()]);
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert!(draft.accounts.contains_key("work"));
    }

    #[test]
    fn declining_a_missing_action_destination_names_it_in_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.push(Answer::Text("n".into())); // Continue anyway?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(vec!["INBOX".into(), "Trash".into()]);
        let mut draft = Draft::new();

        let err = run(&mut p, &mut probes, &mut draft, &categories()).unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("Receipts"), "{message}");
        assert!(message.contains("create"), "{message}");
        assert!(
            draft.accounts.is_empty(),
            "a declined destination must not leave a partial account"
        );
    }

    #[test]
    fn a_second_account_is_added_then_the_loop_stops() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.push(Answer::Text("y".into())); // Add another account?
        answers.extend(account_answers("personal", "imap.example.net", &program));
        answers.push(Answer::Text(String::new())); // Add another account? default no
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(happy_folders());
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert_eq!(draft.accounts.len(), 2);
        assert_eq!(draft.accounts["work"].host, "imap.example.org");
        assert_eq!(draft.accounts["personal"].host, "imap.example.net");
        assert_eq!(probes.imap_calls, 2);
        assert_eq!(probes.imap_passwords, ["s3cret", "s3cret"]);
    }

    #[test]
    fn the_step_writes_no_files_and_leaves_only_the_draft() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let (_lock, program) = secret_script(dir.path(), "s3cret");
        let mut answers = account_answers("work", "imap.example.org", &program);
        answers.push(Answer::Text(String::new())); // Add another account?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = fake_with_folders(happy_folders());
        let mut draft = Draft::new();

        run(&mut p, &mut probes, &mut draft, &categories()).unwrap();

        assert!(draft.accounts.contains_key("work"));
        assert!(!paths.config_file.exists());
        assert!(!paths.config_dir.exists());
        assert!(
            !paths.state_dir.exists(),
            "the step must not create the state directory"
        );
    }

    fn existing_account(host: &str) -> AccountConfig {
        AccountConfig {
            host: host.into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@example.org".into(),
            password: None,
            password_cmd: vec!["true".into()],
            watch: vec!["INBOX".into()],
            trash_folder: "Trash".into(),
            max_message_bytes: 1_048_576,
            smime: None,
        }
    }
}
