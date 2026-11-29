//! The optional S/MIME and project-journal steps (design §3, §6, §7).
//!
//! Both steps collect settings and prove them with the same probes
//! `krantz check` runs. Neither writes persistent config or journal files; the
//! S/MIME step stores a keyring/pass entry and the journal probe writes a
//! transient `.check-*` file. The wizard flow calls [`install`] and then
//! [`write_journal_project`] after the final confirmation. An existing journal
//! root or enabled project directory is probed with that `.check-*` file,
//! which is created and removed immediately.
//!
//! [`install`]: super::draft::install

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;

use crate::config::SmimeConfig;
use crate::paths::{Paths, create_dir_all_0700_follow, write_new};

use super::draft::Draft;
use super::{FailureChoice, Prompter, WizardProbes, ask_secret, failure_choice};

/// The first journal project, collected now and written after `install`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalProject {
    pub slug: String,
    pub name: String,
    pub description: String,
}

/// Ask for an account's S/MIME settings and prove them.
pub fn smime(p: &mut dyn Prompter, probes: &mut dyn WizardProbes, draft: &mut Draft) -> Result<()> {
    if draft.accounts.is_empty() {
        println!("Skipping S/MIME: no accounts are configured");
        return Ok(());
    }
    if !p.confirm("Configure S/MIME for an account?", false)? {
        return Ok(());
    }

    // Design §3 gates the whole step on the tools. Check before the account,
    // DB path, or secret prompts so a missing nss-tools/openssl leaves no
    // keyring entry behind.
    let defaults = SmimeConfig::default();
    if let Err(err) = probes.probe_smime_tools(&defaults) {
        println!("Skipping S/MIME: {err:#}");
        return Ok(());
    }

    let account_name = choose_account(p, draft)?;
    let nss_db = p.ask("NSS database path", Some(&defaults.nss_db))?;
    let mut cfg = SmimeConfig {
        enabled: true,
        nss_db,
        ..defaults
    };

    // Identity before secret: the account's identity must exist before any
    // keyring/pass entry is created.
    cfg.identity = ask_identity(p, probes, &mut cfg)?;

    let (choice, secret) = ask_secret(p, "nss", &account_name)?;
    cfg.password_cmd = choice.password_cmd;

    // Probe a clone of the account; the draft is assigned only after success.
    // The secret step already resolved the password twice (store verification
    // and its own resolution); the probe reuses that value so the command does
    // not run a third time. Retry and Edit keep the same value.
    loop {
        let mut probe_account = draft.accounts[&account_name].clone();
        probe_account.smime = Some(cfg.clone());
        match probes.probe_smime(&probe_account, Some(secret.as_str())) {
            Ok(detail) => {
                println!("ok: S/MIME: {detail}");
                break;
            }
            Err(err) => match failure_choice(p, "S/MIME", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => {
                    cfg.nss_db = ask_nss_db(p, &cfg.nss_db)?;
                    cfg.identity = ask_identity(p, probes, &mut cfg)?;
                }
                FailureChoice::Abort => return Err(err),
            },
        }
    }

    draft
        .accounts
        .get_mut(&account_name)
        .expect("the chosen account is still in the draft")
        .smime = Some(cfg);
    println!("configured S/MIME for {account_name:?}");
    Ok(())
}

/// One account: chosen directly when there is only one.
fn choose_account(p: &mut dyn Prompter, draft: &Draft) -> Result<String> {
    let names: Vec<String> = draft.accounts.keys().cloned().collect();
    if names.len() == 1 {
        return Ok(names[0].clone());
    }
    let index = p.select("S/MIME account", &names)?;
    Ok(names[index].clone())
}

/// Ask for an NSS database path, defaulting to the current value.
fn ask_nss_db(p: &mut dyn Prompter, default: &str) -> Result<String> {
    p.ask("NSS database path", Some(default))
}

/// A single identity is used directly; several require an explicit choice.
fn choose_identity(p: &mut dyn Prompter, mut identities: Vec<String>) -> Result<String> {
    if identities.len() == 1 {
        let identity = identities.remove(0);
        println!("Using S/MIME identity {identity:?}");
        return Ok(identity);
    }
    let index = p.select("S/MIME identity", &identities)?;
    Ok(identities.swap_remove(index))
}

/// List identities until one is chosen; a failed or empty listing offers the
/// shared retry/edit/abort menu. Edit re-asks the NSS DB path.
fn ask_identity(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    cfg: &mut SmimeConfig,
) -> Result<String> {
    loop {
        match probes.list_smime_identities(cfg) {
            Ok(identities) if !identities.is_empty() => {
                return choose_identity(p, identities);
            }
            Ok(_) => {
                let err = anyhow!(
                    "no personal S/MIME certificate was found in the NSS database {}",
                    cfg.nss_db
                );
                match failure_choice(p, "S/MIME identity", &err)? {
                    FailureChoice::Retry => continue,
                    FailureChoice::Edit => cfg.nss_db = ask_nss_db(p, &cfg.nss_db)?,
                    FailureChoice::Abort => return Err(err),
                }
            }
            Err(err) => match failure_choice(p, "listing S/MIME identities", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => cfg.nss_db = ask_nss_db(p, &cfg.nss_db)?,
                FailureChoice::Abort => return Err(err),
            },
        }
    }
}

/// Ask for the journal root and an optional first project.
pub fn journal(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
    paths: &Paths,
) -> Result<()> {
    if !p.confirm("Enable project journals?", false)? {
        return Ok(());
    }

    draft.journal.root = ask_journal_root(p, &draft.journal.root)?;
    draft.journal.enabled = true;

    // Re-resolve after every edit: a new root may be missing and must not be
    // probed, while an existing one is.
    let mut root = paths.journal_root(&draft.journal)?;
    loop {
        if !root.exists() {
            println!(
                "The journal root {} does not exist yet; it will be created at the final confirmation.",
                root.display()
            );
            break;
        }
        match probes.probe_journal(&draft.journal, paths) {
            Ok(detail) => {
                println!("ok: journal: {detail}");
                break;
            }
            Err(err) => match failure_choice(p, "journal", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => {
                    draft.journal.root = ask_journal_root(p, &draft.journal.root)?;
                    root = paths.journal_root(&draft.journal)?;
                }
                FailureChoice::Abort => return Err(err),
            },
        }
    }

    if !p.confirm("Create a first project now?", true)? {
        return Ok(());
    }

    let root = paths.journal_root(&draft.journal)?;
    let slug = loop {
        let slug = p.ask("Project slug", Some("journal"))?;
        if !is_valid_slug(&slug) {
            println!("The project slug must match [a-z0-9-]+: {slug:?}");
            continue;
        }
        let existing = root.join(&slug).join("PROJECT.md");
        if existing.exists() {
            println!("{} already exists", existing.display());
            continue;
        }
        break slug;
    };
    let name = p.ask("Project name", None)?;
    let description = p.ask("Project description", None)?;
    draft.journal_project = Some(JournalProject {
        slug,
        name,
        description,
    });
    println!("ok: the first journal project will be created at the final confirmation");
    Ok(())
}

/// An absolute path, `~`, or one starting with `~/`.
fn ask_journal_root(p: &mut dyn Prompter, default: &str) -> Result<String> {
    loop {
        let root = p.ask("Journal root", Some(default))?;
        if root == "~" || root.starts_with("~/") || Path::new(&root).is_absolute() {
            return Ok(root);
        }
        println!(
            "The journal root must be an absolute path, \"~\", or start with \"~/\": {root:?}"
        );
    }
}

/// The only accepted slug shape: one or more of `[a-z0-9-]`.
fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// `PROJECT.md` front matter, matching [`crate::journal::parse_project`].
#[derive(Serialize)]
struct ProjectFrontMatter<'a> {
    slug: &'a str,
    name: &'a str,
    description: &'a str,
    aliases: Vec<String>,
    keywords: Vec<String>,
    enabled: bool,
}

/// Render a `PROJECT.md` with TOML front matter and a Markdown body.
pub fn render_project_md(project: &JournalProject) -> Result<String> {
    let front = ProjectFrontMatter {
        slug: &project.slug,
        name: &project.name,
        description: &project.description,
        aliases: Vec::new(),
        keywords: Vec::new(),
        enabled: true,
    };
    let front_matter =
        toml::to_string(&front).context("serializing the journal project front matter")?;
    Ok(format!(
        "+++\n{front_matter}+++\n# {}\n\n{}\n",
        project.name, project.description
    ))
}

/// Write the collected first project, if any, after `install`.
///
/// Only `PROJECT.md` is created: no summary, index, or thread pages until the
/// first relevant mail. The file is `0600` and every new directory `0700`. An
/// existing `PROJECT.md` is never overwritten.
pub fn write_journal_project(paths: &Paths, draft: &Draft) -> Result<Option<PathBuf>> {
    if !draft.journal.enabled {
        return Ok(None);
    }
    let root = paths.journal_root(&draft.journal)?;
    let Some(project) = draft.journal_project.as_ref() else {
        // An enabled journal with no first project still needs its root: an
        // empty existing root is valid, a missing one is not.
        create_dir_all_0700_follow(&root)
            .with_context(|| format!("creating the journal root {}", root.display()))?;
        return Ok(None);
    };
    if !is_valid_slug(&project.slug) {
        bail!("project slug {:?} must match [a-z0-9-]+", project.slug);
    }

    let dir = root.join(&project.slug);
    let path = dir.join("PROJECT.md");
    if path.exists() {
        bail!("refusing to overwrite existing {}", path.display());
    }

    // Serialize before the first filesystem call so a bad project leaves no
    // directory behind.
    let text = render_project_md(project)?;
    create_dir_all_0700_follow(&root)
        .with_context(|| format!("creating the journal root {}", root.display()))?;
    match fs::symlink_metadata(&dir) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!(
                "refusing to use symlinked project directory {}",
                dir.display()
            );
        }
        Ok(metadata) if !metadata.is_dir() => {
            bail!("{} exists and is not a directory", dir.display());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err)
                .with_context(|| format!("inspecting the project directory {}", dir.display()));
        }
    }
    create_dir_all_0700_follow(&dir)
        .with_context(|| format!("creating the project directory {}", dir.display()))?;
    // Another process may have created the file while the directories were
    // being made; refuse instead of replacing its contents.
    if path.exists() {
        bail!("refusing to overwrite existing {}", path.display());
    }
    write_new(&path, &text).with_context(|| format!("writing {}", path.display()))?;
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use anyhow::{Result, bail};

    use super::*;
    use crate::cli::setup_wizard::prompt::{Answer, ScriptedPrompter};
    use crate::config::{AccountConfig, JournalConfig, TlsMode};

    #[derive(Default)]
    struct FakeProbes {
        identities: Vec<String>,
        /// Consumed one per listing call; when exhausted the fallback
        /// `identities` is returned.
        listing_results: Vec<Result<Vec<String>, String>>,
        listing_calls: usize,
        listing_configs: Vec<SmimeConfig>,

        smime_calls: usize,
        smime_accounts: Vec<AccountConfig>,
        smime_passwords: Vec<Option<String>>,
        smime_failures: usize,

        tools_calls: usize,
        tools_configs: Vec<SmimeConfig>,
        tools_error: Option<String>,

        journal_calls: usize,
        journal_configs: Vec<JournalConfig>,
        journal_failures: usize,
    }

    impl WizardProbes for FakeProbes {
        fn probe_imap(&mut self, _acct: &AccountConfig, _password: &str) -> Result<String> {
            unreachable!("the optional steps must not probe IMAP")
        }

        fn imap_folders(&mut self, _acct: &AccountConfig, _password: &str) -> Result<Vec<String>> {
            unreachable!("the optional steps must not list IMAP folders")
        }

        fn probe_calendar(
            &mut self,
            _cal: &crate::config::CalendarConfig,
            _password: &str,
        ) -> Result<String> {
            unreachable!("the optional steps must not probe calendars")
        }

        fn probe_llm(
            &mut self,
            _cfg: &crate::config::LlmConfig,
            _cats: &crate::categories::CategorySet,
            _projects: &[crate::journal::ProjectSummary],
            _api_key: Option<&str>,
        ) -> Result<String> {
            unreachable!("the optional steps must not probe the LLM")
        }

        fn probe_notifications(&mut self, _cfg: &crate::config::NotifyConfig) -> Result<String> {
            unreachable!("the optional steps must not probe notifications")
        }

        fn probe_smime(&mut self, acct: &AccountConfig, password: Option<&str>) -> Result<String> {
            self.smime_calls += 1;
            self.smime_accounts.push(acct.clone());
            self.smime_passwords.push(password.map(str::to_owned));
            if self.smime_calls <= self.smime_failures {
                bail!("simulated S/MIME probe failure");
            }
            Ok("certutil: fake, pk12util: fake".into())
        }

        fn probe_smime_tools(&mut self, cfg: &SmimeConfig) -> Result<String> {
            self.tools_calls += 1;
            self.tools_configs.push(cfg.clone());
            if let Some(message) = &self.tools_error {
                bail!("{message}");
            }
            Ok("certutil: fake\npk12util: fake\nopenssl: fake".into())
        }

        fn list_smime_identities(&mut self, cfg: &SmimeConfig) -> Result<Vec<String>> {
            self.listing_calls += 1;
            self.listing_configs.push(cfg.clone());
            if !self.listing_results.is_empty() {
                return self.listing_results.remove(0).map_err(|msg| anyhow!(msg));
            }
            Ok(self.identities.clone())
        }

        fn probe_journal(&mut self, cfg: &JournalConfig, _paths: &Paths) -> Result<String> {
            self.journal_calls += 1;
            self.journal_configs.push(cfg.clone());
            if self.journal_calls <= self.journal_failures {
                bail!("simulated journal probe failure");
            }
            Ok("2 project(s)".into())
        }
    }

    fn account() -> AccountConfig {
        AccountConfig {
            host: "imap.example.org".into(),
            port: 993,
            tls: TlsMode::Implicit,
            username: "me@example.org".into(),
            password: None,
            password_cmd: Vec::new(),
            watch: vec!["INBOX".into()],
            trash_folder: "Trash".into(),
            max_message_bytes: 1_048_576,
            smime: None,
        }
    }

    fn draft_with_account(name: &str) -> Draft {
        let mut draft = Draft::new();
        draft.accounts.insert(name.into(), account());
        draft
    }

    fn secret_script(dir: &Path, secret: &str) -> (std::sync::MutexGuard<'static, ()>, String) {
        let lock = crate::smime::test_support::lock_fake_tools();
        let path = dir.join("secret-command");
        fs::write(&path, format!("#!/bin/sh\nprintf '%s\\n' '{secret}'\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
        }
        (lock, path.to_string_lossy().into_owned())
    }

    /// The prompts after the identity step: the `command` secret backend.
    fn smime_answers(program: &str) -> Vec<Answer> {
        vec![
            Answer::Text("y".into()),     // Configure S/MIME?
            Answer::Text(String::new()),  // NSS DB path: default
            Answer::Index(2),             // secret backend: command
            Answer::Text(program.into()), // secret program
            Answer::Text(String::new()),  // secret arguments
        ]
    }

    fn project() -> JournalProject {
        JournalProject {
            slug: "krantz".into(),
            name: "Krantz".into(),
            description: "Mail triage for Krantz.".into(),
        }
    }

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

    // --- S/MIME ---

    #[test]
    fn smime_is_skipped_without_accounts() {
        let mut p = ScriptedPrompter::default();
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.listing_calls, 0);
        assert_eq!(probes.smime_calls, 0);
        assert_eq!(probes.tools_calls, 0);
        assert!(draft.accounts.is_empty());
    }

    #[test]
    fn smime_is_skipped_when_declined() {
        let mut p = ScriptedPrompter::new([Answer::Text(String::new())]);
        let mut probes = FakeProbes::default();
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert!(draft.accounts["work"].smime.is_none());
        assert_eq!(probes.tools_calls, 0);
        assert_eq!(probes.listing_calls, 0);
        assert_eq!(probes.smime_calls, 0);
    }

    #[test]
    fn missing_smime_tools_skip_without_any_prompt_or_secret() {
        // Only the consent answer is scripted: any further prompt would make
        // the scripted prompter fail the test.
        let mut p = ScriptedPrompter::new([Answer::Text("y".into())]);
        let mut probes = FakeProbes {
            tools_error: Some("certutil: No such file or directory".into()),
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.tools_calls, 1);
        assert_eq!(probes.tools_configs[0], SmimeConfig::default());
        assert_eq!(probes.listing_calls, 0);
        assert_eq!(probes.smime_calls, 0);
        assert!(draft.accounts["work"].smime.is_none());
    }

    #[test]
    fn smime_asks_the_db_path_and_secret_only_when_enabled() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut p = ScriptedPrompter::new(smime_answers(&program));
        let mut probes = FakeProbes {
            identities: vec!["Alice".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        let smime = draft.accounts["work"].smime.as_ref().unwrap();
        assert!(smime.enabled);
        assert_eq!(smime.nss_db, "~/.pki/nssdb");
        assert_eq!(smime.password_cmd, [program]);
        assert_eq!(probes.smime_accounts[0].smime.as_ref().unwrap(), smime);
    }

    #[test]
    fn the_smime_probe_reuses_the_resolved_password_and_runs_the_command_twice() {
        let dir = tempfile::tempdir().unwrap();
        let _lock = crate::smime::test_support::lock_fake_tools();
        let program = dir.path().join("counting-nss-password");
        let runs = dir.path().join("runs.txt");
        fs::write(
            &program,
            format!(
                "#!/bin/sh\n\
                 count='{}'\n\
                 n=0\n\
                 [ -f \"$count\" ] && n=$(cat \"$count\")\n\
                 n=$((n + 1))\n\
                 printf '%s\\n' \"$n\" > \"$count\"\n\
                 [ \"$n\" -eq 3 ] && exit 1\n\
                 printf '%s\\n' 'nss-secret'\n",
                runs.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&program).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&program, perms).unwrap();
        }
        let program = program.to_string_lossy().into_owned();
        let mut p = ScriptedPrompter::new(smime_answers(&program));
        let mut probes = FakeProbes {
            identities: vec!["Alice".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.smime_calls, 1);
        assert_eq!(
            probes.smime_passwords,
            [Some("nss-secret".to_string())],
            "the probe must receive the value ask_secret resolved"
        );
        assert_eq!(
            fs::read_to_string(&runs).unwrap().trim(),
            "2",
            "the store verification plus ask_secret's resolution, with no probe run"
        );
    }

    #[test]
    fn smime_chooses_the_account_when_several_exist() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut answers = vec![Answer::Text("y".into()), Answer::Index(1)]; // account: work
        answers.push(Answer::Text(String::new())); // NSS DB path
        answers.push(Answer::Index(2)); // secret backend: command
        answers.push(Answer::Text(program.clone()));
        answers.push(Answer::Text(String::new()));
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            identities: vec!["Alice".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("personal");
        draft.accounts.insert("work".into(), account());

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert!(draft.accounts["personal"].smime.is_none());
        assert_eq!(
            draft.accounts["work"].smime.as_ref().unwrap().identity,
            "Alice"
        );
    }

    #[test]
    fn smime_uses_a_single_identity_without_a_selection() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        // No Answer::Index for an identity: a single identity needs no prompt.
        let mut p = ScriptedPrompter::new(smime_answers(&program));
        let mut probes = FakeProbes {
            identities: vec!["Alice (alice@example.org)".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(
            draft.accounts["work"].smime.as_ref().unwrap().identity,
            "Alice (alice@example.org)"
        );
    }

    #[test]
    fn smime_lets_the_user_select_among_several_identities() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut answers = smime_answers(&program);
        answers.insert(2, Answer::Index(1)); // Bob
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            identities: vec!["Alice".into(), "Bob".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(
            draft.accounts["work"].smime.as_ref().unwrap().identity,
            "Bob"
        );
    }

    #[test]
    fn a_failed_identity_listing_offers_edit_and_reasks_the_db_path() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let answers = vec![
            Answer::Text("y".into()),
            Answer::Text(String::new()), // NSS DB path: default
            Answer::Index(1),            // Edit
            Answer::Text("/srv/nssdb".into()),
            Answer::Index(2),              // secret backend: command
            Answer::Text(program.clone()), // secret program
            Answer::Text(String::new()),   // secret arguments
        ];
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            listing_results: vec![Err("simulated certutil failure".into())],
            identities: vec!["Alice".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.listing_calls, 2);
        let smime = draft.accounts["work"].smime.as_ref().unwrap();
        assert_eq!(smime.nss_db, "/srv/nssdb");
        assert_eq!(smime.identity, "Alice");
    }

    #[test]
    fn an_empty_identity_listing_is_a_failure_that_can_be_edited() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let answers = vec![
            Answer::Text("y".into()),
            Answer::Text(String::new()), // NSS DB path: default
            Answer::Index(1),            // Edit
            Answer::Text("/srv/nssdb".into()),
            Answer::Index(2),              // secret backend: command
            Answer::Text(program.clone()), // secret program
            Answer::Text(String::new()),   // secret arguments
        ];
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            listing_results: vec![Ok(Vec::new())],
            identities: vec!["Alice".into()],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.listing_calls, 2);
        assert_eq!(
            draft.accounts["work"].smime.as_ref().unwrap().nss_db,
            "/srv/nssdb"
        );
    }

    #[test]
    fn an_empty_identity_listing_can_abort_before_any_secret() {
        // No secret-backend answers are scripted: storing one now would fail
        // the scripted prompter before the asserted abort error.
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(String::new()),
            Answer::Index(2), // Abort
        ]);
        let mut probes = FakeProbes {
            listing_results: vec![Ok(Vec::new())],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        let err = smime(&mut p, &mut probes, &mut draft).unwrap_err();

        assert!(
            format!("{err:#}").contains("no personal S/MIME certificate"),
            "{err:#}"
        );
        assert!(draft.accounts["work"].smime.is_none());
        assert_eq!(probes.smime_calls, 0);
    }

    #[test]
    fn a_failed_identity_listing_can_abort_before_any_secret() {
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(String::new()),
            Answer::Index(2), // Abort
        ]);
        let mut probes = FakeProbes {
            listing_results: vec![Err("simulated certutil failure".into())],
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        let err = smime(&mut p, &mut probes, &mut draft).unwrap_err();

        assert!(
            format!("{err:#}").contains("simulated certutil failure"),
            "{err:#}"
        );
        assert!(draft.accounts["work"].smime.is_none());
        assert_eq!(probes.smime_calls, 0);
    }

    #[test]
    fn a_failed_smime_probe_retries_and_assigns_only_on_success() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut answers = smime_answers(&program);
        answers.push(Answer::Index(0)); // Retry
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            identities: vec!["Alice".into()],
            smime_failures: 1,
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.smime_calls, 2);
        assert!(draft.accounts["work"].smime.is_some());
    }

    #[test]
    fn a_failed_smime_probe_can_edit_the_db_path_and_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut answers = smime_answers(&program);
        answers.push(Answer::Index(1)); // Edit
        answers.push(Answer::Text("/other/nssdb".into()));
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            listing_results: vec![Ok(vec!["Alice".into()]), Ok(vec!["Bob".into()])],
            smime_failures: 1,
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        smime(&mut p, &mut probes, &mut draft).unwrap();

        let smime = draft.accounts["work"].smime.as_ref().unwrap();
        assert_eq!(smime.nss_db, "/other/nssdb");
        assert_eq!(smime.identity, "Bob");
        assert_eq!(probes.smime_calls, 2);
    }

    #[test]
    fn a_failed_smime_probe_edit_can_abort_on_a_listing_failure() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut answers = smime_answers(&program);
        answers.push(Answer::Index(1)); // Edit
        answers.push(Answer::Text("/other/nssdb".into()));
        answers.push(Answer::Index(2)); // Abort on the listing failure
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            listing_results: vec![
                Ok(vec!["Alice".into()]),
                Err("simulated certutil failure".into()),
            ],
            smime_failures: 1,
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        let err = smime(&mut p, &mut probes, &mut draft).unwrap_err();

        assert!(
            format!("{err:#}").contains("simulated certutil failure"),
            "{err:#}"
        );
        assert!(draft.accounts["work"].smime.is_none());
    }

    #[test]
    fn a_failed_smime_probe_can_abort_without_assigning() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "nss-secret");
        let mut answers = smime_answers(&program);
        answers.push(Answer::Index(2)); // Abort
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            identities: vec!["Alice".into()],
            smime_failures: usize::MAX,
            ..Default::default()
        };
        let mut draft = draft_with_account("work");

        let err = smime(&mut p, &mut probes, &mut draft).unwrap_err();

        assert!(format!("{err:#}").contains("simulated S/MIME probe failure"));
        assert!(draft.accounts["work"].smime.is_none());
    }

    // --- journal ---

    #[test]
    fn journal_is_skipped_when_declined() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut p = ScriptedPrompter::new([Answer::Text(String::new())]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert!(!draft.journal.enabled);
        assert!(draft.journal_project.is_none());
        assert_eq!(probes.journal_calls, 0);
    }

    #[test]
    fn a_relative_journal_root_is_reasked() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        fs::create_dir(&root).unwrap();
        let root_text = root.to_string_lossy().into_owned();
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text("relative/journal".into()),
            Answer::Text(root_text.clone()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert!(draft.journal.enabled);
        assert_eq!(draft.journal.root, root_text);
        assert_eq!(probes.journal_calls, 1);
        assert_eq!(probes.journal_configs[0].root, root_text);
    }

    #[test]
    fn an_empty_journal_root_takes_the_draft_default() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(String::new()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();
        let default = draft.journal.root.clone();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert_eq!(draft.journal.root, default);
        // The default root resolves under the sandbox data dir and is absent.
        assert_eq!(probes.journal_calls, 0);
    }

    #[test]
    fn an_existing_journal_root_is_probed() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        fs::create_dir(&root).unwrap();
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert_eq!(probes.journal_calls, 1);
        assert!(draft.journal.enabled);
    }

    #[test]
    fn a_missing_journal_root_is_not_probed() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("missing-journal");
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert_eq!(probes.journal_calls, 0);
        assert!(!root.exists(), "the step must not create the root");
        assert!(draft.journal_project.is_none());
    }

    #[test]
    fn a_failed_journal_probe_offers_retry_edit_and_abort() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        fs::create_dir(&root).unwrap();
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Index(0), // Retry
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes {
            journal_failures: 1,
            ..Default::default()
        };
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert_eq!(probes.journal_calls, 2);
        assert!(draft.journal.enabled);
    }

    #[test]
    fn a_journal_probe_edit_to_a_missing_root_skips_the_probe() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        fs::create_dir(&root).unwrap();
        let missing = tmp.path().join("new-journal");
        let missing_text = missing.to_string_lossy().into_owned();
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Index(1), // Edit
            Answer::Text(missing_text.clone()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes {
            journal_failures: 1,
            ..Default::default()
        };
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert_eq!(
            probes.journal_calls, 1,
            "the edited-to missing root must not be probed"
        );
        assert_eq!(draft.journal.root, missing_text);
        assert!(!missing.exists());
        assert!(draft.journal_project.is_none());
    }

    #[test]
    fn a_bare_home_journal_root_is_accepted() {
        let mut p = ScriptedPrompter::new([Answer::Text("~".into())]);
        assert_eq!(ask_journal_root(&mut p, "/fallback").unwrap(), "~");
    }

    #[test]
    fn the_first_project_collects_slug_name_and_description() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("missing-journal");
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Text("y".into()),
            Answer::Text("Bad Slug".into()),
            Answer::Text("journal".into()),
            Answer::Text("Krantz".into()),
            Answer::Text("Mail triage.".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        let project = draft.journal_project.as_ref().unwrap();
        assert_eq!(project.slug, "journal");
        assert_eq!(project.name, "Krantz");
        assert_eq!(project.description, "Mail triage.");
        assert!(!root.exists(), "the project is not written by this step");
    }

    #[test]
    fn an_existing_project_slug_is_reasked() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        let existing = root.join("journal").join("PROJECT.md");
        fs::create_dir_all(root.join("journal")).unwrap();
        fs::write(&existing, "keep me\n").unwrap();
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Text("y".into()),
            Answer::Text("journal".into()), // already exists
            Answer::Text("journal-two".into()),
            Answer::Text("Krantz Two".into()),
            Answer::Text("Another project.".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        journal(&mut p, &mut probes, &mut draft, &paths).unwrap();

        assert_eq!(draft.journal_project.as_ref().unwrap().slug, "journal-two");
        assert_eq!(fs::read_to_string(&existing).unwrap(), "keep me\n");
    }

    #[test]
    fn an_empty_project_name_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("missing-journal");
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),
            Answer::Text(root.to_string_lossy().into_owned()),
            Answer::Text("y".into()),
            Answer::Text("journal".into()),
            Answer::Text(String::new()), // name is required
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        let err = journal(&mut p, &mut probes, &mut draft, &paths).unwrap_err();

        assert!(format!("{err:#}").contains("Project name"), "{err:#}");
        assert!(draft.journal_project.is_none());
    }

    // --- rendering and writing ---

    #[test]
    fn render_project_md_round_trips_through_parse_project() {
        let project = project();
        let text = render_project_md(&project).unwrap();
        assert!(text.starts_with("+++\n"), "{text}");
        let parsed = crate::journal::parse_project(&text, Path::new(&project.slug)).unwrap();
        assert_eq!(parsed.slug, project.slug);
        assert_eq!(parsed.name, project.name);
        assert_eq!(parsed.description, project.description);
        assert!(parsed.aliases.is_empty());
        assert!(parsed.keywords.is_empty());
        assert!(parsed.enabled);
    }

    #[test]
    fn write_journal_project_creates_only_project_md_with_private_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        let mut draft = Draft::new();
        draft.journal.enabled = true;
        draft.journal.root = root.to_string_lossy().into_owned();
        draft.journal_project = Some(project());

        let path = write_journal_project(&paths, &draft)
            .unwrap()
            .expect("an enabled journal with a project writes a file");

        assert_eq!(path, root.join("krantz").join("PROJECT.md"));
        assert!(path.is_file());
        assert_mode(&path, 0o600);
        assert_mode(&root, 0o700);
        assert_mode(&root.join("krantz"), 0o700);

        let entries: Vec<PathBuf> = fs::read_dir(root.join("krantz"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(entries, vec![path.clone()], "only PROJECT.md is written");

        let text = fs::read_to_string(&path).unwrap();
        let parsed = crate::journal::parse_project(&text, &root.join("krantz")).unwrap();
        assert_eq!(parsed.name, "Krantz");
    }

    #[test]
    fn write_journal_project_is_none_when_disabled() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");

        let mut disabled = Draft::new();
        disabled.journal.root = root.to_string_lossy().into_owned();
        disabled.journal_project = Some(project());
        assert_eq!(write_journal_project(&paths, &disabled).unwrap(), None);
        assert!(!root.exists(), "a disabled journal must not create a root");
    }

    #[test]
    fn write_journal_project_creates_an_empty_private_root_without_a_project() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        let mut draft = Draft::new();
        draft.journal.enabled = true;
        draft.journal.root = root.to_string_lossy().into_owned();

        assert_eq!(write_journal_project(&paths, &draft).unwrap(), None);

        assert!(root.is_dir(), "an enabled journal needs its root");
        assert_mode(&root, 0o700);
        let entries: Vec<PathBuf> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(entries.is_empty(), "no project file without a project");
    }

    #[cfg(unix)]
    #[test]
    fn write_journal_project_accepts_a_symlinked_root() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let target = tmp.path().join("journal-target");
        fs::create_dir(&target).unwrap();
        let root = tmp.path().join("journal-link");
        symlink(&target, &root).unwrap();
        let mut draft = Draft::new();
        draft.journal.enabled = true;
        draft.journal.root = root.to_string_lossy().into_owned();
        draft.journal_project = Some(project());

        let path = write_journal_project(&paths, &draft).unwrap().unwrap();

        assert_eq!(path, root.join("krantz").join("PROJECT.md"));
        assert!(target.join("krantz").join("PROJECT.md").is_file());
        assert_mode(&target.join("krantz"), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn write_journal_project_refuses_a_symlinked_project_directory() {
        use std::os::unix::fs::symlink;

        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, root.join("krantz")).unwrap();
        let mut draft = Draft::new();
        draft.journal.enabled = true;
        draft.journal.root = root.to_string_lossy().into_owned();
        draft.journal_project = Some(project());

        let err = write_journal_project(&paths, &draft).unwrap_err();

        assert!(
            format!("{err:#}").contains("symlinked project directory"),
            "{err:#}"
        );
        assert!(
            !outside.join("PROJECT.md").exists(),
            "a symlinked project directory must not receive the file"
        );
    }

    #[test]
    fn write_journal_project_refuses_to_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let root = tmp.path().join("journal");
        let existing = root.join("krantz").join("PROJECT.md");
        fs::create_dir_all(root.join("krantz")).unwrap();
        fs::write(&existing, "keep me\n").unwrap();
        let mut draft = Draft::new();
        draft.journal.enabled = true;
        draft.journal.root = root.to_string_lossy().into_owned();
        draft.journal_project = Some(project());

        let err = write_journal_project(&paths, &draft).unwrap_err();

        assert!(
            format!("{err:#}").contains("refusing to overwrite"),
            "{err:#}"
        );
        assert_eq!(fs::read_to_string(&existing).unwrap(), "keep me\n");
    }
}
