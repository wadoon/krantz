//! The calendar, LLM, and notification steps (design §3, §6).
//!
//! Each step asks for its settings, proves them with the same probe
//! `krantz check` runs, and stores only a secret command in the draft. The
//! steps never write files: the wizard flow owns the final install.

use anyhow::Result;

use crate::categories::CategorySet;
use crate::config::{CalendarConfig, NotifyBackend};

use super::draft::Draft;
use super::{FailureChoice, Prompter, WizardProbes, ask_secret, failure_choice};

/// Ask for zero or more CalDAV calendars and add them to the draft.
pub fn calendar(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
) -> Result<()> {
    if !p.confirm("Configure a CalDAV calendar?", false)? {
        return Ok(());
    }
    loop {
        add_calendar(p, probes, draft)?;
        if !p.confirm("Add another calendar?", false)? {
            return Ok(());
        }
    }
}

/// One calendar, from the first prompt through the live probe.
fn add_calendar(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
) -> Result<()> {
    let name = ask_calendar_name(p, draft)?;
    let (url, mut needs_insecure) = ask_calendar_url(p)?;
    let username = p.ask("CalDAV username", None)?;
    let display_name = p.ask("Display name", Some(&name))?;

    let (choice, password) = ask_secret(p, "calendar", &name)?;

    let mut cal = CalendarConfig {
        url,
        username,
        password: None,
        password_cmd: choice.password_cmd,
        display_name,
        search_pad_days: 1,
    };

    let detail = connect_calendar(p, probes, &mut cal, &password, &mut needs_insecure)?;
    // Only a calendar that passed its probe may widen the config-wide opt-in;
    // an aborted attempt leaves `general.allow_insecure` untouched.
    if needs_insecure {
        draft.general.allow_insecure = true;
    }
    println!("ok: calendar: {detail}");
    draft.calendars.insert(name.clone(), cal);
    println!("added calendar {name:?}");
    Ok(())
}

/// An unused calendar name: non-empty, `[A-Za-z0-9_-]+`, not leading `-`.
fn ask_calendar_name(p: &mut dyn Prompter, draft: &Draft) -> Result<String> {
    loop {
        let name = p.ask("Calendar name", Some("personal"))?;
        if !is_valid_calendar_name(&name) {
            println!(
                "The calendar name must match [A-Za-z0-9_-]+ and must not start with '-': {name:?}"
            );
            continue;
        }
        if draft.calendars.contains_key(&name) {
            println!("A calendar named {name:?} already exists");
            continue;
        }
        return Ok(name);
    }
}

fn is_valid_calendar_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// A collection URL whose path ends with `/`. A non-HTTPS URL needs the
/// config-wide `general.allow_insecure` opt-in; the caller applies it only
/// after a successful probe. Declining re-asks the URL.
///
/// The accepted value is the normalized URL (`Url::to_string`), so the draft
/// always satisfies both `Config::validate` and CalDAV client semantics:
/// lowercase scheme, a root path for a bare host, no query and no fragment.
/// Credentials embedded in the URL are rejected, and rejection messages echo
/// only a redacted `scheme://host/path`.
fn ask_calendar_url(p: &mut dyn Prompter) -> Result<(String, bool)> {
    loop {
        let raw = p.ask("CalDAV URL", None)?;
        let parsed = match url::Url::parse(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                // `url::ParseError` never echoes the input.
                println!("The calendar URL is not a valid URL: {err}");
                continue;
            }
        };
        if !parsed.username().is_empty() || parsed.password().is_some() {
            println!(
                "The calendar URL must not contain a username or password: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if !matches!(parsed.scheme(), "http" | "https") {
            println!(
                "The calendar URL must use http or https: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if parsed.query().is_some() {
            println!(
                "The calendar URL must not have a query string: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if parsed.fragment().is_some() {
            println!(
                "The calendar URL must not have a fragment: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if !parsed.path().ends_with('/') {
            println!(
                "The calendar URL path must end with '/': {}",
                redacted_url(&parsed)
            );
            continue;
        }
        let needs_insecure = parsed.scheme() != "https";
        if needs_insecure
            && !p.confirm(
                "This URL is not https. Set general.allow_insecure = true?",
                false,
            )?
        {
            continue;
        }
        return Ok((parsed.to_string(), needs_insecure));
    }
}

/// `scheme://host[:port]/path`, with any userinfo removed.
fn redacted_url(parsed: &url::Url) -> String {
    let host = parsed.host_str().unwrap_or("<host>");
    let port = parsed
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    format!("{}://{host}{port}{}", parsed.scheme(), parsed.path())
}

/// Probe the calendar. Retry reuses the same settings; Edit re-prompts the
/// URL, username, and display name (the stored secret is kept). The returned
/// `needs_insecure` reflects the last accepted URL.
fn connect_calendar(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    cal: &mut CalendarConfig,
    password: &str,
    needs_insecure: &mut bool,
) -> Result<String> {
    loop {
        match probes.probe_calendar(cal, password) {
            Ok(detail) => return Ok(detail),
            Err(err) => match failure_choice(p, "calendar", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => {
                    let (url, insecure) = ask_calendar_url(p)?;
                    cal.url = url;
                    *needs_insecure = insecure;
                    cal.username = p.ask("CalDAV username", None)?;
                    let default = cal.display_name.clone();
                    cal.display_name = p.ask("Display name", Some(&default))?;
                }
                FailureChoice::Abort => return Err(err),
            },
        }
    }
}

/// Ask for the OpenAI-compatible endpoint and prove one classification. `cats`
/// is the category set `install` will preserve, so the probe matches the
/// config the wizard is about to write.
pub fn llm(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
    cats: &CategorySet,
) -> Result<()> {
    let default = draft.llm.base_url.clone();
    draft.llm.base_url = ask_base_url(p, &default)?;
    let default = draft.llm.model.clone();
    draft.llm.model = p.ask("LLM model", Some(&default))?;

    let api_key = if p.confirm("Does the LLM endpoint need an API key?", false)? {
        let (choice, secret) = ask_secret(p, "llm", "api")?;
        draft.llm.api_key_cmd = choice.password_cmd;
        // Mutual exclusion: `Config::validate` rejects both being set.
        draft.llm.api_key_env = None;
        // The secret step already resolved the key twice (store verification
        // and its own resolution); the probe reuses that value so the command
        // does not run a third time.
        Some(secret)
    } else {
        // "No key" must remove a key left on the draft, not merely skip the
        // question.
        draft.llm.api_key_cmd.clear();
        draft.llm.api_key_env = None;
        None
    };

    // The journal step runs later, so the probe has no project summaries yet;
    // Task 8 runs the full `krantz check` against the written config.
    loop {
        match probes.probe_llm(&draft.llm, cats, &[], api_key.as_deref()) {
            Ok(detail) => {
                println!("ok: LLM: {detail}");
                return Ok(());
            }
            Err(err) => match failure_choice(p, "LLM", &err)? {
                FailureChoice::Retry => continue,
                FailureChoice::Edit => {
                    let default = draft.llm.base_url.clone();
                    draft.llm.base_url = ask_base_url(p, &default)?;
                    let default = draft.llm.model.clone();
                    draft.llm.model = p.ask("LLM model", Some(&default))?;
                }
                FailureChoice::Abort => return Err(err),
            },
        }
    }
}

/// An `http`/`https` base URL without embedded credentials, a query, or a
/// fragment. The accepted value is the normalized URL (`Url::to_string`), so
/// an uppercase scheme becomes lowercase. Rejections echo only a redacted
/// `scheme://host/path`.
fn ask_base_url(p: &mut dyn Prompter, default: &str) -> Result<String> {
    loop {
        let raw = p.ask("LLM base URL", Some(default))?;
        let parsed = match url::Url::parse(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                // `url::ParseError` never echoes the input.
                println!("The LLM base URL is not a valid URL: {err}");
                continue;
            }
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            println!(
                "The LLM base URL must start with http:// or https://: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            println!(
                "The LLM base URL must not contain a username or password: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if parsed.query().is_some() {
            println!(
                "The LLM base URL must not have a query string: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        if parsed.fragment().is_some() {
            println!(
                "The LLM base URL must not have a fragment: {}",
                redacted_url(&parsed)
            );
            continue;
        }
        return Ok(parsed.to_string());
    }
}

/// Ask for the notification backend and prove it can run.
pub fn notifications(
    p: &mut dyn Prompter,
    probes: &mut dyn WizardProbes,
    draft: &mut Draft,
) -> Result<()> {
    let options = vec![
        "desktop".to_string(),
        "command".to_string(),
        "none".to_string(),
    ];
    let backend = match p.select("Notification backend", &options)? {
        0 => NotifyBackend::Desktop,
        1 => NotifyBackend::Command,
        _ => NotifyBackend::None,
    };
    draft.notify.backend = backend;
    draft.notify.command_path = match backend {
        NotifyBackend::Command => Some(p.ask("Notification command path", None)?),
        _ => None,
    };

    if backend == NotifyBackend::None {
        println!("ok: notifications: disabled");
        return Ok(());
    }

    loop {
        match probes.probe_notifications(&draft.notify) {
            Ok(detail) => {
                println!("ok: notifications: {detail}");
                return Ok(());
            }
            Err(err) => match failure_choice(p, "notifications", &err)? {
                FailureChoice::Retry => continue,
                // Only the command backend has a setting worth editing.
                FailureChoice::Edit if backend == NotifyBackend::Command => {
                    draft.notify.command_path = Some(p.ask("Notification command path", None)?);
                }
                FailureChoice::Edit => continue,
                FailureChoice::Abort => return Err(err),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use anyhow::bail;

    use super::*;
    use crate::cli::setup_wizard::draft::starter_categories;
    use crate::cli::setup_wizard::prompt::{Answer, ScriptedPrompter};
    use crate::cli::setup_wizard::review;
    use crate::config::{AccountConfig, JournalConfig, LlmConfig, NotifyConfig, SmimeConfig};
    use crate::journal::ProjectSummary;
    use crate::paths::Paths;

    const HAPPY_URL: &str = "https://cloud.example.org/remote.php/dav/calendars/me/personal/";
    const OTHER_URL: &str = "https://cloud.example.net/remote.php/dav/calendars/me/work/";

    /// A probe set that records the service calls and can fail the first one.
    #[derive(Default)]
    struct FakeProbes {
        calendar_calls: usize,
        calendar_passwords: Vec<String>,
        calendars: Vec<CalendarConfig>,
        fail_first_calendar: bool,

        llm_calls: usize,
        llm_configs: Vec<LlmConfig>,
        llm_api_keys: Vec<Option<String>>,
        llm_prompt_versions: Vec<String>,
        llm_category_counts: Vec<usize>,
        llm_project_counts: Vec<usize>,
        fail_first_llm: bool,

        notify_calls: usize,
        notify_configs: Vec<NotifyConfig>,
        fail_first_notify: bool,
    }

    impl WizardProbes for FakeProbes {
        fn probe_imap(&mut self, _acct: &AccountConfig, _password: &str) -> Result<String> {
            unreachable!("the services step must not probe IMAP")
        }

        fn imap_folders(&mut self, _acct: &AccountConfig, _password: &str) -> Result<Vec<String>> {
            unreachable!("the services step must not list IMAP folders")
        }

        fn probe_calendar(&mut self, cal: &CalendarConfig, password: &str) -> Result<String> {
            self.calendar_calls += 1;
            self.calendars.push(cal.clone());
            self.calendar_passwords.push(password.to_string());
            if self.fail_first_calendar && self.calendar_calls == 1 {
                bail!("calendar {}: simulated 404", cal.url);
            }
            Ok("7 event(s) today".to_string())
        }

        fn probe_llm(
            &mut self,
            cfg: &LlmConfig,
            cats: &CategorySet,
            projects: &[ProjectSummary],
            api_key: Option<&str>,
        ) -> Result<String> {
            self.llm_calls += 1;
            self.llm_configs.push(cfg.clone());
            self.llm_api_keys.push(api_key.map(str::to_owned));
            self.llm_prompt_versions.push(cats.prompt_version.clone());
            self.llm_category_counts.push(cats.categories.len());
            self.llm_project_counts.push(projects.len());
            if self.fail_first_llm && self.llm_calls == 1 {
                bail!("simulated LLM failure for model {:?}", cfg.model);
            }
            Ok(format!("model {:?} answered \"inbox\" (1.00)", cfg.model))
        }

        fn probe_notifications(&mut self, cfg: &NotifyConfig) -> Result<String> {
            self.notify_calls += 1;
            self.notify_configs.push(cfg.clone());
            if self.fail_first_notify && self.notify_calls == 1 {
                bail!("simulated notification failure");
            }
            Ok("fake notify".to_string())
        }

        fn probe_smime(
            &mut self,
            _acct: &AccountConfig,
            _password: Option<&str>,
        ) -> Result<String> {
            unreachable!("the services step must not probe S/MIME")
        }

        fn probe_smime_tools(&mut self, _cfg: &SmimeConfig) -> Result<String> {
            unreachable!("the services step must not probe the S/MIME tools")
        }

        fn list_smime_identities(&mut self, _cfg: &SmimeConfig) -> Result<Vec<String>> {
            unreachable!("the services step must not list S/MIME identities")
        }

        fn probe_journal(&mut self, _cfg: &JournalConfig, _paths: &Paths) -> Result<String> {
            unreachable!("the services step must not probe the journal")
        }
    }

    /// Write a POSIX-shell fake secret command and return its absolute path.
    ///
    /// The guard serializes the write/exec with every other fake-tool test;
    /// callers keep it alive for the whole test.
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

    /// Run the named test once in a child process with `--nocapture`, returning
    /// its stdout. The parent test checks the output; the child sees the env
    /// var and returns immediately from this helper, then runs the test body
    /// normally.
    fn child_test_stdout(env: &str, test_name: &str) -> String {
        if std::env::var_os(env).is_some() {
            return String::new();
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(env, "1")
            .output()
            .expect("run the child test process");
        assert!(
            output.status.success(),
            "child test failed:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The prompts for one calendar using the `command` secret backend.
    fn calendar_answers(url: &str, name: &str, program: &str, another: &str) -> Vec<Answer> {
        vec![
            Answer::Text("y".into()),              // Configure a CalDAV calendar?
            Answer::Text(name.into()),             // Calendar name
            Answer::Text(url.into()),              // CalDAV URL
            Answer::Text("me@example.org".into()), // username
            Answer::Text(String::new()),           // display name: default = name
            Answer::Index(2),                      // secret backend: command
            Answer::Text(program.into()),          // secret program
            Answer::Text(String::new()),           // secret arguments
            Answer::Text(another.into()),          // Add another calendar?
        ]
    }

    fn expected_categories() -> CategorySet {
        CategorySet::parse(starter_categories()).unwrap()
    }

    #[test]
    fn calendar_is_optional_and_skipped_by_default() {
        let mut p = ScriptedPrompter::new([Answer::Text(String::new())]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert!(draft.calendars.is_empty());
        assert_eq!(
            probes.calendar_calls, 0,
            "a skipped calendar must not be probed"
        );
    }

    #[test]
    fn the_calendar_happy_path_stores_the_secret_command() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut p = ScriptedPrompter::new(calendar_answers(HAPPY_URL, "", &program, ""));
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars.len(), 1);
        let cal = &draft.calendars["personal"];
        assert_eq!(cal.url, HAPPY_URL);
        assert_eq!(cal.username, "me@example.org");
        assert_eq!(cal.password, None);
        assert_eq!(cal.password_cmd, [program]);
        assert_eq!(cal.display_name, "personal");
        assert_eq!(cal.search_pad_days, 1);

        assert_eq!(probes.calendar_calls, 1);
        assert_eq!(probes.calendar_passwords, ["cal-secret"]);
        assert_eq!(probes.calendars[0].url, HAPPY_URL);
        assert_eq!(probes.calendars[0].username, "me@example.org");
    }

    #[test]
    fn a_calendar_url_without_a_trailing_slash_is_reasked() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(2, Answer::Text("https://cloud.example.org/dav/cal".into()));
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
        assert_eq!(probes.calendars[0].url, HAPPY_URL);
    }

    #[test]
    fn a_slash_in_the_query_does_not_satisfy_the_trailing_slash_check() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(
            2,
            Answer::Text("https://cloud.example.org/dav/cal?next=/".into()),
        );
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
        assert_eq!(
            probes.calendars.len(),
            1,
            "the query-only slash must be rejected before the probe"
        );
        assert_eq!(probes.calendars[0].url, HAPPY_URL);
    }

    #[test]
    fn a_bare_https_host_is_stored_with_a_root_path() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut p = ScriptedPrompter::new(calendar_answers("https://host", "work", &program, ""));
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, "https://host/");
        assert_eq!(probes.calendars[0].url, "https://host/");
        draft
            .build()
            .expect("the normalized URL must satisfy Config::validate");
    }

    #[test]
    fn an_uppercase_https_scheme_is_normalized_without_the_insecure_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        // No extra answer for an allow_insecure confirmation: none is asked.
        let mut p = ScriptedPrompter::new(calendar_answers(
            "HTTPS://host/dav/cal/",
            "work",
            &program,
            "",
        ));
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, "https://host/dav/cal/");
        assert!(!draft.general.allow_insecure);
        assert_eq!(probes.calendars[0].url, "https://host/dav/cal/");
        draft.build().expect("a normalized https URL must validate");
    }

    #[test]
    fn a_calendar_url_with_a_query_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(
            2,
            Answer::Text("https://cloud.example.org/dav/cal/?x=1".into()),
        );
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
        assert_eq!(
            probes.calendars.len(),
            1,
            "a query URL must be rejected before the probe"
        );
    }

    #[test]
    fn a_calendar_url_with_a_fragment_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(
            2,
            Answer::Text("https://cloud.example.org/dav/cal/#frag".into()),
        );
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
        assert_eq!(
            probes.calendars.len(),
            1,
            "a fragment URL must be rejected before the probe"
        );
    }

    #[test]
    fn a_credential_bearing_calendar_url_never_reaches_the_draft_summary_or_stdout() {
        let child_stdout = child_test_stdout(
            "KRANTZ_CALENDAR_URL_CHILD",
            "cli::setup_wizard::services_step::tests::a_credential_bearing_calendar_url_never_reaches_the_draft_summary_or_stdout",
        );
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(
            2,
            Answer::Text("https://user:pass@cloud.example.org/dav/cal/".into()),
        );
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
        assert_eq!(probes.calendars[0].url, HAPPY_URL);
        let summary = review::summary(&draft);
        assert!(
            !summary.contains("user:pass") && !summary.contains("pass@"),
            "the review leaked the URL credentials:\n{summary}"
        );
        assert!(
            !child_stdout.contains("user:pass"),
            "the wizard printed the URL credentials:\n{child_stdout}"
        );
    }

    #[test]
    fn a_non_https_calendar_url_sets_allow_insecure_on_confirm() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let url = "http://localhost:5232/dav/cal/";
        let mut answers = calendar_answers(url, "work", &program, "");
        answers.insert(3, Answer::Text("y".into())); // allow_insecure?
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert!(draft.general.allow_insecure);
        assert_eq!(draft.calendars["work"].url, url);
        draft
            .build()
            .expect("a confirmed non-HTTPS calendar must validate");
    }

    #[test]
    fn aborting_a_non_https_calendar_leaves_allow_insecure_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers("http://localhost:5232/dav/cal/", "work", &program, "");
        answers.insert(3, Answer::Text("y".into())); // allow_insecure?
        answers.insert(9, Answer::Index(2)); // What now? Abort
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_calendar: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        let err = calendar(&mut p, &mut probes, &mut draft).unwrap_err();

        assert!(format!("{err:#}").contains("simulated 404"), "{err:#}");
        assert!(draft.calendars.is_empty());
        assert!(
            !draft.general.allow_insecure,
            "an aborted probe must not leave the insecure opt-in behind"
        );
    }

    #[test]
    fn declining_the_insecure_opt_in_reasks_the_url() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers("http://localhost:5232/dav/cal/", "work", &program, "");
        answers.insert(3, Answer::Text("n".into())); // decline allow_insecure
        answers.insert(4, Answer::Text(HAPPY_URL.into())); // re-ask the URL
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert!(!draft.general.allow_insecure);
        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
    }

    #[test]
    fn an_invalid_or_duplicate_calendar_name_is_reasked() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut p = ScriptedPrompter::new([
            Answer::Text("y".into()),              // Configure a CalDAV calendar?
            Answer::Text("bad name".into()),       // rejected: space
            Answer::Text("-work".into()),          // rejected: leading dash
            Answer::Text(String::new()),           // rejected: default is taken
            Answer::Text("work".into()),           // accepted name
            Answer::Text(HAPPY_URL.into()),        // CalDAV URL
            Answer::Text("me@example.org".into()), // username
            Answer::Text(String::new()),           // display name
            Answer::Index(2),                      // secret backend: command
            Answer::Text(program),                 // secret program
            Answer::Text(String::new()),           // secret arguments
            Answer::Text(String::new()),           // Add another calendar?
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();
        let existing = CalendarConfig {
            url: OTHER_URL.into(),
            username: "me@example.org".into(),
            password: None,
            password_cmd: vec!["true".into()],
            display_name: "Personal".into(),
            search_pad_days: 1,
        };
        draft.calendars.insert("personal".into(), existing);

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars.len(), 2);
        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
        assert_eq!(probes.calendar_calls, 1);
    }

    #[test]
    fn calendar_names_reject_a_leading_dash_and_other_characters() {
        for name in ["-work", "--work", "bad name", "bad/name", ""] {
            assert!(!is_valid_calendar_name(name), "{name:?} must be rejected");
        }
        for name in ["work", "work-2", "_work", "Work"] {
            assert!(is_valid_calendar_name(name), "{name:?} must be accepted");
        }
    }

    #[test]
    fn a_second_calendar_is_added_then_the_loop_stops() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "personal", &program, "y");
        let mut second = calendar_answers(OTHER_URL, "work", &program, "");
        // "Configure a CalDAV calendar?" is asked once for the whole step.
        second.remove(0);
        answers.extend(second);
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars.len(), 2);
        assert_eq!(draft.calendars["personal"].url, HAPPY_URL);
        assert_eq!(draft.calendars["work"].url, OTHER_URL);
        assert_eq!(probes.calendar_calls, 2);
        assert_eq!(probes.calendar_passwords, ["cal-secret", "cal-secret"]);
    }

    #[test]
    fn a_failed_calendar_probe_is_retried_with_the_same_settings() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(8, Answer::Index(0)); // What now? Retry
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_calendar: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.calendar_calls, 2);
        assert_eq!(probes.calendars[0], probes.calendars[1]);
        assert_eq!(probes.calendar_passwords, ["cal-secret", "cal-secret"]);
        assert_eq!(draft.calendars["work"].url, HAPPY_URL);
    }

    #[test]
    fn editing_a_failed_calendar_keeps_the_secret_and_updates_the_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(8, Answer::Index(1)); // What now? Edit settings
        answers.insert(9, Answer::Text(OTHER_URL.into()));
        answers.insert(10, Answer::Text("you@example.org".into()));
        answers.insert(11, Answer::Text("Work calendar".into()));
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_calendar: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        calendar(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.calendar_calls, 2);
        assert_eq!(probes.calendars[0].url, HAPPY_URL);
        assert_eq!(probes.calendars[1].url, OTHER_URL);
        assert_eq!(probes.calendars[1].username, "you@example.org");
        assert_eq!(probes.calendars[1].display_name, "Work calendar");
        assert_eq!(probes.calendar_passwords, ["cal-secret", "cal-secret"]);
        let cal = &draft.calendars["work"];
        assert_eq!(cal.url, OTHER_URL);
        assert_eq!(cal.password_cmd, [program]);
    }

    #[test]
    fn aborting_a_failed_calendar_returns_the_original_error() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "cal-secret");
        let mut answers = calendar_answers(HAPPY_URL, "work", &program, "");
        answers.insert(8, Answer::Index(2)); // What now? Abort
        let mut p = ScriptedPrompter::new(answers);
        let mut probes = FakeProbes {
            fail_first_calendar: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        let err = calendar(&mut p, &mut probes, &mut draft).unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("simulated 404"), "{message}");
        assert!(message.contains("calendar"), "{message}");
        assert!(draft.calendars.is_empty());
    }

    #[test]
    fn the_llm_step_uses_the_draft_defaults_and_the_starter_categories() {
        let mut p = ScriptedPrompter::new([
            Answer::Text(String::new()), // base URL: draft default
            Answer::Text(String::new()), // model: draft default
            Answer::Text("n".into()),    // needs an API key?
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(draft.llm.base_url, "http://127.0.0.1:11434/v1");
        assert_eq!(draft.llm.model, "qwen2.5:7b-instruct");
        assert!(
            draft.llm.api_key_cmd.is_empty(),
            "the no-key path must leave api_key_cmd empty"
        );
        assert_eq!(draft.llm.api_key_env, None);

        assert_eq!(probes.llm_calls, 1);
        assert_eq!(probes.llm_configs[0], draft.llm);
        assert_eq!(
            probes.llm_project_counts,
            [0],
            "the journal step runs later; no projects are passed"
        );
        let expected = expected_categories();
        assert_eq!(probes.llm_prompt_versions[0], expected.prompt_version);
        assert_eq!(probes.llm_category_counts[0], expected.categories.len());
    }

    #[test]
    fn the_llm_no_key_answer_clears_a_stale_key() {
        let mut p = ScriptedPrompter::new([
            Answer::Text(String::new()), // base URL: draft default
            Answer::Text(String::new()), // model: draft default
            Answer::Text("n".into()),    // needs an API key?
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();
        draft.llm.api_key_cmd = vec!["pass".into(), "show".into(), "api".into()];
        draft.llm.api_key_env = Some("STALE_KEY".into());

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert!(
            draft.llm.api_key_cmd.is_empty(),
            "a no-key answer must clear a stale command"
        );
        assert_eq!(draft.llm.api_key_env, None);
        assert!(probes.llm_configs[0].api_key_cmd.is_empty());
        assert_eq!(probes.llm_configs[0].api_key_env, None);
    }

    #[test]
    fn an_invalid_llm_base_url_is_reasked() {
        let mut p = ScriptedPrompter::new([
            Answer::Text("ftp://127.0.0.1/v1".into()), // rejected
            Answer::Text(String::new()),               // accepted default
            Answer::Text(String::new()),               // model default
            Answer::Text("n".into()),                  // needs an API key?
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(draft.llm.base_url, "http://127.0.0.1:11434/v1");
        assert_eq!(probes.llm_calls, 1);
    }

    #[test]
    fn a_credential_bearing_llm_url_never_reaches_the_draft_summary_or_stdout() {
        let child_stdout = child_test_stdout(
            "KRANTZ_LLM_URL_CHILD",
            "cli::setup_wizard::services_step::tests::a_credential_bearing_llm_url_never_reaches_the_draft_summary_or_stdout",
        );
        let mut p = ScriptedPrompter::new([
            Answer::Text("https://user:pass@api.example.org/v1".into()),
            Answer::Text("https://api.example.org/v1".into()),
            Answer::Text("gpt-4o-mini".into()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(draft.llm.base_url, "https://api.example.org/v1");
        assert_eq!(probes.llm_configs[0].base_url, "https://api.example.org/v1");
        let summary = review::summary(&draft);
        assert!(
            !summary.contains("user:pass") && !summary.contains("pass@"),
            "the review leaked the URL credentials:\n{summary}"
        );
        assert!(
            !child_stdout.contains("user:pass"),
            "the wizard printed the URL credentials:\n{child_stdout}"
        );
    }

    #[test]
    fn the_llm_base_url_normalizes_an_uppercase_scheme_and_host() {
        let mut p = ScriptedPrompter::new([Answer::Text("HTTPS://API.EXAMPLE.ORG/v1".into())]);

        let url = ask_base_url(&mut p, "http://127.0.0.1:11434/v1").unwrap();

        assert_eq!(url, "https://api.example.org/v1");
    }

    #[test]
    fn a_base_url_query_or_fragment_never_reaches_the_draft_summary_or_stdout() {
        let child_stdout = child_test_stdout(
            "KRANTZ_LLM_URL_QUERY_CHILD",
            "cli::setup_wizard::services_step::tests::a_base_url_query_or_fragment_never_reaches_the_draft_summary_or_stdout",
        );
        let mut p = ScriptedPrompter::new([
            Answer::Text("https://api.example.org/v1?api_key=QUERY-CREDENTIAL".into()),
            Answer::Text("https://api.example.org/v1#FRAGMENT-CREDENTIAL".into()),
            Answer::Text("https://api.example.org/v1".into()),
            Answer::Text("gpt-4o-mini".into()),
            Answer::Text("n".into()),
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(draft.llm.base_url, "https://api.example.org/v1");
        let summary = review::summary(&draft);
        for credential in ["QUERY-CREDENTIAL", "FRAGMENT-CREDENTIAL"] {
            assert!(
                !summary.contains(credential),
                "the review leaked {credential}"
            );
            assert!(
                !child_stdout.contains(credential),
                "the wizard printed {credential}:\n{child_stdout}"
            );
        }
    }

    #[test]
    fn the_llm_api_key_is_stored_as_a_command_and_env_is_cleared() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "api-key");
        let mut p = ScriptedPrompter::new([
            Answer::Text("https://api.example.org/v1".into()),
            Answer::Text("gpt-4o-mini".into()),
            Answer::Text("y".into()), // needs an API key?
            Answer::Index(2),         // secret backend: command
            Answer::Text(program.clone()),
            Answer::Text(String::new()), // secret arguments
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();
        draft.llm.api_key_env = Some("OLD_KEY".into());

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(draft.llm.api_key_cmd, [program]);
        assert_eq!(
            draft.llm.api_key_env, None,
            "api_key_cmd and api_key_env are mutually exclusive"
        );
        assert_eq!(probes.llm_configs[0].api_key_cmd, draft.llm.api_key_cmd);
        assert_eq!(probes.llm_configs[0].api_key_env, None);
        draft
            .build()
            .expect("the key path must leave a config the validator accepts");
    }

    #[test]
    fn the_llm_probe_reuses_the_resolved_key_and_runs_the_command_twice() {
        let dir = tempfile::tempdir().unwrap();
        let _lock = crate::smime::test_support::lock_fake_tools();
        let program = dir.path().join("counting-api-key");
        let runs = dir.path().join("runs.txt");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\n\
                 count='{}'\n\
                 n=0\n\
                 [ -f \"$count\" ] && n=$(cat \"$count\")\n\
                 n=$((n + 1))\n\
                 printf '%s\\n' \"$n\" > \"$count\"\n\
                 [ \"$n\" -eq 3 ] && exit 1\n\
                 printf '%s\\n' 'api-key-value'\n",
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
            Answer::Text(String::new()), // base URL: draft default
            Answer::Text(String::new()), // model: draft default
            Answer::Text("y".into()),    // needs an API key?
            Answer::Index(2),            // secret backend: command
            Answer::Text(program.clone()),
            Answer::Text(String::new()), // secret arguments
        ]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(probes.llm_calls, 1);
        assert_eq!(
            probes.llm_api_keys,
            [Some("api-key-value".to_string())],
            "the probe must receive the value ask_secret resolved"
        );
        assert_eq!(
            std::fs::read_to_string(&runs).unwrap().trim(),
            "2",
            "the store verification plus ask_secret's resolution, with no probe run"
        );
    }

    #[test]
    fn a_failed_llm_probe_is_retried_with_the_same_settings() {
        let mut p = ScriptedPrompter::new([
            Answer::Text(String::new()),
            Answer::Text(String::new()),
            Answer::Text("n".into()),
            Answer::Index(0), // What now? Retry
        ]);
        let mut probes = FakeProbes {
            fail_first_llm: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(probes.llm_calls, 2);
        assert_eq!(probes.llm_configs[0], probes.llm_configs[1]);
        assert_eq!(draft.llm.model, "qwen2.5:7b-instruct");
    }

    #[test]
    fn editing_a_failed_llm_keeps_the_api_key() {
        let dir = tempfile::tempdir().unwrap();
        let (_lock, program) = secret_script(dir.path(), "api-key");
        let mut p = ScriptedPrompter::new([
            Answer::Text("https://old.example.org/v1".into()),
            Answer::Text("old-model".into()),
            Answer::Text("y".into()),
            Answer::Index(2),
            Answer::Text(program.clone()),
            Answer::Text(String::new()),
            Answer::Index(1), // What now? Edit settings
            Answer::Text("https://new.example.org/v1".into()),
            Answer::Text("new-model".into()),
        ]);
        let mut probes = FakeProbes {
            fail_first_llm: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        assert_eq!(probes.llm_calls, 2);
        assert_eq!(probes.llm_configs[0].base_url, "https://old.example.org/v1");
        assert_eq!(probes.llm_configs[1].base_url, "https://new.example.org/v1");
        assert_eq!(probes.llm_configs[1].model, "new-model");
        assert_eq!(
            probes.llm_configs[1].api_key_cmd,
            [program],
            "an edit must keep the key choice"
        );
        assert_eq!(probes.llm_configs[1].api_key_env, None);
    }

    #[test]
    fn aborting_a_failed_llm_returns_the_original_error() {
        let mut p = ScriptedPrompter::new([
            Answer::Text(String::new()),
            Answer::Text(String::new()),
            Answer::Text("n".into()),
            Answer::Index(2), // What now? Abort
        ]);
        let mut probes = FakeProbes {
            fail_first_llm: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        let err = llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap_err();

        let message = format!("{err:#}");
        assert!(message.contains("simulated LLM failure"), "{message}");
        assert!(message.contains("qwen2.5:7b-instruct"), "{message}");
    }

    #[test]
    fn the_desktop_notification_backend_is_probed_without_a_command() {
        let mut p = ScriptedPrompter::new([Answer::Index(0)]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.notify.backend, NotifyBackend::Desktop);
        assert_eq!(draft.notify.command_path, None);
        assert_eq!(probes.notify_calls, 1);
        assert_eq!(probes.notify_configs[0].backend, NotifyBackend::Desktop);
        assert_eq!(probes.notify_configs[0].command_path, None);
    }

    #[test]
    fn the_command_notification_backend_stores_and_probes_the_path() {
        let path = "/usr/local/bin/krantz-notify";
        let mut p = ScriptedPrompter::new([Answer::Index(1), Answer::Text(path.into())]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.notify.backend, NotifyBackend::Command);
        assert_eq!(draft.notify.command_path.as_deref(), Some(path));
        assert_eq!(probes.notify_calls, 1);
        assert_eq!(probes.notify_configs[0].command_path.as_deref(), Some(path));
        draft
            .build()
            .expect("a command backend with a path must validate");
    }

    #[test]
    fn notifications_none_is_never_probed() {
        let mut p = ScriptedPrompter::new([Answer::Index(2)]);
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.notify.backend, NotifyBackend::None);
        assert_eq!(draft.notify.command_path, None);
        assert_eq!(
            probes.notify_calls, 0,
            "the none backend must not be probed"
        );
    }

    #[test]
    fn a_failed_notification_probe_is_retried() {
        let path = "/usr/local/bin/krantz-notify";
        let mut p = ScriptedPrompter::new([
            Answer::Index(1),
            Answer::Text(path.into()),
            Answer::Index(0), // What now? Retry
        ]);
        let mut probes = FakeProbes {
            fail_first_notify: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.notify_calls, 2);
        assert_eq!(probes.notify_configs[0], probes.notify_configs[1]);
        assert_eq!(draft.notify.backend, NotifyBackend::Command);
    }

    #[test]
    fn editing_a_failed_command_backend_reasks_the_path() {
        let mut p = ScriptedPrompter::new([
            Answer::Index(1),
            Answer::Text("/usr/local/bin/old-notify".into()),
            Answer::Index(1), // What now? Edit settings
            Answer::Text("/usr/local/bin/new-notify".into()),
        ]);
        let mut probes = FakeProbes {
            fail_first_notify: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.notify_calls, 2);
        assert_eq!(
            probes.notify_configs[0].command_path.as_deref(),
            Some("/usr/local/bin/old-notify")
        );
        assert_eq!(
            probes.notify_configs[1].command_path.as_deref(),
            Some("/usr/local/bin/new-notify")
        );
    }

    #[test]
    fn editing_a_failed_desktop_backend_retries_it() {
        let mut p = ScriptedPrompter::new([
            Answer::Index(0),
            Answer::Index(1), // What now? Edit settings
        ]);
        let mut probes = FakeProbes {
            fail_first_notify: true,
            ..FakeProbes::default()
        };
        let mut draft = Draft::new();

        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(probes.notify_calls, 2);
        assert_eq!(draft.notify.backend, NotifyBackend::Desktop);
    }

    #[test]
    fn the_steps_write_no_files_and_leave_only_the_draft() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let (_lock, program) = secret_script(dir.path(), "secret");
        let mut probes = FakeProbes::default();
        let mut draft = Draft::new();

        let mut p = ScriptedPrompter::new(calendar_answers(HAPPY_URL, "", &program, ""));
        calendar(&mut p, &mut probes, &mut draft).unwrap();

        let mut p = ScriptedPrompter::new([
            Answer::Text(String::new()),
            Answer::Text(String::new()),
            Answer::Text("n".into()),
        ]);
        llm(&mut p, &mut probes, &mut draft, &expected_categories()).unwrap();

        let mut p = ScriptedPrompter::new([Answer::Index(2)]);
        notifications(&mut p, &mut probes, &mut draft).unwrap();

        assert_eq!(draft.calendars.len(), 1);
        assert!(!paths.config_file.exists());
        assert!(!paths.config_dir.exists());
        assert!(
            !paths.state_dir.exists(),
            "the steps must not create the state directory"
        );
    }
}
