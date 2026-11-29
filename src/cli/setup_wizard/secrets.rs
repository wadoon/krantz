//! Secret delegation for the setup wizard (design §5).
//!
//! The wizard does not prompt for the secret itself: `secret-tool` prompts on
//! the terminal, while `pass` and user commands are run to prove they return a
//! non-empty value. The wizard does read their stdout (to verify and then to
//! resolve a value for the live probe), and only the resulting command argv
//! reaches the config.
//!
//! `store_with_terminal` verifies a `pass` entry or user command once, and
//! `ask_secret` then resolves it again for the caller's first live probe; the
//! final `krantz check` resolves it once more. A `pass` entry or command
//! therefore runs twice per secret step, and such commands must be
//! repeatable: a one-time or non-idempotent command is not suitable.

use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};

use super::prompt::Prompter;
use crate::child;
use crate::secrets;

/// The production keyring helper and `pass` binary. Tests reach the same code
/// through the program parameter of the private helpers.
const SECRET_TOOL_PROGRAM: &str = "secret-tool";
const PASS_PROGRAM: &str = "pass";

/// How a secret is stored and looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretBackend {
    /// GNOME keyring through `secret-tool`.
    SecretTool,
    /// `pass` (password-store).
    Pass,
    /// A user-supplied program whose stdout is the secret.
    Command,
}

/// The outcome of a secret step: what to write to `password_cmd` and how to
/// describe the secret in messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretChoice {
    pub backend: SecretBackend,
    pub password_cmd: Vec<String>,
    pub label: String,
}

impl SecretBackend {
    /// The backend name used in user-facing errors.
    fn name(self) -> &'static str {
        match self {
            SecretBackend::SecretTool => "secret-tool",
            SecretBackend::Pass => "pass",
            SecretBackend::Command => "command",
        }
    }
}

/// Ask which backend should hold the secret. Availability is not probed: a
/// missing tool fails later with an error that names the backend.
pub fn ask_backend(p: &mut dyn Prompter) -> Result<SecretBackend> {
    let options = vec![
        "secret-tool (GNOME keyring)".to_string(),
        "pass (password-store)".to_string(),
        "command (a program that prints the secret)".to_string(),
    ];
    let index = p.select("Secret backend", &options)?;
    Ok(match index {
        0 => SecretBackend::SecretTool,
        1 => SecretBackend::Pass,
        _ => SecretBackend::Command,
    })
}

/// Store a secret through the chosen backend and return the command the config
/// must record. `secret-tool` and `pass` prompt on the terminal; a command is
/// run once to verify it returns a non-empty secret.
pub fn store_with_terminal(
    backend: SecretBackend,
    kind: &str,
    name: &str,
    p: &mut dyn Prompter,
) -> Result<SecretChoice> {
    match backend {
        SecretBackend::SecretTool => secret_tool_choice(SECRET_TOOL_PROGRAM, kind, name),
        SecretBackend::Pass => pass_choice(PASS_PROGRAM, kind, name, p),
        SecretBackend::Command => command_choice(kind, name, p),
    }
}

/// Resolve the secret once for a live probe and return it. Callers must not
/// print the value.
pub fn resolve_choice(choice: &SecretChoice) -> Result<String> {
    resolve_argv(&choice.password_cmd, choice)
}

/// Prove that `choice` resolves to a non-empty secret without keeping or
/// printing the value.
pub fn verify_choice(choice: &SecretChoice) -> Result<()> {
    resolve_choice(choice).map(|_| ())
}

/// Resolve `argv` and reject an empty or whitespace-only result. Every error
/// names the backend and the non-secret label, never the value.
fn resolve_argv(argv: &[String], choice: &SecretChoice) -> Result<String> {
    if argv.is_empty() {
        bail!(
            "{}: no password command is configured",
            choice.backend.name()
        );
    }
    let secret = secrets::resolve(argv).with_context(|| {
        format!(
            "{}: cannot resolve the secret for {}",
            choice.backend.name(),
            choice.label
        )
    })?;
    if secret.trim().is_empty() {
        bail!(
            "{}: the command returned an empty secret for {}",
            choice.backend.name(),
            choice.label
        );
    }
    Ok(secret)
}

/// `verify_choice` with the program substituted, so a test can point the
/// verification at an absolute fake binary without touching `PATH`.
fn verify_with_program(program: &str, choice: &SecretChoice) -> Result<()> {
    let mut argv = choice.password_cmd.clone();
    if let Some(first) = argv.first_mut() {
        *first = program.to_string();
    }
    resolve_argv(&argv, choice).map(|_| ())
}

/// `krantz <name>`, e.g. `krantz work`: never contains a secret. The kind and
/// name are separate keyring attributes, so labels may repeat across kinds.
fn secret_label(name: &str) -> String {
    format!("krantz {name}")
}

/// Run `secret-tool store` with the terminal attached so the tool, not Krantz,
/// reads the secret. Only the label and the krantz service coordinates are
/// passed on the command line.
fn store_into_keyring(program: &str, kind: &str, name: &str) -> Result<()> {
    let label = secret_label(name);
    let mut command = Command::new(program);
    command
        .arg("store")
        .arg("--label")
        .arg(&label)
        .arg("service")
        .arg("krantz")
        .arg(kind)
        .arg(name)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    // `secret-tool` needs the session environment (D-Bus/keyring agent), but a
    // credential-looking `KRANTZ_*` variable must never reach it.
    child::remove_sensitive_env(&mut command);
    let status = command
        .status()
        .with_context(|| format!("secret-tool: cannot run {program}"))?;
    if !status.success() {
        bail!("secret-tool: store failed for {kind} {name} ({status})");
    }
    Ok(())
}

/// The config form the keyring backend looks the secret up with.
fn secret_tool_lookup(kind: &str, name: &str) -> Vec<String> {
    vec![
        SECRET_TOOL_PROGRAM.to_string(),
        "lookup".to_string(),
        "service".to_string(),
        "krantz".to_string(),
        kind.to_string(),
        name.to_string(),
    ]
}

fn secret_tool_choice(program: &str, kind: &str, name: &str) -> Result<SecretChoice> {
    store_into_keyring(program, kind, name)?;
    Ok(SecretChoice {
        backend: SecretBackend::SecretTool,
        password_cmd: secret_tool_lookup(kind, name),
        label: secret_label(name),
    })
}

fn pass_choice(
    program: &str,
    _kind: &str,
    name: &str,
    p: &mut dyn Prompter,
) -> Result<SecretChoice> {
    let entry = p.ask("pass entry (e.g. mail/work)", None)?;
    if entry.starts_with('-') {
        bail!("pass: the entry path must not start with '-': {entry:?}");
    }
    let choice = SecretChoice {
        backend: SecretBackend::Pass,
        password_cmd: vec![PASS_PROGRAM.to_string(), "show".to_string(), entry],
        label: secret_label(name),
    };
    verify_with_program(program, &choice)?;
    Ok(choice)
}

fn command_choice(_kind: &str, name: &str, p: &mut dyn Prompter) -> Result<SecretChoice> {
    let program = p.ask("Secret command program", None)?;
    if program.starts_with('-') {
        bail!("command: the secret command must not start with '-': {program:?}");
    }
    // Quoting is not supported: whitespace always separates arguments.
    let args = p.ask_optional("Secret command arguments (space-separated, no quoting)")?;
    let mut password_cmd = vec![program];
    if let Some(args) = args {
        password_cmd.extend(args.split_whitespace().map(str::to_string));
    }
    let choice = SecretChoice {
        backend: SecretBackend::Command,
        password_cmd,
        label: secret_label(name),
    };
    verify_choice(&choice)?;
    Ok(choice)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::cli::setup_wizard::prompt::{Answer, ScriptedPrompter};
    use crate::smime::test_support::lock_fake_tools;

    /// Write a POSIX-shell fake tool and return its absolute path.
    fn script(dir: &Path, name: &str, body: &str) -> String {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake tool");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path).expect("metadata").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).expect("chmod fake tool");
        }
        path.to_string_lossy().into_owned()
    }

    /// Record the exact argv and the shell's inherited stdin/stdout/stderr.
    /// `$$` is the script shell, so `/proc/$$/fd/N` shows what the test
    /// process handed to it, unaffected by the later output redirection.
    const RECORD_ARGV_AND_FDS: &str = r#"printf '%s\n' "$@" > "${0%/*}/argv.txt"
stdin=$(readlink "/proc/$$/fd/0")
stdout=$(readlink "/proc/$$/fd/1")
stderr=$(readlink "/proc/$$/fd/2")
printf '%s\n' "$stdin" "$stdout" "$stderr" > "${0%/*}/fds.txt"
"#;

    fn choice(backend: SecretBackend, password_cmd: Vec<String>) -> SecretChoice {
        SecretChoice {
            backend,
            password_cmd,
            label: "krantz work".into(),
        }
    }

    #[test]
    fn ask_backend_maps_the_three_scripted_selections() {
        for (index, expected) in [
            (0, SecretBackend::SecretTool),
            (1, SecretBackend::Pass),
            (2, SecretBackend::Command),
        ] {
            let mut prompter = ScriptedPrompter::new([Answer::Index(index)]);
            assert_eq!(ask_backend(&mut prompter).unwrap(), expected);
        }
    }

    #[test]
    fn ask_backend_rejects_an_out_of_range_script() {
        let mut prompter = ScriptedPrompter::new([Answer::Index(3)]);
        let err = ask_backend(&mut prompter).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains("choice 4"),
            "the prompter reports the 1-based choice: {message}"
        );
    }

    #[test]
    fn secret_tool_store_passes_the_exact_argv_and_inherits_stdio() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "secret-tool", RECORD_ARGV_AND_FDS);

        store_into_keyring(&fake, "account", "work").unwrap();

        let recorded = fs::read_to_string(dir.path().join("argv.txt")).unwrap();
        assert_eq!(
            recorded.lines().collect::<Vec<_>>(),
            [
                "store",
                "--label",
                "krantz work",
                "service",
                "krantz",
                "account",
                "work",
            ]
        );

        #[cfg(target_os = "linux")]
        {
            let recorded = fs::read_to_string(dir.path().join("fds.txt")).unwrap();
            let child: Vec<_> = recorded.lines().collect();
            assert_eq!(child.len(), 3, "the fake recorded every standard fd");
            for (fd, actual) in child.iter().enumerate() {
                let parent = fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
                assert_eq!(
                    *actual,
                    parent.to_string_lossy().as_ref(),
                    "fd {fd} was not inherited from the wizard"
                );
            }
        }
    }

    #[test]
    fn secret_tool_choice_records_the_config_lookup_form() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "secret-tool", "exit 0");

        let choice = secret_tool_choice(&fake, "account", "work").unwrap();

        assert_eq!(choice.backend, SecretBackend::SecretTool);
        assert_eq!(
            choice.password_cmd,
            [
                "secret-tool",
                "lookup",
                "service",
                "krantz",
                "account",
                "work",
            ]
        );
        assert_eq!(choice.label, "krantz work");
    }

    #[test]
    fn secret_tool_store_does_not_inherit_secret_krantz_variables() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(
            dir.path(),
            "secret-tool",
            "printf '%s' \"${KRANTZ_TEST_STORE_SECRET:-UNSET}\" > \"${0%/*}/env.txt\"",
        );
        // SAFETY: unique variable name, restored right away; no other test
        // reads or writes it.
        unsafe { std::env::set_var("KRANTZ_TEST_STORE_SECRET", "hunter2") };
        let result = store_into_keyring(&fake, "account", "work");
        unsafe { std::env::remove_var("KRANTZ_TEST_STORE_SECRET") };
        result.unwrap();

        assert_eq!(
            fs::read_to_string(dir.path().join("env.txt")).unwrap(),
            "UNSET",
            "secret-tool inherited a credential-looking KRANTZ_* variable"
        );
    }

    #[test]
    fn a_failing_secret_tool_store_names_the_backend_and_no_secret() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(
            dir.path(),
            "secret-tool",
            "printf 'STOREOUTPUT\\n' >&2\nexit 7",
        );

        let err = secret_tool_choice(&fake, "account", "work").unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("secret-tool"), "{message}");
        assert!(message.contains("store"), "{message}");
        assert!(
            !message.contains("STOREOUTPUT"),
            "the error leaked the store output: {message}"
        );
    }

    #[test]
    fn pass_asks_only_for_the_entry_and_builds_show() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pass", "printf 'hunter2\\n'");
        let mut prompter = ScriptedPrompter::new([Answer::Text(" mail/work ".into())]);

        let choice = pass_choice(&fake, "account", "work", &mut prompter).unwrap();

        assert_eq!(choice.backend, SecretBackend::Pass);
        assert_eq!(choice.password_cmd, ["pass", "show", "mail/work"]);
        assert_eq!(choice.label, "krantz work");
    }

    #[test]
    fn pass_rejects_an_empty_output_and_names_pass() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pass", "exit 0");
        let mut prompter = ScriptedPrompter::new([Answer::Text("mail/work".into())]);

        let err = pass_choice(&fake, "account", "work", &mut prompter).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("pass"), "{message}");
        assert!(message.contains("krantz work"), "{message}");
    }

    #[test]
    fn pass_rejects_a_failed_command_without_leaking_its_output() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pass", "printf 'hunter2\\n'\nexit 3");
        let mut prompter = ScriptedPrompter::new([Answer::Text("mail/work".into())]);

        let err = pass_choice(&fake, "account", "work", &mut prompter).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("pass"), "{message}");
        assert!(
            !message.contains("hunter2"),
            "the error leaked the secret: {message}"
        );
    }

    #[test]
    fn pass_rejects_an_entry_starting_with_a_dash() {
        let mut prompter = ScriptedPrompter::new([Answer::Text("-oops".into())]);
        let err = pass_choice("pass", "account", "work", &mut prompter).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("pass"), "{message}");
        assert!(message.contains("'-'"), "{message}");
    }

    #[test]
    fn command_choice_uses_the_program_plus_split_arguments() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "secret-command", "printf 'hunter2\\n'");
        let mut prompter = ScriptedPrompter::new([
            Answer::Text(fake.clone()),
            Answer::Text("  --file   /tmp/x ".into()),
        ]);

        let choice = command_choice("account", "work", &mut prompter).unwrap();

        assert_eq!(choice.backend, SecretBackend::Command);
        assert_eq!(
            choice.password_cmd,
            [fake, "--file".into(), "/tmp/x".into()]
        );
        assert!(
            !format!("{choice:?}").contains("hunter2"),
            "the resolved secret reached the returned choice"
        );
    }

    #[test]
    fn command_choice_allows_no_arguments() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "secret-command", "printf 'hunter2\\n'");
        let mut prompter =
            ScriptedPrompter::new([Answer::Text(fake.clone()), Answer::Text(String::new())]);

        let choice = command_choice("account", "work", &mut prompter).unwrap();

        assert_eq!(choice.password_cmd, [fake]);
    }

    #[test]
    fn command_choice_rejects_empty_output() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "secret-command", "exit 0");
        let mut prompter = ScriptedPrompter::new([Answer::Text(fake), Answer::Text(String::new())]);

        let err = command_choice("account", "work", &mut prompter).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("command"), "{message}");
        assert!(message.contains("krantz work"), "{message}");
    }

    #[test]
    fn command_choice_rejects_a_leading_dash_program_before_asking_arguments() {
        // Only one scripted answer: asking for arguments would run out.
        let mut prompter = ScriptedPrompter::new([Answer::Text("-evil".into())]);
        let err = command_choice("account", "work", &mut prompter).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("command"), "{message}");
        assert!(message.contains("'-'"), "{message}");
    }

    #[test]
    fn verify_choice_accepts_a_non_empty_secret() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pw", "printf 'hunter2\\n'");
        let choice = choice(SecretBackend::Pass, vec![fake]);

        verify_choice(&choice).unwrap();
    }

    #[test]
    fn verify_choice_rejects_a_whitespace_only_secret() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pw", "printf '   \\n'");
        let choice = choice(SecretBackend::Pass, vec![fake]);

        let err = verify_choice(&choice).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("empty"), "{message}");
        assert!(message.contains("pass"), "{message}");
        assert!(message.contains("krantz work"), "{message}");
    }

    #[test]
    fn verify_choice_never_puts_the_secret_in_an_error() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pw", "printf 'hunter2\\n'\nexit 1");
        let choice = choice(SecretBackend::Pass, vec![fake]);

        let err = verify_choice(&choice).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            !message.contains("hunter2"),
            "the error leaked the secret: {message}"
        );
        assert!(message.contains("pass"), "{message}");
    }

    #[test]
    fn an_empty_password_cmd_is_an_error() {
        let choice = choice(SecretBackend::Command, Vec::new());
        let err = verify_choice(&choice).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("command"), "{message}");
        assert!(message.contains("no password command"), "{message}");
    }

    #[test]
    fn resolve_choice_rejects_a_whitespace_only_secret() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pw", "printf '   \\n'");
        let choice = choice(SecretBackend::Command, vec![fake]);

        let err = resolve_choice(&choice).unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("empty"), "{message}");
        assert!(message.contains("command"), "{message}");
        assert!(message.contains("krantz work"), "{message}");
    }

    #[test]
    fn resolve_choice_returns_the_fake_program_output() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().unwrap();
        let fake = script(dir.path(), "pw", "printf 's3cret-value\\n'");
        let choice = choice(SecretBackend::Command, vec![fake.clone(), "ignored".into()]);

        assert_eq!(resolve_choice(&choice).unwrap(), "s3cret-value");
    }
}
