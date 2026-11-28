//! Secret resolution utilities.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};

use crate::child;

/// A password command must finish within this bound.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);
/// `try_wait` polling interval while a password command runs.
const RESOLVE_POLL: Duration = Duration::from_millis(25);
/// Grace for the stdout drain after the direct child exits.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Runs the given command (without a shell) and returns its trimmed stdout.
///
/// `cmd` – slice where the first element is the program and the rest are arguments.
/// Returns an error if the command exits with a non‑zero status, its output is empty,
/// times out, or any I/O/UTF‑8 error occurs. The output is trimmed of trailing CR and LF characters.
#[allow(dead_code)]
pub fn resolve(cmd: &[String]) -> Result<String> {
    resolve_with_timeout(cmd, RESOLVE_TIMEOUT)
}

/// [`resolve`] with an explicit bound (tests use a short one).
fn resolve_with_timeout(cmd: &[String], timeout: Duration) -> Result<String> {
    if cmd.is_empty() {
        bail!("command slice is empty");
    }
    let mut command = Command::new(&cmd[0]);
    if cmd.len() > 1 {
        command.args(&cmd[1..]);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    // Keep the user's session/keyring environment, but never a
    // credential-looking KRANTZ_* variable.
    child::remove_sensitive_env(&mut command);
    let mut child = command
        .spawn()
        .map_err(|e| anyhow!("failed to run {}: {}", cmd[0], e))?;
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                child::kill_process_group(&mut child);
                let _ = child.wait();
                bail!("command timed out after {timeout:?}");
            }
            Ok(None) => std::thread::sleep(RESOLVE_POLL),
            Err(err) => return Err(anyhow!("failed to wait for {}: {}", cmd[0], err)),
        }
    };
    // The direct child is reaped, but a background grandchild may still hold
    // stdout open. Give the drain a short grace, then kill only the process
    // group (never the possibly-reused leader pid).
    let reader = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            pipe.read_to_end(&mut bytes).map(|_| bytes)
        })
    });
    if let Some(reader) = &reader {
        let deadline = Instant::now() + DRAIN_GRACE;
        while !reader.is_finished() && Instant::now() < deadline {
            std::thread::sleep(RESOLVE_POLL);
        }
        if !reader.is_finished() {
            child::kill_process_group_only(&child);
        }
    }
    let stdout = match reader {
        Some(reader) => reader
            .join()
            .map_err(|_| anyhow!("the stdout reader thread panicked"))?
            .map_err(|e| anyhow!("failed to read output of {}: {}", cmd[0], e))?,
        None => Vec::new(),
    };
    if !status.success() {
        bail!("command exited with non‑zero status");
    }
    let stdout = String::from_utf8(stdout)?;
    // Trim trailing CR/LF (both Windows and Unix line endings).
    let trimmed = stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed.is_empty() {
        bail!("command produced empty output");
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::{resolve, resolve_with_timeout};
    #[test]
    fn returns_trimmed_stdout() {
        let cmd = vec!["printf".to_string(), "hunter2\n".to_string()];
        assert_eq!(resolve(&cmd).unwrap(), "hunter2");
    }
    #[test]
    fn empty_output_is_error() {
        let cmd = vec!["true".to_string()];
        assert!(resolve(&cmd).is_err());
    }
    #[test]
    fn nonzero_exit_is_error() {
        let cmd = vec!["false".to_string()];
        assert!(resolve(&cmd).is_err());
    }
    #[test]
    fn no_shell_interpretation() {
        let cmd = vec!["echo hi; id".to_string()];
        assert!(resolve(&cmd).is_err());
    }

    #[test]
    fn missing_program_error_contains_program_not_args() {
        let cmd = vec![
            "nonexistent_program".to_string(),
            "super-secret-arg".to_string(),
        ];
        let err = resolve(&cmd).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("nonexistent_program"));
        assert!(!msg.contains("super-secret-arg"));
    }

    #[test]
    fn password_command_does_not_inherit_secret_krantz_variables() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("secret.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s' \"${KRANTZ_TEST_PASSWORD_SECRET:-UNSET}\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&script).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&script, p).unwrap();
        }
        // SAFETY: unique variable name, restored right away; no other test
        // reads or writes it.
        unsafe { std::env::set_var("KRANTZ_TEST_PASSWORD_SECRET", "hunter2") };
        let cmd = vec!["/bin/sh".to_string(), script.to_string_lossy().into_owned()];
        let out = resolve(&cmd).unwrap();
        unsafe { std::env::remove_var("KRANTZ_TEST_PASSWORD_SECRET") };
        assert_eq!(out, "UNSET", "the password command inherited a secret");
    }

    #[test]
    fn password_command_exit_does_not_wait_for_a_pipe_holding_grandchild() {
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "printf 'pw\\n'; ( sleep 30 ) & exit 0".to_string(),
        ];
        let started = std::time::Instant::now();
        let out = resolve_with_timeout(&cmd, std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(out, "pw");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the grandchild held stdout: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn hanging_password_command_is_killed_at_the_timeout() {
        let cmd = vec!["sleep".to_string(), "30".to_string()];
        let started = std::time::Instant::now();
        let err = resolve_with_timeout(&cmd, std::time::Duration::from_millis(100)).unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the hanging password command was not killed: {:?}",
            started.elapsed()
        );
    }
}
