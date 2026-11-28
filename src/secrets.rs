//! Secret resolution utilities.

use anyhow::{Result, anyhow, bail};
use std::process::Command;

/// Runs the given command (without a shell) and returns its trimmed stdout.
///
/// `cmd` – slice where the first element is the program and the rest are arguments.
/// Returns an error if the command exits with a non‑zero status, its output is empty,
/// or any I/O/UTF‑8 error occurs. The output is trimmed of trailing CR and LF characters.
#[allow(dead_code)]
pub fn resolve(cmd: &[String]) -> Result<String> {
    if cmd.is_empty() {
        bail!("command slice is empty");
    }
    let mut command = Command::new(&cmd[0]);
    if cmd.len() > 1 {
        command.args(&cmd[1..]);
    }
    let output = command
        .output()
        .map_err(|e| anyhow!("failed to run {}: {}", cmd[0], e))?;
    if !output.status.success() {
        bail!("command exited with non‑zero status");
    }
    let stdout = String::from_utf8(output.stdout)?;
    // Trim trailing CR/LF (both Windows and Unix line endings).
    let trimmed = stdout.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed.is_empty() {
        bail!("command produced empty output");
    }
    Ok(trimmed)
}

#[cfg(test)]
mod tests {
    use super::resolve;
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
}
