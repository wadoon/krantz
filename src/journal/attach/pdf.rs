//! Bounded PDF text extraction via `pdftotext` (design §6).
//!
//! The configured binary reads the document from stdin and writes plain text
//! to stdout (`pdftotext - -`). Nothing is written to disk, no shell is
//! involved, and the child runs in its own process group with a hard timeout.
//! Errors name the configured tool and the operation, never the PDF bytes or
//! the child's stderr.

use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};

use crate::bounded;
use crate::child;
use crate::config::JournalConfig;

use super::text::cap_chars;

/// Hard wall-clock limit for one `pdftotext` run.
const PDF_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard ceiling for the child's stdout, independent of `max_extract_chars`, so
/// a hostile PDF cannot make `pdftotext` allocate without bound.
const MAX_PDF_STDOUT: usize = 8 * 1024 * 1024;

/// Extract text from PDF `bytes` with the configured `pdftotext`.
///
/// The child receives the document on stdin and writes text to stdout; output
/// is capped at `MAX_PDF_STDOUT` bytes and then at `cfg.max_extract_chars`
/// characters. Invalid UTF-8 is replaced, not refused. A missing tool, a
/// non-zero exit or a timeout is an error that names the tool; it never
/// includes the PDF content or the child's stderr.
pub fn pdf_text(bytes: &[u8], cfg: &JournalConfig) -> Result<String> {
    pdf_text_bounded(bytes, cfg, PDF_TIMEOUT, MAX_PDF_STDOUT)
}

fn pdf_text_bounded(
    bytes: &[u8],
    cfg: &JournalConfig,
    timeout: Duration,
    stdout_cap: usize,
) -> Result<String> {
    let tool = cfg.pdftotext.as_str();
    let mut cmd = Command::new(tool);
    // `-` is stdin, the second `-` is stdout: no temp path and no shell.
    cmd.args(["-", "-"]);
    child::remove_sensitive_env(&mut cmd);

    let out = bounded::run(&mut cmd, bytes, timeout, stdout_cap)
        .with_context(|| format!("extracting PDF text with {tool}"))?;

    if out.status != Some(0) {
        let status = out
            .status
            .map_or_else(|| "unknown".to_string(), |code| code.to_string());
        // Deliberately no stderr/stdout content: a failed tool's output is
        // untrusted and may echo the document back.
        return Err(anyhow!(
            "{tool} failed extracting PDF text (exit status {status})"
        ));
    }

    Ok(cap_chars(
        String::from_utf8_lossy(&out.stdout).into_owned(),
        cfg.max_extract_chars,
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;

    /// Write an executable fake `pdftotext` whose body runs under `/bin/sh`.
    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join("pdftotext");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write fake pdftotext");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake pdftotext");
        path
    }

    fn cfg_for(tool: &Path, max_extract_chars: usize) -> JournalConfig {
        JournalConfig {
            pdftotext: tool.display().to_string(),
            max_extract_chars,
            ..JournalConfig::default()
        }
    }

    /// Retry only `ETXTBSY`. Tests run in parallel: another thread can fork
    /// while this script's write fd is still open, so the first `exec` may see
    /// the script as busy until that unrelated child execs and closes it.
    fn retry_busy<T>(mut attempt: impl FnMut() -> Result<T>) -> Result<T> {
        for _ in 0..10 {
            match attempt() {
                Err(err) if format!("{err:#}").contains("Text file busy") => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => return other,
            }
        }
        attempt()
    }

    #[test]
    fn reads_stdin_and_writes_stdout_with_dash_arguments() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = script(
            dir.path(),
            r#"printf '%s\n' "$*" > "$0.args"
cat"#,
        );
        let got = retry_busy(|| pdf_text(b"%PDF-1.7 fake\nbody", &cfg_for(&tool, 1000)))
            .expect("pdf text");
        assert_eq!(got, "%PDF-1.7 fake\nbody");

        let args = std::fs::read_to_string(dir.path().join("pdftotext.args")).expect("args file");
        assert_eq!(
            args.trim_end(),
            "- -",
            "pdftotext must read stdin and write stdout"
        );
    }

    #[test]
    fn non_zero_exit_names_the_tool_and_hides_output() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = script(
            dir.path(),
            r#"cat
echo 'stderr-marker-secret' >&2
exit 7"#,
        );
        let err = retry_busy(|| pdf_text(b"pdf-stdout-marker", &cfg_for(&tool, 1000)))
            .expect_err("exit 7");
        let message = format!("{err:#}");
        assert!(message.contains("pdftotext"), "error: {message}");
        assert!(message.contains("failed"), "error: {message}");
        assert!(message.contains('7'), "error: {message}");
        assert!(
            !message.contains("stderr-marker-secret"),
            "leaked stderr: {message}"
        );
        assert!(
            !message.contains("pdf-stdout-marker"),
            "leaked stdout: {message}"
        );
    }

    #[test]
    fn timeout_names_the_tool_and_hides_content() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = script(dir.path(), "sleep 30");
        let started = std::time::Instant::now();
        let err = retry_busy(|| {
            pdf_text_bounded(
                b"%PDF-timeout-marker",
                &cfg_for(&tool, 1000),
                Duration::from_millis(200),
                MAX_PDF_STDOUT,
            )
        })
        .expect_err("a sleeping child must time out");
        let message = format!("{err:#}");
        assert!(message.contains("pdftotext"), "error: {message}");
        assert!(message.contains("timed out"), "error: {message}");
        assert!(
            !message.contains("timeout-marker"),
            "leaked content: {message}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn missing_tool_names_the_configured_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = dir.path().join("absent-pdftotext");
        let err = pdf_text(b"%PDF-missing-tool-marker", &cfg_for(&tool, 1000))
            .expect_err("a missing tool must fail");
        let message = format!("{err:#}");
        assert!(message.contains("absent-pdftotext"), "error: {message}");
        assert!(message.contains("extracting PDF text"), "error: {message}");
        assert!(
            !message.contains("missing-tool-marker"),
            "leaked content: {message}"
        );
    }

    #[test]
    fn stdout_is_capped_at_eight_mib() {
        let dir = tempfile::tempdir().expect("temp dir");
        // One byte over the cap; `head` closes the pipe so `yes` stops.
        let tool = script(dir.path(), "yes a | head -c 8388609");
        let got = retry_busy(|| pdf_text(b"%PDF", &cfg_for(&tool, MAX_PDF_STDOUT + 1)))
            .expect("pdf text");
        assert_eq!(got.len(), MAX_PDF_STDOUT);
        assert!(got.chars().all(|c| c == 'a' || c == '\n'));
    }

    #[test]
    fn extracted_text_is_capped_on_char_boundaries() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = script(dir.path(), "cat");

        assert_eq!(
            retry_busy(|| pdf_text(b"abcdefgh", &cfg_for(&tool, 5))).expect("pdf text"),
            "abcde"
        );
        assert_eq!(
            retry_busy(|| pdf_text("äöüßxy".as_bytes(), &cfg_for(&tool, 3))).expect("pdf text"),
            "äöü"
        );
    }

    #[test]
    fn sensitive_environment_is_not_inherited() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = script(
            dir.path(),
            r#"if [ -n "${KRANTZ_PDF_TEST_SECRET:-}" ]; then
    echo leaked
else
    cat
fi"#,
        );
        // SAFETY: unique variable name, restored right away; no other test in
        // this binary reads or writes it.
        unsafe { std::env::set_var("KRANTZ_PDF_TEST_SECRET", "sk-pdf-leak") };
        let got = retry_busy(|| pdf_text(b"%PDF body", &cfg_for(&tool, 1000)));
        unsafe { std::env::remove_var("KRANTZ_PDF_TEST_SECRET") };
        assert_eq!(got.expect("pdf text"), "%PDF body");
    }

    #[test]
    fn invalid_utf8_is_replaced_not_refused() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = script(dir.path(), "cat");
        let got =
            retry_busy(|| pdf_text(b"ok \xff text", &cfg_for(&tool, 1000))).expect("pdf text");
        assert_eq!(got, "ok \u{fffd} text");
    }
}
