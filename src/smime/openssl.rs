//! Bounded `openssl smime` decryption and verification (design §5).
//!
//! Every call goes through [`crate::bounded::run`]: argv only, no shell, raw
//! bytes on stdin, capped stdout, and the account's timeout. Errors name the
//! program and the operation, never stderr, argv, or message content.

use std::ffi::OsString;
use std::fmt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, anyhow, bail};

use crate::bounded;
use crate::child;
use crate::config::SmimeConfig;
use crate::smime::tool_timeout;

/// The decrypted or verified content is parsed like any other message, so it
/// is capped before it leaves this module (design §5: 8 MiB).
const OUTPUT_CAP: usize = 8 * 1024 * 1024;
/// `openssl x509` prints two short lines; this is ample.
const SIGNER_CAP: usize = 64 * 1024;
/// `openssl version` prints one short line.
const VERSION_CAP: usize = 16 * 1024;
/// OpenSSL writes the signer certificate here, inside our transient directory.
const SIGNER_FILE: &str = "signer.pem";

/// The verified content and the signer's display identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyOutput {
    pub content: Vec<u8>,
    /// `CN <email>` when both are known, else the email or subject. Display
    /// data only; policy never matches on this string.
    pub signer: Option<String>,
}

/// Why a verification did not produce verified content.
///
/// The distinction is policy-relevant: only [`VerifyError::InvalidSignature`]
/// means the signature is bad. A tool failure leaves it undecided.
#[derive(Debug)]
pub enum VerifyError {
    /// `openssl smime -verify` exited non-zero.
    InvalidSignature,
    /// The tool could not run, timed out, or produced unusable output.
    Tool(anyhow::Error),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::InvalidSignature => {
                f.write_str("openssl reported an invalid S/MIME signature")
            }
            VerifyError::Tool(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            VerifyError::InvalidSignature => None,
            VerifyError::Tool(err) => Some(err.as_ref()),
        }
    }
}

impl From<anyhow::Error> for VerifyError {
    fn from(err: anyhow::Error) -> Self {
        VerifyError::Tool(err)
    }
}

/// Read the first `openssl version` line, proving the configured binary runs.
///
/// The returned line is display data for `krantz check`; a non-zero exit or
/// empty output is an error so a broken `smime.openssl` fails the check.
pub fn version(cfg: &SmimeConfig) -> Result<String> {
    let stdout = run_openssl(
        cfg,
        &[OsString::from("version")],
        b"",
        VERSION_CAP,
        "read the OpenSSL version",
    )?;
    first_line(&stdout).with_context(|| format!("{} printed no OpenSSL version", cfg.openssl))
}

/// The first non-empty line of a tool's stdout.
fn first_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

/// Decrypt one enveloped S/MIME message with the identity PEM.
///
/// `identity_pem` is the combined key+cert PEM from the NSS bridge; the raw
/// message goes to stdin and the decrypted MIME comes back on stdout. The same
/// file supplies `-recip` because it carries the recipient certificate next to
/// its key (design §5 selects the recipient explicitly rather than relying on
/// OpenSSL trying every `RecipientInfo`).
pub fn decrypt(raw: &[u8], cfg: &SmimeConfig, identity_pem: &Path) -> Result<Vec<u8>> {
    let args = [
        OsString::from("smime"),
        OsString::from("-decrypt"),
        OsString::from("-inform"),
        OsString::from("SMIME"),
        OsString::from("-in"),
        OsString::from("-"),
        OsString::from("-inkey"),
        identity_pem.as_os_str().to_os_string(),
        OsString::from("-recip"),
        identity_pem.as_os_str().to_os_string(),
    ];
    run_openssl(cfg, &args, raw, OUTPUT_CAP, "decrypt the S/MIME message")
}

/// Verify one signed S/MIME message.
///
/// With a trust bundle the certificate chain is checked against `ca`;
/// without one OpenSSL only checks the signature (`-noverify`). A non-zero
/// exit is [`VerifyError::InvalidSignature`]; any other failure is
/// [`VerifyError::Tool`]. The signer certificate and OpenSSL's transient
/// directory are removed on every path.
pub fn verify(
    raw: &[u8],
    cfg: &SmimeConfig,
    ca: Option<&Path>,
) -> Result<VerifyOutput, VerifyError> {
    verify_in(raw, cfg, ca, None)
}

/// [`verify`] with transient files rooted at `temp_root` when given.
///
/// The signer certificate is pre-created `0600` in that directory and removed
/// with the returned directory on every path, including errors.
pub(crate) fn verify_in(
    raw: &[u8],
    cfg: &SmimeConfig,
    ca: Option<&Path>,
    temp_root: Option<&Path>,
) -> Result<VerifyOutput, VerifyError> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("krantz-smime-verify-");
    let dir = match temp_root {
        Some(root) => builder.tempdir_in(root),
        None => builder.tempdir(),
    }
    .map_err(|err| {
        VerifyError::Tool(anyhow::Error::new(err).context("creating the S/MIME signer directory"))
    })?;
    let signer_path = dir.path().join(SIGNER_FILE);
    super::write_private(&signer_path, b"").map_err(|err| {
        VerifyError::Tool(anyhow::Error::new(err).context("creating the S/MIME signer file"))
    })?;

    let mut args = vec![
        OsString::from("smime"),
        OsString::from("-verify"),
        OsString::from("-inform"),
        OsString::from("SMIME"),
        OsString::from("-in"),
        OsString::from("-"),
        OsString::from("-signer"),
        signer_path.as_os_str().to_os_string(),
    ];
    match ca {
        Some(path) => {
            args.push(OsString::from("-CAfile"));
            args.push(path.as_os_str().to_os_string());
        }
        None => args.push(OsString::from("-noverify")),
    }

    let content = run_verify(cfg, &args, raw)?;
    restrict(&signer_path);
    let signer = read_signer(cfg, &signer_path);
    Ok(VerifyOutput { content, signer })
}

/// Run `openssl smime -verify`, splitting a bad signature from a tool failure.
fn run_verify(cfg: &SmimeConfig, args: &[OsString], stdin: &[u8]) -> Result<Vec<u8>, VerifyError> {
    let program = &cfg.openssl;
    let mut cmd = Command::new(program);
    cmd.args(args);
    child::remove_sensitive_env(&mut cmd);
    let output =
        bounded::run(&mut cmd, stdin, tool_timeout(cfg), OUTPUT_CAP + 1).map_err(|err| {
            VerifyError::Tool(
                err.context(format!("running {program} to verify the S/MIME signature")),
            )
        })?;
    if output.status != Some(0) {
        return Err(VerifyError::InvalidSignature);
    }
    if output.stdout.len() > OUTPUT_CAP {
        return Err(VerifyError::Tool(anyhow!(
            "{program} output exceeded the {OUTPUT_CAP}-byte limit while trying to verify the S/MIME signature"
        )));
    }
    Ok(output.stdout)
}

/// Force `0600` on the signer certificate OpenSSL wrote. It was pre-created
/// `0600`, so this is belt-and-braces; a failure cannot invalidate a signature.
fn restrict(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Run one `openssl` command through [`bounded::run`] and return its stdout.
///
/// One byte past `max_stdout` is requested so an over-cap stream is an error
/// instead of a silent truncation. The error names only the program and the
/// operation: never argv (which carries the identity path) and never stderr.
fn run_openssl(
    cfg: &SmimeConfig,
    args: &[OsString],
    stdin: &[u8],
    max_stdout: usize,
    operation: &str,
) -> Result<Vec<u8>> {
    let program = &cfg.openssl;
    let mut cmd = Command::new(program);
    cmd.args(args);
    child::remove_sensitive_env(&mut cmd);
    let output = bounded::run(&mut cmd, stdin, tool_timeout(cfg), max_stdout + 1)
        .with_context(|| format!("running {program} to {operation}"))?;
    if output.status != Some(0) {
        bail!(
            "{program} failed to {operation} (exit status {})",
            output.status.unwrap_or(-1)
        );
    }
    if output.stdout.len() > max_stdout {
        bail!("{program} output exceeded the {max_stdout}-byte limit while trying to {operation}");
    }
    Ok(output.stdout)
}

/// Read the signer's display identity from the certificate OpenSSL wrote.
///
/// The signer is display data only (design §9: policy uses the enum result,
/// never a string match), so a missing or unparseable certificate yields
/// `None` instead of invalidating an otherwise valid signature.
fn read_signer(cfg: &SmimeConfig, path: &Path) -> Option<String> {
    let args = [
        OsString::from("x509"),
        OsString::from("-noout"),
        OsString::from("-email"),
        OsString::from("-subject"),
        OsString::from("-in"),
        path.as_os_str().to_os_string(),
    ];
    match run_openssl(cfg, &args, b"", SIGNER_CAP, "read the signer certificate") {
        Ok(bytes) => parse_signer_text(&String::from_utf8_lossy(&bytes)),
        Err(err) => {
            log::debug!("could not read the S/MIME signer certificate: {err}");
            None
        }
    }
}

/// Turn `openssl x509 -noout -email -subject` output into a display name.
///
/// OpenSSL prints each email address on its own bare line, then `subject=...`.
/// The `email=` form is tolerated as well.
fn parse_signer_text(text: &str) -> Option<String> {
    let mut email = None;
    let mut subject = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("email=") {
            let value = value.trim();
            if looks_like_email(value) {
                email = Some(value.to_owned());
            }
        } else if let Some(value) = line.strip_prefix("subject=") {
            let value = value.trim();
            if !value.is_empty() {
                subject = Some(value.to_owned());
            }
        } else if looks_like_email(line) {
            email = Some(line.to_owned());
        }
    }
    let common_name = subject.as_deref().and_then(common_name);
    match (common_name, email) {
        (Some(name), Some(email)) => Some(format!("{name} <{email}>")),
        (Some(name), None) => Some(name),
        (None, Some(email)) => Some(email),
        (None, None) => subject,
    }
}

/// A single bare token with one non-empty local part and domain.
fn looks_like_email(value: &str) -> bool {
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return false;
    }
    match value.split_once('@') {
        Some((local, domain)) => !local.is_empty() && !domain.is_empty() && !domain.contains('@'),
        None => false,
    }
}

/// The `CN` RDN of an OpenSSL one-line subject (`CN=Alice` or `CN = Alice`).
fn common_name(subject: &str) -> Option<String> {
    for part in split_unescaped(subject, ',') {
        let part = part.trim();
        let Some(rest) = part.strip_prefix("CN") else {
            continue;
        };
        let Some(name) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let name = unescape_dn_value(name.trim());
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

/// Split on `separator`, ignoring separators escaped with a backslash.
fn split_unescaped(text: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            _ if ch == separator => {
                parts.push(&text[start..index]);
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// Remove the backslash escapes OpenSSL puts in a one-line distinguished name.
fn unescape_dn_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::MutexGuard;

    use crate::config::SmimeConfig;
    use crate::smime::test_support;

    use super::*;

    fn lock_fake_tools() -> MutexGuard<'static, ()> {
        test_support::lock_fake_tools()
    }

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

    /// A fake `openssl` that records every argv (one invocation per log line,
    /// arguments separated by `\x1f`) and then runs `body`. `$STDIN_OUT` and
    /// `$CA_SEEN` are per-test paths under `dir`.
    fn fake_openssl(dir: &Path, body: &str) -> String {
        let log = dir.join("argv.log");
        script(
            dir,
            "openssl",
            &format!(
                "LOG='{log}'\nSTDIN_OUT='{stdin}'\nCA_SEEN='{ca}'\nfor a in \"$@\"; do printf '%s\\037' \"$a\" >> \"$LOG\"; done\nprintf '\\n' >> \"$LOG\"\n{body}",
                log = log.display(),
                stdin = dir.join("stdin.bin").display(),
                ca = dir.join("ca-seen").display(),
            ),
        )
    }

    fn base_cfg(dir: &Path) -> SmimeConfig {
        SmimeConfig {
            enabled: true,
            nss_db: dir.join("nssdb").to_string_lossy().into_owned(),
            identity: "alice@example.org".to_owned(),
            password_cmd: Vec::new(),
            openssl: "/bin/false".to_owned(),
            certutil: "/bin/false".to_owned(),
            pk12util: "/bin/false".to_owned(),
            openssl_timeout_seconds: 5,
            trusted_ca_file: String::new(),
            queue_dangerous_on_bad_signature: true,
        }
    }

    /// The recorded invocations of the fake `openssl`.
    fn invocations(dir: &Path) -> Vec<Vec<String>> {
        let text = fs::read_to_string(dir.join("argv.log")).expect("read argv log");
        text.lines()
            .map(|line| {
                line.split('\x1f')
                    .filter(|arg| !arg.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    }

    fn arg_after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
        let index = argv.iter().position(|arg| arg == flag)?;
        argv.get(index + 1).map(String::as_str)
    }

    /// Models a successful `openssl smime` call: saves stdin, writes the
    /// signer cert to the `-signer` path, records whether a `-CAfile` existed,
    /// and prints canned verified content. `x509` prints the real two-line
    /// shape: a bare email address, then the subject.
    const VERIFY_SCRIPT: &str = r#"
signer=""
ca=""
prev=""
for a in "$@"; do
  case "$prev" in
    -signer) signer="$a" ;;
    -CAfile) ca="$a" ;;
  esac
  prev="$a"
done
if [ "$1" = "smime" ]; then
  cat > "$STDIN_OUT"
  if [ -n "$signer" ]; then
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'SIGNER' '-----END CERTIFICATE-----' > "$signer"
  fi
  if [ -n "$ca" ]; then printf '%s\n' 'CA-READ' > "$CA_SEEN"; fi
  printf 'verified-body\n'
  exit 0
fi
if [ "$1" = "x509" ]; then
  printf '%s\n' 'alice@example.org' 'subject=CN = Alice Smith, O = Example'
  exit 0
fi
exit 2
"#;

    #[test]
    fn decrypt_uses_smime_decrypt_and_stdin() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let stdin_path = dir.path().join("stdin.bin");
        let cfg = SmimeConfig {
            openssl: fake_openssl(
                dir.path(),
                "cat > \"$STDIN_OUT\"\nprintf 'decrypted-body\\n'\nexit 0",
            ),
            ..base_cfg(dir.path())
        };
        let identity = dir.path().join("identity.pem");

        let out = decrypt(b"raw message bytes\n", &cfg, &identity).expect("decrypt should succeed");

        assert_eq!(out, b"decrypted-body\n");
        assert_eq!(
            fs::read(&stdin_path).expect("fake openssl wrote stdin"),
            b"raw message bytes\n",
            "the raw message must go to stdin"
        );
        let calls = invocations(dir.path());
        assert_eq!(calls.len(), 1, "one smime call expected: {calls:?}");
        let argv = &calls[0];
        assert_eq!(argv[0], "smime", "argv: {argv:?}");
        assert_eq!(argv[1], "-decrypt", "argv: {argv:?}");
        assert_eq!(arg_after(argv, "-inform"), Some("SMIME"), "argv: {argv:?}");
        assert_eq!(arg_after(argv, "-in"), Some("-"), "argv: {argv:?}");
        assert_eq!(
            arg_after(argv, "-inkey"),
            Some(identity.to_str().unwrap()),
            "argv: {argv:?}"
        );
        assert_eq!(
            arg_after(argv, "-recip"),
            Some(identity.to_str().unwrap()),
            "the combined identity PEM also supplies the recipient certificate: {argv:?}"
        );
    }

    #[test]
    fn verify_uses_noverify_without_ca() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: fake_openssl(dir.path(), VERIFY_SCRIPT),
            ..base_cfg(dir.path())
        };

        let out = verify(b"raw signed\n", &cfg, None).expect("verify should succeed");

        assert_eq!(out.content, b"verified-body\n");
        assert_eq!(
            out.signer.as_deref(),
            Some("Alice Smith <alice@example.org>")
        );
        assert_eq!(
            fs::read(dir.path().join("stdin.bin")).expect("fake openssl wrote stdin"),
            b"raw signed\n",
            "the raw message must go to stdin"
        );
        let calls = invocations(dir.path());
        assert_eq!(calls.len(), 2, "smime and x509 expected: {calls:?}");
        let argv = &calls[0];
        assert_eq!(argv[0], "smime", "argv: {argv:?}");
        assert_eq!(argv[1], "-verify", "argv: {argv:?}");
        assert_eq!(arg_after(argv, "-inform"), Some("SMIME"), "argv: {argv:?}");
        assert_eq!(arg_after(argv, "-in"), Some("-"), "argv: {argv:?}");
        assert!(
            argv.iter().any(|arg| arg == "-noverify"),
            "no CA bundle means -noverify: {argv:?}"
        );
        assert!(
            !argv.iter().any(|arg| arg == "-CAfile"),
            "no CA bundle means no -CAfile: {argv:?}"
        );
        let signer_path = PathBuf::from(arg_after(argv, "-signer").expect("signer path"));
        assert!(
            !signer_path.exists(),
            "the signer temp dir must be removed: {}",
            signer_path.display()
        );
        assert_eq!(calls[1][0], "x509", "signer is parsed with x509: {calls:?}");
    }

    #[test]
    fn verify_uses_cafile_with_trust() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let ca_seen = dir.path().join("ca-seen");
        let cfg = SmimeConfig {
            openssl: fake_openssl(dir.path(), VERIFY_SCRIPT),
            ..base_cfg(dir.path())
        };
        let ca = dir.path().join("trust.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n",
        )
        .expect("write CA bundle");

        let out = verify(b"raw signed\n", &cfg, Some(&ca)).expect("verify should succeed");

        assert_eq!(out.content, b"verified-body\n");
        let calls = invocations(dir.path());
        let argv = &calls[0];
        assert_eq!(
            arg_after(argv, "-CAfile"),
            Some(ca.to_str().unwrap()),
            "argv: {argv:?}"
        );
        assert!(
            !argv.iter().any(|arg| arg == "-noverify"),
            "a CA bundle means no -noverify: {argv:?}"
        );
        assert!(ca_seen.exists(), "openssl could not read the CA file");
        assert_eq!(
            fs::read(dir.path().join("stdin.bin")).expect("fake openssl wrote stdin"),
            b"raw signed\n",
            "the raw message must go to stdin"
        );
    }

    #[test]
    fn verification_failure_is_typed_invalid() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: fake_openssl(
                dir.path(),
                "if [ \"$1\" = \"smime\" ]; then printf 'SECRET-STDERR\\n' >&2; exit 1; fi\nexit 2",
            ),
            ..base_cfg(dir.path())
        };

        let err = verify(b"raw signed\n", &cfg, None).expect_err("a non-zero verify must fail");

        assert!(
            matches!(&err, VerifyError::InvalidSignature),
            "a non-zero exit is an invalid signature: {err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("openssl"),
            "error should name the program: {text}"
        );
        assert!(
            !text.contains("SECRET-STDERR"),
            "error must not leak stderr: {text}"
        );
        assert!(
            !text.contains("raw signed"),
            "error must not leak the message: {text}"
        );
    }

    #[test]
    fn unspawnable_tool_is_typed_tool() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: dir
                .path()
                .join("missing-openssl")
                .to_string_lossy()
                .into_owned(),
            ..base_cfg(dir.path())
        };

        let err = verify(b"raw signed\n", &cfg, None).expect_err("a missing tool must fail");

        assert!(
            matches!(&err, VerifyError::Tool(_)),
            "a spawn failure means the result is undecided: {err:?}"
        );
    }

    #[test]
    fn signer_lives_under_temp_root_and_is_0600() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let seen_dir = dir.path().join("seen-dir");
        let seen_mode = dir.path().join("seen-mode");
        let cfg = SmimeConfig {
            openssl: script(
                dir.path(),
                "openssl",
                &format!(
                    r#"
if [ "$1" = "smime" ]; then
  signer=""
  prev=""
  for a in "$@"; do
    case "$prev" in -signer) signer="$a" ;; esac
    prev="$a"
  done
  cat > /dev/null
  printf '%s' "$(dirname "$signer")" > '{seen_dir}'
  printf '%s' "$(stat -c %a "$signer")" > '{seen_mode}'
  printf 'verified-body\n'
  exit 0
fi
exit 2
"#,
                    seen_dir = seen_dir.display(),
                    seen_mode = seen_mode.display(),
                ),
            ),
            ..base_cfg(dir.path())
        };

        let out =
            verify_in(b"raw signed\n", &cfg, None, Some(root.path())).expect("verify succeeds");

        assert_eq!(out.content, b"verified-body\n");
        assert_eq!(
            fs::read_to_string(&seen_mode).expect("fake tool recorded the mode"),
            "600",
            "signer.pem must be 0600"
        );
        let signer_dir = fs::read_to_string(&seen_dir).expect("fake tool recorded the dir");
        assert!(
            Path::new(signer_dir.trim()).starts_with(root.path()),
            "signer.pem must live under the injected temp root, got {signer_dir}"
        );
        assert!(
            fs::read_dir(root.path())
                .expect("read temp root")
                .next()
                .is_none(),
            "the signer directory must be removed"
        );
    }

    #[test]
    fn output_is_capped() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: fake_openssl(dir.path(), "exec head -c 104857600 /dev/zero"),
            ..base_cfg(dir.path())
        };
        let identity = dir.path().join("identity.pem");

        let err = decrypt(b"", &cfg, &identity)
            .expect_err("100 MiB of output must be refused")
            .to_string();

        assert!(
            err.contains("openssl"),
            "error should name the program: {err}"
        );
        assert!(
            err.contains(&OUTPUT_CAP.to_string()),
            "error should name the {OUTPUT_CAP}-byte cap: {err}"
        );
    }

    #[test]
    fn version_reads_the_first_line() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: script(
                dir.path(),
                "openssl",
                r#"
if [ "$1" = "version" ]; then
  printf '%s\n' 'OpenSSL 3.0.13 30 Jan 2024' 'built on: reproducible build'
  exit 0
fi
exit 2
"#,
            ),
            ..base_cfg(dir.path())
        };

        assert_eq!(
            version(&cfg).expect("version should succeed"),
            "OpenSSL 3.0.13 30 Jan 2024"
        );
    }

    #[test]
    fn version_fails_for_a_broken_binary() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: script(
                dir.path(),
                "openssl",
                "printf '%s\\n' 'SECRET-STDERR' >&2\nexit 1",
            ),
            ..base_cfg(dir.path())
        };

        let err = version(&cfg)
            .expect_err("a non-zero openssl version must fail")
            .to_string();
        assert!(err.contains("openssl"), "error: {err}");
        assert!(err.contains("OpenSSL version"), "error: {err}");
        assert!(!err.contains("SECRET-STDERR"), "stderr leaked: {err}");
    }

    #[test]
    fn version_fails_without_output() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: script(dir.path(), "openssl", "exit 0"),
            ..base_cfg(dir.path())
        };

        let err = version(&cfg)
            .expect_err("empty version output must fail")
            .to_string();
        assert!(err.contains("printed no OpenSSL version"), "error: {err}");
    }

    #[test]
    fn signer_text_prefers_common_name_and_email() {
        // Real `openssl x509 -noout -email -subject` prints the bare address
        // first, then the subject.
        assert_eq!(
            parse_signer_text("alice@example.org\nsubject=CN = Alice Smith, O = Example\n")
                .as_deref(),
            Some("Alice Smith <alice@example.org>")
        );
        assert_eq!(
            parse_signer_text("bob@example.org\n").as_deref(),
            Some("bob@example.org"),
            "a certificate without a subject still reports its bare email"
        );
        assert_eq!(
            parse_signer_text("subject=CN=Bob Jones\n").as_deref(),
            Some("Bob Jones")
        );
        assert_eq!(
            parse_signer_text("email=carol@example.org\n").as_deref(),
            Some("carol@example.org"),
            "the `email=` form is still tolerated"
        );
        assert_eq!(
            parse_signer_text("subject=O=Example\n").as_deref(),
            Some("O=Example")
        );
        assert_eq!(
            parse_signer_text(r"subject=CN=Smith\, John, O=Example").as_deref(),
            Some("Smith, John"),
            "a comma escaped by OpenSSL must stay in the CN"
        );
        assert_eq!(
            parse_signer_text("not an email address\n").as_deref(),
            None,
            "a bare line with spaces is not an email address"
        );
        assert_eq!(parse_signer_text(""), None);
    }

    #[test]
    fn unreadable_signer_cert_does_not_invalidate_the_signature() {
        let _lock = lock_fake_tools();
        let dir = tempfile::tempdir().expect("temp dir");
        let cfg = SmimeConfig {
            openssl: fake_openssl(
                dir.path(),
                "if [ \"$1\" = \"smime\" ]; then printf 'verified-body\\n'; exit 0; fi\nexit 1",
            ),
            ..base_cfg(dir.path())
        };

        let out = verify(b"raw signed\n", &cfg, None)
            .expect("verified content stays valid without a display name");

        assert_eq!(out.content, b"verified-body\n");
        assert_eq!(out.signer, None);
    }
}
