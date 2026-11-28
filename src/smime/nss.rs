//! S/MIME identity bridge to the shared NSS certificate database.
//!
//! Evolution and other GNOME applications keep S/MIME keys in
//! `~/.pki/nssdb`. OpenSSL cannot read that store, so this module resolves one
//! configured identity, exports its key and certificate through `pk12util`
//! into a transient `0600` PKCS#12 file, and converts that to a combined
//! key+cert PEM for OpenSSL. Trusted signer certificates are derived from the
//! NSS trust flags or read from an explicit PEM bundle.
//!
//! Every external tool goes through [`crate::bounded::run`]: argv only, no
//! shell, capped output, and a timeout. Errors name the tool and the operation
//! but never argv, passwords, or tool stderr.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use crate::bounded;
use crate::child;
use crate::config::SmimeConfig;

/// Bound for `certutil -H` and `pk12util -H` (brief: 5 s).
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound for `password_cmd`, matching `secrets::resolve`.
const PASSWORD_TIMEOUT: Duration = Duration::from_secs(10);
/// Captured stdout bounds; every value is far above a real answer.
const VERSION_CAP: usize = 64 * 1024;
const LIST_CAP: usize = 4 * 1024 * 1024;
const CERT_CAP: usize = 4 * 1024 * 1024;
const PASSWORD_CAP: usize = 64 * 1024;
/// OpenSSL writes to `-out`, so its stdout is normally empty.
const WRITE_CAP: usize = 64 * 1024;

const P12_FILE: &str = "identity.p12";
const PEM_FILE: &str = "identity.pem";
const DB_PASSWORD_FILE: &str = "db.pass";
const P12_PASSWORD_FILE: &str = "p12.pass";

/// The trust-flag alphabet accepted in a `certutil -L` trust column.
const TRUST_FLAGS: &[u8] = b"pPcCTuAw";

/// One resolved S/MIME identity: the NSS nickname and its PEM certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NssIdentity {
    pub nickname: String,
    pub cert_pem: Vec<u8>,
}

/// One row of `certutil -L`: nickname, optional subject email, S/MIME trust.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CertEntry {
    nickname: String,
    email: Option<String>,
    smime_trust: String,
}

impl CertEntry {
    /// The configured identity matches the exact nickname or the certificate
    /// email (email comparison is ASCII-case-insensitive).
    fn matches(&self, identity: &str) -> bool {
        self.nickname == identity
            || self
                .email
                .as_deref()
                .is_some_and(|email| email.eq_ignore_ascii_case(identity))
    }

    /// The S/MIME trust column carries `C` (trusted CA) or `c` (valid CA).
    fn smime_trusted(&self) -> bool {
        self.smime_trust
            .bytes()
            .any(|byte| byte == b'C' || byte == b'c')
    }
}

/// Check that `certutil` and `pk12util` are installed and runnable.
pub fn tool_version(cfg: &SmimeConfig) -> Result<String> {
    let certutil = run_tool(
        &cfg.certutil,
        &[OsString::from("-H")],
        b"",
        VERSION_TIMEOUT,
        VERSION_CAP,
        "report its version",
    )?;
    let pk12util = run_tool(
        &cfg.pk12util,
        &[OsString::from("-H")],
        b"",
        VERSION_TIMEOUT,
        VERSION_CAP,
        "report its version",
    )?;
    Ok(format!(
        "certutil: {}\npk12util: {}",
        first_line(&certutil),
        first_line(&pk12util)
    ))
}

/// Resolve the configured identity to exactly one certificate in `nss_db`.
pub fn resolve_identity(cfg: &SmimeConfig) -> Result<NssIdentity> {
    if cfg.identity.trim().is_empty() {
        bail!("the configured S/MIME identity is empty");
    }
    let entries = list_certs(cfg)?;
    let matches: Vec<&CertEntry> = entries
        .iter()
        .filter(|entry| entry.matches(&cfg.identity))
        .collect();
    match matches.as_slice() {
        [] => bail!(
            "no certificate in the NSS database matches the configured S/MIME identity {:?}",
            cfg.identity
        ),
        [entry] => {
            let cert_pem = export_cert_pem(cfg, &entry.nickname)?;
            Ok(NssIdentity {
                nickname: entry.nickname.clone(),
                cert_pem,
            })
        }
        many => bail!(
            "the configured S/MIME identity {:?} is ambiguous: {} certificates match",
            cfg.identity,
            many.len()
        ),
    }
}

/// Export the identity's key and certificate as a combined PEM file in `dir`.
///
/// The caller owns `dir` (a `TempDir`) and drops it after the OpenSSL call.
/// The two password files are removed before returning; a failure removes
/// every partial output as well.
pub fn export_identity_pem(cfg: &SmimeConfig, id: &NssIdentity, dir: &Path) -> Result<PathBuf> {
    let p12_path = dir.join(P12_FILE);
    let pem_path = dir.join(PEM_FILE);
    let db_password_path = dir.join(DB_PASSWORD_FILE);
    let p12_password_path = dir.join(P12_PASSWORD_FILE);

    let result = export_identity_inner(
        cfg,
        id,
        &p12_path,
        &pem_path,
        &db_password_path,
        &p12_password_path,
    );

    // Never leave a password file behind, even on the success path.
    let _ = fs::remove_file(&db_password_path);
    let _ = fs::remove_file(&p12_password_path);
    if result.is_err() {
        let _ = fs::remove_file(&p12_path);
        let _ = fs::remove_file(&pem_path);
    }
    result
}

fn export_identity_inner(
    cfg: &SmimeConfig,
    id: &NssIdentity,
    p12_path: &Path,
    pem_path: &Path,
    db_password_path: &Path,
    p12_password_path: &Path,
) -> Result<PathBuf> {
    let mut pk12_args = vec![
        OsString::from("-o"),
        p12_path.as_os_str().to_os_string(),
        OsString::from("-n"),
        OsString::from(&id.nickname),
        OsString::from("-d"),
        db_arg(cfg),
    ];
    if let Some(password) = resolve_db_password(cfg)? {
        write_private(db_password_path, password.as_bytes())?;
        pk12_args.push(OsString::from("-k"));
        pk12_args.push(db_password_path.as_os_str().to_os_string());
    }

    // A fresh password for the transient PKCS#12, never reused.
    let p12_password = hex::encode(rand::random::<[u8; 16]>());
    write_private(p12_password_path, p12_password.as_bytes())?;
    pk12_args.push(OsString::from("-w"));
    pk12_args.push(p12_password_path.as_os_str().to_os_string());

    run_tool(
        &cfg.pk12util,
        &pk12_args,
        b"",
        tool_timeout(cfg),
        WRITE_CAP,
        "export the S/MIME identity",
    )?;
    set_private(p12_path)?;

    let mut passin = OsString::from("file:");
    passin.push(p12_password_path.as_os_str());
    let openssl_args = [
        OsString::from("pkcs12"),
        OsString::from("-in"),
        p12_path.as_os_str().to_os_string(),
        OsString::from("-nodes"),
        OsString::from("-passin"),
        passin,
        OsString::from("-out"),
        pem_path.as_os_str().to_os_string(),
    ];
    run_tool(
        &cfg.openssl,
        &openssl_args,
        b"",
        tool_timeout(cfg),
        WRITE_CAP,
        "convert the S/MIME identity to PEM",
    )?;
    set_private(pem_path)?;

    Ok(pem_path.to_path_buf())
}

/// Return a PEM bundle of trusted signer certificates, or `None` if none.
///
/// `trusted_ca_file` wins when set; otherwise the S/MIME trust column of
/// `certutil -L` decides which certificates to export.
pub fn trusted_ca_bundle(cfg: &SmimeConfig) -> Result<Option<Vec<u8>>> {
    if !cfg.trusted_ca_file.trim().is_empty() {
        let path = expand_path(&cfg.trusted_ca_file);
        let bytes = fs::read(&path)
            .with_context(|| format!("reading the S/MIME trusted CA file {}", path.display()))?;
        return Ok(Some(bytes));
    }

    let entries = list_certs(cfg)?;
    let mut seen = BTreeSet::new();
    let mut bundle = Vec::new();
    for entry in entries.iter().filter(|entry| entry.smime_trusted()) {
        if !seen.insert(entry.nickname.clone()) {
            continue;
        }
        let pem = export_cert_pem(cfg, &entry.nickname)?;
        bundle.extend_from_slice(&pem);
        if !pem.ends_with(b"\n") {
            bundle.push(b'\n');
        }
    }
    if bundle.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bundle))
    }
}

/// Expand a leading `~/` (or a bare `~`) against `HOME`; other paths pass
/// through unchanged.
pub fn expand_path(s: &str) -> PathBuf {
    if s == "~" {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home);
        }
    } else if let Some(rest) = s.strip_prefix("~/")
        && let Some(home) = std::env::var_os("HOME")
    {
        return PathBuf::from(home).join(rest);
    }
    PathBuf::from(s)
}

fn resolve_db_password(cfg: &SmimeConfig) -> Result<Option<String>> {
    let Some(program) = cfg.password_cmd.first() else {
        return Ok(None);
    };
    let mut cmd = Command::new(program);
    cmd.args(&cfg.password_cmd[1..]);
    child::remove_sensitive_env(&mut cmd);
    let output = bounded::run(&mut cmd, b"", PASSWORD_TIMEOUT, PASSWORD_CAP)
        .with_context(|| format!("running {program} to read the NSS database password"))?;
    if output.status != Some(0) {
        bail!(
            "{program} failed to read the NSS database password (exit status {})",
            output.status.unwrap_or(-1)
        );
    }
    // Design §2: an empty answer means the database has no password.
    let password = String::from_utf8_lossy(&output.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_owned();
    if password.is_empty() {
        Ok(None)
    } else {
        Ok(Some(password))
    }
}

fn list_certs(cfg: &SmimeConfig) -> Result<Vec<CertEntry>> {
    let stdout = run_tool(
        &cfg.certutil,
        &[OsString::from("-L"), OsString::from("-d"), db_arg(cfg)],
        b"",
        tool_timeout(cfg),
        LIST_CAP,
        "list the NSS certificate database",
    )?;
    Ok(parse_cert_listing(&String::from_utf8_lossy(&stdout)))
}

fn export_cert_pem(cfg: &SmimeConfig, nickname: &str) -> Result<Vec<u8>> {
    let pem = run_tool(
        &cfg.certutil,
        &[
            OsString::from("-L"),
            OsString::from("-d"),
            db_arg(cfg),
            OsString::from("-n"),
            OsString::from(nickname),
            OsString::from("-a"),
        ],
        b"",
        tool_timeout(cfg),
        CERT_CAP,
        "export an S/MIME certificate",
    )?;
    if pem.is_empty() {
        bail!("{} produced an empty S/MIME certificate", cfg.certutil);
    }
    Ok(pem)
}

/// Parse a `certutil -L` listing.
///
/// Real output is a header followed by `nickname <spaces> ssl,smime,jar`
/// rows; some NSS wrappers append a parenthesised or angle-bracketed subject
/// email. That email is stripped from the nickname so both can be matched.
fn parse_cert_listing(text: &str) -> Vec<CertEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() {
            continue;
        }
        let Some(trust_start) = line.rfind(char::is_whitespace) else {
            continue;
        };
        let Ok(smime_trust) = parse_trust(line[trust_start..].trim()) else {
            continue;
        };
        let nickname_field = line[..trust_start].trim_end();
        if nickname_field.is_empty() || nickname_field.starts_with("Certificate Nickname") {
            continue;
        }
        let (nickname, email) = split_nickname_and_email(nickname_field);
        if nickname.is_empty() {
            continue;
        }
        entries.push(CertEntry {
            nickname,
            email,
            smime_trust,
        });
    }
    entries
}

/// Accept `ssl,smime,jar`; return the S/MIME column. The header's
/// `SSL,S/MIME,JAR/XPI` is rejected by the flag alphabet.
fn parse_trust(field: &str) -> std::result::Result<String, ()> {
    let columns: Vec<&str> = field.split(',').collect();
    if columns.len() != 3 {
        return Err(());
    }
    for column in &columns {
        if column.len() > 4 || !column.bytes().all(|byte| TRUST_FLAGS.contains(&byte)) {
            return Err(());
        }
    }
    Ok(columns[1].to_owned())
}

fn split_nickname_and_email(field: &str) -> (String, Option<String>) {
    let field = field.trim();
    for (open, close) in [('(', ')'), ('<', '>')] {
        if !field.ends_with(close) {
            continue;
        }
        let Some(start) = field.rfind(open) else {
            continue;
        };
        let inner = &field[start + 1..field.len() - 1];
        let before = field[..start].trim_end();
        if !before.is_empty() && inner.contains('@') && !inner.chars().any(char::is_whitespace) {
            return (before.to_owned(), Some(inner.to_owned()));
        }
    }
    (field.to_owned(), None)
}

fn db_arg(cfg: &SmimeConfig) -> OsString {
    let mut arg = OsString::from("sql:");
    arg.push(expand_path(&cfg.nss_db).as_os_str());
    arg
}

fn tool_timeout(cfg: &SmimeConfig) -> Duration {
    Duration::from_secs(cfg.openssl_timeout_seconds.max(1))
}

/// Run one external tool through [`bounded::run`] and return its stdout.
///
/// The error names only the program and the operation: never argv (which
/// carries paths, nicknames, and password-file names) and never stderr.
fn run_tool(
    program: &str,
    args: &[OsString],
    stdin: &[u8],
    timeout: Duration,
    max_stdout: usize,
    operation: &str,
) -> Result<Vec<u8>> {
    let mut cmd = Command::new(program);
    cmd.args(args);
    child::remove_sensitive_env(&mut cmd);
    let output = bounded::run(&mut cmd, stdin, timeout, max_stdout)
        .with_context(|| format!("running {program} to {operation}"))?;
    if output.status != Some(0) {
        bail!(
            "{program} failed to {operation} (exit status {})",
            output.status.unwrap_or(-1)
        );
    }
    Ok(output.stdout)
}

fn first_line(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("ok")
        .to_owned()
}

/// Create or truncate a transient file with mode `0600`.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating the transient file {}", path.display()))?;
    set_private(path)?;
    file.write_all(bytes)
        .with_context(|| format!("writing the transient file {}", path.display()))?;
    Ok(())
}

/// Force mode `0600` on a file an external tool created.
fn set_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting the transient file {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use crate::config::SmimeConfig;

    use super::*;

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

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    const CERTUTIL_WITH_EMAIL: &str = r#"
for arg in "$@"; do
  if [ "$arg" = "-a" ]; then
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'ALICE-CERT' '-----END CERTIFICATE-----'
    exit 0
  fi
done
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice Smith (alice@example.org)                              u,u,u
LIST
"#;

    #[test]
    fn identity_resolves_by_email() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(dir.path(), "certutil", CERTUTIL_WITH_EMAIL);

        let id = resolve_identity(&cfg).expect("identity should resolve");
        assert_eq!(id.nickname, "Alice Smith");
        assert!(
            String::from_utf8_lossy(&id.cert_pem).contains("ALICE-CERT"),
            "certificate PEM was not exported: {:?}",
            String::from_utf8_lossy(&id.cert_pem)
        );
    }

    #[test]
    fn ambiguous_identity_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
for arg in "$@"; do
  if [ "$arg" = "-a" ]; then
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'NOPE' '-----END CERTIFICATE-----'
    exit 0
  fi
done
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice Smith (alice@example.org)                              u,u,u
Alice Other (alice@example.org)                              u,u,u
LIST
"#,
        );

        let err = resolve_identity(&cfg)
            .expect_err("two matching certificates must be ambiguous")
            .to_string();
        assert!(err.contains("ambiguous"), "error: {err}");
        assert!(err.contains("alice@example.org"), "error: {err}");
    }

    #[test]
    fn missing_identity_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Bob Jones (bob@example.org)                                  u,u,u
LIST
"#,
        );

        let err = resolve_identity(&cfg)
            .expect_err("an absent identity must be an error")
            .to_string();
        assert!(err.contains("identity"), "error: {err}");
        assert!(err.contains("no"), "error: {err}");
    }

    #[test]
    fn export_writes_0600_and_cleans_up() {
        let scripts = tempfile::tempdir().expect("script dir");
        let out = tempfile::tempdir().expect("output dir");

        let password = script(scripts.path(), "password", "printf 'dbsecret\\n'");
        let pk12util = script(
            scripts.path(),
            "pk12util",
            r#"
out=""
key=""
pass=""
nick=""
db=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) shift; out="$1" ;;
    -k) shift; key="$1" ;;
    -w) shift; pass="$1" ;;
    -n) shift; nick="$1" ;;
    -d) shift; db="$1" ;;
  esac
  shift
done
[ -n "$out" ] || exit 5
[ -n "$key" ] || exit 6
[ -n "$pass" ] || exit 7
[ "$nick" = "Alice Smith" ] || exit 8
case "$db" in sql:*) ;; *) exit 9 ;; esac
[ "$(stat -c %a "$key")" = "600" ] || exit 10
[ "$(cat "$key")" = "dbsecret" ] || exit 11
[ "$(stat -c %a "$pass")" = "600" ] || exit 12
printf 'PKCS12-DATA' > "$out"
"#,
        );
        let openssl = script(
            scripts.path(),
            "openssl",
            r#"
[ "$1" = "pkcs12" ] || exit 4
out=""
passin=""
while [ $# -gt 0 ]; do
  case "$1" in
    -out) shift; out="$1" ;;
    -passin) shift; passin="$1" ;;
  esac
  shift
done
case "$passin" in
  file:*) passfile=${passin#file:} ;;
  *) exit 5 ;;
esac
[ "$(stat -c %a "$passfile")" = "600" ] || exit 6
[ -n "$out" ] || exit 7
printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'KEY-DATA' '-----END PRIVATE KEY-----' \
  '-----BEGIN CERTIFICATE-----' 'CERT-DATA' '-----END CERTIFICATE-----' > "$out"
"#,
        );

        let mut cfg = base_cfg(out.path());
        cfg.certutil = String::new();
        cfg.pk12util = pk12util;
        cfg.openssl = openssl;
        cfg.password_cmd = vec![password];

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: b"cert".to_vec(),
        };
        let pem = export_identity_pem(&cfg, &id, out.path()).expect("export should succeed");

        assert_eq!(pem, out.path().join("identity.pem"));
        assert_eq!(mode_of(&pem), 0o600, "identity.pem must be 0600");
        assert_eq!(
            mode_of(&out.path().join("identity.p12")),
            0o600,
            "identity.p12 must be 0600"
        );
        assert!(!out.path().join("db.pass").exists(), "db.pass leaked");
        assert!(!out.path().join("p12.pass").exists(), "p12.pass leaked");
        let contents = fs::read(&pem).expect("read pem");
        let text = String::from_utf8_lossy(&contents);
        assert!(text.contains("KEY-DATA"), "missing key: {text}");
        assert!(text.contains("CERT-DATA"), "missing cert: {text}");

        let path = out.path().to_path_buf();
        drop(out);
        assert!(!path.exists(), "the caller's TempDir was not removed");
    }

    #[test]
    fn export_without_db_password_omits_password_file() {
        let scripts = tempfile::tempdir().expect("script dir");
        let out = tempfile::tempdir().expect("output dir");
        let pk12util = script(
            scripts.path(),
            "pk12util",
            r#"
for arg in "$@"; do
  if [ "$arg" = "-k" ]; then exit 3; fi
done
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) shift; out="$1" ;;
  esac
  shift
done
printf 'PKCS12-DATA' > "$out"
"#,
        );
        let openssl = script(
            scripts.path(),
            "openssl",
            r#"
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -out) shift; out="$1" ;;
  esac
  shift
done
printf 'PEM' > "$out"
"#,
        );
        let mut cfg = base_cfg(out.path());
        cfg.pk12util = pk12util;
        cfg.openssl = openssl;

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: b"cert".to_vec(),
        };
        export_identity_pem(&cfg, &id, out.path()).expect("export should succeed");
        assert!(!out.path().join("db.pass").exists(), "db.pass leaked");
        assert!(!out.path().join("p12.pass").exists(), "p12.pass leaked");
    }

    #[test]
    fn export_failure_removes_partial_files_and_never_prints_the_password() {
        let scripts = tempfile::tempdir().expect("script dir");
        let out = tempfile::tempdir().expect("output dir");
        let password = script(scripts.path(), "password", "printf 'dbsecret\\n'");
        let pk12util = script(
            scripts.path(),
            "pk12util",
            r#"
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) shift; out="$1" ;;
  esac
  shift
done
printf 'PKCS12-DATA' > "$out"
"#,
        );
        let openssl = script(
            scripts.path(),
            "openssl",
            "printf 'dbsecret\\n' >&2\nexit 3",
        );
        let mut cfg = base_cfg(out.path());
        cfg.pk12util = pk12util;
        cfg.openssl = openssl;
        cfg.password_cmd = vec![password];

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: b"cert".to_vec(),
        };
        let err = export_identity_pem(&cfg, &id, out.path())
            .expect_err("a failing openssl must fail the export")
            .to_string();
        assert!(err.contains("openssl"), "error: {err}");
        assert!(!err.contains("dbsecret"), "password leaked: {err}");
        assert!(!err.contains("identity.p12"), "argv leaked: {err}");
        assert!(
            !out.path().join("identity.p12").exists(),
            "partial p12 kept"
        );
        assert!(
            !out.path().join("identity.pem").exists(),
            "partial pem kept"
        );
        assert!(!out.path().join("db.pass").exists(), "db.pass leaked");
        assert!(!out.path().join("p12.pass").exists(), "p12.pass leaked");
    }

    #[test]
    fn trusted_bundle_exports_c_and_c_certs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
has_a=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1" ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  case "$nick" in
    "Root CA") printf '%s\n' '-----BEGIN CERTIFICATE-----' 'ROOT-CERT' '-----END CERTIFICATE-----' ;;
    "Intermediate CA") printf '%s\n' '-----BEGIN CERTIFICATE-----' 'INTER-CERT' '-----END CERTIFICATE-----' ;;
    *) exit 3 ;;
  esac
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Root CA                                                      C,C,C
Intermediate CA                                              c,c,c
Untrusted CA                                                 ,,
Peer                                                         p,P,p
LIST
"#,
        );

        let bundle = trusted_ca_bundle(&cfg)
            .expect("trusted bundle should succeed")
            .expect("trusted certificates exist");
        let text = String::from_utf8_lossy(&bundle);
        assert!(text.contains("ROOT-CERT"), "missing C cert: {text}");
        assert!(text.contains("INTER-CERT"), "missing c cert: {text}");
        assert!(!text.contains("UNTRUSTED"), "untrusted cert exported");
        assert!(!text.contains("PEER"), "peer-trusted cert exported");
        assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 2);
    }

    #[test]
    fn no_trusted_certs_returns_none() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Untrusted CA                                                 ,,
Peer                                                         p,P,p
LIST
"#,
        );

        assert_eq!(
            trusted_ca_bundle(&cfg).expect("listing should succeed"),
            None
        );
    }

    #[test]
    fn trusted_ca_file_overrides_nss() {
        let dir = tempfile::tempdir().expect("temp dir");
        let bundle_path = dir.path().join("ca.pem");
        fs::write(&bundle_path, "-----BEGIN CERTIFICATE-----\nFILE-CA\n").expect("write bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = bundle_path.to_string_lossy().into_owned();
        cfg.certutil = "/nonexistent/certutil".to_owned();

        let bundle = trusted_ca_bundle(&cfg)
            .expect("file bundle should be read")
            .expect("bundle present");
        assert!(String::from_utf8_lossy(&bundle).contains("FILE-CA"));
    }

    #[test]
    fn tool_version_reports_both_tools() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
case "$1" in
  -H) printf 'certutil 3.98\n'; exit 0 ;;
esac
exit 1
"#,
        );
        cfg.pk12util = script(
            dir.path(),
            "pk12util",
            r#"
case "$1" in
  -H) printf 'pk12util 3.98\n'; exit 0 ;;
esac
exit 1
"#,
        );

        let version = tool_version(&cfg).expect("both fake tools answer");
        assert!(version.contains("certutil"), "{version}");
        assert!(version.contains("pk12util"), "{version}");
        assert!(version.contains("3.98"), "{version}");
    }

    #[test]
    fn tool_version_names_a_missing_tool() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = dir
            .path()
            .join("missing-certutil")
            .to_string_lossy()
            .into_owned();
        cfg.pk12util = "/bin/true".to_owned();

        let err = tool_version(&cfg)
            .expect_err("a missing certutil must fail")
            .to_string();
        assert!(err.contains("missing-certutil"), "error: {err}");
        assert!(!err.contains("--secret"), "argv leaked: {err}");
    }

    #[test]
    fn expand_path_expands_home_and_passes_absolute_paths_through() {
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        assert_eq!(expand_path("~/x"), PathBuf::from(&home).join("x"));
        assert_eq!(expand_path("~"), PathBuf::from(&home));
        assert_eq!(expand_path("/absolute/x"), PathBuf::from("/absolute/x"));
        assert_eq!(expand_path("relative/x"), PathBuf::from("relative/x"));
    }
}
