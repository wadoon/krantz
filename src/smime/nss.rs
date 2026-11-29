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

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};

use crate::bounded;
use crate::child;
use crate::config::SmimeConfig;

use super::tool_timeout;

/// Bound for `certutil -H` and `pk12util -H` (brief: 5 s).
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound for `password_cmd`, matching `secrets::resolve`.
const PASSWORD_TIMEOUT: Duration = Duration::from_secs(10);
/// Captured stdout bounds; every value is far above a real answer.
const VERSION_CAP: usize = 64 * 1024;
const LIST_CAP: usize = 4 * 1024 * 1024;
const CERT_CAP: usize = 4 * 1024 * 1024;
const DETAIL_CAP: usize = 1024 * 1024;
const PASSWORD_CAP: usize = 64 * 1024;
/// OpenSSL writes to `-out`, so its stdout is normally empty.
const WRITE_CAP: usize = 64 * 1024;
/// An explicit CA file is read into memory; refuse anything larger.
const CA_FILE_CAP: usize = 1024 * 1024;
/// Limit the signer bundle derived from NSS trust flags.
const MAX_TRUSTED_CERTS: usize = 64;
const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

const P12_FILE: &str = "identity.p12";
const PEM_FILE: &str = "identity.pem";
const DB_PASSWORD_FILE: &str = "db.pass";
const P12_PASSWORD_FILE: &str = "p12.pass";

/// One resolved S/MIME identity: the NSS nickname and its PEM certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NssIdentity {
    pub nickname: String,
    pub cert_pem: Vec<u8>,
}

/// Why exporting the identity key+cert failed.
///
/// The password variant carries no detail on purpose: `pk12util` stderr and the
/// password itself must never reach a fact, an event, or a log line.
#[derive(Debug)]
pub enum NssExportError {
    /// The NSS database rejected the password, or the password source failed.
    BadPassword,
    /// Any other export failure; the message is safe (no stderr or argv).
    Other(anyhow::Error),
}

impl fmt::Display for NssExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NssExportError::BadPassword => {
                f.write_str("the NSS database rejected the S/MIME password")
            }
            NssExportError::Other(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for NssExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NssExportError::BadPassword => None,
            NssExportError::Other(err) => Some(err.as_ref()),
        }
    }
}

impl From<anyhow::Error> for NssExportError {
    fn from(err: anyhow::Error) -> Self {
        NssExportError::Other(err)
    }
}

/// One row of `certutil -L`: the raw nickname and the S/MIME trust column.
#[derive(Clone, Debug, PartialEq, Eq)]
struct CertEntry {
    nickname: String,
    smime_trust: String,
}

impl CertEntry {
    /// The S/MIME trust column carries `C` (trusted CA) or `c` (valid CA).
    fn smime_trusted(&self) -> bool {
        self.smime_trust
            .bytes()
            .any(|byte| byte == b'C' || byte == b'c')
    }

    /// The S/MIME trust column carries `u`/`U`: a personal certificate whose
    /// private key is present. These are the only certificates that can be an
    /// account's S/MIME identity, so email matching scans them first.
    fn smime_user(&self) -> bool {
        self.smime_trust
            .bytes()
            .any(|byte| byte == b'u' || byte == b'U')
    }
}

/// Identity/bundle cache key: everything that changes the answers.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    nss_db: String,
    identity: String,
    certutil: String,
    pk12util: String,
    trusted_ca_file: String,
}

thread_local! {
    /// Successful resolutions only; a transient tool failure must be retried.
    static IDENTITY_CACHE: RefCell<HashMap<CacheKey, NssIdentity>> =
        RefCell::new(HashMap::new());
    /// Successful trust-bundle results, including "no trusted certs".
    static BUNDLE_CACHE: RefCell<HashMap<CacheKey, Option<Vec<u8>>>> =
        RefCell::new(HashMap::new());
}

/// Drop this thread's cached identity and trusted-CA results.
///
/// The caches are `thread_local`; this clears only the calling thread's copy.
/// Call on SIGHUP/reload after the NSS store or `trusted_ca_file` changes.
/// Tests also use it to observe tool invocations from a clean slate.
pub fn clear_identity_cache() {
    IDENTITY_CACHE.with(|cache| cache.borrow_mut().clear());
    BUNDLE_CACHE.with(|cache| cache.borrow_mut().clear());
}

/// Number of cached entries in this thread, for reload wiring tests.
#[cfg(test)]
pub(crate) fn cache_entries_for_test() -> usize {
    IDENTITY_CACHE.with(|cache| cache.borrow().len())
        + BUNDLE_CACHE.with(|cache| cache.borrow().len())
}

/// Put one entry in each thread-local cache, for reload wiring tests.
#[cfg(test)]
pub(crate) fn seed_cache_for_test() {
    let key = CacheKey {
        nss_db: "test-nss-db".to_owned(),
        identity: "test@example.org".to_owned(),
        certutil: "certutil".to_owned(),
        pk12util: "pk12util".to_owned(),
        trusted_ca_file: String::new(),
    };
    IDENTITY_CACHE.with(|cache| {
        cache.borrow_mut().insert(
            key.clone(),
            NssIdentity {
                nickname: "test".to_owned(),
                cert_pem: Vec::new(),
            },
        );
    });
    BUNDLE_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, Some(Vec::new()));
    });
}

fn cache_key(cfg: &SmimeConfig) -> CacheKey {
    CacheKey {
        nss_db: cfg.nss_db.clone(),
        identity: cfg.identity.clone(),
        certutil: cfg.certutil.clone(),
        pk12util: cfg.pk12util.clone(),
        trusted_ca_file: cfg.trusted_ca_file.clone(),
    }
}

/// Probe that `certutil` and `pk12util` are installed and runnable.
///
/// `certutil -H` exits 1 and `pk12util -H` exits 2 on a healthy install, and
/// both print their usage to stderr, so any exit status counts as "present".
/// Only a spawn failure (or a signal/timeout) is an error. The returned
/// summary carries each tool's first usage line, which is what `-H` prints.
pub fn tool_version(cfg: &SmimeConfig) -> Result<String> {
    let certutil = probe_tool(&cfg.certutil)?;
    let pk12util = probe_tool(&cfg.pk12util)?;
    Ok(format!("certutil: {certutil}\npk12util: {pk12util}"))
}

fn probe_tool(program: &str) -> Result<String> {
    let mut cmd = Command::new(program);
    cmd.arg("-H");
    child::remove_sensitive_env(&mut cmd);
    let output = bounded::run(&mut cmd, b"", VERSION_TIMEOUT, VERSION_CAP)
        .with_context(|| format!("running {program} to probe NSS tool availability"))?;
    // Stock NSS exits 0/1/2 for `-H`; anything else is usually a different
    // program or a wrapper. A usage/version line is also required.
    if !matches!(output.status, Some(0..=2)) {
        bail!(
            "{program} did not answer -H like an NSS tool (exit status {})",
            output.status.unwrap_or(-1)
        );
    }
    let line = first_non_empty_line(&output.stdout)
        .or_else(|| first_non_empty_line(output.stderr.as_bytes()));
    match line {
        Some(line) => Ok(line),
        None => bail!("{program} produced no usage output for -H"),
    }
}

/// Resolve the configured identity to exactly one certificate in `nss_db`.
///
/// Results are cached per process; call [`clear_identity_cache`] on reload.
/// `certutil -L` lists nicknames only, so matching by email requires a detail
/// call per candidate nickname. Personal (`u`/`U`) certificates are tried
/// first because only they can carry the private key; the full list is only a
/// fallback when nothing matched. Nicknames are kept byte-for-byte as listed
/// and are the only value passed to `-n`.
pub fn resolve_identity(cfg: &SmimeConfig) -> Result<NssIdentity> {
    if cfg.identity.trim().is_empty() {
        bail!("the configured S/MIME identity is empty");
    }
    let key = cache_key(cfg);
    if let Some(cached) = IDENTITY_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return Ok(cached);
    }
    let identity = resolve_identity_uncached(cfg)?;
    IDENTITY_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, identity.clone());
    });
    Ok(identity)
}

fn resolve_identity_uncached(cfg: &SmimeConfig) -> Result<NssIdentity> {
    let entries = list_certs(cfg)?;

    // An exact nickname match is authoritative and needs no detail call.
    let mut matches: Vec<&CertEntry> = entries
        .iter()
        .filter(|entry| entry.nickname == cfg.identity)
        .collect();

    if matches.len() < 2 {
        // Email matching prefers personal certificates (`u`/`U`).
        let mut preferred_hit = false;
        for entry in entries.iter().filter(|entry| entry.smime_user()) {
            if entry.nickname == cfg.identity {
                continue;
            }
            if cert_email_matches(cfg, entry, &cfg.identity)? {
                matches.push(entry);
                preferred_hit = true;
                if matches.len() >= 2 {
                    break;
                }
            }
        }

        // Only scan CA/peer certificates when neither a nickname nor a
        // personal certificate matched; otherwise this costs one detail call
        // per certificate in a large shared DB.
        if matches.is_empty() && !preferred_hit {
            for entry in entries
                .iter()
                .filter(|entry| !entry.smime_user() && entry.nickname != cfg.identity)
            {
                if cert_email_matches(cfg, entry, &cfg.identity)? {
                    matches.push(entry);
                    if matches.len() >= 2 {
                        break;
                    }
                }
            }
        }
    }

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

fn cert_email_matches(cfg: &SmimeConfig, entry: &CertEntry, identity: &str) -> Result<bool> {
    Ok(cert_email(cfg, &entry.nickname)?
        .as_deref()
        .is_some_and(|email| email.eq_ignore_ascii_case(identity)))
}

fn cert_email(cfg: &SmimeConfig, nickname: &str) -> Result<Option<String>> {
    let detail = run_tool(
        &cfg.certutil,
        &[
            OsString::from("-L"),
            OsString::from("-d"),
            db_arg(cfg),
            OsString::from("-n"),
            OsString::from(nickname),
        ],
        b"",
        tool_timeout(cfg),
        DETAIL_CAP,
        "read an S/MIME certificate subject",
    )?;
    Ok(subject_email(&String::from_utf8_lossy(&detail)))
}

/// Personal (S/MIME user) certificate nicknames from `certutil -L`, in listing
/// order, deduplicated.
///
/// Only rows whose S/MIME trust column carries `u`/`U` are personal
/// certificates with a private key; CAs and peers cannot be an account's
/// identity. The wizard uses this to offer an explicit selection.
pub fn list_identities(cfg: &SmimeConfig) -> Result<Vec<String>> {
    let mut seen = BTreeSet::new();
    let mut identities = Vec::new();
    for entry in list_certs(cfg)? {
        if entry.smime_user() && seen.insert(entry.nickname.clone()) {
            identities.push(entry.nickname);
        }
    }
    Ok(identities)
}

/// Check whether the identity's nickname appears in `certutil -K`.
///
/// `Some(true)`/`Some(false)` means the key listing was read and says whether
/// the nickname is there. `None` means the listing could not be read (the
/// password source failed, the tool exited non-zero, or it could not run), so
/// `krantz check` can warn instead of failing. The database password only ever
/// goes through a transient `0600` file, never argv.
///
/// This resolves `cfg.password_cmd` once and delegates to
/// [`key_present_with_password`].
pub fn key_present(cfg: &SmimeConfig, id: &NssIdentity) -> Result<Option<bool>> {
    let password = match resolve_db_password(cfg) {
        Ok(password) => password,
        Err(err) => {
            log::debug!("the NSS password source failed while checking the private key: {err}");
            return Ok(None);
        }
    };
    key_present_with_password(cfg, id, password.as_deref())
}

/// Check whether the identity's nickname appears in `certutil -K`, using an
/// already-resolved database password.
///
/// `password: None` means the database has no password; it never triggers a
/// `cfg.password_cmd` lookup. The wizard resolves the password through its
/// secret step and passes it here so the probe does not run the command again.
/// The password only ever goes through a transient `0600` file, never argv.
pub fn key_present_with_password(
    cfg: &SmimeConfig,
    id: &NssIdentity,
    password: Option<&str>,
) -> Result<Option<bool>> {
    let dir = super::private_tempdir_builder("krantz-smime-keys-")
        .tempdir()
        .context("creating the S/MIME key-check directory")?;
    let password_path = dir.path().join(DB_PASSWORD_FILE);

    let mut args = vec![OsString::from("-K"), OsString::from("-d"), db_arg(cfg)];
    if let Some(password) = password {
        create_private(&password_path, password.as_bytes())?;
        args.push(OsString::from("-f"));
        args.push(password_path.as_os_str().to_os_string());
    }

    let mut cmd = Command::new(&cfg.certutil);
    cmd.args(&args);
    child::remove_sensitive_env(&mut cmd);
    let output = match bounded::run(&mut cmd, b"", tool_timeout(cfg), LIST_CAP) {
        Ok(output) => output,
        Err(err) => {
            log::debug!(
                "could not run certutil -K against {}: {err}",
                expand_path(&cfg.nss_db).display()
            );
            return Ok(None);
        }
    };
    if output.status != Some(0) {
        log::debug!(
            "certutil -K against {} exited with {}",
            expand_path(&cfg.nss_db).display(),
            output.status.unwrap_or(-1)
        );
        return Ok(None);
    }

    let nicknames = parse_key_listing(&String::from_utf8_lossy(&output.stdout));
    Ok(Some(
        nicknames.iter().any(|nickname| nickname == &id.nickname),
    ))
}

/// Parse the nickname column of a `certutil -K` listing.
///
/// A row is `< 0> rsa      <key-id>   <nickname>`; the nickname may contain
/// spaces and is preserved verbatim. The key type and key id are the first
/// two whitespace-separated fields after the slot.
fn parse_key_listing(text: &str) -> Vec<String> {
    let mut nicknames = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix('<') else {
            continue;
        };
        let Some(close) = rest.find('>') else {
            continue;
        };
        let Some(after_kind) = take_token(&rest[close + 1..]) else {
            continue;
        };
        let Some(after_id) = take_token(after_kind) else {
            continue;
        };
        // Tolerate a key id that is absent from an otherwise valid row.
        let nickname = match after_id.trim() {
            "" => after_kind.trim(),
            nickname => nickname,
        };
        if !nickname.is_empty() {
            nicknames.push(nickname.to_owned());
        }
    }
    nicknames
}

/// Consume one leading whitespace-separated token; return what follows.
fn take_token(text: &str) -> Option<&str> {
    let text = text.trim_start();
    if text.is_empty() {
        return None;
    }
    let end = text.find(char::is_whitespace).unwrap_or(text.len());
    Some(&text[end..])
}

/// Export the identity's key and certificate as a combined PEM file in `dir`.
///
/// The caller owns `dir` (a `TempDir`) and drops it after the OpenSSL call.
/// `identity.p12` is an intermediate and is removed once `identity.pem`
/// exists; the two password files never outlive the call. A failure removes
/// every partial output as well.
pub fn export_identity_pem(
    cfg: &SmimeConfig,
    id: &NssIdentity,
    dir: &Path,
) -> Result<PathBuf, NssExportError> {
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

    // The PEM has everything OpenSSL needs; remove the intermediate PKCS#12
    // on success as well. Password files never outlive the call.
    let _ = fs::remove_file(&p12_path);
    let _ = fs::remove_file(&db_password_path);
    let _ = fs::remove_file(&p12_password_path);
    if result.is_err() {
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
) -> Result<PathBuf, NssExportError> {
    let mut pk12_args = vec![
        OsString::from("-o"),
        p12_path.as_os_str().to_os_string(),
        OsString::from("-n"),
        OsString::from(&id.nickname),
        OsString::from("-d"),
        db_arg(cfg),
    ];
    // A failing password command is the password source failing, so it is a
    // password error even though pk12util never ran. Its message is safe.
    let password = resolve_db_password(cfg).map_err(|err| {
        log::debug!("the NSS password source failed: {err}");
        NssExportError::BadPassword
    })?;
    if let Some(password) = password {
        create_private(db_password_path, password.as_bytes())?;
        pk12_args.push(OsString::from("-k"));
        pk12_args.push(db_password_path.as_os_str().to_os_string());
    }

    // A fresh password for the transient PKCS#12, never reused.
    let p12_password = hex::encode(rand::random::<[u8; 16]>());
    create_private(p12_password_path, p12_password.as_bytes())?;
    pk12_args.push(OsString::from("-w"));
    pk12_args.push(p12_password_path.as_os_str().to_os_string());

    // Pre-create both tool outputs so they are 0600 from their first byte;
    // pk12util and openssl truncate an existing file in place.
    create_private(p12_path, b"")?;
    run_pk12util(cfg, &pk12_args)?;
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
    create_private(pem_path, b"")?;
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
/// Results are cached per process; call [`clear_identity_cache`] after the
/// NSS store or CA file changes. `trusted_ca_file` wins when set; an empty
/// (whitespace-only) file means no bundle. Otherwise the S/MIME trust column
/// of `certutil -L` decides which certificates to export, bounded by count
/// and total size.
pub fn trusted_ca_bundle(cfg: &SmimeConfig) -> Result<Option<Vec<u8>>> {
    let key = cache_key(cfg);
    if let Some(cached) = BUNDLE_CACHE.with(|cache| cache.borrow().get(&key).cloned()) {
        return Ok(cached);
    }
    let bundle = trusted_ca_bundle_uncached(cfg)?;
    BUNDLE_CACHE.with(|cache| {
        cache.borrow_mut().insert(key, bundle.clone());
    });
    Ok(bundle)
}

fn trusted_ca_bundle_uncached(cfg: &SmimeConfig) -> Result<Option<Vec<u8>>> {
    if !cfg.trusted_ca_file.trim().is_empty() {
        let path = expand_path(&cfg.trusted_ca_file);
        let bytes = read_capped(&path, CA_FILE_CAP, "S/MIME trusted CA file")?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(None);
        }
        if !contains_pem_certificate(&bytes) {
            bail!(
                "the S/MIME trusted CA file {} does not contain a complete \
                 PEM certificate block",
                path.display()
            );
        }
        return Ok(Some(bytes));
    }

    let entries = list_certs(cfg)?;
    let mut seen = BTreeSet::new();
    let mut trusted: Vec<&CertEntry> = Vec::new();
    for entry in entries.iter().filter(|entry| entry.smime_trusted()) {
        if seen.insert(entry.nickname.clone()) {
            trusted.push(entry);
        }
    }
    if trusted.len() > MAX_TRUSTED_CERTS {
        bail!(
            "refusing to export {} trusted S/MIME certificates; the limit is {MAX_TRUSTED_CERTS}",
            trusted.len()
        );
    }

    let mut bundle = Vec::new();
    for entry in trusted {
        let pem = export_cert_pem(cfg, &entry.nickname)?;
        // Include the separator that will be appended, so the final bundle
        // never exceeds the cap.
        let separator = usize::from(!pem.ends_with(b"\n"));
        if bundle.len() + pem.len() + separator > MAX_BUNDLE_BYTES {
            bail!("the trusted S/MIME CA bundle exceeds {MAX_BUNDLE_BYTES} bytes");
        }
        bundle.extend_from_slice(&pem);
        if separator == 1 {
            bundle.push(b'\n');
        }
    }
    if bundle.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bundle))
    }
}

/// Read at most `cap` bytes; a larger file is an error, not a truncation.
fn read_capped(path: &Path, cap: usize, what: &str) -> Result<Vec<u8>> {
    let file =
        fs::File::open(path).with_context(|| format!("reading the {what} {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading the {what} {}", path.display()))?;
    if bytes.len() > cap {
        bail!("the {what} {} exceeds the {cap}-byte limit", path.display());
    }
    Ok(bytes)
}

/// A non-empty PEM bundle must contain at least one complete certificate
/// block; `openssl -CAfile` would otherwise fail much later with a vaguer
/// message.
fn contains_pem_certificate(bytes: &[u8]) -> bool {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    let mut rest = bytes;
    while let Some(begin) = find_bytes(rest, BEGIN) {
        let after = &rest[begin + BEGIN.len()..];
        if find_bytes(after, END).is_some() {
            return true;
        }
        rest = after;
    }
    false
}

/// The position of `needle` in `haystack`, without an extra dependency.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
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
    )
    .with_context(|| {
        format!(
            "listing the NSS certificate database at {}",
            expand_path(&cfg.nss_db).display()
        )
    })?;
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
/// rows. The nickname is kept exactly as listed (including spaces and any
/// email-like suffix) because it is the `-n` argument.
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
        let Some(smime_trust) = parse_trust(line[trust_start..].trim()) else {
            continue;
        };
        let nickname = line[..trust_start].trim_end();
        if nickname.is_empty() || nickname.starts_with("Certificate Nickname") {
            continue;
        }
        entries.push(CertEntry {
            nickname: nickname.to_owned(),
            smime_trust,
        });
    }
    entries
}

/// Accept `ssl,smime,jar`; return the S/MIME column.
///
/// Any ASCII letters are accepted per column so an unusual but structurally
/// valid trust flag is not silently dropped; only the header and malformed
/// tokens (wrong comma count, non-letters, e.g. `JAR/XPI`) fail.
fn parse_trust(field: &str) -> Option<String> {
    let columns: Vec<&str> = field.split(',').collect();
    if columns.len() != 3
        || !columns
            .iter()
            .all(|column| column.bytes().all(|byte| byte.is_ascii_alphabetic()))
    {
        return None;
    }
    Some(columns[1].to_owned())
}

/// Extract the email from a `certutil -L -n <nick>` detail dump.
///
/// NSS prints `Subject: "CN=...,E=user@example.org,..."` and folds long
/// subjects with an indented continuation line. A subject without an email
/// attribute yields `None`.
fn subject_email(detail: &str) -> Option<String> {
    let start = detail.find("Subject:")?;
    let rest = detail[start + "Subject:".len()..].trim_start();
    let rest = rest.strip_prefix('"').unwrap_or(rest);
    let end = rest
        .find('"')
        .or_else(|| rest.find('\n'))
        .unwrap_or(rest.len());
    let subject = &rest[..end];
    // Unfold NSS continuation lines: indentation is not part of the value.
    let flattened: String = subject.lines().map(str::trim).collect();
    for key in ["E=", "emailAddress=", "EMAIL="] {
        if let Some(position) = flattened.find(key) {
            let value = &flattened[position + key.len()..];
            let email = value
                .split(|c: char| c == ',' || c == '"' || c.is_whitespace())
                .next()
                .unwrap_or_default();
            if email.contains('@') {
                return Some(email.to_owned());
            }
        }
    }
    None
}

fn db_arg(cfg: &SmimeConfig) -> OsString {
    let mut arg = OsString::from("sql:");
    arg.push(expand_path(&cfg.nss_db).as_os_str());
    arg
}

/// Run `pk12util` and classify a wrong database password from its stderr.
///
/// Only the capped stderr is inspected, and only to choose the typed error
/// variant; the text never enters an error, a fact, or a log line. Stock NSS
/// prints `SEC_ERROR_BAD_PASSWORD` (and a human sentence containing
/// "password") when the database password is wrong.
fn run_pk12util(cfg: &SmimeConfig, args: &[OsString]) -> Result<(), NssExportError> {
    let program = &cfg.pk12util;
    let mut cmd = Command::new(program);
    cmd.args(args);
    child::remove_sensitive_env(&mut cmd);
    let output = bounded::run(&mut cmd, b"", tool_timeout(cfg), WRITE_CAP)
        .with_context(|| format!("running {program} to export the S/MIME identity"))
        .map_err(NssExportError::Other)?;
    if output.status == Some(0) {
        return Ok(());
    }
    let stderr = output.stderr.to_ascii_lowercase();
    if stderr.contains("password") || stderr.contains("sec_error_bad_password") {
        return Err(NssExportError::BadPassword);
    }
    Err(NssExportError::Other(anyhow!(
        "{program} failed to export the S/MIME identity (exit status {})",
        output.status.unwrap_or(-1)
    )))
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

fn first_non_empty_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

/// Create a new transient file with mode `0600`; refuses to overwrite.
fn create_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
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
    use std::sync::MutexGuard;

    use crate::config::SmimeConfig;

    use super::*;

    /// Serializes tests that write executable fake tools; see
    /// [`crate::smime::test_support::lock_fake_tools`] for the `ETXTBSY`
    /// rationale.
    fn fake_tool_lock() -> MutexGuard<'static, ()> {
        crate::smime::test_support::lock_fake_tools()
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

    /// Count lines a fake tool appended to its invocation log.
    fn call_count(path: &Path) -> usize {
        fs::read_to_string(path)
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    const NICK_WITH_EMAIL_SUFFIX: &str = "Alice Smith (alice@example.org)";

    /// Models stock NSS: `-H` exits 1 with usage on stderr, `-L` lists
    /// nicknames only, `-L -n` prints a subject, and `-a -n` honors `-n`.
    const CERTUTIL_WITH_EMAIL: &str = r#"
if [ "$1" = "-H" ]; then
  printf '%s\n' 'Usage: certutil [options]' >&2
  exit 1
fi
has_a=0
has_n=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1"; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  [ "$nick" = "Alice Smith (alice@example.org)" ] || exit 5
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'ALICE-CERT' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  [ "$nick" = "Alice Smith (alice@example.org)" ] || exit 6
  printf '%s\n' \
    'Certificate:' \
    '    Subject: "CN=Alice Smith,SN=Smith,E=alice@example' \
    '        .org,O=Example"'
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice Smith (alice@example.org)                              u,u,u
LIST
"#;

    #[test]
    fn identity_resolves_by_email() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(dir.path(), "certutil", CERTUTIL_WITH_EMAIL);

        let id = resolve_identity(&cfg).expect("identity should resolve");
        assert_eq!(id.nickname, NICK_WITH_EMAIL_SUFFIX);
        assert!(
            String::from_utf8_lossy(&id.cert_pem).contains("ALICE-CERT"),
            "certificate PEM was not exported: {:?}",
            String::from_utf8_lossy(&id.cert_pem)
        );
    }

    #[test]
    fn nickname_email_suffix_is_passed_to_n_unchanged() {
        let _fake_tool_lock = fake_tool_lock();
        // The fake certutil exits non-zero for any `-n` value other than the
        // raw listed nickname, including a stripped `Alice Smith`.
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(dir.path(), "certutil", CERTUTIL_WITH_EMAIL);

        let id = resolve_identity(&cfg).expect("the raw nickname must reach -n");
        assert_eq!(id.nickname, NICK_WITH_EMAIL_SUFFIX);
    }

    #[test]
    fn ambiguous_identity_is_an_error() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
has_n=0
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'NOPE' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' '    Subject: "CN=Someone,E=alice@example.org"'
  exit 0
fi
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
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_n=0
while [ $# -gt 0 ]; do
  case "$1" in
    -n) shift; has_n=1 ;;
  esac
  shift
done
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' '    Subject: "CN=Bob Jones,E=bob@example.org"'
  exit 0
fi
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
    fn repeated_resolve_identity_uses_the_cache_until_cleared() {
        let _fake_tool_lock = fake_tool_lock();
        clear_identity_cache();
        let dir = tempfile::tempdir().expect("temp dir");
        let count = dir.path().join("detail-calls");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            &format!(
                r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
has_n=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1"; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' "$nick" >> '{count}'
  printf '%s\n' '    Subject: "CN=Alice,E=alice@example.org"'
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice                                                        u,u,u
LIST
"#,
                count = count.display()
            ),
        );

        assert_eq!(
            resolve_identity(&cfg).expect("first resolution").nickname,
            "Alice"
        );
        assert_eq!(
            resolve_identity(&cfg).expect("cached resolution").nickname,
            "Alice"
        );
        assert_eq!(call_count(&count), 1, "detail call was repeated");

        clear_identity_cache();
        assert_eq!(
            resolve_identity(&cfg)
                .expect("post-clear resolution")
                .nickname,
            "Alice"
        );
        assert_eq!(
            call_count(&count),
            2,
            "clear_identity_cache did not invalidate"
        );
    }

    #[test]
    fn cache_is_keyed_by_identity() {
        let _fake_tool_lock = fake_tool_lock();
        clear_identity_cache();
        let dir = tempfile::tempdir().expect("temp dir");
        let count = dir.path().join("detail-calls");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            &format!(
                r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
has_n=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1"; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' "$nick" >> '{count}'
  case "$nick" in
    Alice) printf '%s\n' '    Subject: "CN=Alice,E=alice@example.org"' ;;
    Bob) printf '%s\n' '    Subject: "CN=Bob,E=bob@example.org"' ;;
  esac
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice                                                        u,u,u
Bob                                                          u,u,u
LIST
"#,
                count = count.display()
            ),
        );

        let mut alice = cfg.clone();
        alice.identity = "alice@example.org".to_owned();
        let mut bob = cfg.clone();
        bob.identity = "bob@example.org".to_owned();

        assert_eq!(resolve_identity(&alice).expect("alice").nickname, "Alice");
        assert_eq!(
            resolve_identity(&alice).expect("alice cached").nickname,
            "Alice"
        );
        assert_eq!(resolve_identity(&bob).expect("bob").nickname, "Bob");
        assert_eq!(resolve_identity(&bob).expect("bob cached").nickname, "Bob");
        // Two personal certs are scanned per identity (ambiguity check), and
        // the repeated calls add nothing.
        assert_eq!(call_count(&count), 4, "each identity must be resolved once");
    }

    #[test]
    fn email_matching_prefers_user_certs_and_skips_cas() {
        let _fake_tool_lock = fake_tool_lock();
        clear_identity_cache();
        let dir = tempfile::tempdir().expect("temp dir");
        let count = dir.path().join("detail-calls");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            &format!(
                r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
has_n=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1"; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' "$nick" >> '{count}'
  case "$nick" in
    Personal) printf '%s\n' '    Subject: "CN=Personal,E=alice@example.org"' ;;
    *) printf '%s\n' '    Subject: "CN=CA,E=ca@example.org"' ;;
  esac
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Personal                                                     u,u,u
CA One                                                       C,C,C
CA Two                                                       C,C,C
LIST
"#,
                count = count.display()
            ),
        );

        assert_eq!(
            resolve_identity(&cfg).expect("personal cert wins").nickname,
            "Personal"
        );
        assert_eq!(
            call_count(&count),
            1,
            "CA certificates must not get a detail call when a user cert matched"
        );
    }

    #[test]
    fn email_matching_falls_back_to_cas_when_no_user_cert_matches() {
        let _fake_tool_lock = fake_tool_lock();
        clear_identity_cache();
        let dir = tempfile::tempdir().expect("temp dir");
        let count = dir.path().join("detail-calls");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            &format!(
                r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
has_n=0
nick=""
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
    -n) shift; nick="$1"; has_n=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT' '-----END CERTIFICATE-----'
  exit 0
fi
if [ "$has_n" -eq 1 ]; then
  printf '%s\n' "$nick" >> '{count}'
  case "$nick" in
    Peer) printf '%s\n' '    Subject: "CN=Peer,E=alice@example.org"' ;;
    *) printf '%s\n' '    Subject: "CN=Bob,E=bob@example.org"' ;;
  esac
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Bob                                                          u,u,u
Peer                                                         ,,
LIST
"#,
                count = count.display()
            ),
        );

        assert_eq!(
            resolve_identity(&cfg).expect("fallback match").nickname,
            "Peer"
        );
        assert_eq!(call_count(&count), 2, "user scan plus one fallback scan");
    }

    #[test]
    fn export_writes_0600_and_cleans_up() {
        let _fake_tool_lock = fake_tool_lock();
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
        assert!(
            !out.path().join("identity.p12").exists(),
            "the intermediate PKCS#12 must be removed"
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
        let _fake_tool_lock = fake_tool_lock();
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
        let _fake_tool_lock = fake_tool_lock();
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
    fn pk12util_password_failure_is_typed_bad_password() {
        let _fake_tool_lock = fake_tool_lock();
        let scripts = tempfile::tempdir().expect("script dir");
        let out = tempfile::tempdir().expect("output dir");
        let mut cfg = base_cfg(out.path());
        cfg.pk12util = script(
            scripts.path(),
            "pk12util",
            "printf 'pk12util: SEC_ERROR_BAD_PASSWORD: bad password\\n' >&2\nexit 1",
        );
        cfg.openssl = script(scripts.path(), "openssl", "exit 99");

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: b"cert".to_vec(),
        };
        let err = export_identity_pem(&cfg, &id, out.path()).expect_err("export must fail");

        assert!(
            matches!(&err, NssExportError::BadPassword),
            "a password marker must be typed: {err:?}"
        );
        let text = err.to_string();
        assert!(
            !text.contains("SEC_ERROR"),
            "stderr must not reach the error: {text}"
        );
        assert!(!out.path().join("identity.pem").exists());
        assert!(!out.path().join("identity.p12").exists());
        assert!(!out.path().join("db.pass").exists());
        assert!(!out.path().join("p12.pass").exists());
    }

    #[test]
    fn pk12util_generic_failure_is_typed_other() {
        let _fake_tool_lock = fake_tool_lock();
        let scripts = tempfile::tempdir().expect("script dir");
        let out = tempfile::tempdir().expect("output dir");
        let mut cfg = base_cfg(out.path());
        cfg.pk12util = script(
            scripts.path(),
            "pk12util",
            "printf 'pk12util: key export failed\\n' >&2\nexit 1",
        );
        cfg.openssl = script(scripts.path(), "openssl", "exit 99");

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: b"cert".to_vec(),
        };
        let err = export_identity_pem(&cfg, &id, out.path()).expect_err("export must fail");

        assert!(
            matches!(&err, NssExportError::Other(_)),
            "a generic failure is not a password error: {err:?}"
        );
        let text = err.to_string();
        assert!(
            text.contains("pk12util"),
            "error should name the tool: {text}"
        );
        assert!(
            !text.contains("key export failed"),
            "stderr must not reach the error: {text}"
        );
    }

    #[test]
    fn password_source_failure_is_typed_bad_password() {
        let _fake_tool_lock = fake_tool_lock();
        let scripts = tempfile::tempdir().expect("script dir");
        let out = tempfile::tempdir().expect("output dir");
        let mut cfg = base_cfg(out.path());
        cfg.password_cmd = vec![script(scripts.path(), "password", "exit 7")];
        cfg.pk12util = script(scripts.path(), "pk12util", "exit 99");
        cfg.openssl = script(scripts.path(), "openssl", "exit 99");

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: b"cert".to_vec(),
        };
        let err = export_identity_pem(&cfg, &id, out.path()).expect_err("export must fail");

        assert!(
            matches!(&err, NssExportError::BadPassword),
            "a failing password source is a password error: {err:?}"
        );
    }

    #[test]
    fn trusted_bundle_exports_c_and_c_certs() {
        let _fake_tool_lock = fake_tool_lock();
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
        let _fake_tool_lock = fake_tool_lock();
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
    fn trusted_ca_bundle_is_cached_until_cleared() {
        let _fake_tool_lock = fake_tool_lock();
        clear_identity_cache();
        let dir = tempfile::tempdir().expect("temp dir");
        let count = dir.path().join("export-calls");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            &format!(
                r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' 'x' >> '{count}'
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'ROOT' '-----END CERTIFICATE-----'
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Root CA                                                      C,C,C
LIST
"#,
                count = count.display()
            ),
        );

        let first = trusted_ca_bundle(&cfg)
            .expect("first bundle")
            .expect("trusted cert");
        let second = trusted_ca_bundle(&cfg)
            .expect("cached bundle")
            .expect("trusted cert");
        assert_eq!(first, second);
        assert_eq!(call_count(&count), 1, "bundle export was repeated");

        clear_identity_cache();
        trusted_ca_bundle(&cfg)
            .expect("post-clear bundle")
            .expect("trusted cert");
        assert_eq!(
            call_count(&count),
            2,
            "clear_identity_cache did not invalidate the bundle"
        );
    }

    #[test]
    fn trusted_ca_file_overrides_nss() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let bundle_path = dir.path().join("ca.pem");
        fs::write(
            &bundle_path,
            "-----BEGIN CERTIFICATE-----\nFILE-CA\n-----END CERTIFICATE-----\n",
        )
        .expect("write bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = bundle_path.to_string_lossy().into_owned();
        cfg.certutil = "/nonexistent/certutil".to_owned();

        let bundle = trusted_ca_bundle(&cfg)
            .expect("file bundle should be read")
            .expect("bundle present");
        assert!(String::from_utf8_lossy(&bundle).contains("FILE-CA"));
    }

    #[test]
    fn tool_version_accepts_the_real_nonzero_help_exits() {
        let _fake_tool_lock = fake_tool_lock();
        // Stock NSS: certutil -H exits 1, pk12util -H exits 2, usage on stderr.
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then
  printf '%s\n' 'certutil usage line' >&2
  exit 1
fi
exit 9
"#,
        );
        cfg.pk12util = script(
            dir.path(),
            "pk12util",
            r#"
if [ "$1" = "-H" ]; then
  printf '%s\n' 'pk12util usage line' >&2
  exit 2
fi
exit 9
"#,
        );

        let version = tool_version(&cfg).expect("nonzero -H exits mean the tools are present");
        assert!(
            version.contains("certutil: certutil usage line"),
            "{version}"
        );
        assert!(
            version.contains("pk12util: pk12util usage line"),
            "{version}"
        );
    }

    #[test]
    fn tool_version_rejects_a_wrong_binary_exit() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 127; fi
exit 127
"#,
        );

        let err = tool_version(&cfg)
            .expect_err("exit 127 is not an NSS usage answer")
            .to_string();
        assert!(err.contains("127"), "error: {err}");
        assert!(!err.contains("--secret"), "argv leaked: {err}");
    }

    #[test]
    fn tool_version_rejects_a_tool_without_usage_output() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then printf '%s\n' 'certutil usage' >&2; exit 1; fi
exit 1
"#,
        );
        cfg.pk12util = "/bin/true".to_owned();

        let err = tool_version(&cfg)
            .expect_err("a binary that prints no usage is not an NSS tool")
            .to_string();
        assert!(err.contains("no usage output"), "error: {err}");
    }

    #[test]
    fn tool_version_names_a_missing_tool() {
        let _fake_tool_lock = fake_tool_lock();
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
    fn key_present_finds_the_nickname_and_uses_a_private_password_file() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let seen = dir.path().join("seen-password");
        let mode = dir.path().join("seen-mode");
        let password = script(dir.path(), "password", "printf 'dbsecret\\n'");
        let mut cfg = base_cfg(dir.path());
        cfg.password_cmd = vec![password];
        cfg.certutil = script(
            dir.path(),
            "certutil",
            &format!(
                r#"
if [ "$1" = "-H" ]; then exit 1; fi
pw=""
while [ $# -gt 0 ]; do
  case "$1" in
    -f) shift; pw="$1" ;;
  esac
  shift
done
[ -n "$pw" ] || exit 3
stat -c %a "$pw" > '{mode}'
cat "$pw" > '{seen}'
cat <<'LIST'
certutil: Checking token "NSS Certificate DB" in slot "NSS User Private Key and Certificate Services"
< 0> rsa      0123456789abcdef   Alice Smith
LIST
"#,
                mode = mode.display(),
                seen = seen.display()
            ),
        );

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: Vec::new(),
        };

        assert_eq!(key_present(&cfg, &id).expect("key listing"), Some(true));
        assert_eq!(
            fs::read_to_string(&mode).expect("password file mode"),
            "600\n",
            "the NSS password file must be 0600"
        );
        assert_eq!(
            fs::read_to_string(&seen).expect("password file contents"),
            "dbsecret"
        );
    }

    #[test]
    fn key_present_reports_an_absent_nickname_and_omits_f_without_a_password() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
for a in "$@"; do
  if [ "$a" = "-f" ]; then exit 3; fi
done
cat <<'LIST'
certutil: Checking token "NSS Certificate DB" in slot "NSS User Private Key and Certificate Services"
< 0> rsa      0123456789abcdef   Bob Jones
LIST
"#,
        );

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: Vec::new(),
        };

        assert_eq!(key_present(&cfg, &id).expect("key listing"), Some(false));
    }

    #[test]
    fn key_present_is_none_when_the_listing_fails() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
printf '%s\n' 'certutil: SEC_ERROR_BAD_PASSWORD: bad password' >&2
exit 1
"#,
        );

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: Vec::new(),
        };

        assert_eq!(
            key_present(&cfg, &id).expect("an unreadable listing is not an error"),
            None
        );
    }

    #[test]
    fn key_present_is_none_when_the_password_source_fails() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.password_cmd = vec![script(dir.path(), "password", "exit 7")];
        cfg.certutil = script(
            dir.path(),
            "certutil",
            "if [ \"$1\" = \"-H\" ]; then exit 1; fi\nexit 0",
        );

        let id = NssIdentity {
            nickname: "Alice Smith".to_owned(),
            cert_pem: Vec::new(),
        };

        assert_eq!(
            key_present(&cfg, &id).expect("a missing password is not an error"),
            None
        );
    }

    #[test]
    fn list_failure_names_the_expanded_nss_db_path() {
        let _fake_tool_lock = fake_tool_lock();
        clear_identity_cache();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
if [ "$1" = "-L" ]; then printf 'nss database error\n' >&2; exit 1; fi
exit 9
"#,
        );

        let err = format!(
            "{:#}",
            resolve_identity(&cfg).expect_err("the listing must fail")
        );
        let expected = expand_path(&cfg.nss_db).display().to_string();
        assert!(
            err.contains(&expected),
            "the expanded nss_db path {expected:?} is missing from {err}"
        );
    }

    #[test]
    fn malformed_trusted_ca_file_is_an_error() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("ca.pem");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = path.to_string_lossy().into_owned();
        cfg.certutil = "/nonexistent/certutil".to_owned();

        fs::write(&path, "this is not a PEM certificate\n").expect("write malformed bundle");
        let err = trusted_ca_bundle(&cfg)
            .expect_err("a non-PEM bundle must be refused")
            .to_string();
        assert!(err.contains("PEM"), "error: {err}");
        assert!(err.contains("ca.pem"), "error: {err}");

        fs::write(&path, "-----BEGIN CERTIFICATE-----\nTRUNCATED\n")
            .expect("write truncated bundle");
        clear_identity_cache();
        let err = trusted_ca_bundle(&cfg)
            .expect_err("a missing END marker must be refused")
            .to_string();
        assert!(
            err.contains("complete PEM certificate block"),
            "error: {err}"
        );
    }

    #[test]
    fn listing_keeps_raw_nicknames_and_accepts_unusual_trust_flags() {
        let _fake_tool_lock = fake_tool_lock();
        let entries = parse_cert_listing(
            "Certificate Nickname                                         Trust Attributes\n\
             \x20                                                            SSL,S/MIME,JAR/XPI\n\
             \n\
             Odd (odd@example.org)                                        Z,Z,Z\n\
             Banjo                                                        Aa,Bb,Cc\n\
             Broken                                                       A/B,C,D\n\
             NoTrustToken\n",
        );
        assert_eq!(entries.len(), 2, "{entries:?}");
        assert_eq!(entries[0].nickname, "Odd (odd@example.org)");
        assert_eq!(entries[0].smime_trust, "Z");
        // Parsing accepts the flag; only C/c grants trust.
        assert!(!entries[0].smime_trusted());
        assert_eq!(entries[1].nickname, "Banjo");
        assert_eq!(entries[1].smime_trust, "Bb");
    }

    /// `certutil -L` with a mixed database: personal, CA, and peer rows plus a
    /// duplicate personal nickname.
    const CERTUTIL_LIST_MIXED: &str = r#"
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice                                                        u,u,u
Root CA                                                      C,C,C
Peer                                                         p,p,p
Bob (bob@example.org)                                        ,u,
Alice                                                        u,u,u
LIST
"#;

    #[test]
    fn list_identities_keeps_only_personal_nicknames_in_order() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(dir.path(), "certutil", CERTUTIL_LIST_MIXED);

        let identities = list_identities(&cfg).expect("listing should succeed");
        assert_eq!(identities, ["Alice", "Bob (bob@example.org)"]);
    }

    #[test]
    fn list_identities_is_empty_without_personal_certificates() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            "cat <<'LIST'\n\
             Certificate Nickname                                         Trust Attributes\n\
             \x20                                                            SSL,S/MIME,JAR/XPI\n\
             \n\
             Root CA                                                      C,C,C\n\
             Peer                                                         p,p,p\n\
             LIST",
        );

        assert!(
            list_identities(&cfg)
                .expect("listing should succeed")
                .is_empty(),
            "CA and peer rows are not personal identities"
        );
    }

    #[test]
    fn list_identities_is_empty_for_an_empty_listing() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(dir.path(), "certutil", "exit 0");

        assert!(
            list_identities(&cfg)
                .expect("an empty listing is not an error")
                .is_empty()
        );
    }

    #[test]
    fn list_identities_reports_a_failing_certutil() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(dir.path(), "certutil", "exit 7");

        let err = list_identities(&cfg).expect_err("a failed listing must be an error");
        assert!(
            format!("{err:#}").contains("list the NSS certificate database"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn subject_email_unfolds_the_nss_subject() {
        let _fake_tool_lock = fake_tool_lock();
        let detail = "Certificate:\n\
                      \x20   Subject: \"CN=Alice Smith,SN=Smith,E=alice@example\n\
                      \x20       .org,O=Example\"\n\
                      \x20   Subject Public Key Info:\n";
        assert_eq!(subject_email(detail).as_deref(), Some("alice@example.org"));

        // Verbatim shape of an NSS detail dump for a real KIT certificate:
        // the subject wraps mid-address and even contains escaped quotes.
        let real = "Certificate:\n\
                    \x20   Subject: \"CN=Alexander Weigl,givenName=Alexander,SN=Weigl,E=alexander\n\
                    \x20       .weigl@kit.edu,OID.2.5.4.97=\"GOVDE+BW\",O=Karlsruher Institut f..r\n\
                    \x20        Technologie,ST=Baden-W..rttemberg,C=DE\"\n\
                    \x20   Subject Public Key Info:\n";
        assert_eq!(
            subject_email(real).as_deref(),
            Some("alexander.weigl@kit.edu")
        );

        assert_eq!(subject_email("    Subject: \"CN=No Email\""), None);
        assert_eq!(subject_email("no subject here"), None);
    }

    #[test]
    fn empty_trusted_ca_file_returns_none() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("ca.pem");
        fs::write(&path, "  \n\t\n").expect("write empty bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = path.to_string_lossy().into_owned();
        cfg.certutil = "/nonexistent/certutil".to_owned();

        assert_eq!(
            trusted_ca_bundle(&cfg).expect("empty file is not an error"),
            None
        );
    }

    #[test]
    fn oversized_trusted_ca_file_is_an_error() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("ca.pem");
        fs::write(&path, vec![b'x'; CA_FILE_CAP + 1]).expect("write oversized bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = path.to_string_lossy().into_owned();
        cfg.certutil = "/nonexistent/certutil".to_owned();

        let err = trusted_ca_bundle(&cfg)
            .expect_err("an oversized CA file must be refused")
            .to_string();
        assert!(err.contains("exceeds"), "error: {err}");
    }

    #[test]
    fn trusted_bundle_caps_the_certificate_count() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CA' '-----END CERTIFICATE-----'
  exit 0
fi
i=0
while [ "$i" -lt 65 ]; do
  printf 'CA %s   C,C,C\n' "$i"
  i=$((i + 1))
done
"#,
        );

        let err = trusted_ca_bundle(&cfg)
            .expect_err("65 trusted certificates exceed the cap")
            .to_string();
        assert!(err.contains("64"), "error: {err}");
    }

    #[test]
    fn bundle_cap_includes_the_separator_newline() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  # Exactly the cap, with no trailing newline: the separator would push the
  # final bundle one byte over.
  /usr/bin/head -c 1048576 /dev/zero
  exit 0
fi
printf 'Big CA   C,C,C\n'
"#,
        );

        let err = trusted_ca_bundle(&cfg)
            .expect_err("the separator newline counts towards the cap")
            .to_string();
        assert!(err.contains("exceeds"), "error: {err}");
    }

    #[test]
    fn trusted_bundle_caps_the_total_size() {
        let _fake_tool_lock = fake_tool_lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = script(
            dir.path(),
            "certutil",
            r#"
if [ "$1" = "-H" ]; then exit 1; fi
has_a=0
while [ $# -gt 0 ]; do
  case "$1" in
    -a) has_a=1 ;;
  esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  /usr/bin/head -c 1048577 /dev/zero
  exit 0
fi
printf 'Big CA   C,C,C\n'
"#,
        );

        let err = trusted_ca_bundle(&cfg)
            .expect_err("a bundle over 1 MiB must be refused")
            .to_string();
        assert!(err.contains("exceeds"), "error: {err}");
    }

    #[test]
    fn expand_path_expands_home_and_passes_absolute_paths_through() {
        let _fake_tool_lock = fake_tool_lock();
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        assert_eq!(expand_path("~/x"), PathBuf::from(&home).join("x"));
        assert_eq!(expand_path("~"), PathBuf::from(&home));
        assert_eq!(expand_path("/absolute/x"), PathBuf::from("/absolute/x"));
        assert_eq!(expand_path("relative/x"), PathBuf::from("relative/x"));
    }
}
