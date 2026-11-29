//! S/MIME envelope detection, the NSS identity bridge, and bounded OpenSSL
//! decryption and verification.
//!
//! Detection only looks at the raw top-level headers; it never parses the
//! body. The NSS bridge touches key material only inside a transient `0600`
//! directory owned by the caller. Decryption and verification run through
//! [`crate::bounded::run`] with argv only, capped output, and a timeout.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Error;

use crate::config::SmimeConfig;
use crate::model::{SmimeDecryption, SmimeEvent, SmimeFacts, SmimeSignature, SmimeTrust};

mod detect;
mod nss;
mod openssl;

pub use detect::{Envelope, detect};
pub use nss::{
    NssExportError, NssIdentity, clear_identity_cache, expand_path, export_identity_pem,
    key_present, key_present_with_password, list_identities, resolve_identity, tool_version,
    trusted_ca_bundle,
};
pub use openssl::{VerifyError, VerifyOutput, decrypt, verify, version};

/// Bound for one S/MIME tool call, from the account's configuration.
pub(crate) fn tool_timeout(cfg: &SmimeConfig) -> Duration {
    Duration::from_secs(cfg.openssl_timeout_seconds.max(1))
}

/// A `tempfile` builder whose directory is created `0700` (design §9).
///
/// `tempfile`'s default is the process umask (often `0755`); the transient
/// S/MIME files include key material and must not be listable or enterable by
/// other users.
pub(crate) fn private_tempdir_builder(prefix: &str) -> tempfile::Builder<'_, '_> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(prefix);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    builder
}

/// The message and S/MIME facts after one preparation pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    /// The MIME to extract: the verified or decrypted content when the S/MIME
    /// layer succeeded, otherwise the raw input.
    pub content: Vec<u8>,
    /// The outer message's `Message-ID` without angle brackets, for dedupe.
    pub outer_message_id: Option<String>,
    pub facts: SmimeFacts,
    pub events: Vec<SmimeEvent>,
}

/// Prepare a raw message for extraction with a fresh system temp directory.
///
/// Never returns an error: every failure becomes an S/MIME fact, so one bad
/// message cannot abort a poll.
pub fn prepare(raw: &[u8], cfg: &SmimeConfig, account: &str) -> Prepared {
    if !cfg.enabled {
        return passthrough(raw);
    }
    let envelope = detect::detect(raw);
    if envelope == Envelope::None {
        return passthrough(raw);
    }
    match private_tempdir_builder("krantz-smime-").tempdir() {
        Ok(root) => prepare_in(raw, cfg, account, root.path()),
        Err(err) => {
            log::warn!("could not create the S/MIME temp directory for account {account}: {err}");
            let facts = match envelope {
                Envelope::Enveloped => SmimeFacts {
                    encrypted: true,
                    decryption: SmimeDecryption::Failed,
                    error: Some("temp_dir".to_owned()),
                    ..SmimeFacts::default()
                },
                Envelope::Signed => SmimeFacts {
                    signed: true,
                    signature: SmimeSignature::Unknown,
                    trust: SmimeTrust::Unknown,
                    error: Some("temp_dir".to_owned()),
                    ..SmimeFacts::default()
                },
                Envelope::None => return passthrough(raw),
            };
            Prepared {
                content: raw.to_vec(),
                outer_message_id: detect::message_id(raw),
                facts,
                events: Vec::new(),
            }
        }
    }
}

/// The untouched message, for when S/MIME is disabled.
pub fn passthrough(raw: &[u8]) -> Prepared {
    Prepared {
        content: raw.to_vec(),
        outer_message_id: detect::message_id(raw),
        facts: SmimeFacts::default(),
        events: Vec::new(),
    }
}

/// The testable core of [`prepare`]: transient files live under `temp_root`.
pub(crate) fn prepare_in(
    raw: &[u8],
    cfg: &SmimeConfig,
    account: &str,
    temp_root: &Path,
) -> Prepared {
    match detect::detect(raw) {
        Envelope::None => passthrough(raw),
        Envelope::Enveloped => {
            prepare_enveloped(raw, cfg, account, temp_root, detect::message_id(raw))
        }
        Envelope::Signed => prepare_signed(raw, cfg, account, temp_root, detect::message_id(raw)),
    }
}

/// Decrypt one envelope; a nested signature gets exactly one verification.
fn prepare_enveloped(
    raw: &[u8],
    cfg: &SmimeConfig,
    account: &str,
    temp_root: &Path,
    outer_message_id: Option<String>,
) -> Prepared {
    let mut facts = SmimeFacts {
        encrypted: true,
        ..SmimeFacts::default()
    };
    let mut events = Vec::new();

    let started = Instant::now();
    let dir = match private_tempdir_builder("krantz-smime-decrypt-").tempdir_in(temp_root) {
        Ok(dir) => dir,
        Err(err) => {
            log::warn!("could not create the S/MIME temp directory for account {account}: {err}");
            facts.decryption = SmimeDecryption::Failed;
            facts.error = Some("temp_dir".to_owned());
            events.push(smime_event(
                "decrypt",
                "failed",
                None,
                None,
                Some("temp_dir"),
                started,
            ));
            return Prepared {
                content: raw.to_vec(),
                outer_message_id,
                facts,
                events,
            };
        }
    };

    // The identity PEM lives only inside this directory; the directory is
    // dropped on every return path below (design §9).
    let identity_pem = match resolve_identity_pem(cfg, dir.path()) {
        Ok(path) => path,
        Err((error, detail)) => {
            match detail {
                Some(err) => {
                    log::warn!("S/MIME identity unavailable for account {account}: {err}");
                }
                None => log::warn!("S/MIME identity password rejected for account {account}"),
            }
            facts.decryption = SmimeDecryption::Failed;
            facts.error = Some(error.to_owned());
            events.push(smime_event(
                "decrypt",
                "failed",
                None,
                None,
                Some(error),
                started,
            ));
            return Prepared {
                content: raw.to_vec(),
                outer_message_id,
                facts,
                events,
            };
        }
    };

    let plaintext = match decrypt(raw, cfg, &identity_pem) {
        Ok(bytes) => bytes,
        Err(err) => {
            log::warn!("S/MIME decryption failed for account {account}: {err}");
            facts.decryption = SmimeDecryption::Failed;
            facts.error = Some("decrypt_failed".to_owned());
            events.push(smime_event(
                "decrypt",
                "failed",
                None,
                None,
                Some("decrypt_failed"),
                started,
            ));
            return Prepared {
                content: raw.to_vec(),
                outer_message_id,
                facts,
                events,
            };
        }
    };
    facts.decryption = SmimeDecryption::Ok;
    let decrypt_ms = elapsed_ms(started);

    match detect::detect(&plaintext) {
        Envelope::None => {
            events.push(smime_event_with_duration(
                "decrypt", "ok", None, None, None, decrypt_ms,
            ));
            Prepared {
                content: plaintext,
                outer_message_id,
                facts,
                events,
            }
        }
        Envelope::Enveloped => {
            // One layer only: a second envelope routes to review.
            facts.error = Some("nested".to_owned());
            events.push(smime_event_with_duration(
                "decrypt",
                "nested",
                None,
                None,
                Some("nested"),
                decrypt_ms,
            ));
            Prepared {
                content: raw.to_vec(),
                outer_message_id,
                facts,
                events,
            }
        }
        Envelope::Signed => {
            events.push(smime_event_with_duration(
                "decrypt", "ok", None, None, None, decrypt_ms,
            ));
            let Verified {
                content,
                signer,
                signature,
                trust,
                error,
                event,
            } = verify_message(&plaintext, cfg, account, temp_root);
            facts.signed = true;
            facts.signer = signer;
            facts.signature = signature;
            facts.trust = trust;
            if error.is_some() {
                facts.error = error;
            }
            events.push(event);
            Prepared {
                // A failed nested signature still yields the decrypted
                // multipart/signed body for normal extraction.
                content: content.unwrap_or(plaintext),
                outer_message_id,
                facts,
                events,
            }
        }
    }
}

/// Verify one top-level signed message.
fn prepare_signed(
    raw: &[u8],
    cfg: &SmimeConfig,
    account: &str,
    temp_root: &Path,
    outer_message_id: Option<String>,
) -> Prepared {
    let Verified {
        content,
        signer,
        signature,
        trust,
        error,
        event,
    } = verify_message(raw, cfg, account, temp_root);
    let facts = SmimeFacts {
        encrypted: false,
        decryption: SmimeDecryption::NotApplicable,
        signed: true,
        signer,
        signature,
        trust,
        error,
    };
    Prepared {
        content: content.unwrap_or_else(|| raw.to_vec()),
        outer_message_id,
        facts,
        events: vec![event],
    }
}

/// The outcome of one `openssl smime -verify` call.
struct Verified {
    /// The verified MIME, only when the signature is valid.
    content: Option<Vec<u8>>,
    signer: Option<String>,
    signature: SmimeSignature,
    trust: SmimeTrust,
    error: Option<String>,
    event: SmimeEvent,
}

/// Verify `raw` with the configured trust bundle (or NSS-derived trust).
///
/// A missing or unreadable bundle degrades to cryptographic-only verification
/// (`-noverify`) and records `trust_bundle`; it never turns a good signature
/// into a bad one.
fn verify_message(raw: &[u8], cfg: &SmimeConfig, account: &str, temp_root: &Path) -> Verified {
    let started = Instant::now();
    let mut error = None;

    let bundle = match trusted_ca_bundle(cfg) {
        Ok(bundle) => bundle,
        Err(err) => {
            log::warn!("could not build the S/MIME trust bundle for account {account}: {err}");
            error = Some("trust_bundle".to_owned());
            None
        }
    };

    // Keep the TempDir alive until `verify` has exited; the bundle is 0600.
    let ca_dir = match bundle {
        Some(bytes) => match private_tempdir_builder("krantz-smime-ca-").tempdir_in(temp_root) {
            Ok(dir) => {
                let path = dir.path().join("ca.pem");
                match write_private(&path, &bytes) {
                    Ok(()) => Some(dir),
                    Err(err) => {
                        log::warn!(
                            "could not write the S/MIME trust bundle for account {account}: {err}"
                        );
                        error = Some("trust_bundle".to_owned());
                        None
                    }
                }
            }
            Err(err) => {
                log::warn!(
                    "could not create the S/MIME trust directory for account {account}: {err}"
                );
                error = Some("trust_bundle".to_owned());
                None
            }
        },
        None => None,
    };
    let ca_path = ca_dir.as_ref().map(|dir| dir.path().join("ca.pem"));
    let has_ca = ca_path.is_some();

    match openssl::verify_in(raw, cfg, ca_path.as_deref(), Some(temp_root)) {
        Ok(out) => {
            let signature = SmimeSignature::Valid;
            let trust = if has_ca {
                SmimeTrust::Trusted
            } else {
                SmimeTrust::Unknown
            };
            let event = smime_event(
                "verify",
                "valid",
                out.signer.clone(),
                Some(trust.clone()),
                error.as_deref(),
                started,
            );
            Verified {
                content: Some(out.content),
                signer: out.signer,
                signature,
                trust,
                error,
                event,
            }
        }
        Err(VerifyError::InvalidSignature) => {
            log::warn!("S/MIME signature invalid for account {account}");
            let trust = if has_ca {
                SmimeTrust::Untrusted
            } else {
                SmimeTrust::Unknown
            };
            let event = smime_event(
                "verify",
                "invalid",
                None,
                Some(trust.clone()),
                error.as_deref(),
                started,
            );
            Verified {
                content: None,
                signer: None,
                signature: SmimeSignature::Invalid,
                trust,
                error,
                event,
            }
        }
        Err(VerifyError::Tool(err)) => {
            log::warn!("S/MIME verification could not run for account {account}: {err}");
            let event = smime_event(
                "verify",
                "unknown",
                None,
                Some(SmimeTrust::Unknown),
                Some("verify_failed"),
                started,
            );
            Verified {
                content: None,
                signer: None,
                signature: SmimeSignature::Unknown,
                trust: SmimeTrust::Unknown,
                error: Some("verify_failed".to_owned()),
                event,
            }
        }
    }
}

/// Resolve and export the account identity, naming the failure for facts.
fn resolve_identity_pem(
    cfg: &SmimeConfig,
    dir: &Path,
) -> Result<PathBuf, (&'static str, Option<Error>)> {
    let id = resolve_identity(cfg).map_err(|err| (identity_error(&err), Some(err)))?;
    export_identity_pem(cfg, &id, dir).map_err(|err| match err {
        NssExportError::BadPassword => ("bad_password", None),
        NssExportError::Other(inner) => ("identity_export", Some(inner)),
    })
}

/// Map an identity-resolution failure onto the design §5 error names.
fn identity_error(err: &Error) -> &'static str {
    let text = err.to_string();
    if text.contains("no certificate in the NSS database matches") {
        "no_identity"
    } else if text.contains("is ambiguous") {
        "ambiguous_identity"
    } else if text.to_ascii_lowercase().contains("password") {
        "bad_password"
    } else {
        "identity_export"
    }
}

fn smime_event(
    kind: &str,
    result: &str,
    signer: Option<String>,
    trust: Option<SmimeTrust>,
    error: Option<&str>,
    started: Instant,
) -> SmimeEvent {
    smime_event_with_duration(kind, result, signer, trust, error, elapsed_ms(started))
}

fn smime_event_with_duration(
    kind: &str,
    result: &str,
    signer: Option<String>,
    trust: Option<SmimeTrust>,
    error: Option<&str>,
    duration_ms: u64,
) -> SmimeEvent {
    SmimeEvent {
        kind: kind.to_owned(),
        result: result.to_owned(),
        signer,
        trust,
        error: error.map(str::to_owned),
        duration_ms,
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Create a transient file with mode `0600`; never overwrites.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)
}

#[cfg(test)]
pub(crate) use nss::{cache_entries_for_test, seed_cache_for_test};

#[cfg(test)]
pub(crate) mod test_support {
    //! Test-only helpers shared by the S/MIME modules.

    use std::sync::{Mutex, MutexGuard};

    /// Serializes tests that create executable fake tools.
    static FAKE_TOOL_LOCK: Mutex<()> = Mutex::new(());

    /// Hold this for the whole test that writes executable fake tools.
    ///
    /// A `fork` in a parallel test can inherit another test's writable script
    /// descriptor and make the next `exec` fail with `ETXTBSY`, so script
    /// creation and tool spawning must never overlap.
    pub(crate) fn lock_fake_tools() -> MutexGuard<'static, ()> {
        FAKE_TOOL_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::sync::MutexGuard;

    use crate::config::SmimeConfig;
    use crate::model::{SmimeDecryption, SmimeSignature, SmimeTrust};

    use super::*;

    const PLAIN: &[u8] = include_bytes!("../../testdata/smime/plain.eml");
    const ENVELOPED: &[u8] = include_bytes!("../../testdata/smime/enveloped.eml");
    const SIGNED: &[u8] = include_bytes!("../../testdata/smime/signed.eml");

    const INNER: &str = "From: Bob <bob@example.org>\r\n\
        Message-ID: <inner@example.org>\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        decrypted body\r\n";

    fn lock() -> MutexGuard<'static, ()> {
        crate::smime::test_support::lock_fake_tools()
    }

    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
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
            identity: "Alice".to_owned(),
            password_cmd: Vec::new(),
            openssl: "/bin/false".to_owned(),
            certutil: "/bin/false".to_owned(),
            pk12util: "/bin/false".to_owned(),
            openssl_timeout_seconds: 5,
            trusted_ca_file: String::new(),
            queue_dangerous_on_bad_signature: true,
        }
    }

    /// A fake `openssl` that logs every argv (one line per call, arguments
    /// separated by `\x1f`) and then runs `body`.
    fn fake_openssl(dir: &Path, body: &str) -> String {
        let log = dir.join("argv.log");
        script(
            dir,
            "openssl",
            &format!(
                "LOG='{log}'\nfor a in \"$@\"; do printf '%s\\037' \"$a\" >> \"$LOG\"; done\nprintf '\\n' >> \"$LOG\"\n{body}",
                log = log.display(),
            ),
        )
    }

    fn invocations(dir: &Path) -> Vec<Vec<String>> {
        fs::read_to_string(dir.join("argv.log"))
            .expect("read argv log")
            .lines()
            .map(|line| {
                line.split('\x1f')
                    .filter(|arg| !arg.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .collect()
    }

    fn calls_like(dir: &Path, program: &str, operation: &str) -> usize {
        invocations(dir)
            .iter()
            .filter(|argv| argv.first().is_some_and(|arg| arg == program))
            .filter(|argv| argv.get(1).is_some_and(|arg| arg == operation))
            .count()
    }

    /// A fake `certutil` whose listing has one personal certificate, `Alice`.
    fn fake_certutil_with_alice(dir: &Path) -> String {
        script(
            dir,
            "certutil",
            r#"
if [ "$1" = "-H" ]; then printf 'Usage: certutil [options]\n' >&2; exit 1; fi
has_a=0
while [ $# -gt 0 ]; do
  case "$1" in -a) has_a=1 ;; esac
  shift
done
if [ "$has_a" -eq 1 ]; then
  printf '%s\n' '-----BEGIN CERTIFICATE-----' 'CERT-DATA' '-----END CERTIFICATE-----'
  exit 0
fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI

Alice                                                        u,u,u
LIST
"#,
        )
    }

    /// A fake `certutil` that reports no certificates at all.
    fn fake_certutil_empty(dir: &Path) -> String {
        script(
            dir,
            "certutil",
            r#"
if [ "$1" = "-H" ]; then printf 'Usage: certutil [options]\n' >&2; exit 1; fi
cat <<'LIST'
Certificate Nickname                                         Trust Attributes
                                                             SSL,S/MIME,JAR/XPI
LIST
"#,
        )
    }

    fn fake_pk12util(dir: &Path) -> String {
        script(
            dir,
            "pk12util",
            r#"
out=""
while [ $# -gt 0 ]; do
  case "$1" in -o) shift; out="$1" ;; esac
  shift
done
[ -n "$out" ] || exit 5
printf 'PKCS12-DATA' > "$out"
"#,
        )
    }

    /// A fake `openssl` that can export an identity PKCS#12, decrypt into
    /// `decrypted`, and verify. `seen` receives the directory the identity PEM
    /// was written to, so a test can prove that it is gone afterwards.
    fn fake_openssl_all(
        dir: &Path,
        decrypted: &Path,
        decrypt_exit: u8,
        verify_exit: u8,
        seen: &Path,
    ) -> String {
        fake_openssl(
            dir,
            &format!(
                r#"
if [ "$1" = "pkcs12" ]; then
  out=""
  while [ $# -gt 0 ]; do case "$1" in -out) shift; out="$1" ;; esac; shift; done
  [ -n "$out" ] || exit 4
  printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'KEY-DATA' '-----END PRIVATE KEY-----' \
    '-----BEGIN CERTIFICATE-----' 'CERT-DATA' '-----END CERTIFICATE-----' > "$out"
  printf '%s' "$(dirname "$out")" > '{seen}'
  printf '%s' "$(stat -c %a "$(dirname "$out")")" > '{identity_mode}'
  exit 0
fi
if [ "$1" = "smime" ] && [ "$2" = "-decrypt" ]; then
  cat > /dev/null
  [ {decrypt_exit} -eq 0 ] || exit {decrypt_exit}
  cat '{decrypted}'
  exit 0
fi
if [ "$1" = "smime" ] && [ "$2" = "-verify" ]; then
  cat > /dev/null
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
  if [ -n "$signer" ]; then
    printf '%s\n' '-----BEGIN CERTIFICATE-----' 'SIGNER' '-----END CERTIFICATE-----' > "$signer"
    printf '%s' "$(dirname "$signer")" > '{signer_dir}'
    printf '%s' "$(stat -c %a "$signer")" > '{signer_mode}'
    printf '%s' "$(stat -c %a "$(dirname "$signer")")" > '{signer_dir_mode}'
  fi
  if [ -n "$ca" ]; then
    cat "$ca" > '{ca_seen}'
  fi
  [ {verify_exit} -eq 0 ] || exit {verify_exit}
  printf 'verified-body\n'
  exit 0
fi
if [ "$1" = "x509" ]; then
  printf '%s\n' 'alice@example.org' 'subject=CN = Alice Smith, O = Example'
  exit 0
fi
exit 2
"#,
                decrypted = decrypted.display(),
                seen = seen.display(),
                identity_mode = dir.join("identity-dir-mode").display(),
                ca_seen = dir.join("ca-seen").display(),
                signer_dir = dir.join("signer-dir").display(),
                signer_mode = dir.join("signer-mode").display(),
                signer_dir_mode = dir.join("signer-dir-mode").display(),
            ),
        )
    }

    /// A complete encrypted-message configuration with working fake tools.
    fn encrypted_cfg(dir: &Path, decrypted: &Path, decrypt_exit: u8, seen: &Path) -> SmimeConfig {
        let mut cfg = base_cfg(dir);
        cfg.certutil = fake_certutil_with_alice(dir);
        cfg.pk12util = fake_pk12util(dir);
        cfg.openssl = fake_openssl_all(dir, decrypted, decrypt_exit, 0, seen);
        cfg
    }

    fn write_decrypted(dir: &Path, bytes: &[u8]) -> std::path::PathBuf {
        let path = dir.join("decrypted.eml");
        fs::write(&path, bytes).expect("write decrypted fixture");
        path
    }

    fn temp_root_is_empty(root: &Path) -> bool {
        fs::read_dir(root).expect("read temp root").next().is_none()
    }

    #[test]
    fn plain_mail_passes_through_with_default_facts() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let cfg = base_cfg(dir.path());

        let prepared = prepare_in(PLAIN, &cfg, "work", root.path());

        assert_eq!(prepared.content, PLAIN, "plain content is untouched");
        assert_eq!(prepared.facts, SmimeFacts::default());
        assert!(prepared.events.is_empty(), "no S/MIME work, no events");
        assert_eq!(
            prepared.outer_message_id.as_deref(),
            Some("smime-plain-001@example.org")
        );
        assert_eq!(
            passthrough(PLAIN),
            Prepared {
                content: PLAIN.to_vec(),
                outer_message_id: Some("smime-plain-001@example.org".to_owned()),
                facts: SmimeFacts::default(),
                events: Vec::new(),
            }
        );
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn private_tempdir_builder_creates_0700() {
        let dir = private_tempdir_builder("krantz-smime-test-")
            .tempdir()
            .expect("temp dir");
        assert_eq!(mode_of(dir.path()), 0o700, "S/MIME temp dirs must be 0700");
    }

    #[test]
    fn decrypted_mail_replaces_content_and_sets_ok() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let decrypted = write_decrypted(dir.path(), INNER.as_bytes());
        let cfg = encrypted_cfg(dir.path(), &decrypted, 0, &dir.path().join("identity-dir"));

        let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

        assert_eq!(prepared.content, INNER.as_bytes());
        assert!(prepared.facts.encrypted);
        assert_eq!(prepared.facts.decryption, SmimeDecryption::Ok);
        assert_eq!(prepared.facts.error, None);
        assert_eq!(prepared.events.len(), 1, "one decrypt event");
        assert_eq!(prepared.events[0].kind, "decrypt");
        assert_eq!(prepared.events[0].result, "ok");
        assert_eq!(prepared.events[0].error, None);
        assert_eq!(
            fs::read_to_string(dir.path().join("identity-dir-mode")).expect("identity dir mode"),
            "700",
            "the identity (key) directory must be 0700"
        );
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn failed_decryption_keeps_raw_and_records_error() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let decrypted = write_decrypted(dir.path(), INNER.as_bytes());
        let cfg = encrypted_cfg(dir.path(), &decrypted, 1, &dir.path().join("identity-dir"));

        let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

        assert_eq!(prepared.content, ENVELOPED, "raw envelope is kept");
        assert!(prepared.facts.encrypted);
        assert_eq!(prepared.facts.decryption, SmimeDecryption::Failed);
        assert_eq!(prepared.facts.error.as_deref(), Some("decrypt_failed"));
        assert_eq!(prepared.events.len(), 1);
        assert_eq!(prepared.events[0].kind, "decrypt");
        assert_eq!(prepared.events[0].result, "failed");
        assert_eq!(prepared.events[0].error.as_deref(), Some("decrypt_failed"));
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn signed_and_trusted_sets_facts() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let ca = dir.path().join("trust.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----\n",
        )
        .expect("write CA bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = ca.to_string_lossy().into_owned();
        cfg.openssl = fake_openssl_all(
            dir.path(),
            &dir.path().join("unused"),
            1,
            0,
            &dir.path().join("identity-dir"),
        );

        let prepared = prepare_in(SIGNED, &cfg, "work", root.path());

        assert_eq!(prepared.content, b"verified-body\n");
        assert!(prepared.facts.signed);
        assert_eq!(prepared.facts.signature, SmimeSignature::Valid);
        assert_eq!(prepared.facts.trust, SmimeTrust::Trusted);
        assert_eq!(
            prepared.facts.signer.as_deref(),
            Some("Alice Smith <alice@example.org>")
        );
        assert_eq!(prepared.facts.error, None);
        assert_eq!(prepared.events.len(), 1);
        assert_eq!(prepared.events[0].kind, "verify");
        assert_eq!(prepared.events[0].result, "valid");
        assert_eq!(prepared.events[0].trust, Some(SmimeTrust::Trusted));
        assert_eq!(
            prepared.events[0].signer.as_deref(),
            Some("Alice Smith <alice@example.org>")
        );
        assert_eq!(calls_like(dir.path(), "smime", "-verify"), 1);
        assert_eq!(
            fs::read_to_string(dir.path().join("ca-seen")).expect("the fake tool saw the CA file"),
            "-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----\n",
            "-CAfile must reach openssl with the bundle contents"
        );
        let signer_dir =
            fs::read_to_string(dir.path().join("signer-dir")).expect("signer dir recorded");
        assert!(
            Path::new(signer_dir.trim()).starts_with(root.path()),
            "signer.pem must live under prepare_in's temp root, got {signer_dir}"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("signer-mode")).expect("signer mode recorded"),
            "600",
            "signer.pem must be 0600"
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("signer-dir-mode")).expect("signer dir mode"),
            "700",
            "the signer directory must be 0700"
        );
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn signed_and_untrusted_sets_untrusted() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let ca = dir.path().join("trust.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----\n",
        )
        .expect("write CA bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = ca.to_string_lossy().into_owned();
        cfg.openssl = fake_openssl_all(
            dir.path(),
            &dir.path().join("unused"),
            1,
            1,
            &dir.path().join("identity-dir"),
        );

        let prepared = prepare_in(SIGNED, &cfg, "work", root.path());

        assert_eq!(
            prepared.content, SIGNED,
            "a bad signature keeps the raw message for extraction"
        );
        assert!(prepared.facts.signed);
        assert_eq!(prepared.facts.signature, SmimeSignature::Invalid);
        assert_eq!(prepared.facts.trust, SmimeTrust::Untrusted);
        assert_eq!(prepared.events[0].kind, "verify");
        assert_eq!(prepared.events[0].result, "invalid");
        assert_eq!(prepared.events[0].trust, Some(SmimeTrust::Untrusted));
        assert!(
            dir.path().join("ca-seen").exists(),
            "-CAfile must reach the failing verify as well"
        );
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn signed_without_ca_is_unknown() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let mut cfg = base_cfg(dir.path());
        cfg.certutil = fake_certutil_empty(dir.path());
        cfg.openssl = fake_openssl_all(
            dir.path(),
            &dir.path().join("unused"),
            1,
            0,
            &dir.path().join("identity-dir"),
        );

        let prepared = prepare_in(SIGNED, &cfg, "work", root.path());

        assert_eq!(prepared.content, b"verified-body\n");
        assert!(prepared.facts.signed);
        assert_eq!(prepared.facts.signature, SmimeSignature::Valid);
        assert_eq!(
            prepared.facts.trust,
            SmimeTrust::Unknown,
            "cryptographic-only verification (design §4)"
        );
        assert_eq!(prepared.events[0].trust, Some(SmimeTrust::Unknown));
    }

    #[test]
    fn nested_envelope_errors() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let decrypted = write_decrypted(dir.path(), ENVELOPED);
        let cfg = encrypted_cfg(dir.path(), &decrypted, 0, &dir.path().join("identity-dir"));

        let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

        assert_eq!(prepared.facts.error.as_deref(), Some("nested"));
        assert_eq!(
            prepared.content, ENVELOPED,
            "a nested envelope is not parsed as the body"
        );
        assert_eq!(prepared.facts.decryption, SmimeDecryption::Ok);
        assert_eq!(
            calls_like(dir.path(), "smime", "-decrypt"),
            1,
            "only the outer envelope is decrypted"
        );
        assert_eq!(calls_like(dir.path(), "smime", "-verify"), 0);
        assert_eq!(prepared.events.len(), 1);
        assert_eq!(prepared.events[0].kind, "decrypt");
        assert_eq!(prepared.events[0].result, "nested");
        assert_eq!(prepared.events[0].error.as_deref(), Some("nested"));
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn signed_inside_encrypted_is_verified_once() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let decrypted = write_decrypted(dir.path(), SIGNED);
        let cfg = encrypted_cfg(dir.path(), &decrypted, 0, &dir.path().join("identity-dir"));

        let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

        assert_eq!(prepared.content, b"verified-body\n");
        assert_eq!(prepared.facts.decryption, SmimeDecryption::Ok);
        assert!(prepared.facts.signed);
        assert_eq!(prepared.facts.signature, SmimeSignature::Valid);
        assert_eq!(prepared.facts.error, None);
        assert_eq!(
            calls_like(dir.path(), "smime", "-verify"),
            1,
            "exactly one verification layer"
        );
        assert_eq!(prepared.events.len(), 2, "decrypt then verify");
        assert_eq!(prepared.events[0].kind, "decrypt");
        assert_eq!(prepared.events[1].kind, "verify");
    }

    #[test]
    fn disabled_smime_never_invokes_tools() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let sentinel = dir.path().join("tool-ran");
        let touch = format!("touch '{}'", sentinel.display());
        let mut cfg = base_cfg(dir.path());
        cfg.enabled = false;
        cfg.openssl = script(dir.path(), "openssl", &touch);
        cfg.certutil = script(dir.path(), "certutil", &touch);
        cfg.pk12util = script(dir.path(), "pk12util", &touch);

        let prepared = prepare(ENVELOPED, &cfg, "work");

        assert_eq!(prepared.content, ENVELOPED);
        assert_eq!(prepared.facts, SmimeFacts::default());
        assert!(prepared.events.is_empty());
        assert!(!sentinel.exists(), "disabled S/MIME must not run a tool");
    }

    #[test]
    fn bad_password_maps_to_bad_password() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let decrypted = write_decrypted(dir.path(), INNER.as_bytes());
        let mut cfg = encrypted_cfg(dir.path(), &decrypted, 0, &dir.path().join("identity-dir"));
        cfg.pk12util = script(
            dir.path(),
            "pk12util",
            "printf 'pk12util: SEC_ERROR_BAD_PASSWORD: bad password\\n' >&2\nexit 1",
        );

        let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

        assert_eq!(prepared.facts.error.as_deref(), Some("bad_password"));
        assert_eq!(prepared.facts.decryption, SmimeDecryption::Failed);
        assert_eq!(prepared.content, ENVELOPED);
        assert_eq!(prepared.events.len(), 1);
        assert_eq!(prepared.events[0].kind, "decrypt");
        assert_eq!(prepared.events[0].result, "failed");
        assert_eq!(prepared.events[0].error.as_deref(), Some("bad_password"));
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn generic_export_failure_maps_to_identity_export() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let decrypted = write_decrypted(dir.path(), INNER.as_bytes());
        let mut cfg = encrypted_cfg(dir.path(), &decrypted, 0, &dir.path().join("identity-dir"));
        cfg.pk12util = script(
            dir.path(),
            "pk12util",
            "printf 'pk12util: export failed for another reason\\n' >&2\nexit 1",
        );

        let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

        assert_eq!(prepared.facts.error.as_deref(), Some("identity_export"));
        assert_eq!(prepared.facts.decryption, SmimeDecryption::Failed);
        assert_eq!(prepared.content, ENVELOPED);
        assert_eq!(prepared.events[0].error.as_deref(), Some("identity_export"));
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn verification_tool_failure_is_unknown_not_invalid() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let ca = dir.path().join("trust.pem");
        fs::write(
            &ca,
            "-----BEGIN CERTIFICATE-----\nCA-DATA\n-----END CERTIFICATE-----\n",
        )
        .expect("write CA bundle");
        let mut cfg = base_cfg(dir.path());
        cfg.trusted_ca_file = ca.to_string_lossy().into_owned();
        cfg.openssl = dir
            .path()
            .join("missing-openssl")
            .to_string_lossy()
            .into_owned();

        let prepared = prepare_in(SIGNED, &cfg, "work", root.path());

        assert_eq!(prepared.content, SIGNED);
        assert_eq!(prepared.facts.signature, SmimeSignature::Unknown);
        assert_eq!(prepared.facts.trust, SmimeTrust::Unknown);
        assert_eq!(prepared.facts.error.as_deref(), Some("verify_failed"));
        assert_eq!(prepared.events[0].kind, "verify");
        assert_eq!(prepared.events[0].result, "unknown");
        assert!(temp_root_is_empty(root.path()));
    }

    #[test]
    fn temp_directory_is_removed_on_success_and_error() {
        let _lock = lock();
        for (decrypt_exit, label) in [(0u8, "success"), (1u8, "error")] {
            let dir = tempfile::tempdir().expect("temp dir");
            let root = tempfile::tempdir().expect("temp root");
            let decrypted = write_decrypted(dir.path(), INNER.as_bytes());
            let seen = dir.path().join("identity-dir");
            let cfg = encrypted_cfg(dir.path(), &decrypted, decrypt_exit, &seen);

            let prepared = prepare_in(ENVELOPED, &cfg, "work", root.path());

            assert!(
                temp_root_is_empty(root.path()),
                "{label}: prepare left a temp entry behind"
            );
            let identity_dir = fs::read_to_string(&seen)
                .unwrap_or_else(|err| panic!("{label}: identity export did not run: {err}"));
            assert!(
                !Path::new(identity_dir.trim()).exists(),
                "{label}: the identity directory {} was not removed",
                identity_dir.trim()
            );
            assert_eq!(
                prepared.facts.decryption,
                if decrypt_exit == 0 {
                    SmimeDecryption::Ok
                } else {
                    SmimeDecryption::Failed
                },
                "{label}"
            );
        }
    }

    #[test]
    fn outer_message_id_is_preserved() {
        let _lock = lock();
        let dir = tempfile::tempdir().expect("temp dir");
        let root = tempfile::tempdir().expect("temp root");
        let raw = b"From: Alice <alice@example.org>\r\n\
            Message-ID: <outer@example.org>\r\n\
            Content-Type: application/pkcs7-mime; smime-type=enveloped-data\r\n\
            \r\n\
            ENVELOPE\r\n";
        let decrypted = write_decrypted(dir.path(), INNER.as_bytes());
        let cfg = encrypted_cfg(dir.path(), &decrypted, 0, &dir.path().join("identity-dir"));

        let prepared = prepare_in(raw, &cfg, "work", root.path());

        assert_eq!(
            prepared.outer_message_id.as_deref(),
            Some("outer@example.org"),
            "dedupe uses the outer Message-ID, not the decrypted inner one"
        );
        assert!(
            prepared
                .content
                .windows(b"<inner@example.org>".len())
                .any(|window| window == b"<inner@example.org>"),
            "the inner Message-ID belongs to the extracted content"
        );
    }
}
