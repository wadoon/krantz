//! Real `openssl smime` round trips (design §5, §10).
//!
//! The fake-tool unit tests pin argv and failure mapping; this file proves the
//! same code drives the real S/MIME implementation: it generates a throwaway
//! self-signed key pair in a `TempDir`, signs and encrypts a small message with
//! the real `openssl`, and exercises [`krantz::smime::verify`] and
//! [`krantz::smime::decrypt`] on the result.
//!
//! No key material or plaintext is printed. When `openssl` is not available the
//! tests print a note and pass, so a checkout without the tool still builds and
//! tests; CI (ubuntu-latest) always has it and therefore always runs them.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Once;

use krantz::config::SmimeConfig;
use krantz::smime::{Envelope, VerifyError, decrypt, detect, verify, version};

/// The marker the tests look for in the round-tripped body.
const BODY: &str = "hello smime";

/// Print the skip reason once even though four tests ask for a fixture.
static SKIP_NOTE: Once = Once::new();

/// A throwaway key pair written inside the fixture's `TempDir`.
struct Pair {
    key: PathBuf,
    cert: PathBuf,
}

/// A private `TempDir`, the S/MIME config pointing at the real tool, and the
/// helpers that generate messages with it.
struct Fixture {
    dir: tempfile::TempDir,
    program: String,
    cfg: SmimeConfig,
}

impl Fixture {
    /// Build the fixture, or print a skip note when `openssl` cannot run.
    fn new() -> Option<Self> {
        let program = env::var("KRANTZ_TEST_OPENSSL").unwrap_or_else(|_| String::from("openssl"));
        let dir = tempfile::tempdir().expect("create the S/MIME test directory");
        let cfg = SmimeConfig {
            enabled: true,
            // Never touched: decrypt/verify receive an already-prepared
            // identity PEM, so the NSS bridge is not exercised here.
            nss_db: path(&dir.path().join("nssdb")).to_owned(),
            identity: "krantz@example.org".to_owned(),
            password_cmd: Vec::new(),
            openssl: program.clone(),
            certutil: String::from("certutil"),
            pk12util: String::from("pk12util"),
            openssl_timeout_seconds: 30,
            trusted_ca_file: String::new(),
            queue_dangerous_on_bad_signature: true,
        };
        match version(&cfg) {
            Ok(_) => Some(Self { dir, program, cfg }),
            Err(err) => {
                SKIP_NOTE.call_once(|| {
                    eprintln!("skipping the real OpenSSL S/MIME tests: {err}");
                });
                None
            }
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn program(&self) -> &str {
        &self.program
    }

    /// A fresh RSA key + self-signed certificate, valid for one day.
    fn pair(&self, stem: &str) -> Pair {
        let key = self.path(&format!("{stem}-key.pem"));
        let cert = self.path(&format!("{stem}-cert.pem"));
        run(
            self.program(),
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                path(&key),
                "-out",
                path(&cert),
                "-subj",
                "/CN=krantz test",
                "-days",
                "1",
            ],
        );
        Pair { key, cert }
    }

    /// The combined key+cert PEM the NSS bridge hands to `smime::decrypt`.
    fn identity_pem(&self, stem: &str, pair: &Pair) -> PathBuf {
        let path = self.path(&format!("{stem}-identity.pem"));
        let mut bytes = fs::read(&pair.key).expect("read the throwaway key");
        bytes.extend_from_slice(&fs::read(&pair.cert).expect("read the throwaway certificate"));
        fs::write(&path, bytes).expect("write the combined identity PEM");
        path
    }

    /// A small plain-text RFC 822 message with a `Message-ID`.
    fn plain(&self, stem: &str) -> PathBuf {
        let path = self.path(&format!("{stem}.eml"));
        let message = format!(
            "From: alice@example.org\r\n\
             To: bob@example.org\r\n\
             Subject: krantz S/MIME test\r\n\
             Message-ID: <{stem}@example.org>\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: text/plain; charset=us-ascii\r\n\
             \r\n\
             {BODY}\r\n"
        );
        fs::write(&path, message).expect("write the plain test message");
        path
    }

    /// Sign `plain` detached with the throwaway key, returning the raw message.
    fn sign(&self, plain: &Path, pair: &Pair, stem: &str) -> Vec<u8> {
        let signed = self.path(&format!("{stem}-signed.eml"));
        run(
            self.program(),
            &[
                "smime",
                "-sign",
                "-md",
                "sha256",
                "-in",
                path(plain),
                "-signer",
                path(&pair.cert),
                "-inkey",
                path(&pair.key),
                "-out",
                path(&signed),
            ],
        );
        fs::read(&signed).expect("read the signed message")
    }

    /// Encrypt `plain` to `cert`, returning the raw enveloped message.
    fn encrypt(&self, plain: &Path, cert: &Path, stem: &str) -> Vec<u8> {
        let encrypted = self.path(&format!("{stem}-encrypted.eml"));
        run(
            self.program(),
            &[
                "smime",
                "-encrypt",
                "-aes-256-cbc",
                "-in",
                path(plain),
                "-out",
                path(&encrypted),
                path(cert),
            ],
        );
        fs::read(&encrypted).expect("read the encrypted message")
    }
}

/// Run the real tool; a failure names argv and stderr, which never carry keys.
fn run(program: &str, args: &[&str]) {
    let output = Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|err| panic!("could not run {program}: {err}"));
    if !output.status.success() {
        panic!(
            "{program} {args:?} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn path(path: &Path) -> &str {
    path.to_str().expect("temporary path is not valid UTF-8")
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Replace the first occurrence, keeping the message otherwise intact.
fn replace_once(haystack: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let start = haystack
        .windows(from.len())
        .position(|window| window == from)
        .expect("the fixture body must appear in the signed message");
    let mut out = Vec::with_capacity(haystack.len() - from.len() + to.len());
    out.extend_from_slice(&haystack[..start]);
    out.extend_from_slice(to);
    out.extend_from_slice(&haystack[start + from.len()..]);
    out
}

#[test]
fn signed_message_verifies_and_reports_the_signer() {
    let Some(fx) = Fixture::new() else {
        return;
    };
    let pair = fx.pair("signer");
    let plain = fx.plain("signed");
    let signed = fx.sign(&plain, &pair, "signed");
    assert_eq!(
        detect(&signed),
        Envelope::Signed,
        "the real signed message must be detected as S/MIME signed"
    );

    let out = verify(&signed, &fx.cfg, Some(&pair.cert)).expect("the real signature must verify");
    assert!(
        contains(&out.content, BODY.as_bytes()),
        "verified content must be the signed message body"
    );
    assert_eq!(
        out.signer.as_deref(),
        Some("krantz test"),
        "the signer subject must come from the real certificate"
    );

    // Without a trust bundle OpenSSL still checks the signature (`-noverify`).
    let untrusted = verify(&signed, &fx.cfg, None)
        .expect("cryptographic verification must succeed without a trust bundle");
    assert_eq!(
        untrusted.content, out.content,
        "the verified content must not depend on a trust bundle"
    );
    assert_eq!(untrusted.signer, out.signer);
}

#[test]
fn encrypted_message_decrypts_with_the_identity_pem() {
    let Some(fx) = Fixture::new() else {
        return;
    };
    let pair = fx.pair("recipient");
    let identity = fx.identity_pem("recipient", &pair);
    let plain = fx.plain("encrypted");
    let encrypted = fx.encrypt(&plain, &pair.cert, "encrypted");
    assert_eq!(
        detect(&encrypted),
        Envelope::Enveloped,
        "the real encrypted message must be detected as S/MIME enveloped"
    );
    assert!(
        contains(&encrypted, b"x-pkcs7-mime"),
        "openssl must produce an S/MIME enveloped message"
    );

    let out = decrypt(&encrypted, &fx.cfg, &identity).expect("the real message must decrypt");
    assert!(
        contains(&out, BODY.as_bytes()),
        "the decrypted content must contain the plaintext body"
    );
    assert!(
        contains(&out, b"Message-ID: <encrypted@example.org>"),
        "the decrypted content must be the original message"
    );
}

#[test]
fn tampered_signed_message_is_invalid() {
    let Some(fx) = Fixture::new() else {
        return;
    };
    let pair = fx.pair("tampered-signer");
    let plain = fx.plain("tampered");
    let signed = fx.sign(&plain, &pair, "tampered");
    let tampered = replace_once(&signed, BODY.as_bytes(), b"hello SMILE");

    let err = verify(&tampered, &fx.cfg, Some(&pair.cert))
        .expect_err("a modified signed message must not verify");
    assert!(
        matches!(err, VerifyError::InvalidSignature),
        "tampering must be an invalid signature, got {err:?}"
    );
    let text = err.to_string();
    assert!(
        !text.contains(BODY),
        "the error must not echo message content: {text}"
    );
}

#[test]
fn wrong_identity_cannot_decrypt() {
    let Some(fx) = Fixture::new() else {
        return;
    };
    let recipient = fx.pair("right-recipient");
    let other = fx.pair("wrong-recipient");
    let other_identity = fx.identity_pem("wrong-recipient", &other);
    let plain = fx.plain("wrong-identity");
    let encrypted = fx.encrypt(&plain, &recipient.cert, "wrong-identity");

    let err = decrypt(&encrypted, &fx.cfg, &other_identity)
        .expect_err("a different key must not decrypt the message");
    let text = format!("{err:#}");
    assert!(
        text.contains("openssl") && text.contains("decrypt"),
        "the error must name the program and operation: {text}"
    );
    assert!(
        !text.contains(BODY) && !text.contains("PRIVATE KEY"),
        "the error must not leak content or key material: {text}"
    );
}
