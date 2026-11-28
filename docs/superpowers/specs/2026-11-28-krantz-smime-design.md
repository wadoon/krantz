# krantz — S/MIME Ingest Design

Status: draft, awaiting review
Date: 2026-11-28
Depends on: the merged krantz MVP (`src/extract.rs`, `src/model.rs`, `src/policy.rs`, `src/audit.rs`)
Followed by: project journals, then the setup wizard

## 1. Goal

Accept S/MIME mail from IMAP:

- decrypt `application/pkcs7-mime` (enveloped-data) messages so classification
  and journaling see the real body, attachments, invites, and links;
- verify `multipart/signed` messages and record the signer and trust result;
- expose both as facts to classification, policy, and the journal;
- never let a bad signature silently trigger a destructive action.

Out of scope: signing or encrypting outgoing mail (krantz never sends mail),
nested S/MIME beyond one layer, PGP, and certificate management UI.

## 2. Configuration

Per account, because an identity belongs to a mailbox:

```toml
[account.work.smime]
enabled = true
nss_db = "~/.pki/nssdb"           # NSS shared DB used by Evolution/GNOME
identity = "me@example.org"       # exact nickname, or the email in the cert
password_cmd = ["secret-tool", "lookup", "service", "krantz", "nss", "work"]
openssl = "openssl"               # absolute path or PATH-resolved
certutil = "certutil"             # NSS tools; absolute paths make tests hermetic
pk12util = "pk12util"
openssl_timeout_seconds = 30
queue_dangerous_on_bad_signature = true
trusted_ca_file = ""              # optional PEM bundle; empty = derive from NSS
```

Rules:

- `nss_db` must exist and contain a cert whose nickname or email matches
  `identity` exactly once. Zero matches or several matches is a config error.
- `password_cmd` is the NSS DB password (empty output means no password).
  It is never written to argv or logs. The transient PKCS#12 password is
  generated per call.
- `openssl` must be a real executable; a relative name is resolved once at
  startup and the resolved path is logged at `debug`.
- `trusted_ca_file`, when set, is used instead of NSS trust flags.
- Files the process writes are `0600` inside a `0700` directory.

## 3. Detection

Detection happens on the raw RFC 822 bytes before the normal extractor runs.
A small header scan reads the top-level `Content-Type`:

- `application/pkcs7-mime` with `smime-type=enveloped-data` (or `signed-data`,
  which wraps a signature) -> encrypted path;
- `multipart/signed` with a second part of `application/pkcs7-signature` or
  `application/x-pkcs7-signature` -> signed path;
- anything else -> no S/MIME.

The scan is bounded (first 64 KiB of headers) and tolerant of folded headers.
A malformed S/MIME structure is not a crash: it yields
`smime.error = "unrecognized"` and the normal extractor runs on the raw bytes.

## 4. NSS identity bridge

GNOME/Evolution keep S/MIME keys and certs in the NSS shared DB. OpenSSL
cannot read NSS directly, so one bounded bridge runs per message:

1. `certutil -L -d sql:<db>` lists nicknames; resolve `identity`.
2. `certutil -L -d sql:<db> -n <nick> -a` exports the cert as PEM.
3. `pk12util -o <tmp>/identity.p12 -n <nick> -d sql:<db> -w <p12pass>`
   exports the key + cert. The NSS DB password is supplied through a
   `0600` password file (or an inherited fd), never argv.
4. `openssl pkcs12 -in identity.p12 -nodes -passin file:<p12pass> -out
   identity.pem` produces a combined key+cert PEM.
5. The temp directory is removed immediately after the OpenSSL call.

The PKCS#12 password is random per invocation (16 bytes hex). Temp paths are
inside `tempfile::TempDir` with `0700`; files are created `0600`. A failure at
any step is an S/MIME error, not a daemon crash; the message still exists.

Trusted signer certs:

- if `trusted_ca_file` is set, use it;
- otherwise run `certutil -L -d sql:<db>` and export certs whose email trust
  column contains `C` or `c` into a transient PEM bundle;
- if no trusted certs are found, verification is cryptographic only and
  `trust = "unknown"`.

NSS tools (`certutil`, `pk12util`) are required only when `smime.enabled`.
Missing tools fail `krantz check` with an actionable message.

## 5. Decrypt and verify

All external calls use the existing bounded-child helper: argv only, no shell,
`stdin`/`stdout` pipes, 30 s timeout, process-group kill, 4 KiB stderr cap,
output capped (e.g. 8 MiB) before parsing. No temp message files.

**Encrypted**

```
openssl smime -decrypt -inform SMIME -in - \
  -inkey identity.pem -recip cert.pem
```

Raw message bytes go to stdin; decrypted MIME comes back on stdout. Then:

- if the decrypted bytes are themselves S/MIME (`multipart/signed` or
  `pkcs7-mime`), do one more layer only if it is a signature; deeper nesting
  yields `smime.error = "nested"` and routes to review;
- otherwise parse the decrypted bytes as the message (inner headers, body,
  attachments, invites, links);
- keep the IMAP `MessageRef` (folder/UID/UIDVALIDITY) from the outer message
  and the outer `Message-ID` when present; fall back to the inner one.

**Signed**

```
openssl smime -verify -inform SMIME -in - -CAfile <bundle> \
  -signer <tmp>/signer.pem -out /dev/stdout
```

- success: stdout is the verified content; parse it as the message; read
  `signer.pem` for the signer subject/email;
- `-noverify` is used when no trust bundle exists, then `trust = "unknown"`;
- failure: the signature is `invalid`; parse the original multipart/signed
  content with the normal extractor so the body is still available, but mark
  the signature invalid. No content is trusted for policy purposes.

**Facts**

`Extracted` gains:

```rust
pub struct SmimeFacts {
    pub encrypted: bool,
    pub decryption: SmimeDecryption,   // NotApplicable | Ok | Failed
    pub signed: bool,
    pub signer: Option<String>,        // "Alice <alice@example.org>" or CN
    pub signature: SmimeSignature,     // None | Valid | Invalid | Unknown
    pub trust: SmimeTrust,             // NotApplicable | Trusted | Untrusted | Unknown
    pub error: Option<String>,         // "no_identity" | "bad_password" | "nested" | ...
}
```

The classifier never emits these fields; only the extractor sets them. They
are passed to the journal prompt as read-only facts.

## 6. Policy

- `decryption = Failed` -> the body is unavailable: force the default
  category, queue every non-notify action, notify once with
  "encrypted mail could not be decrypted".
- `signature = Invalid` -> dangerous actions are queued when
  `queue_dangerous_on_bad_signature` is true (default).
- `signed && trust != Trusted` -> also queues dangerous actions by default.
  Ordinary notify/move actions still run.
- `queue_dangerous_on_bad_signature = false` restores the normal gate; the
  facts are still audited and shown in `why`.
- The hard floor remains: even a trusted signature cannot put
  `imap.trash`/`imap.seen`/`calendar.create_event` into `auto` without the
  category's `allow_dangerous_auto`.

## 7. Audit and observability

`audit.jsonl` records, with no content or key material:

```json
{"ts":"…","kind":"smime.decrypt","account":"work","uid":42,"message_id_hash":"…",
 "encrypted":true,"result":"ok","duration_ms":120}
{"ts":"…","kind":"smime.verify","account":"work","uid":42,"message_id_hash":"…",
 "signature":"valid","trust":"trusted","signer":"alice@example.org"}
```

`Extracted.smime` is included in `krantz why` and in the journal facts.
Notifications only for decryption failure, invalid signature, and unexpected
S/MIME errors; one per hour per account while degraded.

## 8. `krantz check`

Add a per-account S/MIME probe when enabled:

- `openssl version` succeeds; resolved path reported;
- `certutil -H` and `pk12util -H` succeed;
- `nss_db` exists and is readable;
- the identity resolves to exactly one cert; the private key exists
  (`certutil -K` with the DB password, or an explicit "key not verified"
  warning if the tools cannot list keys);
- if `trusted_ca_file` is set, it parses as PEM.

`check` never decrypts a message and never prints a password or key.

## 9. Security and limits

- No shell; argv and stdin/stdout only. `openssl` runs with a timeout and a
  killed process group, like `pdftotext`.
- The private key exists only in a transient `0700` directory for the duration
  of one OpenSSL call; the directory is dropped on every path, including
  errors. A `memfd`/inherited-fd path is a later hardening, not v1.
- No network access is added. Certificate chains are not fetched.
- The 1 MiB `max_message_bytes` cap applies before any S/MIME work; a larger
  message is a permanent failure, as today.
- A hostile certificate or signature is parsed by OpenSSL in a subprocess, not
  by the daemon.
- Signer identity is display data only; policy uses the enum result, never a
  string match on the subject.
- S/MIME facts and errors never contain decrypted bodies.

## 10. Testing

Unit:

- top-level detection: enveloped, signed, signed+encrypted envelope, plain;
- header folding and malformed content types;
- facts mapping (valid/invalid/untrusted/unknown/failed);
- policy matrix: invalid/untrusted + dangerous vs safe actions;
- NSS command construction with fake `certutil`/`pk12util`/`openssl` scripts
  on PATH; password file mode; temp dir cleanup on success and failure;
- config validation (missing DB, ambiguous identity, no key, bad CA file).

Integration (committed throwaway fixtures, skipped if `openssl` is absent):

- a signed message verifies and the body reaches extraction;
- a tampered signed message marks `invalid` and still yields a body;
- an encrypted message decrypts with a test identity;
- an encrypted message with the wrong identity yields `Failed` and
  `needs_review`;
- a nested signed-inside-encrypted message routes to review.

## 11. Milestones

- **M0** config types, detection, `SmimeFacts`, audit events, `check` probes.
- **M1** bounded NSS bridge and `openssl smime` decrypt/verify; temp lifecycle.
- **M2** extraction integration (inner parse, attachments, invites, links) and
  policy gate.
- **M3** journal/`why` surfacing, notifications, docs, failure paths.
- **M4** fixtures, fake-tool tests, live `#[ignore]` test with a real NSS DB.

## 12. Decisions

- Bounded `openssl smime` CLI over an in-process Rust crypto crate: no new Rust
  dependency, crypto parsing outside the daemon, consistent with `pdftotext`.
- NSS tools bridge over PKCS#11: works with the store Evolution/GNOME already
  populates; the transient PKCS#12 is the documented cost.
- One identity per account; one S/MIME layer; no outgoing signing.
- Bad or untrusted signatures queue dangerous actions, but do not block
  ordinary triage.
