# krantz — S/MIME Ingest Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Decrypt S/MIME enveloped mail and verify S/MIME signed mail before extraction, surface the result as facts, and queue dangerous actions when the signature is invalid or untrusted.

**Architecture:** A pre-extraction stage (`smime::prepare`) inspects the raw RFC 822 bytes, optionally uses the NSS identity bridge (`certutil`/`pk12util`) to export the account's key+cert, and calls the system `openssl smime` through a generic bounded-child runner. The decrypted or verified MIME bytes are then parsed by the existing extractor. Facts flow into `Extracted`, policy, queue items, `why`, and audit. The daemon stays single-threaded; OpenSSL is a subprocess.

**Tech Stack:** Rust 2024, existing `tempfile`, `serde`, `sha2`, `libc`; system `openssl`, `certutil`, `pk12util`; no new Rust dependencies.

**Spec:** `docs/superpowers/specs/2026-11-28-krantz-smime-design.md`

## Global Constraints

- No new Rust dependencies.
- No shell. Every external program runs via `Command::new`, argv only, with a timeout, a killed process group, capped stdout/stderr, and no secret in argv.
- One identity per account; one S/MIME layer; no outgoing signing or encryption; no nested S/MIME beyond encrypted→signed.
- The classifier never emits S/MIME fields; only Krantz sets them.
- A decryption failure routes to `needs_review`; an invalid or untrusted signature queues dangerous actions (`imap.trash`, `imap.seen`, `calendar.create_event`) by default.
- Never log or audit bodies, keys, passwords, decrypted content, or signer certificates.
- Private key material exists only in a transient `0700` directory, files `0600`, removed on every path.
- Existing behavior (polling, dedupe, policy, journal) must stay green.
- Every task ends with `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and a commit.

## Review Focus

1. **Malformed or hostile S/MIME structure.** Folded/garbage `Content-Type`, truncated PKCS#7, `multipart/signed` without a signature part: no panic, no infinite retry; `smime.error` and normal extraction.
2. **Wrong or missing identity.** NSS DB absent, identity ambiguous, key missing, wrong password, wrong recipient: `decryption = Failed`, default category, queued actions, one notification.
3. **Invalid signature with a dangerous action.** A tampered signed mail whose category declares `imap.trash` under `auto` must be queued, even with `allow_dangerous_auto = true`.
4. **Nested layers.** Encrypted-inside-signed and signed-inside-encrypted: one supported layer; deeper nesting yields `error = "nested"` and review, not a second decrypt loop.
5. **Key/password leakage.** No key path, password, p12 bytes, or decrypted body in logs, audit, `Debug`, argv, or error text; temp directory removed after success and failure.

---

### Task 1: S/MIME configuration

**Files:**
- Modify: `src/config.rs`
- Test: inline `src/config.rs` tests; `testdata/config/full.toml` (add an S/MIME block)

**Interfaces:**
- Consumes: `AccountConfig`, `TlsMode`, existing serde/toml patterns.
- Produces:
```rust
pub struct SmimeConfig {
    pub enabled: bool,
    pub nss_db: String,
    pub identity: String,
    pub password_cmd: Vec<String>,
    pub openssl: String,
    pub certutil: String,
    pub pk12util: String,
    pub openssl_timeout_seconds: u64,
    pub trusted_ca_file: String,
    pub queue_dangerous_on_bad_signature: bool,
}
// AccountConfig gains:
#[serde(default)]
pub smime: Option<SmimeConfig>,
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn parses_smime_block() { /* full.toml [account.work.smime] -> enabled, identity, nss_db */ }
#[test] fn smime_defaults_are_safe() { /* queue_dangerous_on_bad_signature = true, timeout = 30, openssl = "openssl" */ }
#[test] fn rejects_smime_without_identity() { /* enabled = true, identity = "" -> validate Err */ }
#[test] fn rejects_smime_timeout_out_of_range() { /* 0 and 301 -> Err */ }
#[test] fn smime_is_optional() { /* account without [smime] -> None, old configs parse */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test config:: -v`.

- [ ] **Step 3: Implement**

Add `SmimeConfig` with `#[serde(deny_unknown_fields)]` and defaults: `enabled=false`, `nss_db="~/.pki/nssdb"`, `identity=""`, `password_cmd=[]`, `openssl="openssl"`, `certutil="certutil"`, `pk12util="pk12util"`, `openssl_timeout_seconds=30`, `trusted_ca_file=""`, `queue_dangerous_on_bad_signature=true`. Add `smime: Option<SmimeConfig>` to `AccountConfig`. In `validate`, when `enabled`: identity, nss_db, openssl, certutil, pk12util non-empty; timeout in `[1,300]`. Do not touch the filesystem in config validation. `SmimeConfig` may derive `Debug`; it holds commands, not the password itself.

- [ ] **Step 4: Run to verify pass** — `cargo test config:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add S/MIME configuration"`

---

### Task 2: Facts and message model

**Files:**
- Modify: `src/model.rs`, `src/store/queue.rs`, `src/pipeline.rs`, `src/policy.rs`
- Test: inline.

**Interfaces:**
- Consumes: `Extracted`, `PendingItem`, `ClassifiedMessage`, `PolicyCtx`.
- Produces:
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmimeDecryption { #[default] NotApplicable, Ok, Failed }
pub enum SmimeSignature { #[default] None, Valid, Invalid, Unknown }
pub enum SmimeTrust { #[default] NotApplicable, Trusted, Untrusted, Unknown }

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmimeFacts {
    pub encrypted: bool,
    pub decryption: SmimeDecryption,
    pub signed: bool,
    pub signer: Option<String>,
    pub signature: SmimeSignature,
    pub trust: SmimeTrust,
    pub error: Option<String>,
}

pub struct SmimeGate { pub bad_signature: bool, pub queue_dangerous: bool }
// Extracted:      #[serde(default)] pub smime: SmimeFacts,
// PendingItem:    #[serde(default)] pub smime: SmimeFacts,
// ClassifiedMessage: pub smime: SmimeFacts, pub smime_events: Vec<SmimeEvent>,
// PolicyCtx:      pub smime_gate: SmimeGate,
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn facts_round_trip_and_defaults() { /* {} -> not_applicable/none */ }
#[test] fn old_pending_item_without_smime_parses() { /* serde_json from a pre-S/MIME item */ }
#[test] fn policy_ctx_defaults_smime_gate_off() { /* SmimeGate::default() */ }
#[test] fn classified_message_carries_facts_and_events() { /* construct */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test model:: store::queue:: -v`.

- [ ] **Step 3: Implement**

Add the enums and `SmimeFacts` with `Default`; all new fields on existing structs get `#[serde(default)]` where they are persisted (`Extracted`, `PendingItem`) and are plain fields on `ClassifiedMessage`. `PolicyCtx` gains `smime_gate`; update every constructor with `..Default::default()` or an explicit value. Define `SmimeEvent` in this task:

```rust
pub struct SmimeEvent { pub kind: String, pub result: String, pub signer: Option<String>, pub trust: Option<SmimeTrust>, pub error: Option<String>, pub duration_ms: u64 }
```

- [ ] **Step 4: Run to verify pass** — `cargo test -v` and fix every `PolicyCtx`/`ClassifiedMessage` constructor.

- [ ] **Step 5: Commit** — `git commit -m "feat: add S/MIME facts to the message model"`

---

### Task 3: Bounded child runner

**Files:**
- Create: `src/bounded.rs`
- Modify: `src/lib.rs`
- Test: `tests/bounded.rs` or inline.

**Interfaces:**
- Consumes: `libc`, `std::process`.
- Produces:
```rust
pub struct Output { pub status: Option<i32>, pub stdout: Vec<u8>, pub stderr: String }
pub fn run(cmd: &mut std::process::Command, stdin: &[u8], timeout: std::time::Duration, max_stdout: usize) -> anyhow::Result<Output>;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn captures_stdin_to_stdout() { /* /bin/cat -> stdout == input */ }
#[test] fn times_out_and_kills_the_group() { /* /bin/sh -c "sleep 30" with 100ms -> Err, returns quickly */ }
#[test] fn caps_stdout() { /* yes of 1 MiB with cap 4096 -> len == 4096 */ }
#[test] fn background_grandchild_cannot_block_drain() { /* "( sleep 30 ) & exit 0" */ }
#[test] fn stderr_is_capped_and_text() { /* 100 KiB stderr */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test bounded:: -v`.

- [ ] **Step 3: Implement**

`CommandExt::process_group(0)` on Unix, `stdin/stdout/stderr` piped, writer thread for stdin, reader threads with a `max_stdout` cap, `try_wait` polling at 50 ms until the deadline, `kill(-pid, SIGKILL)` on timeout, then a 1 s drain grace, group kill, join. Reap the child. Return `Err` on timeout/signal/spawn with a message that names the program, never argv[1..]. No shell.

- [ ] **Step 4: Run to verify pass** — `cargo test bounded:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add bounded child process runner"`

---

### Task 4: S/MIME detection

**Files:**
- Create: `src/smime/mod.rs`, `src/smime/detect.rs`
- Create: `testdata/smime/{signed,enveloped,opaque-signed,plain}.eml`
- Modify: `src/lib.rs`
- Test: inline.

**Interfaces:**
- Consumes: raw bytes.
- Produces:
```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Envelope { None, Enveloped, Signed }

pub fn detect(raw: &[u8]) -> Envelope;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn plain_message_is_none() { /* text/plain */ }
#[test] fn enveloped_is_detected() { /* application/pkcs7-mime; smime-type=enveloped-data */ }
#[test] fn multipart_signed_is_detected() { /* multipart/signed; protocol=...-signature */ }
#[test] fn opaque_signed_data_is_detected() { /* pkcs7-mime; smime-type=signed-data */ }
#[test] fn folded_content_type_is_detected() { /* header folded across lines */ }
#[test] fn malformed_header_is_none_not_panic() { /* truncated garbage */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test smime::detect -v`.

- [ ] **Step 3: Implement**

Read up to 64 KiB, find the header/body separator (`\r\n\r\n` or `\n\n`), unfold header lines, parse the top-level `Content-Type` case-insensitively. `application/pkcs7-mime` with `smime-type=enveloped-data` (or no smime-type) -> `Enveloped`; `signed-data` -> `Signed`; `multipart/signed` -> `Signed`; `multipart/encrypted` (PGP) -> `None`; everything else -> `None`. No allocation proportional to the body.

- [ ] **Step 4: Run to verify pass** — `cargo test smime::detect -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: detect S/MIME envelopes"`

---

### Task 5: NSS identity bridge

**Files:**
- Create: `src/smime/nss.rs`
- Modify: `src/smime/mod.rs`
- Test: inline with fake `certutil`/`pk12util` scripts.

**Interfaces:**
- Consumes: `SmimeConfig`, `bounded::run`.
- Produces:
```rust
pub struct NssIdentity { pub nickname: String, pub cert_pem: Vec<u8> }
pub fn tool_version(cfg: &SmimeConfig) -> anyhow::Result<String>;       // certutil + pk12util present
pub fn resolve_identity(cfg: &SmimeConfig) -> anyhow::Result<NssIdentity>;
pub fn export_identity_pem(cfg: &SmimeConfig, id: &NssIdentity, dir: &Path) -> anyhow::Result<PathBuf>;
pub fn trusted_ca_bundle(cfg: &SmimeConfig) -> anyhow::Result<Option<Vec<u8>>>;
pub fn expand_path(s: &str) -> PathBuf; // "~/" -> $HOME
```

- [ ] **Step 1: Write failing tests** (fake scripts on absolute paths via `cfg.certutil` / `cfg.pk12util`)

```rust
#[test] fn identity_resolves_by_email() { /* certutil -L output with nick + email; assert nickname */ }
#[test] fn ambiguous_identity_is_an_error() { /* two matches -> Err naming identity */ }
#[test] fn missing_identity_is_an_error() { /* no match -> Err */ }
#[test] fn export_writes_0600_and_cleans_up() { /* fake pk12util + openssl; assert identity.pem mode and TempDir empty after */ }
#[test] fn trusted_bundle_exports_c_and_c_certs() { /* certutil -L trust flags -> PEM bundle */ }
#[test] fn no_trusted_certs_returns_none() { /* -> Ok(None) */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test smime::nss -v`.

- [ ] **Step 3: Implement**

- `tool_version`: run `<certutil> -H` and `<pk12util> -H` through `bounded::run` with a 5 s timeout; a missing binary is a clear error.
- `resolve_identity`: `certutil -L -d sql:<expanded db>`; parse nickname and the email in the subject/`(email)` column; match `cfg.identity` against nickname or email; exactly one.
- `export_identity_pem`: create `TempDir` (`0700`); write the NSS password from `password_cmd` to `db.pass` (`0600`); generate a random 16-byte p12 password and write `p12.pass` (`0600`); run `pk12util -o identity.p12 -n <nick> -d sql:<db> -k db.pass -w p12.pass`; run `<openssl> pkcs12 -in identity.p12 -nodes -passin file:p12.pass -out identity.pem`; set `0600`; return the path. The `TempDir` is kept alive by the caller (`prepare`) and dropped after the OpenSSL call.
- `trusted_ca_bundle`: if `trusted_ca_file` is non-empty, read it; else run `certutil -L -d sql:<db>` and for each line whose email trust column contains `C` or `c`, run `certutil -L -n <nick> -a` and concatenate PEM. No trusted certs -> `Ok(None)`.
- `expand_path` handles `~/` via `HOME`; absolute paths pass through.

All tool invocations use absolute paths from config or PATH resolution; errors name the tool, never the password, and never include stderr verbatim if it might contain a secret (truncate and redact).

- [ ] **Step 4: Run to verify pass** — `cargo test smime::nss -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: bridge the NSS S/MIME identity store"`

---

### Task 6: OpenSSL decrypt and verify

**Files:**
- Create: `src/smime/openssl.rs`
- Modify: `src/smime/mod.rs`
- Test: inline with a fake `openssl` script; real openssl in Task 13.

**Interfaces:**
- Consumes: `bounded::run`, `SmimeConfig`.
- Produces:
```rust
pub struct VerifyOutput { pub content: Vec<u8>, pub signer: Option<String> }
pub fn decrypt(raw: &[u8], cfg: &SmimeConfig, identity_pem: &Path) -> anyhow::Result<Vec<u8>>;
pub fn verify(raw: &[u8], cfg: &SmimeConfig, ca: Option<&Path>) -> anyhow::Result<VerifyOutput>;
```

- [ ] **Step 1: Write failing tests** (fake `openssl` records argv and emits canned output)

```rust
#[test] fn decrypt_uses_smime_decrypt_and_stdin() { /* argv contains "smime","-decrypt","-inform","SMIME"; stdout passthrough */ }
#[test] fn verify_uses_noverify_without_ca() { /* no CA -> "-noverify" */ }
#[test] fn verify_uses_cafile_with_trust() { /* Some(path) -> "-CAfile" */ }
#[test] fn verification_failure_is_an_error() { /* exit 1 -> Err, no stdout */ }
#[test] fn output_is_capped() { /* 100 MiB -> Err naming the cap */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test smime::openssl -v`.

- [ ] **Step 3: Implement**

- decrypt: `openssl smime -decrypt -inform SMIME -in - -inkey <identity.pem>` with raw stdin; the cert is in the identity PEM. Cap stdout at 8 MiB, timeout from config.
- verify: `openssl smime -verify -inform SMIME -in - -signer <tmp>/signer.pem`; add `-CAfile <path>` or `-noverify`. Signature failure (non-zero) is an `Err` with the status; stdout is the verified content on success.
- signer: parse `signer.pem` with `openssl x509 -noout -email -subject` (separate bounded call) or use the `openssl` crate? No new dep; a second CLI call is fine. Return `CN <email>` or subject.
- Never put paths with secrets in errors; the identity path is a temp generated path, safe.

- [ ] **Step 4: Run to verify pass** — `cargo test smime::openssl -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: decrypt and verify S/MIME with openssl"`

---

### Task 7: `smime::prepare` orchestrator

**Files:**
- Modify: `src/smime/mod.rs`
- Test: inline with fake tools + canned envelopes.

**Interfaces:**
- Consumes: `detect`, `nss`, `openssl`, `SmimeFacts`.
- Produces:
```rust
pub struct Prepared {
    pub content: Vec<u8>,
    pub outer_message_id: Option<String>,
    pub facts: SmimeFacts,
    pub events: Vec<SmimeEvent>,
}
pub fn prepare(raw: &[u8], cfg: &SmimeConfig, account: &str) -> Prepared;
pub fn passthrough(raw: &[u8]) -> Prepared;
pub(crate) fn prepare_in(raw: &[u8], cfg: &SmimeConfig, account: &str, temp_root: &Path) -> Prepared;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn plain_mail_passes_through_with_default_facts() { /* content == raw, facts default */ }
#[test] fn decrypted_mail_replaces_content_and_sets_ok() { /* fake tools -> facts.decryption == Ok */ }
#[test] fn failed_decryption_keeps_raw_and_records_error() { /* fake openssl exit 1 -> content == raw, Failed */ }
#[test] fn signed_and_trusted_sets_facts() { /* verify ok + CA -> Valid/Trusted, signer */ }
#[test] fn signed_and_untrusted_sets_untrusted() { /* no CA -> Unknown/Untrusted */ }
#[test] fn nested_envelope_errors() { /* decrypted content is multipart/signed -> verify once; second envelope -> error "nested" */ }
#[test] fn temp_directory_is_removed_on_success_and_error() { /* prepare_in temp_root empty after */ }
#[test] fn outer_message_id_is_preserved() { /* envelope has outer Message-ID, inner differs */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test smime::prepare -v`.

- [ ] **Step 3: Implement**

`prepare_in`:

1. `detect(raw)`.
2. `None`: content = raw, facts default, no events.
3. `Enveloped`: resolve identity; export PEM into a `TempDir` rooted at `temp_root`; `openssl::decrypt`; on error, facts `encrypted=true, decryption=Failed, error="decrypt_failed"` (distinguish `no_identity`, `ambiguous_identity`, `bad_password`, `nested`) and content = raw; on success, set `decryption=Ok`, content = plaintext, then `detect(plaintext)`: if `Signed`, do one `openssl::verify` on the plaintext (nested signed-inside-encrypted); if `Enveloped`, set `error="nested"`, content = raw.
4. `Signed`: build the CA bundle (trusted file or NSS). If a bundle exists, write it to `<tmp>/ca.pem` (`0600`) and pass `Some(path)` to `openssl::verify`; otherwise pass `None`. Success -> content = verified, facts `signed=true, signature=Valid, trust=Trusted|Unknown`, signer; failure -> content = raw, facts `signed=true, signature=Invalid` (or `Unknown` when OpenSSL could not decide).
5. Every event records `kind` (`decrypt`/`verify`), `result`, signer/trust, duration, error; no content.
6. `outer_message_id` from the top-level headers (same helper as detection) when present.
7. `prepare` uses `tempfile::TempDir::new()` and calls `prepare_in`.
8. `Prepared::passthrough(raw)` returns raw content, default facts, no events; used when S/MIME is disabled.

`prepare` must never return `Err`; configuration errors become facts with `error`, so one mail cannot abort a poll.

- [ ] **Step 4: Run to verify pass** — `cargo test smime::prepare -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: orchestrate S/MIME decrypt and verify"`

---

### Task 8: Pipeline integration

**Files:**
- Modify: `src/pipeline.rs`, `src/daemon.rs`, `src/cli/classify.rs`
- Test: inline.

**Interfaces:**
- Consumes: `smime::prepare`, `extract`, `ClassifiedMessage`.
- Produces: `ClassifiedMessage.smime` and `.smime_events` populated; `PendingItem.smime` populated; `classify --eml` uses `prepare` when an account is given.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn encrypted_mail_is_decrypted_before_extraction() { /* fake tools -> body contains plaintext */ }
#[test] fn decryption_failure_forces_default_and_queues_actions() { /* facts Failed -> category needs-review, all non-notify Queue */ }
#[test] fn signed_mail_keeps_category_but_carries_facts() { /* signature Valid -> normal plan, facts set */ }
#[test] fn outer_message_id_wins_over_inner_for_dedupe() { /* seen_key uses outer */ }
#[test] fn classify_eml_uses_account_smime() { /* cli::classify with --account */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test pipeline:: cli::classify -v`.

- [ ] **Step 3: Implement**

In `poll_folder`, after fetch:

```rust
let smime_cfg = acct.smime.as_ref().filter(|s| s.enabled);
let prepared = match smime_cfg {
    Some(cfg) => smime::prepare(&raw, cfg, account),
    None => smime::Prepared::passthrough(&raw),
};
let mut ex = extract::extract(&prepared.content, max_chars)?;
if let Some(id) = prepared.outer_message_id { ex.message_id = id; }
ex.smime = prepared.facts.clone();
```

After `classify` and ICS handling, if `prepared.facts.decryption == Failed`, force the default category/confidence 0, clear `facts.event`, set reason `"encrypted mail could not be decrypted"`, and queue every non-notify action (reuse `force_queue_non_notify`). If the signature is invalid or untrusted, set `PolicyCtx.smime_gate` when resolving. Carry `smime`/`smime_events` into `ClassifiedMessage`; daemon copies `smime` into `PendingItem`; `classify --eml` uses the same `prepare` when `--account` names an account with S/MIME enabled.

- [ ] **Step 4: Run to verify pass** — `cargo test pipeline:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: prepare S/MIME before extraction"`

---

### Task 9: Policy gate

**Files:**
- Modify: `src/policy.rs`, `src/daemon.rs`, `src/cli/classify.rs`
- Test: inline.

**Interfaces:**
- Consumes: `PolicyCtx.smime_gate`, `Action::is_dangerous`.
- Produces: dangerous auto actions become `Mode::Queue` when `smime_gate.queue_dangerous && smime_gate.bad_signature`, regardless of `allow_dangerous_auto`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn invalid_signature_queues_trash_even_when_opted_in() { /* allow_dangerous_auto=true + bad gate -> Queue */ }
#[test] fn invalid_signature_leaves_safe_actions_alone() { /* move/notify stay Auto */ }
#[test] fn good_signature_respects_opt_in() { /* gate off -> Auto */ }
#[test] fn gate_false_keeps_normal_policy() { /* queue_dangerous=false -> Auto */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test policy:: -v`.

- [ ] **Step 3: Implement**

In the `auto` walk, before the dangerous/opt-in check:

```rust
if action.is_dangerous() && ctx.smime_gate.queue_dangerous && ctx.smime_gate.bad_signature {
    Mode::Queue
} else if dangerous && !category.allow_dangerous_auto { Queue } else { Auto }
```

`bad_signature` is computed from facts: `signature == Invalid || (signed && trust != Trusted)`. The daemon sets `queue_dangerous` from the account's `smime.queue_dangerous_on_bad_signature`; `classify` sets it from the selected account.

- [ ] **Step 4: Run to verify pass** — `cargo test policy:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: gate dangerous actions on S/MIME trust"`

---

### Task 10: Audit, queue, and `why`

**Files:**
- Modify: `src/daemon.rs`, `src/cli/inspect.rs`, `src/store/queue.rs`
- Test: inline.

**Interfaces:**
- Consumes: `SmimeEvent`, `SmimeFacts`.
- Produces: `audit.jsonl` events `smime.decrypt`/`smime.verify`; `why` prints S/MIME facts; pending items carry `smime`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn daemon_logs_smime_events_without_content() { /* event has hash, signer, result; no body */ }
#[test] fn why_prints_smime_status() { /* output contains "signed: valid", "trust: untrusted" */ }
#[test] fn pending_item_round_trips_smime() { /* queue file with facts parses */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test daemon:: cli::inspect -v`.

- [ ] **Step 3: Implement**

For each `smime_events` entry, log:
```json
{"ts":"…","kind":"smime.decrypt"|"smime.verify","account":"…","folder":"…","uid":…,
 "message_id_hash":"…","result":"…","signer":"…","trust":"…","duration_ms":…,"error":"…"}
```
No body, no content. `why` prints a compact block: `smime: encrypted=ok signed=valid trust=trusted signer=…`. Pending items serialize `smime`.

- [ ] **Step 4: Run to verify pass** — `cargo test -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: audit and explain S/MIME results"`

---

### Task 11: `krantz check` probe

**Files:**
- Modify: `src/cli/check.rs`
- Test: inline with fake `Probes`.

**Interfaces:**
- Consumes: `smime::nss::{tool_version, resolve_identity, trusted_ca_bundle}`, `SmimeConfig`.
- Produces: `Probes::smime(&mut self) -> Result<String>`; a step after accounts; `RealProbes` loops accounts with S/MIME enabled.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn check_runs_smime_after_accounts() { /* fake order */ }
#[test] fn check_reports_identity_and_tools() { /* detail contains nickname */ }
#[test] fn missing_certutil_fails_with_remedy() { /* Err names nss-tools */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test cli::check -v`.

- [ ] **Step 3: Implement**

Add the trait method, run it after `accounts`, before `calendars`. `RealProbes` skips accounts without S/MIME and returns `""` when none are enabled. It calls `tool_version`, `resolve_identity`, and `trusted_ca_bundle`; no decryption, no password printed. Update every fake `Probes` in tests.

- [ ] **Step 4: Run to verify pass** — `cargo test cli::check -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: check S/MIME tools and identity"`

---

### Task 12: `classify --eml --account`

**Files:**
- Modify: `src/cli/mod.rs`, `src/cli/classify.rs`
- Test: `tests/cli_smoke.rs`, inline.

**Interfaces:**
- Consumes: `smime::prepare`, `AccountConfig`.
- Produces: optional `--account <name>`; when the message is S/MIME and the account has S/MIME enabled, decrypt/verify before extraction and print the facts; when encrypted and no account is given, exit with a clear error naming `--account`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn classify_accepts_account_flag() { /* clap parse */ }
#[test] fn encrypted_without_account_errors_helpfully() { /* message with --account hint */ }
#[test] fn classify_prints_smime_status() { /* contains "smime:" */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test cli::classify cli_smoke -v`.

- [ ] **Step 3: Implement**

Add `account: Option<String>` to the classify args. Load the named account; if present and S/MIME is enabled, call `smime::prepare`; if absent and `detect` is not `None`, bail with "S/MIME message; pass --account <name>". Print the facts in human and JSON output. No state writes.

- [ ] **Step 4: Run to verify pass** — `cargo test cli::classify cli_smoke -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: classify S/MIME messages with an account"`

---

### Task 13: Real OpenSSL integration tests

**Files:**
- Create: `tests/smime_openssl.rs`
- Test: the file itself.

**Interfaces:**
- Consumes: `smime::openssl` (decrypt/verify), `smime::detect`.
- Produces: evidence that real OpenSSL decrypts/verifies; skipped with a printed note when `openssl` is unavailable.

- [ ] **Step 1: Write the test**

```rust
// 1. generate a throwaway self-signed pair in a TempDir:
//    openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -subj "/CN=krantz test"
// 2. write a small plain.eml (text/plain, Message-ID)
// 3. sign:    openssl smime -sign -in plain.eml -signer cert.pem -inkey key.pem -out signed.eml
// 4. encrypt: openssl smime -encrypt -in plain.eml -out encrypted.eml cert.pem
// 5. verify with -CAfile cert.pem -> signer "krantz test", signature Valid
// 6. decrypt with identity.pem (key+cert concatenated) -> content contains "hello smime"
// 7. tamper signed.eml -> Invalid
```

- [ ] **Step 2: Run** — `cargo test --test smime_openssl -v`; skip cleanly if `openssl version` fails.

- [ ] **Step 3: Fix the implementation, not the test**, if the real calls disagree with the fake-tool expectations (argv flags, `-noverify`, signer output).

- [ ] **Step 4: Run** — `cargo test --all`.

- [ ] **Step 5: Commit** — `git commit -m "test: exercise real openssl S/MIME round trips"`

---

### Task 14: Docs, example config, gates

**Files:**
- Modify: `README.md`, `examples/config.toml`, `deploy/krantz.service` (no change expected)
- Test: `cargo test --all`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, `cargo build --release`

- [ ] **Step 1: Update README**

Add an S/MIME section: NSS identity, `openssl`/`nss-tools` requirements, what is decrypted/verified, the trust policy, the transient key export, nested limitation, and that no outgoing signing exists.

- [ ] **Step 2: Update `examples/config.toml`**

Add a commented `[account.work.smime]` block with safe defaults and no secrets.

- [ ] **Step 3: Run the gates**

```sh
cargo test --all
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo build --release
```

- [ ] **Step 4: Commit** — `git commit -m "docs: document S/MIME support"`

---

## Self-Review Notes

- **Spec coverage:** config §2 -> Task 1; detection §3 -> Task 4; NSS §4 -> Task 5; decrypt/verify §5 -> Tasks 3, 6, 7; facts -> Task 2; policy §6 -> Task 9; audit §7 -> Task 10; check §8 -> Task 11; security/limits §9 -> Tasks 3/5/7; testing §10 -> Tasks 3-7, 13; milestones §11 -> task order.
- **Type consistency:** `SmimeFacts` is the only carrier into `Extracted`, `ClassifiedMessage`, and `PendingItem`; `SmimeEvent` is produced by `prepare` and consumed only by the daemon's audit; `PolicyCtx.smime_gate` is the only policy input.
- **Deferred, intentionally:** outgoing signing/encryption, PKCS#11 (no key export), OCR, multi-identity, nested deeper than one layer, and certificate management. No task implements them.
