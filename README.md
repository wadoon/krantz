<p align="center">
  <img src="assets/logo.svg" width="128" alt="krantz logo">
</p>

<h1 align="center">krantz</h1>

<p align="center"><em>Your inbox, triaged by a deterministic agent.</em></p>

<p align="center">
  <a href="https://github.com/wadoon/krantz/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/wadoon/krantz/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Rust 1.99+" src="https://img.shields.io/badge/rust-1.99%2B-orange">
  <img alt="License: GPL-3.0-or-later" src="https://img.shields.io/badge/license-GPL--3.0--or--later-blue">
  <img alt="async: none" src="https://img.shields.io/badge/async-none-success">
  <img alt="database: none" src="https://img.shields.io/badge/database-none-success">
</p>

---

`krantz` is a local, single-user mail triage daemon. It polls IMAP folders,
asks an OpenAI-compatible model to classify each new message against a
Markdown category file, and then performs **deterministic** actions declared in
that file: IMAP move/copy/flag, CalDAV conflict checks and event creation,
desktop notifications, and external commands.

One binary. One process. One thread. No async runtime. No database.

> The model only labels a message — category, confidence, reason, a few facts.
> It never chooses or invokes an action. You do, in `categories.md`.

## Why

Mail rules are rigid; LLM agents are unpredictable. krantz splits the problem:

- **The model labels, the policy acts.** A classification can be wrong, but it
  cannot escalate into an action you did not declare. Prompt injection in an
  email can at worst pick the wrong category.
- **Dangerous actions need consent.** Trashing, marking read, and creating
  confirmed calendar events are queued for review unless a category opts in.
- **Everything is inspectable.** Plain JSON state, JSONL audit, and a queue of
  files. `krantz why <id>` tells you exactly what happened and why.
- **It is small on purpose.** Blocking I/O, a 1-second tick, no runtime to
  babysit. The release binary is ~12 MB.

## Features

- Poll multiple IMAP accounts and folders over implicit TLS or STARTTLS.
- Classify with any OpenAI-compatible endpoint (local llama.cpp/Ollama/vLLM or
  a hosted API), with strict JSON validation and a deterministic fallback.
- Act: move, copy, flag, unflag, mark seen, trash; create tentative holds or
  confirmed events; send desktop notifications; run your own commands.
- CalDAV conflict detection and duplicate suppression before anything is
  written.
- File-backed review queue: `krantz review`, `approve`, `reject`, `undo`,
  `why`.
- JSONL audit log, atomic state with `.bak` recovery, crash reconciliation.
- Decrypt S/MIME encrypted mail and verify signed mail through your existing
  NSS identity; a bad or untrusted signature queues dangerous actions.
- Keep a living journal per project: one summary, one file per discussion, a
  generated index, history, and a review queue for guard-tripped updates.
- `krantz check` verifies accounts, folders, S/MIME tools and identity,
  calendar, notifications, and the LLM before you enable the service.
- Stateless `krantz classify --eml` for tuning categories offline.

## How it works

```mermaid
flowchart LR
  IMAP[(IMAP)] -->|poll| X[extract]
  X --> LLM[classify]
  LLM --> P{policy}
  P -->|auto| A[actions]
  P -->|queue| Q[(pending/)]
  Q -->|approve| A
  A --> IMAP
  A --> CAL[(CalDAV)]
  A --> N[desktop]
  A --> C[commands]
  X --> S[(state.json)]
  A --> S
  A --> AUD[(audit.jsonl)]
```

The daemon walks accounts and folders sequentially, extracts headers plus a
bounded text body (and any `text/calendar` part), checks a Message-ID dedupe
index, classifies, and resolves the category's `auto`/`queue`/`never` actions.
S/MIME envelopes are decrypted or verified before that extraction, so the
model sees the real body and invites. Auto actions execute immediately; queued
actions become one file each under `pending/`. A second, human-driven path
(`approve`) executes the same plan through the same idempotent executor.

A real `text/calendar` invitation, when present, overrides the model's event
facts — a hallucinated date cannot create a calendar event.

## Quick start

```sh
cargo build --release
install -m0755 target/release/krantz ~/.local/bin/krantz

krantz setup     # interactive first-run: collects, tests, writes dry_run = true
# or, non-interactive:
krantz init [--journal]                   # starter config and categories

$EDITOR ~/.config/krantz/config.toml      # accounts, calendar, LLM endpoint
$EDITOR ~/.config/krantz/categories.md    # categories and actions

krantz check                              # verify everything before running
krantz run                                # foreground daemon
```

Install the user service:

```sh
mkdir -p ~/.config/systemd/user
install -m0644 deploy/krantz.service ~/.config/systemd/user/krantz.service
systemctl --user daemon-reload
systemctl --user enable --now krantz
journalctl --user -u krantz -f
```

`examples/config.toml` and `examples/categories.md` are valid starting points.
The folders they reference (`INBOX/Newsletters`, `Receipts`, `Archive`,
`Trash`, …) must exist on your server; `krantz check` names any that are
missing.

## Setup wizard

`krantz setup` is the interactive first run. It needs a real terminal (stdin
and stdout); without one it refuses and points at `krantz init`, which remains
the non-interactive path for writing starter files.

The wizard collects, live-testing what it can before accepting, each of:

- one or more IMAP accounts: host, port, TLS mode, username, the folder list,
  watched folders, and the trash folder;
- optionally a CalDAV calendar;
- the OpenAI-compatible LLM endpoint and a live classification;
- notifications (desktop, a command, or disabled);
- optionally S/MIME for one account per run: it first checks the default
  `certutil`, `pk12util`, and `openssl` tools, then collects the NSS database
  path and certificate identity;
- optionally journals: an existing root is probed, while a missing root is not
  probed but created at the final confirmation and validated by the final
  `krantz check`, along with an optional first project.

It cannot create IMAP folders. A watched folder that is absent from `LIST` is
re-asked, and a missing trash folder or action destination produces a warning
naming the folder to create, followed by a confirmation before continuing.

**Secrets.** For each secret the wizard offers `secret-tool` (GNOME keyring),
`pass`, or your own command. Only the resulting `password_cmd` / `api_key_cmd`
argv is written to the config, and the secret value never appears in the file.
`secret-tool` stores the secret by prompting on the terminal and is then
looked up before the live connection test; a broken lookup offers Retry or a
different backend, so it fails that test only if you abort (the S/MIME key
check can only report it as not verified). `pass` and your own command are run
once to verify they return a non-empty value and again to resolve that value
for the live test, and the final `krantz check` resolves them once more. Such
commands must therefore be repeatable: a one-time or non-repeatable command is
not suitable. A `pass` entry must already exist: the wizard only reads it with
`pass show` and never creates or edits it. For your own command, arguments are
split on whitespace with no shell quoting, so an argument containing spaces
cannot be expressed; the program and its arguments are persisted in
`config.toml`.

**Existing configuration is never silently replaced.** If a config already
exists, the wizard asks before going further (unless `--force`), and in every
case copies the old file to `config.toml.bak.<UTC timestamp>` before writing
the new one. `--force` skips the question, not the backup.

**What it writes.** The config is mode `0600` and always written with
`dry_run = true`; keep it for the first day while you inspect `krantz status`,
`krantz review`, and the audit log. Before the final confirmation the wizard
writes no config or journal file: the only journal-side write is a transient
`.check-*` probe file (created and removed immediately) in an existing journal
root or project directory, plus the keyring/pass entry for a secret.
`categories.md` is written only when it does not already exist, so an existing
category file is never overwritten. If you asked for a first journal project,
only its `PROJECT.md` is created; no `SUMMARY.md`, index, or thread pages.

**After writing.** The wizard runs the full `krantz check` against the new
config. A failure is printed as a warning and the config stays in place;
`krantz setup` still exits successfully. Fix the reported problem and re-run
`krantz check`. The written config and
categories are ordinary files you can edit later; re-run `krantz check` after
any change. The wizard then prints the systemd user-unit commands, but never
installs or starts the unit itself.

**Defaults and aborting.** Prompts with a default show it; an empty line takes
it. Until the final `Write this configuration?` confirmation, no config,
backup, categories, or journal files are written; the only journal-side
pre-confirm write is the transient `.check-*` probe file, created and removed
immediately. A `secret-tool` entry stored during the step remains, as does any
`pass` entry you created; those live outside the config write. Declining the
final confirmation (or an initial prompt that offers to stop) leaves existing
files untouched and prints
`Nothing written`. Aborting a failed probe or declining a missing-destination
confirmation returns an error instead; the files are still unchanged.

## Configuration

`config.toml` declares accounts, one calendar collection, the LLM endpoint,
notifications, and limits. Secrets are never stored in the file: `password_cmd`
is an argv array run without a shell, whose trimmed stdout is the password, so
`secret-tool`, `pass`, or a script works. A literal `password` key is rejected
unless `general.allow_plaintext = true`.

The LLM key is either `llm.api_key_env` (the name of an environment variable)
or `llm.api_key_cmd` (an argv run without a shell), never both; `api_key_cmd`
is resolved through the same secret-command path as `password_cmd`. Neither
setting stores, prints, or logs the key value.

```toml
[llm]
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b-instruct"
api_key_env = "KRANTZ_API_KEY"   # optional for local endpoints

[account.work]
host = "imap.example.org"
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "account", "work"]
watch = ["INBOX", "INBOX/Newsletters"]

[calendar.personal]
url = "https://cloud.example.org/remote.php/dav/calendars/me/personal/"
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "calendar", "personal"]
```

`categories.md` starts with `+++` TOML front matter, followed by `## Category`
headings. Prose is what the model sees; the fenced `krantz-actions` block is
stripped before the prompt:

````md
+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++

## Invoice
A bill, receipt, payment request, or tax document from a vendor.

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }

[[auto]]
action = "notify"
params = { urgency = "normal" }
```
````

- `auto` runs after classification.
- `queue` waits for `krantz approve`.
- `never` is dropped and audited.
- An unknown category or low confidence routes to the default category.

## S/MIME

S/MIME is optional and configured per account, because an identity belongs to
a mailbox. krantz decrypts encrypted mail and verifies signatures on ingest.
It never signs or encrypts outgoing mail: it never sends mail.

```toml
[account.work.smime]
enabled = true
nss_db = "~/.pki/nssdb"           # shared NSS DB, as used by Evolution/GNOME
identity = "me@example.org"       # exact nickname or the email in the cert
password_cmd = ["secret-tool", "lookup", "service", "krantz", "nss", "work"]
openssl = "openssl"               # absolute path or PATH-resolved
certutil = "certutil"             # NSS tools from nss-tools
pk12util = "pk12util"
openssl_timeout_seconds = 30      # [1; 300]
queue_dangerous_on_bad_signature = true
trusted_ca_file = ""              # optional PEM bundle; empty = derive from NSS
```

Requirements:

- `openssl` for `smime -decrypt` and `smime -verify`.
- `nss-tools` for `certutil` and `pk12util`, and an NSS database that already
  holds the identity (`~/.pki/nssdb` is where the desktop keeps it). Exactly
  one certificate must match `identity` by nickname or email; zero or several
  matches is a configuration error.
- `password_cmd` supplies the NSS DB password, run without a shell and never
  written to argv or logs; an empty argv means no password.

`krantz check` probes every enabled account: `openssl version`, `certutil -H`
and `pk12util -H`, the DB path and identity, the private key (`check` reports
`key not verified` when the NSS tools cannot list keys), and the trust bundle.
It never decrypts a message and never prints a password or key.

Detection happens on the raw RFC 822 bytes before extraction, over a bounded
header scan:

- **Encrypted** (`application/pkcs7-mime`, `smime-type=enveloped-data`) is
  decrypted; the inner headers, body, attachments, and `text/calendar` invites
  are then extracted and classified (URLs remain part of the body text). The
  IMAP location (folder/UID/UIDVALIDITY) and outer `Message-ID` are kept.
- **Signed** (`multipart/signed` with a PKCS#7 signature, or
  `application/pkcs7-mime` with `smime-type=signed-data`) is verified and the
  signer subject/email is recorded. A failed verification still extracts the
  body from the original message, but marks the signature `invalid`; no
  dangerous action is auto-executed on it, while ordinary move/copy/notify
  still run.
- Anything else is plain mail. A malformed or unrecognized top-level
  `Content-Type` is not a crash and not S/MIME: the normal extractor runs on
  the raw bytes.

The resulting facts (`encrypted`, `decryption`, `signed`, `signer`,
`signature`, `trust`, `error`) are recorded on the message and shown by
`krantz why`; `krantz classify --eml msg.eml --account work` runs the same
extraction, fallbacks, and S/MIME gate offline. The model never emits them.
Each operation is audited as `smime.decrypt` / `smime.verify` with the result,
signer, trust, and duration — never content or key material.

**Trust.** A signature is trusted when it chains to a trust anchor. If
`trusted_ca_file` is set, that PEM bundle is used; otherwise krantz exports the
NSS certificates whose trust column marks them trusted for S/MIME (`C`/`c`)
into a transient bundle. With no trusted certificates, verification is
cryptographic only and `trust = "unknown"`. The resolved identity and bundle
are cached per process and invalidated on `SIGHUP` (config reload).

**Bad signatures queue dangerous actions.** A signature is bad when
verification failed, or when the message is signed but the signer is not
trusted. With `queue_dangerous_on_bad_signature = true` (the default)
`imap.trash`, `imap.seen`, and `calendar.create_event` are queued even if the
category opts in with `allow_dangerous_auto = true`. Ordinary notify, move, and
copy actions still run. Setting it to `false` restores the normal gate; the
facts are still audited and shown in `why`.

**Decryption failure** (wrong identity, missing key, bad NSS password) leaves
the body unknowable: the message falls back to the default category at
confidence 0 with the reason `encrypted mail could not be decrypted`, and every
non-notify action is queued. A `notify` in the default category still fires.

**One layer only.** A signature inside an encrypted envelope is verified once.
A second encrypted envelope is not unwrapped: it yields
`smime.error = "nested"`, falls back to the default category, and is queued for
review.

**Transient key export.** OpenSSL cannot read NSS directly, so each decryption
goes through a bounded bridge: `certutil` lists and exports the certificate,
`pk12util` writes a PKCS#12 protected by a fresh random password, and
`openssl pkcs12` produces a combined key+cert PEM. That PEM lives in a `0700`
temporary directory with `0600` files for the duration of one `openssl smime`
call and is removed afterwards on every path, including errors. The NSS
password travels through a `0600` password file, never argv. Bridge and
OpenSSL calls use argv plus stdin/stdout, `openssl_timeout_seconds` (30 s
default), and a killed process group; the `-H` tool probes use 5 s and
`password_cmd` 10 s. No network access is added and certificate chains are not
fetched.

Out of scope: signing or encrypting outgoing mail, in-process PKCS#11, PGP,
multiple identities per account, nesting deeper than one layer, and
certificate management.

## Project journals

A project journal is a living page per project. Mail that the classifier labels
with a project is routed to one discussion thread; the model writes the prose
and Krantz owns paths, validation, snapshots, and review.

```toml
[journal]
enabled = true
root = "~/.local/share/krantz/journal"
min_confidence = 0.6               # journal only at or above this project confidence
model = ""                         # empty = llm.model
max_file_bytes = 65536             # per model-written thread or SUMMARY.md
shrink_guard_percent = 40          # queue a rewrite that loses more than this
history_limit = 100                # snapshots kept per thread
store_extracted_text = true        # keep a .txt sidecar next to a filed version
send_attachment_text = true        # send capped attachment excerpts to the model
max_attachment_bytes = 10485760    # 10 MiB per attachment
max_mail_attachment_bytes = 26214400 # 25 MiB per mail, all attachments
max_attachments_per_mail = 20      # parts stored from one mail
max_extract_chars = 200000         # characters kept from one attachment
pdftotext = "pdftotext"            # PATH-resolved poppler tool for PDF text
```

`krantz init --journal` creates the journal root and a sample
`journal/PROJECT.md`; without `--journal`, `init` does not touch journals.
`examples/journal/PROJECT.md` is the same sample project.

### Projects and files

```text
<journal root>/
  krantz/                          # project; directory name == slug
    PROJECT.md                     # your registry entry and notes
    SUMMARY.md                     # model-written project status page
    INDEX.md                       # generated; never hand-edited
    ATTACHMENTS.md                 # generated attachment index
    LINKS.md                       # generated index of selected links
    AUDIT.md                       # human-readable change log
    threads/
      2026-11-29-imap-timeouts.md  # one discussion
    attachments/<thread>/<doc>/
      v1-report.pdf                # filed versions, one per distinct SHA-256
      v1-report.pdf.txt            # extracted-text sidecar (when enabled)
      MANIFEST.json                # versions, hashes, sizes, source mails
      INDEX.md                     # generated per-thread attachment index
    .unfiled/<mail-hash>/          # bytes that are not accepted yet
    links.jsonl                    # every extracted link, append-only
    history/<timestamp>/...        # snapshots of everything replaced
    pending/<id>.json              # guard-tripped proposal
    pending/<id>.diff
```

- **`PROJECT.md`** registers a project and holds your notes. The front matter
  needs `slug`, `name`, and `description` (`aliases`, `keywords`, and `enabled`
  are optional); the slug must equal the directory name. Only the slug, name,
  description, and aliases go to the classifier. The notes below the front
  matter stay local, are never sent to the model, and are never rewritten.
- **`threads/<date>-<slug>.md`** is one discussion. It has `+++` front matter
  (`id`, `title`, `status`, dates, optional `next_action`, `deadline`,
  `people`, `awaiting`) and the headings `# <title>`, `## Summary`, `## Log`,
  `## Links`. Krantz generates the id and path from the title; the model never
  chooses a path.
- **`SUMMARY.md`** is the model-written status page with `# <project>`,
  `## Status`, and `## Focus`.
- **`INDEX.md`** is rebuilt from the thread files: open threads, deadlines,
  recently closed threads, and links to `ATTACHMENTS.md`, `LINKS.md`, and the
  audit. `ATTACHMENTS.md` groups every thread's filed documents by newest
  thread and links each latest version; `LINKS.md` lists the links selected in
  each thread's `## Links` with their first/last seen time. All three are
  generated. Do not hand-edit them.
- **`AUDIT.md`** is the readable event log; the same events go to
  `audit.jsonl`.

The classifier labels each mail with a project and `project_confidence`. A
mail is journaled only when the project exists, is enabled, and the confidence
is at least `min_confidence`; one mail updates one thread (or opens one new
thread). `dry_run = true` never calls the journal model and never touches the
journal. Forced fallbacks also skip the journal: a rejected `text/calendar`
invite, a failed decryption, and nested S/MIME carry untrustworthy content and
still take their normal review path.

### Review, history, and audit

Before writing, Krantz validates the proposed thread and summary (front matter,
required headings, size, and a shrink guard), snapshots every replaced file to
`history/`, writes atomically, rebuilds `INDEX.md`, and appends `AUDIT.md` and
`audit.jsonl`. A proposal that fails a guard is not written: it is queued as
`pending/<id>.json` plus a review diff, and the audit records
`journal.update` with `event = "guard_tripped"`.

```sh
krantz journal list
krantz journal show krantz [thread]
krantz journal pending [project]
krantz journal diff krantz 2026-11-29-imap-timeouts-1
krantz journal accept krantz 2026-11-29-imap-timeouts-1
krantz journal accept krantz 2026-11-29-imap-timeouts-1 --force
krantz journal reject krantz 2026-11-29-imap-timeouts-1
krantz journal history krantz [thread]
krantz journal undo krantz [thread]
krantz journal attachments krantz [--thread <id>|--unfiled]
krantz journal attachment krantz <document> <version>
krantz journal attach krantz <file> --thread <id>
krantz journal links krantz [--all|--thread <id>]
krantz journal audit krantz
krantz journal reindex [project]
```

Default `accept` is strict: the thread and summary must hash to the pages the
proposal was computed against, and the structure, size, id/path, and shrink
guards all apply. A changed base is reported as `stale proposal`; a guard
failure leaves the queue in place. `--force` is the explicit human override:
it skips the shrink heuristic and accepts a stale base, but still enforces
front matter, required headings, title/id, path safety, size, the enabled
switch, and project ownership. A forced apply is snapshotted before writing
and audited with `forced: true` and `decision_source = "cli"`. `reject`
discards the proposal. Review needs no LLM endpoint or network access.

`audit.jsonl`/`AUDIT.md` record accepted updates, guard trips, review
decisions, undo/reindex, and errors with the model, prompt version, hashed
mail id, content hashes, line counts, and guard verdict. The model's one-line
`note` is also recorded and may quote a URL or a short excerpt from the mail;
the logs never contain full bodies, attachment contents, or extracted-link
lists.

`krantz check` validates the journal root, every `PROJECT.md`, unique slugs,
and every thread file. A broken registry is fatal at startup; one bad thread is
reported by `check` and skipped by the daemon.

### Attachments, versions, and text

Krantz stores parts with a filename and `Content-Disposition: attachment`.
Calendar parts, PGP/PKCS#7 signatures, inline parts without a filename, and
executable MIME types or extensions are refused. Caps are 10 MiB per file,
25 MiB per mail, and 20 parts; the config keys above tune them.

A document is `(project, thread, normalized filename stem)`. The extension is
dropped, the name is lowercased, and version/date/copy suffixes are stripped:
`report-2026-03.pdf`, `report_v2.pdf`, and `report (1).pdf` all group as
`report`. A new SHA-256 for an existing document becomes the next
`vN-<original-name>`; identical bytes are recorded as another mail reference
without a new file; the same bytes in another thread or document are stored
separately (copies, never cross-document hardlinks). `MANIFEST.json` records
every version's file, number, SHA-256, size, MIME, receive time, mail-id hash,
account, message id, and whether text was extracted.

Bytes are staged under `.unfiled/<mail-hash>/` before the journal model runs.
An accepted update files the attachments the model assigned to the selected
thread; a guard trip, model failure, or rejected proposal leaves every byte
staged, never deleted. `krantz journal accept` files the assigned attachments
from `.unfiled/` through the same transaction.

Text is extracted in-process for plain text, Markdown, CSV, HTML, DOCX, and
ODT. DOCX/ODT reading uses the bundled `zip` crate with an uncompressed-size
cap, so no external unzip tool is needed. PDF text uses a bounded `pdftotext`
child (stdin → stdout, no shell, no temp file); install poppler for PDF text.
When `pdftotext` is missing or fails, the PDF is still stored and its version
records "text unavailable". Extracted text is capped at `max_extract_chars` and
kept as a `0600` `.txt` sidecar when `store_extracted_text = true`. The model
receives only a capped excerpt, and `send_attachment_text = false` removes even
that.

```sh
krantz journal attachments krantz                    # every filed document
krantz journal attachments krantz --thread 2026-11-29-imap-timeouts
krantz journal attachments krantz --unfiled          # bytes not accepted yet
krantz journal attachment krantz report 2            # metadata + text excerpt
krantz journal attach krantz ./notes.txt --thread 2026-11-29-imap-timeouts
```

`attach` reads one regular local file (symlinks are refused), checks the caps
and storable type, computes the safe name and SHA-256, extracts text, files the
document, rebuilds the attachment indexes, and audits the extract/version/filed
events. It never writes `state.json`.

### External links

Every `http(s)` URL in the body, simple HTML anchors, and extracted attachment
text is recorded. URLs are canonicalized (lowercase scheme/host, default ports
dropped, tracking parameters and common Outlook/Google redirectors removed);
deduplication keeps the first occurrence, with caps of 50 per mail and 500 per
thread. `links.jsonl` is append-only and records every extracted link with its
canonical URL, label, source, context snippet, mail-id hash, `selected` flag,
and thread for selected links. Nothing is lost when the model omits a link.

The model selects relevant links by writing them into `## Links` with the full
URL visible, for example `- <https://example.org/design> — design doc`. Every
URL there must have been extracted from that mail, its attachments, or the
thread's existing page; a URL the mail never carried is a guard trip and queues
the proposal. Selecting none is allowed and audited as `links found: N,
listed: 0`. `LINKS.md` is generated from the selected sections and shows
first/last seen. Krantz never fetches, previews, or expands a URL.

```sh
krantz journal links krantz                          # selected links
krantz journal links krantz --thread 2026-11-29-imap-timeouts
krantz journal links krantz --all                    # every links.jsonl record
```

`journal attachments`, `journal attachment`, and `journal links` are read-only.
`journal attach` is the only asset verb that writes, and every asset write is
audited.

## Commands

| Command | Purpose |
|---|---|
| `krantz run` | Foreground daemon; the systemd unit runs this |
| `krantz status` | Paused?, queue sizes, counters |
| `krantz review` | Pending items: id, category, confidence, subject |
| `krantz why <id>` | Classification, facts, plan, and hold reason |
| `krantz approve <id>` | Approve one queued plan |
| `krantz reject <id>` | Discard one queued plan |
| `krantz undo <id>` | Reverse a recorded move or flag |
| `krantz pause` / `resume` | Hold or resume non-notify auto actions |
| `krantz classify --eml msg.eml [--account work] [--json]` | Classify one file, print the plan, execute nothing; `--account` applies that account's S/MIME extraction and policy gate |
| `krantz check` | Verify config, folders, S/MIME tools and identity, journals, CalDAV, notifications, LLM |
| `krantz journal list` / `show <project> [thread]` | Projects with open/pending counts; a project or thread page |
| `krantz journal pending` / `diff <project> <id>` | Guard-tripped proposals and their diffs |
| `krantz journal accept <project> <id> [--force]` / `reject <project> <id>` | Re-validate and apply (force skips shrink/stale), or discard, a queued proposal |
| `krantz journal history` / `undo <project> [thread]` | Snapshots and restoring the latest one |
| `krantz journal attachments <project> [--thread <id>\|--unfiled]` | Filed documents/versions or bytes not accepted yet |
| `krantz journal attachment <project> <doc> <version>` | One version's metadata, sidecar path, and text excerpt |
| `krantz journal attach <project> <file> --thread <id>` | File a local regular file, rebuild indexes, audit |
| `krantz journal links <project> [--all\|--thread <id>]` | Selected links, or every extracted link record |
| `krantz journal audit <project>` / `reindex [project]` | Tail `AUDIT.md`; rebuild generated indexes |
| `krantz clean --older-than 30d` | Delete stale failed items |
| `krantz setup [--force]` | Interactive first run: build, test, and write a config (TTY only) |
| `krantz init [--journal]` | Write starter config, categories, and an optional sample journal project |

`approve` and `reject` only write decision files; the daemon consumes them
within a second. The CLI never executes mail actions and never edits
`state.json`.

## Safety model

- **The LLM never picks actions.** It returns a category, confidence, reason,
  and optional typed facts. Actions come only from your category file.
- **Dangerous actions are queued.** `imap.trash`, `imap.seen`, and
  `calendar.create_event` under `auto` are downgraded to `queue` at load time;
  a category must opt in with `allow_dangerous_auto = true`. The floor is
  re-checked in the policy engine.
- **Nothing is permanently deleted.** `imap.trash` moves to the account's trash
  folder. No global `EXPUNGE` is ever issued; every operation is UID-scoped,
  and the copy/store/expunge fallback is refused unless the server advertises
  `UIDPLUS`.
- **No attendees, no RSVP.** krantz writes events only in your own calendar.
  It never adds `ATTENDEE`, never sends iTIP, and never updates or deletes an
  event.
- **Bounded execution.** Commands must be declared in
  `[actions.command.<name>]`; they get JSON on stdin, no shell, a strict
  environment allowlist, a timeout, and a process-group kill. `notify-send`
  and `password_cmd` keep the session environment they need, with
  secret-looking `KRANTZ_*` names removed.
- **Crash safety.** Queued actions are renamed to `.inflight` before execution
  and reconciled on startup; a command is never re-run. Moves and flags record
  UIDVALIDITY so a rebuilt mailbox cannot make them touch the wrong message.
- **`dry_run = true`** audits every resolved plan and executes nothing
  automatic.

## Privacy

- Message bodies and category prose go to the configured LLM endpoint when
  `send_body = true`. Point `base_url` at a local endpoint, set
  `send_body = false` for headers only, or choose categories whose prose is
  enough.
- `audit.jsonl` records classification and action metadata with a hashed
  Message-ID, never bodies. Bodies are written to a separate `0600` file only
  when `log_message_bodies = true`.
- Queued items keep subject and sender for `review`, never the body.
- A journal update sends the project metadata, `SUMMARY.md`, generated index,
  candidate thread metadata, the selected thread page, the mail, capped
  attachment excerpts, and the extracted link candidates to the journal model
  at the same endpoint (the body is empty when `send_body = false`; set
  `send_attachment_text = false` to omit attachment excerpts). The `PROJECT.md`
  notes body and the raw attachment bytes never leave the machine.
- API keys come from the environment variable named by `llm.api_key_env` or
  from `llm.api_key_cmd`, and are sent only as a `Bearer` header. `check`
  never prints them. Command and
  notification-command children receive only
  `PATH`/`HOME`/`LANG`/`KRANTZ_ACCOUNT`/`KRANTZ_FOLDER`/`KRANTZ_CATEGORY`.
  `notify-send` and `password_cmd` inherit the session environment but strip
  `KRANTZ_*` names containing KEY/TOKEN/SECRET/PASSWORD; a non-`KRANTZ_*` key
  name such as `OPENAI_API_KEY` is inherited by those two children, so prefer
  a `KRANTZ_*` name when that matters.

## Paths and operations

| Purpose | Path |
|---|---|
| Config | `$XDG_CONFIG_HOME/krantz/config.toml` |
| Categories | `$XDG_CONFIG_HOME/krantz/categories.md` |
| State, audit, queue | `$XDG_STATE_HOME/krantz/` |
| Project journals (default) | `$XDG_DATA_HOME/krantz/journal/` |

State directories are `0700`; every file krantz writes is `0600`. State is one
JSON snapshot written temp → fsync → rename → directory fsync, with a `.bak`
fallback.

`systemctl --user reload krantz` sends `SIGHUP`: config and categories are
re-read atomically and the previous version is kept if either fails. The LLM
client and notifier are rebuilt; existing IMAP sessions for remaining accounts
are kept, sessions for removed accounts are dropped. The CalDAV client stays
until restart.

Both IMAP TLS modes bound the total TCP connect to 30 s and set 30 s
read/write timeouts. STARTTLS uses the same bounded plain connection, reads the
greeting, and upgrades in place. DNS resolution happens before the deadline and
is outside it.

## Testing

```sh
cargo test --all
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The suite covers config/category parsing, MIME and ICS extraction, S/MIME
detection, facts mapping, the policy gate matrix, fake NSS/OpenSSL tool
construction, the file queue, atomic state recovery, IMAP command construction,
CalDAV XML/similarity, notification limits, command I/O, the daemon tick, the
CLI, and an end-to-end poll → classify → queue → approve → act → audit loop.
Real `openssl smime` sign/encrypt/decrypt round trips run when `openssl` is
installed and skip with a note otherwise. 989 tests run by default; two are
`#[ignore]`.

Live tests are opt-in:

```sh
# read-only: LIST/SELECT/SEARCH/FETCH with BODY.PEEK
KRANTZ_IMAP_HOST=... KRANTZ_IMAP_USER=... KRANTZ_IMAP_PASS=... \
  cargo test --test imap_integration -- --ignored --nocapture

# destructive: copy, \Deleted, targeted EXPUNGE, move back — disposable mailbox only
KRANTZ_IMAP_HOST=... KRANTZ_IMAP_USER=... KRANTZ_IMAP_PASS=... \
KRANTZ_IMAP_SOURCE_FOLDER=INBOX KRANTZ_IMAP_DEST_FOLDER=KrantzTest \
KRANTZ_IMAP_DESTRUCTIVE=1 \
  cargo test --test imap_mutation_integration -- --ignored --nocapture
```

## Limitations

- **Polling, not IDLE.** New mail is seen within `poll_interval_seconds`
  (default 60). `imap` 2.4 exposes `wait_with_timeout`, so IDLE is a planned
  single-thread upgrade.
- **One calendar collection per daemon.** No free/busy across calendars.
- **No RSVP / iTIP.** Invitations stay in your mail client for a human answer.
- **S/MIME is one layer, incoming only.** krantz decrypts one encrypted
  envelope and verifies one signature; deeper nesting routes to review. It
  never signs or encrypts outgoing mail, and it reads NSS through external
  tools rather than PKCS#11, so the key is exported transiently per decryption.
- **No OAuth2.** App passwords only (Gmail/M365 via app password or an
  app-password-capable provider).
- **No Gmail label APIs or reply drafting.** Assets cover attachments, document
  versions, extracted text, and link indexes; there is no OCR, full-text
  search, attachment sync to CalDAV, or URL fetching and previews.
- **STARTTLS session reads are not bounded** by the `imap` 2.4 API; implicit
  TLS (993) is fully bounded. Prefer 993.
- **Single user, Linux desktop.** The socket-less design and notification
  backend assume a user session.

## Roadmap

- IDLE with `imap::extensions::idle::Handle::wait_with_timeout`.
- CalDAV RSVP and iTIP when the server supports scheduling.
- OAuth2/XOAUTH2 for Gmail and M365.
- Gmail labels (`X-GM-LABELS`) and CONDSTORE.
- A category-tuning eval harness and a prompt-injection corpus.
- Optional tray/UI over the existing file queue.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).

Copyright (C) 2026 Alexander Weigl.

krantz is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE.
