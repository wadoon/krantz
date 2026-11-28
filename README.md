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
- `krantz check` verifies accounts, folders, calendar, notifications, and the
  LLM before you enable the service.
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
Auto actions execute immediately; queued actions become one file each under
`pending/`. A second, human-driven path (`approve`) executes the same plan
through the same idempotent executor.

A real `text/calendar` invitation, when present, overrides the model's event
facts — a hallucinated date cannot create a calendar event.

## Quick start

```sh
cargo build --release
install -m0755 target/release/krantz ~/.local/bin/krantz

krantz init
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

## Configuration

`config.toml` declares accounts, one calendar collection, the LLM endpoint,
notifications, and limits. Secrets are never stored in the file: `password_cmd`
is an argv array run without a shell, whose trimmed stdout is the password, so
`secret-tool`, `pass`, or a script works. A literal `password` key is rejected
unless `general.allow_plaintext = true`.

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
| `krantz classify --eml msg.eml [--json]` | Classify one file, print the plan, execute nothing |
| `krantz check` | Verify config, folders, CalDAV, notifications, LLM |
| `krantz clean --older-than 30d` | Delete stale failed items |
| `krantz init` | Write starter config and categories |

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
- API keys are read from the environment variable named by `llm.api_key_env`
  and sent only as a `Bearer` header. `check` never prints them. Command and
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

The suite covers config/category parsing, MIME and ICS extraction, the policy
gate matrix, the file queue, atomic state recovery, IMAP command construction,
CalDAV XML/similarity, notification limits, command I/O, the daemon tick, the
CLI, and an end-to-end poll → classify → queue → approve → act → audit loop.
386 tests run by default; two are `#[ignore]`.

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
- **No OAuth2.** App passwords only (Gmail/M365 via app password or an
  app-password-capable provider).
- **No Gmail label APIs, attachment processing, or reply drafting.**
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
