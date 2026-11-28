# krantz

A local, single-user mail triage daemon. krantz polls IMAP folders, asks an
OpenAI-compatible LLM to classify each new message against a Markdown category
file, and then performs **deterministic** actions declared in that file: IMAP
move/copy/flag, CalDAV event search and creation, desktop notifications, and
external commands. One binary, one process, one thread, no async runtime, no
database.

The model only labels a message (category, confidence, reason, a few facts).
It never chooses or invokes an action — you do, in `categories.md`.

## Build and install

```sh
cargo build --release
install -m0755 target/release/krantz ~/.local/bin/krantz
```

## First run

```sh
krantz init      # writes ~/.config/krantz/{config.toml,categories.md}
$EDITOR ~/.config/krantz/config.toml      # accounts, calendar, LLM endpoint
$EDITOR ~/.config/krantz/categories.md    # your categories and actions
krantz check     # verify config, IMAP, CalDAV, notify-send, and the LLM
```

`krantz check` prints one `ok: …` or `fail: …` line per step and exits
non-zero on the first failure. It checks, in order: configuration validity,
category-file validity, state-directory read/write, the notification backend,
every IMAP account (password resolution, login, `LIST`, watched folders),
every CalDAV calendar (a search for today), and one minimal LLM request.
Passwords and API keys are never printed.

`examples/config.toml` and `examples/categories.md` are complete, valid
starting points.

### Paths

| Purpose | Path |
|---|---|
| Config | `$XDG_CONFIG_HOME/krantz/config.toml` (default `~/.config/...`) |
| Categories | `$XDG_CONFIG_HOME/krantz/categories.md` |
| State, audit, queue | `$XDG_STATE_HOME/krantz/` (default `~/.local/state/...`) |

State directories are `0700`; every file krantz writes is `0600`.

## Configuration

`config.toml` declares accounts, one calendar collection, the LLM endpoint,
notifications, and limits. Secrets are never stored in the file: `password_cmd`
is an argv array (run without a shell) whose trimmed stdout is the password,
so `secret-tool`, `pass`, or any script works. A literal `password` key is
rejected unless `general.allow_plaintext = true`.

`categories.md` starts with `+++` TOML front matter (`version`,
`default_category`, `confidence_threshold`), followed by `## Category`
headings with prose for the model and an optional fenced `krantz-actions`
TOML block:

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }

[[queue]]
action = "calendar.create_event"
params = {}
```

- `auto` runs immediately after classification.
- `queue` waits in `pending/` for `krantz approve`.
- `never` is dropped (and audited).
- No block means `auto = [{ action = "notify" }]`.

## Run, review, approve, undo

```sh
krantz run                          # foreground daemon (the systemd unit runs this)
krantz status                       # paused?, queue sizes, seen/undo counts
krantz review                       # pending items: id, category, confidence, subject
krantz why <id>                     # classification, facts, plan, and hold reason
krantz approve <id>                 # write decisions/<id>.json; the daemon applies it
krantz reject <id>
krantz undo <undo-id>               # reverse one recorded move/flag
krantz pause                        # hold all non-notify auto actions
krantz resume
krantz clean --older-than 30d       # delete stale failed/ items
```

`approve` and `reject` only write decision files; the running daemon consumes
them within a second. The CLI never executes mail actions and never edits
`state.json`.

### systemd

```sh
mkdir -p ~/.config/systemd/user
install -m0644 deploy/krantz.service ~/.config/systemd/user/krantz.service
systemctl --user daemon-reload
systemctl --user enable --now krantz
journalctl --user -u krantz -f
```

The unit runs in the user manager, with `ProtectSystem=strict`,
`ProtectHome=read-only`, and only `~/.local/state/krantz` writable;
`MemoryMax=512M`. Logs go to the journal (stderr), not to a file.

## Safety model

- **The LLM never picks actions.** It returns a category, a confidence, a
  short reason, and optional structured facts. Actions come only from your
  category file and are validated before use.
- **Dangerous actions are queued.** `imap.trash`, `imap.seen`, and
  `calendar.create_event` under `auto` are downgraded to `queue` at load time;
  a category must opt in explicitly with `allow_dangerous_auto = true`. The
  hard floor is re-checked in the policy engine, so a hand-edited file cannot
  silently enable them.
- **Nothing is permanently deleted.** `imap.trash` moves a message to the
  account's trash folder. No message is hard-deleted, and no global `EXPUNGE`
  is ever issued: every IMAP operation is UID-scoped.
- **No ATTENDEE, no RSVP.** krantz creates tentative holds or confirmed
  events in your own calendar. It never writes an `ATTENDEE` line, never sends
  iTIP invitations, and never updates or deletes events.
- **Bounded execution.** Only commands declared in
  `[actions.command.<name>]` can run, with a timeout and no shell. Hourly and
  burst limits send excess actions to review instead of executing them.
- **Crash safety.** Actions are written to `pending/`, renamed to
  `.inflight` before execution, and reconciled at startup; an approved action
  cannot execute twice. `dry_run = true` audits the plan and executes
  nothing.

## Privacy

- Message bodies and the category prose are sent to the **configured LLM
  endpoint** when `send_body = true`, so classification sees the body. Point
  `llm.base_url` at a local endpoint (the default is `127.0.0.1`), set
  `send_body = false` to send headers only, or choose a category set whose
  prose is enough. Nothing else leaves the machine except IMAP and CalDAV
  traffic to the hosts you configured.
- The audit log (`audit.jsonl`) records classification and action metadata
  with a hashed Message-ID, never message bodies. Bodies are written to a
  separate `0600` file only when `log_message_bodies = true`.
- Queued items keep the subject and sender (for `review`) but never the body.
- API keys are read from the environment variable named by
  `llm.api_key_env` and sent only as a `Bearer` header; they are never logged
  or printed by `check`.
