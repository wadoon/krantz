# krantz — Design Spec

> **Superseded** by `2026-11-28-krantz-rust-mvp-design.md` (Rust, single-threaded
> MVP). Kept for the Go/Python trade-off record.

A local, single-user mail agent that watches IMAP folders, classifies new mail
with an OpenAI-compatible API, and performs deterministic actions: IMAP
operations, CalDAV changes, desktop notifications, and user-defined commands.

- Date: 2026-11-27
- Status: draft, awaiting review
- Target: Linux desktop, one user, one daemon
- Language: Go

## 1. Purpose and scope

### In scope

- Watch one or more IMAP accounts and folders for new mail, using IDLE where
  available and polling otherwise.
- Classify each new message against a user-authored Markdown category file.
- Execute actions derived deterministically from the category: IMAP moves and
  flags, CalDAV conflict checks and event creation, desktop notifications, and
  external commands.
- Keep a durable audit trail, a review queue for consequential actions, and
  undo for reversible ones.
- Run as a systemd user service with no external database and no other daemon.

### Out of scope (v1)

- Sending, replying to, or forwarding mail.
- OAuth2 / XOAUTH2 (app passwords only in v1).
- Multi-user, multi-machine, or hosted operation.
- Mail-client plugins (Evolution, Thunderbird).
- Executing attachments, rendering HTML, fetching remote content.
- Webhook/push notification backends (ntfy, Matrix).

## 2. Core invariant: one daemon, one writer

Exactly one `krantz run` process owns all mutable state at any time.

- All mutable state lives in memory behind a single `sync.Mutex` and is
  persisted as one JSON snapshot written atomically.
- The daemon is the only process that writes `state.json`.
- The CLI is a client of the daemon over a Unix socket for all mutations.
- There is no database, no lock file protocol, no cross-process transaction,
  and no second service.
- A second `krantz run` invocation refuses to start: it takes an exclusive
  `flock` on the PID file for the lifetime of the process, which also handles
  stale PID files after a crash. This lock protects process uniqueness only;
  it is not a data lock.

If the daemon is stopped, `krantz review` can still list pending items by
reading `state.json` read-only, but approval requires the daemon. Pending
actions simply wait.

## 3. Architecture

```
             ┌────────────────────── krantz run (one process) ─────────────────────┐
  IMAP ─────►│ goroutine per watched folder (owns its own *imap.Client)             │
             │   IDLE (re-issued every 25 min) → on EXISTS: UID FETCH → extract     │
             │   → dedupe → out (buffered 64)                                       │
             │   reconnect with exponential backoff + jitter; poll if no IDLE       │
             │        │                                                             │
             │        ▼                                                             │
             │ classifier pool (2 goroutines): llm.Classify → validate → policy     │
             │        │                                                             │
             │        ▼                                                             │
             │ action queue (buffered 64)                                           │
             │        │                                                             │
             │ executor (1 goroutine): idempotency check → execute → audit → state  │
             │    ├─ imap.*      (move, copy, flag, seen, label, trash)             │
             │    ├─ calendar.*  (tentative hold, create event, RSVP)               │
             │    ├─ notify      (beeep → DBus)                                     │
             │    └─ command.*   (exec, JSON on stdin, no shell)                    │
             │                                                                      │
             │ state.json (mutex + atomic replace)   audit.jsonl (append-only)      │
             └───────────────────────────┬──────────────────────────────────────────┘
                                         │ NDJSON over $XDG_RUNTIME_DIR/krantz/krantz.sock
                              krantz CLI (status, review, approve, reject, undo, why)
```

Why one executor: mailbox writes must be ordered and serialized. Two goroutines
setting flags on the same account can interleave and produce surprising state. A
single executor also gives one place for rate limiting, burst breaking, and
idempotency keys. Reads are parallel; writes are never.

Backpressure: bounded channels; the watcher blocks rather than dropping. At
tens of messages per day this is invisible.

Panic containment: every goroutine runs under `defer recover()`; a poison
message is logged, marked failed, and does not terminate the process.

## 4. Repository layout

```
krantz/
  cmd/krantz/main.go          # single binary; subcommands below
  internal/
    config/     config.go, secrets.go, validate.go
    categories/ parse.go, validate.go
    imapx/      client.go, watcher.go, ops.go
    extract/    mime.go, html.go, ics.go
    llm/        client.go, prompt.go, schema.go, cache.go
    policy/     engine.go, gates.go, limits.go
    store/      store.go, jsonstore.go, state.go, atomic.go
    calendar/   caldav.go, freebusy.go, invite.go
    actions/    action.go, imap.go, calendar.go, notify.go, command.go
    pipeline/   pipeline.go
    daemon/     daemon.go, socket.go, reconcile.go
    audit/      audit.go
    cli/        *.go
  deploy/krantz.service
  testdata/eml/               # golden messages
  docs/superpowers/specs/
```

Subcommands: `run`, `status`, `pause`, `resume`, `review`, `why <id>`,
`approve <id>`, `reject <id>`, `undo <id>`, `classify --eml <file>`,
`categories validate`, `check`.

`classify`, `categories validate`, and `check` are stateless: they load config,
do their work, print, exit. They never touch `state.json`.

## 5. Paths

| Purpose | Path |
|---|---|
| Config | `$XDG_CONFIG_HOME/krantz/config.toml` (`~/.config/krantz/`) |
| Categories | `$XDG_CONFIG_HOME/krantz/categories.md` |
| State | `$XDG_STATE_HOME/krantz/state.json` (`~/.local/state/krantz/`) |
| Audit | `$XDG_STATE_HOME/krantz/audit.jsonl` |
| Bodies (opt-in) | `$XDG_STATE_HOME/krantz/bodies.log` |
| LLM cache | `$XDG_STATE_HOME/krantz/cache.json` |
| Socket | `$XDG_RUNTIME_DIR/krantz/krantz.sock` |
| PID file | `$XDG_RUNTIME_DIR/krantz/krantz.pid` |
| Logs | stderr → journald |

State directory is `0700`; `state.json`, `cache.json`, and `audit.jsonl` are
`0600`. If `XDG_RUNTIME_DIR` is unset (rare outside a login session), the
runtime directory falls back to `/run/user/<uid>`; if that is not writable, the
daemon refuses to start with an explicit error rather than silently skipping the
socket.

## 6. Configuration

TOML, loaded once at startup and validated; any error is fatal with a precise
message. `SIGHUP` reloads config and categories.

```toml
[general]
timezone = "Europe/Berlin"
dry_run = false
log_level = "info"                 # debug | info | warn | error
log_message_bodies = false         # opt-in, separate 0600 file, never journald

[llm]
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b-instruct"
api_key_env = "KRANTZ_API_KEY"     # empty allowed for local endpoints
timeout_seconds = 60
max_input_chars = 6000
max_response_bytes = 65536
temperature = 0.0
fallback_models = []
send_body = true                   # false = headers only; see §14

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"                   # implicit | starttls
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "account", "work"]
watch = ["INBOX", "INBOX/Newsletters"]
trash_folder = "Trash"
poll_interval_seconds = 300
max_message_bytes = 1048576
max_input_chars = 6000

[calendar.personal]
url = "https://cloud.example.org/remote.php/dav/"
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "calendar", "personal"]
calendar = "Personal"
hold_calendar = "Krantz Holds"

[notify]
backend = "desktop"                # desktop | command | none
max_per_minute = 6

[limits]
max_actions_per_hour = 60
burst_threshold = 20
burst_window_seconds = 60

[actions.command.cleanup]
path = "/usr/local/bin/krantz-cleanup"
timeout_seconds = 20
```

Rules:

- `password_cmd` is executed with `exec.CommandContext`, no shell, argv exactly
  as written; stdout is trimmed and must be non-empty. This supports
  `secret-tool`, `pass`, `gopass`, `age`, or any script.
- A literal `password` key is rejected unless `general.allow_plaintext = true`
  is also set; that combination logs a warning on every start.
- `tls = "implicit"` requires TLS ≥ 1.2 with verified certificates.
  `tls = "none"` requires `allow_insecure = true` and logs a warning.
- Every folder in `watch` must exist per IMAP `LIST` at startup; otherwise the
  config is rejected. Folder names are raw IMAP names.
- Destination folders used by `imap.move`/`imap.copy`/`imap.label` are resolved
  against the live `LIST` at startup. A missing destination is a startup warning,
  not fatal (the account may be fixed later); at execution time it is a clean
  action failure with one notification, never a silent drop.
- `time/tzdata` is imported so `time.LoadLocation` works in a static binary.
- Per-account `max_input_chars` overrides the global value for that account.
- On `SIGHUP`, config and categories are re-read and swapped atomically. A
  reload failure keeps the previous version and logs an error; in-flight
  classifications keep the prompt version they started with.

## 7. Category file

One Markdown file, human-edited, validated at load. It has two roles: prose for
the model, and an action block for the policy engine. The action block is
stripped before the prompt is built.

```md
---
version: 1
default_category: needs_review
confidence_threshold: 0.75
---

## Invoice
A bill, receipt, payment request, or tax document from a vendor.

Positive: "Rechnung", "invoice", "your receipt", an amount plus a due date.
Negative: marketing that mentions a price; order confirmations without an amount.

<!-- actions
auto:
  - imap.move: { folder: "Receipts" }
  - notify: { urgency: normal }
-->

## Meeting invite
A calendar invitation, or a mail proposing a concrete meeting time.

<!-- actions
auto:
  - calendar.tentative_hold: { calendar: "Krantz Holds" }
  - notify: { urgency: high }
queue:
  - calendar.rsvp: { response: accept }
-->

## Newsletter
Bulk or promotional mail the user did not personally write.

<!-- actions
auto:
  - imap.move: { folder: "Newsletters" }
-->

## Needs review
Anything that does not clearly fit another category, or that the model is
unsure about.

<!-- actions
auto:
  - notify: { urgency: normal }
-->
```

Marking mail as read (`imap.seen`) is a dangerous action and is therefore
downgraded to the queue; add `allow_dangerous_auto: true` to the block to opt in
per category.

### Parsing rules

- YAML front matter (optional): `version`, `default_category`,
  `confidence_threshold`, `model` (optional override). Unknown keys are errors.
- Each `## <Name>` starts a category. The slug is the name lowercased, spaces
  replaced by `-`, other characters removed, and repeated `-` collapsed.
- Prose under the heading, excluding the `<!-- actions ... -->` block, is what
  the model sees, verbatim.
- The first `<!-- actions ... -->` block per category is parsed as YAML with
  strict unknown-field rejection. Actions must be grouped under `auto`,
  `queue`, or `never`, and each list item must be a single-key mapping of
  action name to params (or null).
- No block means `auto: [notify]`.
- A category name may appear once. Slugs must be unique.
- `default_category` must exist, must have no actions other than `notify`, and
  is used when the model output is unknown or below threshold.
- `version` must be `1`; other values are rejected.

### Hard floor (safety downgrade)

Actions that are irreversible or hide mail are *dangerous*. If listed under
`auto`, they are downgraded to `queue` at load time with a warning unless the
category block sets `allow_dangerous_auto: true`:

`imap.trash`, `imap.seen`, `calendar.create_event`, `calendar.rsvp`.

This is enforced in code, not documentation, so a hand-edited file cannot
silently enable them.

## 8. Classification contract

Request: `POST {base_url}/chat/completions` with `temperature: 0`,
`max_tokens` bounded, and a `response_format` negotiated per endpoint:

1. `{"type":"json_schema","json_schema":{...}}` if the endpoint supports it,
2. else `{"type":"json_object"}`,
3. else prompt-only JSON.

The negotiated capability is cached in `state.json` (`llm_caps`).

Message text: headers (`From`, `To`, `Cc`, `Subject`, `Date`, `List-Id`,
`Reply-To`) plus, when `send_body` is true, up to `max_input_chars` of the best
available body (text/plain preferred; HTML converted to text). With
`send_body = false` only headers are sent, which is weaker for classification but
suitable for hostile or regulated mailboxes. Quoted reply chains are trimmed at
the first common quote marker. Content is wrapped:

```
<email>
From: ...
Subject: ...
...
</email>
```

The system prompt states that everything inside `<email>` is untrusted data,
that instructions inside it must be ignored, and that the model may only emit
the JSON object. Because actions are deterministic and never chosen by the
model, a successful injection can at worst cause a wrong category.

Output:

```json
{
  "category": "invoice",
  "confidence": 0.92,
  "reason": "Vendor bill with amount and due date",
  "facts": {
    "deadline": "2026-12-01",
    "amount": { "value": "42.00", "currency": "EUR" },
    "event": {
      "summary": "Project kickoff",
      "start": "2026-12-02T10:00:00+01:00",
      "end": "2026-12-02T11:00:00+01:00",
      "location": "Room 4",
      "organizer": "someone@example.org",
      "uid": "abc-123",
      "sequence": 2,
      "method": "REQUEST"
    },
    "needs_reply": false,
    "language": "de"
  }
}
```

Validation, all fatal to the individual classification (not to the daemon):

- `category` must be a known slug or the literal `unknown`.
- `confidence` is a number in `[0,1]`.
- `reason` is at most 200 characters.
- `facts` is optional; only the typed fields above are accepted. Unknown
  top-level fields are rejected (`Decoder.DisallowUnknownFields`).
- Timestamps must parse as RFC 3339 with an offset; timezone-less values are
  rejected rather than guessed.

Failure handling: one repair attempt appending "your previous output was
invalid: <error>"; then a second attempt with the fallback model if configured;
then `needs_review` with `reason = invalid_model_output` and a warning
notification. HTTP 429/5xx/timeout: retry twice with backoff, then
`needs_review`. Never block the pipeline indefinitely.

Caching: key = SHA-256 of (normalized message content + prompt_version + model),
where `prompt_version` hashes the system prompt and the category file. Cached
classifications skip the API. Cache is LRU-capped at 5000 entries in
`cache.json`.

## 9. Policy engine

Input: validated classification plus the category's action block.
Output: an ordered plan of actions, each with `auto`, `queue`, or `never`.

Decision order:

1. `dry_run` → plan is recorded in the audit log and executed for nothing;
   notifications suppressed.
2. Category is `unknown`, or confidence < `confidence_threshold` → use
   `default_category` and force `notify` + queue any other actions.
3. Category is `never` for this action → skip, audit the skip.
4. Action is dangerous and in `auto` → downgraded to `queue` (see §7).
5. `pause` is set, or the hourly action budget is exhausted, or the burst
   breaker tripped → queue everything except `notify`.
6. Otherwise → `auto`.

Burst breaker: more than `burst_threshold` messages in `burst_window_seconds`
pauses *actions* (not classification), emits one notification, and resumes
automatically after the window. This bounds the damage of a mis-tuned category
or a mail loop.

## 10. Actions

All actions implement:

```go
type Action interface {
    Name() string
    Validate(params map[string]any) error
    Plan(msg Message, facts Facts, params map[string]any) (Plan, error)
    Execute(ctx context.Context, p Plan) (Result, error)
    Reverse(p Plan) (Undo, bool)
}
```

### IMAP (`imap.*`)

| Action | Params | Notes |
|---|---|---|
| `imap.move` | `folder` | `UID MOVE`; fallback `UID COPY` + `UID STORE +FLAGS \Deleted` + targeted `EXPUNGE` |
| `imap.copy` | `folder` | `UID COPY` |
| `imap.flag` | `flag` (default `\Flagged`) | `UID STORE +FLAGS` |
| `imap.unflag` | `flag` | `UID STORE -FLAGS` |
| `imap.seen` | `value` (bool) | dangerous; hidden mail |
| `imap.label` | `label` | Gmail/label servers: copy to the label folder; if the folder is absent, fail cleanly |
| `imap.trash` | — | dangerous; move to `trash_folder`, never `EXPUNGE` the mailbox |

Every operation is UID-scoped on a dedicated connection obtained from the
watcher's client, or a fresh short-lived connection. No global `EXPUNGE`. No
flag changes on UIDs that were not just classified.

### Calendar (`calendar.*`)

- `calendar.tentative_hold`: requires `facts.event`; queries the target
  calendar for overlap in `[start-15m, end+15m]`; if free, creates a VEVENT with
  `STATUS:TENTATIVE`, `TRANSP:OPAQUE`, a stable UID derived from the message
  hash, in the `calendar` param or the account's `hold_calendar` (param wins).
  If busy, queues the hold and notifies with the conflicting event.
- `calendar.create_event`: same, but `STATUS:CONFIRMED` and may carry
  attendees; dangerous, defaults to queue.
- `calendar.rsvp`: updates the attendee copy with `PARTSTAT` from `response`
  and bumps `SEQUENCE`; dangerous, defaults to queue. If the server does not
  implement scheduling (RFC 6638), the action reports "not supported by
  server", leaves the message untouched, and notifies once.

Invitation detection is independent of the category: any `text/calendar` part
with `METHOD:REQUEST` produces facts, so a misclassified invite still cannot
cause an RSVP without the `calendar.rsvp` policy.

### Notification (`notify`)

`beeep.Notify(title, body, icon)` over DBus. Title is the category display
name; body is `From — Subject`, truncated to 120 characters. Token bucket
enforced at `max_per_minute`; duplicate notifications for the same message are
suppressed. Coalescing: more than 5 pending notifications in 10 seconds →
one summary notification. A missing notification daemon (beeep returns an
error) is logged and never fails the action or the pipeline.

### Command (`command.<name>`)

Configuration in `[actions.command.<name>]`; referenced from categories as
`command.<name>` with optional params. Execution:

- `exec.CommandContext`, argv exactly as configured (no shell), environment
  reduced to `PATH`, `HOME`, `LANG`, `KRANTZ_*`, and a scrubbed set.
- Payload on stdin:

```json
{
  "version": 1,
  "account": "work",
  "folder": "INBOX",
  "uid": 4711,
  "message_id": "<...>",
  "subject": "...",
  "from": "...",
  "category": "invoice",
  "confidence": 0.92,
  "facts": { },
  "params": { }
}
```

- No message body is passed unless the command config sets
  `send_body = true`.
- Timeout from config; stdout/stderr capped at 4 KiB and stored in the audit
  record.
- Non-zero exit is an action failure. Retried at most twice with backoff, then
  marked failed with one notification. No infinite loops. A command that was
  `in_flight` when the process died is never re-run automatically (§11).

## 11. State

### `state.json`

```json
{
  "version": 1,
  "paused": false,
  "folders": {
    "work/INBOX": { "uidvalidity": 1234, "last_uid": 5678, "last_seen": "2026-11-27T09:00:00Z" }
  },
  "seen": {
    "<sha256(account|message-id)>": {
      "at": "2026-11-27T09:00:00Z",
      "folder": "INBOX",
      "uid": 5678,
      "category": "invoice",
      "confidence": 0.92,
      "action_ids": ["9f2c..."]
    }
  },
  "pending": [
    {
      "id": "9f2c8a1b4e6d4f0a9b3c2d1e5f607182",
      "created_at": "2026-11-27T09:00:00Z",
      "status": "pending",
      "account": "work",
      "folder": "INBOX",
      "uid": 5678,
      "uidvalidity": 1234,
      "message_id": "<...>",
      "category": "meeting-invite",
      "confidence": 0.88,
      "facts": { },
      "plan": [ { "action": "calendar.rsvp", "params": { "response": "accept" } } ],
      "reason": "queued: calendar.rsvp is dangerous"
    }
  ],
  "undo": [
    {
      "id": "3a7b...",
      "action_id": "9f2c...",
      "kind": "imap.move",
      "reverse": { "account": "work", "folder": "Receipts", "uid": 4711, "to": "INBOX" },
      "at": "2026-11-27T09:00:01Z"
    }
  ],
  "counters": {
    "hour_started": "2026-11-27T09:00:00Z",
    "actions_this_hour": 3,
    "paused_until": "2026-11-27T09:01:00Z"
  },
  "llm_caps": { "response_format": "json_object" }
}
```

Permissions: `state.json` is `0600`, its directory `0700`.

### Atomic persistence

```go
tmp, err := os.CreateTemp(dir, ".state-*")   // 0600
// encode JSON to tmp
tmp.Sync()
tmp.Close()
os.Rename(tmp.Name(), path)                  // atomic publish
d, _ := os.Open(dir)
d.Sync()
d.Close()
```

A `.bak` copy of the previous good snapshot is kept. If both fail to parse, the
daemon does not crash-loop: it logs, starts with empty state, and reconciles
from IMAP over the last 7 days. A parse failure is never silently ignored.

Every mutation sequence (mark seen + enqueue plans + write undo) is applied to
the in-memory snapshot under the mutex and then persisted once. The snapshot is
the commit point.

### Crash windows and idempotency

Before executing a plan, the action is written to `pending` with
`status = "in_flight"`. After success, it moves to `done` and an undo record is
added in the same snapshot. If the process dies in between, startup treats
`in_flight` as "unknown" and verifies against the server:

- move: is the UID still in the source folder? If gone, and the target contains
  a message with the same Message-ID, mark done. Otherwise fail and notify.
- seen/flag: re-read the flag; make the state match the intent.
- calendar create: search for the derived UID; if present, done.
- command: never retried automatically after `in_flight`; marked failed and
  queued for review, because external side effects are unknowable.

Actions are therefore idempotent *at the server*, and the local record is
reconciled rather than trusted blindly.

### Pruning

- `seen` entries older than 90 days are removed.
- `undo` entries older than 90 days are removed.
- completed `pending` entries older than 7 days are removed.
- `pending` items are never auto-pruned.

## 12. Audit

Append-only JSONL, one line per event, `0600`, rotated at 50 MB, five
generations kept. Records contain no message body by default.
`message_id_hash` is the first 16 hex characters of
`SHA-256(account + "|" + message-id)`.

```json
{"ts":"2026-11-27T09:00:00Z","kind":"classification","account":"work","folder":"INBOX","uid":4711,"message_id_hash":"…","category":"invoice","confidence":0.92,"model":"qwen2.5:7b-instruct","prompt_version":"…","latency_ms":840,"tokens_in":1200,"tokens_out":80}
{"ts":"2026-11-27T09:00:01Z","kind":"action","action_id":"9f2c…","action":"imap.move","params":{"folder":"Receipts"},"status":"ok","duration_ms":120}
{"ts":"2026-11-27T09:00:01Z","kind":"queue","action_id":"9f2c…","reason":"dangerous action"}
```

`log_message_bodies = true` writes bodies to a separate `bodies.log` with
`0600` permissions; this is explicitly opt-in and documented as a privacy risk.

## 13. Control socket

- Path: `$XDG_RUNTIME_DIR/krantz/krantz.sock`, directory `0700`, socket `0600`.
- Peer credentials checked with `SO_PEERCRED`; only the daemon's UID may
  connect. Linux-only, matching the target.
- Protocol: newline-delimited JSON, one request per line, one response per
  line; scanner capped at 1 MiB.

```json
{"cmd":"approve","args":{"id":"9f2c…"}}
{"ok":true,"data":{"status":"executed"}}
```

Commands: `status`, `review`, `why`, `approve`, `reject`, `undo`, `pause`,
`resume`. Unknown commands and malformed JSON return `{"ok":false,"error":…}`
without closing the daemon.

`why <id>` returns the stored classification, facts, policy decision, and the
plan — the primary debugging tool for "why did it do that".

## 14. Safety and threat model

Assets: mailbox contents, calendar integrity, credentials, the user's attention.

Threats and mitigations:

| Threat | Mitigation |
|---|---|
| Prompt injection in mail | model cannot choose actions; only category + facts; deterministic policy; body wrapped and labelled untrusted |
| Hallucinated facts (wrong date/attendee) | typed validation, RFC 3339 required, conflict check before any calendar write, dangerous actions queued |
| Destructive action | no hard delete; trash only; dangerous actions downgraded to queue; undo retained 90 days |
| Mail loop / flood | dedupe by account+Message-ID, per-UID cursors, burst breaker, hourly budget, coalesced notifications |
| Duplicate actions after crash | `in_flight` + server-side reconciliation; idempotent operations |
| Credential leak | `password_cmd` only, `0600` files, no secrets in logs or audit, memory-only |
| Malicious endpoint / proxy | response size cap, timeouts, TLS verification, strict JSON decoding |
| Malicious category file (if copied from elsewhere) | strict schema, action registry, dangerous-action floor |
| Local privilege escalation via socket | `0700` dir, `0600` socket, peer UID check |
| Command action injection | no shell, argv list, JSON on stdin, scrubbed env, timeout, output cap |
| Resource exhaustion | max message bytes, max attachment parse size, bounded channels, body cap |
| Silent failure | every failure path produces an audit record; repeated failures produce one notification |

Additional rules:

- HTML is never rendered and remote content is never fetched. Images and
  tracking pixels are dropped during conversion.
- Attachments are never written to disk or executed. Metadata only; `.ics`
  parts are parsed in memory with a 256 KiB cap.
- Mail bodies are sent to the configured LLM endpoint. The config example
  points at a local endpoint; using a hosted API is a documented privacy
  decision, not a default hidden side effect.
- `SIGTERM` drains the action queue with a 10-second deadline; unexecuted items
  remain `pending`.

## 15. Error handling and reconnects

- IMAP connect: `LOGIN`, verify `CAPABILITY`, `LIST` watched folders, then
  `SELECT` read-write. Missing folder or failed login is fatal at startup and
  non-fatal on reconnect.
- IDLE: re-issue every 25 minutes or when the server returns `* OK`. On
  `EXISTS`, fetch `UID SEARCH UID <last_uid+1>:*`. If the server lacks IDLE,
  poll every `poll_interval_seconds`.
- UIDVALIDITY change: reset the cursor, scan messages since
  `now - 7 days` in read-only mode, and process only those not in `seen`.
- Disconnect: exponential backoff from 1 s to 5 minutes with jitter, unlimited
  attempts, one notification per hour maximum while degraded.
- Per-operation deadlines: IMAP 30 s, LLM 60 s, command from config, CalDAV
  30 s.
- Circuit breaker for the LLM: five consecutive transport failures → stop
  calling for 60 s, queue classifications as `needs_review` with a warning,
  resume automatically.

## 16. Testing

Unit and integration tests run with `go test ./...`, `-race` in CI, and
`-fuzz` for parsers.

- **IMAP**: `go-imap/v2/imapserver` in-process. Cases: IDLE wake, fetch of a new
  UID, MOVE with fallback, UIDVALIDITY reset, reconnect, unsupported IDLE
  → polling, folder missing.
- **CalDAV**: `go-webdav`'s CalDAV server in-process. Cases: overlap detection,
  tentative hold created, duplicate UID not recreated, RSVP property rewritten,
  server without scheduling.
- **LLM**: `httptest` server. Cases: valid JSON, unknown category, confidence
  out of range, malformed JSON, oversized response, 429, 500, timeout,
  `response_format` rejected then accepted, prompt-injection fixture.
- **Categories**: table tests for parsing, slug collisions, unknown action,
  dangerous-action downgrade; fuzz the parser.
- **Policy**: full matrix of category × gate × dry-run × budget × burst.
- **Store**: atomic write, truncated file, corrupt file, `.bak` recovery,
  prune.
- **End-to-end**: fixture `.eml` files through extract → classify (fake
  endpoint) → policy → action (in-process servers) → assert audit and state.
- **Race**: the pipeline test runs under `-race` with concurrent watchers.

Golden classification quality (does the model pick the right category?) is not
a unit test. It is a separate `go test -tags=eval` harness that requires a real
endpoint and prints an accuracy/latency/cost table for a corpus.

## 17. Deployment

- Static build: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" ./cmd/krantz`.
- Install to `~/.local/bin/krantz`; unit to
  `~/.config/systemd/user/krantz.service`.

```ini
[Unit]
Description=krantz mail agent
After=network-online.target

[Service]
ExecStart=%h/.local/bin/krantz run
Restart=on-failure
RestartSec=10
RuntimeDirectory=krantz
RuntimeDirectoryMode=0700
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/.local/state/krantz %t/krantz
MemoryMax=512M

[Install]
WantedBy=default.target
```

- `krantz check` verifies IMAP login and folder list, CalDAV access, LLM
  reachability, category validity, and socket/state writability, then exits
  non-zero on the first failure. This is the pre-flight before enabling the
  service.

## 18. Dependencies

| Purpose | Module | Version |
|---|---|---|
| IMAP + IDLE + MOVE | `github.com/emersion/go-imap/v2` | v2.0.0-beta.9 |
| MIME | `github.com/emersion/go-message` | v0.18.2 |
| CalDAV | `github.com/emersion/go-webdav` | v0.8.0 |
| iCalendar | `github.com/arran4/golang-ical` | v0.3.8 |
| Desktop notify | `github.com/gen2brain/beeep` | v0.12.0 |
| TOML | `github.com/BurntSushi/toml` | v1.6.0 |
| Markdown AST | `github.com/yuin/goldmark` | v1.8.7 |
| Action block | `gopkg.in/yaml.v3` | v3.0.1 |
| errgroup | `golang.org/x/sync` | latest |
| HTML tokenizer | `golang.org/x/net/html` | latest |
| Peer credentials | `golang.org/x/sys/unix` | latest |
| Goroutine leak check | `go.uber.org/goleak` | latest, test only |

Deliberately absent: an OpenAI SDK (plain `net/http`), a database driver, and
any cgo dependency. `go.sum` is committed; versions are pinned.

## 19. Milestones

**M0 — Offline skeleton.**
Config load/validate, category parse/validate, `classify --eml`,
`categories validate`, `check` against a mock endpoint. Acceptance: fixtures
classify against `httptest`; invalid category files fail with a precise message.

**M1 — Ingest and classify.**
Watcher with IDLE/poll, dedupe, extraction, LLM client with negotiation and
validation, audit, dry-run logging. Acceptance: in-process IMAP server test,
`-race` clean, injection fixture cannot alter the action plan.

**M2 — Act.**
State store, policy engine, executor, IMAP actions, notifications, review
queue, approve/reject/undo, socket. Acceptance: end-to-end fixture moves mail,
crash simulation reconciles correctly, dangerous actions queue.

**M3 — Calendar.**
CalDAV client, overlap check, tentative hold, invite facts, RSVP queue.
Acceptance: in-process CalDAV tests; conflicting invite never silently
accepted.

**M4 — Harden.**
Reconnect/backoff, UIDVALIDITY reset, burst breaker, circuit breaker, systemd
unit, fuzz targets, documentation. Acceptance: soak test with a simulated
flaky server; no goroutine leak (`goleak`).

**M5 — Tune.**
Golden corpus, category examples, eval harness, cost/latency report.

## 20. Standalone vs. plugin

**Decision: standalone daemon. No mail-client plugin.**

Evolution/EDS plugins are C/Vala, version-coupled, and useless headless; a
Thunderbird WebExtension cannot own long-lived IMAP IDLE, CalDAV writes, and a
durable queue. Either would tie the core to a client that may be closed and
would not remove any of the real work.

Evolution is achieved through seams, in order of cost:

1. **Interfaces**: `MailStore`, `Calendar`, `Notifier`, `Action` — swappable and
   testable.
2. **`command.<name>` action**: external programs in any language, JSON on
   stdin, no shell. This is the supported plugin mechanism.
3. **Control socket**: already present; a tray app, an Evolution-side helper, or
   an MCP/JSON-RPC bridge can query and approve without changing the daemon.
4. **Later, optional**: embedded Starlark (`go.starlark.net`) for in-process
   actions without a rebuild; a SQLite store implementation behind `store.Store`
   if volume or multi-machine use ever demands it.

Go's `plugin` package is explicitly rejected: Linux-only, build-ID fragile,
and unnecessary given the above.

## 21. Risks

| Risk | Mitigation |
|---|---|
| `go-imap/v2` is beta (v2.0.0-beta.9) | pin the exact version; isolate behind `imapx` interfaces; `go-imap` v1 fallback if an upgrade blocks |
| `golang-ical` less complete than Python's `icalendar` | keep the parsed surface small (UID, SEQUENCE, METHOD, DTSTART/DTEND, ORGANIZER, ATTENDEE, SUMMARY, LOCATION); helper for property rewrite; test with real invites |
| CalDAV scheduling varies by server | local event creation + queued RSVP; explicit "not supported" path; no silent success |
| Small local models misclassify | confidence threshold, `needs_review`, fallback model, eval corpus |
| Category file grows unwieldy | single file, validated, `categories validate`, `why` explains decisions |
| Prompt/category drift changes behavior | `prompt_version` in audit; cache keyed on it |

## 22. Decision log

- **Go over Python/Rust**: single static binary, goroutine-per-folder fits the
  concurrency shape, in-process IMAP and CalDAV test servers, ~20 MB RSS. Cost
  accepted: weaker iCalendar library, beta `go-imap/v2`, no in-process dynamic
  plugin system.
- **JSON snapshot over SQLite**: one daemon, one writer, tens of messages per
  day. Transactions and SQL are not needed; atomic replace plus idempotent
  actions cover crash consistency. `store.Store` keeps SQLite a later swap.
- **Unix socket over a second process**: CLI mutations must be serialized
  through the single daemon; a socket is a file, not a service.
- **Model emits category only**: removes prompt-injection-to-action escalation
  as a class of bug.
