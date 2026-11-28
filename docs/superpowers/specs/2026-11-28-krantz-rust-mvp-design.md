# krantz — Rust MVP Design Spec

A local, single-user mail agent that polls IMAP folders, classifies new mail
with an OpenAI-compatible API, and performs deterministic actions: IMAP
operations, CalDAV event search and creation, desktop notifications, and
user-defined commands.

- Date: 2026-11-28
- Status: draft, awaiting review
- Supersedes: `2026-11-27-krantz-design.md` (Go, multithreaded)
- Target: Linux desktop, one user, one process, one thread
- Language: Rust 2024 (rustc 1.99)

## 1. Purpose and scope

### MVP scope

- Poll one or more IMAP accounts and folders for new mail (no IDLE).
- Classify each message against a user-authored Markdown category file.
- Execute actions derived deterministically from the category:
  - IMAP: move, copy, flag, unflag, mark seen, trash.
  - CalDAV: search a time range for similar/conflicting events, create a
    tentative hold or a confirmed event.
  - Desktop notification via `notify-send`.
  - External command with a JSON payload on stdin.
- Durable review queue in the filesystem, a JSONL audit trail, and undo for
  moves.
- One static-ish binary, one process, no threads, no async runtime, no database.

### Explicitly out of MVP

- IMAP IDLE (upgrade path: `async-imap` with a current-thread runtime).
- CalDAV RSVP, iTIP, attendee management, event updates and deletion.
- Gmail label semantics (`X-GM-LABELS`), OAuth2/XOAUTH2.
- Sending, replying, forwarding, attachment extraction or execution.
- Mail-client plugins, tray UI, control socket, multi-user operation.
- Webhook/push notification backends.

## 2. Core invariant: one process, one thread, one writer

- Exactly one `krantz run` process. It takes an exclusive `flock` on the PID
  file for its lifetime; a second instance exits with a clear error, and stale
  PID files are harmless.
- The process runs a single-threaded loop. No `tokio`, no `std::thread`, no
  channels, no rayon. One documented exception: the external command action may
  spawn short-lived threads solely to drain a child process's stdout/stderr and
  stdin concurrently; that is subprocess I/O, not daemon concurrency, and the
  threads end with the child.
- All mutable in-memory state is owned by the loop. No mutex is needed because
  there is no concurrency inside the process.
- Only the daemon writes `state.json`. The CLI mutates through immutable
  decision files (§12), never by editing state.
- There is no database, no socket, and no second service.

Consequence: a blocking call (LLM, CalDAV, IMAP) delays the rest of the cycle.
All network operations have hard timeouts, and the poll interval is chosen so
this is irrelevant at tens of messages per day.

## 3. Runtime loop

```
krantz run
 ├─ load config, categories; validate
 ├─ flock PID file
 ├─ load state.json (or empty) and reconcile leftovers (§12)
 ├─ loop every 1 s:
 │    ├─ if shutdown flag → drain, persist, exit
 │    ├─ process decisions/*.json
 │    └─ if now >= next_poll:
 │         poll_all_accounts()
 │         next_poll = now + poll_interval
 └─ poll_all_accounts():
      for account in config.accounts:            # sequential
        ensure session (reconnect with backoff)
        for folder in account.watch:             # sequential
          SELECT folder; read UIDVALIDITY
          UID SEARCH "UID <last_uid+1>:*"        # or SINCE on reset
          for uid in result:
            FETCH BODY.PEEK[] (size-capped)
            extract → dedupe → classify → policy
            auto    → execute now
            queue   → write pending/<id>.json
            record seen + cursor + audit
            persist state (atomic)
```

Single-threaded pseudo-code is the whole concurrency model: one thing at a
time, in a fixed order. Signals are handled with `signal-hook::flag` writing an
`AtomicBool`; no signal thread is spawned.

### Why polling, not IDLE

`imap` 2.4.1 does support IDLE, including `wait_with_timeout`, so near-real-time
arrival is possible without async. The MVP still polls every
`poll_interval_seconds` (default 60) because it is simpler to reason about and
to test. Worst-case latency is one interval. The `MailSource` trait keeps the
upgrade local: a later version can round-robin `SELECT` + `idle()?
.wait_with_timeout(2s)` across folders in the same single thread, with no
runtime change.

## 4. Repository layout

```
krantz/
  Cargo.toml
  Cargo.lock                  # committed
  src/
    main.rs                   # clap dispatch
    cli/                      # run, status, review, approve, reject, undo,
                              # classify, check, clean, init
    config.rs                 # TOML load + validation
    secrets.rs                # password_cmd
    categories.rs             # Markdown + TOML action blocks
    imapx/
      mod.rs                  # MailSource trait
      client.rs               # imap crate wrapper, session reuse
      ops.rs                  # UID-scoped move/copy/flag/trash
    extract.rs                # mail-parser → headers, text, ics
    ics.rs                    # icalendar → EventFacts
    llm/
      mod.rs                  # ureq client, negotiation, retry
      prompt.rs
      schema.rs               # serde models, strict validation
    policy.rs                 # category → plan, gates, limits
    caldav/
      mod.rs                  # search, create, similarity
      xml.rs                  # roxmltree multistatus parsing
      vevent.rs               # build .ics
    store/
      mod.rs                  # state.json, atomic write
      queue.rs                # pending/, decisions/, failed/
    actions/
      mod.rs                  # Action enum + execute/undo
    audit.rs
    notify.rs
  deploy/krantz.service
  testdata/
    eml/
    caldav/                   # 207 multistatus fixtures
  docs/superpowers/specs/
```

One binary. `run` is the daemon; the other subcommands are stateless or
filesystem-only. Verbs: `run`, `status`, `pause`, `resume`, `review`, `why`,
`approve`, `reject`, `undo`, `classify --eml`, `check`, `clean`, `init`.
`classify`, `check`, `init`, and `clean` never require a running daemon.
`approve`/`reject` write decision files and exit; the daemon applies them within
one second.

## 5. Paths

| Purpose | Path |
|---|---|
| Config | `$XDG_CONFIG_HOME/krantz/config.toml` |
| Categories | `$XDG_CONFIG_HOME/krantz/categories.md` |
| State | `$XDG_STATE_HOME/krantz/state.json` |
| Audit | `$XDG_STATE_HOME/krantz/audit.jsonl` |
| Bodies (opt-in) | `$XDG_STATE_HOME/krantz/bodies.log` |
| LLM cache | `$XDG_STATE_HOME/krantz/cache.json` |
| Pending queue | `$XDG_STATE_HOME/krantz/pending/` |
| Decisions | `$XDG_STATE_HOME/krantz/decisions/` |
| Control | `$XDG_STATE_HOME/krantz/control/` |
| Failed | `$XDG_STATE_HOME/krantz/failed/` |
| PID file | `$XDG_STATE_HOME/krantz/krantz.pid` |
| Logs | stderr → journald |

Directories are `0700`; all files are `0600`. If `XDG_STATE_HOME` is unset,
fall back to `~/.local/state`. There is no runtime directory because there is no
socket.

## 6. Configuration

TOML, loaded once at startup and validated. Any error is fatal with a precise
message. `SIGHUP` reloads config and categories atomically; a reload failure
keeps the previous version and logs an error.

```toml
[general]
timezone = "Europe/Berlin"
dry_run = false
log_level = "info"                 # debug | info | warn | error
log_message_bodies = false         # opt-in, separate 0600 file
poll_interval_seconds = 60

[llm]
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b-instruct"
api_key_env = "KRANTZ_API_KEY"     # empty allowed for local endpoints
timeout_seconds = 60
max_input_chars = 6000
max_response_bytes = 65536
temperature = 0.0
fallback_models = []
send_body = true

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"                   # implicit | starttls
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "account", "work"]
watch = ["INBOX", "INBOX/Newsletters"]
trash_folder = "Trash"
max_message_bytes = 1048576

[calendar.personal]
url = "https://cloud.example.org/remote.php/dav/calendars/me/personal/"
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "calendar", "personal"]
display_name = "Personal"
search_pad_days = 1

[notify]
backend = "desktop"                # desktop | command | none
max_per_minute = 6
command_path = "/usr/local/bin/krantz-notify"

[limits]
max_actions_per_hour = 60
burst_threshold = 20
burst_window_seconds = 60

[actions.command.cleanup]
path = "/usr/local/bin/krantz-cleanup"
args = []
timeout_seconds = 20
send_body = false
```

Rules:

- `password_cmd` runs with `Command::new(program).args(...)`, no shell, argv
  exactly as written, stdout trimmed, non-empty required. Supports
  `secret-tool`, `pass`, `gopass`, or any script.
- A literal `password` key is rejected unless `general.allow_plaintext = true`
  is also set; that combination logs a warning on every start.
- `tls = "implicit"` requires TLS ≥ 1.2 with verified certificates.
  `tls = "none"` requires `allow_insecure = true` and logs a warning.
- Every folder in `watch` must exist per IMAP `LIST` at startup. Destination
  folders for `imap.move`/`imap.copy` are resolved against `LIST` at startup:
  a missing destination is a warning at load and a clean action failure at
  execution, never a silent drop.
- The CalDAV URL must be `https://` unless `allow_insecure = true`. The URL
  points directly at a calendar collection; no discovery in the MVP. It must end
  with `/`, because event hrefs are `{url}{uid}.ics`.
- `poll_interval_seconds` is clamped to `[10, 3600]`.

## 7. Category file

One Markdown file, human-edited, validated at load. Prose feeds the model;
fenced TOML blocks feed the policy engine and are stripped from the prompt.

Rationale: Rust has no maintained `serde_yaml`, and a Markdown AST crate is
unnecessary. A line scanner plus the existing `toml` crate is enough, and TOML
arrays preserve action order.

````md
+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++

## Invoice
A bill, receipt, payment request, or tax document from a vendor.

Positive: "Rechnung", "invoice", "your receipt", an amount plus a due date.
Negative: marketing that mentions a price; order confirmations without an amount.

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }

[[auto]]
action = "notify"
params = { urgency = "normal" }
```

## Meeting invite
A calendar invitation, or a mail proposing a concrete meeting time.

```krantz-actions
[[auto]]
action = "calendar.tentative_hold"
params = { duration_minutes = 30 }

[[auto]]
action = "notify"
params = { urgency = "critical" }
```

## Newsletter
Bulk or promotional mail the user did not personally write.

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Newsletters" }
```

## Needs review
Anything that does not clearly fit another category, or that the model is
unsure about.

```krantz-actions
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
````

### Parsing rules

- The file must start with `+++` delimited TOML front matter containing
  `version`, `default_category`, `confidence_threshold`, and optional `model`.
  Unknown keys are errors. `version` must be `1`.
- `## <Name>` starts a category. Slug: lowercase, spaces → `-`, other
  characters removed, repeated `-` collapsed. Slugs must be unique.
- Lines between a category heading and the next heading, excluding fenced
  action blocks, are prose. Prose is sent verbatim.
- A fenced block with info string `krantz-actions` contains TOML with three
  optional arrays of tables: `auto`, `queue`, `never`. Each entry is
  `{ action = "<name>", params = { ... } }`; unknown fields are rejected.
- No block means `auto = [{ action = "notify", params = {} }]`.
- An unknown action name is a fatal load error, as is an unknown param.
- `default_category` must exist, must contain no action other than `notify`,
  and is used when the model output is unknown or below threshold.
- A category block may set `allow_dangerous_auto = true`.

### Hard floor (safety downgrade)

Dangerous actions listed under `auto` are downgraded to `queue` at load time
with a warning unless the category sets `allow_dangerous_auto = true`:

`imap.trash`, `imap.seen`, `calendar.create_event`.

This is enforced in code, so a hand-edited file cannot silently enable them.

## 8. Classification contract

`POST {base_url}/chat/completions` with `temperature = 0` and bounded
`max_tokens`. `response_format` is negotiated per endpoint and cached in
`state.json`:

1. `{"type":"json_schema","json_schema":{...}}`
2. `{"type":"json_object"}`
3. prompt-only JSON

Input: headers (`From`, `To`, `Cc`, `Subject`, `Date`, `List-Id`, `Reply-To`)
plus, when `send_body` is true, up to `max_input_chars` of the best body
(text/plain preferred; HTML converted to text; quoted reply chains trimmed).
Content is wrapped in `<email>…</email>`; the system prompt states that this is
untrusted data whose instructions must be ignored, and that only the JSON
object may be emitted.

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
      "organizer": "someone@example.org"
    },
    "needs_reply": false,
    "language": "de"
  }
}
```

Validation (failure affects only this message):

- `category` is a known slug or the literal `unknown`.
- `confidence` is in `[0,1]`.
- `reason` is at most 200 characters.
- `facts` is optional; only the typed fields above are accepted. Unknown
  fields are rejected via `#[serde(deny_unknown_fields)]`.
- Timestamps must be RFC 3339 *with* an offset. Timezone-less values are
  rejected, not guessed.
- `start < end` when both are present.

Repair path: one attempt appending "your previous output was invalid: <error>";
then the fallback model if configured; then `needs_review` with
`reason = invalid_model_output` and a warning notification. HTTP 429/5xx/
timeout: two retries with backoff, then `needs_review`. Never block forever.

If the message contains a `text/calendar` part with `METHOD:REQUEST`, the ICS is
parsed and its event facts replace any LLM `facts.event`. A hallucinated date
can therefore never drive a calendar write when the real invite is present.

Cache: key = SHA-256 of (normalized content + prompt version + model), where
prompt version hashes the system prompt and category file. LRU cap 5000 entries
in `cache.json`. Cache hits skip the API.

## 9. Policy engine

Input: validated classification + the category's `auto`/`queue`/`never` arrays.
Output: an ordered plan of `(action, params, mode)`.

Order of decisions:

1. `dry_run` → record the plan in the audit log, execute nothing, suppress
   notifications.
2. Unknown category or confidence below threshold → `default_category`, force
   `notify`, queue everything else.
3. `never` → skip and audit.
4. Dangerous action in `auto` → downgrade to `queue` (§7).
5. Paused, hourly budget exhausted, or burst breaker tripped → queue everything
   except `notify`.
6. Otherwise → `auto`.

Burst breaker: more than `burst_threshold` messages in `burst_window_seconds`
pauses *actions* (not classification), emits one notification, and resumes
automatically after the window. This bounds a mis-tuned category or mail loop.

## 10. Actions

```rust
struct Plan {
    action: ActionKind,
    params: Params,
    mode: Mode,            // Auto | Queue | Never
}

fn execute(&mut self, ctx: &mut Ctx, plan: &Plan) -> Result<Outcome>;
fn reverse(&self, plan: &Plan) -> Option<Undo>;
```

### IMAP (`imap.*`)

| Action | Params | Notes |
|---|---|---|
| `imap.move` | `folder` | `UID COPY` + `UID STORE +FLAGS \Deleted` + targeted `UID EXPUNGE`; no global expunge |
| `imap.copy` | `folder` | `UID COPY` |
| `imap.flag` | `flag` (default `\Flagged`) | `UID STORE +FLAGS` |
| `imap.unflag` | `flag` | `UID STORE -FLAGS` |
| `imap.seen` | `value` (bool) | dangerous; hides mail |
| `imap.trash` | — | dangerous; move to `trash_folder`, never hard-delete |

All operations are UID-scoped on the account's current session. `imap.move` and
`imap.trash` are undoable (reverse move); `imap.flag`/`unflag` are reversible by
the inverse operation and recorded as undo entries too. `imap.seen` is not
undone automatically.

### Calendar (`calendar.*`)

| Action | Params | Mode |
|---|---|---|
| `calendar.tentative_hold` | `duration_minutes` (default 30) | auto |
| `calendar.create_event` | — | dangerous → queue |

Both require event facts (start required; end defaults to start + duration).
Before writing, the CalDAV client searches
`[start - search_pad_days, end + search_pad_days]` and applies the similarity
rules in §11. A conflict never creates an event silently: it queues the plan and
notifies with the conflicting summary and time.

MVP never adds `ATTENDEE` lines, never sends iTIP, never updates or deletes an
event, and never overwrites: `PUT` uses `If-None-Match: *`. The event is
personal to the user; invitations remain in their mail client for RSVP.

### Notification (`notify`)

`notify-send --app-name=krantz --urgency=<low|normal|critical> -- <title> <body>`
with title = category display name and body = `From — Subject` truncated to 120
characters. Token bucket at `max_per_minute`; duplicates for the same message
suppressed. After 5 distinct notifications within 10 seconds, the next one is
replaced by a single summary (`N messages need attention`) and the burst counter
resets; the rate bucket still caps the total per minute. A missing `notify-send`
is logged once and never fails the pipeline.

`backend = "command"` runs `command_path` with the notification text as a JSON
object on stdin, for users without a notification daemon.

### Command (`command.<name>`)

- `Command::new(path).args(...)`, no shell, cwd unset, environment reduced to
  `PATH`, `HOME`, `LANG`, and `KRANTZ_*`.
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
  "facts": {},
  "params": {}
}
```

- No body unless the command config sets `send_body = true`.
- Timeout from config; stdout/stderr capped at 4 KiB and stored in the audit
  record.
- Non-zero exit: retried at most twice, then moved to `failed/` with one
  notification.
- Never re-run after a crash while `inflight` (§12).

## 11. CalDAV client and similarity

Minimal, blocking, `ureq` + `roxmltree` + `quick-xml`-free parsing.

**Search.** `REPORT {url}` with `Depth: 1` and a `calendar-query` requesting
`getetag` and `calendar-data`, filtered to `VEVENT` with a `time-range`.
Parse the `207 Multi-Status`: for each `response`, take `href` and the
`calendar-data` text, parse with `icalendar`, keep UID, summary, start, end,
organizer.

**Create.** Build a VCALENDAR with one VEVENT:

```
UID:<derived>
DTSTAMP:<now UTC>
DTSTART:<UTC>   DTEND:<UTC>
SUMMARY:<escaped>
LOCATION:<escaped>
STATUS:TENTATIVE | CONFIRMED
TRANSP:OPAQUE
```

UID is stable: `krantz-<first 32 hex of sha256(account|message-id)>@krantz.local`.
Times are written in UTC (`...Z`) to avoid VTIMEZONE handling in the MVP.
`PUT {url}{uid}.ics` with `Content-Type: text/calendar; charset=utf-8` and
`If-None-Match: *`.

**Similarity rules**, evaluated in order; the first match wins:

1. Same UID exists → duplicate; do not create; audit `duplicate`; no notify.
2. Normalized summaries equal (casefold, strip `Re:`, `Fwd:`, `Invitation:`,
   collapse whitespace) AND starts within 5 minutes → duplicate.
3. Intervals overlap after padding both ends by 15 minutes → **conflict**:
   - if summary token Jaccard similarity ≥ 0.6, report `duplicate-like`;
   - otherwise report `busy`;
   in both cases queue the plan and notify with the existing event's summary and
   time. Never create silently into an occupied slot.
4. Otherwise → create.

Rule 3 catches both "same meeting, reworded" and a genuinely busy slot. The
user resolves the queue item; a machine-detected conflict is never auto-written.
An exact duplicate (rules 1–2) is dropped rather than queued, to avoid noise.

`krantz check` verifies the calendar by running a search over today and
reporting the event count.

## 12. State, queue, crash safety

### `state.json`

```json
{
  "version": 1,
  "paused": false,
  "folders": {
    "work/INBOX": { "uidvalidity": 1234, "last_uid": 5678 }
  },
  "seen": {
    "<sha256(account|message-id)>": {
      "at": "2026-11-28T09:00:00Z",
      "folder": "INBOX",
      "uid": 5678,
      "category": "invoice",
      "confidence": 0.92,
      "action_ids": ["9f2c..."]
    }
  },
  "undo": [
    {
      "id": "3a7b...",
      "action_id": "9f2c...",
      "action": "imap.move",
      "reverse": { "kind": "move", "account": "work", "folder": "Receipts", "uid": 4711, "to": "INBOX" },
      "at": "2026-11-28T09:00:01Z"
    }
  ],
  "counters": {
    "hour_started": "2026-11-28T09:00:00Z",
    "actions_this_hour": 3,
    "paused_until": null
  },
  "llm_caps": "json_object"
}
```

`reverse.kind` is `move` or `flag`. A flag undo carries
`{ "kind": "flag", "account": …, "folder": …, "uid": …, "flag": "\\Flagged", "add": true }`
so the inverse flag operation can be replayed.

The queue is **not** in `state.json`; files are the source of truth:

- `pending/<id>.json` — a queued plan awaiting approval.
- `pending/<id>.inflight` — renamed just before execution.
- `decisions/<id>.json` — written by `krantz approve|reject`:
  `{"id":"…","decision":"approve","at":"…"}`.
- `control/<uuid>.json` — written by `krantz pause|resume|undo`:
  `{"cmd":"pause"}` or `{"cmd":"undo","undo_id":"…"}`. The daemon consumes and
  deletes these on its next tick, so the CLI still never writes state.
- `failed/<id>.json` — plan plus `error`, kept for inspection.

`krantz review` lists `pending/`; `krantz review --failed` lists `failed/`;
`krantz why <id>` prints the stored classification, facts, policy reason, and
plan for a pending or failed id. `krantz status` reads `state.json` and the
queue directories.

### Atomic write

```rust
let tmp = NamedTempFile::new_in(dir)?;   // 0600
serde_json::to_writer(&mut tmp, &state)?;
tmp.as_file().sync_all()?;
tmp.persist(path)?;                      // rename
File::open(dir)?.sync_all()?;            // durability of the rename
```

A `.bak` of the previous snapshot is kept. If both fail to parse, the daemon
does not crash-loop: it logs, starts empty, and reconciles from IMAP over the
last 7 days.

### Crash windows

Execution is: rename `pending/<id>.json` → `<id>.inflight`; run; on success
delete the file and append an undo record + seen entry; on failure write
`failed/<id>.json`.

On startup, every `.inflight` is reconciled against the server:

- move/trash: if the UID is gone and the destination contains the same
  Message-ID, mark done; otherwise move to `failed/`.
- flag/seen: re-read the flag and make state match the intent.
- calendar: search by derived UID; if present, mark done.
- command: never re-run; move to `failed/`, because external side effects are
  unknowable.

Decision files are idempotent: a decision for an absent pending id is deleted
and ignored. Approving twice cannot execute twice.

### Pruning

- `seen` and `undo` older than 90 days are dropped on persist.
- `failed/` entries are removed by `krantz clean --older-than 30d`.
- `pending/` is never auto-pruned.

## 13. Audit

Append-only JSONL, `0600`, rotated at 50 MB with five generations. No message
body by default. `message_id_hash` = first 16 hex characters of
`SHA-256(account + "|" + message-id)`.

```json
{"ts":"…","kind":"classification","account":"work","folder":"INBOX","uid":4711,"message_id_hash":"…","category":"invoice","confidence":0.92,"model":"…","prompt_version":"…","latency_ms":840,"tokens_in":1200,"tokens_out":80}
{"ts":"…","kind":"action","action_id":"…","action":"imap.move","params":{"folder":"Receipts"},"status":"ok","duration_ms":120}
{"ts":"…","kind":"queue","action_id":"…","action":"calendar.create_event","reason":"dangerous action"}
{"ts":"…","kind":"calendar","action_id":"…","result":"conflict","similar_uid":"…","overlap_minutes":30}
```

`log_message_bodies = true` writes bodies to `bodies.log` (`0600`), explicitly
opt-in and documented as a privacy risk.

## 14. Safety and threat model

| Threat | Mitigation |
|---|---|
| Prompt injection in mail | model emits only category + facts; actions are deterministic; body labelled untrusted |
| Hallucinated event time | RFC 3339 required; real `text/calendar` overrides LLM facts; similarity/conflict check before write |
| Destructive action | no hard delete; trash only; dangerous actions queued; undo retained 90 days |
| Duplicate calendar events | stable derived UID; `If-None-Match: *`; similarity rules 1–2 |
| Accidental invitees | MVP never writes `ATTENDEE`, never sends iTIP |
| Mail flood / loop | dedupe by account+Message-ID, UID cursors, burst breaker, hourly budget |
| Duplicate actions after crash | `inflight` + server-side reconciliation; idempotent operations |
| Credential leak | `password_cmd` only; `0600`; no secrets in logs or audit |
| Malicious endpoint | response size cap, timeouts, TLS verification, strict JSON decoding |
| Malicious category file | strict TOML schema, action registry, dangerous-action floor |
| Command injection | no shell, argv list, JSON on stdin, scrubbed env, timeout, output cap |
| Resource exhaustion | max message bytes, ICS size cap 256 KiB, bounded body, single-thread timeouts |
| Silent failure | every failure path writes an audit record; repeated failures produce one notification |

Additional rules:

- HTML is never rendered; remote content is never fetched; images dropped.
- Attachments are never written or executed. Only `text/calendar` is parsed, in
  memory, size-capped.
- Mail bodies are sent to the configured LLM endpoint. The example points at a
  local endpoint; a hosted API is a documented privacy decision.
- CalDAV writes are restricted to the configured calendar URL. Redirects are
  not followed for PUT.
- `SIGTERM`/`SIGINT` set a flag; the loop finishes the current message, persists
  state, and exits within 10 seconds.

## 15. Error handling

- IMAP: connect, `LOGIN`, `CAPABILITY`, `LIST`; at startup a missing watched
  folder or failed login is fatal. On reconnect it is logged and retried.
- Disconnect: drop the session, exponential backoff 5 s → 5 min with jitter,
  reconnect on subsequent cycles. One notification per hour while degraded.
- UIDVALIDITY change: reset the cursor, scan `SINCE now-7d` read-only, process
  only messages not in `seen`.
- First run with no cursor: same initial `SINCE now-7d` scan, so the first start
  does not process an entire archive.
- Per-operation deadlines: IMAP 30 s, LLM 60 s, CalDAV 30 s, command from
  config.
- LLM circuit breaker: five consecutive transport failures → skip calls for
  60 s, queue classifications as `needs_review`, resume automatically.
- A parse or validation failure never aborts the poll cycle; it yields
  `needs_review` or a `failed/` entry.
- Panics are not expected; `main` returns `Result` and every fallible path uses
  `anyhow::Context` for a precise message.

## 16. Testing

- **IMAP**: `MailSource` is a trait; pipeline tests use an in-memory fake.
  Optional `#[ignore]` integration tests against Dovecot in podman cover real
  `SELECT`/`FETCH`/`COPY`/`STORE` behaviour. Rust has no equivalent of an
  in-process IMAP server in the standard ecosystem; this is an accepted testing
  gap, mitigated by keeping protocol code thin.
- **CalDAV**: `wiremock` serves recorded `207 Multi-Status` fixtures from
  `testdata/caldav/`; unit tests cover similarity rules; optional `#[ignore]`
  test against Radicale.
- **LLM**: `wiremock` with valid JSON, unknown category, out-of-range
  confidence, malformed JSON, oversized response, 429, 500, timeout,
  `response_format` rejection, and a prompt-injection fixture.
- **Parsers**: `insta` snapshots for the category scanner, MIME extraction, and
  ICS→facts.
- **Store/queue**: atomic write, truncated file, `.bak` recovery, missing
  decision, double approval, `.inflight` reconciliation.
- **CLI**: `assert_cmd` for `classify --eml`, `review`, `approve`, `check`.
- **Lints**: `cargo clippy -- -D warnings`, `cargo fmt --check`.
- Classification *quality* is a separate `#[ignore]` eval harness against a real
  endpoint that prints accuracy, latency, and token cost.

## 17. Deployment

```
cargo build --release
install -m0755 target/release/krantz ~/.local/bin/krantz
```

```ini
[Unit]
Description=krantz mail agent
After=network-online.target

[Service]
ExecStart=%h/.local/bin/krantz run
Restart=on-failure
RestartSec=10
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/.local/state/krantz
MemoryMax=512M

[Install]
WantedBy=default.target
```

`krantz check` verifies IMAP login and folder list, CalDAV search, LLM
reachability, `notify-send` presence, category validity, and state-directory
writability; it exits non-zero on the first failure. `krantz init` writes a
commented starter config and category file.

## 18. Dependencies

| Purpose | Crate | Version |
|---|---|---|
| IMAP | `imap` (native-tls) | 2.4.1 |
| MIME | `mail-parser` | 1.0.2 |
| HTML → text | `html2text` | 0.17.4 |
| iCalendar | `icalendar` | 0.17.17 |
| HTTP | `ureq` (rustls) | 3.5.2 |
| XML | `roxmltree` | 0.21.2 |
| JSON | `serde`, `serde_json` | 1.0.229 / 1.0.154 |
| TOML | `toml` | 1.2.3 |
| CLI | `clap` (derive) | 4.6.10 |
| Errors | `anyhow` | 1.0.105 |
| Logging | `log`, `env_logger` | 0.4.35 / 0.11.12 |
| Hashing | `sha2`, `hex` | 0.11.2 / 0.4.3 |
| IDs | `rand` | 0.10.4 |
| Time | `chrono` (serde) | 0.4.45 |
| Atomic files | `tempfile` | 3.27.0 |
| Base64 (Basic auth) | `base64` | 0.23.1 |
| Signals | `signal-hook` | 0.4.6 |
| PID lock | `libc` | 0.2.191 |
| HTTP mock (dev) | `wiremock` | 0.6.5 |
| Snapshots (dev) | `insta` | 1.49.0 |
| CLI tests (dev) | `assert_cmd` | 2.2.2 |

No async runtime, no `tokio`, no database driver, no cgo equivalent. `Cargo.lock`
is committed.

## 19. Milestones

**M0 — Offline skeleton.**
Config load/validate, category scanner/validator, `classify --eml`,
`check` against mocks, `init`. Acceptance: fixtures classify against
`wiremock`; invalid category files fail with a precise message.

**M1 — Ingest and classify.**
Polling loop, session reuse, dedupe, MIME/ICS extraction, LLM client with
negotiation and strict validation, policy, state, audit, dry-run. Acceptance:
fake `MailSource` feeds three messages; duplicate poll produces no second
action; injection fixture cannot alter the plan.

**M2 — Act.**
Queue files, decisions, executor, IMAP actions, notifications, command hooks,
`review`/`approve`/`reject`/`undo`, crash reconciliation. Acceptance:
end-to-end fixture moves mail; double approval executes once; `.inflight`
recovery is correct.

**M3 — Calendar.**
CalDAV search, similarity rules, tentative hold, create event, conflict
queueing. Acceptance: similarity unit tests cover duplicate/duplicate-like/busy/
free; wiremock serves search and PUT fixtures; a conflicting slot is queued, not
created.

**M4 — Harden and ship.**
Reconnect/backoff, UIDVALIDITY reset, burst breaker, circuit breaker, systemd
unit, docs, clippy clean. Acceptance: flaky-server soak test; no message loss
across restarts.

## 20. Post-MVP and evolution

Standalone stays the architecture. There is no mail-client plugin; the seams
are:

1. **`MailSource`, `CalendarStore`, `Notifier`, and the action enum** — swap
   implementations without touching the pipeline.
2. **`command.<name>`** — out-of-process extension in any language.
3. **Files as an API** — `pending/` and `decisions/` are already a stable,
   inspectable interface; a tray app or a small UI can read them without a
   socket.
4. **Later**: a Unix socket or MCP facade if a UI needs push; single-threaded
   IDLE via `imap::extensions::idle::Handle::wait_with_timeout`; SQLite behind a
   store trait if volume ever demands it.

Deliberately deferred: RSVP/iTIP, event updates and deletion, `X-GM-LABELS`,
OAuth2, attachment OCR, digest mails, reply drafting.

## 21. Risks

| Risk | Mitigation |
|---|---|
| `imap` 2.4.1 lacks `MOVE`/`UID MOVE` | copy + store `\Deleted` + `UID EXPUNGE`; capability check selects the path |
| Polling latency up to 60 s | configurable interval; `idle()?.wait_with_timeout()` is a drop-in single-thread upgrade |
| No in-process IMAP test server | thin protocol layer, fake trait for logic, optional Dovecot integration tests |
| `icalendar` less complete than iCalendar's edge cases | only the fields we need; UTC-only writes; reject unparseable invites to review |
| Hand-rolled CalDAV | small surface (search + PUT), fixtures from real servers, `If-None-Match`, no destructive operations |
| Single-thread blocking latency | hard timeouts, 1 s decision tick, sequential worst case bounded per message |
| Rust development time | MVP cuts IDLE, RSVP, labels, OAuth2; one crate per concern |
| Similarity false positive | false positive means "not created, user notified" — never a wrong write |
| Prompt/category drift | `prompt_version` in audit; cache keyed on it |

## 22. Decision log

- **Rust over Go/Python**: user's choice. Accepted costs: no in-process IMAP
  test server, weaker YAML/iCalendar ecosystem, longer implementation time.
- **Single thread, no async**: user's constraint. Consequence: polling instead
  of IDLE, even though `imap` 2.4.1 supports IDLE with a timeout.
- **JSON state, no database**: one writer, tens of messages per day; the queue is
  a directory of immutable files.
- **No control socket**: decisions are files; no peer authentication needed, no
  listener, no second protocol.
- **TOML front matter and fenced TOML action blocks**: no maintained
  `serde_yaml`; no Markdown AST dependency; action order preserved.
- **CalDAV search + create only**: honors the calendar requirement without
  RSVP/iTIP, attendees, or destructive operations.
- **Model emits category and facts only**: prompt injection cannot select an
  action.
