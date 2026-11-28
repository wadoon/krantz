# krantz Rust MVP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a single-threaded Rust daemon that polls IMAP folders, classifies new mail through an OpenAI-compatible API, and executes deterministic IMAP, notification, command, and CalDAV actions with a file-backed review queue.

**Architecture:** One binary, one process, one thread. A 1-second loop processes decision/control files and, on the poll interval, sequentially walks accounts and folders. Each message is fetched, MIME-extracted, classified, resolved to a plan by a deterministic policy engine, and either executed or written to `pending/`. State is a JSON snapshot written atomically; the queue is a directory of immutable files. No async runtime and no database.

**Tech Stack:** Rust 2024 (rustc 1.99), `imap` 2.4.1 (native-tls), `mail-parser`, `html2text`, `icalendar`, `ureq` 3.5, `roxmltree`, `serde`/`serde_json`, `toml`, `clap`, `notify-send` as a subprocess, `wiremock` for tests.

**Spec:** `docs/superpowers/specs/2026-11-28-krantz-rust-mvp-design.md`

## Global Constraints

- Rust edition 2024, `rust-version = "1.99"`. `Cargo.lock` is committed.
- Exactly one process and one thread. No `tokio`, `async-std`, `std::thread`, or channels in `[dependencies]`. (`tokio` may appear under `[dev-dependencies]` only, for `wiremock`.) Network calls are blocking with hard timeouts. Exception: the external command action may use short-lived threads only to drain the child's stdin/stdout/stderr; they must end with the child.
- No database. Mutable state is `state.json`, written temp→fsync→rename→fsync(dir). Queue items are files under `pending/`, `decisions/`, `control/`, `failed/`.
- No shell anywhere. External programs run via `Command::new(program).args(argv)`; command actions receive JSON on stdin.
- Secrets only via `password_cmd`. Directories are `0700`, files `0600`.
- The model emits only `{category, confidence, reason, facts}`. It never selects an action.
- Dangerous actions — `imap.trash`, `imap.seen`, `calendar.create_event` — are downgraded from `auto` to `queue` unless the category sets `allow_dangerous_auto = true`.
- Timestamps must be RFC 3339 with an explicit offset. Naive timestamps are rejected, never guessed.
- CalDAV: never write `ATTENDEE`, never send iTIP, never delete or update an event; `PUT` uses `If-None-Match: *`. The calendar URL ends with `/`.
- Never fetch remote content, never render HTML, never write or execute attachments. `text/calendar` parts are parsed in memory with a 256 KiB cap.
- Every task ends with `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and a commit.

## Review Focus

1. **Non-UTF-8 and HTML-only mail.** A Latin-1 body and an HTML-only message must both yield readable text for classification; no remote image or link is fetched. Owning task: Task 6.
2. **IMAP servers without `MOVE`/`UIDPLUS`.** A move must fall back to `COPY` + `STORE \Deleted` + `UID EXPUNGE` on exactly the target UID, never a global `EXPUNGE`. Owning task: Tasks 12 and 14.
3. **CalDAV server variance.** Relative vs absolute `href`, namespaced XML prefixes (`d:`, `cal:`, `C:`), and missing `calendar-data` must not panic or drop events. Owning task: Task 17.
4. **Naive or DST-ambiguous event times.** `2026-12-02T10:00:00` (no offset) must be rejected into `needs_review`, not interpreted in local time. Owning task: Tasks 7 and 19.
5. **Hostile or sloppy LLM responses.** Extra fields, wrong types, oversized bodies, 429s, and 400s on `response_format` must produce a bounded error path, never a panic or an unbounded read. Owning tasks: Tasks 7 and 8.

---

### Task 1: Cargo scaffold, paths, CLI surface, `init`

**Files:**
- Create: `Cargo.toml`
- Create: `src/main.rs`
- Create: `src/paths.rs`
- Create: `src/cli/mod.rs`
- Create: `src/cli/setup.rs`
- Test: `tests/cli_smoke.rs`

**Interfaces:**
- Consumes: nothing.
- Produces: `Paths` with public fields `config_dir`, `state_dir`, `config_file`, `categories_file`, `state_file`, `audit_file`, `cache_file`, `pending_dir`, `decisions_dir`, `control_dir`, `failed_dir`, `pid_file`; `Paths::from_env() -> anyhow::Result<Paths>`, `Paths::under(root: &Path) -> Paths`, `Paths::ensure(&self) -> anyhow::Result<()>`; CLI subcommands `run|status|pause|resume|review|why|approve|reject|undo|classify|check|clean|init`.

- [ ] **Step 1: Write the failing test**

```rust
// tests/cli_smoke.rs
use std::process::Command;
#[test]
fn init_creates_config_and_categories() {
    let tmp = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_krantz"))
        .env("XDG_CONFIG_HOME", tmp.path().join("config"))
        .env("XDG_STATE_HOME", tmp.path().join("state"))
        .arg("init")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(tmp.path().join("config/krantz/config.toml").is_file());
    assert!(tmp.path().join("config/krantz/categories.md").is_file());
}
```

- [ ] **Step 2: Run it to verify it fails**

Run: `cargo test --test cli_smoke -v`
Expected: FAIL — no `Cargo.toml`/binary.

- [ ] **Step 3: Implement**

`Cargo.toml`: package `krantz`, edition 2024, `rust-version = "1.99"`. Dependencies (exact):

```toml
anyhow = "1.0.105"
base64 = "0.23"
chrono = { version = "0.4.45", features = ["serde"] }
clap = { version = "4.6", features = ["derive"] }
env_logger = "0.11"
hex = "0.4"
html2text = "0.17"
icalendar = "0.17"
imap = "=2.4.1"
libc = "0.2"
log = "0.4"
mail-parser = "1.0"
native-tls = "0.2"
rand = "0.10"
roxmltree = "0.21"
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
sha2 = "0.11"
signal-hook = "0.4"
tempfile = "3.27"
toml = "1.2"
ureq = "3.5"
url = "2.5"
```

Dev-dependencies: `insta = "1.49"`, `wiremock = "0.6"`, `tokio = { version = "1", features = ["macros", "rt"] }` (test-only; tokio must not appear in `[dependencies]`).

`Paths::under(root)` layout: `config/config.toml`, `config/categories.md`, `state/{state.json,audit.jsonl,cache.json,pending,decisions,control,failed,krantz.pid}`. `ensure()` creates dirs `0700`; `init` writes starter files atomically with `0600` and refuses to overwrite without `--force`. `init` content: a commented config matching the spec's example and a two-category `categories.md`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test --test cli_smoke -v && cargo run -- --help`
Expected: PASS; help lists all subcommands.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock src tests
git commit -m "feat: scaffold krantz with paths, CLI, and init"
```

---

### Task 2: Domain model and action encoding

**Files:**
- Create: `src/model.rs`
- Modify: `src/main.rs` (add `mod model;`)
- Test: inline `src/model.rs` tests.

**Interfaces:**
- Consumes: nothing.
- Produces:
```rust
pub struct MessageRef { pub account: String, pub folder: String, pub uid: u32, pub uidvalidity: u32, pub message_id: String }
pub enum Mode { Auto, Queue, Never }
pub enum Urgency { Low, Normal, Critical }
pub enum ResponseFormat { JsonSchema, JsonObject, Plain }
pub enum Action { ImapMove{folder:String}, ImapCopy{folder:String}, ImapFlag{flag:String}, ImapUnflag{flag:String}, ImapSeen{value:bool}, ImapTrash, CalendarTentativeHold{duration_minutes:u32}, CalendarCreateEvent, Notify{urgency:Urgency}, Command{name:String} }
impl Action { pub fn name(&self) -> &'static str; pub fn is_dangerous(&self) -> bool; }
pub struct PlanItem { pub action: Action, pub mode: Mode }
pub struct Amount { pub value: String, pub currency: String }
pub struct EventFacts { pub summary: String, pub start: String, pub end: Option<String>, pub location: Option<String>, pub organizer: Option<String> }
pub struct Facts { pub deadline: Option<String>, pub amount: Option<Amount>, pub event: Option<EventFacts>, pub needs_reply: Option<bool>, pub language: Option<String> }
pub struct Classification { pub category: String, pub confidence: f64, pub reason: String, pub facts: Facts }
pub struct Extracted { pub message_id: String, pub from: String, pub subject: String, pub date: String, pub list_id: Option<String>, pub text: String, pub ics: Option<String>, pub attachments: Vec<AttachmentMeta> }
pub struct AttachmentMeta { pub name: String, pub size: usize }
```

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn action_json_contract() {
    let a = Action::ImapMove { folder: "Receipts".into() };
    assert_eq!(serde_json::to_string(&a).unwrap(),
        r#"{"action":"imap.move","params":{"folder":"Receipts"}}"#);
    assert_eq!(serde_json::from_str::<Action>(&serde_json::to_string(&a).unwrap()).unwrap(), a);
}
#[test]
fn danger_floor_set() {
    assert!(Action::ImapTrash.is_dangerous());
    assert!(Action::ImapSeen { value: true }.is_dangerous());
    assert!(Action::CalendarCreateEvent.is_dangerous());
    assert!(!Action::CalendarTentativeHold { duration_minutes: 30 }.is_dangerous());
    assert!(!Action::Notify { urgency: Urgency::Normal }.is_dangerous());
}
#[test]
fn classification_rejects_unknown_fields() {
    let j = r#"{"category":"x","confidence":0.5,"reason":"r","bogus":1}"#;
    assert!(serde_json::from_str::<Classification>(j).is_err());
}
```

- [ ] **Step 2: Run to verify failure**

Run: `cargo test model:: -v`
Expected: FAIL — module/types missing.

- [ ] **Step 3: Implement**

Use `#[serde(tag = "action", content = "params", rename_all = "snake_case")]` with per-variant `#[serde(rename = "imap.move")]` etc. so the wire names are dotted. Derive `Clone, Debug, PartialEq, Serialize, Deserialize`. Add `#[serde(deny_unknown_fields)]` to `Facts`, `EventFacts`, `Classification`, `Amount`, `AttachmentMeta`. `Facts` fields are all `#[serde(default)]` so `{}` parses.

- [ ] **Step 4: Run to verify pass**

Run: `cargo test model:: -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add src/model.rs src/main.rs
git commit -m "feat: add domain model and action encoding"
```

---

### Task 3: Configuration load and validation

**Files:**
- Create: `src/config.rs`
- Modify: `src/main.rs`
- Test: inline `src/config.rs` tests with TOML fixtures in `testdata/config/`.

**Interfaces:**
- Consumes: `Paths` (Task 1).
- Produces:
```rust
pub enum TlsMode { Implicit, Starttls }
pub struct General { pub timezone: String, pub dry_run: bool, pub log_level: String, pub log_message_bodies: bool, pub poll_interval_seconds: u64, pub allow_insecure: bool, pub allow_plaintext: bool }
pub struct LlmConfig { pub base_url: String, pub model: String, pub api_key_env: Option<String>, pub timeout_seconds: u64, pub max_input_chars: usize, pub max_response_bytes: usize, pub temperature: f32, pub fallback_models: Vec<String>, pub send_body: bool }
pub struct AccountConfig { pub host: String, pub port: u16, pub tls: TlsMode, pub username: String, pub password_cmd: Vec<String>, pub watch: Vec<String>, pub trash_folder: String, pub max_message_bytes: usize }
pub struct CalendarConfig { pub url: String, pub username: String, pub password_cmd: Vec<String>, pub display_name: String, pub search_pad_days: i64 }
pub struct NotifyConfig { pub backend: NotifyBackend, pub max_per_minute: u32, pub command_path: Option<String> }
pub enum NotifyBackend { Desktop, Command, None }
pub struct CommandConfig { pub path: String, pub args: Vec<String>, pub timeout_seconds: u64, pub send_body: bool }
pub struct LimitsConfig { pub max_actions_per_hour: u32, pub burst_threshold: u32, pub burst_window_seconds: u64 }
pub struct ActionsConfig { pub command: std::collections::BTreeMap<String, CommandConfig> }
pub struct Config { pub general: General, pub llm: LlmConfig, pub accounts: BTreeMap<String, AccountConfig>, pub calendars: BTreeMap<String, CalendarConfig>, pub notify: NotifyConfig, pub limits: LimitsConfig, pub actions: ActionsConfig }
impl Config { pub fn load(path: &Path) -> anyhow::Result<Config>; pub fn parse(s: &str) -> anyhow::Result<Config>; pub fn validate(&self) -> anyhow::Result<()>; }
```

- [ ] **Step 1: Write failing tests**

```rust
#[test]
fn parses_spec_example() { let c = Config::parse(include_str!("../testdata/config/full.toml")).unwrap(); assert_eq!(c.accounts["work"].port, 993); assert_eq!(c.general.poll_interval_seconds, 60); }
#[test]
fn clamps_poll_interval() { let c = Config::parse(&include_str!("../testdata/config/full.toml").replace("poll_interval_seconds = 60", "poll_interval_seconds = 5")).unwrap(); c.validate().unwrap(); assert_eq!(c.general.poll_interval_seconds, 10); }
#[test]
fn rejects_calendar_url_without_slash() { /* parse, mutate url, validate -> Err mentioning trailing slash */ }
#[test]
fn rejects_unknown_key() { assert!(Config::parse("[general]\nbogus = 1\n").is_err()); }
#[test]
fn rejects_literal_password_without_optin() { /* account.password -> Err */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test config:: -v`; expect missing module.

- [ ] **Step 3: Implement**

`#[serde(deny_unknown_fields)]` on every struct; `#[serde(default = "...")]` for `poll_interval_seconds` (60), `max_message_bytes` (1048576), `trash_folder` (`"Trash"`), `search_pad_days` (1), `max_per_minute` (6), limits, `timeout_seconds` (60/20). TOML table names via `#[serde(rename = "account")]`, `"calendar"`, `"actions"`. `validate()` clamps poll to `[10,3600]`, requires a trailing `/` on calendar URLs, rejects plaintext passwords unless `allow_plaintext`, rejects `tls = "none"` unless `allow_insecure`, requires non-empty `watch`, and validates `base_url` starts with `http`.

- [ ] **Step 4: Run to verify pass** — `cargo test config:: -v`.

- [ ] **Step 5: Commit**

```bash
git add src/config.rs src/main.rs testdata/config
git commit -m "feat: load and validate TOML configuration"
```

---

### Task 4: Secret resolution

**Files:**
- Create: `src/secrets.rs`
- Modify: `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: nothing.
- Produces: `pub fn resolve(cmd: &[String]) -> anyhow::Result<String>` — runs argv exactly, no shell, trims trailing newline, rejects empty output.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn returns_trimmed_stdout() { assert_eq!(resolve(&["printf".into(), "hunter2\n".into()]).unwrap(), "hunter2"); }
#[test] fn empty_output_is_error() { assert!(resolve(&["true".into()]).is_err()); }
#[test] fn nonzero_exit_is_error() { assert!(resolve(&["false".into()]).is_err()); }
#[test] fn no_shell_interpretation() { assert!(resolve(&["echo hi; id".into()]).is_err()); }
```

- [ ] **Step 2: Run to verify failure** — `cargo test secrets:: -v`.

- [ ] **Step 3: Implement** with `std::process::Command`, `output()`, check `status.success()`, `String::from_utf8`, `trim_end_matches(['\r','\n'])`, reject empty. Never log the value.

- [ ] **Step 4: Run to verify pass** — `cargo test secrets:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: resolve secrets via password_cmd"`

---

### Task 5: Category scanner, action registry, prompt text

**Files:**
- Create: `src/categories.rs`
- Create: `testdata/categories/basic.md`
- Modify: `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: `Action`, `Mode` (Task 2); `toml`.
- Produces:
```rust
pub struct Category { pub name: String, pub slug: String, pub prose: String, pub auto: Vec<Action>, pub queue: Vec<Action>, pub never: Vec<Action>, pub allow_dangerous_auto: bool }
pub struct CategorySet { pub version: u32, pub default_category: String, pub confidence_threshold: f64, pub model: Option<String>, pub categories: Vec<Category>, pub prompt_version: String }
impl CategorySet { pub fn parse(src: &str) -> anyhow::Result<CategorySet>; pub fn get(&self, slug: &str) -> Option<&Category>; pub fn default(&self) -> &Category; pub fn prompt_text(&self) -> String; }
pub fn parse_action(name: &str, params: &toml::Table) -> anyhow::Result<Action>;
```

- [ ] **Step 1: Write failing tests**

```rust
const SRC: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Invoice
A vendor bill.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
## Needs review
Anything else.
```krantz-actions
[[auto]]
action = "notify"
```
"#;
#[test] fn parses_categories_and_actions() { let c = CategorySet::parse(SRC).unwrap(); assert_eq!(c.categories.len(), 2); assert_eq!(c.get("invoice").unwrap().auto[0], Action::ImapMove{folder:"Receipts".into()}); }
#[test] fn prompt_excludes_action_blocks() { let c = CategorySet::parse(SRC).unwrap(); let p = c.prompt_text(); assert!(p.contains("invoice")); assert!(!p.contains("krantz-actions")); assert!(!p.contains("Receipts")); }
#[test] fn unknown_action_is_error() { /* action = "imap.explode" -> Err */ }
#[test] fn dangerous_auto_is_downgraded() { /* imap.trash under [[auto]] ends up in queue, auto empty */ }
#[test] fn duplicate_slug_is_error() { /* two "Needs review" */ }
#[test] fn wrong_version_is_error() { /* version = 2 */ }
#[test] fn missing_default_category_is_error() { /* default_category = "nope" */ }
#[test] fn default_category_may_only_notify() { /* auto move in the default -> Err */ }
#[test] fn prompt_version_changes_with_prose() { let a = CategorySet::parse(SRC).unwrap().prompt_version; let b = CategorySet::parse(&SRC.replace("A vendor bill.", "A bill.")).unwrap().prompt_version; assert_ne!(a,b); }
```

- [ ] **Step 2: Run to verify failure** — `cargo test categories:: -v`.

- [ ] **Step 3: Implement**

Scanner states: `FrontMatter`, `Prose`, `Actions`. Front matter is TOML between leading `+++` lines; action blocks are fences whose info string is exactly `krantz-actions`. Derive `Clone` on `Category` and `CategorySet`: both the LLM client and the policy engine hold one. `parse_action` matches `imap.move|imap.copy|imap.flag|imap.unflag|imap.seen|imap.trash|calendar.tentative_hold|calendar.create_event|notify|command.<name>` and destructures a params struct with `deny_unknown_fields`. Unknown params and unknown action names are errors. `command.*` requires the suffix to be non-empty. Downgrade dangerous `auto` entries to `queue` with a `log::warn!` unless `allow_dangerous_auto = true`. `prompt_version` = first 16 hex of SHA-256 over front matter + all prose. `prompt_text` renders `## {name} (slug: {slug})\n{prose}` joined by blank lines.

- [ ] **Step 4: Run to verify pass** — `cargo test categories:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: parse categories and action blocks"`

---

### Task 6: MIME, HTML, and ICS extraction

**Files:**
- Create: `src/extract.rs`
- Create: `src/ics.rs`
- Create: `testdata/eml/{plain,html_only,latin1,invite,no_msgid}.eml`
- Modify: `src/main.rs`
- Test: inline plus `insta` snapshots.

**Interfaces:**
- Consumes: `Extracted`, `AttachmentMeta`, `EventFacts` (Task 2).
- Produces: `pub fn extract(raw: &[u8], max_body_chars: usize) -> anyhow::Result<Extracted>`; `pub fn parse_invite(ics: &str) -> anyhow::Result<Option<EventFacts>>`; `pub const MAX_ICS_BYTES: usize = 262_144;`

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn extracts_plain_text_and_headers() { /* subject "Hello", from, body contains "world" */ }
#[test] fn html_only_becomes_text() { let e = extract(include_bytes!("../testdata/eml/html_only.eml"), 6000).unwrap(); assert!(e.text.contains("Hello")); assert!(!e.text.contains("<p>")); }
#[test] fn latin1_body_is_decoded() { let e = extract(include_bytes!("../testdata/eml/latin1.eml"), 6000).unwrap(); assert!(e.text.contains("Grüße")); }
#[test] fn invite_is_detected_and_parsed() { let e = extract(include_bytes!("../testdata/eml/invite.eml"), 6000).unwrap(); let ev = parse_invite(e.ics.as_deref().unwrap()).unwrap().unwrap(); assert_eq!(ev.summary, "Kickoff"); assert!(ev.start.ends_with("+01:00") || ev.start.ends_with('Z')); }
#[test] fn missing_message_id_synthesizes_hash() { let e = extract(include_bytes!("../testdata/eml/no_msgid.eml"), 6000).unwrap(); assert!(e.message_id.starts_with("sha256:")); }
#[test] fn naive_ics_start_is_rejected() { let ics = "BEGIN:VCALENDAR\nBEGIN:VEVENT\nSUMMARY:x\nDTSTART:20261202T100000\nEND:VEVENT\nEND:VCALENDAR"; assert!(parse_invite(ics).is_err()); }
```

- [ ] **Step 2: Run to verify failure** — `cargo test extract:: ics:: -v`.

- [ ] **Step 3: Implement**

Use `mail_parser::MessageParser::default().parse(raw)`. Header access via `msg.subject()`, `msg.from()`, `msg.date()`, `msg.message_id()`, `msg.list_id()`; decode with `to_string()` where available. Body: prefer `body_text(0)`; else `body_html(0)` through `html2text::from_read(html.as_bytes(), 80)`. Truncate on a char boundary to `max_body_chars`. Normalize CRLF. Walk parts for `text/calendar`; cap at `MAX_ICS_BYTES` before parsing; collect attachment names/sizes only. `parse_invite` uses `icalendar::Calendar::from_str`, requires `METHOD:REQUEST`, and accepts `DTSTART` only when it carries a TZID-resolvable VTIMEZONE or an explicit `Z`/offset; otherwise return an error naming the field.

- [ ] **Step 4: Run to verify pass** — `cargo test extract:: ics:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: extract headers, text, and calendar invitations"`

---

### Task 7: Classification validation, prompt, cache

**Files:**
- Create: `src/llm/mod.rs`
- Create: `src/llm/prompt.rs`
- Create: `src/store/cache.rs`
- Modify: `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: `Classification`, `Facts`, `CategorySet` (Tasks 2, 5).
- Produces:
```rust
pub fn validate(cls: &Classification, cats: &CategorySet) -> anyhow::Result<()>;
pub fn build_prompt(cats: &CategorySet, ex: &Extracted, send_body: bool, max_chars: usize) -> (String, String);
pub struct Cache { /* entries + order */ }
impl Cache { pub fn new(cap: usize) -> Self; pub fn key(content: &str, prompt_version: &str, model: &str) -> String; pub fn get(&self, k: &str) -> Option<&Classification>; pub fn put(&mut self, k: String, v: Classification); pub fn load(path: &Path) -> anyhow::Result<Self>; pub fn save(&self, path: &Path) -> anyhow::Result<()>; }
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn rejects_confidence_out_of_range() { /* 1.2 -> Err */ }
#[test] fn rejects_long_reason() { /* 201 chars -> Err */ }
#[test] fn rejects_naive_start() { /* facts.event.start = "2026-12-02T10:00:00" -> Err */ }
#[test] fn accepts_explicit_offset_and_z() { /* +01:00 and Z both Ok */ }
#[test] fn rejects_unknown_category_unless_unknown() { /* "bogus" -> Err; "unknown" -> Ok */ }
#[test] fn cache_evicts_oldest_at_capacity() { /* cap 2, put 3 */ }
#[test] fn prompt_contains_slugs_and_email_wrapper() { /* system has slug, user starts with "<email>" */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test llm:: store::cache:: -v`.

- [ ] **Step 3: Implement**

`validate` checks: category exists or is `unknown`; confidence finite in `[0,1]`; reason chars ≤ 200; for `facts.event`, parse `start` and optional `end` with `chrono::DateTime::parse_from_rfc3339` (this rejects naive values), require `start < end`. `build_prompt`: system text with category `prompt_text()`, output JSON contract, the untrusted-data rule; user text `"<email>\n" + headers + (if send_body { text truncated }) + "\n</email>"`. `Cache::key` = SHA-256 of `content + "\0" + prompt_version + "\0" + model`, hex; LRU via a `VecDeque<String>` of keys.

- [ ] **Step 4: Run to verify pass** — `cargo test llm:: store::cache:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: validate classifications and build prompts"`

---

### Task 8: OpenAI-compatible client

**Files:**
- Create: `src/llm/client.rs`
- Modify: `src/llm/mod.rs`, `src/main.rs`
- Test: `tests/llm_client.rs` (wiremock).

**Interfaces:**
- Consumes: `LlmConfig` (Task 3), `Classification`, `CategorySet`, `Extracted` (Tasks 2, 5), `build_prompt`, `validate`, `Cache` (Task 7).
- Produces:
```rust
pub trait Classifier { fn classify(&mut self, ex: &Extracted) -> anyhow::Result<Classification>; fn caps(&self) -> Option<ResponseFormat> { None } }
pub struct LlmClient { /* agent, cfg, cats, cache */ }
impl LlmClient { pub fn new(cfg: LlmConfig, cats: CategorySet) -> anyhow::Result<Self>; pub fn response_format(&self) -> ResponseFormat; pub fn set_response_format(&mut self, f: ResponseFormat); pub fn load_cache(&mut self, path: &Path) -> anyhow::Result<()>; pub fn save_cache(&self, path: &Path) -> anyhow::Result<()>; }
impl Classifier for LlmClient { fn classify(&mut self, ex: &Extracted) -> anyhow::Result<Classification>; }
```

- [ ] **Step 1: Write failing tests** (wiremock, `#[tokio::test]`)

```rust
#[tokio::test]
async fn returns_valid_classification() { /* 200 with {"category":"invoice","confidence":0.9,"reason":"r"} */ }
#[tokio::test]
async fn falls_back_when_json_schema_is_rejected() { /* first request 400 "response_format", second 200 */ }
#[tokio::test]
async fn retries_429_then_succeeds() { /* 429, 429, 200 */ }
#[tokio::test]
async fn oversized_response_is_an_error() { /* body larger than max_response_bytes */ }
#[tokio::test]
async fn malformed_json_triggers_one_repair_then_fails() { /* assert exactly 2 POSTs */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test --test llm_client -v`.

- [ ] **Step 3: Implement**

`ureq::Agent` with `timeout_global`. Request JSON: `model`, `messages`, `temperature`, `response_format` per caps. Read at most `max_response_bytes` via `body_mut().as_reader().take(n)` and `serde_json::from_reader`. On 400 whose body mentions `response_format`, step the caps down and retry once. On 429/5xx, retry twice with 1 s/3 s sleeps. On parse/validation failure, re-ask once with the error appended, then try the first `fallback_models` entry once, then return the error. Never log the API key; send `Authorization: Bearer` only when the env var is non-empty. `LlmClient::classify` consults its own `Cache` first, calls `validate`, and stores the result; `load_cache`/`save_cache` persist it at the path the daemon chooses.

- [ ] **Step 4: Run to verify pass** — `cargo test --test llm_client -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add OpenAI-compatible classifier client"`

---

### Task 9: State store

**Files:**
- Create: `src/store/mod.rs`
- Create: `src/store/atomic.rs`
- Create: `src/store/state.rs`
- Modify: `src/main.rs`
- Test: inline with `tempfile`.

**Interfaces:**
- Consumes: `Paths` (Task 1).
- Produces:
```rust
pub struct FolderCursor { pub uidvalidity: u32, pub last_uid: u32 }
pub struct SeenEntry { pub at: String, pub folder: String, pub uid: u32, pub category: String, pub confidence: f64, pub action_ids: Vec<String> }
pub enum Undo { Move { account: String, folder: String, uid: u32, to: String } }
pub struct UndoEntry { pub id: String, pub action_id: String, pub action: String, pub reverse: Undo, pub at: String }
pub struct Counters { pub hour_started: String, pub actions_this_hour: u32, pub paused_until: Option<String> }
pub struct State { pub version: u32, pub paused: bool, pub folders: BTreeMap<String, FolderCursor>, pub seen: BTreeMap<String, SeenEntry>, pub undo: Vec<UndoEntry>, pub counters: Counters, pub llm_caps: ResponseFormat }
impl State { pub fn load(path: &Path) -> anyhow::Result<State>; pub fn save(&self, path: &Path) -> anyhow::Result<()>; pub fn prune(&mut self, now: DateTime<Utc>, days: i64); pub fn cursor(&self, key: &str) -> Option<&FolderCursor>; pub fn set_cursor(&mut self, key: String, uidvalidity: u32, last_uid: u32); pub fn is_seen(&self, key: &str) -> bool; pub fn mark_seen(&mut self, key: String, entry: SeenEntry); pub fn record_actions(&mut self, key: &str, ids: &[String]); pub fn push_undo(&mut self, entry: UndoEntry); pub fn take_undo(&mut self, id: &str) -> Option<UndoEntry>; }
pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()>;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn save_load_roundtrip() { /* tempdir, State::default(), save, load, assert */ }
#[test] fn recovers_from_backup_when_primary_is_corrupt() { /* write valid, save twice, corrupt primary, load ok */ }
#[test] fn both_corrupt_is_an_error() { /* Err, not panic */ }
#[test] fn prune_drops_old_seen_and_undo() { /* 100 days old removed, 1 day kept */ }
#[test] fn atomic_write_leaves_no_temp_files() { /* dir entries == [state.json] (+ .bak) */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test store:: -v`.

- [ ] **Step 3: Implement**

`write_atomic`: `NamedTempFile::new_in(parent)`, `chmod 0600`, write, `sync_all`, `persist`, then open the parent dir and `sync_all`. `State::save` writes `.bak` first (copy current file), then atomic write. `load` tries primary, then `.bak`, else error. Defaults: version 1, `llm_caps = JsonObject`. `prune` parses `at`/`hour_started` RFC 3339 and removes entries older than `days`.

- [ ] **Step 4: Run to verify pass** — `cargo test store:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: persist state atomically with backup recovery"`

---

### Task 10: Queue, decisions, and control files

**Files:**
- Create: `src/store/queue.rs`
- Modify: `src/store/mod.rs`, `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: `Paths`, `Action`, `PlanItem`, `MessageRef`, `Facts` (Tasks 1, 2).
- Produces:
```rust
pub struct PendingItem { pub id: String, pub created_at: String, pub msg: MessageRef, pub category: String, pub confidence: f64, pub facts: Facts, pub plan: Vec<PlanItem>, pub reason: String }
pub enum DecisionKind { Approve, Reject }
pub struct Decision { pub id: String, pub decision: DecisionKind, pub at: String }
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlCmd { Pause, Resume, Undo { undo_id: String } }
pub struct FailedItem { pub item: PendingItem, pub error: String }
pub struct Queue { pub root: PathBuf }
impl Queue {
  pub fn new(root: PathBuf) -> Self;
  pub fn enqueue(&self, item: &PendingItem) -> anyhow::Result<()>;
  pub fn pending(&self) -> anyhow::Result<Vec<PendingItem>>;
  pub fn mark_inflight(&self, id: &str) -> anyhow::Result<()>;
  pub fn finish(&self, id: &str) -> anyhow::Result<()>;
  pub fn fail(&self, id: &str, error: &str) -> anyhow::Result<()>;
  pub fn failed(&self) -> anyhow::Result<Vec<FailedItem>>;
  pub fn decisions(&self) -> anyhow::Result<Vec<(PathBuf, Decision)>>;
  pub fn controls(&self) -> anyhow::Result<Vec<(PathBuf, ControlCmd)>>;
  pub fn delete(&self, path: &Path) -> anyhow::Result<()>;
}
pub fn new_id() -> String; // 32 lowercase hex chars
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn enqueue_then_list() { /* one item, deserialize equal, mode 0600 */ }
#[test] fn inflight_rename_and_finish() { /* pending empty after finish */ }
#[test] fn fail_moves_to_failed_dir_with_error() { /* failed() returns item; error file readable */ }
#[test] fn decisions_are_parsed_and_deletable() { /* write approve json, read, delete, empty */ }
#[test] fn control_parses_pause_and_undo() { /* both variants */ }
#[test] fn ids_are_32_hex_and_unique() { /* 1000 ids */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test store::queue:: -v`.

- [ ] **Step 3: Implement**

Files are written through `write_atomic` (Task 9). `pending()`, `failed()`, `decisions()`, `controls()` read `*.json` only, sorted by filename, and skip `.inflight`/temp files. `fail` writes `failed/<id>.json` as `{"item":..., "error":"..."}`; `failed()` parses that envelope into `FailedItem`. `finish` removes `pending/<id>.inflight`. `controls()` deserializes `{"cmd":"pause"}`, `{"cmd":"resume"}`, `{"cmd":"undo","undo_id":"..."}` via `#[serde(tag="cmd", rename_all="snake_case")]`.

- [ ] **Step 4: Run to verify pass** — `cargo test store::queue:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add file-backed queue, decisions, and control"`

---

### Task 11: Policy engine

**Files:**
- Create: `src/policy.rs`
- Modify: `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: `CategorySet`, `Category`, `Classification`, `PlanItem`, `Mode`, `Action` (Tasks 2, 5).
- Produces:
```rust
pub struct PolicyCtx { pub paused: bool, pub actions_this_hour: u32, pub max_actions_per_hour: u32, pub burst_tripped: bool }
pub fn resolve(cats: &CategorySet, cls: &Classification, ctx: &PolicyCtx) -> Vec<PlanItem>;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn auto_stays_auto() { /* category auto move -> Mode::Auto */ }
#[test] fn never_is_dropped() { /* never notify -> absent */ }
#[test] fn low_confidence_uses_default_and_queues_non_notify() { /* 0.5 -> default category, notify Auto, move Queue */ }
#[test] fn unknown_category_uses_default() { /* category "unknown" */ }
#[test] fn paused_queues_everything_but_notify() { /* ctx.paused */ }
#[test] fn budget_exhausted_queues_actions() { /* 60/60 */ }
#[test] fn burst_tripped_queues_actions() { /* burst_tripped */ }
#[test] fn dangerous_auto_stays_auto_when_opted_in() { /* allow_dangerous_auto=true -> Mode::Auto */ }
#[test] fn dangerous_auto_is_queued_by_default() { /* allow_dangerous_auto=false -> Mode::Queue */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test policy:: -v`.

- [ ] **Step 3: Implement**

Resolve the effective category: if `cls.category == "unknown"` or `cls.confidence < cats.confidence_threshold`, use `cats.default()`, set `force_queue = true`, and keep only `notify` as auto. Then walk `never` (skip), `auto` (dangerous and not `allow_dangerous_auto` → queue), `queue` (queue). Apply `ctx` gating: paused/budget/burst turn every non-notify auto into queue. Preserve declaration order.

- [ ] **Step 4: Run to verify pass** — `cargo test policy:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add deterministic policy engine"`

---

### Task 12: IMAP session and `MailSource`

**Files:**
- Create: `src/imapx/mod.rs`
- Create: `src/imapx/client.rs`
- Create: `src/imapx/caps.rs`
- Modify: `src/main.rs`
- Test: inline `caps` tests; `tests/imap_integration.rs` with `#[ignore]`.

**Interfaces:**
- Consumes: `AccountConfig`, `TlsMode` (Task 3), `secrets::resolve` (Task 4).
- Produces:
```rust
pub struct Capabilities { pub move_: bool, pub uidplus: bool, pub idle: bool }
pub fn parse_capabilities(s: &str) -> Capabilities;
pub trait MailSource {
  fn list(&mut self) -> anyhow::Result<Vec<String>>;
  fn select(&mut self, folder: &str) -> anyhow::Result<u32>;            // uidvalidity
  fn search_new(&mut self, last_uid: u32) -> anyhow::Result<Vec<u32>>;
  fn search_since(&mut self, days: u32) -> anyhow::Result<Vec<u32>>;
  fn fetch(&mut self, uid: u32, max_bytes: usize) -> anyhow::Result<Vec<u8>>;
  fn move_uid(&mut self, uid: u32, dest: &str) -> anyhow::Result<()>;
  fn copy_uid(&mut self, uid: u32, dest: &str) -> anyhow::Result<()>;
  fn store_flag(&mut self, uid: u32, flag: &str, add: bool) -> anyhow::Result<()>;
  fn expunge_uid(&mut self, uid: u32) -> anyhow::Result<()>;
  fn contains(&mut self, folder: &str, message_id: &str) -> anyhow::Result<bool>;
  fn caps(&self) -> Capabilities;
}
pub struct ImapSession { /* imap::Session<native_tls::TlsStream<TcpStream>>, caps */ }
impl ImapSession { pub fn connect(acct: &AccountConfig, password: &str) -> anyhow::Result<Self>; }
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn caps_are_case_insensitive_and_tokenized() { let c = parse_capabilities("IMAP4rev1 MOVE UIDPLUS IDLE"); assert!(c.move_ && c.uidplus && c.idle); }
#[test] fn missing_caps_are_false() { let c = parse_capabilities("IMAP4rev1"); assert!(!c.move_ && !c.uidplus); }
```

- [ ] **Step 2: Run to verify failure** — `cargo test imapx:: -v`.

- [ ] **Step 3: Implement**

Connect with `imap::connect((host, port), host, &tls_connector)` for implicit TLS and `imap::connect_starttls(...)` for STARTTLS; both return `Client<native_tls::TlsStream<TcpStream>>`, so store `imap::Session` of that concrete type (no boxing). Then `login`. Cache `CAPABILITY` via `session.capabilities()` into `Capabilities`. `select` returns `mailbox.uid_validity` and errors when absent (RFC 3501 requires it; 0 is not a valid sentinel). `search_new` uses `UID {last+1}:*`; `search_since` uses `SINCE {date}` with `chrono` date formatting. `fetch` uses `UID FETCH {uid} (BODY.PEEK[])` and errors when the fetched body exceeds `max_bytes` (check `RFC822.SIZE` first). `move_uid` prefers `MOVE` only if `caps.move_` and otherwise calls `copy_uid(uid,dest)`, `store_flag(uid,"\\Deleted",true)`, `expunge_uid(uid)`. `expunge_uid` uses `UID EXPUNGE {uid}` when `uidplus`, else returns an error instructing the user to enable UIDPLUS — never call a global `expunge`. `contains` uses `UID SEARCH HEADER Message-ID "<id>"` in the target folder and restores the previous folder selection.

- [ ] **Step 4: Run to verify pass** — `cargo test imapx:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add IMAP session behind MailSource"`

---

### Task 13: Poll cycle, dedupe, UIDVALIDITY

**Files:**
- Create: `src/pipeline.rs`
- Modify: `src/main.rs`
- Test: inline with a `FakeMail` implementing `MailSource`.

**Interfaces:**
- Consumes: `MailSource` (Task 12), `extract` (Task 6), `Classifier` (Task 8), `State`, `SeenEntry` (Task 9), `policy::resolve`, `PolicyCtx` (Task 11), `Config` (Task 3), `CategorySet` (Task 5).
- Produces:
```rust
pub struct PollDeps<'a> { pub mail: &'a mut dyn MailSource, pub classifier: &'a mut dyn Classifier, pub state: &'a mut State, pub cats: &'a CategorySet, pub cfg: &'a Config, pub policy: PolicyCtx }
pub struct PollStats { pub fetched: usize, pub skipped: usize, pub errors: usize }
pub struct ClassifiedMessage { pub seen_key: String, pub msg: MessageRef, pub subject: String, pub from: String, pub category: String, pub confidence: f64, pub facts: Facts, pub plan: Vec<PlanItem> }
pub fn poll_folder(deps: &mut PollDeps, account: &str, folder: &str, acct: &AccountConfig) -> anyhow::Result<(PollStats, Vec<ClassifiedMessage>)>;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn first_poll_returns_three_messages() { /* fake returns 3 uids */ }
#[test] fn second_poll_returns_zero() { /* same uids, fetched == 0 */ }
#[test] fn uidvalidity_change_triggers_rescan() { /* select returns new uidvalidity -> search_since called */ }
#[test] fn duplicate_message_id_is_skipped() { /* two uids, same Message-ID -> 1 result */ }
#[test] fn low_confidence_plan_is_queued() { /* plan contains Mode::Queue, not Auto */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test pipeline:: -v`.

- [ ] **Step 3: Implement**

`poll_folder` is pure with respect to actions: it returns classified messages and lets the runtime dispatch them (Task 21). `select`; compare UIDVALIDITY with the stored cursor; on mismatch or no cursor call `search_since(7)` and reset `last_uid`; otherwise `search_new(last_uid)`. For each UID: `fetch(uid, max_message_bytes)`; `extract`; dedupe key `sha256(account|message_id)`; if seen, skip; `classifier.classify`; `policy::resolve`; update `state.set_cursor` and `state.mark_seen`; save once per folder. Return one `ClassifiedMessage` per new message, including its resolved plan.

- [ ] **Step 4: Run to verify pass** — `cargo test pipeline:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: poll folders with dedupe and cursor recovery"`

---

### Task 14: IMAP actions, executor, undo

**Files:**
- Create: `src/actions/mod.rs`
- Create: `src/actions/imap.rs`
- Modify: `src/main.rs`
- Test: inline with `FakeMail`.

**Interfaces:**
- Consumes: `Action`, `Facts`, `MessageRef`, `Undo`, `UndoEntry` (Tasks 2, 9), `MailSource`, `Config` (Tasks 3, 12).
- Produces:
```rust
pub enum Outcome { Done { undo: Option<UndoEntry>, detail: serde_json::Value }, Queued { reason: String }, Skipped { reason: String } }
pub fn execute_imap(action: &Action, msg: &MessageRef, mail: &mut dyn MailSource, cfg: &Config) -> anyhow::Result<Outcome>;
pub fn undo(entry: &UndoEntry, mail: &mut dyn MailSource) -> anyhow::Result<()>;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn move_uses_copy_store_expunge_in_order() { /* fake records calls == [copy, "\\Deleted +", expunge] */ }
#[test] fn move_never_calls_global_expunge() { /* fake has no global expunge method; compile-time guarantee */ }
#[test] fn expunge_targets_only_the_uid() { /* assert recorded uid */ }
#[test] fn trash_moves_to_configured_folder() { /* Trash */ }
#[test] fn move_produces_reverse_undo() { /* Undo::Move { to: original folder } */ }
#[test] fn flag_and_unflag_are_inverse() { /* +/- flags */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test actions:: -v`.

- [ ] **Step 3: Implement**

`execute_imap` dispatches: move/trash → `move_uid`, undo records `Undo::Move { account, folder: dest, uid, to: source }`; copy → `copy_uid` (no undo); flag/unflag → `store_flag`; seen → `store_flag("\\Seen", value)`; notify/command/calendar return `Skipped { reason: "not an IMAP action" }`. `undo` calls `mail.move_uid` on the reverse entry and translates "UID not found" into a clear error. Never construct a global expunge call.

- [ ] **Step 4: Run to verify pass** — `cargo test actions:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: execute IMAP actions with undo"`

---

### Task 15: Notification service

**Files:**
- Create: `src/notify.rs`
- Modify: `src/main.rs`
- Test: inline plus a fake executable in `tempfile`.

**Interfaces:**
- Consumes: `Urgency` (Task 2), `NotifyConfig` (Task 3).
- Produces:
```rust
pub struct Notification { pub title: String, pub body: String, pub urgency: Urgency }
pub trait Notifier { fn notify(&mut self, n: &Notification) -> anyhow::Result<()>; }
pub struct DesktopNotifier;      // notify-send
pub struct CommandNotifier { path: String }
pub struct NullNotifier;
pub struct Service<N: Notifier> { /* inner, max_per_minute, window_start, count, recent */ }
impl<N: Notifier> Service<N> { pub fn new(inner: N, max_per_minute: u32) -> Self; pub fn notify(&mut self, n: Notification, now: DateTime<Utc>) -> anyhow::Result<bool>; }
impl<N: Notifier> Notifier for Service<N> { fn notify(&mut self, n: &Notification) -> anyhow::Result<()>; }
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn rate_limit_drops_after_budget() { /* 2/min: third returns Ok(false) */ }
#[test] fn window_resets_after_a_minute() { /* advance now */ }
#[test] fn duplicate_body_is_suppressed_within_10s() { /* same title+body twice */ }
#[test] fn sixth_notification_in_10s_becomes_one_summary() { /* inner count == 1 summary, not 6 */ }
#[test] fn command_backend_receives_json_on_stdin() { /* temp shell script writes stdin to a file */ }
#[test] fn missing_notify_send_is_logged_not_fatal() { /* PATH="" -> Ok */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test notify:: -v`.

- [ ] **Step 3: Implement**

`DesktopNotifier` runs `notify-send --app-name=krantz --urgency=<low|normal|critical> <title> <body>`; a spawn error is logged and returned as `Ok(false)`, never `Err`. `CommandNotifier` runs the configured path with a JSON object on stdin. `Service` enforces the token bucket with a fixed 60 s window and a 10 s duplicate map keyed by `title + "\0" + body`. When the 6th distinct notification arrives within 10 s, suppress the batch and call the inner notifier once with `"N messages need attention"`; reset the counter after the summary.

- [ ] **Step 4: Run to verify pass** — `cargo test notify:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add rate-limited desktop notifications"`

---

### Task 16: Command action

**Files:**
- Create: `src/actions/command.rs`
- Modify: `src/actions/mod.rs`, `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: `CommandConfig` (Task 3), `MessageRef`, `Classification`, `Extracted` (Task 2).
- Produces:
```rust
pub struct Payload<'a> { pub msg: &'a MessageRef, pub subject: &'a str, pub from: &'a str, pub category: &'a str, pub confidence: f64, pub facts: &'a Facts, pub params: &'a serde_json::Value, pub body: Option<&'a str> }
pub fn run(cfg: &CommandConfig, payload: &Payload) -> anyhow::Result<CommandOutput>;
pub fn run_with_retries(cfg: &CommandConfig, payload: &Payload) -> anyhow::Result<CommandOutput>; // 3 attempts, 1s/3s backoff
pub struct CommandOutput { pub status: Option<i32>, pub stdout: String, pub stderr: String }
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn payload_arrives_on_stdin_as_json() { /* script: cat > $OUT; assert version==1, account */ }
#[test] fn body_is_omitted_unless_enabled() { /* send_body false -> no "body" key */ }
#[test] fn environment_is_scrubbed() { /* script prints TEST_SECRET; env set in parent; assert empty */ }
#[test] fn timeout_kills_the_process() { /* sleep 5, timeout 1 -> Err */ }
#[test] fn output_is_capped_at_4k() { /* script prints 100k -> stdout.len() <= 4096 */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test actions::command:: -v`.

- [ ] **Step 3: Implement**

`Command::new(path).args(&cfg.args)`, `stdin(Stdio::piped())`, `stdout/stderr(Stdio::piped())`, `env_clear()` then `env("PATH", ...)`, `HOME`, `LANG`, and `KRANTZ_*` from the parent. Write JSON to stdin and wait with a timeout: spawn, then poll `try_wait` every 50 ms until `timeout_seconds`, `kill()` on expiry. Read output through `.take(4096)`. Non-zero status or timeout is retried by `run_with_retries` twice with 1 s/3 s sleeps; the final error is returned to the caller, which records it as `failed/`.

- [ ] **Step 4: Run to verify pass** — `cargo test actions::command:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: run user commands with JSON stdin and timeout"`

---

### Task 17: CalDAV search and XML parsing

**Files:**
- Create: `src/caldav/mod.rs`
- Create: `src/caldav/xml.rs`
- Create: `testdata/caldav/{relative_href,absolute_href,namespaced}.xml`
- Modify: `src/main.rs`
- Test: inline with fixtures + `tests/caldav_wire.rs`.

**Interfaces:**
- Consumes: `CalendarConfig` (Task 3), `secrets` (Task 4), `EventFacts` (Task 2).
- Produces:
```rust
pub struct ExistingEvent { pub uid: String, pub summary: String, pub start: DateTime<Utc>, pub end: DateTime<Utc>, pub organizer: Option<String> }
pub trait CalendarStore { fn search(&mut self, start: DateTime<Utc>, end: DateTime<Utc>) -> anyhow::Result<Vec<ExistingEvent>>; fn create(&mut self, uid: &str, ics: &str) -> anyhow::Result<()>; }
pub fn parse_multistatus(xml: &str, base: &Url) -> anyhow::Result<Vec<ExistingEvent>>;
pub struct CalDavClient { /* agent, base: Url, auth header */ }
impl CalDavClient { pub fn new(cfg: &CalendarConfig, password: &str) -> anyhow::Result<Self>; }
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn relative_href_resolves_against_base() { /* href "x.ics" -> base + x.ics parsed */ }
#[test] fn absolute_href_is_kept() { /* https://other/x.ics */ }
#[test] fn namespaced_prefixes_are_ignored() { /* d:response, cal:calendar-data, C: */ }
#[test] fn missing_calendar_data_is_skipped_not_fatal() { /* one bad response, one good -> 1 event */ }
#[tokio::test] async fn search_sends_report_and_parses() { /* wiremock 207 */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test caldav:: -v`.

- [ ] **Step 3: Implement**

`parse_multistatus` uses `roxmltree::Document::parse` and matches element local names (`response`, `href`, `calendar-data`, `propstat`, `status`). Resolve `href` with `base.join(href)`. Parse `calendar-data` with `icalendar::Calendar::from_str`; keep the first `VEVENT` with a UID and a start; require an offset or `Z` (reject naive). `search` sends `REPORT` with `Depth: 1`, body `calendar-query` requesting `getetag` and `calendar-data` for a `time-range`; Basic auth from `base64`; 207 only. Return `Err` on other statuses with the body truncated to 512 bytes.

- [ ] **Step 4: Run to verify pass** — `cargo test caldav:: -v && cargo test --test caldav_wire -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: search CalDAV calendars and parse multistatus"`

---

### Task 18: CalDAV event creation

**Files:**
- Create: `src/caldav/vevent.rs`
- Modify: `src/caldav/mod.rs`
- Test: inline + `tests/caldav_wire.rs`.

**Interfaces:**
- Consumes: `EventFacts`, `ExistingEvent` (Tasks 2, 17).
- Produces:
```rust
pub enum EventStatus { Tentative, Confirmed }
pub fn build_event(facts: &EventFacts, uid: &str, status: EventStatus, now: DateTime<Utc>) -> anyhow::Result<String>;
pub fn derive_uid(account: &str, message_id: &str) -> String;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn escapes_commas_semicolons_and_newlines() { /* SUMMARY:a\,b\;c\n -> escaped */ }
#[test] fn converts_offset_times_to_utc_z() { /* 10:00+01:00 -> 09:00:00Z */ }
#[test] fn uid_is_stable_and_has_krantz_suffix() { /* same input same uid; @krantz.local */ }
#[test] fn tentative_sets_status_and_transp() { /* STATUS:TENTATIVE */ }
#[test] fn naive_start_is_rejected() { /* Err */ }
#[tokio::test] async fn create_put_has_if_none_match() { /* wiremock header matcher */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test caldav::vevent:: -v`.

- [ ] **Step 3: Implement**

`build_event` writes VCALENDAR/VEVENT with `VERSION:2.0`, `PRODID:-//krantz//EN`, `UID`, `DTSTAMP`, `DTSTART`, `DTEND` (start + 30 min if absent), `SUMMARY`, optional `LOCATION`, `STATUS`, `TRANSP:OPAQUE`. Escape `\`, `,`, `;`, and newlines in text fields. Convert parsed RFC 3339 times to UTC. `derive_uid` = `krantz-{first 32 hex of sha256(account|message_id)}@krantz.local`. `create` does `PUT {base}{uid}.ics` with `If-None-Match: *`, `Content-Type: text/calendar; charset=utf-8`, and errors on 412 with a clear "event already exists" message (caller treats it as duplicate).

- [ ] **Step 4: Run to verify pass** — `cargo test caldav::vevent:: -v && cargo test --test caldav_wire -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: create CalDAV events without overwriting"`

---

### Task 19: Similarity rules and calendar action

**Files:**
- Create: `src/caldav/similar.rs`
- Create: `src/actions/calendar.rs`
- Modify: `src/actions/mod.rs`, `src/caldav/mod.rs`
- Test: inline.

**Interfaces:**
- Consumes: `EventFacts`, `CalendarStore`, `ExistingEvent` (Tasks 2, 17), `Outcome`, `execute_imap`, `undo` (Task 14), `notify::Notifier` (Task 15), `command` (Task 16), `derive_uid`, `build_event`, `EventStatus` (Task 18), `Config` (Task 3), `MailSource` (Task 12).
- Produces:
```rust
pub enum Similarity { Duplicate, DuplicateLike, Busy, Free }
pub fn compare(uid: &str, candidate: &EventFacts, existing: &[ExistingEvent]) -> anyhow::Result<Similarity>;
pub fn normalize_summary(s: &str) -> String;
pub fn jaccard(a: &str, b: &str) -> f64;
pub fn execute_calendar(action: &Action, msg: &MessageRef, facts: &Facts, cal: &mut dyn CalendarStore, cfg: &Config, now: DateTime<Utc>) -> anyhow::Result<Outcome>;
pub struct ActionCtx<'a> { pub msg: &'a MessageRef, pub category: &'a str, pub facts: &'a Facts, pub subject: &'a str, pub from: &'a str, pub body: Option<&'a str>, pub mail: &'a mut dyn MailSource, pub cal: &'a mut dyn CalendarStore, pub notifier: &'a mut dyn Notifier, pub commands: &'a BTreeMap<String, CommandConfig>, pub cfg: &'a Config, pub now: DateTime<Utc> }
pub fn execute_action(action: &Action, ctx: &mut ActionCtx) -> anyhow::Result<Outcome>;
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn same_uid_is_duplicate() { /* derive_uid matches existing -> Duplicate */ }
#[test] fn same_normalized_summary_within_five_minutes_is_duplicate() { /* "Re: Kickoff" vs "kickoff" */ }
#[test] fn reworded_overlap_is_duplicate_like() { /* jaccard >= 0.6 */ }
#[test] fn unrelated_overlap_is_busy() { /* jaccard < 0.6, overlap */ }
#[test] fn disjoint_is_free() { /* 1h gap */ }
#[test] fn naive_candidate_time_is_an_error() { /* compare -> Err */ }
#[test] fn dispatcher_routes_imap_and_notify() { /* execute_action calls FakeMail / FakeNotifier */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test caldav::similar:: actions:: -v`.

- [ ] **Step 3: Implement**

`normalize_summary`: lowercase, strip leading `re:`, `fwd:`, `invitation:`, collapse whitespace, strip punctuation. `jaccard` over token sets. `compare(uid, candidate, existing)`: parse candidate start/end (end = start + duration or +30 min); scan existing: same UID → Duplicate; same normalized summary and `|start-start| <= 5 min` → Duplicate; overlap after padding 15 min → `DuplicateLike` if Jaccard ≥ 0.6 else `Busy`; else Free. `execute_calendar` derives the UID with `derive_uid(msg.account, msg.message_id)`, searches `[start - pad, end + pad]` from config; on Duplicate return `Outcome::Skipped`; on Busy/DuplicateLike return `Outcome::Queued` with a reason containing the other summary and time; on Free build the event and create it, returning `Done` with no undo. `Action::CalendarCreateEvent` uses `EventStatus::Confirmed`, tentative uses `Tentative`. `execute_action` dispatches: IMAP variants → `execute_imap`; calendar variants → `execute_calendar(..., ctx.now)`; `Notify` → `ctx.notifier.notify` with title = `ctx.category`; `Command { name }` → build the payload (body only when that command config sets `send_body`) and call `command::run_with_retries`; unknown command name → `Skipped`.

- [ ] **Step 4: Run to verify pass** — `cargo test caldav::similar:: actions::calendar:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: detect similar events and create holds safely"`

---

### Task 20: Audit log with rotation

**Files:**
- Create: `src/audit.rs`
- Modify: `src/main.rs`
- Test: inline.

**Interfaces:**
- Consumes: nothing.
- Produces: `pub struct Audit { /* file, path, max_bytes, generations */ }`; `Audit::open(path: &Path, max_bytes: u64, generations: u8) -> anyhow::Result<Self>`; `Audit::log(&mut self, event: &serde_json::Value) -> anyhow::Result<()>`; `pub fn message_id_hash(account: &str, message_id: &str) -> String` (first 16 hex of SHA-256 of `account + "|" + message_id`).

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn appends_one_json_object_per_line() { /* two logs -> 2 lines, each parses */ }
#[test] fn rotates_at_threshold_and_keeps_generations() { /* max 200 bytes, 2 gens */ }
#[test] fn file_is_0600() { /* PermissionsExt */ }
#[test] fn message_id_hash_is_stable_and_16_hex() { /* same input same output; len 16; all hex */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test audit:: -v`.

- [ ] **Step 3: Implement** — open with `OpenOptions::append|create`, mode 0600; before writing, if `metadata.len() + line.len() > max_bytes`, rename `audit.jsonl` → `audit.jsonl.1` (shifting `.1`→`.2` up to `generations`) and reopen. Add a `ts` field if the caller did not supply one? No: callers pass `ts`; the plan's callers always set it.

- [ ] **Step 4: Run to verify pass** — `cargo test audit:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add rotating JSONL audit log"`

---

### Task 21: Daemon runtime and reconciliation

**Files:**
- Create: `src/daemon.rs`
- Modify: `src/main.rs`
- Test: inline with fakes and `tempfile`.

**Interfaces:**
- Consumes: everything from Tasks 1–20.
- Produces:
```rust
pub struct Runtime { /* cfg, cats, paths, state, queue, audit, mail, cal, notifier, classifier, next_poll */ }
impl Runtime {
  pub fn new(cfg: Config, cats: CategorySet, paths: Paths) -> anyhow::Result<Self>;   // real clients, loads state, opens audit
  pub fn with_deps(cfg: Config, cats: CategorySet, paths: Paths, mail: Box<dyn MailSource>, cal: Box<dyn CalendarStore>, notifier: Box<dyn Notifier>, classifier: Box<dyn Classifier>) -> anyhow::Result<Self>;
  pub fn tick(&mut self, now: DateTime<Utc>) -> anyhow::Result<()>;                  // decisions + control
  pub fn poll_due(&mut self, now: DateTime<Utc>) -> anyhow::Result<()>;              // poll, dispatch, if due
  pub fn reconcile(&mut self) -> anyhow::Result<()>;                                  // *.inflight
}
pub fn run(paths: Paths) -> anyhow::Result<()>;   // loads config, installs signals, loops
```

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn approve_executes_and_clears_pending() { /* enqueue, write decision, tick, fake recorded move */ }
#[test] fn reject_discards_without_execution() { /* no fake calls */ }
#[test] fn decision_for_missing_pending_is_deleted_without_error() { /* no pending file */ }
#[test] fn double_approval_executes_once() { /* two decisions same id -> 1 call */ }
#[test] fn pause_control_sets_state_and_blocks_auto_actions() { /* control pause, tick, paused true */ }
#[test] fn undo_control_reverses_a_move() { /* enqueue undo entry, control undo, tick, fake move back */ }
#[test] fn poll_dispatches_auto_and_queues_review_plans() { /* poll_due: 1 auto move, 1 queue */ }
#[test] fn inflight_move_reconciles_when_uid_is_gone_and_dest_has_message() { /* finish */ }
#[test] fn inflight_command_is_failed_not_rerun() { /* failed/ entry */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test daemon:: -v`.

- [ ] **Step 3: Implement**

`tick`: read `controls()` → apply pause/resume/undo, delete each file; read `decisions()` → for each, if `pending/<id>.json` exists: `mark_inflight`, execute the plan in order through `execute_action`, record undo entries + seen action ids, `finish` or `fail`; delete the decision. Reject deletes pending. A decision naming an absent pending id is deleted and ignored. Persist state once per tick. `poll_due`: if `now >= next_poll`, for every account/folder call `pipeline::poll_folder`; for each returned `ClassifiedMessage`, write an audit `classification` line, then walk the plan: `Mode::Auto` → `execute_action` (audit `action`, and enqueue on `Outcome::Queued`), `Mode::Queue` → enqueue a `PendingItem` and audit `queue`; on IMAP error, log, drop the session, set backoff; when `log_message_bodies`, append the extracted text to `bodies.log` (`0600`); mirror `classifier.caps()` into `state.llm_caps`; `state.prune(now, 90)`; persist and save the LLM cache. `reconcile`: scan `pending/*.inflight`; for moves, if `mail.contains(dest, message_id)` then finish else fail; for calendar, search by derived UID; for commands, fail. `run`: install `signal_hook::flag::register(SIGTERM|SIGINT, Arc<AtomicBool>)`, loop with `sleep(1s)`, finish the current message, persist, exit when set. The PID lock uses `libc::flock(LOCK_EX|LOCK_NB)` on the pid file.

- [ ] **Step 4: Run to verify pass** — `cargo test daemon:: -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: run tick loop with decisions and reconciliation"`

---

### Task 22: CLI inspection and mutation verbs

**Files:**
- Create: `src/cli/inspect.rs`
- Create: `src/cli/mutate.rs`
- Modify: `src/cli/mod.rs`, `src/main.rs`
- Test: `tests/cli_verbs.rs` with `env!("CARGO_BIN_EXE_krantz")`.

**Interfaces:**
- Consumes: `Paths`, `Queue`, `State`, `ControlCmd`, `Decision` (Tasks 1, 9, 10).
- Produces: behavior for `status`, `review [--failed]`, `why <id>`, `approve <id>`, `reject <id>`, `pause`, `resume`, `undo <id>`, `clean --older-than 30d`.

- [ ] **Step 1: Write failing tests**

```rust
#[test] fn approve_writes_a_decision_file() { /* exit 0; decisions/<id>.json has decision approve */ }
#[test] fn approve_unknown_id_fails() { /* exit != 0, no file */ }
#[test] fn pause_writes_a_control_file() { /* {"cmd":"pause"} */ }
#[test] fn review_lists_pending_titles() { /* stdout contains subject/category */ }
#[test] fn status_reports_paused_and_counts() { /* stdout contains "paused: false" and "pending: 0" */ }
#[test] fn undo_requires_the_daemon() { /* writes control file, prints "queued" */ }
```

- [ ] **Step 2: Run to verify failure** — `cargo test --test cli_verbs -v`.

- [ ] **Step 3: Implement** — read-only verbs load `state.json` best-effort (missing = defaults) and list directories; mutation verbs write through `write_atomic` with `0600` and never touch `state.json`. `clean` deletes `failed/*.json` older than the parsed duration. Output is plain text, stable enough for `grep`.

- [ ] **Step 4: Run to verify pass** — `cargo test --test cli_verbs -v`.

- [ ] **Step 5: Commit** — `git commit -m "feat: add CLI inspection and mutation verbs"`

---

### Task 23: `check`, end-to-end dry run, deployment, docs

**Files:**
- Create: `src/cli/check.rs`
- Create: `tests/e2e.rs`
- Create: `deploy/krantz.service`
- Create: `README.md`
- Create: `examples/config.toml`, `examples/categories.md`
- Modify: `src/main.rs`, `src/cli/mod.rs`

**Interfaces:**
- Consumes: all previous tasks.
- Produces: `krantz check` (exits non-zero on the first failure, prints `ok:`/`fail:` lines); an end-to-end test proving poll → classify → pending → approve → action → audit.

- [ ] **Step 1: Write the failing e2e test**

```rust
#[test]
fn one_message_becomes_a_queued_hold_then_executes() {
    // tempdir paths; FakeMail with one invite message; FakeClassifier -> meeting-invite 0.9;
    // FakeCalendar returns Free; category queues calendar.create_event.
    // 1) poll -> pending/ has one file
    // 2) write decisions/<id>.json approve
    // 3) runtime.tick -> FakeCalendar.create called with an ICS containing STATUS:CONFIRMED
    // 4) audit.jsonl has classification + action lines; pending/ empty
}
```

- [ ] **Step 2: Run to verify failure** — `cargo test --test e2e -v`.

- [ ] **Step 3: Implement**

`check`: validate config + categories; ensure dirs writable; `notify-send --version`; IMAP connect + `LIST`; CalDAV `search(today, tomorrow)`; LLM one minimal request. Each check prints `ok: …` or `fail: …`, returns non-zero if any fail. `e2e` uses the fakes from earlier tasks. Add the systemd unit from the spec, a README with install/init/check/enable steps, and example config/categories matching the spec.

- [ ] **Step 4: Run everything**

Run: `cargo test --all && cargo clippy --all-targets -- -D warnings && cargo fmt --check`
Expected: PASS; `cargo build --release` produces `target/release/krantz`.

- [ ] **Step 5: Commit**

```bash
git add -A
git commit -m "feat: add check, e2e coverage, deployment, and docs"
```

---

## Self-Review Notes

- **Spec coverage:** §1 scope → Tasks 1–23; §2 invariant → Tasks 9, 10, 21; §3 loop → Task 21; §4 layout → task file lists; §5 paths → Task 1; §6 config → Task 3; §7 categories → Task 5; §8 classification → Tasks 7, 8; §9 policy → Task 11; §10 actions → Tasks 14, 15, 16, 19; §11 CalDAV → Tasks 17–19; §12 state/queue → Tasks 9, 10, 21; §13 audit → Task 20; §14 safety → constraints plus Tasks 6, 12, 14, 18; §15 errors → Tasks 8, 12, 21; §16 testing → each task + Task 23; §17 deployment → Task 23; §18 deps → Task 1; §19 milestones → task order; §20 evolution → design retained; §21 risks → addressed in tasks.
- **Type consistency:** `Action` names are dotted in JSON/TOML and camel-free; `MailSource` is the only mailbox interface; `CalendarStore` the only calendar interface; `Outcome` is produced by Tasks 14 and 19 and consumed by Task 21.
- **Deferred, intentionally:** IDLE, RSVP/iTIP, labels, OAuth2, attachment extraction, event updates/deletion, socket/UI. No task implements them.
