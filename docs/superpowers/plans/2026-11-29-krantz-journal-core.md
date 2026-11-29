# krantz — Project Journal Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Maintain a living journal per project: a model-written `SUMMARY.md`, one Markdown file per parallel discussion, a generated `INDEX.md`, a review queue for guard-tripped updates, and both machine and human audit logs. This plan covers the core; attachments/versions, text extraction, and external links follow in the assets plan.

**Architecture:** Projects are immediate subdirectories of `[journal] root` containing `PROJECT.md`. The classifier gains a `project` label. After classification, a `JournalService` (pipeline sink) calls a dedicated journal model with the project summary, generated index, candidate threads, and the mail; the model returns full thread + summary Markdown. Krantz validates structure and size, snapshots, writes atomically, rebuilds the index, and audits. Guard-tripped proposals are queued as files with a diff.

**Tech Stack:** Rust 2024, existing `serde`, `toml`, `chrono`, `sha2`, `tempfile`; no new Rust dependencies in this plan.

**Spec:** `docs/superpowers/specs/2026-11-28-krantz-journal-design.md`

## Global Constraints

- No new dependencies in this plan (attachments add `zip`; links use the existing `url` crate; both are in the assets plan).
- The model writes only `SUMMARY.md` and thread files. `PROJECT.md`, `INDEX.md`, `AUDIT.md`, and `history/` are engine-owned or human-owned as specified.
- The classifier only labels a project; it never chooses or invokes an action.
- A journal failure never blocks mail actions; it is audited and notified.
- All journal writes are atomic (`temp → fsync → rename → dir fsync`), files `0600`, directories `0700`.
- Snapshots are taken before every accepted write; guard-tripped proposals are never applied automatically.
- No mail bodies, attachment contents, or credentials in `audit.jsonl`, `AUDIT.md`, or errors.
- Every task ends with `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and a commit.

## Review Focus

1. **Bad model output.** Missing front matter/headings, title mismatch, an unknown thread, a shrink >40%, or an oversized file must queue for review, never overwrite.
2. **Path safety.** Project slug, thread id, and generated names cannot escape the journal root; symlinks are refused; model output is never a path.
3. **Project-label drift.** Unknown/disabled project slugs are treated as no project; confidence below threshold skips the update; the mail still gets its normal actions.
4. **Failure isolation.** A journal model outage or a disk error never blocks or retries mail actions; one audit record and (once) a notification.
5. **History/undo.** A rejected update leaves files untouched; an accepted update has a snapshot; undo restores the latest snapshot and does not delete history.

---

### Task 1: Journal configuration and paths

**Files:**
- Modify: `src/config.rs`, `src/paths.rs`
- Test: inline `src/config.rs` tests; `testdata/config/full.toml`

**Interfaces:**
- Consumes: `Config`, `Paths`.
- Produces:
```rust
pub struct JournalConfig {
    pub enabled: bool,
    pub root: String,                 // default "~/.local/share/krantz/journal"
    pub min_confidence: f64,          // 0.6
    pub model: String,                // "" = llm.model
    pub max_file_bytes: usize,        // 65536
    pub shrink_guard_percent: u8,     // 40
    pub history_limit: usize,         // 100
}
// Config gains #[serde(default)] pub journal: JournalConfig
// Paths gains pub journal_root: PathBuf (from config root or XDG default)
```

- [ ] **Step 1: Write failing tests** — parse a `[journal]` block; defaults; reject min_confidence outside [0,1], shrink >100, zero sizes; journal optional; `~` root expands via HOME.
- [ ] **Step 2: Run to verify failure** — `cargo test config:: -v`.
- [ ] **Step 3: Implement** — `JournalConfig` with `deny_unknown_fields` and defaults; add to `Config`; validate ranges and non-empty root; add `Paths::journal_root(&self, cfg)` or a resolved field at startup (do not touch the filesystem in config validation). Keep `journal.enabled=false` the default.
- [ ] **Step 4: Run to verify pass** — `cargo test config:: -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: add journal configuration"`

---

### Task 2: Project registry discovery

**Files:**
- Create: `src/journal/mod.rs`, `src/journal/registry.rs`
- Modify: `src/lib.rs`
- Test: inline with temp dirs.

**Interfaces:**
- Produces:
```rust
pub struct ProjectSummary { pub slug: String, pub name: String, pub description: String, pub aliases: Vec<String> }
pub struct Project { pub slug: String, pub name: String, pub description: String, pub aliases: Vec<String>, pub keywords: Vec<String>, pub enabled: bool, pub dir: PathBuf, pub notes: String }
pub struct JournalRegistry { pub root: PathBuf, pub projects: BTreeMap<String, Project> }
impl JournalRegistry {
    pub fn discover(root: &Path) -> Result<Self>;
    pub fn summaries(&self) -> Vec<ProjectSummary>;
    pub fn get(&self, slug: &str) -> Option<&Project>;
}
pub fn parse_project(text: &str, dir: &Path) -> Result<Project>;
```

- [ ] **Step 1: Write failing tests** — one project parses (`+++` TOML front matter, name/description/aliases/keywords, notes body); slug must equal directory name; duplicate slug; missing `PROJECT.md`; disabled project skipped from summaries; symlinked project dir escaping root refused; malformed front matter error.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::registry -v`.
- [ ] **Step 3: Implement** — scan immediate subdirectories for `PROJECT.md`; parse `+++`-delimited TOML front matter with `deny_unknown_fields`; reject unsafe slugs (`[a-z0-9-]+`), symlinks whose canonical path escapes the root, and mismatched slugs. The body is human notes. No model input beyond name/description/aliases/keywords.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::registry -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: discover journal projects"`

---

### Task 3: Thread and summary parsing

**Files:**
- Create: `src/journal/types.rs`
- Test: inline.

**Interfaces:**
- Produces:
```rust
pub enum ThreadStatus { Active, Waiting, Blocked, Done }
pub struct ThreadMeta {
    pub id: String, pub title: String, pub status: ThreadStatus,
    pub created: String, pub last_touched: String,
    pub next_action: Option<String>, pub deadline: Option<String>,
    pub people: Vec<String>, pub awaiting: Option<String>,
    pub path: PathBuf, pub markdown: String,
}
pub fn parse_thread(markdown: &str, path: &Path) -> Result<ThreadMeta>;
pub fn validate_summary(markdown: &str, project: &Project) -> Result<()>;
pub fn thread_display(meta: &ThreadMeta) -> String;
```

- [ ] **Step 1: Write failing tests** — parse a complete thread; optional fields; status enum rejects unknown; id must match filename stem; required front-matter keys; `# title`, `## Summary`, `## Log`, `## Links` required; title matches front matter; summary requires `# <Project>`, `## Status`, `## Focus`; malformed front matter error; no panic on empty input.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::types -v`.
- [ ] **Step 3: Implement** — reuse the `+++` scanner pattern; parse TOML with `deny_unknown_fields`; validate headings by line scan; dates as RFC 3339 date strings (`YYYY-MM-DD`), `last_touched` not in the future? (No clock in pure parser; validate format only.) `thread_display` returns `"title — status — next_action"` for review/index.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::types -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: parse journal threads and summaries"`

---

### Task 4: Structural and shrink guards

**Files:**
- Create: `src/journal/guard.rs`
- Test: inline.

**Interfaces:**
- Produces:
```rust
pub struct GuardLimits { pub max_file_bytes: usize, pub shrink_guard_percent: u8 }
pub enum GuardFailure { MissingHeading(&'static str), MissingFrontMatter(String), TitleMismatch, TooLarge, Shrunk { before: usize, after: usize }, UnknownThread, InvalidPath }
pub fn check_thread(markdown: &str, previous: Option<&str>, expected_id: &str, limits: &GuardLimits) -> Result<ThreadMeta, GuardFailure>;
pub fn check_summary(markdown: &str, previous: Option<&str>, project: &Project, limits: &GuardLimits) -> Result<(), GuardFailure>;
```

- [ ] **Step 1: Write failing tests** — valid passes; missing each heading fails; title mismatch; >max bytes; shrink 50% fails, 20% passes; first write (no previous) skips shrink; unknown thread id; path separator in id; summary missing headings; error text names the reason without content.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::guard -v`.
- [ ] **Step 3: Implement** — compose `parse_thread`/`validate_summary` with size and shrink checks; shrink = `after * 100 < before * (100 - pct)`; reject ids containing `/`, `\`, `..`, or control chars; expected id equals parsed id.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::guard -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: guard journal structure and size"`

---

### Task 5: Journal store, snapshots, history, index

**Files:**
- Create: `src/journal/store.rs`
- Test: inline with temp dirs.

**Interfaces:**
- Produces:
```rust
pub struct JournalStore { pub root: PathBuf }
impl JournalStore {
    pub fn new(root: PathBuf) -> Self;
    pub fn project_dir(&self, slug: &str) -> PathBuf;
    pub fn read_summary(&self, slug: &str) -> Result<String>;
    pub fn threads(&self, slug: &str) -> Result<Vec<ThreadMeta>>;
    pub fn snapshot(&self, slug: &str, rel: &Path) -> Result<PathBuf>; // history/<ts>/<rel>
    pub fn write_atomic(&self, slug: &str, rel: &Path, bytes: &[u8]) -> Result<()>;
    pub fn rebuild_index(&self, project: &Project, now: &str) -> Result<()>;
    pub fn history(&self, slug: &str, rel: &Path) -> Result<Vec<PathBuf>>;
    pub fn undo(&self, slug: &str, rel: &Path) -> Result<PathBuf>;
    pub fn prune_history(&self, slug: &str, limit: usize) -> Result<()>;
}
pub fn render_index(project: &Project, threads: &[ThreadMeta], now: &str) -> String;
```

- [ ] **Step 1: Write failing tests** — threads load/sort; index lists open threads, deadlines, recently closed, links to ATTACHMENTS/LINKS/AUDIT (the last two may be absent in core; include links anyway); write is atomic 0600; snapshot preserves previous content; undo restores latest snapshot; prune keeps N newest; index is deterministic; idempotent rebuild.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::store -v`.
- [ ] **Step 3: Implement** — use `store::atomic::write_atomic`; history timestamp `YYYYMMDDTHHMMSS.nnnnnnnnnZ`; relative paths validated (no `..`, no absolute); `threads()` reads `threads/*.md`, parses each, skips a bad file with `warn!` (does not fail the whole index); closed threads in `## Recently closed` for 30 days based on `last_touched`.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::store -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: store journal threads with history and index"`

---

### Task 6: Journal audit (JSONL + AUDIT.md)

**Files:**
- Create: `src/journal/audit.rs`
- Test: inline with temp dirs.

**Interfaces:**
- Produces:
```rust
pub enum JournalEvent { UpdateAccepted, GuardTripped, ReviewAccepted, ReviewRejected, Undo, Reindex, Error }
pub struct JournalAudit<'a> { pub audit: &'a mut Audit, pub project_dir: PathBuf }
impl JournalAudit<'_> {
    pub fn log(&mut self, ts: &str, event: JournalEvent, thread: Option<&str>, note: &str, added: usize, removed: usize) -> Result<()>;
}
```

- [ ] **Step 1: Write failing tests** — JSONL record has `kind:"journal.update"` etc., no body; `AUDIT.md` line has timestamp/event/thread/note/`+n/-m`; append-only; file 0600; audit write failure is returned but callers can log it.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::audit -v`.
- [ ] **Step 3: Implement** — `JournalAudit` writes one JSON object to the existing `Audit` and appends a bullet to `<project>/AUDIT.md` (create if missing, 0600). No URLs, bodies, or attachment contents. `note` sanitized to one line and capped.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::audit -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: audit journal changes"`

---

### Task 7: Classifier project label

**Files:**
- Modify: `src/model.rs`, `src/llm/prompt.rs`, `src/llm/client.rs`, `src/pipeline.rs`, `src/cli/classify.rs`
- Test: inline + `tests/llm_client.rs`

**Interfaces:**
- Produces:
```rust
// Classification gains:
#[serde(default)] pub project: Option<String>,
#[serde(default)] pub project_confidence: f64,
// LlmClient::new(cfg, cats, projects: Vec<ProjectSummary>)
pub fn build_prompt(cats: &CategorySet, projects: &[ProjectSummary], ex: &Extracted, send_body: bool, max_chars: usize) -> (String, String);
```

- [ ] **Step 1: Write failing tests** — old response without project parses; `project` must be a known slug or null (unknown -> null + audit/log); `project_confidence` in [0,1]; prompt contains project slugs/descriptions when present and omits the section when empty; `LlmClient` passes projects; prompt injection cannot add an unknown slug (validation).
- [ ] **Step 2: Run to verify failure** — `cargo test model:: llm:: tests/llm_client -v`.
- [ ] **Step 3: Implement** — add fields; update the output contract and system prompt with a `## Projects` section; validate `project` against the provided summaries (unknown -> `None`), `project_confidence` finite in [0,1] default 0; thread the project list through `LlmClient` and every `build_prompt` caller (daemon, classify). Keep old classification-only behavior when the list is empty.
- [ ] **Step 4: Run to verify pass** — `cargo test -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: classify messages to projects"`

---

### Task 8: Generic JSON completion + journal model

**Files:**
- Modify: `src/llm/client.rs`
- Create: `src/journal/model.rs`
- Test: inline with wiremock (`#[tokio::test]`) and a fake.

**Interfaces:**
- Produces:
```rust
impl LlmClient {
    pub fn complete_json(&mut self, system: &str, user: &str, max_tokens: u32) -> Result<serde_json::Value>;
    pub fn with_model(cfg: LlmConfig, cats: CategorySet, projects: Vec<ProjectSummary>, model: &str) -> Result<Self>;
}
pub struct JournalRequest { pub project: Project, pub summary: String, pub index: String, pub threads: Vec<ThreadMeta>, pub mail: MailDigest }
pub struct MailDigest { pub subject: String, pub from: String, pub date: String, pub category: String, pub confidence: f64, pub body: String, pub facts: Facts, pub smime: SmimeFacts }
pub struct JournalProposal { pub thread: String, pub thread_title: Option<String>, pub thread_markdown: String, pub summary_markdown: String, pub note: Option<String> }
pub trait JournalModel { fn propose(&mut self, req: &JournalRequest) -> Result<JournalProposal>; }
pub struct LlmJournalModel { /* LlmClient */ }
```

- [ ] **Step 1: Write failing tests** — generic completion reuses retries/size cap and returns parsed JSON; journal model prompt contains summary/index/thread list/mail; output schema strict; malformed JSON is an error (no repair loop? one repair is acceptable, reuse); model override builds a client with `journal.model`; no cache coupling for journal.
- [ ] **Step 2: Run to verify failure** — `cargo test llm:: journal::model -v`.
- [ ] **Step 3: Implement** — factor the HTTP request/negotiation/retry from `classify` into `complete_json` (keep classification's validation/cache on top); `with_model` clones `LlmConfig` and sets the model. Journal system prompt: project editing rules, full-file output, untrusted mail, required headings, no invented links (links later), one thread per update. User prompt includes `PROJECT.md` notes? Only name/description and the current summary/index/thread bodies; cap each and total.
- [ ] **Step 4: Run to verify pass** — `cargo test llm:: journal::model -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: add the journal model client"`

---

### Task 9: Journal updater (apply or queue)

**Files:**
- Create: `src/journal/service.rs`, `src/journal/pending.rs`
- Test: inline with temp dirs and a fake `JournalModel`.

**Interfaces:**
- Produces:
```rust
pub enum UpdateOutcome { Applied { thread: String, new_thread: bool }, Queued { id: String, reason: String }, Failed }
pub struct JournalService { /* registry, store, model, audit, cfg, limits */ }
impl JournalService {
    pub fn new(registry: JournalRegistry, store: JournalStore, model: Box<dyn JournalModel>, cfg: JournalConfig, audit: Audit) -> Self;
    pub fn update(&mut self, project_slug: &str, mail: &MailDigest, now: &str) -> Result<UpdateOutcome>;
}
```

- [ ] **Step 1: Write failing tests** — new thread applies (thread file + summary + index + snapshots + audit); existing thread updates; invalid proposal queues with a pending id and leaves files untouched; shrink/missing heading queues; summary-only update still snapshots; unknown project -> no-op/error; thread slug collision gets `-2`; a model error is `Failed` and audited, not propagated as a panic.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::service -v`.
- [ ] **Step 3: Implement** — build the request from the project, current summary (or empty), generated index, threads; call model; parse `thread` (`existing id` or `"new"`); for new, slugify title and prefix `YYYY-MM-DD-`; guard thread and summary (Task 4); snapshot both; write; rebuild index; audit accepted with added/removed line counts. On guard failure write `pending/<id>.json` (proposal + reason + project + paths) and `.diff` (Task 10), audit guard, return `Queued`. Never partially write.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::service -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: apply or queue journal updates"`

---

### Task 10: Pending proposals, diff, accept/reject

**Files:**
- Create: `src/journal/diff.rs`
- Modify: `src/journal/pending.rs`, `src/journal/service.rs`
- Test: inline.

**Interfaces:**
- Produces:
```rust
pub struct PendingJournal { pub id: String, pub project: String, pub created_at: String, pub thread_path: String, pub summary_path: String, pub thread_markdown: String, pub summary_markdown: String, pub reason: String, pub note: Option<String> }
pub fn list_pending(project_dir: &Path) -> Result<Vec<PendingJournal>>;
pub fn write_pending(project_dir: &Path, p: &PendingJournal) -> Result<()>;
pub fn unified_diff(old: &str, new: &str, context: usize) -> String;
pub fn accept_pending(service: &mut JournalService, project_dir: &Path, id: &str, now: &str) -> Result<UpdateOutcome>;
pub fn remove_pending(project_dir: &Path, id: &str) -> Result<()>;
// Rejection goes through JournalService::reject_pending (audited); there is no
// free reject function.
```

- [ ] **Step 1: Write failing tests** — diff has `---/+++/@@` and context; pending JSON round-trips; accept re-validates and applies, snapshots, audits, deletes pending; accept with a now-invalid proposal fails and leaves pending; reject deletes without touching files; list sorted by created_at.
- [ ] **Step 2: Run to verify failure** — `cargo test journal::pending journal::diff -v`.
- [ ] **Step 3: Implement** — a small line-based LCS diff (no new dep) capped at e.g. 2000 lines; pending files `0600`, atomic; accept uses the same guard/apply path as the auto path (share a private `apply_proposal`), with decision source `cli`; reject only removes pending + `.diff`.
- [ ] **Step 4: Run to verify pass** — `cargo test journal::pending journal::diff -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: review queued journal updates"`

---

### Task 11: Pipeline sink and runtime wiring

**Files:**
- Modify: `src/pipeline.rs`, `src/daemon.rs`, `src/model.rs`
- Test: inline with a fake sink.

**Interfaces:**
- Produces:
```rust
pub trait JournalSink { fn update(&mut self, project: &str, mail: &MailDigest, raw: &[u8]) -> Result<()>; }
// PollDeps gains: pub journal: Option<&'a mut dyn JournalSink>
// ClassifiedMessage gains: pub project: Option<String>, pub project_confidence: f64
```

- [ ] **Step 1: Write failing tests** — project-labeled mail calls the sink once with the digest; low project confidence/unknown project does not; a sink error does not abort the poll or the mail plan; no project list -> no call; `ClassifiedMessage` carries project; `why` shows it.
- [ ] **Step 2: Run to verify failure** — `cargo test pipeline:: -v`.
- [ ] **Step 3: Implement** — after classification/ICS/S/MIME fallbacks, if `cls.project` is Some and `project_confidence >= min`, build `MailDigest` (subject/from/date/category/confidence/body capped/facts/smime) and call the sink; catch/log/audit errors, never propagate. `Runtime::new` builds `JournalService` when `journal.enabled` (discover registry, store, model; `journal.model` override) and passes it in `PollDeps`; `with_deps` leaves it `None` unless a test supplies one. SIGHUP reload rebuilds registry/service on success.
- [ ] **Step 4: Run to verify pass** — `cargo test pipeline:: daemon:: -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: update journals from the poll pipeline"`

---

### Task 12: CLI journal verbs

**Files:**
- Modify: `src/cli/mod.rs`, `src/cli/journal.rs` (new), `src/main.rs`
- Test: `tests/cli_verbs.rs` (new cases) + inline.

**Interfaces:**
- Produces:
```
krantz journal list
krantz journal show <project> [thread]
krantz journal pending [project]
krantz journal diff <project> <id>
krantz journal accept <project> <id>
krantz journal reject <project> <id>
krantz journal history <project> [thread]
krantz journal undo <project> [thread]
krantz journal audit <project>
krantz journal reindex [project]
```
- [ ] **Step 1: Write failing tests** — list projects/counts; show summary/thread; pending/diff; accept/reject writes; history/undo restores; audit tail; reindex rebuilds; unknown project/id errors; no state.json writes.
- [ ] **Step 2: Run to verify failure** — `cargo test --test cli_verbs -v`.
- [ ] **Step 3: Implement** — a `Journal` subcommand tree; resolve the journal root from config; read-only commands never mutate; accept/reject call the pending functions (no daemon needed); `show` prints summary, index, and thread list by default.
- [ ] **Step 4: Run to verify pass** — `cargo test --test cli_verbs -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: add journal CLI commands"`

---

### Task 13: `check`, `init`, and example project

**Files:**
- Modify: `src/cli/check.rs`, `src/cli/setup.rs`, `examples/`
- Test: inline + `tests/cli_smoke.rs`.

**Interfaces:**
- Produces: `Probes::journal(&mut self) -> Result<String>` after categories; `init` creates the journal root and an optional sample project; `examples/journal/PROJECT.md`.

- [ ] **Step 1: Write failing tests** — check reports project count and validates every project/thread; a broken `PROJECT.md` fails with its path; disabled journal yields empty detail; init creates `PROJECT.md` only with `--journal`, not by default.
- [ ] **Step 2: Run to verify failure** — `cargo test cli::check cli_smoke -v`.
- [ ] **Step 3: Implement** — discover registry; report `N projects`; validate each thread via store/types and report the first broken file; never write. `init` remains minimal; add `--journal` to create a sample `PROJECT.md` (slug/name/description) and directories.
- [ ] **Step 4: Run to verify pass** — `cargo test cli::check cli_smoke -v`.
- [ ] **Step 5: Commit** — `git commit -m "feat: check and initialize journals"`

---

### Task 14: End-to-end journal test and docs

**Files:**
- Create: `tests/journal_e2e.rs`
- Modify: `README.md`, `examples/config.toml`
- Test: the file itself + gates.

- [ ] **Step 1: Write the failing e2e test**
  - temp journal root with one `PROJECT.md`;
  - fake classifier returns `project: "krantz"`, confidence 0.9;
  - fake journal model returns a new thread + summary;
  - run `poll_folder`/runtime with the sink; assert `threads/<date>-…md`, `SUMMARY.md`, `INDEX.md`, `AUDIT.md`, and a `journal.update` audit line;
  - second mail returns an existing thread; assert the thread grew and the summary changed;
  - a guard-tripped third mail writes `pending/`, leaves the thread unchanged; `accept` applies.
- [ ] **Step 2: Run to verify failure** — `cargo test --test journal_e2e -v`.
- [ ] **Step 3: Implement/fix** — only wiring gaps; no new features.
- [ ] **Step 4: Docs** — README journal section (registry, threads, summary/index, review, audit, config), `examples/config.toml` `[journal]` block, `examples/journal/PROJECT.md`.
- [ ] **Step 5: Gates + commit** — `cargo test --all`, clippy, fmt, release build; `git commit -m "docs: document project journals"`

---

## Self-Review Notes

- **Spec coverage (core):** §2 files/registry -> Tasks 2,5; §3 classification -> Task 7; §4 update call -> Tasks 8,9; §5 thread/summary/index -> Tasks 3,5; §8 guards/history -> Tasks 4,5,10; §9 audit -> Task 6; §10 CLI -> Task 12; §11 config/check -> Tasks 1,13; §12 safety -> constraints and guards; §13 tests -> inline + Task 14.
- **Deferred to the assets plan:** attachments/versions/text extraction (§6), external links (§7), `ATTACHMENTS.md`/`LINKS.md` content (index links are emitted but files arrive in the assets plan), `journal add`, and asset CLI commands.
- **Type consistency:** `Project`/`ThreadMeta` are the only shapes passed to the model; `JournalProposal` is the only model output; `PendingJournal` is the only queued update; the sink is the only pipeline seam.
