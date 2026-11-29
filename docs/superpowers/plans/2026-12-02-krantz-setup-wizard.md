# krantz — Setup Wizard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An interactive `krantz setup` that collects accounts, calendar, LLM, notifications, optional S/MIME and journal settings, proves each connection live, and writes a valid config with `dry_run = true` — without Krantz ever reading a password.

**Architecture:** A scriptable `Prompter` drives a `Wizard` state machine. Secrets are delegated to `secret-tool`/`pass`/a user command; only the resulting `password_cmd` argv is written. Connection tests reuse the same probe functions `krantz check` uses, extracted from the check trait so tests and production cannot diverge. Nothing is written until a final review/confirm; the write is atomic with a timestamped backup, followed by a full check.

**Tech Stack:** Rust 2024, existing `clap`, `toml`, `serde`, `anyhow`, `tempfile`; no new dependencies. External tools: `secret-tool`/`pass` for secrets, `notify-send`, `openssl`/`certutil`, `pdftotext` optional.

**Spec:** `docs/superpowers/specs/2026-11-28-krantz-setup-wizard-design.md`

## Global Constraints

- No new dependencies. Plain-terminal prompts; no TUI library.
- Secrets never enter Krantz memory: `secret-tool store`/`pass` run with the terminal attached; only `password_cmd` goes into config. A `command` backend is verified but its output is not printed.
- TTY-only. Without a TTY, exit non-zero and point at `krantz init`.
- No partial config on failure/abort; atomic write, `0600`, previous file backed up as `config.toml.bak.<UTC timestamp>`.
- `general.dry_run = true` in every generated config.
- Live tests before writing; the final `check` runs against the written config.
- Never install or start the systemd unit; print the commands.
- Every task ends with `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check`, and a commit.

## Review Focus

1. **Secret leakage.** No password, API key, or NSS secret in stdout, stderr, logs, config, `Debug`, or error text; the wizard never prompts for a secret itself.
2. **Partial/aborted setup.** Ctrl-C, a failed required probe, or an invalid value must leave the existing config untouched; only the final confirm writes.
3. **Probe divergence.** The wizard must call the same functions `krantz check` calls; a config that passes the wizard must pass `check`.
4. **Bad paths/values.** Relative journal root, empty identity, invalid port, non-existent password command, disabled optional steps: clear errors, no panic.
5. **Overwrite safety.** `--force`/existing config: backup first, never silently discard; generated sample categories/project never overwrite human files without confirmation.

---

### Task 1: Prompter, TTY guard, `setup` skeleton

**Files:** `src/cli/setup_wizard/mod.rs`, `src/cli/setup_wizard/prompt.rs`, `src/cli/mod.rs`, `src/main.rs`
**Interfaces:**
```rust
pub trait Prompter {
    fn ask(&mut self, label: &str, default: Option<&str>) -> Result<String>;
    fn ask_optional(&mut self, label: &str) -> Result<Option<String>>;
    fn confirm(&mut self, label: &str, default: bool) -> Result<bool>;
    fn select(&mut self, label: &str, options: &[String]) -> Result<usize>;
    fn multiline(&mut self, label: &str) -> Result<String>;
}
pub struct TerminalPrompter;
pub struct ScriptedPrompter { /* VecDeque<Answer> for tests */ }
pub fn setup(paths: &Paths, force: bool) -> Result<()>;
```
- [ ] Tests: scripted answers; select bounds; empty ask uses default; `setup` without TTY errors and names `krantz init`; CLI parses `setup [--force]`.
- [ ] Implement `Cmd::Setup { force }`, dispatch, TTY check (`std::io::IsTerminal`), terminal prompts. Commit `feat: add setup wizard prompt layer`.

---

### Task 2: Draft config and atomic install

**Files:** `src/cli/setup_wizard/draft.rs`, `src/config.rs` (derive `Serialize`, skip serializing passwords)
**Interfaces:**
```rust
pub struct Draft { pub general: General, pub llm: LlmConfig, pub accounts: BTreeMap<String, AccountConfig>, pub calendars: BTreeMap<String, CalendarConfig>, pub notify: NotifyConfig, pub limits: LimitsConfig, pub actions: ActionsConfig, pub journal: JournalConfig }
impl Draft { pub fn new() -> Self; pub fn build(&self) -> Result<Config>; pub fn to_toml(&self) -> Result<String>; }
pub fn install(paths: &Paths, draft: &Draft, force: bool) -> Result<InstallReport>;
pub fn starter_categories() -> &'static str; // moved/shared from cli::setup
pub struct InstallReport { pub config: PathBuf, pub backup: Option<PathBuf>, pub categories: PathBuf }
```
- [ ] Tests: round-trip TOML parses through `Config::parse`; `dry_run = true`; `password` fields never serialized; backup created with timestamp and old bytes; `--force=false` refuses existing config; categories written only when absent; `0600` modes.
- [ ] Implement: derive/`skip_serializing` as needed, `toml::to_string_pretty`, atomic write, backup, starter categories shared with `init`. Commit `feat: build and install setup drafts`.

---

### Task 3: Reusable probes for check and wizard

**Files:** `src/cli/check.rs`
**Interfaces:**
```rust
pub(crate) fn probe_imap(acct: &AccountConfig, password: &str) -> Result<String>;
pub(crate) fn probe_calendar(cal: &CalendarConfig, password: &str) -> Result<String>;
pub(crate) fn probe_llm(cfg: &LlmConfig, cats: &CategorySet, projects: &[ProjectSummary]) -> Result<String>;
pub(crate) fn probe_notifications(cfg: &NotifyConfig) -> Result<String>;
pub(crate) fn probe_smime(acct: &AccountConfig) -> Result<String>;
pub(crate) fn probe_journal(cfg: &JournalConfig, paths: &Paths) -> Result<String>;
```
- [ ] Tests: every `RealProbes` method delegates to the matching free function (same detail/error); a fake probe cannot diverge; existing check tests still pass.
- [ ] Implement by extracting the bodies of `RealProbes` methods; keep `Probes` for ordering/fakes. Commit `refactor: share connection probes with the wizard`.

---

### Task 4: Secret delegation

**Files:** `src/cli/setup_wizard/secrets.rs`
**Interfaces:**
```rust
pub enum SecretBackend { SecretTool, Pass, Command }
pub struct SecretChoice { pub backend: SecretBackend, pub password_cmd: Vec<String>, pub label: String }
pub fn ask_backend(p: &mut dyn Prompter) -> Result<SecretBackend>;
pub fn store_with_terminal(backend: SecretBackend, kind: &str, name: &str, p: &mut dyn Prompter) -> Result<SecretChoice>;
pub fn verify_choice(choice: &SecretChoice) -> Result<()>;
```
- [ ] Tests (fake binaries on PATH/absolute): `secret-tool store` argv; `pass show` entry; command argv; empty output rejected; failure names backend, never the secret; generated `password_cmd` matches config resolution.
- [ ] Implement. `secret-tool store` inherits the terminal; `pass` asks only for the entry; `command` asks argv. Commit `feat: delegate setup secrets`.

---

### Task 5: IMAP step

**Files:** `src/cli/setup_wizard/imap_step.rs`
**Interfaces:** `pub fn run(p: &mut dyn Prompter, probes: &mut dyn WizardProbes, draft: &mut Draft) -> Result<()>`; `WizardProbes` trait wraps Task 3 functions.
- [ ] Tests (fake probes): happy path adds account with password_cmd; retry on auth failure; LIST folders selectable; missing watch folder error; trash default `Trash`; optional create-missing-folder confirmation; second account loop/decline.
- [ ] Implement: host, port, TLS (select), username, secret, live test; watch folders from `LIST` (comma-separated names, default INBOX); trash; destinations from starter categories as a warning only. Commit `feat: add the setup IMAP step`.

---

### Task 6: Calendar, LLM, notifications steps

**Files:** `src/cli/setup_wizard/services_step.rs`
**Interfaces:** `pub fn calendar(...)`, `pub fn llm(...)`, `pub fn notifications(...)`.
- [ ] Tests (fake probes): optional calendar skip; URL trailing slash validation; secret; live test; LLM base_url/model/optional key; notify desktop/command/none and live test.
- [ ] Implement with skip/retry. Commit `feat: add setup calendar, LLM, and notification steps`.

---

### Task 7: S/MIME and journal steps

**Files:** `src/cli/setup_wizard/optional_step.rs`
- [ ] Tests: S/MIME disabled when tools missing or declined; NSS DB/identity/password asked only when enabled; identity ambiguity surfaces; journal root default/validation; first project slug/name/description; project dir created with `PROJECT.md` only; skip both.
- [ ] Implement, using `probe_smime` and `probe_journal`; create the journal root and sample project only on confirm. Commit `feat: add setup S/MIME and journal steps`.

---

### Task 8: Flow, review, final check, systemd instructions

**Files:** `src/cli/setup_wizard/mod.rs`, `src/cli/setup_wizard/review.rs`
- [ ] Tests (scripted): full happy path writes once; abort at review writes nothing; failed final check leaves the new config with a warning? (Decide: install then check, or check a temp draft; spec says write then check, keep that) — assert the config exists and the failure is reported; no secrets in the summary; systemd lines printed.
- [ ] Implement `Wizard::run`: existing-config backup confirm, steps, summary, confirm, `install`, final `probe_*` against the written config, print systemd/next steps. Commit `feat: complete the setup wizard flow`.

---

### Task 9: Docs, tests, gates

**Files:** `README.md`, `examples/config.toml`, `tests/cli_setup.rs` (if not inline)
- [ ] README setup section (wizard, secret backends, dry_run, systemd), update command table; examples unchanged unless needed.
- [ ] Add a no-TTY CLI test, scripted happy-path/abort tests, and a `--force` backup test.
- [ ] Gates: `cargo test --all`, clippy, fmt, release build. Commit `docs: document the setup wizard`.

---

## Self-Review Notes

- **Spec coverage:** flow -> Tasks 1/5/6/7/8; Prompter -> Task 1; builder/install -> Task 2; probes -> Task 3; secrets -> Task 4; systemd -> Task 8; tests -> each task + Task 9.
- **Deferred:** GUI/tray setup, editing an existing config in place, creating IMAP folders automatically without confirmation, installing the systemd unit. No task implements them.
- **Type consistency:** `Prompter` is the only input surface; `WizardProbes` the only connection seam; `Draft` the only config builder; `install` the only writer.
