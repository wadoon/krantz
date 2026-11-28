# krantz — Setup Wizard Design

Status: draft, awaiting review
Date: 2026-11-28
Depends on: the merged MVP, S/MIME ingest, and project journals

## 1. Purpose

`krantz setup` is the first-run wizard. It collects accounts, calendar, LLM,
notifications, optional S/MIME, and the journal root, tests every connection
before writing anything, and produces a valid config with `dry_run = true`.

It is interactive and TTY-only. `krantz init` remains the minimal,
non-interactive path for scripts and dotfiles.

## 2. Non-goals

- Installing or starting the systemd unit; the wizard prints the commands.
- Sending mail, creating calendars, or deleting anything.
- Editing an existing config in place beyond a full backup-and-replace.
- Storing secrets itself. Secrets go through `secret-tool` or `pass`.
- A graphical UI.

## 3. Flow

```
krantz setup
  detect existing config -> offer backup / abort / start fresh
  paths: confirm XDG config and state directories
  accounts: loop
    host, port, TLS mode, username
    secret backend: secret-tool | pass | command
    store/verify secret, then LOGIN + LIST (live)
    choose watch folders from LIST
    choose trash folder and action destinations
      (offer to CREATE missing folders, confirmation required)
    optional: another account
  calendar (optional):
    URL, username, secret, display name
    live calendar-query for today
  LLM:
    base_url, model, optional API key (secret-tool)
    one classification probe
  notifications:
    backend desktop | command | none
    live `notify-send` or command test
  S/MIME (optional, if nss-tools and openssl exist):
    NSS DB path, identity selection from `certutil -L`
    NSS password via secret-tool/pass
    tool/DB/identity probe (no decryption)
  journal (optional):
    root directory
    create the first project (slug, name, description)
  categories:
    write the starter file; print the edit path
  review:
    summary of every value and test result
    confirm -> write config atomically (+ .bak), set dry_run = true
    run the full `krantz check`
    print systemd commands and next steps
```

Every step can be skipped when optional. A failed required test offers retry,
edit the value, or abort; nothing is written until the final confirm.

## 4. Prompter and testability

A `Prompter` trait abstracts input:

```rust
trait Prompter {
    fn ask(&mut self, label: &str, default: Option<&str>) -> Result<String>;
    fn ask_optional(&mut self, label: &str) -> Result<Option<String>>;
    fn confirm(&mut self, label: &str, default: bool) -> Result<bool>;
    fn select(&mut self, label: &str, options: &[String]) -> Result<usize>;
    fn multiline(&mut self, label: &str) -> Result<String>;
}
```

The terminal implementation uses stdin/stdout. Tests use a scripted prompter
with recorded answers, so the whole flow runs without a TTY. Connection checks
are injected through the same `Probes` abstraction `krantz check` already
uses; tests provide fakes and never touch the network.

The wizard refuses to run without a TTY and points at `krantz init`.

## 5. Secrets

For each secret (IMAP password, CalDAV password, LLM API key, NSS password):

- `secret-tool` (GNOME keyring): the wizard runs
  `secret-tool store --label "krantz <account>" service krantz <kind> <name>`
  with the terminal attached. `secret-tool` prompts for the secret; Krantz
  never reads it. Config stores
  `["secret-tool","lookup","service","krantz","<kind>","<name>"]`.
- `pass`: the wizard asks for the entry path (e.g. `mail/work`) and stores
  `["pass","show","mail/work"]`; it verifies the command returns a non-empty
  string before accepting.
- `command`: the wizard asks for an argv array, runs it once, and verifies
  non-empty output without printing the value.

No secret is written to config, logs, or the terminal. A failed secret step
does not write a partial config.

## 6. Connection tests

The wizard reuses `check::Probes` and its ordering:

- IMAP: resolve the secret, connect (30 s bounds), login, `LIST`, verify
  watched/trash/destination folders.
- CalDAV: `REPORT` a one-day window and parse the 207.
- LLM: one full classification request through the real client, including
  `response_format` negotiation.
- Notifications: `notify-send --version` and a visible test notification, or
  the configured command with a JSON payload.
- S/MIME: `openssl version`, `certutil -H`, `pk12util -H`, NSS DB, identity
  resolution, trust file; no decryption.
- Journal: root exists/creatable; `PROJECT.md` parses; directories writable.

Each result is shown as `ok:`/`fail:` with a one-line remedy. The final
`krantz check` runs the same probes against the written config, so the wizard
and the daemon cannot disagree.

## 7. Generated files

- `config.toml` built through a typed TOML builder (not string
  concatenation), written temp -> fsync -> rename, with a `.bak` of any
  previous file. `general.dry_run = true`.
- `categories.md` copied from the starter template; the wizard may add
  project-specific categories only if the user asks (v1: starter only).
- `journal/<slug>/PROJECT.md` when a first project is created; no summary is
  generated until the first relevant mail.
- No `state.json`, no queue files, no systemd unit.

## 8. Systemd

The wizard prints:

```sh
mkdir -p ~/.config/systemd/user
install -m0644 deploy/krantz.service ~/.config/systemd/user/krantz.service
systemctl --user daemon-reload
systemctl --user enable --now krantz
journalctl --user -u krantz -f
```

It does not run them. It reminds the user to keep `dry_run = true` for the
first day and inspect `audit.jsonl` / `krantz review`.

## 9. Error handling

- A required test failure: retry / edit / abort; never a partial write.
- An optional step (calendar, S/MIME, journal, notifications) can be skipped
  and configured later.
- Existing config: backup to `config.toml.bak.<timestamp>` before replacement;
  never silently overwrite.
- A crash before the final write leaves the previous config untouched.
- Ctrl-C exits without writing; a message names the config path.

## 10. Testing

- Scripted-prompter unit tests for: fresh setup, existing config backup,
  retry-after-failure, skip optional steps, secret backend selection,
  ambiguous S/MIME identity, missing NSS tools.
- Config-generation tests: parse the written file with the real loader and
  assert every value; `dry_run = true`; no plaintext secrets.
- Probe integration: fake `Probes` returning failures at each step; assert the
  wizard does not write on failure and does write on success.
- CLI: `krantz setup` without a TTY exits non-zero with the `krantz init`
  pointer; `--help` lists the flow.
- `krantz check` after setup on a temp root succeeds with fakes.

## 11. Milestones

- **M0** Prompter, TTY guard, path/overwrite handling, typed config builder.
- **M1** IMAP + secret delegation + live test; watch/trash/destination
  selection.
- **M2** calendar, LLM, notifications probes.
- **M3** S/MIME identity step and journal root/project step.
- **M4** final review/confirm, `check` reuse, docs, scripted tests.

## 12. Decisions

- New `krantz setup`; `krantz init` stays non-interactive.
- Secrets delegated to `secret-tool`/`pass`; Krantz never reads them.
- Live tests before writing; `dry_run = true` by default.
- No systemd install/start; print exact commands.
- Reuse `check` probes, not a parallel implementation.
