//! The review screen: a deterministic, secret-free summary of a draft
//! (design §3, §7).
//!
//! The summary is what the user confirms before the only write. It therefore
//! names every value the wizard collected, but never a secret: a literal
//! password is only called out as "literal (not recommended)", and a secret
//! command is reduced to `command (<program file name>)` so an argument that
//! carries a token cannot leak.

use std::fmt::Write as _;
use std::path::Path;

use crate::config::{AccountConfig, CalendarConfig, NotifyBackend, TlsMode};

use super::draft::Draft;

/// Render the draft for the final confirmation.
///
/// `BTreeMap` iteration already gives a stable order, so the same draft always
/// produces the same text.
pub fn summary(draft: &Draft) -> String {
    let mut out = String::new();
    write_general(&mut out, draft);
    write_accounts(&mut out, draft);
    write_calendars(&mut out, draft);
    write_llm(&mut out, draft);
    write_notifications(&mut out, draft);
    write_journal(&mut out, draft);
    out
}

fn write_general(out: &mut String, draft: &Draft) {
    writeln!(out, "Configuration review").expect("writing to a String cannot fail");
    writeln!(out, "====================").expect("writing to a String cannot fail");
    writeln!(out).expect("writing to a String cannot fail");
    writeln!(out, "[general]").expect("writing to a String cannot fail");
    writeln!(out, "  timezone = {}", draft.general.timezone)
        .expect("writing to a String cannot fail");
    writeln!(out, "  dry_run = true (forced for the first day)")
        .expect("writing to a String cannot fail");
    writeln!(
        out,
        "  poll_interval_seconds = {}",
        draft.general.poll_interval_seconds
    )
    .expect("writing to a String cannot fail");
    if draft.general.allow_insecure {
        writeln!(out, "  allow_insecure = true").expect("writing to a String cannot fail");
    }
}

fn write_accounts(out: &mut String, draft: &Draft) {
    if draft.accounts.is_empty() {
        writeln!(out, "\n[account] none").expect("writing to a String cannot fail");
        return;
    }
    for (name, account) in &draft.accounts {
        writeln!(out, "\n[account.{name}]").expect("writing to a String cannot fail");
        writeln!(
            out,
            "  server = {}:{} ({})",
            account.host,
            account.port,
            tls_name(account.tls)
        )
        .expect("writing to a String cannot fail");
        writeln!(out, "  username = {}", account.username)
            .expect("writing to a String cannot fail");
        writeln!(out, "  watch = {}", account.watch.join(", "))
            .expect("writing to a String cannot fail");
        writeln!(out, "  trash = {}", account.trash_folder)
            .expect("writing to a String cannot fail");
        writeln!(out, "  secret = {}", secret_source(account))
            .expect("writing to a String cannot fail");

        if let Some(smime) = &account.smime {
            writeln!(out, "\n[account.{name}.smime]").expect("writing to a String cannot fail");
            writeln!(out, "  enabled = {}", smime.enabled)
                .expect("writing to a String cannot fail");
            if smime.enabled {
                writeln!(out, "  identity = {}", smime.identity)
                    .expect("writing to a String cannot fail");
                writeln!(out, "  nss_db = {}", smime.nss_db)
                    .expect("writing to a String cannot fail");
                writeln!(out, "  secret = {}", command_source(&smime.password_cmd))
                    .expect("writing to a String cannot fail");
            }
        }
    }
}

fn write_calendars(out: &mut String, draft: &Draft) {
    if draft.calendars.is_empty() {
        writeln!(out, "\n[calendar] none").expect("writing to a String cannot fail");
        return;
    }
    for (name, calendar) in &draft.calendars {
        writeln!(out, "\n[calendar.{name}]").expect("writing to a String cannot fail");
        write_calendar(out, calendar);
    }
}

fn write_calendar(out: &mut String, calendar: &CalendarConfig) {
    writeln!(out, "  url = {}", calendar.url).expect("writing to a String cannot fail");
    writeln!(out, "  username = {}", calendar.username).expect("writing to a String cannot fail");
    writeln!(out, "  display_name = {}", calendar.display_name)
        .expect("writing to a String cannot fail");
    writeln!(out, "  secret = {}", calendar_secret_source(calendar))
        .expect("writing to a String cannot fail");
}

fn write_llm(out: &mut String, draft: &Draft) {
    writeln!(out, "\n[llm]").expect("writing to a String cannot fail");
    writeln!(out, "  base_url = {}", draft.llm.base_url).expect("writing to a String cannot fail");
    writeln!(out, "  model = {}", draft.llm.model).expect("writing to a String cannot fail");
    writeln!(out, "  api_key = {}", llm_key_source(draft))
        .expect("writing to a String cannot fail");
}

fn write_notifications(out: &mut String, draft: &Draft) {
    writeln!(out, "\n[notify]").expect("writing to a String cannot fail");
    writeln!(out, "  backend = {}", backend_name(draft.notify.backend))
        .expect("writing to a String cannot fail");
    match &draft.notify.command_path {
        Some(path) => writeln!(out, "  command = {path}").expect("writing to a String cannot fail"),
        None => writeln!(out, "  command = none").expect("writing to a String cannot fail"),
    }
}

fn write_journal(out: &mut String, draft: &Draft) {
    writeln!(out, "\n[journal]").expect("writing to a String cannot fail");
    writeln!(out, "  enabled = {}", draft.journal.enabled)
        .expect("writing to a String cannot fail");
    writeln!(out, "  root = {}", draft.journal.root).expect("writing to a String cannot fail");
    match &draft.journal_project {
        Some(project) => writeln!(
            out,
            "  first_project = {} ({:?}): {}",
            project.slug, project.name, project.description
        )
        .expect("writing to a String cannot fail"),
        None => writeln!(out, "  first_project = none").expect("writing to a String cannot fail"),
    }
}

/// An account's secret source: a literal password is named (and discouraged),
/// a command is reduced to its program, and an empty argv means no secret.
fn secret_source(account: &AccountConfig) -> String {
    if account.password.is_some() {
        return "literal (not recommended)".into();
    }
    command_source(&account.password_cmd)
}

fn calendar_secret_source(calendar: &CalendarConfig) -> String {
    if calendar.password.is_some() {
        return "literal (not recommended)".into();
    }
    command_source(&calendar.password_cmd)
}

fn llm_key_source(draft: &Draft) -> String {
    if let Some(env) = &draft.llm.api_key_env {
        return format!("env {env}");
    }
    command_source(&draft.llm.api_key_cmd)
}

/// `none` or `command (<file name>)`. Only the program's file name is shown:
/// an argument may carry a token, so the argv is never printed.
fn command_source(argv: &[String]) -> String {
    match argv.first() {
        None => "none".into(),
        Some(program) => {
            let name = Path::new(program)
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .unwrap_or(program.as_str());
            format!("command ({name})")
        }
    }
}

/// The config spelling of the TLS mode.
fn tls_name(tls: TlsMode) -> &'static str {
    match tls {
        TlsMode::Implicit => "implicit TLS",
        TlsMode::Starttls => "STARTTLS",
        TlsMode::None => "no TLS",
    }
}

/// The config spelling of the notification backend.
fn backend_name(backend: NotifyBackend) -> &'static str {
    match backend {
        NotifyBackend::Desktop => "desktop",
        NotifyBackend::Command => "command",
        NotifyBackend::None => "none",
    }
}
