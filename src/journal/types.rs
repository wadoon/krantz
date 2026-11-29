//! Journal thread and summary parsing (design §5).
//!
//! Pure parsing only: no filesystem access, no clock. A thread is a
//! `+++`-delimited TOML front matter followed by Markdown that must carry
//! `# <title>`, `## Summary`, `## Log`, and `## Links`. `SUMMARY.md` has no
//! front matter; its single `# ` heading must be the project name and it must
//! carry `## Status` and `## Focus`. Dates are validated for shape and
//! calendar validity (`YYYY-MM-DD`) but never compared against "now".

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

use super::registry::Project;

/// Lifecycle of one journal thread (design §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadStatus {
    Active,
    Waiting,
    Blocked,
    Done,
}

impl ThreadStatus {
    /// The lowercase front-matter spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Waiting => "waiting",
            Self::Blocked => "blocked",
            Self::Done => "done",
        }
    }
}

impl fmt::Display for ThreadStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ThreadStatus {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "active" => Ok(Self::Active),
            "waiting" => Ok(Self::Waiting),
            "blocked" => Ok(Self::Blocked),
            "done" => Ok(Self::Done),
            other => {
                bail!("invalid status {other:?}; expected one of: active, waiting, blocked, done")
            }
        }
    }
}

/// One parsed thread file.
///
/// `markdown` is the complete file text, front matter included; `path` is the
/// file the text came from. `id` equals the path's file stem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadMeta {
    pub id: String,
    pub title: String,
    pub status: ThreadStatus,
    pub created: String,
    pub last_touched: String,
    pub next_action: Option<String>,
    pub deadline: Option<String>,
    pub people: Vec<String>,
    pub awaiting: Option<String>,
    pub path: PathBuf,
    pub markdown: String,
}

/// `+++`-delimited TOML front matter of a thread file (design §5).
///
/// `status` stays a string so an unknown value is reported as a `status`
/// error; the optional fields may be omitted and unknown keys are errors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreadFrontMatter {
    id: String,
    title: String,
    status: String,
    created: String,
    last_touched: String,
    #[serde(default)]
    next_action: Option<String>,
    #[serde(default)]
    deadline: Option<String>,
    #[serde(default)]
    people: Vec<String>,
    #[serde(default)]
    awaiting: Option<String>,
}

/// Parse one thread file whose path is `path`.
///
/// The file stem must equal the front-matter `id`, the front-matter `title`
/// must be the single `# ` heading, and the required `## ` headings must be
/// present. Errors name the field or heading and are prefixed with the path.
pub fn parse_thread(markdown: &str, path: &Path) -> Result<ThreadMeta> {
    parse_thread_at(markdown, path).with_context(|| format!("parsing thread {}", path.display()))
}

fn parse_thread_at(markdown: &str, path: &Path) -> Result<ThreadMeta> {
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .with_context(|| format!("thread path {} has no UTF-8 file stem", path.display()))?;
    let (raw, body) = split_front_matter(markdown)?;
    let front: ThreadFrontMatter = toml::from_str(raw)
        .with_context(|| format!("parsing TOML front matter for thread {stem:?}"))?;

    if front.id != stem {
        bail!(
            "thread field `id` is {:?} but the file stem is {:?}; they must be equal",
            front.id,
            stem
        );
    }
    if front.title.trim().is_empty() {
        bail!("thread field `title` must not be empty");
    }
    let status = front
        .status
        .parse::<ThreadStatus>()
        .with_context(|| format!("thread field `status` for {stem:?}"))?;
    validate_date("created", &front.created)?;
    validate_date("last_touched", &front.last_touched)?;
    if let Some(deadline) = front.deadline.as_deref() {
        validate_date("deadline", deadline)?;
    }

    let headings = scan_headings(body);
    check_h1(&headings, &front.title, "thread", "in the front matter")?;
    for text in ["Summary", "Log", "Links"] {
        require_heading(&headings, 2, text, "thread")?;
    }

    Ok(ThreadMeta {
        id: front.id,
        title: front.title,
        status,
        created: front.created,
        last_touched: front.last_touched,
        next_action: front.next_action,
        deadline: front.deadline,
        people: front.people,
        awaiting: front.awaiting,
        path: path.to_path_buf(),
        markdown: markdown.to_owned(),
    })
}

/// Validate a `SUMMARY.md`: one `# <project name>` heading plus `## Status`
/// and `## Focus`. Extra headings are allowed.
pub fn validate_summary(markdown: &str, project: &Project) -> Result<()> {
    let headings = scan_headings(markdown);
    check_h1(
        &headings,
        &project.name,
        "summary",
        "in the project registry",
    )?;
    for text in ["Status", "Focus"] {
        require_heading(&headings, 2, text, "summary")?;
    }
    Ok(())
}

/// One-line rendering for review and index output.
///
/// `"<title> — <status> — <next action>"`; the last part is omitted when the
/// thread has no next action.
pub fn thread_display(meta: &ThreadMeta) -> String {
    match &meta.next_action {
        Some(next_action) => format!("{} — {} — {}", meta.title, meta.status, next_action),
        None => format!("{} — {}", meta.title, meta.status),
    }
}

/// Split a `+++`-delimited TOML front matter from the Markdown body.
fn split_front_matter(text: &str) -> Result<(&str, &str)> {
    let opening_len = text.find('\n').map_or(text.len(), |index| index + 1);
    if text[..opening_len].trim() != "+++" {
        bail!("thread must start with a `+++` TOML front matter block");
    }
    let body = &text[opening_len..];
    let mut offset = 0;
    for line in body.split_inclusive('\n') {
        if line.trim() == "+++" {
            return Ok((&body[..offset], &body[offset + line.len()..]));
        }
        offset += line.len();
    }
    bail!("unterminated `+++` front matter: missing closing delimiter")
}

/// Validate an RFC 3339 full-date value without consulting a clock.
fn validate_date(field: &str, value: &str) -> Result<()> {
    let bytes = value.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit());
    if !shaped || chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_err() {
        bail!("thread field `{field}` must be an RFC 3339 date (YYYY-MM-DD), got {value:?}");
    }
    Ok(())
}

/// ATX headings of a Markdown body as `(level, text)`, ignoring fenced code.
fn scan_headings(body: &str) -> Vec<(usize, &str)> {
    let mut headings = Vec::new();
    let mut fence: Option<u8> = None;
    for line in body.lines() {
        let trimmed = line.trim_start();
        let bytes = trimmed.as_bytes();
        let first = bytes.first().copied();
        if let Some(marker) = fence {
            if first == Some(marker) && bytes.iter().take_while(|b| **b == marker).count() >= 3 {
                fence = None;
            }
            continue;
        }
        if let Some(marker @ (b'`' | b'~')) = first
            && bytes.iter().take_while(|b| **b == marker).count() >= 3
        {
            fence = Some(marker);
            continue;
        }
        let level = bytes.iter().take_while(|b| **b == b'#').count();
        if !(1..=6).contains(&level) {
            continue;
        }
        let rest = &trimmed[level..];
        if rest.is_empty() {
            headings.push((level, ""));
        } else if let Some(text) = rest.strip_prefix(' ') {
            headings.push((level, text.trim_end()));
        }
    }
    headings
}

/// Require exactly one `# ` heading and that it equals `expected`.
fn check_h1(
    headings: &[(usize, &str)],
    expected: &str,
    document: &str,
    source: &str,
) -> Result<()> {
    let h1: Vec<&str> = headings
        .iter()
        .filter(|(level, _)| *level == 1)
        .map(|(_, text)| *text)
        .collect();
    match h1.as_slice() {
        [] => bail!("{document} is missing the required heading `# {expected}`"),
        [only] if *only == expected => Ok(()),
        [only] => {
            bail!("{document} title is {expected:?} {source}, but the `# ` heading is {only:?}")
        }
        _ => bail!(
            "{document} must have exactly one `# ` heading, found {}",
            h1.len()
        ),
    }
}

/// Require one heading of the given level and text.
fn require_heading(
    headings: &[(usize, &str)],
    level: usize,
    text: &str,
    document: &str,
) -> Result<()> {
    if headings
        .iter()
        .any(|(heading_level, heading_text)| *heading_level == level && *heading_text == text)
    {
        return Ok(());
    }
    bail!(
        "{document} is missing the required heading `{} {text}`",
        "#".repeat(level)
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::Project;
    use std::path::PathBuf;

    const THREAD: &str = r#"+++
id = "2026-11-28-imap-timeouts"
title = "IMAP timeout hardening"
status = "active"
created = "2026-11-28"
last_touched = "2026-11-28"
next_action = "Review the timeout fixture"
deadline = "2026-12-05"
people = ["alice@example.org", "bob@example.org"]
awaiting = "Alice"
+++
# IMAP timeout hardening

## Summary

The IMAP client times out when the server stalls.

## Log

- 2026-11-28: opened.

## Links

- none
"#;

    const THREAD_ID: &str = "2026-11-28-imap-timeouts";

    const SUMMARY: &str = r#"# Krantz

## Status

On track.

## Focus

IMAP timeouts.
"#;

    fn thread_path(id: &str) -> PathBuf {
        PathBuf::from("/journal/krantz/threads").join(format!("{id}.md"))
    }

    fn parse(markdown: &str) -> anyhow::Result<ThreadMeta> {
        parse_thread(markdown, &thread_path(THREAD_ID))
    }

    fn project() -> Project {
        Project {
            slug: "krantz".to_owned(),
            name: "Krantz".to_owned(),
            description: "Mail triage agent.".to_owned(),
            aliases: Vec::new(),
            keywords: Vec::new(),
            enabled: true,
            dir: PathBuf::from("/journal/krantz"),
            notes: String::new(),
        }
    }

    /// Drop every line whose trimmed text equals `needle`.
    fn without_line(markdown: &str, needle: &str) -> String {
        markdown
            .lines()
            .filter(|line| line.trim() != needle)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Drop every front-matter line that starts with `<field> =`.
    fn without_field(markdown: &str, field: &str) -> String {
        let prefix = format!("{field} = ");
        markdown
            .lines()
            .filter(|line| !line.trim_start().starts_with(&prefix))
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn error(markdown: &str) -> String {
        let err = parse(markdown).unwrap_err();
        format!("{err:#}")
    }

    #[test]
    fn parses_a_complete_thread() {
        let meta = parse(THREAD).unwrap();
        assert_eq!(meta.id, THREAD_ID);
        assert_eq!(meta.title, "IMAP timeout hardening");
        assert_eq!(meta.status, ThreadStatus::Active);
        assert_eq!(meta.created, "2026-11-28");
        assert_eq!(meta.last_touched, "2026-11-28");
        assert_eq!(
            meta.next_action.as_deref(),
            Some("Review the timeout fixture")
        );
        assert_eq!(meta.deadline.as_deref(), Some("2026-12-05"));
        assert_eq!(
            meta.people,
            vec!["alice@example.org".to_owned(), "bob@example.org".to_owned()]
        );
        assert_eq!(meta.awaiting.as_deref(), Some("Alice"));
        assert_eq!(meta.path, thread_path(THREAD_ID));
        assert_eq!(meta.markdown, THREAD, "the full file text is retained");
    }

    #[test]
    fn optional_front_matter_fields_default() {
        let text = without_line(
            &without_line(
                THREAD,
                "people = [\"alice@example.org\", \"bob@example.org\"]",
            ),
            "awaiting = \"Alice\"",
        );
        let text = without_field(&without_field(&text, "next_action"), "deadline");
        let meta = parse(&text).unwrap();
        assert_eq!(meta.next_action, None);
        assert_eq!(meta.deadline, None);
        assert!(meta.people.is_empty());
        assert_eq!(meta.awaiting, None);
    }

    #[test]
    fn every_status_value_parses() {
        for (text, expected) in [
            ("active", ThreadStatus::Active),
            ("waiting", ThreadStatus::Waiting),
            ("blocked", ThreadStatus::Blocked),
            ("done", ThreadStatus::Done),
        ] {
            let markdown = THREAD.replace("status = \"active\"", &format!("status = \"{text}\""));
            assert_eq!(parse(&markdown).unwrap().status, expected, "{text}");
        }
    }

    #[test]
    fn unknown_status_is_refused_and_names_the_field() {
        let markdown = THREAD.replace("status = \"active\"", "status = \"paused\"");
        let msg = error(&markdown);
        assert!(msg.contains("status"), "{msg}");
        assert!(msg.contains("paused"), "{msg}");
        assert!(msg.contains("active"), "{msg}");
    }

    #[test]
    fn id_must_equal_the_file_stem() {
        let err = parse_thread(THREAD, &thread_path("2026-10-02-caldav-sync")).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("id"), "{msg}");
        assert!(msg.contains(THREAD_ID), "{msg}");
        assert!(msg.contains("2026-10-02-caldav-sync"), "{msg}");
    }

    #[test]
    fn every_required_front_matter_key_is_required() {
        for field in ["id", "title", "status", "created", "last_touched"] {
            let msg = error(&without_field(THREAD, field));
            assert!(msg.contains(field), "missing {field} not reported: {msg}");
        }
    }

    #[test]
    fn every_required_heading_is_required() {
        for heading in [
            "# IMAP timeout hardening",
            "## Summary",
            "## Log",
            "## Links",
        ] {
            let msg = error(&without_line(THREAD, heading));
            assert!(
                msg.contains(heading),
                "missing heading {heading} not reported: {msg}"
            );
        }
    }

    #[test]
    fn title_must_match_the_h1() {
        let markdown = THREAD.replace(
            "title = \"IMAP timeout hardening\"",
            "title = \"Something else\"",
        );
        let msg = error(&markdown);
        assert!(msg.contains("title"), "{msg}");
        assert!(msg.contains("IMAP timeout hardening"), "{msg}");
        assert!(msg.contains("Something else"), "{msg}");
    }

    #[test]
    fn a_second_h1_is_refused() {
        let markdown = THREAD.replace("## Summary", "# Another title\n\n## Summary");
        let msg = error(&markdown);
        assert!(msg.contains("exactly one"), "{msg}");
    }

    #[test]
    fn headings_inside_fenced_code_do_not_count() {
        let markdown = without_line(THREAD, "## Links");
        let markdown = format!("{markdown}\n```\n## Links\n```\n");
        let msg = error(&markdown);
        assert!(msg.contains("## Links"), "{msg}");
    }

    #[test]
    fn dates_must_be_iso_dates() {
        for (field, value) in [
            ("created", "28.11.2026"),
            ("created", "2026-13-01"),
            ("created", "2026-02-30"),
            ("last_touched", "yesterday"),
        ] {
            let markdown = THREAD.replace(
                &format!("{field} = \"2026-11-28\""),
                &format!("{field} = \"{value}\""),
            );
            let msg = error(&markdown);
            assert!(msg.contains(field), "{field} not reported: {msg}");
            assert!(msg.contains(value), "{value} not reported: {msg}");
        }
        let markdown = THREAD.replace("deadline = \"2026-12-05\"", "deadline = \"soon\"");
        let msg = error(&markdown);
        assert!(msg.contains("deadline"), "{msg}");
    }

    #[test]
    fn empty_title_is_refused() {
        let markdown = THREAD.replace("title = \"IMAP timeout hardening\"", "title = \"\"");
        let msg = error(&markdown);
        assert!(msg.contains("title"), "{msg}");
    }

    #[test]
    fn malformed_front_matter_is_refused() {
        let msg = error("# IMAP timeout hardening\n\n## Summary\n");
        assert!(msg.contains("front matter"), "{msg}");

        let msg = error("+++\nid = \"2026-11-28-imap-timeouts\"\ntitle = \"x\"\n");
        assert!(msg.contains("unterminated"), "{msg}");

        let markdown = THREAD.replace(
            "people = [\"alice@example.org\", \"bob@example.org\"]",
            "people = \"alice\"",
        );
        let msg = error(&markdown);
        assert!(msg.contains("front matter"), "{msg}");
    }

    #[test]
    fn unknown_front_matter_field_is_refused() {
        let markdown = THREAD.replace(
            "awaiting = \"Alice\"",
            "awaiting = \"Alice\"\nmood = \"sunny\"",
        );
        let msg = error(&markdown);
        assert!(msg.contains("mood"), "{msg}");
    }

    #[test]
    fn empty_and_front_matter_only_input_do_not_panic() {
        for input in ["", "\n\n", "+++\n"] {
            let msg = error(input);
            assert!(msg.contains("front matter"), "{input:?}: {msg}");
        }
        let msg = error(
            "+++\nid = \"2026-11-28-imap-timeouts\"\ntitle = \"IMAP timeout hardening\"\nstatus = \"active\"\ncreated = \"2026-11-28\"\nlast_touched = \"2026-11-28\"\n+++\n",
        );
        assert!(msg.contains("# IMAP timeout hardening"), "{msg}");
    }

    #[test]
    fn summary_accepts_the_required_headings() {
        validate_summary(SUMMARY, &project()).unwrap();
    }

    #[test]
    fn summary_requires_each_heading() {
        for heading in ["# Krantz", "## Status", "## Focus"] {
            let markdown = without_line(SUMMARY, heading);
            let err = validate_summary(&markdown, &project()).unwrap_err();
            let msg = format!("{err:#}");
            assert!(
                msg.contains(heading),
                "missing {heading} not reported: {msg}"
            );
        }
    }

    #[test]
    fn summary_title_must_match_the_project_name() {
        let markdown = SUMMARY.replace("# Krantz", "# Other");
        let err = validate_summary(&markdown, &project()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("summary"), "{msg}");
        assert!(msg.contains("Krantz"), "{msg}");
        assert!(msg.contains("Other"), "{msg}");
    }

    #[test]
    fn summary_rejects_a_second_h1() {
        let markdown = SUMMARY.replace("## Status", "# Another\n\n## Status");
        let err = validate_summary(&markdown, &project()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("exactly one"), "{msg}");
    }

    #[test]
    fn empty_summary_does_not_panic() {
        let err = validate_summary("", &project()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("summary"), "{msg}");
        assert!(msg.contains("# Krantz"), "{msg}");
    }

    #[test]
    fn thread_display_includes_the_next_action_when_present() {
        let meta = parse(THREAD).unwrap();
        assert_eq!(
            thread_display(&meta),
            "IMAP timeout hardening — active — Review the timeout fixture"
        );
    }

    #[test]
    fn thread_display_omits_a_missing_next_action() {
        let text = without_field(THREAD, "next_action")
            .replace("status = \"active\"", "status = \"done\"");
        let meta = parse(&text).unwrap();
        assert_eq!(thread_display(&meta), "IMAP timeout hardening — done");
    }
}
