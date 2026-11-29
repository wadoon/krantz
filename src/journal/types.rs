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
/// file the text came from when the store parsed it. The guard parses without
/// the filesystem and returns a synthetic `<id>.md` placeholder, so callers
/// must never write through `path`: the store builds the real journal path
/// from the project slug and a validated relative path.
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

/// Static label used for the title heading in a guard failure.
const H1_THREAD: &str = "# <title>";
/// Static label used for the title heading in a summary guard failure.
const H1_SUMMARY: &str = "# <project name>";

/// Internal typed parse failure.
///
/// The human-facing `message` preserves the detailed `anyhow` error (which may
/// name a value); the guard uses only the classification and the static
/// `reason`/`heading` labels, so a refusal never repeats document content.
#[derive(Debug)]
pub(crate) enum ParseFailure {
    /// The `+++` block is missing, unterminated, unexpected, or invalid TOML.
    FrontMatter {
        reason: &'static str,
        message: String,
    },
    /// A named front-matter field is missing or invalid.
    Field {
        field: &'static str,
        message: String,
    },
    /// A required heading is absent.
    MissingHeading {
        heading: &'static str,
        message: String,
    },
    /// The `# ` heading does not match the expected title.
    TitleMismatch(String),
    /// The front-matter `id` differs from the file stem.
    IdMismatch(String),
}

impl fmt::Display for ParseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrontMatter { message, .. }
            | Self::Field { message, .. }
            | Self::MissingHeading { message, .. }
            | Self::TitleMismatch(message)
            | Self::IdMismatch(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ParseFailure {}

/// Parse one thread file whose path is `path`.
///
/// The file stem must equal the front-matter `id`, the front-matter `title`
/// must be the single `# ` heading, and the required `## ` headings must be
/// present. Errors name the field or heading and are prefixed with the path.
pub fn parse_thread(markdown: &str, path: &Path) -> Result<ThreadMeta> {
    parse_thread_at(markdown, path)
        .map_err(anyhow::Error::new)
        .with_context(|| format!("parsing thread {}", path.display()))
}

/// Typed variant of [`parse_thread`] for the guard.
pub(crate) fn parse_thread_at(markdown: &str, path: &Path) -> Result<ThreadMeta, ParseFailure> {
    let stem = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .ok_or_else(|| ParseFailure::FrontMatter {
            reason: "the thread path has no UTF-8 file stem",
            message: format!("thread path {} has no UTF-8 file stem", path.display()),
        })?;
    let (raw, body) = split_front_matter(markdown)?;
    let front: ThreadFrontMatter =
        toml::from_str(raw).map_err(|err| ParseFailure::FrontMatter {
            reason: "the front matter is missing required fields or is not valid TOML",
            message: format!("parsing TOML front matter for thread {stem:?}: {err}"),
        })?;

    if front.id != stem {
        return Err(ParseFailure::IdMismatch(format!(
            "thread field `id` is {:?} but the file stem is {:?}; they must be equal",
            front.id, stem
        )));
    }
    let title = front.title.trim().to_owned();
    if title.is_empty() {
        return Err(ParseFailure::Field {
            field: "title",
            message: "thread field `title` must not be empty".to_owned(),
        });
    }
    let status = front
        .status
        .parse::<ThreadStatus>()
        .map_err(|err| ParseFailure::Field {
            field: "status",
            message: format!("thread field `status` for {stem:?}: {err:#}"),
        })?;
    validate_date("created", &front.created)?;
    validate_date("last_touched", &front.last_touched)?;
    // An empty optional string means "absent" (design §5).
    let deadline = front.deadline.and_then(non_empty);
    if let Some(deadline) = deadline.as_deref() {
        validate_date("deadline", deadline)?;
    }

    let headings = scan_headings(body);
    check_h1(
        &headings,
        &title,
        "thread",
        "in the front matter",
        H1_THREAD,
    )?;
    for (text, label) in [
        ("Summary", "## Summary"),
        ("Log", "## Log"),
        ("Links", "## Links"),
    ] {
        require_heading(&headings, 2, text, label, "thread")?;
    }

    Ok(ThreadMeta {
        id: front.id,
        title,
        status,
        created: front.created,
        last_touched: front.last_touched,
        next_action: front.next_action.and_then(non_empty),
        deadline,
        people: front.people,
        awaiting: front.awaiting.and_then(non_empty),
        path: path.to_path_buf(),
        markdown: markdown.to_owned(),
    })
}

/// Validate a `SUMMARY.md`: one `# <project name>` heading plus `## Status`
/// and `## Focus`. Extra headings are allowed. `SUMMARY.md` has no front
/// matter, so a leading `+++` block is refused.
pub fn validate_summary(markdown: &str, project: &Project) -> Result<()> {
    validate_summary_at(markdown, project).map_err(anyhow::Error::new)
}

/// Typed variant of [`validate_summary`] for the guard.
pub(crate) fn validate_summary_at(markdown: &str, project: &Project) -> Result<(), ParseFailure> {
    if has_front_matter(markdown) {
        return Err(ParseFailure::FrontMatter {
            reason: "the summary must not have a `+++` front matter block",
            message: "summary must not start with a `+++` front matter block".to_owned(),
        });
    }
    let headings = scan_headings(markdown);
    check_h1(
        &headings,
        project.name.trim(),
        "summary",
        "in the project registry",
        H1_SUMMARY,
    )?;
    for (text, label) in [("Status", "## Status"), ("Focus", "## Focus")] {
        require_heading(&headings, 2, text, label, "summary")?;
    }
    Ok(())
}

/// Treat an optional front-matter string as absent when it is empty or blank.
fn non_empty(value: String) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}

/// Whether the text starts with a `+++` front-matter delimiter line.
fn has_front_matter(text: &str) -> bool {
    text.lines().next().is_some_and(|line| line.trim() == "+++")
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
fn split_front_matter(text: &str) -> Result<(&str, &str), ParseFailure> {
    let opening_len = text.find('\n').map_or(text.len(), |index| index + 1);
    if text[..opening_len].trim() != "+++" {
        return Err(ParseFailure::FrontMatter {
            reason: "the thread is missing its `+++` front matter block",
            message: "thread must start with a `+++` TOML front matter block".to_owned(),
        });
    }
    let body = &text[opening_len..];
    let mut offset = 0;
    for line in body.split_inclusive('\n') {
        if line.trim() == "+++" {
            return Ok((&body[..offset], &body[offset + line.len()..]));
        }
        offset += line.len();
    }
    Err(ParseFailure::FrontMatter {
        reason: "the `+++` front matter block is unterminated",
        message: "unterminated `+++` front matter: missing closing delimiter".to_owned(),
    })
}

/// Validate an RFC 3339 full-date value without consulting a clock.
fn validate_date(field: &'static str, value: &str) -> Result<(), ParseFailure> {
    let bytes = value.as_bytes();
    let shaped = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit());
    if !shaped || chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d").is_err() {
        return Err(ParseFailure::Field {
            field,
            message: format!(
                "thread field `{field}` must be an RFC 3339 date (YYYY-MM-DD), got {value:?}"
            ),
        });
    }
    Ok(())
}

/// Indentation of a line as `(columns, byte offset)`, with four-column tabs.
fn indentation(line: &str) -> (usize, usize) {
    let mut columns = 0;
    for (offset, ch) in line.char_indices() {
        match ch {
            ' ' => columns += 1,
            '\t' => columns += 4 - columns % 4,
            _ => return (columns, offset),
        }
    }
    (columns, line.len())
}

/// ATX headings of a Markdown body as `(level, text)`.
///
/// Fenced code is skipped using the opening marker and its length, so a
/// shorter fence cannot close it and headings inside stay invisible. A line
/// indented four or more columns outside a fence is an indented code block and
/// yields no heading.
fn scan_headings(body: &str) -> Vec<(usize, &str)> {
    let mut headings = Vec::new();
    let mut fence: Option<(u8, usize)> = None;
    for line in body.lines() {
        let (indent, offset) = indentation(line);
        let content = &line[offset..];
        let bytes = content.as_bytes();
        let marker = bytes.first().copied();
        let run = marker.map_or(0, |marker| {
            bytes.iter().take_while(|byte| **byte == marker).count()
        });

        if let Some((open_marker, open_len)) = fence {
            // A closing fence uses the same marker, is at least as long as the
            // opener, and has nothing but whitespace after it.
            if indent <= 3
                && marker == Some(open_marker)
                && run >= open_len
                && content[run..].trim().is_empty()
            {
                fence = None;
            }
            continue;
        }

        if indent >= 4 {
            continue;
        }

        if let Some(marker @ (b'`' | b'~')) = marker
            && run >= 3
            && (marker == b'~' || !content[run..].contains('`'))
        {
            fence = Some((marker, run));
            continue;
        }

        let level = bytes.iter().take_while(|byte| **byte == b'#').count();
        if !(1..=6).contains(&level) {
            continue;
        }
        let rest = &content[level..];
        if rest.is_empty() {
            headings.push((level, ""));
        } else if let Some(text) = rest.strip_prefix([' ', '\t']) {
            headings.push((level, text.trim()));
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
    label: &'static str,
) -> Result<(), ParseFailure> {
    let expected = expected.trim();
    let h1: Vec<&str> = headings
        .iter()
        .filter(|(level, _)| *level == 1)
        .map(|(_, text)| *text)
        .collect();
    match h1.as_slice() {
        [] => Err(ParseFailure::MissingHeading {
            heading: label,
            message: format!("{document} is missing the required heading `# {expected}`"),
        }),
        [only] if only.trim() == expected => Ok(()),
        [only] => Err(ParseFailure::TitleMismatch(format!(
            "{document} title is {expected:?} {source}, but the `# ` heading is {only:?}"
        ))),
        _ => Err(ParseFailure::TitleMismatch(format!(
            "{document} must have exactly one `# ` heading, found {}",
            h1.len()
        ))),
    }
}

/// Require one heading of the given level and text.
fn require_heading(
    headings: &[(usize, &str)],
    level: usize,
    text: &str,
    label: &'static str,
    document: &str,
) -> Result<(), ParseFailure> {
    if headings
        .iter()
        .any(|(heading_level, heading_text)| *heading_level == level && *heading_text == text)
    {
        return Ok(());
    }
    Err(ParseFailure::MissingHeading {
        heading: label,
        message: format!(
            "{document} is missing the required heading `{} {text}`",
            "#".repeat(level)
        ),
    })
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

    #[test]
    fn title_and_h1_are_trimmed_before_comparison() {
        let padded_title = THREAD.replace(
            "title = \"IMAP timeout hardening\"",
            "title = \"  IMAP timeout hardening  \"",
        );
        let meta = parse(&padded_title).unwrap();
        assert_eq!(meta.title, "IMAP timeout hardening");

        let padded_heading =
            THREAD.replace("# IMAP timeout hardening", "#   IMAP timeout hardening   ");
        assert_eq!(parse(&padded_heading).unwrap().id, THREAD_ID);
    }

    #[test]
    fn empty_optional_strings_are_absent() {
        let markdown = THREAD
            .replace(
                "next_action = \"Review the timeout fixture\"",
                "next_action = \"   \"",
            )
            .replace("deadline = \"2026-12-05\"", "deadline = \"\"")
            .replace("awaiting = \"Alice\"", "awaiting = \"\"");
        let meta = parse(&markdown).unwrap();
        assert_eq!(meta.next_action, None);
        assert_eq!(meta.deadline, None);
        assert_eq!(meta.awaiting, None);
    }

    #[test]
    fn summary_rejects_a_front_matter_block() {
        let markdown = format!("+++\ntitle = \"Krantz\"\n+++\n{SUMMARY}");
        let err = validate_summary(&markdown, &project()).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("front matter"), "{msg}");
        assert!(msg.contains("must not"), "{msg}");
    }

    #[test]
    fn a_longer_fence_is_not_closed_by_a_shorter_one() {
        let markdown = without_line(THREAD, "## Links");
        let markdown = format!("{markdown}\n````markdown\n```\n## Links\n```\n````\n");
        let msg = error(&markdown);
        assert!(msg.contains("## Links"), "{msg}");
    }

    #[test]
    fn a_longer_fence_closes_a_shorter_opening() {
        let markdown = THREAD.replace("## Links", "```\nexample\n````\n\n## Links");
        assert!(parse(&markdown).is_ok());
    }

    #[test]
    fn indented_code_does_not_supply_a_heading() {
        let markdown = format!("{}\n    ## Links\n", without_line(THREAD, "## Links"));
        let msg = error(&markdown);
        assert!(msg.contains("## Links"), "{msg}");
    }

    #[test]
    fn a_heading_indented_three_spaces_still_counts() {
        let markdown = THREAD.replace("## Log", "   ## Log");
        assert!(parse(&markdown).is_ok());
    }

    #[test]
    fn a_closing_fence_with_trailing_text_does_not_close() {
        let markdown = without_line(THREAD, "## Links");
        let markdown = format!("{markdown}\n```\n## Links\n``` not a closing fence\n```\n");
        let msg = error(&markdown);
        assert!(msg.contains("## Links"), "{msg}");
    }

    #[test]
    fn a_tilde_fence_is_not_closed_by_a_backtick_fence() {
        let markdown = without_line(THREAD, "## Links");
        let markdown = format!("{markdown}\n~~~\n```\n## Links\n```\n~~~\n");
        let msg = error(&markdown);
        assert!(msg.contains("## Links"), "{msg}");
    }

    #[test]
    fn a_closing_fence_may_be_followed_by_whitespace() {
        let markdown = without_line(THREAD, "## Links");
        let markdown = format!("{markdown}\n```\nhidden\n```   \n\n## Links\n");
        assert!(
            parse(&markdown).is_ok(),
            "a closing fence followed by whitespace must close the fence"
        );
    }
}
