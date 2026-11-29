//! Structural and size guards before a journal write (design §8).
//!
//! The guard composes the pure parsers from [`super::types`] with the checks
//! design §8 requires before anything is written: the thread id is a safe path
//! component, the file is within [`GuardLimits::max_file_bytes`], the required
//! structure parses, and the new page did not shrink by more than
//! [`GuardLimits::shrink_guard_percent`] against the previous page.
//!
//! Failures name the reason and never repeat document content, because the
//! reason is copied into audit records and pending proposals.

use std::fmt;
use std::path::PathBuf;

use super::Project;
use super::types::{ParseFailure, ThreadMeta, parse_thread_at, validate_summary_at};

/// Limits applied to one proposed journal file (design §11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardLimits {
    /// Maximum accepted file size in bytes.
    pub max_file_bytes: usize,
    /// Maximum tolerated shrink in percent of the previous file.
    pub shrink_guard_percent: u8,
}

/// How strictly a proposed page is checked.
///
/// `skip_shrink` is the explicit human override used by
/// `krantz journal accept --force`: it disables only the shrink heuristic.
/// Front matter, headings, title/id, path safety, and the size cap are always
/// enforced.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuardMode {
    /// Skip the shrink heuristic (force override).
    pub skip_shrink: bool,
}

impl GuardMode {
    /// Normal automatic and default review mode.
    pub const STRICT: Self = Self { skip_shrink: false };
    /// Explicit human override: structure and size still apply.
    pub const FORCE: Self = Self { skip_shrink: true };
}

/// Why a proposed journal file was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GuardFailure {
    /// A required heading is missing; carries the heading label.
    MissingHeading(&'static str),
    /// The front matter is missing, malformed, or has an invalid field.
    MissingFrontMatter(String),
    /// The `# ` heading does not match the front-matter title or project name.
    TitleMismatch,
    /// The file exceeds `max_file_bytes`.
    TooLarge,
    /// The file shrank by more than the configured percentage.
    Shrunk { before: usize, after: usize },
    /// The id does not name the thread the update selected.
    UnknownThread,
    /// The id is not a safe single path component.
    InvalidPath,
    /// A link in `## Links` was not extracted from the mail or attachments.
    UnknownLink,
    /// The page selects more links than one thread may keep.
    TooManyLinks,
}

impl fmt::Display for GuardFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeading(heading) => {
                write!(f, "missing required heading `{heading}`")
            }
            Self::MissingFrontMatter(reason) => f.write_str(reason),
            Self::TitleMismatch => f.write_str("title does not match the document heading"),
            Self::TooLarge => f.write_str("file exceeds the maximum size"),
            Self::Shrunk { before, after } => {
                write!(f, "file shrank from {before} to {after} bytes")
            }
            Self::UnknownThread => f.write_str("unknown thread id"),
            Self::InvalidPath => f.write_str("thread id is not a safe path component"),
            Self::UnknownLink => f.write_str("selected link was not extracted from the mail"),
            Self::TooManyLinks => f.write_str("selected links exceed the per-thread link limit"),
        }
    }
}

impl std::error::Error for GuardFailure {}

/// Validate a proposed thread file for the thread `expected_id`.
///
/// `previous` is the current file contents, or `None` for a first write;
/// the shrink guard is skipped for a first write. On success the parsed
/// [`ThreadMeta`] is returned for the caller to write. The guard chooses no
/// path: the returned [`ThreadMeta::path`] is a relative `<id>.md` placeholder,
/// and the store supplies the real journal path.
pub fn check_thread(
    markdown: &str,
    previous: Option<&str>,
    expected_id: &str,
    limits: &GuardLimits,
    mode: GuardMode,
) -> Result<ThreadMeta, GuardFailure> {
    if !is_safe_thread_id(expected_id) {
        return Err(GuardFailure::InvalidPath);
    }
    if markdown.len() > limits.max_file_bytes {
        return Err(GuardFailure::TooLarge);
    }

    // The guard never touches the filesystem; the parser only needs a path
    // whose file stem equals the expected id.
    let path = PathBuf::from(format!("{expected_id}.md"));
    let meta = parse_thread_at(markdown, &path).map_err(map_failure)?;
    if meta.id != expected_id {
        return Err(GuardFailure::UnknownThread);
    }

    if !mode.skip_shrink {
        check_shrink(previous, markdown, limits.shrink_guard_percent)?;
    }
    Ok(meta)
}

/// Validate a proposed `SUMMARY.md` for `project`.
///
/// `previous` is the current summary, or `None` for a first write; the shrink
/// guard is skipped for a first write.
pub fn check_summary(
    markdown: &str,
    previous: Option<&str>,
    project: &Project,
    limits: &GuardLimits,
    mode: GuardMode,
) -> Result<(), GuardFailure> {
    if markdown.len() > limits.max_file_bytes {
        return Err(GuardFailure::TooLarge);
    }
    validate_summary_at(markdown, project).map_err(map_failure)?;
    if mode.skip_shrink {
        return Ok(());
    }
    check_shrink(previous, markdown, limits.shrink_guard_percent)
}

/// Map a detailed parse failure to a content-free guard reason.
fn map_failure(failure: ParseFailure) -> GuardFailure {
    match failure {
        ParseFailure::FrontMatter { reason, .. } => {
            GuardFailure::MissingFrontMatter(reason.to_owned())
        }
        ParseFailure::Field { field, .. } => {
            GuardFailure::MissingFrontMatter(format!("field `{field}` is missing or invalid"))
        }
        ParseFailure::MissingHeading { heading, .. } => GuardFailure::MissingHeading(heading),
        ParseFailure::TitleMismatch(_) => GuardFailure::TitleMismatch,
        ParseFailure::IdMismatch(_) => GuardFailure::UnknownThread,
    }
}

/// A thread id must be one safe filename component.
pub(crate) fn is_safe_thread_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
        && !id.chars().any(char::is_control)
}

/// Enforce the shrink limit: `after * 100 < before * (100 - percent)`.
fn check_shrink(previous: Option<&str>, current: &str, percent: u8) -> Result<(), GuardFailure> {
    let Some(previous) = previous else {
        return Ok(());
    };
    let before = previous.len();
    let after = current.len();
    let kept = 100usize.saturating_sub(usize::from(percent));
    if after.saturating_mul(100) < before.saturating_mul(kept) {
        return Err(GuardFailure::Shrunk { before, after });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const THREAD_ID: &str = "2026-11-28-imap-timeouts";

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

    const SUMMARY: &str = r#"# Krantz

## Status

On track.

## Focus

IMAP timeouts.
"#;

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

    fn limits() -> GuardLimits {
        GuardLimits {
            max_file_bytes: 65_536,
            shrink_guard_percent: 40,
        }
    }

    fn check(markdown: &str) -> Result<ThreadMeta, GuardFailure> {
        check_thread(markdown, None, THREAD_ID, &limits(), GuardMode::STRICT)
    }

    fn check_summary(markdown: &str) -> Result<(), GuardFailure> {
        super::check_summary(markdown, None, &project(), &limits(), GuardMode::STRICT)
    }

    fn without_line(markdown: &str, needle: &str) -> String {
        markdown
            .lines()
            .filter(|line| line.trim() != needle)
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn without_field(markdown: &str, field: &str) -> String {
        let prefix = format!("{field} = ");
        markdown
            .lines()
            .filter(|line| !line.trim_start().starts_with(&prefix))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// `previous` whose size makes `THREAD` a shrink of `percent` percent.
    fn previous_for_shrink(percent: usize) -> String {
        let after = THREAD.len();
        let padding = after * percent / (100 - percent);
        format!("{THREAD}{}", "x".repeat(padding))
    }

    #[test]
    fn a_valid_thread_passes_and_returns_its_metadata() {
        let meta = check(THREAD).unwrap();
        assert_eq!(meta.id, THREAD_ID);
        assert_eq!(meta.title, "IMAP timeout hardening");
        assert_eq!(meta.markdown, THREAD);
    }

    #[test]
    fn each_required_thread_heading_is_enforced() {
        for (heading, label) in [
            ("# IMAP timeout hardening", "# <title>"),
            ("## Summary", "## Summary"),
            ("## Log", "## Log"),
            ("## Links", "## Links"),
        ] {
            let markdown = without_line(THREAD, heading);
            match check(&markdown) {
                Err(GuardFailure::MissingHeading(found)) => {
                    assert_eq!(found, label, "wrong heading label for {heading}");
                }
                other => panic!("missing {heading} was not refused: {other:?}"),
            }
        }
    }

    #[test]
    fn a_title_mismatch_is_refused() {
        let markdown = THREAD.replace(
            "title = \"IMAP timeout hardening\"",
            "title = \"Something else\"",
        );
        assert_eq!(check(&markdown), Err(GuardFailure::TitleMismatch));
    }

    #[test]
    fn a_second_h1_is_refused() {
        let markdown = THREAD.replace("## Summary", "# Another title\n\n## Summary");
        assert_eq!(check(&markdown), Err(GuardFailure::TitleMismatch));
    }

    #[test]
    fn a_file_over_the_size_limit_is_refused() {
        let mut limits = limits();
        limits.max_file_bytes = THREAD.len() - 1;
        assert_eq!(
            check_thread(THREAD, None, THREAD_ID, &limits, GuardMode::STRICT),
            Err(GuardFailure::TooLarge)
        );
    }

    #[test]
    fn the_size_limit_includes_the_boundary() {
        let mut limits = limits();
        limits.max_file_bytes = THREAD.len();
        assert!(check_thread(THREAD, None, THREAD_ID, &limits, GuardMode::STRICT).is_ok());
    }

    #[test]
    fn a_shrink_worse_than_the_configured_percentage_is_refused() {
        let previous = previous_for_shrink(50);
        assert_eq!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::STRICT
            ),
            Err(GuardFailure::Shrunk {
                before: previous.len(),
                after: THREAD.len(),
            })
        );
    }

    #[test]
    fn a_shrink_within_the_configured_percentage_passes() {
        let previous = previous_for_shrink(20);
        assert!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::STRICT
            )
            .is_ok()
        );
    }

    #[test]
    fn a_shrink_of_exactly_the_configured_percentage_passes() {
        let previous = previous_for_shrink(40);
        assert!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::STRICT
            )
            .is_ok()
        );
    }

    #[test]
    fn force_skips_only_the_shrink_guard() {
        let previous = previous_for_shrink(60);
        assert!(matches!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::STRICT
            ),
            Err(GuardFailure::Shrunk { .. })
        ));
        assert!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::FORCE
            )
            .is_ok()
        );

        let broken = THREAD.replace("## Log", "## Diary");
        assert_eq!(
            check_thread(
                &broken,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::FORCE
            ),
            Err(GuardFailure::MissingHeading("## Log"))
        );
        let mut too_small = limits();
        too_small.max_file_bytes = THREAD.len() - 1;
        assert_eq!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &too_small,
                GuardMode::FORCE
            ),
            Err(GuardFailure::TooLarge)
        );
    }

    #[test]
    fn force_skips_the_summary_shrink_guard_but_not_headings() {
        let previous = SUMMARY.repeat(2);
        assert!(
            super::check_summary(
                SUMMARY,
                Some(&previous),
                &project(),
                &limits(),
                GuardMode::FORCE
            )
            .is_ok()
        );
        let broken = SUMMARY.replace("## Focus", "## Plans");
        assert_eq!(
            super::check_summary(
                &broken,
                Some(&previous),
                &project(),
                &limits(),
                GuardMode::FORCE
            ),
            Err(GuardFailure::MissingHeading("## Focus"))
        );
    }

    #[test]
    fn a_first_write_skips_the_shrink_guard() {
        let previous = previous_for_shrink(90);
        // The same pair would trip the shrink guard when a previous file exists.
        assert!(matches!(
            check_thread(
                THREAD,
                Some(&previous),
                THREAD_ID,
                &limits(),
                GuardMode::STRICT
            ),
            Err(GuardFailure::Shrunk { .. })
        ));
        assert!(check_thread(THREAD, None, THREAD_ID, &limits(), GuardMode::STRICT).is_ok());
    }

    #[test]
    fn an_id_that_names_another_thread_is_unknown() {
        assert_eq!(
            check_thread(
                THREAD,
                None,
                "2026-10-02-caldav-sync",
                &limits(),
                GuardMode::STRICT
            ),
            Err(GuardFailure::UnknownThread)
        );
    }

    #[test]
    fn unsafe_thread_ids_are_refused() {
        for id in [
            "",
            "..",
            "a..b",
            "../escape",
            "a/b",
            "a\\b",
            "a\u{7f}b",
            "a\nb",
            "a\tb",
        ] {
            assert_eq!(
                check_thread(THREAD, None, id, &limits(), GuardMode::STRICT),
                Err(GuardFailure::InvalidPath),
                "id {id:?}"
            );
        }
    }

    #[test]
    fn missing_thread_front_matter_is_refused() {
        let markdown = THREAD.replace("+++\nid", "---\nid");
        match check(&markdown) {
            Err(GuardFailure::MissingFrontMatter(reason)) => {
                assert!(reason.contains("front matter"), "{reason}");
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn an_invalid_front_matter_field_is_refused() {
        let markdown = without_field(THREAD, "status");
        match check(&markdown) {
            Err(GuardFailure::MissingFrontMatter(reason)) => {
                assert!(reason.contains("front matter"), "{reason}");
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn a_valid_summary_passes() {
        check_summary(SUMMARY).unwrap();
    }

    #[test]
    fn each_required_summary_heading_is_enforced() {
        for (heading, label) in [
            ("# Krantz", "# <project name>"),
            ("## Status", "## Status"),
            ("## Focus", "## Focus"),
        ] {
            let markdown = without_line(SUMMARY, heading);
            match check_summary(&markdown) {
                Err(GuardFailure::MissingHeading(found)) => {
                    assert_eq!(found, label, "wrong heading label for {heading}");
                }
                other => panic!("missing {heading} was not refused: {other:?}"),
            }
        }
    }

    #[test]
    fn a_summary_title_mismatch_is_refused() {
        let markdown = SUMMARY.replace("# Krantz", "# Other");
        assert_eq!(check_summary(&markdown), Err(GuardFailure::TitleMismatch));
    }

    #[test]
    fn a_summary_front_matter_block_is_refused() {
        let markdown = format!("+++\ntitle = \"Krantz\"\n+++\n{SUMMARY}");
        match check_summary(&markdown) {
            Err(GuardFailure::MissingFrontMatter(reason)) => {
                assert!(reason.contains("must not"), "{reason}");
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn the_size_limit_applies_to_the_summary_too() {
        let mut limits = limits();
        limits.max_file_bytes = SUMMARY.len() - 1;
        assert_eq!(
            super::check_summary(SUMMARY, None, &project(), &limits, GuardMode::STRICT),
            Err(GuardFailure::TooLarge)
        );
    }

    #[test]
    fn the_summary_shrink_guard_uses_the_configured_percentage() {
        let previous = SUMMARY.repeat(2);
        assert_eq!(
            super::check_summary(
                SUMMARY,
                Some(&previous),
                &project(),
                &limits(),
                GuardMode::STRICT
            ),
            Err(GuardFailure::Shrunk {
                before: previous.len(),
                after: SUMMARY.len(),
            })
        );
        let previous = format!("{SUMMARY}{}", "x".repeat(SUMMARY.len() / 10));
        assert!(
            super::check_summary(
                SUMMARY,
                Some(&previous),
                &project(),
                &limits(),
                GuardMode::STRICT
            )
            .is_ok()
        );
    }

    #[test]
    fn a_first_summary_write_skips_the_shrink_guard() {
        let previous = format!("{SUMMARY}{}", "x".repeat(100_000));
        assert!(matches!(
            super::check_summary(
                SUMMARY,
                Some(&previous),
                &project(),
                &limits(),
                GuardMode::STRICT
            ),
            Err(GuardFailure::Shrunk { .. })
        ));
        assert!(
            super::check_summary(SUMMARY, None, &project(), &limits(), GuardMode::STRICT).is_ok()
        );
    }

    #[test]
    fn failures_name_the_reason_without_document_content() {
        const SECRET: &str = "TOP-SECRET-BODY-CONTENT";

        let too_large = format!("{THREAD}\n{SECRET}\n{}", "x".repeat(70_000));
        let failure = check(&too_large).unwrap_err();
        assert!(failure.to_string().contains("maximum size"), "{failure}");

        let missing = format!("{}\n{SECRET}\n", without_line(THREAD, "## Log"));
        let failure = check(&missing).unwrap_err();
        assert_eq!(failure, GuardFailure::MissingHeading("## Log"));

        let bad_front = format!("{}\n{SECRET}\n", without_field(THREAD, "title"));
        let failure = check(&bad_front).unwrap_err();
        assert!(matches!(failure, GuardFailure::MissingFrontMatter(_)));

        let bad_title = THREAD.replace(
            "title = \"IMAP timeout hardening\"",
            "title = \"TOP-SECRET-TITLE\"",
        );
        let failure = check(&bad_title).unwrap_err();
        assert_eq!(failure, GuardFailure::TitleMismatch);

        for failure in [
            GuardFailure::TooLarge,
            GuardFailure::TitleMismatch,
            GuardFailure::UnknownThread,
            GuardFailure::InvalidPath,
            GuardFailure::MissingHeading("## Log"),
        ] {
            assert!(
                !failure.to_string().contains(SECRET),
                "content leaked: {failure}"
            );
            assert!(!failure.to_string().contains("TOP-SECRET"), "{failure}");
            assert!(!failure.to_string().is_empty());
        }
    }

    #[test]
    fn head_of_line_heading_decoys_do_not_satisfy_the_guard() {
        let indented = format!("{}\n    ## Links\n", without_line(THREAD, "## Links"));
        assert_eq!(
            check(&indented),
            Err(GuardFailure::MissingHeading("## Links"))
        );

        let fenced = format!(
            "{}\n````markdown\n```\n## Links\n```\n````\n",
            without_line(THREAD, "## Links")
        );
        assert_eq!(
            check(&fenced),
            Err(GuardFailure::MissingHeading("## Links"))
        );
    }
}
