//! Category file: Markdown + TOML front matter + `krantz-actions` blocks (spec §7).
//!
//! `CategorySet::parse` scans lines (front matter, prose, action blocks),
//! validates every rule from spec §7, applies the dangerous-action floor
//! (auto → queue), and computes `prompt_version`, so a parsed set is always
//! valid. `prompt_text` is what the LLM sees; action blocks are stripped.
//!
//! Produced interface for the later tasks (LLM prompt, policy): not read by
//! the binary yet.
#![allow(dead_code)]

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::Digest;

use crate::model::{Action, Urgency};

/// A `## <Name>` section: prose plus its action plan.
#[derive(Clone, Debug)]
pub struct Category {
    /// Display name exactly as written after `## `.
    pub name: String,
    /// Unique slug: lowercase, spaces → `-`, other characters removed,
    /// repeated `-` collapsed (spec §7).
    pub slug: String,
    /// Prose between the heading and the next heading, with
    /// `krantz-actions` blocks removed; this is what the LLM sees.
    pub prose: String,
    /// Actions to run unattended, after the dangerous-action floor.
    pub auto: Vec<Action>,
    /// Actions queued for review; dangerous `auto` entries land here.
    pub queue: Vec<Action>,
    /// Actions that are skipped and only audited.
    pub never: Vec<Action>,
    /// Opt in to running dangerous actions unattended (spec §7 hard floor).
    pub allow_dangerous_auto: bool,
}

/// The parsed and validated `categories.md`.
#[derive(Clone, Debug)]
pub struct CategorySet {
    pub version: u32,
    /// Slug of the category used for unknown/low-confidence classifications.
    pub default_category: String,
    pub confidence_threshold: f64,
    /// Optional model override from the front matter.
    pub model: Option<String>,
    pub categories: Vec<Category>,
    /// First 16 hex chars of SHA-256 over front matter + all prose; the
    /// LLM cache key component (spec §8).
    pub prompt_version: String,
}

/// `+++`-delimited TOML front matter (spec §7); unknown keys are errors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FrontMatter {
    version: u32,
    default_category: String,
    confidence_threshold: f64,
    #[serde(default)]
    model: Option<String>,
}

/// One `krantz-actions` fenced block: up to three mode lists plus the
/// dangerous-auto opt-in; unknown keys are errors.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ActionBlock {
    #[serde(default)]
    auto: Vec<ActionEntry>,
    #[serde(default)]
    queue: Vec<ActionEntry>,
    #[serde(default)]
    never: Vec<ActionEntry>,
    #[serde(default)]
    allow_dangerous_auto: bool,
}

/// One entry of an action list: `{ action = "<name>", params = { ... } }`,
/// where `params` may be omitted (defaults to an empty table).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionEntry {
    action: String,
    #[serde(default)]
    params: toml::Table,
}

/// `imap.move` / `imap.copy` params.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FolderParams {
    folder: String,
}

/// `imap.flag` params (`flag` defaults to `\Flagged`, spec §10).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FlagParams {
    #[serde(default = "default_flag")]
    flag: String,
}

/// `imap.unflag` params.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UnflagParams {
    flag: String,
}

/// `imap.seen` params.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeenParams {
    value: bool,
}

/// `calendar.tentative_hold` params (`duration_minutes` defaults to 30).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HoldParams {
    #[serde(default = "default_duration_minutes")]
    duration_minutes: u32,
}

/// `notify` params (`urgency` defaults to `normal`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotifyParams {
    #[serde(default = "default_urgency")]
    urgency: Urgency,
}

/// Scanner state for the lines after the front matter: the brief's
/// `Prose`/`Actions` states, plus `OtherFence` so that `## ` or fence lines
/// inside a non-`krantz-actions` code block are prose, verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Prose,
    OtherFence,
    Actions,
}

impl CategorySet {
    /// Parse and validate a category file (spec §7).
    ///
    /// The result is fully validated: known front matter with
    /// `version = 1`, unique slugs, known actions and params, the
    /// dangerous-action floor applied, and a `default_category` that
    /// contains only `notify`.
    pub fn parse(src: &str) -> Result<CategorySet> {
        let lines: Vec<&str> = src.lines().collect();
        let (front_raw, front, rest) = read_front_matter(&lines)?;

        let mut categories: Vec<Category> = Vec::new();
        let mut block_seen: Vec<bool> = Vec::new();
        let mut current: Option<usize> = None;
        let mut pending_prose: Vec<&str> = Vec::new();
        let mut block_lines: Vec<&str> = Vec::new();
        let mut state = State::Prose;

        for &line in rest {
            let trimmed = line.trim();
            match state {
                State::Actions => {
                    if is_fence_close(trimmed) {
                        let idx = current.expect("State::Actions implies an open category");
                        apply_action_block(&mut categories, idx, &block_lines)?;
                        state = State::Prose;
                    } else {
                        block_lines.push(line);
                    }
                }
                State::OtherFence => {
                    if is_fence_close(trimmed) {
                        state = State::Prose;
                    }
                    // Non-`krantz-actions` fenced blocks are prose, verbatim.
                    pending_prose.push(line);
                }
                State::Prose => {
                    if let Some(info) = fence_info(trimmed) {
                        if info == "krantz-actions" {
                            let Some(cat) = current else {
                                bail!("krantz-actions block outside a category");
                            };
                            block_seen[cat] = true;
                            block_lines.clear();
                            state = State::Actions;
                        } else {
                            state = State::OtherFence;
                            pending_prose.push(line);
                        }
                    } else if let Some(name) = heading_name(trimmed) {
                        if let Some(idx) = current {
                            categories[idx].prose = finish_prose(&pending_prose);
                        }
                        pending_prose.clear();
                        let slug = slugify(name);
                        if slug.is_empty() {
                            bail!("category heading {:?} has no slug", name);
                        }
                        if categories.iter().any(|c| c.slug == slug) {
                            bail!("duplicate category slug {slug:?} (heading {:?})", name);
                        }
                        categories.push(Category {
                            name: name.to_string(),
                            slug: slug.clone(),
                            prose: String::new(),
                            auto: Vec::new(),
                            queue: Vec::new(),
                            never: Vec::new(),
                            allow_dangerous_auto: false,
                        });
                        block_seen.push(false);
                        current = Some(categories.len() - 1);
                    } else if !trimmed.is_empty() && current.is_none() {
                        bail!("content before the first category heading: {trimmed:?}");
                    } else {
                        pending_prose.push(line);
                    }
                }
            }
        }
        if state != State::Prose {
            bail!("unterminated fenced block at end of file");
        }
        if let Some(idx) = current {
            categories[idx].prose = finish_prose(&pending_prose);
        }

        for (i, cat) in categories.iter_mut().enumerate() {
            if !block_seen[i] {
                // No block: auto defaults to a plain notification (spec §7).
                cat.auto.push(notify_default());
            }
            downgrade_dangerous_auto(cat);
        }

        if categories.is_empty() {
            bail!("category file has no categories");
        }
        let default_cat = categories
            .iter()
            .find(|c| c.slug == front.default_category)
            .with_context(|| {
                format!(
                    "default_category {:?} does not match any category",
                    front.default_category
                )
            })?;
        check_default_category(&front.default_category, default_cat)?;

        let mut input = front_raw;
        for cat in &categories {
            input.push('\n');
            input.push_str(&cat.prose);
        }
        let mut hasher = sha2::Sha256::new();
        hasher.update(input.as_bytes());
        let digest = hasher.finalize();
        // Contract: the first 16 hex characters of the SHA-256 digest.
        let prompt_version = hex::encode(digest)[..16].to_string();

        Ok(CategorySet {
            version: front.version,
            default_category: front.default_category,
            confidence_threshold: front.confidence_threshold,
            model: front.model,
            prompt_version,
            categories,
        })
    }

    /// The category with slug `slug`, if any.
    pub fn get(&self, slug: &str) -> Option<&Category> {
        self.categories.iter().find(|c| c.slug == slug)
    }

    /// The `default_category`; [`parse`] guarantees it exists.
    pub fn default(&self) -> &Category {
        self.get(&self.default_category)
            .expect("default_category is validated to exist in parse")
    }

    /// What the LLM sees: each category as `## {name} (slug: {slug})` plus
    /// its prose, joined by blank lines. Action blocks are never included.
    pub fn prompt_text(&self) -> String {
        self.categories
            .iter()
            .map(|c| format!("## {} (slug: {})\n{}", c.name, c.slug, c.prose))
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

/// Build an [`Action`] from a TOML action name + params table (spec §7/§10).
///
/// Strict: unknown names, unknown params, and wrong param types are errors,
/// and actions without params require an empty table. `command.<name>`
/// requires a non-empty `name`.
pub fn parse_action(name: &str, params: &toml::Table) -> Result<Action> {
    // `params` is borrowed and `Value::try_into` (the strict,
    // deny_unknown_fields path) consumes its value, so the small params
    // table is cloned once per call.
    let value = toml::Value::Table(params.clone());
    match name {
        "imap.move" => {
            let p: FolderParams = decode(value, name)?;
            Ok(Action::ImapMove { folder: p.folder })
        }
        "imap.copy" => {
            let p: FolderParams = decode(value, name)?;
            Ok(Action::ImapCopy { folder: p.folder })
        }
        "imap.flag" => {
            let p: FlagParams = decode(value, name)?;
            Ok(Action::ImapFlag { flag: p.flag })
        }
        "imap.unflag" => {
            let p: UnflagParams = decode(value, name)?;
            Ok(Action::ImapUnflag { flag: p.flag })
        }
        "imap.seen" => {
            let p: SeenParams = decode(value, name)?;
            Ok(Action::ImapSeen { value: p.value })
        }
        "imap.trash" => {
            require_empty(name, params)?;
            Ok(Action::ImapTrash)
        }
        "calendar.tentative_hold" => {
            let p: HoldParams = decode(value, name)?;
            Ok(Action::CalendarTentativeHold {
                duration_minutes: p.duration_minutes,
            })
        }
        "calendar.create_event" => {
            require_empty(name, params)?;
            Ok(Action::CalendarCreateEvent)
        }
        "notify" => {
            let p: NotifyParams = decode(value, name)?;
            Ok(Action::Notify { urgency: p.urgency })
        }
        other if other.starts_with("command.") => {
            // `<name>` is validated against configured `[actions.command.*]` later.
            let cmd = &other["command.".len()..];
            if cmd.is_empty() {
                bail!("command action name is empty (got {other:?})");
            }
            require_empty(name, params)?;
            Ok(Action::Command {
                name: cmd.to_string(),
            })
        }
        _ => bail!("unknown action {name:?}"),
    }
}

/// Deserialize the params table of action `name` into `T`; `T`'s
/// `deny_unknown_fields` rejects unknown params.
fn decode<T: DeserializeOwned>(value: toml::Value, name: &str) -> Result<T> {
    value
        .try_into()
        .with_context(|| format!("parsing params for action {name:?}"))
}

/// Actions without params require an empty params table.
fn require_empty(name: &str, params: &toml::Table) -> Result<()> {
    if !params.is_empty() {
        bail!("action {name:?} takes no params, got {params:?}");
    }
    Ok(())
}

/// Read and validate the leading `+++`-delimited TOML front matter.
///
/// Returns the raw TOML text (for `prompt_version`), the parsed fields, and
/// the remaining lines.
fn read_front_matter<'a>(lines: &'a [&'a str]) -> Result<(String, FrontMatter, &'a [&'a str])> {
    let first = lines.first().copied().map(str::trim).unwrap_or_default();
    if first != "+++" {
        bail!("category file must start with a `+++` TOML front matter block");
    }
    let end = lines[1..].iter().position(|line| line.trim() == "+++");
    let Some(end) = end.map(|i| i + 1) else {
        bail!("unterminated `+++` front matter: missing closing delimiter");
    };
    let raw = lines[1..end].join("\n");
    let front: FrontMatter =
        toml::from_str(&raw).with_context(|| "parsing front matter as TOML")?;
    if front.version != 1 {
        bail!("front matter version must be 1, got {}", front.version);
    }
    Ok((raw, front, &lines[end + 1..]))
}

/// Parse one `krantz-actions` block and merge it into category `idx`.
fn apply_action_block(categories: &mut [Category], idx: usize, block: &[&str]) -> Result<()> {
    let cat = &mut categories[idx];
    let src = block.join("\n");
    let parsed: ActionBlock = toml::from_str(&src)
        .with_context(|| format!("category {}: parsing krantz-actions block", cat.slug))?;
    for entry in parsed.auto {
        cat.auto.push(parse_entry(&entry, &cat.slug, "auto")?);
    }
    for entry in parsed.queue {
        cat.queue.push(parse_entry(&entry, &cat.slug, "queue")?);
    }
    for entry in parsed.never {
        cat.never.push(parse_entry(&entry, &cat.slug, "never")?);
    }
    if parsed.allow_dangerous_auto {
        cat.allow_dangerous_auto = true;
    }
    Ok(())
}

fn parse_entry(entry: &ActionEntry, slug: &str, mode: &str) -> Result<Action> {
    parse_action(&entry.action, &entry.params)
        .with_context(|| format!("category {slug}: parsing {mode} action {:?}", entry.action))
}

/// Hard floor (spec §7): dangerous actions in `auto` move to `queue` with a
/// warning, unless the category opts in with `allow_dangerous_auto`.
fn downgrade_dangerous_auto(cat: &mut Category) {
    if cat.allow_dangerous_auto {
        return;
    }
    let mut kept = Vec::new();
    for action in cat.auto.drain(..) {
        if action.is_dangerous() {
            log::warn!(
                "category {}: downgrading dangerous action {} from auto to queue (set allow_dangerous_auto = true to keep it)",
                cat.slug,
                action.name()
            );
            cat.queue.push(action);
        } else {
            kept.push(action);
        }
    }
    cat.auto = kept;
}

/// The default category may only ever notify (spec §7): it is used when the
/// model output is unknown or below threshold, so nothing else may run.
fn check_default_category(slug: &str, cat: &Category) -> Result<()> {
    for (mode, actions) in [
        ("auto", &cat.auto),
        ("queue", &cat.queue),
        ("never", &cat.never),
    ] {
        for action in actions {
            if !matches!(action, Action::Notify { .. }) {
                bail!(
                    "default category {slug:?} may only contain notify actions, found {} in {mode}",
                    action.name()
                );
            }
        }
    }
    Ok(())
}

fn notify_default() -> Action {
    Action::Notify {
        urgency: Urgency::Normal,
    }
}

/// The info string of a fence opener, if `line` is one: three or more
/// backticks plus an optional info string (compared verbatim, surrounding
/// whitespace aside).
fn fence_info(line: &str) -> Option<&str> {
    line.strip_prefix("```")
        .map(|rest| rest.trim_start_matches('`').trim())
}

/// A fence closing line: three or more backticks and nothing else.
fn is_fence_close(line: &str) -> bool {
    line.len() >= 3 && line.chars().all(|c| c == '`')
}

/// The name after `## `, if `line` is a level-2 heading.
fn heading_name(line: &str) -> Option<&str> {
    line.strip_prefix("## ")
        .map(str::trim)
        .filter(|name| !name.is_empty())
}

/// Join a category's prose lines, dropping leading and trailing blank lines.
fn finish_prose(lines: &[&str]) -> String {
    let joined = lines.join("\n");
    joined
        .trim_start_matches('\n')
        .trim_end_matches('\n')
        .to_string()
}

/// `## <Name>` → slug: lowercase, spaces → `-`, other characters removed,
/// repeated `-` collapsed (spec §7).
fn slugify(name: &str) -> String {
    let mut slug = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if c.is_whitespace() {
            slug.push('-');
        }
    }
    let mut out = String::with_capacity(slug.len());
    for c in slug.chars() {
        if c == '-' && out.ends_with('-') {
            continue;
        }
        out.push(c);
    }
    out
}

fn default_urgency() -> Urgency {
    Urgency::Normal
}

fn default_duration_minutes() -> u32 {
    30
}

fn default_flag() -> String {
    "\\Flagged".into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Action, Urgency};

    const SRC: &str = include_str!("../testdata/categories/basic.md");

    /// The full error chain of a failed `CategorySet::parse` (anyhow's plain
    /// `Display` only shows the outermost context).
    fn parse_error(src: &str) -> String {
        format!("{:#}", CategorySet::parse(src).unwrap_err())
    }

    /// Build a params table from TOML text; `""` is the empty table.
    fn table(toml: &str) -> toml::Table {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn parses_categories_and_actions() {
        let c = CategorySet::parse(SRC).unwrap();
        assert_eq!(c.categories.len(), 2);
        assert_eq!(
            c.get("invoice").unwrap().auto[0],
            Action::ImapMove {
                folder: "Receipts".into()
            }
        );
    }

    #[test]
    fn prompt_excludes_action_blocks() {
        let c = CategorySet::parse(SRC).unwrap();
        let p = c.prompt_text();
        assert!(p.contains("invoice"));
        assert!(!p.contains("krantz-actions"));
        assert!(!p.contains("Receipts"));
    }

    #[test]
    fn unknown_action_is_error() {
        let src = SRC.replace("action = \"imap.move\"", "action = \"imap.explode\"");
        let err = parse_error(&src);
        assert!(err.contains("imap.explode"), "unexpected error: {err}");
    }

    const DANGEROUS_SRC: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Trash bin
Delete stuff.
```krantz-actions
[[auto]]
action = "imap.trash"
params = {}
```
## Needs review
Fallback.
```krantz-actions
[[auto]]
action = "notify"
params = {}
```
"#;

    #[test]
    fn dangerous_auto_is_downgraded() {
        let c = CategorySet::parse(DANGEROUS_SRC).unwrap();
        let cat = c.get("trash-bin").unwrap();
        assert!(cat.auto.is_empty());
        assert_eq!(cat.queue, vec![Action::ImapTrash]);
    }

    #[test]
    fn duplicate_slug_is_error() {
        let src = SRC.replace("Anything else.", "## Needs review\nDuplicate section.");
        let err = parse_error(&src);
        assert!(err.contains("needs-review"), "unexpected error: {err}");
    }

    #[test]
    fn wrong_version_is_error() {
        let src = SRC.replace("version = 1", "version = 2");
        let err = parse_error(&src);
        assert!(err.contains("must be 1"), "unexpected error: {err}");
        assert!(err.contains("2"), "unexpected error: {err}");
    }

    #[test]
    fn missing_default_category_is_error() {
        let src = SRC.replace(
            "default_category = \"needs-review\"",
            "default_category = \"nope\"",
        );
        let err = parse_error(&src);
        assert!(err.contains("nope"), "unexpected error: {err}");
    }

    const DEFAULT_BAD_SRC: &str = r#"+++
version = 1
default_category = "invoice"
confidence_threshold = 0.75
+++
## Invoice
A bill.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }
```
"#;

    #[test]
    fn default_category_may_only_notify() {
        let err = parse_error(DEFAULT_BAD_SRC);
        assert!(err.contains("notify"), "unexpected error: {err}");
    }

    #[test]
    fn prompt_version_changes_with_prose() {
        let a = CategorySet::parse(SRC).unwrap().prompt_version;
        let b = CategorySet::parse(&SRC.replace("A vendor bill.", "A bill."))
            .unwrap()
            .prompt_version;
        assert_eq!(a.len(), 16);
        assert_ne!(a, b);
    }

    // --- supplementary coverage for the spec §7 rules the brief tests do
    // not pin down (defaults, opt-in, strictness, prompt rendering) ---

    #[test]
    fn prompt_text_renders_name_slug_and_prose() {
        let c = CategorySet::parse(SRC).unwrap();
        let expected = "## Invoice (slug: invoice)\nA vendor bill.\n\n## Needs review (slug: needs-review)\nAnything else.";
        assert_eq!(c.prompt_text(), expected);
    }

    #[test]
    fn default_accessor_returns_default_category() {
        let c = CategorySet::parse(SRC).unwrap();
        assert_eq!(c.default().slug, "needs-review");
        assert!(c.get("nope").is_none());
    }

    #[test]
    fn no_action_block_defaults_to_notify() {
        const NO_BLOCK: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Needs review
Anything else.
"#;
        let c = CategorySet::parse(NO_BLOCK).unwrap();
        let cat = c.get("needs-review").unwrap();
        assert_eq!(
            cat.auto,
            vec![Action::Notify {
                urgency: Urgency::Normal
            }]
        );
        assert!(cat.queue.is_empty());
        assert!(cat.never.is_empty());
    }

    #[test]
    fn front_matter_unknown_key_is_error() {
        let src = SRC.replace("version = 1", "version = 1\nbogus = 1");
        let err = parse_error(&src);
        assert!(err.contains("bogus"), "unexpected error: {err}");
    }

    #[test]
    fn missing_front_matter_is_error() {
        let err = parse_error("## Invoice\nA bill.\n");
        assert!(err.contains("front matter"), "unexpected error: {err}");
    }

    #[test]
    fn prose_before_first_category_is_error() {
        let src = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
Intro text.
## Needs review
Anything else.
"#;
        let err = parse_error(src);
        assert!(err.contains("before the first"), "unexpected error: {err}");
    }

    #[test]
    fn unterminated_action_block_is_error() {
        let src = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Needs review
Anything else.
```krantz-actions
[[auto]]
action = "notify"
"#;
        let err = parse_error(src);
        assert!(err.contains("unterminated"), "unexpected error: {err}");
    }

    #[test]
    fn dangerous_auto_kept_with_opt_in() {
        let src = DANGEROUS_SRC.replace(
            "```krantz-actions\n[[auto]]\naction = \"imap.trash\"",
            "```krantz-actions\nallow_dangerous_auto = true\n[[auto]]\naction = \"imap.trash\"",
        );
        let c = CategorySet::parse(&src).unwrap();
        let cat = c.get("trash-bin").unwrap();
        assert!(cat.allow_dangerous_auto);
        assert_eq!(cat.auto, vec![Action::ImapTrash]);
        assert!(cat.queue.is_empty());
    }

    #[test]
    fn queue_and_never_entries_parse_and_dangerous_queue_is_not_downgraded() {
        const MODES: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Mixed
All three lists.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "A" }
[[queue]]
action = "imap.trash"
params = {}
[[never]]
action = "imap.copy"
params = { folder = "B" }
```
## Needs review
Fallback.
"#;
        let c = CategorySet::parse(MODES).unwrap();
        let cat = c.get("mixed").unwrap();
        assert_eq!(cat.auto, vec![Action::ImapMove { folder: "A".into() }]);
        assert_eq!(cat.queue, vec![Action::ImapTrash]);
        assert_eq!(cat.never, vec![Action::ImapCopy { folder: "B".into() }]);
    }

    #[test]
    fn front_matter_fields_and_optional_model() {
        let with_model = SRC.replace(
            "confidence_threshold = 0.75",
            "confidence_threshold = 0.75\nmodel = \"qwen2.5:7b\"",
        );
        let c = CategorySet::parse(&with_model).unwrap();
        assert_eq!(c.model.as_deref(), Some("qwen2.5:7b"));
        assert_eq!(c.version, 1);
        assert_eq!(c.confidence_threshold, 0.75);
        assert_eq!(c.default_category, "needs-review");
        let plain = CategorySet::parse(SRC).unwrap();
        assert_eq!(plain.model, None);
    }

    #[test]
    fn slug_derivation_lowercases_and_collapses() {
        const SLUG: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Meeting, invite 2026!
Text.
## Needs review
Fallback.
"#;
        let c = CategorySet::parse(SLUG).unwrap();
        let cat = c.get("meeting-invite-2026").unwrap();
        assert_eq!(cat.name, "Meeting, invite 2026!");
    }

    #[test]
    fn parse_action_covers_all_ten_variants() {
        assert_eq!(
            parse_action("imap.move", &table("folder = \"Receipts\"")).unwrap(),
            Action::ImapMove {
                folder: "Receipts".into()
            }
        );
        assert_eq!(
            parse_action("imap.copy", &table("folder = \"Archive\"")).unwrap(),
            Action::ImapCopy {
                folder: "Archive".into()
            }
        );
        assert_eq!(
            parse_action("imap.flag", &table(r#"flag = "\\Flagged""#)).unwrap(),
            Action::ImapFlag {
                flag: r"\Flagged".into()
            }
        );
        assert_eq!(
            parse_action("imap.unflag", &table(r#"flag = "\\Flagged""#)).unwrap(),
            Action::ImapUnflag {
                flag: r"\Flagged".into()
            }
        );
        assert_eq!(
            parse_action("imap.seen", &table("value = true")).unwrap(),
            Action::ImapSeen { value: true }
        );
        assert_eq!(
            parse_action("imap.trash", &table("")).unwrap(),
            Action::ImapTrash
        );
        assert_eq!(
            parse_action("calendar.tentative_hold", &table("duration_minutes = 45")).unwrap(),
            Action::CalendarTentativeHold {
                duration_minutes: 45
            }
        );
        assert_eq!(
            parse_action("calendar.create_event", &table("")).unwrap(),
            Action::CalendarCreateEvent
        );
        assert_eq!(
            parse_action("notify", &table("urgency = \"low\"")).unwrap(),
            Action::Notify {
                urgency: Urgency::Low
            }
        );
        assert_eq!(
            parse_action("command.cleanup", &table("")).unwrap(),
            Action::Command {
                name: "cleanup".into()
            }
        );
    }

    #[test]
    fn parse_action_applies_defaults() {
        assert_eq!(
            parse_action("imap.flag", &table("")).unwrap(),
            Action::ImapFlag {
                flag: r"\Flagged".into()
            }
        );
        assert_eq!(
            parse_action("calendar.tentative_hold", &table("")).unwrap(),
            Action::CalendarTentativeHold {
                duration_minutes: 30
            }
        );
        assert_eq!(
            parse_action("notify", &table("")).unwrap(),
            Action::Notify {
                urgency: Urgency::Normal
            }
        );
    }

    #[test]
    fn parse_action_rejects_unknown_name() {
        assert!(parse_action("imap.explode", &table("")).is_err());
        assert!(parse_action("delete.mail", &table("")).is_err());
        assert!(parse_action("command", &table("")).is_err());
    }

    #[test]
    fn parse_action_rejects_unknown_and_mistyped_params() {
        assert!(parse_action("imap.move", &table("folder = \"A\"\nbogus = 1")).is_err());
        assert!(parse_action("imap.move", &table("")).is_err());
        assert!(parse_action("imap.seen", &table("value = \"yes\"")).is_err());
        assert!(parse_action("imap.unflag", &table("")).is_err());
        assert!(parse_action("imap.trash", &table("folder = \"A\"")).is_err());
        assert!(parse_action("calendar.create_event", &table("folder = \"A\"")).is_err());
    }

    #[test]
    fn parse_action_command_requires_name_and_no_params() {
        assert!(parse_action("command.", &table("")).is_err());
        assert!(parse_action("command.cleanup", &table("folder = \"A\"")).is_err());
    }

    #[test]
    fn parse_action_notify_rejects_high_urgency() {
        assert!(parse_action("notify", &table("urgency = \"high\"")).is_err());
        assert_eq!(
            parse_action("notify", &table("urgency = \"critical\"")).unwrap(),
            Action::Notify {
                urgency: Urgency::Critical
            }
        );
    }
}
