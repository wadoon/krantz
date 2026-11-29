//! External link extraction and validation (design §7).
//!
//! Links are recognized in plain text, simple HTML anchors and extracted
//! attachment text. Every candidate is canonicalized (lowercase scheme/host,
//! default ports dropped, tracking parameters stripped, common Outlook and
//! Google redirectors unwrapped), deduplicated and capped. The journal model
//! selects links by writing them into `## Links`; [`validate_selected`]
//! refuses any URL that was not extracted. Krantz never fetches a URL.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, FixedOffset, NaiveDate};
use serde::{Deserialize, Serialize};

use super::guard::GuardFailure;
use super::store::{cell_label, link_destination};
use super::{Project, ThreadMeta};

/// Maximum links kept from one mail (design §7).
pub const MAX_LINKS_PER_MAIL: usize = 50;
/// Maximum links kept per thread (design §7).
pub const MAX_LINKS_PER_THREAD: usize = 500;
/// Maximum characters kept in one context snippet.
pub const MAX_CONTEXT_CHARS: usize = 160;

/// One extracted link and the context it appeared in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkCandidate {
    /// The URL exactly as it appeared in the source.
    pub url: String,
    /// The canonical form used for deduplication and validation.
    pub canonical: String,
    /// Optional anchor or Markdown label.
    pub label: Option<String>,
    /// Source identifier, e.g. `mail` or `attachment:<name>`.
    pub source: String,
    /// A capped one-line snippet around the occurrence.
    pub context: String,
}

/// The name of the per-project link record (design §7).
const LINKS_JSONL: &str = "links.jsonl";

/// Extract every `http(s)` link from `text` and, when given, simple HTML
/// anchors in `html`.
///
/// Only absolute `http`/`https` URLs are recognized. Candidates are
/// deduplicated by canonical URL and capped at [`MAX_LINKS_PER_MAIL`]; a
/// later anchor supplies the label for an earlier bare URL.
pub fn extract_links(text: &str, html: Option<&str>, source: &str) -> Vec<LinkCandidate> {
    let mut out = Vec::new();

    for (start, end) in find_plain_urls(text) {
        let raw = &text[start..end];
        let Some(canonical) = canonicalize(raw) else {
            continue;
        };
        push_candidate(
            &mut out,
            raw,
            canonical,
            None,
            source,
            context_for(text, start, end),
        );
    }

    if let Some(html) = html {
        for anchor in parse_anchors(html) {
            let Some(canonical) = canonicalize(&anchor.href) else {
                continue;
            };
            let context = match &anchor.label {
                Some(label) => label.clone(),
                None => strip_tags(&html[anchor.start..anchor.end]),
            };
            push_candidate(
                &mut out,
                &anchor.href,
                canonical,
                anchor.label,
                source,
                context,
            );
        }
    }

    out
}

/// Canonicalize `raw` into a stable URL, or return `None` for a non-http(s)
/// or unparsable value.
///
/// Scheme and host are lowercased, default ports disappear, tracking query
/// parameters (`utm_*`, `fbclid`, `gclid`, `mc_cid`, `mc_eid`) are removed,
/// and common Outlook SafeLinks and Google `/url?q=` redirectors are
/// unwrapped. The path, the remaining query and the fragment are kept.
pub fn canonicalize(raw: &str) -> Option<String> {
    let mut current = clean_url_value(raw)?.to_string();

    for _ in 0..4 {
        let mut url = url::Url::parse(&current).ok()?;
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let _ = url.set_scheme(&scheme);
        url.host_str()?;

        if let Some(target) = redirect_target(&url) {
            current = clean_url_value(&target)?.to_string();
            continue;
        }

        strip_tracking(&mut url);
        return Some(url.to_string());
    }
    None
}

/// Parse the URLs listed under `## Links`.
///
/// Recognized bullet forms are `- <https://…> — label`, `- [label](https://…)`
/// and `- https://…`; `- none` contributes nothing. Only the `## Links`
/// section is read.
pub fn selected_links(markdown: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_links = false;

    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            let heading = trimmed.trim_start_matches('#').trim();
            if heading.eq_ignore_ascii_case("links") {
                in_links = true;
            } else if in_links {
                break;
            }
            continue;
        }
        if !in_links {
            continue;
        }
        let Some(rest) = bullet_content(trimmed) else {
            continue;
        };
        if rest
            .split_whitespace()
            .next()
            .map(|word| word.trim_end_matches('.').eq_ignore_ascii_case("none"))
            .unwrap_or(false)
        {
            continue;
        }
        if let Some(url) = first_link(rest) {
            out.push(url);
        }
    }

    out
}

/// Validate the URLs in `## Links` against the extracted candidates.
///
/// Each selected URL is canonicalized first, so a selected URL with tracking
/// parameters still matches its candidate. Any URL that was not extracted is
/// refused with [`GuardFailure::UnknownLink`]; `- none` returns `0`.
pub fn validate_selected(
    markdown: &str,
    candidates: &[LinkCandidate],
) -> Result<usize, GuardFailure> {
    let known: BTreeSet<&str> = candidates.iter().map(|c| c.canonical.as_str()).collect();
    let mut seen = BTreeSet::new();
    for raw in selected_links(markdown) {
        let canonical = canonicalize(&raw).ok_or(GuardFailure::UnknownLink)?;
        if !known.contains(canonical.as_str()) {
            return Err(GuardFailure::UnknownLink);
        }
        seen.insert(canonical);
    }
    Ok(seen.len())
}

/// Keep at most [`MAX_LINKS_PER_MAIL`] distinct candidates.
///
/// Call this once per mail with the candidates from the body and every
/// attachment: `extract_links` caps each call, but the combined set can
/// exceed the per-mail cap. Deduplication is by canonical URL and keeps the
/// first occurrence.
pub fn cap_mail_links(candidates: Vec<LinkCandidate>) -> Vec<LinkCandidate> {
    cap_links(candidates, MAX_LINKS_PER_MAIL)
}

/// Keep at most [`MAX_LINKS_PER_THREAD`] distinct candidates.
///
/// Deduplication is by canonical URL and keeps the first occurrence.
pub fn cap_thread_links(candidates: Vec<LinkCandidate>) -> Vec<LinkCandidate> {
    cap_links(candidates, MAX_LINKS_PER_THREAD)
}

/// Deduplicate by canonical URL and truncate to `limit`.
fn cap_links(candidates: Vec<LinkCandidate>, limit: usize) -> Vec<LinkCandidate> {
    let mut out: Vec<LinkCandidate> = Vec::new();
    for candidate in candidates {
        if out.len() >= limit {
            break;
        }
        if out.iter().any(|kept| kept.canonical == candidate.canonical) {
            continue;
        }
        out.push(candidate);
    }
    out
}

/// Append one JSON object per candidate to `<project>/links.jsonl`.
///
/// The file is append-only and created `0600` (no create-then-chmod window); a
/// symlinked or directory `links.jsonl` is refused. `mail_id_hash` is recorded
/// for every candidate, including attachment-sourced ones; a `source` of the
/// form `mail:<hash>` is only a fallback. `seen_at` is the update timestamp
/// [`render_links_md`] uses for first/last seen. `thread` is recorded only for
/// selected links. Only the capped one-line context is written, never a mail
/// or attachment body.
pub fn append_links_jsonl(
    project_dir: &Path,
    candidates: &[LinkCandidate],
    selected: &[String],
    thread: Option<&str>,
    mail_id_hash: Option<&str>,
    seen_at: &str,
) -> Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }

    let selected: BTreeSet<String> = selected
        .iter()
        .filter_map(|url| canonicalize(url))
        .collect();

    ensure_project_dir(project_dir)?;
    let path = project_dir.join(LINKS_JSONL);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked link record {}", path.display());
            }
            if metadata.is_dir() {
                bail!("link record path {} is a directory", path.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }

    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .with_context(|| format!("opening link record {}", path.display()))?;
    set_0600(&file, &path)?;

    for candidate in candidates {
        let is_selected = selected.contains(&candidate.canonical);
        // The service knows the mail hash directly; a `mail:<hash>` source is
        // only a fallback for callers that did not carry it.
        let mail_id_hash = mail_id_hash
            .map(str::to_owned)
            .or_else(|| mail_hash(&candidate.source).map(str::to_owned));
        let record = serde_json::json!({
            "url": candidate.url,
            "canonical": candidate.canonical,
            "label": candidate.label,
            "source": candidate.source,
            "context": one_line_cap(&candidate.context, MAX_CONTEXT_CHARS),
            "mail_id_hash": mail_id_hash,
            "seen_at": seen_at,
            "selected": is_selected,
            "thread": thread.filter(|_| is_selected),
        });
        writeln!(file, "{}", serde_json::to_string(&record)?)
            .with_context(|| format!("appending to link record {}", path.display()))?;
    }
    file.flush()
        .with_context(|| format!("flushing link record {}", path.display()))
}

/// One record in `<project>/links.jsonl` (design §7).
///
/// The record is written by [`append_links_jsonl`]; reading it is for
/// `krantz journal links --all` and never validates or expands a URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRecord {
    /// The URL exactly as it appeared in the source.
    #[serde(default)]
    pub url: String,
    /// The canonical form used for deduplication and validation.
    pub canonical: String,
    /// Optional anchor or Markdown label.
    #[serde(default)]
    pub label: Option<String>,
    /// Source identifier, e.g. `mail:<hash>` or `attachment:<name>`.
    #[serde(default)]
    pub source: String,
    /// The capped one-line context snippet.
    #[serde(default)]
    pub context: String,
    /// Privacy-preserving mail id, when known.
    #[serde(default)]
    pub mail_id_hash: Option<String>,
    /// Update timestamp the record was written at.
    #[serde(default)]
    pub seen_at: Option<String>,
    /// Whether the accepted page listed this URL in `## Links`.
    #[serde(default)]
    pub selected: bool,
    /// Thread id, recorded only for selected links.
    #[serde(default)]
    pub thread: Option<String>,
}

/// Read every record from `<project>/links.jsonl`, in file order.
///
/// A missing file means no extracted links yet. One malformed line is skipped
/// with a warning, exactly like [`read_link_seen`], so one corrupt record does
/// not hide the rest. A symlinked or non-file record is refused. Read-only.
pub fn read_link_records(project_dir: &Path) -> Result<Vec<LinkRecord>> {
    let path = project_dir.join(LINKS_JSONL);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked link record {}", path.display());
            }
            if !metadata.is_file() {
                bail!("link record path {} is not a file", path.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }
    let text = fs::read_to_string(&path)
        .with_context(|| format!("reading link record {}", path.display()))?;
    let mut records = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        match serde_json::from_str::<LinkRecord>(line) {
            Ok(record) => records.push(record),
            Err(err) => {
                log::warn!(
                    "skipping malformed link record in {}: {err}",
                    path.display()
                );
            }
        }
    }
    Ok(records)
}

/// The first and last update timestamps at which a canonical URL was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenWindow {
    /// First recorded update timestamp.
    pub first: String,
    /// Last recorded update timestamp.
    pub last: String,
}

/// Read the first/last seen window of every canonical URL in `links.jsonl`.
///
/// Only records that carry a `seen_at` contribute; files written before that
/// field existed still parse and simply have no window. The record is
/// read-only for this index, but a symlinked or non-file record is refused so
/// `LINKS.md` can never be rendered from outside the project.
pub fn read_link_seen(project_dir: &Path) -> Result<BTreeMap<String, SeenWindow>> {
    let path = project_dir.join(LINKS_JSONL);
    match fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!("refusing symlinked link record {}", path.display());
            }
            if !metadata.is_file() {
                bail!("link record path {} is not a file", path.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading metadata of {}", path.display()));
        }
    }
    let text = fs::read_to_string(&path)
        .with_context(|| format!("reading link record {}", path.display()))?;
    // `(first instant, first text, last instant, last text)` per canonical URL.
    let mut seen: BTreeMap<String, (DateTime<FixedOffset>, String, DateTime<FixedOffset>, String)> =
        BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        // One corrupt line must not hide every valid first/last seen window.
        let value: serde_json::Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(err) => {
                log::warn!(
                    "skipping malformed link record in {}: {err}",
                    path.display()
                );
                continue;
            }
        };
        let Some(canonical) = value.get("canonical").and_then(|value| value.as_str()) else {
            continue;
        };
        let Some(at) = value.get("seen_at").and_then(|value| value.as_str()) else {
            continue;
        };
        let Some(instant) = parse_seen_at(at) else {
            log::warn!(
                "skipping link record with invalid seen_at {at:?} in {}",
                path.display()
            );
            continue;
        };
        match seen.entry(canonical.to_owned()) {
            Entry::Occupied(mut entry) => {
                let window = entry.get_mut();
                if instant < window.0 {
                    window.0 = instant;
                    window.1 = at.to_owned();
                }
                if instant > window.2 {
                    window.2 = instant;
                    window.3 = at.to_owned();
                }
            }
            Entry::Vacant(entry) => {
                entry.insert((instant, at.to_owned(), instant, at.to_owned()));
            }
        }
    }
    Ok(seen
        .into_iter()
        .map(|(canonical, (_, first, _, last))| (canonical, SeenWindow { first, last }))
        .collect())
}

/// Parse a recorded `seen_at` as an instant.
///
/// The service writes RFC 3339; a bare `YYYY-MM-DD` (a synthetic test or a
/// future `journal add`) sorts as midnight UTC, matching pending timestamps.
fn parse_seen_at(value: &str) -> Option<DateTime<FixedOffset>> {
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(value) {
        return Some(timestamp);
    }
    let date = NaiveDate::parse_from_str(value, "%Y-%m-%d").ok()?;
    Some(date.and_hms_opt(0, 0, 0)?.and_utc().fixed_offset())
}

/// Render the project-wide `LINKS.md` from every thread's selected links
/// (design §7, §8).
///
/// Only the `## Links` section of each thread is read, so the index cannot
/// drift from the pages. Threads are newest id first and one without a
/// selected link is omitted; when no thread selects a link the page says
/// `- none`. URLs are displayed as `<https://…>` autolinks so the destination
/// is always visible, never hidden behind a label. The rendered text is
/// deterministic and contains no clock.
pub fn render_links_md(
    project: &Project,
    threads: &[ThreadMeta],
    seen: &BTreeMap<String, SeenWindow>,
) -> String {
    let mut threads: Vec<&ThreadMeta> = threads.iter().collect();
    threads.sort_by(|a, b| b.id.cmp(&a.id));

    let mut out = format!(
        "# {} — links\n\n_Generated by Krantz; do not edit._\n\n",
        cell_label(project.name.trim())
    );
    let mut any = false;
    for thread in threads {
        let links = selected_links(&thread.markdown);
        if links.is_empty() {
            continue;
        }
        any = true;
        let label = cell_label(&format!("{} — {}", thread.id, thread.title.trim()));
        out.push_str(&format!(
            "## [{label}](threads/{}.md)\n\n",
            link_destination(&thread.id)
        ));
        for url in links {
            out.push_str(&format!("- <{url}>"));
            if let Some(window) = canonicalize(&url).and_then(|key| seen.get(&key)) {
                out.push_str(&format!(
                    " — first seen {}, last seen {}",
                    window.first, window.last
                ));
            }
            out.push('\n');
        }
        out.push('\n');
    }
    if !any {
        out.push_str("- none\n");
    }
    out
}

/// A URL occurrence found in plain text.
fn find_plain_urls(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let scheme_len = if starts_with_ci(bytes, i, b"https://") {
            8
        } else if starts_with_ci(bytes, i, b"http://") {
            7
        } else {
            i += 1;
            continue;
        };
        if i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }

        let start = i;
        let mut end = i + scheme_len;
        while end < bytes.len() {
            let byte = bytes[end];
            if byte.is_ascii_whitespace()
                || matches!(byte, b'<' | b'>' | b'"' | b'\'' | b'`' | b'|' | b'\\')
            {
                break;
            }
            end += 1;
        }
        while end > start {
            let Some(character) = text[..end].chars().next_back() else {
                break;
            };
            let trim = match character {
                '.' | ',' | ';' | ':' | '!' | '?' => true,
                ')' | ']' | '}' => unbalanced_closing(&text[start..end], character),
                _ => false,
            };
            if !trim {
                break;
            }
            end -= character.len_utf8();
        }
        if end > start + scheme_len {
            out.push((start, end));
        }
        i = end.max(i + scheme_len);
    }
    out
}

/// Whether `url` has more `close` brackets than their matching opener.
///
/// A trailing `)` is sentence punctuation only when it is unbalanced; a URL
/// such as `…/Foo_(bar)` keeps its balanced closing parenthesis.
fn unbalanced_closing(url: &str, close: char) -> bool {
    let open = match close {
        ')' => '(',
        ']' => '[',
        '}' => '{',
        _ => return false,
    };
    let closes = url.chars().filter(|&character| character == close).count();
    let opens = url.chars().filter(|&character| character == open).count();
    closes > opens
}

/// One simple `<a href=…>label</a>` occurrence.
struct Anchor {
    href: String,
    label: Option<String>,
    start: usize,
    end: usize,
}

/// Parse simple HTML anchors without a full HTML parser.
fn parse_anchors(html: &str) -> Vec<Anchor> {
    let bytes = html.as_bytes();
    let mut anchors = Vec::new();
    let mut from = 0;
    while let Some(tag_start) = find_ci(html, "<a", from) {
        let after = tag_start + 2;
        if after >= bytes.len() || !(bytes[after].is_ascii_whitespace() || bytes[after] == b'>') {
            from = after;
            continue;
        }
        let Some(offset) = html[after..].find('>') else {
            break;
        };
        let tag_end = after + offset;
        let tag = &html[tag_start..=tag_end];
        let close = find_ci(html, "</a", tag_end + 1);
        let content_end = close.unwrap_or(html.len());
        let label = clean_label(&html[tag_end + 1..content_end]);
        let end = close.map(|index| index + 3).unwrap_or(html.len());
        if let Some(href) = parse_href(tag)
            && !href.is_empty()
        {
            anchors.push(Anchor {
                href,
                label: (!label.is_empty()).then_some(label),
                start: tag_start,
                end,
            });
        }
        from = end;
    }
    anchors
}

/// Read the `href` attribute from one anchor tag.
///
/// Attributes are tokenized with quote tracking, so a fake `href` inside
/// another attribute's quoted value (e.g. `title=" href=…"`) is not read.
fn parse_href(tag: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut i = 2; // just after `<a`
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = &tag[name_start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        let mut value = None;
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                let quote = bytes[i];
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && bytes[end] != quote {
                    end += 1;
                }
                value = Some(&tag[start..end]);
                i = (end + 1).min(bytes.len());
            } else {
                let start = i;
                let mut end = i;
                while end < bytes.len() && !bytes[end].is_ascii_whitespace() && bytes[end] != b'>' {
                    end += 1;
                }
                value = Some(&tag[start..end]);
                i = end;
            }
        }

        if name.eq_ignore_ascii_case("href") {
            let value = value?;
            let decoded = decode_entities(value);
            let value = decoded.trim();
            if value.is_empty() {
                return None;
            }
            return Some(value.to_string());
        }
    }
    None
}

/// Add or merge one candidate, keeping insertion order.
fn push_candidate(
    out: &mut Vec<LinkCandidate>,
    url: &str,
    canonical: String,
    label: Option<String>,
    source: &str,
    context: String,
) {
    if let Some(existing) = out.iter_mut().find(|item| item.canonical == canonical) {
        if existing.label.is_none()
            && let Some(label) = label
        {
            existing.label = Some(label);
        }
        return;
    }
    if out.len() >= MAX_LINKS_PER_MAIL {
        return;
    }
    out.push(LinkCandidate {
        url: url.to_string(),
        canonical,
        label,
        source: source.to_string(),
        context: one_line_cap(&context, MAX_CONTEXT_CHARS),
    });
}

/// A clean URL value: whitespace and wrapping angle brackets/backticks/quotes
/// removed.
fn clean_url_value(raw: &str) -> Option<&str> {
    let mut value = raw.trim();
    if let Some(inner) = value.strip_prefix('<') {
        let end = inner.find('>')?;
        value = &inner[..end];
    }
    let value = value
        .trim_matches(|character| matches!(character, '"' | '\'' | '`'))
        .trim();
    (!value.is_empty()).then_some(value)
}

/// The target of a known redirector, if `url` is one.
fn redirect_target(url: &url::Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    let path = url.path().to_ascii_lowercase();

    let key = if host == "safelinks.protection.outlook.com"
        || host.ends_with(".safelinks.protection.outlook.com")
    {
        "url"
    } else if is_google_host(&host) && matches!(path.as_str(), "/url" | "/url/") {
        "q"
    } else {
        return None;
    };

    url.query_pairs()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.into_owned())
}

/// Whether `host` is exactly `google.<tld>` or `www.google.<tld>`.
///
/// The `<tld>` is a single alphanumeric/hyphen label, so lookalikes such as
/// `google.evil.com` and `google.com.evil.com` are not redirectors.
fn is_google_host(host: &str) -> bool {
    let rest = host.strip_prefix("www.").unwrap_or(host);
    let Some(tld) = rest.strip_prefix("google.") else {
        return false;
    };
    !tld.is_empty()
        && !tld.contains('.')
        && tld
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-')
}

/// Remove tracking parameters from `url`'s query.
fn strip_tracking(url: &mut url::Url) {
    if url.query().is_none() {
        return;
    }
    let kept: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| !is_tracking(name))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    if kept.is_empty() {
        url.set_query(None);
        return;
    }
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    serializer.extend_pairs(
        kept.iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
    );
    url.set_query(Some(&serializer.finish()));
}

/// Whether a query parameter is a known tracking parameter.
fn is_tracking(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.starts_with("utm_") || matches!(name.as_str(), "fbclid" | "gclid" | "mc_cid" | "mc_eid")
}

/// The mail id hash carried by a `mail:<hash>` source.
fn mail_hash(source: &str) -> Option<&str> {
    source.strip_prefix("mail:").filter(|hash| !hash.is_empty())
}

/// Ensure the project directory exists; a symlink is refused.
fn ensure_project_dir(project_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(project_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                bail!(
                    "refusing symlinked project directory {}",
                    project_dir.display()
                );
            }
            if !metadata.is_dir() {
                bail!("project path {} is not a directory", project_dir.display());
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(project_dir)
                .with_context(|| format!("creating project directory {}", project_dir.display()))?;
            set_dir_0700(project_dir)?;
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("reading metadata of {}", project_dir.display()));
        }
    }
    Ok(())
}

/// Set `file` to mode `0600`.
#[cfg(unix)]
fn set_0600(file: &fs::File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting 0600 on {}", path.display()))
}

#[cfg(not(unix))]
fn set_0600(_file: &fs::File, _path: &Path) -> Result<()> {
    Ok(())
}

/// Set `path` to mode `0700`.
#[cfg(unix)]
fn set_dir_0700(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("setting 0700 on {}", path.display()))
}

#[cfg(not(unix))]
fn set_dir_0700(_path: &Path) -> Result<()> {
    Ok(())
}

/// Whether `bytes` at `index` start with `needle`, ASCII case-insensitively.
fn starts_with_ci(bytes: &[u8], index: usize, needle: &[u8]) -> bool {
    bytes
        .get(index..index + needle.len())
        .is_some_and(|slice| slice.eq_ignore_ascii_case(needle))
}

/// The first ASCII case-insensitive occurrence of `needle` at or after `from`.
fn find_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let bytes = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() || from > bytes.len() || bytes.len() - from < needle.len() {
        return None;
    }
    (from..=bytes.len() - needle.len())
        .find(|&index| bytes[index..index + needle.len()].eq_ignore_ascii_case(needle))
}

/// The context around one occurrence, capped by [`one_line_cap`].
fn context_for(text: &str, start: usize, end: usize) -> String {
    let prefix = last_chars(&text[..start], 80);
    let suffix = first_chars(&text[end..], 80);
    one_line_cap(
        &format!("{prefix} {} {suffix}", &text[start..end]),
        MAX_CONTEXT_CHARS,
    )
}

/// The last `limit` characters of `text`.
fn last_chars(text: &str, limit: usize) -> &str {
    let count = text.chars().count();
    if count <= limit {
        return text;
    }
    let skip = count - limit;
    text.char_indices()
        .nth(skip)
        .map(|(index, _)| &text[index..])
        .unwrap_or(text)
}

/// The first `limit` characters of `text`.
fn first_chars(text: &str, limit: usize) -> &str {
    text.char_indices()
        .nth(limit)
        .map(|(index, _)| &text[..index])
        .unwrap_or(text)
}

/// Collapse `text` to one line and cap it at `limit` characters.
fn one_line_cap(text: &str, limit: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut after_space = false;
    let mut truncated = false;
    for character in text.chars() {
        let character = if character.is_control() {
            ' '
        } else {
            character
        };
        if character == ' ' {
            if after_space {
                continue;
            }
            after_space = true;
        } else {
            after_space = false;
        }
        if count >= limit {
            truncated = true;
            break;
        }
        out.push(character);
        count += 1;
    }
    let trimmed = out.trim();
    if !truncated {
        return trimmed.to_string();
    }
    let mut capped: String = trimmed.chars().take(limit.saturating_sub(1)).collect();
    capped.push('…');
    capped
}

/// Remove HTML tags from a fragment.
fn strip_tags(fragment: &str) -> String {
    let mut out = String::with_capacity(fragment.len());
    let mut in_tag = false;
    for character in fragment.chars() {
        match character {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(character),
            _ => {}
        }
    }
    decode_entities(&out)
}

/// Clean an anchor's inner HTML into a label.
fn clean_label(fragment: &str) -> String {
    one_line_cap(&strip_tags(fragment), MAX_CONTEXT_CHARS)
}

/// Decode the small set of HTML entities that can appear in a link.
fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        if let Some((decoded, used)) = decode_entity(tail) {
            out.push_str(decoded);
            rest = &tail[used..];
        } else {
            out.push('&');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
    out
}

/// One recognized entity at the start of `text`, and its byte length.
fn decode_entity(text: &str) -> Option<(&'static str, usize)> {
    for (entity, decoded) in [
        ("&amp;", "&"),
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&#39;", "'"),
        ("&#x27;", "'"),
        ("&apos;", "'"),
        ("&nbsp;", " "),
    ] {
        if text.starts_with(entity) {
            return Some((decoded, entity.len()));
        }
    }
    None
}

/// The content after a Markdown bullet marker.
fn bullet_content(line: &str) -> Option<&str> {
    let mut characters = line.chars();
    let marker = characters.next()?;
    if !matches!(marker, '-' | '*' | '+') {
        return None;
    }
    if let Some(next) = characters.next()
        && !next.is_whitespace()
    {
        return None;
    }
    Some(line[marker.len_utf8()..].trim())
}

/// The first `http(s)` URL in a `## Links` bullet.
fn first_link(rest: &str) -> Option<String> {
    if let Some(open) = rest.find('<')
        && let Some(close) = rest[open + 1..].find('>')
    {
        let url = &rest[open + 1..open + 1 + close];
        if is_http(url) {
            return Some(decode_entities(url));
        }
    }
    if let Some(open) = rest.find("](") {
        let after = &rest[open + 2..];
        if let Some(close) = after.find(')') {
            let target = after[..close].trim();
            let target = target
                .strip_prefix('<')
                .and_then(|value| value.strip_suffix('>'))
                .unwrap_or(target);
            let target = target
                .split_whitespace()
                .next()
                .unwrap_or(target)
                .trim_matches(|character| matches!(character, '"' | '\''));
            if is_http(target) {
                return Some(decode_entities(target));
            }
        }
    }
    for token in rest.split_whitespace() {
        let token = token.trim_matches(|character| {
            matches!(
                character,
                '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | '.' | '"' | '\''
            )
        });
        if is_http(token) {
            return Some(decode_entities(token));
        }
    }
    None
}

/// Whether `value` is an absolute `http`/`https` URL.
fn is_http(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    value.starts_with("http://") || value.starts_with("https://")
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;

    fn candidate(url: &str) -> LinkCandidate {
        LinkCandidate {
            url: url.to_string(),
            canonical: canonicalize(url).expect("test URL is valid"),
            label: None,
            source: "mail".to_string(),
            context: String::new(),
        }
    }

    #[test]
    fn extracts_a_plain_text_url_and_keeps_context() {
        let links = extract_links(
            "Hi, see <https://example.org/design?utm_source=mail> for details.",
            None,
            "mail",
        );
        assert_eq!(links.len(), 1, "{links:#?}");
        assert_eq!(links[0].url, "https://example.org/design?utm_source=mail");
        assert_eq!(links[0].canonical, "https://example.org/design");
        assert_eq!(links[0].source, "mail");
        assert!(links[0].label.is_none());
        assert!(
            links[0].context.contains("see"),
            "context lost: {:?}",
            links[0].context
        );
    }

    #[test]
    fn extracts_html_anchor_href_and_label() {
        let html = r#"<p>Read <a class="doc" href="https://example.org/doc?a=1&amp;b=2">the design doc</a>.</p>"#;
        let links = extract_links("", Some(html), "mail");
        assert_eq!(links.len(), 1, "{links:#?}");
        assert_eq!(links[0].canonical, "https://example.org/doc?a=1&b=2");
        assert_eq!(links[0].label.as_deref(), Some("the design doc"));
    }

    #[test]
    fn accepts_single_quoted_and_unquoted_hrefs() {
        let html =
            r#"<a href='https://example.org/one'>One</a> <a href=https://example.org/two>Two</a>"#;
        let links = extract_links("", Some(html), "mail");
        let canonicals: Vec<&str> = links.iter().map(|l| l.canonical.as_str()).collect();
        assert_eq!(
            canonicals,
            vec!["https://example.org/one", "https://example.org/two"]
        );
    }

    #[test]
    fn dedupes_by_canonical_and_prefers_an_anchor_label() {
        let text = "https://example.org/a?utm_source=mail https://example.org/a?fbclid=x";
        let html = r#"<a href="https://example.org/a">Anchor</a>"#;
        let links = extract_links(text, Some(html), "mail");
        assert_eq!(links.len(), 1, "{links:#?}");
        assert_eq!(links[0].canonical, "https://example.org/a");
        assert_eq!(links[0].label.as_deref(), Some("Anchor"));
    }

    #[test]
    fn canonicalizes_scheme_host_port_and_tracking() {
        let raw = "HTTPS://Example.ORG:443/Path?utm_source=x&utm_medium=y&fbclid=1&gclid=2&mc_cid=3&mc_eid=4&keep=1#frag";
        assert_eq!(
            canonicalize(raw).as_deref(),
            Some("https://example.org/Path?keep=1#frag")
        );
        assert_eq!(
            canonicalize("http://Example.org:80/A").as_deref(),
            Some("http://example.org/A")
        );
        assert_eq!(
            canonicalize("https://example.org:8443/A").as_deref(),
            Some("https://example.org:8443/A")
        );
        assert_eq!(
            canonicalize("<https://example.org/x>").as_deref(),
            Some("https://example.org/x")
        );
    }

    #[test]
    fn unwraps_outlook_and_google_redirectors() {
        let outlook = "https://nam12.safelinks.protection.outlook.com/?url=https%3A%2F%2Fexample.org%2Fdoc%3Futm_source%3Dmail&data=abc";
        assert_eq!(
            canonicalize(outlook).as_deref(),
            Some("https://example.org/doc")
        );
        let google = "https://www.google.com/url?q=https%3A%2F%2Fexample.org%2Fdoc%3Futm_campaign%3Dx&sa=D&source=editors";
        assert_eq!(
            canonicalize(google).as_deref(),
            Some("https://example.org/doc")
        );
        let google_de = "https://www.google.de/url?q=https%3A%2F%2Fexample.org%2Fdoc&sa=D";
        assert_eq!(
            canonicalize(google_de).as_deref(),
            Some("https://example.org/doc")
        );
    }

    #[test]
    fn google_redirector_requires_an_exact_host_and_url_path() {
        for (raw, host) in [
            (
                "https://google.evil.com/url?q=https%3A%2F%2Fexample.org%2Fdoc",
                "google.evil.com",
            ),
            (
                "https://google.com.evil.com/url?q=https%3A%2F%2Fexample.org%2Fdoc",
                "google.com.evil.com",
            ),
            (
                "https://www.google.com/urlx?q=https%3A%2F%2Fexample.org%2Fdoc",
                "www.google.com",
            ),
        ] {
            let canonical = canonicalize(raw).expect("still a valid http URL");
            assert!(
                canonical.contains(host),
                "{raw} was unwrapped to {canonical}"
            );
        }
        assert_eq!(
            canonicalize("https://www.google.de/url/?q=https%3A%2F%2Fexample.org%2Fdoc").as_deref(),
            Some("https://example.org/doc")
        );
    }

    #[test]
    fn drops_non_http_schemes() {
        for raw in [
            "javascript:alert(1)",
            "data:text/html,<b>x</b>",
            "file:///etc/passwd",
            "mailto:alice@example.org",
            "ftp://example.org/file",
        ] {
            assert_eq!(canonicalize(raw), None, "{raw} was accepted");
        }
        let links = extract_links(
            "javascript:alert(1) data:text/html,x file:///etc/passwd mailto:a@b",
            None,
            "mail",
        );
        assert!(links.is_empty(), "{links:#?}");
    }

    #[test]
    fn caps_links_at_fifty_per_mail() {
        let mut text = String::new();
        for i in 0..60 {
            text.push_str(&format!("https://example.org/{i} "));
        }
        assert_eq!(extract_links(&text, None, "mail").len(), MAX_LINKS_PER_MAIL);
    }

    #[test]
    fn caps_links_at_five_hundred_per_thread() {
        let candidates: Vec<LinkCandidate> = (0..600)
            .map(|i| candidate(&format!("https://example.org/{i}")))
            .collect();
        assert_eq!(cap_thread_links(candidates).len(), MAX_LINKS_PER_THREAD);
    }

    #[test]
    fn keeps_balanced_parentheses_in_plain_text_urls() {
        let links = extract_links("See https://example.org/Foo_(bar) now.", None, "mail");
        assert_eq!(links.len(), 1, "{links:#?}");
        assert_eq!(links[0].url, "https://example.org/Foo_(bar)");
        assert_eq!(links[0].canonical, "https://example.org/Foo_(bar)");

        let links = extract_links("(see https://example.org/a).", None, "mail");
        assert_eq!(links.len(), 1, "{links:#?}");
        assert_eq!(links[0].url, "https://example.org/a");
    }

    #[test]
    fn ignores_a_fake_href_inside_another_attribute() {
        let html = r#"<a title=" href=https://evil/x" href="https://good/y">Good</a>"#;
        let links = extract_links("", Some(html), "mail");
        assert_eq!(links.len(), 1, "{links:#?}");
        assert_eq!(links[0].canonical, "https://good/y");
        assert_eq!(links[0].label.as_deref(), Some("Good"));
    }

    #[test]
    fn drops_a_javascript_anchor() {
        let links = extract_links(
            "",
            Some(r#"<a href="javascript:alert(1)">click</a>"#),
            "mail",
        );
        assert!(links.is_empty(), "{links:#?}");
    }

    #[test]
    fn caps_and_dedupes_combined_body_and_attachment_links() {
        let mut body = String::new();
        for i in 0..40 {
            body.push_str(&format!("https://example.org/body/{i} "));
        }
        let mut attachment = String::new();
        for i in 0..40 {
            attachment.push_str(&format!("https://example.org/attachment/{i} "));
        }
        // One canonical URL appears in both sources.
        body.push_str(" https://example.org/shared?utm_source=body");
        attachment.push_str(" https://example.org/shared?utm_source=attachment");

        let mut all = extract_links(&body, None, "mail");
        all.extend(extract_links(&attachment, None, "attachment:doc.txt"));
        assert_eq!(all.len(), 82, "each source is under its own cap");

        let capped = cap_mail_links(all);
        assert_eq!(capped.len(), MAX_LINKS_PER_MAIL);
        let mut canonicals: Vec<&str> = capped.iter().map(|c| c.canonical.as_str()).collect();
        canonicals.sort_unstable();
        canonicals.dedup();
        assert_eq!(canonicals.len(), MAX_LINKS_PER_MAIL, "duplicates survived");
    }

    #[test]
    fn parses_the_links_section_forms() {
        let markdown = "# Title\n\n## Links\n\n- <https://example.org/a> — A\n- [B](https://example.org/b)\n- https://example.org/c\n\n## Log\n\n- <https://example.org/ignored>\n";
        assert_eq!(
            selected_links(markdown),
            vec![
                "https://example.org/a",
                "https://example.org/b",
                "https://example.org/c",
            ]
        );
    }

    #[test]
    fn accepts_none_in_the_links_section() {
        assert!(selected_links("## Links\n\n- none\n").is_empty());
        assert!(selected_links("## Links\n\n- None\n").is_empty());
    }

    #[test]
    fn validates_selected_links_after_canonicalization() {
        let candidates = vec![
            candidate("https://example.org/a"),
            candidate("https://example.org/b"),
        ];
        let markdown = "## Links\n\n- <https://example.org/a?utm_source=x> — A\n";
        assert_eq!(validate_selected(markdown, &candidates), Ok(1));
    }

    #[test]
    fn decodes_entities_in_selected_links() {
        let candidates = vec![candidate("https://example.org/a?x=1&y=2")];
        let markdown = "## Links\n\n- <https://example.org/a?x=1&amp;y=2> — A\n";
        assert_eq!(
            selected_links(markdown),
            vec!["https://example.org/a?x=1&y=2"]
        );
        assert_eq!(validate_selected(markdown, &candidates), Ok(1));
    }

    #[test]
    fn a_duplicate_selected_url_counts_once() {
        let candidates = vec![candidate("https://example.org/a")];
        let markdown =
            "## Links\n\n- <https://example.org/a>\n- <https://example.org/a?utm_source=x>\n";
        assert_eq!(validate_selected(markdown, &candidates), Ok(1));
    }

    #[test]
    fn none_mixed_with_a_real_bullet_selects_the_real_link() {
        let candidates = vec![candidate("https://example.org/a")];
        let markdown = "## Links\n\n- none\n- <https://example.org/a> — A\n";
        assert_eq!(validate_selected(markdown, &candidates), Ok(1));
    }

    #[test]
    fn rejects_an_invented_url() {
        let candidates = vec![candidate("https://example.org/a")];
        let markdown = "## Links\n\n- <https://evil.example/x> — invented\n";
        assert_eq!(
            validate_selected(markdown, &candidates),
            Err(GuardFailure::UnknownLink)
        );
    }

    #[test]
    fn none_validates_as_zero_links() {
        let candidates = vec![candidate("https://example.org/a")];
        assert_eq!(
            validate_selected("## Links\n\n- none\n", &candidates),
            Ok(0)
        );
    }

    #[test]
    fn appends_links_jsonl_without_bodies_and_is_append_only() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        fs::create_dir_all(&project).unwrap();

        let mut long = candidate("https://example.org/long");
        long.context = "body ".repeat(200);
        let candidates = vec![
            candidate("https://example.org/a"),
            candidate("https://example.org/b"),
            long,
        ];
        let selected = vec!["https://example.org/a".to_string()];

        append_links_jsonl(
            &project,
            &candidates,
            &selected,
            Some("2026-11-28-links"),
            None,
            "2026-11-28T12:00:00Z",
        )
        .unwrap();
        append_links_jsonl(
            &project,
            &candidates,
            &selected,
            Some("2026-11-28-links"),
            None,
            "2026-11-28T12:00:00Z",
        )
        .unwrap();

        let body = fs::read_to_string(project.join("links.jsonl")).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 6, "append must not truncate: {body}");

        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["url"], "https://example.org/a");
        assert_eq!(first["canonical"], "https://example.org/a");
        assert!(first["label"].is_null());
        assert_eq!(first["source"], "mail");
        assert_eq!(first["selected"], true);
        assert_eq!(first["thread"], "2026-11-28-links");
        assert!(first.get("body").is_none());

        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["selected"], false);
        assert!(second["thread"].is_null());

        let long: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        let context = long["context"].as_str().unwrap();
        assert!(
            context.chars().count() <= MAX_CONTEXT_CHARS,
            "context not capped: {} chars",
            context.chars().count()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(project.join("links.jsonl"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        assert!(!Path::new(&project).join("bodies").exists());
    }

    #[test]
    fn records_a_mail_hash_when_the_source_carries_one() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        fs::create_dir_all(&project).unwrap();
        let candidates = extract_links("https://example.org/a", None, "mail:abc123");
        append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            None,
            "2026-11-28T12:00:00Z",
        )
        .unwrap();
        let body = fs::read_to_string(project.join("links.jsonl")).unwrap();
        let line: serde_json::Value = serde_json::from_str(body.lines().next().unwrap()).unwrap();
        assert_eq!(line["mail_id_hash"], "abc123");
        assert_eq!(line["selected"], false);
    }

    #[test]
    fn writing_no_candidates_creates_no_file() {
        let dir = tempfile::tempdir().unwrap();
        append_links_jsonl(dir.path(), &[], &[], None, None, "2026-11-28T12:00:00Z").unwrap();
        assert!(!dir.path().join("links.jsonl").exists());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinked_link_records_and_project_directories() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let candidates = vec![candidate("https://example.org/a")];

        let project = dir.path().join("symlink-file");
        fs::create_dir_all(&project).unwrap();
        let outside = dir.path().join("outside.jsonl");
        fs::write(&outside, "outside").unwrap();
        symlink(&outside, project.join("links.jsonl")).unwrap();
        let err = append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            None,
            "2026-11-28T12:00:00Z",
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("symlinked link record"),
            "{err:#}"
        );

        let project = dir.path().join("directory-record");
        fs::create_dir_all(project.join("links.jsonl")).unwrap();
        let err = append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            None,
            "2026-11-28T12:00:00Z",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("is a directory"), "{err:#}");

        let real = dir.path().join("real-project");
        fs::create_dir_all(&real).unwrap();
        let linked = dir.path().join("linked-project");
        symlink(&real, &linked).unwrap();
        let err = append_links_jsonl(
            &linked,
            &candidates,
            &[],
            None,
            None,
            "2026-11-28T12:00:00Z",
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("symlinked project directory"),
            "{err:#}"
        );
    }

    fn project(name: &str) -> Project {
        Project {
            slug: "krantz".into(),
            name: name.into(),
            description: String::new(),
            aliases: Vec::new(),
            keywords: Vec::new(),
            enabled: true,
            dir: std::path::PathBuf::from("/tmp/krantz"),
            notes: String::new(),
        }
    }

    fn thread(id: &str, title: &str, links: &[&str]) -> ThreadMeta {
        let mut section = String::from("## Links\n\n");
        if links.is_empty() {
            section.push_str("- none\n");
        } else {
            for url in links {
                section.push_str(&format!("- <{url}>\n"));
            }
        }
        ThreadMeta {
            id: id.into(),
            title: title.into(),
            status: crate::journal::ThreadStatus::Active,
            created: "2026-11-28".into(),
            last_touched: "2026-11-29".into(),
            next_action: None,
            deadline: None,
            people: Vec::new(),
            awaiting: None,
            path: std::path::PathBuf::from(format!("{id}.md")),
            markdown: format!(
                "+++\nid = \"{id}\"\n+++\n\n# {title}\n\n## Summary\n\nx\n\n\
                 ## Log\n\n- x\n\n{section}"
            ),
        }
    }

    #[test]
    fn the_link_index_lists_only_threads_with_selected_links() {
        let project = project("Krantz");
        let with_link = thread(
            "2026-11-29-imap",
            "IMAP timeouts",
            &["https://example.org/design"],
        );
        let without_link = thread("2026-11-28-idle", "Idle", &[]);

        let text = render_links_md(&project, &[without_link, with_link], &BTreeMap::new());

        assert!(text.contains("# Krantz — links"), "{text}");
        assert!(
            text.contains("[2026-11-29-imap — IMAP timeouts](threads/2026-11-29-imap.md)"),
            "{text}"
        );
        assert!(text.contains("- <https://example.org/design>"), "{text}");
        assert!(!text.contains("2026-11-28-idle"), "{text}");
        assert!(!text.contains("\n- none"), "{text}");
        assert!(text.contains("do not edit"), "{text}");
    }

    #[test]
    fn the_link_index_says_none_without_selected_links() {
        let text = render_links_md(
            &project("Krantz"),
            &[thread("2026-11-29-imap", "IMAP timeouts", &[])],
            &BTreeMap::new(),
        );
        assert!(text.ends_with("- none\n"), "{text}");
    }

    #[test]
    fn the_link_index_shows_first_and_last_seen() {
        let project = project("Krantz");
        let thread = thread(
            "2026-11-29-imap",
            "IMAP timeouts",
            &["https://example.org/design"],
        );
        let mut seen = BTreeMap::new();
        seen.insert(
            "https://example.org/design".to_owned(),
            SeenWindow {
                first: "2026-11-28T09:00:00Z".into(),
                last: "2026-11-29T12:00:00Z".into(),
            },
        );

        let text = render_links_md(&project, &[thread], &seen);

        assert!(
            text.contains("— first seen 2026-11-28T09:00:00Z, last seen 2026-11-29T12:00:00Z"),
            "{text}"
        );
    }

    #[test]
    fn seen_windows_compare_instants_and_skip_bad_records() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        fs::create_dir_all(&project).unwrap();
        let candidates = vec![candidate("https://example.org/design")];
        append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            None,
            "2026-11-29T12:00:00+02:00",
        )
        .unwrap();
        append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            None,
            "2026-11-29T09:00:00Z",
        )
        .unwrap();
        let mut text = fs::read_to_string(project.join("links.jsonl")).unwrap();
        text.push_str("{not valid json\n");
        text.push_str(
            "{\"canonical\":\"https://example.org/design\",\"seen_at\":\"not a time\"}\n",
        );
        fs::write(project.join("links.jsonl"), text).unwrap();

        let seen = read_link_seen(&project).unwrap();
        let window = seen
            .get("https://example.org/design")
            .expect("the valid records still contribute");
        assert_eq!(window.first, "2026-11-29T09:00:00Z");
        assert_eq!(window.last, "2026-11-29T12:00:00+02:00");
    }

    #[test]
    fn the_seen_windows_come_from_the_link_record() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        fs::create_dir_all(&project).unwrap();
        let candidates = vec![candidate("https://example.org/design")];
        append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            Some("hash-one"),
            "2026-11-28T09:00:00Z",
        )
        .unwrap();
        append_links_jsonl(
            &project,
            &candidates,
            &[],
            None,
            Some("hash-two"),
            "2026-11-29T12:00:00Z",
        )
        .unwrap();

        let seen = read_link_seen(&project).unwrap();
        let window = seen.get("https://example.org/design").expect("a window");
        assert_eq!(window.first, "2026-11-28T09:00:00Z");
        assert_eq!(window.last, "2026-11-29T12:00:00Z");

        let body = fs::read_to_string(project.join("links.jsonl")).unwrap();
        let first: serde_json::Value = serde_json::from_str(body.lines().next().unwrap()).unwrap();
        assert_eq!(first["seen_at"], "2026-11-28T09:00:00Z");
        assert_eq!(first["mail_id_hash"], "hash-one");
    }
}
