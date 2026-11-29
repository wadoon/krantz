//! External link extraction and validation (design §7).
//!
//! Links are recognized in plain text, simple HTML anchors and extracted
//! attachment text. Every candidate is canonicalized (lowercase scheme/host,
//! default ports dropped, tracking parameters stripped, common Outlook and
//! Google redirectors unwrapped), deduplicated and capped. The journal model
//! selects links by writing them into `## Links`; [`validate_selected`]
//! refuses any URL that was not extracted. Krantz never fetches a URL.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};

use super::guard::GuardFailure;

/// Maximum links kept from one mail (design §7).
pub const MAX_LINKS_PER_MAIL: usize = 50;
/// Maximum links kept per thread (design §7).
pub const MAX_LINKS_PER_THREAD: usize = 500;
/// Maximum characters kept in one context snippet.
pub const MAX_CONTEXT_CHARS: usize = 160;

/// One extracted link and the context it appeared in.
#[derive(Clone, Debug, PartialEq, Eq)]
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

/// Keep at most [`MAX_LINKS_PER_THREAD`] distinct candidates.
///
/// Deduplication is by canonical URL and keeps the first occurrence.
pub fn cap_thread_links(candidates: Vec<LinkCandidate>) -> Vec<LinkCandidate> {
    let mut out: Vec<LinkCandidate> = Vec::new();
    for candidate in candidates {
        if out.len() >= MAX_LINKS_PER_THREAD {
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
/// The file is append-only and created `0600`; a symlinked or directory
/// `links.jsonl` is refused. A `source` of the form `mail:<hash>` also
/// records `mail_id_hash`. Only the capped one-line context is written, never
/// a mail or attachment body.
pub fn append_links_jsonl(
    project_dir: &Path,
    candidates: &[LinkCandidate],
    selected: &[String],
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

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .with_context(|| format!("opening link record {}", path.display()))?;
    set_0600(&file, &path)?;

    for candidate in candidates {
        let record = serde_json::json!({
            "url": candidate.url,
            "canonical": candidate.canonical,
            "label": candidate.label,
            "source": candidate.source,
            "context": one_line_cap(&candidate.context, MAX_CONTEXT_CHARS),
            "mail_id_hash": mail_hash(&candidate.source),
            "selected": selected.contains(&candidate.canonical),
        });
        writeln!(file, "{}", serde_json::to_string(&record)?)
            .with_context(|| format!("appending to link record {}", path.display()))?;
    }
    file.flush()
        .with_context(|| format!("flushing link record {}", path.display()))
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
            if matches!(
                character,
                '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}'
            ) {
                end -= character.len_utf8();
            } else {
                break;
            }
        }
        if end > start + scheme_len {
            out.push((start, end));
        }
        i = end.max(i + scheme_len);
    }
    out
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
fn parse_href(tag: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut from = 2;
    while let Some(at) = find_ci(tag, "href", from) {
        let after = at + 4;
        if at > 0 && !bytes[at - 1].is_ascii_whitespace() {
            from = after;
            continue;
        }
        let mut i = after;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            from = after;
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let value = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != quote {
                end += 1;
            }
            &tag[start..end]
        } else {
            let start = i;
            let mut end = i;
            while end < bytes.len() && !bytes[end].is_ascii_whitespace() && bytes[end] != b'>' {
                end += 1;
            }
            &tag[start..end]
        };
        let value = decode_entities(value);
        let value = value.trim();
        if value.is_empty() {
            return None;
        }
        return Some(value.to_string());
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
    } else if is_google_host(&host) && path.starts_with("/url") {
        "q"
    } else {
        return None;
    };

    url.query_pairs()
        .find(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value.into_owned())
}

/// Whether `host` is a Google search host (including country domains).
fn is_google_host(host: &str) -> bool {
    host == "google.com" || host.ends_with(".google.com") || host.starts_with("www.google.")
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
            return Some(url.to_string());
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
                return Some(target.to_string());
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
            return Some(token.to_string());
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

        append_links_jsonl(&project, &candidates, &selected).unwrap();
        append_links_jsonl(&project, &candidates, &selected).unwrap();

        let body = fs::read_to_string(project.join("links.jsonl")).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 6, "append must not truncate: {body}");

        let first: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(first["url"], "https://example.org/a");
        assert_eq!(first["canonical"], "https://example.org/a");
        assert!(first["label"].is_null());
        assert_eq!(first["source"], "mail");
        assert_eq!(first["selected"], true);
        assert!(first.get("body").is_none());

        let second: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(second["selected"], false);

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
        append_links_jsonl(&project, &candidates, &[]).unwrap();
        let body = fs::read_to_string(project.join("links.jsonl")).unwrap();
        let line: serde_json::Value = serde_json::from_str(body.lines().next().unwrap()).unwrap();
        assert_eq!(line["mail_id_hash"], "abc123");
        assert_eq!(line["selected"], false);
    }

    #[test]
    fn writing_no_candidates_creates_no_file() {
        let dir = tempfile::tempdir().unwrap();
        append_links_jsonl(dir.path(), &[], &[]).unwrap();
        assert!(!dir.path().join("links.jsonl").exists());
    }
}
