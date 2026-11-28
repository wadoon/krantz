//! MIME extraction: raw message bytes -> [`Extracted`](crate::model::Extracted).
//!
//! No remote content is ever fetched, no HTML is rendered (tags are stripped
//! to text), and no attachment is ever written or executed. The body is
//! capped at `max_body_chars` on a char boundary; `text/calendar` parts are
//! parsed in memory, capped at
//! [`MAX_ICS_BYTES`](crate::ics::MAX_ICS_BYTES).
#![allow(dead_code)]

use mail_parser::{AddressList, MessageParser, MessagePart};
use sha2::Digest;

use crate::ics::MAX_ICS_BYTES;
use crate::model::{AttachmentMeta, Extracted, SmimeFacts};

/// HTML → text conversion width, in characters.
const HTML_WIDTH: usize = 80;

/// Extract headers, a bounded body, calendar parts and attachment metadata
/// from a raw message.
///
/// Body selection follows the design spec §8: a `text/plain` part is
/// preferred; HTML is converted to text only when no text part exists.
pub fn extract(raw: &[u8], max_body_chars: usize) -> anyhow::Result<Extracted> {
    let msg = MessageParser::default()
        .parse(raw)
        .ok_or_else(|| anyhow::anyhow!("mail: message could not be parsed"))?;

    let message_id = msg
        .message_id()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| synthesize_message_id(raw));

    let from = msg
        .from()
        .and_then(|list| list.first())
        .map(|mailbox| format_address(mailbox.name(), mailbox.address()))
        .unwrap_or_default();
    let to = format_address_list(msg.to());
    let cc = format_address_list_opt(msg.cc());
    let reply_to = format_address_list_opt(msg.reply_to());

    let subject = msg.subject().unwrap_or_default().to_string();
    let date = msg.date().map(|date| date.to_string()).unwrap_or_default();
    let list_id = msg
        .list_id()
        .and_then(|list| list.first())
        .and_then(|mailbox| mailbox.address())
        .map(str::to_string);

    let text = match msg.body_text(0) {
        Some(text) => text.into_owned(),
        None => msg
            .body_html(0)
            .map(|html| {
                html2text::from_read(html.as_bytes(), HTML_WIDTH).unwrap_or_else(|err| {
                    log::warn!("converting HTML body to text failed: {err}");
                    String::new()
                })
            })
            .unwrap_or_default(),
    };
    let text = truncate_chars(normalize_line_endings(text), max_body_chars);

    let mut ics: Option<String> = None;
    let mut attachments = Vec::new();
    for part in msg.parts() {
        if part.is_content_type("text", "calendar") {
            if part.decoded_len() > MAX_ICS_BYTES {
                log::warn!("calendar part exceeds {MAX_ICS_BYTES} bytes and is skipped");
            } else if let Some(body) = part.text() {
                ics = Some(body.into_owned());
            } else {
                // The part is within the cap but its body could not be
                // decoded (e.g. an unreadable charset): name the part, not
                // its content.
                log::warn!(
                    "calendar part {} could not be decoded and is skipped",
                    attachment_name(&part)
                );
            }
        }
        if part.is_attachment() {
            attachments.push(AttachmentMeta {
                name: attachment_name(&part),
                size: part.decoded_len(),
            });
        }
    }

    Ok(Extracted {
        message_id,
        from,
        to,
        cc,
        reply_to,
        subject,
        date,
        list_id,
        text,
        ics,
        attachments,
        smime: SmimeFacts::default(),
    })
}

/// A missing Message-ID is synthesized from the raw bytes, never guessed
/// from other headers: `sha256:<hex of the raw message>`.
fn synthesize_message_id(raw: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(raw)))
}

/// An address list rendered as comma-separated [`format_address`] entries,
/// groups flattened to their members (spec §8). An absent or empty list
/// yields the empty string.
fn format_address_list(list: Option<AddressList>) -> String {
    let Some(list) = list else {
        return String::new();
    };
    list.mailboxes()
        .map(|mailbox| format_address(mailbox.name(), mailbox.address()))
        .filter(|entry| !entry.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// As [`format_address_list`], but `None` instead of the empty string.
fn format_address_list_opt(list: Option<AddressList>) -> Option<String> {
    let formatted = format_address_list(list);
    (!formatted.is_empty()).then_some(formatted)
}

/// `Name <address>` when both are present, else whatever is available.
fn format_address(name: Option<&str>, address: Option<&str>) -> String {
    match (name, address) {
        (Some(name), Some(address)) => {
            if name.is_empty() {
                address.to_string()
            } else {
                format!("{name} <{address}>")
            }
        }
        (Some(name), None) if !name.is_empty() => name.to_string(),
        (None, Some(address)) => address.to_string(),
        _ => String::new(),
    }
}

/// Collapse CRLF (and stray CR) to LF so downstream consumers see one
/// line-ending style.
fn normalize_line_endings(text: String) -> String {
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Cap `text` at `max` characters, never splitting a UTF-8 sequence.
///
/// Shared with the prompt builder (spec §8).
pub(crate) fn truncate_chars(text: String, max: usize) -> String {
    if text.chars().count() <= max {
        return text;
    }
    let end = text
        .char_indices()
        .nth(max)
        .map(|(index, _)| index)
        .unwrap_or(text.len());
    text[..end].to_string()
}

/// Display name for an attachment: Content-Disposition filename, then the
/// Content-Type `name` parameter, then `type/subtype`.
fn attachment_name(part: &MessagePart) -> String {
    if let Some(name) = part
        .attachment_name()
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        return name.to_string();
    }
    if let Some(content_type) = part.content_type() {
        if let Some(name) = content_type
            .attribute("name")
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            return name.to_string();
        }
        if let Some(subtype) = content_type.subtype() {
            return format!("{}/{}", content_type.ctype(), subtype);
        }
        return content_type.ctype().to_string();
    }
    "unknown".to_string()
}

#[cfg(test)]
mod tests {
    use crate::ics::{MAX_ICS_BYTES, parse_invite};

    use super::*;

    // --- brief tests (verbatim) ---

    #[test]
    fn extracts_plain_text_and_headers() {
        let e = extract(include_bytes!("../testdata/eml/plain.eml"), 6000).unwrap();
        assert_eq!(e.subject, "Hello");
        assert!(e.from.contains("alice@example.org"), "from: {}", e.from);
        assert!(e.text.contains("world"));
    }

    #[test]
    fn html_only_becomes_text() {
        let e = extract(include_bytes!("../testdata/eml/html_only.eml"), 6000).unwrap();
        assert!(e.text.contains("Hello"));
        assert!(!e.text.contains("<p>"));
    }

    #[test]
    fn latin1_body_is_decoded() {
        let e = extract(include_bytes!("../testdata/eml/latin1.eml"), 6000).unwrap();
        assert!(e.text.contains("Grüße"));
    }

    #[test]
    fn invite_is_detected_and_parsed() {
        let e = extract(include_bytes!("../testdata/eml/invite.eml"), 6000).unwrap();
        let ev = parse_invite(e.ics.as_deref().unwrap()).unwrap().unwrap();
        assert_eq!(ev.summary, "Kickoff");
        assert!(ev.start.ends_with("+01:00") || ev.start.ends_with('Z'));
    }

    #[test]
    fn missing_message_id_synthesizes_hash() {
        let e = extract(include_bytes!("../testdata/eml/no_msgid.eml"), 6000).unwrap();
        assert!(e.message_id.starts_with("sha256:"));
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn body_is_capped_on_char_boundary() {
        // 15 chars = "Hallo, danke fü" (16 bytes, ends with the two-byte
        // ü); a byte-wise cut at 15 would split the ü into invalid UTF-8.
        let e = extract(include_bytes!("../testdata/eml/latin1.eml"), 15).unwrap();
        assert_eq!(e.text, "Hallo, danke fü");
        assert_eq!(e.text.chars().count(), 15);
        assert_eq!(e.text.len(), 16);
    }

    #[test]
    fn crlf_is_normalized_to_lf() {
        let e = extract(include_bytes!("../testdata/eml/plain.eml"), 6000).unwrap();
        assert!(e.text.contains('\n'));
        assert!(!e.text.contains('\r'));
    }

    #[test]
    fn attachment_metadata_is_collected_without_content() {
        let e = extract(include_bytes!("../testdata/eml/invite.eml"), 6000).unwrap();
        let ics = e
            .attachments
            .iter()
            .find(|a| a.name == "kickoff.ics")
            .expect("kickoff.ics in attachments");
        assert!(ics.size > 0);
        // The text/plain body part is not an attachment.
        assert!(!e.attachments.iter().any(|a| a.name.contains("text")));
        let p = extract(include_bytes!("../testdata/eml/plain.eml"), 6000).unwrap();
        assert!(p.attachments.is_empty());
    }

    #[test]
    fn oversized_calendar_part_is_skipped() {
        let filler = "X-COMMENT: ".to_string() + &"0123456789".repeat(30_000);
        let raw = format!(
            "From: x@example.org\r\nSubject: big\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nbody\r\n\
             --b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n\
             BEGIN:VCALENDAR\r\n{filler}\r\nBEGIN:VEVENT\r\n\
             SUMMARY:big\r\nDTSTART:20261202T100000Z\r\nEND:VEVENT\r\n\
             END:VCALENDAR\r\n--b--\r\n"
        );
        assert!(raw.len() > MAX_ICS_BYTES);
        let e = extract(raw.as_bytes(), 6000).unwrap();
        assert!(e.ics.is_none());
    }

    #[test]
    fn address_headers_flatten_groups_and_format_mailboxes() {
        let raw = "From: x@example.org\r\n\
                   To: Ann <ann@example.org>, bob@example.org\r\n\
                   Cc: team: cy@example.org; dave@example.org\r\n\
                   Reply-To: erin@example.org\r\n\
                   Subject: t\r\n\r\nbody\r\n";
        let e = extract(raw.as_bytes(), 6000).unwrap();
        assert_eq!(e.to, "Ann <ann@example.org>, bob@example.org");
        // The `team` group is flattened to its members, in document order.
        assert_eq!(e.cc.as_deref(), Some("cy@example.org, dave@example.org"));
        assert_eq!(e.reply_to.as_deref(), Some("erin@example.org"));
    }

    #[test]
    fn absent_address_headers_are_empty_or_none() {
        let raw = "From: x@example.org\r\nSubject: t\r\n\r\nbody\r\n";
        let e = extract(raw.as_bytes(), 6000).unwrap();
        assert_eq!(e.to, "");
        assert_eq!(e.cc, None);
        assert_eq!(e.reply_to, None);
    }

    #[test]
    fn snapshot_extracted_plain() {
        let e = extract(include_bytes!("../testdata/eml/plain.eml"), 6000).unwrap();
        insta::assert_json_snapshot!(serde_json::to_value(&e).unwrap());
    }
}
