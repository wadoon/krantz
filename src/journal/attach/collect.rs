//! Choose storable MIME parts and copy their bytes within the configured caps
//! (design §6).
//!
//! Only `Content-Disposition: attachment` parts with a filename are
//! candidates. Calendar parts, signatures and executables are refused, names
//! are sanitized before they leave this module, and no byte is cloned before
//! the per-file, per-mail and count caps admitted it.

use anyhow::{Result, anyhow};
use mail_parser::{MessageParser, MessagePart};
use sha2::Digest;

/// Longest sanitized attachment name, in characters.
pub const MAX_NAME_CHARS: usize = 128;

/// In-memory limits for one mail. All sizes are bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachmentCaps {
    pub max_file: usize,
    pub max_mail: usize,
    pub max_count: usize,
}

/// A storable attachment, already within the caps and name-sanitized.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentData {
    pub name: String,
    pub mime: String,
    pub size: usize,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

/// Select storable parts from `raw` and return their bytes.
///
/// Parts whose decoded size would exceed a cap are skipped and logged; a
/// later, smaller part may still be stored. A message the parser cannot read
/// is an error, not a panic.
pub fn collect(raw: &[u8], caps: &AttachmentCaps) -> Result<Vec<AttachmentData>> {
    let msg = MessageParser::default()
        .parse(raw)
        .ok_or_else(|| anyhow!("mail: message could not be parsed"))?;

    let mut stored: Vec<AttachmentData> = Vec::new();
    let mut mail_total = 0usize;
    let mut skipped_oversize = 0usize;
    let mut skipped_count = 0usize;

    for part in msg.parts() {
        // `parts()` also walks nested `message/rfc822` parts, so attachments
        // of a forwarded mail are selected here too. Task 5 owns deduplicating
        // identical staged bytes; this module deliberately does not.
        // Selection: an attached part with a usable name. `attachment_name`
        // already falls back from the disposition filename to the
        // Content-Type `name` parameter.
        let Some(raw_name) = part
            .attachment_name()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        if !part
            .content_disposition()
            .is_some_and(|disposition| disposition.is_attachment())
        {
            continue;
        }

        let name = safe_name(raw_name);
        let mime = part_mime(&part);
        if !is_storable(&mime, &name) {
            log::debug!("journal attachment {name:?} ({mime:?}) is not storable");
            continue;
        }

        // Caps are checked on the declared decoded length, before the bytes
        // are cloned out of the message.
        if stored.len() >= caps.max_count {
            skipped_count += 1;
            continue;
        }
        let declared = part.decoded_len();
        if declared > caps.max_file {
            log::warn!(
                "journal attachment {name:?} is {declared} bytes, over the {} byte per-file cap; skipped",
                caps.max_file
            );
            skipped_oversize += 1;
            continue;
        }
        if mail_total.saturating_add(declared) > caps.max_mail {
            log::warn!(
                "journal attachment {name:?} would bring the mail to {} bytes, over the {} byte per-mail cap; skipped",
                mail_total.saturating_add(declared),
                caps.max_mail
            );
            skipped_oversize += 1;
            continue;
        }

        let bytes = part.decoded().into_owned();
        // Defensive: malformed transfer encodings can decode to a size
        // different from `decoded_len`. Never keep bytes over a cap.
        if bytes.len() > caps.max_file || mail_total.saturating_add(bytes.len()) > caps.max_mail {
            log::warn!(
                "journal attachment {name:?} decoded to {} bytes over a cap; skipped",
                bytes.len()
            );
            skipped_oversize += 1;
            continue;
        }

        mail_total += bytes.len();
        stored.push(AttachmentData {
            name,
            mime,
            size: bytes.len(),
            sha256: hex::encode(sha2::Sha256::digest(&bytes)),
            bytes,
        });
    }

    if skipped_oversize > 0 {
        log::warn!("journal: skipped {skipped_oversize} oversized attachment(s)");
    }
    if skipped_count > 0 {
        log::warn!(
            "journal: skipped {skipped_count} attachment(s) over the {} part cap",
            caps.max_count
        );
    }

    Ok(stored)
}

/// Sanitize a mail-supplied name for display and generated paths.
///
/// Strips directories and `..`, removes control characters and leading
/// dashes, and caps the length while preserving a short extension.
pub fn safe_name(name: &str) -> String {
    // Keep only the final path component; both separators are hostile input.
    let base = name
        .rsplit(['/', '\\'])
        .find(|component| !component.is_empty())
        .unwrap_or("");

    let mut clean: String = base.chars().filter(|c| !is_invisible(*c)).collect();

    // Collapse any remaining dot runs: `..` has no legitimate role in a
    // single filename.
    while clean.contains("..") {
        clean = clean.replace("..", ".");
    }
    // One final pass removes dots, dashes and whitespace from both ends,
    // including a dash exposed only after the dot runs collapsed.
    clean = clean
        .trim_matches(|c: char| c == '.' || c == '-' || c.is_whitespace())
        .to_string();

    if clean.is_empty() {
        return "attachment".to_string();
    }
    cap_name(clean)
}

/// Whether `mime`/`name` may be stored at all.
///
/// Calendar parts, signatures and executable types or extensions are refused.
pub fn is_storable(mime: &str, name: &str) -> bool {
    let mime = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime == "text/calendar" || mime == "multipart/signed" {
        return false;
    }
    if mime.contains("pkcs7-signature")
        || mime.contains("pgp-signature")
        || mime.ends_with("/signature")
    {
        return false;
    }
    if EXECUTABLE_MIME.contains(&mime.as_str())
        || mime.contains("executable")
        || mime.contains("x-msdownload")
        || mime.contains("x-dosexec")
        || mime.contains("x-msdos")
    {
        return false;
    }
    !EXECUTABLE_EXTENSIONS.contains(&extension(name).as_str())
}

/// MIME type of a part as `type/subtype`, lowercased by `mail-parser`.
fn part_mime(part: &MessagePart) -> String {
    let Some(content_type) = part.content_type() else {
        return "application/octet-stream".to_string();
    };
    match content_type.subtype() {
        Some(subtype) => format!("{}/{}", content_type.ctype(), subtype),
        None => content_type.ctype().to_string(),
    }
}

/// Controls, Unicode format characters, zero-width characters and
/// variation selectors that can hide part of a filename or split its
/// extension.
fn is_invisible(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c,
        '\u{00ad}'                       // soft hyphen
        | '\u{0600}'..='\u{0605}'       // Arabic number signs
        | '\u{061c}'                    // Arabic letter mark
        | '\u{06dd}'                    // Arabic end of ayah
        | '\u{070f}'                    // Syriac abbreviation mark
        | '\u{0890}'..='\u{0891}'       // Arabic pound/piastre marks
        | '\u{08e2}'                    // Arabic disputed end of ayah
        | '\u{110bd}' | '\u{110cd}'     // Kaithi number signs
        | '\u{115f}'..='\u{1160}'       // Hangul fillers
        | '\u{17b4}'..='\u{17b5}'       // Khmer inherent vowels
        | '\u{180b}'..='\u{180f}'       // Mongolian free variations
        | '\u{200b}'..='\u{200f}'       // zero-width spaces/joiners, LRM/RLM
        | '\u{202a}'..='\u{202e}'       // bidi embeddings/overrides
        | '\u{2060}'..='\u{206f}'       // invisible operators, bidi isolates
        | '\u{3164}' | '\u{ffa0}'       // Hangul fillers (compat)
        | '\u{13430}'..='\u{1343f}'     // Egyptian format controls
        | '\u{1bca0}'..='\u{1bca3}'      // shorthand format controls
        | '\u{1d173}'..='\u{1d17a}'      // musical format controls
        | '\u{fe00}'..='\u{fe0f}'       // variation selectors
        | '\u{feff}'                    // byte-order mark / zero-width no-break
        | '\u{fff9}'..='\u{fffb}'       // interlinear annotation
        | '\u{e0001}'                   // language tag
        | '\u{e0020}'..='\u{e007f}'     // tag characters
        | '\u{e0100}'..='\u{e01ef}'     // variation selectors supplement
    )
}

/// Lowercase extension without the dot, empty when absent or implausible.
///
/// Trailing non-alphanumeric characters are trimmed so a zero-width or
/// punctuation suffix cannot hide an executable extension.
fn extension(name: &str) -> String {
    let Some((_, extension)) = name.rsplit_once('.') else {
        return String::new();
    };
    let extension = extension
        .trim()
        .trim_end_matches(|c: char| !c.is_alphanumeric());
    if extension.is_empty() || extension.len() > 16 {
        return String::new();
    }
    extension.to_ascii_lowercase()
}

/// Cap a cleaned name while keeping a short extension intact.
fn cap_name(name: String) -> String {
    const MAX_NAME_BYTES: usize = 200;
    if name.chars().count() <= MAX_NAME_CHARS && name.len() <= MAX_NAME_BYTES {
        return name;
    }

    let (stem, extension) = match name.rsplit_once('.') {
        Some((stem, extension))
            if !extension.is_empty()
                && extension.len() <= 16
                && extension.chars().count() <= 16 =>
        {
            (stem, extension)
        }
        _ => (name.as_str(), ""),
    };
    let suffix = if extension.is_empty() {
        String::new()
    } else {
        format!(".{extension}")
    };
    let char_budget = MAX_NAME_CHARS.saturating_sub(suffix.chars().count());
    let byte_budget = MAX_NAME_BYTES.saturating_sub(suffix.len());

    let mut out = String::new();
    for c in stem.chars().take(char_budget) {
        if out.len() + c.len_utf8() > byte_budget {
            break;
        }
        out.push(c);
    }
    let out = out.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    if out.is_empty() {
        return "attachment".to_string();
    }
    format!("{out}{suffix}")
}

/// MIME types refused regardless of the filename.
const EXECUTABLE_MIME: &[&str] = &[
    "application/x-msdownload",
    "application/vnd.microsoft.portable-executable",
    "application/x-dosexec",
    "application/x-msdos-program",
    "application/x-executable",
    "application/x-elf",
    "application/x-mach-binary",
    "application/x-sh",
    "application/x-shellscript",
    "text/x-shellscript",
    "application/x-csh",
    "application/x-bat",
    "application/bat",
    "application/x-ms-installer",
    "application/x-msi",
    "application/java-archive",
    "application/x-java-archive",
    "application/vnd.android.package-archive",
    "application/x-powershell",
    "application/x-ms-shortcut",
];

/// Filename extensions refused regardless of the MIME type.
const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "bat", "cmd", "com", "scr", "pif", "msi", "msp", "dll", "cpl", "ps1", "psm1", "vbs",
    "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "reg", "jar", "apk", "elf", "so", "dylib",
    "sh", "bash", "csh", "ksh", "zsh", "run",
];

#[cfg(test)]
mod tests {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD as BASE64;

    use super::*;

    fn caps() -> AttachmentCaps {
        AttachmentCaps {
            max_file: 10 * 1024 * 1024,
            max_mail: 25 * 1024 * 1024,
            max_count: 20,
        }
    }

    fn part(headers: &str, body: &str) -> String {
        format!("{headers}\r\n\r\n{body}\r\n")
    }

    fn multipart(parts: &[String]) -> Vec<u8> {
        let mut raw = String::from(
            "From: alice@example.org\r\nTo: bob@example.org\r\nSubject: files\r\n\
             MIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\npreamble\r\n",
        );
        for part in parts {
            raw.push_str("--outer\r\n");
            raw.push_str(part);
        }
        raw.push_str("--outer--\r\n");
        raw.into_bytes()
    }

    fn attachment(mime: &str, filename: &str, body: &[u8]) -> String {
        part(
            &format!(
                "Content-Type: {mime}\r\n\
                 Content-Disposition: attachment; filename=\"{filename}\"\r\n\
                 Content-Transfer-Encoding: base64"
            ),
            &BASE64.encode(body),
        )
    }

    fn names(got: &[AttachmentData]) -> Vec<&str> {
        got.iter().map(|a| a.name.as_str()).collect()
    }

    #[test]
    fn named_attachment_captured_with_bytes_and_sha() {
        let raw = multipart(&[
            part("Content-Type: text/plain", "the body is not an attachment"),
            attachment("application/pdf", "report.pdf", b"hello attachment"),
        ]);
        let got = collect(&raw, &caps()).expect("parse");
        assert_eq!(got.len(), 1);
        let a = &got[0];
        assert_eq!(a.name, "report.pdf");
        assert_eq!(a.mime, "application/pdf");
        assert_eq!(a.bytes, b"hello attachment");
        assert_eq!(a.size, 16);
        assert_eq!(
            a.sha256,
            "7fa36b95d5c98859ed72b4787f3c28b29eaa103970786755c9711cbb19be631c"
        );
    }

    #[test]
    fn missing_content_type_defaults_to_octet_stream() {
        let raw = multipart(&[part(
            "Content-Disposition: attachment; filename=\"raw.bin\"",
            "data",
        )]);
        let got = collect(&raw, &caps()).expect("parse");
        assert_eq!(names(&got), ["raw.bin"]);
        assert_eq!(got[0].mime, "application/octet-stream");
    }

    #[test]
    fn content_type_name_is_a_filename_fallback() {
        let raw = multipart(&[part(
            "Content-Type: text/plain; name=\"fallback.txt\"\r\n\
             Content-Disposition: attachment",
            "body",
        )]);
        let got = collect(&raw, &caps()).expect("parse");
        assert_eq!(names(&got), ["fallback.txt"]);
        assert_eq!(got[0].bytes, b"body");
    }

    #[test]
    fn skips_calendar_signatures_and_inline_without_name() {
        let raw = multipart(&[
            attachment(
                "text/calendar; method=REQUEST",
                "invite.ics",
                b"BEGIN:VCALENDAR",
            ),
            attachment("application/pkcs7-signature", "smime.p7s", b"signature"),
            part(
                "Content-Type: image/png\r\nContent-Disposition: inline\r\n\
                 Content-ID: <image1>",
                "png",
            ),
            part(
                "Content-Type: image/png\r\nContent-Disposition: inline\r\n\
                 filename=\"inline.png\"",
                "png",
            ),
            part(
                "Content-Type: application/octet-stream\r\n\
                 Content-Disposition: attachment",
                "no name",
            ),
            attachment("text/plain", "notes.txt", b"notes"),
        ]);
        let got = collect(&raw, &caps()).expect("parse");
        assert_eq!(names(&got), ["notes.txt"]);
        assert_eq!(got[0].bytes, b"notes");
    }

    #[test]
    fn executable_mime_and_extension_are_refused() {
        let raw = multipart(&[
            attachment("application/x-msdownload", "setup.pdf", b"MZ"),
            attachment("application/octet-stream", "run.EXE", b"MZ"),
            attachment("application/octet-stream", "stop.bat", b"@echo off"),
            attachment("application/pdf", "ok.pdf", b"%PDF"),
        ]);
        let got = collect(&raw, &caps()).expect("parse");
        assert_eq!(names(&got), ["ok.pdf"]);

        assert!(!is_storable("application/x-msdownload", "setup.pdf"));
        assert!(!is_storable("application/pdf", "run.exe"));
        assert!(!is_storable("application/pdf", "run.bat"));
        assert!(!is_storable("application/pdf", "run.cmd"));
        assert!(!is_storable("application/pdf", "run.com"));
        assert!(!is_storable("application/pdf", "run.scr"));
        assert!(!is_storable("application/pdf", "run.ps1"));
        assert!(!is_storable("application/pdf", "run.msi"));
        assert!(!is_storable("application/pdf", "run.dll"));
        assert!(!is_storable("Application/X-MSDownload; name=x", "x.pdf"));
        assert!(!is_storable("text/calendar", "invite.ics"));
        assert!(!is_storable("application/pkcs7-signature", "smime.p7s"));
        assert!(!is_storable("application/x-pkcs7-signature", "smime.p7s"));
        assert!(!is_storable("application/pgp-signature", "signature.asc"));
        assert!(is_storable("application/pdf", "report.pdf"));
        assert!(is_storable("text/plain", "notes.txt"));
    }

    #[test]
    fn per_file_cap_skips_oversize_part() {
        let caps = AttachmentCaps {
            max_file: 4,
            max_mail: 1000,
            max_count: 10,
        };
        let raw = multipart(&[attachment("text/plain", "big.txt", b"12345")]);
        assert!(collect(&raw, &caps).expect("parse").is_empty());
    }

    #[test]
    fn per_mail_cap_skips_oversize_and_allows_later_smaller_part() {
        let caps = AttachmentCaps {
            max_file: 10,
            max_mail: 12,
            max_count: 10,
        };
        let raw = multipart(&[
            attachment("text/plain", "a.txt", b"1234567"),
            attachment("text/plain", "b.txt", b"1234567"),
            attachment("text/plain", "c.txt", b"1"),
        ]);
        let got = collect(&raw, &caps).expect("parse");
        assert_eq!(names(&got), ["a.txt", "c.txt"]);
    }

    #[test]
    fn caps_accept_exactly_the_limits() {
        let raw = multipart(&[attachment("text/plain", "exact.txt", b"12345")]);
        let cases = [
            AttachmentCaps {
                max_file: 5,
                max_mail: 5,
                max_count: 10,
            },
            AttachmentCaps {
                max_file: 5,
                max_mail: 100,
                max_count: 10,
            },
            AttachmentCaps {
                max_file: 100,
                max_mail: 5,
                max_count: 10,
            },
        ];
        for caps in cases {
            let got = collect(&raw, &caps).expect("parse");
            assert_eq!(names(&got), ["exact.txt"], "caps: {caps:?}");
            assert_eq!(got[0].size, 5);
        }
    }

    #[test]
    fn count_cap_limits_number_of_parts() {
        let caps = AttachmentCaps {
            max_file: 100,
            max_mail: 100,
            max_count: 1,
        };
        let raw = multipart(&[
            attachment("text/plain", "a.txt", b"a"),
            attachment("text/plain", "b.txt", b"b"),
        ]);
        let got = collect(&raw, &caps).expect("parse");
        assert_eq!(names(&got), ["a.txt"]);
    }

    #[test]
    fn count_cap_ignores_non_storable_parts() {
        let caps = AttachmentCaps {
            max_file: 100,
            max_mail: 100,
            max_count: 1,
        };
        let raw = multipart(&[
            attachment("application/x-msdownload", "skip.exe", b"MZ"),
            attachment("text/plain", "a.txt", b"a"),
            attachment("text/calendar", "skip.ics", b"BEGIN:VCALENDAR"),
            attachment("text/plain", "b.txt", b"b"),
        ]);
        let got = collect(&raw, &caps).expect("parse");
        assert_eq!(names(&got), ["a.txt"]);
    }

    #[test]
    fn traversal_and_control_names_are_sanitized() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("..\\..\\evil.txt"), "evil.txt");
        assert_eq!(safe_name("/etc/passwd"), "passwd");
        assert_eq!(safe_name("C:\\temp\\report.pdf"), "report.pdf");
        assert_eq!(safe_name("bad\x01na\x07me.txt"), "badname.txt");
        assert_eq!(safe_name("-rf.txt"), "rf.txt");
        assert_eq!(safe_name(" - -rf.txt"), "rf.txt");
        assert_eq!(safe_name("...-rf.txt"), "rf.txt");
        assert_eq!(safe_name("-.-rf.txt"), "rf.txt");
        assert_eq!(safe_name(".."), "attachment");
        assert_eq!(safe_name(""), "attachment");
        assert_eq!(safe_name("a..b.txt"), "a.b.txt");

        let raw = multipart(&[part(
            "Content-Type: text/plain\r\n\
             Content-Disposition: attachment; filename=\"../../x\x07.txt\"",
            "body",
        )]);
        let got = collect(&raw, &caps()).expect("parse");
        assert_eq!(names(&got), ["x.txt"]);
    }

    #[test]
    fn zero_width_format_characters_are_stripped() {
        for name in [
            "setup.exe\u{200b}", // zero-width space
            "setup.exe\u{00ad}", // soft hyphen
            "setup.exe\u{2060}", // word joiner
            "setup.exe\u{180e}", // Mongolian vowel separator
            "setup.exe\u{202e}", // right-to-left override
            "\u{feff}setup.exe", // byte-order mark
        ] {
            assert_eq!(safe_name(name), "setup.exe", "name: {name:?}");
            assert!(
                !is_storable("application/octet-stream", name),
                "name: {name:?}"
            );
        }

        let raw = multipart(&[attachment(
            "application/octet-stream",
            "setup.exe\u{200b}",
            b"MZ",
        )]);
        assert!(collect(&raw, &caps()).expect("parse").is_empty());
    }

    #[test]
    fn unicode_homograph_keeps_the_ascii_executable_suffix_refused() {
        let homograph = "s\u{0435}tup.exe"; // Cyrillic e
        assert_eq!(safe_name(homograph), homograph);
        assert!(!is_storable("application/octet-stream", homograph));

        let raw = multipart(&[attachment("application/octet-stream", homograph, b"MZ")]);
        assert!(collect(&raw, &caps()).expect("parse").is_empty());
    }

    #[test]
    fn long_names_are_capped_and_keep_their_extension() {
        let raw = format!("{}.pdf", "a".repeat(500));
        let name = safe_name(&raw);
        assert!(name.chars().count() <= MAX_NAME_CHARS);
        assert!(name.ends_with(".pdf"), "name: {name}");
        assert!(
            name.chars()
                .all(|c| c == 'a' || c == '.' || c == 'p' || c == 'd' || c == 'f')
        );

        let unicode = format!("{}.pdf", "ü".repeat(500));
        let name = safe_name(&unicode);
        assert!(name.chars().count() <= MAX_NAME_CHARS);
        assert!(name.ends_with(".pdf"));
    }

    #[test]
    fn malformed_messages_do_not_panic() {
        let inputs: &[&[u8]] = &[
            b"not a mail at all",
            b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\
              Content-Disposition: attachment; filename=\"a.txt\r\n\r\nbody",
            b"\x00\xff\xfe binary garbage",
        ];
        for raw in inputs {
            let outcome = std::panic::catch_unwind(|| collect(raw, &caps()));
            assert!(outcome.is_ok(), "collect panicked for {raw:?}");
        }
    }
}
