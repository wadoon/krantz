//! Bounded top-level S/MIME envelope detection.
//!
//! The scan reads at most the first [`MAX_HEADER_SCAN`] bytes, finds the
//! header/body separator, unfolds the top-level `Content-Type` header, and
//! classifies it. It never allocates in proportion to the body and never
//! panics on malformed input.

/// At most this many bytes are inspected, matching design §3's 64 KiB bound.
const MAX_HEADER_SCAN: usize = 64 * 1024;

/// The S/MIME shape of a raw message, or [`Envelope::None`] for everything
/// else (including PGP `multipart/encrypted` and malformed input).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Envelope {
    /// No S/MIME envelope detected.
    None,
    /// `application/pkcs7-mime` carrying `smime-type=enveloped-data`.
    Enveloped,
    /// `multipart/signed`, or `application/pkcs7-mime` carrying
    /// `smime-type=signed-data`.
    Signed,
}

/// Classify the S/MIME envelope of a raw RFC 822 message.
pub fn detect(raw: &[u8]) -> Envelope {
    let headers = header_region(raw);
    let mut pos = 0;
    while pos < headers.len() {
        let (line, next) = next_line(headers, pos);
        pos = next;
        // A continuation line belongs to the preceding header; only a line
        // that starts with a field name can begin the top-level Content-Type.
        if line.first().is_some_and(u8::is_ascii_whitespace) {
            continue;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if !line[..colon].eq_ignore_ascii_case(b"Content-Type") {
            continue;
        }

        let mut value = trim_ascii(&line[colon + 1..]).to_vec();
        while pos < headers.len() {
            let (continuation, after) = next_line(headers, pos);
            if !continuation.first().is_some_and(u8::is_ascii_whitespace) {
                break;
            }
            value.push(b' ');
            value.extend_from_slice(trim_ascii(continuation));
            pos = after;
        }
        return classify(&String::from_utf8_lossy(&value));
    }
    Envelope::None
}

/// The header block, capped at [`MAX_HEADER_SCAN`] bytes. When no separator is
/// present (truncated input) the whole bounded window is treated as headers:
/// tolerant, still bounded, and unable to panic.
fn header_region(raw: &[u8]) -> &[u8] {
    let window = &raw[..raw.len().min(MAX_HEADER_SCAN)];
    let crlf = window.windows(4).position(|w| w == b"\r\n\r\n");
    let lf = window.windows(2).position(|w| w == b"\n\n");
    let end = match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    match end {
        Some(end) => &window[..end],
        None => window,
    }
}

/// One header line (without `\r\n`) and the offset just past its newline.
fn next_line(bytes: &[u8], start: usize) -> (&[u8], usize) {
    let end = bytes[start..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(bytes.len(), |offset| start + offset);
    let line = &bytes[start..end];
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    (line, end.saturating_add(1))
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Classify an unfolded, trimmed top-level `Content-Type` value.
fn classify(value: &str) -> Envelope {
    let mut params = value.split(';');
    let media_type = params.next().unwrap_or_default().trim();
    if media_type.eq_ignore_ascii_case("multipart/signed") {
        return Envelope::Signed;
    }
    if !(media_type.eq_ignore_ascii_case("application/pkcs7-mime")
        || media_type.eq_ignore_ascii_case("application/x-pkcs7-mime"))
    {
        // That includes multipart/encrypted (PGP), text/*, and garbage.
        return Envelope::None;
    }

    let mut smime_type = None;
    for param in params {
        let Some((key, value)) = param.split_once('=') else {
            continue;
        };
        if key.trim().eq_ignore_ascii_case("smime-type") {
            smime_type = Some(unquote(value.trim()));
        }
    }
    match smime_type {
        // RFC 8551 allows omitting smime-type; enveloped-data is the default.
        None => Envelope::Enveloped,
        Some(kind) if kind.eq_ignore_ascii_case("enveloped-data") => Envelope::Enveloped,
        Some(kind) if kind.eq_ignore_ascii_case("signed-data") => Envelope::Signed,
        Some(_) => Envelope::None,
    }
}

fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: &[u8] = include_bytes!("../../testdata/smime/plain.eml");
    const ENVELOPED: &[u8] = include_bytes!("../../testdata/smime/enveloped.eml");
    const OPAQUE_SIGNED: &[u8] = include_bytes!("../../testdata/smime/opaque-signed.eml");
    const SIGNED: &[u8] = include_bytes!("../../testdata/smime/signed.eml");

    #[test]
    fn plain_message_is_none() {
        assert_eq!(detect(PLAIN), Envelope::None);
    }

    #[test]
    fn enveloped_is_detected() {
        assert_eq!(detect(ENVELOPED), Envelope::Enveloped);
    }

    #[test]
    fn multipart_signed_is_detected() {
        assert_eq!(detect(SIGNED), Envelope::Signed);
    }

    #[test]
    fn opaque_signed_data_is_detected() {
        assert_eq!(detect(OPAQUE_SIGNED), Envelope::Signed);
    }

    #[test]
    fn folded_content_type_is_detected() {
        let raw = b"From: alice@example.org\r\n\
                    Subject: folded\r\n\
                    Content-Type: application/pkcs7-mime;\r\n\
                    \tsmime-type=enveloped-data;\r\n\
                    \tname=\"smime.p7m\"\r\n\
                    \r\n\
                    body\r\n";
        assert_eq!(detect(raw), Envelope::Enveloped);
    }

    #[test]
    fn malformed_header_is_none_not_panic() {
        let cases: &[&[u8]] = &[
            b"",
            b"\r\n\r\n",
            b"Content-Type multipart/signed\r\n\r\n",
            b"Content-Type: \xff\xfe\x00garbage\r\n\r\n",
            b"\x00\x01\x02\x03 truncated garbage",
            b"Content-Type: application/pkcs7-mime; smime-type=\r\n\r\n",
            &[0xff; 512],
        ];
        for raw in cases {
            assert_eq!(detect(raw), Envelope::None, "input {raw:?}");
        }
    }

    #[test]
    fn content_type_is_case_insensitive() {
        let raw = b"content-TYPE: APPLICATION/PKCS7-MIME; SMIME-TYPE=SIGNED-DATA\r\n\r\n";
        assert_eq!(detect(raw), Envelope::Signed);
    }

    #[test]
    fn multipart_encrypted_is_none() {
        // PGP encryption is out of scope and must not enter the S/MIME path.
        let raw = b"Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; \
                    boundary=\"x\"\r\n\r\n--x\r\n";
        assert_eq!(detect(raw), Envelope::None);
    }

    #[test]
    fn pkcs7_mime_without_smime_type_is_enveloped() {
        let raw = b"Content-Type: application/pkcs7-mime\r\n\r\n";
        assert_eq!(detect(raw), Envelope::Enveloped);
    }

    #[test]
    fn content_type_beyond_scan_window_is_ignored() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"X-Padding: ");
        raw.resize(MAX_HEADER_SCAN + 1024, b'a');
        raw.extend_from_slice(b"\r\nContent-Type: multipart/signed\r\n\r\n");
        assert_eq!(detect(&raw), Envelope::None);
    }
}
