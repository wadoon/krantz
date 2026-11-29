//! In-process attachment text extraction (design §6).
//!
//! Text, Markdown, CSV and HTML are decoded in memory; DOCX and ODT are
//! opened as zip archives and only the relevant XML entry is read, within an
//! uncompressed-size cap. PDF text is delegated to the bounded `pdftotext`
//! child in [`super::pdf`]. Nothing is extracted to disk and malformed input
//! is reported as an error, never a panic.

use std::io::{Cursor, Read};

use anyhow::{Result, anyhow};
use roxmltree::{Document, Node};
use zip::result::ZipError;

use crate::config::JournalConfig;
use crate::journal::attach::{AttachmentData, pdf_text};

/// HTML → text conversion width, in characters.
const HTML_WIDTH: usize = 80;

/// DOCX archive entry holding the document body.
const DOCX_ENTRY: &str = "word/document.xml";
/// ODT archive entry holding the document body.
const ODT_ENTRY: &str = "content.xml";

const WORD_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const WORD_STRICT_NS: &str = "http://purl.oclc.org/ooxml/wordprocessingml/main";
const TEXT_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:text:1.0";

/// Upper bound for one `<text:s text:c="…">` run, so a tiny XML entry cannot
/// ask for an unbounded string.
const MAX_SPACE_RUN: usize = 4096;

/// Maximum element nesting the text walkers descend into. Real DOCX/ODT
/// documents are far shallower; the limit keeps hostile XML from overflowing
/// the stack.
const MAX_XML_DEPTH: usize = 256;

/// Hard ceiling for one decompressed DOCX/ODT XML entry. This is independent
/// of `max_extract_chars` so a small output cap still yields the first
/// characters instead of refusing the archive, while a zip bomb cannot
/// allocate without bound.
const MAX_ZIP_ENTRY_BYTES: usize = 8 * 1024 * 1024;

/// Outcome of one attachment extraction attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextExtract {
    pub text: Option<String>,
    pub extractor: String,
    pub error: Option<String>,
}

/// Extract text from `a` for the journal model and sidecar.
///
/// Unsupported MIME types are not an error: they yield `text: None` and no
/// error. A supported type that cannot be decoded yields an error message
/// instead of text. The returned text is capped at `cfg.max_extract_chars`;
/// DOCX/ODT entries additionally use an internal decompressed-size ceiling.
pub fn extract_text(a: &AttachmentData, cfg: &JournalConfig) -> TextExtract {
    let mime = mime_base(&a.mime);
    let (extractor, extracted) = match mime.as_str() {
        "text/plain" | "text/markdown" | "text/x-markdown" | "text/csv" => {
            ("text", Ok(String::from_utf8_lossy(&a.bytes).into_owned()))
        }
        "text/html" | "application/xhtml+xml" => ("html", html_text(&a.bytes)),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document" => (
            "docx",
            extract_docx_bounded(&a.bytes, MAX_ZIP_ENTRY_BYTES, cfg.max_extract_chars),
        ),
        "application/vnd.oasis.opendocument.text" => (
            "odt",
            extract_odt_bounded(&a.bytes, MAX_ZIP_ENTRY_BYTES, cfg.max_extract_chars),
        ),
        "application/pdf" => ("pdf", pdf_text(&a.bytes, cfg)),
        _ => {
            return TextExtract {
                text: None,
                extractor: String::new(),
                error: None,
            };
        }
    };

    match extracted {
        Ok(text) => TextExtract {
            text: Some(cap_chars(text, cfg.max_extract_chars)),
            extractor: extractor.to_string(),
            error: None,
        },
        Err(err) => TextExtract {
            text: None,
            extractor: extractor.to_string(),
            error: Some(format!("{err:#}")),
        },
    }
}

/// Extract text from the `word/document.xml` entry of a DOCX archive.
///
/// `max` is both the uncompressed entry cap and the output character budget
/// when called directly. Paragraph ends become newlines, `w:tab` a tab and
/// `w:br`/`w:cr` a newline; only `w:t` contributes text.
pub fn extract_docx(bytes: &[u8], max: usize) -> Result<String> {
    extract_docx_bounded(bytes, max, max)
}

fn extract_docx_bounded(bytes: &[u8], zip_max: usize, char_budget: usize) -> Result<String> {
    let xml = read_zip_entry(bytes, DOCX_ENTRY, zip_max)?;
    let xml =
        std::str::from_utf8(&xml).map_err(|err| anyhow!("{DOCX_ENTRY} is not UTF-8: {err}"))?;
    let doc = Document::parse(xml)
        .map_err(|err| anyhow!("{DOCX_ENTRY} is not well-formed XML: {err}"))?;

    let mut out = BoundedText::new(char_budget);
    walk_docx(doc.root(), &mut out, 0)?;
    Ok(out.finish())
}

/// Extract text from the `content.xml` entry of an ODT archive.
///
/// `max` is both the uncompressed entry cap and the output character budget
/// when called directly. Paragraph and heading ends become newlines; nested
/// spans and links are flattened.
pub fn extract_odt(bytes: &[u8], max: usize) -> Result<String> {
    extract_odt_bounded(bytes, max, max)
}

fn extract_odt_bounded(bytes: &[u8], zip_max: usize, char_budget: usize) -> Result<String> {
    let xml = read_zip_entry(bytes, ODT_ENTRY, zip_max)?;
    let xml =
        std::str::from_utf8(&xml).map_err(|err| anyhow!("{ODT_ENTRY} is not UTF-8: {err}"))?;
    let doc =
        Document::parse(xml).map_err(|err| anyhow!("{ODT_ENTRY} is not well-formed XML: {err}"))?;

    let mut out = BoundedText::new(char_budget);
    walk_odt(doc.root(), &mut out, 0)?;
    Ok(out.finish())
}

/// A UTF-8 string that never grows past a character budget.
struct BoundedText {
    text: String,
    max_chars: usize,
    chars: usize,
}

impl BoundedText {
    fn new(max_chars: usize) -> Self {
        BoundedText {
            text: String::new(),
            max_chars,
            chars: 0,
        }
    }

    fn is_full(&self) -> bool {
        self.chars >= self.max_chars
    }

    fn push(&mut self, c: char) {
        if self.is_full() {
            return;
        }
        self.text.push(c);
        self.chars += 1;
    }

    fn push_str(&mut self, value: &str) {
        let remaining = self.max_chars.saturating_sub(self.chars);
        if remaining == 0 {
            return;
        }
        let end = value
            .char_indices()
            .nth(remaining)
            .map_or(value.len(), |(index, _)| index);
        let chunk = &value[..end];
        self.text.push_str(chunk);
        self.chars += chunk.chars().count();
    }

    fn finish(mut self) -> String {
        let trimmed = self.text.trim_end().len();
        self.text.truncate(trimmed);
        self.text
    }
}

fn mime_base(mime: &str) -> String {
    mime.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn html_text(bytes: &[u8]) -> Result<String> {
    html2text::from_read(bytes, HTML_WIDTH).map_err(|err| anyhow!("HTML conversion failed: {err}"))
}

/// Truncate `text` to at most `max` characters on a UTF-8 boundary.
pub(crate) fn cap_chars(mut text: String, max: usize) -> String {
    let end = text
        .char_indices()
        .nth(max)
        .map_or(text.len(), |(index, _)| index);
    text.truncate(end);
    text
}

/// Read one zip entry after checking its declared uncompressed size.
fn read_zip_entry(bytes: &[u8], name: &str, max: usize) -> Result<Vec<u8>> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| anyhow!("{name}: not a readable zip archive: {err}"))?;
    let entry = archive.by_name(name).map_err(|err| match err {
        ZipError::FileNotFound => anyhow!("{name}: zip entry missing"),
        ZipError::UnsupportedArchive(message) => {
            anyhow!("{name}: zip entry uses unsupported archive features: {message}")
        }
        ZipError::CompressionMethodNotSupported(method) => {
            anyhow!("{name}: zip entry uses unsupported compression method {method}")
        }
        ZipError::InvalidArchive(message) => {
            anyhow!("{name}: zip entry has an invalid archive header: {message}")
        }
        other => anyhow!("{name}: zip entry could not be opened: {other}"),
    })?;

    let declared = entry.size();
    if declared > max as u64 {
        return Err(anyhow!(
            "{name}: uncompressed {declared} bytes over the {max} byte cap"
        ));
    }

    // The header is advisory; never reserve more than a small working buffer.
    let mut data = Vec::with_capacity(declared.min(64 * 1024) as usize);
    entry
        .take(max as u64)
        .read_to_end(&mut data)
        .map_err(|err| anyhow!("{name}: zip entry could not be read: {err}"))?;
    if data.len() != declared as usize {
        return Err(anyhow!(
            "{name}: zip entry truncated or size mismatch; expected {declared} bytes, read {}",
            data.len()
        ));
    }
    Ok(data)
}

fn walk_docx(node: Node<'_, '_>, out: &mut BoundedText, depth: usize) -> Result<()> {
    if depth > MAX_XML_DEPTH {
        return Err(anyhow!("XML nesting deeper than {MAX_XML_DEPTH} elements"));
    }
    if out.is_full() {
        return Ok(());
    }
    for child in node.children() {
        if out.is_full() {
            return Ok(());
        }
        if child.is_element() {
            if is_word(child, "t") {
                if let Some(text) = child.text() {
                    out.push_str(text);
                }
                continue;
            }
            // `w:tab` is content only inside a run; `w:pPr/w:tabs/w:tab`
            // defines tab stops and must not emit a tab character.
            if is_word(child, "tab") && in_word_run(child) {
                out.push('\t');
                continue;
            }
            if is_word(child, "br") || is_word(child, "cr") {
                out.push('\n');
                continue;
            }
        }
        walk_docx(child, out, depth + 1)?;
    }
    if node.is_element() && is_word(node, "p") {
        out.push('\n');
    }
    Ok(())
}

fn in_word_run(node: Node<'_, '_>) -> bool {
    node.ancestors().any(|ancestor| is_word(ancestor, "r"))
}

fn is_word(node: Node<'_, '_>, local: &str) -> bool {
    let tag = node.tag_name();
    tag.name() == local && matches!(tag.namespace(), Some(WORD_NS | WORD_STRICT_NS))
}

fn walk_odt(node: Node<'_, '_>, out: &mut BoundedText, depth: usize) -> Result<()> {
    if depth > MAX_XML_DEPTH {
        return Err(anyhow!("XML nesting deeper than {MAX_XML_DEPTH} elements"));
    }
    if out.is_full() {
        return Ok(());
    }
    for child in node.children() {
        if out.is_full() {
            return Ok(());
        }
        if child.is_element() && (is_text(child, "p") || is_text(child, "h")) {
            collect_odt_text(child, out, depth + 1)?;
            out.push('\n');
        } else {
            walk_odt(child, out, depth + 1)?;
        }
    }
    Ok(())
}

fn collect_odt_text(node: Node<'_, '_>, out: &mut BoundedText, depth: usize) -> Result<()> {
    if depth > MAX_XML_DEPTH {
        return Err(anyhow!("XML nesting deeper than {MAX_XML_DEPTH} elements"));
    }
    if out.is_full() {
        return Ok(());
    }
    for child in node.children() {
        if out.is_full() {
            return Ok(());
        }
        if child.is_text() {
            if let Some(text) = child.text() {
                out.push_str(text);
            }
            continue;
        }
        if !child.is_element() {
            continue;
        }
        if is_text(child, "s") {
            let count = child
                .attribute((TEXT_NS, "c"))
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(1)
                .min(MAX_SPACE_RUN);
            for _ in 0..count {
                if out.is_full() {
                    break;
                }
                out.push(' ');
            }
        } else if is_text(child, "tab") {
            out.push('\t');
        } else if is_text(child, "line-break") {
            out.push('\n');
        } else {
            collect_odt_text(child, out, depth + 1)?;
        }
    }
    Ok(())
}

fn is_text(node: Node<'_, '_>, local: &str) -> bool {
    let tag = node.tag_name();
    tag.name() == local && tag.namespace() == Some(TEXT_NS)
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};

    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    use super::*;
    use crate::journal::attach::AttachmentData;

    fn cfg(max_extract_chars: usize) -> JournalConfig {
        JournalConfig {
            max_extract_chars,
            ..JournalConfig::default()
        }
    }

    fn data(mime: &str, name: &str, bytes: &[u8]) -> AttachmentData {
        AttachmentData {
            name: name.to_string(),
            mime: mime.to_string(),
            size: bytes.len(),
            sha256: String::new(),
            bytes: bytes.to_vec(),
        }
    }

    fn zip_with(entries: &[(&str, &str)]) -> Vec<u8> {
        zip_with_method(entries, CompressionMethod::Deflated)
    }

    fn zip_stored(entries: &[(&str, &str)]) -> Vec<u8> {
        zip_with_method(entries, CompressionMethod::Stored)
    }

    fn zip_with_method(entries: &[(&str, &str)], method: CompressionMethod) -> Vec<u8> {
        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().compression_method(method);
        for (name, body) in entries {
            writer.start_file(*name, options).expect("start zip entry");
            writer.write_all(body.as_bytes()).expect("write zip entry");
        }
        writer.finish().expect("finish zip").into_inner()
    }

    fn docx_with(document_xml: &str) -> Vec<u8> {
        zip_with(&[("word/document.xml", document_xml)])
    }

    fn odt_with(content_xml: &str) -> Vec<u8> {
        zip_with(&[("content.xml", content_xml)])
    }

    const DOCX_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p><w:r><w:t>Hello</w:t></w:r><w:r><w:t xml:space="preserve"> world</w:t></w:r></w:p>
    <w:p><w:r><w:t>Second</w:t></w:r></w:p>
  </w:body>
</w:document>"#;

    const ODT_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-content
    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text>
    <text:h text:outline-level="1">Title</text:h>
    <text:p>Hello <text:span>world</text:span></text:p>
    <text:p>Second</text:p>
  </office:text></office:body>
</office:document-content>"#;

    const ODT_SPECIAL_XML: &str = r#"<office:document-content
    xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
    xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
  <office:body><office:text>
    <text:p>Alpha<text:s text:c="3"/>Beta<text:tab/>Gamma<text:line-break/>Delta<text:s/>Epsilon</text:p>
  </office:text></office:body>
</office:document-content>"#;

    const DOCX_TABS_XML: &str = r#"<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:pPr><w:tabs><w:tab w:val="left" w:pos="720"/></w:tabs></w:pPr>
      <w:r><w:t>Left</w:t><w:tab/><w:t>Right</w:t></w:r>
    </w:p>
  </w:body>
</w:document>"#;

    #[test]
    fn plain_markdown_and_csv_are_decoded_as_text() {
        for (mime, bytes, expected) in [
            (
                "text/plain",
                b"plain text\nsecond".as_slice(),
                "plain text\nsecond",
            ),
            (
                "text/markdown",
                b"# Title\n\nbody".as_slice(),
                "# Title\n\nbody",
            ),
            ("text/csv", b"a,b\n1,2".as_slice(), "a,b\n1,2"),
        ] {
            let got = extract_text(&data(mime, "file.txt", bytes), &cfg(1000));
            assert_eq!(got.text.as_deref(), Some(expected), "mime: {mime}");
            assert_eq!(got.extractor, "text", "mime: {mime}");
            assert_eq!(got.error, None, "mime: {mime}");
        }
    }

    #[test]
    fn html_is_converted_to_text_without_tags() {
        let html = b"<html><body><p>Hello <b>world</b>.</p><p>Second<br>line</p></body></html>";
        let got = extract_text(&data("text/html", "page.html", html), &cfg(1000));
        let text = got.text.expect("html text");
        // html2text keeps emphasis as Markdown (`**world**`); the tags are gone.
        assert!(text.contains("Hello **world**."), "text: {text:?}");
        assert!(text.contains("Second"), "text: {text:?}");
        assert!(!text.contains('<'), "text: {text:?}");
        assert_eq!(got.extractor, "html");
        assert_eq!(got.error, None);
    }

    #[test]
    fn docx_collects_runs_with_paragraph_breaks() {
        let bytes = docx_with(DOCX_XML);
        assert_eq!(
            extract_docx(&bytes, 10_000).expect("docx"),
            "Hello world\nSecond"
        );

        let got = extract_text(
            &data(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "report.docx",
                &bytes,
            ),
            &cfg(10_000),
        );
        assert_eq!(got.text.as_deref(), Some("Hello world\nSecond"));
        assert_eq!(got.extractor, "docx");
        assert_eq!(got.error, None);
    }

    #[test]
    fn odt_collects_paragraphs_and_headings() {
        let bytes = odt_with(ODT_XML);
        assert_eq!(
            extract_odt(&bytes, 10_000).expect("odt"),
            "Title\nHello world\nSecond"
        );

        let got = extract_text(
            &data(
                "application/vnd.oasis.opendocument.text",
                "notes.odt",
                &bytes,
            ),
            &cfg(10_000),
        );
        assert_eq!(got.text.as_deref(), Some("Title\nHello world\nSecond"));
        assert_eq!(got.extractor, "odt");
        assert_eq!(got.error, None);
    }

    #[test]
    fn odt_space_tab_and_line_break_elements_are_rendered() {
        assert_eq!(
            extract_odt(&odt_with(ODT_SPECIAL_XML), 10_000).expect("odt"),
            "Alpha   Beta\tGamma\nDelta Epsilon"
        );
    }

    #[test]
    fn docx_tab_inside_a_run_is_content_but_tab_stops_are_not() {
        assert_eq!(
            extract_docx(&docx_with(DOCX_TABS_XML), 10_000).expect("docx"),
            "Left\tRight"
        );
    }

    #[test]
    fn odt_space_runs_stop_at_the_output_budget() {
        let mut xml = String::from(
            r#"<office:document-content
                xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
              <office:body><office:text><text:p>start"#,
        );
        for _ in 0..10_000 {
            xml.push_str(r#"<text:s text:c="4096"/>"#);
        }
        xml.push_str("end</text:p></office:text></office:body></office:document-content>");

        let got = extract_text(
            &data(
                "application/vnd.oasis.opendocument.text",
                "spaces.odt",
                &odt_with(&xml),
            ),
            &cfg(1000),
        );
        let text = got.text.expect("odt text");
        assert_eq!(text, "start");
        assert!(text.chars().count() <= 1000);
        assert_eq!(got.error, None);
    }

    /// A zip whose central directory precedes the EOCD, whose local entry
    /// follows the EOCD (as its comment), and whose payload is empty even
    /// though the entry declares `declared` bytes. A reader reaches EOF
    /// before the declared size with a valid empty CRC.
    fn crafted_short_entry(declared: u32) -> Vec<u8> {
        const NAME: &[u8] = b"word/document.xml";
        let name_len = NAME.len() as u16;
        let central_size = 46u32 + u32::from(name_len);
        let local_size = 30 + u32::from(name_len);
        let local_offset = central_size + 22;
        let mut out = Vec::new();

        // Central directory at offset 0.
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc
        out.extend_from_slice(&declared.to_le_bytes()); // compressed
        out.extend_from_slice(&declared.to_le_bytes()); // uncompressed
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&local_offset.to_le_bytes());
        out.extend_from_slice(NAME);

        // EOCD immediately after the central directory; the local header is
        // its comment, so the EOCD record still ends exactly at EOF.
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&central_size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(local_size as u16).to_le_bytes());

        // Local header at `local_offset`, followed by no payload bytes.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&0u32.to_le_bytes()); // crc of empty payload
        out.extend_from_slice(&declared.to_le_bytes()); // compressed
        out.extend_from_slice(&declared.to_le_bytes()); // uncompressed
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(NAME);
        out
    }

    #[test]
    fn zip_entry_shorter_than_its_declared_size_is_refused() {
        let bytes = crafted_short_entry(1000);
        let err = extract_docx(&bytes, 10_000).expect_err("short entry");
        assert!(
            err.to_string().contains("truncated or size mismatch"),
            "error: {err}"
        );
    }

    #[test]
    fn corrupted_zip_entry_is_an_error_without_panicking() {
        let mut bytes = zip_stored(&[("word/document.xml", DOCX_XML)]);
        let marker = b"<w:document";
        let offset = bytes
            .windows(marker.len())
            .position(|window| window == marker)
            .expect("document payload");
        bytes[offset] = b'X';

        let err = extract_docx(&bytes, 10_000).expect_err("corrupt entry");
        let message = format!("{err:#}");
        assert!(
            message.contains("zip entry could not be read"),
            "error: {message}"
        );
    }

    #[test]
    fn missing_zip_entry_is_an_error() {
        let docx = zip_with(&[("word/styles.xml", "<styles/>")]);
        let err = extract_docx(&docx, 10_000).expect_err("missing entry");
        assert!(
            err.to_string().contains("zip entry missing"),
            "error: {err}"
        );
        let odt = zip_with(&[("styles.xml", "<styles/>")]);
        let err = extract_odt(&odt, 10_000).expect_err("missing entry");
        assert!(
            err.to_string().contains("zip entry missing"),
            "error: {err}"
        );
    }

    #[test]
    fn uncompressed_entry_over_the_cap_is_refused() {
        let bytes = docx_with(DOCX_XML);
        assert!(DOCX_XML.len() > 32);
        let err = extract_docx(&bytes, 32).expect_err("over cap");
        let message = err.to_string();
        assert!(message.contains("uncompressed"), "error: {message}");
        assert!(message.contains("cap"), "error: {message}");
        assert!(extract_odt(&odt_with(ODT_XML), 32).is_err());
    }

    #[test]
    fn truncated_archive_is_an_error_without_panicking() {
        let bytes = docx_with(DOCX_XML);
        let truncated = &bytes[..bytes.len() / 2];
        assert!(extract_docx(truncated, 10_000).is_err());
        let err = extract_docx(b"not a zip archive", 10_000).expect_err("garbage archive");
        assert!(
            err.to_string().contains("not a readable zip archive"),
            "error: {err}"
        );
    }

    #[test]
    fn deeply_nested_xml_is_refused_without_panicking() {
        let depth = MAX_XML_DEPTH + 2;
        let mut docx = format!("<w:document xmlns:w=\"{WORD_NS}\">");
        docx.push_str(&"<w:p>".repeat(depth));
        docx.push_str("<w:r><w:t>deep</w:t></w:r>");
        docx.push_str(&"</w:p>".repeat(depth));
        docx.push_str("</w:document>");
        let outcome = std::panic::catch_unwind(|| extract_docx(&docx_with(&docx), 100_000));
        assert!(outcome.is_ok(), "docx walker panicked");
        assert!(outcome.expect("no panic").is_err());

        let mut odt = format!(
            "<office:document-content xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
             xmlns:text=\"{TEXT_NS}\"><office:body><office:text>"
        );
        odt.push_str(&"<text:p>".repeat(depth));
        odt.push_str("deep");
        odt.push_str(&"</text:p>".repeat(depth));
        odt.push_str("</office:text></office:body></office:document-content>");
        let outcome = std::panic::catch_unwind(|| extract_odt(&odt_with(&odt), 100_000));
        assert!(outcome.is_ok(), "odt walker panicked");
        assert!(outcome.expect("no panic").is_err());
    }

    #[test]
    fn malformed_docx_xml_is_an_error_without_panicking() {
        for xml in ["<w:document>", "not xml at all", ""] {
            let bytes = docx_with(xml);
            let outcome = std::panic::catch_unwind(|| extract_docx(&bytes, 10_000));
            assert!(outcome.is_ok(), "panicked for {xml:?}");
            assert!(outcome.expect("no panic").is_err(), "accepted {xml:?}");
        }
    }

    #[test]
    fn non_utf8_text_is_replaced_not_refused() {
        let got = extract_text(&data("text/plain", "raw.txt", b"ok \xff text"), &cfg(1000));
        assert_eq!(got.text.as_deref(), Some("ok \u{fffd} text"));
        assert_eq!(got.error, None);
    }

    #[test]
    fn text_is_capped_on_char_boundaries() {
        let got = extract_text(&data("text/plain", "long.txt", b"abcdefgh"), &cfg(5));
        assert_eq!(got.text.as_deref(), Some("abcde"));
        assert_eq!(got.error, None);

        let got = extract_text(
            &data("text/plain", "unicode.txt", "äöüßxy".as_bytes()),
            &cfg(3),
        );
        assert_eq!(got.text.as_deref(), Some("äöü"));
        assert_eq!(got.error, None);

        let got = extract_text(&data("text/html", "page.html", b"<p>abcdefgh</p>"), &cfg(4));
        assert_eq!(got.text.as_deref(), Some("abcd"));

        // A tiny output cap must not be mistaken for the archive-entry cap.
        let got = extract_text(
            &data(
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                "report.docx",
                &docx_with(DOCX_XML),
            ),
            &cfg(5),
        );
        assert_eq!(got.text.as_deref(), Some("Hello"));
        assert_eq!(got.error, None);
    }

    #[test]
    fn unsupported_type_yields_none_without_error() {
        for mime in ["image/png", "application/zip", "application/octet-stream"] {
            let got = extract_text(&data(mime, "file.bin", b"\x00\x01"), &cfg(1000));
            assert_eq!(got.text, None, "mime: {mime}");
            assert_eq!(got.error, None, "mime: {mime}");
            assert_eq!(got.extractor, "", "mime: {mime}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn pdf_text_uses_the_configured_pdftotext() {
        // `cat` stands in for `pdftotext`: it ignores `- -` and copies stdin.
        // An absolute path also proves the configured binary is used.
        let config = JournalConfig {
            pdftotext: "/bin/cat".to_string(),
            ..cfg(1000)
        };
        let got = extract_text(
            &data("application/pdf", "report.pdf", b"%PDF-1.7 fake body"),
            &config,
        );
        assert_eq!(got.text.as_deref(), Some("%PDF-1.7 fake body"));
        assert_eq!(got.extractor, "pdf");
        assert_eq!(got.error, None);
    }

    #[cfg(unix)]
    #[test]
    fn missing_pdftotext_keeps_text_none_and_records_the_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let tool = dir.path().join("absent-pdftotext");
        let config = JournalConfig {
            pdftotext: tool.display().to_string(),
            ..cfg(1000)
        };
        let got = extract_text(
            &data("application/pdf", "report.pdf", b"%PDF-1.7 fake body"),
            &config,
        );
        assert_eq!(got.text, None);
        assert_eq!(got.extractor, "pdf");
        let error = got.error.expect("pdf error");
        assert!(error.contains("absent-pdftotext"), "error: {error}");
        assert!(!error.contains("fake body"), "error: {error}");
    }

    #[test]
    fn mime_parameters_and_case_are_ignored() {
        let got = extract_text(
            &data("Text/Plain; charset=utf-8", "notes.txt", b"body"),
            &cfg(1000),
        );
        assert_eq!(got.text.as_deref(), Some("body"));
        assert_eq!(got.extractor, "text");
        assert_eq!(got.error, None);
    }

    #[test]
    fn empty_text_is_an_empty_success() {
        let got = extract_text(&data("text/plain", "empty.txt", b""), &cfg(1000));
        assert_eq!(got.text.as_deref(), Some(""));
        assert_eq!(got.error, None);
    }
}
