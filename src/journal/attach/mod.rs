//! Attachment selection and bounded in-memory bytes (design §6).
//!
//! Collection only reads a raw RFC 822 message and returns storable
//! attachments. PDF text extraction is the one exception to pure in-process
//! work: it runs the configured `pdftotext` through the bounded child runner,
//! with stdin/stdout only, no shell and no temp path.

pub mod collect;
pub mod pdf;
pub mod store;
pub mod text;

pub use collect::{
    AttachmentCaps, AttachmentData, MAX_NAME_CHARS, collect, is_storable, safe_name,
};
pub use pdf::pdf_text;
pub use store::{
    AttachmentSource, FiledVersion, file_attachment, normalize_doc_stem, stage_unfiled,
};
pub use text::{TextExtract, extract_docx, extract_odt, extract_text};
