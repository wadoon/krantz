//! Attachment selection and bounded in-memory bytes (design §6).
//!
//! This module only reads a raw RFC 822 message and returns storable
//! attachments. It never writes, executes, renders, or fetches anything.

pub mod collect;
pub mod text;

pub use collect::{
    AttachmentCaps, AttachmentData, MAX_NAME_CHARS, collect, is_storable, safe_name,
};
pub use text::{TextExtract, extract_docx, extract_odt, extract_text};
