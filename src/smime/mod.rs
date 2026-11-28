//! S/MIME envelope detection and, later, decryption and verification.
//!
//! Detection only looks at the raw top-level headers; it never parses the
//! body or touches key material.

mod detect;

pub use detect::{Envelope, detect};
