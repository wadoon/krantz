//! S/MIME envelope detection, the NSS identity bridge, and, later,
//! decryption and verification.
//!
//! Detection only looks at the raw top-level headers; it never parses the
//! body. The NSS bridge touches key material only inside a transient `0600`
//! directory owned by the caller.

mod detect;
mod nss;

pub use detect::{Envelope, detect};
pub use nss::{
    NssIdentity, clear_identity_cache, expand_path, export_identity_pem, resolve_identity,
    tool_version, trusted_ca_bundle,
};
#[cfg(test)]
pub(crate) use nss::{cache_entries_for_test, seed_cache_for_test};
