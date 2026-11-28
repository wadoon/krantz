//! S/MIME envelope detection, the NSS identity bridge, and, later,
//! decryption and verification.
//!
//! Detection only looks at the raw top-level headers; it never parses the
//! body. The NSS bridge touches key material only inside a transient `0600`
//! directory owned by the caller.

mod detect;
mod nss;
mod openssl;

pub use detect::{Envelope, detect};
pub use nss::{
    NssIdentity, clear_identity_cache, expand_path, export_identity_pem, resolve_identity,
    tool_version, trusted_ca_bundle,
};
pub use openssl::{VerifyOutput, decrypt, verify};

#[cfg(test)]
pub(crate) use nss::{cache_entries_for_test, seed_cache_for_test};

#[cfg(test)]
pub(crate) mod test_support {
    //! Test-only helpers shared by the S/MIME modules.

    use std::sync::{Mutex, MutexGuard};

    /// Serializes tests that create executable fake tools.
    static FAKE_TOOL_LOCK: Mutex<()> = Mutex::new(());

    /// Hold this for the whole test that writes executable fake tools.
    ///
    /// A `fork` in a parallel test can inherit another test's writable script
    /// descriptor and make the next `exec` fail with `ETXTBSY`, so script
    /// creation and tool spawning must never overlap.
    pub(crate) fn lock_fake_tools() -> MutexGuard<'static, ()> {
        FAKE_TOOL_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
