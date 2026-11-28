//! IMAP access behind the [`MailSource`] trait (brief task 12, spec §10).
//!
//! One process, one thread: [`ImapSession`] is blocking and owns one
//! connection per account. The trait is the only mailbox interface for the
//! pipeline; no global `EXPUNGE` is ever issued.
//!
//! Produced interface for the later tasks (daemon, actions): not read by the
//! binary yet.
#![allow(dead_code)]

pub mod caps;
pub mod client;

pub use caps::{Capabilities, parse_capabilities};
pub use client::ImapSession;

/// The only mailbox interface (brief task 12).
///
/// All operations are UID-scoped and run on the account's single session.
/// `expunge_uid` requires the `UIDPLUS` capability and errors otherwise —
/// a global `EXPUNGE` is never issued.
pub trait MailSource {
    /// All mailbox names, in server order (IMAP `LIST`).
    fn list(&mut self) -> anyhow::Result<Vec<String>>;

    /// Select `folder` (IMAP `SELECT`); returns its UIDVALIDITY.
    fn select(&mut self, folder: &str) -> anyhow::Result<u32>;

    /// UIDs in the selected folder strictly greater than `last_uid`
    /// (`UID SEARCH {last_uid + 1}:*`).
    fn search_new(&mut self, last_uid: u32) -> anyhow::Result<Vec<u32>>;

    /// UIDs in the selected folder with internal date within the last
    /// `days` days (`UID SEARCH SINCE <date>`).
    fn search_since(&mut self, days: u32) -> anyhow::Result<Vec<u32>>;

    /// The full raw body of `uid` (`UID FETCH (BODY.PEEK[])`); errors when
    /// the message exceeds `max_bytes` (checked via `RFC822.SIZE` first).
    fn fetch(&mut self, uid: u32, max_bytes: usize) -> anyhow::Result<Vec<u8>>;

    /// Move `uid` to `dest`: `UID MOVE` when the server advertises `MOVE`,
    /// otherwise copy + store `\Deleted` + targeted `UID EXPUNGE`.
    fn move_uid(&mut self, uid: u32, dest: &str) -> anyhow::Result<()>;

    /// Copy `uid` to `dest` (`UID COPY`); the original stays put.
    fn copy_uid(&mut self, uid: u32, dest: &str) -> anyhow::Result<()>;

    /// Add or remove `flag` on `uid` (`UID STORE +/-FLAGS`).
    fn store_flag(&mut self, uid: u32, flag: &str, add: bool) -> anyhow::Result<()>;

    /// Permanently remove `uid` (`UID EXPUNGE`, UIDPLUS only).
    fn expunge_uid(&mut self, uid: u32) -> anyhow::Result<()>;

    /// Whether `folder` contains a message with this `Message-ID` (selects
    /// the target folder, restores the previous selection).
    fn contains(&mut self, folder: &str, message_id: &str) -> anyhow::Result<bool>;

    /// The newest (highest) UID in `folder` whose `Message-ID` header
    /// matches (`UID SEARCH HEADER Message-ID`); selects the folder and
    /// restores the previous selection.
    fn find_uid_by_message_id(
        &mut self,
        folder: &str,
        message_id: &str,
    ) -> anyhow::Result<Option<u32>>;

    /// The capabilities cached at connect time.
    fn caps(&self) -> Capabilities;
}
