//! Opt-in destructive IMAP mutation test.
//!
//! **This test mutates a real mailbox.** It copies a message, flags the copy
//! `\Deleted`, runs a targeted `UID EXPUNGE`, then moves the original to a
//! second folder and back. Run it only against a disposable account/mailbox.
//!
//! It is ignored by default and additionally requires
//! `KRANTZ_IMAP_DESTRUCTIVE=1`:
//!
//! ```text
//! KRANTZ_IMAP_HOST=imap.example.org
//! KRANTZ_IMAP_PORT=993            # default 993
//! KRANTZ_IMAP_TLS=implicit        # or: starttls
//! KRANTZ_IMAP_USER=me@example.org
//! KRANTZ_IMAP_PASS=...
//! KRANTZ_IMAP_SOURCE_FOLDER=INBOX
//! KRANTZ_IMAP_DEST_FOLDER=KrantzTest
//! KRANTZ_IMAP_DESTRUCTIVE=1
//! ```
//!
//! ```sh
//! cargo test --test imap_mutation_integration -- --ignored --nocapture
//! ```
//!
//! The destination folder must exist and the server must advertise UIDPLUS
//! (the test refuses to run a global EXPUNGE otherwise).

use std::env;

use krantz::config::{AccountConfig, TlsMode};
use krantz::extract;
use krantz::imapx::{ImapSession, MailSource};

fn env_or(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name} to run this destructive test"))
}

fn account() -> AccountConfig {
    let tls = match env_or("KRANTZ_IMAP_TLS").as_str() {
        "implicit" => TlsMode::Implicit,
        "starttls" => TlsMode::Starttls,
        other => panic!("KRANTZ_IMAP_TLS must be implicit or starttls, got {other:?}"),
    };
    let port: u16 = env::var("KRANTZ_IMAP_PORT")
        .unwrap_or_else(|_| "993".into())
        .parse()
        .expect("KRANTZ_IMAP_PORT is not a number");
    AccountConfig {
        host: env_or("KRANTZ_IMAP_HOST"),
        port,
        tls,
        username: env_or("KRANTZ_IMAP_USER"),
        password: None,
        password_cmd: vec![],
        watch: vec![],
        trash_folder: "Trash".into(),
        max_message_bytes: 4 * 1024 * 1024,
        smime: None,
    }
}

#[test]
#[ignore = "destructive: copies, expunges, and moves a real message"]
fn copy_expunge_and_move_round_trip() {
    if env::var("KRANTZ_IMAP_DESTRUCTIVE").as_deref() != Ok("1") {
        eprintln!("set KRANTZ_IMAP_DESTRUCTIVE=1 to run this destructive test");
        return;
    }
    let source = env_or("KRANTZ_IMAP_SOURCE_FOLDER");
    let dest = env_or("KRANTZ_IMAP_DEST_FOLDER");
    assert_ne!(source, dest, "source and destination must differ");

    let acct = account();
    let password = env_or("KRANTZ_IMAP_PASS");
    let mut mail = ImapSession::connect(&acct, &password).expect("connect");
    assert!(
        mail.caps().uidplus,
        "UIDPLUS is required for the targeted expunge step"
    );

    mail.select(&source).expect("select source");
    let uids = mail.search_new(0).expect("list source uids");
    let &uid = uids
        .last()
        .unwrap_or_else(|| panic!("source folder {source:?} is empty"));
    let raw = mail
        .fetch(uid, acct.max_message_bytes)
        .expect("fetch source message");
    let message_id = extract::extract(&raw, 1024 * 1024)
        .expect("extract source message")
        .message_id;

    // Copy, then delete + expunge only the copy in the destination.
    mail.copy_uid(uid, &dest).expect("copy to destination");
    mail.select(&dest).expect("select destination");
    let copy_uid = mail
        .find_uid_by_message_id(&dest, &message_id)
        .expect("find copy")
        .expect("copy is present in the destination");
    mail.store_flag(copy_uid, "\\Deleted", true)
        .expect("flag the copy deleted");
    mail.expunge_uid(copy_uid)
        .expect("targeted expunge of the copy");

    // Move the original to the destination and back.
    mail.select(&source).expect("re-select source");
    mail.move_uid(uid, &dest)
        .expect("move original to destination");
    let moved_uid = mail
        .find_uid_by_message_id(&dest, &message_id)
        .expect("find moved message")
        .expect("moved message is in the destination");
    mail.select(&dest).expect("select destination for undo");
    mail.move_uid(moved_uid, &source)
        .expect("move the message back to the source");

    eprintln!(
        "copy/expunge/move round trip completed for message {message_id} \
         ({source} <-> {dest})"
    );
}
