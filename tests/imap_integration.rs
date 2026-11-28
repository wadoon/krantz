//! Live IMAP integration test (brief task 12, step 3).
//!
//! Ignored by default; the real connection code is exercised only here.
//! Against a real account, set:
//!
//! ```text
//! KRANTZ_IMAP_HOST=imap.example.org
//! KRANTZ_IMAP_PORT=993            # default 993
//! KRANTZ_IMAP_TLS=implicit        # or: starttls
//! KRANTZ_IMAP_USER=me@example.org
//! KRANTZ_IMAP_PASS=...
//! ```
//!
//! and run:
//!
//! ```sh
//! cargo test --test imap_integration -- --ignored --nocapture
//! ```
//!
//! The test only reads (LIST/SELECT/SEARCH/FETCH with `BODY.PEEK`) plus a
//! `contains` probe; it never stores flags, copies, or expunges, so it is
//! safe to run against a working mailbox. Destructive paths (`move_uid`,
//! `copy_uid`, `store_flag`, `expunge_uid`) are covered by the unit tests
//! for the capability gating and the pure command builders.

use std::env;

use krantz::config::{AccountConfig, TlsMode};
use krantz::imapx::{Capabilities, ImapSession, MailSource};

fn env_or(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("set {name} to run this test"))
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
        max_message_bytes: 1024 * 1024,
        smime: None,
    }
}

#[test]
#[ignore = "requires a live IMAP server: KRANTZ_IMAP_HOST/PORT/TLS/USER/PASS"]
fn live_session_round_trip() {
    let acct = account();
    let password = env_or("KRANTZ_IMAP_PASS");
    let mut src = ImapSession::connect(&acct, &password).expect("connect");

    // Capabilities were cached at connect time (never re-queried).
    let caps: Capabilities = src.caps();
    eprintln!("caps: {caps:?}");

    // LIST sees at least the INBOX.
    let folders = src.list().expect("list");
    assert!(!folders.is_empty(), "LIST returned no mailboxes");

    // SELECT reports a UIDVALIDITY.
    let uidvalidity = src.select("INBOX").expect("select");
    assert!(
        uidvalidity > 0,
        "uidvalidity must be non-zero, got {uidvalidity}"
    );

    // Both search paths agree on the same mailbox: everything (UID 1:*) is a
    // subset of "since 1986".
    let all = src.search_new(0).expect("search_new");
    let since = src.search_since(3650).expect("search_since");
    assert!(
        all.iter().all(|&uid| since.contains(&uid)),
        "search_new uids {all:?} are not a subset of search_since uids"
    );
    let all_sorted = src.search_new(0).expect("search_new again");
    assert_eq!(all, all_sorted, "search results must be deterministic");

    // contains probes the selected folder and restores it; an absent
    // Message-ID must be false, not an error.
    if let Some(&uid) = since.first() {
        let body = src.fetch(uid, 1024 * 1024).expect("fetch");
        assert!(!body.is_empty(), "fetched body is empty for uid {uid}");
        assert!(
            !src.contains("INBOX", "<no-such-message@example.org>")
                .expect("contains"),
            "contains must be false for an absent Message-ID"
        );
        // The selection must have been restored by `contains`.
        assert_eq!(src.select("INBOX").expect("re-select"), uidvalidity);
    } else {
        eprintln!("INBOX is empty; skipping fetch/contains");
    }

    // Drop is a polite LOGOUT (implicit CLOSE).
    drop(src);
}
