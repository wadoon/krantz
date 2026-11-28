//! The blocking IMAP [`MailSource`] implementation (brief task 12, spec §10).
//!
//! `ImapSession` owns one `imap::Session<native_tls::TlsStream<TcpStream>>`
//! per account plus the capabilities cached at connect time. Both TLS modes
//! (`implicit`, `starttls`) yield that same concrete session type, so no
//! boxing is needed; `tls = "none"` is an error.
//!
//! All operations are UID-scoped. No global `EXPUNGE` is ever issued:
//! `expunge_uid` requires `UIDPLUS` and errors otherwise, and `move_uid`
//! falls back to copy + store `\Deleted` + targeted `UID EXPUNGE` when the
//! server lacks RFC 6851 `MOVE`.
//!
//! The password is only ever sent to the server inside the `LOGIN` command;
//! it never appears in any log line or error message.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use native_tls::TlsStream;

use crate::config::{AccountConfig, TlsMode};
use crate::imapx::MailSource;
use crate::imapx::caps::Capabilities;

/// The session type shared by both TLS modes; both paths end in a native-tls
/// stream over the same TCP type.
type TlsSession = imap::Session<TlsStream<TcpStream>>;

/// Total bound across every resolved address for the implicit-TLS connect.
const IMAP_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// Bound on every read/write on the IMAP stream.
const IMAP_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// One blocking IMAP connection with its capabilities cached at connect.
pub struct ImapSession {
    session: TlsSession,
    caps: Capabilities,
    /// The currently selected mailbox, if any; [`MailSource::contains`]
    /// restores it after probing another folder.
    selected: Option<String>,
}

/// Never render the (opaque, connection-owning) session; the account
/// identity and selection state are enough for log lines.
impl std::fmt::Debug for ImapSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapSession")
            .field("caps", &self.caps)
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl ImapSession {
    /// Connect, log in, and cache `CAPABILITY` (brief task 12).
    ///
    /// Implicit TLS resolves the address and bounds both the TCP connect and
    /// every subsequent read/write, so a black-holed host cannot stall the
    /// single-threaded loop forever. STARTTLS still uses
    /// `imap::connect_starttls`; through imap 2.4 that helper exposes no way
    /// to set connect or read/write timeouts, so the **whole STARTTLS session**
    /// (connect, greeting, TLS upgrade, login, later commands) is unbounded.
    /// Prefer implicit TLS for a hard timeout guarantee.
    pub fn connect(acct: &AccountConfig, password: &str) -> Result<Self> {
        if acct.tls == TlsMode::None {
            bail!(
                "account tls = \"none\" is not supported: the IMAP session is a fixed \
                 TLS-stream type; use tls = \"implicit\" or tls = \"starttls\""
            );
        }
        let tls = native_tls::TlsConnector::builder()
            .build()
            .context("building the TLS connector")?;
        let client = match acct.tls {
            TlsMode::Implicit => {
                let tcp = connect_transport(
                    &acct.host,
                    acct.port,
                    IMAP_CONNECT_TIMEOUT,
                    IMAP_IO_TIMEOUT,
                )?;
                let tls_stream = tls
                    .connect(&acct.host, tcp)
                    .with_context(|| format!("TLS handshake with {}:{}", acct.host, acct.port))?;
                let mut client = imap::Client::new(tls_stream);
                client
                    .read_greeting()
                    .context("reading the IMAP server greeting")?;
                client
            }
            TlsMode::Starttls => {
                // LIMITATION: through imap 2.4 the whole STARTTLS session is
                // unbounded: the helper owns the TCP connect, greeting,
                // STARTTLS upgrade, and socket, and exposes no timeout hook.
                // Use implicit TLS when a hard bound is required.
                imap::connect_starttls((acct.host.as_str(), acct.port), acct.host.as_str(), &tls)
                    .with_context(|| {
                        format!("connecting to {}:{} (STARTTLS)", acct.host, acct.port)
                    })?
            }
            // Handled by the early bail above.
            TlsMode::None => unreachable!("tls = \"none\" is rejected before the match"),
        };
        let mut session = client
            .login(&acct.username, password)
            .map_err(|(e, _client)| e)
            .with_context(|| format!("logging in to {} as {}", acct.host, acct.username))?;
        let caps_zc = session.capabilities().context("reading CAPABILITY")?;
        let caps = imap_caps(&caps_zc);
        log::debug!(
            "connected to {}:{} as {}: MOVE={} UIDPLUS={} IDLE={}",
            acct.host,
            acct.port,
            acct.username,
            caps.move_,
            caps.uidplus,
            caps.idle
        );
        Ok(ImapSession {
            session,
            caps,
            selected: None,
        })
    }
}

/// Resolve `host:port` and open a TCP connection with bounded connect and
/// I/O timeouts. Every resolved address is tried; the last error is returned.
fn connect_transport(
    host: &str,
    port: u16,
    connect_timeout: Duration,
    io_timeout: Duration,
) -> Result<TcpStream> {
    let addrs = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolving {host}:{port}"))?;
    let mut last_error = None;
    // One total deadline across every resolved address, not one full timeout
    // per address.
    let deadline = std::time::Instant::now() + connect_timeout;
    for addr in addrs {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(io_timeout))
                    .with_context(|| format!("setting the read timeout on {addr}"))?;
                stream
                    .set_write_timeout(Some(io_timeout))
                    .with_context(|| format!("setting the write timeout on {addr}"))?;
                return Ok(stream);
            }
            Err(err) => last_error = Some(err),
        }
    }
    match last_error {
        Some(err) => Err(err)
            .with_context(|| format!("connecting to {host}:{port} within {connect_timeout:?}")),
        None => bail!("{host}:{port}: no address connected within {connect_timeout:?}"),
    }
}

/// Map the `imap` crate's parsed capability set onto the ones krantz uses.
///
/// `has_str` compares atoms case-sensitively; servers advertise uppercase
/// capability names, and a missed capability fails safe (no `MOVE` → the
/// copy/store/expunge sequence, no `UIDPLUS` → refused expunge).
fn imap_caps(caps: &imap::types::Capabilities) -> Capabilities {
    Capabilities {
        move_: caps.has_str("MOVE"),
        uidplus: caps.has_str("UIDPLUS"),
        idle: caps.has_str("IDLE"),
    }
}

/// A quoted IMAP string (RFC 3501 §9) around `s`, for flag lists and search
/// arguments: the backslash and the double quote are escaped, everything
/// else passes through.
fn imap_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Quote a mailbox name for commands whose argument this layer builds
/// itself (`UID COPY`); the `imap` crate's `uid_mv` quotes its own argument.
fn quote_mailbox(name: &str) -> String {
    imap_quoted(name)
}

/// The `dd-Mon-YYYY` IMAP date that is `days` days before `base` (UTC).
fn since_date(base: chrono::NaiveDate, days: u32) -> String {
    let date = base - chrono::Duration::days(i64::from(days));
    date.format("%d-%b-%Y").to_string()
}

/// Refuse a move the server cannot perform atomically: without `MOVE` the
/// fallback needs `UIDPLUS` for the targeted expunge, and stopping after the
/// copy + `\Deleted` step would leave a duplicate behind.
fn require_atomic_move(caps: &Capabilities) -> Result<()> {
    if !caps.move_ && !caps.uidplus {
        bail!("server supports neither MOVE nor UIDPLUS; refusing a non-atomic move");
    }
    Ok(())
}

/// Sort the server's UID set; the pipeline wants a deterministic order.
fn sorted(uids: std::collections::HashSet<u32>) -> Vec<u32> {
    let mut v: Vec<u32> = uids.into_iter().collect();
    v.sort_unstable();
    v
}

/// The newest UID in a search result.
///
/// A destination can already contain older copies of the same Message-ID
/// (a re-delivery, or a previous copy that was never expunged). The move
/// just assigned the newest UID in the mailbox, so `max` — not `min` — is
/// the message that was actually moved.
fn newest_uid(uids: std::collections::HashSet<u32>) -> Option<u32> {
    uids.into_iter().max()
}

impl MailSource for ImapSession {
    fn list(&mut self) -> Result<Vec<String>> {
        let names = self
            .session
            .list(None, Some("*"))
            .context("listing mailboxes (LIST)")?;
        Ok(names.iter().map(|n| n.name().to_string()).collect())
    }

    fn select(&mut self, folder: &str) -> Result<u32> {
        let mailbox = self
            .session
            .select(folder)
            .with_context(|| format!("selecting mailbox {folder:?}"))?;
        // RFC 3501 §6.3.1: the SELECT response MUST include UIDVALIDITY
        // when UIDs are supported — error, do not default to 0.
        let uidvalidity = mailbox
            .uid_validity
            .ok_or_else(|| anyhow!("mailbox {folder:?} did not report UIDVALIDITY"))?;
        self.selected = Some(folder.to_string());
        Ok(uidvalidity)
    }

    fn search_new(&mut self, last_uid: u32) -> Result<Vec<u32>> {
        let start = last_uid.saturating_add(1);
        let uids = self
            .session
            .uid_search(format!("{start}:*"))
            .with_context(|| format!("searching for uids newer than {last_uid}"))?;
        Ok(sorted(uids))
    }

    fn search_since(&mut self, days: u32) -> Result<Vec<u32>> {
        let since = since_date(chrono::Utc::now().date_naive(), days);
        let uids = self
            .session
            .uid_search(format!("SINCE {since}"))
            .with_context(|| format!("searching for messages within the last {days} days"))?;
        Ok(sorted(uids))
    }

    fn fetch(&mut self, uid: u32, max_bytes: usize) -> Result<Vec<u8>> {
        let fetched = self
            .session
            .uid_fetch(uid.to_string(), "(RFC822.SIZE BODY.PEEK[])")
            .with_context(|| format!("fetching uid {uid}"))?;
        let fetch = fetched
            .iter()
            .find(|f| f.uid == Some(uid))
            .or_else(|| fetched.first())
            .ok_or_else(|| anyhow!("server returned no data for uid {uid}"))?;
        // Check RFC822.SIZE before trusting the fetched bytes.
        if let Some(size) = fetch.size
            && u64::from(size) > max_bytes as u64
        {
            bail!("message uid {uid} is {size} bytes, exceeding max_message_bytes {max_bytes}");
        }
        let body = fetch
            .body()
            .ok_or_else(|| anyhow!("server response for uid {uid} contained no body"))?;
        if body.len() > max_bytes {
            bail!(
                "message uid {uid} body is {} bytes, exceeding max_message_bytes {max_bytes}",
                body.len()
            );
        }
        Ok(body.to_vec())
    }

    fn move_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
        require_atomic_move(&self.caps)?;
        if self.caps.move_ {
            self.session
                .uid_mv(uid.to_string(), dest)
                .with_context(|| format!("moving uid {uid} to {dest:?}"))?;
        } else {
            // Spec §10 without MOVE: UID COPY + UID STORE +FLAGS \Deleted +
            // targeted UID EXPUNGE (no global expunge). The guard above has
            // already rejected the no-UIDPLUS case before any side effect.
            self.copy_uid(uid, dest)?;
            self.store_flag(uid, "\\Deleted", true)?;
            self.expunge_uid(uid)?;
        }
        Ok(())
    }

    fn copy_uid(&mut self, uid: u32, dest: &str) -> Result<()> {
        // `uid_copy` sends the argument verbatim, so quote it here: a
        // destination with a space (or a quote/backslash) would otherwise
        // break the command.
        self.session
            .uid_copy(uid.to_string(), quote_mailbox(dest))
            .with_context(|| format!("copying uid {uid} to {dest:?}"))?;
        Ok(())
    }

    fn store_flag(&mut self, uid: u32, flag: &str, add: bool) -> Result<()> {
        let op = if add { "+" } else { "-" };
        let query = format!("{op}FLAGS.SILENT ({})", imap_quoted(flag));
        self.session
            .uid_store(uid.to_string(), query)
            .with_context(|| format!("storing flag {flag:?} on uid {uid} (add = {add})"))?;
        Ok(())
    }

    fn expunge_uid(&mut self, uid: u32) -> Result<()> {
        if !self.caps.uidplus {
            bail!(
                "the server does not advertise UIDPLUS: enabling UIDPLUS on the server \
                 is required for a targeted UID EXPUNGE of uid {uid} (krantz never \
                 falls back to a global EXPUNGE)"
            );
        }
        self.session
            .uid_expunge(uid.to_string())
            .with_context(|| format!("expunging uid {uid}"))?;
        Ok(())
    }

    fn contains(&mut self, folder: &str, message_id: &str) -> Result<bool> {
        let previous = self.selected.clone();
        self.select(folder)?;
        let uids = self
            .session
            .uid_search(format!("HEADER Message-ID {}", imap_quoted(message_id)))
            .with_context(|| format!("searching {folder:?} for Message-ID {message_id:?}"))?;
        // Restore the previous selection, if there was one.
        if let Some(prev) = previous
            && prev != folder
        {
            self.select(&prev)?;
        }
        Ok(!uids.is_empty())
    }

    fn find_uid_by_message_id(&mut self, folder: &str, message_id: &str) -> Result<Option<u32>> {
        let previous = self.selected.clone();
        self.select(folder)?;
        let uids = self
            .session
            .uid_search(format!("HEADER Message-ID {}", imap_quoted(message_id)))
            .with_context(|| format!("searching {folder:?} for Message-ID {message_id:?}"))?;
        if let Some(prev) = previous
            && prev != folder
        {
            self.select(&prev)?;
        }
        // `uid_search` returns an unordered set: the newest (highest) UID is
        // the copy the move just created, not an older duplicate.
        Ok(newest_uid(uids))
    }

    fn caps(&self) -> Capabilities {
        self.caps
    }
}

impl Drop for ImapSession {
    fn drop(&mut self) {
        // Polite session end (implicit CLOSE); teardown must never surface
        // an error. LOGOUT does not expunge `\Deleted` flags: only an
        // explicit CLOSE/EXPUNGE would, and this session never issues one.
        let _ = self.session.logout();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acct(tls: TlsMode) -> AccountConfig {
        AccountConfig {
            host: "imap.example.org".into(),
            port: 993,
            tls,
            username: "me@example.org".into(),
            password: None,
            password_cmd: vec![],
            watch: vec!["INBOX".into()],
            trash_folder: "Trash".into(),
            max_message_bytes: 1024 * 1024,
        }
    }

    #[test]
    fn connect_rejects_tls_none_without_a_connection() {
        let err = ImapSession::connect(&acct(TlsMode::None), "hunter2").unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("tls = \"none\""), "unexpected error: {msg}");
        // The password must never leak into an error message.
        assert!(
            !msg.contains("hunter2"),
            "password leaked into error: {msg}"
        );
    }

    #[test]
    fn since_date_formats_imap_dd_mon_yyy() {
        let base = chrono::NaiveDate::from_ymd_opt(2026, 11, 28).unwrap();
        assert_eq!(since_date(base, 0), "28-Nov-2026");
        assert_eq!(since_date(base, 30), "29-Oct-2026");
        assert_eq!(since_date(base, 23), "05-Nov-2026");
        assert_eq!(since_date(base, 365), "28-Nov-2025");
    }

    #[test]
    fn imap_quoted_escapes_backslash_and_quote() {
        assert_eq!(imap_quoted("\\Deleted"), r#""\\Deleted""#);
        assert_eq!(imap_quoted("my flag"), r#""my flag""#);
        assert_eq!(imap_quoted("<a@b.c>"), r#""<a@b.c>""#);
        assert_eq!(imap_quoted("a\"b\\c"), r#""a\"b\\c""#);
    }

    #[test]
    fn quote_mailbox_wraps_and_escapes_a_copy_destination() {
        assert_eq!(quote_mailbox("Receipts"), "\"Receipts\"");
        assert_eq!(
            quote_mailbox("Archive 2026"),
            "\"Archive 2026\"",
            "a space must be inside the quoted string"
        );
        assert_eq!(quote_mailbox("a\"b\\c"), r#""a\"b\\c""#);
    }

    #[test]
    fn move_is_refused_when_neither_move_nor_uidplus_is_supported() {
        let neither = Capabilities {
            move_: false,
            uidplus: false,
            idle: false,
        };
        let err = require_atomic_move(&neither).unwrap_err().to_string();
        assert!(err.contains("neither MOVE nor UIDPLUS"), "{err}");
        assert!(err.contains("non-atomic move"), "{err}");

        // Either capability is enough for an atomic-enough path.
        for caps in [
            Capabilities {
                move_: true,
                uidplus: false,
                idle: false,
            },
            Capabilities {
                move_: false,
                uidplus: true,
                idle: false,
            },
        ] {
            assert!(require_atomic_move(&caps).is_ok(), "{caps:?}");
        }
    }

    #[test]
    fn sorted_uids_are_deterministic() {
        let mut set = std::collections::HashSet::new();
        set.insert(30);
        set.insert(7);
        set.insert(120);
        assert_eq!(sorted(set), vec![7, 30, 120]);
    }

    #[test]
    fn imap_timeouts_are_bounded() {
        assert_eq!(IMAP_CONNECT_TIMEOUT, Duration::from_secs(30));
        assert_eq!(IMAP_IO_TIMEOUT, Duration::from_secs(60));
        assert!(IMAP_CONNECT_TIMEOUT > Duration::ZERO);
        assert!(IMAP_IO_TIMEOUT > Duration::ZERO);
    }

    #[test]
    fn connect_transport_applies_the_timeout_to_a_silent_greeting() {
        use std::io::Read;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        // Accept but never send the IMAP greeting.
        let accept = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Keep the accepted stream open (and silent) for the read test.
            std::thread::sleep(Duration::from_secs(2));
            drop(stream);
        });

        let timeout = Duration::from_millis(100);
        let mut stream = connect_transport("127.0.0.1", addr.port(), timeout, timeout).unwrap();
        let started = std::time::Instant::now();
        let mut byte = [0u8; 1];
        let err = stream.read(&mut byte).unwrap_err();
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "unexpected read error: {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the greeting read was not bounded: {:?}",
            started.elapsed()
        );
        let _ = accept.join();
    }

    #[test]
    fn newest_uid_picks_the_highest_copy() {
        // Older copies with the same Message-ID must not win: the move just
        // created the highest UID.
        let mut set = std::collections::HashSet::new();
        set.insert(30);
        set.insert(120);
        set.insert(7);
        assert_eq!(newest_uid(set), Some(120));
        assert_eq!(newest_uid(std::collections::HashSet::new()), None);
    }
}
