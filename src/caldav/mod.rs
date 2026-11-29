//! CalDAV client: search and create (design spec §11).
//!
//! The client is deliberately minimal:
//! - search: `REPORT` `calendar-query` with a `time-range`; `207` only.
//! - create: `PUT {base}{uid}.ics` with `If-None-Match: *`.
//!
//! The MVP never writes `ATTENDEE`, never sends iTIP, and never updates or
//! deletes an event.

pub mod similar;
pub mod vevent;
pub mod xml;

use std::fmt;

use chrono::{DateTime, Utc};
use url::Url;

use anyhow::{Context, Result, bail};
use base64::Engine;
use ureq::http::{self, StatusCode};

use crate::config::CalendarConfig;

/// An event already present in the calendar, as far as krantz cares.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingEvent {
    pub uid: String,
    pub summary: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub organizer: Option<String>,
}

/// The calendar side of the action pipeline.
pub trait CalendarStore {
    /// All events touching `[start, end]`.
    fn search(&mut self, start: DateTime<Utc>, end: DateTime<Utc>) -> Result<Vec<ExistingEvent>>;
    /// Store the ICS payload for `uid` without overwriting an existing event.
    fn create(&mut self, uid: &str, ics: &str) -> Result<()>;
}

/// A `ureq`-based CalDAV client bound to one calendar collection.
pub struct CalDavClient {
    agent: ureq::Agent,
    base: Url,
    auth: String,
}

/// Debug without the Basic auth header: the field prints `"<redacted>"`,
/// so a `{:?}` on the client never leaks the encoded credentials (they
/// decode back to the password).
impl fmt::Debug for CalDavClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalDavClient")
            .field("agent", &self.agent)
            .field("base", &self.base)
            .field("auth", &"<redacted>")
            .finish()
    }
}

/// HTTP timeout for every CalDAV request.
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
/// Error bodies are truncated to this many bytes in reported errors.
pub const MAX_ERROR_BODY_BYTES: usize = 512;

impl CalDavClient {
    /// Build a client for the configured calendar using `password`.
    ///
    /// The URL must end with `/`: event hrefs are `{url}{uid}.ics`. The
    /// agent never follows redirects (a redirected REPORT is not the
    /// request asked for) and never turns 4xx/5xx into transport errors,
    /// so the status line and body are always inspectable.
    pub fn new(cfg: &CalendarConfig, password: &str) -> Result<Self> {
        let base = Url::parse(&cfg.url).with_context(|| "calendar url is not a valid URL")?;
        if !base.username().is_empty() || base.password().is_some() {
            bail!(
                "calendar url must not contain a username or password: {}",
                redacted_url(&base)
            );
        }
        if !base.path().ends_with('/') {
            bail!(
                "calendar url must end with a trailing slash: {}",
                redacted_url(&base)
            );
        }
        let credentials = format!("{}:{}", cfg.username, password);
        let auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes())
        );
        let config = ureq::config::Config::builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            .http_status_as_error(false)
            .max_redirects(0)
            // `REPORT` is a CalDAV extension method, not an HTTP standard one.
            .allow_non_standard_methods(true)
            .build();
        Ok(Self {
            agent: ureq::Agent::new_with_config(config),
            base,
            auth,
        })
    }
}

/// `scheme://host[:port]/path`, without userinfo, query, or fragment.
fn redacted_url(url: &Url) -> String {
    let host = url.host_str().unwrap_or("<host>");
    let port = url
        .port()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    format!("{}://{host}{port}{}", url.scheme(), url.path())
}

impl CalendarStore for CalDavClient {
    fn search(&mut self, start: DateTime<Utc>, end: DateTime<Utc>) -> Result<Vec<ExistingEvent>> {
        let body = calendar_query(&start, &end);
        let request = http::Request::builder()
            .method(report_method()?)
            .uri(self.base.as_str())
            .header("Depth", "1")
            .header("Content-Type", "application/xml; charset=utf-8")
            .header("Authorization", self.auth.as_str())
            .body(body)
            .map_err(|e| anyhow::anyhow!("building REPORT request: {e}"))?;
        let mut response = self
            .agent
            .run(request)
            .with_context(|| format!("CalDAV REPORT {}", redacted_url(&self.base)))?;
        if response.status() != StatusCode::MULTI_STATUS {
            let detail = truncate_body(&read_body(&mut response));
            bail!(
                "CalDAV REPORT {} returned {} (expected 207): {detail}",
                redacted_url(&self.base),
                response.status()
            );
        }
        xml::parse_multistatus(&read_body(&mut response), &self.base)
    }

    /// Store the ICS payload for `uid` without overwriting an existing
    /// event: `PUT {base}{uid}.ics` with `If-None-Match: *`. A `412` means
    /// the event already exists; the error says so explicitly so the caller
    /// can treat it as a duplicate.
    fn create(&mut self, uid: &str, ics: &str) -> Result<()> {
        let url = self
            .base
            .join(&format!("{uid}.ics"))
            .with_context(|| format!("building event url for uid {uid:?}"))?;
        let request = http::Request::builder()
            .method(http::Method::PUT)
            .uri(url.as_str())
            .header("If-None-Match", "*")
            .header("Content-Type", "text/calendar; charset=utf-8")
            .header("Authorization", self.auth.as_str())
            .body(ics.to_string())
            .map_err(|e| anyhow::anyhow!("building PUT request: {e}"))?;
        let mut response = self
            .agent
            .run(request)
            .with_context(|| format!("CalDAV PUT {}", redacted_url(&url)))?;
        if response.status() == StatusCode::PRECONDITION_FAILED {
            let _ = read_body(&mut response);
            bail!(
                "event already exists: {} (412 Precondition Failed); treated as duplicate",
                redacted_url(&url)
            );
        }
        if !response.status().is_success() {
            let detail = truncate_body(&read_body(&mut response));
            bail!(
                "CalDAV PUT {} returned {}: {detail}",
                redacted_url(&url),
                response.status()
            );
        }
        Ok(())
    }
}

/// The CalDAV `REPORT` method.
fn report_method() -> Result<http::Method> {
    http::Method::from_bytes(b"REPORT").map_err(|e| anyhow::anyhow!("building REPORT method: {e}"))
}

/// The `calendar-query` REPORT body for `start`..=`end` (RFC 4791 §9.7).
fn calendar_query(start: &DateTime<Utc>, end: &DateTime<Utc>) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT">
        <C:time-range start="{range_start}" end="{range_end}"/>
      </C:comp-filter>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>"#,
        range_start = start.format("%Y%m%dT%H%M%SZ"),
        range_end = end.format("%Y%m%dT%H%M%SZ"),
    )
}

/// Read the response body, logging (not failing) on I/O errors.
fn read_body(response: &mut http::Response<ureq::Body>) -> String {
    match response.body_mut().read_to_string() {
        Ok(body) => body,
        Err(e) => {
            log::warn!("caldav: reading response body failed: {e}");
            String::new()
        }
    }
}

/// Truncate `body` to [`MAX_ERROR_BODY_BYTES`], never splitting a char.
fn truncate_body(body: &str) -> String {
    if body.len() <= MAX_ERROR_BODY_BYTES {
        return body.to_string();
    }
    let mut end = MAX_ERROR_BODY_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &body[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cal_cfg(url: &str) -> CalendarConfig {
        CalendarConfig {
            url: url.into(),
            username: "me@example.org".into(),
            password: None,
            password_cmd: vec![],
            display_name: "Personal".into(),
            search_pad_days: 1,
        }
    }

    #[test]
    fn new_rejects_url_without_trailing_slash() {
        let err = CalDavClient::new(&cal_cfg("https://cloud.example.org/dav/personal"), "pw")
            .unwrap_err();
        assert!(err.to_string().contains("slash"), "unexpected error: {err}");
    }

    #[test]
    fn new_rejects_userinfo_without_echoing_the_credentials() {
        let err = CalDavClient::new(
            &cal_cfg("https://user:hunter2@cloud.example.org/dav/personal/"),
            "pw",
        )
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("username or password"), "{message}");
        assert!(
            !message.contains("hunter2"),
            "leaked the password: {message}"
        );
        assert!(!message.contains("user:"), "leaked the userinfo: {message}");
        assert!(
            message.contains("https://cloud.example.org/dav/personal/"),
            "the redacted URL should still be actionable: {message}"
        );
    }

    #[test]
    fn debug_redacts_auth() {
        let client = CalDavClient::new(
            &cal_cfg("https://cloud.example.org/dav/personal/"),
            "hunter2",
        )
        .unwrap();
        let dbg = format!("{client:?}");
        let encoded = base64::engine::general_purpose::STANDARD.encode("me@example.org:hunter2");
        assert!(dbg.contains("CalDavClient"), "got: {dbg}");
        assert!(dbg.contains("<redacted>"), "got: {dbg}");
        assert!(!dbg.contains(&encoded), "got: {dbg}");
        assert!(!dbg.contains("hunter2"), "got: {dbg}");
    }
}
