//! Wire-level tests for the CalDAV client against a wiremock server.

use base64::Engine;
use chrono::{DateTime, Utc};
use krantz::caldav::{CalDavClient, CalendarStore};
use krantz::config::CalendarConfig;
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const REPORT_FIXTURE: &str = include_str!("../testdata/caldav/relative_href.xml");

fn calendar_config(base: &str) -> CalendarConfig {
    CalendarConfig {
        url: format!("{base}/dav/personal/"),
        username: "me@example.org".into(),
        password: None,
        password_cmd: vec![],
        display_name: "Personal".into(),
        search_pad_days: 1,
    }
}

fn client_for(server: &MockServer) -> CalDavClient {
    CalDavClient::new(&calendar_config(&server.uri()), "s3cret").unwrap()
}

fn ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

#[tokio::test]
async fn search_sends_report_and_parses() {
    let server = MockServer::start().await;
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("me@example.org:s3cret")
    );
    Mock::given(method("REPORT"))
        .and(path("/dav/personal/"))
        .and(header("depth", "1"))
        .and(header("authorization", auth))
        .and(body_string_contains("calendar-query"))
        .and(body_string_contains("getetag"))
        .and(body_string_contains("calendar-data"))
        .and(body_string_contains("time-range"))
        .and(body_string_contains("start=\"20251130T000000Z\""))
        .and(body_string_contains("end=\"20261203T000000Z\""))
        .respond_with(
            ResponseTemplate::new(207)
                .insert_header("content-type", "application/xml; charset=utf-8")
                .set_body_string(REPORT_FIXTURE.to_string()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let mut client = client_for(&server);
    let events = client
        .search(ts("2025-11-30T00:00:00Z"), ts("2026-12-03T00:00:00Z"))
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].uid, "krantz-a1b2@krantz.local");
    assert_eq!(events[0].summary, "Existing meeting");
    assert_eq!(events[0].start, ts("2026-12-01T10:00:00Z"));
    assert_eq!(events[0].end, ts("2026-12-01T11:00:00Z"));
    assert_eq!(
        events[0].organizer.as_deref(),
        Some("organizer@example.org")
    );
    assert_eq!(events[1].uid, "krantz-e5f6@krantz.local");
    assert_eq!(events[1].summary, "Second meeting");
    assert_eq!(events[1].organizer, None);
}

#[tokio::test]
async fn search_rejects_non_207_with_truncated_body() {
    let server = MockServer::start().await;
    let long_body = "x".repeat(2000);
    Mock::given(method("REPORT"))
        .and(path("/dav/personal/"))
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("content-type", "text/plain")
                .set_body_string(long_body),
        )
        .mount(&server)
        .await;

    let mut client = client_for(&server);
    let err = client
        .search(ts("2025-11-30T00:00:00Z"), ts("2026-12-03T00:00:00Z"))
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("401"), "unexpected error: {msg}");
    assert!(msg.contains("[truncated]"), "unexpected error: {msg}");
    assert!(
        !msg.contains(&"x".repeat(513)),
        "error body was not truncated: {msg}"
    );
}

const UID: &str = "krantz-0123456789abcdef0123456789abcdef@krantz.local";

const ICS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//krantz//EN\r\n\
BEGIN:VEVENT\r\nUID:krantz-0123456789abcdef0123456789abcdef@krantz.local\r\n\
DTSTAMP:20261128T080000Z\r\nDTSTART:20261201T100000Z\r\nDTEND:20261201T110000Z\r\n\
SUMMARY:Kickoff\r\nSTATUS:CONFIRMED\r\nTRANSP:OPAQUE\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[tokio::test]
async fn create_put_has_if_none_match() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/dav/personal/{UID}.ics")))
        .and(header("if-none-match", "*"))
        .and(header("content-type", "text/calendar; charset=utf-8"))
        .and(body_string_contains("BEGIN:VCALENDAR"))
        .and(body_string_contains(UID))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    let mut client = client_for(&server);
    client.create(UID, ICS).unwrap();
}

#[tokio::test]
async fn create_412_reports_already_exists() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path(format!("/dav/personal/{UID}.ics")))
        .respond_with(
            ResponseTemplate::new(412)
                .insert_header("content-type", "text/plain")
                .set_body_string("already exists"),
        )
        .mount(&server)
        .await;

    let mut client = client_for(&server);
    let err = client.create(UID, ICS).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("already exists"), "unexpected error: {msg}");
    assert!(msg.contains(UID), "unexpected error: {msg}");
}
