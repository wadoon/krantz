//! CalDAV `207 Multi-Status` parsing (design spec §11).
//!
//! Elements are matched by local name, so any namespace prefixes
//! (`d:response`, `cal:calendar-data`, ...) are accepted.

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use icalendar::{Calendar, CalendarComponent, Component, Event};
use roxmltree::Document;
use url::Url;

use crate::caldav::ExistingEvent;
use crate::ics::{collect_timezones, first_property, render_date_time, strip_mailto};
use anyhow::{Context, Result, anyhow};

/// Duration assumed for calendar events that have no `DTEND`.
const MISSING_DTEND_DURATION: Duration = Duration::minutes(30);

/// Resolve a CalDAV `href` against the collection `base`.
pub(crate) fn resolve_href(base: &Url, href: &str) -> Result<Url> {
    base.join(href)
        .with_context(|| format!("resolving href {href:?} against base {base}"))
}

/// Parse a `207 Multi-Status` document into the events it lists.
///
/// Responses without an `href` or without `calendar-data` are skipped;
/// unparseable `calendar-data`, and events whose times are missing,
/// floating/naive, or carry an unresolvable `TZID`, are skipped with a
/// warning naming the href — one broken event never aborts the whole
/// search. The *candidate* from an invite stays strict: `similar::range`
/// and `vevent::build_event` still reject naive times.
pub fn parse_multistatus(xml: &str, base: &Url) -> Result<Vec<ExistingEvent>> {
    let doc =
        Document::parse(xml).map_err(|e| anyhow!("caldav: multistatus is not valid XML: {e}"))?;
    let mut events = Vec::new();
    for response in doc.descendants().filter(|e| e.has_tag_name("response")) {
        let Some(href) = first_text(&response, "href") else {
            log::debug!("caldav: response without href; skipped");
            continue;
        };
        if href.is_empty() {
            log::debug!("caldav: empty href; skipped");
            continue;
        }
        // Validates that the href resolves against the collection; the
        // resolved URL only feeds the logs.
        let resolved = resolve_href(base, &href)?;
        let Some(data) = first_text(&response, "calendar-data") else {
            log::debug!(
                "caldav: response {} has no calendar-data; skipped",
                resolved
            );
            continue;
        };
        let calendar = match Calendar::from_str(data.as_str()) {
            Ok(calendar) => calendar,
            Err(e) => {
                log::warn!("caldav: response {href:?} has unparseable calendar-data: {e}; skipped");
                continue;
            }
        };
        let Some(event) = calendar
            .components
            .iter()
            .find_map(CalendarComponent::as_event)
        else {
            log::debug!("caldav: response {href:?} holds no VEVENT; skipped");
            continue;
        };
        let Some(uid) = event.property_value("UID") else {
            log::debug!("caldav: VEVENT in {href:?} has no UID; skipped");
            continue;
        };
        let (start, end) = match event_times(&calendar, event, &href) {
            Ok(times) => times,
            Err(e) => {
                // The warning names the href, never the calendar-data body.
                log::warn!("caldav: response {href:?} has unusable VEVENT times: {e}; skipped");
                continue;
            }
        };
        events.push(ExistingEvent {
            uid: uid.to_string(),
            summary: event.get_summary().unwrap_or_default().to_string(),
            start,
            end,
            organizer: event.property_value("ORGANIZER").map(strip_mailto),
        });
    }
    Ok(events)
}

/// The first text of a descendant of `element` with the given local name.
fn first_text(element: &roxmltree::Node, local_name: &str) -> Option<String> {
    element
        .descendants()
        .find(|e| e.has_tag_name(local_name))
        .and_then(|e| e.text())
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// `DTSTART`/`DTEND` of `event` as UTC. A missing `DTEND` defaults to
/// `start + 30 min`. Missing, floating/naive, or TZID-unresolvable times
/// are errors; the caller skips such events with a warning.
fn event_times(
    calendar: &Calendar,
    event: &Event,
    href: &str,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let zones = collect_timezones(calendar);
    let dtstart = first_property(event, "DTSTART")
        .ok_or_else(|| anyhow::anyhow!("caldav: {href}: VEVENT without DTSTART"))?;
    let start = render_date_time(dtstart, "DTSTART", &zones).and_then(|s| to_utc("DTSTART", &s))?;
    let end = match first_property(event, "DTEND") {
        Some(dtend) => {
            render_date_time(dtend, "DTEND", &zones).and_then(|s| to_utc("DTEND", &s))?
        }
        None => start + MISSING_DTEND_DURATION,
    };
    Ok((start, end))
}

/// An RFC 3339 time with an explicit offset, as UTC.
fn to_utc(field: &str, raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .with_context(|| format!("{field}: rendering produced an offsetless time {raw:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "https://cloud.example.org/dav/calendars/me/personal/";

    fn base() -> Url {
        Url::parse(BASE).unwrap()
    }

    // --- brief tests ---

    #[test]
    fn relative_href_resolves_against_base() {
        let resolved = resolve_href(&base(), "x.ics").unwrap();
        assert_eq!(
            resolved.as_str(),
            "https://cloud.example.org/dav/calendars/me/personal/x.ics"
        );
        let events = parse_multistatus(
            include_str!("../../testdata/caldav/relative_href.xml"),
            &base(),
        )
        .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].summary, "Existing meeting");
        assert_eq!(events[1].summary, "Second meeting");
    }

    #[test]
    fn absolute_href_is_kept() {
        let resolved = resolve_href(&base(), "https://other.example.org/dav/x.ics").unwrap();
        assert_eq!(resolved.as_str(), "https://other.example.org/dav/x.ics");
        let events = parse_multistatus(
            include_str!("../../testdata/caldav/absolute_href.xml"),
            &base(),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].uid, "krantz-9999@krantz.local");
    }

    #[test]
    fn namespaced_prefixes_are_ignored() {
        let events = parse_multistatus(
            include_str!("../../testdata/caldav/namespaced.xml"),
            &base(),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].summary, "Namespaced meeting");
        assert_eq!(events[0].start, ts("2026-12-07T08:00:00Z"));
        assert_eq!(events[0].end, ts("2026-12-07T09:00:00Z"));
    }

    #[test]
    fn missing_calendar_data_is_skipped_not_fatal() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <response>
    <href>no-data.ics</href>
    <propstat>
      <prop><getetag>"e"</getetag></prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
  <response>
    <href>good.ics</href>
    <propstat>
      <prop>
        <C:calendar-data>
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:good@krantz.local
DTSTART:20261201T100000Z
SUMMARY:Good
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
</multistatus>"#;
        let events = parse_multistatus(xml, &base()).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].uid, "good@krantz.local");
    }

    // --- supplementary tests ---

    #[test]
    fn naive_dtstart_is_skipped_not_fatal() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <response>
    <href>naive.ics</href>
    <propstat>
      <prop>
        <C:calendar-data>
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:naive@krantz.local
DTSTART:20261201T100000
SUMMARY:Naive
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
</multistatus>"#;
        let events = parse_multistatus(xml, &base()).unwrap();
        assert!(events.is_empty(), "got: {events:?}");
    }

    #[test]
    fn naive_event_is_skipped_and_good_event_returned() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <response>
    <href>naive.ics</href>
    <propstat>
      <prop>
        <C:calendar-data>
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:naive@krantz.local
DTSTART:20261201T100000
SUMMARY:Naive
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
  <response>
    <href>good.ics</href>
    <propstat>
      <prop>
        <C:calendar-data>
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:good@krantz.local
DTSTART:20261201T120000Z
SUMMARY:Good
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
</multistatus>"#;
        let events = parse_multistatus(xml, &base()).unwrap();
        assert_eq!(events.len(), 1, "got: {events:?}");
        assert_eq!(events[0].uid, "good@krantz.local");
        assert_eq!(events[0].start, ts("2026-12-01T12:00:00Z"));
    }

    #[test]
    fn missing_dtend_defaults_to_start_plus_30_min() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<multistatus xmlns="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <response>
    <href>short.ics</href>
    <propstat>
      <prop>
        <C:calendar-data>
BEGIN:VCALENDAR
VERSION:2.0
BEGIN:VEVENT
UID:short@krantz.local
DTSTART:20261201T100000Z
SUMMARY:Short
END:VEVENT
END:VCALENDAR
</C:calendar-data>
      </prop>
      <status>HTTP/1.1 200 OK</status>
    </propstat>
  </response>
</multistatus>"#;
        let events = parse_multistatus(xml, &base()).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].start, ts("2026-12-01T10:00:00Z"));
        assert_eq!(events[0].end, ts("2026-12-01T10:30:00Z"));
    }

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }
}
