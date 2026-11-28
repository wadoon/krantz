//! VEVENT construction for `calendar.*` actions (design spec §11).
//!
//! The generated VCALENDAR is deliberately small: one VEVENT, UTC times,
//! no `ATTENDEE`, no `METHOD` (no iTIP), no recurrence.

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};

use crate::model::EventFacts;
use anyhow::{Result, bail};

/// The `STATUS` of a created event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventStatus {
    Tentative,
    Confirmed,
}

/// Duration written into `DTEND` when the invitation has no `DTEND`.
pub const DEFAULT_DURATION: Duration = Duration::minutes(30);

/// The stable, message-derived event UID: `krantz-<32 hex>@krantz.local`.
///
/// The first 32 hex digits of `sha256(account|message_id)`; the same
/// invitation always yields the same UID, so a re-run is a no-op
/// (`If-None-Match: *` makes the server reject it).
pub fn derive_uid(account: &str, message_id: &str) -> String {
    let digest = Sha256::digest(format!("{account}|{message_id}").as_bytes());
    let hex = hex::encode(digest);
    format!("krantz-{}@krantz.local", &hex[..32])
}

/// Build the `text/calendar` payload for one VEVENT.
///
/// Times are written in UTC (`...Z`); `DTEND` defaults to `start + 30 min`.
/// Text fields are escaped (`\`, `,`, `;`, newlines). No `ATTENDEE`, no
/// `METHOD`, no `ORGANIZER`: the event is personal to the user, and the
/// invitation stays in the mail client for RSVP.
pub fn build_event(
    facts: &EventFacts,
    uid: &str,
    status: EventStatus,
    now: DateTime<Utc>,
) -> Result<String> {
    let start = parse_utc("DTSTART", &facts.start)?;
    let end = match facts.end.as_deref() {
        Some(raw) => {
            let end = parse_utc("DTEND", raw)?;
            if end < start {
                bail!(
                    "DTEND ({raw}) must not be before DTSTART ({}); refusing to create a negative-length event",
                    facts.start
                );
            }
            end
        }
        None => start + DEFAULT_DURATION,
    };

    let mut out = String::with_capacity(512);
    out.push_str("BEGIN:VCALENDAR\r\n");
    out.push_str("VERSION:2.0\r\n");
    out.push_str("PRODID:-//krantz//EN\r\n");
    out.push_str("BEGIN:VEVENT\r\n");
    out.push_str(&format!("UID:{uid}\r\n"));
    out.push_str(&format!("DTSTAMP:{}\r\n", ics_dt(now)));
    out.push_str(&format!("DTSTART:{}\r\n", ics_dt(start)));
    out.push_str(&format!("DTEND:{}\r\n", ics_dt(end)));
    out.push_str(&format!("SUMMARY:{}\r\n", escape_text(&facts.summary)));
    if let Some(location) = facts.location.as_deref().filter(|l| !l.is_empty()) {
        out.push_str(&format!("LOCATION:{}\r\n", escape_text(location)));
    }
    out.push_str(match status {
        EventStatus::Tentative => "STATUS:TENTATIVE\r\n",
        EventStatus::Confirmed => "STATUS:CONFIRMED\r\n",
    });
    out.push_str("TRANSP:OPAQUE\r\n");
    out.push_str("END:VEVENT\r\n");
    out.push_str("END:VCALENDAR\r\n");
    Ok(out)
}

/// Parse an RFC 3339 time with an explicit offset into UTC.
///
/// Naive (offsetless) times are rejected, never guessed (design spec §11).
fn parse_utc(field: &str, raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            anyhow::anyhow!(
                "{field}: {raw:?} is not an RFC 3339 time with an explicit offset; naive times are rejected"
            )
        })
}

/// A `DateTime<Utc>` as an iCalendar UTC date-time, e.g. `20261201T100000Z`.
fn ics_dt(dt: DateTime<Utc>) -> String {
    dt.format("%Y%m%dT%H%M%SZ").to_string()
}

/// Escape a text property value per RFC 5545 §3.3.11.
fn escape_text(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            '\n' => out.push_str("\\n"),
            '\r' => {
                if i + 1 < chars.len() && chars[i + 1] == '\n' {
                    i += 1;
                }
                out.push_str("\\n");
            }
            c => out.push(c),
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn now() -> DateTime<Utc> {
        ts("2026-11-28T08:00:00Z")
    }

    fn facts_with(start: &str, end: Option<&str>) -> EventFacts {
        EventFacts {
            summary: "Kickoff".into(),
            start: start.into(),
            end: end.map(str::to_string),
            location: None,
            organizer: None,
        }
    }

    fn base_facts() -> EventFacts {
        facts_with("2026-12-01T10:00:00Z", Some("2026-12-01T11:00:00Z"))
    }

    // --- brief tests ---

    #[test]
    fn escapes_commas_semicolons_and_newlines() {
        let mut facts = base_facts();
        // Includes a backslash: the most dangerous escape, since it would
        // otherwise prefix a following comma/semicolon with a literal `\`.
        facts.summary = "a\\b,c;d\n".into();
        let ics = build_event(&facts, "uid@krantz.local", EventStatus::Confirmed, now()).unwrap();
        assert!(
            ics.contains("SUMMARY:a\\\\b\\,c\\;d\\n\r\n"),
            "got: {ics:?}"
        );
    }

    #[test]
    fn converts_offset_times_to_utc_z() {
        let facts = facts_with(
            "2026-12-02T10:00:00+01:00",
            Some("2026-12-02T11:00:00+01:00"),
        );
        let ics = build_event(&facts, "uid@krantz.local", EventStatus::Confirmed, now()).unwrap();
        assert!(ics.contains("DTSTART:20261202T090000Z\r\n"), "got: {ics:?}");
        assert!(ics.contains("DTEND:20261202T100000Z\r\n"), "got: {ics:?}");
    }

    #[test]
    fn uid_is_stable_and_has_krantz_suffix() {
        let a = derive_uid("work", "<invite-1@example.org>");
        let b = derive_uid("work", "<invite-1@example.org>");
        assert_eq!(a, b);
        assert!(a.starts_with("krantz-"), "{a}");
        assert!(a.ends_with("@krantz.local"), "{a}");
        let mid = &a["krantz-".len()..a.len() - "@krantz.local".len()];
        assert_eq!(mid.len(), 32);
        assert!(mid.chars().all(|c| c.is_ascii_hexdigit()), "{a}");
        // different inputs give different uids
        assert_ne!(a, derive_uid("work", "<invite-2@example.org>"));
        assert_ne!(a, derive_uid("other", "<invite-1@example.org>"));
    }

    #[test]
    fn tentative_sets_status_and_transp() {
        let ics = build_event(&base_facts(), "uid", EventStatus::Tentative, now()).unwrap();
        assert!(ics.contains("STATUS:TENTATIVE\r\n"), "got: {ics:?}");
        assert!(ics.contains("TRANSP:OPAQUE\r\n"), "got: {ics:?}");
        let ics = build_event(&base_facts(), "uid", EventStatus::Confirmed, now()).unwrap();
        assert!(ics.contains("STATUS:CONFIRMED\r\n"), "got: {ics:?}");
        assert!(ics.contains("TRANSP:OPAQUE\r\n"), "got: {ics:?}");
    }

    #[test]
    fn naive_start_is_rejected() {
        let mut facts = base_facts();
        facts.start = "2026-12-01T10:00:00".into();
        assert!(build_event(&facts, "uid", EventStatus::Confirmed, now()).is_err());
    }

    // --- supplementary tests ---

    #[test]
    fn naive_end_is_rejected() {
        let mut facts = base_facts();
        facts.end = Some("2026-12-01T11:00:00".into());
        assert!(build_event(&facts, "uid", EventStatus::Confirmed, now()).is_err());
    }

    #[test]
    fn default_end_is_start_plus_30_min() {
        let facts = facts_with("2026-12-01T10:00:00Z", None);
        let ics = build_event(&facts, "uid", EventStatus::Confirmed, now()).unwrap();
        assert!(ics.contains("DTSTART:20261201T100000Z\r\n"), "got: {ics:?}");
        assert!(ics.contains("DTEND:20261201T103000Z\r\n"), "got: {ics:?}");
    }

    #[test]
    fn end_before_start_is_rejected() {
        let facts = facts_with("2026-12-01T11:00:00Z", Some("2026-12-01T10:00:00Z"));
        assert!(build_event(&facts, "uid", EventStatus::Confirmed, now()).is_err());
    }

    #[test]
    fn location_is_included_and_escaped() {
        let mut facts = base_facts();
        facts.location = Some("Berlin; Hauptstraße".into());
        let ics = build_event(&facts, "uid", EventStatus::Confirmed, now()).unwrap();
        assert!(
            ics.contains("LOCATION:Berlin\\; Hauptstraße\r\n"),
            "got: {ics:?}"
        );
    }

    #[test]
    fn never_writes_attendee_or_method() {
        let ics = build_event(&base_facts(), "uid", EventStatus::Tentative, now()).unwrap();
        assert!(!ics.contains("ATTENDEE"), "got: {ics:?}");
        assert!(!ics.contains("METHOD:"), "got: {ics:?}");
        assert!(!ics.contains("ORGANIZER"), "got: {ics:?}");
    }

    #[test]
    fn output_round_trips_through_icalendar() {
        use std::str::FromStr;

        use icalendar::{Calendar, CalendarComponent, Component};

        let ics = build_event(
            &base_facts(),
            "uid-1@krantz.local",
            EventStatus::Confirmed,
            now(),
        )
        .unwrap();
        let calendar = Calendar::from_str(&ics).expect("generated ics must parse");
        let event = calendar
            .components
            .iter()
            .find_map(CalendarComponent::as_event)
            .expect("generated ics must hold a VEVENT");
        assert_eq!(event.property_value("UID"), Some("uid-1@krantz.local"));
    }
}
