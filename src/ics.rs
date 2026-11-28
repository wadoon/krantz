//! iCalendar extraction: `text/calendar` part -> [`EventFacts`](crate::model::EventFacts).
//!
//! A part is an *invitation* only when it carries a `VEVENT` and
//! `METHOD:REQUEST`. A `DTSTART`/`DTEND` is accepted only when it is UTC
//! (`...Z`) or carries a `TZID` that resolves to a `VTIMEZONE` in the same
//! calendar with a single effective offset; floating local times are
//! rejected, never guessed (design spec §8: timezone-less values are
//! rejected, not guessed).
//!
//! DST zones — a `VTIMEZONE` with both `STANDARD` and `DAYLIGHT` parts at
//! different offsets — are rejected rather than resolved: choosing the
//! right part requires evaluating the recurrence rules, which this build
//! deliberately does not do.
#![allow(dead_code)]

use std::str::FromStr;

use chrono::{FixedOffset, SecondsFormat};
use icalendar::{
    Calendar, CalendarComponent, CalendarDateTime, Component, DatePerhapsTime, EventLike, Property,
};

use crate::model::EventFacts;

/// Maximum size, in bytes, of a `text/calendar` part that will be parsed.
pub const MAX_ICS_BYTES: usize = 262_144;

/// Parse a `text/calendar` part into [`EventFacts`].
///
/// Returns `Ok(None)` when the part holds no event, or when `METHOD` is
/// absent or not `REQUEST` (checked before any time validation: a malformed
/// non-REQUEST calendar is not an invitation). Returns an error when a
/// REQUEST part cannot be parsed, or when its `DTSTART`/`DTEND` is a floating
/// local time whose `TZID` cannot be resolved to a `VTIMEZONE` — the error
/// names the offending field.
pub fn parse_invite(ics: &str) -> anyhow::Result<Option<EventFacts>> {
    let calendar =
        Calendar::from_str(ics).map_err(|e| anyhow::anyhow!("ics: parse failed: {e}"))?;

    // Only a REQUEST is an invitation. Check this before any DTSTART/DTEND
    // validation: a malformed PUBLISH/REPLY is not a broken invite, it is
    // simply not something krantz acts on.
    if calendar
        .property_value("METHOD")
        .is_none_or(|method| !method.eq_ignore_ascii_case("REQUEST"))
    {
        return Ok(None);
    }

    let Some(event) = calendar
        .components
        .iter()
        .find_map(CalendarComponent::as_event)
    else {
        return Ok(None);
    };

    let zones = collect_timezones(&calendar);

    let dtstart = first_property(event, "DTSTART")
        .ok_or_else(|| anyhow::anyhow!("DTSTART: missing from VEVENT"))?;
    let start = render_date_time(dtstart, "DTSTART", &zones)?;

    let end = match first_property(event, "DTEND") {
        Some(dtend) => Some(render_date_time(dtend, "DTEND", &zones)?),
        None => None,
    };

    Ok(Some(EventFacts {
        summary: event.get_summary().unwrap_or_default().to_string(),
        start,
        end,
        location: event.get_location().map(str::to_string),
        organizer: event.property_value("ORGANIZER").map(strip_mailto),
    }))
}

/// The first `key` property of `component`, single- or multi-valued.
pub(crate) fn first_property<'a>(component: &'a impl Component, key: &str) -> Option<&'a Property> {
    component.properties().get(key).or_else(|| {
        component
            .multi_properties()
            .get(key)
            .and_then(|props| props.first())
    })
}

/// One `VTIMEZONE` component: its `TZID` and its standard/daylight parts.
#[derive(Debug)]
pub(crate) struct TzZone {
    tzid: Option<String>,
    standard: Option<TzPart>,
    daylight: Option<TzPart>,
}

/// One `STANDARD`/`DAYLIGHT` part of a `VTIMEZONE`.
#[derive(Debug)]
struct TzPart {
    /// The `TZOFFSETTO` of the part, in seconds.
    offset_to: Option<i32>,
}

/// The outcome of looking up a `TZID` in the calendar's `VTIMEZONE`s.
enum TzLookup {
    /// The zone has a single effective offset, in seconds.
    Offset(i32),
    /// No usable `VTIMEZONE` declares the referenced `TZID`.
    NotDeclared,
    /// The zone has both `STANDARD` and `DAYLIGHT` parts at different
    /// offsets: DST, which this build refuses to evaluate.
    DstUnsupported,
}

fn single_offset(offset_to: Option<i32>) -> TzLookup {
    match offset_to {
        Some(offset) => TzLookup::Offset(offset),
        None => TzLookup::NotDeclared,
    }
}

impl TzZone {
    /// Look up `tzid` in this zone. A zone is accepted only when it has one
    /// effective offset: DST zones (differing `STANDARD`/`DAYLIGHT`
    /// offsets) are [`TzLookup::DstUnsupported`], because picking the right
    /// part would require evaluating recurrence rules — a guess, and
    /// guesses are exactly what this module never makes.
    fn offset_for(&self, tzid: &str) -> TzLookup {
        let Some(zone_tzid) = self.tzid.as_deref() else {
            return TzLookup::NotDeclared;
        };
        if !zone_tzid.eq_ignore_ascii_case(tzid) {
            return TzLookup::NotDeclared;
        }
        match (self.standard.as_ref(), self.daylight.as_ref()) {
            // Single-offset zone (no DST).
            (Some(std_part), None) => single_offset(std_part.offset_to),
            (None, Some(day_part)) => single_offset(day_part.offset_to),
            // Both parts present with equal offsets: no transition exists.
            (Some(std_part), Some(day_part)) if std_part.offset_to == day_part.offset_to => {
                single_offset(std_part.offset_to)
            }
            (Some(_), Some(_)) => TzLookup::DstUnsupported,
            (None, None) => TzLookup::NotDeclared,
        }
    }
}

/// Collect the `VTIMEZONE` components of a calendar.
pub(crate) fn collect_timezones(calendar: &Calendar) -> Vec<TzZone> {
    calendar
        .components
        .iter()
        .filter_map(|component| match component {
            CalendarComponent::Other(other) if other.component_kind() == "VTIMEZONE" => Some(other),
            _ => None,
        })
        .map(|other| {
            let tzid = other.property_value("TZID").map(str::to_string);
            let mut standard = None;
            let mut daylight = None;
            for child in other.components() {
                let part = TzPart {
                    offset_to: child.property_value("TZOFFSETTO").and_then(parse_tz_offset),
                };
                match child.component_kind().as_str() {
                    "STANDARD" => standard = Some(part),
                    "DAYLIGHT" => daylight = Some(part),
                    _ => {}
                }
            }
            TzZone {
                tzid,
                standard,
                daylight,
            }
        })
        .collect()
}

/// Render a `DTSTART`/`DTEND` property as an RFC 3339 string with an
/// explicit offset. Floating local times and unresolvable `TZID`s are
/// errors naming `field`.
pub(crate) fn render_date_time(
    prop: &Property,
    field: &str,
    zones: &[TzZone],
) -> anyhow::Result<String> {
    match DatePerhapsTime::from_property(prop) {
        Some(DatePerhapsTime::DateTime(CalendarDateTime::Utc(dt))) => {
            Ok(dt.to_rfc3339_opts(SecondsFormat::Secs, true))
        }
        Some(DatePerhapsTime::DateTime(CalendarDateTime::Floating(naive))) => Err(anyhow::anyhow!(
            "{field}: floating local time {naive} has no offset or TZID; refusing to guess"
        )),
        Some(DatePerhapsTime::DateTime(CalendarDateTime::WithTimezone { date_time, tzid })) => {
            let lookup = zones
                .iter()
                .map(|zone| zone.offset_for(&tzid))
                .find(|lookup| !matches!(lookup, TzLookup::NotDeclared));
            let offset = match lookup {
                Some(TzLookup::Offset(offset)) => offset,
                Some(TzLookup::DstUnsupported) => {
                    return Err(anyhow::anyhow!(
                        "{field}: TZID {tzid:?} is a DST zone (VTIMEZONE with differing STANDARD and DAYLIGHT offsets); DST zones are not supported in this build"
                    ));
                }
                _ => {
                    return Err(anyhow::anyhow!(
                        "{field}: TZID {tzid:?} does not resolve to a VTIMEZONE in the calendar"
                    ));
                }
            };
            let fixed = FixedOffset::east_opt(offset)
                .ok_or_else(|| anyhow::anyhow!("{field}: offset {offset}s is out of bounds"))?;
            let dt = date_time
                .and_local_timezone(fixed)
                .single()
                .ok_or_else(|| {
                    anyhow::anyhow!("{field}: cannot anchor local time to a fixed offset")
                })?;
            Ok(dt.to_rfc3339_opts(SecondsFormat::Secs, false))
        }
        Some(DatePerhapsTime::Date(date)) => Err(anyhow::anyhow!(
            "{field}: DATE value {date} has no time of day or timezone; refusing to guess"
        )),
        None => Err(anyhow::anyhow!(
            "{field}: value {:?} is not a recognizable date-time",
            prop.value()
        )),
    }
}

/// Parse a `TZOFFSETFROM`/`TZOFFSETTO` value such as `+0100` (or `+01:00`)
/// into seconds east of UTC.
fn parse_tz_offset(value: &str) -> Option<i32> {
    let bytes = value.trim().as_bytes();
    if !(5..=6).contains(&bytes.len()) {
        return None;
    }
    let sign = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: Vec<u8> = bytes[1..]
        .iter()
        .copied()
        .filter(|byte| byte.is_ascii_digit())
        .collect();
    if digits.len() != 4 {
        return None;
    }
    let hour = (digits[0] - b'0') as u32 * 10 + (digits[1] - b'0') as u32;
    let minute = (digits[2] - b'0') as u32 * 10 + (digits[3] - b'0') as u32;
    if hour > 23 || minute > 59 {
        return None;
    }
    Some(sign * ((hour * 60 + minute) as i32 * 60))
}

/// Drop a `mailto:` prefix from an `ORGANIZER` value.
///
/// The check is on the ASCII-lowered copy, so no byte slice of `value` is
/// ever formed: a non-ASCII value can only fail the `starts_with` test,
/// never panic.
pub(crate) fn strip_mailto(value: &str) -> String {
    let value = value.trim();
    if value.to_ascii_lowercase().starts_with("mailto:") {
        value["mailto:".len()..].trim().to_string()
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- brief tests (verbatim) ---

    #[test]
    fn naive_ics_start_is_rejected() {
        let ics = "BEGIN:VCALENDAR\nMETHOD:REQUEST\nBEGIN:VEVENT\nSUMMARY:x\nDTSTART:20261202T100000\nEND:VEVENT\nEND:VCALENDAR";
        assert!(parse_invite(ics).is_err());
    }

    #[test]
    fn malformed_non_request_is_not_an_invite() {
        // METHOD is checked first: a PUBLISH with a floating DTSTART is not
        // a broken invitation, it is simply not an invitation.
        let ics = "BEGIN:VCALENDAR\nMETHOD:PUBLISH\nBEGIN:VEVENT\nSUMMARY:x\n\
                   DTSTART:20261202T100000\nEND:VEVENT\nEND:VCALENDAR";
        assert_eq!(parse_invite(ics).unwrap(), None);
    }

    // --- supplementary tests (beyond the brief) ---

    fn ics_with(start: &str, end: Option<&str>, method: Option<&str>) -> String {
        let mut out = String::from("BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:-//t//t//EN\n");
        if let Some(method) = method {
            out.push_str(&format!("METHOD:{method}\n"));
        }
        out.push_str("BEGIN:VEVENT\nUID:t-1@example.org\nDTSTAMP:20261201T100000Z\n");
        out.push_str(&format!("DTSTART:{start}\n"));
        if let Some(end) = end {
            out.push_str(&format!("DTEND:{end}\n"));
        }
        out.push_str("SUMMARY:x\nEND:VEVENT\nEND:VCALENDAR\n");
        out
    }

    #[test]
    fn utc_start_is_accepted() {
        let ev = parse_invite(&ics_with("20261202T100000Z", None, Some("REQUEST")))
            .unwrap()
            .unwrap();
        assert_eq!(ev.start, "2026-12-02T10:00:00Z");
        assert_eq!(ev.end, None);
    }

    #[test]
    fn tzid_resolving_to_vtimezone_is_accepted() {
        // Single-offset VTIMEZONE (no DST): one effective offset.
        let ics = "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\nBEGIN:VTIMEZONE\n\
                   TZID:Africa/Algiers\nBEGIN:STANDARD\nDTSTART:19700101T000000\n\
                   TZOFFSETFROM:+0100\nTZOFFSETTO:+0100\nTZNAME:CET\nEND:STANDARD\n\
                   END:VTIMEZONE\n\
                   BEGIN:VEVENT\nUID:t-2@example.org\nDTSTAMP:20261201T100000Z\n\
                   DTSTART;TZID=Africa/Algiers:20261202T100000\n\
                   SUMMARY:Winter meeting\nEND:VEVENT\nEND:VCALENDAR\n";
        let ev = parse_invite(ics).unwrap().unwrap();
        assert_eq!(ev.start, "2026-12-02T10:00:00+01:00");
    }

    #[test]
    fn dst_zone_tzid_is_rejected() {
        // Europe/Berlin with differing STANDARD (+01:00) and DAYLIGHT
        // (+02:00) offsets: the whole DST period used to mis-resolve; now
        // the TZID must be rejected, with the field named.
        let ics = "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\nBEGIN:VTIMEZONE\n\
                   TZID:Europe/Berlin\nBEGIN:STANDARD\nDTSTART:19701025T030000\n\
                   TZOFFSETFROM:+0200\nTZOFFSETTO:+0100\nTZNAME:CET\nEND:STANDARD\n\
                   BEGIN:DAYLIGHT\nDTSTART:19700329T020000\nTZOFFSETFROM:+0100\n\
                   TZOFFSETTO:+0200\nTZNAME:CEST\nEND:DAYLIGHT\nEND:VTIMEZONE\n\
                   BEGIN:VEVENT\nUID:t-3@example.org\nDTSTAMP:20261201T100000Z\n\
                   DTSTART;TZID=Europe/Berlin:20260715T100000\n\
                   SUMMARY:Summer meeting\nEND:VEVENT\nEND:VCALENDAR\n";
        let err = parse_invite(ics).unwrap_err();
        assert!(err.to_string().contains("DTSTART"), "{err}");
        assert!(err.to_string().contains("DST"), "{err}");
    }

    #[test]
    fn tzid_without_matching_vtimezone_is_rejected() {
        let ics = ics_with("20261202T100000", Some("20261202T110000"), Some("REQUEST"));
        let ics = ics.replace(
            "DTSTART:20261202T100000",
            "DTSTART;TZID=Nowhere/Land:20261202T100000",
        );
        let err = parse_invite(&ics).unwrap_err();
        assert!(err.to_string().contains("DTSTART"), "{err}");
    }

    #[test]
    fn naive_dtend_is_rejected() {
        let ics = ics_with("20261202T100000Z", Some("20261202T110000"), Some("REQUEST"));
        let err = parse_invite(&ics).unwrap_err();
        assert!(err.to_string().contains("DTEND"), "{err}");
    }

    #[test]
    fn non_request_method_is_not_an_invite() {
        let ics = ics_with("20261202T100000Z", None, Some("PUBLISH"));
        assert_eq!(parse_invite(&ics).unwrap(), None);
    }

    #[test]
    fn missing_method_is_not_an_invite() {
        let ics = ics_with("20261202T100000Z", None, None);
        assert_eq!(parse_invite(&ics).unwrap(), None);
    }

    #[test]
    fn request_method_is_case_insensitive() {
        let ics = ics_with("20261202T100000Z", None, Some("request"));
        let ev = parse_invite(&ics).unwrap().unwrap();
        assert_eq!(ev.start, "2026-12-02T10:00:00Z");
    }

    #[test]
    fn non_ascii_organizer_does_not_panic() {
        // Regression: `strip_mailto` used to byte-slice `value[..7]`, which
        // panics on a non-char-boundary for non-ASCII ORGANIZER values.
        let base = "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\nBEGIN:VEVENT\n\
                    UID:t-4@example.org\nDTSTAMP:20261201T100000Z\n\
                    DTSTART:20261202T100000Z\nSUMMARY:x\n";
        let ics = format!("{base}ORGANIZER:ÄÖÄÖÄÖÄÖ:x\nEND:VEVENT\nEND:VCALENDAR\n");
        let ev = parse_invite(&ics).unwrap().unwrap();
        assert_eq!(ev.organizer.as_deref(), Some("ÄÖÄÖÄÖÄÖ:x"));

        let ics = format!("{base}ORGANIZER:mailto:äö@example.org\nEND:VEVENT\nEND:VCALENDAR\n");
        let ev = parse_invite(&ics).unwrap().unwrap();
        assert_eq!(ev.organizer.as_deref(), Some("äö@example.org"));
    }

    #[test]
    fn calendar_without_vevent_is_not_an_invite() {
        let ics = "BEGIN:VCALENDAR\nVERSION:2.0\nMETHOD:REQUEST\nEND:VCALENDAR\n";
        assert_eq!(parse_invite(ics).unwrap(), None);
    }

    #[test]
    fn missing_dtstart_is_an_error() {
        let ics = "BEGIN:VCALENDAR\nMETHOD:REQUEST\nBEGIN:VEVENT\nUID:t-9@x\n\
                   SUMMARY:x\nEND:VEVENT\nEND:VCALENDAR\n";
        let err = parse_invite(ics).unwrap_err();
        assert!(err.to_string().contains("DTSTART"), "{err}");
    }

    #[test]
    fn unparseable_input_is_an_error() {
        assert!(parse_invite("definitely not an ics").is_err());
    }

    #[test]
    fn snapshot_invite_facts() {
        let ics = include_bytes!("../testdata/eml/invite.eml");
        // The ICS is the text/calendar part of the fixture; extract it
        // through the same entry point the pipeline uses.
        let e = crate::extract::extract(ics, 6000).unwrap();
        let ev = parse_invite(e.ics.as_deref().unwrap()).unwrap().unwrap();
        insta::assert_json_snapshot!(serde_json::to_value(&ev).unwrap());
    }
}
