//! `calendar.*` actions: tentative holds and event creation (design spec
//! §10/§11).
//!
//! Every creation is preceded by a search over `[start - pad, end + pad]`
//! and the similarity rules; a conflict never creates an event silently —
//! it queues the plan with the conflicting summary and time.

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::json;

use crate::actions::Outcome;
use crate::caldav::similar::{self, Similarity};
use crate::caldav::vevent::{self, EventStatus};
use crate::caldav::{CalendarStore, ExistingEvent};
use crate::config::Config;
use crate::model::{Action, EventFacts, Facts, MessageRef};
use anyhow::{Context, Result, bail};

/// Execute one `calendar.*` action against `cal`.
///
/// The search window is `[start - pad, end + pad]` with `pad =
/// search_pad_days` of the first configured calendar (the MVP runs one
/// calendar per daemon). Duplicates are skipped; `DuplicateLike`/`Busy`
/// are queued with the conflicting event's summary and time; only `Free`
/// writes an event (never with undo: the event is krantz's own, a stable
/// UID makes a re-run a no-op).
pub fn execute_calendar(
    action: &Action,
    msg: &MessageRef,
    facts: &Facts,
    cal: &mut dyn CalendarStore,
    cfg: &Config,
    now: DateTime<Utc>,
    approved: bool,
) -> Result<Outcome> {
    let facts = facts
        .event
        .as_ref()
        .context("calendar action requires event facts (a start time)")?;

    let (status, effective) = match action {
        Action::CalendarCreateEvent => (EventStatus::Confirmed, facts.clone()),
        Action::CalendarTentativeHold { duration_minutes } => {
            let mut effective = facts.clone();
            if effective.end.is_none() {
                let start = similar::range(&effective)?.0;
                effective.end = Some(
                    (start + Duration::minutes(i64::from(*duration_minutes)))
                        .to_rfc3339_opts(SecondsFormat::Secs, true),
                );
            }
            (EventStatus::Tentative, effective)
        }
        other => bail!("unexpected action {other:?} for the calendar executor"),
    };

    let pad_days = cfg
        .calendars
        .values()
        .next()
        .map(|calendar| calendar.search_pad_days)
        .context("no [calendar.NAME] table configured")?;
    let pad = Duration::days(pad_days);
    let (start, end) = similar::range(&effective)?;
    let uid = vevent::derive_uid(&msg.account, &msg.message_id);
    let existing = cal.search(start - pad, end + pad)?;
    let similarity = similar::compare(&uid, &effective, &existing)?;
    // An explicit approval still never duplicates krantz's own event: the
    // exact UID is checked before bypassing the conflict rules.
    if approved && similarity != Similarity::Duplicate {
        return create_event(cal, &effective, &uid, status, now);
    }

    match similarity {
        Similarity::Duplicate => Ok(Outcome::Skipped {
            reason: format!(
                "duplicate: an event with uid {uid} (or the same summary at the same time) already exists"
            ),
        }),
        Similarity::DuplicateLike => {
            let other = conflicting_event(&uid, &effective, &existing)?;
            Ok(Outcome::Queued {
                reason: format!(
                    "duplicate-like: a similar event already exists: {:?} ({} - {})",
                    other.summary,
                    fmt_dt(other.start),
                    fmt_dt(other.end)
                ),
            })
        }
        Similarity::Busy => {
            let other = conflicting_event(&uid, &effective, &existing)?;
            Ok(Outcome::Queued {
                reason: format!(
                    "busy: existing event {:?} ({} - {}) overlaps the requested slot",
                    other.summary,
                    fmt_dt(other.start),
                    fmt_dt(other.end)
                ),
            })
        }
        Similarity::Free => create_event(cal, &effective, &uid, status, now),
    }
}

/// Write the event through `cal`; a stable UID makes a re-run a no-op on the
/// server even when the local search raced with another writer.
fn create_event(
    cal: &mut dyn CalendarStore,
    effective: &EventFacts,
    uid: &str,
    status: EventStatus,
    now: DateTime<Utc>,
) -> Result<Outcome> {
    let ics = vevent::build_event(effective, uid, status, now)?;
    cal.create(uid, &ics)?;
    Ok(Outcome::Done {
        undo: None,
        detail: json!({ "uid": uid }),
    })
}

/// The existing event named by `compare` (rules 2/3); it must exist for a
/// `DuplicateLike`/`Busy` outcome.
fn conflicting_event<'a>(
    uid: &str,
    candidate: &EventFacts,
    existing: &'a [ExistingEvent],
) -> Result<&'a ExistingEvent> {
    similar::colliding(uid, candidate, existing)?
        .context("conflict reported but no conflicting event found")
}

/// RFC 3339 with a `Z` suffix for audit strings.
fn fmt_dt(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caldav::vevent;

    /// Records searches and creations; serves `events` for every search.
    struct FakeStore {
        events: Vec<ExistingEvent>,
        search_windows: Vec<(DateTime<Utc>, DateTime<Utc>)>,
        created: Vec<(String, String)>,
    }

    impl FakeStore {
        fn new(events: Vec<ExistingEvent>) -> Self {
            Self {
                events,
                search_windows: vec![],
                created: vec![],
            }
        }
    }

    impl CalendarStore for FakeStore {
        fn search(
            &mut self,
            start: DateTime<Utc>,
            end: DateTime<Utc>,
        ) -> Result<Vec<ExistingEvent>> {
            self.search_windows.push((start, end));
            Ok(self.events.clone())
        }

        fn create(&mut self, uid: &str, ics: &str) -> Result<()> {
            self.created.push((uid.to_string(), ics.to_string()));
            Ok(())
        }
    }

    const CONFIG_TEMPLATE: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false
allow_insecure = true

[llm]
base_url = "http://127.0.0.1:0/v1"
model = "test"
timeout_seconds = 5
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[calendar.personal]
url = "http://127.0.0.1:0/dav/personal/"
username = "me@example.org"
password_cmd = ["true"]
display_name = "Personal"
search_pad_days = __PAD__

[notify]
backend = "none"

[limits]
"#;

    fn config(pad_days: i64) -> Config {
        Config::parse(
            CONFIG_TEMPLATE
                .replace("__PAD__", &pad_days.to_string())
                .as_str(),
        )
        .unwrap()
    }

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    const MSG: &str = "<invite-1@example.org>";

    fn msg() -> MessageRef {
        MessageRef {
            account: "work".into(),
            folder: "INBOX".into(),
            uid: 4711,
            uidvalidity: 1,
            message_id: MSG.into(),
        }
    }

    fn facts(summary: &str, start: &str, end: Option<&str>) -> Facts {
        Facts {
            deadline: None,
            amount: None,
            event: Some(crate::model::EventFacts {
                summary: summary.into(),
                start: start.into(),
                end: end.map(str::to_string),
                location: None,
                organizer: None,
            }),
            needs_reply: None,
            language: None,
        }
    }

    fn existing(summary: &str, start: &str, end: &str) -> ExistingEvent {
        ExistingEvent {
            uid: "other@krantz.local".into(),
            summary: summary.into(),
            start: ts(start),
            end: ts(end),
            organizer: None,
        }
    }

    fn now() -> DateTime<Utc> {
        ts("2026-11-28T08:00:00Z")
    }

    // --- brief-equivalent tests (execute_calendar; the dispatcher itself
    //     lands with the integration batch) ---

    #[test]
    fn free_slot_creates_confirmed_event() {
        let mut cal = FakeStore::new(vec![]);
        let outcome = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:00:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        let uid = vevent::derive_uid("work", MSG);
        match outcome {
            Outcome::Done { undo: None, detail } => {
                assert_eq!(detail["uid"], json!(uid));
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert_eq!(cal.created.len(), 1);
        assert_eq!(cal.created[0].0, uid);
        assert!(cal.created[0].1.contains("STATUS:CONFIRMED\r\n"));
        assert!(cal.created[0].1.contains("DTSTART:20261201T100000Z\r\n"));
    }

    #[test]
    fn tentative_hold_writes_tentative_status_and_duration() {
        let mut cal = FakeStore::new(vec![]);
        let outcome = execute_calendar(
            &Action::CalendarTentativeHold {
                duration_minutes: 45,
            },
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:00:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Done { .. }));
        assert_eq!(cal.created.len(), 1);
        assert!(cal.created[0].1.contains("STATUS:TENTATIVE\r\n"));
        assert!(cal.created[0].1.contains("DTEND:20261201T104500Z\r\n"));
    }

    #[test]
    fn same_uid_is_skipped_without_create() {
        let uid = vevent::derive_uid("work", MSG);
        let mut cal = FakeStore::new(vec![existing(
            "Kickoff",
            "2026-12-01T10:00:00Z",
            "2026-12-01T11:00:00Z",
        )]);
        cal.events[0].uid = uid.clone();
        let outcome = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:00:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Skipped { .. }), "{outcome:?}");
        assert!(cal.created.is_empty());
    }

    #[test]
    fn identical_summary_close_time_is_skipped() {
        let mut cal = FakeStore::new(vec![existing(
            "kickoff",
            "2026-12-01T10:03:00Z",
            "2026-12-01T10:33:00Z",
        )]);
        let outcome = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:00:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Skipped { .. }), "{outcome:?}");
        assert!(cal.created.is_empty());
    }

    #[test]
    fn busy_slot_is_queued_with_conflict_info() {
        let mut cal = FakeStore::new(vec![existing(
            "Dentist",
            "2026-12-01T10:00:00Z",
            "2026-12-01T11:00:00Z",
        )]);
        let outcome = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:15:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        match outcome {
            Outcome::Queued { reason } => {
                assert!(reason.contains("Dentist"), "reason: {reason}");
                assert!(reason.contains("10:00"), "reason: {reason}");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(cal.created.is_empty());
    }

    #[test]
    fn similar_event_is_queued() {
        let mut cal = FakeStore::new(vec![existing(
            "Team sync about roadmap",
            "2026-12-01T10:30:00Z",
            "2026-12-01T11:30:00Z",
        )]);
        let outcome = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Team sync about the roadmap", "2026-12-01T10:15:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        match outcome {
            Outcome::Queued { reason } => {
                assert!(
                    reason.to_lowercase().contains("similar"),
                    "reason: {reason}"
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
        assert!(cal.created.is_empty());
    }

    #[test]
    fn missing_event_facts_is_error() {
        let mut cal = FakeStore::new(vec![]);
        let facts = Facts {
            deadline: None,
            amount: None,
            event: None,
            needs_reply: None,
            language: None,
        };
        assert!(
            execute_calendar(
                &Action::CalendarCreateEvent,
                &msg(),
                &facts,
                &mut cal,
                &config(1),
                now(),
                false,
            )
            .is_err()
        );
        assert!(cal.created.is_empty());
    }

    #[test]
    fn search_window_is_padded_by_config_days() {
        let mut cal = FakeStore::new(vec![]);
        let _ = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts(
                "Re: Kickoff",
                "2026-12-01T10:00:00Z",
                Some("2026-12-01T11:00:00Z"),
            ),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        assert_eq!(cal.search_windows.len(), 1);
        let (start, end) = cal.search_windows[0];
        assert_eq!(start, ts("2026-11-30T10:00:00Z"));
        assert_eq!(end, ts("2026-12-02T11:00:00Z"));
    }

    #[test]
    fn create_failure_is_an_error_and_reports_412_text() {
        struct FailingStore;
        impl CalendarStore for FailingStore {
            fn search(
                &mut self,
                _s: DateTime<Utc>,
                _e: DateTime<Utc>,
            ) -> Result<Vec<ExistingEvent>> {
                Ok(vec![])
            }
            fn create(&mut self, _uid: &str, _ics: &str) -> Result<()> {
                bail!(
                    "event already exists: http://x/dav/krantz-0@krantz.local.ics (412 Precondition Failed); treated as duplicate"
                )
            }
        }
        let mut cal = FailingStore;
        let err = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:00:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
    }

    // --- correctness-review regressions ---

    #[test]
    fn approved_conflict_creates_the_event() {
        // Automatic execution queues the conflict ...
        let conflict = || {
            FakeStore::new(vec![existing(
                "Dentist",
                "2026-12-01T10:00:00Z",
                "2026-12-01T11:00:00Z",
            )])
        };
        let mut cal = conflict();
        let auto = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:15:00Z", None),
            &mut cal,
            &config(1),
            now(),
            false,
        )
        .unwrap();
        assert!(matches!(auto, Outcome::Queued { .. }), "{auto:?}");
        assert!(cal.created.is_empty());

        // ... but the human explicitly approved this exact plan, so the
        // approved execution must create it instead of re-queueing itself.
        let mut cal = conflict();
        let approved = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:15:00Z", None),
            &mut cal,
            &config(1),
            now(),
            true,
        )
        .unwrap();
        assert!(matches!(approved, Outcome::Done { .. }), "{approved:?}");
        assert_eq!(cal.created.len(), 1, "an approved conflict must be created");
    }

    #[test]
    fn approved_execution_still_dedupes_the_exact_uid() {
        let uid = vevent::derive_uid("work", MSG);
        let mut cal = FakeStore::new(vec![existing(
            "Dentist",
            "2026-12-01T10:00:00Z",
            "2026-12-01T11:00:00Z",
        )]);
        cal.events[0].uid = uid.clone();
        let outcome = execute_calendar(
            &Action::CalendarCreateEvent,
            &msg(),
            &facts("Re: Kickoff", "2026-12-01T10:15:00Z", None),
            &mut cal,
            &config(1),
            now(),
            true,
        )
        .unwrap();
        assert!(matches!(outcome, Outcome::Skipped { .. }), "{outcome:?}");
        assert!(
            cal.created.is_empty(),
            "the same UID must never be created twice, even when approved"
        );
    }
}
