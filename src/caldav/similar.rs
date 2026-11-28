//! Similarity rules for incoming event facts (design spec §11).
//!
//! Rules, evaluated in order — the first match wins:
//! 1. same UID exists → `Duplicate`
//! 2. equal normalized summaries with starts within 5 minutes → `Duplicate`
//! 3. intervals overlap after padding both by 15 minutes → `DuplicateLike`
//!    when the summary token Jaccard is ≥ 0.6, else `Busy`
//! 4. otherwise → `Free`
//!
//! `Duplicate` is dropped (no queue, no notify); `DuplicateLike`/`Busy`
//! are queued with the conflicting event's summary and time. A machine
//! never silently creates into an occupied slot.

use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};

use crate::caldav::ExistingEvent;
use crate::caldav::vevent::DEFAULT_DURATION;
use crate::model::EventFacts;
use anyhow::{Result, bail};

/// The outcome of the similarity rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Similarity {
    /// Same UID (or identical summary at (near) the same time): drop.
    Duplicate,
    /// Overlapping event with a similar summary: queue, do not create.
    DuplicateLike,
    /// Overlapping event with an unrelated summary: queue, do not create.
    Busy,
    /// No rule matched: safe to create.
    Free,
}

/// Rule 2: candidate and existing starts may differ by at most this much.
pub const START_TOLERANCE: Duration = Duration::minutes(5);
/// Rule 3: both intervals are padded by this much before the overlap test.
pub const OVERLAP_PADDING: Duration = Duration::minutes(15);
/// Rule 3: at or above this token Jaccard the overlap is `DuplicateLike`.
pub const JACCARD_THRESHOLD: f64 = 0.6;

/// Apply the similarity rules to `candidate` against `existing`.
pub fn compare(
    uid: &str,
    candidate: &EventFacts,
    existing: &[ExistingEvent],
) -> Result<Similarity> {
    classify(uid, candidate, existing).map(|(similarity, _)| similarity)
}

/// The first existing event that collides under rule 2 or rule 3 (the rules
/// that name another event), or `None` for pure-UID duplicates and `Free`.
pub fn colliding<'a>(
    uid: &str,
    candidate: &EventFacts,
    existing: &'a [ExistingEvent],
) -> Result<Option<&'a ExistingEvent>> {
    classify(uid, candidate, existing).map(|(_, index)| index.and_then(|i| existing.get(i)))
}

/// The rules as one scan, returning the outcome and the index of the
/// conflicting event (rules 2/3 only) so [`compare`] and [`colliding`]
/// cannot drift apart.
fn classify(
    uid: &str,
    candidate: &EventFacts,
    existing: &[ExistingEvent],
) -> Result<(Similarity, Option<usize>)> {
    let (start, end) = range(candidate)?;
    let norm_candidate = normalize_summary(&candidate.summary);

    if existing.iter().any(|e| e.uid == uid) {
        return Ok((Similarity::Duplicate, None));
    }
    if let Some(i) = existing.iter().position(|e| {
        normalize_summary(&e.summary) == norm_candidate
            && (e.start - start).abs() <= START_TOLERANCE
    }) {
        return Ok((Similarity::Duplicate, Some(i)));
    }
    for (i, event) in existing.iter().enumerate() {
        if overlaps(start, end, event.start, event.end) {
            let similarity = jaccard(&norm_candidate, &normalize_summary(&event.summary));
            return Ok((
                if similarity >= JACCARD_THRESHOLD {
                    Similarity::DuplicateLike
                } else {
                    Similarity::Busy
                },
                Some(i),
            ));
        }
    }
    Ok((Similarity::Free, None))
}

/// The candidate's `[start, end]`; a missing `end` defaults to
/// `start + 30 min`. Naive (offsetless) times are errors.
pub fn range(candidate: &EventFacts) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let start = parse_time("start", &candidate.start)?;
    let end = match candidate.end.as_deref() {
        Some(raw) => {
            let end = parse_time("end", raw)?;
            if end < start {
                bail!(
                    "event end ({raw}) is before start ({}); refusing to compare",
                    candidate.start
                );
            }
            end
        }
        None => start + DEFAULT_DURATION,
    };
    Ok((start, end))
}

/// Lowercase, strip leading `re:`/`fwd:`/`invitation:` prefixes (repeated),
/// collapse whitespace, and strip punctuation.
pub fn normalize_summary(input: &str) -> String {
    let lowered = input.to_lowercase();
    let mut s = lowered.as_str();
    loop {
        let trimmed = s.trim_start();
        let stripped = trimmed
            .strip_prefix("re:")
            .or_else(|| trimmed.strip_prefix("fwd:"))
            .or_else(|| trimmed.strip_prefix("invitation:"));
        match stripped {
            Some(rest) => s = rest,
            None => {
                s = trimmed;
                break;
            }
        }
    }
    s.split_whitespace()
        .map(|token| {
            token
                .chars()
                .filter(|c| c.is_alphanumeric())
                .collect::<String>()
        })
        .filter(|token| !token.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Jaccard similarity of the whitespace token sets of `a` and `b`.
pub fn jaccard(a: &str, b: &str) -> f64 {
    let a: HashSet<&str> = a.split_whitespace().collect();
    let b: HashSet<&str> = b.split_whitespace().collect();
    let union = a.union(&b).count();
    if union == 0 {
        return 0.0;
    }
    a.intersection(&b).count() as f64 / union as f64
}

/// Overlap after padding both intervals by `OVERLAP_PADDING`.
fn overlaps(
    c_start: DateTime<Utc>,
    c_end: DateTime<Utc>,
    e_start: DateTime<Utc>,
    e_end: DateTime<Utc>,
) -> bool {
    c_start - OVERLAP_PADDING < e_end + OVERLAP_PADDING
        && e_start - OVERLAP_PADDING < c_end + OVERLAP_PADDING
}

/// An RFC 3339 time with an explicit offset, as UTC. Naive times error.
fn parse_time(field: &str, raw: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            anyhow::anyhow!(
                "event {field} {raw:?} is not an RFC 3339 time with an explicit offset; naive times are rejected"
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caldav::vevent::derive_uid;

    fn ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn facts_with(start: &str, end: Option<&str>, summary: &str) -> EventFacts {
        EventFacts {
            summary: summary.into(),
            start: start.into(),
            end: end.map(str::to_string),
            location: None,
            organizer: None,
        }
    }

    fn existing(uid: &str, summary: &str, start: &str, end: &str) -> ExistingEvent {
        ExistingEvent {
            uid: uid.into(),
            summary: summary.into(),
            start: ts(start),
            end: ts(end),
            organizer: None,
        }
    }

    // --- brief tests ---

    #[test]
    fn same_uid_is_duplicate() {
        let uid = derive_uid("work", "<invite-1@example.org>");
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Kickoff");
        let existing = vec![existing(
            &uid,
            "Something else entirely",
            "2026-12-01T09:00:00Z",
            "2026-12-01T10:00:00Z",
        )];
        assert_eq!(
            compare(&uid, &candidate, &existing).unwrap(),
            Similarity::Duplicate
        );
    }

    #[test]
    fn same_normalized_summary_within_five_minutes_is_duplicate() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Re: Kickoff");
        let existing = vec![existing(
            "other@krantz.local",
            "kickoff",
            "2026-12-01T10:03:00Z",
            "2026-12-01T10:33:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::Duplicate
        );
    }

    #[test]
    fn reworded_overlap_is_duplicate_like() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Team sync about roadmap");
        let existing = vec![existing(
            "e@krantz.local",
            "Team sync about the roadmap",
            "2026-12-01T10:15:00Z",
            "2026-12-01T11:00:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::DuplicateLike
        );
    }

    #[test]
    fn unrelated_overlap_is_busy() {
        let candidate = facts_with("2026-12-01T10:15:00Z", None, "Re: Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "Dentist appointment",
            "2026-12-01T10:00:00Z",
            "2026-12-01T11:00:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::Busy
        );
    }

    #[test]
    fn disjoint_is_free() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Re: Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "Dentist appointment",
            "2026-12-01T12:00:00Z",
            "2026-12-01T13:00:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::Free
        );
    }

    #[test]
    fn naive_candidate_time_is_an_error() {
        let candidate = facts_with("2026-12-01T10:00:00", None, "Kickoff");
        assert!(compare("uid", &candidate, &[]).is_err());
    }

    // --- supplementary tests ---

    #[test]
    fn same_summary_far_apart_is_free() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "kickoff",
            "2026-12-01T11:00:00Z",
            "2026-12-01T11:30:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::Free
        );
    }

    #[test]
    fn same_summary_overlapping_is_duplicate_like() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "kickoff",
            "2026-12-01T10:15:00Z",
            "2026-12-01T11:00:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::DuplicateLike
        );
    }

    #[test]
    fn padding_catches_a_ten_minute_gap() {
        // 10:00-10:30 vs 10:40-11:00: a 10-minute gap, inside the 15-minute
        // pad, so the slot counts as occupied.
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Re: Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "Dentist appointment",
            "2026-12-01T10:40:00Z",
            "2026-12-01T11:00:00Z",
        )];
        assert_eq!(
            compare("uid@krantz.local", &candidate, &existing).unwrap(),
            Similarity::Busy
        );
    }

    #[test]
    fn empty_existing_is_free() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Kickoff");
        assert_eq!(
            compare("uid@krantz.local", &candidate, &[]).unwrap(),
            Similarity::Free
        );
    }

    #[test]
    fn naive_existing_end_is_not_an_error_source_for_candidate() {
        // The candidate's own times are what must be parseable; the error
        // names the offending field.
        let candidate = facts_with("2026-12-01T10:00:00Z", Some("2026-12-01T11:00:00"), "K");
        let err = compare("uid", &candidate, &[]).unwrap_err();
        assert!(err.to_string().contains("end"), "unexpected error: {err}");
    }

    #[test]
    fn normalize_strips_prefixes_whitespace_and_punctuation() {
        assert_eq!(normalize_summary("Re: Kickoff"), "kickoff");
        assert_eq!(normalize_summary("Fwd: Re:  Kickoff!! "), "kickoff");
        assert_eq!(normalize_summary("Invitation: Team  Sync"), "team sync");
        assert_eq!(normalize_summary("Re: Re: Re: x"), "x");
        assert_eq!(normalize_summary("a;b,c\\d"), "abcd");
        assert_eq!(normalize_summary("a , b ; c"), "a b c");
    }

    #[test]
    fn jaccard_is_symmetric_and_bounded() {
        assert_eq!(jaccard("a b", "a b"), 1.0);
        assert_eq!(jaccard("a b", "c d"), 0.0);
        assert_eq!(jaccard("", ""), 0.0);
        assert_eq!(jaccard("a b c", "a b d"), 0.5);
        let j = jaccard("x", "y z");
        assert!((0.0..=1.0).contains(&j));
        assert_eq!(jaccard("a b", "b a"), jaccard("b a", "a b"));
    }

    #[test]
    fn colliding_names_the_conflicting_event() {
        let candidate = facts_with("2026-12-01T10:15:00Z", None, "Re: Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "Dentist appointment",
            "2026-12-01T10:00:00Z",
            "2026-12-01T11:00:00Z",
        )];
        assert_eq!(
            colliding("uid@krantz.local", &candidate, &existing)
                .unwrap()
                .map(|e| e.uid.as_str()),
            Some("e@krantz.local")
        );
    }

    #[test]
    fn colliding_is_none_for_free_slots() {
        let candidate = facts_with("2026-12-01T10:00:00Z", None, "Re: Kickoff");
        let existing = vec![existing(
            "e@krantz.local",
            "Dentist appointment",
            "2026-12-01T12:00:00Z",
            "2026-12-01T13:00:00Z",
        )];
        assert_eq!(
            colliding("uid@krantz.local", &candidate, &existing).unwrap(),
            None
        );
    }
}
