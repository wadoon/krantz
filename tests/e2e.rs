//! Task 23: end-to-end dry run — one invite message becomes a queued hold,
//! is approved, executed against a fake calendar, and audited.
//!
//! The test drives the real pipeline: the real category parser, the real
//! email extractor, the real policy engine, the real queue and the real
//! runtime. Only the network edges (IMAP, CalDAV, LLM, notifications) are
//! faked.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use krantz::caldav::{CalendarStore, ExistingEvent};
use krantz::categories::CategorySet;
use krantz::config::Config;
use krantz::daemon::Runtime;
use krantz::imapx::{Capabilities, MailSource};
use krantz::llm::Classifier;
use krantz::model::{Action, Classification, EventFacts, Extracted, Facts, Mode};
use krantz::notify::{Notification, Notifier};
use krantz::paths::Paths;

// --- fakes ---------------------------------------------------------------

/// An in-memory mailbox with one canned message and a call log.
struct FakeMail {
    messages: BTreeMap<u32, Vec<u8>>,
    uidvalidity: u32,
    calls: Vec<String>,
}

impl FakeMail {
    fn new() -> Self {
        Self {
            messages: BTreeMap::new(),
            uidvalidity: 1,
            calls: Vec::new(),
        }
    }

    fn add(&mut self, uid: u32, message_id: &str, subject: &str, body: &str) {
        let raw = format!(
            "From: Alice <alice@example.org>\r\nTo: me@example.org\r\n\
             Subject: {subject}\r\nMessage-ID: {message_id}\r\n\
             Date: Sat, 28 Nov 2026 09:00:00 +0100\r\n\r\n{body}\r\n"
        );
        self.messages.insert(uid, raw.into_bytes());
    }
}

impl MailSource for FakeMail {
    fn list(&mut self) -> anyhow::Result<Vec<String>> {
        Ok(vec!["INBOX".to_string()])
    }

    fn select(&mut self, folder: &str) -> anyhow::Result<u32> {
        self.calls.push(format!("select {folder}"));
        Ok(self.uidvalidity)
    }

    fn search_new(&mut self, last_uid: u32) -> anyhow::Result<Vec<u32>> {
        self.calls.push(format!("search_new {last_uid}"));
        Ok(self
            .messages
            .keys()
            .copied()
            .filter(|uid| *uid > last_uid)
            .collect())
    }

    fn search_since(&mut self, days: u32) -> anyhow::Result<Vec<u32>> {
        self.calls.push(format!("search_since {days}"));
        Ok(self.messages.keys().copied().collect())
    }

    fn fetch(&mut self, uid: u32, _max_bytes: usize) -> anyhow::Result<Vec<u8>> {
        self.calls.push(format!("fetch {uid}"));
        self.messages
            .get(&uid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no message with uid {uid}"))
    }

    fn move_uid(&mut self, uid: u32, dest: &str) -> anyhow::Result<()> {
        self.calls.push(format!("move {uid} -> {dest}"));
        Ok(())
    }

    fn copy_uid(&mut self, uid: u32, dest: &str) -> anyhow::Result<()> {
        self.calls.push(format!("copy {uid} -> {dest}"));
        Ok(())
    }

    fn store_flag(&mut self, uid: u32, flag: &str, add: bool) -> anyhow::Result<()> {
        let op = if add { "+" } else { "-" };
        self.calls.push(format!("store {uid} {op}{flag}"));
        Ok(())
    }

    fn expunge_uid(&mut self, uid: u32) -> anyhow::Result<()> {
        self.calls.push(format!("expunge {uid}"));
        Ok(())
    }

    fn contains(&mut self, folder: &str, message_id: &str) -> anyhow::Result<bool> {
        self.calls.push(format!("contains {folder} {message_id}"));
        Ok(false)
    }

    fn find_uid_by_message_id(
        &mut self,
        folder: &str,
        message_id: &str,
    ) -> anyhow::Result<Option<u32>> {
        self.calls.push(format!("find {folder} {message_id}"));
        Ok(None)
    }

    fn caps(&self) -> Capabilities {
        Capabilities {
            move_: false,
            uidplus: true,
            idle: false,
        }
    }
}

/// A classifier that always answers `meeting-invite` with confidence 0.9
/// and one event fact.
struct FakeClassifier;

impl Classifier for FakeClassifier {
    fn classify(&mut self, _ex: &Extracted) -> anyhow::Result<Classification> {
        Ok(Classification {
            category: "meeting-invite".to_string(),
            confidence: 0.9,
            reason: "fake classifier".to_string(),
            facts: Facts {
                event: Some(EventFacts {
                    summary: "Kickoff".to_string(),
                    start: "2026-12-03T10:00:00Z".to_string(),
                    end: None,
                    location: Some("Room 1".to_string()),
                    organizer: None,
                }),
                ..Facts::default()
            },
            project: None,
            project_confidence: 0.0,
        })
    }
}

/// A notifier that never fires (the test plan has no notify action).
struct NoNotifier;

impl Notifier for NoNotifier {
    fn notify(&mut self, _n: &Notification) -> anyhow::Result<()> {
        Ok(())
    }
}

// --- fixtures ------------------------------------------------------------

const CONFIG_TOML: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false
poll_interval_seconds = 60

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
timeout_seconds = 1
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"
username = "me@example.org"
password_cmd = ["true"]
watch = ["INBOX"]
max_message_bytes = 65536

[calendar.personal]
url = "https://dav.example.org/calendars/me/personal/"
username = "me@example.org"
password_cmd = ["true"]
display_name = "Personal"
search_pad_days = 1

[notify]
backend = "none"

[limits]
"#;

/// The real category-file format, parsed by the real parser.
const CATEGORIES_MD: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++

## Meeting invite
A calendar invitation, or a mail proposing a concrete meeting time.

```krantz-actions
[[queue]]
action = "calendar.create_event"
params = {}
```

## Needs review
Anything that does not clearly fit another category.

```krantz-actions
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
"#;

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-11-28T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

/// The file count in `dir` (missing directory = 0).
fn file_count(dir: &std::path::Path) -> usize {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.filter_map(|e| e.ok()).count(),
        Err(_) => 0,
    }
}

// --- the end-to-end test -------------------------------------------------

#[test]
fn one_invite_becomes_a_queued_hold_then_executes() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = Paths::under(tmp.path());
    paths.ensure().unwrap();

    let cfg = Config::parse(CONFIG_TOML).unwrap();
    // The real parser and the real policy gate are exercised.
    let cats = CategorySet::parse(CATEGORIES_MD).unwrap();

    let mut mail = FakeMail::new();
    mail.add(
        1,
        "<invite-1@example.org>",
        "Meeting invitation: Kickoff",
        "Let's meet on 3 December at 10:00 UTC.",
    );

    // The calendar must be observable after the runtime has taken ownership;
    // the fake records into a shared cell the test keeps.
    let created: std::rc::Rc<std::cell::RefCell<Vec<(String, String)>>> = Default::default();
    struct SharedCalendar(std::rc::Rc<std::cell::RefCell<Vec<(String, String)>>>);
    impl CalendarStore for SharedCalendar {
        fn search(
            &mut self,
            _start: DateTime<Utc>,
            _end: DateTime<Utc>,
        ) -> anyhow::Result<Vec<ExistingEvent>> {
            Ok(Vec::new())
        }
        fn create(&mut self, uid: &str, ics: &str) -> anyhow::Result<()> {
            self.0.borrow_mut().push((uid.to_string(), ics.to_string()));
            Ok(())
        }
    }

    let mut rt = Runtime::with_deps(
        cfg,
        cats,
        paths.clone(),
        Box::new(mail),
        Box::new(SharedCalendar(created.clone())),
        Box::new(NoNotifier),
        Box::new(FakeClassifier),
    )
    .unwrap();

    // 1) Poll: one invite -> classification -> queued calendar action.
    rt.poll_due(now()).unwrap();

    let queue = krantz::store::queue::Queue::new(paths.state_dir.clone());
    let pending = queue.pending().unwrap();
    assert_eq!(pending.len(), 1, "exactly one pending item: {pending:?}");
    assert_eq!(file_count(&paths.pending_dir), 1);

    let item = &pending[0];
    assert_eq!(item.category, "meeting-invite");
    assert_eq!(item.confidence, 0.9);
    assert_eq!(
        item.plan,
        vec![krantz::model::PlanItem {
            action: Action::CalendarCreateEvent,
            mode: Mode::Queue,
        }],
        "the category's queue action must be queued by the policy"
    );
    assert!(
        created.borrow().is_empty(),
        "polling must not create an event"
    );

    // 2) Approve through the real CLI path.
    krantz::cli::approve(&paths, &item.id).unwrap();
    assert!(
        paths
            .decisions_dir
            .join(format!("{}.json", item.id))
            .is_file(),
        "approve must write a decision file"
    );

    // 3) Tick: the approved item executes against the fake calendar.
    rt.tick(now() + chrono::Duration::seconds(1)).unwrap();

    let created = created.borrow();
    assert_eq!(
        created.len(),
        1,
        "the calendar must be created exactly once"
    );
    assert!(
        created[0].1.contains("STATUS:CONFIRMED\r\n"),
        "a calendar.create_event is confirmed: {}",
        created[0].1
    );

    // 4) The queue is drained and the audit trail records both stages.
    assert_eq!(file_count(&paths.pending_dir), 0, "pending/ must be empty");

    let audit = std::fs::read_to_string(&paths.audit_file).unwrap();
    let classification = audit
        .lines()
        .find(|l| l.contains("\"kind\":\"classification\""))
        .unwrap_or_else(|| panic!("no classification audit line: {audit}"));
    assert!(
        classification.contains("\"category\":\"meeting-invite\""),
        "{classification}"
    );
    let action = audit
        .lines()
        .find(|l| l.contains("\"kind\":\"action\""))
        .unwrap_or_else(|| panic!("no action audit line: {audit}"));
    assert!(
        action.contains("\"action\":\"calendar.create_event\""),
        "{action}"
    );
    assert!(action.contains("\"status\":\"ok\""), "{action}");
}

/// The shipped examples must load with the real loaders.
#[test]
fn examples_are_parseable() {
    let cfg = Config::parse(include_str!("../examples/config.toml")).unwrap();
    assert!(!cfg.accounts.is_empty());
    let cats = CategorySet::parse(include_str!("../examples/categories.md")).unwrap();
    assert!(!cats.categories.is_empty());
    // The default category exists and is notify-only (parser-enforced).
    assert!(cats.get(&cats.default_category).is_some());
}
