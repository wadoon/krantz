//! End-to-end journal loop (design §13, Task 14).
//!
//! One mail travels through the real poll pipeline — the real extractor, the
//! real policy engine, the real journal registry/store/guard/audit — while the
//! network edges (IMAP, the classifier, and the journal model) are fakes.
//!
//! The test proves five things a unit test cannot:
//!
//! 1. a project-labeled classification reaches the runtime's journal sink, and
//!    a new thread plus `SUMMARY.md`, `INDEX.md`, and `AUDIT.md` appear;
//! 2. the next mail is routed to the existing thread (the model sees it as a
//!    candidate), the thread grows, and the summary changes;
//! 3. a guard-tripped proposal is written to `pending/` and leaves every
//!    journal file untouched;
//! 4. default `accept` still refuses a shrinking proposal, while the explicit
//!    `accept --force` override skips the shrink heuristic, preserves the
//!    second mail's key fact, and is audited as forced;
//! 5. even `--force` refuses a structurally invalid proposal.

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;
use std::rc::Rc;

use krantz::audit::Audit;
use krantz::categories::CategorySet;
use krantz::config::Config;
use krantz::imapx::{Capabilities, MailSource};
use krantz::journal::{
    JournalProposal, JournalRegistry, JournalRequest, JournalService, JournalStore, MailDigest,
    UpdateOutcome,
};
use krantz::llm::Classifier;
use krantz::model::{Classification, Extracted, Facts};
use krantz::pipeline::{JournalSink, PollDeps, poll_folder};
use krantz::policy::{PolicyCtx, SmimeGate};
use krantz::store::state::State;

// --- fakes ---------------------------------------------------------------

/// An in-memory mailbox; messages are added between polls as new UIDs.
struct FakeMail {
    messages: BTreeMap<u32, Vec<u8>>,
}

impl FakeMail {
    fn new() -> Self {
        Self {
            messages: BTreeMap::new(),
        }
    }

    fn add(&mut self, uid: u32, message_id: &str, subject: &str, body: &str) {
        let raw = format!(
            "From: Alice <alice@example.org>\r\nTo: me@example.org\r\n\
             Subject: {subject}\r\nMessage-ID: {message_id}\r\n\
             Date: Sat, 29 Nov 2026 09:00:00 +0100\r\n\r\n{body}\r\n"
        );
        self.messages.insert(uid, raw.into_bytes());
    }
}

impl MailSource for FakeMail {
    fn list(&mut self) -> anyhow::Result<Vec<String>> {
        Ok(vec!["INBOX".to_string()])
    }

    fn select(&mut self, _folder: &str) -> anyhow::Result<u32> {
        Ok(1)
    }

    fn search_new(&mut self, last_uid: u32) -> anyhow::Result<Vec<u32>> {
        Ok(self
            .messages
            .keys()
            .copied()
            .filter(|uid| *uid > last_uid)
            .collect())
    }

    fn search_since(&mut self, _days: u32) -> anyhow::Result<Vec<u32>> {
        Ok(self.messages.keys().copied().collect())
    }

    fn fetch(&mut self, uid: u32, _max_bytes: usize) -> anyhow::Result<Vec<u8>> {
        self.messages
            .get(&uid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no message with uid {uid}"))
    }

    fn move_uid(&mut self, _uid: u32, _dest: &str) -> anyhow::Result<()> {
        Ok(())
    }

    fn copy_uid(&mut self, _uid: u32, _dest: &str) -> anyhow::Result<()> {
        Ok(())
    }

    fn store_flag(&mut self, _uid: u32, _flag: &str, _add: bool) -> anyhow::Result<()> {
        Ok(())
    }

    fn expunge_uid(&mut self, _uid: u32) -> anyhow::Result<()> {
        Ok(())
    }

    fn contains(&mut self, _folder: &str, _message_id: &str) -> anyhow::Result<bool> {
        Ok(false)
    }

    fn find_uid_by_message_id(
        &mut self,
        _folder: &str,
        _message_id: &str,
    ) -> anyhow::Result<Option<u32>> {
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

/// A classifier that always labels mail `support` for project `krantz`.
struct FakeClassifier;

impl Classifier for FakeClassifier {
    fn classify(&mut self, _ex: &Extracted) -> anyhow::Result<Classification> {
        Ok(Classification {
            category: "support".to_string(),
            confidence: 0.92,
            reason: "fake classifier".to_string(),
            facts: Facts::default(),
            project: Some("krantz".to_string()),
            project_confidence: 0.9,
        })
    }
}

/// A journal model that returns queued proposals and records the candidate
/// threads of every request (so the test can prove routing).
struct FakeJournalModel {
    proposals: Rc<RefCell<VecDeque<JournalProposal>>>,
    seen_threads: Rc<RefCell<Vec<Vec<String>>>>,
}

impl krantz::journal::JournalModel for FakeJournalModel {
    fn model_name(&self) -> &str {
        "fake-journal"
    }

    fn propose(&mut self, req: &JournalRequest) -> anyhow::Result<JournalProposal> {
        self.seen_threads
            .borrow_mut()
            .push(req.threads.iter().map(|thread| thread.id.clone()).collect());
        self.proposals
            .borrow_mut()
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("the test did not queue a journal proposal"))
    }
}

/// The runtime's journal adapter, reduced to the service call: a `JournalSink`
/// that records each outcome for the test.
struct PollJournal<'a> {
    service: &'a mut JournalService,
    now: &'a str,
    outcomes: &'a mut Vec<UpdateOutcome>,
}

impl JournalSink for PollJournal<'_> {
    fn update(&mut self, project: &str, mail: &MailDigest, raw: &[u8]) -> anyhow::Result<()> {
        self.outcomes
            .push(self.service.update(project, mail, raw, self.now)?);
        Ok(())
    }
}

// --- fixtures ------------------------------------------------------------

const NOW: &str = "2026-11-29T12:00:00Z";
const THREAD_ID: &str = "2026-11-29-imap-timeouts";
/// The fact the condensation must not lose.
const KEY_FACT: &str = "Alice needs the timeout fixture by 2026-12-03.";

const PROJECT_MD: &str = r#"+++
slug = "krantz"
name = "Krantz"
description = "Mail triage agent."
aliases = ["mail agent"]
keywords = ["imap"]
enabled = true
+++
# Krantz

Human notes stay local.
"#;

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
send_body = true

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"
username = "me@example.org"
password_cmd = ["true"]
watch = ["INBOX"]
max_message_bytes = 65536

[notify]
backend = "none"

[journal]
enabled = true
min_confidence = 0.6

[limits]
"#;

const CATEGORIES_MD: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++

## Support
A support request about the software.

```krantz-actions
[[auto]]
action = "notify"
params = { urgency = "normal" }
```

## Needs review
Anything that does not clearly fit another category.

```krantz-actions
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
"#;

fn summary(status: &str) -> String {
    format!("# Krantz\n\n## Status\n\n{status}\n\n## Focus\n\nKeep the IMAP discussion open.\n")
}

fn thread(status: &str, brief: &str, log: &str) -> String {
    format!(
        "+++\nid = \"{THREAD_ID}\"\ntitle = \"IMAP timeouts\"\nstatus = \"{status}\"\n\
         created = \"2026-11-29\"\nlast_touched = \"2026-11-29\"\n\
         next_action = \"Review the timeout fixture\"\npeople = [\"alice@example.org\"]\n+++\n\
         # IMAP timeouts\n\n## Summary\n\n{brief}\n\n## Log\n\n{log}\n\n## Links\n\n- none\n"
    )
}

fn new_thread_proposal() -> JournalProposal {
    JournalProposal {
        thread: "new".into(),
        thread_title: Some("IMAP timeouts".into()),
        thread_markdown: thread(
            "active",
            "The client stalls on sync.",
            "- 2026-11-29: opened from mail.",
        )
        .replace(&format!("id = \"{THREAD_ID}\""), "id = \"new\""),
        summary_markdown: summary("IMAP timeouts are open."),
        attachments: Vec::new(),
        note: Some("opened a new thread".into()),
    }
}

fn existing_thread_proposal() -> JournalProposal {
    let mut log = format!(
        "- 2026-11-29: opened from mail.\n- 2026-11-29: second message adds detail.\n- 2026-11-29: {KEY_FACT}"
    );
    for n in 0..40 {
        log.push_str(&format!("\n- 2026-11-29: follow-up {n} from Alice."));
    }
    JournalProposal {
        thread: THREAD_ID.into(),
        thread_title: None,
        thread_markdown: thread("active", "Second message adds detail.", &log),
        summary_markdown: summary("Waiting on Alice for the timeout fixture."),
        attachments: Vec::new(),
        note: Some("merged the second mail".into()),
    }
}

/// A real condensation: valid, much smaller than the second version, but it
/// keeps the second mail's key fact. The shrink guard queues it.
fn shrunken_thread_proposal() -> JournalProposal {
    JournalProposal {
        thread: THREAD_ID.into(),
        thread_title: None,
        thread_markdown: thread(
            "waiting",
            &format!("Condensed page. {KEY_FACT}"),
            &format!("- 2026-11-29: waiting; {KEY_FACT}"),
        ),
        // The summary is unchanged, so only the thread shrink guard trips.
        summary_markdown: summary("Waiting on Alice for the timeout fixture."),
        attachments: Vec::new(),
        note: Some("condensed the page".into()),
    }
}

/// A structurally invalid proposal: the required `## Log` heading is missing.
fn structurally_invalid_proposal() -> JournalProposal {
    JournalProposal {
        thread: THREAD_ID.into(),
        thread_title: None,
        thread_markdown: thread(
            "waiting",
            "Waiting on Alice.",
            "- 2026-11-29: waiting for the fixture.",
        )
        .replace("## Log", "## Diary"),
        summary_markdown: summary("Waiting on Alice for the timeout fixture."),
        attachments: Vec::new(),
        note: Some("missing the required log section".into()),
    }
}

fn parse_config() -> Config {
    Config::parse(CONFIG_TOML).expect("the test config is valid")
}

fn policy() -> PolicyCtx {
    PolicyCtx {
        paused: false,
        actions_this_hour: 0,
        max_actions_per_hour: 60,
        burst_tripped: false,
        smime_gate: SmimeGate::default(),
    }
}

/// Poll one folder through the real pipeline with the service as its sink.
fn poll_once(
    mail: &mut FakeMail,
    classifier: &mut FakeClassifier,
    state: &mut State,
    cfg: &Config,
    cats: &CategorySet,
    service: &mut JournalService,
) -> Vec<UpdateOutcome> {
    let mut outcomes = Vec::new();
    {
        let mut sink = PollJournal {
            service,
            now: NOW,
            outcomes: &mut outcomes,
        };
        let acct = cfg.accounts.get("work").expect("the work account");
        let mut deps = PollDeps {
            mail,
            classifier,
            state,
            cats,
            cfg,
            policy: policy(),
            journal: Some(&mut sink),
        };
        let (stats, _messages) =
            poll_folder(&mut deps, "work", "INBOX", acct).expect("the poll succeeds");
        assert_eq!(stats.errors, 0, "no message may fail: {:?}", stats.failed);
    }
    outcomes
}

fn audit_records(path: &Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .expect("the audit log exists")
        .lines()
        .map(|line| serde_json::from_str(line).expect("every audit line is JSON"))
        .collect()
}

fn last(records: &[serde_json::Value]) -> &serde_json::Value {
    records.last().expect("at least one audit record")
}

fn last_of<'a>(records: &'a [serde_json::Value], kind: &str, event: &str) -> &'a serde_json::Value {
    records
        .iter()
        .rev()
        .find(|record| record["kind"] == kind && record["event"] == event)
        .unwrap_or_else(|| panic!("no {kind}/{event} audit record: {records:?}"))
}

// --- the end-to-end loop -------------------------------------------------

#[test]
fn mail_reaches_a_thread_summary_index_and_review_queue() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("journal");
    let project_dir = root.join("krantz");
    std::fs::create_dir_all(&project_dir).unwrap();
    std::fs::write(project_dir.join("PROJECT.md"), PROJECT_MD).unwrap();
    let audit_path = tmp.path().join("audit.jsonl");

    let cfg = parse_config();
    let cats = CategorySet::parse(CATEGORIES_MD).unwrap();
    let registry = JournalRegistry::discover(&root).unwrap();
    let store = JournalStore::new(root.clone());
    let audit = Audit::open(&audit_path, 10_000_000, 2).unwrap();

    let proposals = Rc::new(RefCell::new(VecDeque::new()));
    let seen_threads = Rc::new(RefCell::new(Vec::new()));
    let model = FakeJournalModel {
        proposals: Rc::clone(&proposals),
        seen_threads: Rc::clone(&seen_threads),
    };
    let mut service =
        JournalService::new(registry, store, Box::new(model), cfg.journal.clone(), audit);

    let mut mail = FakeMail::new();
    let mut classifier = FakeClassifier;
    let mut state = State::default();

    // --- 1) one project-labeled mail becomes a new thread ----------------
    mail.add(
        1,
        "<imap-timeouts-1@example.org>",
        "IMAP timeouts",
        "The client stalls when the server is slow.",
    );
    proposals.borrow_mut().push_back(new_thread_proposal());
    let outcomes = poll_once(
        &mut mail,
        &mut classifier,
        &mut state,
        &cfg,
        &cats,
        &mut service,
    );
    assert_eq!(
        outcomes,
        vec![UpdateOutcome::Applied {
            thread: THREAD_ID.into(),
            new_thread: true,
        }],
        "the project-labeled mail must open a new thread"
    );

    let thread_file = project_dir.join(format!("threads/{THREAD_ID}.md"));
    assert!(thread_file.is_file(), "the generated thread file exists");
    let first_thread = std::fs::read_to_string(&thread_file).unwrap();
    assert!(
        first_thread.contains(&format!("id = \"{THREAD_ID}\"")),
        "Krantz owns the thread id: {first_thread}"
    );
    assert!(!first_thread.contains("id = \"new\""), "{first_thread}");
    let first_summary = std::fs::read_to_string(project_dir.join("SUMMARY.md")).unwrap();
    assert!(
        first_summary.contains("IMAP timeouts are open."),
        "{first_summary}"
    );
    let index = std::fs::read_to_string(project_dir.join("INDEX.md")).unwrap();
    assert!(
        index.contains(&format!("(threads/{THREAD_ID}.md)")),
        "{index}"
    );
    assert!(project_dir.join("AUDIT.md").is_file(), "AUDIT.md exists");

    let records = audit_records(&audit_path);
    let update = last_of(&records, "journal.update", "accepted");
    assert_eq!(update["project"], "krantz");
    assert_eq!(update["thread"], THREAD_ID);
    assert_eq!(update["model"], "fake-journal");
    assert_eq!(update["decision_source"], "auto");
    assert!(update["added"].as_u64().unwrap() > 0);

    // --- 2) the next mail routes to the existing thread -----------------
    mail.add(
        2,
        "<imap-timeouts-2@example.org>",
        "Re: IMAP timeouts",
        "Second message with more detail.",
    );
    proposals.borrow_mut().push_back(existing_thread_proposal());
    let outcomes = poll_once(
        &mut mail,
        &mut classifier,
        &mut state,
        &cfg,
        &cats,
        &mut service,
    );
    assert_eq!(
        outcomes,
        vec![UpdateOutcome::Applied {
            thread: THREAD_ID.into(),
            new_thread: false,
        }],
        "the second mail must merge into the existing thread"
    );
    assert!(
        seen_threads.borrow()[1].iter().any(|id| id == THREAD_ID),
        "the journal model must see the first thread as a candidate: {:?}",
        seen_threads.borrow()
    );

    let second_thread = std::fs::read_to_string(&thread_file).unwrap();
    assert!(
        second_thread.len() > first_thread.len(),
        "the thread must grow: {} -> {} bytes",
        first_thread.len(),
        second_thread.len()
    );
    assert!(
        second_thread.contains("second message adds detail."),
        "{second_thread}"
    );
    let second_summary = std::fs::read_to_string(project_dir.join("SUMMARY.md")).unwrap();
    assert_ne!(second_summary, first_summary, "the summary must change");
    assert!(
        second_summary.contains("Waiting on Alice"),
        "{second_summary}"
    );

    // --- 3) a guard-tripped third mail queues, writes nothing -----------
    mail.add(
        3,
        "<imap-timeouts-3@example.org>",
        "IMAP timeouts status?",
        "Any update on the fixture?",
    );
    proposals.borrow_mut().push_back(shrunken_thread_proposal());
    let outcomes = poll_once(
        &mut mail,
        &mut classifier,
        &mut state,
        &cfg,
        &cats,
        &mut service,
    );
    let pending_id = match outcomes.as_slice() {
        [UpdateOutcome::Queued { id, reason }] => {
            assert!(
                reason.contains("shrank"),
                "the shrink guard must trip: {reason}"
            );
            id.clone()
        }
        other => panic!("the third update must be queued, got {other:?}"),
    };

    assert_eq!(
        std::fs::read_to_string(&thread_file).unwrap(),
        second_thread,
        "a queued update must not change the thread"
    );
    assert_eq!(
        std::fs::read_to_string(project_dir.join("SUMMARY.md")).unwrap(),
        second_summary,
        "a queued update must not change the summary"
    );
    let pending_json = project_dir
        .join("pending")
        .join(format!("{pending_id}.json"));
    let pending_diff = project_dir
        .join("pending")
        .join(format!("{pending_id}.diff"));
    assert!(pending_json.is_file(), "the proposal is queued as JSON");
    assert!(pending_diff.is_file(), "the review diff is queued too");
    assert_eq!(
        krantz::journal::list_pending(&project_dir).unwrap().len(),
        1
    );

    let records = audit_records(&audit_path);
    let trip = last(&records);
    assert_eq!(trip["kind"], "journal.update");
    assert_eq!(trip["event"], "guard_tripped");
    assert_eq!(trip["pending_id"], pending_id);
    assert!(trip["guard"].as_str().unwrap().contains("shrank"), "{trip}");

    // --- 4) default accept refuses the shrink; --force applies it -------
    let error = service
        .accept_pending(&project_dir, &pending_id, NOW, false)
        .expect_err("default accept must refuse a shrinking proposal");
    assert!(
        format!("{error:#}").contains("shrank"),
        "default accept must report the shrink guard: {error:#}"
    );
    assert!(pending_json.is_file(), "a refused accept keeps the queue");
    assert_eq!(
        std::fs::read_to_string(&thread_file).unwrap(),
        second_thread,
        "a refused accept writes nothing"
    );

    let outcome = service
        .accept_pending(&project_dir, &pending_id, NOW, true)
        .expect("--force applies the reviewed condensation");
    assert_eq!(
        outcome,
        UpdateOutcome::Applied {
            thread: THREAD_ID.into(),
            new_thread: false,
        }
    );
    let condensed = std::fs::read_to_string(&thread_file).unwrap();
    assert!(
        condensed.contains(KEY_FACT),
        "the key fact survives: {condensed}"
    );
    assert!(
        condensed.len() < second_thread.len(),
        "the forced proposal is still the reviewed condensation"
    );
    assert!(!pending_json.exists(), "accept removes the pending JSON");
    assert!(!pending_diff.exists(), "accept removes the pending diff");
    assert!(
        project_dir.join("INDEX.md").is_file(),
        "accept rebuilds the generated index"
    );

    let records = audit_records(&audit_path);
    let applied = last_of(&records, "journal.update", "accepted");
    assert_eq!(applied["decision_source"], "cli");
    assert_eq!(applied["forced"], true);
    assert_eq!(applied["pending_id"], pending_id);
    assert_eq!(applied["thread"], THREAD_ID);
    let review = last_of(&records, "journal.review", "accept");
    assert_eq!(review["decision_source"], "cli");
    assert_eq!(review["forced"], true);
    assert_eq!(review["pending_id"], pending_id);
    let audit_md = std::fs::read_to_string(project_dir.join("AUDIT.md")).unwrap();
    assert!(audit_md.contains("update accepted"), "{audit_md}");
    assert!(audit_md.contains("guard tripped"), "{audit_md}");
    assert!(audit_md.contains("review accepted"), "{audit_md}");
    assert!(audit_md.contains("forced"), "{audit_md}");

    // --- 5) --force still refuses a structurally invalid proposal ------
    let condensed_before = std::fs::read_to_string(&thread_file).unwrap();
    mail.add(
        4,
        "<imap-timeouts-4@example.org>",
        "Re: IMAP timeouts",
        "Please add the missing log.",
    );
    proposals
        .borrow_mut()
        .push_back(structurally_invalid_proposal());
    let outcomes = poll_once(
        &mut mail,
        &mut classifier,
        &mut state,
        &cfg,
        &cats,
        &mut service,
    );
    let invalid_id = match outcomes.as_slice() {
        [UpdateOutcome::Queued { id, reason }] => {
            assert!(reason.contains("## Log"), "{reason}");
            id.clone()
        }
        other => panic!("the invalid proposal must be queued, got {other:?}"),
    };
    let invalid_json = project_dir
        .join("pending")
        .join(format!("{invalid_id}.json"));

    let error = service
        .accept_pending(&project_dir, &invalid_id, NOW, true)
        .expect_err("--force must not bypass structure");
    assert!(
        format!("{error:#}").contains("## Log"),
        "the structural guard still applies: {error:#}"
    );
    assert!(invalid_json.is_file(), "the invalid proposal stays queued");
    assert_eq!(
        std::fs::read_to_string(&thread_file).unwrap(),
        condensed_before,
        "--force must not write an invalid page"
    );
}

/// The shipped example project is discoverable and parses with the real
/// registry, so the README can point readers at a working sample.
#[test]
fn example_project_is_discoverable() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let registry = JournalRegistry::discover(&root).expect("examples/ is a journal root");
    let project = registry
        .get("journal")
        .expect("examples/journal is the sample project");
    assert_eq!(project.name, "Example project");
    assert!(project.enabled);
}
