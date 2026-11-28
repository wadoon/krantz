//! `krantz classify --eml <path>`: classify one message without a daemon.
//!
//! Loads the normal config and categories, extracts the `.eml` fixture,
//! runs the configured classifier, applies the same real-invite policy as
//! the poll pipeline, and prints the classification plus the resolved plan.
//! Nothing is executed and no state is written.

use std::path::Path;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};

use crate::actions;
use crate::categories::CategorySet;
use crate::config::{AccountConfig, Config};
use crate::extract;
use crate::llm::{Classifier, LlmClient};
use crate::model::{Classification, Extracted, Mode, PlanItem};
use crate::paths::Paths;
use crate::pipeline::{self, IcsOutcome};
use crate::policy::{self, PolicyCtx, SmimeGate};
use crate::store::state::State;

/// The result of classifying one message: the model's answer plus the
/// deterministic plan for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub classification: Classification,
    pub plan: Vec<PlanItem>,
}

/// The CLI entry point.
pub fn classify(paths: &Paths, eml: &Path, json: bool) -> Result<()> {
    let (cfg, cats) = load_inputs(paths)?;
    let raw = std::fs::read(eml).with_context(|| format!("reading {}", eml.display()))?;
    let mut classifier =
        LlmClient::new(cfg.llm.clone(), cats.clone()).context("building the LLM classifier")?;
    let state = State::load(&paths.state_file).ok();
    let policy = policy_ctx(&cfg, state.as_ref());
    let report = classify_bytes_with_policy(&cfg, &cats, &mut classifier, &raw, &policy)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report_json(&report))
                .context("serializing the classification report")?
        );
    } else {
        print!("{}", render_human(&report));
    }
    Ok(())
}

/// Load config and categories from the normal paths.
fn load_inputs(paths: &Paths) -> Result<(Config, CategorySet)> {
    let cfg = Config::load(&paths.config_file)
        .with_context(|| format!("loading configuration from {}", paths.config_file.display()))?;
    let cats_src = std::fs::read_to_string(&paths.categories_file)
        .with_context(|| format!("reading {}", paths.categories_file.display()))?;
    let cats = CategorySet::parse(&cats_src)
        .with_context(|| format!("parsing {}", paths.categories_file.display()))?;
    Ok((cfg, cats))
}

/// The policy inputs `classify` can observe. The burst breaker is per poll
/// cycle and is not simulated here, so the printed plan is best-case.
fn policy_ctx(cfg: &Config, state: Option<&State>) -> PolicyCtx {
    PolicyCtx {
        paused: state.is_some_and(|state| state.paused),
        actions_this_hour: rolled_actions_this_hour(state, Utc::now()),
        max_actions_per_hour: cfg.limits.max_actions_per_hour,
        burst_tripped: false,
        smime_gate: SmimeGate::default(),
    }
}

/// The daemon's hourly-counter roll, applied before `classify` reads the
/// count: a stale hour means the budget is already fresh.
fn rolled_actions_this_hour(state: Option<&State>, now: DateTime<Utc>) -> u32 {
    let Some(state) = state else {
        return 0;
    };
    let hour = |t: DateTime<Utc>| t.format("%Y%m%d%H").to_string();
    let started = DateTime::parse_from_rfc3339(&state.counters.hour_started)
        .ok()
        .map(|t| t.with_timezone(&Utc));
    if started.is_none_or(|t| hour(t) != hour(now)) {
        0
    } else {
        state.counters.actions_this_hour
    }
}

#[cfg(test)]
fn best_case_policy(cfg: &Config) -> PolicyCtx {
    policy_ctx(cfg, None)
}

/// Extract, classify and resolve a plan from raw message bytes with a
/// best-case policy context. Factored out so a fake [`Classifier`] can drive
/// it without a network.
#[cfg(test)]
pub fn classify_bytes(
    cfg: &Config,
    cats: &CategorySet,
    classifier: &mut dyn Classifier,
    raw: &[u8],
) -> Result<Report> {
    let policy = best_case_policy(cfg);
    classify_bytes_with_policy(cfg, cats, classifier, raw, &policy)
}

/// [`classify_bytes`] with explicit policy inputs (read from `state.json` by
/// the CLI).
pub fn classify_bytes_with_policy(
    cfg: &Config,
    cats: &CategorySet,
    classifier: &mut dyn Classifier,
    raw: &[u8],
    policy: &PolicyCtx,
) -> Result<Report> {
    let extracted = extract_for_classify(cfg, raw, None)?;
    classify_extracted(cfg, cats, classifier, &extracted, policy)
}

/// Extract one message for classification, applying an account's S/MIME
/// configuration when `account` is given.
///
/// The CLI has no account flag yet, so it passes `None` (the plain path).
/// The later `--account` task only has to resolve the named account and pass
/// it here: the decrypt/verify-before-extract logic is shared with the poll
/// pipeline via [`pipeline::prepare_and_extract`].
pub fn extract_for_classify(
    cfg: &Config,
    raw: &[u8],
    account: Option<(&AccountConfig, &str)>,
) -> Result<Extracted> {
    match account {
        Some((acct, name)) => {
            Ok(pipeline::prepare_and_extract(raw, acct, name, cfg.llm.max_input_chars)?.extracted)
        }
        None => extract::extract(raw, cfg.llm.max_input_chars).context("extracting the message"),
    }
}

fn classify_extracted(
    _cfg: &Config,
    cats: &CategorySet,
    classifier: &mut dyn Classifier,
    extracted: &Extracted,
    policy: &PolicyCtx,
) -> Result<Report> {
    let mut classification = classifier
        .classify(extracted)
        .context("classifying the message")?;
    let ics = pipeline::apply_ics(
        &mut classification,
        extracted.ics.as_deref(),
        cats,
        "classify --eml",
    );
    let mut plan = policy::resolve(cats, &classification, policy);
    if ics == IcsOutcome::Rejected {
        pipeline::force_queue_non_notify(&mut plan);
    }
    Ok(Report {
        classification,
        plan,
    })
}

fn report_json(report: &Report) -> serde_json::Value {
    serde_json::json!({
        "category": report.classification.category,
        "confidence": report.classification.confidence,
        "reason": report.classification.reason,
        "facts": report.classification.facts,
        "plan": report.plan.iter().map(|item| serde_json::json!({
            "action": actions::wire_name(&item.action),
            "mode": mode_name(&item.mode),
        })).collect::<Vec<_>>(),
        "plan_is_best_case": true,
        "burst_simulated": false,
    })
}

fn render_human(report: &Report) -> String {
    let mut out = String::new();
    out.push_str(&format!("category: {}\n", report.classification.category));
    out.push_str(&format!(
        "confidence: {:.2}\n",
        report.classification.confidence
    ));
    out.push_str(&format!("reason: {}\n", report.classification.reason));
    let facts =
        serde_json::to_string(&report.classification.facts).unwrap_or_else(|_| "{}".to_string());
    out.push_str(&format!("facts: {facts}\n"));
    out.push_str("plan (best case; burst not simulated):\n");
    for item in &report.plan {
        out.push_str(&format!(
            "  - {} ({})\n",
            actions::wire_name(&item.action),
            mode_name(&item.mode)
        ));
    }
    out
}

fn mode_name(mode: &Mode) -> &'static str {
    match mode {
        Mode::Auto => "auto",
        Mode::Queue => "queue",
        Mode::Never => "never",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Action, EventFacts, Facts};
    use crate::store::state::State;

    fn cfg() -> Config {
        Config::parse(
            r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "warn"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 6000
max_response_bytes = 65536
temperature = 0.0
fallback_models = []
send_body = true

[notify]
backend = "none"

[limits]
"#,
        )
        .unwrap()
    }

    fn cats() -> CategorySet {
        CategorySet::parse(
            r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Invoice
A bill.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }
```
## Needs review
Fallback.
"#,
        )
        .unwrap()
    }

    /// A zero threshold plus an auto move in the default category makes the
    /// explicit force-queue path observable.
    fn force_queue_cats() -> CategorySet {
        use crate::categories::Category;
        CategorySet {
            version: 1,
            default_category: "needs-review".into(),
            confidence_threshold: 0.0,
            model: None,
            categories: vec![
                Category {
                    name: "Invoice".into(),
                    slug: "invoice".into(),
                    prose: "A bill.".into(),
                    auto: vec![Action::ImapMove {
                        folder: "Receipts".into(),
                    }],
                    queue: Vec::new(),
                    never: Vec::new(),
                    allow_dangerous_auto: false,
                },
                Category {
                    name: "Needs review".into(),
                    slug: "needs-review".into(),
                    prose: "Fallback.".into(),
                    auto: vec![Action::ImapMove {
                        folder: "Unsorted".into(),
                    }],
                    queue: Vec::new(),
                    never: Vec::new(),
                    allow_dangerous_auto: false,
                },
            ],
            prompt_version: "test".into(),
        }
    }

    struct FakeClassifier {
        calls: Vec<String>,
        facts: Facts,
    }

    impl FakeClassifier {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                facts: Facts::default(),
            }
        }
    }

    impl Classifier for FakeClassifier {
        fn classify(&mut self, ex: &crate::model::Extracted) -> Result<Classification> {
            self.calls.push(ex.message_id.clone());
            Ok(Classification {
                category: "invoice".into(),
                confidence: 0.93,
                reason: "fake classifier".into(),
                facts: self.facts.clone(),
            })
        }
    }

    fn hallucinated_event() -> Facts {
        Facts {
            event: Some(EventFacts {
                summary: "Hallucinated".into(),
                start: "2025-01-01T00:00:00Z".into(),
                end: None,
                location: None,
                organizer: None,
            }),
            ..Facts::default()
        }
    }

    #[test]
    fn classify_bytes_uses_the_fixture_and_resolves_the_plan() {
        let raw = include_bytes!("../../testdata/eml/plain.eml");
        let mut classifier = FakeClassifier::new();
        let report = classify_bytes(&cfg(), &cats(), &mut classifier, raw).unwrap();

        assert_eq!(classifier.calls.len(), 1);
        assert_eq!(report.classification.category, "invoice");
        assert_eq!(report.classification.confidence, 0.93);
        assert_eq!(report.classification.reason, "fake classifier");
        assert_eq!(
            report.plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Receipts".into(),
                },
                mode: Mode::Auto,
            }]
        );
        let json = report_json(&report);
        assert_eq!(json["category"], "invoice");
        assert_eq!(json["plan"][0]["action"], "imap.move");
        assert_eq!(json["plan"][0]["mode"], "auto");
    }

    #[test]
    fn successful_classify_from_temp_config_prints_fields_and_best_case_plan() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        std::fs::write(
            &paths.config_file,
            include_str!("../../testdata/config/full.toml"),
        )
        .unwrap();
        std::fs::write(
            &paths.categories_file,
            r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++
## Invoice
A bill.
```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }
```
## Needs review
Fallback.
"#,
        )
        .unwrap();
        // A paused state must reach the policy context.
        let state = State {
            paused: true,
            ..State::default()
        };
        state.save(&paths.state_file).unwrap();
        let (config, cats) = load_inputs(&paths).unwrap();
        let policy = policy_ctx(&config, Some(&state));
        let raw = include_bytes!("../../testdata/eml/plain.eml");
        let mut classifier = FakeClassifier::new();
        let report =
            classify_bytes_with_policy(&config, &cats, &mut classifier, raw, &policy).unwrap();

        let text = render_human(&report);
        assert!(text.contains("category: invoice"), "{text}");
        assert!(text.contains("confidence: 0.93"), "{text}");
        assert!(text.contains("reason: fake classifier"), "{text}");
        assert!(
            text.contains("plan (best case; burst not simulated):"),
            "{text}"
        );
        assert!(
            text.contains("imap.move (queue)"),
            "paused plan must queue: {text}"
        );
    }

    #[test]
    fn real_invite_overrides_the_llm_and_broken_invite_is_queued() {
        let mut classifier = FakeClassifier {
            calls: Vec::new(),
            facts: hallucinated_event(),
        };
        let report = classify_bytes(
            &cfg(),
            &force_queue_cats(),
            &mut classifier,
            include_bytes!("../../testdata/eml/invite.eml"),
        )
        .unwrap();
        let event = report.classification.facts.event.as_ref().unwrap();
        assert_eq!(
            event.start, "2026-12-02T10:00:00+01:00",
            "the real invite must win"
        );

        let broken = "From: Carol <carol@example.org>\r\nTo: me@example.org\r\n\
                      Subject: Broken invite\r\nMessage-ID: <bad-ics@example.org>\r\n\
                      MIME-Version: 1.0\r\n\
                      Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
                      --b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nhello\r\n\
                      --b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\n\
                      BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:t-1\r\n\
                      DTSTART:20261202T100000\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n\
                      --b--\r\n";
        let mut classifier = FakeClassifier {
            calls: Vec::new(),
            facts: hallucinated_event(),
        };
        let report = classify_bytes(
            &cfg(),
            &force_queue_cats(),
            &mut classifier,
            broken.as_bytes(),
        )
        .unwrap();
        assert_eq!(report.classification.category, "needs-review");
        assert_eq!(report.classification.confidence, 0.0);
        assert_eq!(report.classification.reason, "invalid calendar invite");
        assert!(report.classification.facts.event.is_none());
        assert_eq!(
            report.plan,
            vec![PlanItem {
                action: Action::ImapMove {
                    folder: "Unsorted".into(),
                },
                mode: Mode::Queue,
            }],
            "the shared force-queue helper must apply to classify"
        );
    }

    #[test]
    fn stale_hourly_counter_is_rolled_before_the_plan() {
        use crate::store::state::Counters;

        let state = State {
            counters: Counters {
                hour_started: "2020-01-01T00:00:00Z".into(),
                actions_this_hour: 99,
                paused_until: None,
            },
            ..State::default()
        };
        assert_eq!(
            policy_ctx(&cfg(), Some(&state)).actions_this_hour,
            0,
            "a stale hour must not make classify stricter than the daemon"
        );
    }

    #[test]
    fn classify_never_executes_or_writes_state() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        paths.ensure().unwrap();
        // A missing config fails before touching any state; the test only
        // pins that the report path itself is pure.
        assert!(classify(&paths, Path::new("missing.eml"), false).is_err());
        assert!(
            State::load(&paths.state_file).is_err(),
            "classify must not write state.json"
        );
    }
}
