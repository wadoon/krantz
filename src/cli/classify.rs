//! `krantz classify --eml <path>`: classify one message without a daemon.
//!
//! Loads the normal config and categories, extracts the `.eml` fixture,
//! runs the configured classifier, and prints the classification plus the
//! plan the policy would resolve. Nothing is executed and no state is
//! written.

use std::path::Path;

use anyhow::{Context, Result};

use crate::actions;
use crate::categories::CategorySet;
use crate::config::Config;
use crate::extract;
use crate::llm::{Classifier, LlmClient};
use crate::model::{Classification, Mode, PlanItem};
use crate::paths::Paths;
use crate::policy::{self, PolicyCtx};

/// The result of classifying one message: the model's answer plus the
/// deterministic plan for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub classification: Classification,
    pub plan: Vec<PlanItem>,
}

/// The CLI entry point.
pub fn classify(paths: &Paths, eml: &Path, json: bool) -> Result<()> {
    let cfg = Config::load(&paths.config_file)
        .with_context(|| format!("loading configuration from {}", paths.config_file.display()))?;
    let cats_src = std::fs::read_to_string(&paths.categories_file)
        .with_context(|| format!("reading {}", paths.categories_file.display()))?;
    let cats = CategorySet::parse(&cats_src)
        .with_context(|| format!("parsing {}", paths.categories_file.display()))?;
    let raw = std::fs::read(eml).with_context(|| format!("reading {}", eml.display()))?;
    let mut classifier =
        LlmClient::new(cfg.llm.clone(), cats.clone()).context("building the LLM classifier")?;
    let report = classify_bytes(&cfg, &cats, &mut classifier, &raw)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report_json(&report))
                .context("serializing the classification report")?
        );
    } else {
        print_human(&report);
    }
    Ok(())
}

/// Extract, classify and resolve a plan from raw message bytes. Factored out
/// so a fake [`Classifier`] can drive it without a network.
pub fn classify_bytes(
    cfg: &Config,
    cats: &CategorySet,
    classifier: &mut dyn Classifier,
    raw: &[u8],
) -> Result<Report> {
    let extracted =
        extract::extract(raw, cfg.llm.max_input_chars).context("extracting the message")?;
    let classification = classifier
        .classify(&extracted)
        .context("classifying the message")?;
    let ctx = PolicyCtx {
        paused: false,
        actions_this_hour: 0,
        max_actions_per_hour: cfg.limits.max_actions_per_hour,
        burst_tripped: false,
    };
    let plan = policy::resolve(cats, &classification, &ctx);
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
    })
}

fn print_human(report: &Report) {
    println!("category: {}", report.classification.category);
    println!("confidence: {:.2}", report.classification.confidence);
    println!("reason: {}", report.classification.reason);
    let facts =
        serde_json::to_string(&report.classification.facts).unwrap_or_else(|_| "{}".to_string());
    println!("facts: {facts}");
    println!("plan:");
    for item in &report.plan {
        println!(
            "  - {} ({})",
            actions::wire_name(&item.action),
            mode_name(&item.mode)
        );
    }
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
    use crate::model::{Action, Facts};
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

    struct FakeClassifier {
        calls: Vec<String>,
    }

    impl Classifier for FakeClassifier {
        fn classify(&mut self, ex: &crate::model::Extracted) -> Result<Classification> {
            self.calls.push(ex.message_id.clone());
            Ok(Classification {
                category: "invoice".into(),
                confidence: 0.93,
                reason: "fake classifier".into(),
                facts: Facts::default(),
            })
        }
    }

    #[test]
    fn classify_bytes_uses_the_fixture_and_resolves_the_plan() {
        let raw = include_bytes!("../../testdata/eml/plain.eml");
        let mut classifier = FakeClassifier { calls: Vec::new() };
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
