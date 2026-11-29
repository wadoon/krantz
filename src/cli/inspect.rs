//! Read-only inspection verbs: `status`, `review`, `why` (spec §10).
//!
//! These never write anything: they read `state.json` and the queue
//! directories. A missing state file or directory means "empty", not an
//! error — the CLI works before the daemon has ever run.

use anyhow::{Context, Result, bail};

use crate::model::{Mode, SmimeDecryption, SmimeFacts, SmimeSignature, SmimeTrust};
use crate::paths::Paths;
use crate::store::queue::{FailedItem, PendingItem, Queue};
use crate::store::state::State;

use super::validate_id;

/// `krantz status`: one line per key, for a glance at daemon state.
pub fn status(paths: &Paths) -> Result<()> {
    // A missing or corrupt state file means "never ran": show zeros.
    let state = State::load(&paths.state_file).unwrap_or_default();
    let queue = Queue::new(paths.state_dir.clone());
    let pending = queue
        .pending()
        .with_context(|| format!("listing {}", paths.pending_dir.display()))?;
    let failed = queue
        .failed()
        .with_context(|| format!("listing {}", paths.failed_dir.display()))?;
    let decisions = queue
        .decisions()
        .with_context(|| format!("listing {}", paths.decisions_dir.display()))?;
    let controls = queue
        .controls()
        .with_context(|| format!("listing {}", paths.control_dir.display()))?;
    println!("paused: {}", state.paused);
    println!("pending: {}", pending.len());
    println!("failed: {}", failed.len());
    println!("decisions: {}", decisions.len());
    println!("controls: {}", controls.len());
    println!("seen: {}", state.seen.len());
    println!("undo: {}", state.undo.len());
    Ok(())
}

/// `krantz review`: one line per pending item (or failed item with
/// `--failed`): id, category, confidence, location, subject.
pub fn review(paths: &Paths, failed: bool) -> Result<()> {
    let queue = Queue::new(paths.state_dir.clone());
    let items: Vec<PendingItem> = if failed {
        queue
            .failed()
            .with_context(|| format!("listing {}", paths.failed_dir.display()))?
            .into_iter()
            .map(|f| f.item)
            .collect()
    } else {
        queue
            .pending()
            .with_context(|| format!("listing {}", paths.pending_dir.display()))?
    };
    for item in &items {
        println!(
            "{}  {} ({:.2})  {}/{}:{}  {}",
            item.id,
            item.category,
            item.confidence,
            item.msg.account,
            item.msg.folder,
            item.msg.uid,
            item.subject
        );
    }
    let label = if failed { "failed" } else { "pending" };
    println!("{} {label} item(s)", items.len());
    Ok(())
}

/// `krantz why <id>`: explain one pending or failed item — classification,
/// the reason it was held, the facts, and its plan. Works for items in
/// `pending/` and `failed/`.
pub fn why(paths: &Paths, id: &str) -> Result<()> {
    validate_id(id)?;
    let (item, error) = read_item(paths, id)?;
    print_item(&item, error.as_deref());
    Ok(())
}

/// The item for `id`: pending first, then failed.
fn read_item(paths: &Paths, id: &str) -> Result<(PendingItem, Option<String>)> {
    let pending = paths.pending_dir.join(format!("{id}.json"));
    if pending.is_file() {
        let raw = std::fs::read_to_string(&pending)
            .with_context(|| format!("reading {}", pending.display()))?;
        let item: PendingItem =
            serde_json::from_str(&raw).with_context(|| format!("parsing {}", pending.display()))?;
        return Ok((item, None));
    }
    let failed = paths.failed_dir.join(format!("{id}.json"));
    if failed.is_file() {
        let raw = std::fs::read_to_string(&failed)
            .with_context(|| format!("reading {}", failed.display()))?;
        let envelope: FailedItem =
            serde_json::from_str(&raw).with_context(|| format!("parsing {}", failed.display()))?;
        return Ok((envelope.item, Some(envelope.error)));
    }
    bail!("no pending or failed item with id {id:?}")
}

fn print_item(item: &PendingItem, error: Option<&str>) {
    print!("{}", render_item(item, error));
}

/// The text of one pending or failed item, for `why`.
fn render_item(item: &PendingItem, error: Option<&str>) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "id: {}", item.id);
    let _ = writeln!(out, "created: {}", item.created_at);
    let _ = writeln!(out, "category: {} ({:.2})", item.category, item.confidence);
    if let Some(project) = &item.project {
        let _ = writeln!(out, "project: {project} ({:.2})", item.project_confidence);
    }
    let _ = writeln!(out, "from: {}", item.from);
    let _ = writeln!(out, "subject: {}", item.subject);
    let _ = writeln!(out, "reason: {}", item.reason);
    let facts = serde_json::to_string(&item.facts).unwrap_or_else(|_| "{}".into());
    let _ = writeln!(out, "facts: {facts}");
    if let Some(line) = smime_line(&item.smime) {
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out, "plan:");
    for plan_item in &item.plan {
        let _ = writeln!(
            out,
            "  - {}: {}",
            mode_name(&plan_item.mode),
            crate::actions::wire_name(&plan_item.action)
        );
    }
    if let Some(error) = error {
        let _ = writeln!(out, "error: {error}");
    }
    out
}

/// The compact one-line S/MIME block shared by `why` and `classify` (spec
/// §7), or `None` when the message carries no S/MIME facts (a pre-S/MIME
/// queue file, or plain mail, prints nothing).
pub(crate) fn smime_line(facts: &SmimeFacts) -> Option<String> {
    if *facts == SmimeFacts::default() {
        return None;
    }
    let encrypted = match facts.decryption {
        SmimeDecryption::Ok => "ok",
        SmimeDecryption::Failed => "failed",
        SmimeDecryption::NotApplicable if facts.encrypted => "unknown",
        SmimeDecryption::NotApplicable => "no",
    };
    let signed = match facts.signature {
        SmimeSignature::Valid => "valid",
        SmimeSignature::Invalid => "invalid",
        SmimeSignature::Unknown => "unknown",
        SmimeSignature::None if facts.signed => "unknown",
        SmimeSignature::None => "no",
    };
    let trust = match facts.trust {
        SmimeTrust::Trusted => "trusted",
        SmimeTrust::Untrusted => "untrusted",
        SmimeTrust::Unknown => "unknown",
        SmimeTrust::NotApplicable if facts.signed => "unknown",
        SmimeTrust::NotApplicable => "n/a",
    };
    let mut line = format!("smime: encrypted={encrypted} signed={signed} trust={trust}");
    if let Some(signer) = &facts.signer {
        line.push_str(&format!(" signer={}", one_line(signer)));
    }
    if let Some(error) = &facts.error {
        line.push_str(&format!(" error={}", one_line(error)));
    }
    Some(line)
}

/// Keep a certificate-derived string on one output line.
fn one_line(value: &str) -> String {
    value
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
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
    use crate::model::{Facts, MessageRef, SmimeFacts, SmimeSignature, SmimeTrust};

    fn item(smime: SmimeFacts) -> PendingItem {
        PendingItem {
            id: "abc123".into(),
            created_at: "2026-11-28T09:00:00Z".into(),
            msg: MessageRef {
                account: "work".into(),
                folder: "INBOX".into(),
                uid: 42,
                uidvalidity: 7,
                message_id: "<m1@example.org>".into(),
            },
            subject: "Invoice 7".into(),
            from: "Alice <alice@example.org>".into(),
            category: "invoice".into(),
            confidence: 0.9,
            facts: Facts::default(),
            smime,
            project: None,
            project_confidence: 0.0,
            plan: Vec::new(),
            reason: "test".into(),
        }
    }

    #[test]
    fn why_prints_smime_status() {
        let facts = SmimeFacts {
            signed: true,
            signer: Some("Alice <alice@example.org>".into()),
            signature: SmimeSignature::Valid,
            trust: SmimeTrust::Untrusted,
            ..SmimeFacts::default()
        };
        let out = render_item(&item(facts), None);
        assert!(
            out.contains(
                "smime: encrypted=no signed=valid trust=untrusted signer=Alice <alice@example.org>"
            ),
            "{out}"
        );
    }

    #[test]
    fn why_omits_smime_when_facts_are_empty() {
        let out = render_item(&item(SmimeFacts::default()), None);
        assert!(
            !out.contains("smime:"),
            "old items must be unaffected: {out}"
        );
    }

    #[test]
    fn why_prints_a_decryption_failure_and_its_error() {
        let facts = SmimeFacts {
            encrypted: true,
            decryption: crate::model::SmimeDecryption::Failed,
            error: Some("decrypt_failed".into()),
            ..SmimeFacts::default()
        };
        let out = render_item(&item(facts), None);
        assert!(
            out.contains("smime: encrypted=failed signed=no trust=n/a error=decrypt_failed"),
            "{out}"
        );
    }

    #[test]
    fn why_prints_the_project_label() {
        let mut item = item(SmimeFacts::default());
        item.project = Some("krantz".into());
        item.project_confidence = 0.81;
        let out = render_item(&item, None);
        assert!(out.contains("project: krantz (0.81)"), "{out}");
    }

    #[test]
    fn why_omits_the_project_when_unlabeled() {
        let out = render_item(&item(SmimeFacts::default()), None);
        assert!(!out.contains("project:"), "{out}");
    }
}
