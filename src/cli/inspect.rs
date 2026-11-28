//! Read-only inspection verbs: `status`, `review`, `why` (spec §10).
//!
//! These never write anything: they read `state.json` and the queue
//! directories. A missing state file or directory means "empty", not an
//! error — the CLI works before the daemon has ever run.

use anyhow::{Context, Result, bail};

use crate::model::Mode;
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
    println!("id: {}", item.id);
    println!("created: {}", item.created_at);
    println!("category: {} ({:.2})", item.category, item.confidence);
    println!("from: {}", item.from);
    println!("subject: {}", item.subject);
    println!("reason: {}", item.reason);
    let facts = serde_json::to_string(&item.facts).unwrap_or_else(|_| "{}".into());
    println!("facts: {facts}");
    println!("plan:");
    for plan_item in &item.plan {
        println!(
            "  - {}: {}",
            mode_name(&plan_item.mode),
            crate::actions::wire_name(&plan_item.action)
        );
    }
    if let Some(error) = error {
        println!("error: {error}");
    }
}

fn mode_name(mode: &Mode) -> &'static str {
    match mode {
        Mode::Auto => "auto",
        Mode::Queue => "queue",
        Mode::Never => "never",
    }
}
