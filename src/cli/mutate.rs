//! Mutation verbs: `approve`, `reject`, `pause`, `resume`, `undo`, `clean`
//! (spec §10).
//!
//! The CLI never executes mail actions and never writes `state.json`:
//! `approve`/`reject`/`pause`/`resume`/`undo` drop a file the daemon
//! consumes on its next tick, and `clean` deletes stale `failed/` items.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::paths::Paths;
use crate::store::atomic::write_atomic;
use crate::store::queue::{ControlCmd, Decision, DecisionKind, new_id};
use crate::store::state::State;

use super::{now_rfc3339, validate_id};

/// `krantz approve <id>`.
pub fn approve(paths: &Paths, id: &str) -> Result<()> {
    decision(paths, id, DecisionKind::Approve)?;
    println!("queued approval for {id}");
    Ok(())
}

/// `krantz reject <id>`.
pub fn reject(paths: &Paths, id: &str) -> Result<()> {
    decision(paths, id, DecisionKind::Reject)?;
    println!("queued rejection for {id}");
    Ok(())
}

/// Write a `decisions/<id>.json` file for a pending item. Fails (without
/// writing) when the id has no pending file.
fn decision(paths: &Paths, id: &str, kind: DecisionKind) -> Result<()> {
    validate_id(id)?;
    let pending = paths.pending_dir.join(format!("{id}.json"));
    if !pending.is_file() {
        bail!("no pending item with id {id:?}");
    }
    let decision = Decision {
        id: id.to_string(),
        decision: kind,
        at: now_rfc3339(),
    };
    paths.ensure()?;
    let path = paths.decisions_dir.join(format!("{id}.json"));
    let json = serde_json::to_string(&decision).context("serializing decision")?;
    write_atomic(&path, json.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// `krantz pause`.
pub fn pause(paths: &Paths) -> Result<()> {
    control(paths, &ControlCmd::Pause)?;
    println!("pause queued; the daemon applies it on its next tick");
    Ok(())
}

/// `krantz resume`.
pub fn resume(paths: &Paths) -> Result<()> {
    control(paths, &ControlCmd::Resume)?;
    println!("resume queued; the daemon applies it on its next tick");
    Ok(())
}

/// Write a `control/<uuid>.json` file the daemon consumes on its next tick.
fn control(paths: &Paths, cmd: &ControlCmd) -> Result<()> {
    paths.ensure()?;
    let id = new_id();
    let path = paths.control_dir.join(format!("{id}.json"));
    let json = serde_json::to_string(cmd).context("serializing control command")?;
    write_atomic(&path, json.as_bytes()).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// `krantz undo <id>`.
///
/// Best effort: when `state.json` is readable and the id is not in its undo
/// list, a warning is printed — but the command is queued anyway, because
/// the daemon (not the CLI) is the source of truth and may have recorded
/// the entry after this snapshot.
pub fn undo(paths: &Paths, id: &str) -> Result<()> {
    validate_id(id)?;
    if let Ok(state) = State::load(&paths.state_file)
        && !state.undo.iter().any(|u| u.id == id)
    {
        eprintln!("warning: no undo entry with id {id:?} in state.json");
    }
    control(
        paths,
        &ControlCmd::Undo {
            undo_id: id.to_string(),
        },
    )?;
    println!("undo queued for {id}; the daemon applies it on its next tick");
    Ok(())
}

/// `krantz clean --older-than <age>`: delete `failed/` items whose mtime is
/// older than the given age.
pub fn clean(paths: &Paths, older_than: &str) -> Result<()> {
    let age = parse_age(older_than)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before the Unix epoch")?;
    let cutoff = now
        .checked_sub(age)
        .with_context(|| format!("age {older_than:?} overflows the clock"))?;
    let entries = match std::fs::read_dir(&paths.failed_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            println!("deleted 0 stale failed item(s)");
            return Ok(());
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("reading directory {}", paths.failed_dir.display()));
        }
    };
    let mut removed = 0usize;
    for entry in entries.filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let mtime = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        if let Some(mtime) = mtime
            && mtime < cutoff
        {
            std::fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
            removed += 1;
        }
    }
    println!("deleted {removed} stale failed item(s)");
    Ok(())
}

/// Parse an age like `90s`, `45m`, `12h`, or `30d`.
fn parse_age(spec: &str) -> Result<Duration> {
    let (num, factor) = spec
        .strip_suffix('s')
        .map(|n| (n, 1u64))
        .or_else(|| spec.strip_suffix('m').map(|n| (n, 60u64)))
        .or_else(|| spec.strip_suffix('h').map(|n| (n, 3_600u64)))
        .or_else(|| spec.strip_suffix('d').map(|n| (n, 86_400u64)))
        .with_context(|| {
            format!("invalid age {spec:?}: expected a whole number followed by s, m, h, or d")
        })?;
    let seconds: u64 = num.trim().parse().with_context(|| {
        format!("invalid age {spec:?}: {num:?} is not a whole number of seconds")
    })?;
    let seconds = seconds
        .checked_mul(factor)
        .with_context(|| format!("invalid age {spec:?}: the value is too large"))?;
    Ok(Duration::from_secs(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_age_accepts_each_unit() {
        assert_eq!(parse_age("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_age("45m").unwrap(), Duration::from_secs(45 * 60));
        assert_eq!(parse_age("12h").unwrap(), Duration::from_secs(12 * 3600));
        assert_eq!(parse_age("30d").unwrap(), Duration::from_secs(30 * 86400));
    }

    #[test]
    fn parse_age_rejects_overflow_and_garbage() {
        let huge = format!("{}d", u64::MAX);
        let err = format!("{:#}", parse_age(&huge).unwrap_err());
        assert!(err.contains("too large"), "unexpected error: {err}");
        assert!(parse_age("10w").is_err());
        assert!(parse_age("nope").is_err());
    }
}
