//! clap surface: all subcommands are declared up front; tasks add behavior.

mod check;
mod classify;
mod inspect;
mod journal;
mod mutate;
mod setup;
mod setup_wizard;

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

pub use check::check;
pub use classify::classify;
pub use inspect::{review, status, why};
pub use journal::journal;
pub use mutate::{approve, clean, pause, reject, resume, undo};
pub use setup::init;
pub use setup_wizard::{Prompter, TerminalPrompter, setup};

use anyhow::{Result, bail};
use chrono::{SecondsFormat, Utc};

/// Krantz: a single-threaded mail triage daemon.
#[derive(Parser)]
#[command(name = "krantz", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Poll accounts and act on new mail (the daemon)
    Run,
    /// Show daemon state and recent decisions
    Status,
    /// Pause actions (polling and classification continue)
    Pause,
    /// Resume actions after a pause
    Resume,
    /// List mail pending a human decision
    Review(ReviewArgs),
    /// Explain why a message was classified the way it was
    Why(WhyArgs),
    /// Approve a pending decision
    Approve(ApproveArgs),
    /// Reject a pending decision
    Reject(RejectArgs),
    /// Undo a previously executed action
    Undo(UndoArgs),
    /// Classify a single .eml file without a daemon
    Classify(ClassifyArgs),
    /// Verify IMAP, CalDAV, LLM, and category configuration
    Check,
    /// Delete stale state files
    Clean(CleanArgs),
    /// Write starter config and category files
    Init(InitArgs),
    /// Interactively build a config and verify every connection
    ///
    /// Collects and live-tests an IMAP account (server, folders, trash), an
    /// optional CalDAV calendar, the LLM classification endpoint,
    /// notifications, optional S/MIME, and an optional journal with a first
    /// project. Writes a config with dry_run = true and prints the systemd
    /// user-unit commands; it never installs or starts the unit.
    ///
    /// Needs an interactive terminal. krantz init is the non-interactive
    /// alternative that writes starter files.
    Setup {
        /// Replace an existing config without asking (a timestamped backup is
        /// still made)
        #[arg(long)]
        force: bool,
    },
    /// Inspect and review project journals
    Journal(JournalArgs),
}

/// `krantz journal …` (design §10).
#[derive(Args)]
pub struct JournalArgs {
    #[command(subcommand)]
    pub cmd: JournalCmd,
}

/// The journal verbs. Read-only verbs never write; `accept`/`reject` use the
/// audited review path, and `undo`/`reindex` use the store.
#[derive(Subcommand)]
pub enum JournalCmd {
    /// List projects with open-thread and pending counts
    List,
    /// Show a project's summary, index, and threads, or one thread
    Show {
        /// Project slug
        project: String,
        /// Thread id (omit for the project overview)
        thread: Option<String>,
    },
    /// List guard-tripped proposals
    Pending {
        /// Restrict to one project slug
        project: Option<String>,
    },
    /// Print the stored unified diff of one proposal
    Diff {
        /// Project slug
        project: String,
        /// Pending proposal id
        id: String,
    },
    /// Re-validate and apply a pending proposal
    Accept {
        /// Project slug
        project: String,
        /// Pending proposal id
        id: String,
        /// Skip the shrink guard and accept a stale base (explicit override)
        #[arg(long)]
        force: bool,
    },
    /// Discard a pending proposal without writing the journal
    Reject {
        /// Project slug
        project: String,
        /// Pending proposal id
        id: String,
    },
    /// List snapshots of SUMMARY.md or one thread
    History {
        /// Project slug
        project: String,
        /// Thread id (omit for SUMMARY.md)
        thread: Option<String>,
    },
    /// List filed attachment documents, or bytes still under `.unfiled`
    Attachments {
        /// Project slug
        project: String,
        /// Restrict to one thread id
        #[arg(long, conflicts_with = "unfiled")]
        thread: Option<String>,
        /// List staged bytes that were never filed
        #[arg(long)]
        unfiled: bool,
    },
    /// Show one document version's metadata and extracted text excerpt
    Attachment {
        /// Project slug
        project: String,
        /// Document slug (for example `report`)
        document: String,
        /// Version number, starting at 1
        version: u32,
    },
    /// File a local file as an attachment on one thread
    Attach {
        /// Project slug
        project: String,
        /// Regular file to store (symlinks are refused)
        file: PathBuf,
        /// Thread id the document is assigned to
        #[arg(long)]
        thread: String,
    },
    /// Print the selected links, or every extracted link record
    Links {
        /// Project slug
        project: String,
        /// Print every record from `links.jsonl`, selected or not
        #[arg(long, conflicts_with = "thread")]
        all: bool,
        /// Restrict selected links to one thread id
        #[arg(long)]
        thread: Option<String>,
    },
    /// Restore the latest snapshot of SUMMARY.md or one thread
    Undo {
        /// Project slug
        project: String,
        /// Thread id (omit for SUMMARY.md)
        thread: Option<String>,
    },
    /// Tail the project's AUDIT.md
    Audit {
        /// Project slug
        project: String,
    },
    /// Rebuild generated indexes for one project, or all projects
    Reindex {
        /// Project slug (omit for every project)
        project: Option<String>,
    },
}

#[derive(Args)]
pub struct ReviewArgs {
    /// List failed items instead of pending ones
    #[arg(long)]
    pub failed: bool,
}

#[derive(Args)]
pub struct WhyArgs {
    /// The pending or failed item id
    pub id: String,
}

#[derive(Args)]
pub struct ApproveArgs {
    /// The pending item id
    pub id: String,
}

#[derive(Args)]
pub struct RejectArgs {
    /// The pending item id
    pub id: String,
}

#[derive(Args)]
pub struct UndoArgs {
    /// The undo entry id (from `krantz status` or the audit log)
    pub id: String,
}

#[derive(Args)]
pub struct ClassifyArgs {
    /// The message file to classify
    #[arg(long)]
    pub eml: PathBuf,
    /// The account whose S/MIME configuration decrypts or verifies the message
    #[arg(long)]
    pub account: Option<String>,
    /// Print the classification and plan as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct CleanArgs {
    /// Delete failed items older than this, e.g. `30d`
    #[arg(long)]
    pub older_than: String,
}

#[derive(Args)]
pub struct InitArgs {
    /// Overwrite existing starter files
    #[arg(long)]
    pub force: bool,
    /// Also create the journal root and a sample PROJECT.md
    #[arg(long)]
    pub journal: bool,
}

/// Validate an item or undo id: non-empty ASCII letters, digits, and `-`.
/// Ids are embedded in file names, so anything else is a traversal risk.
pub(crate) fn validate_id(id: &str) -> Result<()> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        bail!("invalid id {id:?}: expected non-empty ASCII letters, digits, or '-'");
    }
    Ok(())
}

/// The current UTC time as RFC 3339 (whole seconds).
pub(crate) fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_setup_and_its_force_flag() {
        let cli = Cli::try_parse_from(["krantz", "setup"]).unwrap();
        assert!(
            matches!(cli.cmd, Cmd::Setup { force: false }),
            "plain `setup` must set force = false"
        );

        let cli = Cli::try_parse_from(["krantz", "setup", "--force"]).unwrap();
        assert!(
            matches!(cli.cmd, Cmd::Setup { force: true }),
            "`setup --force` must set force = true"
        );
    }
}
