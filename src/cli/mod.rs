//! clap surface: all subcommands are declared up front; tasks add behavior.

mod setup;

use clap::{Args, Parser, Subcommand};

pub use setup::init;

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
    /// Pause polling until resumed
    Pause,
    /// Resume polling after a pause
    Resume,
    /// List mail pending a human decision
    Review,
    /// Explain why a message was classified the way it was
    Why,
    /// Approve a pending decision
    Approve,
    /// Reject a pending decision
    Reject,
    /// Undo the most recent automatic action
    Undo,
    /// Classify a single .eml file without a daemon
    Classify,
    /// Verify IMAP, CalDAV, LLM, and category configuration
    Check,
    /// Delete stale state files
    Clean,
    /// Write starter config and category files
    Init(InitArgs),
}

#[derive(Args)]
pub struct InitArgs {
    /// Overwrite existing starter files
    #[arg(long)]
    pub force: bool,
}
