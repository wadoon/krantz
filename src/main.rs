//! Krantz binary: one process, one thread.

use anyhow::{Result, bail};
use clap::Parser;

fn main() -> Result<()> {
    let cli = krantz::cli::Cli::parse();
    env_logger::init();
    dispatch(cli.cmd)
}

fn dispatch(cmd: krantz::cli::Cmd) -> Result<()> {
    match cmd {
        krantz::cli::Cmd::Init(args) => {
            let paths = krantz::paths::Paths::from_env()?;
            krantz::cli::init(&paths, args.force)
        }
        krantz::cli::Cmd::Run => not_implemented("run"),
        krantz::cli::Cmd::Status => not_implemented("status"),
        krantz::cli::Cmd::Pause => not_implemented("pause"),
        krantz::cli::Cmd::Resume => not_implemented("resume"),
        krantz::cli::Cmd::Review => not_implemented("review"),
        krantz::cli::Cmd::Why => not_implemented("why"),
        krantz::cli::Cmd::Approve => not_implemented("approve"),
        krantz::cli::Cmd::Reject => not_implemented("reject"),
        krantz::cli::Cmd::Undo => not_implemented("undo"),
        krantz::cli::Cmd::Classify => not_implemented("classify"),
        krantz::cli::Cmd::Check => not_implemented("check"),
        krantz::cli::Cmd::Clean => not_implemented("clean"),
    }
}

fn not_implemented(name: &str) -> Result<()> {
    bail!("{name} is not implemented yet");
}
