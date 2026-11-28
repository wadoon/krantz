//! Krantz binary: one process, one thread.

mod actions;
mod audit;
mod categories;
mod cli;
mod config;
mod extract;
mod ics;
mod llm;
mod model;
mod notify;
mod paths;
mod secrets;
mod store;

use anyhow::{Result, bail};
use clap::Parser;

fn main() -> Result<()> {
    let cli = cli::Cli::parse();
    env_logger::init();
    dispatch(cli.cmd)
}

fn dispatch(cmd: cli::Cmd) -> Result<()> {
    match cmd {
        cli::Cmd::Init(args) => {
            let paths = paths::Paths::from_env()?;
            cli::init(&paths, args.force)
        }
        cli::Cmd::Run => not_implemented("run"),
        cli::Cmd::Status => not_implemented("status"),
        cli::Cmd::Pause => not_implemented("pause"),
        cli::Cmd::Resume => not_implemented("resume"),
        cli::Cmd::Review => not_implemented("review"),
        cli::Cmd::Why => not_implemented("why"),
        cli::Cmd::Approve => not_implemented("approve"),
        cli::Cmd::Reject => not_implemented("reject"),
        cli::Cmd::Undo => not_implemented("undo"),
        cli::Cmd::Classify => not_implemented("classify"),
        cli::Cmd::Check => not_implemented("check"),
        cli::Cmd::Clean => not_implemented("clean"),
    }
}

fn not_implemented(name: &str) -> Result<()> {
    bail!("{name} is not implemented yet");
}
