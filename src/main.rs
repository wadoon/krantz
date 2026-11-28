//! Krantz binary: one process, one thread.

use anyhow::{Result, bail};
use clap::Parser;
use krantz::cli::{Cli, Cmd, init};

fn main() -> Result<()> {
    let cli = Cli::parse();
    env_logger::init();
    dispatch(cli.cmd)
}

fn dispatch(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Init(args) => {
            let paths = krantz::paths::Paths::from_env()?;
            init(&paths, args.force)
        }
        Cmd::Run => not_implemented("run"),
        Cmd::Status => not_implemented("status"),
        Cmd::Pause => not_implemented("pause"),
        Cmd::Resume => not_implemented("resume"),
        Cmd::Review => not_implemented("review"),
        Cmd::Why => not_implemented("why"),
        Cmd::Approve => not_implemented("approve"),
        Cmd::Reject => not_implemented("reject"),
        Cmd::Undo => not_implemented("undo"),
        Cmd::Classify => not_implemented("classify"),
        Cmd::Check => not_implemented("check"),
        Cmd::Clean => not_implemented("clean"),
    }
}

fn not_implemented(name: &str) -> Result<()> {
    bail!("{name} is not implemented yet");
}
