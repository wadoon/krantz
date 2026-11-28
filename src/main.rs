//! Krantz binary: one process, one thread.

use anyhow::{Result, bail};
use clap::Parser;
use krantz::cli::{
    Cli, Cmd, approve, clean, init, pause, reject, resume, review, status, undo, why,
};

fn main() -> Result<()> {
    let cli = Cli::parse();
    env_logger::init();
    dispatch(cli.cmd)
}

fn dispatch(cmd: Cmd) -> Result<()> {
    let paths = krantz::paths::Paths::from_env()?;
    match cmd {
        Cmd::Init(args) => init(&paths, args.force),
        Cmd::Run => krantz::daemon::run(paths),
        Cmd::Status => status(&paths),
        Cmd::Pause => pause(&paths),
        Cmd::Resume => resume(&paths),
        Cmd::Review(args) => review(&paths, args.failed),
        Cmd::Why(args) => why(&paths, &args.id),
        Cmd::Approve(args) => approve(&paths, &args.id),
        Cmd::Reject(args) => reject(&paths, &args.id),
        Cmd::Undo(args) => undo(&paths, &args.id),
        Cmd::Classify => not_implemented("classify"),
        Cmd::Check => not_implemented("check"),
        Cmd::Clean(args) => clean(&paths, &args.older_than),
    }
}

fn not_implemented(name: &str) -> Result<()> {
    bail!("{name} is not implemented yet");
}
