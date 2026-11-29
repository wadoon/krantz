//! Krantz binary: one process, one thread.

use anyhow::Result;
use clap::Parser;
use krantz::cli::{
    Cli, Cmd, approve, check, classify, clean, init, journal, pause, reject, resume, review, setup,
    status, undo, why,
};

fn main() -> Result<()> {
    let cli = Cli::parse();
    // `run` initializes logging from the loaded config; every other verb
    // uses the safe default so warnings/errors are visible.
    if !matches!(&cli.cmd, Cmd::Run) {
        krantz::logging::init("warn");
    }
    dispatch(cli.cmd)
}

fn dispatch(cmd: Cmd) -> Result<()> {
    let paths = krantz::paths::Paths::from_env()?;
    match cmd {
        Cmd::Init(args) => init(&paths, args.force, args.journal),
        Cmd::Setup { force } => setup(&paths, force),
        Cmd::Run => krantz::daemon::run(paths),
        Cmd::Status => status(&paths),
        Cmd::Pause => pause(&paths),
        Cmd::Resume => resume(&paths),
        Cmd::Review(args) => review(&paths, args.failed),
        Cmd::Why(args) => why(&paths, &args.id),
        Cmd::Approve(args) => approve(&paths, &args.id),
        Cmd::Reject(args) => reject(&paths, &args.id),
        Cmd::Undo(args) => undo(&paths, &args.id),
        Cmd::Classify(args) => classify(&paths, &args.eml, args.json, args.account.as_deref()),
        Cmd::Check => check(&paths),
        Cmd::Clean(args) => clean(&paths, &args.older_than),
        Cmd::Journal(args) => journal(&paths, args.cmd),
    }
}
