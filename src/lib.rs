//! Krantz: a single-threaded mail triage daemon (design spec §2).
//!
//! Library target so integration tests can drive the pipeline components;
//! the binary (`src/main.rs`) is a thin clap dispatch over it.

pub mod actions;
pub mod audit;
pub mod bounded;
pub mod caldav;
pub mod categories;
pub mod child;
pub mod cli;
pub mod config;
pub mod daemon;
pub mod extract;
pub mod folders;
pub mod ics;
pub mod imapx;
pub mod journal;
pub mod llm;
pub mod logging;
pub mod model;
pub mod notify;
pub mod paths;
pub mod pipeline;
pub mod policy;
pub mod secrets;
pub mod smime;
pub mod store;
