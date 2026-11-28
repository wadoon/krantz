//! Krantz: a single-threaded mail triage daemon.
//!
//! All functionality lives in this library; `src/main.rs` is a thin CLI over
//! it (and the integration tests in `tests/` drive the public API).

pub mod actions;
pub mod caldav;
pub mod categories;
pub mod cli;
pub mod config;
pub mod extract;
pub mod ics;
pub mod llm;
pub mod model;
pub mod paths;
pub mod secrets;
pub mod store;
