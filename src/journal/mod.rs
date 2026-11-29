//! Project journals: project discovery plus thread and summary parsing
//! (design §2, §5).
//!
//! A project is an immediate subdirectory of the journal root containing a
//! `PROJECT.md` with `+++`-delimited TOML front matter. Discovery is strict:
//! a bad project fails startup, and only `name`, `description`, `aliases` and
//! `keywords` ever reach the model. Threads and `SUMMARY.md` are parsed by
//! pure functions in [`types`]; nothing here touches the filesystem.
//!
//! Produced interface for the later journal tasks (classifier prompt, store,
//! service): not read by the binary yet.
#![allow(dead_code)]

pub mod registry;
pub mod types;

pub use registry::{JournalRegistry, Project, ProjectSummary, parse_project};
pub use types::{ThreadMeta, ThreadStatus, parse_thread, thread_display, validate_summary};
