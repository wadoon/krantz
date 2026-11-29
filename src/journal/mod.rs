//! Project journals: registry discovery and validation (design §2).
//!
//! A project is an immediate subdirectory of the journal root containing a
//! `PROJECT.md` with `+++`-delimited TOML front matter. Discovery is strict:
//! a bad project fails startup, and only `name`, `description`, `aliases` and
//! `keywords` ever reach the model.
//!
//! Produced interface for the later journal tasks (classifier prompt, store,
//! service): not read by the binary yet.
#![allow(dead_code)]

pub mod registry;

pub use registry::{JournalRegistry, Project, ProjectSummary, parse_project};
