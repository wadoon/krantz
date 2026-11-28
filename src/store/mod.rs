//! Persisted stores: the LLM classification cache (Task 7), the atomic
//! write helper and `state.json` store (Task 9), and the file-backed action
//! queue (Task 10).
//!
//! Produced interface for the later tasks (client, daemon): not read by the
//! binary yet.
#![allow(dead_code)]

pub mod atomic;
pub mod cache;
pub mod queue;
pub mod state;

pub use state::{Undo, UndoEntry};
