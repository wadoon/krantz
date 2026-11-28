//! Persisted stores: the LLM classification cache (Task 7), state and the
//! action queue (later tasks).
//!
//! Produced interface for the later tasks (client, daemon): not read by the
//! binary yet.
#![allow(dead_code)]

pub mod cache;
pub mod state;

pub use state::{Undo, UndoEntry};
