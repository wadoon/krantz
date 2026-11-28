//! LLM integration (spec §8): prompt building and output validation.
//!
//! The HTTP client (Task 8) builds on `build_prompt` and `validate`; the
//! classification cache lives in `crate::store::cache`.
//!
//! Produced interface for the later tasks (client, daemon): not read by the
//! binary yet.
#![allow(dead_code)]

pub mod prompt;
