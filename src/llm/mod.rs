//! LLM integration (spec §8): prompt building, output validation, and the
//! OpenAI-compatible client.
//!
//! `client::LlmClient` builds on `prompt::build_prompt` and
//! `prompt::validate`; the classification cache lives in
//! `crate::store::cache`.
//!
//! Produced interface for the later tasks (policy, daemon): not read by the
//! binary yet.
#![allow(dead_code)]

pub mod client;
pub mod prompt;

pub use client::{Classifier, LlmClient, is_temporarily_unavailable};
