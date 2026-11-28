//! The action modules (spec §10).
//!
//! File module for the integration step: the dispatcher batch converts this
//! into `actions/mod.rs` and adds `execute_action` plus the IMAP and calendar
//! action modules. Until then this crate only provides `command`.
#![allow(dead_code)]

pub mod command;
