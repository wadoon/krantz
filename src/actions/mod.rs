//! Action execution: turn a classified action into a concrete effect.
//!
//! This batch ships the calendar actions (`calendar.*`). The IMAP,
//! notification and command executors, and the cross-action dispatcher
//! `execute_action`, land with the integration batch.

pub mod calendar;
pub mod command;

/// What executing one action achieved.
#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
pub enum Outcome {
    /// The action ran to completion.
    Done {
        /// How to reverse the action, if it is reversible.
        undo: Option<crate::store::UndoEntry>,
        /// Free-form result detail for the audit record.
        detail: serde_json::Value,
    },
    /// The action is held for a human decision; `reason` is shown in `review`.
    Queued { reason: String },
    /// The action was dropped without an effect; `reason` is audited.
    Skipped { reason: String },
}
