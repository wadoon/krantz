//! Undo bookkeeping for executed actions (Task 9 interface).
//!
//! Only the undo types live here for now: `actions::Outcome` (Task 19)
//! names `UndoEntry`, so the types are defined in the e-cal batch. Task 9
//! (state store) extends this file with `State`, cursors and pruning.

use serde::{Deserialize, Serialize};

/// How to reverse one executed action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Undo {
    /// `imap.move`/`imap.trash` produced this: copy the UID back to `to`.
    Move {
        account: String,
        folder: String,
        uid: u32,
        to: String,
    },
}

/// One reversible action recorded in `state.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoEntry {
    pub id: String,
    pub action_id: String,
    pub action: String,
    pub reverse: Undo,
    /// RFC 3339 timestamp.
    pub at: String,
}
