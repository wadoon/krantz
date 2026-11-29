//! Project journals: project discovery, thread and summary parsing, the
//! structural/size guards, and the audit trail (design §2, §5, §8, §9).
//!
//! A project is an immediate subdirectory of the journal root containing a
//! `PROJECT.md` with `+++`-delimited TOML front matter. Discovery is strict:
//! a bad project fails startup, and only `name`, `description`, `aliases` and
//! `keywords` ever reach the model. Threads and `SUMMARY.md` are parsed by
//! pure functions in [`types`] and gated by [`guard`]; nothing here touches
//! the filesystem.
//!
//! Produced interface for the later journal tasks (classifier prompt, store,
//! service): not read by the binary yet.
#![allow(dead_code)]

pub mod attach;
pub mod audit;
pub mod diff;
pub mod guard;
pub mod links;
pub mod model;
pub mod pending;
pub mod registry;
pub mod service;
pub mod store;
pub mod types;

pub use audit::{DecisionSource, JournalAudit, JournalDetail, JournalEvent};
pub use diff::unified_diff;
pub use guard::{GuardFailure, GuardLimits, GuardMode, check_summary, check_thread};
pub use links::{
    LinkCandidate, LinkRecord, MAX_CONTEXT_CHARS, MAX_LINKS_PER_MAIL, MAX_LINKS_PER_THREAD,
    SeenWindow, append_links_jsonl, canonicalize, cap_mail_links, cap_thread_links, extract_links,
    read_link_records, read_link_seen, render_links_md, selected_links, validate_selected,
};
pub use model::{
    AttachmentInput, JournalModel, JournalProposal, JournalRequest, LlmJournalModel, MailDigest,
};
pub use pending::{
    PendingAttachment, PendingJournal, accept_pending, list_pending, read_pending, write_pending,
};
pub use registry::{JournalRegistry, Project, ProjectSummary, classifier_projects, parse_project};
pub use service::{JournalService, UpdateOutcome};
pub use store::{JournalStore, render_index};
pub use types::{ThreadMeta, ThreadStatus, parse_thread, thread_display, validate_summary};
