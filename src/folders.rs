//! Mailbox-destination validation: watched folders plus every folder an
//! action can write to.
//!
//! `krantz check` fails when a configured destination is absent; the daemon
//! startup only warns for action/trash destinations (the watched folders
//! remain fail-fast) so one stale category cannot prevent startup.

use std::collections::BTreeMap;

use crate::categories::CategorySet;
use crate::config::Config;
use crate::model::Action;

/// A configured folder not present in `LIST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingFolder {
    pub folder: String,
    /// True for a watched folder (startup fail-fast), false for an
    /// action/trash destination (startup warning).
    pub watched: bool,
}

/// Every folder the account needs: watched folders, its trash folder, and
/// every `imap.move`/`imap.copy` destination declared by any category.
///
/// A folder that is both watched and an action destination is watched.
pub fn required_folders(cfg: &Config, cats: &CategorySet, account: &str) -> BTreeMap<String, bool> {
    let mut folders: BTreeMap<String, bool> = BTreeMap::new();
    if let Some(acct) = cfg.accounts.get(account) {
        for folder in &acct.watch {
            folders.insert(folder.clone(), true);
        }
        folders.entry(acct.trash_folder.clone()).or_insert(false);
    }
    for category in &cats.categories {
        for action in category
            .auto
            .iter()
            .chain(category.queue.iter())
            .chain(category.never.iter())
        {
            if let Action::ImapMove { folder } | Action::ImapCopy { folder } = action {
                folders.entry(folder.clone()).or_insert(false);
            }
        }
    }
    folders
}

/// The required folders of `account` missing from `present`, sorted by name.
pub fn missing_folders(
    cfg: &Config,
    cats: &CategorySet,
    account: &str,
    present: &[String],
) -> Vec<MissingFolder> {
    required_folders(cfg, cats, account)
        .into_iter()
        .filter(|(folder, _)| !present.iter().any(|p| p == folder))
        .map(|(folder, watched)| MissingFolder { folder, watched })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::categories::{Category, CategorySet};
    use crate::model::Action;

    const CONFIG: &str = r#"
[general]
timezone = "UTC"
dry_run = false
log_level = "info"
log_message_bodies = false

[llm]
base_url = "http://127.0.0.1:9/v1"
model = "test"
max_input_chars = 1000
max_response_bytes = 1000
temperature = 0.0
fallback_models = []
send_body = false

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"
username = "me@example.org"
password_cmd = ["true"]
watch = ["INBOX"]
trash_folder = "Trash"

[notify]
backend = "none"

[limits]
"#;

    fn category(slug: &str, actions: Vec<Action>) -> Category {
        Category {
            name: slug.into(),
            slug: slug.into(),
            prose: String::new(),
            auto: actions,
            queue: Vec::new(),
            never: Vec::new(),
            allow_dangerous_auto: false,
        }
    }

    fn cats(actions: Vec<Action>) -> CategorySet {
        CategorySet {
            version: 1,
            default_category: "needs-review".into(),
            confidence_threshold: 0.75,
            model: None,
            categories: vec![category("invoice", actions)],
            prompt_version: "test".into(),
        }
    }

    #[test]
    fn missing_includes_watched_trash_and_action_destinations() {
        let cfg = Config::parse(CONFIG).unwrap();
        let cats = cats(vec![
            Action::ImapMove {
                folder: "Receipts".into(),
            },
            Action::ImapCopy {
                folder: "Archive".into(),
            },
        ]);
        let missing = missing_folders(&cfg, &cats, "work", &["INBOX".to_string()]);
        assert_eq!(
            missing,
            vec![
                MissingFolder {
                    folder: "Archive".into(),
                    watched: false
                },
                MissingFolder {
                    folder: "Receipts".into(),
                    watched: false
                },
                MissingFolder {
                    folder: "Trash".into(),
                    watched: false
                },
            ]
        );
    }

    #[test]
    fn watched_missing_folder_is_marked_watched() {
        let cfg = Config::parse(CONFIG).unwrap();
        let cats = cats(Vec::new());
        let missing = missing_folders(&cfg, &cats, "work", &[]);
        assert_eq!(
            missing[0],
            MissingFolder {
                folder: "INBOX".into(),
                watched: true
            }
        );
    }

    #[test]
    fn destinations_are_deduplicated_and_watched_wins() {
        let cfg = Config::parse(CONFIG).unwrap();
        let cats = cats(vec![
            Action::ImapMove {
                folder: "INBOX".into(),
            },
            Action::ImapMove {
                folder: "INBOX".into(),
            },
        ]);
        let required = required_folders(&cfg, &cats, "work");
        assert_eq!(required.get("INBOX"), Some(&true));
        assert_eq!(required.get("Trash"), Some(&false));
    }
}
