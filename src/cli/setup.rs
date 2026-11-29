//! `init`: write the starter config and category files.

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::config::JournalConfig;
use crate::paths::{Paths, create_dir_all_0700, write_atomic};

/// Starter config: the spec's example, with comments.
const STARTER_CONFIG: &str = r#"# Krantz configuration — starter file written by `krantz init`.
#
# Loaded once at startup and validated; any error is fatal.
# Replace the example values below, then run `krantz check`.

[general]
timezone = "Europe/Berlin"
dry_run = false
log_level = "info"                 # debug | info | warn | error
log_message_bodies = false         # opt-in, separate 0600 file
poll_interval_seconds = 60

[llm]
base_url = "http://127.0.0.1:11434/v1"
model = "qwen2.5:7b-instruct"
api_key_env = "KRANTZ_API_KEY"     # empty allowed for local endpoints
timeout_seconds = 60
max_input_chars = 6000
max_response_bytes = 65536
temperature = 0.0
fallback_models = []
send_body = true

[account.work]
host = "imap.example.org"
port = 993
tls = "implicit"                   # implicit | starttls
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "account", "work"]
watch = ["INBOX", "INBOX/Newsletters"]
trash_folder = "Trash"
max_message_bytes = 1048576

[calendar.personal]
url = "https://cloud.example.org/remote.php/dav/calendars/me/personal/"
username = "me@example.org"
password_cmd = ["secret-tool", "lookup", "service", "krantz", "calendar", "personal"]
display_name = "Personal"
search_pad_days = 1

[notify]
backend = "desktop"                # desktop | command | none
max_per_minute = 6
command_path = "/usr/local/bin/krantz-notify"

[limits]
max_actions_per_hour = 60
burst_threshold = 20
burst_window_seconds = 60

[actions.command.cleanup]
path = "/usr/local/bin/krantz-cleanup"
args = []
timeout_seconds = 20
send_body = false
"#;

/// Starter categories: two categories (one real, plus the required
/// `needs-review` default). The file must start with the `+++` front matter.
const STARTER_CATEGORIES: &str = r#"+++
version = 1
default_category = "needs-review"
confidence_threshold = 0.75
+++

## Invoice
A bill, receipt, payment request, or tax document from a vendor.

Positive: "Rechnung", "invoice", "your receipt", an amount plus a due date.
Negative: marketing that mentions a price; order confirmations without an amount.

```krantz-actions
[[auto]]
action = "imap.move"
params = { folder = "Receipts" }

[[auto]]
action = "notify"
params = { urgency = "normal" }
```

## Needs review
Anything that does not clearly fit another category, or that the model is
unsure about.

```krantz-actions
[[auto]]
action = "notify"
params = { urgency = "normal" }
```
"#;

/// The starter categories text, shared by `init` and the setup wizard so the
/// two can never drift.
pub(crate) fn starter_categories() -> &'static str {
    STARTER_CATEGORIES
}

/// Write the layout directories and the starter files. Existing files are
/// refused without `force`.
///
/// With `journal`, also create the default journal root and one sample
/// project containing only `PROJECT.md`: `SUMMARY.md` and threads are written
/// by the journal engine, never by `init`.
pub fn init(paths: &Paths, force: bool, journal: bool) -> Result<()> {
    paths.ensure()?;
    write_starter(&paths.config_file, STARTER_CONFIG, force)?;
    write_starter(&paths.categories_file, starter_categories(), force)?;
    if journal {
        write_journal_sample(paths, force)?;
    }
    Ok(())
}

/// The sample project slug; also the directory name under the journal root.
const STARTER_PROJECT_SLUG: &str = "journal";

/// A sample `PROJECT.md`: registry front matter plus human-owned notes.
const STARTER_PROJECT: &str = r#"+++
slug = "journal"
name = "Example project"
description = "A sample project journal."
aliases = ["example"]
keywords = []
enabled = true
+++
# Example project

Krantz reads the front matter above to classify mail. Everything below this
line is yours: it stays on this machine, is never sent to the model, and is
never rewritten.
"#;

/// Create `<journal root>/<slug>/PROJECT.md`, refusing an existing file
/// without `force`.
fn write_journal_sample(paths: &Paths, force: bool) -> Result<()> {
    let root = paths
        .journal_root(&JournalConfig::default())
        .context("resolving the default journal root")?;
    let project = root.join(STARTER_PROJECT_SLUG);
    let project_md = project.join("PROJECT.md");
    if project_md.exists() && !force {
        bail!(
            "refusing to overwrite existing {} (it may contain your notes; use --force to replace it and delete them)",
            project_md.display()
        );
    }
    create_dir_all_0700(&project).with_context(|| format!("creating {}", project.display()))?;
    write_atomic(&project_md, STARTER_PROJECT)
        .with_context(|| format!("writing {}", project_md.display()))?;
    println!("wrote {}", project_md.display());
    Ok(())
}

fn write_starter(path: &Path, contents: &str, force: bool) -> Result<()> {
    if path.exists() && !force {
        bail!(
            "refusing to overwrite existing {} (use --force to replace it)",
            path.display()
        );
    }
    write_atomic(path, contents).with_context(|| format!("writing {}", path.display()))?;
    println!("wrote {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::JournalConfig;
    use crate::journal::JournalRegistry;

    fn journal_root(paths: &Paths) -> std::path::PathBuf {
        paths.journal_root(&JournalConfig::default()).unwrap()
    }

    #[test]
    fn init_writes_the_shared_starter_categories() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());

        init(&paths, false, false).unwrap();

        let written = std::fs::read_to_string(&paths.categories_file).unwrap();
        assert_eq!(written, starter_categories());
        assert!(written.starts_with("+++"), "front matter missing");
    }

    #[test]
    fn init_without_journal_leaves_the_journal_root_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());

        init(&paths, false, false).unwrap();

        assert!(
            !journal_root(&paths).exists(),
            "init must not create a journal root without --journal"
        );
    }

    #[test]
    fn init_with_journal_writes_only_project_md() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());

        init(&paths, false, true).unwrap();

        let root = journal_root(&paths);
        let project = root.join("journal");
        let project_md = project.join("PROJECT.md");
        assert!(project_md.is_file());
        assert!(!project.join("SUMMARY.md").exists());
        assert!(!project.join("INDEX.md").exists());
        assert!(!project.join("threads").exists());
        assert!(!project.join("history").exists());

        // The sample is a real, discoverable project.
        let registry = JournalRegistry::discover(&root).unwrap();
        let sample = registry.get("journal").expect("sample project");
        assert_eq!(sample.name, "Example project");
        assert!(!sample.description.is_empty());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file_mode = std::fs::metadata(&project_md).unwrap().permissions().mode();
            assert_eq!(file_mode & 0o777, 0o600, "PROJECT.md must be 0600");
            let dir_mode = std::fs::metadata(&project).unwrap().permissions().mode();
            assert_eq!(dir_mode & 0o777, 0o700, "the project dir must be 0700");
        }
    }

    #[test]
    fn init_journal_refuses_to_overwrite_a_project() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let project = journal_root(&paths).join("journal");
        std::fs::create_dir_all(&project).unwrap();
        let project_md = project.join("PROJECT.md");
        std::fs::write(&project_md, "hand-written notes\n").unwrap();

        let err = init(&paths, false, true).unwrap_err();
        let message = format!("{err:#}");
        assert!(
            message.contains(&project_md.display().to_string()),
            "the error must name the existing project file: {message}"
        );
        assert!(
            message.contains("delete them"),
            "the warning must say --force loses the human notes: {message}"
        );
        assert_eq!(
            std::fs::read_to_string(&project_md).unwrap(),
            "hand-written notes\n",
            "the sample must not overwrite human notes"
        );
    }

    #[test]
    fn init_journal_force_replaces_the_project_and_its_notes() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = Paths::under(tmp.path());
        let project = journal_root(&paths).join("journal");
        std::fs::create_dir_all(&project).unwrap();
        let project_md = project.join("PROJECT.md");
        std::fs::write(&project_md, "hand-written notes\n").unwrap();

        init(&paths, true, true).unwrap();

        let text = std::fs::read_to_string(&project_md).unwrap();
        assert!(
            text.contains("Krantz reads the front matter above to classify mail."),
            "explicit --force writes the sample: {text}"
        );
        assert!(
            text.contains("never sent to the model"),
            "the sample must state the notes' privacy: {text}"
        );
        assert!(!text.contains("hand-written notes"), "{text}");
    }
}
