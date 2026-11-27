//! `init`: write the starter config and category files.

use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::paths::{Paths, write_atomic};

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

/// Write the layout directories and the starter files. Existing files are
/// refused without `force`.
pub fn init(paths: &Paths, force: bool) -> Result<()> {
    paths.ensure()?;
    write_starter(&paths.config_file, STARTER_CONFIG, force)?;
    write_starter(&paths.categories_file, STARTER_CATEGORIES, force)?;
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
