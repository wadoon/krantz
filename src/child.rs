//! Child-process helpers shared by command, notification, and password
//! execution: a strict environment allowlist and process-group termination.

use std::process::Child;

/// The only `KRANTZ_*` variables a user-configured child may see.
pub const KRANTZ_ALLOWLIST: &[&str] = &["KRANTZ_ACCOUNT", "KRANTZ_FOLDER", "KRANTZ_CATEGORY"];

/// Whether a variable name looks like a credential. Used as a second gate on
/// the allowlist so a future addition cannot accidentally expose a secret.
pub fn is_sensitive_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ["KEY", "TOKEN", "SECRET", "PASSWORD"]
        .iter()
        .any(|needle| upper.contains(needle))
}

/// The environment a user-configured program may see: `PATH`, `HOME`, `LANG`,
/// and the [`KRANTZ_ALLOWLIST`] variables. API keys and every other
/// `KRANTZ_*` variable stay in the parent.
pub fn scrubbed_env() -> Vec<(String, String)> {
    std::env::vars()
        .filter(|(key, _)| {
            key == "PATH"
                || key == "HOME"
                || key == "LANG"
                || (KRANTZ_ALLOWLIST.contains(&key.as_str()) && !is_sensitive_name(key))
        })
        .collect()
}

/// SIGKILL the child's whole process group.
///
/// The child is spawned with `process_group(0)`, so its pid is the group id.
/// Killing the group also kills background grandchildren that would otherwise
/// keep a pipe open and block the output-drain threads.
#[cfg(unix)]
pub fn kill_process_group(child: &mut Child) {
    let pid = child.id();
    if pid > 0 {
        // SAFETY: `pid` is a live child pid and its group id, and the signal
        // is SIGKILL; no memory is touched.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
    // Fallback for platforms where the group was not created.
    let _ = child.kill();
}

#[cfg(not(unix))]
pub fn kill_process_group(child: &mut Child) {
    let _ = child.kill();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_keeps_only_non_sensitive_krantz_variables() {
        assert!(KRANTZ_ALLOWLIST.contains(&"KRANTZ_ACCOUNT"));
        assert!(!KRANTZ_ALLOWLIST.contains(&"KRANTZ_API_KEY"));
        assert!(!is_sensitive_name("KRANTZ_FOLDER"));
        for name in [
            "KRANTZ_API_KEY",
            "KRANTZ_TOKEN",
            "KRANTZ_SECRET",
            "KRANTZ_PASSWORD",
        ] {
            assert!(is_sensitive_name(name), "{name}");
        }
    }
}
