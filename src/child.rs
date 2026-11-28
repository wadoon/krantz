//! Child-process helpers shared by command, notification, and password
//! execution: a strict environment allowlist and process-group termination.

use std::process::{Child, Command};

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

/// Remove secret-looking `KRANTZ_*` variables from `cmd` while leaving the
/// rest of the environment intact.
///
/// Used for children that need the real session environment (D-Bus for
/// `notify-send`, keyring/agent access for `password_cmd`) but must never see
/// `KRANTZ_API_KEY` and friends.
pub fn remove_sensitive_env(cmd: &mut Command) {
    for (key, _) in std::env::vars() {
        if key.starts_with("KRANTZ_") && is_sensitive_name(&key) {
            cmd.env_remove(key);
        }
    }
}

/// SIGKILL only the process group; never signal the (possibly reaped and
/// reused) leader pid individually.
#[cfg(unix)]
pub fn kill_process_group_only(child: &Child) {
    let pid = child.id();
    if pid > 0 {
        // SAFETY: `pid` is the group id of the spawned child; no memory is
        // touched and no pid is signalled directly.
        unsafe {
            libc::kill(-(pid as i32), libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
pub fn kill_process_group_only(_child: &Child) {}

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
        assert!(!is_sensitive_name("DBUS_SESSION_BUS_ADDRESS"));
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
