//! Logging initialization.
//!
//! `general.log_level` (validated by [`crate::config`]) is the default
//! filter. `RUST_LOG` overrides it only when set explicitly (the shipped
//! systemd unit does not set it, so the config level governs).

/// Initialize `env_logger` once with `level` as the default filter.
///
/// A second call (e.g. a test harness that already initialized logging) is a
/// no-op: logging must never be a startup failure.
pub fn init(level: &str) {
    let level = match level {
        "debug" | "info" | "warn" | "error" => level,
        _ => "warn",
    };
    let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(level))
        .try_init();
}
