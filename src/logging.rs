//! Logging initialization.
//!
//! `general.log_level` (validated by [`crate::config`]) is the fallback
//! filter; `RUST_LOG` still overrides it, so the systemd unit's
//! `Environment=RUST_LOG=info` is a working fallback.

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
