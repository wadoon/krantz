//! Desktop notifications with rate limiting and burst coalescing (spec §10).
//!
//! `Service` wraps any `Notifier` backend and enforces:
//! - a token bucket of `max_per_minute` over a fixed 60 s window,
//! - suppression of duplicate `title + "\0" + body` within 10 s,
//! - burst coalescing: when the 6th distinct notification arrives within 10 s,
//!   the 6th is delivered as a single `"N messages need attention"` summary
//!   and the burst counter is reset.
//!
//! Backend failures (e.g. a missing `notify-send`) are logged and swallowed:
//! notifications are best effort and never fail the pipeline.
#![allow(dead_code)]

use std::io::Write;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeDelta, Utc};

use crate::child;
use crate::model::Urgency;

/// The text of one notification.
///
/// Title is the category display name, body is `From — Subject` truncated to
/// 120 characters (spec §10).
#[derive(Clone, Debug, PartialEq)]
pub struct Notification {
    pub title: String,
    pub body: String,
    pub urgency: Urgency,
}

/// A sink for notifications.
///
/// Implementations are best effort: a failure to deliver (missing binary,
/// broken pipe, non-zero exit) is logged and reported as `Ok(())`, never as
/// `Err`. The pipeline must not fail because a popup could not be shown.
pub trait Notifier {
    fn notify(&mut self, n: &Notification) -> Result<()>;
}

/// The `notify-send` backend (spec §10).
pub struct DesktopNotifier {
    program: String,
    /// Leading args (tests use `/bin/sh <script>` to avoid exec races).
    program_args: Vec<String>,
}

impl DesktopNotifier {
    pub fn new() -> Self {
        Self {
            program: "notify-send".to_string(),
            program_args: Vec::new(),
        }
    }

    #[cfg(test)]
    fn with_program(path: &std::path::Path) -> Self {
        Self {
            program: "/bin/sh".to_string(),
            program_args: vec![path.to_string_lossy().into_owned()],
        }
    }
}

impl Default for DesktopNotifier {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs a configured program with the notification as a JSON object on stdin,
/// for users without a notification daemon (spec §10).
pub struct CommandNotifier {
    path: String,
}

impl CommandNotifier {
    pub fn new(path: impl Into<String>) -> Self {
        CommandNotifier { path: path.into() }
    }
}

/// Delivers nothing.
pub struct NullNotifier;

/// The `--urgency` value of `notify-send` for each [`Urgency`].
fn urgency_flag(u: &Urgency) -> &'static str {
    match u {
        Urgency::Low => "low",
        Urgency::Normal => "normal",
        Urgency::Critical => "critical",
    }
}

/// `notify-send` is unusable and the condition was logged already.
static DESKTOP_MISSING_LOGGED: AtomicBool = AtomicBool::new(false);
/// The configured notify command is unusable and the condition was logged.
static COMMAND_MISSING_LOGGED: AtomicBool = AtomicBool::new(false);

/// A notification script must finish within this bound.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// `try_wait` polling interval while a notification script runs.
const NOTIFY_POLL: Duration = Duration::from_millis(25);

impl DesktopNotifier {
    /// Deliver one desktop notification, giving `notify-send` at most
    /// `timeout` to exit. Testable with a short bound.
    fn notify_with_timeout(&mut self, n: &Notification, timeout: Duration) -> Result<()> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.program_args)
            .arg("--app-name=krantz")
            .arg(format!("--urgency={}", urgency_flag(&n.urgency)))
            .arg("--")
            .arg(&n.title)
            .arg(&n.body);
        // The session environment is needed for D-Bus, but credential-looking
        // KRANTZ_* variables must not leak into any child.
        child::remove_sensitive_env(&mut cmd);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                if !DESKTOP_MISSING_LOGGED.swap(true, Ordering::Relaxed) {
                    log::warn!(
                        "notify-send (program {:?}) not usable ({err}); desktop notifications disabled",
                        self.program
                    );
                }
                return Ok(());
            }
        };
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if !status.success() => {
                    log::warn!(
                        "notify-send (program {:?}) exited with {status}",
                        self.program
                    );
                    return Ok(());
                }
                Ok(Some(_)) => return Ok(()),
                Ok(None) if started.elapsed() >= timeout => {
                    child::kill_process_group(&mut child);
                    let _ = child.wait();
                    log::warn!("notify-send timed out after {:?} and was killed", timeout);
                    return Ok(());
                }
                Ok(None) => std::thread::sleep(NOTIFY_POLL),
                Err(err) => {
                    log::warn!("waiting on notify-send (program {:?}): {err}", self.program);
                    return Ok(());
                }
            }
        }
    }
}

impl Notifier for DesktopNotifier {
    fn notify(&mut self, n: &Notification) -> Result<()> {
        self.notify_with_timeout(n, NOTIFY_TIMEOUT)
    }
}

impl CommandNotifier {
    /// Deliver one notification, giving the script at most `timeout` to exit.
    fn notify_with_timeout(&mut self, n: &Notification, timeout: Duration) -> Result<()> {
        let json = serde_json::json!({
            "title": n.title,
            "body": n.body,
            "urgency": urgency_flag(&n.urgency),
        });
        let payload = serde_json::to_string(&json).context("serializing notification")?;
        let mut cmd = Command::new(&self.path);
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .env_clear();
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        for (key, value) in child::scrubbed_env() {
            cmd.env(key, value);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                if !COMMAND_MISSING_LOGGED.swap(true, Ordering::Relaxed) {
                    log::warn!(
                        "notify command {} not usable ({err}); notifications disabled",
                        self.path
                    );
                }
                return Ok(());
            }
        };
        if let Some(mut stdin) = child.stdin.take() {
            let write = stdin
                .write_all(payload.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"));
            if let Err(err) = write {
                log::warn!("writing stdin of notify command {}: {err}", self.path);
                return Ok(());
            }
        }
        let started = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) if !status.success() => {
                    log::warn!("notify command {} exited with {status}", self.path);
                    return Ok(());
                }
                Ok(Some(_)) => return Ok(()),
                Ok(None) if started.elapsed() >= timeout => {
                    child::kill_process_group(&mut child);
                    let _ = child.wait();
                    log::warn!(
                        "notify command {} timed out after {:?} and was killed",
                        self.path,
                        timeout
                    );
                    return Ok(());
                }
                Ok(None) => std::thread::sleep(NOTIFY_POLL),
                Err(err) => {
                    log::warn!("waiting on notify command {}: {err}", self.path);
                    return Ok(());
                }
            }
        }
    }
}

impl Notifier for CommandNotifier {
    fn notify(&mut self, n: &Notification) -> Result<()> {
        self.notify_with_timeout(n, NOTIFY_TIMEOUT)
    }
}

impl Notifier for NullNotifier {
    fn notify(&mut self, _n: &Notification) -> Result<()> {
        Ok(())
    }
}

/// `Box` is transparent to `Notifier`: a boxed backend (and therefore
/// `Service<Box<dyn Notifier>>`, which the runtime holds) is a backend.
impl<T: Notifier + ?Sized> Notifier for Box<T> {
    fn notify(&mut self, n: &Notification) -> Result<()> {
        (**self).notify(n)
    }
}

/// The fixed size of the rate window in seconds.
const RATE_WINDOW_SECONDS: i64 = 60;
/// The fixed size of the duplicate/burst window in seconds.
const DUP_WINDOW_SECONDS: i64 = 10;
/// The number of distinct notifications in 10 s at which the 6th becomes a
/// summary instead of an individual notification.
const BURST_THRESHOLD: usize = 6;

/// A rate-limiting, deduplicating, coalescing notifier.
///
/// Semantics of [`Service::notify`]:
/// - duplicate map: a `title + "\0" + body` seen within the last 10 s is
///   dropped (`Ok(false)`);
/// - burst: when this is the 6th *distinct* notification within 10 s, it is
///   delivered to the inner notifier once, as a summary
///   `"N messages need attention"`, and the burst counter is reset. The
///   summary bypasses the rate bucket: it replaces the whole batch, so a full
///   bucket must not swallow the rollup;
/// - token bucket: within a fixed 60 s window at most `max_per_minute`
///   notifications are delivered; the rest are dropped (`Ok(false)`).
pub struct Service<N: Notifier> {
    inner: N,
    max_per_minute: u32,
    /// Start of the current 60 s window; `None` until the first notification.
    window_start: Option<DateTime<Utc>>,
    /// Notifications delivered within the current 60 s window.
    count: u32,
    /// `(time, key)` of every distinct notification in the last 10 s.
    recent: Vec<(DateTime<Utc>, String)>,
}

impl<N: Notifier> Service<N> {
    pub fn new(inner: N, max_per_minute: u32) -> Self {
        Service {
            inner,
            max_per_minute,
            window_start: None,
            count: 0,
            recent: Vec::new(),
        }
    }

    /// Deliver `n` at time `now`.
    ///
    /// Returns `Ok(true)` when a notification (or the burst summary) reached
    /// the inner notifier, `Ok(false)` when it was dropped (duplicate or rate
    /// limit).
    pub fn notify(&mut self, n: Notification, now: DateTime<Utc>) -> Result<bool> {
        // Duplicate / burst bookkeeping over the fixed 10 s window.
        self.recent
            .retain(|(ts, _)| *ts > now - TimeDelta::seconds(DUP_WINDOW_SECONDS));
        let key = format!("{0}\u{0}{1}", n.title, n.body);
        if self.recent.iter().any(|(_, k)| k == &key) {
            return Ok(false);
        }
        self.recent.push((now, key));
        if self.recent.len() >= BURST_THRESHOLD {
            let total = self.recent.len();
            self.recent.clear();
            let summary = Notification {
                title: "krantz".into(),
                body: format!("{total} messages need attention"),
                urgency: Urgency::Normal,
            };
            self.inner.notify(&summary)?;
            return Ok(true);
        }
        // Token bucket over the fixed 60 s window.
        if self
            .window_start
            .is_none_or(|start| now - start >= TimeDelta::seconds(RATE_WINDOW_SECONDS))
        {
            self.window_start = Some(now);
            self.count = 0;
        }
        if self.count >= self.max_per_minute {
            return Ok(false);
        }
        self.count += 1;
        self.inner.notify(&n)?;
        Ok(true)
    }
}

impl<N: Notifier> Notifier for Service<N> {
    fn notify(&mut self, n: &Notification) -> Result<()> {
        self.notify(n.clone(), Utc::now())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    /// Records every notification delivered to the inner notifier.
    #[derive(Default)]
    struct Recording {
        calls: Vec<Notification>,
    }

    impl Notifier for Recording {
        fn notify(&mut self, n: &Notification) -> Result<()> {
            self.calls.push(n.clone());
            Ok(())
        }
    }

    fn note(title: &str, body: &str) -> Notification {
        Notification {
            title: title.into(),
            body: body.into(),
            urgency: Urgency::Normal,
        }
    }

    #[test]
    fn rate_limit_drops_after_budget() {
        let mut svc = Service::new(Recording::default(), 2);
        let t = Utc::now();
        assert!(svc.notify(note("a", "b"), t).unwrap());
        assert!(
            svc.notify(note("c", "d"), t + TimeDelta::seconds(1))
                .unwrap()
        );
        // Third notification in the same 60 s window: budget of 2 is used up.
        assert!(
            !svc.notify(note("e", "f"), t + TimeDelta::seconds(2))
                .unwrap()
        );
        assert_eq!(svc.inner.calls.len(), 2);
    }

    #[test]
    fn window_resets_after_a_minute() {
        let mut svc = Service::new(Recording::default(), 2);
        let t = Utc::now();
        assert!(svc.notify(note("a", "b"), t).unwrap());
        assert!(
            svc.notify(note("c", "d"), t + TimeDelta::seconds(1))
                .unwrap()
        );
        assert!(
            !svc.notify(note("e", "f"), t + TimeDelta::seconds(2))
                .unwrap()
        );
        // The fixed 60 s window has elapsed: the budget is fresh again.
        assert!(
            svc.notify(note("g", "h"), t + TimeDelta::seconds(61))
                .unwrap()
        );
        assert_eq!(svc.inner.calls.len(), 3);
    }

    #[test]
    fn duplicate_body_is_suppressed_within_10s() {
        let mut svc = Service::new(Recording::default(), 10);
        let t = Utc::now();
        let n = note("Invoice", "Acme — payment due");
        assert!(svc.notify(n.clone(), t).unwrap());
        assert!(!svc.notify(n.clone(), t + TimeDelta::seconds(2)).unwrap());
        assert_eq!(svc.inner.calls.len(), 1);
        // After the 10 s duplicate window the same message may notify again.
        assert!(svc.notify(n.clone(), t + TimeDelta::seconds(11)).unwrap());
        assert_eq!(svc.inner.calls.len(), 2);
    }

    #[test]
    fn sixth_notification_in_10s_becomes_one_summary() {
        let mut svc = Service::new(Recording::default(), 10);
        let t = Utc::now();
        for i in 1..=6u32 {
            assert!(
                svc.notify(
                    note(&format!("t{i}"), &format!("b{i}")),
                    t + TimeDelta::seconds(i64::from(i) - 1),
                )
                .unwrap()
            );
        }
        // The 6th message is not delivered individually; exactly one summary
        // stands for the whole 10 s batch (5 individual + 1 summary, never 6).
        let calls = &svc.inner.calls;
        assert_eq!(calls.len(), 6);
        let summaries: Vec<_> = calls
            .iter()
            .filter(|c| c.body == "6 messages need attention")
            .collect();
        assert_eq!(summaries.len(), 1, "expected one summary, got: {calls:?}");
        assert_eq!(summaries[0].title, "krantz");
        assert!(
            !calls.iter().any(|c| c.body == "b6"),
            "the 6th message must not be delivered individually: {calls:?}"
        );
        // The burst counter resets after the summary: the 7th distinct
        // message inside the same 10 s is delivered individually again.
        assert!(
            svc.notify(note("t7", "b7"), t + TimeDelta::seconds(7))
                .unwrap()
        );
        let summaries: Vec<_> = svc
            .inner
            .calls
            .iter()
            .filter(|c| c.body == "6 messages need attention")
            .collect();
        assert_eq!(summaries.len(), 1);
        assert_eq!(svc.inner.calls.len(), 7);
    }

    #[test]
    fn command_backend_receives_json_on_stdin() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("received.json");
        let script = tmp.path().join("notify.sh");
        // `read` and `printf` are shell builtins, so the script needs no
        // PATH lookups in the scrubbed environment.
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nread -r line\nprintf '%s\\n' \"$line\" > \"{}\"\nexit 0\n",
                out.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&script).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&script, p).unwrap();
        }
        let mut notifier = CommandNotifier::new(script.to_string_lossy().into_owned());
        let n = Notification {
            title: "Invoice".into(),
            body: "Acme — payment due".into(),
            urgency: Urgency::Critical,
        };
        notifier.notify(&n).unwrap();
        let raw = std::fs::read_to_string(&out).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["title"], "Invoice");
        assert_eq!(v["body"], "Acme — payment due");
        assert_eq!(v["urgency"], "critical");
    }

    #[test]
    fn hanging_notify_command_is_killed_at_the_timeout() {
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("hang.sh");
        std::fs::write(&script, "#!/bin/sh\nsleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&script).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&script, p).unwrap();
        }
        let mut notifier = CommandNotifier::new(script.to_string_lossy().into_owned());
        let started = std::time::Instant::now();
        notifier
            .notify_with_timeout(&note("t", "b"), std::time::Duration::from_millis(100))
            .unwrap();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the hanging notifier was not killed: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn desktop_notifier_handles_dash_title() {
        let tmp = tempfile::tempdir().unwrap();
        let args_path = tmp.path().join("args.txt");
        let script_path = tmp.path().join("notify-send");
        std::fs::write(
            &script_path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n",
                args_path.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&script_path).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&script_path, p).unwrap();
        }
        let mut notifier = DesktopNotifier::with_program(&script_path);
        let n = Notification {
            title: "-x".into(),
            body: "body".into(),
            urgency: Urgency::Normal,
        };
        notifier.notify(&n).unwrap();
        let content = std::fs::read_to_string(&args_path).unwrap();
        assert!(content.split_whitespace().any(|a| a == "--"));
    }

    #[test]
    fn hanging_notify_send_is_killed_and_sensitive_env_is_scrubbed() {
        let tmp = tempfile::tempdir().unwrap();
        let out = tmp.path().join("desktop.env");
        let script = tmp.path().join("notify-send");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nprintf 'SECRET=%s SESSION=%s\\n' \"${{KRANTZ_TEST_SECRET_TOKEN:-UNSET}}\" \"${{DBUS_SESSION_BUS_ADDRESS:-UNSET}}\" > \"{}\"\nsleep 30\n",
                out.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&script).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&script, p).unwrap();
        }
        // SAFETY: unique variable names, restored right away; no other test
        // reads or writes them.
        unsafe {
            std::env::set_var("KRANTZ_TEST_SECRET_TOKEN", "hunter2");
            std::env::set_var("DBUS_SESSION_BUS_ADDRESS", "session-bus");
        }
        let mut notifier = DesktopNotifier::with_program(&script);
        let started = std::time::Instant::now();
        notifier
            .notify_with_timeout(&note("t", "b"), std::time::Duration::from_millis(100))
            .unwrap();
        let elapsed = started.elapsed();
        unsafe {
            std::env::remove_var("KRANTZ_TEST_SECRET_TOKEN");
            std::env::remove_var("DBUS_SESSION_BUS_ADDRESS");
        }
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "notify-send was not killed: {elapsed:?}"
        );
        let content = std::fs::read_to_string(&out).unwrap();
        assert!(
            content.contains("SECRET=UNSET"),
            "KRANTZ_TEST_SECRET_TOKEN leaked: {content}"
        );
        assert!(
            content.contains("SESSION=session-bus"),
            "the session environment was dropped: {content}"
        );
    }

    /// `PATH=""` makes `notify-send` unresolvable: the failure is logged once
    /// and reported as Ok, never as Err.
    ///
    /// The `PATH` mutation happens in a child process (this test re-runs
    /// itself under the libtest harness): other tests in this binary spawn
    /// PATH-dependent programs (`printf` in `secrets::tests`), so a
    /// process-global `PATH=""` window would race with them.
    #[test]
    fn missing_notify_send_is_logged_not_fatal() {
        if std::env::var_os("KRANTZ_SELFTEST_NOTIFY").is_none() {
            let exe = std::env::current_exe().unwrap();
            let status = std::process::Command::new(exe)
                .env("KRANTZ_SELFTEST_NOTIFY", "1")
                .args([
                    "notify::tests::missing_notify_send_is_logged_not_fatal",
                    "--exact",
                ])
                .status()
                .unwrap();
            assert!(status.success(), "child test process failed: {status}");
            return;
        }
        // Child process: the mutation is scoped to this process and dies with
        // it, so it cannot leak into the other (parallel) tests.
        // SAFETY: single test running in a dedicated child process; nothing
        // else in this process reads PATH concurrently.
        unsafe { std::env::set_var("PATH", "") };
        let mut notifier = DesktopNotifier::new();
        notifier.notify(&note("t", "b")).unwrap();
        notifier.notify(&note("t", "b")).unwrap(); // still Ok, logged once
    }

    /// A configured command backend that does not exist is equally non-fatal.
    #[test]
    fn missing_command_backend_is_logged_not_fatal() {
        let mut notifier = CommandNotifier::new("/nonexistent/krantz-notify-missing");
        notifier.notify(&note("t", "b")).unwrap();
    }

    #[test]
    fn null_notifier_drops_everything() {
        let mut n = NullNotifier;
        n.notify(&note("t", "b")).unwrap();
    }

    /// The `Service` is itself a `Notifier` (used by the action dispatcher).
    #[test]
    fn service_is_a_notifier() {
        let mut svc: Box<dyn Notifier> = Box::new(Service::new(Recording::default(), 2));
        svc.notify(&note("a", "b")).unwrap();
        svc.notify(&note("a", "b")).unwrap(); // duplicate: suppressed
    }
}
