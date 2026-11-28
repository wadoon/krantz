//! The `command.<name>` action: run a user-configured program with the
//! classification payload as a JSON object on stdin (spec §10).
//!
//! Security model: no shell (`Command::new(path).args(argv)` only), a
//! scrubbed environment (`PATH`, `HOME`, `LANG`, and only
//! `KRANTZ_ACCOUNT`/`KRANTZ_FOLDER`/`KRANTZ_CATEGORY`), a hard timeout that
//! kills the whole process group, and stdout/stderr capped at 4 KiB. Log and
//! error messages never include the command's `argv[1..]`.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

use crate::child;
use crate::config::CommandConfig;
use crate::model::{Facts, MessageRef};

/// The payload handed to a user command (spec §10).
pub struct Payload<'a> {
    pub msg: &'a MessageRef,
    pub subject: &'a str,
    pub from: &'a str,
    pub category: &'a str,
    pub confidence: f64,
    pub facts: &'a Facts,
    pub params: &'a serde_json::Value,
    /// Included in the stdin JSON only when the command config sets
    /// `send_body = true`.
    pub body: Option<&'a str>,
}

/// The captured result of one command run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandOutput {
    /// `Some(code)` for a normal exit; `None` if the process was killed by a
    /// signal.
    pub status: Option<i32>,
    /// First 4 KiB of the command's stdout.
    pub stdout: String,
    /// First 4 KiB of the command's stderr.
    pub stderr: String,
}

/// stdout/stderr are kept at most this many bytes (spec §10).
const OUTPUT_CAP: usize = 4096;
/// `try_wait` polling interval while the command runs.
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How long the output-drain threads get after the direct child exits before
/// the process group is killed.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// The stdin JSON of the command payload (spec §10).
fn serialize_payload(payload: &Payload, send_body: bool) -> Result<String> {
    let mut json = serde_json::json!({
        "version": 1,
        "account": payload.msg.account,
        "folder": payload.msg.folder,
        "uid": payload.msg.uid,
        "message_id": payload.msg.message_id,
        "subject": payload.subject,
        "from": payload.from,
        "category": payload.category,
        "confidence": payload.confidence,
        "facts": payload.facts,
        "params": payload.params,
    });
    if send_body && let Some(body) = payload.body {
        json["body"] = serde_json::Value::String(body.to_string());
    }
    let mut s = serde_json::to_string(&json).context("serializing command payload")?;
    s.push('\n');
    Ok(s)
}

/// Run the configured command once with the payload as JSON on stdin.
///
/// Ok only on exit code 0. Spawn failures, non-zero exits, signal deaths,
/// timeouts, and I/O errors are `Err`; the error message carries the
/// (capped) output so the caller can record it in the audit.
pub fn run(cfg: &CommandConfig, payload: &Payload) -> Result<CommandOutput> {
    let stdin_data = serialize_payload(payload, cfg.send_body)?;
    let mut cmd = std::process::Command::new(&cfg.path);
    cmd.args(&cfg.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // A new process group lets the timeout kill background grandchildren
        // that would otherwise hold the stdout/stderr pipes open.
        cmd.process_group(0);
    }
    for (key, value) in child::scrubbed_env() {
        cmd.env(key, value);
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning command {}", cfg.path))?;

    // Writer in its own thread: a command that never reads stdin must not be
    // able to block the wait loop once the payload exceeds the pipe buffer.
    let writer = if let Some(mut stdin) = child.stdin.take() {
        let data = stdin_data;
        Some(std::thread::spawn(move || {
            let _ = stdin
                .write_all(data.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"));
        }))
    } else {
        None
    };
    let stdout_reader = spawn_output_reader(child.stdout.take());
    let stderr_reader = spawn_output_reader(child.stderr.take());

    let timeout = Duration::from_secs(cfg.timeout_seconds);
    let started = Instant::now();
    let mut status = None;
    let mut timed_out = false;
    loop {
        match child
            .try_wait()
            .with_context(|| format!("waiting on command {}", cfg.path))?
        {
            Some(exit) => {
                status = Some(exit);
                break;
            }
            None if started.elapsed() >= timeout => {
                timed_out = true;
                child::kill_process_group(&mut child);
                child
                    .wait()
                    .with_context(|| format!("reaping killed command {}", cfg.path))?;
                break;
            }
            None => std::thread::sleep(POLL_INTERVAL),
        }
    }
    // Bound the stdin writer too: a grandchild can keep the read end open
    // without consuming a large payload. Kill the group before joining.
    if let Some(writer) = writer {
        let writer_deadline = Instant::now() + DRAIN_GRACE;
        while !writer.is_finished() && Instant::now() < writer_deadline {
            std::thread::sleep(POLL_INTERVAL);
        }
        if !writer.is_finished() {
            child::kill_process_group_only(&child);
        }
        let _ = writer.join();
    }
    // The direct child is gone, but a background grandchild may still hold
    // stdout/stderr open. Give the drain threads a short grace period, then
    // kill the whole process group so joining cannot block forever.
    let drain_deadline = Instant::now() + DRAIN_GRACE;
    while Instant::now() < drain_deadline
        && !(stdout_reader.is_finished() && stderr_reader.is_finished())
    {
        std::thread::sleep(POLL_INTERVAL);
    }
    if !(stdout_reader.is_finished() && stderr_reader.is_finished()) {
        // The direct child was reaped already: signal only its process group.
        child::kill_process_group_only(&child);
    }
    let stdout = read_output(stdout_reader, "stdout")?;
    let stderr = read_output(stderr_reader, "stderr")?;

    if timed_out {
        return Err(anyhow!(
            "command {} timed out after {} s and was killed\nstdout: {stdout}\nstderr: {stderr}",
            cfg.path,
            cfg.timeout_seconds
        ));
    }
    let status = status.expect("exit status recorded in the wait loop above");
    match status.code() {
        Some(0) => Ok(CommandOutput {
            status: Some(0),
            stdout,
            stderr,
        }),
        Some(code) => Err(anyhow!(
            "command {} exited with {code}\nstdout: {stdout}\nstderr: {stderr}",
            cfg.path
        )),
        None => Err(anyhow!(
            "command {} killed by a signal\nstdout: {stdout}\nstderr: {stderr}",
            cfg.path
        )),
    }
}

/// Run the command with at most two retries (three attempts total), backing
/// off 1 s and 3 s (spec §10). The final error is returned to the caller,
/// which records it in `failed/`.
pub fn run_with_retries(cfg: &CommandConfig, payload: &Payload) -> Result<CommandOutput> {
    let backoffs = [Duration::from_secs(1), Duration::from_secs(3)];
    let mut result = run(cfg, payload);
    for backoff in backoffs {
        if result.is_err() {
            // The error text (with the command's output) is returned to the
            // caller, not logged: it is recorded in the audit instead.
            log::warn!("command {} failed; retrying in {backoff:?}", cfg.path);
            std::thread::sleep(backoff);
            result = run(cfg, payload);
        } else {
            break;
        }
    }
    result
}

/// Read one captured pipe: keep the first [`OUTPUT_CAP`] bytes, drain the
/// rest (so a long-running writer is not killed by SIGPIPE), return a lossy
/// string.
fn read_output(
    reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    stream: &str,
) -> Result<String> {
    let bytes = reader
        .join()
        .map_err(|_| anyhow!("the {stream} reader thread panicked"))?
        .with_context(|| format!("reading command {stream}"))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn spawn_output_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
    match pipe {
        Some(mut pipe) => std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if kept.len() < OUTPUT_CAP {
                            let take = (OUTPUT_CAP - kept.len()).min(n);
                            kept.extend_from_slice(&chunk[..take]);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }
            Ok(kept)
        }),
        None => std::thread::spawn(|| Ok(Vec::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn fixture() -> (MessageRef, Facts, serde_json::Value) {
        let msg = MessageRef {
            account: "work".into(),
            folder: "INBOX".into(),
            uid: 4711,
            uidvalidity: 7,
            message_id: "<msg-4711@work.example>".into(),
        };
        let facts = Facts {
            deadline: None,
            amount: None,
            event: None,
            needs_reply: Some(true),
            language: None,
        };
        let params = serde_json::json!({});
        (msg, facts, params)
    }

    fn make_payload<'a>(
        msg: &'a MessageRef,
        facts: &'a Facts,
        params: &'a serde_json::Value,
        body: Option<&'a str>,
    ) -> Payload<'a> {
        Payload {
            msg,
            subject: "Your invoice",
            from: "billing@acme.example",
            category: "invoice",
            confidence: 0.92,
            facts,
            params,
            body,
        }
    }

    fn write_script(dir: &std::path::Path, name: &str, body: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut p = std::fs::metadata(&path).unwrap().permissions();
            p.set_mode(0o755);
            std::fs::set_permissions(&path, p).unwrap();
        }
        path
    }

    fn command_cfg(path: &std::path::Path, args: &[&str], send_body: bool) -> CommandConfig {
        // Invoke fixtures through `/bin/sh` so the test never races with an
        // exec of a just-written file (`ETXTBSY`); the production path is
        // still executed directly.
        let mut argv = vec![path.to_string_lossy().into_owned()];
        argv.extend(args.iter().map(|s| s.to_string()));
        CommandConfig {
            path: "/bin/sh".into(),
            args: argv,
            timeout_seconds: 20,
            send_body,
        }
    }

    /// The script must use shell builtins only (`read`, `printf`), because
    /// the child environment is scrubbed and PATH may point anywhere.
    fn capture_script(tmp: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
        let out = tmp.path().join("stdin.json");
        let script = write_script(
            tmp.path(),
            "capture.sh",
            &format!(
                "#!/bin/sh\nread -r line\nprintf '%s\\n' \"$line\" > \"{}\"\nexit 0\n",
                out.display()
            ),
        );
        (script, out)
    }

    #[test]
    fn payload_arrives_on_stdin_as_json() {
        let tmp = tempfile::tempdir().unwrap();
        let (script, out) = capture_script(&tmp);
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, Some("invoice body"));
        let cfg = command_cfg(&script, &[], false);
        let output = run(&cfg, &p).unwrap();
        assert_eq!(output.status, Some(0));
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(out).unwrap()).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["account"], "work");
        assert_eq!(v["folder"], "INBOX");
        assert_eq!(v["uid"], 4711);
        assert_eq!(v["message_id"], "<msg-4711@work.example>");
        assert_eq!(v["subject"], "Your invoice");
        assert_eq!(v["from"], "billing@acme.example");
        assert_eq!(v["category"], "invoice");
        assert_eq!(v["confidence"], 0.92);
        assert!(v["facts"]["needs_reply"].is_boolean());
        assert!(v["params"].is_object());
        assert!(v.get("body").is_none(), "body must be omitted: {v}");
    }

    #[test]
    fn body_is_omitted_unless_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let (script, out) = capture_script(&tmp);
        // send_body = false: no "body" key even when a body is available.
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, Some("secret body"));
        run(&command_cfg(&script, &[], false), &p).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert!(v.get("body").is_none(), "body must be omitted: {v}");
        // send_body = true: the key is present with the body text.
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, Some("secret body"));
        run(&command_cfg(&script, &[], true), &p).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(v["body"], "secret body");
        // send_body = true but no body: the key is absent.
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        run(&command_cfg(&script, &[], true), &p).unwrap();
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        assert!(v.get("body").is_none(), "body must be omitted: {v}");
    }

    #[test]
    fn environment_is_scrubbed_and_krantz_secrets_are_not_passed() {
        let tmp = tempfile::tempdir().unwrap();
        let script = write_script(
            tmp.path(),
            "env.sh",
            "#!/bin/sh\nprintf 'SECRET=%s ACCOUNT=%s API=%s\\n' \"${TEST_SECRET:-UNSET}\" \"${KRANTZ_ACCOUNT:-UNSET}\" \"${KRANTZ_API_KEY:-UNSET}\"\nexit 0\n",
        );
        // SAFETY: unique variable names, restored right away; no other test
        // in this binary reads or writes them.
        unsafe {
            std::env::set_var("TEST_SECRET", "hunter2");
            std::env::set_var("KRANTZ_ACCOUNT", "work");
            std::env::set_var("KRANTZ_API_KEY", "sk-very-secret");
        }
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let output = run(&command_cfg(&script, &[], false), &p).unwrap();
        unsafe {
            std::env::remove_var("TEST_SECRET");
            std::env::remove_var("KRANTZ_ACCOUNT");
            std::env::remove_var("KRANTZ_API_KEY");
        }
        assert_eq!(output.stdout.trim(), "SECRET=UNSET ACCOUNT=work API=UNSET");
    }

    #[test]
    fn timeout_kills_the_process() {
        let tmp = tempfile::tempdir().unwrap();
        let script = write_script(tmp.path(), "hang.sh", "#!/bin/sh\nsleep 5\n");
        let cfg = CommandConfig {
            timeout_seconds: 1,
            ..command_cfg(&script, &[], false)
        };
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let err = run(&cfg, &p).unwrap_err();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn timeout_kills_a_background_child_holding_the_pipes() {
        let tmp = tempfile::tempdir().unwrap();
        // The background child inherits stdout/stderr; without a process-group
        // kill the drain threads would block until it exits.
        let script = write_script(
            tmp.path(),
            "grandchild.sh",
            "#!/bin/sh\n( sleep 30 ) &\nsleep 30\n",
        );
        let cfg = CommandConfig {
            timeout_seconds: 1,
            ..command_cfg(&script, &[], false)
        };
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let started = std::time::Instant::now();
        let err = run(&cfg, &p).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "the background child held the pipes: {elapsed:?}"
        );
    }

    #[test]
    fn exiting_command_does_not_wait_for_a_pipe_holding_grandchild() {
        let tmp = tempfile::tempdir().unwrap();
        // The direct child exits 0 immediately; its background child keeps
        // stdout/stderr open. The drain grace + group kill must unblock.
        let script = write_script(
            tmp.path(),
            "grandchild-holds-pipes.sh",
            "#!/bin/sh\n( sleep 30 ) &\nexit 0\n",
        );
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let started = std::time::Instant::now();
        let output = run(&command_cfg(&script, &[], false), &p).unwrap();
        assert_eq!(output.status, Some(0));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a grandchild held the pipes: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn large_stdin_payload_does_not_wait_for_a_stdin_holding_grandchild() {
        let tmp = tempfile::tempdir().unwrap();
        let script = write_script(
            tmp.path(),
            "stdin-grandchild.sh",
            "#!/bin/sh\n( sleep 30 ) &\nexit 0\n",
        );
        let body = "x".repeat(200 * 1024);
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, Some(&body));
        let started = std::time::Instant::now();
        let output = run(&command_cfg(&script, &[], true), &p).unwrap();
        assert_eq!(output.status, Some(0));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "a stdin-holding grandchild blocked the writer: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn output_is_capped_at_4k() {
        let tmp = tempfile::tempdir().unwrap();
        // 100k of 'a' from the printf builtin.
        let script = write_script(
            tmp.path(),
            "flood.sh",
            "#!/bin/sh\ni=0\nwhile [ \"$i\" -lt 10000 ]; do printf 'aaaaaaaaaa'; i=$((i+1)); done\nexit 0\n",
        );
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let output = run(&command_cfg(&script, &[], false), &p).unwrap();
        assert_eq!(output.status, Some(0));
        assert!(
            output.stdout.len() <= 4096,
            "stdout not capped: {}",
            output.stdout.len()
        );
        assert_eq!(output.stdout.len(), 4096);
    }

    // --- supplementary coverage for the spec §10 rules the five brief tests
    // do not pin down (argv, exit codes, retries) ---

    #[test]
    fn args_are_passed_verbatim_without_shell() {
        let tmp = tempfile::tempdir().unwrap();
        // Two argv elements; the first contains a space, which a shell would
        // split. `printf` is a builtin, so no PATH lookup is needed.
        let script = write_script(
            tmp.path(),
            "args.sh",
            "#!/bin/sh\nprintf '%s|%s\\n' \"$1\" \"$2\"\nexit 0\n",
        );
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let output = run(&command_cfg(&script, &["a b", "c"], false), &p).unwrap();
        assert_eq!(output.stdout.trim(), "a b|c");
    }

    #[test]
    fn nonzero_exit_is_an_error_with_capped_output() {
        let tmp = tempfile::tempdir().unwrap();
        let script = write_script(
            tmp.path(),
            "fail.sh",
            "#!/bin/sh\nprintf 'out-line'\nprintf 'err-line' >&2\nexit 3\n",
        );
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let err = run(&command_cfg(&script, &[], false), &p).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("3"), "unexpected error: {msg}");
        assert!(msg.contains("out-line"), "stdout missing from error: {msg}");
        assert!(msg.contains("err-line"), "stderr missing from error: {msg}");
    }

    #[test]
    fn run_with_retries_retries_twice_then_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let count = tmp.path().join("count");
        let script = write_script(
            tmp.path(),
            "always-fail.sh",
            &format!("#!/bin/sh\nprintf x >> \"{}\"\nexit 1\n", count.display()),
        );
        let cfg = command_cfg(&script, &[], false);
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let started = std::time::Instant::now();
        let err = run_with_retries(&cfg, &p).unwrap_err();
        let elapsed = started.elapsed();
        let msg = err.to_string();
        assert!(msg.contains("1"), "unexpected error: {msg}");
        // Exactly three attempts (one initial run + at most two retries).
        assert_eq!(std::fs::read_to_string(&count).unwrap().len(), 3);
        // 1 s + 3 s backoff between the attempts.
        assert!(elapsed >= Duration::from_secs(4), "too fast: {elapsed:?}");
    }

    #[test]
    fn run_with_retries_succeeds_without_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let count = tmp.path().join("count");
        let script = write_script(
            tmp.path(),
            "once-ok.sh",
            &format!("#!/bin/sh\nprintf x >> \"{}\"\nexit 0\n", count.display()),
        );
        let cfg = command_cfg(&script, &[], false);
        let (msg, facts, params) = fixture();
        let p = make_payload(&msg, &facts, &params, None);
        let output = run_with_retries(&cfg, &p).unwrap();
        assert_eq!(output.status, Some(0));
        assert_eq!(
            std::fs::read_to_string(&count).unwrap().len(),
            1,
            "a successful first attempt must not retry"
        );
    }
}
