//! Bounded child-process execution for external tools (S/MIME and PDF text).
//!
//! Runs a caller-supplied [`Command`] without a shell, feeds `stdin`, caps
//! `stdout`/`stderr`, enforces a timeout, and kills the child's whole process
//! group. Errors name the program but never its `argv[1..]`.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};

use crate::child;

/// The captured result of one bounded run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// The exit code of a completed run, including non-zero codes. Always
    /// `Some` in a returned `Ok`; a signal death is an `Err` instead.
    pub status: Option<i32>,
    /// At most `max_stdout` bytes of the child's stdout.
    pub stdout: Vec<u8>,
    /// At most 4 KiB of the child's stderr, lossily decoded as text.
    pub stderr: String,
}

/// At most this many bytes of stderr are kept (design §5).
const STDERR_CAP: usize = 4096;
/// `try_wait` polling interval while the child runs.
const POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How long the stdin writer and output drains get to finish after the direct
/// child exits before the process group is killed.
const DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Run `cmd` with `stdin`, a timeout, and capped output.
///
/// `Ok` carries the exit status (including non-zero codes) and the captured
/// output. Spawn failures, timeouts, and signal deaths are `Err`.
pub fn run(
    cmd: &mut Command,
    stdin: &[u8],
    timeout: Duration,
    max_stdout: usize,
) -> Result<Output> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // A new process group lets the timeout kill background grandchildren
        // that would otherwise hold the stdout/stderr pipes open.
        cmd.process_group(0);
    }
    let mut child = cmd.spawn().with_context(|| format!("spawning {program}"))?;

    // Writer in its own thread: a child that never reads stdin must not block
    // the wait loop once `stdin` exceeds the pipe buffer.
    let stdin = stdin.to_vec();
    let writer = child
        .stdin
        .take()
        .map(|mut pipe| std::thread::spawn(move || pipe.write_all(&stdin)));
    let stdout_reader = spawn_output_reader(child.stdout.take(), max_stdout);
    let stderr_reader = spawn_output_reader(child.stderr.take(), STDERR_CAP);

    let started = Instant::now();
    let mut status = None;
    let mut timed_out = false;
    loop {
        let exit = match child.try_wait() {
            Ok(exit) => exit,
            Err(err) => {
                // Never leave an unreaped child behind on a wait error.
                child::kill_process_group(&mut child);
                let _ = child.wait();
                return Err(err).with_context(|| format!("waiting on {program}"));
            }
        };
        match exit {
            Some(exit) => {
                status = Some(exit);
                break;
            }
            None if started.elapsed() >= timeout => {
                timed_out = true;
                child::kill_process_group(&mut child);
                child
                    .wait()
                    .with_context(|| format!("reaping killed {program}"))?;
                break;
            }
            None => std::thread::sleep(POLL_INTERVAL),
        }
    }

    // Bound the stdin writer: a grandchild can keep the read end open without
    // consuming a large payload. Kill the group before joining.
    if let Some(writer) = writer {
        let deadline = Instant::now() + DRAIN_GRACE;
        while !writer.is_finished() && Instant::now() < deadline {
            std::thread::sleep(POLL_INTERVAL);
        }
        if !writer.is_finished() {
            child::kill_process_group_only(&child);
        }
        let _ = writer.join();
    }

    // The direct child is gone, but a background grandchild may still hold
    // stdout/stderr open. Give the drains a short grace period, then kill the
    // whole group so joining cannot block forever.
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
    let stdout = read_output(stdout_reader, "stdout", &program)?;
    let stderr_bytes = read_output(stderr_reader, "stderr", &program)?;
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    if timed_out {
        return Err(anyhow!(
            "{program} timed out after {timeout:?} and was killed"
        ));
    }
    let status = status.expect("exit status recorded in the wait loop above");
    match status.code() {
        Some(code) => Ok(Output {
            status: Some(code),
            stdout,
            stderr,
        }),
        None => Err(anyhow!("{program} killed by a signal")),
    }
}

fn read_output(
    reader: std::thread::JoinHandle<std::io::Result<Vec<u8>>>,
    stream: &str,
    program: &str,
) -> Result<Vec<u8>> {
    reader
        .join()
        .map_err(|_| anyhow!("the {stream} reader thread for {program} panicked"))?
        .with_context(|| format!("reading {program} {stream}"))
}

/// Read one captured pipe: keep the first `cap` bytes and drain the rest (so
/// a long-running writer is not killed by SIGPIPE).
fn spawn_output_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    cap: usize,
) -> std::thread::JoinHandle<std::io::Result<Vec<u8>>> {
    match pipe {
        Some(mut pipe) => std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if kept.len() < cap {
                            let take = (cap - kept.len()).min(n);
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
    use std::process::Command;
    use std::time::{Duration, Instant};

    const CAP: usize = 4096;

    /// A process is dead when `/proc` is gone or its state is `Z` (SIGKILLed,
    /// awaiting a reaper). Used to prove the background `sleep` was killed.
    #[cfg(target_os = "linux")]
    fn process_is_dead(pid: i32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat.split_whitespace().nth(2) == Some("Z"),
        }
    }

    #[test]
    fn captures_stdin_to_stdout() {
        let mut cmd = Command::new("/bin/cat");
        let out = run(&mut cmd, b"hello, bounded\n", Duration::from_secs(5), CAP)
            .expect("cat should succeed");
        assert_eq!(out.status, Some(0));
        assert_eq!(out.stdout, b"hello, bounded\n");
        assert_eq!(out.stderr, "");
    }

    #[test]
    fn times_out_and_kills_the_group() {
        // `sh` waits on a background `sleep`: killing only the direct child
        // would leave the sleep holding the pipes and the group alive.
        let dir = tempfile::tempdir().expect("temp dir");
        let pidfile = dir.path().join("sleep.pid");
        let script = format!("sleep 30 & echo $! > '{}'; wait", pidfile.display());
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]);
        let started = Instant::now();
        let err = run(&mut cmd, b"", Duration::from_millis(300), CAP)
            .expect_err("a sleeping child must time out")
            .to_string();
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout took {:?}",
            started.elapsed()
        );
        assert!(
            err.contains("/bin/sh"),
            "error should name the program: {err}"
        );
        assert!(
            !err.contains("sleep 30"),
            "error must not leak argv[1..]: {err}"
        );
        #[cfg(target_os = "linux")]
        {
            let pid_text = std::fs::read_to_string(&pidfile).expect("background pid written");
            let pid: i32 = pid_text.trim().parse().expect("numeric pid");
            let deadline = Instant::now() + Duration::from_secs(2);
            while !process_is_dead(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                process_is_dead(pid),
                "background sleep {pid} survived the process-group kill"
            );
        }
    }

    #[test]
    fn non_zero_exit_is_ok_with_status() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "echo oops >&2; exit 7"]);
        let out = run(&mut cmd, b"", Duration::from_secs(5), CAP)
            .expect("a non-zero exit is captured, not an error");
        assert_eq!(out.status, Some(7));
        assert!(out.stdout.is_empty());
        assert!(out.stderr.contains("oops"), "{}", out.stderr);
    }

    #[test]
    fn signal_death_is_an_error() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "kill -TERM $$"]);
        let err = run(&mut cmd, b"", Duration::from_secs(5), CAP)
            .expect_err("a signalled child is an error")
            .to_string();
        assert!(
            err.contains("/bin/sh"),
            "error should name the program: {err}"
        );
        assert!(
            !err.contains("kill -TERM"),
            "error must not leak argv[1..]: {err}"
        );
    }

    #[test]
    fn spawn_failure_names_only_the_program() {
        let mut cmd = Command::new("/nonexistent/krantz-bounded-missing");
        cmd.args(["--secret-argument"]);
        let err = run(&mut cmd, b"", Duration::from_secs(5), CAP)
            .expect_err("a missing program must fail")
            .to_string();
        assert!(
            err.contains("/nonexistent/krantz-bounded-missing"),
            "error should name the program: {err}"
        );
        assert!(
            !err.contains("--secret-argument"),
            "error must not leak argv[1..]: {err}"
        );
    }

    #[test]
    fn caps_stdout() {
        // 1 MiB of output, cap 4 KiB. `head` closes the pipe so `yes` stops.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "/usr/bin/yes | /usr/bin/head -c 1048576"]);
        let out =
            run(&mut cmd, b"", Duration::from_secs(10), CAP).expect("pipeline should succeed");
        assert_eq!(out.status, Some(0));
        assert_eq!(out.stdout.len(), CAP);
    }

    #[test]
    fn background_grandchild_cannot_block_drain() {
        // The direct child exits at once while the background subshell keeps
        // the stdout/stderr pipes open for 30 s.
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "( sleep 30 ) & exit 0"]);
        let started = Instant::now();
        let out = run(&mut cmd, b"", Duration::from_secs(10), CAP)
            .expect("the direct child exits successfully");
        assert_eq!(out.status, Some(0));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "drain hung for {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn stderr_is_capped_and_text() {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "/usr/bin/yes | /usr/bin/head -c 102400 >&2"]);
        let out =
            run(&mut cmd, b"", Duration::from_secs(10), CAP).expect("pipeline should succeed");
        assert_eq!(out.status, Some(0));
        assert_eq!(out.stderr.len(), CAP);
        assert!(
            out.stderr.chars().all(|c| c == 'y' || c == '\n'),
            "unexpected stderr text"
        );
    }
}
