//! Append-only JSONL audit log with byte-threshold rotation (spec §13).
//!
//! One JSON object per line, file mode `0600`, rotated at `max_bytes` keeping
//! `generations` rotated copies (`.1` newest … `.N` oldest).
//!
//! `message_id_hash` is the privacy-preserving message identifier used in
//! audit records: the first 16 hex characters of
//! `SHA-256(account + "|" + message_id)`.
#![allow(dead_code)]

use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::Digest;

/// The append-only, rotating JSONL audit log (spec §13).
pub struct Audit {
    file: fs::File,
    path: PathBuf,
    max_bytes: u64,
    generations: u8,
}

impl Audit {
    /// Open (creating if needed) the audit log at `path`.
    ///
    /// The file is always mode `0600`, even when it already existed with a
    /// looser mode. Missing parent directories are created.
    pub fn open(path: &Path, max_bytes: u64, generations: u8) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating parent directory {}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("opening audit log {}", path.display()))?;
        set_0600(&file, path)?;
        Ok(Audit {
            file,
            path: path.to_path_buf(),
            max_bytes,
            generations,
        })
    }

    /// Append one event as a single JSON line.
    ///
    /// The caller supplies `ts`; this layer never invents fields. If the
    /// line would push the file over `max_bytes`, the log is rotated first.
    /// A single line longer than `max_bytes` is still written (after
    /// rotating), so the log is never stuck.
    pub fn log(&mut self, event: &serde_json::Value) -> Result<()> {
        let line = serde_json::to_string(event).with_context(|| "serializing audit event")?;
        let line = format!("{line}\n");
        let len = fs::metadata(&self.path)
            .with_context(|| format!("stat-ing audit log {}", self.path.display()))?
            .len();
        if len + line.len() as u64 > self.max_bytes {
            self.rotate()
                .with_context(|| format!("rotating audit log {}", self.path.display()))?;
        }
        self.file
            .write_all(line.as_bytes())
            .with_context(|| format!("appending to audit log {}", self.path.display()))?;
        self.file
            .flush()
            .with_context(|| format!("flushing audit log {}", self.path.display()))?;
        Ok(())
    }

    /// Path of rotated generation `n` (1 = newest).
    fn gen_path(&self, n: u8) -> PathBuf {
        let mut name = self
            .path
            .file_name()
            .expect("audit log path has a file name")
            .to_os_string();
        name.push(format!(".{n}"));
        self.path.with_file_name(name)
    }

    /// Shift the rotated generations down (`.1` → `.2` …, dropping anything
    /// beyond `generations`), move the current log to `.1`, and reopen a
    /// fresh log.
    fn rotate(&mut self) -> Result<()> {
        self.file
            .flush()
            .with_context(|| format!("flushing audit log {}", self.path.display()))?;
        for i in (1..self.generations).rev() {
            let src = self.gen_path(i);
            let dst = self.gen_path(i + 1);
            if !src.exists() {
                continue;
            }
            if i + 1 == self.generations && dst.exists() {
                fs::remove_file(&dst)
                    .with_context(|| format!("removing old audit log {}", dst.display()))?;
            }
            fs::rename(&src, &dst)
                .with_context(|| format!("rotating {} to {}", src.display(), dst.display()))?;
        }
        if self.generations == 0 {
            // No history kept: truncate in place.
            self.file = OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&self.path)
                .with_context(|| format!("truncating audit log {}", self.path.display()))?;
        } else if self.path.exists() {
            let dst = self.gen_path(1);
            fs::rename(&self.path, &dst).with_context(|| {
                format!("rotating {} to {}", self.path.display(), dst.display())
            })?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .with_context(|| format!("reopening audit log {}", self.path.display()))?;
        set_0600(&file, &self.path)?;
        self.file = file;
        Ok(())
    }
}

/// The privacy-preserving message identifier of audit records (spec §13):
/// the first 16 hex characters of `SHA-256(account + "|" + message_id)`.
pub fn message_id_hash(account: &str, message_id: &str) -> String {
    let digest = sha2::Sha256::digest(format!("{account}|{message_id}"));
    hex::encode(digest)[..16].to_string()
}

fn set_0600(file: &fs::File, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 on {}", path.display()))
    }
    #[cfg(not(unix))]
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn seqs(path: &std::path::Path) -> Vec<u64> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| {
                serde_json::from_str::<serde_json::Value>(line).unwrap()["seq"]
                    .as_u64()
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn appends_one_json_object_per_line() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 10_000, 2).unwrap();
        audit
            .log(&serde_json::json!({"ts": "t1", "kind": "classification", "seq": 1}))
            .unwrap();
        audit
            .log(&serde_json::json!({"ts": "t2", "kind": "action", "seq": 2}))
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 lines, got: {raw:?}");
        for (i, line) in lines.iter().enumerate() {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["seq"].as_u64().unwrap(), i as u64 + 1);
        }
        // Re-opening the same path appends, it does not truncate.
        let mut audit = Audit::open(&path, 10_000, 2).unwrap();
        audit
            .log(&serde_json::json!({"ts": "t3", "kind": "queue", "seq": 3}))
            .unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn rotates_at_threshold_and_keeps_generations() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 200, 2).unwrap();
        // Each line is 84 bytes: two fit (168 <= 200), the third rotates.
        let event = |seq: u32| {
            serde_json::json!({
                "ts": format!("t{seq}"),
                "kind": "classification",
                "seq": seq,
                "pad": "x".repeat(30),
            })
        };
        for seq in 1..=7u32 {
            audit.log(&event(seq)).unwrap();
        }
        let names: BTreeSet<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            ["audit.jsonl", "audit.jsonl.1", "audit.jsonl.2"]
                .into_iter()
                .map(str::to_string)
                .collect(),
            "too many generations kept"
        );
        assert_eq!(seqs(&path), vec![7]);
        assert_eq!(seqs(&path.with_file_name("audit.jsonl.1")), vec![5, 6]);
        assert_eq!(seqs(&path.with_file_name("audit.jsonl.2")), vec![3, 4]);
    }

    #[test]
    fn file_is_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 1024, 2).unwrap();
        audit
            .log(&serde_json::json!({"ts": "t1", "kind": "classification"}))
            .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn message_id_hash_is_stable_and_16_hex() {
        let a = message_id_hash("work", "<abc@example.org>");
        let b = message_id_hash("work", "<abc@example.org>");
        assert_eq!(a, b, "hash must be stable");
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()), "not hex: {a}");
        // Different message ids or accounts produce different hashes.
        assert_ne!(
            message_id_hash("work", "<abc@example.org>"),
            message_id_hash("work", "<abd@example.org>")
        );
        assert_ne!(
            message_id_hash("work", "<abc@example.org>"),
            message_id_hash("other", "<abc@example.org>")
        );
    }
    
    #[test]
    fn message_id_hash_known_answer() {
        let h = message_id_hash("work", "<abc@example.org>");
        assert_eq!(h, "8170fd2a179828fd");
    }

    // --- supplementary coverage for the spec §13 rules the four brief tests
    // do not pin down (oversized lines, parent creation) ---

    #[test]
    fn line_longer_than_max_bytes_is_written_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("audit.jsonl");
        let mut audit = Audit::open(&path, 100, 2).unwrap();
        let big = serde_json::json!({"ts": "t1", "kind": "classification", "pad": "x".repeat(300)});
        audit.log(&big).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
        // The next event rotates again instead of failing.
        audit
            .log(&serde_json::json!({"ts": "t2", "kind": "queue"}))
            .unwrap();
        let names: BTreeSet<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.contains("audit.jsonl.1"), "{names:?}");
        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(raw.lines().count(), 1);
        assert!(raw.contains("\"t2\""));
    }

    #[test]
    fn open_creates_missing_parent_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state").join("audit.jsonl");
        let mut audit = Audit::open(&path, 1024, 1).unwrap();
        audit.log(&serde_json::json!({"ts": "t1"})).unwrap();
        assert!(path.is_file());
    }
}
