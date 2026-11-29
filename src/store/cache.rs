//! The LLM classification cache (spec §8).
//!
//! Key = SHA-256 of `content + "\0" + prompt_version + "\0" + model`, hex.
//! Entries are LRU-capped; the snapshot (`cache.json`) is a JSON object with
//! the cap and the entries in LRU order (oldest first), written atomically
//! with mode `0600` via [`crate::paths::write_atomic`].

use std::collections::{HashMap, VecDeque};
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::model::Classification;

/// One entry of the `cache.json` snapshot.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheEntry {
    key: String,
    value: Classification,
}

/// The `cache.json` on-disk format.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CacheFile {
    version: u32,
    cap: usize,
    /// LRU order, oldest first.
    entries: Vec<CacheEntry>,
}

/// In-memory LRU cache of classifications.
#[derive(Debug)]
pub struct Cache {
    cap: usize,
    entries: HashMap<String, Classification>,
    /// LRU order, oldest first; holds exactly the keys in `entries`.
    order: VecDeque<String>,
}

impl Cache {
    /// An empty cache evicting its oldest entry once it holds `cap` entries.
    ///
    /// `cap == 0` disables storage.
    pub fn new(cap: usize) -> Self {
        Cache {
            cap,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The cache key: SHA-256 of `content + "\0" + prompt_version +
    /// "\0" + model`, hex (spec §8).
    pub fn key(content: &str, prompt_version: &str, model: &str) -> String {
        let mut hasher = sha2::Sha256::new();
        hasher.update(content.as_bytes());
        hasher.update([0u8]);
        hasher.update(prompt_version.as_bytes());
        hasher.update([0u8]);
        hasher.update(model.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// The classification stored under `k`, if any.
    ///
    /// A read does not refresh LRU recency; only [`put`](Self::put) updates
    /// the order (the `&self` signature is the interface Task 8 builds on).
    pub fn get(&self, k: &str) -> Option<&Classification> {
        self.entries.get(k)
    }

    /// Insert or refresh an entry, evicting the oldest ones past `cap`.
    ///
    /// An existing key is moved to the most-recent end; with `cap == 0`
    /// nothing is stored.
    pub fn put(&mut self, k: String, v: Classification) {
        if self.cap == 0 {
            return;
        }
        if self.entries.insert(k.clone(), v).is_some() {
            self.order.retain(|o| o != &k);
        } else {
            while self.order.len() >= self.cap {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.order.push_back(k);
    }

    /// Read a cache snapshot from `path`.
    ///
    /// The file must exist; a missing file is an error so the caller decides
    /// what an absent cache means (the daemon starts with `Cache::new`).
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("reading cache file {}", path.display()))?;
        let file: CacheFile = serde_json::from_str(&raw)
            .with_context(|| format!("parsing cache file {}", path.display()))?;
        if file.version != 1 {
            bail!("cache file version must be 1, got {}", file.version);
        }
        let mut cache = Self::new(file.cap);
        for entry in file.entries {
            cache.put(entry.key, entry.value);
        }
        Ok(cache)
    }

    /// Write the cache snapshot to `path` atomically (mode `0600`).
    pub fn save(&self, path: &Path) -> Result<()> {
        let file = CacheFile {
            version: 1,
            cap: self.cap,
            entries: self
                .order
                .iter()
                .map(|k| CacheEntry {
                    key: k.clone(),
                    value: self.entries[k].clone(),
                })
                .collect(),
        };
        let json = serde_json::to_string_pretty(&file).context("serializing cache file")?;
        crate::paths::write_atomic(path, &json)
            .with_context(|| format!("saving cache file {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use crate::model::{Classification, Facts};

    use super::Cache;

    fn cls(category: &str) -> Classification {
        Classification {
            category: category.into(),
            confidence: 0.9,
            reason: "r".into(),
            facts: Facts {
                deadline: None,
                amount: None,
                event: None,
                needs_reply: None,
                language: None,
            },
            project: None,
            project_confidence: 0.0,
        }
    }

    // --- brief tests ---

    #[test]
    fn cache_evicts_oldest_at_capacity() {
        let mut c = Cache::new(2);
        c.put("a".into(), cls("invoice"));
        c.put("b".into(), cls("invoice"));
        c.put("c".into(), cls("invoice"));
        assert!(c.get("a").is_none());
        assert!(c.get("b").is_some());
        assert!(c.get("c").is_some());
    }

    // --- supplementary tests (beyond the brief) ---

    #[test]
    fn key_is_sha256_of_the_contracted_input() {
        // sha256("content\0p\0m")
        assert_eq!(
            Cache::key("content", "p", "m"),
            "c7edb82d976cd358882759ce0799e824171e2962c8b6c4085cab7a75fe109f13"
        );
    }

    #[test]
    fn key_changes_with_every_component() {
        let base = Cache::key("content", "p", "m");
        assert_eq!(base.len(), 64);
        assert!(
            base.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_ne!(Cache::key("other", "p", "m"), base);
        assert_ne!(Cache::key("content", "q", "m"), base);
        assert_ne!(Cache::key("content", "p", "n"), base);
    }

    #[test]
    fn put_refreshes_existing_key_recency() {
        let mut c = Cache::new(2);
        c.put("a".into(), cls("invoice"));
        c.put("b".into(), cls("invoice"));
        c.put("a".into(), cls("needs-review")); // `a` becomes most recent
        c.put("c".into(), cls("invoice")); // evicts `b`, not `a`
        assert!(c.get("b").is_none());
        assert_eq!(c.get("a").unwrap().category, "needs-review");
        assert!(c.get("c").is_some());
    }

    #[test]
    fn zero_capacity_stores_nothing() {
        let mut c = Cache::new(0);
        c.put("a".into(), cls("invoice"));
        assert!(c.get("a").is_none());
    }

    #[test]
    fn save_and_load_round_trip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cache.json");
        let mut c = Cache::new(10);
        c.put("a".into(), cls("invoice"));
        c.put("b".into(), cls("needs-review"));
        c.save(&path).unwrap();
        let loaded = Cache::load(&path).unwrap();
        assert_eq!(loaded.get("a").unwrap().category, "invoice");
        assert_eq!(loaded.get("b").unwrap().category, "needs-review");
        assert_eq!(loaded.get("a").unwrap().confidence, 0.9);
    }

    #[test]
    fn save_writes_0600() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cache.json");
        Cache::new(1).save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn load_missing_file_is_error() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(Cache::load(&tmp.path().join("missing.json")).is_err());
    }

    #[test]
    fn load_rejects_corrupt_and_foreign_versions() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("cache.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(Cache::load(&path).is_err());
        std::fs::write(&path, r#"{"version":2,"cap":1,"entries":[]}"#).unwrap();
        assert!(Cache::load(&path).is_err());
        std::fs::write(&path, r#"{"version":1,"cap":1,"entries":[],"bogus":1}"#).unwrap();
        assert!(Cache::load(&path).is_err());
    }
}
