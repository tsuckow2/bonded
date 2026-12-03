//! Device-reported names (4.119, slice 1: server side).
//!
//! The client reports its Android device name in the auth
//! [`ClientHello`](crate::auth_handshake::ClientHello) on every
//! (re)connect (`device_model`: `Settings.Global.DEVICE_NAME` with
//! `Build.MODEL` as fallback — slice 2, client side). The server
//! records it here, per device key, in a server-owned TOML file
//! (`reported_device_names.toml`, next to the charter). The file is
//! NEVER written back into the charter: the charter stays
//! operator-owned, this file is client-reported data.
//!
//! At introduction-mint time the resolver in `bootstrap.rs`
//! (`resolve_device_name`) reads charter `device_name` first, then
//! the reported name, then `None`. Names are display-only — they sit
//! outside the 13-field `ClaimsSigningPayload` — so a record failure
//! must never fail auth: the handshake paths warn and continue.
//!
//! Writes are temp-file + fsync + atomic rename under a mutex,
//! deliberately better than the invite-token / WireGuard
//! plain-`fs::write` precedent: a crash mid-write must not leave a
//! half-written names file behind.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use serde::{Deserialize, Serialize};

/// Hard cap on a reported name, in characters. Longer names are
/// truncated, not rejected — a long model string is still a usable
/// display name.
pub const MAX_REPORTED_NAME_CHARS: usize = 128;

/// One recorded name: which device key reported it, what it said,
/// and when (unix seconds, for operator debugging only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReportedName {
    pub public_key: String,
    pub name: String,
    pub updated_at_unix: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ReportedNamesFile {
    #[serde(default)]
    names: Vec<ReportedName>,
}

/// Server-owned store of client-reported device names.
///
/// Cheaply cloneable: the in-memory map and the write mutex are
/// shared, so the handshake paths, the bootstrap context, and the
/// minting resolver all hold the same store.
#[derive(Debug, Clone)]
pub struct ReportedDeviceNames {
    path: PathBuf,
    names: Arc<RwLock<HashMap<String, ReportedName>>>,
    write_lock: Arc<Mutex<()>>,
}

impl ReportedDeviceNames {
    /// Load the store from `path`. A missing file means "no names
    /// reported yet" and loads as empty; a present-but-unparseable
    /// file is an error — a corrupt server-owned file should be
    /// visible at startup, not silently dropped.
    pub fn load(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut map = HashMap::new();
        if path.exists() {
            let raw = fs::read_to_string(&path).with_context(|| {
                format!("failed to read reported device names at {}", path.display())
            })?;
            let parsed: ReportedNamesFile = toml::from_str(&raw).with_context(|| {
                format!(
                    "failed to parse reported device names at {}",
                    path.display()
                )
            })?;
            for entry in parsed.names {
                map.insert(entry.public_key.clone(), entry);
            }
        }
        Ok(Self {
            path,
            names: Arc::new(RwLock::new(map)),
            write_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Backing file path, for logging.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Number of devices with a recorded name.
    pub fn device_count(&self) -> usize {
        self.names.read().map(|names| names.len()).unwrap_or(0)
    }

    /// The reported name for `public_key`, if one was recorded.
    pub fn name(&self, public_key: &str) -> Option<String> {
        self.names
            .read()
            .ok()?
            .get(public_key)
            .map(|entry| entry.name.clone())
    }

    /// Record the name a device reported in its auth hello.
    ///
    /// Returns `Ok(true)` when a name is now stored for the key,
    /// `Ok(false)` when the raw value sanitises to nothing (empty,
    /// whitespace-only, or control characters) and nothing was
    /// stored. Re-reporting the same name is a no-op: no disk write,
    /// so a reconnect storm does not rewrite the file every time.
    pub fn record(&self, public_key: &str, raw_name: &str) -> anyhow::Result<bool> {
        let Some(name) = sanitize_reported_name(raw_name) else {
            return Ok(false);
        };
        let _write_guard = self
            .write_lock
            .lock()
            .map_err(|_| anyhow::anyhow!("reported device names write lock poisoned"))?;
        {
            let guard = self
                .names
                .read()
                .map_err(|_| anyhow::anyhow!("reported device names lock poisoned"))?;
            if let Some(existing) = guard.get(public_key) {
                if existing.name == name {
                    return Ok(true);
                }
            }
        }
        let updated_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        {
            let mut guard = self
                .names
                .write()
                .map_err(|_| anyhow::anyhow!("reported device names lock poisoned"))?;
            guard.insert(
                public_key.to_owned(),
                ReportedName {
                    public_key: public_key.to_owned(),
                    name,
                    updated_at_unix,
                },
            );
        }
        self.persist_locked()?;
        Ok(true)
    }

    /// Persist the whole in-memory map. The caller must hold
    /// `write_lock`: the read-modify-write in [`Self::record`] is
    /// only atomic because record and persist share the mutex.
    fn persist_locked(&self) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut names: Vec<ReportedName> = self
            .names
            .read()
            .map_err(|_| anyhow::anyhow!("reported device names lock poisoned"))?
            .values()
            .cloned()
            .collect();
        // Deterministic file order (by key) so diffs are readable
        // and a reload round-trips byte-identically.
        names.sort_by(|a, b| a.public_key.cmp(&b.public_key));
        let doc = ReportedNamesFile { names };
        let toml_data = toml::to_string_pretty(&doc)?;

        // Temp file in the same directory (same filesystem, so the
        // rename is atomic), fsync, rename over the live file, then
        // fsync the directory so the rename itself is durable.
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        let mut temp_path = parent.join(format!(
            ".{}.tmp-{}",
            self.path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "reported_device_names.toml".to_owned()),
            std::process::id()
        ));
        // A stale temp file from a crashed earlier write must not
        // collide with this one; the pid suffix makes collisions
        // near-impossible, but be exact rather than lucky.
        let mut attempt = 0;
        while temp_path.exists() {
            attempt += 1;
            temp_path = parent.join(format!(
                ".{}.tmp-{}-{}",
                self.path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "reported_device_names.toml".to_owned()),
                std::process::id(),
                attempt
            ));
        }
        let result = (|| -> anyhow::Result<()> {
            {
                let mut file = fs::File::create(&temp_path)?;
                file.write_all(toml_data.as_bytes())?;
                file.sync_all()?;
            }
            fs::rename(&temp_path, &self.path)?;
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        result
    }
}

/// Sanitise a client-reported name for storage: trim surrounding
/// whitespace, drop it when empty / whitespace-only / containing
/// any control character (a name carrying `\n` or `\0` is not a
/// display name, it is garbage or an injection attempt), truncate
/// to [`MAX_REPORTED_NAME_CHARS`] characters.
pub fn sanitize_reported_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let truncated: String = trimmed.chars().take(MAX_REPORTED_NAME_CHARS).collect();
    Some(truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file_path(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock should be valid")
            .as_nanos();
        std::env::temp_dir().join(format!("bonded-{name}-{stamp}.toml"))
    }

    #[test]
    fn sanitize_trims_truncates_and_drops_junk() {
        assert_eq!(
            sanitize_reported_name("  Pixel 7a  "),
            Some("Pixel 7a".to_owned())
        );
        assert_eq!(sanitize_reported_name(""), None);
        assert_eq!(sanitize_reported_name("   \t\n  "), None);
        // Control characters anywhere drop the whole name.
        assert_eq!(sanitize_reported_name("Pixel\n7a"), None);
        assert_eq!(sanitize_reported_name("Pixel\u{0}7a"), None);
        assert_eq!(sanitize_reported_name("Pixel\u{1b}7a"), None);
        // Over-long names truncate to the cap, in characters.
        let long = "x".repeat(MAX_REPORTED_NAME_CHARS + 50);
        let sanitized = sanitize_reported_name(&long).expect("long name should truncate");
        assert_eq!(sanitized.chars().count(), MAX_REPORTED_NAME_CHARS);
        // Exactly at the cap is untouched.
        let exact = "y".repeat(MAX_REPORTED_NAME_CHARS);
        assert_eq!(
            sanitize_reported_name(&exact),
            Some(exact),
            "a name at the cap should pass through unchanged"
        );
        // Multibyte characters count as characters, not bytes.
        let unicode = "é".repeat(MAX_REPORTED_NAME_CHARS + 10);
        let sanitized = sanitize_reported_name(&unicode).expect("unicode name should truncate");
        assert_eq!(sanitized.chars().count(), MAX_REPORTED_NAME_CHARS);
    }

    #[test]
    fn store_round_trip_and_restart_reload() {
        let path = temp_file_path("reported-names-roundtrip");
        let store = ReportedDeviceNames::load(&path).expect("missing file should load empty");
        assert_eq!(store.device_count(), 0);
        assert_eq!(store.name("key-a"), None);

        assert!(store
            .record("key-a", "Pixel 7a")
            .expect("record should succeed"));
        assert!(store
            .record("key-b", "  Pixel 6a ")
            .expect("record should succeed"));
        assert_eq!(store.name("key-a").as_deref(), Some("Pixel 7a"));
        assert_eq!(store.name("key-b").as_deref(), Some("Pixel 6a"));

        // Restart: a fresh load from the same file sees both names.
        let reloaded = ReportedDeviceNames::load(&path).expect("store should reload");
        assert_eq!(reloaded.device_count(), 2);
        assert_eq!(reloaded.name("key-a").as_deref(), Some("Pixel 7a"));
        assert_eq!(reloaded.name("key-b").as_deref(), Some("Pixel 6a"));

        // Re-reporting a new name for a known key overwrites it.
        assert!(reloaded
            .record("key-a", "Pixel 7a Pro")
            .expect("record should succeed"));
        assert_eq!(reloaded.name("key-a").as_deref(), Some("Pixel 7a Pro"));
        let reloaded_again = ReportedDeviceNames::load(&path).expect("store should reload again");
        assert_eq!(
            reloaded_again.name("key-a").as_deref(),
            Some("Pixel 7a Pro")
        );

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_sanitised_away_stores_nothing() {
        let path = temp_file_path("reported-names-sanitise");
        let store = ReportedDeviceNames::load(&path).expect("store should load");
        assert!(!store.record("key-a", "   ").expect("record should succeed"));
        assert!(!store
            .record("key-a", "bad\nname")
            .expect("record should succeed"));
        assert_eq!(store.name("key-a"), None);
        assert_eq!(store.device_count(), 0);
        // Nothing sanitised to a name, so no file was ever written.
        assert!(!path.exists(), "no recordable name means no file on disk");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_same_name_twice_writes_once() {
        let path = temp_file_path("reported-names-noop");
        let store = ReportedDeviceNames::load(&path).expect("store should load");
        assert!(store
            .record("key-a", "Pixel 7a")
            .expect("record should succeed"));
        let first = fs::read_to_string(&path).expect("file should exist after first record");
        // A second identical report must not touch the file.
        assert!(store
            .record("key-a", "Pixel 7a")
            .expect("record should succeed"));
        let second = fs::read_to_string(&path).expect("file should still exist");
        assert_eq!(
            first, second,
            "identical re-report must not rewrite the file"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn atomic_write_leaves_no_partial_file_on_failure() {
        // The store path sits under a regular file, so no directory
        // can ever be created there: persist must fail, and must
        // leave no partial file (and no temp file) behind.
        let blocker = temp_file_path("reported-names-blocker");
        fs::write(&blocker, "not a directory").expect("blocker file should be written");
        let bad_path = blocker.join("reported_device_names.toml");
        let store =
            ReportedDeviceNames::load(&bad_path).expect("load should tolerate a missing file");
        let result = store.record("key-a", "Pixel 7a");
        assert!(
            result.is_err(),
            "record under a file should fail: {result:?}"
        );
        assert!(
            !bad_path.exists(),
            "failed persist must leave no partial file"
        );
        // The in-memory map still took the name (the caller decides
        // what a persist failure means); the disk is what must stay
        // clean, and it does.
        assert_eq!(store.name("key-a").as_deref(), Some("Pixel 7a"));
        let _ = fs::remove_file(&blocker);
    }

    #[test]
    fn successful_write_leaves_no_temp_files() {
        let dir = std::env::temp_dir().join(format!(
            "bonded-reported-names-dir-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock should be valid")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("test dir should be created");
        let path = dir.join("reported_device_names.toml");
        let store = ReportedDeviceNames::load(&path).expect("store should load");
        assert!(store
            .record("key-a", "Pixel 7a")
            .expect("record should succeed"));
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("dir should read")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left behind: {leftovers:?}"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&dir);
    }

    #[test]
    fn corrupt_file_fails_load() {
        let path = temp_file_path("reported-names-corrupt");
        fs::write(&path, "names = [ unclosed").expect("corrupt file should be written");
        let result = ReportedDeviceNames::load(&path);
        assert!(result.is_err(), "corrupt file should fail load: {result:?}");
        let _ = fs::remove_file(&path);
    }
}
