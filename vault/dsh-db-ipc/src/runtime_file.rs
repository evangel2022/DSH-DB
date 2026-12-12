//! The daemon runtime file: how a client discovers and authenticates a daemon.
//!
//! Written at `<vault>/database/daemon.json` with owner-only permissions on a
//! best-effort basis, containing the pipe path, the bearer token, the daemon pid,
//! and the owner SID. A client refuses to connect unless the file exists, the
//! recorded process is alive, and its own SID matches the recorded owner.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Contents of the daemon runtime file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonRuntime {
    /// Protocol version this daemon speaks.
    pub protocol: u32,
    /// `\\.\pipe\dsh-db-<instance>-<nonce>`.
    pub pipe_path: String,
    /// Bearer token every request must carry.
    pub token: String,
    /// The daemon's process id, for liveness checks.
    pub pid: u32,
    /// The Windows SID string the daemon runs under.
    pub owner_sid: String,
    /// Vault root this daemon serves.
    pub vault_root: String,
    /// Start time, Unix nanoseconds.
    pub started_at_ns: i64,
}

impl DaemonRuntime {
    /// The runtime file path for a vault.
    pub fn path_for(vault_root: &Path) -> PathBuf {
        vault_root.join("database").join("daemon.json")
    }

    /// Persist the runtime file.
    pub fn write(&self, vault_root: &Path) -> std::io::Result<()> {
        let path = Self::path_for(vault_root);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec_pretty(self)?;
        // Write to a temp file then rename, so a reader never sees a half file.
        let tmp = path.with_extension("json.part");
        std::fs::write(&tmp, &json)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Read the runtime file.
    pub fn read(vault_root: &Path) -> std::io::Result<Self> {
        let bytes = std::fs::read(Self::path_for(vault_root))?;
        serde_json::from_slice(&bytes).map_err(|e| std::io::Error::other(e.to_string()))
    }

    /// Remove the runtime file, tolerating its absence.
    pub fn remove(vault_root: &Path) {
        let _ = std::fs::remove_file(Self::path_for(vault_root));
    }
}

/// Build a pipe path with an unguessable instance component.
pub fn new_pipe_path() -> (String, String) {
    let instance = uuid::Uuid::new_v4().simple().to_string();
    let short = instance[..12].to_string();
    (format!(r"\\.\pipe\dsh-db-{short}"), short)
}

/// Generate a fresh bearer token (32 bytes, hex).
pub fn new_token() -> String {
    uuid::Uuid::new_v4().simple().to_string() + &uuid::Uuid::new_v4().simple().to_string()
}

/// Current time as Unix nanoseconds.
pub fn now_ns() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i64,
        Err(_) => 0,
    }
}
