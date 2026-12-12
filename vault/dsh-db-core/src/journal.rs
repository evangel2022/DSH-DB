//! The human-auditable transaction journal.
//!
//! The authoritative transaction log is the SQLite `transaction` table with
//! `synchronous=FULL`. This module additionally appends one NDJSON line per
//! state change to `journal/events.ndjson` so a post-mortem does not require an
//! SQLite client, and so a database that fails to open still leaves a readable
//! record of what the engine was doing.
//!
//! The NDJSON file is **advisory**. Nothing in recovery reads it to make a
//! decision; decisions come from the database and the bytes on disk. It is
//! appended with `sync_data` so it survives a crash shortly after the write.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// One journal line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEvent {
    /// Unix nanoseconds.
    pub at_ns: i64,
    /// The transaction identity.
    pub txn_id: String,
    /// The state entered.
    pub state: String,
    /// Optional detail.
    pub detail: Option<String>,
}

/// Append-only journal writer.
#[derive(Debug, Clone)]
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    /// Open the journal under the vault's `journal/` directory.
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir).map_err(|e| CoreError::io(dir, e))?;
        Ok(Self {
            path: dir.join("events.ndjson"),
        })
    }

    /// The journal file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event, flushing and syncing before returning.
    pub fn append(&self, event: &JournalEvent) -> Result<()> {
        let line = serde_json::to_string(event).map_err(|e| CoreError::Manifest {
            id: event.txn_id.clone(),
            reason: format!("journal serialization failed: {e}"),
        })?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| CoreError::io(&self.path, e))?;
        writeln!(file, "{line}").map_err(|e| CoreError::io(&self.path, e))?;
        file.sync_data().map_err(|e| CoreError::io(&self.path, e))?;
        Ok(())
    }

    /// Read every event back. Malformed trailing lines (a torn final append) are
    /// skipped rather than failing the whole read.
    pub fn read_all(&self) -> Result<Vec<JournalEvent>> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(CoreError::io(&self.path, e)),
        };
        let text = String::from_utf8_lossy(&bytes);
        Ok(text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect())
    }
}
