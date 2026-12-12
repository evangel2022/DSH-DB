//! Vault configuration and directory layout.
//!
//! The vault root is deliberately outside every protected workspace. There is no
//! machine-specific default: [`VaultConfig::default`] leaves the root empty and
//! every entry point supplies one — the CLI takes `--vault <path>`, an embedder
//! calls [`VaultConfig::at`], and a deployment typically points it at
//! `%LOCALAPPDATA%\DSH-DB\`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// Inclusive upper bound on a single protected file, in bytes.
///
/// The prototype deliberately keeps this modest: every Protect reads the whole
/// pre-image into memory to hash it, so the cap is a real resource decision, not
/// a placeholder. Protection of larger files requires a streaming design and is
/// out of scope for G1-B.
pub const MAX_PROTECTED_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Vault configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Root directory holding `database/`, `blobs/`, `manifests/`, `journal/`.
    pub root: PathBuf,
    /// Maximum protected file size in bytes.
    pub max_protected_file_bytes: u64,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self {
            root: PathBuf::new(),
            max_protected_file_bytes: MAX_PROTECTED_FILE_BYTES,
        }
    }
}

impl VaultConfig {
    /// Build a configuration rooted at `root`.
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            ..Self::default()
        }
    }

    /// The resolved subdirectory for the SQLite database.
    pub fn database_dir(&self) -> PathBuf {
        self.root.join("database")
    }

    /// The resolved SQLite database file path.
    pub fn database_path(&self) -> PathBuf {
        self.database_dir().join("dsh_db.sqlite3")
    }

    /// The CAS blob store root.
    pub fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    /// The manifest store root.
    ///
    /// Manifests are also rows in SQLite; this directory holds the exported,
    /// independently verifiable JSON copies recovery can read without trusting
    /// the database.
    pub fn manifests_dir(&self) -> PathBuf {
        self.root.join("manifests")
    }

    /// The append-only journal directory.
    ///
    /// The authoritative transaction log is the SQLite `transaction` table; this
    /// directory holds human-auditable `journal/events.ndjson` lines emitted as
    /// the state machine advances, so a post-mortem does not require an SQLite
    /// client.
    pub fn journal_dir(&self) -> PathBuf {
        self.root.join("journal")
    }

    /// Create every vault directory if absent.
    ///
    /// Idempotent: existing directories are left untouched.
    pub fn ensure_layout(&self) -> Result<()> {
        for dir in [
            self.database_dir(),
            self.blobs_dir(),
            self.manifests_dir(),
            self.journal_dir(),
        ] {
            if let Err(source) = std::fs::create_dir_all(&dir) {
                return Err(CoreError::VaultUnavailable {
                    path: dir,
                    reason: source.to_string(),
                });
            }
        }
        Ok(())
    }

    /// Verify the vault root already exists and is a directory.
    pub fn verify_root(&self) -> Result<()> {
        let meta = std::fs::metadata(&self.root).map_err(|e| CoreError::VaultUnavailable {
            path: self.root.clone(),
            reason: e.to_string(),
        })?;
        if !meta.is_dir() {
            return Err(CoreError::VaultUnavailable {
                path: self.root.clone(),
                reason: "vault root is not a directory".into(),
            });
        }
        Ok(())
    }

    /// Whether `path` lies inside the vault root.
    ///
    /// Used by the recovery and adapter layers to refuse protecting a file that
    /// lives inside the vault itself, which would create a feedback loop and let
    /// an agent delete the very data backing its own protection.
    pub fn contains_path(&self, path: &Path) -> bool {
        let Ok(root) = std::fs::canonicalize(&self.root) else {
            return false;
        };
        // Canonicalize only when the target exists; for a not-yet-created file
        // canonicalize the parent so the check still works on create.
        let probe = if path.exists() {
            std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
        } else {
            match path.parent() {
                Some(parent) if parent.exists() => std::fs::canonicalize(parent)
                    .map(|p| p.join(path.file_name().unwrap_or_default()))
                    .unwrap_or_else(|_| path.to_path_buf()),
                _ => path.to_path_buf(),
            }
        };
        probe.starts_with(&root)
    }
}
