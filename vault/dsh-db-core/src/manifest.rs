//! Independently verifiable snapshot manifests.
//!
//! A manifest is written twice: as a row referencing the snapshot in SQLite, and
//! as a JSON document on disk under `manifests/`. Recovery prefers the on-disk
//! document when the database is suspect, and always re-verifies the blob it
//! names rather than trusting either copy.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::blob::Blake3Hash;
use crate::config::VaultConfig;
use crate::error::{CoreError, Result};

/// One recorded pre-image.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Schema version of the manifest document itself.
    pub manifest_version: u32,
    /// The snapshot this manifest describes.
    pub snapshot_id: i64,
    /// The transaction that produced it.
    pub txn_id: String,
    /// The workspace the file belongs to.
    pub workspace_id: String,
    /// Canonical path of the protected file.
    pub canonical_path: String,
    /// The path the model supplied, for human cross-checking.
    pub display_path: String,
    /// `absent` when the file did not exist before the operation.
    pub prior_state: String,
    /// BLAKE3 hex of the pre-image, absent for a create.
    pub blob_hash: Option<String>,
    /// Byte length of the pre-image.
    pub byte_length: u64,
    /// Version token captured at prepare time.
    pub version: String,
    /// Creation time, Unix nanoseconds.
    pub created_at_ns: i64,
}

/// The on-disk manifest store.
#[derive(Debug, Clone)]
pub struct ManifestStore {
    root: PathBuf,
}

impl ManifestStore {
    /// Open (creating if needed) the manifest store.
    pub fn open(config: &VaultConfig) -> Result<Self> {
        let root = config.manifests_dir();
        std::fs::create_dir_all(&root).map_err(|e| CoreError::io(&root, e))?;
        Ok(Self { root })
    }

    /// Deterministic path for a manifest.
    pub fn path_for(&self, snapshot_id: i64) -> PathBuf {
        let shard = (snapshot_id % 256).to_string();
        self.root.join(shard).join(format!("{snapshot_id}.manifest.json"))
    }

    /// Persist a manifest, fsyncing both the file and its directory entry.
    pub fn write(&self, manifest: &Manifest) -> Result<String> {
        let path = self.path_for(manifest.snapshot_id);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| CoreError::io(parent, e))?;
        }
        let json = serde_json::to_vec_pretty(manifest).map_err(|e| CoreError::Manifest {
            id: manifest.snapshot_id.to_string(),
            reason: e.to_string(),
        })?;
        let hash = Blake3Hash::of_bytes(&json);

        let tmp = path.with_extension("json.part");
        {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp).map_err(|e| CoreError::Manifest {
                id: manifest.snapshot_id.to_string(),
                reason: e.to_string(),
            })?;
            file.write_all(&json).map_err(|e| CoreError::Manifest {
                id: manifest.snapshot_id.to_string(),
                reason: e.to_string(),
            })?;
            file.sync_all().map_err(|e| CoreError::Manifest {
                id: manifest.snapshot_id.to_string(),
                reason: e.to_string(),
            })?;
        }
        std::fs::rename(&tmp, &path).map_err(|e| CoreError::Manifest {
            id: manifest.snapshot_id.to_string(),
            reason: e.to_string(),
        })?;
        // H8: the directory-flush outcome is propagated, not swallowed. A real
        // I/O failure surfaces as an error; an unsupported-filesystem answer
        // returns `Unsupported` and the caller records it.
        if let Some(parent) = path.parent() {
            crate::durability::sync_directory(parent)?;
        }
        Ok(hash.to_hex())
    }

    /// Read a manifest back and confirm it parses.
    pub fn read(&self, snapshot_id: i64) -> Result<Manifest> {
        let path = self.path_for(snapshot_id);
        let bytes = std::fs::read(&path).map_err(|e| CoreError::io(&path, e))?;
        serde_json::from_slice(&bytes).map_err(|e| CoreError::Manifest {
            id: snapshot_id.to_string(),
            reason: format!("manifest {} is not valid JSON: {e}", path.display()),
        })
    }

    /// Whether a manifest file exists.
    pub fn exists(&self, snapshot_id: i64) -> bool {
        self.path_for(snapshot_id).is_file()
    }

    /// Verify every field that recovery relies on, given the current vault state.
    ///
    /// Checks the manifest is internally consistent and that the pre-image hash
    /// it names is well-formed. Blob existence is checked separately by the
    /// caller because it requires the blob store.
    pub fn verify_shape(&self, manifest: &Manifest) -> Result<()> {
        if manifest.manifest_version != 1 {
            return Err(CoreError::Manifest {
                id: manifest.snapshot_id.to_string(),
                reason: format!("unsupported manifest version {}", manifest.manifest_version),
            });
        }
        match manifest.prior_state.as_str() {
            "absent" => {
                if manifest.blob_hash.is_some() {
                    return Err(CoreError::Manifest {
                        id: manifest.snapshot_id.to_string(),
                        reason: "an absent prior state must not name a blob".into(),
                    });
                }
                if manifest.byte_length != 0 {
                    return Err(CoreError::Manifest {
                        id: manifest.snapshot_id.to_string(),
                        reason: "an absent prior state must record zero bytes".into(),
                    });
                }
            }
            "present" => {
                let Some(hash) = manifest.blob_hash.as_deref() else {
                    return Err(CoreError::Manifest {
                        id: manifest.snapshot_id.to_string(),
                        reason: "a present prior state must name a blob".into(),
                    });
                };
                if Blake3Hash::from_hex(hash).is_none() {
                    return Err(CoreError::Manifest {
                        id: manifest.snapshot_id.to_string(),
                        reason: format!("blob hash {hash} is not a 64-character hex BLAKE3 digest"),
                    });
                }
            }
            other => {
                return Err(CoreError::Manifest {
                    id: manifest.snapshot_id.to_string(),
                    reason: format!("unknown prior_state {other:?}"),
                });
            }
        }
        if manifest.canonical_path.is_empty() {
            return Err(CoreError::Manifest {
                id: manifest.snapshot_id.to_string(),
                reason: "canonical_path is empty".into(),
            });
        }
        Ok(())
    }

    /// The store root.
    pub fn root(&self) -> &Path {
        &self.root
    }
}
