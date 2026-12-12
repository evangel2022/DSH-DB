//! On-disk CAS blob store.
//!
//! Layout: `<blobs>/<aa>/<bb>/<full-hash>` where `aa`/`bb` are the first two
//! byte-pairs of the hash. Blobs are immutable and addressed purely by content
//! hash; no user-supplied path is ever joined into the store.
//!
//! Publication protocol (each step is a durable boundary):
//! 1. write to `<blobs>/tmp/<uuid>.part`
//! 2. `sync_all` the temp file handle
//! 3. re-read the temp file and recompute BLAKE3, comparing to the expected hash
//! 4. link/rename into the final content-addressed path
//! 5. `sync_all` the parent directory so the new entry is durable
//!
//! Step 3 is what makes a corrupt or truncated write impossible to publish: the
//! bytes are verified *after* they are on disk, not from the in-memory copy that
//! produced them.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use blake3::Hasher;
use serde::{Deserialize, Serialize};

use crate::config::VaultConfig;
use crate::error::{CoreError, Result};

/// A 32-byte BLAKE3 content hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Blake3Hash(pub [u8; 32]);

impl Blake3Hash {
    /// Hash an in-memory byte slice.
    pub fn of_bytes(bytes: &[u8]) -> Self {
        let mut hasher = Hasher::new();
        hasher.update(bytes);
        Self(*hasher.finalize().as_bytes())
    }

    /// Hash an open file from its current position to EOF.
    pub fn of_reader<R: Read>(reader: &mut R) -> std::io::Result<Self> {
        let mut hasher = Hasher::new();
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            let read = reader.read(&mut buf)?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
        Ok(Self(*hasher.finalize().as_bytes()))
    }

    /// Lowercase hex form, used as the CAS file name and in the database.
    pub fn to_hex(self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    /// Parse a lowercase hex string back into a hash.
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        let raw = text.as_bytes();
        for index in 0..32 {
            let hi = unhex(raw[index * 2])?;
            let lo = unhex(raw[index * 2 + 1])?;
            bytes[index] = (hi << 4) | lo;
        }
        Some(Self(bytes))
    }
}

impl std::fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn nibble(value: u8) -> char {
    match value {
        0..=9 => (b'0' + value) as char,
        _ => (b'a' + value - 10) as char,
    }
}

fn unhex(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

/// Result of storing one blob.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBlob {
    /// The content hash.
    pub hash: Blake3Hash,
    /// Byte length.
    pub length: u64,
    /// Whether the blob already existed (content-addressed dedup hit).
    pub already_present: bool,
}

/// The content-addressed blob store.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
    max_bytes: u64,
}

impl BlobStore {
    /// Open (creating if needed) the blob store under `config`.
    pub fn open(config: &VaultConfig) -> Result<Self> {
        let root = config.blobs_dir();
        std::fs::create_dir_all(root.join("tmp"))
            .map_err(|e| CoreError::io(root.join("tmp"), e))?;
        Ok(Self {
            root,
            max_bytes: config.max_protected_file_bytes,
        })
    }

    /// The store root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The final path for a hash, without touching the filesystem.
    ///
    /// Sharded two levels deep so a single directory never holds millions of
    /// entries.
    pub fn path_for(&self, hash: Blake3Hash) -> PathBuf {
        let hex = hash.to_hex();
        self.root.join(&hex[0..2]).join(&hex[2..4]).join(&hex)
    }

    /// Whether the blob exists.
    pub fn exists(&self, hash: Blake3Hash) -> bool {
        self.path_for(hash).is_file()
    }

    /// Store `bytes` as a blob, verifying the written bytes before publication.
    ///
    /// The caller does not supply the hash: it is derived here from the bytes,
    /// so a mismatch between "what we think we are storing" and "what is on
    /// disk" is impossible to introduce at this layer.
    pub fn put(&self, bytes: &[u8]) -> Result<StoredBlob> {
        if bytes.len() as u64 > self.max_bytes {
            return Err(CoreError::InvalidArgument {
                what: format!(
                    "content is {} bytes, above the {} byte protected-file limit",
                    bytes.len(),
                    self.max_bytes
                ),
            });
        }
        let hash = Blake3Hash::of_bytes(bytes);
        let final_path = self.path_for(hash);
        if final_path.is_file() {
            // Content addressing means an existing entry must already hold these
            // exact bytes; verify rather than trust, then report the dedup hit.
            let observed = self.hash_file(&final_path)?;
            if observed != hash {
                return Err(CoreError::BlobHashMismatch {
                    path: final_path,
                    expected: hash.to_hex(),
                    actual: observed.to_hex(),
                });
            }
            return Ok(StoredBlob {
                hash,
                length: bytes.len() as u64,
                already_present: true,
            });
        }

        let tmp_dir = self.root.join("tmp");
        let tmp_path = tmp_dir.join(format!("{}.part", uuid::Uuid::new_v4()));

        let write_result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)
                .map_err(|e| CoreError::BlobWrite {
                    hash: hash.to_hex(),
                    reason: e.to_string(),
                })?;
            file.write_all(bytes)
                .map_err(|e| CoreError::BlobWrite {
                    hash: hash.to_hex(),
                    reason: e.to_string(),
                })?;
            // Durability of the blob's DATA before any rename makes it visible.
            file.sync_all().map_err(|e| CoreError::BlobWrite {
                hash: hash.to_hex(),
                reason: format!("sync_all failed: {e}"),
            })?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err);
        }

        // Re-read what actually landed on disk and verify it, so a torn or
        // silently corrupted write can never be published.
        let observed = match self.hash_file(&tmp_path) {
            Ok(h) => h,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        };
        if observed != hash {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CoreError::BlobWrite {
                hash: hash.to_hex(),
                reason: format!("written bytes hash to {observed}, expected {hash}"),
            });
        }

        if let Some(parent) = final_path.parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(CoreError::io(parent, e));
            }
        }

        // Publish. `rename` is atomic on NTFS for same-volume moves and replaces
        // nothing because we already established the final path is absent; if a
        // racing writer won, both wrote identical content, which is harmless.
        if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(CoreError::BlobWrite {
                hash: hash.to_hex(),
                reason: format!("publish rename failed: {e}"),
            });
        }

        // Make the directory entry itself durable. H8: this outcome is no longer
        // discarded. A filesystem that cannot flush directory handles yields
        // `Unsupported`, which callers surface rather than treat as success.
        if let Some(parent) = final_path.parent() {
            crate::durability::sync_directory(parent)?;
        }

        Ok(StoredBlob {
            hash,
            length: bytes.len() as u64,
            already_present: false,
        })
    }

    /// Read a blob and verify its hash before returning the bytes.
    ///
    /// Recovery never trusts a manifest-claimed hash without this check.
    pub fn get_verified(&self, hash: Blake3Hash) -> Result<Vec<u8>> {
        let path = self.path_for(hash);
        let mut file = match File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(CoreError::BlobMissing {
                    hash: hash.to_hex(),
                });
            }
            Err(e) => return Err(CoreError::io(path, e)),
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| CoreError::io(self.path_for(hash), e))?;
        let observed = Blake3Hash::of_bytes(&bytes);
        if observed != hash {
            return Err(CoreError::BlobHashMismatch {
                path: self.path_for(hash),
                expected: hash.to_hex(),
                actual: observed.to_hex(),
            });
        }
        Ok(bytes)
    }

    /// Compute a file's hash without loading it into memory.
    pub fn hash_file(&self, path: &Path) -> Result<Blake3Hash> {
        let mut file = File::open(path).map_err(|e| CoreError::io(path, e))?;
        Blake3Hash::of_reader(&mut file).map_err(|e| CoreError::io(path, e))
    }

    /// Verify the on-disk bytes of an existing blob against its hash.
    pub fn verify(&self, hash: Blake3Hash) -> Result<()> {
        let path = self.path_for(hash);
        if !path.is_file() {
            return Err(CoreError::BlobMissing {
                hash: hash.to_hex(),
            });
        }
        let observed = self.hash_file(&path)?;
        if observed != hash {
            return Err(CoreError::BlobHashMismatch {
                path,
                expected: hash.to_hex(),
                actual: observed.to_hex(),
            });
        }
        Ok(())
    }

    /// Total bytes currently stored, for diagnostics.
    pub fn total_bytes(&self) -> Result<u64> {
        let mut total = 0u64;
        for entry in walk_files(&self.root)? {
            total += std::fs::metadata(&entry).map(|m| m.len()).unwrap_or(0);
        }
        Ok(total)
    }
}

fn walk_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(CoreError::io(dir, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| CoreError::io(dir.clone(), e))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                out.push(path);
            }
        }
    }
    Ok(out)
}
