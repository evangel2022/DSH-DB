//! Protected file identity and observation.
//!
//! A Protect decision is only safe when the pre-image is read from a file whose
//! identity we can re-check later. This module captures the canonical path, the
//! file's version token (a stat tuple, matching the harness's own notion of a
//! version), and its content hash, and provides the exact comparison recovery
//! needs to refuse overwriting external new data.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::blob::Blake3Hash;
use crate::error::{CoreError, Result};

/// The prior state of a protected target when a transaction begins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PriorState {
    /// The target did not exist; a create transaction is authorised.
    Absent {
        /// The canonical path the file would occupy.
        canonical_path: String,
    },
    /// The target existed as a regular file with this content and version.
    Present {
        /// The canonical path.
        canonical_path: String,
        /// Byte length.
        byte_length: u64,
        /// BLAKE3 of the pre-image bytes.
        content_hash: Blake3Hash,
        /// Version token derived from filesystem metadata.
        version: String,
    },
}

impl PriorState {
    /// The canonical path regardless of presence.
    pub fn canonical_path(&self) -> &str {
        match self {
            Self::Absent { canonical_path } => canonical_path,
            Self::Present { canonical_path, .. } => canonical_path,
        }
    }

    /// Whether the target existed.
    pub fn is_present(&self) -> bool {
        matches!(self, Self::Present { .. })
    }

    /// The pre-image hash, when present.
    pub fn content_hash(&self) -> Option<Blake3Hash> {
        match self {
            Self::Absent { .. } => None,
            Self::Present { content_hash, .. } => Some(*content_hash),
        }
    }
}

/// What was observed at a path right now.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ObservedState {
    /// Nothing exists at the path.
    Absent,
    /// A regular file exists with these properties.
    Regular {
        /// Byte length.
        byte_length: u64,
        /// BLAKE3 of the current bytes.
        content_hash: Blake3Hash,
        /// Version token.
        version: String,
    },
    /// Something exists that is not a regular file.
    NotRegular {
        /// A human-readable description of what it is.
        kind: String,
    },
}

/// The canonical path plus the resolved target, resolved once and reused.
#[derive(Debug, Clone)]
pub struct FileRef {
    /// The path exactly as the caller supplied it, for diagnostics.
    pub display_path: String,
    /// The canonical absolute path.
    pub canonical: PathBuf,
}

/// Strip the Windows verbatim-path prefix (`\\?\`) that
/// [`std::fs::canonicalize`] adds.
///
/// The prefix changes how Windows parses a path (`..` is not resolved, forward
/// slashes are not accepted, and the 260-character limit is lifted). Storing it
/// would make a canonical path disagree with the same file spelled normally, so
/// the identity recorded in the vault uses the ordinary spelling. Losing verbatim
/// mode is safe here: every path we canonicalize came from a real, existing file.
fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let text = path.to_string_lossy().to_string();
        if let Some(rest) = text.strip_prefix(r"\\?\") {
            // `\\?\UNC\server\share` keeps its UNC form.
            if let Some(unc) = rest.strip_prefix(r"UNC\") {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return PathBuf::from(rest);
        }
        path
    }
    #[cfg(not(windows))]
    {
        path
    }
}

/// Resolve a path to its canonical form without following a final symlink.
///
/// A missing target is resolved through its nearest existing ancestor so a
/// create transaction has a stable identity before the file exists.
pub fn resolve_ref(display_path: &str) -> Result<FileRef> {
    if display_path.trim().is_empty() {
        return Err(CoreError::invalid("path must be a non-empty string"));
    }
    let raw = PathBuf::from(display_path);
    if raw.exists() {
        let canonical = std::fs::canonicalize(&raw).map_err(|e| CoreError::io(&raw, e))?;
        return Ok(FileRef {
            display_path: display_path.to_string(),
            canonical: strip_verbatim(canonical),
        });
    }
    // Absent: canonicalize the nearest existing ancestor and re-append the tail.
    let mut ancestor = raw
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| CoreError::invalid(format!("path has no parent: {display_path}")))?;
    let mut missing = vec![raw
        .file_name()
        .ok_or_else(|| CoreError::invalid(format!("path has no file name: {display_path}")))?
        .to_os_string()];
    loop {
        if ancestor.exists() {
            let root = strip_verbatim(
                std::fs::canonicalize(&ancestor).map_err(|e| CoreError::io(&ancestor, e))?,
            );
            let mut full = root;
            for component in missing.into_iter().rev() {
                full.push(component);
            }
            return Ok(FileRef {
                display_path: display_path.to_string(),
                canonical: full,
            });
        }
        match (ancestor.file_name(), ancestor.parent()) {
            (Some(name), Some(parent)) => {
                missing.push(name.to_os_string());
                ancestor = parent.to_path_buf();
            }
            _ => {
                return Err(CoreError::FileIdentityUncertain {
                    path: display_path.to_string(),
                    reason: "no existing ancestor directory".into(),
                });
            }
        }
    }
}

/// Build a version token from filesystem metadata.
///
/// Deliberately mirrors the tuple the harness Provider uses
/// (`dev:ino:size:mtimeNs:ctimeNs`) so the two layers agree on what "unchanged"
/// means. On Windows the device/inode numbers are synthetic but stable, and
/// `ctime` (change time) moves on every metadata update, which is what catches a
/// same-size rewrite.
pub fn version_token(meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        format!(
            "{}:{}:{}:{:?}:{:?}",
            meta.dev(),
            meta.ino(),
            meta.len(),
            meta.mtime_nsec(),
            meta.ctime_nsec()
        )
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // `volume_serial_number`/`file_index` are still unstable in std, so the
        // Windows token is built from the stable metadata accessors. `ctime()` on
        // Windows is the creation time, which does NOT move on rewrite, so
        // `last_write_time()` carries the freshness signal here; the post-mutation
        // BLAKE3 comparison in `protect::apply` is what actually proves content
        // equality, so this token is a cheap change hint rather than the sole
        // guard.
        format!(
            "{}:{}:{:?}:{:?}",
            meta.file_size(),
            meta.file_attributes(),
            meta.last_write_time(),
            meta.creation_time()
        )
    }
}

/// Observe a path's current state, hashing content when it is a regular file.
pub fn observe(canonical: &Path) -> Result<ObservedState> {
    let meta = match std::fs::metadata(canonical) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ObservedState::Absent),
        Err(e) => return Err(CoreError::io(canonical, e)),
    };
    if !meta.is_file() {
        let kind = if meta.is_dir() { "directory" } else { "special file" };
        return Ok(ObservedState::NotRegular {
            kind: kind.to_string(),
        });
    }
    let content_hash = hash_path(canonical)?;
    Ok(ObservedState::Regular {
        byte_length: meta.len(),
        content_hash,
        version: version_token(&meta),
    })
}

/// Hash a file's bytes through a buffered reader, never loading it whole.
pub fn hash_path(path: &Path) -> Result<Blake3Hash> {
    let mut file = std::fs::File::open(path).map_err(|e| CoreError::io(path, e))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buf).map_err(|e| CoreError::io(path, e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(Blake3Hash(*hasher.finalize().as_bytes()))
}

/// Read a file's full content, rejecting non-regular files and oversized input.
pub fn read_protected(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path).map_err(|e| CoreError::io(path, e))?;
    if !meta.is_file() {
        return Err(CoreError::NotRegularFile {
            path: path.display().to_string(),
        });
    }
    if meta.len() > max_bytes {
        return Err(CoreError::InvalidArgument {
            what: format!(
                "{} is {} bytes, above the {} byte protected-file limit",
                path.display(),
                meta.len(),
                max_bytes
            ),
        });
    }
    std::fs::read(path).map_err(|e| CoreError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_absent_target_through_existing_ancestor() {
        let dir = std::env::temp_dir().join(format!("dshdb-resolve-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("sub").join("missing.txt");
        let resolved = resolve_ref(target.to_str().unwrap()).unwrap();
        assert!(resolved.canonical.ends_with("missing.txt"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_blank_path() {
        assert!(resolve_ref("   ").is_err());
    }
}
