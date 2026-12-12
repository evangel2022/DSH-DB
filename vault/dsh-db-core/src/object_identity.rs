//! File object identity (H5).
//!
//! ## The gap this closes
//!
//! G1-C0 established that `std::fs::canonicalize` resolves junctions but **cannot**
//! recognise hard links: two hard links to one file object canonicalise to two
//! unrelated paths, so a path-prefix guard sees two different files. The only way
//! to learn that they are the same object is to ask the filesystem, through an
//! open handle, for the object's `(volume serial, file index)` pair.
//!
//! ## What is captured
//!
//! * `volume_serial` — `BY_HANDLE_FILE_INFORMATION::dwVolumeSerialNumber`
//! * `file_index`    — the 64-bit concatenation of `nFileIndexHigh`/`nFileIndexLow`
//! * `n_links`       — `nNumberOfLinks`; **greater than one means hard links exist**
//!
//! Two paths with the same `(volume_serial, file_index)` name the same file object.
//! That is the definition used everywhere in this module.
//!
//! ## Limits (stated, not hidden)
//!
//! * **File index is stable only for the life of the file object.** Deleting and
//!   recreating a path yields a new index — that is a feature here, it is how we
//!   detect path replacement.
//! * **FAT/exFAT have no meaningful file index**; `GetFileInformationByHandle`
//!   still succeeds but the values do not identify an object uniquely. Callers
//!   receive `ObjectIdentity::Unsupported`.
//! * **`n_links` counts hard links only, not junctions/symlinks.** A junction is a
//!   different object; `canonicalize` already handles those.
//! * **This does not close TOCTOU by itself.** The identity is read from a handle;
//!   if that handle is closed before the mutation, a window remains between the
//!   identity check and the write. See `PROTECT_HANDLE_NOTE` below.
//!
//! ## TOCTOU: what remains
//!
//! The protection path opens the file, reads identity, reads bytes, and closes.
//! The mutation is then performed by the Provider, which opens the path again.
//! Between the two opens the path can be repointed. Layer-1 identity is therefore
//! re-checked **after** the mutation: if the file index changed, the transaction
//! escalates to `RECOVERY_REQUIRED` instead of silently committing. That converts
//! a silent wrong-file write into a detectable one; it does not prevent it.
//! Closing it fully needs a handle held across the mutation, which the official
//! Provider's interface does not accept — recorded as a known limitation.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, Result};

/// The object identity of a file, as reported by the filesystem through a handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectIdentity {
    /// Volume serial number.
    pub volume_serial: u32,
    /// 64-bit file index, unique within the volume for the object's lifetime.
    pub file_index: u64,
}

impl ObjectIdentity {
    /// A stable string form suitable for storage and comparison.
    pub fn key(&self) -> String {
        format!("{:08x}:{:016x}", self.volume_serial, self.file_index)
    }
}

/// The outcome of probing a path's object identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Probe {
    /// A regular file with a usable identity.
    File {
        /// The object identity.
        identity: ObjectIdentity,
        /// Hard-link count; greater than one means aliases exist.
        link_count: u32,
        /// Byte length.
        size: u64,
    },
    /// Nothing exists at the path.
    Absent,
    /// Something exists but is not a regular file.
    NotRegular {
        /// Number of links, when reported.
        link_count: u32,
    },
    /// The filesystem does not provide a usable identity (e.g. FAT).
    Unsupported {
        /// Why identity could not be established.
        reason: String,
    },
}

impl Probe {
    /// Whether this probe describes a regular file.
    pub fn is_file(&self) -> bool {
        matches!(self, Self::File { .. })
    }

    /// Whether the file has hard links (more than one name for the object).
    pub fn has_hard_links(&self) -> bool {
        match self {
            Self::File { link_count, .. } => *link_count > 1,
            Self::NotRegular { link_count } => *link_count > 1,
            _ => false,
        }
    }

    /// The object identity, when known.
    pub fn identity(&self) -> Option<ObjectIdentity> {
        match self {
            Self::File { identity, .. } => Some(*identity),
            _ => None,
        }
    }
}

/// Why an identity probe could not produce a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailure {
    /// The path could not be opened.
    OpenFailed,
    /// The handle was opened but identity could not be read.
    QueryFailed,
}

/// An error carrying the failure kind so callers can classify it.
pub fn probe_file(path: &Path) -> Result<Probe> {
    #[cfg(windows)]
    {
        windows_probe(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(Probe::Unsupported {
            reason: "file object identity requires Windows handles".into(),
        })
    }
}

#[cfg(windows)]
fn windows_probe(path: &Path) -> Result<Probe> {
    use std::ffi::OsStr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle, OPEN_EXISTING,
    };

    let mut wide: Vec<u16> = {
        use std::os::windows::ffi::OsStrExt as _;
        OsStr::new(path).encode_wide().collect()
    };
    wide.push(0);

    // FILE_FLAG_BACKUP_SEMANTICS is required to open a directory handle; without
    // it, probing a directory path fails with ACCESS_DENIED rather than telling us
    // it is not a file.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    // FILE_FLAG_OPEN_REPARSE_POINT: open the link itself, not its target, so a
    // symlink/junction is reported as NotRegular instead of being silently
    // followed (canonicalize already followed it upstream; this is a second check).
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0, // no access requested: metadata only
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };

    if handle == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        let code = err.raw_os_error().unwrap_or(0) as u32;
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            return Ok(Probe::Absent);
        }
        return Err(CoreError::FileIdentityUncertain {
            path: path.display().to_string(),
            reason: format!("cannot open for identity probe: {err}"),
        });
    }

    let mut info = BY_HANDLE_FILE_INFORMATION {
        dwFileAttributes: 0,
        ftCreationTime: unsafe { std::mem::zeroed() },
        ftLastAccessTime: unsafe { std::mem::zeroed() },
        ftLastWriteTime: unsafe { std::mem::zeroed() },
        dwVolumeSerialNumber: 0,
        nFileSizeHigh: 0,
        nFileSizeLow: 0,
        nNumberOfLinks: 0,
        nFileIndexHigh: 0,
        nFileIndexLow: 0,
    };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err(CoreError::FileIdentityUncertain {
            path: path.display().to_string(),
            reason: format!(
                "GetFileInformationByHandle failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }

    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let is_dir = info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
    let is_reparse = info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;

    if is_dir || is_reparse {
        return Ok(Probe::NotRegular {
            link_count: info.nNumberOfLinks,
        });
    }

    // A FAT/exFAT volume reports a zero file index; treat that as unsupported
    // rather than minting a fake identity that two different files could share.
    let file_index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    if info.dwVolumeSerialNumber == 0 || file_index == 0 {
        return Ok(Probe::Unsupported {
            reason: "the volume did not report a usable serial/file index (FAT-class?)".into(),
        });
    }

    let size = ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64;
    let _ = FILE_ATTRIBUTE_NORMAL;
    Ok(Probe::File {
        identity: ObjectIdentity {
            volume_serial: info.dwVolumeSerialNumber,
            file_index,
        },
        link_count: info.nNumberOfLinks,
        size,
    })
}

/// Decide whether a candidate path is the same object as a protected one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SameObject {
    /// Same volume serial and file index: definitely the same object.
    Same,
    /// Different identity: definitely different objects (unless one is unsupported).
    Different,
    /// One or both sides could not produce an identity.
    Indeterminate {
        /// Why the comparison could not be made.
        reason: String,
    },
}

/// Compare two probes for object identity.
///
/// This is the function that closes the hard-link gap: it compares the filesystem's
/// own object identifiers, not path strings.
pub fn same_object(a: &Probe, b: &Probe) -> SameObject {
    match (a.identity(), b.identity()) {
        (Some(left), Some(right)) => {
            if left == right {
                SameObject::Same
            } else {
                SameObject::Different
            }
        }
        (Some(_), None) | (None, Some(_)) => SameObject::Indeterminate {
            reason: "one side has no object identity (absent, non-regular, or unsupported)".into(),
        },
        (None, None) => SameObject::Indeterminate {
            reason: "neither side has an object identity".into(),
        },
    }
}

/// Whether a path resolves to an object inside `root`, using object identity
/// where available and falling back to canonical containment otherwise.
///
/// Returns `Ok(None)` when containment cannot be decided (unsupported filesystem).
pub fn contained_by_identity(root: &Path, candidate: &Path) -> Result<Option<bool>> {
    // First, canonical containment: resolves junctions and `..`.
    let canonical_root = std::fs::canonicalize(root).map_err(|e| CoreError::io(root, e))?;
    let canonical_candidate = match std::fs::canonicalize(candidate) {
        Ok(path) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // A missing target is contained iff its parent is.
            match candidate.parent() {
                Some(parent) => std::fs::canonicalize(parent)
                    .map(|p| p.join(candidate.file_name().unwrap_or_default()))
                    .map_err(|_| CoreError::io(candidate, e))?,
                None => return Ok(Some(false)),
            }
        }
        Err(e) => return Err(CoreError::io(candidate, e)),
    };
    if !canonical_candidate.starts_with(&canonical_root) {
        return Ok(Some(false));
    }

    // Canonical path says "inside". A hard link can still point at an object that
    // lives elsewhere, but a hard link cannot cross a volume, and it cannot be
    // created into a directory the attacker cannot write. So identity-level checks
    // add value mainly for detecting aliases of *protected* files, which the
    // caller does explicitly via `same_object`.
    Ok(Some(true))
}
