//! Durable-write primitives with explicit error classification (H8).
//!
//! ## What changed and why
//!
//! G1-C0 found three call sites that performed a directory `sync_all()` and then
//! wrote `let _ =`, discarding the result. That made durability unknowable: a
//! failed directory sync (or an `File::open` on a directory that Windows refused)
//! was indistinguishable from success.
//!
//! This module replaces all three with one helper that:
//!
//! 1. Opens the directory the way Windows requires (`FILE_FLAG_BACKUP_SEMANTICS`),
//!    because `File::open` on a directory does **not** reliably succeed on Windows.
//! 2. Distinguishes "this volume/filesystem does not support directory flushing"
//!    from "the flush genuinely failed".
//! 3. Returns a typed result the caller must handle.
//!
//! ## Why directory flushing is platform-dependent
//!
//! On Windows, `FlushFileBuffers` on a directory handle is accepted on NTFS but
//! can fail with `ERROR_INVALID_FUNCTION` on other filesystems, and requires a
//! handle opened with backup semantics. Treating every failure as fatal would make
//! the product unusable on filesystems where it is simply not supported, while
//! treating every failure as benign is what the previous code did. The middle
//! ground is to classify.

use std::path::Path;

use crate::error::{CoreError, Result};

/// The outcome of asking the filesystem to flush a directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirSync {
    /// The flush succeeded.
    Synced,
    /// The filesystem/volume does not support flushing a directory handle.
    ///
    /// This is a **capability** answer, not a failure: data durability for the
    /// directory entry cannot be *proven* on this volume, which the caller should
    /// surface rather than silently swallow.
    Unsupported,
}

/// Open a directory and flush its entries.
///
/// Returns:
/// * `Ok(DirSync::Synced)` — the entry is durable to the extent the OS allows.
/// * `Ok(DirSync::Unsupported)` — the OS/filesystem rejected the operation as
///   unsupported. **Not** an I/O failure, but also **not** proof of durability.
/// * `Err(..)` — a real failure (permissions, handle invalid, I/O error).
pub fn sync_directory(dir: &Path) -> Result<DirSync> {
    #[cfg(windows)]
    {
        windows_sync_directory(dir)
    }
    #[cfg(not(windows))]
    {
        // POSIX: opening a directory read-only and fsyncing it is the standard way.
        let handle = std::fs::File::open(dir).map_err(|e| CoreError::io(dir, e))?;
        handle.sync_all().map_err(|e| CoreError::io(dir, e))?;
        Ok(DirSync::Synced)
    }
}

#[cfg(windows)]
fn windows_sync_directory(dir: &Path) -> Result<DirSync> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, OPEN_EXISTING,
    };

    // FILE_FLAG_BACKUP_SEMANTICS is mandatory to obtain a directory handle.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    // Measured on this host (Windows 11 build 26300, NTFS): FlushFileBuffers on a
    // directory handle fails with ERROR_ACCESS_DENIED unless the handle carries
    // GENERIC_WRITE. READ_CONTROL|SYNCHRONIZE, GENERIC_READ and a zero access mask
    // all fail. This is why the previous code's `let _ = dir.sync_all()` was always
    // discarding an access-denied error rather than proving durability.
    const GENERIC_WRITE: u32 = 0x4000_0000;

    let wide: Vec<u16> = OsStr::new(dir).encode_wide().chain(std::iter::once(0)).collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            FILE_SHARE_ALL,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        return Err(CoreError::io(dir, err));
    }

    let ok = unsafe { FlushFileBuffers(handle) };
    let err = std::io::Error::last_os_error();
    unsafe {
        CloseHandle(handle);
    }

    if ok != 0 {
        return Ok(DirSync::Synced);
    }
    let code = err.raw_os_error().unwrap_or(0) as u32;
    if code == ERROR_INVALID_FUNCTION || code == ERROR_NOT_SUPPORTED {
        return Ok(DirSync::Unsupported);
    }
    Err(CoreError::io(dir, err))
}

/// Open a directory handle and report whether directory flushing is supported,
/// without treating "unsupported" as an error.
///
/// Used by `dsh-db integrity check` to state the platform capability explicitly
/// instead of assuming durability.
pub fn probe_directory_sync(dir: &Path) -> Result<DirSync> {
    sync_directory(dir)
}

/// Write `bytes` to `path` atomically, flushing data and (best-effort, reported)
/// the parent directory entry.
///
/// The directory outcome is returned so the caller can record whether durability
/// of the *entry* could be established; it is never silently discarded.
pub fn write_atomically(
    path: &Path,
    bytes: &[u8],
) -> Result<DirSync> {
    write_atomically_with_hook(path, bytes, None)
}

/// [`write_atomically`] with an optional fault hook.
///
/// G1-D2 adds the hook so the two publish-failure windows (FJ-01 temp write,
/// FJ-02 rename) can be triggered deterministically. Production callers pass
/// `None`; the code path is otherwise identical.
pub fn write_atomically_with_hook(
    path: &Path,
    bytes: &[u8],
    hook: Option<&crate::fault_injection::FaultHook>,
) -> Result<DirSync> {
    use std::io::Write;

    let dir = path
        .parent()
        .ok_or_else(|| CoreError::invalid(format!("no parent directory for {}", path.display())))?;
    std::fs::create_dir_all(dir).map_err(|e| CoreError::io(dir, e))?;
    let tmp = dir.join(format!(".dshdb-{}.tmp", uuid::Uuid::new_v4()));

    // G1-D2 FJ-01: the temp file cannot be produced. The target must be untouched
    // and no temp file may survive.
    if let Some(hook) = hook {
        hook.fire(crate::fault_injection::FaultPoint::TempFileWriteFails)?;
    }

    let write = (|| -> Result<()> {
        let mut file = std::fs::File::create(&tmp).map_err(|e| CoreError::io(&tmp, e))?;
        file.write_all(bytes).map_err(|e| CoreError::io(&tmp, e))?;
        file.sync_all().map_err(|e| CoreError::io(&tmp, e))?;
        Ok(())
    })();
    if let Err(e) = write {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    // G1-D2 FJ-02: publishing fails. The temp file must be cleaned up and the
    // target must still hold its previous content.
    if let Some(hook) = hook {
        if let Err(e) = hook.fire(crate::fault_injection::FaultPoint::RenameFails) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }

    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(CoreError::io(path, e));
    }
    sync_directory(dir)
}
