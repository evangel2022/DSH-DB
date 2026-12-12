//! Vault single-instance lock (H4).
//!
//! ## Why a named mutex and not a lock file
//!
//! A plain lock file is the obvious approach and it is wrong for this use case:
//! it survives a crash and then requires a staleness heuristic (PID liveness,
//! process start time) to decide whether the owner is really gone. Every such
//! heuristic has a failure mode — PID reuse, clock skew, a NFS-style visibility
//! delay — and a wrong answer either locks the vault permanently or lets a second
//! daemon in.
//!
//! A **named kernel mutex** solves this correctly: the kernel owns the object.
//! When the owning process dies for any reason — normal exit, `TerminateProcess`,
//! crash, logoff — the handle is closed by the kernel and the mutex is released
//! automatically. There is no stale state to reason about and no recovery path to
//! get wrong.
//!
//! ## Vault identity
//!
//! The mutex name is derived from the vault's **canonical path**, lowercased,
//! with a BLAKE3 digest appended so the name is fixed-length and contains no
//! characters that are special in an object name. Canonicalising first means
//! `<drive>:\vault` and `<drive>:\vault\` and a junction to the same directory all
//! map to one identity — which is exactly the "different paths, same Vault"
//! requirement.
//!
//! ## What this does *not* do
//!
//! It does not stop a second process from opening the SQLite file directly. It
//! only prevents a second **daemon** from serving writes. A hostile same-user
//! process can still bypass it entirely, as recorded in G1-C0.

//! ## Why the mutex is process-scoped rather than thread-recursive
//!
//! A Windows named mutex is owned by a **thread**, and the same thread may take it
//! again (the recursion count increments). That is wrong for a vault lock: the
//! daemon may hand the lock reference to a worker thread, and a second `acquire()`
//! from that same thread would then silently succeed instead of reporting that the
//! vault is already owned.
//!
//! To get process-level semantics, every acquisition goes through a process-wide
//! guard: a `OnceLock<Mutex<HashSet<String>>>` recording which vault identities
//! this process already holds. A second `acquire()` for an identity already in the
//! set is refused **before** touching the kernel object, so the answer does not
//! depend on which thread asks.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use dsh_db_core::error::{CoreError, Result};

/// Vault identities this process currently holds.
fn held_locally() -> &'static Mutex<HashSet<String>> {
    static HELD: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    HELD.get_or_init(|| Mutex::new(HashSet::new()))
}

/// A held vault lock. Dropping it releases the mutex.
pub struct VaultLock {
    #[cfg(windows)]
    handle: usize,
    vault_id: String,
    name: String,
    /// Whether this guard owns the process-local registration, so `Drop` knows
    /// whether it must clear it.
    registered: bool,
}

impl VaultLock {
    /// The stable identity digest of the vault this lock protects.
    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    /// The kernel object name used for the mutex.
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// Compute the stable identity of a vault directory.
///
/// Canonicalising collapses `..`, trailing separators, case differences (via
/// lowercase) and junctions to one spelling, so two paths that name the same
/// directory produce the same identity.
pub fn vault_identity(vault_root: &Path) -> Result<String> {
    let canonical = std::fs::canonicalize(vault_root).map_err(|e| CoreError::VaultUnavailable {
        path: vault_root.to_path_buf(),
        reason: format!("cannot canonicalize the vault root: {e}"),
    })?;
    // Drop the extended-length prefix so the digest does not depend on which
    // API produced the path.
    let text = canonical.to_string_lossy().to_string();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text).to_string();
    let normalised = text.to_lowercase();
    let digest = blake3::hash(normalised.as_bytes()).to_hex().to_string();
    Ok(digest[..32].to_string())
}

/// The kernel object name for a vault's write lock.
pub fn mutex_name(vault_id: &str) -> String {
    format!(r"Local\dsh-db-vault-{vault_id}")
}

/// Errors thrown when the vault is already held.
#[derive(Debug)]
pub enum LockError {
    /// Another daemon already holds the vault.
    AlreadyHeld {
        /// The stable vault identity.
        vault_id: String,
        /// The kernel object name.
        name: String,
    },
    /// The lock could not be created for another reason.
    Failed(String),
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyHeld { vault_id, name } => write!(
                f,
                "vault {vault_id} is already owned by another daemon (mutex {name}); \
                 refusing to start a second writer"
            ),
            Self::Failed(reason) => write!(f, "could not acquire the vault lock: {reason}"),
        }
    }
}

impl std::error::Error for LockError {}

/// Acquire the exclusive write lock for `vault_root`, or fail if held.
pub fn acquire(vault_root: &Path) -> std::result::Result<VaultLock, LockError> {
    let vault_id = vault_identity(vault_root).map_err(|e| LockError::Failed(e.to_string()))?;
    let name = mutex_name(&vault_id);

    // Process-level exclusion first: a recursive take by the same thread would
    // otherwise succeed and hand out a second guard for one vault.
    {
        let mut held = held_locally().lock().expect("vault lock registry poisoned");
        if held.contains(&vault_id) {
            return Err(LockError::AlreadyHeld {
                vault_id,
                name,
            });
        }
        held.insert(vault_id.clone());
    }

    // If anything below fails, the registration must not leak.
    let release_registration = |vault_id: &str| {
        if let Ok(mut held) = held_locally().lock() {
            held.remove(vault_id);
        }
    };

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT, HANDLE,
        };
        use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};

        let wide: Vec<u16> = OsStr::new(&name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // Create with bInitialOwner = FALSE and then take ownership with a
        // zero-timeout wait. This is the unambiguous test: WAIT_OBJECT_0 means
        // the mutex was free (whether newly created or abandoned by a dead
        // process), WAIT_TIMEOUT means a live process holds it.
        let handle: HANDLE = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        if handle.is_null() {
            release_registration(&vault_id);
            return Err(LockError::Failed(format!(
                "CreateMutexW failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let state = unsafe { WaitForSingleObject(handle, 0) };
        match state {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(VaultLock {
                handle: handle as usize,
                vault_id,
                name,
                registered: true,
            }),
            WAIT_TIMEOUT => {
                unsafe {
                    CloseHandle(handle);
                }
                release_registration(&vault_id);
                Err(LockError::AlreadyHeld {
                    vault_id,
                    name,
                })
            }
            other => {
                unsafe {
                    CloseHandle(handle);
                }
                release_registration(&vault_id);
                Err(LockError::Failed(format!(
                    "WaitForSingleObject returned unexpected state {other}"
                )))
            }
        }
    }

    #[cfg(not(windows))]
    {
        let _ = name;
        release_registration(&vault_id);
        Err(LockError::Failed(
            "the vault lock requires Windows named mutexes".into(),
        ))
    }
}

impl Drop for VaultLock {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::ReleaseMutex;
            let handle = self.handle as windows_sys::Win32::Foundation::HANDLE;
            if !handle.is_null() {
                unsafe {
                    ReleaseMutex(handle);
                    CloseHandle(handle);
                }
                self.handle = 0;
            }
        }
        if self.registered
            && let Ok(mut held) = held_locally().lock()
        {
            held.remove(&self.vault_id);
        }
    }
}

/// Whether a mutex for `vault_root` is currently held by *any* process,
/// including this one.
///
/// The process-local registry is consulted first: if this process holds the
/// identity, the answer is `true` without touching the kernel object (a same-thread
/// `WaitForSingleObject` would recurse and report "acquired", i.e. falsely free).
pub fn is_held(vault_root: &Path) -> Result<bool> {
    let vault_id = vault_identity(vault_root)?;
    {
        let held = held_locally().lock().expect("vault lock registry poisoned");
        if held.contains(&vault_id) {
            return Ok(true);
        }
    }
    let name = mutex_name(&vault_id);

    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        };
        use windows_sys::Win32::System::Threading::{
            CreateMutexW, ReleaseMutex, WaitForSingleObject,
        };

        let wide: Vec<u16> = OsStr::new(&name).encode_wide().chain(std::iter::once(0)).collect();
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) };
        if handle.is_null() {
            return Ok(false);
        }
        let state = unsafe { WaitForSingleObject(handle, 0) };
        let held = state == WAIT_TIMEOUT;
        if state == WAIT_OBJECT_0 || state == WAIT_ABANDONED {
            // We acquired it, so it was free; release immediately.
            unsafe {
                ReleaseMutex(handle);
            }
        }
        unsafe {
            CloseHandle(handle);
        }
        Ok(held)
    }
    #[cfg(not(windows))]
    {
        let _ = name;
        Ok(false)
    }
}

/// The vault path used only for diagnostics.
pub fn describe(vault_root: &Path) -> String {
    vault_root.display().to_string()
}

/// Convenience: resolve an absolute vault path for the daemon.
pub fn absolute(vault_root: &Path) -> PathBuf {
    std::fs::canonicalize(vault_root).unwrap_or_else(|_| vault_root.to_path_buf())
}

// ---------------------------------------------------------------- exclusive write guard

/// Why a write could not be started because another writer owns the vault.
#[derive(Debug)]
pub enum WriteBlocked {
    /// Another process (or another thread of this one) holds the vault.
    AlreadyHeld {
        /// The stable vault identity.
        vault_id: String,
        /// Who holds it, as far as we can tell.
        holder: String,
    },
    /// The lock could not be created or taken.
    LockFailed(String),
}

impl std::fmt::Display for WriteBlocked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlreadyHeld { vault_id, holder } => write!(
                f,
                "vault {vault_id} is locked by {holder}; this write is refused rather than \
                 racing with it. Stop the other process (or wait for it to finish) and retry."
            ),
            Self::LockFailed(reason) => write!(f, "could not take the vault write lock: {reason}"),
        }
    }
}

impl std::error::Error for WriteBlocked {}

/// An exclusive write session over a vault.
///
/// ## Why this type exists
///
/// The previous shape of the API invited the wrong pattern:
///
/// ```ignore
/// if !vault_is_held(&root)? {        // <-- check
///     do_the_write();                // <-- act; another process can win in between
/// }
/// ```
///
/// That is a textbook TOCTOU. This guard makes the correct pattern the only
/// ergonomic one: you cannot perform a write without first obtaining a guard, and
/// obtaining a guard *is* taking the lock. There is no check-then-act window
/// because the lock is held for the whole scope.
///
/// The guard holds the OS mutex, so a process that dies mid-write releases it
/// automatically — no stale lock to clean up, no PID guessing.
pub struct ExclusiveWriter {
    /// The held kernel lock; dropping it releases the mutex.
    lock: VaultLock,
    /// What we are doing, for diagnostics.
    operation: String,
}

impl ExclusiveWriter {
    /// Take the exclusive write lock for `vault_root`.
    ///
    /// `operation` is only used to explain a lock failure to the user.
    pub fn acquire(
        vault_root: &Path,
        operation: &str,
    ) -> std::result::Result<Self, WriteBlocked> {
        match acquire(vault_root) {
            Ok(lock) => Ok(Self {
                lock,
                operation: operation.to_string(),
            }),
            Err(LockError::AlreadyHeld { vault_id, name }) => {
                // Best-effort attribution: the mutex name encodes the vault only,
                // not the holder, so we report the object and let the operator
                // find the process.
                let _ = name;
                Err(WriteBlocked::AlreadyHeld {
                    vault_id,
                    holder: "another dsh-db process (daemon or CLI)".to_string(),
                })
            }
            Err(LockError::Failed(reason)) => Err(WriteBlocked::LockFailed(reason)),
        }
    }

    /// The stable vault identity this guard protects.
    pub fn vault_id(&self) -> &str {
        self.lock.vault_id()
    }

    /// What operation this guard was taken for.
    pub fn operation(&self) -> &str {
        &self.operation
    }
}

impl Drop for ExclusiveWriter {
    fn drop(&mut self) {
        // The kernel mutex is released by `VaultLock::drop`. Nothing else to do,
        // and deliberately nothing that could fail: a release failure must not
        // turn a successful write into a reported error.
    }
}
