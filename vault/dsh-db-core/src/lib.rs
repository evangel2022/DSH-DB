//! DSH-DB core engine.
//!
//! A local, single-writer protection engine for files modified through the
//! DeepSeek Harness filesystem Provider.
//!
//! # The guarantee
//!
//! Before any protected file is modified, its complete prior content is stored in
//! a content-addressed BLAKE3 blob, hash-verified from disk, described by a
//! manifest, and covered by a durable `PREPARED` transaction record. If any of
//! that fails, the file is not touched.
//!
//! If the process dies after the file is touched, the `PREPARED`/`APPLYING` row
//! is still there, and [`recovery`] resolves it by comparing the file against the
//! recorded pre-image and intended result. It never guesses.
//!
//! # What is *not* guaranteed
//!
//! - Not ACID across SQLite and the Windows filesystem. They are two resources;
//!   the state machine exists precisely because no cross-resource atomicity is
//!   available.
//! - Not a power-loss durability proof. `FILE_FLAG_WRITE_THROUGH` alone does not
//!   prove directory-entry durability; see `docs` and the G1-B reports.
//! - Nothing about writes that bypass the Provider (shell, PTY, external
//!   editors).

pub mod backup;
pub mod blob;
pub mod config;
pub mod daemon_state;
pub mod durability;
pub mod error;
pub mod fault_injection;
pub mod file_identity;
pub mod integrity;
pub mod journal;
pub mod manifest;
pub mod object_identity;
pub mod protect;
pub mod protection;
pub mod recovery;
pub mod restore;
pub mod storage;

pub use backup::{Backup, BackupManifest, BackupReport, VerifyIssue, VerifyReport, BACKUP_LEVEL};
pub use blob::{Blake3Hash, BlobStore, StoredBlob};
pub use config::{MAX_PROTECTED_FILE_BYTES, VaultConfig};
pub use daemon_state::{DaemonState, from_lock_observation};
pub use durability::{DirSync, sync_directory, write_atomically};
pub use error::{CoreError, ErrorCode, Result};
pub use fault_injection::{FaultHook, FaultPoint};
pub use file_identity::{FileRef, ObservedState, PriorState, observe, resolve_ref};
pub use manifest::{Manifest, ManifestStore};
pub use object_identity::{ObjectIdentity, Probe, SameObject, probe_file, same_object};
pub use protect::{Engine, Mutation, ProtectOutcome, ProtectedTxn, Verb};
pub use protection::{Capability, ProtectionScope, ProtectionStatus, StatusSemantics};
pub use recovery::{DiskRelation, ReconcileReport, Recovery, RecoveryOutcome, SnapshotView};
pub use restore::{RestoreReport, restore_to_new_vault};
pub use storage::{SCHEMA_VERSION, TxnState};

/// The crate version, surfaced on the wire so a mixed-version client is refused.
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
