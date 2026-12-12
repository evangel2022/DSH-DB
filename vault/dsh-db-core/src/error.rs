//! Strongly typed error taxonomy for the DSH-DB core.
//!
//! Every failure that can reach a Protect decision is a distinct variant, so an
//! adapter can map it to a stable model-facing code and the fail-closed rule
//! ("no uncommitted write is ever allowed") is enforced by type rather than by
//! convention.

use std::path::PathBuf;

/// Stable machine-readable error codes shared with the IPC wire protocol.
///
/// The string values are part of the wire contract; changing one is a breaking
/// protocol change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The vault directory, database, or blob store could not be opened.
    VaultUnavailable,
    /// A SQLite operation failed.
    DatabaseError,
    /// The database schema version is not the one this build understands.
    SchemaVersionMismatch,
    /// The blob could not be written to the CAS store.
    BlobWriteFailed,
    /// A blob read back from the CAS store did not match its recorded hash.
    BlobHashMismatch,
    /// The requested blob does not exist.
    BlobMissing,
    /// The manifest could not be persisted or was inconsistent.
    ManifestFailed,
    /// The `PREPARED` transaction record could not be persisted.
    PrepareFailed,
    /// The transaction is not in a state that permits the requested action.
    IllegalTransition,
    /// The protected file could not be inspected reliably.
    FileIdentityUncertain,
    /// The file is not a regular file.
    NotRegularFile,
    /// The file changed since the transaction captured its prior state.
    VersionConflict,
    /// The operation is not supported by this prototype.
    Unsupported,
    /// The caller supplied an invalid argument.
    InvalidArgument,
    /// An I/O failure outside the CAS store.
    IoFailed,
    /// A fault was injected on purpose (test builds only).
    InjectedFault,
    /// Recovery could not prove a safe outcome and needs human review.
    RecoveryNeedsReview,
}

impl ErrorCode {
    /// The stable wire string for this code.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::VaultUnavailable => "VAULT_UNAVAILABLE",
            Self::DatabaseError => "DATABASE_ERROR",
            Self::SchemaVersionMismatch => "SCHEMA_VERSION_MISMATCH",
            Self::BlobWriteFailed => "BLOB_WRITE_FAILED",
            Self::BlobHashMismatch => "BLOB_HASH_MISMATCH",
            Self::BlobMissing => "BLOB_MISSING",
            Self::ManifestFailed => "MANIFEST_FAILED",
            Self::PrepareFailed => "PREPARE_FAILED",
            Self::IllegalTransition => "ILLEGAL_TRANSITION",
            Self::FileIdentityUncertain => "FILE_IDENTITY_UNCERTAIN",
            Self::NotRegularFile => "NOT_REGULAR_FILE",
            Self::VersionConflict => "VERSION_CONFLICT",
            Self::Unsupported => "UNSUPPORTED",
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::IoFailed => "IO_FAILED",
            Self::InjectedFault => "INJECTED_FAULT",
            Self::RecoveryNeedsReview => "RECOVERY_NEEDS_REVIEW",
        }
    }
}

/// The core error type.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// The vault path is missing, not a directory, or unwritable.
    #[error("vault unavailable at {path}: {reason}")]
    VaultUnavailable {
        /// The offending path.
        path: PathBuf,
        /// Why the vault could not be used.
        reason: String,
    },

    /// A SQLite call failed.
    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    /// The on-disk schema version differs from this build's expectation.
    #[error("schema version mismatch: found {found}, expected {expected}")]
    SchemaVersionMismatch {
        /// The version recorded in the database.
        found: i64,
        /// The version this build requires.
        expected: i64,
    },

    /// Writing a blob failed.
    #[error("blob write failed for {hash}: {reason}")]
    BlobWrite {
        /// The lowercase hex BLAKE3 hash of the intended content.
        hash: String,
        /// Why the write failed.
        reason: String,
    },

    /// A blob's bytes do not match the hash under which they were stored.
    #[error("blob hash mismatch at {path}: expected {expected}, got {actual}")]
    BlobHashMismatch {
        /// The blob path.
        path: PathBuf,
        /// The hash recorded in the database.
        expected: String,
        /// The hash computed from the bytes actually on disk.
        actual: String,
    },

    /// A referenced blob is absent from the CAS store.
    #[error("blob missing: {hash}")]
    BlobMissing {
        /// The lowercase hex BLAKE3 hash.
        hash: String,
    },

    /// The manifest could not be written or was internally inconsistent.
    #[error("manifest failed for {id}: {reason}")]
    Manifest {
        /// The manifest identity.
        id: String,
        /// Why it failed.
        reason: String,
    },

    /// The `PREPARED` record could not be durably persisted.
    ///
    /// This is the single most important failure in the whole system: if
    /// `PREPARED` is not durable, the pre-image is not guaranteed, so the
    /// protected file must not be touched.
    #[error("could not persist PREPARED for transaction {txn_id}: {reason}")]
    PrepareFailed {
        /// The transaction identity.
        txn_id: String,
        /// Why persistence failed.
        reason: String,
    },

    /// A state transition was requested that the state machine forbids.
    #[error("illegal transition for transaction {txn_id}: {from} -> {to}")]
    IllegalTransition {
        /// The transaction identity.
        txn_id: String,
        /// The current state.
        from: String,
        /// The requested state.
        to: String,
    },

    /// The protected file's identity could not be established reliably.
    #[error("file identity uncertain for {path}: {reason}")]
    FileIdentityUncertain {
        /// The path under protection.
        path: String,
        /// Why identity was uncertain.
        reason: String,
    },

    /// The path is not a regular file (directory, device, socket, …).
    #[error("not a regular file: {path}")]
    NotRegularFile {
        /// The path under protection.
        path: String,
    },

    /// The file changed since the transaction captured its prior state.
    ///
    /// Recovery and apply both refuse to proceed on this, so external new data
    /// is never overwritten.
    #[error("version conflict for {path}: expected {expected}, observed {observed}")]
    VersionConflict {
        /// The path under protection.
        path: String,
        /// The version recorded when the transaction prepared.
        expected: String,
        /// The version observed now.
        observed: String,
    },

    /// The requested operation is outside this prototype's supported surface.
    #[error("unsupported operation: {what}")]
    Unsupported {
        /// What was requested.
        what: String,
    },

    /// A caller-supplied value was rejected.
    #[error("invalid argument: {what}")]
    InvalidArgument {
        /// What was wrong.
        what: String,
    },

    /// An I/O failure outside the CAS store.
    #[error("io error at {path}: {source}")]
    Io {
        /// The path involved.
        path: PathBuf,
        /// The underlying failure.
        #[source]
        source: std::io::Error,
    },

    /// A fault was injected deliberately; only reachable with the fault hook armed.
    #[error("injected fault at {point}")]
    InjectedFault {
        /// The injection point name.
        point: &'static str,
    },

    /// Recovery reached a state it cannot resolve without a human decision.
    #[error("recovery needs review for transaction {txn_id}: {reason}")]
    RecoveryNeedsReview {
        /// The transaction identity.
        txn_id: String,
        /// Why it cannot be resolved automatically.
        reason: String,
    },
}

impl CoreError {
    /// The stable wire code for this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::VaultUnavailable { .. } => ErrorCode::VaultUnavailable,
            Self::Database(_) => ErrorCode::DatabaseError,
            Self::SchemaVersionMismatch { .. } => ErrorCode::SchemaVersionMismatch,
            Self::BlobWrite { .. } => ErrorCode::BlobWriteFailed,
            Self::BlobHashMismatch { .. } => ErrorCode::BlobHashMismatch,
            Self::BlobMissing { .. } => ErrorCode::BlobMissing,
            Self::Manifest { .. } => ErrorCode::ManifestFailed,
            Self::PrepareFailed { .. } => ErrorCode::PrepareFailed,
            Self::IllegalTransition { .. } => ErrorCode::IllegalTransition,
            Self::FileIdentityUncertain { .. } => ErrorCode::FileIdentityUncertain,
            Self::NotRegularFile { .. } => ErrorCode::NotRegularFile,
            Self::VersionConflict { .. } => ErrorCode::VersionConflict,
            Self::Unsupported { .. } => ErrorCode::Unsupported,
            Self::InvalidArgument { .. } => ErrorCode::InvalidArgument,
            Self::Io { .. } => ErrorCode::IoFailed,
            Self::InjectedFault { .. } => ErrorCode::InjectedFault,
            Self::RecoveryNeedsReview { .. } => ErrorCode::RecoveryNeedsReview,
        }
    }

    /// Build an [`CoreError::Io`] from a path and an [`std::io::Error`].
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Build an [`CoreError::InvalidArgument`].
    pub fn invalid(what: impl Into<String>) -> Self {
        Self::InvalidArgument { what: what.into() }
    }

    /// Whether this failure means "the protected file must not be modified".
    ///
    /// The prototype never has a failure that permits an unprotected write, so
    /// this is always `true`; it exists so call sites state the intent.
    pub fn blocks_protected_write(&self) -> bool {
        true
    }
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, CoreError>;
