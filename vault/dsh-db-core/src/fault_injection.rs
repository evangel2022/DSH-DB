//! Controlled fault injection for the eight required failure windows.
//!
//! Fault injection is compiled in but inert unless a hook is armed, so the
//! production code path is identical to the tested one apart from one relaxed
//! atomic load per checkpoint.
//!
//! The eight required points map to [`FaultPoint`] as follows:
//!
//! | # | Point | Meaning |
//! |---|-------|---------|
//! | 1 | [`FaultPoint::BeforeBlobWrite`] | pre-image not yet stored |
//! | 2 | [`FaultPoint::AfterBlobWrite`] | blob durable, nothing else recorded |
//! | 3 | [`FaultPoint::AfterManifestWrite`] | manifest durable, txn not yet `PREPARED` |
//! | 4 | [`FaultPoint::AfterPreparedPersisted`] | `PREPARED` durable, file untouched |
//! | 5 | [`FaultPoint::BeforeFileMutation`] | about to touch the protected file |
//! | 6 | [`FaultPoint::AfterFileMutation`] | file changed, `COMMITTED` not yet written |
//! | 7 | [`FaultPoint::BeforeCommitted`] | verification done, commit pending |
//! | 8 | [`FaultPoint::AfterCommitted`] | `COMMITTED` durable |
//!
//! A fault fired here is an *in-process* error, which proves the state machine
//! recovers. It is **not** a power-loss durability test and must not be reported
//! as one.

use std::sync::atomic::{AtomicBool, Ordering};

/// One injectable failure window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    /// Fails the transaction before any blob is written.
    BeforeBlobWrite,
    /// Fails after the blob is durable but before it is recorded.
    AfterBlobWrite,
    /// Fails after the manifest is durable but before `PREPARED`.
    AfterManifestWrite,
    /// Fails after `PREPARED` is durable and before the file is touched.
    AfterPreparedPersisted,
    /// Fails immediately before the protected file is modified.
    BeforeFileMutation,
    /// Fails after the protected file is modified and before verification.
    AfterFileMutation,
    /// Fails after verification and before `COMMITTED`.
    BeforeCommitted,
    /// Fails after `COMMITTED` is durable.
    AfterCommitted,
    // ---- G1-D2 WP-01: the three windows G1-C3 left UNVERIFIED ----
    /// Fails while writing the temporary file, before it is renamed into place.
    ///
    /// This is FJ-01: the atomic-write path cannot even produce a temp file, so
    /// the protected file must be untouched and no temp file may be left behind.
    TempFileWriteFails,
    /// Fails at the `rename` step: the temp file exists but publishing fails.
    ///
    /// This is FJ-02. The temp file must be cleaned up and the target must still
    /// hold its previous content.
    RenameFails,
    /// Fails when persisting a transaction state transition.
    ///
    /// This is FJ-03. The file may already be changed, so the transaction must end
    /// up in a state that recovery can resolve rather than silently vanishing.
    TransactionRecordWriteFails,
}

impl FaultPoint {
    /// The stable name used in logs and test reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BeforeBlobWrite => "before_blob_write",
            Self::AfterBlobWrite => "after_blob_write",
            Self::AfterManifestWrite => "after_manifest_write",
            Self::AfterPreparedPersisted => "after_prepared_persisted",
            Self::BeforeFileMutation => "before_file_mutation",
            Self::AfterFileMutation => "after_file_mutation",
            Self::BeforeCommitted => "before_committed",
            Self::AfterCommitted => "after_committed",
            Self::TempFileWriteFails => "temp_file_write_fails",
            Self::RenameFails => "rename_fails",
            Self::TransactionRecordWriteFails => "transaction_record_write_fails",
        }
    }

    /// Every point, in lifecycle order.
    pub fn all() -> [FaultPoint; 11] {
        [
            Self::BeforeBlobWrite,
            Self::AfterBlobWrite,
            Self::AfterManifestWrite,
            Self::AfterPreparedPersisted,
            Self::BeforeFileMutation,
            Self::AfterFileMutation,
            Self::BeforeCommitted,
            Self::AfterCommitted,
            Self::TempFileWriteFails,
            Self::RenameFails,
            Self::TransactionRecordWriteFails,
        ]
    }
}

/// A single armed fault.
#[derive(Debug)]
struct ArmedFault {
    point: FaultPoint,
    /// Fire once and then disarm, so a recovery pass is not blocked by the fault.
    once: AtomicBool,
}

/// The process-wide fault hook.
///
/// Exactly one fault is armed at a time in this prototype; that keeps the test
/// matrix unambiguous about which window produced which state.
#[derive(Debug, Default)]
pub struct FaultHook {
    armed: std::sync::Mutex<Option<ArmedFault>>,
}

impl FaultHook {
    /// A hook with nothing armed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm a fault at `point` that fires exactly once.
    pub fn arm(&self, point: FaultPoint) {
        let mut guard = self.armed.lock().expect("fault hook poisoned");
        *guard = Some(ArmedFault {
            point,
            once: AtomicBool::new(true),
        });
    }

    /// Disarm everything.
    pub fn clear(&self) {
        let mut guard = self.armed.lock().expect("fault hook poisoned");
        *guard = None;
    }

    /// Whether `point` is currently armed.
    pub fn is_armed(&self, point: FaultPoint) -> bool {
        let guard = self.armed.lock().expect("fault hook poisoned");
        matches!(guard.as_ref(), Some(fault) if fault.point == point)
    }

    /// Fire the fault at `point` if it is armed and has not yet fired.
    ///
    /// Returns `Err` with [`crate::error::CoreError::InjectedFault`] when it fires.
    pub fn fire(&self, point: FaultPoint) -> crate::error::Result<()> {
        let guard = self.armed.lock().expect("fault hook poisoned");
        if let Some(fault) = guard.as_ref()
            && fault.point == point
            && fault.once.swap(false, Ordering::SeqCst)
        {
            return Err(crate::error::CoreError::InjectedFault {
                point: point.as_str(),
            });
        }
        Ok(())
    }
}
