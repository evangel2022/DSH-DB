//! Recovery: resolving unfinished transactions and restoring pre-images.
//!
//! ## The rule recovery obeys
//!
//! Recovery never assumes a transaction either did or did not happen. For every
//! unfinished row it compares three things — the recorded prior state, the
//! recorded intended state, and what is actually on disk right now — and only
//! takes an action the comparison proves safe.
//!
//! | Disk state | Recorded prior | Recorded intended | Decision |
//! |---|---|---|---|
//! | equals prior | X | not yet on disk | mutation did not land → `ABORTED` |
//! | equals intended | X | on disk | mutation landed → `COMMITTED` |
//! | equals neither | — | — | someone else wrote → `RECOVERY_REQUIRED`, never overwrite |

use rusqlite::{Connection, OptionalExtension, params};

use crate::blob::{Blake3Hash, BlobStore};
use crate::error::{CoreError, Result};
use crate::file_identity::{ObservedState, hash_path, observe};
use crate::manifest::{Manifest, ManifestStore};
use crate::object_identity;
use crate::protect::{now_ns, write_file_atomically};
use crate::storage::{self, TxnState};

/// `ReconcileReport::decision` for a transaction whose reconciliation threw.
///
/// Batch reconciliation records the failure instead of aborting the batch. The
/// row keeps its state, so the transaction stays retryable once the cause is
/// fixed; this string is the only thing that distinguishes it from a normal
/// `needs_review` park.
pub const DECISION_FAILED: &str = "reconcile_failed";

/// `ReconcileReport::disk_relation` for a transaction that could not be
/// inspected at all, so no on-disk comparison was made.
pub const RELATION_ERROR: &str = "error";

/// What the on-disk file looked like relative to the transaction record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskRelation {
    /// The file matches the recorded pre-image.
    MatchesPrior,
    /// The file matches the recorded intended result.
    MatchesIntended,
    /// The file matches neither.
    MatchesNeither,
}

/// One snapshot available for restoration.
#[derive(Debug, Clone)]
pub struct SnapshotView {
    /// Snapshot identity.
    pub snapshot_id: i64,
    /// Owning transaction.
    pub txn_id: String,
    /// Canonical path.
    pub canonical_path: String,
    /// Display path.
    pub display_path: String,
    /// `absent` or `present`.
    pub prior_state: String,
    /// BLAKE3 hex of the pre-image.
    pub blob_hash: Option<String>,
    /// Byte length.
    pub byte_length: u64,
    /// Version token captured at prepare time.
    pub version: String,
    /// Creation time.
    pub created_at_ns: i64,
}

/// The result of one recovery attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryOutcome {
    /// The pre-image was restored and verified.
    Restored {
        /// The restored hash.
        hash: Blake3Hash,
    },
    /// The target already matched the pre-image; nothing was written.
    AlreadyIntact,
    /// Restoring would overwrite data this transaction did not produce.
    Conflict {
        /// Why it refused.
        detail: String,
    },
    /// The transaction was resolved by inspection without touching the file.
    Resolved {
        /// `ABORTED` or `COMMITTED`.
        state: TxnState,
    },
}

/// The recovery engine.
pub struct Recovery<'a> {
    blobs: &'a BlobStore,
    manifests: &'a ManifestStore,
}

impl<'a> Recovery<'a> {
    /// Build a recovery engine over the given stores.
    pub fn new(blobs: &'a BlobStore, manifests: &'a ManifestStore) -> Self {
        Self { blobs, manifests }
    }

    /// List every snapshot, newest first.
    pub fn list_snapshots(conn: &Connection, limit: usize) -> Result<Vec<SnapshotView>> {
        let mut stmt = conn.prepare(
            "SELECT s.snapshot_id, s.txn_id, f.canonical_path, s.blob_hash, s.byte_length,
                    s.file_version, s.prior_state, s.created_at_ns
             FROM snapshot s JOIN file_identity f ON f.file_id = s.file_id
             ORDER BY s.created_at_ns DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit as i64], |row| {
                Ok(SnapshotView {
                    snapshot_id: row.get(0)?,
                    txn_id: row.get(1)?,
                    canonical_path: row.get(2)?,
                    display_path: row.get(2)?,
                    prior_state: row.get(6)?,
                    blob_hash: row.get(3)?,
                    byte_length: row.get::<_, i64>(4)? as u64,
                    version: row.get(5)?,
                    created_at_ns: row.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Every snapshot for one canonical path, newest first.
    pub fn snapshots_for_path(conn: &Connection, canonical_path: &str) -> Result<Vec<SnapshotView>> {
        let mut stmt = conn.prepare(
            "SELECT s.snapshot_id, s.txn_id, f.canonical_path, s.blob_hash, s.byte_length,
                    s.file_version, s.prior_state, s.created_at_ns
             FROM snapshot s JOIN file_identity f ON f.file_id = s.file_id
             WHERE f.canonical_path = ?1
             ORDER BY s.created_at_ns DESC",
        )?;
        let rows = stmt
            .query_map(params![canonical_path], |row| {
                Ok(SnapshotView {
                    snapshot_id: row.get(0)?,
                    txn_id: row.get(1)?,
                    canonical_path: row.get(2)?,
                    display_path: row.get(2)?,
                    prior_state: row.get(6)?,
                    blob_hash: row.get(3)?,
                    byte_length: row.get::<_, i64>(4)? as u64,
                    version: row.get(5)?,
                    created_at_ns: row.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Load the manifest for a snapshot, preferring the on-disk copy.
    pub fn manifest_for(&self, conn: &Connection, snapshot_id: i64) -> Result<Manifest> {
        if self.manifests.exists(snapshot_id) {
            let manifest = self.manifests.read(snapshot_id)?;
            self.manifests.verify_shape(&manifest)?;
            return Ok(manifest);
        }
        // Fall back to the database row, then require that its blob verifies.
        let row = conn
            .query_row(
                "SELECT s.snapshot_id, s.txn_id, s.blob_hash, s.byte_length, s.file_version,
                        s.prior_state, s.created_at_ns, f.canonical_path, w.workspace_id
                 FROM snapshot s
                 JOIN file_identity f ON f.file_id = s.file_id
                 JOIN workspace w ON w.workspace_id = f.workspace_id
                 WHERE s.snapshot_id = ?1",
                params![snapshot_id],
                |row| {
                    Ok(Manifest {
                        manifest_version: 1,
                        snapshot_id: row.get(0)?,
                        txn_id: row.get(1)?,
                        workspace_id: row.get(8)?,
                        canonical_path: row.get(7)?,
                        display_path: row.get(7)?,
                        prior_state: row.get(5)?,
                        blob_hash: row.get(2)?,
                        byte_length: row.get::<_, i64>(3)? as u64,
                        version: row.get(4)?,
                        created_at_ns: row.get(6)?,
                    })
                },
            )
            .optional()?
            .ok_or_else(|| CoreError::Manifest {
                id: snapshot_id.to_string(),
                reason: "snapshot has no manifest on disk and no database row".into(),
            })?;
        self.manifests.verify_shape(&row)?;
        Ok(row)
    }

    /// Verify a snapshot end to end: manifest shape, blob presence, blob hash.
    pub fn verify_snapshot(&self, conn: &Connection, snapshot_id: i64) -> Result<()> {
        let manifest = self.manifest_for(conn, snapshot_id)?;
        match manifest.blob_hash.as_deref() {
            None => Ok(()),
            Some(hex) => {
                let hash = Blake3Hash::from_hex(hex).ok_or_else(|| CoreError::Manifest {
                    id: snapshot_id.to_string(),
                    reason: format!("recorded blob hash {hex} is malformed"),
                })?;
                self.blobs.verify(hash)
            }
        }
    }

    /// Compare the on-disk file against a transaction's prior and intended state.
    pub fn relation(
        &self,
        canonical_path: &str,
        prior_hash: Option<Blake3Hash>,
        intended_hash: Option<Blake3Hash>,
    ) -> Result<DiskRelation> {
        let observed = observe(std::path::Path::new(canonical_path))?;
        let current = match observed {
            ObservedState::Absent => None,
            ObservedState::Regular { content_hash, .. } => Some(content_hash),
            ObservedState::NotRegular { .. } => return Ok(DiskRelation::MatchesNeither),
        };
        if intended_hash.is_some() && current == intended_hash {
            return Ok(DiskRelation::MatchesIntended);
        }
        if current == prior_hash {
            return Ok(DiskRelation::MatchesPrior);
        }
        Ok(DiskRelation::MatchesNeither)
    }

    /// Restore a snapshot to its canonical path.
    ///
    /// Idempotent: restoring a file that already matches the pre-image returns
    /// [`RecoveryOutcome::AlreadyIntact`] and writes nothing.
    ///
    /// The overwrite guard is deliberately narrower than "anything other than the
    /// pre-image". The current file is also safe to overwrite when it is *exactly
    /// the result this transaction produced* (recorded as `intended_hash` in
    /// `transaction_operation`) — that is the ordinary undo case, and refusing it
    /// would make restore useless. Anything else is data DSH-DB did not produce,
    /// and is refused unless `force` is set.
    pub fn restore(&self, conn: &mut Connection, snapshot_id: i64, force: bool) -> Result<RecoveryOutcome> {
        let manifest = self.manifest_for(conn, snapshot_id)?;
        let target = std::path::Path::new(&manifest.canonical_path);
        let prior_hash = match manifest.blob_hash.as_deref() {
            None => None,
            Some(hex) => Some(Blake3Hash::from_hex(hex).ok_or_else(|| CoreError::Manifest {
                id: snapshot_id.to_string(),
                reason: format!("recorded blob hash {hex} is malformed"),
            })?),
        };

        // The result this very transaction wrote, if the transaction recorded one.
        // Only a row whose operation actually completed has this set.
        let expected_after: Option<Blake3Hash> = conn
            .query_row(
                "SELECT o.observed_hash
                 FROM snapshot s
                 JOIN transaction_operation o ON o.txn_id = s.txn_id
                 WHERE s.snapshot_id = ?1 AND o.seq = 0",
                params![snapshot_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten()
            .and_then(|hex| Blake3Hash::from_hex(&hex));

        // Verify the blob BEFORE deciding anything, so a corrupted store can
        // never produce a "successful" restore of wrong bytes.
        let bytes = match prior_hash {
            None => None,
            Some(hash) => Some(self.blobs.get_verified(hash)?),
        };

        let observed = observe(target)?;
        let current = match &observed {
            ObservedState::Absent => None,
            ObservedState::Regular { content_hash, .. } => Some(*content_hash),
            ObservedState::NotRegular { .. } => {
                if force {
                    None
                } else {
                    return Ok(RecoveryOutcome::Conflict {
                        detail: format!("{} is not a regular file", manifest.canonical_path),
                    });
                }
            }
        };

        // ---- G1-C3 WP-01: object identity on the restore target ----
        //
        // `write_file_atomically` publishes by renaming a temp file over the
        // target. On NTFS that REPLACES the directory entry, so a hard link at the
        // target is detached rather than written through — restore cannot corrupt
        // the object behind an alias. That is the good news, and it was verified
        // experimentally rather than assumed.
        //
        // The gap it leaves is different and still matters:
        //
        //   * the alias's other name keeps its old content while the protected path
        //     becomes a different object — a silent diverge;
        //   * the restore reports success without mentioning that it broke a link;
        //   * `prepare` refuses multi-linked targets (G1-C2 R2'), but `restore` does
        //     not, so the two paths disagree about what is protectable.
        //
        // So: probe the identity, refuse a multi-linked target unless forced, and
        // report the identity change either way.
        let identity_before = object_identity::probe_file(target).ok();
        let link_count_before = match &identity_before {
            Some(object_identity::Probe::File { link_count, .. }) => *link_count,
            _ => 1,
        };
        if link_count_before > 1 && !force {
            return Ok(RecoveryOutcome::Conflict {
                detail: format!(
                    "{} has {} hard links. Restoring would replace this directory entry and \
                     silently detach the other name(s), which would then diverge from what \
                     the vault protects. Re-run with force to override.",
                    manifest.canonical_path, link_count_before
                ),
            });
        }

        // Already at the pre-image: nothing to do.
        if current == prior_hash {
            return Ok(RecoveryOutcome::AlreadyIntact);
        }

        // Refuse to destroy anything DSH-DB did not itself produce.
        if !force && current.is_some() && current != expected_after {
            return Ok(RecoveryOutcome::Conflict {
                detail: format!(
                    "{} was changed after this transaction ({}); it is not the result DSH-DB recorded, \
                     so restoring would overwrite data this vault does not own. \
                     Re-run with force to override.",
                    manifest.canonical_path,
                    current.map(|h| format!("current {h}")).unwrap_or_default()
                ),
            });
        }

        match bytes {
            Some(bytes) => {
                write_file_atomically(target, &bytes)?;
                // Verify what actually landed.
                let restored_hash = hash_path(target)?;
                if Some(restored_hash) != prior_hash {
                    return Err(CoreError::BlobHashMismatch {
                        path: target.to_path_buf(),
                        expected: prior_hash.map(|h| h.to_hex()).unwrap_or_default(),
                        actual: restored_hash.to_hex(),
                    });
                }
                // G1-C3 WP-01: the object at the protected path must be the object
                // we just wrote, and its link count must have dropped to 1 if it had
                // aliases (the rename detached them). Surfacing this makes the
                // divergence visible instead of silent.
                let identity_after = object_identity::probe_file(target).ok();
                let link_count_after = match &identity_after {
                    Some(object_identity::Probe::File { link_count, .. }) => *link_count,
                    _ => 1,
                };
                if link_count_before > 1 && link_count_after == 1 {
                    // Forced past a multi-link target: the aliases are now detached.
                    return Ok(RecoveryOutcome::Conflict {
                        detail: format!(
                            "{} was restored, but it had {link_count_before} hard links and the \
                             other name(s) are now detached and still hold their old content. \
                             The vault path and its former aliases have diverged.",
                            manifest.canonical_path
                        ),
                    });
                }
                Ok(RecoveryOutcome::Restored {
                    hash: restored_hash,
                })
            }
            None => {
                // The snapshot recorded absence: restoring means removing it.
                if target.exists() {
                    std::fs::remove_file(target).map_err(|e| CoreError::io(target, e))?;
                }
                Ok(RecoveryOutcome::Resolved {
                    state: TxnState::Recovered,
                })
            }
        }
    }

    /// Resolve every unfinished transaction found at startup.
    ///
    /// Resolves by inspection only; it never blindly rewrites files.
    ///
    /// Each transaction is reconciled independently: a failure on one is
    /// recorded against that transaction and the batch continues, so an
    /// unresolvable row can never stop later rows from being recovered. The
    /// failed row's on-disk and row state are left exactly as found, so
    /// fixing the cause and running again retries it.
    ///
    /// A failure is reported, never swallowed: it appears as a report whose
    /// `decision` is [`DECISION_FAILED`] and whose `detail` carries the error.
    /// Only a failure to *read the unfinished set* is returned as `Err`.
    pub fn reconcile_unfinished(&self, conn: &mut Connection, dry_run: bool) -> Result<Vec<ReconcileReport>> {
        let rows = storage::unfinished_transactions(conn)?;
        let mut reports = Vec::new();
        for row in rows {
            match self.reconcile_one(conn, &row.txn_id, dry_run) {
                Ok(report) => reports.push(report),
                Err(error) => reports.push(ReconcileReport {
                    txn_id: row.txn_id.clone(),
                    prior_state: row.state.as_str().to_string(),
                    disk_relation: RELATION_ERROR.to_string(),
                    decision: DECISION_FAILED.to_string(),
                    new_state: None,
                    detail: format!("reconciliation failed: {error}"),
                }),
            }
        }
        Ok(reports)
    }

    /// Reconcile one transaction by inspecting the file it names.
    pub fn reconcile_one(&self, conn: &mut Connection, txn_id: &str, dry_run: bool) -> Result<ReconcileReport> {
        let Some(row) = storage::get_transaction(conn, txn_id)? else {
            return Ok(ReconcileReport {
                txn_id: txn_id.to_string(),
                prior_state: "unknown".into(),
                disk_relation: "unknown".into(),
                decision: "missing".into(),
                new_state: None,
                detail: "transaction row not found".into(),
            });
        };

        let (canonical_path, prior_hash, intended_hash) = match conn
            .query_row(
                "SELECT o.canonical_path, s.blob_hash, o.intended_hash
                 FROM transaction_operation o
                 LEFT JOIN snapshot s ON s.txn_id = o.txn_id
                 WHERE o.txn_id = ?1 ORDER BY o.seq LIMIT 1",
                params![txn_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                },
            )
            .optional()?
        {
            Some(row) => row,
            None => {
                // No operation row means the transaction never got far enough to
                // name a file, so it cannot have modified one: abort it. This is
                // the PREPARING-with-no-capture case produced when a fault fires
                // before the pre-image is stored.
                let detail =
                    "no transaction_operation row; the transaction never recorded a target"
                        .to_string();
                if !dry_run {
                    storage::transition_durable(conn, txn_id, TxnState::Aborted, now_ns(), Some(&detail))?;
                }
                return Ok(ReconcileReport {
                    txn_id: txn_id.to_string(),
                    prior_state: row.state.as_str().to_string(),
                    disk_relation: "no-target".into(),
                    decision: "aborted_no_target".into(),
                    new_state: Some(TxnState::Aborted),
                    detail,
                });
            }
        };

        let prior = prior_hash.and_then(|h| Blake3Hash::from_hex(&h));
        let intended = intended_hash.and_then(|h| Blake3Hash::from_hex(&h));
        let relation = self.relation(&canonical_path, prior, intended)?;

        let (decision, new_state, detail) = match (&row.state, &relation) {
            // Never touched the file yet: safe to abort. A PREPARING row can
            // never have modified the file, because the state machine only
            // reaches APPLYING through PREPARED.
            (TxnState::Preparing, _) => (
                "aborted_untouched",
                Some(TxnState::Aborted),
                "transaction never reached PREPARED; the file was not modified".to_string(),
            ),
            (TxnState::Prepared, DiskRelation::MatchesPrior) => (
                "aborted",
                Some(TxnState::Aborted),
                "PREPARED but the file still matches its pre-image".to_string(),
            ),
            (TxnState::Prepared, _) => (
                "needs_review",
                Some(TxnState::RecoveryRequired),
                "PREPARED and the file no longer matches its pre-image".to_string(),
            ),
            (_, DiskRelation::MatchesIntended) => (
                "committed",
                Some(TxnState::Committed),
                "the file matches the intended result".to_string(),
            ),
            (_, DiskRelation::MatchesPrior) => (
                "aborted",
                Some(TxnState::Aborted),
                "the file matches its pre-image; the mutation did not land".to_string(),
            ),
            (_, DiskRelation::MatchesNeither) => (
                "needs_review",
                Some(TxnState::RecoveryRequired),
                "the file matches neither the pre-image nor the intended result; \
                 another writer may have changed it"
                    .to_string(),
            ),
        };

        // Persist the decision only when it actually moves the row. A row that
        // already sits at its decided state needs no transition: repeating
        // `recovery run` must be a no-op for it rather than an illegal self-edge,
        // and the state machine keeps rejecting a==b everywhere else.
        if !dry_run
            && let Some(state) = new_state
            && state != row.state
        {
            storage::transition_durable(conn, txn_id, state, now_ns(), Some(&detail))?;
        }

        Ok(ReconcileReport {
            txn_id: txn_id.to_string(),
            prior_state: format!("{:?}", row.state),
            disk_relation: format!("{relation:?}"),
            decision: decision.to_string(),
            new_state,
            detail,
        })
    }
}

/// One reconciliation decision.
#[derive(Debug, Clone)]
pub struct ReconcileReport {
    /// Transaction identity.
    pub txn_id: String,
    /// State on entry.
    pub prior_state: String,
    /// How the disk compared to the records.
    pub disk_relation: String,
    /// The decision taken.
    pub decision: String,
    /// The state it moved to, if any.
    pub new_state: Option<TxnState>,
    /// Human-readable explanation.
    pub detail: String,
}
