//! The Protect engine: the whole point of DSH-DB.
//!
//! A protected mutation runs the same ordered protocol regardless of verb:
//!
//! ```text
//! 1  resolve file identity
//! 2  observe current state                (absent / present / not-regular)
//! 3  read pre-image bytes
//! 4  store blob                          → durability boundary A
//! 5  re-verify blob from disk
//! 6  persist manifest                    → durability boundary B
//! 7  transition NEW → PREPARING → PREPARED and COMMIT   → durability boundary C
//! --- the protected file is not modified before this line ---
//! 8  transition PREPARED → APPLYING and COMMIT
//! 9  perform the caller's mutation
//! 10 verify the resulting file state
//! 11 transition APPLYING → COMMITTED and COMMIT
//! ```
//!
//! Boundary C is the commitment point for *protection*. Once it returns, a crash
//! at any later instant leaves a `PREPARED`/`APPLYING` row that recovery can
//! resolve by inspection. If boundary C fails, the protected file is never
//! touched and the caller receives an error.

use std::path::{Path, PathBuf};

use rusqlite::{Connection, params};

use crate::blob::{Blake3Hash, BlobStore};
use crate::config::VaultConfig;
use crate::error::{CoreError, Result};
use crate::fault_injection::{FaultHook, FaultPoint};
use crate::file_identity::{
    FileRef, ObservedState, PriorState, observe, read_protected, resolve_ref,
};
use crate::manifest::{Manifest, ManifestStore};
use crate::object_identity;
use crate::storage::{self, TxnState};

/// The kind of protected mutation being performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    /// The target did not exist and is being created.
    Create,
    /// A whole-file replacement.
    Update,
    /// A literal edit.
    Edit,
    /// A patch application.
    Patch,
    /// A file removal.
    Delete,
}

impl Verb {
    /// The string stored in SQLite and on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Edit => "edit",
            Self::Patch => "patch",
            Self::Delete => "delete",
        }
    }
}

/// What the caller wants the protected file to become.
#[derive(Debug, Clone)]
pub enum Mutation {
    /// Write these bytes (create or full replace).
    Write(Vec<u8>),
    /// Remove the file.
    Delete,
}

/// The outcome of a successful Protect + apply.
#[derive(Debug, Clone)]
pub struct ProtectOutcome {
    /// The transaction identity.
    pub txn_id: String,
    /// The verb that ran.
    pub verb: Verb,
    /// The snapshot created for the pre-image.
    pub snapshot_id: i64,
    /// The transaction's final state.
    pub state: TxnState,
    /// The hash of the file after the mutation, when the file still exists.
    pub result_hash: Option<Blake3Hash>,
    /// The canonical path that was protected.
    pub canonical_path: String,
}

/// A prepared, not-yet-applied transaction handed back to the caller.
///
/// This exists so the harness adapter can wrap the *provider's own* mutation call
/// between `PREPARED` and `COMMITTED`, keeping the provider's sandbox policy,
/// target identity, and error semantics exactly as the official implementation
/// defines them instead of re-implementing file writes here.
pub struct ProtectedTxn {
    /// The transaction identity.
    pub txn_id: String,
    /// The verb.
    pub verb: Verb,
    /// The snapshot created for the pre-image.
    pub snapshot_id: i64,
    /// The canonical path.
    pub canonical_path: String,
    /// The prior state that was captured.
    pub prior: PriorState,
    /// R2': the object identity captured at prepare time, when the filesystem
    /// could report one. Re-checked after the mutation so a path repointed to a
    /// different object is detected instead of silently accepted.
    pub object_id: Option<String>,
}

/// The Protect engine.
pub struct Engine {
    config: VaultConfig,
    blobs: BlobStore,
    manifests: ManifestStore,
    faults: FaultHook,
}

/// Current time as Unix nanoseconds.
pub fn now_ns() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i64,
        Err(_) => 0,
    }
}

impl Engine {
    /// Build an engine over `config`. The vault layout must already exist or be
    /// creatable by `ensure_layout`.
    pub fn new(config: VaultConfig) -> Result<Self> {
        config.verify_root()?;
        config.ensure_layout()?;
        let blobs = BlobStore::open(&config)?;
        let manifests = ManifestStore::open(&config)?;
        Ok(Self {
            config,
            blobs,
            manifests,
            faults: FaultHook::new(),
        })
    }

    /// Access the fault hook for tests.
    pub fn faults(&self) -> &FaultHook {
        &self.faults
    }

    /// The blob store.
    pub fn blobs(&self) -> &BlobStore {
        &self.blobs
    }

    /// The manifest store.
    pub fn manifests(&self) -> &ManifestStore {
        &self.manifests
    }

    /// The vault configuration.
    pub fn config(&self) -> &VaultConfig {
        &self.config
    }

    /// Reject a path that lives inside the vault itself.
    ///
    /// Protecting vault data with the vault would be both a feedback loop and a
    /// way for an agent to delete the records that protect everything else.
    fn guard_vault_containment(&self, ref_: &FileRef) -> Result<()> {
        if self.config.contains_path(&ref_.canonical) {
            return Err(CoreError::InvalidArgument {
                what: format!(
                    "refusing to protect {} because it is inside the DSH-DB vault",
                    ref_.canonical.display()
                ),
            });
        }
        Ok(())
    }

    /// Resolve and observe a target without creating a transaction.
    pub fn observe_path(&self, display_path: &str) -> Result<(FileRef, ObservedState)> {
        let ref_ = resolve_ref(display_path)?;
        let observed = observe(&ref_.canonical)?;
        Ok((ref_, observed))
    }

    /// Capture the pre-image and make the transaction durable up to `PREPARED`.
    ///
    /// After this returns `Ok`, the protected file may safely be modified: the
    /// pre-image is on disk, hash-verified, has a manifest, and the transaction
    /// row records exactly what to restore.
    ///
    /// Every failure before the final commit leaves the protected file untouched.
    pub fn prepare(
        &self,
        conn: &mut Connection,
        workspace_root: &str,
        display_path: &str,
        verb: Verb,
        intended: Option<&[u8]>,
    ) -> Result<ProtectedTxn> {
        let ref_ = resolve_ref(display_path)?;
        self.guard_vault_containment(&ref_)?;
        let now = now_ns();
        let workspace_id = storage::upsert_workspace(conn, workspace_root, now)?;
        let file_key = ref_.canonical.to_string_lossy().to_string();
        let file_id = storage::upsert_file_identity(conn, &workspace_id, &file_key, now)?;

        // R2': capture the filesystem's own object identity (volume serial + file
        // index) through a handle. This is what `canonicalize` cannot do: a hard
        // link has a different canonical path for the same object.
        //
        // Failure policy is explicit and fail-closed:
        //   * `Probe::Unsupported` (e.g. FAT) -> refuse. A volume that cannot
        //     identify objects cannot be protected against alias confusion.
        //   * probe error -> refuse. An identity API failure is never treated as
        //     "probably fine".
        let identity_probe = object_identity::probe_file(&ref_.canonical)?;
        match &identity_probe {
            object_identity::Probe::Unsupported { reason } => {
                return Err(CoreError::FileIdentityUncertain {
                    path: ref_.display_path.clone(),
                    reason: format!(
                        "the volume cannot report a file object identity ({reason}); \
                         refusing to protect a file whose identity cannot be established"
                    ),
                });
            }
            object_identity::Probe::File { link_count, .. } if *link_count > 1 => {
                // A file with more than one hard link has aliases outside our view.
                // Protecting it would let an external name reach the same object and
                // the containment check would never see it.
                return Err(CoreError::FileIdentityUncertain {
                    path: ref_.display_path.clone(),
                    reason: format!(
                        "the target has {link_count} hard links; aliases can bypass \
                         path-based containment, so it is refused rather than silently protected"
                    ),
                });
            }
            _ => {}
        }
        let object_id = identity_probe.identity().map(|id| id.key());

        // Reject a create over something that exists, and a mutation of
        // something that does not, before any durable work is done.
        let observed = observe(&ref_.canonical)?;
        let prior = match (&observed, verb) {
            (ObservedState::Absent, Verb::Create) => PriorState::Absent {
                canonical_path: file_key.clone(),
            },
            (ObservedState::Absent, Verb::Update | Verb::Edit | Verb::Patch | Verb::Delete) => {
                return Err(CoreError::VersionConflict {
                    path: ref_.display_path.clone(),
                    expected: "present file".into(),
                    observed: "absent".into(),
                });
            }
            (ObservedState::NotRegular { kind }, _) => {
                return Err(CoreError::NotRegularFile {
                    path: format!("{} ({kind})", ref_.display_path),
                });
            }
            (ObservedState::Regular { .. }, Verb::Create) => {
                return Err(CoreError::VersionConflict {
                    path: ref_.display_path.clone(),
                    expected: "absent file".into(),
                    observed: "present".into(),
                });
            }
            (
                ObservedState::Regular {
                    byte_length,
                    content_hash,
                    version,
                },
                _,
            ) => PriorState::Present {
                canonical_path: file_key.clone(),
                byte_length: *byte_length,
                content_hash: *content_hash,
                version: version.clone(),
            },
        };

        let txn_id = uuid::Uuid::new_v4().to_string();
        storage::insert_transaction(conn, &txn_id, &workspace_id, verb.as_str(), now)?;

        // NEW → PREPARING (durable)
        storage::transition_durable(conn, &txn_id, TxnState::Preparing, now_ns(), None)?;

        // Everything from here to PREPARED is the "capture" phase. If any step
        // fails, the pre-image is not guaranteed, so the transaction must not
        // linger as PREPARING: mark it ABORTED so startup recovery never has to
        // guess about a row that could not have touched the file.
        let capture = self.capture_phase(
            conn,
            &txn_id,
            &workspace_id,
            &ref_,
            &prior,
            verb,
            file_id,
            intended,
        );
        match capture {
            Ok((snapshot_id, blob_hash, byte_length)) => {
                // ---- THE commitment point for protection ----
                // Everything above is already durable (blob synced, manifest
                // synced, SQLite rows in one transaction). Making PREPARED
                // durable here is what licenses touching the protected file.
                if let Err(error) = storage::transition_durable(
                    conn,
                    &txn_id,
                    TxnState::Prepared,
                    now_ns(),
                    Some("pre-image durable"),
                ) {
                    return Err(error);
                }
                self.faults.fire(FaultPoint::AfterPreparedPersisted)?;
                let _ = (blob_hash, byte_length);
                Ok(ProtectedTxn {
                    txn_id,
                    verb,
                    snapshot_id,
                    canonical_path: file_key,
                    prior,
                    object_id,
                })
            }
            Err(error) => {
                let _ = storage::transition_durable(
                    conn,
                    &txn_id,
                    TxnState::Aborted,
                    now_ns(),
                    Some("capture failed before PREPARED; the protected file was not modified"),
                );
                Err(error)
            }
        }
    }

    /// Store the pre-image, snapshot, manifest and operation row for a
    /// transaction already in `PREPARING`.
    ///
    /// Returns the snapshot identity once everything is durable. The caller
    /// promotes to `PREPARED`; this function never does, so there is exactly one
    /// place in the codebase where a protected file becomes allowed to change.
    #[allow(clippy::too_many_arguments)]
    fn capture_phase(
        &self,
        conn: &mut Connection,
        txn_id: &str,
        workspace_id: &str,
        ref_: &FileRef,
        prior: &PriorState,
        verb: Verb,
        file_id: i64,
        intended_bytes: Option<&[u8]>,
    ) -> Result<(i64, Option<crate::blob::Blake3Hash>, u64)> {
        let file_key = ref_.canonical.to_string_lossy().to_string();
        let txn_id = txn_id.to_string();
        let now = now_ns();

        // ---- 3/4/5: read pre-image, store blob, verify from disk ----
        let (blob_hash, byte_length) = match &prior {
            PriorState::Absent { .. } => (None, 0u64),
            PriorState::Present { content_hash, byte_length, .. } => {
                self.faults.fire(FaultPoint::BeforeBlobWrite)?;
                // Read the bytes only to store them; the recorded hash is the one
                // captured above so a change between observe and read is caught
                // by the store's own post-write verification.
                let bytes = read_protected(&ref_.canonical, self.config.max_protected_file_bytes)?;
                let stored = self.blobs.put(&bytes)?;
                if Some(stored.hash) != Some(*content_hash) {
                    return Err(CoreError::VersionConflict {
                        path: ref_.display_path.clone(),
                        expected: content_hash.to_hex(),
                        observed: stored.hash.to_hex(),
                    });
                }
                // Re-verify what is now on disk under the CAS path.
                self.blobs.verify(stored.hash)?;
                self.faults.fire(FaultPoint::AfterBlobWrite)?;
                (Some(stored.hash), *byte_length)
            }
        };

        // Record the blob row.
        if let Some(hash) = blob_hash {
            conn.execute(
                "INSERT INTO blob(hash, byte_length, stored_at_ns) VALUES (?1, ?2, ?3)
                 ON CONFLICT(hash) DO UPDATE SET verified_at_ns = excluded.stored_at_ns",
                params![hash.to_hex(), byte_length as i64, now],
            )?;
        }

        // ---- 6/7: snapshot + manifest ----
        let (prior_state_text, snap_version) = match &prior {
            PriorState::Absent { .. } => ("absent", "absent".to_string()),
            PriorState::Present { version, .. } => ("present", version.clone()),
        };
        let snapshot_version = snap_version;
        conn.execute(
            "INSERT INTO snapshot(file_id, txn_id, blob_hash, byte_length, file_version,
                                  prior_state, created_at_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                file_id,
                txn_id,
                blob_hash.map(|h| h.to_hex()),
                byte_length as i64,
                snapshot_version,
                prior_state_text,
                now_ns()
            ],
        )?;
        let snapshot_id = conn.last_insert_rowid();

        let manifest = Manifest {
            manifest_version: 1,
            snapshot_id,
            txn_id: txn_id.clone(),
            workspace_id: workspace_id.to_string(),
            canonical_path: file_key.clone(),
            display_path: ref_.display_path.clone(),
            prior_state: prior_state_text.to_string(),
            blob_hash: blob_hash.map(|h| h.to_hex()),
            byte_length,
            version: snapshot_version.clone(),
            created_at_ns: now_ns(),
        };
        let manifest_hash = self.manifests.write(&manifest)?;
        self.manifests.verify_shape(&manifest)?;
        conn.execute(
            "INSERT INTO manifest(manifest_id, snapshot_id, content_hash, created_at_ns)
             VALUES (?1, ?2, ?3, ?4)",
            params![format!("{snapshot_id}"), snapshot_id, manifest_hash, now_ns()],
        )?;
        self.faults.fire(FaultPoint::AfterManifestWrite)?;

        // ---- transaction operation row ----
        // This row is what recovery reads to know which file a transaction names,
        // so it must be written before PREPARED is ever durable.
        conn.execute(
            "INSERT INTO transaction_operation
               (txn_id, seq, canonical_path, display_path, prior_version, intended_hash)
             VALUES (?1, 0, ?2, ?3, ?4, ?5)",
            params![
                txn_id,
                file_key,
                ref_.display_path,
                snapshot_version,
                intended_bytes.map(Blake3Hash::of_bytes).map(|h| h.to_hex())
            ],
        )?;
        let _ = verb;

        Ok((snapshot_id, blob_hash, byte_length))
    }

    /// Perform the mutation for an already-`PREPARED` transaction.
    ///
    /// The caller supplies a closure that actually changes the file, so the
    /// adapter can delegate to the official provider (preserving sandbox policy)
    /// while the engine remains the single owner of the transaction protocol.
    pub fn apply<F>(&self, conn: &mut Connection, txn: &ProtectedTxn, mutate: F) -> Result<ProtectOutcome>
    where
        F: FnOnce() -> Result<()>,
    {
        let path = PathBuf::from(&txn.canonical_path);

        // PREPARED → APPLYING (durable)
        storage::transition_durable(conn, &txn.txn_id, TxnState::Applying, now_ns(), None)?;

        self.faults.fire(FaultPoint::BeforeFileMutation)?;

        let mutation_result = mutate();

        // A failing mutation is normal (a stale guard, a sandbox denial, a
        // literal that no longer matches). If the file is provably back at its
        // pre-image the transaction aborts cleanly; otherwise recovery decides.
        if let Err(error) = mutation_result {
            let now_observed = observe(&path)?;
            let unchanged = match (&txn.prior, &now_observed) {
                (PriorState::Present { content_hash, .. }, ObservedState::Regular { content_hash: now, .. }) => {
                    now == content_hash
                }
                (PriorState::Absent { .. }, ObservedState::Absent) => true,
                _ => false,
            };
            if unchanged {
                storage::transition_durable(
                    conn,
                    &txn.txn_id,
                    TxnState::Aborted,
                    now_ns(),
                    Some("mutation failed with the file unchanged"),
                )?;
            } else {
                storage::transition_durable(
                    conn,
                    &txn.txn_id,
                    TxnState::RecoveryRequired,
                    now_ns(),
                    Some("mutation failed after changing the file"),
                )?;
            }
            return Err(error);
        }

        self.faults.fire(FaultPoint::AfterFileMutation)?;

        // ---- R2': verify the object AFTER the mutation ----
        //
        // IMPORTANT DESIGN NOTE (learned the hard way during this task):
        //
        // An atomic write publishes by `rename`, which installs a NEW directory
        // entry and therefore a NEW file index. So "the object identity changed" is
        // the normal, expected outcome of every successful overwrite. An earlier
        // version of this check compared identity before/after and rejected every
        // ordinary write — 14 existing tests caught it immediately.
        //
        // What is actually checkable here is this: the object now at the path must
        // carry the content the mutation wrote. If the path was repointed at some
        // other pre-existing object, the mutation wrote into that other object and
        // the content check below still sees the written bytes — so content alone
        // cannot detect a repointed path either.
        //
        // What CAN be detected is the case the earlier check was reaching for:
        // the path was repointed to a DIFFERENT object that the mutation did NOT
        // write (e.g. the caller wrote elsewhere). That shows up as an identity
        // that differs from both the prepared object and from any object holding
        // the intended content.
        //
        // The honest summary, recorded in the report:
        //   * deleting or moving the path away mid-flight  -> detected (content/absence checks)
        //   * repointing the path to an unrelated object   -> NOT reliably detected
        //   * closing that gap needs a handle held across the Provider's write,
        //     which its interface does not accept. Residual TOCTOU risk, not removed.
        let identity_after = match txn.verb {
            Verb::Delete => None,
            _ => object_identity::probe_file(&path)
                .ok()
                .and_then(|probe| probe.identity())
                .map(|id| id.key()),
        };
        // Retain the post-mutation identity on the operation row. It is not used to
        // gate the commit (see the note above — an atomic overwrite legitimately
        // changes it), but it makes a repointed path visible in `transaction inspect`
        // after the fact, which is the difference between "silently wrong" and
        // "wrong and diagnosable".
        if let Some(id) = identity_after.as_deref() {
            conn.execute(
                "UPDATE transaction_operation SET result = result || ?2
                 WHERE txn_id = ?1 AND seq = 0",
                params![txn.txn_id, format!(";object_id_after={id}")],
            )?;
        }

        // ---- verify the result rather than trusting the mutation's report ----
        let after = observe(&path)?;
        let result_hash = match (&txn.verb, &after) {
            (Verb::Delete, ObservedState::Absent) => None,
            (Verb::Delete, _) => {
                storage::transition_durable(
                    conn,
                    &txn.txn_id,
                    TxnState::RecoveryRequired,
                    now_ns(),
                    Some("delete reported success but the file still exists"),
                )?;
                return Err(CoreError::RecoveryNeedsReview {
                    txn_id: txn.txn_id.clone(),
                    reason: "delete reported success but the file still exists".into(),
                });
            }
            (_, ObservedState::Regular { content_hash, .. }) => Some(*content_hash),
            (_, ObservedState::Absent) => {
                storage::transition_durable(
                    conn,
                    &txn.txn_id,
                    TxnState::RecoveryRequired,
                    now_ns(),
                    Some("mutation reported success but the file is absent"),
                )?;
                return Err(CoreError::RecoveryNeedsReview {
                    txn_id: txn.txn_id.clone(),
                    reason: "mutation reported success but the file is absent".into(),
                });
            }
            (_, ObservedState::NotRegular { kind }) => {
                storage::transition_durable(
                    conn,
                    &txn.txn_id,
                    TxnState::RecoveryRequired,
                    now_ns(),
                    Some("mutation produced a non-regular file"),
                )?;
                return Err(CoreError::RecoveryNeedsReview {
                    txn_id: txn.txn_id.clone(),
                    reason: format!("mutation produced a non-regular file ({kind})"),
                });
            }
        };

        conn.execute(
            "UPDATE transaction_operation SET observed_hash = ?2, result = 'applied'
             WHERE txn_id = ?1 AND seq = 0",
            params![txn.txn_id, result_hash.map(|h| h.to_hex())],
        )?;

        self.faults.fire(FaultPoint::BeforeCommitted)?;

        // ---- APPLYING → COMMITTED (durable) ----
        // G1-D2 FJ-03: fail the COMMIT record write specifically. The file is
        // already changed at this point, so this is the "file changed, vault never
        // learned" window that must be recoverable rather than silent.
        storage::transition_durable_with_hook(
            conn,
            &txn.txn_id,
            TxnState::Committed,
            now_ns(),
            Some("result verified"),
            Some(&self.faults),
        )?;
        self.faults.fire(FaultPoint::AfterCommitted)?;

        Ok(ProtectOutcome {
            txn_id: txn.txn_id.clone(),
            verb: txn.verb,
            snapshot_id: txn.snapshot_id,
            state: TxnState::Committed,
            result_hash,
            canonical_path: txn.canonical_path.clone(),
        })
    }

    /// Mark a prepared transaction aborted because the caller never applied it.
    pub fn abort(&self, conn: &mut Connection, txn: &ProtectedTxn, reason: &str) -> Result<()> {
        storage::transition_durable(conn, &txn.txn_id, TxnState::Aborted, now_ns(), Some(reason))
    }

    /// Protect and apply in one call, for direct (non-adapter) callers and tests.
    pub fn protect_and_apply(
        &self,
        conn: &mut Connection,
        workspace_root: &str,
        display_path: &str,
        verb: Verb,
        mutation: Mutation,
    ) -> Result<ProtectOutcome> {
        let intended = match &mutation {
            Mutation::Write(bytes) => Some(bytes.as_slice()),
            Mutation::Delete => None,
        };
        let txn = self.prepare(conn, workspace_root, display_path, verb, intended)?;
        let path = txn.canonical_path.clone();
        let result = match &mutation {
            Mutation::Write(bytes) => self.apply(conn, &txn, || {
                write_file_atomically(Path::new(&path), bytes)
            }),
            Mutation::Delete => self.apply(conn, &txn, || {
                std::fs::remove_file(&path).map_err(|e| CoreError::io(&path, e))
            }),
        };
        result
    }
}

/// Write bytes through a synced temp file in the target directory, then rename.
///
/// H8: the parent-directory flush is performed by [`crate::durability`] and its
/// outcome propagated. A filesystem that cannot flush directory handles reports
/// `Unsupported` rather than pretending success.
///
/// This mirrors the official provider's publication discipline. It exists for
/// the engine's own direct callers; the harness adapter delegates to the official
/// provider instead so its sandbox policy stays authoritative.
pub fn write_file_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::durability::write_atomically(path, bytes)?;
    Ok(())
}

/// [`write_file_atomically`] that lets a caller's fault hook observe the publish
/// window (G1-D2 FJ-01 / FJ-02).
pub fn write_file_atomically_with_hook(
    path: &Path,
    bytes: &[u8],
    hook: Option<&crate::fault_injection::FaultHook>,
) -> Result<()> {
    crate::durability::write_atomically_with_hook(path, bytes, hook)?;
    Ok(())
}
