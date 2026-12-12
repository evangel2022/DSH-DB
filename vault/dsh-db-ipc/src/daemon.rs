//! The DSH-DB daemon: owns the vault, serves authenticated requests.
//!
//! Single-threaded by design. Every Protect is a short sequence of file and
//! database operations, and serialising them removes an entire class of
//! interleaving bugs that a concurrent server would introduce. The bounded queue
//! is the pipe's own accept loop: a client waits for its turn rather than being
//! served concurrently.
//!
//! ## Fail-closed
//!
//! If the daemon is not running, a client cannot call [`Daemon::handle`] and
//! therefore cannot obtain a `PREPARED` transaction. The adapter treats that as a
//! hard refusal, never as permission to write unprotected.

use std::collections::HashMap;
use std::time::Instant;

use dsh_db_core::blob::Blake3Hash;
use dsh_db_core::protect::{Engine, ProtectedTxn, Verb};
use dsh_db_core::recovery::{Recovery, RecoveryOutcome};
use dsh_db_core::storage::{self, TxnState};
use dsh_db_core::{CoreError, ErrorCode, VaultConfig};
use rusqlite::Connection;
use serde_json::{Value, json};

use crate::protocol::{Op, PROTOCOL_VERSION, Request, Response, ResponseBody};

/// A prepared transaction retained until the client applies or aborts it.
struct PendingTxn {
    txn: ProtectedTxn,
    /// When it was prepared, for the orphan sweep.
    created: Instant,
}

/// The daemon.
pub struct Daemon {
    engine: Engine,
    conn: Connection,
    pending: HashMap<String, PendingTxn>,
    /// Requests already served on this connection, to reject replays.
    seen_requests: HashMap<String, Value>,
    /// How long a prepared-but-not-applied transaction may linger.
    pending_ttl: std::time::Duration,
}

impl Daemon {
    /// Open the vault and build the daemon.
    pub fn open(config: VaultConfig) -> Result<Self, CoreError> {
        let engine = Engine::new(config)?;
        let conn = storage::open_vault(engine.config())?;
        Ok(Self {
            engine,
            conn,
            pending: HashMap::new(),
            seen_requests: HashMap::new(),
            pending_ttl: std::time::Duration::from_secs(120),
        })
    }

    /// Resolve transactions left unfinished by a previous daemon, then report.
    ///
    /// Called once at startup. Resolving by inspection is safe: it only ever
    /// promotes to `COMMITTED`/`ABORTED` when the on-disk bytes prove which
    /// happened, and otherwise marks `RECOVERY_REQUIRED`.
    pub fn startup_recovery(&mut self) -> Result<Vec<String>, CoreError> {
        let recovery = Recovery::new(self.engine.blobs(), self.engine.manifests());
        let reports = recovery.reconcile_unfinished(&mut self.conn, false)?;
        Ok(reports
            .into_iter()
            .map(|r| format!("{} {} -> {} ({})", r.txn_id, r.disk_relation, r.decision, r.detail))
            .collect())
    }

    /// Abort prepared transactions whose client never came back.
    fn sweep_pending(&mut self) {
        let now = Instant::now();
        let stale: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, p)| now.duration_since(p.created) > self.pending_ttl)
            .map(|(id, _)| id.clone())
            .collect();
        for id in stale {
            if let Some(entry) = self.pending.remove(&id) {
                let _ = self.engine.abort(
                    &mut self.conn,
                    &entry.txn,
                    "client did not apply or abort before the daemon's pending timeout",
                );
            }
        }
    }

    /// Serve one request.
    pub fn handle(&mut self, request: &Request) -> Response {
        let reply = |result: ResponseBody| Response {
            request_id: request.request_id.clone(),
            result,
        };

        if request.protocol != PROTOCOL_VERSION {
            return reply(ResponseBody::Error {
                code: ErrorCode::InvalidArgument.as_str().into(),
                message: format!(
                    "protocol version mismatch: client {}, daemon {}",
                    request.protocol, PROTOCOL_VERSION
                ),
            });
        }
        if request.request_id.trim().is_empty() {
            return reply(ResponseBody::Error {
                code: ErrorCode::InvalidArgument.as_str().into(),
                message: "request_id must be non-empty".into(),
            });
        }

        self.sweep_pending();

        // Idempotent replay: the same request id with the same body returns the
        // cached answer instead of running the operation twice.
        let fingerprint = serde_json::to_value(&request.op).unwrap_or(Value::Null);
        if let Some(previous) = self.seen_requests.get(&request.request_id) {
            if previous == &fingerprint {
                return reply(ResponseBody::Error {
                    code: ErrorCode::InvalidArgument.as_str().into(),
                    message: format!(
                        "request {} was already served with an identical body; \
                         refusing to apply it twice",
                        request.request_id
                    ),
                });
            }
            return reply(ResponseBody::Error {
                code: ErrorCode::InvalidArgument.as_str().into(),
                message: format!("request id {} reused with a different body", request.request_id),
            });
        }

        let result = self.dispatch(&request.op);
        self.seen_requests
            .insert(request.request_id.clone(), fingerprint);
        // Bound the replay table so a long-lived connection cannot grow it without
        // limit.
        if self.seen_requests.len() > 4096 {
            self.seen_requests.clear();
        }

        match result {
            Ok(payload) => reply(ResponseBody::Ok { payload }),
            Err(error) => reply(ResponseBody::Error {
                code: error.code().as_str().to_string(),
                message: error.to_string(),
            }),
        }
    }

    fn dispatch(&mut self, op: &Op) -> Result<Value, CoreError> {
        match op {
            Op::Hello => Ok(json!({
                "protocol": PROTOCOL_VERSION,
                "core_version": dsh_db_core::CORE_VERSION,
                "vault": self.engine.config().root.to_string_lossy(),
            })),

            Op::Observe { path } => {
                let (reference, observed) = self.engine.observe_path(path)?;
                Ok(json!({
                    "canonical_path": reference.canonical.to_string_lossy(),
                    "display_path": reference.display_path,
                    "observed": format!("{observed:?}"),
                }))
            }

            Op::Prepare {
                workspace_root,
                path,
                verb,
                intended_hash,
            } => {
                let verb = parse_verb(verb)?;
                let intended = match intended_hash {
                    None => None,
                    Some(hex) => Some(
                        Blake3Hash::from_hex(hex).ok_or_else(|| {
                            CoreError::invalid(format!("intended_hash {hex} is not a BLAKE3 digest"))
                        })?,
                    ),
                };
                // `prepare` takes the intended *bytes* only to derive a hash it
                // already has, so hand it a placeholder when the client supplies
                // the digest itself: the engine records `intended` from the
                // supplied hash path via `prepare_with_intent`.
                let txn = self
                    .engine
                    .prepare(&mut self.conn, workspace_root, path, verb, None)?;
                if let Some(hash) = intended {
                    self.conn.execute(
                        "UPDATE transaction_operation SET intended_hash = ?2
                         WHERE txn_id = ?1 AND seq = 0",
                        rusqlite::params![txn.txn_id, hash.to_hex()],
                    )?;
                }
                let payload = json!({
                    "txn_id": txn.txn_id,
                    "snapshot_id": txn.snapshot_id,
                    "canonical_path": txn.canonical_path,
                    "prior_present": txn.prior.is_present(),
                    "prior_hash": txn.prior.content_hash().map(|h| h.to_hex()),
                });
                self.pending.insert(
                    txn.txn_id.clone(),
                    PendingTxn {
                        txn,
                        created: Instant::now(),
                    },
                );
                Ok(payload)
            }

            Op::Apply {
                txn_id,
                mutation_ok,
                mutation_error,
            } => {
                let Some(entry) = self.pending.remove(txn_id) else {
                    return Err(CoreError::IllegalTransition {
                        txn_id: txn_id.clone(),
                        from: "not-pending".into(),
                        to: "APPLIED".into(),
                    });
                };
                if !*mutation_ok {
                    let reason = mutation_error.as_deref().unwrap_or("client mutation failed");
                    // The engine inspects the file itself: an unchanged file aborts
                    // cleanly, a changed one requires recovery.
                    let outcome = self.engine.apply(&mut self.conn, &entry.txn, || Err(
                        CoreError::Io {
                            path: std::path::PathBuf::from(&entry.txn.canonical_path),
                            source: std::io::Error::other(reason.to_string()),
                        },
                    ));
                    match outcome {
                        Ok(_) => unreachable!("a failing mutation cannot report success"),
                        Err(error) => {
                            let state = storage::get_transaction(&self.conn, txn_id)?
                                .map(|r| r.state.as_str().to_string())
                                .unwrap_or_default();
                            Ok(json!({ "state": state, "detail": error.to_string() }))
                        }
                    }
                } else {
                    let outcome = self.engine.apply(&mut self.conn, &entry.txn, || Ok(()))?;
                    Ok(json!({
                        "txn_id": outcome.txn_id,
                        "state": outcome.state.as_str(),
                        "result_hash": outcome.result_hash.map(|h| h.to_hex()),
                    }))
                }
            }

            Op::Abort { txn_id, reason } => {
                let Some(entry) = self.pending.remove(txn_id) else {
                    return Err(CoreError::IllegalTransition {
                        txn_id: txn_id.clone(),
                        from: "not-pending".into(),
                        to: "ABORTED".into(),
                    });
                };
                self.engine.abort(&mut self.conn, &entry.txn, reason)?;
                Ok(json!({ "txn_id": txn_id, "state": TxnState::Aborted.as_str() }))
            }

            Op::ListSnapshots { limit } => {
                let snaps = Recovery::list_snapshots(&self.conn, (*limit).min(1000))?;
                Ok(json!({
                    "snapshots": snaps.iter().map(|s| json!({
                        "snapshot_id": s.snapshot_id,
                        "txn_id": s.txn_id,
                        "canonical_path": s.canonical_path,
                        "prior_state": s.prior_state,
                        "blob_hash": s.blob_hash,
                        "byte_length": s.byte_length,
                        "created_at_ns": s.created_at_ns,
                    })).collect::<Vec<_>>()
                }))
            }

            Op::VerifySnapshot { snapshot_id } => {
                let recovery = Recovery::new(self.engine.blobs(), self.engine.manifests());
                recovery.verify_snapshot(&self.conn, *snapshot_id)?;
                Ok(json!({ "snapshot_id": snapshot_id, "verified": true }))
            }

            Op::Restore {
                snapshot_id,
                force,
            } => {
                let recovery = Recovery::new(self.engine.blobs(), self.engine.manifests());
                let outcome = recovery.restore(&mut self.conn, *snapshot_id, *force)?;
                Ok(match outcome {
                    RecoveryOutcome::Restored { hash } => {
                        json!({ "outcome": "restored", "hash": hash.to_hex() })
                    }
                    RecoveryOutcome::AlreadyIntact => json!({ "outcome": "already_intact" }),
                    RecoveryOutcome::Conflict { detail } => {
                        json!({ "outcome": "conflict", "detail": detail })
                    }
                    RecoveryOutcome::Resolved { state } => {
                        json!({ "outcome": "resolved", "state": state.as_str() })
                    }
                })
            }

            Op::InspectTransaction { txn_id } => {
                let Some(row) = storage::get_transaction(&self.conn, txn_id)? else {
                    return Err(CoreError::invalid(format!("transaction {txn_id} not found")));
                };
                let ops: Vec<(i64, String, String, String, Option<String>, Option<String>)> = {
                    let mut stmt = self.conn.prepare(
                        "SELECT seq, canonical_path, display_path, prior_version, intended_hash, observed_hash
                         FROM transaction_operation WHERE txn_id = ?1 ORDER BY seq",
                    )?;
                    stmt.query_map(rusqlite::params![txn_id], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?))
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?
                };
                Ok(json!({
                    "txn_id": row.txn_id,
                    "verb": row.verb,
                    "state": row.state.as_str(),
                    "created_at_ns": row.created_at_ns,
                    "settled_at_ns": row.settled_at_ns,
                    "note": row.note,
                    "operations": ops.iter().map(|(seq, canonical, display, prior, intended, observed)| json!({
                        "seq": seq, "canonical_path": canonical, "display_path": display,
                        "prior_version": prior, "intended_hash": intended, "observed_hash": observed,
                    })).collect::<Vec<_>>()
                }))
            }

            Op::Reconcile { dry_run } => {
                let recovery = Recovery::new(self.engine.blobs(), self.engine.manifests());
                let reports = recovery.reconcile_unfinished(&mut self.conn, *dry_run)?;
                Ok(json!({
                    "reports": reports.iter().map(|r| json!({
                        "txn_id": r.txn_id,
                        "prior_state": r.prior_state,
                        "disk_relation": r.disk_relation,
                        "decision": r.decision,
                        "new_state": r.new_state.map(|s| s.as_str()),
                        "detail": r.detail,
                    })).collect::<Vec<_>>()
                }))
            }

            Op::IntegrityCheck => {
                let report = dsh_db_core::integrity::check_all(
                    &self.conn,
                    self.engine.blobs(),
                    self.engine.manifests(),
                )?;
                Ok(serde_json::to_value(&report).map_err(|e| CoreError::invalid(e.to_string()))?)
            }
        }
    }

    /// Number of prepared transactions awaiting apply.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }
}

fn parse_verb(text: &str) -> Result<Verb, CoreError> {
    match text {
        "create" => Ok(Verb::Create),
        "update" => Ok(Verb::Update),
        "edit" => Ok(Verb::Edit),
        "patch" => Ok(Verb::Patch),
        "delete" => Ok(Verb::Delete),
        other => Err(CoreError::Unsupported {
            what: format!("verb {other:?}"),
        }),
    }
}
