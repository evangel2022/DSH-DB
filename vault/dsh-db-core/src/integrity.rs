//! Vault-wide consistency checks used by `dsh-db integrity check` and by the
//! daemon's startup self-test.
//!
//! Every check is designed to *prove absence* of the failure it looks for. A
//! check that cannot prove anything reports `Unknown` rather than `Ok`, so a
//! partially readable vault never looks healthy.

use serde::{Deserialize, Serialize};

use crate::blob::{Blake3Hash, BlobStore};
use crate::error::Result;
use crate::manifest::ManifestStore;
use crate::storage;
use rusqlite::Connection;

/// The verdict for a single check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckVerdict {
    /// The check ran and found nothing wrong.
    Ok,
    /// The check ran and found a problem.
    Problem,
    /// The check could not establish a verdict.
    Unknown,
}

/// One named check result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    /// The check name.
    pub name: String,
    /// The verdict.
    pub verdict: CheckVerdict,
    /// Human-readable detail; empty when `Ok`.
    pub detail: String,
}

/// The full integrity report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrityReport {
    /// Every check that ran.
    pub checks: Vec<CheckResult>,
}

impl IntegrityReport {
    /// Whether every check returned `Ok`.
    pub fn all_ok(&self) -> bool {
        self.checks.iter().all(|c| c.verdict == CheckVerdict::Ok)
    }

    /// Count of checks by verdict.
    pub fn count(&self, verdict: CheckVerdict) -> usize {
        self.checks.iter().filter(|c| c.verdict == verdict).count()
    }
}

/// Run every integrity check against the vault.
pub fn check_all(conn: &Connection, blobs: &BlobStore, manifests: &ManifestStore) -> Result<IntegrityReport> {
    let mut checks = Vec::new();

    // 1. SQLite's own consistency.
    let quick: String = conn
        .query_row("PRAGMA quick_check", [], |row| row.get(0))
        .unwrap_or_else(|_| "unreadable".to_string());
    checks.push(CheckResult {
        name: "sqlite_quick_check".into(),
        verdict: if quick == "ok" { CheckVerdict::Ok } else { CheckVerdict::Problem },
        detail: quick,
    });

    // 2. Durability pragmas actually in force.
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .unwrap_or_default();
    let sync: i64 = conn
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .unwrap_or(-1);
    checks.push(CheckResult {
        name: "durability_pragmas".into(),
        verdict: if journal.eq_ignore_ascii_case("wal") && sync == 2 {
            CheckVerdict::Ok
        } else {
            CheckVerdict::Problem
        },
        detail: format!("journal_mode={journal} synchronous={sync} (want wal/2)"),
    });

    // 3. Every recorded blob exists and hashes to its recorded identity.
    let mut blob_stmt = conn.prepare("SELECT hash, byte_length FROM blob ORDER BY hash")?;
    let recorded: Vec<(String, i64)> = blob_stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut blob_problems = Vec::new();
    for (hex, length) in &recorded {
        let Some(hash) = Blake3Hash::from_hex(hex) else {
            blob_problems.push(format!("{hex}: malformed hash"));
            continue;
        };
        match blobs.verify(hash) {
            Ok(()) => {
                let actual = std::fs::metadata(blobs.path_for(hash))
                    .map(|m| m.len() as i64)
                    .unwrap_or(-1);
                if actual != *length {
                    blob_problems.push(format!("{hex}: recorded {length} bytes, found {actual}"));
                }
            }
            Err(e) => blob_problems.push(format!("{hex}: {e}")),
        }
    }
    checks.push(CheckResult {
        name: "blob_integrity".into(),
        verdict: if blob_problems.is_empty() {
            CheckVerdict::Ok
        } else {
            CheckVerdict::Problem
        },
        detail: format!(
            "{} blobs checked, {} problems: {}",
            recorded.len(),
            blob_problems.len(),
            blob_problems.join("; ")
        ),
    });

    // 4. Every present-state snapshot points at a blob that exists and verifies.
    let mut snap_stmt = conn.prepare(
        "SELECT snapshot_id, blob_hash FROM snapshot WHERE prior_state='present'",
    )?;
    let snapshots: Vec<(i64, Option<String>)> = snap_stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let mut snap_problems = Vec::new();
    for (id, hash) in &snapshots {
        match hash.as_deref().and_then(Blake3Hash::from_hex) {
            None => snap_problems.push(format!("snapshot {id}: missing or malformed blob hash")),
            Some(hash) => {
                if let Err(e) = blobs.verify(hash) {
                    snap_problems.push(format!("snapshot {id}: {e}"));
                }
                if manifests.exists(*id) {
                    if let Err(e) = manifests.read(*id).and_then(|m| manifests.verify_shape(&m)) {
                        snap_problems.push(format!("snapshot {id}: manifest {e}"));
                    }
                } else {
                    snap_problems.push(format!("snapshot {id}: manifest file missing"));
                }
            }
        }
    }
    checks.push(CheckResult {
        name: "snapshot_manifests".into(),
        verdict: if snap_problems.is_empty() {
            CheckVerdict::Ok
        } else {
            CheckVerdict::Problem
        },
        detail: format!(
            "{} present snapshots checked, {} problems: {}",
            snapshots.len(),
            snap_problems.len(),
            snap_problems.join("; ")
        ),
    });

    // 5. Unfinished transactions: informative, not a corruption unless present.
    let unfinished = storage::unfinished_transactions(conn)?;
    checks.push(CheckResult {
        name: "unfinished_transactions".into(),
        verdict: if unfinished.is_empty() {
            CheckVerdict::Ok
        } else {
            CheckVerdict::Problem
        },
        detail: format!(
            "{} unfinished: {}",
            unfinished.len(),
            unfinished
                .iter()
                .map(|t| format!("{}={}", t.txn_id, t.state.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    });

    // 6. Transaction/operation/snapshot referential agreement.
    let orphans: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM snapshot s
             LEFT JOIN \"transaction\" t ON t.txn_id = s.txn_id
             WHERE t.txn_id IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap_or(-1);
    checks.push(CheckResult {
        name: "snapshot_transaction_links".into(),
        verdict: if orphans == 0 { CheckVerdict::Ok } else { CheckVerdict::Problem },
        detail: format!("{orphans} snapshots without a transaction row"),
    });

    Ok(IntegrityReport { checks })
}
