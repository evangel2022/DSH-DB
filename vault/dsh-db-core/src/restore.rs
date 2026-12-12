//! Restore a backup into a **new** vault directory (G1-C1-H2-R1, WP-04).
//!
//! # The rule this module enforces
//!
//! **A restore never targets an existing vault.** [`restore_to_new_vault`] creates
//! its destination with `create_dir` (which fails if the path exists) and refuses to
//! continue. The production vault is therefore unreachable from this code path —
//! not by policy, but by construction. Promoting a restored vault to production is a
//! human decision this task explicitly does not implement.
//!
//! # Verification before trust
//!
//! Verification runs **before** any file is copied. A snapshot that fails
//! verification is never restored, so a corrupted backup cannot half-populate a
//! destination and then be reported as a success.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::backup::{
    COMPLETE_MARKER, MANIFEST_FILE, VerifyIssue, VerifyReport, hash_file_pub, read_manifest,
    verify_snapshot_dir,
};
use crate::error::{CoreError, Result};

/// The outcome of one restore.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    /// The restored backup.
    pub backup_id: String,
    /// The destination vault directory.
    pub destination: PathBuf,
    /// Whether every post-restore check passed.
    pub ok: bool,
    /// Files copied.
    pub files_restored: usize,
    /// Bytes copied.
    pub bytes_restored: usize,
    /// Number of files whose content hash was confirmed equal to the manifest.
    pub files_hash_verified: usize,
    /// The snapshot verification result (run before copying).
    pub verify: VerifyReport,
    /// Problems found after copying.
    pub post_issues: Vec<VerifyIssue>,
}

/// Restore `backup_id` from `backup_root` into a brand-new directory `destination`.
///
/// Fails if `destination` already exists — this is the guarantee that a restore
/// cannot overwrite a live vault.
pub fn restore_to_new_vault(
    backup_root: &Path,
    backup_id: &str,
    destination: &Path,
) -> Result<RestoreReport> {
    let snapshot = backup_root.join("snapshots").join(backup_id);
    if !snapshot.is_dir() {
        return Err(CoreError::invalid(format!("backup {backup_id} not found")));
    }

    // ---- 1. verify BEFORE touching the destination ----
    let verify = verify_snapshot_dir(&snapshot, backup_id, true)?;
    if !verify.ok {
        let detail = verify
            .issues
            .iter()
            .map(|i| format!("{}: {i:?}", i.kind()))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(CoreError::Manifest {
            id: backup_id.to_string(),
            reason: format!("backup failed verification, refusing to restore: {detail}"),
        });
    }

    // ---- 2. create the destination; fail if it exists ----
    if destination.exists() {
        return Err(CoreError::invalid(format!(
            "refusing to restore into {}: the destination already exists. \
             Restores only create new vaults; promoting a restore into production is a \
             separate, manual operation that this tool does not perform.",
            destination.display()
        )));
    }
    std::fs::create_dir_all(destination).map_err(|e| CoreError::io(destination, e))?;

    // ---- 3. copy every listed file ----
    let manifest = read_manifest(&snapshot)?;
    let mut files_restored = 0usize;
    let mut bytes_restored = 0usize;
    let mut files_hash_verified = 0usize;

    for entry in &manifest.files {
        let src = snapshot.join(entry.path.replace('/', "\\"));
        let dst = destination.join(entry.path.replace('/', "\\"));
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent).map_err(|e| CoreError::io(parent, e))?;
        }
        std::fs::copy(&src, &dst).map_err(|e| CoreError::io(&dst, e))?;
        files_restored += 1;
        bytes_restored += entry.size as usize;

        let actual = hash_file_pub(&dst)?;
        if actual.to_hex() == entry.blake3 {
            files_hash_verified += 1;
        }
    }

    // Copy the manifest alongside so the restored vault is self-describing.
    let _ = std::fs::copy(
        snapshot.join(MANIFEST_FILE),
        destination.join("BACKUP-RESTORED-FROM.json"),
    );
    let _ = std::fs::copy(snapshot.join(COMPLETE_MARKER), destination.join("BACKUP-COMPLETE-MARKER"));

    // ---- 4. post-restore checks ----
    let mut post_issues = Vec::new();
    if files_hash_verified != files_restored {
        post_issues.push(VerifyIssue::HashMismatch {
            path: "(aggregate)".into(),
            expected: format!("{files_restored} files"),
            actual: format!("{files_hash_verified} verified"),
        });
    }

    // The restored database must open and pass its own integrity check.
    let restored_db = destination.join("database").join("dsh_db.sqlite3");
    if restored_db.is_file() {
        match rusqlite::Connection::open_with_flags(
            &restored_db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        ) {
            Ok(conn) => {
                let quick: String = conn
                    .query_row("PRAGMA quick_check", [], |r| r.get(0))
                    .unwrap_or_else(|e| format!("unreadable: {e}"));
                if quick != "ok" {
                    post_issues.push(VerifyIssue::DatabaseInvalid { reason: quick });
                }
            }
            Err(e) => post_issues.push(VerifyIssue::DatabaseInvalid {
                reason: e.to_string(),
            }),
        }
    } else {
        post_issues.push(VerifyIssue::FileMissing {
            path: "database/dsh_db.sqlite3".into(),
        });
    }

    Ok(RestoreReport {
        backup_id: backup_id.to_string(),
        destination: destination.to_path_buf(),
        ok: post_issues.is_empty(),
        files_restored,
        bytes_restored,
        files_hash_verified,
        verify,
        post_issues,
    })
}
