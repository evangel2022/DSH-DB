//! Local same-disk recovery backup (G1-C1-H2-R1).
//!
//! # What this is
//!
//! A **`LOCAL_SAME_DISK_RECOVERY_BACKUP`**: a versioned, hash-verified copy of the
//! vault written to another partition of the *same* physical disk.
//!
//! It protects against the ordinary ways people lose data in day-to-day use:
//! an accidental `delete`, a corrupted database, a failed recovery attempt, a
//! mistaken `rmdir`. It does **not** protect against the disk failing, and it does
//! not protect against a same-user hostile process or ransomware, because those can
//! reach the backup exactly as easily as the vault.
//!
//! # Consistency
//!
//! The database is copied with **SQLite's online backup API**
//! ([`rusqlite::backup::Backup`]), not by copying `dsh_db.sqlite3` — a plain file
//! copy would silently omit anything still in the `-wal` file. The backup API
//! produces a single-connection consistent snapshot and folds the WAL in.
//!
//! The backup sequence is:
//!
//! 1. Restrict to a vault that has no unfinished transactions (a vault mid-crash
//!    must be recovered first, not backed up — a backup of an ambiguous state
//!    cannot be verified later).
//! 2. Copy the database via the backup API into `staging/<id>/`.
//! 3. Read the blob and manifest references **from the copied database**, so the
//!    file set is exactly what that database version refers to.
//! 4. Copy those blobs and manifests, hashing each as it is read and again on disk.
//! 5. Write a machine-readable manifest listing every file with its BLAKE3.
//! 6. Verify the staged copy end to end.
//! 7. Write `COMPLETE` **last**, then atomically rename `staging/<id>` →
//!    `snapshots/<id>`.
//!
//! A `snapshots/<id>` directory without `COMPLETE` is not a backup. Nothing reads
//! `staging/` as a backup.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use blake3::Hasher;
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::blob::Blake3Hash;
use crate::config::{MAX_PROTECTED_FILE_BYTES, VaultConfig};
use crate::error::{CoreError, Result};
use crate::storage;

/// Backup format version recorded in every manifest.
pub const BACKUP_FORMAT_VERSION: u32 = 1;

/// The retention level label written into every manifest and report.
///
/// Deliberately a constant string so no code path can accidentally describe this
/// as an independent or disaster-proof backup.
pub const BACKUP_LEVEL: &str = "LOCAL_SAME_DISK_RECOVERY_BACKUP";

/// Default number of successful versions kept before pruning.
pub const DEFAULT_RETAIN_VERSIONS: usize = 10;

/// The name of the completion marker inside a snapshot directory.
pub const COMPLETE_MARKER: &str = "COMPLETE";

/// The name of the per-snapshot manifest file.
pub const MANIFEST_FILE: &str = "BACKUP-MANIFEST.json";

// ---------------------------------------------------------------- manifest

/// One backed-up file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Path relative to the snapshot root, using `/` separators.
    pub path: String,
    /// Byte length as written.
    pub size: u64,
    /// Lowercase hex BLAKE3 of the content.
    pub blake3: String,
}

/// The backup manifest. Independently readable: it is plain JSON and contains
/// everything needed to verify the snapshot without the vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    /// Manifest format version.
    pub format_version: u32,
    /// The protection level this backup provides.
    pub level: String,
    /// The backup identifier (also the snapshot directory name).
    pub backup_id: String,
    /// Creation time, Unix nanoseconds.
    pub created_at_ns: i64,
    /// Creation time, RFC 3339, for human reading.
    pub created_at_rfc3339: String,
    /// The DSH-DB core version that produced the backup.
    pub core_version: String,
    /// The SQLite schema version of the backed-up database.
    pub schema_version: i64,
    /// The SQLite library version that produced the copy.
    pub sqlite_version: String,
    /// The database's journal mode at backup time.
    pub journal_mode: String,
    /// The database's synchronous setting at backup time.
    pub synchronous: i64,
    /// Total blobs referenced by the backed-up database.
    pub blob_count: usize,
    /// Total manifests copied.
    pub manifest_count: usize,
    /// Total files (database + blobs + manifests + journal), excluding the manifest
    /// file itself and the COMPLETE marker.
    pub file_count: usize,
    /// Total bytes of those files.
    pub total_bytes: u64,
    /// Every file with its hash.
    pub files: Vec<FileEntry>,
    /// Human-readable statement of what this backup does and does not protect.
    pub scope_note: String,
}

// ---------------------------------------------------------------- report

/// The outcome of one backup run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    /// The backup identifier.
    pub backup_id: String,
    /// Where the snapshot was published.
    pub path: PathBuf,
    /// Whether the snapshot was published with a COMPLETE marker.
    pub published: bool,
    /// Forward-slash separated relative format of `path`.
    pub path_display: String,
    /// Files written.
    pub file_count: usize,
    /// Bytes written.
    pub total_bytes: u64,
    /// Blobs copied (including deduplicated ones already present).
    pub blob_count: usize,
    /// Manifests copied.
    pub manifest_count: usize,
    /// Unfinished transactions found before the backup; must be empty.
    pub unfinished_before: usize,
    /// The SQLite journal mode observed.
    pub journal_mode: String,
    /// The SQLite synchronous value observed.
    pub synchronous: i64,
    /// Versions pruned by retention.
    pub pruned: Vec<String>,
}

// ---------------------------------------------------------------- verification

/// A problem found while verifying a snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VerifyIssue {
    /// The snapshot directory has no COMPLETE marker.
    IncompleteMarker,
    /// The manifest file is unreadable or not valid JSON.
    ManifestUnreadable {
        /// Why.
        reason: String,
    },
    /// A file listed in the manifest is not on disk.
    FileMissing {
        /// The relative path.
        path: String,
    },
    /// A file on disk is not listed in the manifest.
    FileUnexpected {
        /// The relative path.
        path: String,
    },
    /// A file's size differs from the manifest.
    SizeMismatch {
        /// The relative path.
        path: String,
        /// What the manifest says.
        expected: u64,
        /// What is on disk.
        actual: u64,
    },
    /// A file's hash differs from the manifest.
    HashMismatch {
        /// The relative path.
        path: String,
        /// What the manifest says.
        expected: String,
        /// What the file hashes to now.
        actual: String,
    },
    /// The database copy could not be opened or fails its own integrity check.
    DatabaseInvalid {
        /// Why.
        reason: String,
    },
    /// The database references a blob that the backup does not contain.
    BlobReferenceMissing {
        /// The blob hash.
        hash: String,
    },
}

impl VerifyIssue {
    /// A short stable kind name for machine consumption.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::IncompleteMarker => "incomplete_marker",
            Self::ManifestUnreadable { .. } => "manifest_unreadable",
            Self::FileMissing { .. } => "file_missing",
            Self::FileUnexpected { .. } => "file_unexpected",
            Self::SizeMismatch { .. } => "size_mismatch",
            Self::HashMismatch { .. } => "hash_mismatch",
            Self::DatabaseInvalid { .. } => "database_invalid",
            Self::BlobReferenceMissing { .. } => "blob_reference_missing",
        }
    }
}

/// The outcome of verifying one snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    /// The backup identifier.
    pub backup_id: String,
    /// Whether the snapshot verified cleanly.
    pub ok: bool,
    /// Files checked.
    pub files_checked: usize,
    /// Problems found; empty when `ok`.
    pub issues: Vec<VerifyIssue>,
}

// ---------------------------------------------------------------- helpers

/// Current time as Unix nanoseconds.
fn now_ns() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i64,
        Err(_) => 0,
    }
}

/// Format a Unix-nanos timestamp as RFC 3339 UTC without a date-time dependency.
fn rfc3339(ns: i64) -> String {
    let secs = ns.div_euclid(1_000_000_000);
    let millis = (ns.rem_euclid(1_000_000_000)) / 1_000_000;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if mo <= 2 { y + 1 } else { y };
    format!("{year:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}.{millis:03}Z")
}

/// Hash a file, streaming (public for the restore path).
pub fn hash_file_pub(path: &Path) -> Result<Blake3Hash> {
    hash_file(path)
}

/// Hash a file, streaming.
fn hash_file(path: &Path) -> Result<Blake3Hash> {
    let mut file = std::fs::File::open(path).map_err(|e| CoreError::io(path, e))?;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buf).map_err(|e| CoreError::io(path, e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(Blake3Hash(*hasher.finalize().as_bytes()))
}

/// Copy `from` to `to`, hashing while copying, and return the entry.
///
/// The hash is computed over the bytes actually read, then the written file is
/// re-hashed from disk, so a silent short write cannot produce a valid entry.
fn copy_hashed(from: &Path, to: &Path, relative: &str) -> Result<FileEntry> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent).map_err(|e| CoreError::io(parent, e))?;
    }
    let mut reader = std::fs::File::open(from).map_err(|e| CoreError::io(from, e))?;
    let mut writer = std::fs::File::create(to).map_err(|e| CoreError::io(to, e))?;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut size = 0u64;
    loop {
        let read = reader.read(&mut buf).map_err(|e| CoreError::io(from, e))?;
        if read == 0 {
            break;
        }
        std::io::Write::write_all(&mut writer, &buf[..read]).map_err(|e| CoreError::io(to, e))?;
        hasher.update(&buf[..read]);
        size += read as u64;
    }
    writer.sync_all().map_err(|e| CoreError::io(to, e))?;
    drop(writer);

    let written_hash = Blake3Hash(*hasher.finalize().as_bytes());
    let on_disk = hash_file(to)?;
    if on_disk != written_hash {
        return Err(CoreError::BlobHashMismatch {
            path: to.to_path_buf(),
            expected: written_hash.to_hex(),
            actual: on_disk.to_hex(),
        });
    }
    Ok(FileEntry {
        path: relative.to_string(),
        size,
        blake3: written_hash.to_hex(),
    })
}

// ---------------------------------------------------------------- backup

/// The backup engine over a fixed backup root.
pub struct Backup {
    /// `<backup_root>/snapshots`
    snapshots: PathBuf,
    /// `<backup_root>/staging`
    staging: PathBuf,
    /// `<backup_root>/manifests`
    manifests: PathBuf,
    /// `<backup_root>/verification`
    verification: PathBuf,
    /// `<backup_root>/logs`
    logs: PathBuf,
    retain: usize,
}

impl Backup {
    /// Open a backup root (creating the layout if absent).
    pub fn open(root: &Path) -> Result<Self> {
        Self::open_with_retention(root, DEFAULT_RETAIN_VERSIONS)
    }

    /// Open a backup root with an explicit retention count.
    pub fn open_with_retention(root: &Path, retain: usize) -> Result<Self> {
        if retain == 0 {
            return Err(CoreError::invalid("retention must be at least 1"));
        }
        let snapshots = root.join("snapshots");
        let staging = root.join("staging");
        let manifests = root.join("manifests");
        let verification = root.join("verification");
        let logs = root.join("logs");
        for dir in [&snapshots, &staging, &manifests, &verification, &logs] {
            std::fs::create_dir_all(dir).map_err(|e| CoreError::io(dir, e))?;
        }
        Ok(Self {
            snapshots,
            staging,
            manifests,
            verification,
            logs,
            retain,
        })
    }

    /// The snapshots directory.
    pub fn snapshots_dir(&self) -> &Path {
        &self.snapshots
    }

    /// Append one line to `logs/operations.ndjson`.
    fn log(&self, line: &serde_json::Value) -> Result<()> {
        use std::io::Write;
        let path = self.logs.join("operations.ndjson");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| CoreError::io(&path, e))?;
        let text = serde_json::to_string(line).unwrap_or_else(|_| "{}".to_string());
        writeln!(file, "{text}").map_err(|e| CoreError::io(&path, e))?;
        file.sync_data().map_err(|e| CoreError::io(&path, e))?;
        Ok(())
    }

    /// Create a backup of `vault_root`.
    ///
    /// Returns an error — and publishes nothing — if any step fails. The staging
    /// directory is left in place for inspection.
    pub fn create(&self, vault_root: &Path) -> Result<BackupReport> {
        let config = VaultConfig::at(vault_root);
        config.verify_root()?;
        let db_path = config.database_path();
        if !db_path.is_file() {
            return Err(CoreError::VaultUnavailable {
                path: db_path,
                reason: "no vault database to back up".into(),
            });
        }

        let started = now_ns();
        let backup_id = format!("{}-{}", rfc3339(started).replace([':', '.'], "-"), &uuid::Uuid::new_v4().simple().to_string()[..8]);

        // ---- 1. refuse a vault with unfinished transactions ----
        // A mid-crash vault has an ambiguous file/record relationship. Backing it
        // up would freeze that ambiguity into a "verified" snapshot.
        let live = storage::open_vault(&config)?;
        let unfinished = storage::unfinished_transactions(&live)?;
        if !unfinished.is_empty() {
            return Err(CoreError::RecoveryNeedsReview {
                txn_id: unfinished[0].txn_id.clone(),
                reason: format!(
                    "{} unfinished transaction(s); run recovery before backing up",
                    unfinished.len()
                ),
            });
        }
        let journal_mode: String =
            live.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap_or_default();
        let synchronous: i64 =
            live.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap_or(-1);
        let sqlite_version: String =
            live.query_row("SELECT sqlite_version()", [], |r| r.get(0)).unwrap_or_default();
        let schema_version: i64 = live
            .query_row("SELECT CAST(value AS INTEGER) FROM meta WHERE key='schema_version'", [], |r| r.get(0))
            .unwrap_or(-1);

        // ---- 2. stage the database through SQLite's backup API ----
        let stage = self.staging.join(&backup_id);
        if stage.exists() {
            return Err(CoreError::invalid(format!(
                "staging directory {} already exists; refusing to reuse an identifier",
                stage.display()
            )));
        }
        std::fs::create_dir_all(&stage).map_err(|e| CoreError::io(&stage, e))?;

        let stage_db_dir = stage.join("database");
        std::fs::create_dir_all(&stage_db_dir).map_err(|e| CoreError::io(&stage_db_dir, e))?;
        let stage_db = stage_db_dir.join("dsh_db.sqlite3");
        {
            let mut dest = Connection::open(&stage_db)?;
            let backup = rusqlite::backup::Backup::new(&live, &mut dest)?;
            backup.run_to_completion(64, std::time::Duration::from_millis(5), None)?;
        }
        // The copied database carries the WAL contents; its own journal mode may
        // still be WAL, so checkpoint it into a single self-contained file so a
        // restore is a plain file copy.
        {
            let dest = Connection::open(&stage_db)?;
            let _: String = dest.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
        }

        // The database copy needs its hash and size recorded, but it must NOT be
        // copied onto itself: `File::create` on the destination truncates the same
        // file that is being read. Compute the entry directly from the staged file.
        let db_hash = hash_file(&stage_db)?;
        let db_size = std::fs::metadata(&stage_db)
            .map_err(|e| CoreError::io(&stage_db, e))?
            .len();
        let db_entry = FileEntry {
            path: "database/dsh_db.sqlite3".to_string(),
            size: db_size,
            blake3: db_hash.to_hex(),
        };

        // ---- 3. read the reference set from the COPIED database ----
        let staged = Connection::open_with_flags(&stage_db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let blob_hashes: Vec<String> = {
            let mut stmt =
                staged.prepare("SELECT DISTINCT blob_hash FROM snapshot WHERE blob_hash IS NOT NULL")?;
            stmt.query_map([], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        let snapshot_ids: Vec<i64> = {
            let mut stmt = staged.prepare("SELECT snapshot_id FROM snapshot")?;
            stmt.query_map([], |row| row.get::<_, i64>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?
        };
        drop(staged);

        // ---- 4. copy blobs ----
        let mut entries: Vec<FileEntry> = vec![db_entry];
        let blobs_src = config.blobs_dir();
        for hex in &blob_hashes {
            let Some(hash) = Blake3Hash::from_hex(hex) else {
                return Err(CoreError::invalid(format!("database references malformed blob hash {hex}")));
            };
            // Two-level sharding, matching `BlobStore::path_for`: blobs/aa/bb/<hex>.
            let rel = format!("blobs/{}/{}/{}", &hex[0..2], &hex[2..4], hex);
            let src = blobs_src.join(&hex[0..2]).join(&hex[2..4]).join(hex);
            if !src.is_file() {
                return Err(CoreError::BlobMissing { hash: hex.clone() });
            }
            entries.push(copy_hashed(&src, &stage.join(rel.replace('/', "\\")), &rel)?);
            let _ = hash;
        }

        // ---- 5. copy manifests ----
        let manifests_src = config.manifests_dir();
        let mut manifest_count = 0usize;
        for id in &snapshot_ids {
            let shard = (*id % 256).to_string();
            let name = format!("{id}.manifest.json");
            let src = manifests_src.join(&shard).join(&name);
            if !src.is_file() {
                continue;
            }
            let rel = format!("manifests/{shard}/{name}");
            entries.push(copy_hashed(&src, &stage.join(rel.replace('/', "\\")), &rel)?);
            manifest_count += 1;
        }

        // ---- 6. copy the journal if present (advisory, but preserve it) ----
        let journal_src = config.journal_dir().join("events.ndjson");
        if journal_src.is_file() {
            entries.push(copy_hashed(&journal_src, &stage.join("journal").join("events.ndjson"), "journal/events.ndjson")?);
        }

        // ---- 7. write the manifest ----
        let total_bytes: u64 = entries.iter().map(|e| e.size).sum();
        let manifest = BackupManifest {
            format_version: BACKUP_FORMAT_VERSION,
            level: BACKUP_LEVEL.to_string(),
            backup_id: backup_id.clone(),
            created_at_ns: started,
            created_at_rfc3339: rfc3339(started),
            core_version: crate::CORE_VERSION.to_string(),
            schema_version,
            sqlite_version: sqlite_version.clone(),
            journal_mode: journal_mode.clone(),
            synchronous,
            blob_count: blob_hashes.len(),
            manifest_count,
            file_count: entries.len(),
            total_bytes,
            files: entries.clone(),
            scope_note: scope_note().to_string(),
        };
        let manifest_json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| CoreError::invalid(format!("manifest serialization failed: {e}")))?;
        let manifest_path = stage.join(MANIFEST_FILE);
        std::fs::write(&manifest_path, &manifest_json).map_err(|e| CoreError::io(&manifest_path, e))?;
        crate::durability::sync_directory(&stage)?;

        // ---- 8. verify the staged copy BEFORE publishing ----
        let staged_report = verify_snapshot_dir(&stage, &backup_id, /*require_marker*/ false)?;
        if !staged_report.ok {
            let detail = staged_report
                .issues
                .iter()
                .map(|i| format!("{} {:?}", i.kind(), i))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(CoreError::Manifest {
                id: backup_id,
                reason: format!("staged backup failed verification: {detail}"),
            });
        }

        // ---- 9. COMPLETE LAST, then atomically publish ----
        let complete_path = stage.join(COMPLETE_MARKER);
        std::fs::write(&complete_path, format!("{backup_id}\n")).map_err(|e| CoreError::io(&complete_path, e))?;
        crate::durability::sync_directory(&stage)?;

        let final_dir = self.snapshots.join(&backup_id);
        if final_dir.exists() {
            return Err(CoreError::invalid(format!(
                "snapshot {} already exists; refusing to overwrite a completed backup",
                final_dir.display()
            )));
        }
        std::fs::rename(&stage, &final_dir).map_err(|e| CoreError::io(&final_dir, e))?;
        crate::durability::sync_directory(&self.snapshots)?;

        // ---- 10. sidecar copies of manifest + verification result ----
        let side_manifest = self.manifests.join(format!("{backup_id}.json"));
        std::fs::write(&side_manifest, &manifest_json).map_err(|e| CoreError::io(&side_manifest, e))?;
        let verify_out = self.verification.join(format!("{backup_id}.json"));
        let vjson = serde_json::to_vec_pretty(&VerifyReport {
            backup_id: backup_id.clone(),
            ok: true,
            files_checked: entries.len(),
            issues: vec![],
        })
        .unwrap_or_default();
        std::fs::write(&verify_out, &vjson).map_err(|e| CoreError::io(&verify_out, e))?;

        self.log(&serde_json::json!({
            "event": "backup_complete",
            "backup_id": backup_id,
            "level": BACKUP_LEVEL,
            "files": entries.len(),
            "bytes": total_bytes,
            "blobs": blob_hashes.len(),
            "manifests": manifest_count,
            "at_ns": now_ns(),
        }))?;

        // ---- 11. retention ----
        let pruned = self.prune()?;

        Ok(BackupReport {
            backup_id: backup_id.clone(),
            path: final_dir.clone(),
            path_display: final_dir.display().to_string(),
            published: true,
            file_count: entries.len(),
            total_bytes,
            blob_count: blob_hashes.len(),
            manifest_count,
            unfinished_before: 0,
            journal_mode,
            synchronous,
            pruned,
        })
    }

    /// List published backups, newest first.
    pub fn list(&self) -> Result<Vec<String>> {
        let mut out = Vec::new();
        let entries = match std::fs::read_dir(&self.snapshots) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(CoreError::io(&self.snapshots, e)),
        };
        for entry in entries {
            let entry = entry.map_err(|e| CoreError::io(&self.snapshots, e))?;
            if !entry.path().is_dir() {
                continue;
            }
            // Only a snapshot with a COMPLETE marker is a backup.
            if entry.path().join(COMPLETE_MARKER).is_file() {
                out.push(entry.file_name().to_string_lossy().to_string());
            }
        }
        out.sort();
        out.reverse();
        Ok(out)
    }

    /// Prune old versions beyond the retention count.
    ///
    /// Never removes the newest, and never removes anything if the removal would
    /// leave fewer than one complete backup.
    pub fn prune(&self) -> Result<Vec<String>> {
        let complete = self.list()?;
        if complete.len() <= self.retain {
            return Ok(Vec::new());
        }
        let mut pruned = Vec::new();
        let victims = &complete[self.retain..];
        for id in victims {
            let dir = self.snapshots.join(id);
            // Guard: never delete the only remaining backup.
            if self.list()?.len() <= 1 {
                break;
            }
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => {
                    pruned.push(id.clone());
                    self.log(&serde_json::json!({
                        "event": "backup_pruned",
                        "backup_id": id,
                        "at_ns": now_ns(),
                    }))?;
                }
                Err(e) => {
                    // A prune failure must not fail the backup or affect others.
                    self.log(&serde_json::json!({
                        "event": "backup_prune_failed",
                        "backup_id": id,
                        "error": e.to_string(),
                        "at_ns": now_ns(),
                    }))?;
                }
            }
        }
        Ok(pruned)
    }
}

/// The statement of scope embedded in every manifest.
pub fn scope_note() -> &'static str {
    "LOCAL_SAME_DISK_RECOVERY_BACKUP: protects against accidental deletion, \
     corruption and failed recovery within one machine. It does NOT protect \
     against physical disk failure, same-user hostile processes, or ransomware, \
     because the backup is on the same physical disk as the vault."
}

// ---------------------------------------------------------------- verification

/// Verify one snapshot directory.
pub fn verify_snapshot_dir(dir: &Path, backup_id: &str, require_marker: bool) -> Result<VerifyReport> {
    let mut issues = Vec::new();
    let mut files_checked = 0usize;

    if require_marker && !dir.join(COMPLETE_MARKER).is_file() {
        issues.push(VerifyIssue::IncompleteMarker);
    }

    let manifest_path = dir.join(MANIFEST_FILE);
    let manifest: BackupManifest = match std::fs::read(&manifest_path) {
        Ok(bytes) => match serde_json::from_slice(&bytes) {
            Ok(m) => m,
            Err(e) => {
                issues.push(VerifyIssue::ManifestUnreadable { reason: e.to_string() });
                return Ok(VerifyReport { backup_id: backup_id.to_string(), ok: false, files_checked, issues });
            }
        },
        Err(e) => {
            issues.push(VerifyIssue::ManifestUnreadable { reason: e.to_string() });
            return Ok(VerifyReport { backup_id: backup_id.to_string(), ok: false, files_checked, issues });
        }
    };

    let listed: BTreeSet<String> = manifest.files.iter().map(|f| f.path.clone()).collect();

    for entry in &manifest.files {
        files_checked += 1;
        let path = dir.join(entry.path.replace('/', "\\"));
        if !path.is_file() {
            issues.push(VerifyIssue::FileMissing { path: entry.path.clone() });
            continue;
        }
        let meta = std::fs::metadata(&path).map_err(|e| CoreError::io(&path, e))?;
        if meta.len() != entry.size {
            issues.push(VerifyIssue::SizeMismatch {
                path: entry.path.clone(),
                expected: entry.size,
                actual: meta.len(),
            });
        }
        let actual = hash_file(&path)?;
        if actual.to_hex() != entry.blake3 {
            issues.push(VerifyIssue::HashMismatch {
                path: entry.path.clone(),
                expected: entry.blake3.clone(),
                actual: actual.to_hex(),
            });
        }
    }

    // Every regular file on disk (excluding the manifest and marker) must be listed.
    fn walk(root: &Path, base: &Path, out: &mut BTreeSet<String>) -> std::io::Result<()> {
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                walk(&path, base, out)?;
            } else {
                let rel = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel);
            }
        }
        Ok(())
    }
    let mut on_disk = BTreeSet::new();
    walk(dir, dir, &mut on_disk).map_err(|e| CoreError::io(dir, e))?;
    for rel in on_disk {
        if rel == MANIFEST_FILE || rel == COMPLETE_MARKER {
            continue;
        }
        if !listed.contains(&rel) {
            issues.push(VerifyIssue::FileUnexpected { path: rel });
        }
    }

    // The database copy must open and pass its own check.
    let db_path = dir.join("database").join("dsh_db.sqlite3");
    if db_path.is_file() {
        match Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            Ok(conn) => {
                let quick: String = conn
                    .query_row("PRAGMA quick_check", [], |r| r.get(0))
                    .unwrap_or_else(|e| format!("unreadable: {e}"));
                if quick != "ok" {
                    issues.push(VerifyIssue::DatabaseInvalid { reason: quick });
                }
                // Every blob the database references must exist in the backup.
                if let Ok(mut stmt) = conn.prepare(
                    "SELECT DISTINCT blob_hash FROM snapshot WHERE blob_hash IS NOT NULL",
                ) {
                    let refs: Vec<String> = stmt
                        .query_map([], |r| r.get::<_, String>(0))
                        .map(|rows| rows.filter_map(|r| r.ok()).collect())
                        .unwrap_or_default();
                    for hex in refs {
                        if hex.len() < 2 {
                            continue;
                        }
                        let rel = format!("blobs/{}/{}/{}", &hex[0..2], &hex[2..4], hex);
                        if !dir.join(rel.replace('/', "\\")).is_file() {
                            issues.push(VerifyIssue::BlobReferenceMissing { hash: hex });
                        }
                    }
                }
            }
            Err(e) => issues.push(VerifyIssue::DatabaseInvalid { reason: e.to_string() }),
        }
    }

    Ok(VerifyReport {
        backup_id: backup_id.to_string(),
        ok: issues.is_empty(),
        files_checked,
        issues,
    })
}

/// Verify a published backup by id.
pub fn verify_backup(root: &Path, backup_id: &str) -> Result<VerifyReport> {
    let dir = root.join("snapshots").join(backup_id);
    if !dir.is_dir() {
        return Err(CoreError::invalid(format!("backup {backup_id} not found")));
    }
    verify_snapshot_dir(&dir, backup_id, true)
}

/// Read a backup manifest.
pub fn read_manifest(snapshot_dir: &Path) -> Result<BackupManifest> {
    let path = snapshot_dir.join(MANIFEST_FILE);
    let bytes = std::fs::read(&path).map_err(|e| CoreError::io(&path, e))?;
    serde_json::from_slice(&bytes).map_err(|e| CoreError::Manifest {
        id: snapshot_dir.display().to_string(),
        reason: e.to_string(),
    })
}

/// The maximum protected file size, exposed so backups can report the vault limit.
pub fn vault_limit() -> u64 {
    MAX_PROTECTED_FILE_BYTES
}

/// Read a scalar from a database for reporting, tolerating its absence.
pub fn scalar(conn: &Connection, sql: &str) -> Option<String> {
    conn.query_row(sql, params![], |r| r.get::<_, String>(0)).ok()
}
