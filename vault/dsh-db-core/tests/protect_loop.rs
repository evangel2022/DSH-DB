//! Core engine integration tests.
//!
//! These exercise the real SQLite file, the real CAS blob store, and the real
//! filesystem in a temp directory. They prove the protocol order — specifically
//! that a `PREPARED` row exists before the protected file changes — rather than
//! only that the happy path returns `Ok`.

use std::path::{Path, PathBuf};

use dsh_db_core::blob::Blake3Hash;
use dsh_db_core::file_identity::{observe, ObservedState, hash_path};
use dsh_db_core::fault_injection::FaultPoint;
use dsh_db_core::protect::Mutation;
use dsh_db_core::recovery::{Recovery, RecoveryOutcome};
use dsh_db_core::storage;
use dsh_db_core::{Engine, ErrorCode, VaultConfig, Verb};

/// A disposable vault + workspace pair.
struct Fixture {
    root: PathBuf,
    vault: PathBuf,
    workspace: PathBuf,
    /// Cached so callers can pass it while `conn` is mutably borrowed.
    ws: String,
    engine: Engine,
    conn: rusqlite::Connection,
}

impl Fixture {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "dshdb-it-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let vault = root.join("vault");
        let workspace = root.join("ws");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let config = VaultConfig::at(&vault);
        let engine = Engine::new(config).unwrap();
        let conn = storage::open_vault(&engine.config()).unwrap();
        let ws = workspace.to_string_lossy().to_string();
        Self {
            root,
            vault,
            workspace,
            ws,
            engine,
            conn,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.workspace.join(name)
    }

    /// The workspace root. Accessed as a field so it borrows only `ws`, never
    /// all of `fx`, which lets a call mutably borrow `conn` at the same time.
    fn ws(&self) -> &str {
        &self.ws
    }

    /// Canonicalize a path the way the engine does, so snapshot lookups match.
    fn canonical(&self, path: &std::path::Path) -> String {
        // Match the engine: canonicalize, then drop the Windows verbatim prefix
        // that `canonicalize` adds (`\\?\` or `\\?\UNC\`).
        let text = std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_string();
        for prefix in [r"\\?\UNC\", r"\\?\"] {
            if let Some(rest) = text.strip_prefix(prefix) {
                return if prefix.ends_with(r"UNC\") {
                    format!(r"\\{rest}")
                } else {
                    rest.to_string()
                };
            }
        }
        text
    }

    fn txn_state(&self, txn_id: &str) -> Option<storage::TxnState> {
        storage::get_transaction(&self.conn, txn_id)
            .unwrap()
            .map(|row| row.state)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

#[test]
fn t01_create_new_file_records_absent_prior_state() {
    let mut fx = Fixture::new("create");
    let target = fx.path("new.txt");
    let outcome = fx
        .engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Create,
            Mutation::Write(b"hello".to_vec()),
        )
        .unwrap();

    assert_eq!(outcome.state, storage::TxnState::Committed);
    assert_eq!(std::fs::read(&target).unwrap(), b"hello");

    // The snapshot must record that the file did NOT exist beforehand.
    let prior: String = fx
        .conn
        .query_row(
            "SELECT prior_state FROM snapshot WHERE snapshot_id=?1",
            [outcome.snapshot_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(prior, "absent", "a create must record an absent prior state");
}

#[test]
fn t02_overwrite_restores_original_bytes() {
    let mut fx = Fixture::new("overwrite");
    let target = fx.path("f.txt");
    std::fs::write(&target, b"ORIGINAL").unwrap();

    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"REPLACED".to_vec()),
        )
        .unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"REPLACED");

    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].blob_hash.as_deref(), Some(Blake3Hash::of_bytes(b"ORIGINAL").to_hex().as_str()));

    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let result = recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert!(matches!(result, RecoveryOutcome::Restored { .. }));
    assert_eq!(std::fs::read(&target).unwrap(), b"ORIGINAL");
}

#[test]
fn t04_delete_preserves_full_content_then_restores() {
    let mut fx = Fixture::new("delete");
    let target = fx.path("gone.txt");
    let original = b"delete me, restore me";
    std::fs::write(&target, original).unwrap();

    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Delete,
            Mutation::Delete,
        )
        .unwrap();
    assert!(!target.exists(), "delete must actually remove the file");

    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    assert_eq!(snaps[0].blob_hash.as_deref(), Some(Blake3Hash::of_bytes(original).to_hex().as_str()));

    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), original);
    assert_eq!(hash_path(&target).unwrap(), Blake3Hash::of_bytes(original));
}

#[test]
fn t05_empty_file_round_trips() {
    let mut fx = Fixture::new("empty");
    let target = fx.path("empty.txt");
    std::fs::write(&target, b"").unwrap();
    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"now filled".to_vec()),
        )
        .unwrap();
    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    assert_eq!(snaps[0].byte_length, 0);
    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"");
}

#[test]
fn t06_binary_file_byte_exact() {
    let mut fx = Fixture::new("binary");
    let target = fx.path("bin.dat");
    let original: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    std::fs::write(&target, &original).unwrap();
    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(vec![0u8; 32]),
        )
        .unwrap();
    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    let restored = std::fs::read(&target).unwrap();
    assert_eq!(restored, original);
    assert_eq!(Blake3Hash::of_bytes(&restored), Blake3Hash::of_bytes(&original));
}

#[test]
fn t07_multiple_versions_all_listed() {
    let mut fx = Fixture::new("versions");
    let target = fx.path("v.txt");
    std::fs::write(&target, b"v0").unwrap();
    for i in 1..=3 {
        fx.engine
            .protect_and_apply(
                &mut fx.conn,
                &fx.ws,
                target.to_str().unwrap(),
                Verb::Update,
                Mutation::Write(format!("v{i}").into_bytes()),
            )
            .unwrap();
    }
    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    assert_eq!(snaps.len(), 3, "each overwrite must record its own version");
    let hashes: Vec<String> = snaps.iter().filter_map(|s| s.blob_hash.clone()).collect();
    assert!(hashes.contains(&Blake3Hash::of_bytes(b"v0").to_hex()));
    assert!(hashes.contains(&Blake3Hash::of_bytes(b"v1").to_hex()));
    assert!(hashes.contains(&Blake3Hash::of_bytes(b"v2").to_hex()));
}

#[test]
fn t08_corrupted_blob_is_rejected_not_restored() {
    let mut fx = Fixture::new("corrupt");
    let target = fx.path("c.txt");
    std::fs::write(&target, b"trusted").unwrap();
    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"changed".to_vec()),
        )
        .unwrap();

    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    let hash = Blake3Hash::from_hex(snaps[0].blob_hash.as_deref().unwrap()).unwrap();
    // Corrupt the stored blob in place.
    std::fs::write(fx.engine.blobs().path_for(hash), b"CORRUPTED!").unwrap();

    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let error = recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap_err();
    assert_eq!(error.code(), ErrorCode::BlobHashMismatch, "corruption must be detected");
    // The protected file must be untouched by the failed restore.
    assert_eq!(std::fs::read(&target).unwrap(), b"changed");
}

#[test]
fn t13_restore_is_idempotent() {
    let mut fx = Fixture::new("idempotent");
    let target = fx.path("id.txt");
    std::fs::write(&target, b"base").unwrap();
    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"next".to_vec()),
        )
        .unwrap();

    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());

    let first = recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert!(matches!(first, RecoveryOutcome::Restored { .. }));
    let after_first = std::fs::read(&target).unwrap();

    let second = recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert!(matches!(second, RecoveryOutcome::AlreadyIntact), "a repeat restore must be a no-op");
    let after_second = std::fs::read(&target).unwrap();

    assert_eq!(after_first, after_second);
    assert_eq!(after_first, b"base");
}

#[test]
fn t12_restore_refuses_to_overwrite_external_new_data() {
    let mut fx = Fixture::new("conflict");
    let target = fx.path("conflict.txt");
    std::fs::write(&target, b"v1").unwrap();
    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"v2".to_vec()),
        )
        .unwrap();

    // Someone else writes new data outside the adapter.
    std::fs::write(&target, b"EXTERNAL NEW DATA").unwrap();

    let snaps = Recovery::snapshots_for_path(&fx.conn, &fx.canonical(&target)).unwrap();
    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let result = recovery.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert!(
        matches!(result, RecoveryOutcome::Conflict { .. }),
        "restore must refuse to clobber data it did not produce"
    );
    // Proof nothing was overwritten.
    assert_eq!(std::fs::read(&target).unwrap(), b"EXTERNAL NEW DATA");
}

#[test]
fn t14_unfinished_transaction_is_detected_and_reconciled() {
    let mut fx = Fixture::new("unfinished");
    let target = fx.path("u.txt");
    std::fs::write(&target, b"before").unwrap();

    // Prepare but never apply: the row stays PREPARED with the file untouched.
    let txn = fx
        .engine
        .prepare(&mut fx.conn, &fx.ws, target.to_str().unwrap(), Verb::Update, Some(b"after"))
        .unwrap();
    assert_eq!(fx.txn_state(&txn.txn_id), Some(storage::TxnState::Prepared));

    let unfinished = storage::unfinished_transactions(&fx.conn).unwrap();
    assert_eq!(unfinished.len(), 1, "the unfinished transaction must be listed");

    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let reports = recovery.reconcile_unfinished(&mut fx.conn, false).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].decision, "aborted");

    // The file was never touched and the transaction is now terminal.
    assert_eq!(std::fs::read(&target).unwrap(), b"before");
    assert_eq!(fx.txn_state(&txn.txn_id), Some(storage::TxnState::Aborted));
}

#[test]
fn fault_before_blob_write_leaves_file_untouched_and_aborts() {
    let mut fx = Fixture::new("fault-blob-before");
    let target = fx.path("f.txt");
    std::fs::write(&target, b"orig").unwrap();

    fx.engine.faults().arm(FaultPoint::BeforeBlobWrite);
    let err = fx
        .engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"new".to_vec()),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InjectedFault);

    // Fail-closed proof: the protected file is exactly as it was.
    assert_eq!(std::fs::read(&target).unwrap(), b"orig");
}

#[test]
fn fault_after_prepared_leaves_file_untouched_and_recoverable() {
    let mut fx = Fixture::new("fault-prepared");
    let target = fx.path("p.txt");
    std::fs::write(&target, b"pre").unwrap();

    fx.engine.faults().arm(FaultPoint::AfterPreparedPersisted);
    let err = fx
        .engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"post".to_vec()),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InjectedFault);

    // The file must NOT have been modified: PREPARED is durable, APPLYING not reached.
    assert_eq!(std::fs::read(&target).unwrap(), b"pre");

    let unfinished = storage::unfinished_transactions(&fx.conn).unwrap();
    assert_eq!(unfinished.len(), 1);

    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let reports = recovery.reconcile_unfinished(&mut fx.conn, false).unwrap();
    assert_eq!(reports[0].decision, "aborted");
    assert_eq!(std::fs::read(&target).unwrap(), b"pre");
}

#[test]
fn fault_before_committed_proves_recovery_detects_applied_mutation() {
    let mut fx = Fixture::new("fault-committed");
    let target = fx.path("c.txt");
    std::fs::write(&target, b"old").unwrap();

    fx.engine.faults().arm(FaultPoint::BeforeCommitted);
    let err = fx
        .engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"new".to_vec()),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InjectedFault);

    // The file WAS changed (the fault is after apply), so the row must be recoverable.
    assert_eq!(std::fs::read(&target).unwrap(), b"new");
    let unfinished = storage::unfinished_transactions(&fx.conn).unwrap();
    assert_eq!(unfinished.len(), 1);
    assert_eq!(unfinished[0].state, storage::TxnState::Applying);

    // Recovery compares disk against prior/intended and promotes to COMMITTED.
    let recovery = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let reports = recovery.reconcile_unfinished(&mut fx.conn, false).unwrap();
    assert_eq!(reports[0].decision, "committed");
    let state = storage::get_transaction(&fx.conn, &unfinished[0].txn_id).unwrap().unwrap();
    assert_eq!(state.state, storage::TxnState::Committed);
}

#[test]
fn refuses_to_protect_a_path_inside_the_vault() {
    let mut fx = Fixture::new("vault-guard");
    let inside = fx.vault.join("somefile.txt");
    let err = fx
        .engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            inside.to_str().unwrap(),
            Verb::Create,
            Mutation::Write(b"x".to_vec()),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
}

#[test]
fn create_over_existing_file_is_refused() {
    let mut fx = Fixture::new("create-conflict");
    let target = fx.path("exists.txt");
    std::fs::write(&target, b"already").unwrap();
    let err = fx
        .engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Create,
            Mutation::Write(b"x".to_vec()),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::VersionConflict);
    assert_eq!(std::fs::read(&target).unwrap(), b"already");
}

#[test]
fn observe_reports_a_regular_file_with_a_stable_hash() {
    let fx = Fixture::new("observe");
    let target = fx.path("o.txt");
    std::fs::write(&target, b"stable").unwrap();
    let first = observe(&target).unwrap();
    let second = observe(&target).unwrap();
    match (&first, &second) {
        (
            ObservedState::Regular { content_hash: a, .. },
            ObservedState::Regular { content_hash: b, .. },
        ) => assert_eq!(a, b),
        _ => panic!("expected a regular file"),
    }
    assert_eq!(
        Blake3Hash::of_bytes(b"stable"),
        match first {
            ObservedState::Regular { content_hash, .. } => content_hash,
            _ => unreachable!(),
        }
    );
}

#[test]
fn blob_store_deduplicates_identical_content() {
    let fx = Fixture::new("dedup");
    let first = fx.engine.blobs().put(b"same bytes").unwrap();
    let second = fx.engine.blobs().put(b"same bytes").unwrap();
    assert!(!first.already_present);
    assert!(second.already_present);
    assert_eq!(first.hash, second.hash);
}

#[test]
fn integrity_check_passes_on_a_healthy_vault() {
    let mut fx = Fixture::new("integrity");
    let target = fx.path("h.txt");
    std::fs::write(&target, b"healthy").unwrap();
    fx.engine
        .protect_and_apply(
            &mut fx.conn,
            &fx.ws,
            target.to_str().unwrap(),
            Verb::Update,
            Mutation::Write(b"changed".to_vec()),
        )
        .unwrap();

    let report = dsh_db_core::integrity::check_all(&fx.conn, fx.engine.blobs(), fx.engine.manifests()).unwrap();
    assert!(report.all_ok(), "healthy vault must pass every check: {:?}", report.checks);
}
