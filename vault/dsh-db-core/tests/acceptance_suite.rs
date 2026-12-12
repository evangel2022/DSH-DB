//! Core acceptance suite: end-to-end scenarios plus the eight fault-injection
//! windows.
//!
//! Every test asserts the state of the FILE ON DISK, the BLOB, the SNAPSHOT and
//! the TRANSACTION — not merely that a call returned. A test that only checks a
//! return value can pass while the data is gone.

use std::path::{Path, PathBuf};

use dsh_db_core::blob::Blake3Hash;
use dsh_db_core::fault_injection::FaultPoint;
use dsh_db_core::file_identity::hash_path;
use dsh_db_core::integrity;
use dsh_db_core::protect::Mutation;
use dsh_db_core::recovery::{DiskRelation, Recovery, RecoveryOutcome};
use dsh_db_core::storage::{self, TxnState};
use dsh_db_core::{Engine, ErrorCode, VaultConfig, Verb};

struct Fx {
    root: PathBuf,
    vault: PathBuf,
    workspace: PathBuf,
    ws: String,
    engine: Engine,
    conn: rusqlite::Connection,
}

impl Fx {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "dshdb-suite-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let vault = root.join("vault");
        let workspace = root.join("ws");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let engine = Engine::new(VaultConfig::at(&vault)).unwrap();
        let conn = storage::open_vault(&engine.config()).unwrap();
        let ws = workspace.to_string_lossy().to_string();
        Self { root, vault, workspace, ws, engine, conn }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.workspace.join(name)
    }

    fn canonical(&self, path: &Path) -> String {
        let text = std::fs::canonicalize(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_string();
        for prefix in [r"\\?\UNC\", r"\\?\"] {
            if let Some(rest) = text.strip_prefix(prefix) {
                return if prefix.ends_with(r"UNC\") { format!(r"\\{rest}") } else { rest.to_string() };
            }
        }
        text
    }

    fn write(&mut self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn protect(&mut self, path: &Path, verb: Verb, mutation: Mutation) -> Result<dsh_db_core::ProtectOutcome, dsh_db_core::CoreError> {
        self.engine.protect_and_apply(&mut self.conn, &self.ws, path.to_str().unwrap(), verb, mutation)
    }

    fn snapshots(&self, path: &Path) -> Vec<dsh_db_core::SnapshotView> {
        Recovery::snapshots_for_path(&self.conn, &self.canonical(path)).unwrap()
    }

    fn state(&self, txn: &str) -> Option<TxnState> {
        storage::get_transaction(&self.conn, txn).unwrap().map(|r| r.state)
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

// ---------------------------------------------------------------- T01..T15

#[test]
fn t01_create_records_absent_prior_state() {
    let mut fx = Fx::new("t01");
    let path = fx.path("new.txt");
    let out = fx.protect(&path, Verb::Create, Mutation::Write(b"created".to_vec())).unwrap();
    let prior: String = fx
        .conn
        .query_row("SELECT prior_state FROM snapshot WHERE snapshot_id=?1", [out.snapshot_id], |r| r.get(0))
        .unwrap();
    assert_eq!(prior, "absent");
    assert_eq!(std::fs::read(&path).unwrap(), b"created");
    assert_eq!(out.state, TxnState::Committed);
}

#[test]
fn t02_overwrite_blob_verifies_and_restores() {
    let mut fx = Fx::new("t02");
    let path = fx.write("f.txt", b"ORIGINAL");
    fx.protect(&path, Verb::Update, Mutation::Write(b"NEW".to_vec())).unwrap();
    let snaps = fx.snapshots(&path);
    let hash = Blake3Hash::from_hex(snaps[0].blob_hash.as_deref().unwrap()).unwrap();
    // The blob must exist AND hash to what the snapshot claims.
    fx.engine.blobs().verify(hash).unwrap();
    assert_eq!(hash, Blake3Hash::of_bytes(b"ORIGINAL"));
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"ORIGINAL");
}

#[test]
fn t03_edit_can_be_rolled_back_to_pre_edit() {
    let mut fx = Fx::new("t03");
    let path = fx.write("e.txt", b"alpha beta gamma");
    // The engine's own path for an edit is a full replacement, which is what the
    // adapter ultimately performs through the provider.
    fx.protect(&path, Verb::Edit, Mutation::Write(b"alpha BETA gamma".to_vec())).unwrap();
    let snaps = fx.snapshots(&path);
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"alpha beta gamma");
}

#[test]
fn t04_delete_is_fully_recoverable() {
    let mut fx = Fx::new("t04");
    let path = fx.write("d.txt", b"content to preserve");
    fx.protect(&path, Verb::Delete, Mutation::Delete).unwrap();
    assert!(!path.exists());
    let snaps = fx.snapshots(&path);
    assert_eq!(snaps[0].prior_state, "present");
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"content to preserve");
}

#[test]
fn t05_empty_file_round_trips() {
    let mut fx = Fx::new("t05");
    let path = fx.write("z.txt", b"");
    fx.protect(&path, Verb::Update, Mutation::Write(b"filled".to_vec())).unwrap();
    let snaps = fx.snapshots(&path);
    assert_eq!(snaps[0].byte_length, 0);
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"");
}

#[test]
fn t06_binary_bytes_are_hash_identical_after_restore() {
    let mut fx = Fx::new("t06");
    let original: Vec<u8> = (0u8..=255).cycle().take(8192).collect();
    let path = fx.write("b.bin", &original);
    fx.protect(&path, Verb::Update, Mutation::Write(vec![0xAB; 64])).unwrap();
    let snaps = fx.snapshots(&path);
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    let restored = std::fs::read(&path).unwrap();
    assert_eq!(Blake3Hash::of_bytes(&restored), Blake3Hash::of_bytes(&original));
}

#[test]
fn t07_every_version_is_listed() {
    let mut fx = Fx::new("t07");
    let path = fx.write("v.txt", b"v0");
    for i in 1..=4 {
        fx.protect(&path, Verb::Update, Mutation::Write(format!("v{i}").into_bytes())).unwrap();
    }
    let snaps = fx.snapshots(&path);
    assert_eq!(snaps.len(), 4);
    for (i, expected) in [b"v0".as_slice(), b"v1", b"v2", b"v3"].iter().enumerate() {
        let want = Blake3Hash::of_bytes(expected).to_hex();
        assert!(
            snaps.iter().any(|s| s.blob_hash.as_deref() == Some(want.as_str())),
            "version {i} missing from the snapshot list"
        );
    }
}

#[test]
fn t08_corrupted_blob_refuses_restore() {
    let mut fx = Fx::new("t08");
    let path = fx.write("c.txt", b"good");
    fx.protect(&path, Verb::Update, Mutation::Write(b"changed".to_vec())).unwrap();
    let snaps = fx.snapshots(&path);
    let hash = Blake3Hash::from_hex(snaps[0].blob_hash.as_deref().unwrap()).unwrap();
    std::fs::write(fx.engine.blobs().path_for(hash), b"tampered").unwrap();
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let err = rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap_err();
    assert_eq!(err.code(), ErrorCode::BlobHashMismatch);
    assert_eq!(std::fs::read(&path).unwrap(), b"changed", "failed restore must not touch the file");
}

#[test]
fn t09_manifest_corruption_is_detected() {
    let mut fx = Fx::new("t09");
    let path = fx.write("m.txt", b"data");
    let out = fx.protect(&path, Verb::Update, Mutation::Write(b"next".to_vec())).unwrap();
    // Break the on-disk manifest: recovery must not trust it.
    let manifest_path = fx.engine.manifests().path_for(out.snapshot_id);
    std::fs::write(&manifest_path, b"{ this is not json").unwrap();
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let err = rec.manifest_for(&fx.conn, out.snapshot_id).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ManifestFailed);
}

#[test]
fn t11_database_unavailable_refuses_protect() {
    // A vault whose database directory cannot be created must refuse, not degrade.
    let root = std::env::temp_dir().join(format!("dshdb-t11-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    // Make the vault root a FILE so the layout cannot be created beneath it.
    let bad_vault = root.join("not-a-directory");
    std::fs::write(&bad_vault, b"x").unwrap();
    let result = Engine::new(VaultConfig::at(&bad_vault));
    assert!(result.is_err(), "a vault rooted at a file must fail to open");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn t12_conflicting_write_is_refused_not_silent() {
    let mut fx = Fx::new("t12");
    let path = fx.write("wl.txt", b"v1");
    fx.protect(&path, Verb::Update, Mutation::Write(b"v2".to_vec())).unwrap();
    // Creating over an existing file must fail rather than clobber.
    let err = fx.protect(&path, Verb::Create, Mutation::Write(b"v3".to_vec())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::VersionConflict);
    assert_eq!(std::fs::read(&path).unwrap(), b"v2");
}

#[test]
fn t13_repeat_restore_is_idempotent() {
    let mut fx = Fx::new("t13");
    let path = fx.write("i.txt", b"base");
    fx.protect(&path, Verb::Update, Mutation::Write(b"next".to_vec())).unwrap();
    let snaps = fx.snapshots(&path);
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    assert!(matches!(
        rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap(),
        RecoveryOutcome::Restored { .. }
    ));
    let first = std::fs::read(&path).unwrap();
    for _ in 0..3 {
        assert!(matches!(
            rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap(),
            RecoveryOutcome::AlreadyIntact
        ));
    }
    assert_eq!(std::fs::read(&path).unwrap(), first);
}

#[test]
fn t14_incomplete_transactions_are_identified() {
    let mut fx = Fx::new("t14");
    let path = fx.write("u.txt", b"hold");
    let txn = fx
        .engine
        .prepare(&mut fx.conn, &fx.ws, path.to_str().unwrap(), Verb::Update, None)
        .unwrap();
    let unfinished = storage::unfinished_transactions(&fx.conn).unwrap();
    assert_eq!(unfinished.len(), 1);
    assert_eq!(unfinished[0].txn_id, txn.txn_id);
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let reports = rec.reconcile_unfinished(&mut fx.conn, false).unwrap();
    assert_eq!(reports[0].decision, "aborted");
    assert_eq!(fx.state(&txn.txn_id), Some(TxnState::Aborted));
    assert_eq!(std::fs::read(&path).unwrap(), b"hold");
}

#[test]
fn t15_oversized_file_is_refused_with_a_clear_code() {
    let mut fx = Fx::new("t15");
    let path = fx.path("huge.bin");
    // Write just past the configured cap without allocating the whole file.
    let file = std::fs::File::create(&path).unwrap();
    file.set_len(fx.engine.config().max_protected_file_bytes + 1).unwrap();
    drop(file);
    let err = fx.protect(&path, Verb::Update, Mutation::Write(b"x".to_vec())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert!(err.to_string().contains("protected-file limit"));
    // Prove nothing was written over it.
    assert_eq!(std::fs::metadata(&path).unwrap().len(), fx.engine.config().max_protected_file_bytes + 1);
}

// ---------------------------------------------- the eight fault windows

/// Assert the standard fail-closed invariant: after a fault at `point`, the file
/// contents equal `expected_after` and no transaction is left committed-by-accident.
fn run_fault(label: &str, point: FaultPoint, expect_file: &[u8], expect_state: Option<TxnState>) {
    let mut fx = Fx::new(label);
    let path = fx.write("f.txt", b"PRIOR");
    fx.engine.faults().arm(point);
    let outcome = fx.protect(&path, Verb::Update, Mutation::Write(b"NEW".to_vec()));
    let err = outcome.expect_err(&format!("{} must fail", point.as_str()));
    assert_eq!(err.code(), ErrorCode::InjectedFault, "{} wrong error", point.as_str());

    let on_disk = std::fs::read(&path).unwrap();
    assert_eq!(
        on_disk,
        expect_file,
        "{} left unexpected file content",
        point.as_str()
    );

    let unfinished = storage::unfinished_transactions(&fx.conn).unwrap();
    match expect_state {
        None => {
            assert!(
                unfinished.is_empty(),
                "{} should leave no unfinished transaction, found {:?}",
                point.as_str(),
                unfinished.iter().map(|t| (t.txn_id.clone(), t.state)).collect::<Vec<_>>()
            );
        }
        Some(state) => {
            assert_eq!(unfinished.len(), 1, "{} should leave one unfinished txn", point.as_str());
            assert_eq!(unfinished[0].state, state, "{} wrong state", point.as_str());
        }
    }
}

#[test]
fn f1_before_blob_write() {
    // The pre-image was never stored; the file must be untouched and no durable
    // transaction may exist that promises a pre-image.
    run_fault("f1", FaultPoint::BeforeBlobWrite, b"PRIOR", None);
}

#[test]
fn f2_after_blob_write() {
    // Blob durable, but PREPARED never reached: file untouched.
    run_fault("f2", FaultPoint::AfterBlobWrite, b"PRIOR", None);
}

#[test]
fn f3_after_manifest_write() {
    run_fault("f3", FaultPoint::AfterManifestWrite, b"PRIOR", None);
}

#[test]
fn f4_after_prepared_persisted() {
    // The pre-image IS durable here; the file must still be untouched, and the
    // PREPARED row must exist so recovery can see it.
    run_fault("f4", FaultPoint::AfterPreparedPersisted, b"PRIOR", Some(TxnState::Prepared));
}

#[test]
fn f5_before_file_mutation() {
    run_fault("f5", FaultPoint::BeforeFileMutation, b"PRIOR", Some(TxnState::Applying));
}

#[test]
fn f6_after_file_mutation() {
    // The file WAS changed and the state is APPLYING: recovery must promote it.
    run_fault("f6", FaultPoint::AfterFileMutation, b"NEW", Some(TxnState::Applying));
}

#[test]
fn f7_before_committed() {
    run_fault("f7", FaultPoint::BeforeCommitted, b"NEW", Some(TxnState::Applying));
}

#[test]
fn f8_after_committed() {
    // The write fully succeeded and was committed before the fault fired, so no
    // unfinished transaction remains; the file holds the new content.
    let mut fx = Fx::new("f8");
    let path = fx.write("f.txt", b"PRIOR");
    fx.engine.faults().arm(FaultPoint::AfterCommitted);
    let err = fx.protect(&path, Verb::Update, Mutation::Write(b"NEW".to_vec())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InjectedFault);
    assert_eq!(std::fs::read(&path).unwrap(), b"NEW");
    assert!(storage::unfinished_transactions(&fx.conn).unwrap().is_empty());
    let committed: i64 = fx
        .conn
        .query_row("SELECT COUNT(*) FROM \"transaction\" WHERE state='COMMITTED'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(committed, 1);
}

/// Recovery after each fault must reach a defensible state and never lose the
/// pre-image when one was recorded.
#[test]
fn recovery_after_each_fault_is_defensible() {
    for point in FaultPoint::all() {
        let mut fx = Fx::new(&format!("rec-{}", point.as_str()));
        let path = fx.write("f.txt", b"PRIOR");
        fx.engine.faults().arm(point);
        let _ = fx.protect(&path, Verb::Update, Mutation::Write(b"NEW".to_vec()));

        let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
        let reports = rec.reconcile_unfinished(&mut fx.conn, false).unwrap();

        // Whatever recovery decided, a second pass must agree and change nothing.
        let reports2 = rec.reconcile_unfinished(&mut fx.conn, false).unwrap();
        assert!(
            reports2.is_empty(),
            "{}: recovery was not idempotent, second pass had {} reports",
            point.as_str(),
            reports2.len()
        );

        // If the file holds NEW content then the transaction must end COMMITTED;
        // if it holds PRIOR then ABORTED. Never anything else.
        let on_disk = std::fs::read(&path).unwrap();
        let committed: i64 = fx
            .conn
            .query_row("SELECT COUNT(*) FROM \"transaction\" WHERE state='COMMITTED'", [], |r| r.get(0))
            .unwrap();
        let aborted: i64 = fx
            .conn
            .query_row("SELECT COUNT(*) FROM \"transaction\" WHERE state IN ('ABORTED')", [], |r| r.get(0))
            .unwrap();
        match on_disk.as_slice() {
            b"NEW" => assert_eq!(committed, 1, "{}: file has NEW but txn not COMMITTED", point.as_str()),
            b"PRIOR" => assert_eq!(aborted, 1, "{}: file has PRIOR but txn not ABORTED", point.as_str()),
            other => panic!("{}: unexpected content {:?}", point.as_str(), other),
        }
        assert!(reports.len() <= 1);
    }
}

// ------------------------------------------------------------ integrity

#[test]
fn integrity_reports_a_corrupted_vault() {
    let mut fx = Fx::new("integ");
    let path = fx.write("x.txt", b"content");
    fx.protect(&path, Verb::Update, Mutation::Write(b"changed".to_vec())).unwrap();
    let snaps = fx.snapshots(&path);
    let hash = Blake3Hash::from_hex(snaps[0].blob_hash.as_deref().unwrap()).unwrap();

    let healthy = integrity::check_all(&fx.conn, fx.engine.blobs(), fx.engine.manifests()).unwrap();
    assert!(healthy.all_ok(), "expected a healthy vault: {:?}", healthy.checks);

    std::fs::write(fx.engine.blobs().path_for(hash), b"bitrot").unwrap();
    let broken = integrity::check_all(&fx.conn, fx.engine.blobs(), fx.engine.manifests()).unwrap();
    assert!(!broken.all_ok(), "integrity must notice the corrupted blob");
    let failed: Vec<&str> = broken
        .checks
        .iter()
        .filter(|c| c.verdict == integrity::CheckVerdict::Problem)
        .map(|c| c.name.as_str())
        .collect();
    assert!(failed.contains(&"blob_integrity"), "got failed checks {failed:?}");
}

#[test]
fn external_change_after_snapshot_is_reported_as_conflict() {
    let mut fx = Fx::new("ext");
    let path = fx.write("x.txt", b"v1");
    fx.protect(&path, Verb::Update, Mutation::Write(b"v2".to_vec())).unwrap();
    // Someone else writes.
    std::fs::write(&path, b"EXTERNAL").unwrap();
    let snaps = fx.snapshots(&path);
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    let outcome = rec.restore(&mut fx.conn, snaps[0].snapshot_id, false).unwrap();
    assert!(matches!(outcome, RecoveryOutcome::Conflict { .. }));
    assert_eq!(std::fs::read(&path).unwrap(), b"EXTERNAL", "external data must survive");
}

#[test]
fn disk_relation_distinguishes_prior_intended_and_neither() {
    let mut fx = Fx::new("relation");
    let path = fx.write("x.txt", b"PRIOR");
    let prior = hash_path(&path).unwrap();
    let intended = Blake3Hash::of_bytes(b"INTENDED");
    let rec = Recovery::new(fx.engine.blobs(), fx.engine.manifests());
    assert_eq!(
        rec.relation(path.to_str().unwrap(), Some(prior), Some(intended)).unwrap(),
        DiskRelation::MatchesPrior
    );
    std::fs::write(&path, b"INTENDED").unwrap();
    assert_eq!(
        rec.relation(path.to_str().unwrap(), Some(prior), Some(intended)).unwrap(),
        DiskRelation::MatchesIntended
    );
    std::fs::write(&path, b"SOMETHING ELSE").unwrap();
    assert_eq!(
        rec.relation(path.to_str().unwrap(), Some(prior), Some(intended)).unwrap(),
        DiskRelation::MatchesNeither
    );
}
