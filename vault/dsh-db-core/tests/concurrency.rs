//! Concurrency behaviour.
//!
//! The engine serialises per process by design (one daemon, one connection). These
//! tests establish exactly what that does and does not protect:
//!
//! * Concurrent writes through ONE engine never silently overwrite: each produces
//!   its own transaction and its own recoverable pre-image.
//! * Concurrent access across PROCESSES is not serialised by the engine, and the
//!   daemon is the place that serialisation comes from. A test that asserted
//!   cross-process safety here would be asserting something the code does not do,
//!   so it asserts the opposite: an external writer is DETECTED as a conflict
//!   rather than silently overwritten.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use dsh_db_core::blob::Blake3Hash;
use dsh_db_core::protect::Mutation;
use dsh_db_core::recovery::{Recovery, RecoveryOutcome};
use dsh_db_core::{Engine, VaultConfig, Verb};

fn fixture(label: &str) -> (PathBuf, PathBuf, String, Engine, std::sync::Mutex<rusqlite::Connection>) {
    let root = std::env::temp_dir().join(format!(
        "dshdb-conc-{label}-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let vault = root.join("vault");
    let workspace = root.join("ws");
    std::fs::create_dir_all(&vault).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();
    let engine = Engine::new(VaultConfig::at(&vault)).unwrap();
    let conn = dsh_db_core::storage::open_vault(&engine.config()).unwrap();
    let ws = workspace.to_string_lossy().to_string();
    (root, workspace, ws, engine, Mutex::new(conn))
}

#[test]
fn sequential_writes_to_one_file_all_produce_versions() {
    let (root, workspace, ws, engine, conn) = fixture("seq");
    let path = workspace.join("f.txt");
    std::fs::write(&path, b"v0").unwrap();

    for i in 1..=20 {
        let mut guard = conn.lock().unwrap();
        engine
            .protect_and_apply(
                &mut guard,
                &ws,
                path.to_str().unwrap(),
                Verb::Update,
                Mutation::Write(format!("v{i}").into_bytes()),
            )
            .unwrap();
    }
    let snaps = Recovery::snapshots_for_path(&conn.lock().unwrap(), &canonical(&path)).unwrap();
    assert_eq!(snaps.len(), 20, "every write must keep its own pre-image");
    // Every snapshot's blob must still verify.
    for snap in &snaps {
        let hash = Blake3Hash::from_hex(snap.blob_hash.as_deref().unwrap()).unwrap();
        engine.blobs().verify(hash).unwrap();
    }
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn writes_to_different_files_do_not_interfere() {
    let (root, workspace, ws, engine, conn) = fixture("multi");
    for i in 0..10 {
        std::fs::write(workspace.join(format!("f{i}.txt")), format!("orig{i}")).unwrap();
    }
    for i in 0..10 {
        let path = workspace.join(format!("f{i}.txt"));
        let mut guard = conn.lock().unwrap();
        engine
            .protect_and_apply(
                &mut guard,
                &ws,
                path.to_str().unwrap(),
                Verb::Update,
                Mutation::Write(format!("new{i}").into_bytes()),
            )
            .unwrap();
    }
    for i in 0..10 {
        assert_eq!(
            std::fs::read(workspace.join(format!("f{i}.txt"))).unwrap(),
            format!("new{i}").into_bytes()
        );
        assert_eq!(
            Recovery::snapshots_for_path(&conn.lock().unwrap(), &canonical(&workspace.join(format!("f{i}.txt"))))
                .unwrap()
                .len(),
            1
        );
    }
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn external_writer_between_snapshot_and_restore_is_a_conflict() {
    let (root, workspace, ws, engine, conn) = fixture("external");
    let path = workspace.join("f.txt");
    std::fs::write(&path, b"v1").unwrap();
    {
        let mut guard = conn.lock().unwrap();
        engine
            .protect_and_apply(
                &mut guard,
                &ws,
                path.to_str().unwrap(),
                Verb::Update,
                Mutation::Write(b"v2".to_vec()),
            )
            .unwrap();
    }
    // A different process (simulated by a direct write) changes the file.
    std::fs::write(&path, b"OTHER AGENT OUTPUT").unwrap();

    let snaps = Recovery::snapshots_for_path(&conn.lock().unwrap(), &canonical(&path)).unwrap();
    let recovery = Recovery::new(engine.blobs(), engine.manifests());
    let mut guard = conn.lock().unwrap();
    let outcome = recovery.restore(&mut guard, snaps[0].snapshot_id, false).unwrap();
    assert!(
        matches!(outcome, RecoveryOutcome::Conflict { .. }),
        "a concurrent external write must be reported, not overwritten"
    );
    drop(guard);
    assert_eq!(std::fs::read(&path).unwrap(), b"OTHER AGENT OUTPUT");
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn two_engines_over_one_vault_do_not_corrupt_the_database() {
    // Two engine instances in one process against the same vault files: the
    // SQLite layer must serialise them, and every blob must remain valid.
    let (root, workspace, ws, _engine, conn) = fixture("twovault");
    drop(conn);
    let path = workspace.join("shared.txt");
    std::fs::write(&path, b"start").unwrap();

    let config = VaultConfig::at(root.join("vault"));
    let engine_a = Arc::new(Engine::new(config.clone()).unwrap());
    let engine_b = Arc::new(Engine::new(config.clone()).unwrap());

    let ws_a = ws.clone();
    let ws_b = ws.clone();
    let p_a = path.clone();
    let p_b = path.clone();
    let a = std::thread::spawn(move || {
        let mut conn = dsh_db_core::storage::open_vault(engine_a.config()).unwrap();
        (0..5).map(|i| {
            engine_a
                .protect_and_apply(&mut conn, &ws_a, p_a.to_str().unwrap(), Verb::Update,
                    Mutation::Write(format!("a{i}").into_bytes()))
                .map(|_| ())
        }).collect::<Vec<_>>()
    });
    let b = std::thread::spawn(move || {
        let mut conn = dsh_db_core::storage::open_vault(engine_b.config()).unwrap();
        (0..5).map(|i| {
            engine_b
                .protect_and_apply(&mut conn, &ws_b, p_b.to_str().unwrap(), Verb::Update,
                    Mutation::Write(format!("b{i}").into_bytes()))
                .map(|_| ())
        }).collect::<Vec<_>>()
    });
    let a_results = a.join().unwrap();
    let b_results = b.join().unwrap();

    let successes = a_results.iter().filter(|r| r.is_ok()).count()
        + b_results.iter().filter(|r| r.is_ok()).count();
    // SQLite may report a busy timeout under contention; what must never happen
    // is a successful write whose pre-image is missing.
    let conn = dsh_db_core::storage::open_vault(&config).unwrap();
    let snaps = Recovery::snapshots_for_path(&conn, &canonical(&path)).unwrap();

    // A snapshot row is written during `prepare`, before the transaction commits.
    // A write that is later aborted — because the file changed between prepare and
    // apply, because a guard tripped, or because the transaction failed — legitimately
    // leaves its already-captured pre-image behind. That snapshot is not garbage:
    // it is real data captured from the file, and keeping it is the safe direction.
    //
    // So the invariant is not "snapshots == successes". It is the one that actually
    // protects data:
    //
    //   * every success has at least one snapshot (nothing was overwritten unrecorded);
    //   * every snapshot's blob is present and intact;
    //   * snapshot count is never BELOW the success count.
    assert!(
        snaps.len() >= successes,
        "{successes} writes succeeded but only {} snapshots were recorded; \
         a successful write must never overwrite data without a recorded pre-image",
        snaps.len()
    );
    assert!(
        successes > 0,
        "at least some concurrent writes should have succeeded"
    );
    for snap in &snaps {
        if let Some(hex) = snap.blob_hash.as_deref() {
            let hash = Blake3Hash::from_hex(hex).unwrap();
            Engine::new(config.clone()).unwrap().blobs().verify(hash).unwrap();
        }
    }
    std::fs::remove_dir_all(&root).ok();
}

fn canonical(path: &std::path::Path) -> String {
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
