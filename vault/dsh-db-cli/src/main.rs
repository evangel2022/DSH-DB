//! The `dsh-db` recovery and inspection CLI.
//!
//! Two operating modes, chosen deliberately:
//!
//! * **Offline** (default): opens the SQLite database and blob store directly.
//!   This is what an operator uses when the daemon is down, which is exactly
//!   when recovery matters most.
//! * **Online** (`--daemon`): forwards to a running daemon over its pipe, for a
//!   live view while an agent is working.
//!
//! Commands:
//!   dsh-db status
//!   dsh-db snapshot list
//!   dsh-db snapshot verify <id>
//!   dsh-db snapshot restore <id> [--force]
//!   dsh-db transaction list
//!   dsh-db transaction inspect <txn-id>
//!   dsh-db recovery list
//!   dsh-db recovery run [--dry-run]
//!   dsh-db integrity check

use std::path::PathBuf;

use dsh_db_core::config::VaultConfig;
use dsh_db_core::integrity;
use dsh_db_core::recovery::{Recovery, RecoveryOutcome};
use dsh_db_core::storage;
use dsh_db_ipc::{Client, Op};

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut vault = VaultConfig::default().root;
    let mut use_daemon = false;

    // Global flags may appear anywhere.
    let mut filtered = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--vault" => {
                index += 1;
                if index < args.len() {
                    vault = PathBuf::from(&args[index]);
                }
            }
            "--daemon" => use_daemon = true,
            other => filtered.push(other.to_string()),
        }
        index += 1;
    }
    args = filtered;

    if args.is_empty() || args[0] == "help" || args[0] == "--help" {
        print_help();
        return;
    }

    // There is no machine-specific default vault. Refusing here, rather than
    // letting an empty path degrade into "the current directory", keeps the tool
    // from creating or reading a Vault somewhere the caller never named.
    if vault.as_os_str().is_empty() {
        println!(
            "{}",
            serde_json::json!({
                "ok": false,
                "error": "missing --vault <path>: dsh-db needs an explicit vault directory"
            })
        );
        std::process::exit(1);
    }

    let result = if use_daemon {
        run_online(&vault, &args)
    } else {
        run_offline(&vault, &args)
    };

    match result {
        Ok(()) => {}
        Err(message) => {
            println!("{}", serde_json::json!({ "ok": false, "error": message }));
            std::process::exit(1);
        }
    }
}

fn print_help() {
    println!(
        "dsh-db --vault <path> [--daemon] <command>\n\
         \n\
         commands:\n\
         \x20 status                        vault identity and counters\n\
         \x20 snapshot list                 list recorded file versions\n\
         \x20 snapshot verify <id>          verify a snapshot's blob end to end\n\
         \x20 snapshot restore <id> [--force]\n\
         \x20 transaction list              list transactions including unfinished ones\n\
         \x20 transaction inspect <txn-id>  show one transaction's operations\n\
         \x20 recovery list                 list unfinished transactions needing attention\n\
         \x20 recovery run [--dry-run]      resolve unfinished transactions by inspection\n\
         \x20 integrity check               full vault consistency report\n\
         \x20 recent [--limit N]            most recent activity\n\
         \x20 backup create  <backup-root>  create a local same-disk recovery backup\n\
         \x20 backup list    <backup-root>\n\
         \x20 backup verify  <backup-root> <backup-id>\n\
         \x20 backup restore <backup-root> <backup-id> <new-directory>\n\
         \n\
         --vault and <backup-root> are never inferred; pass them explicitly."
    );
}

/// Whether a command needs the exclusive vault write lock.
enum Intent {
    /// Reads only; safe to run beside a daemon.
    ReadOnly,
    /// Modifies the vault; must hold the lock.
    Mutating {
        /// A short description used in lock diagnostics.
        operation: String,
    },
}

/// Classify a command by its **actual effect on the vault**, audited from the
/// call path in [`run_offline`], not inferred from its name.
///
/// The distinction that matters: does the command call
/// `Recovery::restore`, `Recovery::reconcile_unfinished(dry_run=false)`,
/// `Backup::create`, or `Backup::prune`? Those are the only four paths that write.
fn command_intent(args: &[String]) -> Intent {
    let has = |flag: &str| args.iter().any(|a| a == flag);
    match args.first().map(String::as_str) {
        // Read-only: SQLite reads under WAL give a consistent snapshot, and these
        // commands never touch files on disk.
        Some("status")
        | Some("integrity")
        | Some("transaction")
        | Some("list")
        | None => Intent::ReadOnly,

        Some("snapshot") => match args.get(1).map(String::as_str) {
            // `list` and `verify` only read rows and hash blobs.
            Some("list") | Some("verify") => Intent::ReadOnly,
            // `restore` writes the protected file back to disk.
            Some("restore") => Intent::Mutating {
                operation: "snapshot restore".into(),
            },
            // An unknown subcommand is rejected later; treat as read-only so the
            // error is the unknown-command error, not a lock error.
            _ => Intent::ReadOnly,
        },

        Some("recovery") => match args.get(1).map(String::as_str) {
            Some("list") => Intent::ReadOnly,
            // `run` moves transaction states; with --dry-run it only reports.
            Some("run") => {
                if has("--dry-run") {
                    Intent::ReadOnly
                } else {
                    Intent::Mutating {
                        operation: "recovery run".into(),
                    }
                }
            }
            _ => Intent::ReadOnly,
        },

        Some("backup") => match args.get(1).map(String::as_str) {
            // `list` reads directories and `verify` hashes backup files; neither
            // touches the vault's database or blobs.
            Some("list") | Some("verify") => Intent::ReadOnly,
            // `create` copies the vault (opens the DB and checkpoints it);
            // `prune` deletes backup versions; `restore` writes a new vault.
            Some("create") => Intent::Mutating {
                operation: "backup create".into(),
            },
            Some("prune") => Intent::Mutating {
                operation: "backup prune".into(),
            },
            Some("restore") => Intent::Mutating {
                operation: "backup restore".into(),
            },
            _ => Intent::ReadOnly,
        },

        _ => Intent::ReadOnly,
    }
}

/// Forward a mutating command to the running daemon over its pipe.
///
/// The daemon already serialises every request against agent activity, so routing
/// the write through it is strictly safer than racing it with a second writer.
/// Only the operations the protocol exposes can be forwarded; anything else is
/// refused rather than silently performed unlocked.
fn forward_to_daemon(vault: &PathBuf, args: &[String]) -> Result<(), String> {
    let mut client = Client::connect(vault).map_err(|e| e.to_string())?;
    let has = |flag: &str| args.iter().any(|a| a == flag);

    let op = match args.first().map(String::as_str) {
        Some("snapshot") => match args.get(1).map(String::as_str) {
            Some("restore") => Op::Restore {
                snapshot_id: args
                    .get(2)
                    .and_then(|v| v.parse().ok())
                    .ok_or("snapshot restore requires an integer id")?,
                force: has("--force"),
            },
            other => {
                return Err(format!(
                    "cannot forward snapshot {other:?} to a running daemon; \
                     stop the daemon and retry"
                ));
            }
        },
        Some("recovery") => Op::Reconcile { dry_run: false },
        Some("backup") => {
            return Err(
                "backup operations cannot be forwarded to a running daemon in this build; \
                 stop the daemon and retry (the daemon holds the vault lock)"
                    .into(),
            );
        }
        other => {
            return Err(format!(
                "cannot forward {other:?} to a running daemon; stop the daemon and retry"
            ));
        }
    };

    let payload = client.call(op).map_err(|e| e.to_string())?;
    println!("{}", serde_json::json!({ "ok": true, "forwarded_to_daemon": true, "payload": payload }));
    Ok(())
}

fn run_offline(vault: &PathBuf, args: &[String]) -> Result<(), String> {
    let config = VaultConfig::at(vault);
    config.verify_root().map_err(|e| e.to_string())?;

    // ---- R8: classify BEFORE opening anything ----
    //
    // Classification is by the command's *actual effect on the vault*, audited
    // from its call path, not from its name:
    //
    //   status, snapshot list/verify, transaction list/inspect,
    //   recovery list, integrity check, backup list/verify
    //       -> READ_ONLY.  No exclusive lock: they only read SQLite and files,
    //          and SQLite already provides a consistent read snapshot under WAL.
    //          Taking the write lock here would make a read-only inspection
    //          impossible while a daemon is running, which is the opposite of
    //          what an operator needs during an incident.
    //
    //   snapshot restore, recovery run (without --dry-run), backup create,
    //   backup prune
    //       -> MUTATING. Exclusive lock required.
    let intent = command_intent(args);
    let _write_guard = match intent {
        Intent::ReadOnly => None,
        Intent::Mutating { operation } => {
            // A running daemon OWNS the vault. Refusing outright would break the
            // most common operational workflow (restore an earlier version while
            // DSH is running), so instead we forward the write to the daemon over
            // IPC, which serialises it against agent activity by construction.
            if dsh_db_ipc::vault_lock::is_held(vault).map_err(|e| e.to_string())? {
                eprintln!(
                    "dsh-db: a daemon owns vault {}; forwarding '{}' to it over IPC",
                    vault.display(),
                    operation
                );
                return forward_to_daemon(vault, args);
            }
            // No daemon: take the exclusive lock ourselves. Acquiring the guard IS
            // taking the lock, so there is no check-then-act window.
            let guard = dsh_db_ipc::vault_lock::ExclusiveWriter::acquire(vault, &operation)
                .map_err(|e| e.to_string())?;
            eprintln!(
                "dsh-db: holding exclusive vault lock {} for {}",
                guard.vault_id(),
                guard.operation()
            );
            Some(guard)
        }
    };

    let mut conn = storage::open_vault(&config).map_err(|e| e.to_string())?;
    let engine = dsh_db_core::protect::Engine::new(config.clone()).map_err(|e| e.to_string())?;
    let recovery = Recovery::new(engine.blobs(), engine.manifests());

    let emit = |value: serde_json::Value| println!("{value}");

    match args[0].as_str() {
        "status" => {
            let snapshots = Recovery::list_snapshots(&conn, 1_000_000)
                .map(|s| s.len())
                .unwrap_or(0);
            let unfinished = storage::unfinished_transactions(&conn)
                .map(|t| t.len())
                .unwrap_or(0);
            let blobs: i64 = conn
                .query_row("SELECT COUNT(*) FROM blob", [], |r| r.get(0))
                .unwrap_or_else(|_| {
                    // A fallback that keeps the value honest.
                    -1
                });
            // G1-D1 P0-1: the eight counter fields are unchanged, so every
            // existing consumer keeps working. The protection block is added
            // alongside them.
            //
            // The block is what stops `ok: true` from being read as "the files
            // are protected and unmodified". It is computed here rather than
            // fetched over IPC because `status` is classified READ_ONLY and never
            // forwards; the daemon's `Hello` returns a different shape (protocol
            // handshake), so there is no second source to drift from.
            let protection = dsh_db_core::protection::ProtectionStatus::current();

            // G1-D2 WP-02: daemon liveness as an observation.
            //
            // The vault lock is the authoritative signal: a daemon holds it for its
            // whole life, so "lock free" proves no daemon serves this vault. A held
            // lock only proves *something* owns the vault, so unless a handshake
            // succeeded the answer stays UNKNOWN rather than being guessed.
            let lock_held = dsh_db_ipc::vault_lock::is_held(&config.root)
                .map_err(|e| e.to_string());
            let handshake_ok = if matches!(lock_held, Ok(true)) {
                // Something owns the vault; ask it directly. A failed handshake is
                // NOT evidence that no daemon is running.
                Some(
                    dsh_db_ipc::Client::connect(&config.root)
                        .and_then(|mut c| c.call(dsh_db_ipc::Op::Hello))
                        .is_ok(),
                )
            } else {
                None
            };
            let daemon_state = dsh_db_core::from_lock_observation(lock_held, handshake_ok);

            let mut payload = serde_json::json!({
                "ok": true,
                "vault": config.root.to_string_lossy(),
                "database": config.database_path().to_string_lossy(),
                "blobs_dir": config.blobs_dir().to_string_lossy(),
                "snapshots": snapshots,
                "blobs": blobs,
                "unfinished_transactions": unfinished,
                "core_version": dsh_db_core::CORE_VERSION,
                "daemon_running": daemon_state.as_bool(),
                "daemon_status": daemon_state.as_str(),
                "daemon_detail": daemon_state.detail(),
            });
            let block = protection.to_json();
            if let (Some(map), Some(extra)) = (payload.as_object_mut(), block.as_object()) {
                for (key, value) in extra {
                    map.insert(key.clone(), value.clone());
                }
            }
            emit(payload);
            Ok(())
        }

        "snapshot" => match args.get(1).map(String::as_str) {
            Some("list") => {
                // G1-D2 WP-03: optional filtering and pagination.
                //
                // Defaults reproduce the previous behaviour (newest 1000, unfiltered)
                // so existing consumers see the same rows. The extra keys are
                // additive, and `total` reports the pre-filter match count so a
                // caller can tell "no more pages" from "filtered everything away".
                let flag = |name: &str| -> Option<&str> {
                    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
                };
                let parse_usize = |name: &str| -> Result<Option<usize>, String> {
                    match flag(name) {
                        None => Ok(None),
                        Some(raw) => raw
                            .parse::<usize>()
                            .map(Some)
                            .map_err(|_| format!("{name} needs a non-negative integer, got {raw:?}")),
                    }
                };
                let parse_i64 = |name: &str| -> Result<Option<i64>, String> {
                    match flag(name) {
                        None => Ok(None),
                        Some(raw) => raw
                            .parse::<i64>()
                            .map(Some)
                            .map_err(|_| format!("{name} needs an integer, got {raw:?}")),
                    }
                };
                let limit = parse_usize("--limit")?.unwrap_or(1000);
                let offset = parse_usize("--offset")?.unwrap_or(0);
                let before = parse_i64("--before")?;
                let after = parse_i64("--after")?;
                if let (Some(lo), Some(hi)) = (after, before)
                    && lo > hi
                {
                    return Err(format!("--after ({lo}) must not be greater than --before ({hi})"));
                }

                // Fetch enough rows to satisfy the offset, then page in memory. The
                // store has no SQL paging yet, and the vault is small by design; if
                // it ever grows, `list_snapshots` gains a limit/offset instead.
                let mut snaps = Recovery::list_snapshots(&conn, 1_000_000)
                    .map_err(|e| e.to_string())?;
                snaps.retain(|s| {
                    before.is_none_or(|hi| s.created_at_ns <= hi)
                        && after.is_none_or(|lo| s.created_at_ns >= lo)
                });
                let matched = snaps.len();
                let rows: Vec<_> = snaps
                    .iter()
                    .skip(offset)
                    .take(limit)
                    .map(|s| {
                        serde_json::json!({
                            "snapshot_id": s.snapshot_id,
                            "txn_id": s.txn_id,
                            "canonical_path": s.canonical_path,
                            "prior_state": s.prior_state,
                            "blob_hash": s.blob_hash,
                            "byte_length": s.byte_length,
                            "created_at_ns": s.created_at_ns,
                        })
                    })
                    .collect();
                emit(serde_json::json!({
                    "ok": true,
                    "count": rows.len(),
                    "total": matched,
                    "offset": offset,
                    "limit": limit,
                    "snapshots": rows,
                }));
                Ok(())
            }
            Some("verify") => {
                let id: i64 = args
                    .get(2)
                    .and_then(|v| v.parse().ok())
                    .ok_or("snapshot verify requires an integer id")?;
                recovery.verify_snapshot(&conn, id).map_err(|e| e.to_string())?;
                emit(serde_json::json!({ "ok": true, "snapshot_id": id, "verified": true }));
                Ok(())
            }
            Some("restore") => {
                let id: i64 = args
                    .get(2)
                    .and_then(|v| v.parse().ok())
                    .ok_or("snapshot restore requires an integer id")?;
                let force = args.iter().any(|a| a == "--force");
                let outcome = recovery.restore(&mut conn, id, force).map_err(|e| e.to_string())?;
                match outcome {
                    RecoveryOutcome::Restored { hash } => emit(serde_json::json!({
                        "ok": true, "outcome": "restored", "hash": hash.to_hex(),
                    })),
                    RecoveryOutcome::AlreadyIntact => emit(serde_json::json!({
                        "ok": true, "outcome": "already_intact",
                    })),
                    RecoveryOutcome::Conflict { detail } => emit(serde_json::json!({
                        "ok": false, "outcome": "conflict", "detail": detail,
                    })),
                    RecoveryOutcome::Resolved { state } => emit(serde_json::json!({
                        "ok": true, "outcome": "resolved", "state": state.as_str(),
                    })),
                }
                Ok(())
            }
            _ => Err("expected snapshot list|verify|restore".into()),
        },

        // G1-D2 WP-04: a compact "what happened recently" view.
        //
        // Everything here is composed from records the vault already keeps — no
        // parallel activity log. Two honest omissions are recorded in the output
        // as `unavailable` rather than being faked:
        //   * restores are not a separate record type (a restore is not written to
        //     the transaction log today), so no "recent restores" section is shown;
        //   * writes that bypassed the provider (shell/PTY) are invisible here by
        //     construction, which `status.protection` already states.
        "recent" => {
            let limit = args
                .iter()
                .position(|a| a == "--limit")
                .and_then(|i| args.get(i + 1))
                .map(|raw| {
                    raw.parse::<usize>()
                        .map_err(|_| format!("--limit needs a non-negative integer, got {raw:?}"))
                })
                .transpose()?
                .unwrap_or(10);

            let mut snap_stmt = conn
                .prepare(
                    "SELECT s.snapshot_id, s.txn_id, f.canonical_path, s.prior_state,
                            s.byte_length, s.created_at_ns
                     FROM snapshot s JOIN file_identity f ON f.file_id = s.file_id
                     ORDER BY s.created_at_ns DESC LIMIT ?1",
                )
                .map_err(|e| e.to_string())?;
            let snapshots: Vec<_> = snap_stmt
                .query_map([limit as i64], |r| {
                    Ok(serde_json::json!({
                        "kind": "snapshot",
                        "at_ns": r.get::<_, i64>(5)?,
                        "snapshot_id": r.get::<_, i64>(0)?,
                        "txn_id": r.get::<_, String>(1)?,
                        "path": r.get::<_, String>(2)?,
                        "prior_state": r.get::<_, String>(3)?,
                        "byte_length": r.get::<_, i64>(4)?,
                    }))
                })
                .map_err(|e| e.to_string())?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;

            let mut txn_stmt = conn
                .prepare(
                    "SELECT txn_id, verb, state, created_at_ns FROM \"transaction\"
                     ORDER BY created_at_ns DESC LIMIT ?1",
                )
                .map_err(|e| e.to_string())?;
            let transactions: Vec<_> = txn_stmt
                .query_map([limit as i64], |r| {
                    Ok(serde_json::json!({
                        "kind": "transaction",
                        "at_ns": r.get::<_, i64>(3)?,
                        "txn_id": r.get::<_, String>(0)?,
                        "verb": r.get::<_, String>(1)?,
                        "state": r.get::<_, String>(2)?,
                    }))
                })
                .map_err(|e| e.to_string())?
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())?;

            // Unfinished transactions are the ones an operator must see first.
            let unfinished = storage::unfinished_transactions(&conn)
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|t| serde_json::json!({
                    "kind": "unfinished",
                    "at_ns": t.created_at_ns,
                    "txn_id": t.txn_id,
                    "verb": t.verb,
                    "state": t.state.as_str(),
                }))
                .collect::<Vec<_>>();

            // One merged, newest-first stream. Ties break on transaction identity
            // so paging is stable.
            let mut events: Vec<serde_json::Value> =
                snapshots.into_iter().chain(transactions).chain(unfinished).collect();
            events.sort_by(|a, b| {
                let at = a["at_ns"].as_i64().unwrap_or(0);
                let bt = b["at_ns"].as_i64().unwrap_or(0);
                bt.cmp(&at).then_with(|| {
                    a["txn_id"].as_str().unwrap_or("").cmp(b["txn_id"].as_str().unwrap_or(""))
                })
            });
            events.truncate(limit);

            emit(serde_json::json!({
                "ok": true,
                "count": events.len(),
                "limit": limit,
                "order": "newest_first",
                "events": events,
                "unavailable": [
                    "recent restores: restores are not recorded as their own activity rows",
                    "out-of-process writes (shell/PTY): never recorded, see protection.shell"
                ],
            }));
            Ok(())
        }

        "transaction" => match args.get(1).map(String::as_str) {
            Some("list") => {
                let mut stmt = conn
                    .prepare(
                        "SELECT txn_id, verb, state, created_at_ns FROM \"transaction\"
                         ORDER BY created_at_ns DESC LIMIT 500",
                    )
                    .map_err(|e| e.to_string())?;
                let rows: Vec<_> = stmt
                    .query_map([], |r| {
                        Ok(serde_json::json!({
                            "txn_id": r.get::<_, String>(0)?,
                            "verb": r.get::<_, String>(1)?,
                            "state": r.get::<_, String>(2)?,
                            "created_at_ns": r.get::<_, i64>(3)?,
                        }))
                    })
                    .map_err(|e| e.to_string())?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| e.to_string())?;
                emit(serde_json::json!({ "ok": true, "count": rows.len(), "transactions": rows }));
                Ok(())
            }
            Some("inspect") => {
                let id = args.get(2).ok_or("transaction inspect requires a txn id")?;
                let row = storage::get_transaction(&conn, id).map_err(|e| e.to_string())?;
                let Some(row) = row else {
                    return Err(format!("transaction {id} not found"));
                };
                emit(serde_json::json!({
                    "ok": true,
                    "txn_id": row.txn_id,
                    "verb": row.verb,
                    "state": row.state.as_str(),
                    "created_at_ns": row.created_at_ns,
                    "settled_at_ns": row.settled_at_ns,
                    "note": row.note,
                }));
                Ok(())
            }
            _ => Err("expected transaction list|inspect".into()),
        },

        "recovery" => match args.get(1).map(String::as_str) {
            Some("list") => {
                let rows = storage::unfinished_transactions(&conn).map_err(|e| e.to_string())?;
                emit(serde_json::json!({
                    "ok": true,
                    "count": rows.len(),
                    "unfinished": rows.iter().map(|r| serde_json::json!({
                        "txn_id": r.txn_id,
                        "verb": r.verb,
                        "state": r.state.as_str(),
                        "created_at_ns": r.created_at_ns,
                    })).collect::<Vec<_>>(),
                }));
                Ok(())
            }
            Some("run") => {
                let dry = args.iter().any(|a| a == "--dry-run");
                let reports = recovery
                    .reconcile_unfinished(&mut conn, dry)
                    .map_err(|e| e.to_string())?;
                emit(serde_json::json!({
                    "ok": true,
                    "dry_run": dry,
                    "count": reports.len(),
                    "reports": reports.iter().map(|r| serde_json::json!({
                        "txn_id": r.txn_id,
                        "prior_state": r.prior_state,
                        "disk_relation": r.disk_relation,
                        "decision": r.decision,
                        "new_state": r.new_state.map(|s| s.as_str()),
                        "detail": r.detail,
                    })).collect::<Vec<_>>(),
                }));
                Ok(())
            }
            _ => Err("expected recovery list|run".into()),
        },

        "integrity" => {
            match args.get(1).map(String::as_str) {
                Some("check") | None => {
                    let report = integrity::check_all(&conn, engine.blobs(), engine.manifests())
                        .map_err(|e| e.to_string())?;
                    let ok = report.all_ok();
                    emit(serde_json::json!({ "ok": ok, "report": report }));
                    if ok { Ok(()) } else { Err("integrity problems found".into()) }
                }
                _ => Err("expected integrity check".into()),
            }
        }

        // ---- G1-C1-H2-R1: local same-disk recovery backup ----
        "backup" => {
            // The backup root has no machine-specific default: writing backups to a
            // guessed drive would silently place them somewhere the caller never
            // chose, and the backup location matters for recovery.
            let root = match args.get(2).cloned() {
                Some(path) => PathBuf::from(path),
                None => {
                    return Err(
                        "backup needs an explicit <backup-root>: the backup location is not inferred"
                            .into(),
                    )
                }
            };
            let retain: usize = args
                .iter()
                .position(|a| a == "--retain")
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse().ok())
                .unwrap_or(dsh_db_core::backup::DEFAULT_RETAIN_VERSIONS);
            let backup = dsh_db_core::backup::Backup::open_with_retention(&root, retain)
                .map_err(|e| e.to_string())?;
            match args.get(1).map(String::as_str) {
                Some("create") | None => {
                    let report = backup.create(&config.root).map_err(|e| e.to_string())?;
                    emit(serde_json::json!({
                        "ok": true,
                        "level": dsh_db_core::backup::BACKUP_LEVEL,
                        "backup_id": report.backup_id,
                        "path": report.path_display,
                        "files": report.file_count,
                        "bytes": report.total_bytes,
                        "blobs": report.blob_count,
                        "manifests": report.manifest_count,
                        "journal_mode": report.journal_mode,
                        "synchronous": report.synchronous,
                        "pruned": report.pruned,
                    }));
                    Ok(())
                }
                Some("list") => {
                    let ids = backup.list().map_err(|e| e.to_string())?;
                    emit(serde_json::json!({
                        "ok": true,
                        "level": dsh_db_core::backup::BACKUP_LEVEL,
                        "count": ids.len(),
                        "backups": ids,
                    }));
                    Ok(())
                }
                Some("verify") => {
                    let id = args.get(3).ok_or("backup verify requires an id")?;
                    let report = dsh_db_core::backup::verify_backup(&root, id)
                        .map_err(|e| e.to_string())?;
                    emit(serde_json::json!({
                        "ok": report.ok,
                        "backup_id": report.backup_id,
                        "files_checked": report.files_checked,
                        "issues": report.issues,
                    }));
                    if report.ok { Ok(()) } else { Err("backup verification failed".into()) }
                }
                Some("restore") => {
                    let id = args.get(3).ok_or("backup restore requires an id")?;
                    let dest = args.get(4).ok_or("backup restore requires a destination directory")?;
                    let report = dsh_db_core::restore_to_new_vault(&root, id, std::path::Path::new(dest))
                        .map_err(|e| e.to_string())?;
                    emit(serde_json::json!({
                        "ok": report.ok,
                        "backup_id": report.backup_id,
                        "destination": report.destination.to_string_lossy(),
                        "files_restored": report.files_restored,
                        "bytes_restored": report.bytes_restored,
                        "files_hash_verified": report.files_hash_verified,
                        "post_issues": report.post_issues,
                    }));
                    if report.ok { Ok(()) } else { Err("restore post-checks failed".into()) }
                }
                Some("prune") => {
                    let pruned = backup.prune().map_err(|e| e.to_string())?;
                    emit(serde_json::json!({ "ok": true, "pruned": pruned }));
                    Ok(())
                }
                Some(other) => Err(format!("unknown backup subcommand {other:?}")),
            }
        }

        other => Err(format!("unknown command {other:?}; run `dsh-db help`")),
    }
}

fn run_online(vault: &PathBuf, args: &[String]) -> Result<(), String> {
    let mut client = Client::connect(vault).map_err(|e| e.to_string())?;
    let op = match args[0].as_str() {
        "status" => Op::Hello,
        "integrity" => Op::IntegrityCheck,
        "snapshot" => match args.get(1).map(String::as_str) {
            Some("list") => Op::ListSnapshots { limit: 1000 },
            Some("verify") => Op::VerifySnapshot {
                snapshot_id: args
                    .get(2)
                    .and_then(|v| v.parse().ok())
                    .ok_or("snapshot verify requires an integer id")?,
            },
            Some("restore") => Op::Restore {
                snapshot_id: args
                    .get(2)
                    .and_then(|v| v.parse().ok())
                    .ok_or("snapshot restore requires an integer id")?,
                force: args.iter().any(|a| a == "--force"),
            },
            _ => return Err("expected snapshot list|verify|restore".into()),
        },
        "recovery" => {
            Op::Reconcile {
                dry_run: args.iter().any(|a| a == "--dry-run"),
            }
        }
        "transaction" => Op::InspectTransaction {
            txn_id: args
                .get(2)
                .cloned()
                .ok_or("transaction inspect requires a txn id")?,
        },
        other => return Err(format!("command {other:?} is not available over --daemon")),
    };
    let payload = client.call(op).map_err(|e| e.to_string())?;
    println!("{}", serde_json::json!({ "ok": true, "payload": payload }));
    Ok(())
}
