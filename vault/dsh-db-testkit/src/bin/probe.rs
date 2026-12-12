//! A probe binary that exercises the real daemon over the real named pipe.
//!
//! Emits one JSON object per line so a reviewer can diff machine-readable
//! evidence rather than reading prose.

use std::path::PathBuf;

use dsh_db_ipc::{Client, Op};

fn main() {
    let mut args = std::env::args().skip(1);
    let mut vault = PathBuf::new();
    let mut op = String::from("hello");
    let mut path = String::new();
    let mut workspace = String::new();
    let mut verb = String::from("update");
    let mut txn_id = String::new();
    let mut snapshot_id: i64 = 0;
    let mut force = false;
    let mut intended: Option<String> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => vault = PathBuf::from(args.next().unwrap_or_default()),
            "--op" => op = args.next().unwrap_or_default(),
            "--path" => path = args.next().unwrap_or_default(),
            "--workspace" => workspace = args.next().unwrap_or_default(),
            "--verb" => verb = args.next().unwrap_or_default(),
            "--txn" => txn_id = args.next().unwrap_or_default(),
            "--snapshot" => snapshot_id = args.next().and_then(|v| v.parse().ok()).unwrap_or(0),
            "--intended" => intended = Some(args.next().unwrap_or_default()),
            "--force" => force = true,
            other => {
                eprintln!("unknown argument {other}");
                std::process::exit(2);
            }
        }
    }

    let mut client = match Client::connect(&vault) {
        Ok(client) => client,
        Err(error) => {
            // A connection failure is itself evidence: the caller must treat this
            // as "refuse the write".
            println!("{}", serde_json::json!({
                "ok": false,
                "phase": "connect",
                "error": error.to_string(),
            }));
            std::process::exit(3);
        }
    };

    let operation = match op.as_str() {
        "hello" => Op::Hello,
        "observe" => Op::Observe { path },
        "prepare" => Op::Prepare {
            workspace_root: workspace,
            path,
            verb,
            intended_hash: intended,
        },
        "apply" => Op::Apply {
            txn_id,
            mutation_ok: true,
            mutation_error: None,
        },
        "apply_failed" => Op::Apply {
            txn_id,
            mutation_ok: false,
            mutation_error: Some("client mutation failed".into()),
        },
        "abort" => Op::Abort {
            txn_id,
            reason: "probe abort".into(),
        },
        "list" => Op::ListSnapshots { limit: 50 },
        "verify" => Op::VerifySnapshot { snapshot_id },
        "restore" => Op::Restore {
            snapshot_id,
            force,
        },
        "inspect" => Op::InspectTransaction { txn_id },
        "reconcile" => Op::Reconcile { dry_run: false },
        "integrity" => Op::IntegrityCheck,
        other => {
            eprintln!("unknown op {other}");
            std::process::exit(2);
        }
    };

    match client.call(operation) {
        Ok(payload) => {
            println!("{}", serde_json::json!({ "ok": true, "op": op, "payload": payload }));
        }
        Err(error) => {
            println!("{}", serde_json::json!({ "ok": false, "op": op, "error": error.to_string() }));
            std::process::exit(1);
        }
    }
}
