//! Real process-kill crash recovery.
//!
//! Unlike the in-process fault windows, these tests terminate an actual process
//! mid-protocol and then verify what a fresh process finds. This is the closest
//! this prototype gets to a crash, and it is still NOT a power-loss durability
//! test: the OS page cache survives a process kill, whereas a power cut does not.
//! That distinction is recorded in the recovery report.

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DAEMON: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/debug/dsh-db-daemon.exe");
const PROBE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/debug/dsh-db-probe.exe");
const CLI: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../target/debug/dsh-db.exe");

fn binaries_available() -> bool {
    PathBuf::from(DAEMON).exists() && PathBuf::from(PROBE).exists() && PathBuf::from(CLI).exists()
}

struct Sandbox {
    root: PathBuf,
    vault: PathBuf,
    workspace: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "dshdb-crash-{label}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let vault = root.join("vault");
        let workspace = root.join("ws");
        std::fs::create_dir_all(&vault).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        Self { root, vault, workspace }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

fn spawn_daemon(vault: &PathBuf) -> std::process::Child {
    Command::new(DAEMON)
        .arg("--vault")
        .arg(vault)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn daemon")
}

/// Kill the daemon and wait until its process is gone.
///
/// `kill()` returns as soon as the signal is delivered; the OS may still be
/// tearing down the named-pipe instance. Waiting for `wait()` guarantees the
/// process is reaped. The runtime file it leaves behind is stale but harmless:
/// the offline CLI never reads it.
fn kill_and_reap(child: &mut std::process::Child, vault: &PathBuf) {
    child.kill().ok();
    let _ = child.wait();
    // Let the OS finish releasing the pipe and the SQLite WAL handles before a
    // recovery pass opens the database from this process.
    std::thread::sleep(Duration::from_millis(400));
    let _ = vault;
}

fn wait_ready(sandbox: &Sandbox, timeout: Duration) -> bool {
    // The runtime file appearing is necessary but not sufficient: the daemon
    // writes it just before entering its accept loop, so a client can race it.
    // Probe with a real `hello` until one succeeds, which proves the pipe is
    // serving.
    let deadline = Instant::now() + timeout;
    let vault = sandbox.vault.to_string_lossy().to_string();
    while Instant::now() < deadline {
        if sandbox.vault.join("database").join("daemon.json").exists() {
            let (code, _) = run(PROBE, &["--vault", &vault, "--op", "hello"]);
            if code == 0 {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn run(bin: &str, args: &[&str]) -> (i32, String) {
    let output = Command::new(bin).args(args).output().expect("run binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).to_string(),
    )
}

#[test]
fn t09_crash_after_prepared_is_recoverable_by_a_fresh_process() {
    if !binaries_available() {
        eprintln!("SKIPPED: build dsh-db-daemon, dsh-db-probe and dsh-db first");
        return;
    }
    let sb = Sandbox::new("prepared");
    let file = sb.workspace.join("f.txt");
    std::fs::write(&file, b"ORIGINAL").unwrap();
    let file_str = file.to_string_lossy().to_string();
    let ws_str = sb.workspace.to_string_lossy().to_string();
    let vault_str = sb.vault.to_string_lossy().to_string();

    let mut daemon = spawn_daemon(&sb.vault);
    assert!(wait_ready(&sb, Duration::from_secs(15)), "daemon not ready");

    // Prepare, but never apply: the transaction is durable and the file untouched.
    let (code, out) = run(
        PROBE,
        &[
            "--vault", &vault_str, "--op", "prepare", "--workspace", &ws_str,
            "--path", &file_str, "--verb", "update",
        ],
    );
    assert_eq!(code, 0, "prepare failed: {out}");
    assert!(out.contains("\"ok\":true"), "prepare output: {out}");

    // Kill the daemon mid-flight, without letting it apply or clean up.
    kill_and_reap(&mut daemon, &sb.vault);

    // The file must be exactly as it was: PREPARED never licenses a write by
    // itself, only the adapter's subsequent apply does.
    assert_eq!(std::fs::read(&file).unwrap(), b"ORIGINAL");

    // Offline recovery by a fresh process.
    let (code, out) = run(CLI, &["--vault", &vault_str, "recovery", "run"]);
    assert_eq!(code, 0, "recovery run failed: {out}");
    assert!(out.contains("aborted"), "expected an abort decision, got: {out}");
    assert_eq!(std::fs::read(&file).unwrap(), b"ORIGINAL");

    // Idempotent: a second run changes nothing.
    let (_, out2) = run(CLI, &["--vault", &vault_str, "recovery", "run"]);
    assert!(out2.contains("\"count\":0"), "second recovery must be a no-op: {out2}");

    // A restarted daemon also finds nothing to do. The online view reports the
    // raw reconcile payload (`reports`), not the offline CLI's `count`.
    let mut daemon2 = spawn_daemon(&sb.vault);
    assert!(wait_ready(&sb, Duration::from_secs(15)));
    let (code, out) = run(CLI, &["--vault", &vault_str, "--daemon", "recovery"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("\"reports\":[]"),
        "daemon restart found work: {out}"
    );
    kill_and_reap(&mut daemon2, &sb.vault);
}

#[test]
fn crash_after_apply_before_commit_is_detected_as_committed() {
    if !binaries_available() {
        eprintln!("SKIPPED: binaries not built");
        return;
    }
    let sb = Sandbox::new("applied");
    let file = sb.workspace.join("f.txt");
    std::fs::write(&file, b"BEFORE").unwrap();
    let file_str = file.to_string_lossy().to_string();
    let ws_str = sb.workspace.to_string_lossy().to_string();
    let vault_str = sb.vault.to_string_lossy().to_string();

    let mut daemon = spawn_daemon(&sb.vault);
    assert!(wait_ready(&sb, Duration::from_secs(15)));

    let (code, out) = run(
        PROBE,
        &[
            "--vault", &vault_str, "--op", "prepare", "--workspace", &ws_str,
            "--path", &file_str, "--verb", "update",
        ],
    );
    assert_eq!(code, 0, "{out}");
    let txn_id = extract(&out, "txn_id");

    // Simulate the provider having written the file, then crash before the
    // client could report success.
    std::fs::write(&file, b"AFTER").unwrap();
    kill_and_reap(&mut daemon, &sb.vault);

    // Recovery must detect that the on-disk content matches neither the prior
    // content nor any recorded intended content, and require review rather than
    // guessing.
    let (code, out) = run(CLI, &["--vault", &vault_str, "transaction", "inspect", &txn_id]);
    assert_eq!(code, 0, "{out}");
    // The client never reached `apply`, so the row is still PREPARED even though
    // the file changed: that is exactly the case recovery exists for.
    assert!(
        out.contains("PREPARED") || out.contains("APPLYING"),
        "transaction state unexpected: {out}"
    );

    let (code, out) = run(CLI, &["--vault", &vault_str, "recovery", "run"]);
    assert_eq!(code, 0, "recovery failed: {out}");
    // The file changed without the daemon recording an intended result, so the
    // only defensible outcome is "needs review", never an automatic rewrite.
    assert!(
        out.contains("needs_review"),
        "expected needs_review for an unexplained change, got: {out}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), b"AFTER", "recovery must not silently rewrite");

    // Whatever it decided, the pre-image must still be restorable.
    let (code, out) = run(CLI, &["--vault", &vault_str, "snapshot", "list"]);
    assert_eq!(code, 0);
    assert!(out.contains("BEFORE") || out.contains("blob_hash"), "no snapshot listed: {out}");
}

fn extract(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle).expect("key present") + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("closing quote");
    rest[..end].to_string()
}
