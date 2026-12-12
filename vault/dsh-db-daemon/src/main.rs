//! The DSH-DB daemon executable.
//!
//! Runs as an ordinary user process (no Windows Service). Owns the vault, serves
//! authenticated requests over a named pipe, and performs startup recovery before
//! accepting any client.
//!
//! Usage:
//!   dsh-db-daemon [--vault <path>] [--once]

use std::path::PathBuf;

use dsh_db_core::VaultConfig;
use dsh_db_ipc::daemon::Daemon;
use dsh_db_ipc::protocol::{decode_body, encode_frame, Response};
use dsh_db_ipc::runtime_file::{DaemonRuntime, new_pipe_path, new_token, now_ns};

fn main() {
    let mut vault = VaultConfig::default().root;
    let mut once = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vault" => {
                if let Some(path) = args.next() {
                    vault = PathBuf::from(path);
                }
            }
            "--once" => once = true,
            "--help" | "-h" => {
                println!("dsh-db-daemon [--vault <path>] [--once]");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if let Err(error) = run(&vault, once) {
        eprintln!("dsh-db-daemon: {error}");
        DaemonRuntime::remove(&vault);
        std::process::exit(1);
    }
}

fn run(vault: &PathBuf, once: bool) -> Result<(), Box<dyn std::error::Error>> {
    // H4: take the exclusive vault lock BEFORE opening the database or serving
    // any request. A second daemon on the same vault must fail here, not after it
    // has already written something.
    //
    // The lock is a named kernel mutex, so the OS releases it on any process
    // death — including TerminateProcess — with no stale file to clean up.
    let lock = match dsh_db_ipc::vault_lock::acquire(vault) {
        Ok(lock) => lock,
        Err(dsh_db_ipc::LockError::AlreadyHeld { vault_id, name }) => {
            eprintln!(
                "dsh-db-daemon: refusing to start: vault {vault_id} is already owned by \
                 another daemon (mutex {name}). Stop the other daemon first."
            );
            return Err(format!("vault {vault_id} already locked").into());
        }
        Err(error) => {
            eprintln!("dsh-db-daemon: {error}");
            return Err(error.into());
        }
    };
    eprintln!(
        "dsh-db-daemon: acquired vault lock {} ({})",
        lock.vault_id(),
        lock.name()
    );

    let mut daemon = Daemon::open(VaultConfig::at(vault))?;

    // Recovery runs BEFORE the pipe exists, so no client can observe a
    // half-reconciled vault.
    let reports = daemon.startup_recovery()?;
    for line in &reports {
        eprintln!("dsh-db-daemon: startup recovery: {line}");
    }

    let (pipe_path, instance) = new_pipe_path();
    let server = Server::bind(&pipe_path)?;
    let runtime = DaemonRuntime {
        protocol: dsh_db_ipc::PROTOCOL_VERSION,
        pipe_path: pipe_path.clone(),
        token: new_token(),
        pid: std::process::id(),
        owner_sid: current_sid()?,
        vault_root: vault.to_string_lossy().to_string(),
        started_at_ns: now_ns(),
    };
    runtime.write(vault)?;

    println!(
        "dsh-db-daemon: ready instance={instance} pipe={pipe_path} vault={}",
        vault.display()
    );

    let result = serve(&mut daemon, &server, &runtime, once);
    DaemonRuntime::remove(vault);
    drop(server);
    // Release the vault lock last, after the pipe and runtime file are gone, so a
    // successor cannot see a half-shut-down daemon.
    drop(lock);
    result
}

#[cfg(windows)]
fn current_sid() -> Result<String, Box<dyn std::error::Error>> {
    Ok(dsh_db_ipc::transport::current_process_sid()?)
}

#[cfg(not(windows))]
fn current_sid() -> Result<String, Box<dyn std::error::Error>> {
    Ok("non-windows".to_string())
}

/// A bound server that can accept one client at a time.
struct Server {
    #[cfg(windows)]
    inner: dsh_db_ipc::transport::PipeServer,
    path: String,
}

impl Server {
    #[cfg(windows)]
    fn bind(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            inner: dsh_db_ipc::transport::PipeServer::create(path)?,
            path: path.to_string(),
        })
    }

    #[cfg(not(windows))]
    fn bind(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Err(format!("named pipes are Windows-only in this prototype ({path})").into())
    }
}

#[cfg(windows)]
fn serve(
    daemon: &mut Daemon,
    server: &Server,
    runtime: &DaemonRuntime,
    once: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    use dsh_db_ipc::protocol::Request;
    use dsh_db_ipc::transport::constant_time_eq;

    loop {
        let (stream, client_pid) = server.inner.accept()?;

        // ---- authentication ----
        // 1. the client must be our own user
        let client_sid = match dsh_db_ipc::transport::process_sid(client_pid) {
            Ok(sid) => sid,
            Err(error) => {
                eprintln!("dsh-db-daemon: reject pid {client_pid}: {error}");
                server.inner.disconnect();
                continue;
            }
        };
        if client_sid != runtime.owner_sid {
            eprintln!("dsh-db-daemon: reject pid {client_pid}: sid {client_sid} != owner");
            server.inner.disconnect();
            continue;
        }

        // ---- serve this connection ----
        let mut peer = PeerReader::new(stream);
        loop {
            let body = match peer.read() {
                Ok(Some(body)) => body,
                Ok(None) => break,
                Err(error) => {
                    eprintln!("dsh-db-daemon: peer read error: {error}");
                    break;
                }
            };
            let request: Request = match decode_body(&body) {
                Ok(request) => request,
                Err(error) => {
                    eprintln!("dsh-db-daemon: malformed request: {error}");
                    break;
                }
            };
            // 2. the bearer token must match
            if !constant_time_eq(&request.token, &runtime.token) {
                let response = Response {
                    request_id: request.request_id.clone(),
                    result: dsh_db_ipc::ResponseBody::Error {
                        code: "AUTH_FAILED".into(),
                        message: "invalid session token".into(),
                    },
                };
                if let Ok(frame) = encode_frame(&response) {
                    let _ = peer.write(&frame);
                }
                break;
            }
            let response = daemon.handle(&request);
            if let Ok(frame) = encode_frame(&response) {
                if peer.write(&frame).is_err() {
                    break;
                }
            }
            let _ = std::io::stdout().flush();
        }
        server.inner.disconnect();

        if once {
            break;
        }
    }
    let _ = server.path;
    Ok(())
}

#[cfg(not(windows))]
fn serve(
    _daemon: &mut Daemon,
    _server: &Server,
    _runtime: &DaemonRuntime,
    _once: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    Err("named pipes are Windows-only in this prototype".into())
}

/// Buffered frame reader for a connected pipe.
#[cfg(windows)]
struct PeerReader {
    stream: dsh_db_ipc::transport::PipeStream,
    buffer: Vec<u8>,
}

#[cfg(windows)]
impl PeerReader {
    fn new(stream: dsh_db_ipc::transport::PipeStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    fn ensure(&mut self, want: usize) -> std::io::Result<bool> {
        use std::io::Read;
        while self.buffer.len() < want {
            let mut chunk = [0u8; 8192];
            let read = self.stream.read(&mut chunk)?;
            if read == 0 {
                return Ok(false);
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
        Ok(true)
    }

    fn read(&mut self) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        if !self.ensure(4)? {
            return Ok(None);
        }
        let len = u32::from_le_bytes(self.buffer[..4].try_into().unwrap()) as usize;
        let len = match dsh_db_ipc::protocol::validate_length(len as u32) {
            Ok(len) => len,
            Err(error) => return Err(error.into()),
        };
        if !self.ensure(4 + len)? {
            return Ok(None);
        }
        let body = self.buffer[4..4 + len].to_vec();
        self.buffer.drain(..4 + len);
        Ok(Some(body))
    }

    fn write(&mut self, frame: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        self.stream.write_all(frame)?;
        self.stream.flush()
    }
}
