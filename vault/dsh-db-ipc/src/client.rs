//! The DSH-DB client: speaks the daemon protocol over a named pipe.
//!
//! The client is deliberately strict about the two things that make fail-closed
//! work: it refuses to proceed when the runtime file is missing, stale, or names
//! a dead process, and it never retries a failed Prepare into an unprotected
//! write.

use std::path::Path;

use crate::protocol::{
    Op, PROTOCOL_VERSION, ProtocolError, Request, Response, ResponseBody, decode_body, encode_frame,
};
use crate::runtime_file::DaemonRuntime;
use crate::transport::{constant_time_eq, read_frame_from, write_frame_to};

/// A connected daemon client.
pub struct Client {
    #[cfg(windows)]
    stream: crate::transport::ClientStream,
    runtime: DaemonRuntime,
    next_request: u64,
}

/// A failure to reach or use the daemon.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The daemon is not running, or its runtime file is unreadable/stale.
    ///
    /// Callers MUST treat this as "refuse the protected write", never as
    /// "proceed unprotected".
    #[error("daemon unavailable: {0}")]
    Unavailable(String),
    /// The transport or protocol failed.
    #[error("ipc error: {0}")]
    Protocol(#[from] ProtocolError),
    /// The daemon answered with an application error.
    #[error("{code}: {message}")]
    Remote {
        /// The stable error code.
        code: String,
        /// Human-readable detail.
        message: String,
    },
}

impl Client {
    /// Connect to the daemon serving `vault_root`.
    pub fn connect(vault_root: &Path) -> Result<Self, ClientError> {
        let runtime = DaemonRuntime::read(vault_root).map_err(|e| {
            ClientError::Unavailable(format!(
                "no runtime file at {}: {e}",
                DaemonRuntime::path_for(vault_root).display()
            ))
        })?;

        // Refuse a stale runtime file: a pid that no longer exists means the
        // daemon is gone and any pipe named in the file is stale.
        if !process_alive(runtime.pid) {
            return Err(ClientError::Unavailable(format!(
                "runtime file names pid {} which is not running",
                runtime.pid
            )));
        }

        #[cfg(windows)]
        {
            let own_sid = crate::transport::current_process_sid()?;
            if !constant_time_eq(&own_sid, &runtime.owner_sid) {
                return Err(ClientError::Unavailable(format!(
                    "daemon owner sid {} differs from our sid {own_sid}",
                    runtime.owner_sid
                )));
            }
            let stream = crate::transport::connect_client(&runtime.pipe_path)?;
            Ok(Self {
                stream,
                runtime,
                next_request: 0,
            })
        }
        #[cfg(not(windows))]
        {
            Err(ClientError::Unavailable("named pipes are Windows-only".into()))
        }
    }

    /// The runtime record this client authenticated against.
    pub fn runtime(&self) -> &DaemonRuntime {
        &self.runtime
    }

    /// Send one operation and return its payload.
    pub fn call(&mut self, op: Op) -> Result<serde_json::Value, ClientError> {
        self.next_request += 1;
        let request = Request {
            protocol: PROTOCOL_VERSION,
            request_id: format!("{}-{}", std::process::id(), self.next_request),
            token: self.runtime.token.clone(),
            op,
        };
        let frame = encode_frame(&request)?;
        #[cfg(windows)]
        {
            use std::io::Write;
            self.stream
                .write_all(&frame)
                .and_then(|_| self.stream.flush())
                .map_err(|e| ProtocolError::Malformed(e.to_string()))?;
            let body = read_frame_from(&mut self.stream)?;
            let response: Response = decode_body(&body)?;
            match response.result {
                ResponseBody::Ok { payload } => Ok(payload),
                ResponseBody::Error { code, message } => Err(ClientError::Remote { code, message }),
            }
        }
        #[cfg(not(windows))]
        {
            let _ = frame;
            Err(ClientError::Unavailable("named pipes are Windows-only".into()))
        }
    }
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, FALSE, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if handle.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut code);
        CloseHandle(handle);
        ok != FALSE && code == STILL_ACTIVE as u32
    }
}

#[cfg(not(windows))]
fn process_alive(_pid: u32) -> bool {
    false
}

/// Write a raw frame (used by tests).
pub fn send_raw<W: std::io::Write>(writer: &mut W, frame: &[u8]) -> Result<(), ProtocolError> {
    write_frame_to(writer, frame)
}
