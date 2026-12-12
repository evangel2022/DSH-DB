//! DSH-DB IPC: authenticated, length-bounded named-pipe protocol.
//!
//! The daemon owns the vault and answers requests over a named pipe; the adapter
//! speaks the same protocol from another process. Neither side ever trusts the
//! other's claimed identity, and no message is read without a validated length.

pub mod client;
pub mod daemon;
pub mod protocol;
pub mod runtime_file;
pub mod transport;
pub mod vault_lock;

pub use client::{Client, ClientError};
pub use daemon::Daemon;
pub use protocol::{
    DEFAULT_TIMEOUT_MS, MAX_FRAME_BYTES, MAX_QUEUE_DEPTH, Op, PROTOCOL_VERSION, ProtocolError,
    Request, Response, ResponseBody,
};
pub use runtime_file::{DaemonRuntime, new_pipe_path, new_token, now_ns};
pub use transport::{constant_time_eq, read_frame_from, write_frame_to};
pub use vault_lock::{LockError, VaultLock, is_held as vault_is_held, vault_identity};
