//! The DSH-DB wire protocol.
//!
//! ## Framing
//!
//! Every message is a 4-byte little-endian unsigned length followed by exactly
//! that many bytes of UTF-8 JSON. A length outside `1..=MAX_FRAME_BYTES` is a
//! protocol violation and the connection is dropped: there is no unbounded read
//! anywhere in this implementation.
//!
//! ## Why JSON and not a binary codec
//!
//! The payloads are small (a path, a hash, a few counters) and the protocol must
//! be inspectable by a human debugging a stuck daemon. Frame-length bounding, not
//! codec efficiency, is what makes this safe.
//!
//! ## Authentication
//!
//! The pipe name includes a random per-daemon instance token, so only a process
//! that can read the daemon's runtime file learns which pipe to open. Every
//! connection must additionally present the session token from that file, and the
//! daemon verifies the *client process identity* against the recorded owner SID
//! before serving any request. A caller that merely guesses a pipe name still
//! cannot authenticate.

use serde::{Deserialize, Serialize};

/// Protocol version. A client and daemon that disagree are refused rather than
/// coerced, because the transaction protocol is not forward-compatible yet.
pub const PROTOCOL_VERSION: u32 = 1;

/// Hard ceiling on one frame, in bytes.
///
/// A protected pre-image can be up to 256 MiB, but the *wire* never carries file
/// content: the adapter streams the pre-image to the daemon... except that it
/// does not, because the daemon reads the file itself from its own process. The
/// wire therefore only ever carries paths and small metadata.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// Maximum number of requests the daemon queues before refusing new ones.
pub const MAX_QUEUE_DEPTH: usize = 256;

/// Default per-request deadline, milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 30_000;

/// A request envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    /// Protocol version the client speaks.
    pub protocol: u32,
    /// Client-chosen request identity, unique per connection.
    pub request_id: String,
    /// The caller's session token, proven against the daemon's runtime file.
    pub token: String,
    /// The operation.
    pub op: Op,
}

/// A response envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    /// Echoes the request identity so a client can match an out-of-order reply.
    pub request_id: String,
    /// The result.
    pub result: ResponseBody,
}

/// The response payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResponseBody {
    /// The operation succeeded.
    Ok {
        /// Operation-specific payload.
        payload: serde_json::Value,
    },
    /// The operation failed with a stable code.
    Error {
        /// The stable code from `dsh_db_core::ErrorCode`.
        code: String,
        /// Human-readable detail.
        message: String,
    },
}

/// The operations a client may request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Op {
    /// Liveness and version probe. Requires no vault state.
    Hello,

    /// Observe a path without creating a transaction.
    Observe {
        /// The path as the caller supplied it.
        path: String,
    },

    /// Capture the pre-image and make the transaction durable up to `PREPARED`.
    ///
    /// Returns the transaction identity; the client must follow with `Apply` or
    /// `Abort`.
    Prepare {
        /// The protected workspace root.
        workspace_root: String,
        /// The path as the caller supplied it.
        path: String,
        /// `create` | `update` | `edit` | `patch` | `delete`.
        verb: String,
        /// BLAKE3 hex of the bytes the client intends to write, when it knows
        /// them. Lets the daemon record the intended result for recovery.
        intended_hash: Option<String>,
    },

    /// Report that the client's mutation finished, so the daemon can verify and
    /// commit.
    Apply {
        /// The transaction identity from `Prepare`.
        txn_id: String,
        /// Whether the client's mutation call returned success.
        mutation_ok: bool,
        /// Error text when `mutation_ok` is false.
        mutation_error: Option<String>,
    },

    /// Abandon a prepared transaction before the file was touched.
    Abort {
        /// The transaction identity.
        txn_id: String,
        /// Why it was abandoned.
        reason: String,
    },

    /// List snapshots, newest first.
    ListSnapshots {
        /// Maximum rows to return.
        limit: usize,
    },

    /// Verify one snapshot's blob end to end.
    VerifySnapshot {
        /// Snapshot identity.
        snapshot_id: i64,
    },

    /// Restore one snapshot.
    Restore {
        /// Snapshot identity.
        snapshot_id: i64,
        /// Overwrite data the vault did not produce.
        force: bool,
    },

    /// Inspect one transaction.
    InspectTransaction {
        /// Transaction identity.
        txn_id: String,
    },

    /// Resolve unfinished transactions.
    Reconcile {
        /// Report only; change nothing.
        dry_run: bool,
    },

    /// Full vault integrity report.
    IntegrityCheck,
}

impl Op {
    /// A short name for logs.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Hello => "hello",
            Self::Observe { .. } => "observe",
            Self::Prepare { .. } => "prepare",
            Self::Apply { .. } => "apply",
            Self::Abort { .. } => "abort",
            Self::ListSnapshots { .. } => "list_snapshots",
            Self::VerifySnapshot { .. } => "verify_snapshot",
            Self::Restore { .. } => "restore",
            Self::InspectTransaction { .. } => "inspect_transaction",
            Self::Reconcile { .. } => "reconcile",
            Self::IntegrityCheck => "integrity_check",
        }
    }
}

/// Encode a frame: 4-byte LE length then the JSON body.
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtocolError> {
    let body = serde_json::to_vec(value).map_err(|e| ProtocolError::Malformed(e.to_string()))?;
    if body.is_empty() || body.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::BadLength(body.len()));
    }
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

/// Decode a frame body that has already been length-read.
pub fn decode_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, ProtocolError> {
    serde_json::from_slice(body).map_err(|e| ProtocolError::Malformed(e.to_string()))
}

/// Validate a declared frame length before reading the body.
pub fn validate_length(len: u32) -> Result<usize, ProtocolError> {
    let len = len as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(ProtocolError::BadLength(len));
    }
    Ok(len)
}

/// Protocol-level failures.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// The declared length was zero or above the ceiling.
    #[error("bad frame length: {0}")]
    BadLength(usize),
    /// The body was not valid JSON for the expected type.
    #[error("malformed message: {0}")]
    Malformed(String),
    /// The peer's protocol version differs from ours.
    #[error("protocol version mismatch: client {client}, daemon {daemon}")]
    VersionMismatch {
        /// What the client sent.
        client: u32,
        /// What we speak.
        daemon: u32,
    },
    /// The peer failed to authenticate.
    #[error("authentication failed: {0}")]
    Auth(String),
    /// The connection [ended] mid-frame.
    #[error("connection closed")]
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trips() {
        let req = Request {
            protocol: PROTOCOL_VERSION,
            request_id: "r1".into(),
            token: "t".into(),
            op: Op::Hello,
        };
        let frame = encode_frame(&req).unwrap();
        let len = u32::from_le_bytes(frame[..4].try_into().unwrap());
        assert_eq!(len as usize, frame.len() - 4);
        let decoded: Request = decode_body(&frame[4..]).unwrap();
        assert_eq!(decoded.request_id, "r1");
    }

    #[test]
    fn oversized_and_zero_lengths_are_rejected() {
        assert!(validate_length(0).is_err());
        assert!(validate_length((MAX_FRAME_BYTES + 1) as u32).is_err());
        assert_eq!(validate_length(16).unwrap(), 16);
    }

    #[test]
    fn absurd_declared_length_cannot_allocate() {
        // 4 GiB - 1 must be refused before any buffer is allocated.
        assert!(validate_length(u32::MAX).is_err());
    }
}
