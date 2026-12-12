//! Daemon liveness as an *observation*, not a guess.
//!
//! The `status` command must be able to say whether a daemon is running, and it
//! must never say "not running" merely because an IPC call failed. A timeout, a
//! permission error, or a pipe that vanished mid-handshake are all
//! indistinguishable from "the daemon is busy" — collapsing those to `false`
//! would be a lie of the exact kind this project keeps trying to eliminate.
//!
//! So there are three answers:
//!
//! | Value | Meaning | How it is established |
//! |---|---|---|
//! | [`DaemonState::Running`] | a daemon answered a handshake | IPC round-trip succeeded |
//! | [`DaemonState::NotRunning`] | no daemon holds this vault | the vault lock is not held |
//! | [`DaemonState::Unknown`] | we could not tell | anything else |
//!
//! The negative answer is established primarily from the **vault lock**, which is
//! a kernel mutex: if nothing holds it, there is no daemon serving this vault. That
//! is a much stronger statement than "a connect attempt failed".

use serde::{Deserialize, Serialize};

/// What we could establish about the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaemonState {
    /// A daemon answered.
    #[serde(rename = "RUNNING")]
    Running,
    /// No daemon holds this vault.
    #[serde(rename = "NOT_RUNNING")]
    NotRunning,
    /// The state could not be determined.
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

impl DaemonState {
    /// The wire representation.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "RUNNING",
            Self::NotRunning => "NOT_RUNNING",
            Self::Unknown => "UNKNOWN",
        }
    }

    /// The tri-state value for JSON: `true` / `false` / `null`.
    ///
    /// Returning `null` rather than `false` for an unknown state is deliberate —
    /// a consumer that treats the field as a boolean will fail loudly rather than
    /// silently reading "no daemon" out of an answered-by-nobody question.
    pub fn as_bool(self) -> Option<bool> {
        match self {
            Self::Running => Some(true),
            Self::NotRunning => Some(false),
            Self::Unknown => None,
        }
    }

    /// A short explanation suitable for including in the status payload.
    pub fn detail(self) -> &'static str {
        match self {
            Self::Running => "a daemon answered the handshake for this vault",
            Self::NotRunning => "no process holds this vault's lock",
            Self::Unknown => "daemon liveness could not be established; treat as unknown, not as stopped",
        }
    }
}

/// Probe the daemon state for a vault without taking the lock.
///
/// `lock_held` is the authoritative negative: the daemon holds a named kernel
/// mutex for the whole of its life, so "lock not held" means "no daemon".
/// A held lock means *something* owns the vault; we only claim `Running` once the
/// caller has confirmed the handshake, otherwise the answer stays `Unknown`.
pub fn from_lock_observation(lock_held: Result<bool, String>, handshake_ok: Option<bool>) -> DaemonState {
    match (lock_held, handshake_ok) {
        // A daemon answered: definitively running.
        (_, Some(true)) => DaemonState::Running,
        // The lock is free and nobody answered: definitively not running.
        (Ok(false), Some(false)) => DaemonState::NotRunning,
        (Ok(false), None) => DaemonState::NotRunning,
        // The lock is held but no handshake was attempted or it failed: the vault
        // is owned by something we cannot question. Not "running", not "stopped".
        (Ok(true), _) => DaemonState::Unknown,
        // The lock could not be inspected at all.
        (Err(_), _) => DaemonState::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshake_success_is_running() {
        assert_eq!(from_lock_observation(Ok(true), Some(true)), DaemonState::Running);
        assert_eq!(from_lock_observation(Ok(false), Some(true)), DaemonState::Running);
    }

    #[test]
    fn free_lock_is_not_running() {
        assert_eq!(from_lock_observation(Ok(false), None), DaemonState::NotRunning);
        assert_eq!(from_lock_observation(Ok(false), Some(false)), DaemonState::NotRunning);
    }

    #[test]
    fn held_lock_without_handshake_is_unknown_not_running() {
        // The crucial case: something owns the vault but did not answer. Calling
        // that "not running" would be wrong, and calling it "running" would be
        // unsupported.
        assert_eq!(from_lock_observation(Ok(true), None), DaemonState::Unknown);
        assert_eq!(from_lock_observation(Ok(true), Some(false)), DaemonState::Unknown);
    }

    #[test]
    fn lock_inspection_failure_is_unknown() {
        assert_eq!(
            from_lock_observation(Err("permission denied".into()), None),
            DaemonState::Unknown
        );
        assert_eq!(
            from_lock_observation(Err("timeout".into()), Some(false)),
            DaemonState::Unknown
        );
    }

    #[test]
    fn unknown_serialises_as_null_not_false() {
        assert_eq!(DaemonState::Unknown.as_bool(), None);
        assert_eq!(DaemonState::Running.as_bool(), Some(true));
        assert_eq!(DaemonState::NotRunning.as_bool(), Some(false));
        let json = serde_json::to_value(DaemonState::Unknown).unwrap();
        assert_eq!(json, serde_json::json!("UNKNOWN"));
    }
}
