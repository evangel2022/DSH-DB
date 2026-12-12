//! Protection scope: a single, machine-readable statement of what DSH-DB
//! actually protects.
//!
//! # Why this module exists
//!
//! G1-D0 found that `dsh-db status` returned eight fields and **none of them**
//! expressed the protection boundary. Every other piece of the product described
//! its limits; the status output did not. So a user — or an automation script —
//! reading `{"ok": true, "unfinished_transactions": 0}` had every reason to
//! conclude "the files are protected and unmodified".
//!
//! That conclusion is false, and `docs`/README saying otherwise does not help
//! because nobody reads the README before trusting a JSON field called `ok`.
//!
//! This module makes the boundary part of the data.
//!
//! # The three levels
//!
//! * [`Capability::Implemented`] — shipped, and there is a test that fails if it
//!   stops working.
//! * [`Capability::NotImplemented`] — deliberately out of scope, or blocked by an
//!   interface we are not allowed to change. Deciding not to build something is a
//!   decision, and it is recorded here as one.
//! * [`Capability::Unverified`] — the code path exists but has never been
//!   exercised in a real environment. This is the dangerous one: it is neither a
//!   promise nor an explicit refusal, so it must never serialise as `true`.
//!
//! # Changing a capability
//!
//! Do not upgrade a level to make the product look stronger. A level may only
//! move up when there is a test that would fail without the capability. The
//! G1-D1 tests assert the current levels precisely so that an accidental (or
//! optimistic) edit is caught rather than shipped.

use serde::{Deserialize, Serialize};

/// How well a capability is established.
///
/// Serialises as one of the exact strings `"IMPLEMENTED"`, `"NOT_IMPLEMENTED"`,
/// `"UNVERIFIED"`. Unknown strings fail to deserialise rather than silently
/// decaying to a weaker claim — see [`Capability::from_wire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Capability {
    /// Shipped and covered by a test that would fail without it.
    #[serde(rename = "IMPLEMENTED")]
    Implemented,
    /// Deliberately not implemented, or blocked by an interface we may not change.
    #[serde(rename = "NOT_IMPLEMENTED")]
    NotImplemented,
    /// Code exists but has never been validated in a real environment.
    #[serde(rename = "UNVERIFIED")]
    Unverified,
}

impl Capability {
    /// The wire representation, identical to the serde rename.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Implemented => "IMPLEMENTED",
            Self::NotImplemented => "NOT_IMPLEMENTED",
            Self::Unverified => "UNVERIFIED",
        }
    }

    /// Parse the wire representation.
    ///
    /// Returns `None` for anything unrecognised. Callers must treat that as a
    /// failure, not as "probably fine" or as the strongest level.
    pub fn from_wire(text: &str) -> Option<Self> {
        match text {
            "IMPLEMENTED" => Some(Self::Implemented),
            "NOT_IMPLEMENTED" => Some(Self::NotImplemented),
            "UNVERIFIED" => Some(Self::Unverified),
            _ => None,
        }
    }

    /// Whether this capability may be described to a user as "protected".
    pub fn is_claimed(self) -> bool {
        matches!(self, Self::Implemented)
    }
}

/// Which file operations the protection covers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionScope {
    /// The one-line statement of scope. Currently always `"ctx.fs_only"`.
    pub scope: String,
    /// Shell-invoked file modifications (`tool-pwsh`, `tool-bash`, `shell`).
    pub shell: Capability,
    /// PTY / terminal-invoked file modifications (`terminal-bash`).
    pub pty: Capability,
    /// Whether the check-to-write race window is closed.
    pub toctou: Capability,
    /// Whether a multi-file patch commits atomically.
    pub multi_file_atomic: Capability,
    /// Whether a target carrying hard links is refused.
    pub hardlink: Capability,
    /// Whether symbolic-link targets are handled.
    pub symlink: Capability,
    /// Whether cross-volume targets are handled.
    pub cross_volume: Capability,
    /// Whether durability across power loss has been demonstrated.
    pub power_loss_durability: Capability,
    /// Tools whose modifications are protected, for display.
    pub protected_tools: Vec<String>,
    /// Paths that modify files **outside** this protection, for display.
    pub unprotected_paths: Vec<String>,
}

impl ProtectionScope {
    /// The scope this build actually provides.
    ///
    /// Every value here is justified in the G1-D1 reports. Changing one without
    /// corresponding evidence fails the protection tests.
    pub fn current() -> Self {
        Self {
            scope: "ctx.fs_only".to_string(),
            // G1-C3 measured PowerShell rewriting a protected file with the Vault
            // reporting `ok: true`. 33 tool packages exist; only 4 reference
            // `ctx.fs`. This is not a bug to fix — it is the boundary.
            shell: Capability::NotImplemented,
            // Same root cause: `terminal-bash` has zero `ctx.fs` references.
            pty: Capability::NotImplemented,
            // G1-C3 measured 50/50 undetected mutations between prepare and apply.
            // Closing it needs handle-passing writes, which needs an upstream
            // Provider interface change we are not authorised to make.
            toctou: Capability::NotImplemented,
            // Upstream `execute.ts`: "the first failure stops later operations
            // without rollback". Each file is recoverable; the set is not atomic.
            multi_file_atomic: Capability::NotImplemented,
            // G1-C2/G1-C3: `link_count > 1` is refused with
            // FILE_IDENTITY_UNCERTAIN, and restore reports alias divergence.
            hardlink: Capability::Implemented,
            // No SeCreateSymbolicLinkPrivilege on this host, so the code path has
            // never been exercised against a real symlink. Not a claim.
            symlink: Capability::Unverified,
            // Only one physical disk exists, so a second volume cannot be created.
            cross_volume: Capability::Unverified,
            // Power-loss testing is prohibited in this project.
            power_loss_durability: Capability::Unverified,
            protected_tools: [
                "write",
                "edit",
                "patch",
                "delete",
                "move",
                "str_replace_editor",
                "present",
                "office",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            unprotected_paths: ["shell", "pty", "powershell", "bash", "subprocess"]
                .iter()
                .map(|s| s.to_string())
                .collect(),
        }
    }

    /// The capability fields with their names, for exhaustive iteration.
    ///
    /// Keeping this list in one place is what lets the tests assert "every single
    /// capability is accounted for" instead of spot-checking a few.
    pub fn entries(&self) -> [(&'static str, Capability); 8] {
        [
            ("shell", self.shell),
            ("pty", self.pty),
            ("toctou", self.toctou),
            ("multi_file_atomic", self.multi_file_atomic),
            ("hardlink", self.hardlink),
            ("symlink", self.symlink),
            ("cross_volume", self.cross_volume),
            ("power_loss_durability", self.power_loss_durability),
        ]
    }
}

/// What `ok` means, and what it does not.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusSemantics {
    /// Always `"command_succeeded"`.
    pub ok_means: String,
    /// Always `true`.
    pub healthy_does_not_imply_intact: bool,
    /// The sentence a human should read before trusting `ok`.
    pub warning: String,
}

impl StatusSemantics {
    /// The semantics this build provides.
    pub fn current() -> Self {
        Self {
            ok_means: "command_succeeded".to_string(),
            healthy_does_not_imply_intact: true,
            warning: "A healthy Vault status does not prove that protected files \
                      have not been modified externally. Shell, PTY and other \
                      out-of-process writes are not recorded."
                .to_string(),
        }
    }
}

/// The protection block embedded in `dsh-db status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectionStatus {
    /// What is and is not covered.
    pub protection: ProtectionScope,
    /// What the surrounding `ok` field means.
    pub status_semantics: StatusSemantics,
}

impl ProtectionStatus {
    /// The status block for this build.
    pub fn current() -> Self {
        Self {
            protection: ProtectionScope::current(),
            status_semantics: StatusSemantics::current(),
        }
    }

    /// The JSON this build emits alongside the counter fields.
    pub fn to_json(self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|_| serde_json::json!({}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_strings_are_exact() {
        assert_eq!(Capability::Implemented.as_str(), "IMPLEMENTED");
        assert_eq!(Capability::NotImplemented.as_str(), "NOT_IMPLEMENTED");
        assert_eq!(Capability::Unverified.as_str(), "UNVERIFIED");
    }

    #[test]
    fn unknown_wire_string_does_not_decay_to_implemented() {
        assert_eq!(Capability::from_wire("MAYBE"), None);
        assert_eq!(Capability::from_wire("implemented"), None); // case-sensitive on purpose
        assert_eq!(Capability::from_wire(""), None);
        assert_eq!(Capability::from_wire("true"), None);
    }

    #[test]
    fn only_implemented_counts_as_claimed() {
        assert!(Capability::Implemented.is_claimed());
        assert!(!Capability::NotImplemented.is_claimed());
        assert!(!Capability::Unverified.is_claimed());
    }

    #[test]
    fn serde_rejects_unknown_capability() {
        let err = serde_json::from_str::<Capability>("\"PROBABLY\"").unwrap_err();
        assert!(err.to_string().contains("PROBABLY") || err.to_string().contains("unknown"));
    }

    #[test]
    fn unverified_never_serialises_as_bool() {
        let json = serde_json::to_value(Capability::Unverified).unwrap();
        assert!(json.is_string(), "UNVERIFIED must stay a string, got {json}");
        assert_eq!(json.as_str(), Some("UNVERIFIED"));
    }
}
