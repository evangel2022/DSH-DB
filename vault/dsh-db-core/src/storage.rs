//! SQLite schema, connection setup, and the explicit transaction state machine.
//!
//! ## Why the state machine exists
//!
//! A SQLite `COMMIT` and a Windows file mutation are two independent atomic
//! actions on two independent resources. There is no cross-resource atomicity
//! between them. A process that dies between them leaves the database and the
//! filesystem disagreeing in either direction. This module therefore models the
//! progression explicitly and stores the `PREPARED` intent **before** any
//! protected file is touched, so recovery always has a durable statement of
//! "what was about to happen and what the file looked like beforehand".

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, Transaction as SqlTransaction, params};

use crate::config::VaultConfig;
use crate::error::{CoreError, Result};

/// Schema version this build reads and writes.
pub const SCHEMA_VERSION: i64 = 1;

/// The explicit lifecycle of one protected mutation.
///
/// ```text
/// NEW → PREPARING → PREPARED → APPLYING → COMMITTED
///                ↘          ↘           ↘
///                 ABORTED    RECOVERY_REQUIRED → RECOVERING → RECOVERED
/// ```
///
/// `PREPARED` is the commit point for *protection*: once it is durable the
/// pre-image is guaranteed stored and any crash leaves a resolvable record.
/// `COMMITTED` is the commit point for *the mutation*: it is only reached after
/// the resulting file state has been verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TxnState {
    /// Request accepted, nothing durable yet.
    New,
    /// Blob and manifest being written; the file is untouched.
    Preparing,
    /// Pre-image durable. **The protected file may now be modified.**
    Prepared,
    /// The mutation is in flight.
    Applying,
    /// Mutation verified and recorded.
    Committed,
    /// The operation failed before touching the file, or the apply provably did
    /// not happen.
    Aborted,
    /// The file may or may not have been modified and automatic resolution is
    /// unsafe. Requires recovery.
    RecoveryRequired,
    /// A recovery run has started.
    Recovering,
    /// Recovery completed and verified.
    Recovered,
    /// Terminal failure that needs a human decision.
    Failed,
}

impl TxnState {
    /// The stable string stored in SQLite and used on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "NEW",
            Self::Preparing => "PREPARING",
            Self::Prepared => "PREPARED",
            Self::Applying => "APPLYING",
            Self::Committed => "COMMITTED",
            Self::Aborted => "ABORTED",
            Self::RecoveryRequired => "RECOVERY_REQUIRED",
            Self::Recovering => "RECOVERING",
            Self::Recovered => "RECOVERED",
            Self::Failed => "FAILED",
        }
    }

    /// Parse a stored state string.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "NEW" => Self::New,
            "PREPARING" => Self::Preparing,
            "PREPARED" => Self::Prepared,
            "APPLYING" => Self::Applying,
            "COMMITTED" => Self::Committed,
            "ABORTED" => Self::Aborted,
            "RECOVERY_REQUIRED" => Self::RecoveryRequired,
            "RECOVERING" => Self::Recovering,
            "RECOVERED" => Self::Recovered,
            "FAILED" => Self::Failed,
            _ => return None,
        })
    }

    /// Whether the protected file may already have been modified in this state.
    ///
    /// Recovery uses this to decide whether it must compare the file against both
    /// the pre-image and the intended result rather than assuming one or the
    /// other.
    pub fn may_have_modified_file(self) -> bool {
        matches!(
            self,
            Self::Applying | Self::Committed | Self::RecoveryRequired | Self::Recovering
        )
    }

    /// Whether this is an unfinished state that startup recovery must resolve.
    pub fn needs_recovery(self) -> bool {
        matches!(
            self,
            Self::Preparing | Self::Prepared | Self::Applying | Self::RecoveryRequired | Self::Recovering
        )
    }

    /// Whether this is a terminal state.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Committed | Self::Aborted | Self::Recovered | Self::Failed
        )
    }

    /// Validate a transition.
    ///
    /// Every legal edge is enumerated; anything else is rejected, so no code
    /// path can jump straight from `NEW` to `COMMITTED` or touch the file
    /// without passing `PREPARED`.
    pub fn can_transition_to(self, next: TxnState) -> bool {
        use TxnState::*;
        match (self, next) {
            (a, b) if a == b => false,
            (New, Preparing) => true,
            (New, Aborted) => true,
            (New, Failed) => true,
            (Preparing, Prepared) => true,
            (Preparing, Aborted) => true,
            (Preparing, Failed) => true,
            // The protected file is only ever touched on this edge.
            (Prepared, Applying) => true,
            (Prepared, Aborted) => true,
            (Prepared, RecoveryRequired) => true,
            (Prepared, Failed) => true,
            (Applying, Committed) => true,
            (Applying, RecoveryRequired) => true,
            // An APPLYING transaction whose file provably still matches its
            // pre-image did not take effect. Aborting it is correct and is the
            // only way to retire such a row; the file is untouched, so no data
            // can be lost by this transition.
            (Applying, Aborted) => true,
            (Applying, Failed) => true,
            (RecoveryRequired, Recovering) => true,
            (RecoveryRequired, Failed) => true,
            (Recovering, Recovered) => true,
            (Recovering, RecoveryRequired) => true,
            (Recovering, Failed) => true,
            _ => false,
        }
    }
}

/// A row of the `transaction` table.
#[derive(Debug, Clone)]
pub struct TransactionRow {
    /// Transaction identity.
    pub txn_id: String,
    /// The verb: `create`, `update`, `edit`, `patch`, `delete`.
    pub verb: String,
    /// Current state.
    pub state: TxnState,
    /// Workspace identity this transaction belongs to.
    pub workspace_id: String,
    /// Created-at, Unix nanoseconds.
    pub created_at_ns: i64,
    /// Settled-at, Unix nanoseconds, when terminal.
    pub settled_at_ns: Option<i64>,
    /// Free-form note stored for post-mortems.
    pub note: Option<String>,
}

/// Open a configured connection with the durability pragmas this build requires.
///
/// `journal_mode` is persistent in the database file; `synchronous` is
/// per-connection and must therefore be set on every connection.
pub fn open_connection(path: &Path) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.busy_timeout(std::time::Duration::from_secs(15))?;
    let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(CoreError::VaultUnavailable {
            path: path.to_path_buf(),
            reason: format!("could not enable WAL (journal_mode={mode})"),
        });
    }
    conn.execute_batch(
        // FULL: a COMMIT does not return until the WAL is fsynced. NORMAL could
        // lose the most recent commits on power loss, which would break the
        // PREPARED guarantee that the whole design rests on.
        "PRAGMA synchronous=FULL;
         PRAGMA foreign_keys=ON;
         PRAGMA temp_store=MEMORY;",
    )?;
    let sync: i64 = conn.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    if sync != 2 {
        return Err(CoreError::VaultUnavailable {
            path: path.to_path_buf(),
            reason: format!("synchronous pragma is {sync}, expected 2 (FULL)"),
        });
    }
    Ok(conn)
}

/// Create or validate the schema. Idempotent.
pub fn initialize(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        r#"
        CREATE TABLE IF NOT EXISTS meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS workspace (
            workspace_id TEXT PRIMARY KEY,
            root_path    TEXT NOT NULL UNIQUE,
            created_at_ns INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS file_identity (
            file_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            workspace_id TEXT NOT NULL REFERENCES workspace(workspace_id) ON DELETE CASCADE,
            canonical_path TEXT NOT NULL,
            created_at_ns  INTEGER NOT NULL,
            UNIQUE (workspace_id, canonical_path)
        );

        CREATE TABLE IF NOT EXISTS blob (
            hash         TEXT PRIMARY KEY,
            byte_length  INTEGER NOT NULL CHECK (byte_length >= 0),
            stored_at_ns INTEGER NOT NULL,
            verified_at_ns INTEGER
        );

        CREATE TABLE IF NOT EXISTS snapshot (
            snapshot_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            file_id      INTEGER NOT NULL REFERENCES file_identity(file_id) ON DELETE CASCADE,
            txn_id       TEXT NOT NULL,
            -- NULL only when the file genuinely did not exist (a create).
            blob_hash    TEXT REFERENCES blob(hash),
            byte_length  INTEGER NOT NULL CHECK (byte_length >= 0),
            file_version TEXT NOT NULL,
            -- 'absent' records that the target did not exist before the operation.
            prior_state  TEXT NOT NULL CHECK (prior_state IN ('absent','present')),
            created_at_ns INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_snapshot_file ON snapshot(file_id, created_at_ns);
        CREATE INDEX IF NOT EXISTS idx_snapshot_txn  ON snapshot(txn_id);

        CREATE TABLE IF NOT EXISTS manifest (
            manifest_id  TEXT PRIMARY KEY,
            snapshot_id  INTEGER NOT NULL REFERENCES snapshot(snapshot_id) ON DELETE CASCADE,
            content_hash TEXT NOT NULL,
            created_at_ns INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS "transaction" (
            txn_id        TEXT PRIMARY KEY,
            workspace_id  TEXT NOT NULL REFERENCES workspace(workspace_id) ON DELETE CASCADE,
            verb          TEXT NOT NULL CHECK (verb IN ('create','update','edit','patch','delete','move')),
            state         TEXT NOT NULL CHECK (state IN (
                              'NEW','PREPARING','PREPARED','APPLYING','COMMITTED',
                              'ABORTED','RECOVERY_REQUIRED','RECOVERING','RECOVERED','FAILED')),
            created_at_ns INTEGER NOT NULL,
            settled_at_ns INTEGER,
            note          TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_txn_state ON "transaction"(state);

        CREATE TABLE IF NOT EXISTS transaction_operation (
            operation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            txn_id       TEXT NOT NULL REFERENCES "transaction"(txn_id) ON DELETE CASCADE,
            seq          INTEGER NOT NULL,
            canonical_path TEXT NOT NULL,
            display_path   TEXT NOT NULL,
            prior_version  TEXT NOT NULL,
            -- The hash the file is expected to have after the mutation succeeds.
            intended_hash  TEXT,
            observed_hash  TEXT,
            result         TEXT,
            UNIQUE (txn_id, seq)
        );

        CREATE TABLE IF NOT EXISTS recovery_record (
            recovery_id  INTEGER PRIMARY KEY AUTOINCREMENT,
            txn_id       TEXT NOT NULL REFERENCES "transaction"(txn_id) ON DELETE CASCADE,
            state        TEXT NOT NULL CHECK (state IN ('PENDING','APPLIED','CONFLICT','FAILED','NOOP')),
            detail       TEXT,
            created_at_ns INTEGER NOT NULL,
            settled_at_ns INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_recovery_txn ON recovery_record(txn_id);
        "#,
    )?;

    let found: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key='schema_version'", [], |row| row.get(0))
        .optional()?;
    match found {
        None => {
            conn.execute(
                "INSERT INTO meta(key, value) VALUES ('schema_version', ?1)",
                params![SCHEMA_VERSION.to_string()],
            )?;
        }
        Some(text) => {
            let value: i64 = text.parse().unwrap_or(-1);
            if value != SCHEMA_VERSION {
                return Err(CoreError::SchemaVersionMismatch {
                    found: value,
                    expected: SCHEMA_VERSION,
                });
            }
        }
    }
    Ok(())
}

/// Open, initialize, and return a ready connection for `config`.
pub fn open_vault(config: &VaultConfig) -> Result<Connection> {
    config.verify_root()?;
    config.ensure_layout()?;
    let conn = open_connection(&config.database_path())?;
    initialize(&conn)?;
    Ok(conn)
}

/// Register (or look up) a workspace root and return its identity.
pub fn upsert_workspace(
    conn: &Connection,
    root_path: &str,
    now_ns: i64,
) -> Result<String> {
    let existing: Option<String> = conn
        .query_row(
            "SELECT workspace_id FROM workspace WHERE root_path = ?1",
            params![root_path],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return Ok(id);
    }
    let id = uuid::Uuid::new_v4().to_string();
    conn.execute(
        "INSERT INTO workspace(workspace_id, root_path, created_at_ns) VALUES (?1, ?2, ?3)",
        params![id, root_path, now_ns],
    )?;
    Ok(id)
}

/// Register (or look up) a file identity inside a workspace.
pub fn upsert_file_identity(
    conn: &Connection,
    workspace_id: &str,
    canonical_path: &str,
    now_ns: i64,
) -> Result<i64> {
    let existing: Option<i64> = conn
        .query_row(
            "SELECT file_id FROM file_identity WHERE workspace_id = ?1 AND canonical_path = ?2",
            params![workspace_id, canonical_path],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(id) = existing {
        return Ok(id);
    }
    conn.execute(
        "INSERT INTO file_identity(workspace_id, canonical_path, created_at_ns) VALUES (?1, ?2, ?3)",
        params![workspace_id, canonical_path, now_ns],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Insert a transaction row.
pub fn insert_transaction(
    conn: &Connection,
    txn_id: &str,
    workspace_id: &str,
    verb: &str,
    now_ns: i64,
) -> Result<()> {
    conn.execute(
        "INSERT INTO \"transaction\"(txn_id, workspace_id, verb, state, created_at_ns)
         VALUES (?1, ?2, ?3, 'NEW', ?4)",
        params![txn_id, workspace_id, verb, now_ns],
    )?;
    Ok(())
}

/// Transition a transaction, validating the edge first.
pub fn transition(
    conn: &Connection,
    txn_id: &str,
    next: TxnState,
    now_ns: i64,
    note: Option<&str>,
) -> Result<()> {
    let current_text: String = conn.query_row(
        "SELECT state FROM \"transaction\" WHERE txn_id = ?1",
        params![txn_id],
        |row| row.get(0),
    )?;
    let current = TxnState::parse(&current_text).ok_or_else(|| CoreError::IllegalTransition {
        txn_id: txn_id.to_string(),
        from: current_text.clone(),
        to: next.as_str().to_string(),
    })?;
    if !current.can_transition_to(next) {
        return Err(CoreError::IllegalTransition {
            txn_id: txn_id.to_string(),
            from: current.as_str().to_string(),
            to: next.as_str().to_string(),
        });
    }
    let settled = if next.is_terminal() { Some(now_ns) } else { None };
    conn.execute(
        "UPDATE \"transaction\" SET state = ?2, settled_at_ns = COALESCE(?3, settled_at_ns),
            note = COALESCE(?4, note) WHERE txn_id = ?1",
        params![txn_id, next.as_str(), settled, note],
    )?;
    Ok(())
}

/// Transition inside an exclusive SQL transaction so the read-then-write is atomic.
pub fn transition_durable(
    conn: &mut Connection,
    txn_id: &str,
    next: TxnState,
    now_ns: i64,
    note: Option<&str>,
) -> Result<()> {
    transition_durable_with_hook(conn, txn_id, next, now_ns, note, None)
}

/// [`transition_durable`] with an optional fault hook.
///
/// G1-D2 FJ-03 needs to fail the *transaction record* write specifically, so that
/// a run can be checked for the case "the file changed but the vault never learned
/// the outcome". Production callers pass `None`.
pub fn transition_durable_with_hook(
    conn: &mut Connection,
    txn_id: &str,
    next: TxnState,
    now_ns: i64,
    note: Option<&str>,
    hook: Option<&crate::fault_injection::FaultHook>,
) -> Result<()> {
    if let Some(hook) = hook {
        hook.fire(crate::fault_injection::FaultPoint::TransactionRecordWriteFails)?;
    }
    let sql = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    transition(&sql, txn_id, next, now_ns, note)?;
    sql.commit()?;
    Ok(())
}

/// Fetch one transaction row.
pub fn get_transaction(conn: &Connection, txn_id: &str) -> Result<Option<TransactionRow>> {
    let row = conn
        .query_row(
            "SELECT txn_id, verb, state, workspace_id, created_at_ns, settled_at_ns, note
             FROM \"transaction\" WHERE txn_id = ?1",
            params![txn_id],
            |row| {
                let state_text: String = row.get(2)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    state_text,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            },
        )
        .optional()?;
    Ok(row.and_then(|(txn_id, verb, state, workspace_id, created_at_ns, settled_at_ns, note)| {
        TxnState::parse(&state).map(|state| TransactionRow {
            txn_id,
            verb,
            state,
            workspace_id,
            created_at_ns,
            settled_at_ns,
            note,
        })
    }))
}

/// All transactions that startup recovery must examine.
pub fn unfinished_transactions(conn: &Connection) -> Result<Vec<TransactionRow>> {
    let mut stmt = conn.prepare(
        "SELECT txn_id, verb, state, workspace_id, created_at_ns, settled_at_ns, note
         FROM \"transaction\"
         WHERE state IN ('PREPARING','PREPARED','APPLYING','RECOVERY_REQUIRED','RECOVERING')
         ORDER BY created_at_ns",
    )?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, Option<i64>>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows
        .into_iter()
        .filter_map(|(txn_id, verb, state, workspace_id, created_at_ns, settled_at_ns, note)| {
            TxnState::parse(&state).map(|state| TransactionRow {
                txn_id,
                verb,
                state,
                workspace_id,
                created_at_ns,
                settled_at_ns,
                note,
            })
        })
        .collect())
}

/// Run `body` inside one SQLite transaction, rolling back on error.
pub fn in_transaction<T>(
    conn: &mut Connection,
    body: impl FnOnce(&SqlTransaction<'_>) -> Result<T>,
) -> Result<T> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let value = body(&tx)?;
    tx.commit()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_requires_prepared_before_applying() {
        assert!(!TxnState::New.can_transition_to(TxnState::Applying));
        assert!(!TxnState::New.can_transition_to(TxnState::Committed));
        assert!(TxnState::New.can_transition_to(TxnState::Preparing));
        assert!(TxnState::Preparing.can_transition_to(TxnState::Prepared));
        assert!(TxnState::Prepared.can_transition_to(TxnState::Applying));
        assert!(TxnState::Applying.can_transition_to(TxnState::Committed));
    }

    #[test]
    fn terminal_states_do_not_advance() {
        for state in [
            TxnState::Committed,
            TxnState::Aborted,
            TxnState::Recovered,
            TxnState::Failed,
        ] {
            assert!(state.is_terminal());
            for next in [
                TxnState::Prepared,
                TxnState::Applying,
                TxnState::Committed,
                TxnState::Recovered,
            ] {
                assert!(!state.can_transition_to(next), "{} -> {}", state.as_str(), next.as_str());
            }
        }
    }

    #[test]
    fn recovery_needed_set_is_explicit() {
        assert!(TxnState::Prepared.needs_recovery());
        assert!(TxnState::Applying.needs_recovery());
        assert!(!TxnState::Committed.needs_recovery());
        assert!(!TxnState::New.needs_recovery());
    }
}
