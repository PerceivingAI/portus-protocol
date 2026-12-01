//! Bundled `SQLite` WAL database manager with `BEGIN IMMEDIATE` transactions.

use std::path::Path;
use std::sync::{Arc, Mutex};
use rusqlite::{Connection, TransactionBehavior};
use thiserror::Error;

const SCHEMA_SQL: &str = include_str!("schema.sql");

/// Storage-layer error type.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Database lock poisoned")]
    LockPoisoned,
    #[error("Optimistic concurrency violation on '{state_uri}': expected state_version {expected_version}, received {received_version}.")]
    OptimisticConcurrency {
        state_uri: String,
        expected_version: u64,
        received_version: u64,
    },
    #[error("Causal DAG parent mismatch on '{state_uri}': expected parent_packet_id '{expected_parent}', received '{received_parent}'.")]
    CausalParentMismatch {
        state_uri: String,
        expected_parent: String,
        received_parent: String,
    },
    #[error("{0}")]
    Replay(String),
    #[error("{0}")]
    Query(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Keyring(String),
}

/// Thread-safe handle to a bundled `SQLite` WAL database.
#[derive(Clone)]
pub struct DatabaseManager {
    conn: Arc<Mutex<Connection>>,
}

impl std::fmt::Debug for DatabaseManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseManager").finish_non_exhaustive()
    }
}

impl DatabaseManager {
    /// Opens (or creates) an on-disk `SQLite` database in WAL mode and applies the canonical schema.
    ///
    /// # Errors
    /// Returns `StorageError` if opening or initializing the database fails.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        Self::initialize(conn)
    }

    /// Opens an in-memory `SQLite` database and applies the canonical schema.
    ///
    /// # Errors
    /// Returns `StorageError` if initializing the in-memory database fails.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        Self::initialize(conn)
    }

    fn initialize(conn: Connection) -> Result<Self, StorageError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA_SQL)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Runs a closure with exclusive access to the underlying `SQLite` connection.
    ///
    /// # Errors
    /// Returns `StorageError::LockPoisoned` or the closure's error.
    pub fn with_conn<T, F>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&Connection) -> Result<T, StorageError>,
    {
        let guard = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        f(&guard)
    }

    /// Executes a closure inside an ACID `BEGIN IMMEDIATE` transaction.
    ///
    /// # Errors
    /// Returns `StorageError` if starting, executing, or committing the transaction fails.
    pub fn transaction<T, F>(&self, f: F) -> Result<T, StorageError>
    where
        F: FnOnce(&rusqlite::Transaction<'_>) -> Result<T, StorageError>,
    {
        let mut guard = self.conn.lock().map_err(|_| StorageError::LockPoisoned)?;
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = f(&tx)?;
        tx.commit()?;
        Ok(result)
    }
}
