//! Contract: the SQLite policy store, byte-compatible with the oracle's `store.py`.
//! Inputs: `Settings::db_path` (or an explicit path), mutations, runtime values, `now`.
//! Outputs: `Store` handles, snapshots, mutation outcomes, runtime values.
//! Invariants: `open*` never creates a database (missing => `DatabaseUnavailable`) and refuses a
//! schema needing migration; only `create_or_migrate` creates or changes the schema (it creates
//! missing directories `0700` and a missing database `0600`, whose WAL and SHM files SQLite gives
//! the same mode, and never changes the mode of what exists); every write
//! is one `BEGIN IMMEDIATE` transaction rolled back on any error; revision rules, value encodings
//! and timestamps are the oracle's.
//! Must not: touch the kernel, spawn processes, hold a transaction across calls.

mod mutate;
mod read;
mod runtime;
mod schema;

use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};

use crate::error::StateError;
use crate::settings::Settings;

pub use mutate::{Mutation, MutationOutcome, PolicyMap};
pub use read::{OverrideRow, PolicySnapshot};

/// What `create_or_migrate` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Retired ledger tables found, sorted by name.
    pub legacy_tables: Vec<String>,
    /// Whether they were dropped (`drop_legacy` and at least one found).
    pub dropped_legacy: bool,
    /// Override expiries rewritten to canonical UTC `Z` form.
    pub repaired_expiries: u64,
}

/// An open policy database.
pub struct Store {
    conn: Connection,
    path: PathBuf,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

fn unavailable(path: &Path, error: &rusqlite::Error) -> StateError {
    StateError::DatabaseUnavailable {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

impl Store {
    /// Open `settings.db_path` read-write. Never creates it.
    pub fn open(settings: &Settings) -> Result<Self, StateError> {
        Self::open_at(&settings.db_path)
    }

    /// Open `settings.db_path` read-only (status, doctor, list).
    pub fn open_read_only(settings: &Settings) -> Result<Self, StateError> {
        Self::open_read_only_at(&settings.db_path)
    }

    /// Open an explicit path read-write. Never creates it.
    pub fn open_at(path: &Path) -> Result<Self, StateError> {
        Self::open_with(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
    }

    /// Open an explicit path read-only.
    pub fn open_read_only_at(path: &Path) -> Result<Self, StateError> {
        Self::open_with(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
    }

    fn open_with(path: &Path, mode: OpenFlags) -> Result<Self, StateError> {
        let flags = mode | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).map_err(|e| unavailable(path, &e))?;
        schema::configure(&conn).map_err(|e| unavailable(path, &e))?;
        match schema::validate(&conn, path) {
            Ok(()) => Ok(Self {
                conn,
                path: path.to_path_buf(),
            }),
            Err(StateError::Sqlite { message }) => Err(StateError::DatabaseUnavailable {
                path: path.to_path_buf(),
                message,
            }),
            Err(error) => Err(error),
        }
    }

    /// Oracle `migrate_db`: create the database (and its parent directory) if needed, initialise
    /// the schema atomically (WAL, `user_version=1`, canonical expiries), list or drop retired
    /// ledger tables, and require `PRAGMA integrity_check` = `ok`.
    pub fn create_or_migrate(
        path: &Path,
        drop_legacy: bool,
    ) -> Result<MigrationReport, StateError> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| StateError::io(parent, &e))?;
        }
        // SQLite would create the file with the umask; its WAL and SHM files copy this mode.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(StateError::io(path, &error)),
        }
        let mut conn = Connection::open(path).map_err(|e| unavailable(path, &e))?;
        schema::configure(&conn).map_err(|e| unavailable(path, &e))?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))
            .map_err(|e| unavailable(path, &e))?;
        let repaired_expiries = schema::initialize(&mut conn, path)?;
        let legacy_tables = schema::migrate_legacy(&mut conn, drop_legacy)?;
        let result = schema::integrity_check(&conn)?;
        if result != "ok" {
            return Err(StateError::IntegrityCheckFailed { result });
        }
        Ok(MigrationReport {
            dropped_legacy: drop_legacy && !legacy_tables.is_empty(),
            legacy_tables,
            repaired_expiries,
        })
    }

    /// The database path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `PRAGMA integrity_check` (`ok` when healthy).
    pub fn integrity_check(&self) -> Result<String, StateError> {
        schema::integrity_check(&self.conn)
    }
}

#[cfg(test)]
mod tests;
