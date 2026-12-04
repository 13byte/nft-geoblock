//! Contract: the one error type of `geoblock-state`.
//! Inputs: failures from settings parsing, SQLite, the writer lock, files.
//! Outputs: `StateError` with a hand-written `Display` and a `code()`: one `Code` per variant,
//! which the CLI maps to exit codes and lists in `nft-geoblock schema`.
//! Invariants: `Code::ALL` lists every code; code texts never change meaning.
//! Must not: wrap foreign error types (messages are captured as text), panic.

use std::fmt;
use std::path::{Path, PathBuf};

use geoblock_core::country::CountryCode;
use serde::{Serialize, Serializer};

/// Every failure `geoblock-state` reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// The policy database does not exist or cannot be opened (never created implicitly).
    DatabaseUnavailable { path: PathBuf, message: String },
    /// Wrong `user_version`, missing tables, or non-canonical persisted data: run
    /// `nft-geoblock admin migrate-db` (the oracle's "requires locked core migration").
    DatabaseNeedsMigration { path: PathBuf },
    /// An override row whose `expires_at` is not a timezone-aware ISO-8601 instant.
    InvalidPersistedExpiry { id: i64 },
    /// A stored row that cannot be represented by the domain types (legacy schema damage).
    InvalidPersistedRow { table: &'static str, detail: String },
    /// Any other SQLite failure, including a busy timeout.
    Sqlite { message: String },
    /// `PRAGMA integrity_check` returned something other than `ok`.
    IntegrityCheckFailed { result: String },
    /// Compare-and-swap on the policy revision failed.
    RevisionConflict { expected: u64, actual: u64 },
    /// A policy or override names a country that is not in the current catalog.
    UnknownCountry(CountryCode),
    /// A runtime-state value does not have the expected shape.
    InvalidRuntimeValue { key: String, message: String },
    /// The writer lock is held by another process (or did not become free in time).
    LockBusy {
        path: PathBuf,
        holder_pid: Option<u32>,
    },
    /// The lock directory chain or the lock file failed the safety validation.
    LockUnsafe { path: PathBuf, reason: String },
    /// This process already holds this writer lock: nested acquisition is refused.
    LockNested { path: PathBuf },
    /// An installer transaction marker exists: writers are fenced until it is recovered.
    InstallTransactionPending { path: PathBuf },
    /// A file-system operation failed.
    Io { path: PathBuf, message: String },
    /// A `GEOBLOCK_*` setting has a value the oracle would also reject.
    InvalidSetting { name: String, value: String },
    /// The configuration file cannot be read, trusted or parsed, or holds an invalid value.
    InvalidConfig { path: PathBuf, message: String },
}

/// The stable machine-readable identity of a `StateError` (one per variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    DatabaseUnavailable,
    DatabaseNeedsMigration,
    InvalidPersistedExpiry,
    InvalidPersistedRow,
    Sqlite,
    IntegrityCheckFailed,
    RevisionConflict,
    UnknownCountry,
    InvalidRuntimeValue,
    LockBusy,
    LockUnsafe,
    LockNested,
    InstallTransactionPending,
    Io,
    InvalidSetting,
    InvalidConfig,
}

impl Code {
    /// Every code, in declaration order.
    pub const ALL: [Code; 16] = [
        Self::DatabaseUnavailable,
        Self::DatabaseNeedsMigration,
        Self::InvalidPersistedExpiry,
        Self::InvalidPersistedRow,
        Self::Sqlite,
        Self::IntegrityCheckFailed,
        Self::RevisionConflict,
        Self::UnknownCountry,
        Self::InvalidRuntimeValue,
        Self::LockBusy,
        Self::LockUnsafe,
        Self::LockNested,
        Self::InstallTransactionPending,
        Self::Io,
        Self::InvalidSetting,
        Self::InvalidConfig,
    ];

    /// Lower snake case text, listed by `nft-geoblock schema`; never changes once published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatabaseUnavailable => "database_unavailable",
            Self::DatabaseNeedsMigration => "database_needs_migration",
            Self::InvalidPersistedExpiry => "invalid_persisted_expiry",
            Self::InvalidPersistedRow => "invalid_persisted_row",
            Self::Sqlite => "sqlite_error",
            Self::IntegrityCheckFailed => "integrity_check_failed",
            Self::RevisionConflict => "revision_conflict",
            Self::UnknownCountry => "unknown_country",
            Self::InvalidRuntimeValue => "invalid_runtime_value",
            Self::LockBusy => "lock_busy",
            Self::LockUnsafe => "lock_unsafe",
            Self::LockNested => "lock_nested",
            Self::InstallTransactionPending => "install_transaction_pending",
            Self::Io => "io_error",
            Self::InvalidSetting => "invalid_setting",
            Self::InvalidConfig => "invalid_config",
        }
    }
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl StateError {
    /// The machine-readable code of this variant.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::DatabaseUnavailable { .. } => Code::DatabaseUnavailable,
            Self::DatabaseNeedsMigration { .. } => Code::DatabaseNeedsMigration,
            Self::InvalidPersistedExpiry { .. } => Code::InvalidPersistedExpiry,
            Self::InvalidPersistedRow { .. } => Code::InvalidPersistedRow,
            Self::Sqlite { .. } => Code::Sqlite,
            Self::IntegrityCheckFailed { .. } => Code::IntegrityCheckFailed,
            Self::RevisionConflict { .. } => Code::RevisionConflict,
            Self::UnknownCountry(_) => Code::UnknownCountry,
            Self::InvalidRuntimeValue { .. } => Code::InvalidRuntimeValue,
            Self::LockBusy { .. } => Code::LockBusy,
            Self::LockUnsafe { .. } => Code::LockUnsafe,
            Self::LockNested { .. } => Code::LockNested,
            Self::InstallTransactionPending { .. } => Code::InstallTransactionPending,
            Self::Io { .. } => Code::Io,
            Self::InvalidSetting { .. } => Code::InvalidSetting,
            Self::InvalidConfig { .. } => Code::InvalidConfig,
        }
    }

    pub(crate) fn io(path: &Path, error: &std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            message: error.to_string(),
        }
    }

    pub(crate) fn sqlite(error: &rusqlite::Error) -> Self {
        Self::Sqlite {
            message: error.to_string(),
        }
    }

    pub(crate) fn unsafe_lock(path: &Path, reason: impl Into<String>) -> Self {
        Self::LockUnsafe {
            path: path.to_path_buf(),
            reason: reason.into(),
        }
    }
}

impl From<rusqlite::Error> for StateError {
    fn from(error: rusqlite::Error) -> Self {
        Self::sqlite(&error)
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DatabaseUnavailable { path, message } => {
                write!(
                    f,
                    "policy database is unavailable: {}: {message}",
                    path.display()
                )
            }
            Self::DatabaseNeedsMigration { path } => write!(
                f,
                "policy database {} requires locked core migration (nft-geoblock admin migrate-db)",
                path.display()
            ),
            Self::InvalidPersistedExpiry { id } => {
                write!(f, "override {id} has an invalid expiry instant")
            }
            Self::InvalidPersistedRow { table, detail } => {
                write!(f, "invalid row in table {table}: {detail}")
            }
            Self::Sqlite { message } => write!(f, "policy database error: {message}"),
            Self::IntegrityCheckFailed { result } => {
                write!(f, "database integrity check failed: {result}")
            }
            Self::RevisionConflict { expected, actual } => {
                write!(
                    f,
                    "policy revision changed: expected {expected}, found {actual}"
                )
            }
            Self::UnknownCountry(code) => {
                write!(f, "country_code is not in the current catalog: {code}")
            }
            Self::InvalidRuntimeValue { key, message } => {
                write!(f, "runtime state {key} is invalid: {message}")
            }
            Self::LockBusy { path, holder_pid } => match holder_pid {
                Some(pid) => write!(
                    f,
                    "timed out acquiring {}: held by pid {pid}",
                    path.display()
                ),
                None => write!(
                    f,
                    "timed out acquiring {}: held by unknown owner",
                    path.display()
                ),
            },
            Self::LockUnsafe { path, reason } => {
                write!(f, "writer lock {} is unsafe: {reason}", path.display())
            }
            Self::LockNested { path } => {
                write!(
                    f,
                    "writer lock {} is already held by this process",
                    path.display()
                )
            }
            Self::InstallTransactionPending { path } => write!(
                f,
                "installer transaction requires recovery before writer access: {}",
                path.display()
            ),
            Self::Io { path, message } => write!(f, "{}: {message}", path.display()),
            Self::InvalidSetting { name, value } => write!(f, "invalid setting {name}={value:?}"),
            Self::InvalidConfig { path, message } => {
                write!(f, "configuration file {}: {message}", path.display())
            }
        }
    }
}

impl std::error::Error for StateError {}
