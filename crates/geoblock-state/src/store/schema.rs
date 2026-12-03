//! Contract: the oracle's schema, open validation and core migration (`store.py`
//! `_SCHEMA_STATEMENTS`, `_initialize`, `_validate_schema`, `_validate_persisted_expiries`,
//! `migrate_legacy`).
//! Inputs: an open `rusqlite::Connection`.
//! Outputs: an initialised schema (`user_version=1`) or a validation verdict.
//! Invariants: the statement texts are byte-identical to the oracle's, so `sqlite_master.sql`
//! is identical; initialisation is one `BEGIN IMMEDIATE` transaction (all or nothing); only the
//! fixed list of retired ledger tables is ever dropped.
//! Must not: create tables outside `initialize`, drop any table not in `RETIRED_LEDGER_TABLES`.

use std::path::Path;

use geoblock_core::time::UtcSecond;
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, TransactionBehavior};

use crate::error::StateError;

/// `PRAGMA user_version` of the current schema.
pub const SCHEMA_VERSION: i64 = 1;

/// Tables the open validation requires.
const REQUIRED_TABLES: [&str; 5] = [
    "countries",
    "policies",
    "overrides",
    "runtime_state",
    "policy_revision",
];

/// Retired ledger tables a migration may drop (oracle `_RETIRED_LEDGER_TABLES`).
pub const RETIRED_LEDGER_TABLES: [&str; 20] = [
    "schema_meta",
    "g_records",
    "o_records",
    "p_records",
    "d_records",
    "c_records",
    "k_records",
    "r_records",
    "q_records",
    "desired_vectors",
    "active_vectors",
    "resources",
    "resource_preparations",
    "resource_roots",
    "component_resource_bindings",
    "terminal_outcomes",
    "policy_operation_receipts",
    "attempts",
    "family_effects",
    "fences",
];

/// The oracle's `_SCHEMA_STATEMENTS`, character for character.
const SCHEMA_STATEMENTS: [&str; 7] = [
    "
    CREATE TABLE IF NOT EXISTS countries (
        country_code TEXT PRIMARY KEY,
        ipv4_count INTEGER NOT NULL DEFAULT 0 CHECK(ipv4_count >= 0),
        ipv6_count INTEGER NOT NULL DEFAULT 0 CHECK(ipv6_count >= 0)
    )
    ",
    "
    CREATE TABLE IF NOT EXISTS policies (
        country_code TEXT PRIMARY KEY,
        action TEXT NOT NULL CHECK(action IN ('allow', 'block'))
    )
    ",
    "
    CREATE TABLE IF NOT EXISTS overrides (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        country_code TEXT NOT NULL,
        action TEXT NOT NULL CHECK(action IN ('allow', 'block')),
        expires_at TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
    )
    ",
    "
    CREATE INDEX IF NOT EXISTS overrides_country_expiry
        ON overrides(country_code, expires_at DESC, id DESC)
    ",
    "
    CREATE TABLE IF NOT EXISTS runtime_state (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    ",
    "
    CREATE TABLE IF NOT EXISTS policy_revision (
        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
        revision INTEGER NOT NULL CHECK(revision >= 0)
    )
    ",
    "INSERT OR IGNORE INTO policy_revision(singleton, revision) VALUES (1, 0)",
];

/// Connection settings shared by every open (oracle: `timeout=30`, `foreign_keys=ON`,
/// `busy_timeout=30000`).
pub(crate) fn configure(conn: &Connection) -> rusqlite::Result<()> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.busy_timeout(std::time::Duration::from_secs(30))
}

/// Oracle `_validate_persisted_expiries`. With `repair`, rewrites non-canonical instants to their
/// UTC `Z` form and returns how many were rewritten; without, a non-canonical instant means the
/// database needs the locked core migration.
pub(crate) fn validate_persisted_expiries(
    conn: &Connection,
    path: &Path,
    repair: bool,
) -> Result<u64, StateError> {
    let mut rows = Vec::new();
    {
        let mut statement = conn.prepare("SELECT id, expires_at FROM overrides ORDER BY id")?;
        let mut query = statement.query([])?;
        while let Some(row) = query.next()? {
            rows.push((row.get::<_, i64>(0)?, row.get::<_, SqlValue>(1)?));
        }
    }
    let mut repaired = 0_u64;
    for (id, stored) in rows {
        let SqlValue::Text(text) = stored else {
            return Err(StateError::InvalidPersistedExpiry { id });
        };
        let canonical = UtcSecond::parse_expiry(&text)
            .map_err(|_| StateError::InvalidPersistedExpiry { id })?
            .format_iso();
        if canonical == text {
            continue;
        }
        if !repair {
            return Err(StateError::DatabaseNeedsMigration {
                path: path.to_path_buf(),
            });
        }
        conn.execute(
            "UPDATE overrides SET expires_at=? WHERE id=?",
            (&canonical, id),
        )?;
        repaired = repaired.strict_add(1);
    }
    Ok(repaired)
}

/// Oracle `_initialize`: one immediate transaction creating the schema, repairing expiries and
/// setting `user_version`. Returns the number of repaired expiries.
pub(crate) fn initialize(conn: &mut Connection, path: &Path) -> Result<u64, StateError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for statement in SCHEMA_STATEMENTS {
        tx.execute(statement, [])?;
    }
    let repaired = validate_persisted_expiries(&tx, path, true)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    tx.commit()?;
    Ok(repaired)
}

fn table_names(conn: &Connection) -> rusqlite::Result<Vec<String>> {
    let mut statement =
        conn.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?;
    let names = statement.query_map([], |row| row.get::<_, String>(0))?;
    names.collect()
}

/// Oracle `_validate_schema`.
pub(crate) fn validate(conn: &Connection, path: &Path) -> Result<(), StateError> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let tables = table_names(conn)?;
    if version != SCHEMA_VERSION
        || !REQUIRED_TABLES
            .iter()
            .all(|required| tables.iter().any(|t| t == required))
    {
        return Err(StateError::DatabaseNeedsMigration {
            path: path.to_path_buf(),
        });
    }
    validate_persisted_expiries(conn, path, false).map(|_| ())
}

/// Oracle `migrate_legacy`: list (and with `drop`, remove) the retired ledger tables, sorted by
/// name.
pub(crate) fn migrate_legacy(conn: &mut Connection, drop: bool) -> Result<Vec<String>, StateError> {
    let legacy: Vec<String> = table_names(conn)?
        .into_iter()
        .filter(|name| RETIRED_LEDGER_TABLES.contains(&name.as_str()))
        .collect();
    if !drop || legacy.is_empty() {
        return Ok(legacy);
    }
    conn.pragma_update(None, "foreign_keys", "OFF")?;
    let dropped = drop_tables(conn, &legacy);
    conn.pragma_update(None, "foreign_keys", "ON")?;
    dropped?;
    conn.execute_batch("VACUUM")?;
    Ok(legacy)
}

fn drop_tables(conn: &mut Connection, names: &[String]) -> Result<(), StateError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for name in names {
        // `name` is one of the fixed RETIRED_LEDGER_TABLES identifiers.
        tx.execute_batch(&format!("DROP TABLE \"{name}\""))?;
    }
    tx.commit()?;
    Ok(())
}

/// `PRAGMA integrity_check` first row, `missing` when it returns none.
pub(crate) fn integrity_check(conn: &Connection) -> Result<String, StateError> {
    let mut statement = conn.prepare("PRAGMA integrity_check")?;
    let mut rows = statement.query([])?;
    Ok(match rows.next()? {
        Some(row) => row.get::<_, String>(0)?,
        None => "missing".to_owned(),
    })
}
