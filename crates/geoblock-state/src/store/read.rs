//! Contract: read access to policy rows: the snapshot every consumer builds effective rules from.
//! Inputs: an open store.
//! Outputs: `PolicySnapshot` (one read transaction), the catalog, the revision, the raw catalog
//! identity text.
//! Invariants: rows are returned as stored (a legacy `KR=block` row is returned as `Block`; the
//! effective-rule model in `geoblock-core` forces protected countries to allow); ordering is
//! deterministic (catalog by code, overrides by ascending id); a row the domain types cannot
//! represent is `InvalidPersistedRow`, never silently dropped.
//! Must not: filter expired overrides (consumers decide with their own `now`), write.

use std::collections::BTreeMap;

use geoblock_core::action::Action;
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::{CatalogCounts, FamilyCounts};
use geoblock_core::time::UtcSecond;
use rusqlite::Connection;

use super::Store;
use crate::error::StateError;

/// One `overrides` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideRow {
    pub id: i64,
    pub country: CountryCode,
    pub action: Action,
    pub expires_at: UtcSecond,
    pub reason: String,
    /// SQLite `strftime('%Y-%m-%dT%H:%M:%SZ','now')` at insertion, as stored.
    pub created_at: String,
}

/// Everything effective rules are computed from, read in one transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    pub revision: u64,
    /// The `countries` rows.
    pub catalog: CatalogCounts,
    pub policies: BTreeMap<CountryCode, Action>,
    /// Ascending id; all rows, including expired ones.
    pub overrides: Vec<OverrideRow>,
}

fn bad_row(table: &'static str, detail: String) -> StateError {
    StateError::InvalidPersistedRow { table, detail }
}

fn code(table: &'static str, text: &str) -> Result<CountryCode, StateError> {
    CountryCode::from_canonical(text).map_err(|_| bad_row(table, format!("country code {text:?}")))
}

fn action(table: &'static str, text: &str) -> Result<Action, StateError> {
    Action::from_canonical(text).map_err(|_| bad_row(table, format!("action {text:?}")))
}

fn count(text: &str, value: Option<i64>) -> Result<u64, StateError> {
    value
        .and_then(|v| u64::try_from(v).ok())
        .ok_or_else(|| bad_row("countries", format!("{text} count {value:?}")))
}

pub(super) fn revision(conn: &Connection) -> Result<u64, StateError> {
    let mut statement = conn.prepare("SELECT revision FROM policy_revision WHERE singleton=1")?;
    let mut rows = statement.query([])?;
    let Some(row) = rows.next()? else {
        return Err(bad_row(
            "policy_revision",
            "policy revision row is missing".to_owned(),
        ));
    };
    let value: i64 = row.get(0)?;
    u64::try_from(value).map_err(|_| bad_row("policy_revision", format!("revision {value}")))
}

pub(super) fn catalog(conn: &Connection) -> Result<CatalogCounts, StateError> {
    let mut statement = conn.prepare("SELECT country_code,ipv4_count,ipv6_count FROM countries")?;
    let mut rows = statement.query([])?;
    let mut counts = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let text: String = row.get(0)?;
        let family = FamilyCounts {
            v4: count("ipv4", row.get(1)?)?,
            v6: count("ipv6", row.get(2)?)?,
        };
        counts.insert(code("countries", &text)?, family);
    }
    Ok(CatalogCounts::from_counts(counts))
}

fn policies(conn: &Connection) -> Result<BTreeMap<CountryCode, Action>, StateError> {
    let mut statement = conn.prepare("SELECT country_code,action FROM policies")?;
    let mut rows = statement.query([])?;
    let mut out = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let country: String = row.get(0)?;
        let text: String = row.get(1)?;
        out.insert(code("policies", &country)?, action("policies", &text)?);
    }
    Ok(out)
}

fn overrides(conn: &Connection) -> Result<Vec<OverrideRow>, StateError> {
    let mut statement = conn.prepare(
        "SELECT id,country_code,action,expires_at,reason,created_at FROM overrides ORDER BY id",
    )?;
    let mut rows = statement.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let country: String = row.get(1)?;
        let text: String = row.get(2)?;
        let expiry: String = row.get(3)?;
        out.push(OverrideRow {
            id,
            country: code("overrides", &country)?,
            action: action("overrides", &text)?,
            // Open validation guarantees the canonical form.
            expires_at: UtcSecond::parse_iso_z(&expiry)
                .map_err(|_| StateError::InvalidPersistedExpiry { id })?,
            // A pre-1.0 table may hold NULL here; the oracle displays it as empty.
            reason: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
            created_at: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
        });
    }
    Ok(out)
}

/// The snapshot as `conn` sees it (inside the caller's transaction).
pub(super) fn snapshot(conn: &Connection) -> Result<PolicySnapshot, StateError> {
    Ok(PolicySnapshot {
        revision: revision(conn)?,
        catalog: catalog(conn)?,
        policies: policies(conn)?,
        overrides: overrides(conn)?,
    })
}

impl Store {
    /// The current policy revision.
    pub fn revision(&self) -> Result<u64, StateError> {
        revision(&self.conn)
    }

    /// The catalog (`countries` rows).
    pub fn list_countries(&self) -> Result<CatalogCounts, StateError> {
        catalog(&self.conn)
    }

    /// The raw `runtime_state.catalog_identity` text (stored bare, not JSON, by the oracle).
    pub fn catalog_identity(&self) -> Result<Option<String>, StateError> {
        let mut statement = self
            .conn
            .prepare("SELECT value FROM runtime_state WHERE key='catalog_identity'")?;
        let mut rows = statement.query([])?;
        Ok(match rows.next()? {
            Some(row) => Some(row.get::<_, String>(0)?),
            None => None,
        })
    }

    /// Revision, catalog, policies and overrides from one read transaction.
    pub fn snapshot(&self) -> Result<PolicySnapshot, StateError> {
        let tx = self.conn.unchecked_transaction()?;
        let snapshot = snapshot(&tx)?;
        tx.commit()?;
        Ok(snapshot)
    }
}
