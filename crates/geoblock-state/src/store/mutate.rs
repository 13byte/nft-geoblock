//! Contract: every policy write (oracle `compose_policy_operation`, `delete_expired_overrides`,
//! `replace_countries`, and migrate-core's `KR=allow` materialisation).
//! Inputs: typed mutations, `now`, an optional expected revision, catalogs, the protected
//! countries.
//! Outputs: committed changes and counts.
//! Invariants: a block of a protected country cannot be expressed (`BlockableCountry`,
//! `PolicyMap`); each call is one `BEGIN IMMEDIATE` transaction, rolled back on any error
//! (`apply_checked` also on a refusal of its check, which sees the rows as they would be
//! committed);
//! revision rules are the oracle's: `apply` bumps exactly once per successful call (even when
//! nothing changed) and never on failure; `delete_expired_overrides` bumps only when a row was
//! removed; `replace_countries` bumps only when the stored catalog identity changes and leaves
//! policies and overrides of vanished countries untouched (the oracle keeps that intent).
//! Must not: read the clock except for `updated_at` of the catalog identity (oracle `_now()`).

use std::collections::BTreeMap;

use geoblock_core::action::Action;
use geoblock_core::country::{BlockableCountry, CountryCode, ProtectedCountries};
use geoblock_core::dataset::CatalogCounts;
use geoblock_core::error::CoreError;
use geoblock_core::time::UtcSecond;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

use super::Store;
use super::read::{PolicySnapshot, revision, snapshot};
use crate::clock;
use crate::error::StateError;

/// A full policy table; cannot contain a block of a protected country.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyMap(BTreeMap<CountryCode, Action>);

impl PolicyMap {
    /// Fails with `ProtectedCountry` if any country of `protected` maps to `Block`.
    pub fn new(
        map: BTreeMap<CountryCode, Action>,
        protected: &ProtectedCountries,
    ) -> Result<Self, CoreError> {
        match map
            .iter()
            .find(|(code, action)| protected.contains(**code) && **action == Action::Block)
        {
            Some((code, _)) => Err(CoreError::ProtectedCountry(*code)),
            None => Ok(Self(map)),
        }
    }

    /// The validated map.
    #[must_use]
    pub fn get(&self) -> &BTreeMap<CountryCode, Action> {
        &self.0
    }
}

/// One step of a composed policy operation (oracle mutation kinds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    /// `set_policy allow`: upsert and delete that country's overrides.
    SetAllow(CountryCode),
    /// `set_policy block`: upsert and delete that country's overrides.
    SetBlock(BlockableCountry),
    /// `remove_policy`: no catalog check.
    RemovePolicy(CountryCode),
    /// `replace_policies`: every code must be in the catalog; replaces the whole table.
    ReplacePolicies(PolicyMap),
    /// `add_override allow`.
    AddOverrideAllow {
        country: CountryCode,
        expires_at: UtcSecond,
        reason: String,
    },
    /// `add_override block`.
    AddOverrideBlock {
        country: BlockableCountry,
        expires_at: UtcSecond,
        reason: String,
    },
    /// `remove_override` by id.
    RemoveOverride { id: i64 },
    /// `remove_overrides` of one country.
    RemoveOverrides(CountryCode),
    /// `clear_overrides`.
    ClearOverrides,
    /// `delete_expired_overrides` with the call's `now`.
    DeleteExpiredOverrides,
}

/// Result of `Store::apply` (oracle `{"revision", "counts"}` plus the old revision).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MutationOutcome {
    pub revision_old: u64,
    pub revision_new: u64,
    pub policies: u64,
    pub overrides: u64,
    pub expired_overrides: u64,
}

const UPSERT_POLICY: &str = "INSERT INTO policies(country_code,action) VALUES (?,?) \
     ON CONFLICT(country_code) DO UPDATE SET action=excluded.action";
const INSERT_OVERRIDE: &str =
    "INSERT INTO overrides(country_code,action,expires_at,reason) VALUES (?,?,?,?)";
const UPSERT_RUNTIME: &str = "INSERT INTO runtime_state(key,value,updated_at) VALUES (?,?,?) \
     ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at";

fn count(rows: usize) -> u64 {
    u64::try_from(rows).unwrap_or(u64::MAX)
}

fn require_catalog_country(conn: &Connection, code: CountryCode) -> Result<(), StateError> {
    conn.query_row(
        "SELECT 1 FROM countries WHERE country_code=?",
        [code.as_str()],
        |_| Ok(()),
    )
    .optional()?
    .ok_or(StateError::UnknownCountry(code))
}

fn bump_revision(conn: &Connection) -> Result<u64, StateError> {
    conn.execute(
        "UPDATE policy_revision SET revision=revision+1 WHERE singleton=1",
        [],
    )?;
    revision(conn)
}

fn set_policy(conn: &Connection, code: CountryCode, action: Action) -> Result<u64, StateError> {
    require_catalog_country(conn, code)?;
    conn.execute(UPSERT_POLICY, (code.as_str(), action.as_str()))?;
    // A permanent decision supersedes a temporary exception.
    Ok(count(conn.execute(
        "DELETE FROM overrides WHERE country_code=?",
        [code.as_str()],
    )?))
}

fn add_override(
    conn: &Connection,
    code: CountryCode,
    action: Action,
    expires_at: UtcSecond,
    reason: &str,
) -> Result<(), StateError> {
    require_catalog_country(conn, code)?;
    conn.execute(
        INSERT_OVERRIDE,
        (
            code.as_str(),
            action.as_str(),
            expires_at.format_iso(),
            reason,
        ),
    )?;
    Ok(())
}

fn apply_one(
    conn: &Connection,
    mutation: &Mutation,
    now: UtcSecond,
    outcome: &mut MutationOutcome,
) -> Result<(), StateError> {
    match mutation {
        Mutation::SetAllow(code) => {
            let removed = set_policy(conn, *code, Action::Allow)?;
            outcome.policies = outcome.policies.strict_add(1);
            outcome.overrides = outcome.overrides.strict_add(removed);
        }
        Mutation::SetBlock(country) => {
            let removed = set_policy(conn, country.get(), Action::Block)?;
            outcome.policies = outcome.policies.strict_add(1);
            outcome.overrides = outcome.overrides.strict_add(removed);
        }
        Mutation::RemovePolicy(code) => {
            let removed =
                conn.execute("DELETE FROM policies WHERE country_code=?", [code.as_str()])?;
            outcome.policies = outcome.policies.strict_add(count(removed));
        }
        Mutation::ReplacePolicies(map) => {
            for code in map.get().keys() {
                require_catalog_country(conn, *code)?;
            }
            conn.execute("DELETE FROM policies", [])?;
            let mut insert =
                conn.prepare("INSERT INTO policies(country_code,action) VALUES (?,?)")?;
            for (code, action) in map.get() {
                insert.execute((code.as_str(), action.as_str()))?;
            }
            outcome.policies = outcome.policies.strict_add(count(map.get().len()));
        }
        Mutation::AddOverrideAllow {
            country,
            expires_at,
            reason,
        } => {
            add_override(conn, *country, Action::Allow, *expires_at, reason)?;
            outcome.overrides = outcome.overrides.strict_add(1);
        }
        Mutation::AddOverrideBlock {
            country,
            expires_at,
            reason,
        } => {
            add_override(conn, country.get(), Action::Block, *expires_at, reason)?;
            outcome.overrides = outcome.overrides.strict_add(1);
        }
        Mutation::RemoveOverride { id } => {
            let removed = conn.execute("DELETE FROM overrides WHERE id=?", [id])?;
            outcome.overrides = outcome.overrides.strict_add(count(removed));
        }
        Mutation::RemoveOverrides(code) => {
            let removed = conn.execute(
                "DELETE FROM overrides WHERE country_code=?",
                [code.as_str()],
            )?;
            outcome.overrides = outcome.overrides.strict_add(count(removed));
        }
        Mutation::ClearOverrides => {
            let removed = conn.execute("DELETE FROM overrides", [])?;
            outcome.overrides = outcome.overrides.strict_add(count(removed));
        }
        Mutation::DeleteExpiredOverrides => {
            let removed = conn.execute(
                "DELETE FROM overrides WHERE expires_at<=?",
                [now.format_iso()],
            )?;
            outcome.expired_overrides = outcome.expired_overrides.strict_add(count(removed));
        }
    }
    Ok(())
}

/// The mutations in order, then exactly one revision bump, inside the caller's transaction.
fn mutate(
    conn: &Connection,
    mutations: &[Mutation],
    now: UtcSecond,
    expected_revision: Option<u64>,
) -> Result<MutationOutcome, StateError> {
    let current = revision(conn)?;
    if let Some(expected) = expected_revision
        && expected != current
    {
        return Err(StateError::RevisionConflict {
            expected,
            actual: current,
        });
    }
    let mut outcome = MutationOutcome {
        revision_old: current,
        revision_new: current,
        policies: 0,
        overrides: 0,
        expired_overrides: 0,
    };
    for mutation in mutations {
        apply_one(conn, mutation, now, &mut outcome)?;
    }
    outcome.revision_new = bump_revision(conn)?;
    Ok(outcome)
}

impl Store {
    /// Oracle `compose_policy_operation`: all mutations in order in one transaction, then exactly
    /// one revision bump. `expected_revision` is a compare-and-swap on the revision read inside
    /// the transaction.
    pub fn apply(
        &mut self,
        mutations: &[Mutation],
        now: UtcSecond,
        expected_revision: Option<u64>,
    ) -> Result<MutationOutcome, StateError> {
        self.apply_with(mutations, now, expected_revision, |_| Ok(()))
    }

    /// `apply`, committed only when `check` accepts the snapshot the mutations lead to (read
    /// inside the transaction, with the new revision). A refusal rolls everything back: the
    /// store, and its revision, are as before the call.
    pub fn apply_checked<E: From<StateError>>(
        &mut self,
        mutations: &[Mutation],
        now: UtcSecond,
        expected_revision: Option<u64>,
        check: impl FnOnce(PolicySnapshot) -> Result<(), E>,
    ) -> Result<MutationOutcome, E> {
        self.apply_with(mutations, now, expected_revision, |tx| check(snapshot(tx)?))
    }

    fn apply_with<E: From<StateError>>(
        &mut self,
        mutations: &[Mutation],
        now: UtcSecond,
        expected_revision: Option<u64>,
        check: impl FnOnce(&Connection) -> Result<(), E>,
    ) -> Result<MutationOutcome, E> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(StateError::from)?;
        let outcome = mutate(&tx, mutations, now, expected_revision)?;
        check(&tx)?;
        tx.commit().map_err(StateError::from)?;
        Ok(outcome)
    }

    /// Oracle `delete_expired_overrides`: remove overrides with `expires_at <= now`; bump the
    /// revision only if a row was removed.
    pub fn delete_expired_overrides(&mut self, now: UtcSecond) -> Result<u64, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = count(tx.execute(
            "DELETE FROM overrides WHERE expires_at<=?",
            [now.format_iso()],
        )?);
        if removed > 0 {
            bump_revision(&tx)?;
        }
        tx.commit()?;
        Ok(removed)
    }

    /// Oracle `replace_countries`: replace the catalog and store its `catalog_identity` (bare
    /// text). Returns whether the revision was bumped (only when the stored identity differed).
    /// Policies and overrides of countries that left the catalog are kept.
    pub fn replace_countries(&mut self, catalog: &CatalogCounts) -> Result<bool, StateError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let cached: Option<String> = tx
            .query_row(
                "SELECT value FROM runtime_state WHERE key='catalog_identity'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        tx.execute("DELETE FROM countries", [])?;
        {
            let mut insert = tx.prepare(
                "INSERT INTO countries(country_code,ipv4_count,ipv6_count) VALUES (?,?,?)",
            )?;
            for (code, n4, n6) in catalog.rows() {
                let too_large = || StateError::InvalidPersistedRow {
                    table: "countries",
                    detail: format!("{code} count exceeds SQLite INTEGER"),
                };
                let v4 = i64::try_from(n4).map_err(|_| too_large())?;
                let v6 = i64::try_from(n6).map_err(|_| too_large())?;
                insert.execute((code.as_str(), v4, v6))?;
            }
        }
        let identity = catalog.sha256.as_str();
        tx.execute(
            UPSERT_RUNTIME,
            ("catalog_identity", identity, clock::now().format_iso()),
        )?;
        let changed = cached.as_deref() != Some(identity);
        if changed {
            bump_revision(&tx)?;
        }
        tx.commit()?;
        Ok(changed)
    }

    /// Migrate-core's materialisation: every protected country that is in the catalog and has no
    /// policy row gets `allow` exactly like oracle `set_policy` (its overrides are deleted and the
    /// revision is bumped). Returns the countries written.
    pub fn ensure_protected_policies(
        &mut self,
        protected: &ProtectedCountries,
    ) -> Result<Vec<CountryCode>, StateError> {
        let mut written = Vec::new();
        for code in protected.iter() {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let in_catalog = tx
                .query_row(
                    "SELECT 1 FROM countries WHERE country_code=?",
                    [code.as_str()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            let has_policy = tx
                .query_row(
                    "SELECT 1 FROM policies WHERE country_code=?",
                    [code.as_str()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if in_catalog && !has_policy {
                set_policy(&tx, code, Action::Allow)?;
                bump_revision(&tx)?;
                written.push(code);
            }
            tx.commit()?;
        }
        Ok(written)
    }
}
