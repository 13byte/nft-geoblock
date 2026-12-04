//! Contract: `list`: every catalog country with its effective rule, range counts and name.
//! Inputs: `Ctx`, `now`. Outputs: `Vec<CountryRow>`, protected countries first, then by code.
//! Invariants: rules are the store's effective rules at `now` (expired overrides ignored even
//! before a reconcile deletes them); counts come from the store catalog.
//! Must not: write anything or read the dataset ranges.

use geoblock_core::action::{Action, RuleKind};
use geoblock_core::country::CountryCode;
use geoblock_core::names::country_name;
use geoblock_core::time::UtcSecond;
use geoblock_state::Store;
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::policy_view;
use crate::error::OpsError;

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct CountryRow {
    pub code: CountryCode,
    pub name: String,
    pub action: Action,
    pub kind: RuleKind,
    pub expires_at: Option<UtcSecond>,
    pub ipv4_ranges: u64,
    pub ipv6_ranges: u64,
}

/// Effective rules of every catalog country (see the module contract).
pub fn list(ctx: &Ctx, now: UtcSecond) -> Result<Vec<CountryRow>, OpsError> {
    let store = Store::open_read_only(&ctx.settings)?;
    let protected = &ctx.settings.protected;
    let view = policy_view(&store, protected, now)?;
    let mut rows: Vec<CountryRow> = view
        .catalog
        .counts
        .iter()
        .filter_map(|(code, counts)| {
            let rule = view.rules.get(code)?;
            Some(CountryRow {
                code: *code,
                name: country_name(code.as_str()).to_owned(),
                action: rule.action,
                kind: rule.kind,
                expires_at: rule.expires_at,
                ipv4_ranges: counts.v4,
                ipv6_ranges: counts.v6,
            })
        })
        .collect();
    rows.sort_by_key(|row| (!protected.contains(row.code), row.code));
    Ok(rows)
}
