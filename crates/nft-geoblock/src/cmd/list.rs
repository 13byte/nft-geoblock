//! Contract: `nft-geoblock list [--filter TEXT] [--action A] [--kind K]`.
//! Inputs: `Ctx`, the filters, the clock reading. Outputs: data `{"countries":[CountryRow...]}`
//! in `geoblock-ops` order (protected first, then by code); text: an aligned table
//! `CODE ACTION KIND EXPIRES IPV4 IPV6 NAME`.
//! Invariants: `--filter` matches the code or the name, case-insensitively, after trimming;
//! filters only remove rows (they never reorder).
//! Must not: compute effective actions itself (that is `geoblock-ops`).

use serde::Serialize;

use geoblock_core::action::{Action, RuleKind};
use geoblock_core::time::UtcSecond;
use geoblock_ops::{CountryRow, Ctx};

use crate::cli::text;
use crate::cmd::{Out, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// `data` of `nft-geoblock list`.
#[derive(Serialize, Debug)]
pub struct ListDoc {
    pub countries: Vec<CountryRow>,
}

/// Keep the rows that pass every given filter.
#[must_use]
pub fn select(
    rows: Vec<CountryRow>,
    filter: Option<&str>,
    action: Option<Action>,
    kind: Option<RuleKind>,
) -> Vec<CountryRow> {
    let needle = filter.map(|text| text.trim().to_lowercase());
    rows.into_iter()
        .filter(|row| {
            needle.as_deref().is_none_or(|needle| {
                row.code.as_str().to_lowercase().contains(needle)
                    || row.name.to_lowercase().contains(needle)
            }) && action.is_none_or(|action| row.action == action)
                && kind.is_none_or(|kind| row.kind == kind)
        })
        .collect()
}

/// The text table.
#[must_use]
pub fn table(doc: &ListDoc) -> String {
    let rows: Vec<Vec<String>> = doc
        .countries
        .iter()
        .map(|row| {
            vec![
                row.code.to_string(),
                row.action.as_str().to_owned(),
                row.kind.as_str().to_owned(),
                row.expires_at
                    .map_or_else(|| "-".to_owned(), UtcSecond::format_iso),
                row.ipv4_ranges.to_string(),
                row.ipv6_ranges.to_string(),
                row.name.clone(),
            ]
        })
        .collect();
    text::table(
        &["CODE", "ACTION", "KIND", "EXPIRES", "IPV4", "IPV6", "NAME"],
        &rows,
    )
}

/// Render the selected rows.
#[must_use]
pub fn reply(out: Out, doc: &ListDoc) -> Reply {
    out.data(doc, ExitStatus::Success, table)
}

pub fn run(
    ctx: &Ctx,
    out: Out,
    now: UtcSecond,
    filter: Option<&str>,
    action: Option<Action>,
    kind: Option<RuleKind>,
) -> Result<Reply, CliError> {
    let rows = geoblock_ops::list(ctx, now)?;
    Ok(reply(
        out,
        &ListDoc {
            countries: select(rows, filter, action, kind),
        },
    ))
}
