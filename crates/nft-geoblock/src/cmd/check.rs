//! Contract: `nft-geoblock check`: `nft -c` of the full script (changes nothing).
//! Inputs: `Ctx`, the clock reading. Outputs: the `CheckReport` as data (text: `key: value`
//! lines); exit 3 when `ok` is false (the document is still `ok:true`).
//! Must not: change state.

use geoblock_core::time::UtcSecond;
use geoblock_ops::{CheckReport, Ctx};

use crate::cmd::{Out, Reply, health};
use crate::error::CliError;

/// Render a check report.
#[must_use]
pub fn reply(out: Out, report: &CheckReport) -> Reply {
    out.plain(report, health(report.ok))
}

pub fn run(ctx: &Ctx, out: Out, now: UtcSecond) -> Result<Reply, CliError> {
    Ok(reply(out, &geoblock_ops::check(ctx, now)?))
}
