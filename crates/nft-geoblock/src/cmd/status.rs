//! Contract: `nft-geoblock status`: policy counts, revision, dataset and shallow kernel state.
//! Inputs: `Ctx`, the command's clock reading. Outputs: the `StatusReport` as data (text:
//! `key: value` lines); exit 3 when `healthy` is false (the document is still `ok:true`).
//! Must not: change state.

use geoblock_core::time::UtcSecond;
use geoblock_ops::{Ctx, StatusReport};

use crate::cmd::{Out, Reply, health};
use crate::error::CliError;

/// Render a status report.
#[must_use]
pub fn reply(out: Out, report: &StatusReport) -> Reply {
    out.plain(report, health(report.healthy))
}

pub fn run(ctx: &Ctx, out: Out, now: UtcSecond) -> Result<Reply, CliError> {
    Ok(reply(out, &geoblock_ops::status(ctx, now)?))
}
