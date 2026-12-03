//! Contract: `nft-geoblock doctor [--deep]`: one diagnostic document; `geoblock-ops` never fails it.
//! Inputs: `Ctx`, `deep`, the command's clock reading. Outputs: the `DoctorReport` as data
//! (text: `key: value` lines); exit 3 when `ok` is false (the document is still `ok:true`).
//! Must not: change state.

use geoblock_core::time::UtcSecond;
use geoblock_ops::{Ctx, DoctorReport};

use crate::cmd::{Out, Reply, health};

/// Render a doctor report.
#[must_use]
pub fn reply(out: Out, report: &DoctorReport) -> Reply {
    out.plain(report, health(report.ok))
}

#[must_use]
pub fn run(ctx: &Ctx, out: Out, deep: bool, now: UtcSecond) -> Reply {
    reply(out, &geoblock_ops::doctor(ctx, deep, now))
}
