//! Contract: `nft-geoblock reconcile [--deep] [--force-full]` (writer).
//! Inputs: `Ctx`, the flags, the clock reading. Outputs: the `ReconcileReport` as data (text:
//! `key: value` lines); exit 3 when the deep check stopped on an error (`deep.error_code` is
//! set; the document is still `ok:true`, and the operation log's `end` event carries that code),
//! else 0. A repaired table that still differs when dumped again is the error
//! `deep_repair_unverified` (`ok:false`, exit 3, `error.detail.mismatched` names the maps).
//! Invariants: `geoblock-ops` returns a report only when the phase-1 table verified; a deep
//! mismatch is repaired by a full apply that is dumped again, or reported in `deep.error_code`
//! with the failure; a repair that does not verify is never a report (`schema::HEALTH_RULE`).
//! Must not: decide anything about the kernel itself (that is `geoblock-ops`).

use geoblock_core::time::UtcSecond;
use geoblock_ops::{Code, Ctx, ReconcileOptions, ReconcileReport};
use geoblock_state::OpLog;

use crate::cmd::{Out, Reply, health};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// Exit status of a reconcile report: unhealthy when the deep check stopped on an error.
#[must_use]
pub fn exit(report: &ReconcileReport) -> ExitStatus {
    health(report.deep.error_code.is_none())
}

/// Render a reconcile report.
#[must_use]
pub fn reply(out: Out, report: &ReconcileReport) -> Reply {
    out.plain(report, exit(report))
}

pub fn run(
    ctx: &Ctx,
    out: Out,
    deep: bool,
    force_full: bool,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    let options = ReconcileOptions { deep, force_full };
    let mut log = OpLog::start(&ctx.settings, out.command);
    match geoblock_ops::reconcile(ctx, &mut log, options, now) {
        Ok(report) => {
            let deep_error = report.deep.error_code;
            log.finish(deep_error.is_none(), deep_error.map(Code::as_str));
            Ok(reply(out, &report))
        }
        Err(error) => {
            log.finish(false, Some(error.code().as_str()));
            Err(error.into())
        }
    }
}
