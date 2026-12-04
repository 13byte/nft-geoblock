//! Contract: `nft-geoblock update [--no-apply] [--url URL]` (writer): fetch, validate, publish,
//! then reconcile unless `--no-apply`.
//! Inputs: `Ctx`, the flags, the clock reading. Outputs: the `UpdateReport` as data (text:
//! `key: value` lines).
//! Must not: fetch or publish itself (that is `geoblock-ops`).

use geoblock_core::time::UtcSecond;
use geoblock_ops::Ctx;

use crate::cmd::{Out, Reply, write};
use crate::error::CliError;
use crate::exit::ExitStatus;

pub fn run(
    ctx: &Ctx,
    out: Out,
    apply: bool,
    allow_lockout: bool,
    url: Option<&str>,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    write(
        ctx,
        out,
        |log| geoblock_ops::update(ctx, log, apply, allow_lockout, url, now),
        |report| out.plain(report, ExitStatus::Success),
    )
}
