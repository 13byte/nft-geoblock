//! Contract: the policy writers `allow`, `block`, `remove`, `allow-all`, `block-all`.
//! Inputs: `Ctx`, the `PolicyRequest` built by the dispatcher, the clock reading.
//! Outputs: the `MutationReport` as data (text: `key: value` lines).
//! Invariants: the operation log records the request under the command's name.
//! Must not: validate or mutate policy itself (that is `geoblock-ops`).

use geoblock_core::time::UtcSecond;
use geoblock_ops::{Ctx, PolicyRequest};

use crate::cmd::{Out, Reply, write};
use crate::error::CliError;
use crate::exit::ExitStatus;

pub fn run(
    ctx: &Ctx,
    out: Out,
    request: &PolicyRequest,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    write(
        ctx,
        out,
        |log| geoblock_ops::apply_request(ctx, log, request, now),
        |report| out.plain(report, ExitStatus::Success),
    )
}
