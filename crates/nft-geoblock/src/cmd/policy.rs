//! Contract: the policy writers `allow`, `block`, `remove`, `allow-all`, `block-all`.
//! Inputs: `Ctx`, the `PolicyRequest` built by the dispatcher, `--allow-lockout`, the clock
//! reading.
//! Outputs: the `MutationReport` as data (text: `key: value` lines).
//! Invariants: a request that needs no state to be refused (a block of a protected country)
//! fails before the operation log is opened, so nothing is created; the operation log records
//! every other request under the command's name.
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
    allow_lockout: bool,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    request.check(&ctx.settings.protected)?;
    write(
        ctx,
        out,
        |log| geoblock_ops::apply_request(ctx, log, request, allow_lockout, now),
        |report| out.plain(report, ExitStatus::Success),
    )
}
