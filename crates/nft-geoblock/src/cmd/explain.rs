//! Contract: `nft-geoblock explain IP`: country, matched rule, verdict and log prefix (pure in ops).
//! Inputs: `Ctx`, the address text (validated by `geoblock-ops`), the clock reading.
//! Outputs: the `Explanation` as data (text: `key: value` lines).
//! Must not: change state.

use geoblock_core::time::UtcSecond;
use geoblock_ops::Ctx;

use crate::cmd::{Out, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;

pub fn run(ctx: &Ctx, out: Out, address: &str, now: UtcSecond) -> Result<Reply, CliError> {
    let explanation = geoblock_ops::explain(ctx, address, now)?;
    Ok(out.plain(&explanation, ExitStatus::Success))
}
