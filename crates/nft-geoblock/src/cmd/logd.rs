//! Contract: `nft-geoblock logd`: the log daemon of `nft-geoblock-logd.service`.
//! Inputs: `Ctx` (the log directory, the dataset paths, the nflog group, the rotation
//! settings).
//! Outputs: nothing on stdout (its events go to the operation log, its records to
//! `access.jsonl` and `drop.jsonl`); it returns only with an error: the group could not be
//! bound, a packet log could not be opened, or the socket failed. The unit stops it with
//! SIGTERM; every record received by then is already written (one write per batch, nothing
//! buffered in the process).
//! Must not: stop on its own while the socket works.

use geoblock_ops::Ctx;

use crate::cmd::{Body, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;

pub fn run(ctx: &Ctx) -> Result<Reply, CliError> {
    geoblock_ops::logd(ctx, &|| false)?;
    Ok(Reply {
        body: Body::Empty,
        exit: ExitStatus::Success,
    })
}
