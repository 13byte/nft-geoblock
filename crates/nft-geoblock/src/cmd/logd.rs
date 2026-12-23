//! Contract: `nft-geoblock logd`: the log daemon of `nft-geoblock-logd.service`.
//! Inputs: `Ctx` (the log directory, the dataset paths, the nflog group, the rotation
//! settings); SIGTERM and SIGINT.
//! Outputs: nothing on stdout (its events go to the operation log, its records to
//! `access.jsonl` and `drop.jsonl`). The first SIGTERM (which is how the unit stops it) or
//! SIGINT ends it with exit 0 within about a second, also while packets keep arriving: the
//! packets it has read are written whole, the losses not reported yet are reported. A second
//! one, should that hang, ends the process at once, as an unhandled signal does. Otherwise it
//! returns only with an error: the group could not be bound, a packet log could not be opened,
//! or the socket failed.
//! Must not: stop on its own while the socket works.

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use geoblock_ops::Ctx;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;

use crate::cmd::{Body, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// Make SIGTERM and SIGINT set `stop`, and end the process when it is set already.
fn stop_on_signal(stop: &Arc<AtomicBool>) -> std::io::Result<()> {
    for signal in [SIGTERM, SIGINT] {
        // In this order: the first signal finds the flag clear, then sets it.
        flag::register_conditional_default(signal, Arc::clone(stop))?;
        flag::register(signal, Arc::clone(stop))?;
    }
    Ok(())
}

pub fn run(ctx: &Ctx) -> Result<Reply, CliError> {
    let stop = Arc::new(AtomicBool::new(false));
    if let Err(error) = stop_on_signal(&stop) {
        // The daemon still works; a signal then ends it without its last report.
        let _ = writeln!(
            std::io::stderr(),
            "nft-geoblock logd: cannot handle SIGTERM and SIGINT: {error}"
        );
    }
    geoblock_ops::logd(ctx, &|| stop.load(Ordering::Relaxed))?;
    Ok(Reply {
        body: Body::Empty,
        exit: ExitStatus::Success,
    })
}
