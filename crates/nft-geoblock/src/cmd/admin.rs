//! Contract: the `admin` support commands: `boot-restore`, `recover-publication`,
//! `migrate-db` (writers), `foreign-view` (reader) and `probe-tcp` (no state at all).
//! Inputs: `Ctx` (except `probe-tcp`), each command's flags, the clock reading.
//! Outputs: each report as data (text: `key: value` lines). `probe-tcp` always exits 0: the
//! probe outcome (`connected`, `matched`) is data.
//! Must not: touch the kernel itself (that is `geoblock-ops`); the TCP probe only connects.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use geoblock_core::time::UtcSecond;
use geoblock_ops::Ctx;

use crate::cmd::{Out, Reply, write};
use crate::error::CliError;
use crate::exit::ExitStatus;

pub fn boot_restore(ctx: &Ctx, out: Out, now: UtcSecond) -> Result<Reply, CliError> {
    write(
        ctx,
        out,
        |log| geoblock_ops::boot_restore(ctx, log, now),
        |report| out.plain(report, ExitStatus::Success),
    )
}

pub fn recover_publication(ctx: &Ctx, out: Out) -> Result<Reply, CliError> {
    write(
        ctx,
        out,
        |log| geoblock_ops::recover_publication(ctx, log),
        |report| out.plain(report, ExitStatus::Success),
    )
}

pub fn remove_legacy_logging(ctx: &Ctx, out: Out) -> Result<Reply, CliError> {
    write(
        ctx,
        out,
        |log| geoblock_ops::remove_legacy_logging(ctx, log),
        |report| out.plain(report, ExitStatus::Success),
    )
}

pub fn migrate_db(
    ctx: &Ctx,
    out: Out,
    database: Option<&Path>,
    drop_legacy: bool,
) -> Result<Reply, CliError> {
    write(
        ctx,
        out,
        |log| geoblock_ops::migrate_db(ctx, log, database, drop_legacy),
        |report| out.plain(report, ExitStatus::Success),
    )
}

pub fn foreign_view(ctx: &Ctx, out: Out, elements: bool) -> Result<Reply, CliError> {
    let view = geoblock_ops::foreign_view(ctx, elements)?;
    Ok(out.plain(&view, ExitStatus::Success))
}

#[must_use]
pub fn probe_tcp(
    out: Out,
    target: SocketAddr,
    source: Option<IpAddr>,
    timeout_ms: u64,
    expect_prefix: Option<&str>,
) -> Reply {
    let result = geoblock_kernel::probe::tcp_probe(
        source,
        target,
        Duration::from_millis(timeout_ms),
        expect_prefix,
    );
    out.plain(&result, ExitStatus::Success)
}
