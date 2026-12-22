//! Contract: the `admin` support commands: `boot-restore`, `recover-publication`,
//! `remove-legacy-logging`, `migrate-db` (writers), `install` (writes the installation, no
//! state), `foreign-view` (reader) and `probe-tcp` (no state at all).
//! Inputs: `Ctx` (except `probe-tcp`; `boot-restore` gets the environment and builds it, because
//! it goes on without a usable configuration), each command's flags, the clock reading.
//! Outputs: each report as data (text: `key: value` lines; `install`: its files as a table
//! between them). `probe-tcp` always exits 0: the probe outcome (`connected`, `matched`) is
//! data. `install` is recorded in the operation log only when it changes the running system
//! (not with `--dry-run` or `--root`).
//! Must not: touch the kernel itself (that is `geoblock-ops`); the TCP probe only connects.

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use geoblock_core::time::UtcSecond;
use geoblock_ops::{BootReport, Ctx, InstallOptions, InstallReport};

use crate::cli::text;
use crate::cmd::{Out, Reply, context, write};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// `admin boot-restore`. When the configuration cannot be loaded, the rescue path runs instead,
/// with what `Ctx::for_boot_rescue` can still tell; its error (no sshd to ask) is the
/// command's.
pub fn boot_restore(
    env: &[(OsString, OsString)],
    out: Out,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    let render = |report: &BootReport| out.plain(report, ExitStatus::Success);
    match context(env) {
        Ok(ctx) => write(
            &ctx,
            out,
            |log| geoblock_ops::boot_restore(&ctx, log, now),
            render,
        ),
        Err(error) => {
            let ctx = Ctx::for_boot_rescue(env)?;
            write(
                &ctx,
                out,
                |log| geoblock_ops::boot_rescue(&ctx, log, error),
                render,
            )
        }
    }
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

/// The text of an installation report: the release, one line per file, what is left to do.
fn install_text(report: &InstallReport) -> String {
    let rows: Vec<Vec<String>> = report
        .files
        .iter()
        .map(|file| {
            let path = match &file.target {
                Some(target) => format!("{} -> {target}", file.path),
                None => file.path.clone(),
            };
            vec![
                file.action.as_str().to_owned(),
                file.kind.as_str().to_owned(),
                path,
            ]
        })
        .collect();
    let list = |names: &[String]| {
        if names.is_empty() {
            "-".to_owned()
        } else {
            names.join(", ")
        }
    };
    format!(
        "version: {}\nrelease: {}\nreplaced_release: {}\nroot: {}\ndry_run: {}\n{}\
         daemon_reload: {}\nrestart_needed: {}\n",
        report.version,
        report.release,
        report.replaced_release.as_deref().unwrap_or("-"),
        report.root,
        report.dry_run,
        text::table(&["ACTION", "KIND", "PATH"], &rows),
        report.daemon_reload,
        list(&report.restart_needed),
    )
}

/// The reply of `admin install`.
#[must_use]
pub fn install_reply(out: Out, report: &InstallReport) -> Reply {
    out.data(report, ExitStatus::Success, install_text)
}

pub fn install(ctx: &Ctx, out: Out, options: &InstallOptions) -> Result<Reply, CliError> {
    if options.changes_host() {
        return write(
            ctx,
            out,
            |log| geoblock_ops::install(ctx, options, Some(log)),
            |report| install_reply(out, report),
        );
    }
    let report = geoblock_ops::install(ctx, options, None)?;
    Ok(install_reply(out, &report))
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
