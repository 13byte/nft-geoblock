//! Contract: `admin remove-legacy-logging`: take away what the 3.0 log pipeline installed
//! outside this tool's directories, once, on upgrade.
//! Inputs: `Ctx` (`settings.legacy_log_configs`: the syslog-ng snippet
//! `/etc/syslog-ng/conf.d/10-nft-geoblock.conf` and the logrotate configuration
//! `/etc/logrotate.d/nft-geoblock`; the `systemctl` program), an `OpLog`.
//! Outputs: `LegacyLoggingReport`: per file `removed`, `absent` or `kept` (with the reason),
//! and the syslog-ng units that were asked to reload.
//! Invariants: a file is removed only when it is a regular file (not a symlink) whose first
//! line is the contract header this tool's files carry (`# Contract:` naming `nft-geoblock`);
//! anything else at that path was not installed from this repository and is kept. Only when
//! the syslog-ng snippet was removed, each ACTIVE syslog-ng unit (`syslog-ng.service`,
//! `syslog-ng@*.service`) is asked to reload, so it stops reading the removed snippet; a
//! failed reload is reported, never fatal (syslog-ng keeps its running configuration). No
//! other file of syslog-ng or logrotate is read, changed or removed, and logrotate needs no
//! reload (it reads its directory on every run). Running it again changes nothing.
//!
//! Must not: touch the kernel, the database or the packet logs; restart anything.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::time::Instant;

use geoblock_kernel::systemd;
use geoblock_state::{OpLog, WriterLock};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::error::OpsError;
use crate::mutate::MUTATION_LOCK_TIMEOUT;
use crate::steplog::StepDetail;

/// The syslog-ng units that may have read the snippet.
const SYSLOG_NG_UNITS: [&str; 2] = ["syslog-ng.service", "syslog-ng@*.service"];
/// Longest first line that is read to recognise a file.
const HEADER_LIMIT: u64 = 512;

/// What happened to one file.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LegacyOutcome {
    Removed,
    Absent,
    Kept,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct LegacyFile {
    pub path: String,
    pub outcome: LegacyOutcome,
    /// Why the file was kept.
    pub reason: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct LegacyLoggingReport {
    pub files: Vec<LegacyFile>,
    /// syslog-ng units that reloaded their configuration.
    pub reloaded: Vec<String>,
    /// Reloads that failed: `<unit>: <error>`.
    pub reload_errors: Vec<String>,
}

/// True when the first line of `path` is the contract header of a file of this repository.
fn installed_by_this_tool(path: &Path) -> std::io::Result<bool> {
    use std::io::Read as _;
    let mut line = String::new();
    BufReader::new(fs::File::open(path)?.take(HEADER_LIMIT)).read_line(&mut line)?;
    Ok(line.starts_with("# Contract:") && line.contains("nft-geoblock"))
}

fn remove(path: &Path) -> LegacyFile {
    let kept = |reason: String| LegacyFile {
        path: path.display().to_string(),
        outcome: LegacyOutcome::Kept,
        reason: Some(reason),
    };
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return LegacyFile {
                path: path.display().to_string(),
                outcome: LegacyOutcome::Absent,
                reason: None,
            };
        }
        Err(error) => return kept(format!("cannot be examined: {error}")),
    };
    if !meta.file_type().is_file() {
        return kept("not a regular file".to_owned());
    }
    match installed_by_this_tool(path) {
        Ok(true) => {}
        Ok(false) => {
            return kept("not a file nft-geoblock installed (no contract header)".to_owned());
        }
        Err(error) => return kept(format!("cannot be read: {error}")),
    }
    match fs::remove_file(path) {
        Ok(()) => LegacyFile {
            path: path.display().to_string(),
            outcome: LegacyOutcome::Removed,
            reason: None,
        },
        Err(error) => kept(format!("cannot be removed: {error}")),
    }
}

/// Remove the files of the 3.0 log pipeline and let syslog-ng reload (see the module contract).
///
/// # Errors
/// `State` when the writer lock cannot be taken; nothing else fails the command.
pub fn remove_legacy_logging(
    ctx: &Ctx,
    oplog: &mut OpLog,
) -> Result<LegacyLoggingReport, OpsError> {
    let _lock = WriterLock::acquire(&ctx.settings, Some(MUTATION_LOCK_TIMEOUT))?;
    let started = Instant::now();
    let files: Vec<LegacyFile> = ctx
        .settings
        .legacy_log_configs
        .iter()
        .map(|path| remove(path))
        .collect();
    let snippet_removed = files
        .iter()
        .any(|file| file.outcome == LegacyOutcome::Removed && file.path.contains("syslog-ng"));
    let mut reloaded = Vec::new();
    let mut reload_errors = Vec::new();
    if snippet_removed {
        for unit in systemd::active_services(&ctx.programs, &SYSLOG_NG_UNITS) {
            match systemd::reload(&ctx.programs, &unit) {
                Ok(()) => reloaded.push(unit),
                Err(error) => reload_errors.push(format!("{unit}: {error}")),
            }
        }
    }
    let report = LegacyLoggingReport {
        files,
        reloaded,
        reload_errors,
    };
    let removed: Vec<&str> = report
        .files
        .iter()
        .filter(|file| file.outcome == LegacyOutcome::Removed)
        .map(|file| file.path.as_str())
        .collect();
    let kept: Vec<&str> = report
        .files
        .iter()
        .filter(|file| file.outcome == LegacyOutcome::Kept)
        .map(|file| file.path.as_str())
        .collect();
    oplog.step(
        "remove_legacy_logging",
        kept.is_empty() && report.reload_errors.is_empty(),
        started.elapsed(),
        &StepDetail::LegacyLogging {
            kept: &kept,
            reloaded: &report.reloaded,
            removed: &removed,
        },
    );
    Ok(report)
}
