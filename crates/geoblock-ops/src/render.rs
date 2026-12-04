//! Contract: read-only script and kernel views: `render` (full or policy script of the desired
//! state), `check` (`nft -c` of the full script), `counters`, `foreign_view`.
//! Inputs: `Ctx`, `now`. Outputs: `NftScript`, `CheckReport`, counters, `ForeignView`.
//! Invariants: the store is opened read-only; `check` never commits (`nft -c`); a script nft
//! evaluated and rejected (status 1 with an error located in the script, `/dev/stdin:LINE:COL`)
//! is a report with `ok: false` and nft's stderr; every other failure (missing, timeout, signal,
//! permission, memory, netlink or cache initialisation, an error without a script location)
//! stays a kernel error.
//! Must not: write the kernel or the database.

use std::time::Instant;

use geoblock_core::compile::plan::{compile, compile_policy};
use geoblock_core::compile::render::{render_full, render_policy};
use geoblock_core::script::NftScript;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{DatasetError, load_active_dataset};
use geoblock_kernel::KernelError;
use geoblock_kernel::foreign::{self, ForeignView};
use geoblock_kernel::nft::{self, ChainCounters};
use geoblock_state::Store;
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::{count, desired};
use crate::error::OpsError;
use crate::report::millis;

/// Which script `render` produces.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RenderKind {
    Full,
    Policy,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct CheckReport {
    /// False when `nft -c` rejected the script.
    pub ok: bool,
    pub script_bytes: u64,
    pub duration_ms: u64,
    /// What nft printed when it rejected the script.
    pub stderr: Option<String>,
}

/// The nft script of the desired state.
pub fn render(ctx: &Ctx, kind: RenderKind, now: UtcSecond) -> Result<NftScript, OpsError> {
    let store = Store::open_read_only(&ctx.settings)?;
    let desired = desired(&ctx.settings, &store, now)?;
    let rate = ctx.settings.accept_log_rate;
    match kind {
        RenderKind::Full => {
            let dataset = load_active_dataset(&ctx.settings)?;
            if &dataset.sha256 != desired.dataset_sha256() {
                return Err(OpsError::from(DatasetError::InvalidBundle(
                    "the active dataset changed while it was read".to_owned(),
                )));
            }
            Ok(render_full(&compile(
                &dataset,
                &desired.view.actions,
                &ctx.settings.protected,
                rate,
            )?)?)
        }
        RenderKind::Policy => {
            let plan = compile_policy(
                desired.dataset_sha256(),
                &desired.catalog,
                &desired.view.actions,
                &ctx.settings.protected,
                rate,
            )?;
            Ok(render_policy(&plan)?)
        }
    }
}

/// Validate the full script with `nft -c` (nothing is committed).
pub fn check(ctx: &Ctx, now: UtcSecond) -> Result<CheckReport, OpsError> {
    let script = render(ctx, RenderKind::Full, now)?;
    let started = Instant::now();
    let rejected = match nft::check(&ctx.programs, &script) {
        Ok(()) => None,
        Err(KernelError::ProgramFailed { status, stderr, .. }) if rejects(status, &stderr) => {
            Some(stderr)
        }
        Err(error) => return Err(error.into()),
    };
    Ok(CheckReport {
        ok: rejected.is_none(),
        script_bytes: count(script.as_str().len()),
        duration_ms: millis(started.elapsed()),
        stderr: rejected,
    })
}

/// What nft prints when it could not talk to the kernel rather than reject the script.
const NOT_A_REJECTION: [&str; 4] = [
    "Operation not permitted",
    "Permission denied",
    "Cannot allocate memory",
    "No buffer space available",
];

/// True when a failed `nft -c` evaluated the script and rejected it: status 1, at least one error
/// located in the script, no `netlink: ` line (cache initialisation) and no permission, memory
/// or buffer failure (2 is out of memory, 3 no netlink socket, above 128 a signal).
fn rejects(status: i32, stderr: &str) -> bool {
    status == 1
        && stderr.lines().any(located_error)
        && !stderr.lines().any(|line| line.starts_with("netlink: "))
        && !NOT_A_REJECTION.iter().any(|text| stderr.contains(text))
}

/// `/dev/stdin:LINE:COL[-COL]: Error: ...`, how nft reports a problem in a script read from `-`.
fn located_error(line: &str) -> bool {
    let Some((location, message)) = line
        .strip_prefix("/dev/stdin:")
        .and_then(|rest| rest.split_once(": "))
    else {
        return false;
    };
    let mut numbers = location.split([':', '-']);
    message.starts_with("Error: ")
        && location.contains(':')
        && numbers.all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

/// Per-chain rule counters of the owned table.
pub fn counters(ctx: &Ctx) -> Result<Vec<ChainCounters>, OpsError> {
    Ok(nft::owned_counters(&ctx.programs)?)
}

/// Listing of every table this tool does not own.
pub fn foreign_view(ctx: &Ctx, elements: bool) -> Result<ForeignView, OpsError> {
    Ok(foreign::view(&ctx.programs, elements)?)
}

#[cfg(test)]
mod tests {
    use super::rejects;

    #[test]
    fn only_errors_located_in_the_script_are_rejections() {
        // Observed from `nft -c -f -` (nftables 1.1.7) in a private network namespace.
        let syntax = "/dev/stdin:1:107-107: Error: syntax error, unexpected semicolon\n\
                      table inet geoblock { chain input { bogus; } }\n\
                      \x20                                         ^";
        let missing = "/dev/stdin:1:18-31: Error: No such file or directory\n\
                       add element inet geoblock s4 { 1.2.3.4 }\n\
                       \x20                ^^^^^^^^^^^^^^";
        assert!(rejects(1, syntax));
        assert!(rejects(1, missing));
        assert!(!rejects(2, missing), "out of memory");
        assert!(!rejects(3, missing), "no netlink socket");
        assert!(!rejects(137, missing), "signal");
        // As a non-root caller, and the other cache initialisation failures.
        let denied = "netlink: Error: cache initialization failed: Operation not permitted\n\
                      Error: Operation not permitted (perhaps you must be root?)";
        assert!(!rejects(1, denied));
        for errno in [
            "No buffer space available",
            "Cannot allocate memory",
            "Bad message",
        ] {
            let cache = format!("netlink: Error: cache initialization failed: {errno}");
            assert!(!rejects(1, &cache), "{cache}");
        }
        assert!(!rejects(
            1,
            "/dev/stdin:1:1-10: Error: Could not process rule: Cannot allocate memory"
        ));
        assert!(!rejects(1, "Error: syntax error"), "no script location");
        assert!(!rejects(1, "/dev/stdin:x:1: Error: odd"));
        assert!(!rejects(1, "/dev/stdin:1: Error: no column"));
        assert!(!rejects(1, ""));
    }
}
