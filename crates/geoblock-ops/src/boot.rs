//! Contract: `boot_restore`: install the policy at boot, or the rescue table when it cannot be
//! built and no table exists (PLAN 2.4 `rescue`).
//! Inputs: `Ctx`, `OpLog`, `now`. Outputs: `BootReport` (`Full`/`None`/`Policy` with the apply
//! report, or `Rescue` with `degraded: true`).
//! Invariants: the caller ensures root (`admin boot-restore` needs root); the owned table's presence is read first (an unreadable kernel
//! counts as present); then the writer lock (30 s), the store and `reconcile_locked`
//! (`force_full` when absent). After a failure on that path the presence is read again (an
//! apply may have committed before a later step failed). ANY failure on that path (lock other
//! than busy, install transaction, store, recovery, dataset, compile, apply, verification)
//! with the table still ABSENT installs the rescue table (established, `lo`, static networks, the sshd ports; one atomic
//! nft transaction, no lock needed), proves it by its marker and returns `Ok` with
//! `degraded: true` and detail `rescue: <code>: <message>` (the unit must not fail, as in the
//! oracle); recording `firewall_status = drift`/`last_error` is best effort. When the sshd
//! ports cannot be determined nothing is installed (the kernel stays open, as in the oracle)
//! and `RescueFailed` is returned, recorded best effort as `unattached`.
//! `lock_busy` with the table absent installs nothing (another writer is applying) and returns
//! the error; with a table PRESENT the table is left untouched and the error returned; a
//! failed rescue install is `RescueFailed`.
//! Timing: a boot whose full apply did not commit and that ends in the rescue install finishes
//! within the sum of its step timeouts (340 s, `RESCUE_PATH_BOUND` in the tests) plus the
//! dataset load and compile, below the unit's `TimeoutStartSec` (360 s); the other paths can
//! take longer (PLAN 11) and a kill there leaves the committed or the previous table.
//! Must not: replace a present table after a failed reconcile; install a rescue table without
//! a management port (`ManagementPorts` cannot be empty).

use std::time::{Duration, Instant};

use geoblock_core::compile::render::{ManagementPorts, render_rescue};
use geoblock_core::time::UtcSecond;
use geoblock_kernel::{nft, sshd};
use geoblock_state::error::Code as StateCode;
use geoblock_state::{OpLog, StateError, Store, WriterLock};
use serde::Serialize;
use serde_json::json;

use crate::ctx::Ctx;
use crate::error::{Code, OpsError};
use crate::mutate::MUTATION_LOCK_TIMEOUT;
use crate::reconcile::reconcile_locked;
use crate::record;
use crate::report::{ApplyMode, ApplyReport, ReconcileOptions};

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct BootReport {
    pub mode: ApplyMode,
    pub degraded: bool,
    pub detail: String,
    pub apply: Option<ApplyReport>,
    pub ssh_ports: Vec<u16>,
}

/// Whether the owned table exists. An unreadable kernel counts as present: never replace what
/// cannot be seen.
fn table_present(ctx: &Ctx) -> bool {
    !matches!(nft::list_owned(&ctx.programs), Ok(None))
}

/// The normal path: writer lock, store, reconcile (`force_full` when the table is absent).
fn restore_policy(
    ctx: &Ctx,
    oplog: &mut OpLog,
    lock: &Result<WriterLock, StateError>,
    present: bool,
    now: UtcSecond,
) -> Result<ApplyReport, OpsError> {
    let lock = lock
        .as_ref()
        .map_err(|error| OpsError::State(error.clone()))?;
    let mut store = Store::open(&ctx.settings)?;
    let options = ReconcileOptions {
        deep: false,
        force_full: !present,
    };
    Ok(
        reconcile_locked(ctx, &mut store, lock, oplog, options, now)?
            .report
            .apply,
    )
}

/// Best effort: the store or the lock may be what is broken; a failed record never fails
/// the boot.
fn record_boot_failure(
    ctx: &Ctx,
    oplog: &mut OpLog,
    lock: &Result<WriterLock, StateError>,
    status: &str,
    detail: &str,
    cause: &str,
    now: UtcSecond,
) {
    let recorded = match lock {
        Ok(_) => Store::open(&ctx.settings)
            .map_err(OpsError::from)
            .and_then(|mut store| record::failure(&mut store, status, detail, cause, now)),
        Err(error) => Err(OpsError::State(error.clone())),
    };
    let outcome = match &recorded {
        Ok(()) => json!({"firewall_status": status}),
        Err(error) => json!({"error_code": error.code(), "error": error.to_string()}),
    };
    oplog.step("record", recorded.is_ok(), Duration::ZERO, outcome);
}

/// Restore the firewall at boot (see the module contract).
pub fn boot_restore(ctx: &Ctx, oplog: &mut OpLog, now: UtcSecond) -> Result<BootReport, OpsError> {
    // Before anything that can fail on state.
    let present = table_present(ctx);
    let lock = WriterLock::acquire(&ctx.settings, Some(MUTATION_LOCK_TIMEOUT));
    let error = match restore_policy(ctx, oplog, &lock, present, now) {
        Ok(apply) => {
            return Ok(BootReport {
                mode: apply.mode,
                degraded: false,
                detail: apply.detail.clone(),
                apply: Some(apply),
                ssh_ports: Vec::new(),
            });
        }
        Err(error) => error,
    };
    // The failed reconcile may have committed its table before a later step failed.
    let present = present || table_present(ctx);
    // Rescue only when no owned table exists and no other writer holds the lock (it is applying
    // right now).
    if present || error.code() == Code::State(StateCode::LockBusy) {
        return Err(error);
    }
    let cause = format!("{}: {error}", error.code().as_str());
    let started = Instant::now();
    let ports = match sshd::effective_ports(&ctx.programs) {
        Ok(ports) => ports,
        Err(failure) => {
            let problem = failure.to_string();
            let detail = format!("no rescue table: sshd ports unknown ({problem}); after: {cause}");
            oplog.step(
                "rescue",
                false,
                started.elapsed(),
                json!({"ports": [], "cause": cause, "error": problem}),
            );
            record_boot_failure(ctx, oplog, &lock, "unattached", &detail, &cause, now);
            return Err(OpsError::RescueFailed(detail));
        }
    };
    let rescued = install_rescue(ctx, &ports)
        .map_err(|text| OpsError::RescueFailed(format!("{text} (after: {cause})")));
    oplog.step(
        "rescue",
        rescued.is_ok(),
        started.elapsed(),
        json!({"ports": ports.as_slice(), "cause": cause}),
    );
    rescued?;
    let detail = format!("rescue: {cause}");
    record_boot_failure(ctx, oplog, &lock, "drift", &detail, &cause, now);
    Ok(BootReport {
        mode: ApplyMode::Rescue,
        degraded: true,
        detail,
        apply: None,
        ssh_ports: ports.as_slice().to_vec(),
    })
}

fn install_rescue(ctx: &Ctx, ports: &ManagementPorts) -> Result<(), String> {
    let script = render_rescue(ports).map_err(|e| e.to_string())?;
    nft::apply(&ctx.programs, &script).map_err(|e| e.to_string())?;
    match nft::list_owned(&ctx.programs) {
        Ok(Some(listing)) if nft::markers(&listing.text).rescue => Ok(()),
        Ok(_) => Err("the rescue table is not visible after the apply".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    /// Worst case of a boot that ends in the rescue install after a full apply that did not
    /// commit, by the timeouts of its steps: the presence listing, the writer lock, the
    /// generation id, a full apply that times out, the failure observation (a listing: there is
    /// no proof to count against), the presence re-read, `sshd -T`, the rescue apply and its
    /// marker listing: 30 + 30 + 10 + 120 + 30 + 30 + 30 + 30 + 30 = 340 s. A committed apply
    /// reaches the rescue only when something else deletes the table before its read-back,
    /// which adds a generation id and a listing (380 s, not covered by the unit).
    const RESCUE_PATH_BOUND: Duration = Duration::from_secs(
        geoblock_kernel::nft::READ_TIMEOUT.as_secs()
            + crate::mutate::MUTATION_LOCK_TIMEOUT.as_secs()
            + geoblock_kernel::netlink::RECV_TIMEOUT.as_secs()
            + geoblock_kernel::nft::APPLY_TIMEOUT.as_secs()
            + geoblock_kernel::nft::READ_TIMEOUT.as_secs()
            + geoblock_kernel::nft::READ_TIMEOUT.as_secs()
            + geoblock_kernel::sshd::SSHD_TIMEOUT.as_secs()
            + geoblock_kernel::nft::RESCUE_APPLY_TIMEOUT.as_secs()
            + geoblock_kernel::nft::READ_TIMEOUT.as_secs(),
    );

    const BOOT_UNIT: &str = include_str!("../../../config/systemd/nft-geoblock.service");

    #[test]
    fn the_boot_unit_outlasts_the_rescue_path() {
        let seconds: u64 = BOOT_UNIT
            .lines()
            .find_map(|line| line.strip_prefix("TimeoutStartSec="))
            .and_then(|value| value.strip_suffix('s'))
            .and_then(|value| value.parse().ok())
            .unwrap();
        // Room for the dataset load and compile, which no timeout bounds.
        let margin = Duration::from_secs(15);
        assert!(
            Duration::from_secs(seconds) >= RESCUE_PATH_BOUND + margin,
            "TimeoutStartSec={seconds}s, rescue path {RESCUE_PATH_BOUND:?}"
        );
    }
}
