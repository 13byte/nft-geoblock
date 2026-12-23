//! Contract: `boot_restore`: install the policy at boot, or the rescue table when it cannot be
//! built and no table exists (the `rescue` transaction of `geoblock_core::compile::render`);
//! `boot_rescue`: the same rescue when the configuration could not be loaded, so that the
//! policy settings are unknown.
//! Inputs: `Ctx`, `OpLog`, `now`; for `boot_rescue` the context `Ctx::for_boot_rescue` and the
//! configuration error (that context fails, and nothing is installed, when the configured sshd
//! cannot be told or run: the ports are unknown then). Outputs: `BootReport` (`Full`/`None` with the apply
//! report, or `Rescue` with `degraded: true`).
//! Invariants of `boot_restore`: the caller ensures root (`admin boot-restore` needs root); the owned table's presence is read first (an unreadable kernel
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
//! the error; so does `ssh_lockout` (the SSH pre-check of a first apply, see `reconcile`:
//! nothing was enforced before and a live session would be locked out, so the host stays as
//! it is until the operator allows the source or runs `reconcile --allow-lockout`); with a table PRESENT the table is left untouched and the error returned; a
//! failed rescue install is `RescueFailed`.
//! Invariants of `boot_rescue`: with a table PRESENT (an unreadable kernel counts as present)
//! nothing is touched and the configuration error is returned. With the table absent the
//! writer lock is taken as above and the presence read again; `lock_busy`, or a table another
//! writer installed meanwhile, returns the configuration error and installs nothing. Otherwise
//! it is the rescue described above (one implementation, `rescue`), with one difference: the
//! outcome is in the operation log and the report only. The policy database is never opened:
//! what the configuration says about it cannot be relied on. The rescue table stays until
//! the file is fixed; the next `reconcile` then replaces it with the policy.
//! Timing: every path ends within the sum of its step timeouts, below the unit's
//! `TimeoutStartSec` (`unit_limits`).
//! Must not: replace a present table after a failed reconcile; install a rescue table without
//! a management port (`ManagementPorts` cannot be empty); open the policy database in
//! `boot_rescue`.

use std::time::{Duration, Instant};

use geoblock_core::compile::render::{ManagementPorts, render_rescue};
use geoblock_core::time::UtcSecond;
use geoblock_kernel::{nft, sshd};
use geoblock_state::error::Code as StateCode;
use geoblock_state::{OpLog, StateError, Store, WriterLock};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::error::{Code, OpsError};
use crate::mutate::MUTATION_LOCK_TIMEOUT;
use crate::reconcile::reconcile_locked;
use crate::record;
use crate::report::{ApplyMode, ApplyReport, ReconcileOptions};
use crate::steplog::StepDetail;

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
        force_full: !present,
        ..ReconcileOptions::default()
    };
    Ok(
        reconcile_locked(ctx, &mut store, lock, oplog, options, None, now)?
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
        Ok(()) => StepDetail::Observed {
            detail: None,
            firewall_status: status,
        },
        Err(error) => StepDetail::failed(error.code().as_str(), error),
    };
    oplog.step("record", recorded.is_ok(), Duration::ZERO, &outcome);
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
    if present
        || matches!(
            error.code(),
            Code::State(StateCode::LockBusy) | Code::SshLockout
        )
    {
        return Err(error);
    }
    rescue(ctx, oplog, &error, |oplog, status, detail, cause| {
        record_boot_failure(ctx, oplog, &lock, status, detail, cause, now);
    })
}

/// Install the rescue table at boot after the configuration could not be loaded (`error`),
/// when no table exists (see the module contract). `ctx` is `Ctx::for_boot_rescue`.
pub fn boot_rescue(ctx: &Ctx, oplog: &mut OpLog, error: OpsError) -> Result<BootReport, OpsError> {
    if table_present(ctx) {
        return Err(error);
    }
    // Held until the rescue table is in place. A lock that cannot be taken for another reason
    // than a busy writer does not keep the host unfiltered.
    let lock = WriterLock::acquire(&ctx.settings, Some(MUTATION_LOCK_TIMEOUT));
    if matches!(&lock, Err(StateError::LockBusy { .. })) || table_present(ctx) {
        return Err(error);
    }
    // Nothing is recorded: the configuration that names the database is not usable as a whole.
    rescue(ctx, oplog, &error, |_, _, _, _| {})
}

/// Install the rescue table because of `error`; the caller found the table absent and no other
/// writer at work. `record` gets the outcome (firewall status, its detail, the cause), except
/// when the install itself fails.
fn rescue(
    ctx: &Ctx,
    oplog: &mut OpLog,
    error: &OpsError,
    record: impl FnOnce(&mut OpLog, &str, &str, &str),
) -> Result<BootReport, OpsError> {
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
                &StepDetail::Rescue {
                    cause: &cause,
                    error: Some(&problem),
                    ports: &[],
                },
            );
            record(oplog, "unattached", &detail, &cause);
            return Err(OpsError::RescueFailed(detail));
        }
    };
    let rescued = install_rescue(ctx, &ports)
        .map_err(|text| OpsError::RescueFailed(format!("{text} (after: {cause})")));
    oplog.step(
        "rescue",
        rescued.is_ok(),
        started.elapsed(),
        &StepDetail::Rescue {
            cause: &cause,
            error: None,
            ports: ports.as_slice(),
        },
    );
    rescued?;
    let detail = format!("rescue: {cause}");
    record(oplog, "drift", &detail, &cause);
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
