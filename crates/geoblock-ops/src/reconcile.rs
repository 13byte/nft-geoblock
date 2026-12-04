//! Contract: `reconcile` (PLAN 2.5): phase 1 under the writer lock decides the tier and acts;
//! phase 2 runs the deep element dump without the lock when due.
//! Inputs: `Ctx`, an `OpLog`, `ReconcileOptions`, `now` (override expiry and `updated_at`;
//! proof stamps and the deep age use the real clock like the oracle's `time.time()`).
//! Outputs: `ReconcileReport`; `reconcile_locked` (phase 1 only) for the other writers, with
//! the policy/override counts of the snapshot phase 1 applied (after expiry), so a caller needs
//! no second read.
//! Invariants: phase 1 = expire overrides, recover the publication if needed, desired,
//! `decide::plan`, the SSH pre-check when it is due, act. The pre-check (`sshguard`, skipped
//! with `options.allow_lockout`) is due before an apply that enforces a protected set for the
//! first time: nothing was ever applied on this host (no `active_policy_hash`), or the table
//! in force was compiled for other protected countries. It fails with `ssh_lockout`, before
//! the kernel is touched, when the table would drop new connections from the source of a live
//! SSH session that the table in force (the stored policy under the protected countries of
//! the proof; nothing, on a first apply) accepts. Every other apply (an expired rule, a new dataset, drift, a reboot) is never
//! held back by who is logged in. (a policy apply that was not the only commit since the generation id
//! read before the shallow check is followed by a full apply); every failure records the observed kernel state, its detail and
//! `last_error`, then returns the error. Phase 2 runs when `options.deep`, when the proof has
//! no `deep_at`, or when it is older than `reconcile_deep_interval`; a phase-2 failure is
//! reported in `deep` (`error_code`, `error`) and never discards phase 1; its result is recorded
//! only if, after re-taking the lock, the proof still describes the same apply; a mismatch
//! records drift, drops the proof and runs exactly one full apply (`repaired`), which is dumped
//! again in the same run: a repaired table that still differs records drift and returns
//! `DeepRepairUnverified` instead of the report.
//! Must not: hold the writer lock during the element dump.

use std::time::Instant;

use geoblock_core::country::ProtectedCountries;
use geoblock_core::dataset::CatalogCounts;
use geoblock_core::policy::shape::{PolicyShape, policy_shape};
use geoblock_core::time::UtcSecond;
use geoblock_kernel::verify::{self, Expected, KernelState};
use geoblock_kernel::{netlink, netns};
use geoblock_state::runtime::{ACTIVE_POLICY_HASH, NftProof};
use geoblock_state::{OpLog, Store, WriterLock};
use serde_json::Value;

use crate::apply::{self, PolicyApplied};
use crate::ctx::Ctx;
use crate::decide::{self, Observed, Plan, Repair};
use crate::deep;
use crate::desired::{Desired, bound_desired, view_of};
use crate::error::OpsError;
use crate::record;
use crate::report::{
    ApplyMode, ApplyReport, DeepReport, ReconcileOptions, ReconcileReport, Steps, VerifyTier,
    millis,
};
use crate::sshguard::SshGuard;
use crate::steplog::StepDetail;

/// Reconcile under the writer lock, then the deep phase when due.
pub fn reconcile(
    ctx: &Ctx,
    oplog: &mut OpLog,
    options: ReconcileOptions,
    now: UtcSecond,
) -> Result<ReconcileReport, OpsError> {
    let lock = WriterLock::acquire(&ctx.settings, ctx.settings.reconcile_lock_timeout)?;
    let mut store = Store::open(&ctx.settings)?;
    let mut report = reconcile_locked(ctx, &mut store, &lock, oplog, options, now)?.report;
    let Some(proof) = record::read_proof(&store) else {
        return Ok(report);
    };
    if !deep::due(options.deep, &proof, ctx.settings.reconcile_deep_interval) {
        return Ok(report);
    }
    drop(lock);
    report.deep = deep::run(ctx, &mut store, oplog, &proof, now)?;
    Ok(report)
}

/// True when a verified apply was ever recorded in this state directory (by this tool or the
/// Python implementation): a table has been enforced on this host before.
fn ever_applied(store: &Store) -> bool {
    matches!(
        store.runtime_get::<Value>(ACTIVE_POLICY_HASH),
        Ok(Some(Value::String(_)))
    )
}

/// Whether the apply about to happen enforces the configured protected countries for the
/// first time (see the module contract).
fn first_apply_of_protected(ctx: &Ctx, store: &Store, proof: Option<&NftProof>) -> bool {
    !ever_applied(store) || proof.is_some_and(|proof| !proof.protects(&ctx.settings.protected))
}

/// The shape of the table in force: the stored policy under the protected countries the
/// table was compiled for (those of `proof`; the configured ones when no proof says). `None`
/// when nothing was ever applied, or when that shape cannot be told: the pre-check then
/// judges every session by the new table alone.
pub(crate) fn enforced_shape(
    ctx: &Ctx,
    store: &Store,
    proof: Option<&NftProof>,
    catalog: &CatalogCounts,
    now: UtcSecond,
) -> Option<PolicyShape> {
    if !ever_applied(store) {
        return None;
    }
    let protected = match proof {
        Some(NftProof {
            protected: Some(codes),
            ..
        }) => ProtectedCountries::new(codes.iter().copied())?,
        Some(_) => ProtectedCountries::default(),
        None => ctx.settings.protected.clone(),
    };
    let view = view_of(store.snapshot().ok()?, &protected, now);
    policy_shape(&view.actions, catalog, &protected).ok()
}

fn observe() -> Observed {
    Observed {
        boot_id: netns::boot_id().ok(),
        netns_inode: netns::netns_inode().ok(),
        genid: netlink::genid().ok(),
    }
}

/// Phase 1's report, and the policy and override rows of the store snapshot it applied.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Phase1 {
    pub report: ReconcileReport,
    pub policies: u64,
    pub overrides: u64,
}

/// Phase 1 of a reconcile with the writer lock already held (see the module contract).
pub(crate) fn reconcile_locked(
    ctx: &Ctx,
    store: &mut Store,
    lock: &WriterLock,
    oplog: &mut OpLog,
    options: ReconcileOptions,
    now: UtcSecond,
) -> Result<Phase1, OpsError> {
    let started = Instant::now();
    let mut steps = Steps::new(oplog);
    let prepared = prepare(ctx, store, lock, &mut steps, now);
    let (expired, desired) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => return Err(failed(ctx, store, &mut steps, None, error, now)),
    };
    let expected = desired.expected();
    match phase1(ctx, store, &mut steps, options, now, expired, &desired) {
        Ok(mut apply) => {
            apply.duration_ms = millis(started.elapsed());
            apply.steps = steps.list;
            Ok(Phase1 {
                report: ReconcileReport {
                    revision: desired.view.revision,
                    expired_overrides: expired,
                    apply,
                    deep: DeepReport::not_run(),
                },
                policies: desired.view.policies,
                overrides: desired.view.overrides,
            })
        }
        Err(error) => Err(failed(ctx, store, &mut steps, Some(&expected), error, now)),
    }
}

/// Records the observed kernel state and `error` as the failure of phase 1, and returns it.
fn failed(
    ctx: &Ctx,
    store: &mut Store,
    steps: &mut Steps<'_>,
    expected: Option<&Expected>,
    error: OpsError,
    now: UtcSecond,
) -> OpsError {
    let observed = crate::observe::shallow(ctx, None, expected);
    let (state, detail) = (observed.state, observed.detail);
    let recorded = record::failure(
        store,
        record::python_status(state),
        &detail,
        &error.to_string(),
        now,
    );
    steps.oplog.step(
        "record",
        recorded.is_ok(),
        std::time::Duration::ZERO,
        &StepDetail::Observed {
            detail: Some(&detail),
            firewall_status: record::python_status(state),
        },
    );
    error
}

/// Expire overrides, then the desired state (recovering the publication if needed).
fn prepare(
    ctx: &Ctx,
    store: &mut Store,
    lock: &WriterLock,
    steps: &mut Steps<'_>,
    now: UtcSecond,
) -> Result<(u64, Desired), OpsError> {
    let expired = steps.run(
        "expire",
        || store.delete_expired_overrides(now).map_err(OpsError::from),
        |n| StepDetail::Expired { removed: *n },
    )?;
    let desired = bound_desired(&ctx.settings, store, lock, steps, now)?;
    Ok((expired, desired))
}

fn report(mode: ApplyMode, tier: VerifyTier, detail: String, desired: &Desired) -> ApplyReport {
    ApplyReport {
        mode,
        tier,
        kernel_state: KernelState::Healthy,
        detail,
        policy_hash: desired.policy_hash.clone(),
        dataset_sha256: desired.dataset_sha256().clone(),
        duration_ms: 0,
        steps: Vec::new(),
    }
}

fn phase1(
    ctx: &Ctx,
    store: &mut Store,
    steps: &mut Steps<'_>,
    options: ReconcileOptions,
    now: UtcSecond,
    expired: u64,
    desired: &Desired,
) -> Result<ApplyReport, OpsError> {
    let proof = record::read_proof(store);
    let observed = observe();
    let expected = desired.expected();
    let short = desired.policy_hash.short12().to_owned();
    let started = Instant::now();
    let (repair, tier, why) = match (
        decide::plan(
            proof.as_ref(),
            &expected,
            ctx.settings.accept_log_rate,
            &ctx.settings.protected,
            &observed,
            options.force_full,
        ),
        &proof,
    ) {
        (Plan::TrustQuick, _) => {
            steps.record(
                "verify",
                true,
                started,
                &StepDetail::QuickChecked {
                    genid: observed.genid,
                    tier: VerifyTier::Quick,
                },
            );
            (
                Repair::None,
                VerifyTier::Quick,
                "generation unchanged since the verified apply".to_owned(),
            )
        }
        (Plan::Shallow, Some(proof)) => {
            let status = verify::shallow(
                &ctx.programs,
                &Expected {
                    dataset_sha256: proof.dataset_sha256.clone(),
                    policy_hash: proof.policy_hash.clone(),
                    layout: proof.layout,
                },
                Some(&proof.fingerprint),
                Some(&proof.kernel_counts),
            );
            steps.record(
                "verify",
                true,
                started,
                &StepDetail::ShallowChecked {
                    detail: &status.detail,
                    state: status.state,
                    tier: VerifyTier::Shallow,
                },
            );
            let same = proof.policy_hash == desired.policy_hash;
            let repair = decide::after_shallow(status.state, same, proof.overlap_free);
            (
                repair,
                VerifyTier::Shallow,
                format!("{}: {}", status.state.as_str(), status.detail),
            )
        }
        (Plan::Shallow, None) => (Repair::FullApply, VerifyTier::None, "no proof".to_owned()),
        (Plan::Full(reason), _) => (
            Repair::FullApply,
            VerifyTier::None,
            reason.text().to_owned(),
        ),
    };
    if matches!(repair, Repair::PolicyApply | Repair::FullApply)
        && !options.allow_lockout
        && first_apply_of_protected(ctx, store, proof.as_ref())
    {
        steps.run(
            "ssh_check",
            || {
                let guard = SshGuard::observe(ctx)?;
                let enforced = enforced_shape(ctx, store, proof.as_ref(), &desired.catalog, now);
                guard.check(enforced.as_ref(), &desired.shape)?;
                Ok(guard.sessions())
            },
            |sessions| StepDetail::SshChecked {
                sessions: *sessions,
            },
        )?;
    }
    let (mode, new_proof, detail) = match (repair, proof) {
        (Repair::RefreshGenid, Some(mut proof)) => {
            let changed = observed.genid.is_some_and(|genid| genid != proof.genid);
            if let Some(genid) = observed.genid {
                proof.genid = genid;
            }
            let detail = format!("verified shallow, policy {short}");
            (ApplyMode::None, changed.then_some(proof), detail)
        }
        (Repair::PolicyApply, Some(proof)) => {
            match apply::policy(ctx, desired, &proof, observed.genid, steps)? {
                PolicyApplied::Verified(next) => (
                    ApplyMode::Policy,
                    Some(*next),
                    format!("policy apply verified ({why}), policy {short}"),
                ),
                PolicyApplied::Interleaved { before, after } => {
                    let next = apply::full(ctx, desired, steps)?;
                    let before = before.map_or_else(|| "unread".to_owned(), |g| g.to_string());
                    (
                        ApplyMode::Full,
                        Some(next),
                        format!(
                            "full apply verified (another commit during the policy apply: \
                             generation {before} -> {after}), policy {short}"
                        ),
                    )
                }
            }
        }
        (Repair::None | Repair::RefreshGenid | Repair::PolicyApply, _) => (
            ApplyMode::None,
            None,
            format!("verified quick, policy {short}"),
        ),
        (Repair::FullApply, _) => {
            let next = apply::full(ctx, desired, steps)?;
            (
                ApplyMode::Full,
                Some(next),
                format!("full apply verified ({why}), policy {short}"),
            )
        }
    };
    steps.run(
        "record",
        || {
            record::success(
                store,
                new_proof.as_ref(),
                &detail,
                &desired.policy_hash,
                expired,
                now,
            )
        },
        |()| StepDetail::ProofRecorded {
            proof_written: new_proof.is_some(),
        },
    )?;
    Ok(report(mode, tier, detail, desired))
}
