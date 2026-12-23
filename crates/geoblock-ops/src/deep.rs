//! Contract: phase 2 of `reconcile`: the deep element dump (the deep verification tier), run WITHOUT the
//! writer lock, and its recording under the lock.
//! Inputs: `Ctx`, the open `Store`, `OpLog`, the proof phase 1 left, `now` (`updated_at`).
//! Outputs: `DeepReport`; a failure stops the phase and is reported in it (`error_code`/`error`;
//! `ran: false` when the first dump or the lock failed, so its result was not used), leaving
//! phase 1 applied and reported. The only error returned is `DeepRepairUnverified`. Also `due`
//! (is a dump due) and `expected_sets` (the proof's set digests).
//! Invariants: due when forced, when the proof has no `deep_at`, or when `deep_at` is not in
//! `[now - interval, now]` on the real clock; after re-taking the lock the result is recorded
//! only if the proof still describes the same apply (`at`, fingerprint, policy, dataset);
//! a match stamps `deep_at`; a mismatch records drift and drops the proof in one write, then
//! runs exactly one full apply (`repaired`, which stays in the report), whoever is logged in; when that apply fails,
//! no proof is left to trust and the drift record (status and detail) is written again, with
//! the apply failure as `last_error`. A successful repair is dumped again in the same run,
//! without the lock; under the lock, if its proof is still current, a match stamps `deep_at`
//! and a mismatch records drift, drops the proof and returns `DeepRepairUnverified`, so a
//! repair that does not hold is never reported as success.
//! Must not: hold the writer lock while dumping; repair more than once per run.

use std::time::Instant;

use geoblock_core::compile::plan::SetName;
use geoblock_core::time::UtcSecond;
use geoblock_kernel::verify::{self, DeepStatus, ExpectedSet, KernelState};
use geoblock_state::runtime::NftProof;
use geoblock_state::{OpLog, Store, WriterLock, clock};

use crate::ctx::Ctx;
use crate::error::OpsError;
use crate::reconcile::reconcile_locked;
use crate::record;
use crate::report::{DeepReport, ReconcileOptions};
use crate::steplog::StepDetail;

/// Whether the element dump is due (pure apart from the real clock).
pub(crate) fn due(forced: bool, proof: &NftProof, interval: f64) -> bool {
    deep_due_at(forced, proof.deep_at, interval, clock::now_unix_f64())
}

fn deep_due_at(forced: bool, deep_at: Option<f64>, interval: f64, now: f64) -> bool {
    match deep_at {
        _ if forced => true,
        None => true,
        // A stamp from the future (clock moved back) is not fresh, as in the oracle.
        Some(at) => !(0.0..interval).contains(&(now - at)),
    }
}

/// The sets a deep check compares, from the proof's recorded digests.
pub(crate) fn expected_sets(proof: &NftProof) -> Vec<ExpectedSet> {
    proof
        .elements
        .iter()
        .map(|(name, digest)| ExpectedSet {
            name: *name,
            digest: digest.clone(),
        })
        .collect()
}

fn same_apply(a: &NftProof, b: &NftProof) -> bool {
    a.at.to_bits() == b.at.to_bits()
        && a.fingerprint == b.fingerprint
        && a.policy_hash == b.policy_hash
        && a.dataset_sha256 == b.dataset_sha256
}

/// Dumps the sets of `proof` (no lock held); a failure is reported in `report` and gives `None`.
fn dump(
    oplog: &mut OpLog,
    step: &str,
    proof: &NftProof,
    report: &mut DeepReport,
) -> Option<DeepStatus> {
    let started = Instant::now();
    let result = verify::deep(&expected_sets(proof));
    let detail = match &result {
        Ok(deep) => StepDetail::DeepChecked {
            interrupted_retries: deep.interrupted_retries,
            matches: deep.matches,
            mismatched: &deep.mismatched,
        },
        Err(error) => StepDetail::failed(error.code().as_str(), error),
    };
    oplog.step(step, result.is_ok(), started.elapsed(), &detail);
    result
        .map_err(|error| report.fail(&OpsError::from(error)))
        .ok()
}

fn relock(ctx: &Ctx, report: &mut DeepReport) -> Option<WriterLock> {
    WriterLock::acquire(&ctx.settings, ctx.settings.reconcile_lock_timeout)
        .map_err(|error| report.fail(&OpsError::from(error)))
        .ok()
}

/// Phase 2 (see the module contract).
///
/// # Errors
/// `DeepRepairUnverified` when the table applied to repair a mismatch does not verify either;
/// every other failure is reported in the returned `DeepReport`.
pub(crate) fn run(
    ctx: &Ctx,
    store: &mut Store,
    oplog: &mut OpLog,
    proof: &NftProof,
    now: UtcSecond,
) -> Result<DeepReport, OpsError> {
    let mut report = DeepReport::not_run();
    let Some(deep) = dump(oplog, "deep", proof, &mut report) else {
        return Ok(report);
    };
    let Some(lock) = relock(ctx, &mut report) else {
        return Ok(report);
    };
    report.ran = true;
    report.duration_ms = deep.duration_ms;
    report.mismatched.clone_from(&deep.mismatched);
    let repaired = match record(ctx, store, &lock, oplog, proof, &deep, &mut report, now) {
        Ok(Some(repaired)) => repaired,
        Ok(None) => return Ok(report),
        Err(error) => {
            report.fail(&error);
            return Ok(report);
        }
    };
    drop(lock);
    let Some(again) = dump(oplog, "deep_recheck", &repaired, &mut report) else {
        return Ok(report);
    };
    let Some(_lock) = relock(ctx, &mut report) else {
        return Ok(report);
    };
    match recheck(store, &repaired, &again, now) {
        Ok(()) => Ok(report),
        Err(error @ OpsError::DeepRepairUnverified(_)) => Err(error),
        Err(error) => {
            report.fail(&error);
            Ok(report)
        }
    }
}

/// Under the re-taken lock: stamp a match, or record drift and repair a mismatch. Returns the
/// proof of the repair apply, which the caller checks with a new dump.
#[allow(clippy::too_many_arguments)]
fn record(
    ctx: &Ctx,
    store: &mut Store,
    lock: &WriterLock,
    oplog: &mut OpLog,
    proof: &NftProof,
    deep: &DeepStatus,
    report: &mut DeepReport,
    now: UtcSecond,
) -> Result<Option<NftProof>, OpsError> {
    let Some(mut current) = record::read_proof(store).filter(|p| same_apply(p, proof)) else {
        // Another writer applied meanwhile: the dump describes an old table.
        return Ok(None);
    };
    report.matches = Some(deep.matches);
    if deep.matches {
        current.deep_at = Some(clock::now_unix_f64());
        record::proof_only(store, &current, now)?;
        return Ok(None);
    }
    let detail = format!(
        "deep check: set elements differ: {}",
        SetName::join(&deep.mismatched)
    );
    record::drift_without_proof(store, &detail, now)?;
    // The repair restores the policy phase 1 of this run enforced: the SSH pre-check, due again
    // because the proof is gone, must not hold it back.
    let options = ReconcileOptions {
        force_full: true,
        allow_lockout: true,
        ..ReconcileOptions::default()
    };
    if let Err(error) = reconcile_locked(ctx, store, lock, oplog, options, None, now) {
        // The failed apply recorded its own observation; the drift found above still holds.
        let recorded = record::failure(store, "drift", &detail, &error.to_string(), now);
        oplog.step(
            "record",
            recorded.is_ok(),
            std::time::Duration::ZERO,
            &StepDetail::Observed {
                detail: Some(&detail),
                firewall_status: "drift",
            },
        );
        return Err(error);
    }
    report.repaired = true;
    record::read_proof(store)
        .map(Some)
        .ok_or_else(|| OpsError::KernelUnhealthy {
            state: KernelState::Unknown,
            detail: "the repair apply left no proof to check".to_owned(),
        })
}

/// Under the lock again: the dump of the repaired table stamps its proof, or records drift
/// and fails. A proof that changed meanwhile belongs to another writer's apply: nothing to do.
fn recheck(
    store: &mut Store,
    repaired: &NftProof,
    again: &DeepStatus,
    now: UtcSecond,
) -> Result<(), OpsError> {
    let Some(mut current) = record::read_proof(store).filter(|p| same_apply(p, repaired)) else {
        return Ok(());
    };
    if again.matches {
        current.deep_at = Some(clock::now_unix_f64());
        return record::proof_only(store, &current, now);
    }
    let detail = format!(
        "deep check after the repair: set elements differ: {}",
        SetName::join(&again.mismatched)
    );
    record::drift_without_proof(store, &detail, now)?;
    Err(OpsError::DeepRepairUnverified(again.mismatched.clone()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::time::UtcSecond;
    use geoblock_state::runtime::NftProof;
    use geoblock_state::{OpLog, Store, WriterLock};

    use super::{deep_due_at, run};
    use crate::ctx::Ctx;

    #[test]
    fn a_deep_failure_is_reported_not_returned() {
        let dir = std::env::temp_dir().join(format!("geoblock-ops-deep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), dir.display().to_string()),
            (
                "GEOBLOCK_LOG_DIR".to_owned(),
                dir.join("logs").display().to_string(),
            ),
            (
                "GEOBLOCK_RECONCILE_LOCK_TIMEOUT".to_owned(),
                "0.1".to_owned(),
            ),
        ]);
        let ctx = Ctx::from_map(&env).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
        let mut store = Store::open(&ctx.settings).unwrap();
        let mut oplog = OpLog::start(&ctx.settings, "reconcile");
        let sha = Sha256Hex::parse(&"a".repeat(64)).unwrap();
        // No sets: the dump succeeds without touching the kernel.
        let proof = NftProof {
            at: 1.0,
            genid: 1,
            boot_id: "b".to_owned(),
            netns_inode: 1,
            dataset_sha256: sha.clone(),
            policy_hash: sha.clone(),
            fingerprint: sha,
            elements: BTreeMap::new(),
            kernel_counts: BTreeMap::new(),
            deep_at: None,
            layout: 1,
            logging: geoblock_core::rate::LogSettings::default().identity(),
            protected: None,
        };
        // The lock cannot be re-taken.
        let held = WriterLock::acquire(&ctx.settings, None).unwrap();
        let now = UtcSecond::from_unix(1_800_000_000).unwrap();
        let report = run(&ctx, &mut store, &mut oplog, &proof, now).unwrap();
        drop(held);
        assert!(!report.ran, "{report:?}");
        assert_eq!(report.matches, None);
        assert!(report.error_code.is_some(), "{report:?}");
        assert!(report.error.is_some(), "{report:?}");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deep_is_due_when_forced_missing_stale_or_from_the_future() {
        assert!(deep_due_at(true, Some(100.0), 600.0, 101.0));
        assert!(deep_due_at(false, None, 600.0, 101.0));
        assert!(!deep_due_at(false, Some(100.0), 600.0, 699.0));
        assert!(deep_due_at(false, Some(100.0), 600.0, 700.0));
        assert!(deep_due_at(false, Some(100.0), 600.0, 99.0));
        assert!(!deep_due_at(false, Some(100.0), f64::INFINITY, 1e12));
    }
}
