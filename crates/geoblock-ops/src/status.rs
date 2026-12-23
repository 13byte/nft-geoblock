//! Contract: `status`: policy counts, dataset and a shallow kernel check, read only.
//! Inputs: `Ctx`, `now`. Outputs: `StatusReport`.
//! Invariants: the store is opened read-only and no lock is taken; dataset problems are
//! reported inside `dataset` (never as `Err`); the kernel is checked against the stored proof
//! (else the desired identity, which can show drift but never proves a healthy kernel);
//! `healthy` = dataset ok AND kernel healthy AND the kernel's policy marker equals the desired
//! policy hash. An apply may replace the table and its proof between the reading of the proof
//! and that of the kernel: when the report is not healthy and the stored proof is another one by
//! then, everything is read once more, so a finished apply never shows as drift.
//! Must not: write anything.

use geoblock_core::action::Verdict;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_kernel::verify::KernelState;
use geoblock_state::Store;
use geoblock_state::runtime::NftProof;
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::{Desired, desired, policy_view};
use crate::error::OpsError;
use crate::observe::{self, marker_policy, second_of};
use crate::record;
use crate::report::VerifyTier;

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct DatasetStatus {
    pub ok: bool,
    pub sha256: Option<Sha256Hex>,
    pub published_at: Option<UtcSecond>,
    pub age_seconds: Option<u64>,
    pub source_url: Option<String>,
    pub error: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct KernelStatus {
    pub state: KernelState,
    pub detail: String,
    pub tier: VerifyTier,
    pub policy_hash: Option<Sha256Hex>,
    pub deep_at: Option<UtcSecond>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct StatusReport {
    pub healthy: bool,
    pub revision: u64,
    pub countries: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub overrides_active: u64,
    /// `accept` or `drop`.
    pub default_verdict: Verdict,
    pub dataset: DatasetStatus,
    pub kernel: KernelStatus,
    pub policy_hash_desired: Option<Sha256Hex>,
    pub last_error: Option<String>,
}

pub(crate) fn dataset_status(desired: &Result<Desired, OpsError>, now: UtcSecond) -> DatasetStatus {
    match desired {
        Ok(desired) => {
            let published = desired.meta.published_at;
            DatasetStatus {
                ok: true,
                sha256: Some(desired.dataset_sha256().clone()),
                published_at: Some(published),
                age_seconds: Some(
                    u64::try_from(now.unix().saturating_sub(published.unix())).unwrap_or(0),
                ),
                source_url: Some(desired.meta.source_url.clone()),
                error: None,
            }
        }
        Err(error) => DatasetStatus {
            ok: false,
            sha256: None,
            published_at: None,
            age_seconds: None,
            source_url: None,
            error: Some(format!("{}: {error}", error.code().as_str())),
        },
    }
}

/// Read-only status (see the module contract).
pub fn status(ctx: &Ctx, now: UtcSecond) -> Result<StatusReport, OpsError> {
    let store = Store::open_read_only(&ctx.settings)?;
    let proof = record::read_proof(&store);
    let report = observe(ctx, &store, proof.as_ref(), now)?;
    if report.healthy {
        return Ok(report);
    }
    let current = record::read_proof(&store);
    if current == proof {
        return Ok(report);
    }
    observe(ctx, &store, current.as_ref(), now)
}

/// One reading of the policy, the dataset and the kernel, checked against `proof`.
fn observe(
    ctx: &Ctx,
    store: &Store,
    proof: Option<&NftProof>,
    now: UtcSecond,
) -> Result<StatusReport, OpsError> {
    let view = policy_view(store, &ctx.settings.protected, now)?;
    let desired = desired(&ctx.settings, store, now);
    let expected = desired.as_ref().ok().map(Desired::expected);
    let shallow = observe::shallow(ctx, proof, expected.as_ref());
    let kernel_policy = marker_policy(&shallow.markers);
    let desired_hash = desired.as_ref().ok().map(|d| d.policy_hash.clone());
    let dataset = dataset_status(&desired, now);
    let healthy = dataset.ok
        && shallow.state == KernelState::Healthy
        && kernel_policy.is_some()
        && kernel_policy == desired_hash;
    Ok(StatusReport {
        healthy,
        revision: view.revision,
        countries: crate::desired::count(view.catalog.counts.len()),
        allowed: view.allowed(),
        blocked: view.blocked(),
        overrides_active: view.overrides_active,
        default_verdict: view.default_verdict().unwrap_or(Verdict::Drop),
        dataset,
        kernel: KernelStatus {
            state: shallow.state,
            detail: shallow.detail,
            tier: VerifyTier::Shallow,
            policy_hash: kernel_policy,
            deep_at: proof.and_then(|p| p.deep_at).and_then(second_of),
        },
        policy_hash_desired: desired_hash,
        last_error: record::last_error(store),
    })
}
