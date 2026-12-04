//! Contract: the two nft transactions of a reconcile (PLAN 2.4): full replace and policy
//! rewrite, each followed by the post-apply proof.
//! Inputs: `Ctx`, a bound `Desired`, the previous proof (policy apply), a step recorder.
//! Outputs: the new `NftProof` (not yet stored; the caller records it with the runtime keys);
//! a policy apply returns `PolicyApplied::Interleaved` instead when its generation id is not
//! exactly one more than the one read before the shallow check (the caller applies in full).
//! Steps (one oplog event each): `load_dataset`, `compile`, `render`, `nft_apply`, `verify`.
//! Invariants: the generation id is read AFTER the apply and BEFORE the listing, and again
//! after the listing and the element counts; the proof is built only when both reads are equal
//! (nothing committed while its listing and counts were read), else the read-back is repeated
//! once and then fails with `kernel_unhealthy` without a proof, so the next run verifies again;
//! a later change can only make the proof look stale, never fresh. The listing must carry the
//! desired dataset, layout and policy markers in both families and no rescue marker; a policy
//! apply keeps `elements`, `kernel_counts`, `deep_at` and `accept_log_rate` (the maps and the
//! accept-log sets are untouched; a different rate never reaches a policy apply); a full apply
//! records the rate it rendered and the protected countries it compiled for (a policy apply
//! keeps them: a different protected set never reaches a policy apply); a failed `nft -f` leaves the previous table (nft transactions
//! are atomic); every failure returns the error.
//! Must not: write the database; apply anything but an `NftScript` from `geoblock-core`.

use std::collections::BTreeMap;

use geoblock_core::compile::plan::{MapName, compile, compile_policy};
use geoblock_core::compile::render::{render_full, render_policy};
use geoblock_core::script::{LAYOUT_VERSION, NftScript};
use geoblock_dataset::{DatasetError, load_active_dataset};
use geoblock_kernel::nft::{self, OwnedListing};
use geoblock_kernel::verify::{Expected, KernelState};
use geoblock_kernel::{netlink, netns};
use geoblock_state::clock;
use geoblock_state::runtime::NftProof;

use crate::ctx::Ctx;
use crate::decide::sole_commit;
use crate::desired::{Desired, count};
use crate::error::OpsError;
use crate::report::Steps;
use crate::steplog::StepDetail;

/// Read-backs after an apply before giving up on a generation that keeps moving.
const READ_BACK_ATTEMPTS: u32 = 2;

/// What the kernel showed right after an apply, all under one generation id.
struct AppliedTable {
    genid: u32,
    listing: OwnedListing,
    /// The map element counts, when the read-back took them.
    counts: BTreeMap<MapName, u32>,
}

fn apply_script(ctx: &Ctx, script: &NftScript, steps: &mut Steps<'_>) -> Result<(), OpsError> {
    let bytes = count(script.as_str().len());
    steps.run(
        "nft_apply",
        || nft::apply(&ctx.programs, script).map_err(OpsError::from),
        |()| StepDetail::Applied {
            bytes,
            kind: script.kind().as_str(),
        },
    )
}

/// Generation id, the listing (its markers must describe `expected`), the map counts when
/// `with_counts`, then the generation id again, which must not have moved (see the contract).
fn read_back(ctx: &Ctx, expected: &Expected, with_counts: bool) -> Result<AppliedTable, OpsError> {
    let mut moved = Vec::new();
    for _ in 0..READ_BACK_ATTEMPTS {
        let table = read_once(ctx, expected, with_counts)?;
        let after = netlink::genid()?;
        if after == table.genid {
            return Ok(table);
        }
        moved.push(format!("{} -> {after}", table.genid));
    }
    Err(OpsError::KernelUnhealthy {
        state: KernelState::Unknown,
        detail: format!(
            "the generation moved while the applied table was read back ({}); no proof is \
             recorded",
            moved.join(", ")
        ),
    })
}

fn read_once(ctx: &Ctx, expected: &Expected, with_counts: bool) -> Result<AppliedTable, OpsError> {
    let genid = netlink::genid()?;
    let listing = nft::list_owned(&ctx.programs)?.ok_or_else(|| OpsError::KernelUnhealthy {
        state: KernelState::Unattached,
        detail: "the owned table is absent right after the apply".to_owned(),
    })?;
    let markers = nft::markers(&listing.text);
    let mut wrong = Vec::new();
    if markers.rescue {
        wrong.push("rescue marker present".to_owned());
    }
    if markers.dataset_sha256.as_ref() != Some(&expected.dataset_sha256) {
        wrong.push("dataset marker differs".to_owned());
    }
    if markers.layout != Some(expected.layout) {
        wrong.push("layout marker differs".to_owned());
    }
    if markers.policy_hash4.as_ref() != Some(&expected.policy_hash) {
        wrong.push("IPv4 policy marker differs".to_owned());
    }
    if markers.policy_hash6.as_ref() != Some(&expected.policy_hash) {
        wrong.push("IPv6 policy marker differs".to_owned());
    }
    if !wrong.is_empty() {
        return Err(OpsError::KernelUnhealthy {
            state: KernelState::Drift,
            detail: format!("after apply: {}", wrong.join("; ")),
        });
    }
    let counts = if with_counts {
        kernel_counts()?
    } else {
        BTreeMap::new()
    };
    Ok(AppliedTable {
        genid,
        listing,
        counts,
    })
}

/// Element counts the kernel reports for the four maps (maps it does not count are left out).
fn kernel_counts() -> Result<BTreeMap<MapName, u32>, OpsError> {
    Ok(netlink::owned_set_counts(&MapName::ALL)?
        .into_iter()
        .filter_map(|(name, found)| found.map(|n| (name, n)))
        .collect())
}

/// Full atomic replace of the owned table.
pub(crate) fn full(
    ctx: &Ctx,
    desired: &Desired,
    steps: &mut Steps<'_>,
) -> Result<NftProof, OpsError> {
    let dataset = steps.run(
        "load_dataset",
        || {
            let dataset = load_active_dataset(&ctx.settings)?;
            if &dataset.sha256 != desired.dataset_sha256() {
                return Err(OpsError::from(DatasetError::InvalidBundle(format!(
                    "active dataset {} differs from its metadata {}",
                    dataset.sha256,
                    desired.dataset_sha256()
                ))));
            }
            Ok(dataset)
        },
        |d| StepDetail::DatasetLoaded {
            countries: d.countries.len(),
            sha256: &d.sha256,
        },
    )?;
    let plan = steps.run(
        "compile",
        || {
            let plan = compile(
                &dataset,
                &desired.view.actions,
                &ctx.settings.protected,
                ctx.settings.accept_log_rate,
            )?;
            if plan.policy_hash() != &desired.policy_hash {
                return Err(OpsError::KernelUnhealthy {
                    state: KernelState::Unknown,
                    detail: "compiled policy hash differs from the desired hash".to_owned(),
                });
            }
            Ok(plan)
        },
        |p| StepDetail::Compiled {
            chains: p.chains().len(),
            elements: p.element_counts(),
            overlap_free: p.overlap_free(),
        },
    )?;
    drop(dataset);
    let script = steps.run(
        "render",
        || render_full(&plan).map_err(OpsError::from),
        |s| StepDetail::Rendered {
            bytes: s.as_str().len(),
        },
    )?;
    apply_script(ctx, &script, steps)?;
    drop(script);
    let expected = desired.expected();
    steps.run(
        "verify",
        || {
            let table = read_back(ctx, &expected, true)?;
            Ok(NftProof {
                at: clock::now_unix_f64(),
                genid: table.genid,
                boot_id: netns::boot_id()?,
                netns_inode: netns::netns_inode()?,
                dataset_sha256: desired.dataset_sha256().clone(),
                policy_hash: desired.policy_hash.clone(),
                fingerprint: table.listing.fingerprint,
                elements: plan
                    .map_digests()
                    .iter()
                    .map(|(name, digest)| (name, digest.clone()))
                    .collect(),
                kernel_counts: table.counts,
                deep_at: None,
                layout: LAYOUT_VERSION,
                overlap_free: plan.overlap_free(),
                accept_log_rate: Some(ctx.settings.accept_log_rate.as_python()),
                protected: NftProof::protected_field(&ctx.settings.protected),
            })
        },
        |p| StepDetail::FullVerified {
            fingerprint: &p.fingerprint,
            genid: p.genid,
            kernel_counts: &p.kernel_counts,
        },
    )
}

/// Result of a policy apply.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum PolicyApplied {
    /// The apply was the only commit since `genid_before`: its proof.
    Verified(Box<NftProof>),
    /// Another commit interleaved; the listing cannot be trusted as the proof.
    Interleaved { before: Option<u32>, after: u32 },
}

/// Rewrite of the policy chains only (valid for an overlap-free proof of the same dataset).
/// `genid_before` is the generation id read before the shallow check that chose this apply.
pub(crate) fn policy(
    ctx: &Ctx,
    desired: &Desired,
    previous: &NftProof,
    genid_before: Option<u32>,
    steps: &mut Steps<'_>,
) -> Result<PolicyApplied, OpsError> {
    let plan = steps.run(
        "compile",
        || {
            compile_policy(
                desired.dataset_sha256(),
                &desired.catalog,
                &desired.view.actions,
                &ctx.settings.protected,
                ctx.settings.accept_log_rate,
            )
            .map_err(OpsError::from)
        },
        |p| StepDetail::PolicyCompiled {
            chains: p.chains().len(),
        },
    )?;
    let script = steps.run(
        "render",
        || render_policy(&plan).map_err(OpsError::from),
        |s| StepDetail::Rendered {
            bytes: s.as_str().len(),
        },
    )?;
    apply_script(ctx, &script, steps)?;
    let expected = desired.expected();
    let proof = steps.run(
        "verify",
        || {
            let table = read_back(ctx, &expected, false)?;
            Ok(NftProof {
                at: clock::now_unix_f64(),
                genid: table.genid,
                policy_hash: desired.policy_hash.clone(),
                fingerprint: table.listing.fingerprint,
                ..previous.clone()
            })
        },
        |p| StepDetail::PolicyVerified {
            fingerprint: &p.fingerprint,
            genid: p.genid,
            genid_before,
            sole_commit: sole_commit(genid_before, p.genid),
        },
    )?;
    Ok(if sole_commit(genid_before, proof.genid) {
        PolicyApplied::Verified(Box::new(proof))
    } else {
        PolicyApplied::Interleaved {
            before: genid_before,
            after: proof.genid,
        }
    })
}
