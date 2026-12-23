//! Contract: the one nft transaction of a reconcile: the full replace, followed by
//! the post-apply proof.
//! Inputs: `Ctx`, a bound `Desired`, a step recorder.
//! Outputs: the new `NftProof` (not yet stored; the caller records it with the runtime keys).
//! Steps (one oplog event each): `load_dataset` (`source` says from what: the country index
//! file, or the ranges when the file cannot be used, see `crate::source`), `index` (only after
//! the ranges were loaded), `compile`, `render` (the plan encoded as one netlink message),
//! `nft_apply` (that message sent to the kernel; `bytes` of both is its size), `verify`.
//! Invariants: the generation id is read AFTER the apply and BEFORE the listing, and again
//! after the listing and the element counts; the proof is built only when both reads are equal
//! (nothing committed while its listing and counts were read), else the read-back is repeated
//! once and then fails with `kernel_unhealthy` without a proof, so the next run verifies again;
//! a later change can only make the proof look stale, never fresh. The listing must carry the
//! desired dataset, layout and policy markers in both families and no rescue marker; the
//! proof records the log settings the table was rendered with and the protected countries it
//! was compiled for; a refused replace leaves the previous table (the message is one kernel
//! transaction); every failure returns the error. Each stage frees what the next one does not
//! need: the source before the encoding, the plan before the message is sent (the digests of
//! its sets are kept for the proof), the message before the read-back. The `index` step makes
//! sure the active bundle has its country index file (the next apply and the log daemon read it); it never fails the
//! apply: without the file the next apply loads the ranges again and the daemon builds the
//! index itself.
//! Must not: write the database; change the kernel in another way than `nft::replace`.

use std::collections::BTreeMap;

use geoblock_core::compile::plan::SetName;
use geoblock_core::script::{LAYOUT_VERSION, ScriptKind};
use geoblock_dataset::ensure_active_index_from;
use geoblock_kernel::netlink::TableBatch;
use geoblock_kernel::nft::{self, OwnedListing};
use geoblock_kernel::verify::{Expected, KernelState};
use geoblock_kernel::{netlink, netns};
use geoblock_state::clock;
use geoblock_state::runtime::NftProof;

use crate::ctx::Ctx;
use crate::desired::{Desired, count};
use crate::error::OpsError;
use crate::report::Steps;
use crate::source::{OpenIndex, TableSource};
use crate::steplog::StepDetail;

/// Read-backs after an apply before giving up on a generation that keeps moving.
const READ_BACK_ATTEMPTS: u32 = 2;

/// What the kernel showed right after an apply, all under one generation id.
struct AppliedTable {
    genid: u32,
    listing: OwnedListing,
    counts: BTreeMap<SetName, u32>,
}

/// Generation id, the listing (its markers must describe `expected`), the set counts, then
/// the generation id again, which must not have moved (see the contract).
fn read_back(ctx: &Ctx, expected: &Expected) -> Result<AppliedTable, OpsError> {
    let mut moved = Vec::new();
    for _ in 0..READ_BACK_ATTEMPTS {
        let table = read_once(ctx, expected)?;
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

fn read_once(ctx: &Ctx, expected: &Expected) -> Result<AppliedTable, OpsError> {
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
    Ok(AppliedTable {
        genid,
        listing,
        counts: kernel_counts()?,
    })
}

/// Element counts the kernel reports for the sets of the plan (those it does not count are left out).
fn kernel_counts() -> Result<BTreeMap<SetName, u32>, OpsError> {
    Ok(netlink::owned_set_counts(&SetName::ALL)?
        .into_iter()
        .filter_map(|(name, found)| found.map(|n| (name, n)))
        .collect())
}

/// Full atomic replace of the owned table.
pub(crate) fn full(
    ctx: &Ctx,
    desired: &Desired,
    index: Option<OpenIndex>,
    steps: &mut Steps<'_>,
) -> Result<NftProof, OpsError> {
    let source = steps.run(
        "load_dataset",
        || TableSource::load(&ctx.settings, desired, index),
        |s| StepDetail::DatasetLoaded {
            countries: s.countries(),
            sha256: s.dataset_sha256(),
            source: s.name(),
        },
    )?;
    if let TableSource::Ranges(dataset) = &source {
        // Best effort: a missing index only costs the next apply and the log daemon time.
        let _ = steps.run(
            "index",
            || ensure_active_index_from(&ctx.settings, dataset).map_err(OpsError::from),
            |written| StepDetail::IndexEnsured { written: *written },
        );
    }
    let plan = steps.run(
        "compile",
        || source.compile(&ctx.settings, desired),
        |p| StepDetail::Compiled {
            chains: p.chains().len(),
            elements: p.element_counts(),
        },
    )?;
    drop(source);
    let (batch, elements) = steps.run(
        "render",
        move || {
            let digests = plan.set_digests();
            let elements: BTreeMap<_, _> = digests.iter().map(|(n, d)| (n, d.clone())).collect();
            Ok((TableBatch::new(&plan)?, elements))
        },
        |(batch, _)| StepDetail::Rendered {
            bytes: batch.size(),
        },
    )?;
    let bytes = count(batch.size());
    steps.run(
        "nft_apply",
        || nft::replace(&ctx.programs, batch).map_err(OpsError::from),
        |()| StepDetail::Applied {
            bytes,
            kind: ScriptKind::Full.as_str(),
        },
    )?;
    let expected = desired.expected();
    steps.run(
        "verify",
        || {
            let table = read_back(ctx, &expected)?;
            Ok(NftProof {
                at: clock::now_unix_f64(),
                genid: table.genid,
                boot_id: netns::boot_id()?,
                netns_inode: netns::netns_inode()?,
                dataset_sha256: desired.dataset_sha256().clone(),
                policy_hash: desired.policy_hash.clone(),
                fingerprint: table.listing.fingerprint,
                elements,
                kernel_counts: table.counts,
                deep_at: None,
                layout: LAYOUT_VERSION,
                logging: ctx.settings.logging.identity(),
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
