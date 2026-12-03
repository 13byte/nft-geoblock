//! Contract: read-only kernel observations shared by status, doctor and boot.
//! Inputs: `Ctx`, the stored proof, the desired identity (both optional).
//! Outputs: a `ShallowStatus`; the policy hash both family markers agree on; whole seconds of
//! a Python float timestamp.
//! Invariants: with a proof the check uses the proof's dataset, policy, fingerprint and element
//! counts (the exact table that was verified); without one it compares the markers with the
//! desired identity only, and matching markers are `unknown`, never `healthy` (markers do not
//! prove the elements or the rules: a table found to differ by a deep check keeps its markers);
//! without either, presence alone decides (`unattached`, `rescue` or `unknown`). Never fails:
//! an unreadable kernel is `unknown`.
//! Must not: write the kernel or the database.

use std::collections::BTreeMap;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_kernel::nft::{self, Markers};
use geoblock_kernel::verify::{self, Expected, KernelState, ShallowStatus};
use geoblock_state::runtime::NftProof;

use crate::ctx::Ctx;

fn bare(state: KernelState, detail: String, markers: Markers) -> ShallowStatus {
    ShallowStatus {
        state,
        detail,
        fingerprint: None,
        markers,
        counts: BTreeMap::new(),
    }
}

/// Shallow check against the proof, else against the desired identity, else presence only.
pub(crate) fn shallow(
    ctx: &Ctx,
    proof: Option<&NftProof>,
    desired: Option<&Expected>,
) -> ShallowStatus {
    if let Some(proof) = proof {
        let expected = Expected {
            dataset_sha256: proof.dataset_sha256.clone(),
            policy_hash: proof.policy_hash.clone(),
            layout: proof.layout,
        };
        return verify::shallow(
            &ctx.programs,
            &expected,
            Some(&proof.fingerprint),
            Some(&proof.kernel_counts),
        );
    }
    if let Some(expected) = desired {
        return unproven(verify::shallow(&ctx.programs, expected, None, None));
    }
    match nft::list_owned(&ctx.programs) {
        Ok(None) => bare(
            KernelState::Unattached,
            "the owned table is absent".to_owned(),
            Markers::default(),
        ),
        Ok(Some(listing)) => {
            let markers = nft::markers(&listing.text);
            let mut status = if markers.rescue {
                bare(
                    KernelState::Rescue,
                    "rescue table is active".to_owned(),
                    markers,
                )
            } else {
                bare(
                    KernelState::Unknown,
                    "no recorded or desired state to compare with".to_owned(),
                    markers,
                )
            };
            status.fingerprint = Some(listing.fingerprint);
            status
        }
        Err(error) => bare(KernelState::Unknown, error.to_string(), Markers::default()),
    }
}

/// A marker-only observation: matching markers without a proof are `unknown`.
fn unproven(mut status: ShallowStatus) -> ShallowStatus {
    if status.state == KernelState::Healthy {
        status.state = KernelState::Unknown;
        status.detail = "the table carries the desired markers, but no verified apply is \
                         recorded (run nft-geoblock reconcile)"
            .to_owned();
    }
    status
}

/// The policy hash both family markers carry, if they agree.
pub(crate) fn marker_policy(markers: &Markers) -> Option<Sha256Hex> {
    match (&markers.policy_hash4, &markers.policy_hash6) {
        (Some(a), Some(b)) if a == b => Some(a.clone()),
        _ => None,
    }
}

/// Whole UTC second of a Python `time.time()` value (`None` outside the calendar).
pub(crate) fn second_of(value: f64) -> Option<UtcSecond> {
    if !value.is_finite() {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a float-to-int cast saturates; UtcSecond::from_unix refuses what is out of range"
    )]
    let whole = value.floor() as i64;
    UtcSecond::from_unix(whole).ok()
}

#[cfg(test)]
mod tests {
    use geoblock_kernel::nft::Markers;
    use geoblock_kernel::verify::KernelState;

    use super::{bare, second_of, unproven};

    #[test]
    fn matching_markers_without_a_proof_are_never_healthy() {
        let markers = Markers::default;
        let status = unproven(bare(KernelState::Healthy, "ok".to_owned(), markers()));
        assert_eq!(status.state, KernelState::Unknown);
        assert!(
            status.detail.contains("no verified apply"),
            "{}",
            status.detail
        );
        for state in [
            KernelState::Drift,
            KernelState::Rescue,
            KernelState::Unattached,
        ] {
            let kept = unproven(bare(state, "d".to_owned(), markers()));
            assert_eq!((kept.state, kept.detail.as_str()), (state, "d"));
        }
    }

    #[test]
    fn python_floats_become_whole_seconds() {
        assert_eq!(
            second_of(1_764_633_600.9).map(|s| s.unix()),
            Some(1_764_633_600)
        );
        assert_eq!(second_of(-0.5).map(|s| s.unix()), Some(-1));
        assert_eq!(second_of(f64::NAN), None);
        assert_eq!(second_of(1e30), None);
    }
}
