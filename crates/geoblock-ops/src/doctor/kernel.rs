//! Contract: the doctor kernel section: shallow state against the stored proof (else the
//! desired identity), recorded vs observed fingerprint, generation and counts, proof age, the
//! recorded `last_error`, and with `deep` the element dump of the proof's maps.
//! Inputs: `Ctx`, the proof, the desired state, the recorded last error, `deep`.
//! Outputs: `KernelSection`.
//! Invariants: the deep result is reported only; nothing is recorded (doctor is read-only).
//! Must not: write the kernel or the database.

use geoblock_kernel::netlink;
use geoblock_kernel::verify::{self, KernelState};
use geoblock_state::clock;
use geoblock_state::runtime::NftProof;

use super::sections::{DeepSummary, KernelSection};
use crate::ctx::Ctx;
use crate::deep::expected_maps;
use crate::desired::Desired;
use crate::observe::{self, second_of};

fn deep_summary(proof: Option<&NftProof>) -> DeepSummary {
    let Some(proof) = proof else {
        return DeepSummary {
            error: Some("no proof of an apply to compare the maps with".to_owned()),
            ..DeepSummary::default()
        };
    };
    match verify::deep(&expected_maps(proof)) {
        Ok(found) => DeepSummary {
            matches: Some(found.matches),
            mismatched: found.mismatched,
            duration_ms: found.duration_ms,
            error: None,
        },
        Err(error) => DeepSummary {
            error: Some(error.to_string()),
            ..DeepSummary::default()
        },
    }
}

pub(super) fn kernel(
    ctx: &Ctx,
    proof: Option<&NftProof>,
    desired: Option<&Desired>,
    last_error: Option<String>,
    deep: bool,
) -> KernelSection {
    let expected = desired.map(Desired::expected);
    let status = observe::shallow(ctx, proof, expected.as_ref());
    let genid_observed = netlink::genid().ok();
    let now = clock::now_unix_f64();
    KernelSection {
        ok: status.state == KernelState::Healthy,
        error: None,
        state: status.state,
        detail: status.detail,
        markers: Some(status.markers),
        fingerprint_recorded: proof.map(|p| p.fingerprint.clone()),
        fingerprint_observed: status.fingerprint,
        genid_recorded: proof.map(|p| p.genid),
        genid_observed,
        counts_recorded: proof.map(|p| p.kernel_counts.clone()).unwrap_or_default(),
        counts_observed: status.counts,
        proof_at: proof.and_then(|p| second_of(p.at)),
        proof_age_seconds: proof.map(|p| now - p.at),
        deep_at: proof.and_then(|p| p.deep_at).and_then(second_of),
        policy_matches_desired: proof.zip(desired).map(|(p, d)| {
            p.policy_hash == d.policy_hash && &p.dataset_sha256 == d.dataset_sha256()
        }),
        last_error,
        deep: deep.then(|| deep_summary(proof)),
    }
}
