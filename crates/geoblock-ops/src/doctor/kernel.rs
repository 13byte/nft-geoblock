//! Contract: the doctor kernel section: shallow state against the stored proof (else the
//! desired identity), recorded vs observed fingerprint, generation and counts, proof age,
//! whether the proved table has the desired policy, layout and log settings, the recorded `last_error`, and with `deep` the element dump of the proof's sets, or an error when
//! there is no proof or it is of another table layout (whose digests describe other sets).
//! Inputs: `Ctx`, the proof, the desired state, the recorded last error, `deep`.
//! Outputs: `KernelSection`.
//! Invariants: the deep result is reported only; nothing is recorded (doctor is read-only).
//! Must not: write the kernel or the database.

use geoblock_core::script::LAYOUT_VERSION;
use geoblock_kernel::netlink;
use geoblock_kernel::verify::{self, KernelState};
use geoblock_state::clock;
use geoblock_state::runtime::NftProof;

use super::sections::{DeepSummary, KernelSection};
use crate::ctx::Ctx;
use crate::deep::expected_sets;
use crate::desired::Desired;
use crate::observe::{self, second_of};

fn deep_summary(proof: Option<&NftProof>) -> DeepSummary {
    let Some(proof) = proof else {
        return DeepSummary {
            error: Some("no proof of an apply to compare the sets with".to_owned()),
            ..DeepSummary::default()
        };
    };
    if proof.layout != LAYOUT_VERSION {
        return DeepSummary {
            error: Some(format!(
                "the recorded table has layout {}, this version's is {LAYOUT_VERSION}: its sets \
                 are not compared, and the next reconcile replaces it",
                proof.layout
            )),
            ..DeepSummary::default()
        };
    }
    match verify::deep(&expected_sets(proof)) {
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
        settings_match_desired: proof
            .map(|p| p.layout == LAYOUT_VERSION && p.logging == ctx.settings.logging.identity()),
        last_error,
        deep: deep.then(|| deep_summary(proof)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::rate::LogSettings;
    use geoblock_core::script::LAYOUT_VERSION;
    use geoblock_kernel::verify::KernelState;
    use geoblock_state::runtime::NftProof;

    use super::{DeepSummary, deep_summary};
    use crate::doctor::{DoctorReport, problems};

    /// A proof without sets: its dump succeeds without reading the kernel.
    fn proof(layout: u32) -> NftProof {
        let sha = Sha256Hex::parse(&"a".repeat(64)).unwrap();
        NftProof {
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
            layout,
            logging: LogSettings::default().identity(),
            protected: None,
        }
    }

    fn kernel_problems(deep: DeepSummary) -> Vec<String> {
        let mut report = DoctorReport::default();
        report.kernel.state = KernelState::Healthy;
        report.kernel.deep = Some(deep);
        problems::derive(&report)
            .into_iter()
            .map(|problem| problem.code)
            .filter(|code| code.starts_with("kernel_"))
            .collect()
    }

    #[test]
    fn sets_of_another_layout_are_not_compared() {
        let current = deep_summary(Some(&proof(LAYOUT_VERSION)));
        assert_eq!((current.matches, &current.error), (Some(true), &None));
        assert!(kernel_problems(current).is_empty());

        // What 4.2.0 recorded.
        let old = deep_summary(Some(&proof(2)));
        assert_eq!(old.matches, None);
        let error = old.error.as_deref().unwrap_or_default();
        assert!(error.contains("layout 2"), "{error}");
        assert!(error.contains("next reconcile"), "{error}");
        assert_eq!(kernel_problems(old), ["kernel_deep_unavailable"]);
    }
}
