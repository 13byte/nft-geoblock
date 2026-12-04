//! Contract: the reconcile tier decision as two pure functions (PLAN section 2.5).
//! Inputs: the stored `NftProof` (optional), the `Expected` table identity, the desired
//! accept-log rate and the configured protected countries, the observed boot id, netns inode and generation id, `force_full`; after a shallow check its
//! state, whether the proof's policy hash equals the desired one and `overlap_free`.
//! Outputs: `Plan` (`TrustQuick`, `Shallow`, `Full(reason)`) and `Repair` (`None`,
//! `RefreshGenid`, `PolicyApply`, `FullApply`); `sole_commit` (was a policy apply the only
//! commit since the generation id read before the shallow check).
//! Invariants: a proof is usable only if layout, boot id, netns inode, dataset, protected
//! countries and accept-log rate match (a proof without a recorded rate does not match; one
//! without recorded protected countries describes the default set): the protected countries
//! decide which ranges are in which map, which a policy apply never rewrites;
//! quick = usable AND same genid AND same policy hash; otherwise a usable proof is checked
//! shallowly against ITS OWN policy hash, fingerprint and counts; healthy + same policy hash
//! refreshes the genid, healthy + different policy hash is a policy apply only for an
//! overlap-free proof; anything else is a full apply; a policy apply is trusted only when the
//! generation id after it is exactly one more than the one read before the shallow check
//! (otherwise another commit interleaved and the caller applies in full).
//! Must not: do I/O.

use geoblock_core::country::ProtectedCountries;
use geoblock_core::rate::AcceptLogRate;
use geoblock_kernel::verify::{Expected, KernelState};
use geoblock_state::runtime::NftProof;

/// What the kernel identity looks like now (`None` = unreadable).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub(crate) struct Observed {
    pub boot_id: Option<String>,
    pub netns_inode: Option<u64>,
    pub genid: Option<u32>,
}

/// Why no tier can be trusted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FullReason {
    Forced,
    NoProof,
    Layout,
    Boot,
    Netns,
    Dataset,
    Protected,
    AcceptLogRate,
}

impl FullReason {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::Forced => "full apply requested",
            Self::NoProof => "no proof of a previous apply",
            Self::Layout => "table layout changed",
            Self::Boot => "the system rebooted since the last apply",
            Self::Netns => "network namespace changed since the last apply",
            Self::Dataset => "dataset changed",
            Self::Protected => "protected countries changed",
            Self::AcceptLogRate => "accept-log rate changed",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Plan {
    TrustQuick,
    Shallow,
    Full(FullReason),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Repair {
    None,
    RefreshGenid,
    PolicyApply,
    FullApply,
}

/// First decision, before touching the kernel beyond the generation id.
pub(crate) fn plan(
    proof: Option<&NftProof>,
    expected: &Expected,
    accept_log_rate: AcceptLogRate,
    protected: &ProtectedCountries,
    observed: &Observed,
    force_full: bool,
) -> Plan {
    if force_full {
        return Plan::Full(FullReason::Forced);
    }
    let Some(proof) = proof else {
        return Plan::Full(FullReason::NoProof);
    };
    if proof.layout != expected.layout {
        return Plan::Full(FullReason::Layout);
    }
    if observed.boot_id.as_deref() != Some(proof.boot_id.as_str()) {
        return Plan::Full(FullReason::Boot);
    }
    if observed.netns_inode != Some(proof.netns_inode) {
        return Plan::Full(FullReason::Netns);
    }
    if proof.dataset_sha256 != expected.dataset_sha256 {
        return Plan::Full(FullReason::Dataset);
    }
    if !proof.protects(protected) {
        return Plan::Full(FullReason::Protected);
    }
    let proof_rate = proof
        .accept_log_rate
        .as_deref()
        .and_then(|text| AcceptLogRate::parse(text).ok());
    if proof_rate != Some(accept_log_rate) {
        return Plan::Full(FullReason::AcceptLogRate);
    }
    if observed.genid == Some(proof.genid) && proof.policy_hash == expected.policy_hash {
        Plan::TrustQuick
    } else {
        Plan::Shallow
    }
}

/// Second decision, after a shallow check of the kernel against the proof.
pub(crate) fn after_shallow(state: KernelState, same_policy: bool, overlap_free: bool) -> Repair {
    match (state, same_policy) {
        (KernelState::Healthy, true) => Repair::RefreshGenid,
        (KernelState::Healthy, false) if overlap_free => Repair::PolicyApply,
        _ => Repair::FullApply,
    }
}

/// Whether the policy apply was the only commit between the generation id read before the
/// shallow check (`before`) and the one read after the apply (`after`).
pub(crate) fn sole_commit(before: Option<u32>, after: u32) -> bool {
    before.and_then(|genid| genid.checked_add(1)) == Some(after)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::country::{CountryCode, ProtectedCountries};
    use geoblock_core::rate::AcceptLogRate;
    use geoblock_kernel::verify::KernelState;
    use geoblock_state::runtime::NftProof;

    use geoblock_kernel::verify::Expected;

    use super::{FullReason, Observed, Plan, Repair, after_shallow, plan, sole_commit};

    fn sha(c: char) -> Sha256Hex {
        Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn proof() -> NftProof {
        NftProof {
            at: 1.0,
            genid: 7,
            boot_id: "b".to_owned(),
            netns_inode: 99,
            dataset_sha256: sha('d'),
            policy_hash: sha('a'),
            fingerprint: sha('f'),
            elements: BTreeMap::new(),
            kernel_counts: BTreeMap::new(),
            deep_at: None,
            layout: 1,
            overlap_free: true,
            accept_log_rate: Some("1/min".to_owned()),
            protected: None,
        }
    }

    fn kr() -> ProtectedCountries {
        ProtectedCountries::default()
    }

    fn seen(genid: u32) -> Observed {
        Observed {
            boot_id: Some("b".to_owned()),
            netns_inode: Some(99),
            genid: Some(genid),
        }
    }

    #[test]
    fn plan_covers_every_branch() {
        let want = Expected {
            policy_hash: sha('a'),
            dataset_sha256: sha('d'),
            layout: 1,
        };
        let rate = AcceptLogRate::DEFAULT;
        let proof = proof();
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &seen(7), false),
            Plan::TrustQuick
        );
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &seen(7), true),
            Plan::Full(FullReason::Forced)
        );
        assert_eq!(
            plan(None, &want, rate, &kr(), &seen(7), false),
            Plan::Full(FullReason::NoProof)
        );
        // Generation moved: shallow.
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &seen(8), false),
            Plan::Shallow
        );
        // Unreadable generation: shallow, never quick.
        let unread = Observed {
            genid: None,
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &unread, false),
            Plan::Shallow
        );
        // Same generation, other policy: shallow (against the proof's policy).
        let other = Expected {
            policy_hash: sha('b'),
            ..want.clone()
        };
        assert_eq!(
            plan(Some(&proof), &other, rate, &kr(), &seen(7), false),
            Plan::Shallow
        );
        let layout = Expected {
            layout: 2,
            ..want.clone()
        };
        assert_eq!(
            plan(Some(&proof), &layout, rate, &kr(), &seen(7), false),
            Plan::Full(FullReason::Layout)
        );
        let boot = Observed {
            boot_id: Some("x".to_owned()),
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &boot, false),
            Plan::Full(FullReason::Boot)
        );
        let no_boot = Observed {
            boot_id: None,
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &no_boot, false),
            Plan::Full(FullReason::Boot)
        );
        let netns = Observed {
            netns_inode: Some(1),
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &netns, false),
            Plan::Full(FullReason::Netns)
        );
        let no_netns = Observed {
            netns_inode: None,
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, rate, &kr(), &no_netns, false),
            Plan::Full(FullReason::Netns)
        );
        let dataset = Expected {
            dataset_sha256: sha('b'),
            ..want.clone()
        };
        assert_eq!(
            plan(Some(&proof), &dataset, rate, &kr(), &seen(7), false),
            Plan::Full(FullReason::Dataset)
        );
        let hourly = AcceptLogRate::parse("1/hour").unwrap();
        assert_eq!(
            plan(Some(&proof), &want, hourly, &kr(), &seen(7), false),
            Plan::Full(FullReason::AcceptLogRate)
        );
    }

    #[test]
    fn a_proof_without_a_recorded_rate_reads_back_and_forces_one_full_apply() {
        let want = Expected {
            policy_hash: sha('a'),
            dataset_sha256: sha('d'),
            layout: 1,
        };
        let rate = AcceptLogRate::DEFAULT;
        let mut value = serde_json::to_value(proof()).unwrap();
        assert_eq!(value["accept_log_rate"], "1/min");
        let old = value.as_object_mut().unwrap();
        old.remove("accept_log_rate");
        let old: NftProof = serde_json::from_value(value).unwrap();
        assert_eq!(old.accept_log_rate, None);
        assert_eq!(
            plan(Some(&old), &want, rate, &kr(), &seen(7), false),
            Plan::Full(FullReason::AcceptLogRate)
        );
        let recorded = proof();
        assert_eq!(
            plan(Some(&recorded), &want, rate, &kr(), &seen(7), false),
            Plan::TrustQuick
        );
    }

    #[test]
    fn another_protected_set_needs_a_full_apply() {
        let want = Expected {
            policy_hash: sha('a'),
            dataset_sha256: sha('d'),
            layout: 1,
        };
        let rate = AcceptLogRate::DEFAULT;
        let us = ProtectedCountries::new(CountryCode::from_canonical("US")).unwrap();
        // A proof from before the set was recorded describes the default set.
        assert_eq!(
            plan(Some(&proof()), &want, rate, &us, &seen(7), false),
            Plan::Full(FullReason::Protected)
        );
        let recorded = NftProof {
            protected: NftProof::protected_field(&us),
            ..proof()
        };
        assert_eq!(
            plan(Some(&recorded), &want, rate, &us, &seen(7), false),
            Plan::TrustQuick
        );
        // Also when only the policy hash would differ: the maps must be rebuilt, which a
        // policy apply cannot do.
        assert_eq!(
            plan(Some(&recorded), &want, rate, &kr(), &seen(8), false),
            Plan::Full(FullReason::Protected)
        );
    }

    #[test]
    fn a_policy_apply_is_trusted_only_as_the_single_next_commit() {
        assert!(sole_commit(Some(7), 8));
        assert!(!sole_commit(Some(7), 9), "a foreign commit interleaved");
        assert!(!sole_commit(Some(7), 7));
        assert!(!sole_commit(None, 8), "unread generation");
        assert!(!sole_commit(Some(u32::MAX), 0));
    }

    #[test]
    fn after_shallow_covers_every_state() {
        assert_eq!(
            after_shallow(KernelState::Healthy, true, true),
            Repair::RefreshGenid
        );
        assert_eq!(
            after_shallow(KernelState::Healthy, true, false),
            Repair::RefreshGenid
        );
        assert_eq!(
            after_shallow(KernelState::Healthy, false, true),
            Repair::PolicyApply
        );
        assert_eq!(
            after_shallow(KernelState::Healthy, false, false),
            Repair::FullApply
        );
        for state in [
            KernelState::Drift,
            KernelState::Unattached,
            KernelState::Rescue,
            KernelState::Unknown,
        ] {
            for same in [true, false] {
                for overlap_free in [true, false] {
                    assert_eq!(after_shallow(state, same, overlap_free), Repair::FullApply);
                }
            }
        }
    }
}
