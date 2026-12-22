//! Contract: the reconcile tier decision as two pure functions (verification tiers quick, shallow, deep).
//! Inputs: the stored `NftProof` (optional), the `Expected` table identity, the desired log
//! settings and the configured protected countries, the observed boot id, netns inode and
//! generation id, `force_full`; after a shallow check its state.
//! Outputs: `Plan` (`TrustQuick`, `Shallow`, `Full(reason)`) and `Repair` (`None`,
//! `RefreshGenid`, `FullApply`).
//! Invariants: a proof describes the desired table only if layout, boot id, netns inode,
//! dataset, protected countries, log settings and policy hash match (a proof without recorded
//! protected countries describes the default set); anything else is a full apply, the only
//! transaction there is: the policy decides which ranges are in the sets, so no change can be
//! applied by rewriting chains. With a matching proof, quick = same generation id; otherwise
//! the kernel is checked shallowly against the proof's fingerprint and counts, and a healthy
//! table only refreshes the generation id.
//! Must not: do I/O.

use geoblock_core::country::ProtectedCountries;
use geoblock_core::rate::LogSettings;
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
    Logging,
    Policy,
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
            Self::Logging => "log settings changed",
            Self::Policy => "policy changed",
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
    FullApply,
}

/// First decision, before touching the kernel beyond the generation id.
pub(crate) fn plan(
    proof: Option<&NftProof>,
    expected: &Expected,
    logging: LogSettings,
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
    if proof.logging != logging.identity() {
        return Plan::Full(FullReason::Logging);
    }
    if proof.policy_hash != expected.policy_hash {
        return Plan::Full(FullReason::Policy);
    }
    if observed.genid == Some(proof.genid) {
        Plan::TrustQuick
    } else {
        Plan::Shallow
    }
}

/// Second decision, after a shallow check of the kernel against the proof.
pub(crate) fn after_shallow(state: KernelState) -> Repair {
    match state {
        KernelState::Healthy => Repair::RefreshGenid,
        KernelState::Drift
        | KernelState::Unattached
        | KernelState::Rescue
        | KernelState::Unknown => Repair::FullApply,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::country::{CountryCode, ProtectedCountries};
    use geoblock_core::rate::{LogRate, LogSettings};
    use geoblock_core::script::LAYOUT_VERSION;
    use geoblock_kernel::verify::KernelState;
    use geoblock_state::runtime::NftProof;

    use geoblock_kernel::verify::Expected;

    use super::{FullReason, Observed, Plan, Repair, after_shallow, plan};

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
            layout: LAYOUT_VERSION,
            logging: LogSettings::default().identity(),
            protected: None,
        }
    }

    fn want() -> Expected {
        Expected {
            policy_hash: sha('a'),
            dataset_sha256: sha('d'),
            layout: LAYOUT_VERSION,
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
        let want = want();
        let logging = LogSettings::default();
        let proof = proof();
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &seen(7), false),
            Plan::TrustQuick
        );
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &seen(7), true),
            Plan::Full(FullReason::Forced)
        );
        assert_eq!(
            plan(None, &want, logging, &kr(), &seen(7), false),
            Plan::Full(FullReason::NoProof)
        );
        // Generation moved: shallow.
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &seen(8), false),
            Plan::Shallow
        );
        // Unreadable generation: shallow, never quick.
        let unread = Observed {
            genid: None,
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &unread, false),
            Plan::Shallow
        );
        // Another policy: the sets differ, whatever the generation.
        let other = Expected {
            policy_hash: sha('b'),
            ..want.clone()
        };
        for genid in [7, 8] {
            assert_eq!(
                plan(Some(&proof), &other, logging, &kr(), &seen(genid), false),
                Plan::Full(FullReason::Policy)
            );
        }
        let layout = Expected {
            layout: LAYOUT_VERSION + 1,
            ..want.clone()
        };
        assert_eq!(
            plan(Some(&proof), &layout, logging, &kr(), &seen(7), false),
            Plan::Full(FullReason::Layout)
        );
        let boot = Observed {
            boot_id: Some("x".to_owned()),
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &boot, false),
            Plan::Full(FullReason::Boot)
        );
        let no_boot = Observed {
            boot_id: None,
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &no_boot, false),
            Plan::Full(FullReason::Boot)
        );
        let netns = Observed {
            netns_inode: Some(1),
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &netns, false),
            Plan::Full(FullReason::Netns)
        );
        let no_netns = Observed {
            netns_inode: None,
            ..seen(7)
        };
        assert_eq!(
            plan(Some(&proof), &want, logging, &kr(), &no_netns, false),
            Plan::Full(FullReason::Netns)
        );
        let dataset = Expected {
            dataset_sha256: sha('b'),
            ..want.clone()
        };
        assert_eq!(
            plan(Some(&proof), &dataset, logging, &kr(), &seen(7), false),
            Plan::Full(FullReason::Dataset)
        );
    }

    #[test]
    fn every_log_setting_is_part_of_the_table() {
        let want = want();
        let proof = proof();
        for changed in [
            LogSettings {
                group: 7,
                ..LogSettings::default()
            },
            LogSettings {
                accept_rate: LogRate::parse("1/min").ok(),
                ..LogSettings::default()
            },
            LogSettings {
                drop_rate: LogRate::parse("30/min").ok(),
                ..LogSettings::default()
            },
            LogSettings {
                drop_rate: None,
                ..LogSettings::default()
            },
        ] {
            assert_eq!(
                plan(Some(&proof), &want, changed, &kr(), &seen(7), false),
                Plan::Full(FullReason::Logging),
                "{changed:?}"
            );
            let recorded = NftProof {
                logging: changed.identity(),
                ..proof.clone()
            };
            assert_eq!(
                plan(Some(&recorded), &want, changed, &kr(), &seen(7), false),
                Plan::TrustQuick
            );
        }
    }

    /// 4.2.0 and older rendered a limited drop log with a burst of 10 and recorded no burst:
    /// the first reconcile after the upgrade replaces such a table although its rate is the
    /// same, and leaves one without a drop limit alone.
    #[test]
    fn a_drop_limit_recorded_without_its_burst_is_replaced() {
        let planned = |recorded: &str, drop_rate: Option<LogRate>| {
            let proof = NftProof {
                logging: recorded.to_owned(),
                ..proof()
            };
            let logging = LogSettings {
                drop_rate,
                ..LogSettings::default()
            };
            plan(Some(&proof), &want(), logging, &kr(), &seen(7), false)
        };
        assert_eq!(
            planned(
                "group=4237 accept=unlimited drop=30/min",
                LogRate::parse("30/min").ok()
            ),
            Plan::Full(FullReason::Logging)
        );
        assert_eq!(
            planned("group=4237 accept=unlimited drop=unlimited", None),
            Plan::TrustQuick
        );
    }

    /// 4.0 to 4.2.0 stored a proof of layout 2, which still parses: the first reconcile after
    /// the upgrade replaces the table although nothing else changed and the generation is the
    /// recorded one. A release that goes back sees the same of a layout it does not know.
    #[test]
    fn a_proof_of_layout_2_is_replaced() {
        let mut value = serde_json::to_value(proof()).unwrap();
        value["layout"] = 2.into();
        let digest = serde_json::json!({"count": 1, "sha256": "e".repeat(64)});
        value["elements"] = serde_json::json!({
            "always4": digest, "always6": digest, "src4": digest, "src6": digest
        });
        value["kernel_counts"] =
            serde_json::json!({"always4": 1, "always6": 1, "src4": 1, "src6": 1});
        let old: NftProof = serde_json::from_value(value).unwrap();
        assert_eq!(old.elements.len(), 4);
        let logging = LogSettings::default();
        let decided = plan(Some(&old), &want(), logging, &kr(), &seen(7), false);
        assert_eq!(decided, Plan::Full(FullReason::Layout));
        assert_eq!(FullReason::Layout.text(), "table layout changed");
        let newer = NftProof {
            layout: LAYOUT_VERSION,
            ..old
        };
        let current = Expected {
            layout: 2,
            ..want()
        };
        assert_eq!(
            plan(Some(&newer), &current, logging, &kr(), &seen(7), false),
            Plan::Full(FullReason::Layout)
        );
    }

    /// The proof 3.0 stored (layout 1) has other keys: it does not parse, so the first
    /// reconcile after the upgrade sees no proof and replaces the table.
    #[test]
    fn a_proof_of_layout_1_reads_as_no_proof() {
        let mut value = serde_json::to_value(proof()).unwrap();
        let old = value.as_object_mut().unwrap();
        old.remove("logging");
        old.insert("layout".to_owned(), 1.into());
        old.insert("overlap_free".to_owned(), true.into());
        old.insert("accept_log_rate".to_owned(), "1/min".into());
        assert!(serde_json::from_value::<NftProof>(value).is_err());
        assert_eq!(
            plan(
                None,
                &want(),
                LogSettings::default(),
                &kr(),
                &seen(7),
                false
            ),
            Plan::Full(FullReason::NoProof)
        );
    }

    #[test]
    fn another_protected_set_needs_a_full_apply() {
        let want = want();
        let logging = LogSettings::default();
        let us = ProtectedCountries::new(CountryCode::from_canonical("US")).unwrap();
        // A proof from before the set was recorded describes the default set.
        assert_eq!(
            plan(Some(&proof()), &want, logging, &us, &seen(7), false),
            Plan::Full(FullReason::Protected)
        );
        let recorded = NftProof {
            protected: NftProof::protected_field(&us),
            ..proof()
        };
        assert_eq!(
            plan(Some(&recorded), &want, logging, &us, &seen(7), false),
            Plan::TrustQuick
        );
        assert_eq!(
            plan(Some(&recorded), &want, logging, &kr(), &seen(8), false),
            Plan::Full(FullReason::Protected)
        );
    }

    #[test]
    fn after_shallow_covers_every_state() {
        assert_eq!(after_shallow(KernelState::Healthy), Repair::RefreshGenid);
        for state in [
            KernelState::Drift,
            KernelState::Unattached,
            KernelState::Rescue,
            KernelState::Unknown,
        ] {
            assert_eq!(after_shallow(state), Repair::FullApply);
        }
    }
}
