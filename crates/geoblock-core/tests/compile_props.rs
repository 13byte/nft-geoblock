//! Contract: property tests of the compiler against the reference model (PLAN 6):
//! `common::lookup` of the compiled plan equals `verdict::decide` (verdict, log token, matched
//! class) for random small datasets (overlapping and overlap-free, both families, ranges at
//! `0`, at all-ones and inside static networks, KR always present in both families), random
//! rules (both shapes, including
//! attempts to block a protected country), random protected sets (`KR` alone, or any dual-stack
//! countries of the dataset, with or without `KR`) and packets at range boundaries;
//! `compile_policy` chains equal `compile` chains for overlap-free datasets; every protected
//! country is always accepted; every plan renders.
//! The only tolerated difference: an established/related packet from a protected country is
//! decided by the oracle's protected-country rule but by the kernel's established rule (same
//! verdict, no log in both; see `model_table.rs`).
//! Inputs: generated cases. Outputs: test failures with the shrunk case.
//! Must not: share logic with the code under test beyond public types.

mod common;

use std::collections::BTreeMap;

use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::sha256_hex;
use geoblock_core::compile::intervals::MapTarget;
use geoblock_core::compile::plan::{compile, compile_policy};
use geoblock_core::compile::render::{render_full, render_policy};
use geoblock_core::country::{CountryCode, KR, ProtectedCountries};
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Addr, Range4, Range6};
use geoblock_core::policy::shape::policy_shape;
use geoblock_core::rate::AcceptLogRate;
use geoblock_core::statics::{static_ranges4, static_ranges6};
use geoblock_core::verdict::{CtState, Decision, Matched, Packet, decide};
use proptest::prelude::*;

const POOL: [&str; 7] = ["AA", "BB", "CN", "DE", "FR", "US", "ZZ"];

/// Anchors: 0, 10.0.0.0 (private), 104.16.0.0 and 104.24.0.0 (Cloudflare, adjacent),
/// 192.0.2.0, 198.51.100.0, the top of the space.
const ANCHORS4: [u32; 7] = [
    0,
    0x0a00_0000,
    0x6810_0000,
    0x6818_0000,
    0xc000_0200,
    0xc633_6400,
    u32::MAX - 40,
];
/// Anchors: ::, fc00:: (private), 2400:cb00:: (Cloudflare), 2001:db8::, the top of the space.
const ANCHORS6: [u128; 5] = [
    0,
    0xfc00 << 112,
    0x2400_cb00 << 96,
    0x2001_0db8 << 96,
    u128::MAX - 40,
];

/// `(anchor, offset, length)` triples for one family of one country.
type Spans = Vec<(usize, u32, u32)>;

fn spans(max: usize) -> impl Strategy<Value = Spans> {
    prop::collection::vec((0_usize..16, 0_u32..32, 0_u32..12), 0..max)
}

fn range4((anchor, offset, len): (usize, u32, u32)) -> Range4 {
    let base = ANCHORS4[anchor % ANCHORS4.len()];
    let first = base.saturating_add(offset);
    Range4::new(first, first.saturating_add(len)).unwrap_or(Range4::FULL)
}

fn range6((anchor, offset, len): (usize, u32, u32)) -> Range6 {
    let base = ANCHORS6[anchor % ANCHORS6.len()];
    let first = base.saturating_add(u128::from(offset));
    Range6::new(first, first.saturating_add(u128::from(len))).unwrap_or(Range6::FULL)
}

/// Overlapping dataset: every country draws ranges independently near shared anchors.
fn overlapping() -> impl Strategy<Value = DatasetRanges> {
    (
        prop::sample::subsequence(POOL.to_vec(), 1..=7),
        prop::collection::vec((spans(5), spans(4)), 8),
        spans(3),
        spans(3),
    )
        .prop_map(|(codes, lists, kr4, kr6)| {
            let mut countries = BTreeMap::new();
            for (code, (four, six)) in codes.iter().zip(lists) {
                countries.insert(
                    common::cc(code),
                    CountryRanges {
                        v4: four.into_iter().map(range4).collect(),
                        v6: six.into_iter().map(range6).collect(),
                    },
                );
            }
            let mut kr = CountryRanges {
                v4: kr4.into_iter().map(range4).collect(),
                v6: kr6.into_iter().map(range6).collect(),
            };
            kr.v4.push(range4((4, 100, 20)));
            kr.v6.push(range6((3, 100, 20)));
            countries.insert(KR, kr);
            finish(countries)
        })
}

/// Overlap-free dataset: consecutive segments after each anchor, each owned by one country or
/// by nobody; a country may repeat one of its own ranges (same-country overlap is allowed).
fn disjoint() -> impl Strategy<Value = DatasetRanges> {
    let segment = (1_u32..6, 0_usize..10);
    (
        prop::sample::subsequence(POOL.to_vec(), 1..=7),
        prop::collection::vec(prop::collection::vec(segment.clone(), 0..8), ANCHORS4.len()),
        prop::collection::vec(prop::collection::vec(segment, 0..8), ANCHORS6.len()),
        any::<bool>(),
    )
        .prop_map(|(codes, runs4, runs6, repeat)| {
            let mut owners: Vec<CountryCode> = codes.iter().map(|c| common::cc(c)).collect();
            owners.push(KR);
            let mut countries: BTreeMap<CountryCode, CountryRanges> = owners
                .iter()
                .map(|c| (*c, CountryRanges::default()))
                .collect();
            for (anchor, run) in runs4.iter().enumerate() {
                let mut first = ANCHORS4[anchor];
                for &(len, label) in run {
                    let last = first.saturating_add(len - 1);
                    if let Some(owner) = owners.get(label)
                        && let (Some(ranges), Some(range)) =
                            (countries.get_mut(owner), Range4::new(first, last))
                    {
                        ranges.v4.push(range);
                    }
                    let Some(next) = last.checked_add(1) else {
                        break;
                    };
                    first = next;
                }
            }
            for (anchor, run) in runs6.iter().enumerate() {
                let mut first = ANCHORS6[anchor];
                for &(len, label) in run {
                    let last = first.saturating_add(u128::from(len) - 1);
                    if let Some(owner) = owners.get(label)
                        && let (Some(ranges), Some(range)) =
                            (countries.get_mut(owner), Range6::new(first, last))
                    {
                        ranges.v6.push(range);
                    }
                    let Some(next) = last.checked_add(1) else {
                        break;
                    };
                    first = next;
                }
            }
            // KR gets a private corner (inside 203.0.113.0/24 and 2001:db8:1::/48) so it always
            // has both families without touching other countries.
            if let Some(kr) = countries.get_mut(&KR) {
                kr.v4.extend(Range4::new(0xcb00_7100, 0xcb00_71ff));
                kr.v6.extend(Range6::new(
                    0x2001_0db8_0001 << 80,
                    (0x2001_0db8_0001 << 80) | 0xff,
                ));
            }
            if repeat {
                for ranges in countries.values_mut() {
                    if let Some(&r) = ranges.v4.first() {
                        ranges.v4.push(r);
                    }
                }
            }
            finish(countries)
        })
}

fn finish(countries: BTreeMap<CountryCode, CountryRanges>) -> DatasetRanges {
    DatasetRanges {
        sha256: sha256_hex(b"proptest"),
        countries,
    }
}

fn rules_for(dataset: &DatasetRanges, picks: &[(usize, bool)]) -> BTreeMap<CountryCode, Action> {
    let codes: Vec<CountryCode> = dataset.countries.keys().copied().collect();
    picks
        .iter()
        .filter_map(|&(index, allow)| {
            let code = *codes.get(index % codes.len().max(1))?;
            Some((code, if allow { Action::Allow } else { Action::Block }))
        })
        .collect()
}

/// A protected set for `dataset`: the picked countries among those with both families (`KR`
/// always is one), or the default `[KR]` without picks.
fn protected_for(dataset: &DatasetRanges, picks: &[usize]) -> ProtectedCountries {
    let eligible: Vec<CountryCode> = dataset
        .countries
        .iter()
        .filter(|(_, ranges)| !ranges.v4.is_empty() && !ranges.v6.is_empty())
        .map(|(code, _)| *code)
        .collect();
    let chosen = picks
        .iter()
        .filter_map(|index| eligible.get(index % eligible.len().max(1)).copied());
    ProtectedCountries::new(chosen).unwrap_or_default()
}

fn brute_overlap_free(dataset: &DatasetRanges) -> bool {
    let rows: Vec<(&CountryCode, &CountryRanges)> = dataset.countries.iter().collect();
    for (i, (_, a)) in rows.iter().enumerate() {
        for (_, b) in rows.iter().skip(i + 1) {
            let four = a.v4.iter().any(|x| {
                b.v4.iter()
                    .any(|y| x.first() <= y.last() && y.first() <= x.last())
            });
            let six = a.v6.iter().any(|x| {
                b.v6.iter()
                    .any(|y| x.first() <= y.last() && y.first() <= x.last())
            });
            if four || six {
                return false;
            }
        }
    }
    true
}

fn probes(dataset: &DatasetRanges) -> Vec<Addr> {
    let mut four: Vec<u32> = vec![0, u32::MAX];
    let mut six: Vec<u128> = vec![0, u128::MAX];
    let all4 = dataset
        .countries
        .values()
        .flat_map(|r| r.v4.iter().copied())
        .chain(static_ranges4());
    for r in all4 {
        four.extend([r.first(), r.last()]);
        four.extend(r.first().checked_sub(1));
        four.extend(r.last().checked_add(1));
    }
    let all6 = dataset
        .countries
        .values()
        .flat_map(|r| r.v6.iter().copied())
        .chain(static_ranges6());
    for r in all6 {
        six.extend([r.first(), r.last()]);
        six.extend(r.first().checked_sub(1));
        six.extend(r.last().checked_add(1));
    }
    four.sort_unstable();
    four.dedup();
    six.sort_unstable();
    six.dedup();
    four.into_iter()
        .map(Addr::V4)
        .chain(six.into_iter().map(Addr::V6))
        .collect()
}

/// Six packet variants per address: every ct state, `lo`, multicast.
fn variants(src: Addr) -> [Packet; 6] {
    let p = |ct, iif_lo, dst_multicast| Packet {
        src,
        ct,
        iif_lo,
        dst_multicast,
    };
    [
        p(CtState::New, false, false),
        p(CtState::New, true, false),
        p(CtState::New, false, true),
        p(CtState::Established, false, false),
        p(CtState::Related, true, false),
        p(CtState::Other, false, true),
    ]
}

/// The model's decision with the one documented rule-order difference normalised.
fn as_kernel(model: Decision, packet: &Packet) -> Decision {
    let established = matches!(packet.ct, CtState::Established | CtState::Related);
    match model.matched {
        Matched::Protected(_) if established => Decision {
            matched: Matched::Established,
            ..model
        },
        _ => model,
    }
}

fn dataset_strategy() -> impl Strategy<Value = DatasetRanges> {
    prop_oneof![overlapping(), disjoint()]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn compiled_plan_equals_reference_model(
        dataset in dataset_strategy(),
        picks in prop::collection::vec((0_usize..8, any::<bool>()), 0..9),
        protect in prop::collection::vec(0_usize..8, 0..3),
    ) {
        let rules = rules_for(&dataset, &picks);
        let protected = protected_for(&dataset, &protect);
        let shape = policy_shape(&rules, &dataset.catalog(), &protected);
        prop_assert!(shape.is_ok(), "{:?}", shape);
        let Ok(shape) = shape else { return Ok(()) };
        let plan = compile(&dataset, &rules, &protected, AcceptLogRate::DEFAULT);
        prop_assert!(plan.is_ok());
        let Ok(plan) = plan else { return Ok(()) };
        prop_assert_eq!(plan.overlap_free(), brute_overlap_free(&dataset));
        for src in probes(&dataset) {
            for packet in variants(src) {
                let model = as_kernel(decide(&dataset, &shape, &packet), &packet);
                let compiled = common::lookup(&plan, &packet);
                prop_assert_eq!(&compiled, &model, "packet {:?} shape {:?}", packet, shape);
            }
        }
        // Protected countries: accepted (and logged under a protected code when new, unicast)
        // for every rules map.
        let tokens: Vec<String> = protected.iter().map(|code| format!("ACCEPT-{code}")).collect();
        for code in protected.iter() {
            let own = dataset.countries.get(&code).cloned().unwrap_or_default();
            for src in own.v4.iter().map(|r| Addr::V4(r.first())).chain(own.v6.iter().map(|r| Addr::V6(r.last()))) {
                let packet = Packet { src, ct: CtState::New, iif_lo: false, dst_multicast: false };
                let decision = common::lookup(&plan, &packet);
                prop_assert_eq!(decision.verdict, Verdict::Accept);
                prop_assert!(decision.log_token.is_some_and(|token| tokens.contains(&token)));
            }
        }
        // Maps: protected countries only in `always`; digest counts agree with element counts.
        let is_protected = |target: &MapTarget| matches!(target, MapTarget::Country(code) if protected.contains(*code));
        prop_assert!(plan.src4().iter().all(|(_, t)| !is_protected(t)));
        prop_assert!(plan.src6().iter().all(|(_, t)| !is_protected(t)));
        prop_assert!(plan.always4().iter().all(|(_, t)| is_protected(t)));
        prop_assert!(plan.always6().iter().all(|(_, t)| is_protected(t)));
        let counts = plan.element_counts();
        for (name, digest) in plan.map_digests().iter() {
            prop_assert_eq!(counts.get(name), &digest.count);
        }
        prop_assert!(render_full(&plan).is_ok());
    }

    #[test]
    fn policy_plan_matches_full_plan(
        dataset in disjoint(),
        picks in prop::collection::vec((0_usize..8, any::<bool>()), 0..9),
        accept_rate in prop_oneof![Just(AcceptLogRate::DEFAULT), Just(AcceptLogRate::parse("5/sec").unwrap_or(AcceptLogRate::DEFAULT))],
        protect in prop::collection::vec(0_usize..8, 0..3),
    ) {
        let rules = rules_for(&dataset, &picks);
        let protected = protected_for(&dataset, &protect);
        let full = compile(&dataset, &rules, &protected, accept_rate);
        let policy = compile_policy(&dataset.sha256, &dataset.catalog(), &rules, &protected, accept_rate);
        prop_assert!(full.is_ok() && policy.is_ok());
        let (Ok(full), Ok(policy)) = (full, policy) else { return Ok(()) };
        prop_assert!(full.overlap_free());
        prop_assert_eq!(full.chains(), policy.chains());
        prop_assert_eq!(full.policy_hash(), policy.policy_hash());
        prop_assert!(render_full(&full).is_ok());
        prop_assert!(render_policy(&policy).is_ok());
    }
}

#[test]
fn protected_country_without_both_families_is_refused() {
    let data = common::dataset(
        "no-kr6",
        &[
            ("KR", &["203.0.113.0/24"], &[]),
            ("US", &["198.51.100.0/24"], &["2001:db8::/48"]),
        ],
    );
    let rules = BTreeMap::new();
    let kr = ProtectedCountries::default();
    assert_eq!(
        compile(&data, &rules, &kr, AcceptLogRate::DEFAULT).err(),
        Some(geoblock_core::error::CoreError::ProtectedCountryWithoutRanges(KR))
    );
    assert!(
        compile_policy(
            &data.sha256,
            &data.catalog(),
            &rules,
            &kr,
            AcceptLogRate::DEFAULT
        )
        .is_err()
    );
    // The same dataset is fine once the protected country is one that has both families.
    let us = ProtectedCountries::new([common::cc("US")]).unwrap_or_default();
    assert!(compile(&data, &rules, &us, AcceptLogRate::DEFAULT).is_ok());
}
