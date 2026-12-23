//! Contract: property tests of the compiler against the reference model:
//! `common::lookup` of the compiled plan gives the verdict of `verdict::decide`, and a log
//! rule fires exactly when the model logs, for random small datasets (overlapping and
//! overlap-free, both families, ranges at `0`, at all-ones and inside static networks, KR
//! always present in both families), random rules (both shapes, including attempts to block a
//! protected country), random protected sets (`KR` alone, or any dual-stack countries of the
//! dataset, with or without `KR`) and packets at range boundaries. The chain `early`
//! (`common::early`) drops a new local TCP SYN exactly when `input` would, with the same log,
//! and nothing else. The set `src` holds nothing but exceptions to the default verdict, merged:
//! all of `always` under a drop default, none of it under an accept default. The sets
//! `near4` and `full4` change no answer: a table with and one without them treat every packet alike,
//! at the edges of /16 networks and of the address space, with as many of them as `near4` may hold
//! and with one more; `full4` holds exactly the /16 networks that are whole in `src4`. Every
//! protected country is always accepted; every plan renders under every log setting. The country a
//! record carries (`ccindex::CountryIndex`) is the code of the model's log token wherever the model
//! names a country that is the first to list the address, `STATIC` inside a static network and
//! `UNKNOWN` outside every range. The same index gives `compile`'s plan, complete and after a
//! round trip through its file form, for every dataset in which no address has two sources
//! (countries, static networks), and no plan for any other; it also restricts the dataset to
//! given addresses as the ranges do, and a restricted dataset gives each of these the decision
//! and the countries of the whole one.
//! Inputs: generated cases. Outputs: test failures with the shrunk case.
//! Must not: share logic with the code under test beyond public types.

mod common;

use std::collections::BTreeMap;

use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::sha256_hex;
use geoblock_core::ccindex::{CountryIndex, IndexFile, TOKEN_STATIC, TOKEN_UNKNOWN};
use geoblock_core::compile::plan::{compile, compile_index};
use geoblock_core::compile::render::render_full;
use geoblock_core::country::{CountryCode, KR, ProtectedCountries};
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Addr, Range4, Range6};
use geoblock_core::policy::shape::policy_shape;
use geoblock_core::rate::{LogRate, LogSettings};
use geoblock_core::statics::{static_ranges4, static_ranges6};
use geoblock_core::verdict::{CtState, Matched, Packet, decide};
use proptest::prelude::*;

const POOL: [&str; 7] = ["AA", "BB", "CN", "DE", "FR", "US", "ZZ"];

/// Anchors: 0, 10.0.0.0 and 169.254.0.0 (private), 16 addresses before the end of 10.0.0.0/8
/// (ranges there cross out of the static network and touch it), 192.0.2.0, 198.51.100.0, the
/// top of the space, and 16 addresses before the end of 198.18.0.0/16, whose neighbour is
/// another /16.
const ANCHORS4: [u32; 8] = [
    0,
    0x0a00_0000,
    0xa9fe_0000,
    0x0aff_fff0,
    0xc000_0200,
    0xc633_6400,
    u32::MAX - 40,
    0xc612_fff0,
];
/// Anchors: ::, fc00:: (private), 16 addresses before the end of fc00::/7 (as above),
/// 2001:db8::, the top of the space.
const ANCHORS6: [u128; 5] = [
    0,
    0xfc00 << 112,
    (0xfe00 << 112) - 16,
    0x2001_0db8 << 96,
    u128::MAX - 40,
];

/// `(anchor, offset, length)` triples for one family of one country; the greatest length stands for
/// two /16 networks in IPv4, one of which is then whole.
type Spans = Vec<(usize, u32, u32)>;

fn spans(max: usize) -> impl Strategy<Value = Spans> {
    prop::collection::vec((0_usize..16, 0_u32..32, 0_u32..12), 0..max)
}

#[expect(
    clippy::unwrap_used,
    reason = "the last address is not below the first"
)]
fn range4((anchor, offset, len): (usize, u32, u32)) -> Range4 {
    let base = ANCHORS4[anchor % ANCHORS4.len()];
    let first = base.saturating_add(offset);
    let len = if len == 11 { 0x2_0000 } else { len };
    Range4::new(first, first.saturating_add(len)).unwrap()
}

#[expect(
    clippy::unwrap_used,
    reason = "the last address is not below the first"
)]
fn range6((anchor, offset, len): (usize, u32, u32)) -> Range6 {
    let base = ANCHORS6[anchor % ANCHORS6.len()];
    let first = base.saturating_add(u128::from(offset));
    Range6::new(first, first.saturating_add(u128::from(len))).unwrap()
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

/// The parts of `[first, last]` outside `holes` (ascending, disjoint); `next`/`prev` step one
/// address.
fn outside<A: Copy + Ord>(
    (first, last): (A, A),
    holes: &[(A, A)],
    next: impl Fn(A) -> Option<A>,
    prev: impl Fn(A) -> Option<A>,
) -> Vec<(A, A)> {
    let mut parts = Vec::new();
    let mut from = Some(first);
    for &(low, high) in holes
        .iter()
        .filter(|hole| hole.0 <= last && hole.1 >= first)
    {
        if let (Some(start), Some(end)) = (from, prev(low))
            && start <= end
        {
            parts.push((start, end));
        }
        from = next(high);
    }
    if let Some(start) = from
        && start <= last
    {
        parts.push((start, last));
    }
    parts
}

/// `dataset` without the addresses of the static networks: ranges that crossed their edge
/// touch it now.
fn outside_statics(mut dataset: DatasetRanges) -> DatasetRanges {
    let mut holes4 = bounds(&static_ranges4(), |r| (r.first(), r.last()));
    let mut holes6 = bounds(&static_ranges6(), |r| (r.first(), r.last()));
    holes4.sort_unstable();
    holes6.sort_unstable();
    for ranges in dataset.countries.values_mut() {
        ranges.v4 = bounds(&ranges.v4, |r| (r.first(), r.last()))
            .into_iter()
            .flat_map(|r| outside(r, &holes4, |a| a.checked_add(1), |a| a.checked_sub(1)))
            .filter_map(|(first, last)| Range4::new(first, last))
            .collect();
        ranges.v6 = bounds(&ranges.v6, |r| (r.first(), r.last()))
            .into_iter()
            .flat_map(|r| outside(r, &holes6, |a| a.checked_add(1), |a| a.checked_sub(1)))
            .filter_map(|(first, last)| Range6::new(first, last))
            .collect();
    }
    dataset
}

/// True when no address is in the ranges of two countries or of a country and the static
/// networks, by comparing every pair of lists.
fn one_source_each(dataset: &DatasetRanges) -> bool {
    let four = dataset.countries.values().map(|ranges| ranges.v4.clone());
    let six = dataset.countries.values().map(|ranges| ranges.v6.clone());
    let lists4: Vec<_> = std::iter::once(static_ranges4())
        .chain(four)
        .map(|list| bounds(&list, |r| (r.first(), r.last())))
        .collect();
    let lists6: Vec<_> = std::iter::once(static_ranges6())
        .chain(six)
        .map(|list| bounds(&list, |r| (r.first(), r.last())))
        .collect();
    let apart4 = |i: usize| {
        lists4[..i]
            .iter()
            .all(|list| disjoint_from(list, &lists4[i]))
    };
    let apart6 = |i: usize| {
        lists6[..i]
            .iter()
            .all(|list| disjoint_from(list, &lists6[i]))
    };
    (0..lists4.len()).all(|i| apart4(i) && apart6(i))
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

/// The first country, ascending, that lists `src` (the index's precedence after STATIC).
fn first_country(dataset: &DatasetRanges, src: Addr) -> Option<CountryCode> {
    dataset
        .countries
        .iter()
        .find(|(_, ranges)| match src {
            Addr::V4(a) => ranges.v4.iter().any(|r| r.contains(a)),
            Addr::V6(a) => ranges.v6.iter().any(|r| r.contains(a)),
        })
        .map(|(code, _)| *code)
}

fn in_static(src: Addr) -> bool {
    match src {
        Addr::V4(a) => static_ranges4().iter().any(|r| r.contains(a)),
        Addr::V6(a) => static_ranges6().iter().any(|r| r.contains(a)),
    }
}

/// The `(first, last)` pairs of a set.
fn bounds<R, A>(set: &[R], of: impl Fn(&R) -> (A, A)) -> Vec<(A, A)> {
    set.iter().map(of).collect()
}

/// True when every element of `inner` lies in one element of the merged set `outer`.
fn contains<A: Ord>(outer: &[(A, A)], inner: &[(A, A)]) -> bool {
    inner
        .iter()
        .all(|i| outer.iter().any(|o| o.0 <= i.0 && i.1 <= o.1))
}

/// True when no element of `a` shares an address with one of `b`.
fn disjoint_from<A: Ord>(a: &[(A, A)], b: &[(A, A)]) -> bool {
    a.iter().all(|x| b.iter().all(|y| x.1 < y.0 || y.1 < x.0))
}

/// True when no two elements touch or overlap and all are ascending.
fn merged<A: Copy + Ord>(bounds: &[(A, A)], next: impl Fn(A) -> Option<A>) -> bool {
    bounds
        .windows(2)
        .all(|pair| next(pair[0].1).is_some_and(|after| after < pair[1].0))
}

fn log_settings() -> impl Strategy<Value = LogSettings> {
    let rate = prop_oneof![
        Just(None),
        Just(LogRate::parse("1/min").ok()),
        Just(LogRate::parse("5/sec").ok()),
    ];
    (any::<u16>(), rate.clone(), rate).prop_map(|(group, accept_rate, drop_rate)| LogSettings {
        group,
        accept_rate,
        drop_rate,
    })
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
        // Both ends of the /16 networks of its ends, and the addresses next to those.
        for end in [r.first(), r.last()] {
            let (low, high) = (end & 0xffff_0000, end | 0xffff);
            four.extend([low, high]);
            four.extend(low.checked_sub(1));
            four.extend(high.checked_add(1));
        }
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
        logging in log_settings(),
    ) {
        let rules = rules_for(&dataset, &picks);
        let protected = protected_for(&dataset, &protect);
        let shape = policy_shape(&rules, &dataset.catalog(), &protected);
        prop_assert!(shape.is_ok(), "{:?}", shape);
        let Ok(shape) = shape else { return Ok(()) };
        let plan = compile(&dataset, &rules, &protected, logging);
        prop_assert!(plan.is_ok());
        let Ok(plan) = plan else { return Ok(()) };
        prop_assert_eq!(plan.default_verdict(), shape.default);
        for src in probes(&dataset) {
            for packet in variants(src) {
                let model = decide(&dataset, &shape, &packet);
                let compiled = common::lookup(&plan, &packet);
                prop_assert_eq!(compiled.verdict, model.verdict, "packet {:?} shape {:?}", packet, shape);
                prop_assert_eq!(compiled.logged, model.log_token.is_some(), "packet {:?} shape {:?}", packet, shape);
                prop_assert_eq!(compiled, common::lookup_without_networks(&plan, &packet), "packet {:?}", packet);
                // The early chain: a drop exactly where `input` drops a new local SYN, by the
                // same kind of chain; it leaves `lo` and multicast to `input`.
                if packet.ct == CtState::New {
                    let local = !packet.iif_lo && !packet.dst_multicast;
                    let dropped = (local && compiled.verdict == Verdict::Drop).then_some(compiled);
                    prop_assert_eq!(common::early(&plan, &packet), dropped, "packet {:?} shape {:?}", packet, shape);
                    prop_assert_eq!(common::early_without_networks(&plan, &packet), dropped, "packet {:?}", packet);
                }
            }
        }
        // Protected countries: accepted, and logged when new and unicast, for every rules map.
        for code in protected.iter() {
            let own = dataset.countries.get(&code).cloned().unwrap_or_default();
            for src in own.v4.iter().map(|r| Addr::V4(r.first())).chain(own.v6.iter().map(|r| Addr::V6(r.last()))) {
                let packet = Packet { src, ct: CtState::New, iif_lo: false, dst_multicast: false };
                let decision = common::lookup(&plan, &packet);
                prop_assert_eq!(decision.verdict, Verdict::Accept);
                prop_assert!(decision.logged);
                prop_assert_eq!(common::early(&plan, &packet), None);
            }
        }
        // Sets: touching elements are merged; under a drop default `src` contains all of
        // `always`, under an accept default none of it.
        let always4 = bounds(plan.always4(), |r| (r.first(), r.last()));
        let always6 = bounds(plan.always6(), |r| (r.first(), r.last()));
        let src4 = bounds(plan.src4(), |r| (r.first(), r.last()));
        let src6 = bounds(plan.src6(), |r| (r.first(), r.last()));
        prop_assert!(!always4.is_empty() && !always6.is_empty());
        for set in [&always4, &src4] {
            prop_assert!(merged(set, |a| a.checked_add(1)));
        }
        for set in [&always6, &src6] {
            prop_assert!(merged(set, |a| a.checked_add(1)));
        }
        match shape.default {
            Verdict::Drop => {
                prop_assert!(contains(&src4, &always4) && contains(&src6, &always6));
            }
            Verdict::Accept => {
                prop_assert!(disjoint_from(&src4, &always4) && disjoint_from(&src6, &always6));
            }
        }
        prop_assert_eq!(plan.near4().is_empty(), shape.default == Verdict::Accept);
        let whole: Vec<u32> = plan.near4().iter().copied().filter(|n| contains(&src4, &[(*n, n + 0xffff)])).collect();
        prop_assert_eq!(plan.full4(), whole);
        // The chain `src` goes to is the opposite of the default, and exists in both families.
        let exception = plan.exception_kind();
        for family in geoblock_core::net::Family::ALL {
            let chain = plan.chains().iter().find(|c| c.family == family && c.kind == exception);
            prop_assert!(chain.is_some_and(|c| c.verdict != shape.default));
        }
        let counts = plan.element_counts();
        for (name, digest) in plan.set_digests().iter() {
            prop_assert_eq!(counts.get(name), &digest.count);
        }
        let script = render_full(&plan);
        prop_assert!(script.is_ok());
        let Ok(script) = script else { return Ok(()) };
        let group = format!(" group {}\n", logging.group);
        prop_assert_eq!(script.as_str().matches(" log prefix ").count(), plan.chains().len());
        prop_assert_eq!(script.as_str().matches(&group).count(), plan.chains().len());
        prop_assert_eq!(script.as_str().contains("set acc4"), logging.accept_rate.is_some());
    }

    /// A table compiled from the index file against one compiled from the ranges.
    #[test]
    fn the_index_gives_the_plan_of_the_ranges_or_none(
        dataset in prop_oneof![
            1 => dataset_strategy(),
            2 => disjoint().prop_map(outside_statics),
        ],
        picks in prop::collection::vec((0_usize..8, any::<bool>()), 0..9),
        protect in prop::collection::vec(0_usize..8, 0..4),
        logging in log_settings(),
    ) {
        let bytes = CountryIndex::build(&dataset).encode();
        let index = IndexFile::open(bytes.as_slice());
        prop_assert!(index.is_some());
        let index = index.and_then(|index| index.into_table_index(&dataset.catalog()));
        prop_assert_eq!(index.is_some(), one_source_each(&dataset));
        let Some(index) = index else { return Ok(()) };
        let probes = probes(&dataset);
        prop_assert_eq!(index.restricted_to(&probes), Some(dataset.restricted_to(&probes)));
        let protected = protected_for(&dataset, &protect);
        // The drawn rules, and three that give both defaults in every case: everything
        // blocked, everything allowed, everything allowed but one country.
        let all = |action| -> BTreeMap<CountryCode, Action> {
            dataset.countries.keys().map(|code| (*code, action)).collect()
        };
        let mut all_but_one = all(Action::Allow);
        if let Some(code) = dataset.countries.keys().find(|code| !protected.contains(**code)) {
            all_but_one.insert(*code, Action::Block);
        }
        let drawn = rules_for(&dataset, &picks);
        for rules in [drawn, all(Action::Block), all(Action::Allow), all_but_one] {
            let from_ranges = compile(&dataset, &rules, &protected, logging);
            prop_assert!(from_ranges.is_ok());
            let from_index = compile_index(&index, &rules, &protected, logging);
            prop_assert_eq!(from_index, from_ranges.map(Some));
        }
    }

    /// The country of a record against the oracle's log token (see the module contract).
    #[test]
    fn record_country_follows_the_reference_model(
        dataset in dataset_strategy(),
        picks in prop::collection::vec((0_usize..8, any::<bool>()), 0..9),
        protect in prop::collection::vec(0_usize..8, 0..3),
    ) {
        let rules = rules_for(&dataset, &picks);
        let protected = protected_for(&dataset, &protect);
        let shape = policy_shape(&rules, &dataset.catalog(), &protected);
        let Ok(shape) = shape else { return Ok(()) };
        let index = CountryIndex::build(&dataset);
        let decoded = CountryIndex::decode(&index.encode());
        prop_assert_eq!(decoded.as_ref(), Some(&index));
        let restricted = dataset.restricted_to(&probes(&dataset));
        for src in probes(&dataset) {
            let packet = Packet { src, ct: CtState::New, iif_lo: false, dst_multicast: false };
            let model = decide(&dataset, &shape, &packet);
            prop_assert_eq!(&decide(&restricted, &shape, &packet), &model);
            let alone = dataset.restricted_to(&[src]);
            prop_assert_eq!(&decide(&alone, &shape, &packet), &model);
            prop_assert_eq!(first_country(&alone, src), first_country(&dataset, src));
            prop_assert_eq!(first_country(&restricted, src), first_country(&dataset, src));
            let cc = index.token(src);
            let first = first_country(&dataset, src);
            if in_static(src) {
                prop_assert_eq!(cc, TOKEN_STATIC);
                continue;
            }
            prop_assert_eq!(cc, first.map_or(TOKEN_UNKNOWN.to_owned(), |code| code.as_str().to_owned()));
            match model.matched {
                Matched::Static => prop_assert!(false, "static match outside the static networks"),
                // The model names a country: the record does too whenever that country is the
                // first to list the address (always, in an overlap-free dataset).
                Matched::Protected(code) | Matched::Country(code) if first == Some(code) => {
                    prop_assert_eq!(model.log_token, Some(format!("{}-{cc}", model.verdict.as_python())));
                }
                Matched::Protected(_) | Matched::Country(_) => prop_assert!(first.is_some()),
                // The oracle's OTHER/UNKNOWN: the record names the country, if any lists it.
                Matched::Default if shape.default == Verdict::Drop => prop_assert_eq!(cc, TOKEN_UNKNOWN),
                Matched::Default | Matched::Established | Matched::Loopback => {}
            }
        }
    }
}

/// `near4` at its limit: KR lists the bottom `networks` /16 networks and the top address.
#[test]
fn near4_holds_as_many_networks_as_it_may_or_none() {
    // With the private networks: 10.0.0.0/8 and the last address are the only ones outside.
    let private = 1 + 16 + 1;
    for (networks, used) in [(16_384 - private - 1, true), (16_384 - private, false)] {
        let edge = u32::try_from(networks).unwrap_or(0) << 16;
        let mut data = common::dataset(
            "near-limit",
            &[
                ("KR", &["255.255.255.255/32"], &["2001:db8:1::/48"]),
                ("US", &["198.51.100.0/24"], &["2001:db8:2::/48"]),
            ],
        );
        if let Some(kr) = data.countries.get_mut(&KR) {
            kr.v4.extend(Range4::new(0, edge - 1));
        }
        let kr = ProtectedCountries::default();
        let rules = common::rules(&[("US", Action::Block)]);
        let plan = compile(&data, &rules, &kr, LogSettings::default());
        assert!(plan.is_ok(), "{plan:?}");
        let Ok(plan) = plan else { return };
        assert_eq!(plan.default_verdict(), Verdict::Drop);
        assert_eq!(plan.near4().len(), if used { 16_384 } else { 0 });
        // All of them but the one of the last address.
        assert_eq!(plan.full4().len(), if used { 16_383 } else { 0 });
        let script = render_full(&plan);
        assert!(script.is_ok(), "{script:?}");
        let Ok(script) = script else { return };
        for rule in ["255.255.0.0 != @near4", "255.255.0.0 @full4"] {
            let rules = script.as_str().matches(rule).count();
            assert_eq!(rules, if used { 2 } else { 0 }, "{rule}");
        }
        for src in probes(&data) {
            for packet in variants(src) {
                let without = common::lookup_without_networks(&plan, &packet);
                assert_eq!(common::lookup(&plan, &packet), without, "{packet:?}");
                let without = common::early_without_networks(&plan, &packet);
                assert_eq!(common::early(&plan, &packet), without, "{packet:?}");
            }
        }
    }
}

/// KR and US at both ends of both address spaces and touching each other and the static
/// networks, with `extra` ranges for JP.
fn edges(extra4: &[&str], extra6: &[&str]) -> DatasetRanges {
    common::dataset(
        "edges",
        &[
            ("JP", extra4, extra6),
            (
                "KR",
                &[
                    "0.0.0.0/8",
                    "9.0.0.0/8",
                    "198.51.100.0/25",
                    "255.255.255.255/32",
                ],
                &["::/128", "fe00::/9", "2001:db8:1::/48"],
            ),
            (
                "US",
                // Twice the same, and one inside another.
                &[
                    "198.51.100.128/25",
                    "198.51.100.128/25",
                    "198.51.100.192/26",
                ],
                &["2001:db8::/48", "2001:db8:2::/48", "ffff::/16"],
            ),
        ],
    )
}

#[test]
fn an_index_gives_no_table_when_an_address_has_two_sources() {
    let file_of = |data: &DatasetRanges| CountryIndex::build(data).encode();
    let kr = ProtectedCountries::default();
    let both = ProtectedCountries::new([KR, common::cc("US")]).unwrap_or_default();
    // Touching ranges, repeats and overlaps within one country, and the ends of the spaces.
    let data = edges(&["203.0.113.0/24"], &["2001:db8:3::/48"]);
    let bytes = file_of(&data);
    let index = IndexFile::open(bytes.as_slice());
    let index = index.and_then(|index| index.into_table_index(&data.catalog()));
    assert!(index.is_some());
    if let Some(index) = index {
        for (rules, default) in [
            (common::rules(&[("US", Action::Block)]), Verdict::Drop),
            (common::rules(&[("JP", Action::Allow)]), Verdict::Accept),
        ] {
            for protected in [&kr, &both] {
                let plan = compile(&data, &rules, protected, LogSettings::default());
                assert!(plan.is_ok());
                if protected == &kr {
                    assert_eq!(plan.as_ref().map(|p| p.default_verdict()), Ok(default));
                }
                let from_index = compile_index(&index, &rules, protected, LogSettings::default());
                assert_eq!(from_index, plan.map(Some));
            }
        }
    }
    // One address of KR, of US, or of a static network, in either family.
    for (extra4, extra6) in [
        (&["255.255.255.255/32"][..], &[][..]),
        (&["198.51.100.200/32"], &[]),
        (&["10.255.255.255/32"], &[]),
        (&[], &["::/128"]),
        (&[], &["2001:db8:2::7/128"]),
        (&[], &["fc00::/128"]),
    ] {
        let data = edges(extra4, extra6);
        let bytes = file_of(&data);
        let index = IndexFile::open(bytes.as_slice());
        assert!(index.is_some(), "{extra4:?} {extra6:?}");
        let index = index.and_then(|index| index.into_table_index(&data.catalog()));
        assert!(index.is_none(), "{extra4:?} {extra6:?}");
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
        compile(&data, &rules, &kr, LogSettings::default()).err(),
        Some(geoblock_core::error::CoreError::ProtectedCountryWithoutRanges(KR))
    );
    // The same dataset is fine once the protected country is one that has both families.
    let us = ProtectedCountries::new([common::cc("US")]).unwrap_or_default();
    assert!(compile(&data, &rules, &us, LogSettings::default()).is_ok());
}
