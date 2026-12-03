//! Contract: first-match flattening of prioritised range lists into an interval verdict map.
//! Inputs: `(target, ranges)` sources in precedence order (first wins); ranges may overlap,
//! touch, repeat and sit anywhere in the address space, including `0` and all-ones.
//! Outputs: intervals sorted by first address, pairwise disjoint, covering exactly the union of
//! all input ranges; each maps to the target of the first source containing it; adjacent
//! intervals (`a.last + 1 == b.first`) never share a target (they are merged).
//! Invariants: O(n log n) in the number of ranges (one sort of starts and ends, then a sweep
//! with an ordered set of active sources); no arithmetic wraps at all-ones.
//! Must not: depend on input order within a source, or allocate per address.

use std::collections::BTreeSet;

use crate::country::CountryCode;
use crate::net::{Interval, Range4, Range6};

/// What a map element jumps to: the static-network chain or a country chain.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum MapTarget {
    Static,
    Country(CountryCode),
}

/// Sweep over sorted `(first, source)` starts and `(last, source)` ends.
fn sweep<R: Interval>(
    mut starts: Vec<(R::Addr, usize)>,
    mut ends: Vec<(R::Addr, usize)>,
    targets: &[MapTarget],
) -> Vec<(R, MapTarget)> {
    starts.sort_unstable();
    ends.sort_unstable();
    let mut counts = vec![0_usize; targets.len()];
    let mut active: BTreeSet<usize> = BTreeSet::new();
    let mut out: Vec<(R, MapTarget)> = Vec::with_capacity(starts.len());
    let emit = |out: &mut Vec<(R, MapTarget)>, first: R::Addr, last: R::Addr, top: usize| {
        let target = targets[top];
        if let Some((previous, previous_target)) = out.last_mut()
            && *previous_target == target
            && R::checked_next(previous.last()) == Some(first)
        {
            *previous = R::spanning(previous.first(), last);
            return;
        }
        out.push((R::spanning(first, last), target));
    };
    let (mut i, mut j) = (0, 0);
    let mut pos = R::ZERO;
    while let Some(&(next_end, _)) = ends.get(j) {
        match starts.get(i) {
            Some(&(start, _)) if start <= next_end => {
                // Every start at or before a pending end is consumed first, so `start >= pos`.
                if let (Some(&top), Some(before)) = (active.first(), R::checked_prev(start))
                    && start > pos
                {
                    emit(&mut out, pos, before, top);
                }
                pos = start;
                while let Some(&(at, source)) = starts.get(i)
                    && at == start
                {
                    if counts[source] == 0 {
                        active.insert(source);
                    }
                    counts[source] += 1;
                    i += 1;
                }
            }
            _ => {
                if let Some(&top) = active.first() {
                    emit(&mut out, pos, next_end, top);
                }
                while let Some(&(at, source)) = ends.get(j)
                    && at == next_end
                {
                    counts[source] -= 1;
                    if counts[source] == 0 {
                        active.remove(&source);
                    }
                    j += 1;
                }
                match R::checked_next(next_end) {
                    Some(next) => pos = next,
                    None => break,
                }
            }
        }
    }
    out
}

fn flatten<R: Interval>(sources: &[(MapTarget, &[R])]) -> Vec<(R, MapTarget)> {
    let n = sources.iter().map(|(_, ranges)| ranges.len()).sum();
    let mut starts = Vec::with_capacity(n);
    let mut ends = Vec::with_capacity(n);
    for (index, (_, ranges)) in sources.iter().enumerate() {
        for range in *ranges {
            starts.push((range.first(), index));
            ends.push((range.last(), index));
        }
    }
    let targets: Vec<MapTarget> = sources.iter().map(|(t, _)| *t).collect();
    sweep(starts, ends, &targets)
}

/// Flatten IPv4 sources (see the module contract).
#[must_use]
pub fn flatten4(sources: &[(MapTarget, &[Range4])]) -> Vec<(Range4, MapTarget)> {
    flatten(sources)
}

/// Flatten IPv6 sources (see the module contract).
#[must_use]
pub fn flatten6(sources: &[(MapTarget, &[Range6])]) -> Vec<(Range6, MapTarget)> {
    flatten(sources)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use proptest::prelude::*;

    use super::{MapTarget, flatten4, flatten6};
    use crate::country::{CountryCode, KR};
    use crate::net::{Range4, Range6};

    fn cc(i: u8) -> MapTarget {
        let code = CountryCode::from_canonical(
            core::str::from_utf8(&[b'A' + i / 26 % 26, b'A' + i % 26]).unwrap_or("KR"),
        )
        .unwrap_or(KR);
        MapTarget::Country(code)
    }

    fn first_match4(sources: &[(MapTarget, Vec<Range4>)], addr: u32) -> Option<MapTarget> {
        sources
            .iter()
            .find(|(_, ranges)| ranges.iter().any(|r| r.contains(addr)))
            .map(|(t, _)| *t)
    }

    fn lookup4(map: &[(Range4, MapTarget)], addr: u32) -> Option<MapTarget> {
        let index = map.partition_point(|(r, _)| r.last() < addr);
        map.get(index)
            .filter(|(r, _)| r.contains(addr))
            .map(|(_, t)| *t)
    }

    fn range4() -> impl Strategy<Value = Range4> {
        // Small coordinates near both ends of the space so ranges overlap and touch.
        let edge = prop_oneof![0_u32..64, (u32::MAX - 63)..=u32::MAX];
        (edge.clone(), 0_u32..24)
            .prop_map(|(a, len)| Range4::new(a, a.saturating_add(len)).unwrap_or(Range4::FULL))
    }

    fn sources4() -> impl Strategy<Value = Vec<(MapTarget, Vec<Range4>)>> {
        prop::collection::vec(prop::collection::vec(range4(), 0..6), 1..6).prop_map(|lists| {
            lists
                .into_iter()
                .enumerate()
                .map(|(i, ranges)| {
                    // Two sources may share a target (merging must still be by target).
                    let target = if i == 4 {
                        cc(0)
                    } else {
                        cc(u8::try_from(i).unwrap_or(0))
                    };
                    (target, ranges)
                })
                .collect()
        })
    }

    fn probes4(sources: &[(MapTarget, Vec<Range4>)]) -> Vec<u32> {
        let mut out = vec![0, 1, u32::MAX, u32::MAX - 1];
        for (_, ranges) in sources {
            for r in ranges {
                out.extend([r.first(), r.last()]);
                out.extend(r.first().checked_sub(1));
                out.extend(r.last().checked_add(1));
            }
        }
        out
    }

    fn check_shape4(map: &[(Range4, MapTarget)]) -> Result<(), TestCaseError> {
        for pair in map.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            prop_assert!(a.0.last() < b.0.first(), "not sorted/disjoint: {:?}", pair);
            prop_assert!(
                !(a.0.last().checked_add(1) == Some(b.0.first()) && a.1 == b.1),
                "not merged: {:?}",
                pair
            );
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn flatten4_equals_first_match(sources in sources4()) {
            let borrowed: Vec<(MapTarget, &[Range4])> =
                sources.iter().map(|(t, r)| (*t, r.as_slice())).collect();
            let map = flatten4(&borrowed);
            check_shape4(&map)?;
            for addr in probes4(&sources) {
                prop_assert_eq!(lookup4(&map, addr), first_match4(&sources, addr), "addr {}", addr);
            }
            // Every interval boundary is also a correct probe point.
            for (r, t) in &map {
                prop_assert_eq!(first_match4(&sources, r.first()), Some(*t));
                prop_assert_eq!(first_match4(&sources, r.last()), Some(*t));
            }
        }

        #[test]
        fn flatten6_equals_first_match(raw in prop::collection::vec(prop::collection::vec((prop_oneof![0_u128..40, (u128::MAX - 39)..=u128::MAX], 0_u128..12), 0..6), 1..5)) {
            let sources: Vec<(MapTarget, Vec<Range6>)> = raw
                .iter()
                .enumerate()
                .map(|(i, list)| {
                    let ranges = list
                        .iter()
                        .map(|&(a, len)| Range6::new(a, a.saturating_add(len)).unwrap_or(Range6::FULL))
                        .collect();
                    (cc(u8::try_from(i).unwrap_or(0)), ranges)
                })
                .collect();
            let borrowed: Vec<(MapTarget, &[Range6])> =
                sources.iter().map(|(t, r)| (*t, r.as_slice())).collect();
            let map = flatten6(&borrowed);
            for pair in map.windows(2) {
                prop_assert!(pair[0].0.last() < pair[1].0.first());
                prop_assert!(!(pair[0].0.last().checked_add(1) == Some(pair[1].0.first()) && pair[0].1 == pair[1].1));
            }
            let first = |addr: u128| sources.iter().find(|(_, rs)| rs.iter().any(|r| r.contains(addr))).map(|(t, _)| *t);
            let look = |addr: u128| {
                let i = map.partition_point(|(r, _)| r.last() < addr);
                map.get(i).filter(|(r, _)| r.contains(addr)).map(|(_, t)| *t)
            };
            let mut probes = vec![0, u128::MAX];
            for (_, rs) in &sources {
                for r in rs {
                    probes.extend([r.first(), r.last()]);
                    probes.extend(r.first().checked_sub(1));
                    probes.extend(r.last().checked_add(1));
                }
            }
            for addr in probes {
                prop_assert_eq!(look(addr), first(addr));
            }
        }
    }

    #[test]
    fn full_space_and_empty() {
        assert!(flatten4(&[]).is_empty());
        assert!(flatten4(&[(cc(1), &[])]).is_empty());
        let full = [Range4::FULL];
        let low = [Range4::new(0, 9).unwrap_or(Range4::FULL)];
        let map = flatten4(&[(cc(1), &low), (cc(2), &full)]);
        assert_eq!(map.len(), 2);
        assert_eq!(map[1].0.last(), u32::MAX);
        let six = flatten6(&[(cc(3), &[Range6::FULL]), (cc(3), &[Range6::FULL])]);
        assert_eq!(six, vec![(Range6::FULL, cc(3))]);
    }

    /// Synthetic 1.4 M-range input (0.6 M IPv4 + 0.8 M IPv6 over 250 countries, plus the
    /// static networks first). Run with `--ignored --nocapture` in release mode for timings.
    #[test]
    #[ignore = "timing report"]
    fn bench_flatten_1_4m() {
        let countries = 250_u32;
        let mut v4: Vec<Vec<Range4>> = vec![Vec::new(); 250];
        for k in 0..600_000_u32 {
            let first = k.wrapping_mul(7_151) << 4;
            let owner = k.wrapping_mul(2_654_435_761) % countries;
            if let (Some(list), Some(r)) = (
                v4.get_mut(usize::try_from(owner).unwrap_or(0)),
                Range4::new(first, first | 0xf),
            ) {
                list.push(r);
            }
        }
        let mut v6: Vec<Vec<Range6>> = vec![Vec::new(); 250];
        for k in 0..800_000_u128 {
            let first = (0x2000_u128 << 112) | (k.wrapping_mul(1_000_003) << 80);
            let owner = usize::try_from(k % 250).unwrap_or(0);
            if let (Some(list), Some(r)) = (
                v6.get_mut(owner),
                Range6::new(first, first | ((1 << 80) - 1)),
            ) {
                list.push(r);
            }
        }
        let s4: Vec<(MapTarget, &[Range4])> = v4
            .iter()
            .enumerate()
            .map(|(i, r)| (cc(u8::try_from(i).unwrap_or(0)), r.as_slice()))
            .collect();
        let s6: Vec<(MapTarget, &[Range6])> = v6
            .iter()
            .enumerate()
            .map(|(i, r)| (cc(u8::try_from(i).unwrap_or(0)), r.as_slice()))
            .collect();
        let started = Instant::now();
        let m4 = flatten4(&s4);
        let m6 = flatten6(&s6);
        let elapsed = started.elapsed();
        println!(
            "flatten 1.4 M ranges -> {} + {} intervals in {elapsed:?}",
            m4.len(),
            m6.len()
        );
        assert!(!m4.is_empty() && !m6.is_empty());
    }
}
