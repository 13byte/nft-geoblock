//! Contract: first-match flattening of prioritised range lists into disjoint intervals, each
//! with the source that decides it.
//! Inputs: `(source, ranges)` lists in precedence order (first wins); ranges may overlap,
//! touch, repeat and sit anywhere in the address space, including `0` and all-ones.
//! Outputs: intervals sorted by first address, pairwise disjoint, covering exactly the union of
//! all input ranges; each names the first source containing it; adjacent intervals
//! (`a.last + 1 == b.first`) never share a source (they are merged); `flatten` also says
//! whether the sources are disjoint: no address lies in ranges of two different sources
//! (overlaps within one source and touching ranges do not count), so that the precedence
//! order decided nothing.
//! Invariants: O(n log n) in the number of ranges (one sort of starts and ends, then a sweep
//! with an ordered set of active lists); no arithmetic wraps at all-ones.
//! Must not: depend on input order within a list, or allocate per address.

use std::collections::BTreeSet;

use crate::country::CountryCode;
use crate::net::{Interval, Range4, Range6};

/// Where a range comes from: the static networks or the list of a country.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum RangeSource {
    Static,
    Country(CountryCode),
}

/// The result of `flatten` (see the module contract).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Flattened<R> {
    pub(crate) intervals: Vec<(R, RangeSource)>,
    /// No address belongs to two different sources.
    pub(crate) disjoint: bool,
}

/// Sweep over sorted `(first, list)` starts and `(last, list)` ends; `lists[i]` is the source of
/// list `i`.
fn sweep<R: Interval>(
    mut starts: Vec<(R::Addr, usize)>,
    mut ends: Vec<(R::Addr, usize)>,
    lists: &[RangeSource],
) -> Flattened<R> {
    starts.sort_unstable();
    ends.sort_unstable();
    let mut counts = vec![0_usize; lists.len()];
    let mut active: BTreeSet<usize> = BTreeSet::new();
    let mut disjoint = true;
    let mut out: Vec<(R, RangeSource)> = Vec::with_capacity(starts.len());
    let emit = |out: &mut Vec<(R, RangeSource)>, first: R::Addr, last: R::Addr, top: usize| {
        let source = lists[top];
        if let Some((previous, previous_source)) = out.last_mut()
            && *previous_source == source
            && R::checked_next(previous.last()) == Some(first)
        {
            *previous = R::spanning(previous.first(), last);
            return;
        }
        out.push((R::spanning(first, last), source));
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
                while let Some(&(at, list)) = starts.get(i)
                    && at == start
                {
                    if counts[list] == 0 {
                        // Until two sources meet, every active list has the same one, so
                        // comparing with any of them is enough.
                        disjoint &= active
                            .first()
                            .is_none_or(|&other| lists[other] == lists[list]);
                        active.insert(list);
                    }
                    counts[list] += 1;
                    i += 1;
                }
            }
            _ => {
                if let Some(&top) = active.first() {
                    emit(&mut out, pos, next_end, top);
                }
                while let Some(&(at, list)) = ends.get(j)
                    && at == next_end
                {
                    counts[list] -= 1;
                    if counts[list] == 0 {
                        active.remove(&list);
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
    Flattened {
        intervals: out,
        disjoint,
    }
}

/// Append `range`, which lies after every range of `out`, merged with the last one when they
/// touch.
pub(crate) fn push_merged<R: Interval>(out: &mut Vec<R>, range: R) {
    if let Some(previous) = out.last_mut()
        && R::checked_next(previous.last()) == Some(range.first())
    {
        *previous = R::spanning(previous.first(), range.last());
        return;
    }
    out.push(range);
}

/// Flatten the sources of one family (see the module contract).
pub(crate) fn flatten<R: Interval>(sources: &[(RangeSource, &[R])]) -> Flattened<R> {
    let n = sources.iter().map(|(_, ranges)| ranges.len()).sum();
    let mut starts = Vec::with_capacity(n);
    let mut ends = Vec::with_capacity(n);
    for (index, (_, ranges)) in sources.iter().enumerate() {
        for range in *ranges {
            starts.push((range.first(), index));
            ends.push((range.last(), index));
        }
    }
    let lists: Vec<RangeSource> = sources.iter().map(|(source, _)| *source).collect();
    sweep(starts, ends, &lists)
}

/// Flatten IPv4 sources (see the module contract).
#[must_use]
pub fn flatten4(sources: &[(RangeSource, &[Range4])]) -> Vec<(Range4, RangeSource)> {
    flatten(sources).intervals
}

/// Flatten IPv6 sources (see the module contract).
#[must_use]
pub fn flatten6(sources: &[(RangeSource, &[Range6])]) -> Vec<(Range6, RangeSource)> {
    flatten(sources).intervals
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{RangeSource, flatten, flatten4, flatten6};
    use crate::country::{CountryCode, KR};
    use crate::net::{Range4, Range6};

    fn cc(i: u8) -> RangeSource {
        let code = CountryCode::from_canonical(
            core::str::from_utf8(&[b'A' + i / 26 % 26, b'A' + i % 26]).unwrap_or("KR"),
        )
        .unwrap_or(KR);
        RangeSource::Country(code)
    }

    fn first_match4(sources: &[(RangeSource, Vec<Range4>)], addr: u32) -> Option<RangeSource> {
        sources
            .iter()
            .find(|(_, ranges)| ranges.iter().any(|r| r.contains(addr)))
            .map(|(t, _)| *t)
    }

    /// True when no address of the small test space is in ranges of two different sources.
    fn one_source_each(sources: &[(RangeSource, Vec<Range4>)]) -> bool {
        (0_u32..90).chain((u32::MAX - 63)..=u32::MAX).all(|addr| {
            let mut holders = sources
                .iter()
                .filter(|(_, ranges)| ranges.iter().any(|r| r.contains(addr)))
                .map(|(source, _)| *source);
            let first = holders.next();
            holders.all(|source| Some(source) == first)
        })
    }

    fn lookup4(flat: &[(Range4, RangeSource)], addr: u32) -> Option<RangeSource> {
        let index = flat.partition_point(|(r, _)| r.last() < addr);
        flat.get(index)
            .filter(|(r, _)| r.contains(addr))
            .map(|(_, t)| *t)
    }

    fn range4() -> impl Strategy<Value = Range4> {
        // Small coordinates near both ends of the space so ranges overlap and touch.
        let edge = prop_oneof![0_u32..64, (u32::MAX - 63)..=u32::MAX];
        (edge.clone(), 0_u32..24)
            .prop_map(|(a, len)| Range4::new(a, a.saturating_add(len)).unwrap())
    }

    fn sources4() -> impl Strategy<Value = Vec<(RangeSource, Vec<Range4>)>> {
        prop::collection::vec(prop::collection::vec(range4(), 0..6), 1..6).prop_map(|lists| {
            lists
                .into_iter()
                .enumerate()
                .map(|(i, ranges)| {
                    // Two lists may have the same source (merging must still be by source).
                    let source = if i == 4 {
                        cc(0)
                    } else {
                        cc(u8::try_from(i).unwrap_or(0))
                    };
                    (source, ranges)
                })
                .collect()
        })
    }

    fn probes4(sources: &[(RangeSource, Vec<Range4>)]) -> Vec<u32> {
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

    fn check_shape4(flat: &[(Range4, RangeSource)]) -> Result<(), TestCaseError> {
        for pair in flat.windows(2) {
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
            let borrowed: Vec<(RangeSource, &[Range4])> =
                sources.iter().map(|(t, r)| (*t, r.as_slice())).collect();
            let flat = flatten4(&borrowed);
            check_shape4(&flat)?;
            prop_assert_eq!(flatten(&borrowed).disjoint, one_source_each(&sources));
            for addr in probes4(&sources) {
                prop_assert_eq!(lookup4(&flat, addr), first_match4(&sources, addr), "addr {}", addr);
            }
            // Every interval boundary is also a correct probe point.
            for (r, t) in &flat {
                prop_assert_eq!(first_match4(&sources, r.first()), Some(*t));
                prop_assert_eq!(first_match4(&sources, r.last()), Some(*t));
            }
        }

        #[test]
        fn flatten6_equals_first_match(raw in prop::collection::vec(prop::collection::vec((prop_oneof![0_u128..40, (u128::MAX - 39)..=u128::MAX], 0_u128..12), 0..6), 1..5)) {
            let sources: Vec<(RangeSource, Vec<Range6>)> = raw
                .iter()
                .enumerate()
                .map(|(i, list)| {
                    let ranges = list
                        .iter()
                        .map(|&(a, len)| Range6::new(a, a.saturating_add(len)).unwrap())
                        .collect();
                    (cc(u8::try_from(i).unwrap_or(0)), ranges)
                })
                .collect();
            let borrowed: Vec<(RangeSource, &[Range6])> =
                sources.iter().map(|(t, r)| (*t, r.as_slice())).collect();
            let flat = flatten6(&borrowed);
            for pair in flat.windows(2) {
                prop_assert!(pair[0].0.last() < pair[1].0.first());
                prop_assert!(!(pair[0].0.last().checked_add(1) == Some(pair[1].0.first()) && pair[0].1 == pair[1].1));
            }
            let first = |addr: u128| sources.iter().find(|(_, rs)| rs.iter().any(|r| r.contains(addr))).map(|(t, _)| *t);
            let look = |addr: u128| {
                let i = flat.partition_point(|(r, _)| r.last() < addr);
                flat.get(i).filter(|(r, _)| r.contains(addr)).map(|(_, t)| *t)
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
    fn only_two_different_sources_at_one_address_are_not_disjoint() {
        let r = |a, b| Range4::new(a, b).unwrap();
        let disjoint = |sources: &[(RangeSource, &[Range4])]| flatten(sources).disjoint;
        let top = u32::MAX;
        // Nothing, touching sources, overlaps and repeats of one source, two lists of one source.
        assert!(disjoint(&[]));
        assert!(disjoint(&[(cc(1), &[r(0, 9)]), (cc(2), &[r(10, top)])]));
        assert!(disjoint(&[(cc(1), &[r(0, 9), r(0, 9), r(5, 20)])]));
        assert!(disjoint(&[(cc(1), &[r(0, 9)]), (cc(1), &[r(5, 20)])]));
        // One shared address: in the middle, at either end of the space, against a country and
        // against the static networks, also when a third source ends first.
        assert!(!disjoint(&[(cc(1), &[r(3, 9)]), (cc(2), &[r(9, 12)])]));
        assert!(!disjoint(&[(cc(1), &[r(0, 0)]), (cc(2), &[r(0, 0)])]));
        assert!(!disjoint(&[
            (RangeSource::Static, &[r(top, top)]),
            (cc(2), &[r(top, top)])
        ]));
        assert!(!disjoint(&[
            (cc(1), &[r(0, 9)]),
            (cc(1), &[r(5, 20)]),
            (cc(2), &[r(20, 30)])
        ]));
    }

    #[test]
    fn full_space_and_empty() {
        assert!(flatten4(&[]).is_empty());
        assert!(flatten4(&[(cc(1), &[])]).is_empty());
        let full = [Range4::new(0, u32::MAX).unwrap()];
        let low = [Range4::new(0, 9).unwrap()];
        let flat = flatten4(&[(cc(1), &low), (cc(2), &full)]);
        assert_eq!(flat.len(), 2);
        assert_eq!(flat[1].0.last(), u32::MAX);
        let six = flatten6(&[
            (cc(3), &[Range6::new(0, u128::MAX).unwrap()]),
            (cc(3), &[Range6::new(0, u128::MAX).unwrap()]),
        ]);
        assert_eq!(six, vec![(Range6::new(0, u128::MAX).unwrap(), cc(3))]);
    }
}
