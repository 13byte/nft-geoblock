//! Contract: rebuild closed intervals from the elements of an nftables interval set (pure).
//! Inputs: decoded elements in any order, the largest address of the family.
//! Outputs: `(first, last)` intervals sorted by `first`.
//! Invariants: the kernel's rbtree lookup returns the element with the greatest key <= address,
//! and no match when that element is an interval end; a start element at the same key as an
//! end element wins. So a start interval runs to (next key - 1), or to `max` when nothing
//! follows; an end element may be missing when the next interval starts right after, and a
//! leading end element at key 0 (no open interval) is ignored. Elements that carry `key_end`
//! (pipapo layout) are complete intervals by themselves.
//! Must not: merge adjacent intervals (that is `geoblock_core::setdigest`'s normalisation).

use std::collections::BTreeMap;

use super::wire::RawElement;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Interval {
    pub first: u128,
    pub last: u128,
}

/// Rebuilds intervals. `max` is the all-ones address of the family. `Err` names why the
/// elements are not a valid interval set.
pub(crate) fn reconstruct(elements: &[RawElement], max: u128) -> Result<Vec<Interval>, String> {
    let mut intervals = Vec::new();
    // key -> true for a start element, false for an interval end only.
    let mut points: BTreeMap<u128, bool> = BTreeMap::new();
    for element in elements {
        if element.key > max || element.key_end.is_some_and(|end| end > max) {
            return Err(format!("key {:#x} beyond the address space", element.key));
        }
        if element.interval_end {
            points.entry(element.key).or_insert(false);
        } else if let Some(end) = element.key_end {
            if end < element.key {
                return Err(format!("key_end below key at {:#x}", element.key));
            }
            intervals.push(Interval {
                first: element.key,
                last: end,
            });
        } else {
            points.insert(element.key, true);
        }
    }
    let mut open: Option<u128> = None;
    for (key, start) in points {
        if let Some(first) = open.take() {
            // key > first: keys are distinct and ascending.
            intervals.push(Interval {
                first,
                last: key - 1,
            });
        }
        open = start.then_some(key);
    }
    if let Some(first) = open {
        intervals.push(Interval { first, last: max });
    }
    intervals.sort_unstable();
    Ok(intervals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::wire::DumpState;
    use proptest::prelude::*;

    fn start(key: u128) -> RawElement {
        RawElement {
            key,
            interval_end: false,
            key_end: None,
        }
    }

    fn end(key: u128) -> RawElement {
        RawElement {
            key,
            interval_end: true,
            key_end: None,
        }
    }

    fn iv(first: u128, last: u128) -> Interval {
        Interval { first, last }
    }

    const MAX4: u128 = 0xffff_ffff;

    #[test]
    fn captured_src4_dump_reconstructs_the_loaded_set() {
        let mut state = DumpState::new(4, 1);
        state
            .feed(include_bytes!("../../tests/fixtures/src4.bin"))
            .unwrap()
            .unwrap();
        assert_eq!(state.invalid, None);
        let got = reconstruct(&state.elements, MAX4).unwrap();
        let want = vec![
            iv(0x0000_0000, 0x00ff_ffff), // 0.0.0.0/8 at the bottom edge
            iv(0x0a00_0000, 0x0aff_ffff), // 10.0.0.0/8
            iv(0xc612_0000, 0xc612_ffff), // 198.18.0.0/16, adjacent to ...
            iv(0xc613_0000, 0xc613_ffff), // ... 198.19.0.0/16
            iv(0xc633_6400, 0xc633_647f), // 198.51.100.0/25, adjacent to ...
            iv(0xc633_6480, 0xc633_64ff), // ... 198.51.100.128/25
            iv(0xcb00_7100, 0xcb00_71ff), // 203.0.113.0/24
            iv(0xf000_0000, 0xffff_ffff), // 240.0.0.0-255.255.255.255, no end
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn captured_src6_dump_reconstructs_the_loaded_set() {
        let mut state = DumpState::new(16, 1);
        state
            .feed(include_bytes!("../../tests/fixtures/src6.bin"))
            .unwrap()
            .unwrap();
        assert_eq!(state.invalid, None);
        let got = reconstruct(&state.elements, u128::MAX).unwrap();
        let net = |hi: u128| hi << 80;
        let want = vec![
            iv(0, (1 << 112) - 1),
            iv(net(0x2001_0db8_0001), net(0x2001_0db8_0002) - 1),
            iv(net(0x2001_0db8_0002), net(0x2001_0db8_0003) - 1),
            iv(net(0x2001_0db8_0003), net(0x2001_0db8_0004) - 1),
            iv(net(0x2001_0db8_0004), net(0x2001_0db8_0005) - 1),
            iv(net(0x2001_0db8_0005), net(0x2001_0db8_0006) - 1),
            iv(0xfc00 << 112, (0xfe00 << 112) - 1),
            iv(0xffff << 112, u128::MAX),
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn captured_always4_has_a_leading_end_at_zero() {
        let mut state = DumpState::new(4, 1);
        state
            .feed(include_bytes!("../../tests/fixtures/always4.bin"))
            .unwrap()
            .unwrap();
        assert!(
            state
                .elements
                .iter()
                .any(|element| element.interval_end && element.key == 0)
        );
        let got = reconstruct(&state.elements, MAX4).unwrap();
        assert_eq!(got, vec![iv(0xcb00_7100, 0xcb00_71ff)]);
    }

    #[test]
    fn start_wins_over_end_at_the_same_key_in_either_order() {
        let a = reconstruct(&[start(10), end(20), start(20), end(30)], MAX4).unwrap();
        let b = reconstruct(&[end(30), start(20), end(20), start(10)], MAX4).unwrap();
        assert_eq!(a, vec![iv(10, 19), iv(20, 29)]);
        assert_eq!(a, b);
    }

    #[test]
    fn key_end_elements_are_complete_intervals() {
        let pipapo = |key, end| RawElement {
            key,
            interval_end: false,
            key_end: Some(end),
        };
        let got = reconstruct(&[pipapo(5, 9)], MAX4).unwrap();
        assert_eq!(got, vec![iv(5, 9)]);
        assert!(reconstruct(&[pipapo(9, 5)], MAX4).is_err());
        assert!(reconstruct(&[pipapo(5, MAX4 + 1)], MAX4).is_err());
    }

    #[test]
    fn keys_beyond_the_family_are_rejected_and_repeated_starts_are_one() {
        assert!(reconstruct(&[start(MAX4 + 1)], MAX4).is_err());
        assert_eq!(
            reconstruct(&[start(1), start(1)], MAX4).unwrap(),
            vec![iv(1, MAX4)]
        );
        assert_eq!(reconstruct(&[], MAX4).unwrap(), vec![]);
    }

    /// Encodes disjoint intervals the way nft does: a start per interval, an end at last+1
    /// unless last is the maximum (the end may also be dropped when the next interval starts
    /// at last+1, or duplicated by a start at the same key).
    fn encode(intervals: &[Interval], drop_adjacent_ends: bool, max: u128) -> Vec<RawElement> {
        let mut elements = Vec::new();
        for (index, interval) in intervals.iter().enumerate() {
            elements.push(start(interval.first));
            if interval.last == max {
                continue;
            }
            let adjacent = intervals
                .get(index + 1)
                .is_some_and(|next| next.first == interval.last + 1);
            if !(adjacent && drop_adjacent_ends) {
                elements.push(end(interval.last + 1));
            }
        }
        elements.reverse(); // the kernel dumps in descending order
        elements
    }

    fn disjoint(raw: Vec<(u32, u32)>) -> Vec<Interval> {
        let mut points: Vec<(u32, u32)> =
            raw.into_iter().map(|(a, b)| (a.min(b), a.max(b))).collect();
        points.sort_unstable();
        let mut out: Vec<Interval> = Vec::new();
        for (first, last) in points {
            let first = u128::from(first);
            if out.last().is_some_and(|previous| previous.last >= first) {
                continue;
            }
            out.push(iv(first, u128::from(last)));
        }
        out
    }

    proptest! {
        #[test]
        fn reconstruct_inverts_the_kernel_encoding(
            raw in proptest::collection::vec((any::<u32>(), any::<u32>()), 0..40),
            edges in any::<(bool, bool)>(),
            drop_adjacent in any::<bool>(),
        ) {
            let mut raw = raw;
            if edges.0 { raw.push((0, 3)); raw.push((4, 9)); }
            if edges.1 { raw.push((u32::MAX - 3, u32::MAX)); }
            let want = disjoint(raw);
            let elements = encode(&want, drop_adjacent, MAX4);
            prop_assert_eq!(reconstruct(&elements, MAX4).unwrap(), want);
        }
    }
}
