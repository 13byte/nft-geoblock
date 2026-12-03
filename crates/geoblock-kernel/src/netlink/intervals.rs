//! Contract: rebuild closed intervals from the elements of an nftables interval map (pure).
//! Inputs: decoded elements in any order, the largest address of the family.
//! Outputs: `(first, last, target)` intervals sorted by `first`.
//! Invariants: the kernel's rbtree lookup returns the element with the greatest key <= address,
//! and no match when that element is an interval end; a start element at the same key as an
//! end element wins. So a start interval runs to (next key - 1), or to `max` when nothing
//! follows; an end element may be missing when the next interval starts right after, and a
//! leading end element at key 0 (no open interval) is ignored. Elements that carry `key_end`
//! (pipapo layout) are complete intervals by themselves.
//! Must not: merge adjacent intervals (that is `geoblock_core::mapdigest`'s normalisation); accept
//! two different targets for one start key.

use std::collections::BTreeMap;

use super::wire::{RawElement, Target};

/// Linux verdict codes, for naming non-chain targets.
fn verdict_name(code: i32) -> String {
    match code {
        0 => "drop".to_owned(),
        1 => "accept".to_owned(),
        -1 => "continue".to_owned(),
        -2 => "break".to_owned(),
        -5 => "return".to_owned(),
        other => format!("verdict {other}"),
    }
}

/// Name a target is reported under: the bare chain name for `goto` (what
/// `geoblock_core`'s `TablePlan::map_digests` hashes), `jump <chain>` for a jump, the verdict keyword
/// otherwise. Every form but `goto` contains a space or is a keyword, so a goto/jump swap or a
/// plain verdict always changes the digest.
pub(crate) fn target_name(target: &Target) -> String {
    match target {
        Target::Goto(chain) => chain.clone(),
        Target::Jump(chain) => format!("jump {chain}"),
        Target::Verdict(code) => verdict_name(*code),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Interval {
    pub first: u128,
    pub last: u128,
    pub target: String,
}

/// Rebuilds intervals. `max` is the all-ones address of the family. `Err` names why the
/// elements are not a valid interval map.
pub(crate) fn reconstruct(elements: &[RawElement], max: u128) -> Result<Vec<Interval>, String> {
    let mut intervals = Vec::new();
    // key -> Some(target) for a start element, None for an interval end only.
    let mut points: BTreeMap<u128, Option<String>> = BTreeMap::new();
    for element in elements {
        if element.key > max || element.key_end.is_some_and(|end| end > max) {
            return Err(format!("key {:#x} beyond the address space", element.key));
        }
        if element.interval_end {
            points.entry(element.key).or_insert(None);
            continue;
        }
        let target = element
            .target
            .as_ref()
            .map(target_name)
            .ok_or_else(|| format!("start element {:#x} without verdict", element.key))?;
        if let Some(end) = element.key_end {
            if end < element.key {
                return Err(format!("key_end below key at {:#x}", element.key));
            }
            intervals.push(Interval {
                first: element.key,
                last: end,
                target,
            });
            continue;
        }
        match points.get_mut(&element.key) {
            Some(Some(existing)) if *existing != target => {
                return Err(format!(
                    "two verdicts for start {:#x}: {existing} and {target}",
                    element.key
                ));
            }
            Some(slot) => *slot = Some(target),
            None => {
                points.insert(element.key, Some(target));
            }
        }
    }
    let mut open: Option<(u128, String)> = None;
    for (key, start) in points {
        if let Some((first, target)) = open.take() {
            // key > first: keys are distinct and ascending.
            intervals.push(Interval {
                first,
                last: key - 1,
                target,
            });
        }
        open = start.map(|target| (key, target));
    }
    if let Some((first, target)) = open {
        intervals.push(Interval {
            first,
            last: max,
            target,
        });
    }
    intervals.sort_by(|a, b| (a.first, a.last, &a.target).cmp(&(b.first, b.last, &b.target)));
    Ok(intervals)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::wire::DumpState;
    use proptest::prelude::*;

    fn start(key: u128, chain: &str) -> RawElement {
        RawElement {
            key,
            interval_end: false,
            key_end: None,
            target: Some(Target::Goto(chain.into())),
        }
    }

    fn end(key: u128) -> RawElement {
        RawElement {
            key,
            interval_end: true,
            key_end: None,
            target: None,
        }
    }

    fn iv(first: u128, last: u128, target: &str) -> Interval {
        Interval {
            first,
            last,
            target: target.into(),
        }
    }

    const MAX4: u128 = 0xffff_ffff;

    #[test]
    fn captured_src4_dump_reconstructs_the_loaded_map() {
        let mut state = DumpState::new(4, 1);
        state
            .feed(include_bytes!("../../tests/fixtures/src4.bin"))
            .unwrap()
            .unwrap();
        let got = reconstruct(&state.elements, MAX4).unwrap();
        let want = vec![
            iv(0x0000_0000, 0x00ff_ffff, "c4_ZZ"), // 0.0.0.0/8 at the bottom edge
            iv(0x0a00_0000, 0x0aff_ffff, "c4_STATIC"), // 10.0.0.0/8
            iv(0xc612_0000, 0xc612_ffff, "c4_US"), // 198.18.0.0/16, adjacent to ...
            iv(0xc613_0000, 0xc613_ffff, "c4_JP"), // ... 198.19.0.0/16 (other target)
            iv(0xc633_6400, 0xc633_647f, "c4_US"), // 198.51.100.0/25, adjacent to ...
            iv(0xc633_6480, 0xc633_64ff, "c4_US"), // ... 198.51.100.128/25 (same target)
            iv(0xcb00_7100, 0xcb00_71ff, "c4_KR"), // 203.0.113.0/24
            iv(0xf000_0000, 0xffff_ffff, "c4_ZZ"), // 240.0.0.0-255.255.255.255, no end
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn captured_src6_dump_reconstructs_the_loaded_map() {
        let mut state = DumpState::new(16, 1);
        state
            .feed(include_bytes!("../../tests/fixtures/src6.bin"))
            .unwrap()
            .unwrap();
        let got = reconstruct(&state.elements, u128::MAX).unwrap();
        let net = |hi: u128| hi << 80;
        let want = vec![
            iv(0, (1 << 112) - 1, "c6_ZZ"),
            iv(0x2001_0db8_0001 << 80, net(0x2001_0db8_0002) - 1, "c6_KR"),
            iv(net(0x2001_0db8_0002), net(0x2001_0db8_0003) - 1, "c6_US"),
            iv(net(0x2001_0db8_0003), net(0x2001_0db8_0004) - 1, "c6_JP"),
            iv(net(0x2001_0db8_0004), net(0x2001_0db8_0005) - 1, "c6_US"),
            iv(net(0x2001_0db8_0005), net(0x2001_0db8_0006) - 1, "c6_US"),
            iv(0xfc00 << 112, (0xfe00 << 112) - 1, "c6_STATIC"),
            iv(0xffff << 112, u128::MAX, "c6_ZZ"),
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
        assert_eq!(got, vec![iv(0xcb00_7100, 0xcb00_71ff, "c4_KR")]);
    }

    #[test]
    fn captured_jump_goto_and_plain_verdicts() {
        let mut state = DumpState::new(4, 1);
        state
            .feed(include_bytes!("../../tests/fixtures/verdicts.bin"))
            .unwrap()
            .unwrap();
        let got = reconstruct(&state.elements, MAX4).unwrap();
        assert_eq!(
            got,
            vec![
                iv(0xc000_0200, 0xc000_027f, "jump c"),
                iv(0xc000_0280, 0xc000_02ff, "c"),
                iv(0xc633_6400, 0xc633_64ff, "accept"),
                iv(0xcb00_7100, 0xcb00_71ff, "drop"),
            ]
        );
    }

    #[test]
    fn start_wins_over_end_at_the_same_key_in_either_order() {
        let a = reconstruct(&[start(10, "a"), end(20), start(20, "b"), end(30)], MAX4).unwrap();
        let b = reconstruct(&[end(30), start(20, "b"), end(20), start(10, "a")], MAX4).unwrap();
        assert_eq!(a, vec![iv(10, 19, "a"), iv(20, 29, "b")]);
        assert_eq!(a, b);
    }

    #[test]
    fn key_end_elements_and_non_chain_verdicts() {
        let pipapo = RawElement {
            key: 5,
            interval_end: false,
            key_end: Some(9),
            target: Some(Target::Verdict(1)),
        };
        let got = reconstruct(&[pipapo], MAX4).unwrap();
        assert_eq!(got, vec![iv(5, 9, "accept")]);
    }

    #[test]
    fn goto_is_bare_and_other_verdicts_are_distinguishable() {
        let names: Vec<String> = [
            Target::Goto("c4_KR".into()),
            Target::Jump("c4_KR".into()),
            Target::Verdict(1),
            Target::Verdict(0),
            Target::Verdict(-1),
            Target::Verdict(-5),
            Target::Verdict(7),
        ]
        .iter()
        .map(target_name)
        .collect();
        assert_eq!(
            names,
            [
                "c4_KR",
                "jump c4_KR",
                "accept",
                "drop",
                "continue",
                "return",
                "verdict 7"
            ]
        );
    }

    #[test]
    fn inconsistent_elements_are_rejected() {
        assert!(reconstruct(&[start(1, "a"), start(1, "b")], MAX4).is_err());
        assert!(reconstruct(&[start(MAX4 + 1, "a")], MAX4).is_err());
        let no_verdict = RawElement {
            key: 1,
            interval_end: false,
            key_end: None,
            target: None,
        };
        assert!(reconstruct(&[no_verdict], MAX4).is_err());
        assert_eq!(
            reconstruct(&[start(1, "a"), start(1, "a")], MAX4).unwrap(),
            vec![iv(1, MAX4, "a")]
        );
        assert_eq!(reconstruct(&[], MAX4).unwrap(), vec![]);
    }

    /// Encodes disjoint intervals the way nft does: a start per interval, an end at last+1
    /// unless last is the maximum (the end may also be dropped when the next interval starts
    /// at last+1, or duplicated by a start at the same key).
    fn encode(intervals: &[Interval], drop_adjacent_ends: bool, max: u128) -> Vec<RawElement> {
        let mut elements = Vec::new();
        for (index, interval) in intervals.iter().enumerate() {
            elements.push(start(interval.first, &interval.target));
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

    fn disjoint(raw: Vec<(u32, u32, u8)>) -> Vec<Interval> {
        let mut points: Vec<(u32, u32, u8)> = raw
            .into_iter()
            .map(|(a, b, t)| (a.min(b), a.max(b), t))
            .collect();
        points.sort_unstable();
        let mut out: Vec<Interval> = Vec::new();
        for (first, last, target) in points {
            let first = u128::from(first);
            if out.last().is_some_and(|previous| previous.last >= first) {
                continue;
            }
            out.push(iv(
                first,
                u128::from(last),
                &format!("c4_{}", char::from(b'A' + target % 4)),
            ));
        }
        out
    }

    proptest! {
        #[test]
        fn reconstruct_inverts_the_kernel_encoding(
            raw in proptest::collection::vec((any::<u32>(), any::<u32>(), any::<u8>()), 0..40),
            edges in any::<(bool, bool)>(),
            drop_adjacent in any::<bool>(),
        ) {
            let mut raw = raw;
            if edges.0 { raw.push((0, 3, 1)); }
            if edges.1 { raw.push((u32::MAX - 3, u32::MAX, 2)); }
            let want = disjoint(raw);
            let elements = encode(&want, drop_adjacent, MAX4);
            prop_assert_eq!(reconstruct(&elements, MAX4).unwrap(), want);
        }
    }
}
