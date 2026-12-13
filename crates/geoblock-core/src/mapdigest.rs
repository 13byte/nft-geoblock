//! Contract: canonical form and digest of an interval verdict map (`always4/6`, `src4/6`), used
//! to compare the compiled plan with the kernel's element dump (the deep verification tier).
//! Inputs: `(range, target)` pairs in any order. Outputs: the normalised interval list and a
//! `MapDigest { count, sha256 }`.
//! Invariants: normalised output is sorted by first address, pairwise disjoint, and no two
//! adjacent intervals (`a.last + 1 == b.first`) share a target; normalisation is idempotent and
//! independent of how an interval was split; the digest is SHA-256 over lines
//! `<first>-<last> <target>\n` with addresses as fixed-width lowercase hex (8 or 32 digits).
//! Must not: silently resolve overlaps (they are `OverlappingIntervals`), or wrap at all-ones.

use core::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canon::Sha256Hex;
use crate::error::CoreError;
use crate::net::{Interval, Range4, Range6};

/// Element count and content hash of a normalised map.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MapDigest {
    pub count: u64,
    pub sha256: Sha256Hex,
}

/// Sort, reject overlaps, merge adjacent same-target intervals.
fn normalize<R: Interval>(mut items: Vec<(R, String)>) -> Result<Vec<(R, String)>, CoreError> {
    items.sort_unstable();
    let mut out: Vec<(R, String)> = Vec::with_capacity(items.len());
    for (range, target) in items {
        if let Some((previous, previous_target)) = out.last_mut() {
            if previous.last() >= range.first() {
                return Err(CoreError::OverlappingIntervals(format!(
                    "{} -> {previous_target} overlaps {} -> {target}",
                    previous.nft_text(),
                    range.nft_text()
                )));
            }
            if R::checked_next(previous.last()) == Some(range.first()) && *previous_target == target
            {
                *previous = R::spanning(previous.first(), range.last());
                continue;
            }
        }
        out.push((range, target));
    }
    Ok(out)
}

/// Normalise an IPv4 interval map.
pub fn normalize4(items: Vec<(Range4, String)>) -> Result<Vec<(Range4, String)>, CoreError> {
    normalize(items)
}

/// Normalise an IPv6 interval map.
pub fn normalize6(items: Vec<(Range6, String)>) -> Result<Vec<(Range6, String)>, CoreError> {
    normalize(items)
}

fn finish(count: usize, hasher: Sha256) -> MapDigest {
    MapDigest {
        count: u64::try_from(count).unwrap_or(u64::MAX),
        sha256: Sha256Hex::from_digest(&hasher.finalize()),
    }
}

/// Digest of an already normalised IPv4 map.
#[must_use]
pub fn digest4(items: &[(Range4, String)]) -> MapDigest {
    let mut hasher = Sha256::new();
    let mut line = String::new();
    for (range, target) in items {
        line.clear();
        let _ = writeln!(line, "{:08x}-{:08x} {target}", range.first(), range.last());
        hasher.update(line.as_bytes());
    }
    finish(items.len(), hasher)
}

/// Digest of an already normalised IPv6 map.
#[must_use]
pub fn digest6(items: &[(Range6, String)]) -> MapDigest {
    let mut hasher = Sha256::new();
    let mut line = String::new();
    for (range, target) in items {
        line.clear();
        let _ = writeln!(
            line,
            "{:032x}-{:032x} {target}",
            range.first(),
            range.last()
        );
        hasher.update(line.as_bytes());
    }
    finish(items.len(), hasher)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::canon::sha256_hex;

    fn range4(a: u32, b: u32) -> Range4 {
        Range4::new(a, b).unwrap_or(Range4::FULL)
    }

    fn target(text: &str) -> String {
        text.to_owned()
    }

    #[test]
    fn merges_adjacent_same_target_only() {
        let items = vec![
            (range4(10, 19), target("goto c4_US")),
            (range4(0, 9), target("goto c4_US")),
            (range4(20, 29), target("goto c4_JP")),
            (range4(31, u32::MAX), target("goto c4_JP")),
        ];
        let normal = normalize4(items);
        assert_eq!(
            normal,
            Ok(vec![
                (range4(0, 19), target("goto c4_US")),
                (range4(20, 29), target("goto c4_JP")),
                (range4(31, u32::MAX), target("goto c4_JP")),
            ])
        );
    }

    #[test]
    fn overlaps_are_rejected() {
        let result = normalize4(vec![
            (range4(0, 10), target("a")),
            (range4(10, 20), target("a")),
        ]);
        assert!(matches!(result, Err(CoreError::OverlappingIntervals(_))));
        let same = normalize6(vec![
            (Range6::FULL, target("a")),
            (Range6::new(5, 5).unwrap_or(Range6::FULL), target("b")),
        ]);
        assert!(matches!(same, Err(CoreError::OverlappingIntervals(_))));
    }

    #[test]
    fn digest_line_format() {
        let items = vec![(range4(0x0a00_0000, 0x0aff_ffff), target("goto c4_KR"))];
        let digest = digest4(&items);
        assert_eq!(digest.count, 1);
        assert_eq!(digest.sha256, sha256_hex(b"0a000000-0affffff goto c4_KR\n"));
        let six = digest6(&[(Range6::FULL, target("x"))]);
        let line = format!("{}-{} x\n", "0".repeat(32), "f".repeat(32));
        assert_eq!(six.sha256, sha256_hex(line.as_bytes()));
        assert_eq!(
            digest4(&[]),
            MapDigest {
                count: 0,
                sha256: sha256_hex(b"")
            }
        );
    }

    fn disjoint_map() -> impl Strategy<Value = Vec<(u32, u32, u8)>> {
        // Random cut points over the whole space; each piece gets one of three targets or none.
        prop::collection::btree_set(any::<u32>(), 0..24).prop_flat_map(|cuts| {
            let cuts: Vec<u32> = cuts.into_iter().collect();
            let n = cuts.len() + 1;
            prop::collection::vec(0_u8..4, n).prop_map(move |labels| {
                let mut pieces = Vec::new();
                let mut start = 0_u32;
                for (index, label) in labels.iter().enumerate() {
                    let end = cuts.get(index).copied().unwrap_or(u32::MAX);
                    if *label < 3 && start <= end {
                        pieces.push((start, end, *label));
                    }
                    match end.checked_add(1) {
                        Some(next) => start = next,
                        None => break,
                    }
                }
                pieces
            })
        })
    }

    proptest! {
        #[test]
        fn normalize_is_idempotent_and_split_invariant(pieces in disjoint_map(), splits in prop::collection::vec(any::<u32>(), 0..16)) {
            let items: Vec<(Range4, String)> =
                pieces.iter().map(|&(a, b, l)| (range4(a, b), format!("goto c4_{l}"))).collect();
            let normal = normalize4(items.clone());
            prop_assert!(normal.is_ok());
            let normal = normal.unwrap_or_default();
            prop_assert_eq!(normalize4(normal.clone()), Ok(normal.clone()));

            // Split pieces at random points; the normalised form and digest must not change.
            let mut split_items = Vec::new();
            for (range, target) in items {
                let mut start = range.first();
                for &cut in &splits {
                    if cut >= start && cut < range.last() {
                        split_items.push((range4(start, cut), target.clone()));
                        start = cut + 1;
                    }
                }
                split_items.push((range4(start, range.last()), target));
            }
            split_items.reverse();
            let resplit = normalize4(split_items);
            prop_assert_eq!(resplit.as_ref(), Ok(&normal));
            prop_assert_eq!(digest4(&resplit.unwrap_or_default()), digest4(&normal));
            for pair in normal.windows(2) {
                prop_assert!(pair[0].0.last() < pair[1].0.first());
                prop_assert!(!(pair[0].0.last() + 1 == pair[1].0.first() && pair[0].1 == pair[1].1));
            }
        }

        #[test]
        fn normalize6_split_invariant(a in any::<u128>(), b in any::<u128>(), c in any::<u128>()) {
            let (first, last) = (a.min(b), a.max(b));
            prop_assume!(last > first);
            let cut = first + c % (last - first);
            let whole = Range6::new(first, last).unwrap_or(Range6::FULL);
            let normal = normalize6(vec![(whole, target("x"))]);
            let parts = vec![
                (Range6::new(cut + 1, last).unwrap_or(Range6::FULL), target("x")),
                (Range6::new(first, cut).unwrap_or(Range6::FULL), target("x")),
            ];
            prop_assert_eq!(normalize6(parts), normal);
        }
    }
}
