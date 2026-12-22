//! Contract: canonical form and digest of an interval set (`always4/6`, `src4/6`), used to
//! compare the compiled plan with the kernel's element dump (the deep verification tier).
//! Inputs: ranges in any order. Outputs: the normalised range list and a
//! `SetDigest { count, sha256 }`.
//! Invariants: normalised output is sorted by first address, pairwise disjoint, and no two
//! ranges are adjacent (`a.last + 1 == b.first`); normalisation is idempotent and independent
//! of how a range was split; the digest is SHA-256 over lines `<first>-<last>\n` with
//! addresses as fixed-width lowercase hex (8 or 32 digits).
//! Must not: silently resolve overlaps (they are `OverlappingIntervals`), or wrap at all-ones.

use core::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::canon::Sha256Hex;
use crate::error::CoreError;
use crate::net::{Interval, Range4, Range6};

/// Element count and content hash of a normalised set.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SetDigest {
    pub count: u64,
    pub sha256: Sha256Hex,
}

/// Sort, reject overlaps, merge adjacent ranges.
fn normalize<R: Interval>(mut ranges: Vec<R>) -> Result<Vec<R>, CoreError> {
    ranges.sort_unstable();
    let mut out: Vec<R> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(previous) = out.last_mut() {
            if previous.last() >= range.first() {
                return Err(CoreError::OverlappingIntervals(format!(
                    "{} overlaps {}",
                    previous.nft_text(),
                    range.nft_text()
                )));
            }
            if R::checked_next(previous.last()) == Some(range.first()) {
                *previous = R::spanning(previous.first(), range.last());
                continue;
            }
        }
        out.push(range);
    }
    Ok(out)
}

/// Normalise an IPv4 interval set.
pub fn normalize4(ranges: Vec<Range4>) -> Result<Vec<Range4>, CoreError> {
    normalize(ranges)
}

/// Normalise an IPv6 interval set.
pub fn normalize6(ranges: Vec<Range6>) -> Result<Vec<Range6>, CoreError> {
    normalize(ranges)
}

fn finish(count: usize, hasher: Sha256) -> SetDigest {
    SetDigest {
        count: u64::try_from(count).unwrap_or(u64::MAX),
        sha256: Sha256Hex::from_digest(&hasher.finalize()),
    }
}

/// Digest of an already normalised IPv4 set.
#[must_use]
pub fn digest4(ranges: &[Range4]) -> SetDigest {
    let mut hasher = Sha256::new();
    let mut line = String::new();
    for range in ranges {
        line.clear();
        let _ = writeln!(line, "{:08x}-{:08x}", range.first(), range.last());
        hasher.update(line.as_bytes());
    }
    finish(ranges.len(), hasher)
}

/// Digest of an already normalised IPv6 set.
#[must_use]
pub fn digest6(ranges: &[Range6]) -> SetDigest {
    let mut hasher = Sha256::new();
    let mut line = String::new();
    for range in ranges {
        line.clear();
        let _ = writeln!(line, "{:032x}-{:032x}", range.first(), range.last());
        hasher.update(line.as_bytes());
    }
    finish(ranges.len(), hasher)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::canon::sha256_hex;

    fn range4(a: u32, b: u32) -> Range4 {
        Range4::new(a, b).unwrap_or(Range4::FULL)
    }

    #[test]
    fn merges_adjacent_ranges_only() {
        let normal = normalize4(vec![range4(10, 19), range4(0, 9), range4(21, u32::MAX)]);
        assert_eq!(normal, Ok(vec![range4(0, 19), range4(21, u32::MAX)]));
    }

    #[test]
    fn overlaps_are_rejected() {
        let result = normalize4(vec![range4(0, 10), range4(10, 20)]);
        assert_eq!(
            result,
            Err(CoreError::OverlappingIntervals(
                "0.0.0.0-0.0.0.10 overlaps 0.0.0.10-0.0.0.20".to_owned()
            ))
        );
        let inside = normalize6(vec![
            Range6::FULL,
            Range6::new(5, 5).unwrap_or(Range6::FULL),
        ]);
        assert!(matches!(inside, Err(CoreError::OverlappingIntervals(_))));
    }

    #[test]
    fn digest_line_format() {
        let digest = digest4(&[
            range4(0x0a00_0000, 0x0aff_ffff),
            range4(0xf000_0000, u32::MAX),
        ]);
        assert_eq!(digest.count, 2);
        assert_eq!(
            digest.sha256,
            sha256_hex(b"0a000000-0affffff\nf0000000-ffffffff\n")
        );
        let six = digest6(&[Range6::FULL]);
        let line = format!("{}-{}\n", "0".repeat(32), "f".repeat(32));
        assert_eq!(six.sha256, sha256_hex(line.as_bytes()));
        assert_eq!(
            digest4(&[]),
            SetDigest {
                count: 0,
                sha256: sha256_hex(b"")
            }
        );
    }

    /// Random cut points over the whole space; each piece is in the set or not.
    fn disjoint_set() -> impl Strategy<Value = Vec<Range4>> {
        prop::collection::btree_set(any::<u32>(), 0..24).prop_flat_map(|cuts| {
            let cuts: Vec<u32> = cuts.into_iter().collect();
            let n = cuts.len() + 1;
            prop::collection::vec(any::<bool>(), n).prop_map(move |members| {
                let mut pieces = Vec::new();
                let mut start = 0_u32;
                for (index, member) in members.iter().enumerate() {
                    let end = cuts.get(index).copied().unwrap_or(u32::MAX);
                    if *member && start <= end {
                        pieces.push(range4(start, end));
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
        fn normalize_is_idempotent_and_split_invariant(ranges in disjoint_set(), splits in prop::collection::vec(any::<u32>(), 0..16)) {
            let normal = normalize4(ranges.clone());
            prop_assert!(normal.is_ok());
            let normal = normal.unwrap_or_default();
            prop_assert_eq!(normalize4(normal.clone()), Ok(normal.clone()));

            // Split ranges at random points; the normalised form and digest must not change.
            let mut cuts = splits;
            cuts.sort_unstable();
            let mut parts = Vec::new();
            for range in ranges {
                let mut start = range.first();
                for &cut in &cuts {
                    if cut >= start && cut < range.last() {
                        parts.push(range4(start, cut));
                        start = cut + 1;
                    }
                }
                parts.push(range4(start, range.last()));
            }
            parts.reverse();
            let resplit = normalize4(parts);
            prop_assert_eq!(resplit.as_ref(), Ok(&normal));
            prop_assert_eq!(digest4(&resplit.unwrap_or_default()), digest4(&normal));
            for pair in normal.windows(2) {
                prop_assert!(pair[0].last().checked_add(1).is_some_and(|next| next < pair[1].first()));
            }
        }

        #[test]
        fn normalize6_split_invariant(a in any::<u128>(), b in any::<u128>(), c in any::<u128>()) {
            let (first, last) = (a.min(b), a.max(b));
            prop_assume!(last > first);
            let cut = first + c % (last - first);
            let whole = Range6::new(first, last).unwrap_or(Range6::FULL);
            let normal = normalize6(vec![whole]);
            let parts = vec![
                Range6::new(cut + 1, last).unwrap_or(Range6::FULL),
                Range6::new(first, cut).unwrap_or(Range6::FULL),
            ];
            prop_assert_eq!(normalize6(parts), normal);
        }
    }
}
