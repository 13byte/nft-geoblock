//! Contract: the country index file against the reader of nft-geoblock 5.0.1, kept here as the
//! reference of the format (`reference`: the whole file in memory, one column after the other):
//! what `CountryIndex::encode` writes is what it reads, and `IndexFile::open` and
//! `CountryIndex::decode` accept exactly the files it accepts, intact, truncated, extended,
//! changed, and changed with the checksum of the changed content; files longer than one read
//! (every column spans several), and bytes that can no longer be read after the check.
//! Inputs: generated datasets and damage. Outputs: test failures with the shrunk case.
//! Must not: change `reference` without a change of the format's magic.

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;

use geoblock_core::action::Action;
use geoblock_core::ccindex::{CountryIndex, IndexBytes, IndexFile};
use geoblock_core::compile::plan::{compile, compile_index};
use geoblock_core::country::ProtectedCountries;
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Addr, Range4, Range6};
use geoblock_core::rate::LogSettings;
use proptest::prelude::*;
use sha2::{Digest, Sha256};

/// What a file says: `(first, last, token)` per interval.
#[derive(Debug, PartialEq, Eq)]
struct Content {
    sha256: String,
    disjoint: bool,
    v4: Vec<(u32, u32, String)>,
    v6: Vec<(u128, u128, String)>,
}

fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(len)?;
    *rest = tail;
    Some(head)
}

fn numbers<const N: usize>(rest: &mut &[u8], count: usize) -> Option<Vec<u128>> {
    let raw = take(rest, count.checked_mul(N)?)?;
    let value = |bytes: &[u8]| {
        bytes
            .iter()
            .rev()
            .fold(0, |sum, b| sum << 8 | u128::from(*b))
    };
    Some(raw.chunks(N).map(value).collect())
}

fn intervals<const N: usize>(
    rest: &mut &[u8],
    count: usize,
    tokens: &[String],
) -> Option<Vec<(u128, u128, String)>> {
    let first = numbers::<N>(rest, count)?;
    let last = numbers::<N>(rest, count)?;
    let ids = numbers::<2>(rest, count)?;
    let ordered = first.iter().zip(&last).all(|(a, b)| a <= b)
        && last.iter().zip(first.iter().skip(1)).all(|(a, b)| a < b);
    if !ordered {
        return None;
    }
    let token = |id: u128| tokens.get(usize::try_from(id).ok()?).cloned();
    first
        .into_iter()
        .zip(last)
        .zip(ids)
        .map(|((first, last), id)| Some((first, last, token(id)?)))
        .collect()
}

/// The 5.0.1 reader (see the module contract).
fn reference(bytes: &[u8]) -> Option<Content> {
    let (body, digest) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if Sha256::digest(body).as_slice() != digest {
        return None;
    }
    let mut rest = body;
    if take(&mut rest, 8)? != b"NGBCIDX3" {
        return None;
    }
    let sha256 = String::from_utf8(take(&mut rest, 64)?.to_vec()).ok()?;
    if !sha256
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let disjoint = match take(&mut rest, 1)? {
        [0] => false,
        [1] => true,
        _ => return None,
    };
    let count = |rest: &mut &[u8]| usize::try_from(*numbers::<4>(rest, 1)?.first()?).ok();
    let token_count = usize::try_from(*numbers::<2>(&mut rest, 1)?.first()?).ok()?;
    let mut tokens = Vec::new();
    for padded in take(&mut rest, token_count * 8)?.chunks(8) {
        let len = padded.iter().position(|b| *b == 0).unwrap_or(8);
        let (text, padding) = padded.split_at(len);
        if text.is_empty()
            || !text.iter().all(u8::is_ascii_uppercase)
            || padding.iter().any(|b| *b != 0)
        {
            return None;
        }
        tokens.push(String::from_utf8(text.to_vec()).ok()?);
    }
    let (n4, n6) = (count(&mut rest)?, count(&mut rest)?);
    let narrow = |addr: u128| u32::try_from(addr).ok();
    let v4 = intervals::<4>(&mut rest, n4, &tokens)?
        .into_iter()
        .map(|(first, last, token)| Some((narrow(first)?, narrow(last)?, token)))
        .collect::<Option<_>>()?;
    let v6 = intervals::<16>(&mut rest, n6, &tokens)?;
    rest.is_empty().then_some(Content {
        sha256,
        disjoint,
        v4,
        v6,
    })
}

/// `content` with the checksum that belongs to it.
fn summed(mut content: Vec<u8>) -> Vec<u8> {
    let digest = Sha256::digest(&content);
    content.extend_from_slice(&digest);
    content
}

/// Asserts that every reader says the same about `bytes`; true when they accept them.
fn accepted(bytes: &[u8]) -> bool {
    let expected = reference(bytes);
    let file = IndexFile::open(bytes);
    let index = CountryIndex::decode(bytes);
    assert_eq!(file.is_some(), expected.is_some());
    assert_eq!(index.is_some(), expected.is_some());
    let (Some(file), Some(index), Some(expected)) = (file, index, expected) else {
        return false;
    };
    assert_eq!(file.dataset_sha256().as_str(), expected.sha256);
    assert_eq!(file.load().as_ref(), Some(&index));
    // The whole content: `encode` writes these bytes and no others for it.
    assert_eq!(index.encode(), bytes);
    assert_eq!(
        index.interval_counts(),
        (expected.v4.len(), expected.v6.len())
    );
    for (first, last, token) in &expected.v4 {
        assert_eq!(index.token(Addr::V4(*first)), token);
        assert_eq!(index.token(Addr::V4(*last)), token);
    }
    for (first, last, token) in &expected.v6 {
        assert_eq!(index.token(Addr::V6(*first)), token);
        assert_eq!(index.token(Addr::V6(*last)), token);
    }
    true
}

fn small() -> DatasetRanges {
    common::dataset(
        "small",
        &[
            (
                "KR",
                &["192.0.2.0/24", "198.51.100.0/25"],
                &["2001:db8:1::/48"],
            ),
            (
                "US",
                &["198.51.100.128/25"],
                &["2001:db8:2::/48", "2001:db8:4::/48"],
            ),
        ],
    )
}

#[test]
fn every_changed_bit_and_every_cut_of_a_file_is_refused_or_read_alike() {
    let good = CountryIndex::build(&small()).encode();
    assert!(accepted(&good));
    let body = good.len() - 32;
    let mut still_read = 0_u32;
    for at in 0..good.len() {
        assert!(!accepted(&good[..at]), "cut at {at}");
        for bit in 0..8 {
            let mut damaged = good.clone();
            damaged[at] ^= 1 << bit;
            assert!(!accepted(&damaged), "byte {at} bit {bit}");
            // The same change with a checksum that fits: read when the content could have been
            // written, by all readers or by none.
            if at < body {
                still_read += u32::from(accepted(&summed(damaged[..body].to_vec())));
            }
        }
        if at < body {
            assert!(!accepted(&summed(good[..at].to_vec())), "cut at {at}");
        }
    }
    assert!(still_read > 0);
    let mut longer = good[..body].to_vec();
    longer.push(0);
    assert!(!accepted(&summed(longer)));
    assert!(!accepted(&[good.as_slice(), &[0]].concat()));
}

proptest! {
    #[test]
    fn a_file_is_read_as_the_reference_reads_it(
        ranges4 in prop::collection::vec((0_usize..4, 0_u32..64, 0_u32..6), 0..20),
        ranges6 in prop::collection::vec((0_usize..4, 0_u128..64, 0_u128..6), 0..20),
        changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..3),
        cut in prop::option::of(any::<prop::sample::Index>()),
        sum in any::<bool>(),
    ) {
        let codes = ["AA", "KR", "US", "ZZ"].map(common::cc);
        let mut countries: BTreeMap<_, CountryRanges> = BTreeMap::new();
        for (which, first, span) in ranges4 {
            countries.entry(codes[which]).or_default().v4.extend(Range4::new(first, first + span));
        }
        for (which, first, span) in ranges6 {
            countries.entry(codes[which]).or_default().v6.extend(Range6::new(first, first + span));
        }
        let data = DatasetRanges { sha256: small().sha256, countries };
        let good = CountryIndex::build(&data).encode();
        prop_assert!(accepted(&good));
        let mut content = good[..good.len() - 32].to_vec();
        for (at, value) in changes {
            let at = at.index(content.len());
            content[at] = value;
        }
        if let Some(cut) = cut {
            content.truncate(cut.index(content.len()));
        }
        if sum {
            accepted(&summed(content));
        } else {
            content.extend_from_slice(&good[good.len() - 32..]);
            prop_assert_eq!(accepted(&content), content == good);
        }
    }
}

/// The bytes of a file that can stop being readable, and the longest read of them.
struct Watched<'a> {
    bytes: &'a [u8],
    readable: Cell<bool>,
    longest: Cell<usize>,
}

impl IndexBytes for &Watched<'_> {
    fn size(&self) -> usize {
        self.bytes.len()
    }

    fn read_at(&self, at: usize, out: &mut [u8]) -> Option<()> {
        self.longest.set(self.longest.get().max(out.len()));
        self.bytes.read_at(at, out).filter(|()| self.readable.get())
    }
}

/// Three countries in turn, 40000 single addresses per family with a gap after every third
/// one: every column takes several reads.
fn large() -> DatasetRanges {
    let codes = ["AA", "KR", "US"].map(common::cc);
    let mut countries = codes.map(|_| CountryRanges::default());
    for n in 0_u32..40_000 {
        let step = n + n / 3;
        let (four, six) = (0xc600_0000 + step, (0x2001_0db8 << 96) + u128::from(step));
        let ranges = &mut countries[usize::try_from(n % 3).unwrap_or(0)];
        ranges.v4.extend(Range4::new(four, four));
        ranges.v6.extend(Range6::new(six, six));
    }
    DatasetRanges {
        sha256: small().sha256,
        countries: codes.into_iter().zip(countries).collect(),
    }
}

#[test]
fn a_file_longer_than_one_read_gives_the_plan_of_the_ranges_until_it_cannot_be_read() {
    let data = large();
    let bytes = CountryIndex::build(&data).encode();
    assert!(accepted(&bytes));
    let watched = Watched {
        bytes: &bytes,
        readable: Cell::new(true),
        longest: Cell::new(0),
    };
    let index = IndexFile::open(&watched)
        .and_then(|file| file.into_table_index(&data.catalog()))
        .unwrap();
    let (kr, logging) = (ProtectedCountries::default(), LogSettings::default());
    let policies = [
        common::rules(&[]),
        common::rules(&[("AA", Action::Allow)]),
        common::rules(&[("AA", Action::Allow), ("US", Action::Block)]),
    ];
    for rules in &policies {
        let plan = compile(&data, rules, &kr, logging).unwrap();
        let from_index = compile_index(&index, rules, &kr, logging);
        assert_eq!(from_index, Ok(Some(plan)));
    }
    let probes: Vec<Addr> = (0_u32..54_000)
        .step_by(7)
        .flat_map(|n| {
            let six = (0x2001_0db8 << 96) + u128::from(n);
            [Addr::V4(0xc600_0000 + n), Addr::V6(six)]
        })
        .chain([
            Addr::V4(0),
            Addr::V4(u32::MAX),
            Addr::V6(0),
            Addr::V6(u128::MAX),
        ])
        .collect();
    let restricted = index.restricted_to(&probes);
    assert_eq!(restricted.as_ref(), Some(&data.restricted_to(&probes)));
    assert_eq!(restricted.map(|data| data.countries.len()), Some(3));
    // The file is never in memory as a whole.
    assert!(
        watched.longest.get() <= 1 << 16,
        "{}",
        watched.longest.get()
    );

    watched.readable.set(false);
    assert_eq!(compile_index(&index, &policies[0], &kr, logging), Ok(None));
    assert_eq!(index.restricted_to(&probes), None);
    assert!(IndexFile::open(&watched).is_none());
}

#[test]
fn intervals_out_of_order_across_two_reads_are_refused() {
    let bytes = CountryIndex::build(&large()).encode();
    let content = reference(&bytes).unwrap();
    let (n4, n6) = (content.v4.len(), content.v6.len());
    let columns = bytes.len() - 32 - n4 * 10 - n6 * 34;
    // (where the family's first addresses begin, intervals, bytes per address)
    for (start, count, width) in [(columns, n4, 4), (columns + n4 * 10, n6, 16)] {
        for index in [1, (1 << 16) / width - 1, (1 << 16) / width, count - 1] {
            // The interval begins on the last address of the one before it.
            let mut body = bytes[..bytes.len() - 32].to_vec();
            let before = start + (count + index - 1) * width;
            body.copy_within(before..before + width, start + index * width);
            assert!(!accepted(&summed(body)), "interval {index}, {width} bytes");
        }
    }
}
