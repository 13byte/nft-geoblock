//! Contract: the country index: which token (`STATIC`, a country code, or `UNKNOWN`) a log
//! record carries for a source address, and the index file format.
//! Inputs: the ranges of a dataset (`build`), or the bytes of an index file (`decode`).
//! Outputs: `CountryIndex` with `token(addr)`; `encode()` bytes.
//! Invariants:
//! - precedence where ranges overlap: the static networks first, then the countries in
//!   ascending code order (the order the dataset lists them); an address in no range is
//!   `UNKNOWN`; the index does not depend on the policy or on the protected countries;
//! - intervals are sorted by first address and pairwise disjoint in each family; a lookup is
//!   one binary search;
//! - file layout (little endian): magic `NGBCIDX2`, the dataset SHA-256 as 64 hex characters,
//!   `u16` token count, 8 zero-padded bytes per token, `u32` IPv4 and `u32` IPv6 interval counts,
//!   IPv4 first addresses, last addresses (`u32` each) and token ids (`u16`), the same for IPv6
//!   (`u128` addresses), then the SHA-256 (32 raw bytes) of everything before it;
//! - `decode` returns `None` for anything `encode` would not have written (wrong magic, length,
//!   checksum, token text, token id, interval order), so a damaged file is rebuilt, never
//!   trusted; `decode(encode(x)) == x`;
//! - the file is keyed by the dataset only, so the magic also names the static networks it
//!   was built with: `NGBCIDX1` (4.1.0 and older) included Cloudflare's ranges, and a file of
//!   the same dataset written by such a release is rebuilt, never trusted.
//!
//! Must not: do I/O, or resolve a lookup through anything but the interval arrays; keep the
//! magic when the static networks change.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::canon::Sha256Hex;
use crate::compile::intervals::{RangeSource, flatten4, flatten6};
use crate::country::CountryCode;
use crate::dataset::DatasetRanges;
use crate::net::{Addr, Range4, Range6};
use crate::statics::{static_ranges4, static_ranges6};

/// Token of an address in no range of the index.
pub const TOKEN_UNKNOWN: &str = "UNKNOWN";
/// Token of the static networks.
pub const TOKEN_STATIC: &str = "STATIC";

/// Format and static networks of the file: `NGBCIDX1` files (4.1.0 and older) count
/// Cloudflare's ranges as `STATIC`, so they are rebuilt rather than read.
const MAGIC: &[u8; 8] = b"NGBCIDX2";
const TOKEN_WIDTH: usize = 8;
const DIGEST_LEN: usize = 32;

/// A token of at most `TOKEN_WIDTH` ASCII upper-case letters.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Token {
    bytes: [u8; TOKEN_WIDTH],
    len: u8,
}

impl Token {
    fn new(text: &str) -> Option<Token> {
        let raw = text.as_bytes();
        if raw.is_empty() || raw.len() > TOKEN_WIDTH || !raw.iter().all(u8::is_ascii_uppercase) {
            return None;
        }
        let mut bytes = [0; TOKEN_WIDTH];
        bytes.get_mut(..raw.len())?.copy_from_slice(raw);
        Some(Token {
            bytes,
            len: u8::try_from(raw.len()).ok()?,
        })
    }

    /// From the zero-padded file form.
    fn from_padded(padded: &[u8]) -> Option<Token> {
        let len = padded.iter().position(|b| *b == 0).unwrap_or(padded.len());
        let (text, padding) = padded.split_at(len);
        if padding.iter().any(|b| *b != 0) {
            return None;
        }
        Token::new(core::str::from_utf8(text).ok()?)
    }

    fn as_str(&self) -> &str {
        self.bytes
            .get(..usize::from(self.len))
            .and_then(|raw| core::str::from_utf8(raw).ok())
            .unwrap_or(TOKEN_UNKNOWN)
    }
}

/// The index of one dataset (see the module contract).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CountryIndex {
    dataset_sha256: Sha256Hex,
    tokens: Vec<Token>,
    first4: Vec<u32>,
    last4: Vec<u32>,
    token4: Vec<u16>,
    first6: Vec<u128>,
    last6: Vec<u128>,
    token6: Vec<u16>,
}

/// Sequential reader over the file bytes.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.bytes.split_at_checked(len)?;
        self.bytes = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn column<T, const N: usize>(
        &mut self,
        count: usize,
        read: fn([u8; N]) -> T,
    ) -> Option<Vec<T>> {
        let raw = self.take(count.checked_mul(N)?)?;
        Some(raw.as_chunks::<N>().0.iter().copied().map(read).collect())
    }
}

/// True when the intervals are well formed, ascending and disjoint, with known token ids.
fn consistent<A: Copy + Ord>(first: &[A], last: &[A], token: &[u16], tokens: usize) -> bool {
    first.len() == last.len()
        && first.len() == token.len()
        && first.iter().zip(last).all(|(a, b)| a <= b)
        && last.iter().zip(first.iter().skip(1)).all(|(a, b)| a < b)
        && token.iter().all(|id| usize::from(*id) < tokens)
}

impl CountryIndex {
    /// The index of `dataset` (see the module contract for the precedence).
    #[must_use]
    pub fn build(dataset: &DatasetRanges) -> CountryIndex {
        let statics4 = static_ranges4();
        let statics6 = static_ranges6();
        let mut sources4: Vec<(RangeSource, &[Range4])> = vec![(RangeSource::Static, &statics4)];
        let mut sources6: Vec<(RangeSource, &[Range6])> = vec![(RangeSource::Static, &statics6)];
        // Token ids follow the source order: 0 is STATIC, then the countries ascending.
        let mut tokens: Vec<Token> = Token::new(TOKEN_STATIC).into_iter().collect();
        let mut ids: BTreeMap<CountryCode, u16> = BTreeMap::new();
        for (code, ranges) in &dataset.countries {
            sources4.push((RangeSource::Country(*code), &ranges.v4));
            sources6.push((RangeSource::Country(*code), &ranges.v6));
            ids.insert(*code, u16::try_from(tokens.len()).unwrap_or(0));
            tokens.extend(Token::new(code.as_str()));
        }
        let id = |source: RangeSource| -> u16 {
            match source {
                RangeSource::Static => 0,
                RangeSource::Country(code) => ids.get(&code).copied().unwrap_or(0),
            }
        };
        let flat4 = flatten4(&sources4);
        let flat6 = flatten6(&sources6);
        CountryIndex {
            dataset_sha256: dataset.sha256.clone(),
            first4: flat4.iter().map(|(range, _)| range.first()).collect(),
            last4: flat4.iter().map(|(range, _)| range.last()).collect(),
            token4: flat4.iter().map(|(_, source)| id(*source)).collect(),
            first6: flat6.iter().map(|(range, _)| range.first()).collect(),
            last6: flat6.iter().map(|(range, _)| range.last()).collect(),
            token6: flat6.iter().map(|(_, source)| id(*source)).collect(),
            tokens,
        }
    }

    /// The dataset this index was built from.
    #[must_use]
    pub fn dataset_sha256(&self) -> &Sha256Hex {
        &self.dataset_sha256
    }

    /// Interval counts `(IPv4, IPv6)`.
    #[must_use]
    pub fn interval_counts(&self) -> (usize, usize) {
        (self.first4.len(), self.first6.len())
    }

    fn token_text(&self, id: Option<&u16>) -> &str {
        id.and_then(|id| self.tokens.get(usize::from(*id)))
            .map_or(TOKEN_UNKNOWN, Token::as_str)
    }

    /// The token of `addr`: `STATIC`, a country code, or `UNKNOWN`.
    #[must_use]
    pub fn token(&self, addr: Addr) -> &str {
        match addr {
            Addr::V4(addr) => {
                let after = self.first4.partition_point(|first| *first <= addr);
                let Some(index) = after.checked_sub(1) else {
                    return TOKEN_UNKNOWN;
                };
                if self.last4.get(index).is_some_and(|last| *last >= addr) {
                    self.token_text(self.token4.get(index))
                } else {
                    TOKEN_UNKNOWN
                }
            }
            Addr::V6(addr) => {
                let after = self.first6.partition_point(|first| *first <= addr);
                let Some(index) = after.checked_sub(1) else {
                    return TOKEN_UNKNOWN;
                };
                if self.last6.get(index).is_some_and(|last| *last >= addr) {
                    self.token_text(self.token6.get(index))
                } else {
                    TOKEN_UNKNOWN
                }
            }
        }
    }

    /// The index file bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (n4, n6) = self.interval_counts();
        let mut out = Vec::with_capacity(
            MAGIC.len()
                + 64
                + 10
                + self.tokens.len() * TOKEN_WIDTH
                + n4 * 10
                + n6 * 34
                + DIGEST_LEN,
        );
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(self.dataset_sha256.as_str().as_bytes());
        out.extend_from_slice(
            &u16::try_from(self.tokens.len())
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        for token in &self.tokens {
            out.extend_from_slice(&token.bytes);
        }
        out.extend_from_slice(&u32::try_from(n4).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&u32::try_from(n6).unwrap_or(u32::MAX).to_le_bytes());
        for value in self.first4.iter().chain(&self.last4) {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for value in &self.token4 {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for value in self.first6.iter().chain(&self.last6) {
            out.extend_from_slice(&value.to_le_bytes());
        }
        for value in &self.token6 {
            out.extend_from_slice(&value.to_le_bytes());
        }
        let digest = Sha256::digest(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// The index stored in `bytes`; `None` unless they are exactly what `encode` writes.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<CountryIndex> {
        let (body, digest) = bytes.split_at_checked(bytes.len().checked_sub(DIGEST_LEN)?)?;
        if Sha256::digest(body).as_slice() != digest {
            return None;
        }
        let mut reader = Reader { bytes: body };
        if reader.take(MAGIC.len())? != MAGIC {
            return None;
        }
        let dataset_sha256 = Sha256Hex::parse(core::str::from_utf8(reader.take(64)?).ok()?).ok()?;
        let token_count = usize::from(reader.u16()?);
        let tokens: Vec<Token> = reader
            .take(token_count.checked_mul(TOKEN_WIDTH)?)?
            .as_chunks::<TOKEN_WIDTH>()
            .0
            .iter()
            .map(|padded| Token::from_padded(padded))
            .collect::<Option<_>>()?;
        let n4 = usize::try_from(reader.u32()?).ok()?;
        let n6 = usize::try_from(reader.u32()?).ok()?;
        let index = CountryIndex {
            dataset_sha256,
            first4: reader.column(n4, u32::from_le_bytes)?,
            last4: reader.column(n4, u32::from_le_bytes)?,
            token4: reader.column(n4, u16::from_le_bytes)?,
            first6: reader.column(n6, u128::from_le_bytes)?,
            last6: reader.column(n6, u128::from_le_bytes)?,
            token6: reader.column(n6, u16::from_le_bytes)?,
            tokens,
        };
        let sound = reader.bytes.is_empty()
            && consistent(
                &index.first4,
                &index.last4,
                &index.token4,
                index.tokens.len(),
            )
            && consistent(
                &index.first6,
                &index.last6,
                &index.token6,
                index.tokens.len(),
            );
        sound.then_some(index)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use proptest::prelude::*;

    use super::{CountryIndex, TOKEN_STATIC, TOKEN_UNKNOWN};
    use crate::canon::Sha256Hex;
    use crate::country::CountryCode;
    use crate::dataset::{CountryRanges, DatasetRanges};
    use crate::net::{Addr, Range4, Range6, parse_addr, parse_cidr4, parse_cidr6};
    use crate::statics::static_ranges4;

    fn cc(text: &str) -> CountryCode {
        CountryCode::from_canonical(text).unwrap()
    }

    fn dataset(rows: &[(&str, &[&str], &[&str])]) -> DatasetRanges {
        let countries: BTreeMap<CountryCode, CountryRanges> = rows
            .iter()
            .map(|(code, v4, v6)| {
                let ranges = CountryRanges {
                    v4: v4.iter().map(|t| parse_cidr4(t).unwrap()).collect(),
                    v6: v6.iter().map(|t| parse_cidr6(t).unwrap()).collect(),
                };
                (cc(code), ranges)
            })
            .collect();
        DatasetRanges {
            sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            countries,
        }
    }

    fn token<'a>(index: &'a CountryIndex, text: &str) -> &'a str {
        index.token(parse_addr(text).unwrap())
    }

    #[test]
    fn tokens_follow_static_then_ascending_country_precedence() {
        let index = CountryIndex::build(&dataset(&[
            (
                "KR",
                &["192.0.2.0/24", "203.0.113.0/25"],
                &["2001:db8:1::/48"],
            ),
            ("AA", &["203.0.113.0/24"], &["2001:db8::/32"]),
            (
                "US",
                &["198.18.5.0/24", "9.0.0.0/8", "10.0.0.0/8"],
                &["fc00::/6"],
            ),
        ]));
        assert_eq!(token(&index, "192.0.2.57"), "KR");
        // AA sorts before KR and wins the shared half; it also owns the other half.
        assert_eq!(token(&index, "203.0.113.5"), "AA");
        assert_eq!(token(&index, "203.0.113.200"), "AA");
        assert_eq!(token(&index, "2001:db8:1::7"), "AA");
        // Static networks win over a country that lists the same addresses; the rest of the
        // country's ranges stay its own.
        assert_eq!(token(&index, "10.1.2.3"), TOKEN_STATIC);
        assert_eq!(token(&index, "9.255.255.255"), "US");
        assert_eq!(token(&index, "fd00::1"), TOKEN_STATIC);
        assert_eq!(token(&index, "fe00::1"), "US");
        assert_eq!(token(&index, "fe80::1"), TOKEN_STATIC);
        // Outside every range, at both ends of the address space too.
        for outside in [
            "0.0.0.0",
            "198.18.4.255",
            "198.18.6.0",
            "255.255.255.255",
            "::",
            "2001:db9::",
        ] {
            assert_eq!(token(&index, outside), TOKEN_UNKNOWN, "{outside}");
        }
        assert_eq!(token(&index, "198.18.5.0"), "US");
        assert_eq!(token(&index, "198.18.5.255"), "US");
    }

    #[test]
    fn an_empty_dataset_still_knows_the_static_networks() {
        let index = CountryIndex::build(&dataset(&[]));
        assert_eq!(token(&index, "192.168.1.1"), TOKEN_STATIC);
        assert_eq!(token(&index, "8.8.8.8"), TOKEN_UNKNOWN);
        assert_eq!(CountryIndex::decode(&index.encode()), Some(index));
    }

    #[test]
    fn the_file_round_trips_and_damage_is_refused() {
        let index = CountryIndex::build(&dataset(&[
            ("KR", &["192.0.2.0/24"], &["2001:db8:1::/48"]),
            (
                "US",
                &["198.51.100.0/24"],
                &["2001:db8:2::/48", "2001:db8:4::/48"],
            ),
        ]));
        let bytes = index.encode();
        assert_eq!(CountryIndex::decode(&bytes).as_ref(), Some(&index));
        assert_eq!(index.dataset_sha256().as_str(), "a".repeat(64));
        // Every single flipped byte, every truncation and any trailing byte is refused.
        for at in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[at] ^= 0x01;
            assert_eq!(CountryIndex::decode(&damaged), None, "byte {at}");
            assert_eq!(CountryIndex::decode(&bytes[..at]), None, "cut at {at}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(CountryIndex::decode(&longer), None);
    }

    /// A file with a valid checksum whose content `encode` would never write.
    #[test]
    fn a_well_summed_file_with_bad_content_is_refused() {
        use sha2::{Digest, Sha256};
        let index = CountryIndex::build(&dataset(&[("KR", &["192.0.2.0/24"], &[])]));
        let bytes = index.encode();
        let body_len = bytes.len() - 32;
        let resum = |mut body: Vec<u8>| {
            let digest = Sha256::digest(&body);
            body.extend_from_slice(&digest);
            body
        };
        assert!(CountryIndex::decode(&resum(bytes[..body_len].to_vec())).is_some());
        // A token id beyond the table: the IPv4 token column is the last 2 * n4 bytes.
        let mut body = bytes[..body_len].to_vec();
        let last = body.len() - 1;
        body[last] = 0x7f;
        assert_eq!(CountryIndex::decode(&resum(body)), None);
        // A lower-case token.
        let mut body = bytes[..body_len].to_vec();
        body[8 + 64 + 2] = b's';
        assert_eq!(CountryIndex::decode(&resum(body)), None);
    }

    fn reference(dataset: &DatasetRanges, addr: u32) -> String {
        if static_ranges4().iter().any(|r| r.contains(addr)) {
            return TOKEN_STATIC.to_owned();
        }
        dataset
            .countries
            .iter()
            .find(|(_, ranges)| ranges.v4.iter().any(|r| r.contains(addr)))
            .map_or_else(
                || TOKEN_UNKNOWN.to_owned(),
                |(code, _)| code.as_str().to_owned(),
            )
    }

    proptest! {
        /// The index agrees with a linear first-match scan, also where ranges overlap.
        #[test]
        fn lookups_equal_a_linear_scan(
            ranges in proptest::collection::vec((0_usize..4, any::<u32>(), 0_u32..70_000), 0..40),
            probes in proptest::collection::vec(any::<u32>(), 0..40),
        ) {
            let codes = ["AA", "KR", "US", "ZZ"];
            let mut countries: BTreeMap<CountryCode, CountryRanges> = BTreeMap::new();
            let mut edges = Vec::new();
            for (which, first, span) in ranges {
                let last = first.saturating_add(span);
                countries.entry(cc(codes[which])).or_default().v4.push(Range4::new(first, last).unwrap());
                edges.extend([first, last, first.saturating_sub(1), last.saturating_add(1)]);
            }
            let dataset = DatasetRanges { sha256: Sha256Hex::parse(&"b".repeat(64)).unwrap(), countries };
            let index = CountryIndex::build(&dataset);
            let decoded = CountryIndex::decode(&index.encode());
            prop_assert_eq!(decoded.as_ref(), Some(&index));
            for addr in probes.into_iter().chain(edges) {
                prop_assert_eq!(index.token(Addr::V4(addr)), reference(&dataset, addr), "{}", addr);
            }
        }
    }

    #[test]
    fn ipv6_lookup_at_interval_edges() {
        let index = CountryIndex::build(&dataset(&[("KR", &[], &["2001:db8:1::/48"])]));
        let range: Range6 = parse_cidr6("2001:db8:1::/48").unwrap();
        assert_eq!(index.token(Addr::V6(range.first())), "KR");
        assert_eq!(index.token(Addr::V6(range.last())), "KR");
        assert_eq!(index.token(Addr::V6(range.first() - 1)), TOKEN_UNKNOWN);
        assert_eq!(index.token(Addr::V6(range.last() + 1)), TOKEN_UNKNOWN);
    }
}
