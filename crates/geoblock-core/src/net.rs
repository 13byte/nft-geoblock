//! Contract: IPv4/IPv6 addresses, inclusive address ranges, strict CIDR parsing and the text
//! forms Python's `ipaddress` (3.14, the oracle's interpreter) prints.
//! Inputs: text, integers. Outputs: `Addr`, `Range4`, `Range6`, strings.
//! Invariants: a range always has `first <= last`; parsing accepts exactly what
//! `ipaddress.IPv4Network(text, strict=True)` / `IPv6Network(text, strict=True)` /
//! `ip_address(text)` accept, except IPv6 zone ids (`%scope`), which are always rejected;
//! formatting equals `str(...)` of the corresponding Python object (IPv4-mapped IPv6 addresses
//! use the `::ffff:a.b.c.d` form like Python 3.14; IPv4-compatible ones do not);
//! no arithmetic wraps at `0` or at all-ones. Addresses are parsed and printed by `core::net`,
//! whose grammar and text equal Python's (proven by the oracle vectors in
//! `tests/python_vectors.rs`); only the netmask/hostmask and leading-zero prefix forms are
//! Python's own.
//! Must not: allocate per bit.

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::error::CoreError;

/// Address family, in the oracle's `"4"`/`"6"` key spelling.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    /// Both families, IPv4 first (oracle order).
    pub const ALL: [Family; 2] = [Family::V4, Family::V6];

    /// `'4'` or `'6'`, used in chain and set names.
    #[must_use]
    pub fn digit(self) -> char {
        match self {
            Self::V4 => '4',
            Self::V6 => '6',
        }
    }
}

/// A single address of either family (no zone id).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Addr {
    V4(u32),
    V6(u128),
}

impl Addr {
    /// The family of this address.
    #[must_use]
    pub fn family(self) -> Family {
        match self {
            Self::V4(_) => Family::V4,
            Self::V6(_) => Family::V6,
        }
    }
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4(addr) => f.write_str(&format_addr4(addr)),
            Self::V6(addr) => f.write_str(&format_addr6(addr)),
        }
    }
}

/// Inclusive IPv4 range, ordered by `(first, last)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Range4 {
    first: u32,
    last: u32,
}

/// Inclusive IPv6 range, ordered by `(first, last)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Range6 {
    first: u128,
    last: u128,
}

/// An inclusive range of one family, for the interval algorithms that work on both families
/// (`compile::intervals`, `mapdigest`).
pub(crate) trait Interval: Copy + Ord {
    type Addr: Copy + Ord;
    /// The lowest address of the family.
    const ZERO: Self::Addr;
    fn first(self) -> Self::Addr;
    fn last(self) -> Self::Addr;
    /// `[first, last]`; the caller guarantees `first <= last`.
    fn spanning(first: Self::Addr, last: Self::Addr) -> Self;
    fn checked_next(addr: Self::Addr) -> Option<Self::Addr>;
    fn checked_prev(addr: Self::Addr) -> Option<Self::Addr>;
    /// The nft element text.
    fn nft_text(self) -> String;
}

impl Interval for Range4 {
    type Addr = u32;
    const ZERO: u32 = 0;

    fn first(self) -> u32 {
        self.first
    }

    fn last(self) -> u32 {
        self.last
    }

    fn spanning(first: u32, last: u32) -> Self {
        debug_assert!(first <= last, "{first} > {last}");
        Self { first, last }
    }

    fn checked_next(addr: u32) -> Option<u32> {
        addr.checked_add(1)
    }

    fn checked_prev(addr: u32) -> Option<u32> {
        addr.checked_sub(1)
    }

    fn nft_text(self) -> String {
        format_range4_nft(self)
    }
}

impl Interval for Range6 {
    type Addr = u128;
    const ZERO: u128 = 0;

    fn first(self) -> u128 {
        self.first
    }

    fn last(self) -> u128 {
        self.last
    }

    fn spanning(first: u128, last: u128) -> Self {
        debug_assert!(first <= last, "{first} > {last}");
        Self { first, last }
    }

    fn checked_next(addr: u128) -> Option<u128> {
        addr.checked_add(1)
    }

    fn checked_prev(addr: u128) -> Option<u128> {
        addr.checked_sub(1)
    }

    fn nft_text(self) -> String {
        format_range6_nft(self)
    }
}

/// Host-bit mask of an IPv6 prefix length.
fn host_mask6(prefix_len: u32) -> u128 {
    u128::MAX.checked_shr(prefix_len).unwrap_or(0)
}

/// Prefix length when `[first, last]` is exactly one aligned prefix of a `width`-bit space.
fn exact_prefix_len(first: u128, last: u128, width: u32) -> Option<u8> {
    let size_minus_one = last.checked_sub(first)?;
    // `size_minus_one` must be all ones in its low bits (a host mask) and `first` aligned to it.
    let is_mask = size_minus_one & size_minus_one.checked_add(1).unwrap_or(0) == 0;
    if !is_mask || first & size_minus_one != 0 {
        return None;
    }
    u8::try_from(width.checked_sub(size_minus_one.count_ones())?).ok()
}

impl Range4 {
    /// Every IPv4 address.
    pub const FULL: Range4 = Range4 {
        first: 0,
        last: u32::MAX,
    };

    /// `None` unless `first <= last`.
    #[must_use]
    pub fn new(first: u32, last: u32) -> Option<Self> {
        (first <= last).then_some(Self { first, last })
    }

    /// The network `addr/prefix_len`; host bits must be zero and `prefix_len <= 32`.
    pub fn from_prefix(addr: u32, prefix_len: u8) -> Result<Self, CoreError> {
        if prefix_len > 32 {
            return Err(CoreError::InvalidCidr(format!(
                "{}/{prefix_len}",
                format_addr4(addr)
            )));
        }
        let host = u32::MAX.checked_shr(u32::from(prefix_len)).unwrap_or(0);
        if addr & host != 0 {
            return Err(CoreError::InvalidCidr(format!(
                "{}/{prefix_len}",
                format_addr4(addr)
            )));
        }
        Ok(Self {
            first: addr,
            last: addr | host,
        })
    }

    #[must_use]
    pub fn first(self) -> u32 {
        self.first
    }

    #[must_use]
    pub fn last(self) -> u32 {
        self.last
    }

    #[must_use]
    pub fn contains(self, addr: u32) -> bool {
        self.first <= addr && addr <= self.last
    }

    /// Prefix length when the range is exactly one prefix.
    #[must_use]
    pub fn prefix_len(self) -> Option<u8> {
        exact_prefix_len(u128::from(self.first), u128::from(self.last), 32)
    }
}

impl Range6 {
    /// Every IPv6 address.
    pub const FULL: Range6 = Range6 {
        first: 0,
        last: u128::MAX,
    };

    /// `None` unless `first <= last`.
    #[must_use]
    pub fn new(first: u128, last: u128) -> Option<Self> {
        (first <= last).then_some(Self { first, last })
    }

    /// The network `addr/prefix_len`; host bits must be zero and `prefix_len <= 128`.
    pub fn from_prefix(addr: u128, prefix_len: u8) -> Result<Self, CoreError> {
        if prefix_len > 128 {
            return Err(CoreError::InvalidCidr(format!(
                "{}/{prefix_len}",
                format_addr6(addr)
            )));
        }
        let host = host_mask6(u32::from(prefix_len));
        if addr & host != 0 {
            return Err(CoreError::InvalidCidr(format!(
                "{}/{prefix_len}",
                format_addr6(addr)
            )));
        }
        Ok(Self {
            first: addr,
            last: addr | host,
        })
    }

    #[must_use]
    pub fn first(self) -> u128 {
        self.first
    }

    #[must_use]
    pub fn last(self) -> u128 {
        self.last
    }

    #[must_use]
    pub fn contains(self, addr: u128) -> bool {
        self.first <= addr && addr <= self.last
    }

    /// Prefix length when the range is exactly one prefix.
    #[must_use]
    pub fn prefix_len(self) -> Option<u8> {
        exact_prefix_len(self.first, self.last, 128)
    }
}

// ---------------------------------------------------------------- parsing

/// `ipaddress.IPv4Address._ip_int_from_string`: std's grammar is the same (four decimal
/// octets of 1..=3 ASCII digits, no leading zero, value <= 255).
fn parse_v4(text: &str) -> Option<u32> {
    text.parse::<Ipv4Addr>().ok().map(Ipv4Addr::to_bits)
}

/// `ipaddress.IPv6Address._ip_int_from_string`: std's grammar is the same (hextets of 1..=4
/// ASCII hex digits, at most one `::`, an IPv4 suffix only in last position) and it refuses
/// zone ids.
fn parse_v6(text: &str) -> Option<u128> {
    text.parse::<Ipv6Addr>().ok().map(Ipv6Addr::to_bits)
}

/// Python `ip_address(text)`: IPv4 first, then IPv6 (zone ids rejected).
pub fn parse_addr(text: &str) -> Result<Addr, CoreError> {
    parse_v4(text)
        .map(Addr::V4)
        .or_else(|| parse_v6(text).map(Addr::V6))
        .ok_or_else(|| CoreError::InvalidAddress(text.to_owned()))
}

/// `_prefix_from_prefix_string`: non-empty ASCII digits with value `0..=max`.
fn parse_prefix_digits(text: &str, max: u8) -> Option<u8> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = text.trim_start_matches('0');
    if digits.len() > 3 {
        return None;
    }
    let value = if digits.is_empty() {
        0
    } else {
        digits.parse::<u16>().ok()?
    };
    u8::try_from(value).ok().filter(|&v| v <= max)
}

/// `IPv4Network._prefix_from_ip_string`: a dotted netmask (`1*0*`) or hostmask (`0*1*`).
fn parse_v4_mask(text: &str) -> Option<u8> {
    let mask = parse_v4(text)?;
    for candidate in [mask, !mask] {
        if candidate.leading_ones() + candidate.trailing_zeros() == 32 {
            return u8::try_from(candidate.leading_ones()).ok();
        }
    }
    None
}

/// Python `ipaddress.IPv4Network(text, strict=True)`: an address, optionally `/prefix`,
/// `/netmask` or `/hostmask`; host bits must be zero.
pub fn parse_cidr4(text: &str) -> Result<Range4, CoreError> {
    let error = || CoreError::InvalidCidr(text.to_owned());
    let mut pieces = text.split('/');
    let addr = pieces.next().and_then(parse_v4).ok_or_else(error)?;
    let prefix = match pieces.next() {
        None => 32,
        Some(mask) => parse_prefix_digits(mask, 32)
            .or_else(|| parse_v4_mask(mask))
            .ok_or_else(error)?,
    };
    if pieces.next().is_some() {
        return Err(error());
    }
    Range4::from_prefix(addr, prefix).map_err(|_| error())
}

/// Python `ipaddress.IPv6Network(text, strict=True)` without zone ids: an address, optionally
/// `/prefix`; host bits must be zero.
pub fn parse_cidr6(text: &str) -> Result<Range6, CoreError> {
    let error = || CoreError::InvalidCidr(text.to_owned());
    let mut pieces = text.split('/');
    let addr = pieces.next().and_then(parse_v6).ok_or_else(error)?;
    let prefix = match pieces.next() {
        None => 128,
        Some(mask) => parse_prefix_digits(mask, 128).ok_or_else(error)?,
    };
    if pieces.next().is_some() {
        return Err(error());
    }
    Range6::from_prefix(addr, prefix).map_err(|_| error())
}

// ---------------------------------------------------------------- formatting

/// `str(IPv4Address(addr))`.
#[must_use]
pub fn format_addr4(addr: u32) -> String {
    Ipv4Addr::from_bits(addr).to_string()
}

/// `str(IPv6Address(addr))` as printed by Python 3.14: std prints the same text (the longest
/// run of two or more zero hextets, leftmost on ties, becomes `::`; IPv4-mapped addresses use
/// `::ffff:a.b.c.d`).
#[must_use]
pub fn format_addr6(addr: u128) -> String {
    Ipv6Addr::from_bits(addr).to_string()
}

/// `str(IPv4Network(...))` when the range is exactly one prefix.
#[must_use]
pub fn format_cidr4(range: Range4) -> Option<String> {
    range
        .prefix_len()
        .map(|len| format!("{}/{len}", format_addr4(range.first)))
}

/// `str(IPv6Network(...))` when the range is exactly one prefix.
#[must_use]
pub fn format_cidr6(range: Range6) -> Option<String> {
    range
        .prefix_len()
        .map(|len| format!("{}/{len}", format_addr6(range.first)))
}

/// nft element text: the CIDR form when exact, otherwise `first-last`.
#[must_use]
pub fn format_range4_nft(range: Range4) -> String {
    format_cidr4(range)
        .unwrap_or_else(|| format!("{}-{}", format_addr4(range.first), format_addr4(range.last)))
}

/// nft element text: the CIDR form when exact, otherwise `first-last`.
#[must_use]
pub fn format_range6_nft(range: Range6) -> String {
    format_cidr6(range)
        .unwrap_or_else(|| format!("{}-{}", format_addr6(range.first), format_addr6(range.last)))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn cidr6(text: &str) -> Option<String> {
        parse_cidr6(text).ok().and_then(format_cidr6)
    }

    #[test]
    fn ipv6_formatting_matches_python() {
        let cases = [
            (0_u128, "::"),
            (1, "::1"),
            (u128::MAX, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
            (0x0001_0000_0000_0000_0000_0000_0000_0000, "1::"),
            (0x0001_0000_0001_0000_0001_0000_0001_0000, "1:0:1:0:1:0:1:0"),
            (0x0001_0000_0000_0001_0000_0000_0001_0001, "1::1:0:0:1:1"),
            (0x0000_0000_0000_0000_0000_ffff_0102_0304, "::ffff:1.2.3.4"),
            (0x0000_0000_0000_0000_0000_0000_0102_0304, "::102:304"),
            (0x2001_0db8_0000_0000_0000_0000_0000_0001, "2001:db8::1"),
            (0x2001_0db8_0000_0001_0000_0000_0000_0001, "2001:db8:0:1::1"),
        ];
        for (value, text) in cases {
            assert_eq!(format_addr6(value), text);
            assert_eq!(parse_addr(text), Ok(Addr::V6(value)), "{text}");
        }
    }

    #[test]
    fn strict_cidr_parsing() {
        assert_eq!(
            parse_cidr4("10.0.0.0/8"),
            Range4::from_prefix(0x0a00_0000, 8)
        );
        assert_eq!(
            parse_cidr4("10.0.0.0/255.0.0.0"),
            Range4::from_prefix(0x0a00_0000, 8)
        );
        assert_eq!(
            parse_cidr4("10.0.0.0/0.255.255.255"),
            Range4::from_prefix(0x0a00_0000, 8)
        );
        assert_eq!(
            parse_cidr4("192.0.2.1"),
            Range4::from_prefix(0xc000_0201, 32)
        );
        assert_eq!(parse_cidr4("0.0.0.0/0"), Ok(Range4::FULL));
        assert_eq!(
            parse_cidr4("10.0.0.0/008"),
            Range4::from_prefix(0x0a00_0000, 8)
        );
        for bad in [
            "10.0.0.1/8",
            "010.0.0.0/8",
            " 10.0.0.0/8",
            "10.0.0.0/8 ",
            "10.0.0.0/33",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "10.0.0/8",
            "10.0.0.0/8/8",
            "10.0.0.0/255.0.255.0",
            "256.0.0.0/8",
            "",
            "::/0",
        ] {
            assert!(parse_cidr4(bad).is_err(), "{bad:?}");
        }
        assert_eq!(cidr6("::ffff:0:0/96").as_deref(), Some("::ffff:0.0.0.0/96"));
        assert_eq!(cidr6("2001:DB8::/32").as_deref(), Some("2001:db8::/32"));
        assert_eq!(cidr6("::"), Some("::/128".to_owned()));
        assert_eq!(parse_cidr6("::/0"), Ok(Range6::FULL));
        for bad in [
            "2001:db8::1/32",
            "fe80::%eth0/64",
            "fe80::1%eth0",
            ":::/0",
            "1:2:3:4:5:6:7:8:9",
            "1::2::3",
            ":1::",
            "1:2:3:4:5:6:7",
            "::/129",
            "::/ffff::",
            "::1.2.3.04",
            "12345::",
            "::g",
            "10.0.0.0/8",
        ] {
            assert!(parse_cidr6(bad).is_err(), "{bad:?}");
        }
        assert!(parse_addr("fe80::1%eth0").is_err());
    }

    #[test]
    fn prefix_helpers_at_the_edges() {
        assert_eq!(Range4::from_prefix(0, 0), Ok(Range4::FULL));
        assert_eq!(Range6::from_prefix(0, 0), Ok(Range6::FULL));
        assert_eq!(Range4::FULL.prefix_len(), Some(0));
        assert_eq!(Range6::FULL.prefix_len(), Some(0));
        let top = Range4::new(u32::MAX, u32::MAX);
        assert_eq!(
            top.map(format_range4_nft).as_deref(),
            Some("255.255.255.255/32")
        );
        let odd = Range4::new(0x0a00_0001, 0x0a00_0005);
        assert_eq!(
            odd.map(format_range4_nft).as_deref(),
            Some("10.0.0.1-10.0.0.5")
        );
        assert!(Range4::new(2, 1).is_none());
        assert!(Range4::from_prefix(1, 31).is_err());
        assert!(Range4::from_prefix(0, 33).is_err());
        assert!(Range6::from_prefix(0, 129).is_err());
    }

    fn edge4() -> impl Strategy<Value = u32> {
        prop_oneof![
            Just(0),
            Just(u32::MAX),
            Just(u32::MAX - 1),
            Just(1),
            any::<u32>()
        ]
    }

    fn edge6() -> impl Strategy<Value = u128> {
        prop_oneof![
            Just(0),
            Just(u128::MAX),
            Just(u128::MAX - 1),
            Just(1),
            any::<u128>(),
            any::<u32>().prop_map(|v| (0xffff_u128 << 32) | u128::from(v)),
            any::<u16>().prop_map(u128::from),
            (any::<u8>(), any::<u16>()).prop_map(|(shift, v)| u128::from(v) << (shift % 113)),
        ]
    }

    proptest! {
        #[test]
        fn addr_round_trip(v4 in edge4(), v6 in edge6()) {
            prop_assert_eq!(parse_addr(&format_addr4(v4)), Ok(Addr::V4(v4)));
            prop_assert_eq!(parse_addr(&format_addr6(v6)), Ok(Addr::V6(v6)));
        }

        #[test]
        fn prefix_round_trip(v4 in edge4(), len4 in 0_u8..=32, v6 in edge6(), len6 in 0_u8..=128) {
            let net4 = v4 & !u32::MAX.checked_shr(u32::from(len4)).unwrap_or(0);
            let range4 = Range4::from_prefix(net4, len4);
            prop_assert!(range4.is_ok());
            let range4 = range4.unwrap_or(Range4::FULL);
            let text4 = format_cidr4(range4).unwrap_or_default();
            prop_assert_eq!(parse_cidr4(&text4), Ok(range4));
            prop_assert_eq!(range4.prefix_len(), Some(len4));
            let net6 = v6 & !host_mask6(u32::from(len6));
            let range6 = Range6::from_prefix(net6, len6).unwrap_or(Range6::FULL);
            let text6 = format_cidr6(range6).unwrap_or_default();
            prop_assert_eq!(parse_cidr6(&text6), Ok(range6));
            prop_assert_eq!(range6.prefix_len(), Some(len6));
        }
    }
}
