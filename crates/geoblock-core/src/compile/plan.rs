//! Contract: the compiled table (`TablePlan`, layout 4): only the addresses whose verdict
//! differs from the fall-through verdict, and the protected countries, are in the kernel.
//! Inputs: dataset ranges (`compile`) or the country index of a dataset (`compile_index`),
//! effective actions, the protected countries, the log settings.
//! Outputs: interval sets `always4/6` (the protected countries: `goto allow<f>`) and `src4/6`
//! (the exceptions to the default verdict, every element with the same one: `goto allow<f>`
//! under a drop default, `goto deny<f>` under an accept default, `exception_kind`), the hash sets
//! `near4` and `full4`, the chains, policy hash, dataset sha256.
//! Invariants:
//! - building fails unless every protected country has ranges in both families, and when a
//!   rule names a country outside the dataset (`policy_shape`);
//! - the verdict of an address is decided as in 3.0, by first match over the protected
//!   countries, the static networks, then the countries that have a set under the shape
//!   (`PolicyShape::participates`), ascending; an address that matches nothing gets the default
//!   verdict. `src` holds exactly the addresses whose verdict is NOT the default, merged where
//!   they touch: what is left out falls through to `dflt<f>`, which gives the same verdict. An
//!   address outside the dataset is therefore handled by the default chain;
//! - so `src` alone decides a new connection, which is what the chain `early` relies on
//!   (`render`): under a drop default it contains all of `always`, under an accept default it
//!   holds no address of `always`. The chain `input` still consults `always` before `src`, which
//!   only accepts: the protected countries do not depend on `src` being right there;
//! - `near4` and `full4` only save lookups. Under a drop default `near4` holds the /16 networks
//!   (each as its first address) that touch an address of `always4` or `src4`: an address of any
//!   other /16 gets the default verdict without them. It is derived from the two sets
//!   (`near_networks`), and `assemble`, the only constructor, refuses a `near4` that misses a /16
//!   of either (`UncoveredNetwork`): a missing one would drop a protected country. With more than
//!   `NEAR_LIMIT` of them, and under an accept default, it is empty and no rule uses it;
//! - `full4` holds the /16 networks that lie completely inside `src4`, so an address of one of them
//!   is accepted. It is derived from `src4` (`full_networks`) and used exactly when `near4` is;
//!   `assemble` refuses one that is not a whole /16 inside `src4` (`UncoveredNetwork`, too): it
//!   would accept a blocked source;
//! - `compile_index` gives the plan `compile` gives for the ranges the index was built from.
//!   It takes a `TableIndex`, which exists only when every address has one source, so that no
//!   precedence decides anything, and when the index covers the catalog's countries in the
//!   catalog's families; any other dataset is compiled from its ranges;
//! - chains, per family (4 then 6): `allow<f>` (accept), `deny<f>` (drop; only under an
//!   accept default, the only shape with drop exceptions), `dflt<f>` (the default verdict);
//! - which country an address belongs to is not in the kernel: records get it from the
//!   country index (`ccindex`).
//!
//! Must not: read the dataset file; depend on set or rule order other than the above.

use std::collections::BTreeMap;

use crate::action::{Action, Verdict};
use crate::canon::Sha256Hex;
use crate::ccindex::{IndexBytes, TableIndex};
use crate::compile::intervals::{RangeSource, flatten4, flatten6, push_merged};
use crate::country::{CountryCode, ProtectedCountries};
use crate::dataset::{CountryRanges, DatasetRanges};
use crate::error::CoreError;
use crate::net::{Family, Interval, Range4, Range6, format_addr4};
use crate::policy::hash::shape_hash;
use crate::policy::shape::{PolicyShape, policy_shape};
use crate::rate::LogSettings;
use crate::setdigest::{SetDigest, digest_addrs4, digest4, digest6};
use crate::statics::{static_ranges4, static_ranges6};
use serde::{Deserialize, Serialize};

/// Which slot of the layout a chain fills.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ChainKind {
    /// Log, then accept: where `always<f>` goes, and `src<f>` under a drop default.
    Allow,
    /// Log, then drop: where `src<f>` goes under an accept default.
    Deny,
    /// Log, then the default verdict: where the chain `input` ends.
    Default,
}

/// One policy chain (`allow<f>`, `deny<f>`, `dflt<f>`): a log rule, then `verdict`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChainPlan {
    pub name: String,
    pub family: Family,
    pub kind: ChainKind,
    pub verdict: Verdict,
}

/// `allow4`, `deny6`, `dflt4`.
#[must_use]
pub fn chain_name(family: Family, kind: ChainKind) -> String {
    let kind = match kind {
        ChainKind::Allow => "allow",
        ChainKind::Deny => "deny",
        ChainKind::Default => "dflt",
    };
    format!("{kind}{}", family.digit())
}

/// Chains of a shape (see the module contract).
fn build_chains(shape: &PolicyShape) -> Vec<ChainPlan> {
    let mut chains = Vec::with_capacity(6);
    for family in Family::ALL {
        let mut push = |kind: ChainKind, verdict: Verdict| {
            chains.push(ChainPlan {
                name: chain_name(family, kind),
                family,
                kind,
                verdict,
            });
        };
        push(ChainKind::Allow, Verdict::Accept);
        if shape.default == Verdict::Accept {
            push(ChainKind::Deny, Verdict::Drop);
        }
        push(ChainKind::Default, shape.default);
    }
    chains
}

/// `ranges` (sorted and disjoint), merged where they touch.
fn merge<R: Interval>(ranges: impl Iterator<Item = R>) -> Vec<R> {
    let mut out: Vec<R> = Vec::new();
    for range in ranges {
        push_merged(&mut out, range);
    }
    out
}

/// The intervals of `flat` whose source `keep` selects, merged where they touch.
fn select<R: Interval>(flat: Vec<(R, RangeSource)>, keep: impl Fn(RangeSource) -> bool) -> Vec<R> {
    merge(
        flat.into_iter()
            .filter(|(_, source)| keep(*source))
            .map(|(range, _)| range),
    )
}

/// True when the verdict of `source` under `shape` is not the default one. (The shape accepts
/// every protected country, whatever its default.)
fn is_exception(shape: &PolicyShape, source: RangeSource) -> bool {
    let verdict = match source {
        RangeSource::Static => Verdict::Accept,
        RangeSource::Country(code) => shape.verdict(code),
    };
    verdict != shape.default
}

/// The range lists of `countries` in one family (`pick`), in the order given.
fn country_lists<'a, R>(
    countries: &[(CountryCode, &'a CountryRanges)],
    pick: impl Fn(&'a CountryRanges) -> &'a [R],
) -> Vec<(RangeSource, &'a [R])> {
    countries
        .iter()
        .map(|(code, ranges)| (RangeSource::Country(*code), pick(ranges)))
        .collect()
}

/// The most /16 networks `near4` may hold, a quarter of all: with more of them it would seldom
/// save a lookup.
pub const NEAR_LIMIT: usize = 16_384;

/// The number of the /16 network of `addr`: its first two bytes.
fn network16(addr: u32) -> u16 {
    let [high, low, ..] = addr.to_be_bytes();
    u16::from_be_bytes([high, low])
}

/// The first address of /16 network `number`.
fn first_address(number: u16) -> u32 {
    u32::from(number) << 16
}

/// The first addresses of the /16 networks that touch a range of `sets`, ascending; none when
/// there are more than `NEAR_LIMIT`.
fn near_networks(sets: [&[Range4]; 2]) -> Vec<u32> {
    let mut touched = vec![false; usize::from(u16::MAX) + 1];
    for range in sets.into_iter().flatten() {
        let networks = usize::from(network16(range.first()))..=usize::from(network16(range.last()));
        touched[networks].fill(true);
    }
    if touched.iter().filter(|touched| **touched).count() > NEAR_LIMIT {
        return Vec::new();
    }
    (0..=u16::MAX)
        .filter(|number| touched[usize::from(*number)])
        .map(first_address)
        .collect()
}

/// Checks that `near`, ascending first addresses of /16 networks, holds every /16 `ranges`
/// (ascending) touches. One pass over both.
fn covered(near: &[u32], ranges: &[Range4]) -> Result<(), CoreError> {
    let mut rest = near;
    for range in ranges {
        for number in network16(range.first())..=network16(range.last()) {
            let first = first_address(number);
            while rest.first().is_some_and(|held| *held < first) {
                rest = &rest[1..];
            }
            if rest.first() != Some(&first) {
                return Err(CoreError::UncoveredNetwork {
                    network: format_addr4(first),
                    given: Verdict::Drop,
                });
            }
        }
    }
    Ok(())
}

/// The first addresses of the /16 networks that lie completely inside a range of `ranges` (merged
/// where they touch), ascending.
fn full_networks(ranges: &[Range4]) -> Vec<u32> {
    let whole = |range: &Range4| {
        let range = *range;
        (network16(range.first())..=network16(range.last()))
            .map(first_address)
            .filter(move |first| range.first() <= *first && *first | 0xffff <= range.last())
    };
    ranges.iter().flat_map(whole).collect()
}

/// Checks that every element of `full` (ascending) is the first address of a /16 network that
/// lies completely inside one of `ranges` (ascending, merged where they touch). One pass over both.
fn all_inside(full: &[u32], ranges: &[Range4]) -> Result<(), CoreError> {
    let mut rest = ranges;
    for &first in full {
        while rest.first().is_some_and(|range| range.last() < first) {
            rest = &rest[1..];
        }
        let inside = rest
            .first()
            .is_some_and(|range| range.first() <= first && first | 0xffff <= range.last());
        if first & 0xffff != 0 || !inside {
            return Err(CoreError::UncoveredNetwork {
                network: format_addr4(first),
                given: Verdict::Accept,
            });
        }
    }
    Ok(())
}

/// The complete compiled table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TablePlan {
    dataset_sha256: Sha256Hex,
    policy_hash: Sha256Hex,
    default: Verdict,
    logging: LogSettings,
    always4: Vec<Range4>,
    always6: Vec<Range6>,
    full4: Vec<u32>,
    near4: Vec<u32>,
    src4: Vec<Range4>,
    src6: Vec<Range6>,
    chains: Vec<ChainPlan>,
}

/// The elements of the four interval sets, from which `near4` and `full4` are derived.
struct Elements {
    always4: Vec<Range4>,
    always6: Vec<Range6>,
    src4: Vec<Range4>,
    src6: Vec<Range6>,
}

/// The plan of `shape` over the dataset `dataset_sha256` with `elements` (see the module
/// contract for `near4` and `full4`).
fn assemble(
    dataset_sha256: &Sha256Hex,
    shape: &PolicyShape,
    logging: LogSettings,
    elements: Elements,
) -> Result<TablePlan, CoreError> {
    let near4 = match shape.default {
        Verdict::Drop => near_networks([&elements.always4, &elements.src4]),
        Verdict::Accept => Vec::new(),
    };
    let full4 = if near4.is_empty() {
        Vec::new()
    } else {
        covered(&near4, &elements.always4)?;
        covered(&near4, &elements.src4)?;
        full_networks(&elements.src4)
    };
    all_inside(&full4, &elements.src4)?;
    Ok(TablePlan {
        dataset_sha256: dataset_sha256.clone(),
        policy_hash: shape_hash(shape, dataset_sha256),
        default: shape.default,
        logging,
        always4: elements.always4,
        always6: elements.always6,
        full4,
        near4,
        src4: elements.src4,
        src6: elements.src6,
        chains: build_chains(shape),
    })
}

/// Compile the table from the ranges of a dataset (see the module contract).
pub fn compile(
    dataset: &DatasetRanges,
    rules: &BTreeMap<CountryCode, Action>,
    protected: &ProtectedCountries,
    logging: LogSettings,
) -> Result<TablePlan, CoreError> {
    let catalog = dataset.catalog();
    let shape = policy_shape(rules, &catalog, protected)?;

    let always: Vec<(CountryCode, &CountryRanges)> = protected
        .iter()
        .filter_map(|code| Some((code, dataset.countries.get(&code)?)))
        .collect();
    let participating: Vec<(CountryCode, &CountryRanges)> = dataset
        .countries
        .iter()
        .filter(|(code, _)| shape.participates(**code))
        .map(|(code, ranges)| (*code, ranges))
        .collect();

    let always4 = country_lists(&always, |ranges| &ranges.v4);
    let always6 = country_lists(&always, |ranges| &ranges.v6);
    let statics4 = static_ranges4();
    let statics6 = static_ranges6();
    // First match wins: the protected countries, the static networks, the countries.
    let mut src4 = always4.clone();
    src4.push((RangeSource::Static, &statics4));
    src4.extend(country_lists(&participating, |ranges| &ranges.v4));
    let mut src6 = always6.clone();
    src6.push((RangeSource::Static, &statics6));
    src6.extend(country_lists(&participating, |ranges| &ranges.v6));

    let exception = |source| is_exception(&shape, source);
    let elements = Elements {
        always4: select(flatten4(&always4), |_| true),
        always6: select(flatten6(&always6), |_| true),
        src4: select(flatten4(&src4), exception),
        src6: select(flatten6(&src6), exception),
    };
    assemble(&dataset.sha256, &shape, logging, elements)
}

/// Compile the table from the country index of a dataset: the same plan as `compile` of its
/// ranges (see the module contract), or `None` when the addresses of the index cannot be read any
/// more. Each source is decided once, and the addresses of the others are never in memory.
pub fn compile_index<B: IndexBytes>(
    index: &TableIndex<B>,
    rules: &BTreeMap<CountryCode, Action>,
    protected: &ProtectedCountries,
    logging: LogSettings,
) -> Result<Option<TablePlan>, CoreError> {
    let shape = policy_shape(rules, index.catalog(), protected)?;
    let always = index.by_token(
        |source| matches!(source, RangeSource::Country(code) if protected.contains(code)),
    );
    let exceptions = index.by_token(|source| is_exception(&shape, source));
    let Some([always4, src4]) = index.select4([&always, &exceptions]) else {
        return Ok(None);
    };
    let Some([always6, src6]) = index.select6([&always, &exceptions]) else {
        return Ok(None);
    };
    let elements = Elements {
        always4,
        always6,
        src4,
        src6,
    };
    assemble(index.dataset_sha256(), &shape, logging, elements).map(Some)
}

fn count(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

impl TablePlan {
    #[must_use]
    pub fn policy_hash(&self) -> &Sha256Hex {
        &self.policy_hash
    }

    #[must_use]
    pub fn dataset_sha256(&self) -> &Sha256Hex {
        &self.dataset_sha256
    }

    /// The verdict of an address in neither set: what `dflt<f>` does.
    #[must_use]
    pub fn default_verdict(&self) -> Verdict {
        self.default
    }

    /// The chain the sources in `src<f>` go to: the opposite of the default verdict.
    #[must_use]
    pub fn exception_kind(&self) -> ChainKind {
        match self.default {
            Verdict::Drop => ChainKind::Allow,
            Verdict::Accept => ChainKind::Deny,
        }
    }

    #[must_use]
    pub fn logging(&self) -> LogSettings {
        self.logging
    }

    #[must_use]
    pub fn chains(&self) -> &[ChainPlan] {
        &self.chains
    }

    #[must_use]
    pub fn always4(&self) -> &[Range4] {
        &self.always4
    }

    #[must_use]
    pub fn always6(&self) -> &[Range6] {
        &self.always6
    }

    /// First addresses of the /16 networks in which every address is one of `src4`, ascending; empty
    /// when `near4` is.
    #[must_use]
    pub fn full4(&self) -> &[u32] {
        &self.full4
    }

    /// First addresses of the /16 networks outside of which every IPv4 address gets the default
    /// verdict, ascending; empty when the table does not use them.
    #[must_use]
    pub fn near4(&self) -> &[u32] {
        &self.near4
    }

    #[must_use]
    pub fn src4(&self) -> &[Range4] {
        &self.src4
    }

    #[must_use]
    pub fn src6(&self) -> &[Range6] {
        &self.src6
    }

    /// Element count and digest per set, in `geoblock_core::setdigest` form (comparable with
    /// the kernel dump).
    #[must_use]
    pub fn set_digests(&self) -> PerSet<SetDigest> {
        PerSet {
            always4: digest4(&self.always4),
            always6: digest6(&self.always6),
            full4: digest_addrs4(&self.full4),
            near4: digest_addrs4(&self.near4),
            src4: digest4(&self.src4),
            src6: digest6(&self.src6),
        }
    }

    /// Element count per set.
    #[must_use]
    pub fn element_counts(&self) -> PerSet<u64> {
        PerSet {
            always4: count(self.always4.len()),
            always6: count(self.always6.len()),
            full4: count(self.full4.len()),
            near4: count(self.near4.len()),
            src4: count(self.src4.len()),
            src6: count(self.src6.len()),
        }
    }
}

/// One of the sets of the owned table with elements of the plan: four interval sets, and the
/// hash sets `full4` and `near4`. Serialized as its nft name (`as_str`), also as a JSON object key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SetName {
    Always4,
    Always6,
    Full4,
    Near4,
    Src4,
    Src6,
}

impl SetName {
    /// Every set, in layout order.
    pub const ALL: [SetName; 6] = [
        Self::Always4,
        Self::Always6,
        Self::Full4,
        Self::Near4,
        Self::Src4,
        Self::Src6,
    ];

    /// The nft set name (also the JSON key of `PerSet`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always4 => "always4",
            Self::Always6 => "always6",
            Self::Full4 => "full4",
            Self::Near4 => "near4",
            Self::Src4 => "src4",
            Self::Src6 => "src6",
        }
    }

    /// `names` as text, separated by `, `.
    #[must_use]
    pub fn join(names: &[SetName]) -> String {
        let mut out = String::new();
        for (index, name) in names.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(name.as_str());
        }
        out
    }

    /// The address family of the set's elements.
    #[must_use]
    pub fn family(self) -> Family {
        match self {
            Self::Always4 | Self::Full4 | Self::Near4 | Self::Src4 => Family::V4,
            Self::Always6 | Self::Src6 => Family::V6,
        }
    }

    /// True for a hash set of /16 networks (their first addresses), false for an interval set.
    #[must_use]
    pub fn holds_networks(self) -> bool {
        matches!(self, Self::Full4 | Self::Near4)
    }
}

impl core::fmt::Display for SetName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One value per set; serialized as an object keyed by the set names.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerSet<T> {
    pub always4: T,
    pub always6: T,
    pub full4: T,
    pub near4: T,
    pub src4: T,
    pub src6: T,
}

impl<T> PerSet<T> {
    /// The value of `name`.
    #[must_use]
    pub fn get(&self, name: SetName) -> &T {
        match name {
            SetName::Always4 => &self.always4,
            SetName::Always6 => &self.always6,
            SetName::Full4 => &self.full4,
            SetName::Near4 => &self.near4,
            SetName::Src4 => &self.src4,
            SetName::Src6 => &self.src6,
        }
    }

    /// Every set with its value, in layout order.
    pub fn iter(&self) -> impl Iterator<Item = (SetName, &T)> {
        SetName::ALL.into_iter().map(|name| (name, self.get(name)))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        ChainKind, NEAR_LIMIT, all_inside, chain_name, compile, covered, full_networks,
        near_networks,
    };
    use crate::action::{Action, Verdict};
    use crate::canon::Sha256Hex;
    use crate::country::{CountryCode, KR, ProtectedCountries};
    use crate::dataset::{CountryRanges, DatasetRanges};
    use crate::error::CoreError;
    use crate::net::{Family, Range4, format_range4_nft, parse_cidr4, parse_cidr6};
    use crate::rate::LogSettings;

    fn cc(text: &str) -> CountryCode {
        CountryCode::from_canonical(text).unwrap_or(KR)
    }

    fn dataset(rows: &[(&str, &[&str])]) -> DatasetRanges {
        let mut countries: BTreeMap<CountryCode, CountryRanges> = BTreeMap::new();
        for (code, cidrs) in rows {
            let entry = countries.entry(cc(code)).or_default();
            for cidr in *cidrs {
                if cidr.contains(':') {
                    entry.v6.push(parse_cidr6(cidr).unwrap());
                } else {
                    entry.v4.push(parse_cidr4(cidr).unwrap());
                }
            }
        }
        DatasetRanges {
            sha256: Sha256Hex::parse(&"d".repeat(64)).unwrap(),
            countries,
        }
    }

    fn rows() -> DatasetRanges {
        dataset(&[
            ("AA", &["198.51.100.0/25", "2001:db8:a::/48"]),
            ("BB", &["198.51.100.128/25", "2001:db8:b::/48"]),
            ("CC", &["192.0.2.0/24", "2001:db8:c::/48"]),
            ("KR", &["203.0.113.0/24", "2001:db8:1::/48"]),
        ])
    }

    fn text4(ranges: &[Range4]) -> Vec<String> {
        ranges
            .iter()
            .map(|range| format_range4_nft(*range))
            .collect()
    }

    #[test]
    fn a_drop_default_keeps_only_what_is_accepted_and_merges_neighbours() {
        let rules = BTreeMap::from([(cc("AA"), Action::Allow), (cc("BB"), Action::Allow)]);
        // Four countries, two allowed plus the protected one: allowed > blocked would be an
        // accept default, so a fifth blocked country keeps the default at drop.
        let mut data = rows();
        data.countries.insert(cc("DD"), CountryRanges::default());
        data.countries.insert(cc("EE"), CountryRanges::default());
        let plan = compile(
            &data,
            &rules,
            &ProtectedCountries::default(),
            LogSettings::default(),
        )
        .unwrap();
        assert_eq!(plan.default_verdict(), Verdict::Drop);
        assert_eq!(plan.exception_kind(), ChainKind::Allow);
        // AA and BB touch: one element. CC (blocked) is not in the kernel at all; the
        // protected country is in both sets.
        assert_eq!(
            text4(plan.src4()),
            [
                "10.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "198.51.100.0/24",
                "203.0.113.0/24"
            ]
        );
        assert_eq!(text4(plan.always4()), ["203.0.113.0/24"]);
        // 10.0.0.0/8 and 172.16.0.0/12 are 256 and 16 networks of 16 bits.
        assert_eq!(plan.near4().len(), 256 + 1 + 16 + 1 + 1 + 1);
        // Of the last two, AA with BB and KR, only a /24 each is accepted.
        assert_eq!(plan.full4().len(), 256 + 1 + 16 + 1);
        let names: Vec<&str> = plan.chains().iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["allow4", "dflt4", "allow6", "dflt6"]);
        assert!(
            plan.chains()
                .iter()
                .filter(|c| c.kind == ChainKind::Default)
                .all(|c| c.verdict == Verdict::Drop)
        );
    }

    fn range(first: u32, last: u32) -> Range4 {
        Range4::new(first, last).unwrap()
    }

    #[test]
    fn near_networks_are_the_touched_ones_up_to_the_limit() {
        let always = [range(0, 0), range(0x0a01_ffff, 0x0a03_0000)];
        let src = [range(0x0a03_0001, 0x0a03_0001), range(u32::MAX, u32::MAX)];
        let near = near_networks([&always, &src]);
        assert_eq!(
            near,
            [0, 0x0a01_0000, 0x0a02_0000, 0x0a03_0000, 0xffff_0000]
        );
        assert!(near_networks([&[], &[]]).is_empty());
        // As many as fit, and one more; a network both sets touch counts once.
        let last = u32::try_from(NEAR_LIMIT).unwrap() * 0x1_0000 - 1;
        let full = near_networks([&[range(0, last)], &[range(5, 5)]]);
        assert_eq!((full.len(), full.last()), (NEAR_LIMIT, Some(&0x3fff_0000)));
        assert!(near_networks([&[range(0, last)], &[range(last + 1, last + 1)]]).is_empty());
        assert!(near_networks([&[range(0, u32::MAX)], &[]]).is_empty());
    }

    #[test]
    fn a_missing_network_is_found_wherever_it_is() {
        let ranges = [
            range(0, 0x0001_0000),
            range(0x0001_0005, 0x0001_0006),
            range(0x0a01_ffff, 0x0a03_0000),
            range(0xffff_ffff, 0xffff_ffff),
        ];
        let near = near_networks([&ranges, &[]]);
        assert_eq!(near.len(), 6);
        assert_eq!(covered(&near, &ranges), Ok(()));
        for missing in 0..near.len() {
            let mut wrong = near.clone();
            let network = crate::net::format_addr4(wrong.remove(missing));
            let refused = Err(CoreError::UncoveredNetwork {
                network,
                given: Verdict::Drop,
            });
            assert_eq!(covered(&wrong, &ranges), refused);
        }
        // Not the first address of its network: no packet finds it.
        let mut wrong = near;
        wrong[2] += 1;
        assert!(covered(&wrong, &ranges).is_err());
    }

    #[test]
    fn full_networks_are_whole_and_a_wrong_one_is_found() {
        let ranges = [
            range(0, 0x0001_ffff),
            range(0x0a01_0001, 0x0a03_fffe),
            range(0x0b00_0000, 0x0b00_fffe),
            range(0x0c00_0001, 0x0c00_ffff),
            range(0xfffe_ffff, u32::MAX),
        ];
        let full = full_networks(&ranges);
        assert_eq!(full, [0, 0x0001_0000, 0x0a02_0000, 0xffff_0000]);
        assert_eq!(all_inside(&full, &ranges), Ok(()));
        assert_eq!(full_networks(&[range(0, u32::MAX)]).len(), 1 << 16);
        assert!(full_networks(&[]).is_empty());
        // Networks that lack one address at either end, or all of them, and an address that is
        // not the first of its network.
        for wrong in [
            0x0002_0000,
            0x0a01_0000,
            0x0a03_0000,
            0x0b00_0000,
            0x0c00_0000,
            0xfffe_0000,
            0x0a02_0001,
        ] {
            let mut with = full.clone();
            with.push(wrong);
            with.sort_unstable();
            let refused = Err(CoreError::UncoveredNetwork {
                network: crate::net::format_addr4(wrong),
                given: Verdict::Accept,
            });
            assert_eq!(all_inside(&with, &ranges), refused);
        }
        assert!(all_inside(&[0], &[]).is_err());
    }

    #[test]
    fn an_accept_default_keeps_only_what_is_dropped() {
        let rules = BTreeMap::from([
            (cc("AA"), Action::Allow),
            (cc("BB"), Action::Allow),
            (cc("CC"), Action::Block),
        ]);
        let plan = compile(
            &rows(),
            &rules,
            &ProtectedCountries::default(),
            LogSettings::default(),
        )
        .unwrap();
        assert_eq!(plan.default_verdict(), Verdict::Accept);
        assert_eq!(plan.exception_kind(), ChainKind::Deny);
        // Neither the static networks nor the protected country are elements of `src`: they
        // are accepted by the default.
        assert_eq!(text4(plan.src4()), ["192.0.2.0/24"]);
        assert_eq!(text4(plan.always4()), ["203.0.113.0/24"]);
        assert!(plan.near4().is_empty() && plan.full4().is_empty());
        let names: Vec<&str> = plan.chains().iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            ["allow4", "deny4", "dflt4", "allow6", "deny6", "dflt6"]
        );
        assert_eq!(chain_name(Family::V6, ChainKind::Deny), "deny6");
    }

    #[test]
    fn a_static_network_inside_a_blocked_country_stays_accepted() {
        // CC lists 9.0.0.0/8 and the private 10.0.0.0/8 next to it.
        let data = dataset(&[
            ("AA", &["198.51.100.0/25", "2001:db8:a::/48"]),
            ("BB", &["198.51.100.128/25", "2001:db8:b::/48"]),
            ("CC", &["9.0.0.0/8", "10.0.0.0/8", "2001:db8:c::/48"]),
            ("KR", &["203.0.113.0/24", "2001:db8:1::/48"]),
        ]);
        let rules = BTreeMap::from([
            (cc("AA"), Action::Allow),
            (cc("BB"), Action::Allow),
            (cc("CC"), Action::Block),
        ]);
        let plan = compile(
            &data,
            &rules,
            &ProtectedCountries::default(),
            LogSettings::default(),
        )
        .unwrap();
        assert_eq!(text4(plan.src4()), ["9.0.0.0/8"]);
    }

    #[test]
    fn a_blocked_country_loses_the_addresses_a_protected_one_lists_too() {
        // CC also lists the upper half of KR's network.
        let mut data = rows();
        if let Some(blocked) = data.countries.get_mut(&cc("CC")) {
            blocked.v4.push(parse_cidr4("203.0.113.128/25").unwrap());
            blocked.v4.push(parse_cidr4("198.18.0.0/24").unwrap());
        }
        let rules = BTreeMap::from([
            (cc("AA"), Action::Allow),
            (cc("BB"), Action::Allow),
            (cc("CC"), Action::Block),
        ]);
        let plan = compile(
            &data,
            &rules,
            &ProtectedCountries::default(),
            LogSettings::default(),
        )
        .unwrap();
        assert_eq!(plan.default_verdict(), Verdict::Accept);
        assert_eq!(text4(plan.src4()), ["192.0.2.0/24", "198.18.0.0/24"]);
    }
}
