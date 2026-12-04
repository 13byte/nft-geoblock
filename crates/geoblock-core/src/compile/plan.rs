//! Contract: the compiled table (`TablePlan`, PLAN 2.2/2.3): only the addresses whose verdict
//! differs from the fall-through verdict are in the kernel.
//! Inputs: dataset ranges, effective actions, the protected countries, the log settings.
//! Outputs: verdict maps `always4/6` (the protected countries, every element `goto allow<f>`)
//! and `src4/6` (the exceptions to the default verdict: `goto allow<f>` under a drop default,
//! `goto deny<f>` under an accept default), the chains, policy hash, dataset sha256.
//! Invariants:
//! - building fails unless every protected country has ranges in both families, and when a
//!   rule names a country outside the dataset (`policy_shape`);
//! - the verdict of an address is decided as in 3.0, by first match over the static networks,
//!   then the countries that have a set under the shape (`PolicyShape::participates`),
//!   ascending; an address that matches nothing gets the default verdict. `src` then keeps
//!   only the intervals whose verdict is NOT the default, merged where they touch: what is
//!   left out falls through to `dflt<f>`, which gives the same verdict. An address outside
//!   the dataset is therefore handled exactly as before, by the default chain;
//! - protected countries are never in `src`; `always` is consulted first and only accepts;
//! - chains, per family (4 then 6): `allow<f>` (accept), `deny<f>` (drop; only under an
//!   accept default, the only shape with drop exceptions), `dflt<f>` (the default verdict);
//! - which country an address belongs to is not in the kernel: records get it from the
//!   country index (`ccindex`).
//!
//! Must not: read the dataset file; depend on map or rule order other than the above.

use std::collections::BTreeMap;

use crate::action::{Action, Verdict};
use crate::canon::Sha256Hex;
use crate::compile::intervals::{MapTarget, flatten4, flatten6};
use crate::country::{CountryCode, ProtectedCountries};
use crate::dataset::DatasetRanges;
use crate::error::CoreError;
use crate::mapdigest::{MapDigest, digest4, digest6};
use crate::net::{Family, Interval, Range4, Range6};
use crate::policy::hash::shape_hash;
use crate::policy::shape::{PolicyShape, policy_shape};
use crate::rate::LogSettings;
use crate::statics::{static_ranges4, static_ranges6};
use serde::{Deserialize, Serialize};

/// Which slot of the layout a chain fills.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ChainKind {
    /// Log, then accept: the target of every accepting map element.
    Allow,
    /// Log, then drop: the target of every dropping map element.
    Deny,
    /// Log, then the default verdict: where the input chain ends.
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

/// Append the chain name of `kind` in `family` (`allow4`, `deny6`, `dflt4`) to `out`.
pub(crate) fn write_chain_name(out: &mut String, family: Family, kind: ChainKind) {
    out.push_str(match kind {
        ChainKind::Allow => "allow",
        ChainKind::Deny => "deny",
        ChainKind::Default => "dflt",
    });
    out.push(family.digit());
}

/// `allow4`, `deny6`, `dflt4`.
#[must_use]
pub fn chain_name(family: Family, kind: ChainKind) -> String {
    let mut name = String::with_capacity(8);
    write_chain_name(&mut name, family, kind);
    name
}

/// The chain a map element with `verdict` jumps to.
fn target_of(verdict: Verdict) -> ChainKind {
    match verdict {
        Verdict::Accept => ChainKind::Allow,
        Verdict::Drop => ChainKind::Deny,
    }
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

/// The intervals of `flat` whose verdict is `keep`, as elements of the chain for `keep`,
/// merged where they touch (`flat` is sorted and disjoint).
fn exceptions<R: Interval>(
    flat: Vec<(R, MapTarget)>,
    verdict_of: impl Fn(MapTarget) -> Verdict,
    keep: Verdict,
) -> Vec<(R, ChainKind)> {
    let target = target_of(keep);
    let mut out: Vec<(R, ChainKind)> = Vec::new();
    for (range, source) in flat {
        if verdict_of(source) != keep {
            continue;
        }
        if let Some((previous, _)) = out.last_mut()
            && R::checked_next(previous.last()) == Some(range.first())
        {
            *previous = R::spanning(previous.first(), range.last());
            continue;
        }
        out.push((range, target));
    }
    out
}

/// The complete compiled table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TablePlan {
    dataset_sha256: Sha256Hex,
    policy_hash: Sha256Hex,
    default: Verdict,
    logging: LogSettings,
    always4: Vec<(Range4, ChainKind)>,
    always6: Vec<(Range6, ChainKind)>,
    src4: Vec<(Range4, ChainKind)>,
    src6: Vec<(Range6, ChainKind)>,
    chains: Vec<ChainPlan>,
}

/// Compile the table (see the module contract).
pub fn compile(
    dataset: &DatasetRanges,
    rules: &BTreeMap<CountryCode, Action>,
    protected: &ProtectedCountries,
    logging: LogSettings,
) -> Result<TablePlan, CoreError> {
    let catalog = dataset.catalog();
    let shape = policy_shape(rules, &catalog, protected)?;
    let policy_hash = shape_hash(&shape, &dataset.sha256);

    let always: Vec<(CountryCode, &crate::dataset::CountryRanges)> = protected
        .iter()
        .filter_map(|code| Some((code, dataset.countries.get(&code)?)))
        .collect();
    let mapped: Vec<(CountryCode, &crate::dataset::CountryRanges)> = dataset
        .countries
        .iter()
        .filter(|(code, _)| shape.participates(**code))
        .map(|(code, ranges)| (*code, ranges))
        .collect();

    let statics4 = static_ranges4();
    let statics6 = static_ranges6();
    let always4_sources: Vec<(MapTarget, &[Range4])> = always
        .iter()
        .map(|(c, r)| (MapTarget::Country(*c), r.v4.as_slice()))
        .collect();
    let always6_sources: Vec<(MapTarget, &[Range6])> = always
        .iter()
        .map(|(c, r)| (MapTarget::Country(*c), r.v6.as_slice()))
        .collect();
    let mut src4_sources: Vec<(MapTarget, &[Range4])> = vec![(MapTarget::Static, &statics4)];
    src4_sources.extend(
        mapped
            .iter()
            .map(|(c, r)| (MapTarget::Country(*c), r.v4.as_slice())),
    );
    let mut src6_sources: Vec<(MapTarget, &[Range6])> = vec![(MapTarget::Static, &statics6)];
    src6_sources.extend(
        mapped
            .iter()
            .map(|(c, r)| (MapTarget::Country(*c), r.v6.as_slice())),
    );

    let accept = |_: MapTarget| Verdict::Accept;
    let by_shape = |source: MapTarget| match source {
        MapTarget::Static => Verdict::Accept,
        MapTarget::Country(code) => shape.verdict(code),
    };
    let exception = match shape.default {
        Verdict::Drop => Verdict::Accept,
        Verdict::Accept => Verdict::Drop,
    };
    Ok(TablePlan {
        dataset_sha256: dataset.sha256.clone(),
        chains: build_chains(&shape),
        policy_hash,
        default: shape.default,
        logging,
        always4: exceptions(flatten4(&always4_sources), accept, Verdict::Accept),
        always6: exceptions(flatten6(&always6_sources), accept, Verdict::Accept),
        src4: exceptions(flatten4(&src4_sources), by_shape, exception),
        src6: exceptions(flatten6(&src6_sources), by_shape, exception),
    })
}

fn digest_named4(map: &[(Range4, ChainKind)], family: Family) -> MapDigest {
    let named: Vec<(Range4, String)> = map
        .iter()
        .map(|(r, kind)| (*r, chain_name(family, *kind)))
        .collect();
    digest4(&named)
}

fn digest_named6(map: &[(Range6, ChainKind)], family: Family) -> MapDigest {
    let named: Vec<(Range6, String)> = map
        .iter()
        .map(|(r, kind)| (*r, chain_name(family, *kind)))
        .collect();
    digest6(&named)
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

    /// The verdict of an address in neither map: what `dflt<f>` does.
    #[must_use]
    pub fn default_verdict(&self) -> Verdict {
        self.default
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
    pub fn always4(&self) -> &[(Range4, ChainKind)] {
        &self.always4
    }

    #[must_use]
    pub fn always6(&self) -> &[(Range6, ChainKind)] {
        &self.always6
    }

    #[must_use]
    pub fn src4(&self) -> &[(Range4, ChainKind)] {
        &self.src4
    }

    #[must_use]
    pub fn src6(&self) -> &[(Range6, ChainKind)] {
        &self.src6
    }

    /// Element count and digest per map, with chain names as targets, in
    /// `geoblock_core::mapdigest` form (comparable with the kernel dump).
    #[must_use]
    pub fn map_digests(&self) -> PerMap<MapDigest> {
        PerMap {
            always4: digest_named4(&self.always4, Family::V4),
            always6: digest_named6(&self.always6, Family::V6),
            src4: digest_named4(&self.src4, Family::V4),
            src6: digest_named6(&self.src6, Family::V6),
        }
    }

    /// Element count per map.
    #[must_use]
    pub fn element_counts(&self) -> PerMap<u64> {
        PerMap {
            always4: count(self.always4.len()),
            always6: count(self.always6.len()),
            src4: count(self.src4.len()),
            src6: count(self.src6.len()),
        }
    }
}

/// One of the four verdict maps of the owned table. Serialized as its nft name (`as_str`), also
/// as a JSON object key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MapName {
    Always4,
    Always6,
    Src4,
    Src6,
}

impl MapName {
    /// Every map, in layout order.
    pub const ALL: [MapName; 4] = [Self::Always4, Self::Always6, Self::Src4, Self::Src6];

    /// The nft map name (also the JSON key of `PerMap`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always4 => "always4",
            Self::Always6 => "always6",
            Self::Src4 => "src4",
            Self::Src6 => "src6",
        }
    }

    /// `names` as text, separated by `, `.
    #[must_use]
    pub fn join(names: &[MapName]) -> String {
        let mut out = String::new();
        for (index, name) in names.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            out.push_str(name.as_str());
        }
        out
    }

    /// The address family of the map's keys.
    #[must_use]
    pub fn family(self) -> Family {
        match self {
            Self::Always4 | Self::Src4 => Family::V4,
            Self::Always6 | Self::Src6 => Family::V6,
        }
    }
}

impl core::fmt::Display for MapName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One value per verdict map; serialized as an object keyed by the map names.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerMap<T> {
    pub always4: T,
    pub always6: T,
    pub src4: T,
    pub src6: T,
}

impl<T> PerMap<T> {
    /// The value of `name`.
    #[must_use]
    pub fn get(&self, name: MapName) -> &T {
        match name {
            MapName::Always4 => &self.always4,
            MapName::Always6 => &self.always6,
            MapName::Src4 => &self.src4,
            MapName::Src6 => &self.src6,
        }
    }

    /// Every map with its value, in layout order.
    pub fn iter(&self) -> impl Iterator<Item = (MapName, &T)> {
        MapName::ALL.into_iter().map(|name| (name, self.get(name)))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{ChainKind, chain_name, compile};
    use crate::action::{Action, Verdict};
    use crate::canon::Sha256Hex;
    use crate::country::{CountryCode, KR, ProtectedCountries};
    use crate::dataset::{CountryRanges, DatasetRanges};
    use crate::net::{Family, format_range4_nft, parse_cidr4, parse_cidr6};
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

    fn src4(plan: &super::TablePlan) -> Vec<(String, ChainKind)> {
        plan.src4()
            .iter()
            .map(|(range, kind)| (format_range4_nft(*range), *kind))
            .filter(|(text, _)| text.starts_with("19") && !text.starts_with("192.168"))
            .filter(|(text, _)| !text.starts_with("190.") && !text.starts_with("197."))
            .filter(|(text, _)| !text.starts_with("198.41."))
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
        // AA and BB touch: one element. CC (blocked) is not in the kernel at all.
        assert_eq!(
            src4(&plan),
            [("198.51.100.0/24".to_owned(), ChainKind::Allow)]
        );
        assert!(
            plan.src4()
                .iter()
                .all(|(_, kind)| *kind == ChainKind::Allow)
        );
        assert_eq!(plan.always4().len(), 1);
        let names: Vec<&str> = plan.chains().iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["allow4", "dflt4", "allow6", "dflt6"]);
        assert!(
            plan.chains()
                .iter()
                .filter(|c| c.kind == ChainKind::Default)
                .all(|c| c.verdict == Verdict::Drop)
        );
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
        // Not even the static networks are elements: they are accepted by the default.
        assert_eq!(
            plan.src4()
                .iter()
                .map(|(range, kind)| (format_range4_nft(*range), *kind))
                .collect::<Vec<_>>(),
            [("192.0.2.0/24".to_owned(), ChainKind::Deny)]
        );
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
        assert_eq!(
            plan.src4()
                .iter()
                .map(|(range, kind)| (format_range4_nft(*range), *kind))
                .collect::<Vec<_>>(),
            [("9.0.0.0/8".to_owned(), ChainKind::Deny)]
        );
    }
}
