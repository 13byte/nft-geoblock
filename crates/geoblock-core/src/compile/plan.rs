//! Contract: the compiled table (`TablePlan`, PLAN 2.2/2.3) and the range-free policy part
//! (`PolicyPlan`) that a policy-only transaction renders.
//! Inputs: dataset ranges (or only the catalog), effective actions, the protected countries,
//! the accept-log rate.
//! Outputs: verdict maps `always4/6` (protected countries -> `c<f>_<CC>`) and `src4/6`
//! (first match over STATIC, then the mapped countries ascending), chains, policy hash,
//! dataset sha256, `overlap_free`.
//! Invariants:
//! - building fails unless every protected country has ranges in both families, and when a
//!   rule names a country outside the dataset (`policy_shape`);
//! - `overlap_free` is true when no two different countries (protected ones included) share an
//!   address in either family; then every non-protected country with ranges in a family is in
//!   that family's `src` map and has a chain, and a non-participating country's chain carries
//!   the default body (`OTHER`); otherwise only participants are mapped and get chains;
//! - protected countries are never in `src` and their chains are accept chains;
//! - chain order: per family (4 then 6): countries ascending, `c<f>_STATIC`, `dflt<f>`;
//! - `compile_policy` yields exactly `compile`'s chains for an overlap-free dataset.
//!
//! Must not: read the dataset file; depend on map or rule order other than the above.

use std::collections::BTreeMap;

use crate::action::{Action, Verdict};
use crate::canon::Sha256Hex;
use crate::compile::intervals::{MapTarget, flatten4, flatten6};
use crate::country::{CountryCode, ProtectedCountries};
use crate::dataset::{CatalogCounts, DatasetRanges};
use crate::error::CoreError;
use crate::mapdigest::{MapDigest, digest4, digest6};
use crate::net::{Family, Range4, Range6};
use crate::policy::hash::shape_hash;
use crate::policy::shape::{PolicyShape, policy_shape};
use crate::rate::AcceptLogRate;
use crate::statics::{static_ranges4, static_ranges6};
use serde::{Deserialize, Serialize};

/// Prefix token of the default chain under an accept default.
pub const TOKEN_OTHER: &str = "OTHER";
/// Prefix token of the default chain under a drop default.
pub const TOKEN_UNKNOWN: &str = "UNKNOWN";
/// Prefix token of the static-network chains.
pub const TOKEN_STATIC: &str = "STATIC";

/// What a policy chain does: log (accept log or drop log) with `token`, then the verdict.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ChainBody {
    AcceptLog { token: String },
    DropLog { token: String },
}

impl ChainBody {
    fn of(verdict: Verdict, token: &str) -> ChainBody {
        let token = token.to_owned();
        match verdict {
            Verdict::Accept => ChainBody::AcceptLog { token },
            Verdict::Drop => ChainBody::DropLog { token },
        }
    }

    fn default_of(shape: &PolicyShape) -> ChainBody {
        match shape.default {
            Verdict::Accept => Self::of(Verdict::Accept, TOKEN_OTHER),
            Verdict::Drop => Self::of(Verdict::Drop, TOKEN_UNKNOWN),
        }
    }

    /// The verdict rule's verdict.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        match self {
            Self::AcceptLog { .. } => Verdict::Accept,
            Self::DropLog { .. } => Verdict::Drop,
        }
    }

    /// The log prefix token.
    #[must_use]
    pub fn token(&self) -> &str {
        match self {
            Self::AcceptLog { token } | Self::DropLog { token } => token,
        }
    }
}

/// Which slot of the layout a chain fills.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum ChainKind {
    Country(CountryCode),
    Static,
    Default,
}

/// One policy chain (`c<f>_<CC>`, `c<f>_STATIC`, `dflt<f>`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChainPlan {
    pub name: String,
    pub family: Family,
    pub kind: ChainKind,
    pub body: ChainBody,
}

/// Append the chain name of `kind` in `family` (`c4_KR`, `c6_STATIC`, `dflt4`) to `out`.
pub(crate) fn write_chain_name(out: &mut String, family: Family, kind: ChainKind) {
    let token = match &kind {
        ChainKind::Country(code) => code.as_str(),
        ChainKind::Static => TOKEN_STATIC,
        ChainKind::Default => {
            out.push_str("dflt");
            out.push(family.digit());
            return;
        }
    };
    out.push('c');
    out.push(family.digit());
    out.push('_');
    out.push_str(token);
}

/// `c4_KR`, `c6_STATIC`, `dflt4`.
#[must_use]
pub fn chain_name(family: Family, kind: ChainKind) -> String {
    let mut name = String::with_capacity(16);
    write_chain_name(&mut name, family, kind);
    name
}

pub(crate) fn target_kind(target: MapTarget) -> ChainKind {
    match target {
        MapTarget::Static => ChainKind::Static,
        MapTarget::Country(code) => ChainKind::Country(code),
    }
}

/// Chains for a shape over the catalog (see the module contract).
fn build_chains(
    shape: &PolicyShape,
    catalog: &CatalogCounts,
    overlap_free: bool,
) -> Vec<ChainPlan> {
    let mut chains = Vec::with_capacity(catalog.counts.len() * 2 + 4);
    for family in Family::ALL {
        let mut push = |kind: ChainKind, body: ChainBody| {
            chains.push(ChainPlan {
                name: chain_name(family, kind),
                family,
                kind,
                body,
            });
        };
        for &code in catalog.counts.keys() {
            if !catalog.has_family(code, family) {
                continue;
            }
            let body = if shape.protected.contains(code) {
                ChainBody::of(Verdict::Accept, code.as_str())
            } else if shape.participates(code) {
                ChainBody::of(shape.verdict(code), code.as_str())
            } else if overlap_free {
                ChainBody::default_of(shape)
            } else {
                continue;
            };
            push(ChainKind::Country(code), body);
        }
        push(
            ChainKind::Static,
            ChainBody::of(Verdict::Accept, TOKEN_STATIC),
        );
        push(ChainKind::Default, ChainBody::default_of(shape));
    }
    chains
}

/// True when two different countries share an address (sorted sweep keeping the interval
/// that reaches furthest; see the proof sketch in the tests).
fn cross_country_overlap(mut items: Vec<(u128, u128, CountryCode)>) -> bool {
    items.sort_unstable();
    let mut reach: Option<(u128, CountryCode)> = None;
    for (first, last, code) in items {
        match reach {
            Some((far, owner)) if first <= far => {
                if owner != code {
                    return true;
                }
                if last > far {
                    reach = Some((last, code));
                }
            }
            _ => reach = Some((last, code)),
        }
    }
    false
}

fn overlap_free(dataset: &DatasetRanges) -> bool {
    let n4 = dataset.countries.values().map(|r| r.v4.len()).sum();
    let mut four = Vec::with_capacity(n4);
    let n6 = dataset.countries.values().map(|r| r.v6.len()).sum();
    let mut six = Vec::with_capacity(n6);
    for (&code, ranges) in &dataset.countries {
        four.extend(
            ranges
                .v4
                .iter()
                .map(|r| (u128::from(r.first()), u128::from(r.last()), code)),
        );
        six.extend(ranges.v6.iter().map(|r| (r.first(), r.last(), code)));
    }
    !cross_country_overlap(four) && !cross_country_overlap(six)
}

/// The complete compiled table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TablePlan {
    dataset_sha256: Sha256Hex,
    policy_hash: Sha256Hex,
    overlap_free: bool,
    rate: AcceptLogRate,
    always4: Vec<(Range4, MapTarget)>,
    always6: Vec<(Range6, MapTarget)>,
    src4: Vec<(Range4, MapTarget)>,
    src6: Vec<(Range6, MapTarget)>,
    chains: Vec<ChainPlan>,
}

/// The policy part only: chains and hashes, valid for overlap-free datasets.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PolicyPlan {
    policy_hash: Sha256Hex,
    rate: AcceptLogRate,
    chains: Vec<ChainPlan>,
}

/// Compile the full table (see the module contract).
pub fn compile(
    dataset: &DatasetRanges,
    rules: &BTreeMap<CountryCode, Action>,
    protected: &ProtectedCountries,
    rate: AcceptLogRate,
) -> Result<TablePlan, CoreError> {
    let catalog = dataset.catalog();
    let shape = policy_shape(rules, &catalog, protected)?;
    let policy_hash = shape_hash(&shape, &dataset.sha256);
    let overlap_free = overlap_free(dataset);

    let always: Vec<(CountryCode, &crate::dataset::CountryRanges)> = protected
        .iter()
        .filter_map(|code| Some((code, dataset.countries.get(&code)?)))
        .collect();
    let mapped: Vec<(CountryCode, &crate::dataset::CountryRanges)> = dataset
        .countries
        .iter()
        .filter(|(code, _)| {
            !protected.contains(**code) && (overlap_free || shape.participates(**code))
        })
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

    Ok(TablePlan {
        dataset_sha256: dataset.sha256.clone(),
        chains: build_chains(&shape, &catalog, overlap_free),
        policy_hash,
        overlap_free,
        rate,
        always4: flatten4(&always4_sources),
        always6: flatten6(&always6_sources),
        src4: flatten4(&src4_sources),
        src6: flatten6(&src6_sources),
    })
}

/// Compile only the policy chains from the catalog (no ranges). `dataset_sha256` is the
/// dataset's content hash (it feeds the policy hash and is NOT `catalog.sha256`).
pub fn compile_policy(
    dataset_sha256: &Sha256Hex,
    catalog: &CatalogCounts,
    rules: &BTreeMap<CountryCode, Action>,
    protected: &ProtectedCountries,
    rate: AcceptLogRate,
) -> Result<PolicyPlan, CoreError> {
    let shape = policy_shape(rules, catalog, protected)?;
    Ok(PolicyPlan {
        policy_hash: shape_hash(&shape, dataset_sha256),
        chains: build_chains(&shape, catalog, true),
        rate,
    })
}

fn digest_named4(map: &[(Range4, MapTarget)], family: Family) -> MapDigest {
    let named: Vec<(Range4, String)> = map
        .iter()
        .map(|(r, t)| (*r, chain_name(family, target_kind(*t))))
        .collect();
    digest4(&named)
}

fn digest_named6(map: &[(Range6, MapTarget)], family: Family) -> MapDigest {
    let named: Vec<(Range6, String)> = map
        .iter()
        .map(|(r, t)| (*r, chain_name(family, target_kind(*t))))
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

    #[must_use]
    pub fn overlap_free(&self) -> bool {
        self.overlap_free
    }

    #[must_use]
    pub fn rate(&self) -> AcceptLogRate {
        self.rate
    }

    #[must_use]
    pub fn chains(&self) -> &[ChainPlan] {
        &self.chains
    }

    #[must_use]
    pub fn always4(&self) -> &[(Range4, MapTarget)] {
        &self.always4
    }

    #[must_use]
    pub fn always6(&self) -> &[(Range6, MapTarget)] {
        &self.always6
    }

    #[must_use]
    pub fn src4(&self) -> &[(Range4, MapTarget)] {
        &self.src4
    }

    #[must_use]
    pub fn src6(&self) -> &[(Range6, MapTarget)] {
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

impl PolicyPlan {
    #[must_use]
    pub fn policy_hash(&self) -> &Sha256Hex {
        &self.policy_hash
    }

    #[must_use]
    pub fn rate(&self) -> AcceptLogRate {
        self.rate
    }

    #[must_use]
    pub fn chains(&self) -> &[ChainPlan] {
        &self.chains
    }
}

#[cfg(test)]
mod tests {
    use super::cross_country_overlap;
    use crate::country::{CountryCode, KR};

    fn cc(text: &str) -> CountryCode {
        CountryCode::from_canonical(text).unwrap_or(KR)
    }

    #[test]
    fn overlap_detection() {
        let (a, b) = (cc("AA"), cc("BB"));
        assert!(!cross_country_overlap(vec![]));
        assert!(!cross_country_overlap(vec![
            (0, 10, a),
            (5, 20, a),
            (21, 30, b)
        ]));
        assert!(cross_country_overlap(vec![(0, 10, a), (10, 20, b)]));
        // The far-reaching interval is the same country as the newcomer; the overlap with the
        // other country was already seen.
        assert!(cross_country_overlap(vec![
            (0, 100, a),
            (10, 20, b),
            (15, 30, a)
        ]));
        assert!(cross_country_overlap(vec![
            (0, 100, a),
            (50, 60, a),
            (99, 200, b)
        ]));
        assert!(!cross_country_overlap(vec![(0, u128::MAX, a), (7, 9, a)]));
        assert!(cross_country_overlap(vec![
            (u128::MAX, u128::MAX, a),
            (0, u128::MAX, b)
        ]));
    }
}
