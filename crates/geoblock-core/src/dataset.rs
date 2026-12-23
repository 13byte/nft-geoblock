//! Contract: in-memory value types of a validated dataset and its catalog.
//! Inputs: ranges per country (loaded and validated by `geoblock-dataset`). Outputs: `CatalogCounts`
//! with the oracle's `catalog_identity`; `restricted_to`, the part of a dataset that says
//! everything about given addresses.
//! Invariants: whether a country lists one of the addresses is the same in a dataset and in
//! its `restricted_to`, so `verdict::decide` gives a packet from one of them the same decision; `CatalogCounts::sha256` equals
//! `bundle.catalog_identity` (SHA-256 of `json.dumps([[code, n4, n6], ...], ensure_ascii=True,
//! separators=(",", ":"))`, codes ascending).
//! Must not: do I/O or validate file text (that is `geoblock-dataset`'s job).

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::canon::{Sha256Hex, canonical_json, sha256_hex};
use crate::country::CountryCode;
use crate::net::{Addr, Family, Range4, Range6};

/// The ranges of one country.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct CountryRanges {
    pub v4: Vec<Range4>,
    pub v6: Vec<Range6>,
}

impl CountryRanges {
    /// True when a range contains `addr`.
    #[must_use]
    pub fn contains(&self, addr: Addr) -> bool {
        match addr {
            Addr::V4(a) => self.v4.iter().any(|range| range.contains(a)),
            Addr::V6(a) => self.v6.iter().any(|range| range.contains(a)),
        }
    }
}

/// A complete dataset: its content hash and the ranges of every country.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DatasetRanges {
    pub sha256: Sha256Hex,
    pub countries: BTreeMap<CountryCode, CountryRanges>,
}

/// Range counts of one country.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FamilyCounts {
    pub v4: u64,
    pub v6: u64,
}

/// The catalog: range counts per country and the catalog identity derived from them. Stored
/// and serialized as the oracle's rows `[[code, n4, n6], ...]`, codes ascending; deserializing
/// refuses a repeated code.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CatalogCounts {
    pub sha256: Sha256Hex,
    pub counts: BTreeMap<CountryCode, FamilyCounts>,
}

impl CatalogCounts {
    /// Build from counts, computing `bundle.catalog_identity`.
    #[must_use]
    pub fn from_counts(counts: BTreeMap<CountryCode, FamilyCounts>) -> Self {
        let rows = counts
            .iter()
            .map(|(code, n)| {
                Value::from(vec![Value::from(code.as_str()), n.v4.into(), n.v6.into()])
            })
            .collect();
        let sha256 = sha256_hex(canonical_json(&Value::Array(rows)).as_bytes());
        Self { sha256, counts }
    }

    /// The rows `(code, n4, n6)`, codes ascending.
    pub fn rows(&self) -> impl Iterator<Item = (CountryCode, u64, u64)> {
        self.counts.iter().map(|(code, n)| (*code, n.v4, n.v6))
    }

    /// True when `code` has at least one range in `family`.
    #[must_use]
    pub fn has_family(&self, code: CountryCode, family: Family) -> bool {
        self.counts.get(&code).is_some_and(|n| match family {
            Family::V4 => n.v4 > 0,
            Family::V6 => n.v6 > 0,
        })
    }
}

impl FromIterator<(CountryCode, u64, u64)> for CatalogCounts {
    /// From rows; a repeated code keeps its last row.
    fn from_iter<I: IntoIterator<Item = (CountryCode, u64, u64)>>(rows: I) -> Self {
        Self::from_counts(
            rows.into_iter()
                .map(|(code, v4, v6)| (code, FamilyCounts { v4, v6 }))
                .collect(),
        )
    }
}

impl Serialize for CatalogCounts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.rows())
    }
}

impl<'de> Deserialize<'de> for CatalogCounts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = Vec::<(CountryCode, u64, u64)>::deserialize(deserializer)?;
        let catalog: Self = rows.iter().copied().collect();
        if catalog.counts.len() != rows.len() {
            return Err(serde::de::Error::custom(
                "repeated country code in the catalog",
            ));
        }
        Ok(catalog)
    }
}

impl DatasetRanges {
    /// The dataset as far as it concerns `addrs`: every country that lists one of them, with
    /// those it lists as its ranges.
    #[must_use]
    pub fn restricted_to(&self, addrs: &[Addr]) -> DatasetRanges {
        let listed = self.countries.iter().flat_map(|(code, ranges)| {
            let addrs = addrs.iter().filter(|addr| ranges.contains(**addr));
            addrs.map(|addr| (*code, *addr))
        });
        Self::of_addresses(&self.sha256, listed)
    }

    /// The dataset `sha256` restricted to the addresses of `listed`, each with a country that
    /// lists it.
    pub(crate) fn of_addresses(
        sha256: &Sha256Hex,
        listed: impl IntoIterator<Item = (CountryCode, Addr)>,
    ) -> DatasetRanges {
        let mut countries: BTreeMap<CountryCode, CountryRanges> = BTreeMap::new();
        for (code, addr) in listed {
            let ranges = countries.entry(code).or_default();
            match addr {
                Addr::V4(a) => ranges.v4.extend(Range4::new(a, a)),
                Addr::V6(a) => ranges.v6.extend(Range6::new(a, a)),
            }
        }
        DatasetRanges {
            sha256: sha256.clone(),
            countries,
        }
    }

    /// Per-country counts and catalog identity (`bundle.catalog_stats` + `catalog_identity`).
    #[must_use]
    pub fn catalog(&self) -> CatalogCounts {
        let counts = self
            .countries
            .iter()
            .map(|(code, ranges)| {
                let counts = FamilyCounts {
                    v4: u64::try_from(ranges.v4.len()).unwrap_or(u64::MAX),
                    v6: u64::try_from(ranges.v6.len()).unwrap_or(u64::MAX),
                };
                (*code, counts)
            })
            .collect();
        CatalogCounts::from_counts(counts)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{CountryRanges, DatasetRanges};
    use crate::canon::sha256_hex;
    use crate::country::{CountryCode, KR};
    use crate::net::{Family, parse_cidr4, parse_cidr6};

    fn code(text: &str) -> CountryCode {
        CountryCode::from_canonical(text).unwrap_or(KR)
    }

    #[test]
    fn catalog_identity_matches_python() {
        // python3 -c 'import json,hashlib;print(hashlib.sha256(json.dumps([["KR",2,1],["US",0,1]],
        //   ensure_ascii=True,separators=(",",":")).encode()).hexdigest())'
        let mut countries = BTreeMap::new();
        countries.insert(
            KR,
            CountryRanges {
                v4: ["192.0.2.0/24", "198.51.100.0/24"]
                    .iter()
                    .filter_map(|t| parse_cidr4(t).ok())
                    .collect(),
                v6: parse_cidr6("2001:db8::/32").into_iter().collect(),
            },
        );
        countries.insert(
            code("US"),
            CountryRanges {
                v4: vec![],
                v6: parse_cidr6("2001:db8:1::/48").into_iter().collect(),
            },
        );
        let dataset = DatasetRanges {
            sha256: sha256_hex(b"x"),
            countries,
        };
        let catalog = dataset.catalog();
        assert_eq!(
            catalog.counts.get(&KR),
            Some(&super::FamilyCounts { v4: 2, v6: 1 })
        );
        assert_eq!(catalog.sha256, sha256_hex(br#"[["KR",2,1],["US",0,1]]"#),);
        assert!(catalog.has_family(KR, Family::V4));
        assert!(!catalog.has_family(code("US"), Family::V4));
        assert!(catalog.has_family(code("US"), Family::V6));
        assert!(!catalog.has_family(code("JP"), Family::V6));
    }
}
