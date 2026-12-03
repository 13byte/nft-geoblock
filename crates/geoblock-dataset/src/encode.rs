//! Contract: canonical dataset encoding, oracle `firewall.encode_dataset` plus `_write_json`.
//! Inputs: per-country lists of CIDR text split by family (`RawCountry`).
//! Outputs: `EncodedDataset` = typed ranges, the dataset SHA-256 and the exact bytes of
//! `country-ranges.json` (Python `json.dumps(sort_keys, separators=(",",":"), ensure_ascii)` plus
//! one newline).
//! Invariants: each family is parsed strictly (Python `ip_network(strict=True)`), deduplicated and
//! sorted by `(network address, prefix length)`; the SHA-256 covers the canonical JSON of the
//! `countries` object only; every emitted string is canonical CIDR text, so no JSON escaping is
//! ever needed.
//! Must not: accept a country code outside `[A-Z]{2}` or a CIDR with host bits set.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Range4, Range6, format_cidr4, format_cidr6, parse_cidr4, parse_cidr6};

use crate::error::DatasetError;

/// CIDR text of one country, as produced by MMDB conversion (oracle `_families`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawCountry {
    /// IPv4 networks (text without `:`).
    pub v4: Vec<String>,
    /// IPv6 networks (text with `:`).
    pub v6: Vec<String>,
}

/// A canonical dataset ready to publish.
#[derive(Clone, Debug)]
pub struct EncodedDataset {
    /// SHA-256 of the canonical JSON of `countries`.
    pub sha256: Sha256Hex,
    /// Typed ranges in canonical order.
    pub ranges: DatasetRanges,
    /// Exact bytes of `country-ranges.json`.
    pub json: Vec<u8>,
}

/// Oracle `encode_dataset` + the file bytes the oracle writes.
pub fn encode_dataset(raw: BTreeMap<String, RawCountry>) -> Result<EncodedDataset, DatasetError> {
    const PREFIX: &[u8] = b"{\"countries\":";
    let mut json = Vec::with_capacity(PREFIX.len() + 64);
    json.extend_from_slice(PREFIX);
    json.push(b'{');
    let mut countries = BTreeMap::new();
    for (index, (code_text, families)) in raw.into_iter().enumerate() {
        let code = CountryCode::from_canonical(&code_text)
            .map_err(|_| DatasetError::invalid("GeoIP dataset has an invalid country code"))?;
        let v4 = canonical4(&families.v4)?;
        let v6 = canonical6(&families.v6)?;
        let v4_text: Vec<String> = v4.iter().filter_map(|range| format_cidr4(*range)).collect();
        let v6_text: Vec<String> = v6.iter().filter_map(|range| format_cidr6(*range)).collect();
        push_country_json(&mut json, index == 0, code.as_str(), &v4_text, &v6_text);
        countries.insert(code, CountryRanges { v4, v6 });
    }
    json.push(b'}');
    let sha256 = sha256_hex(&json[PREFIX.len()..]);
    json.extend_from_slice(b",\"schema\":1,\"sha256\":\"");
    json.extend_from_slice(sha256.as_str().as_bytes());
    json.extend_from_slice(b"\"}\n");
    Ok(EncodedDataset {
        sha256: sha256.clone(),
        ranges: DatasetRanges { sha256, countries },
        json,
    })
}

fn canonical4(values: &[String]) -> Result<Vec<Range4>, DatasetError> {
    let mut ranges = values
        .iter()
        .map(|text| parse_cidr4(text))
        .collect::<Result<Vec<_>, _>>()?;
    // (address, prefix length) ascending == (first ascending, last descending) for prefixes.
    ranges.sort_unstable_by_key(|range| (range.first(), Reverse(range.last())));
    ranges.dedup();
    Ok(ranges)
}

fn canonical6(values: &[String]) -> Result<Vec<Range6>, DatasetError> {
    let mut ranges = values
        .iter()
        .map(|text| parse_cidr6(text))
        .collect::<Result<Vec<_>, _>>()?;
    ranges.sort_unstable_by_key(|range| (range.first(), Reverse(range.last())));
    ranges.dedup();
    Ok(ranges)
}

/// Append `"CC":{"4":[...],"6":[...]}` (with a leading comma unless `first`). Every string must
/// be a country code or canonical CIDR text (no characters that JSON would escape).
pub(crate) fn push_country_json<S: AsRef<str>>(
    out: &mut Vec<u8>,
    first: bool,
    code: &str,
    v4: &[S],
    v6: &[S],
) {
    if !first {
        out.push(b',');
    }
    out.push(b'"');
    out.extend_from_slice(code.as_bytes());
    out.extend_from_slice(b"\":{\"4\":");
    push_string_list(out, v4);
    out.extend_from_slice(b",\"6\":");
    push_string_list(out, v6);
    out.push(b'}');
}

fn push_string_list<S: AsRef<str>>(out: &mut Vec<u8>, values: &[S]) {
    out.push(b'[');
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        out.push(b'"');
        out.extend_from_slice(value.as_ref().as_bytes());
        out.push(b'"');
    }
    out.push(b']');
}

#[cfg(test)]
mod tests {
    use super::encode_dataset;
    use crate::testutil::raw;

    #[test]
    fn sorts_by_address_then_prefix_and_dedups() {
        let encoded = encode_dataset(raw(&[(
            "ZZ",
            &[
                "10.0.0.0/24",
                "10.0.0.0/8",
                "10.0.0.0/16",
                "9.0.0.0/8",
                "10.0.0.0/16",
            ],
            &["2001:db8::/48", "2001:db8::/32", "::/0"],
        )]));
        let text = String::from_utf8(encoded.expect("valid").json).expect("ascii");
        assert!(
            text.starts_with(
                "{\"countries\":{\"ZZ\":{\"4\":[\"9.0.0.0/8\",\"10.0.0.0/8\",\"10.0.0.0/16\",\
                 \"10.0.0.0/24\"],\"6\":[\"::/0\",\"2001:db8::/32\",\"2001:db8::/48\"]}},\
                 \"schema\":1,\"sha256\":\""
            ),
            "{text}"
        );
        assert!(text.ends_with("\"}\n"));
    }

    #[test]
    fn rejects_host_bits_lowercase_codes_and_wrong_family() {
        assert!(encode_dataset(raw(&[("ZZ", &["10.0.0.1/24"], &[])])).is_err());
        assert!(encode_dataset(raw(&[("zz", &["10.0.0.0/24"], &[])])).is_err());
        assert!(encode_dataset(raw(&[("ZZ", &["2001:db8::/32"], &[])])).is_err());
        assert!(encode_dataset(raw(&[("ZZ", &[], &["10.0.0.0/24"])])).is_err());
    }
}
