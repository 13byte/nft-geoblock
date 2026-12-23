//! Contract: read and validate published bundles (oracle `firewall.load_dataset`,
//! `firewall.load_catalog`, `bundle.validate_bundle`, `bundle.catalog_identity`).
//! Inputs: `Settings` paths (`dataset_current`, `datasets_dir`, `dataset_meta_file`) or explicit
//! bundle paths. Outputs: `DatasetRanges`, `ValidatedBundle`, `CatalogCounts` + `BundleMeta`.
//! Invariants: a dataset is accepted only if it has exactly the keys `schema` (1), `sha256`,
//! `countries`; codes are `[A-Z]{2}`; each country has exactly the families `"4"` and `"6"`; every
//! entry parses as a strict network of its family (Python `ip_network(text, strict=True)`) and
//! the entries are in strictly increasing `(address, prefix length)` order; the SHA-256 of the
//! canonical JSON of `countries` (over the entry text as written, like the oracle) equals the
//! envelope. A bundle is additionally bound to its directory name, its metadata and optionally
//! the active pointer, exactly like `validate_bundle`.
//! Stricter than the oracle (documented): unparsable, wrong-family, unsorted and duplicate entries
//! are refused (the oracle never writes them; its loader does not look at the entries).
//! Must not: write anything.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::{CatalogCounts, CountryRanges, DatasetRanges};
use geoblock_core::net::{Range4, Range6, parse_cidr4, parse_cidr6};
use geoblock_state::Settings;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::encode::push_country_json;
use crate::error::DatasetError;
use crate::fsutil::{is_symlink, lexists};
use crate::meta::BundleMeta;

/// Name of the ranges document inside a bundle.
pub const RANGES_FILE: &str = "country-ranges.json";
/// Name of the metadata document inside a bundle.
pub const META_FILE: &str = "dataset-meta.json";

/// A bundle that passed `validate_bundle`.
#[derive(Clone, Debug)]
pub struct ValidatedBundle {
    /// The ranges, in canonical order.
    pub ranges: DatasetRanges,
    /// Counts and catalog identity derived from the ranges.
    pub catalog: CatalogCounts,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentIn<'a> {
    schema: u64,
    #[serde(borrow)]
    sha256: Cow<'a, str>,
    #[serde(borrow)]
    countries: BTreeMap<Cow<'a, str>, FamiliesIn<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FamiliesIn<'a> {
    #[serde(rename = "4", borrow)]
    v4: Vec<Cow<'a, str>>,
    #[serde(rename = "6", borrow)]
    v6: Vec<Cow<'a, str>>,
}

/// Oracle `load_dataset` of one `country-ranges.json` text (plus the canonical-text and order
/// checks listed in the module contract).
pub fn parse_dataset(bytes: &[u8]) -> Result<DatasetRanges, DatasetError> {
    let document: DocumentIn<'_> = serde_json::from_slice(bytes).map_err(|error| {
        DatasetError::invalid(format!("GeoIP dataset schema is unsupported: {error}"))
    })?;
    if document.schema != 1 {
        return Err(DatasetError::invalid("GeoIP dataset schema is unsupported"));
    }
    let declared = Sha256Hex::parse(&document.sha256)
        .map_err(|_| DatasetError::invalid("GeoIP dataset checksum is invalid"))?;
    let entries = document
        .countries
        .iter()
        .map(|(code_text, families)| {
            CountryCode::from_canonical(code_text)
                .map(|code| (code, families))
                .map_err(|_| DatasetError::invalid("GeoIP dataset has an invalid country code"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let countries = parse_countries(&entries)?;
    // Every entry parsed, so it holds only `[0-9A-Fa-f.:/]` and needs no JSON escaping.
    let mut hasher = Sha256::new();
    let mut chunk = Vec::with_capacity(1 << 16);
    chunk.push(b'{');
    for (index, (code, families)) in entries.iter().enumerate() {
        push_country_json(
            &mut chunk,
            index == 0,
            code.as_str(),
            &families.v4,
            &families.v6,
        );
        hasher.update(&chunk);
        chunk.clear();
    }
    chunk.push(b'}');
    hasher.update(&chunk);
    let computed = Sha256Hex::from_digest(&hasher.finalize());
    if computed != declared {
        return Err(DatasetError::HashMismatch { declared, computed });
    }
    Ok(DatasetRanges {
        sha256: declared,
        countries,
    })
}

/// Parse every country in code order; the first error is reported.
fn parse_countries(
    entries: &[(CountryCode, &FamiliesIn<'_>)],
) -> Result<BTreeMap<CountryCode, CountryRanges>, DatasetError> {
    entries
        .iter()
        .map(|&(code, families)| {
            let v4 = parse_family4(code, &families.v4)?;
            let v6 = parse_family6(code, &families.v6)?;
            Ok((code, CountryRanges { v4, v6 }))
        })
        .collect()
}

fn family_error(code: CountryCode, family: char, detail: &str) -> DatasetError {
    DatasetError::invalid(format!(
        "GeoIP dataset {code}/IPv{family} is invalid: {detail}"
    ))
}

fn parse_family4(code: CountryCode, values: &[Cow<'_, str>]) -> Result<Vec<Range4>, DatasetError> {
    let mut out: Vec<Range4> = Vec::with_capacity(values.len());
    for text in values {
        let range = parse_cidr4(text).map_err(|_| family_error(code, '4', text))?;
        if let Some(previous) = out.last()
            && (previous.first(), Reverse(previous.last()))
                >= (range.first(), Reverse(range.last()))
        {
            return Err(family_error(code, '4', &format!("{text} is out of order")));
        }
        out.push(range);
    }
    Ok(out)
}

fn parse_family6(code: CountryCode, values: &[Cow<'_, str>]) -> Result<Vec<Range6>, DatasetError> {
    let mut out: Vec<Range6> = Vec::with_capacity(values.len());
    for text in values {
        let range = parse_cidr6(text).map_err(|_| family_error(code, '6', text))?;
        if let Some(previous) = out.last()
            && (previous.first(), Reverse(previous.last()))
                >= (range.first(), Reverse(range.last()))
        {
            return Err(family_error(code, '6', &format!("{text} is out of order")));
        }
        out.push(range);
    }
    Ok(out)
}

/// Oracle `bundle.validate_bundle(bundle, datasets_dir=..., active_pointer=...)`.
pub fn validate_bundle(
    bundle: &Path,
    datasets_dir: &Path,
    active_pointer: Option<&Path>,
) -> Result<ValidatedBundle, DatasetError> {
    let identity_error = || DatasetError::invalid("dataset bundle directory identity is invalid");
    let root = fs::canonicalize(datasets_dir).map_err(|_| identity_error())?;
    let resolved = fs::canonicalize(bundle).map_err(|_| identity_error())?;
    let name = resolved
        .file_name()
        .and_then(|name| name.to_str())
        .map(Sha256Hex::parse);
    let Some(Ok(name)) = name else {
        return Err(identity_error());
    };
    if !resolved.is_dir() || resolved.parent() != Some(root.as_path()) {
        return Err(identity_error());
    }
    if let Some(pointer) = active_pointer
        && (!is_symlink(pointer) || fs::canonicalize(pointer).ok().as_ref() != Some(&resolved))
    {
        return Err(identity_error());
    }
    let contents = read_contents(&resolved)?;
    if name != contents.0.sha256 {
        return Err(DatasetError::invalid("dataset bundle identity is invalid"));
    }
    let (ranges, _, catalog) = contents;
    Ok(ValidatedBundle { ranges, catalog })
}

/// The ranges, metadata and catalog of the bundle files in `directory`, which agree with each
/// other. The directory's name is not looked at: a staged bundle does not have its own yet.
pub(crate) fn read_contents(
    directory: &Path,
) -> Result<(DatasetRanges, BundleMeta, CatalogCounts), DatasetError> {
    let ranges_path = directory.join(RANGES_FILE);
    let ranges_bytes = fs::read(&ranges_path)
        .map_err(|error| DatasetError::io("cannot read GeoIP dataset", &ranges_path, error))?;
    let ranges = parse_dataset(&ranges_bytes)?;
    let meta_path = directory.join(META_FILE);
    let meta_bytes = fs::read(&meta_path)
        .map_err(|error| DatasetError::io("cannot read dataset metadata", &meta_path, error))?;
    let meta = BundleMeta::parse(&meta_bytes)?;
    let catalog = ranges.catalog();
    if meta.dataset_sha256 != ranges.sha256
        || meta.bundle_sha256 != ranges.sha256
        || meta.catalog_identity != catalog.sha256
        || meta.catalog != catalog
    {
        return Err(DatasetError::invalid("dataset bundle identity is invalid"));
    }
    Ok((ranges, meta, catalog))
}

/// Validate the bundle behind `dataset-current` (oracle `main._dataset_available` and
/// `store._repair_active_catalog`). `DatasetMissing` when the pointer is absent.
pub fn load_active_bundle(settings: &Settings) -> Result<ValidatedBundle, DatasetError> {
    let pointer = &settings.dataset_current;
    if !lexists(pointer) {
        return Err(DatasetError::DatasetMissing);
    }
    validate_bundle(pointer, &settings.datasets_dir, Some(pointer))
}

/// The active ranges, fully validated against their bundle and pointer.
pub fn load_active_dataset(settings: &Settings) -> Result<DatasetRanges, DatasetError> {
    load_active_bundle(settings).map(|bundle| bundle.ranges)
}

/// Oracle `firewall.load_catalog`: the catalog from the active metadata only (cheap, advisory;
/// writers bind it to the ranges with `validate_bundle`).
pub fn load_active_catalog(
    settings: &Settings,
) -> Result<(CatalogCounts, BundleMeta), DatasetError> {
    let path = &settings.dataset_meta_file;
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(_) if !lexists(&settings.dataset_current) => return Err(DatasetError::DatasetMissing),
        Err(error) => {
            return Err(DatasetError::io(
                "cannot read GeoIP dataset metadata",
                path,
                error,
            ));
        }
    };
    let meta = BundleMeta::parse(&bytes)?;
    Ok((meta.catalog.clone(), meta))
}

/// Name of the bundle the active pointer resolves to; `None` when the pointer is absent.
pub fn active_dataset_sha(settings: &Settings) -> Result<Option<Sha256Hex>, DatasetError> {
    let pointer = &settings.dataset_current;
    if !lexists(pointer) {
        return Ok(None);
    }
    let resolved = fs::canonicalize(pointer)
        .map_err(|error| DatasetError::io("cannot resolve", pointer, error))?;
    resolved
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| Sha256Hex::parse(name).ok())
        .map(Some)
        .ok_or_else(|| DatasetError::invalid("active dataset pointer does not name a bundle"))
}

/// SHA-256 of the canonical `countries` JSON of already-validated ranges (used by tests).
#[cfg(test)]
pub(crate) fn recompute_sha(ranges: &DatasetRanges) -> Sha256Hex {
    let mut out = vec![b'{'];
    for (index, (code, country)) in ranges.countries.iter().enumerate() {
        let v4: Vec<String> = country
            .v4
            .iter()
            .filter_map(|r| geoblock_core::net::format_cidr4(*r))
            .collect();
        let v6: Vec<String> = country
            .v6
            .iter()
            .filter_map(|r| geoblock_core::net::format_cidr6(*r))
            .collect();
        push_country_json(&mut out, index == 0, code.as_str(), &v4, &v6);
    }
    out.push(b'}');
    geoblock_core::canon::sha256_hex(&out)
}

#[cfg(test)]
mod tests {
    use super::{parse_dataset, recompute_sha};
    use crate::error::Code;
    use geoblock_core::canon::{canonical_json, sha256_hex};

    fn document(countries: &str) -> Vec<u8> {
        let value: serde_json::Value = serde_json::from_str(countries).expect("json");
        let sha = sha256_hex(canonical_json(&value).as_bytes());
        format!(
            "{{\"schema\": 1, \"sha256\": \"{}\", \"countries\": {countries}}}",
            sha.as_str()
        )
        .into_bytes()
    }

    #[test]
    fn hash_is_over_canonical_json_whatever_the_file_layout() {
        let countries = r#"{"US": {"6": [], "4": ["198.51.100.0/24"]},
                            "KR": {"4": ["192.0.2.0/24", "203.0.113.0/24"], "6": ["2001:db8::/32"]}}"#;
        let ranges = parse_dataset(&document(countries)).expect("valid");
        assert_eq!(ranges.countries.len(), 2);
        assert_eq!(recompute_sha(&ranges), ranges.sha256);
    }

    #[test]
    fn refuses_structural_and_textual_violations() {
        let bad = [
            r#"{"kr": {"4": [], "6": []}}"#,
            r#"{"KR": {"4": []}}"#,
            r#"{"KR": {"4": [], "6": [], "x": []}}"#,
            r#"{"KR": {"4": ["192.0.2.1/24"], "6": []}}"#,
            r#"{"KR": {"4": ["2001:db8::/32"], "6": []}}"#,
            r#"{"KR": {"4": [], "6": ["192.0.2.0/24"]}}"#,
            r#"{"KR": {"4": ["203.0.113.0/24", "192.0.2.0/24"], "6": []}}"#,
            r#"{"KR": {"4": ["192.0.2.0/25", "192.0.2.0/24"], "6": []}}"#,
            r#"{"KR": {"4": ["192.0.2.0/24", "192.0.2.0/24"], "6": []}}"#,
        ];
        for countries in bad {
            assert!(parse_dataset(&document(countries)).is_err(), "{countries}");
        }
        // Text the oracle's encoder never writes but its loader accepts (hash over the text).
        let lenient = r#"{"KR": {"4": ["192.0.2.0", "198.51.100.0/024"], "6": ["2001:DB8::/32"]}}"#;
        let ranges = parse_dataset(&document(lenient)).expect("accepted like the oracle");
        assert_eq!(
            ranges
                .countries
                .values()
                .map(|c| (c.v4.len(), c.v6.len()))
                .next(),
            Some((2, 1))
        );
        let good = document(r#"{"KR": {"4": ["192.0.2.0/24"], "6": []}}"#);
        let mut tampered = String::from_utf8(good).expect("utf8");
        tampered = tampered.replace("192.0.2.0/24", "192.0.3.0/24");
        let error = parse_dataset(tampered.as_bytes()).expect_err("hash");
        assert_eq!(error.code(), Code::HashMismatch);
        let schema2 = String::from_utf8(document(r#"{}"#))
            .expect("utf8")
            .replace("\"schema\": 1", "\"schema\": 2");
        assert!(parse_dataset(schema2.as_bytes()).is_err());
        let extra = String::from_utf8(document(r#"{}"#))
            .expect("utf8")
            .replacen('{', "{\"x\": 1, ", 1);
        assert!(parse_dataset(extra.as_bytes()).is_err());
    }
}
