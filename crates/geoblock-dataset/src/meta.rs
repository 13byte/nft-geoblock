//! Contract: `dataset-meta.json` of a bundle (oracle `publish_dataset` metadata, validated like
//! `bundle.validate_bundle` and `firewall.load_catalog`).
//! Inputs: file bytes or a `BundleMeta` value. Outputs: a shape-validated `BundleMeta`, or the
//! exact bytes the oracle writes (`json.dumps(sort_keys, separators=(",",":"), ensure_ascii)` and
//! one newline).
//! Invariants: every field is shape-checked like the oracle (sha256 grammar, validator keys and
//! values, `published_at` strict `YYYY-MM-DDTHH:MM:SSZ` with a real calendar date, catalog rows
//! `[CC, n4, n6]` with unique codes and non-negative integers). Binding to the ranges is checked
//! by `bundle::validate_bundle`, not here. Unknown extra keys are ignored, like the oracle.
//! Must not: accept booleans or floats where the oracle requires integers.

use geoblock_core::canon::{Sha256Hex, canonical_json};
use geoblock_core::dataset::CatalogCounts;
use geoblock_core::time::UtcSecond;
use serde::{Deserialize, Serialize};

use crate::error::DatasetError;

/// The HTTP validators the oracle records (`etag`, `last-modified`, `content-length` response
/// headers). Stored as a JSON object with exactly those keys, each optional, each a string.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validators {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "text"
    )]
    pub etag: Option<String>,
    #[serde(
        rename = "last-modified",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "text"
    )]
    pub last_modified: Option<String>,
    #[serde(
        rename = "content-length",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "text"
    )]
    pub content_length: Option<String>,
}

/// A present key must hold a string (not `null`).
fn text<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

impl Validators {
    fn values(&self) -> [Option<&str>; 3] {
        [
            self.etag.as_deref(),
            self.last_modified.as_deref(),
            self.content_length.as_deref(),
        ]
    }

    /// No validator at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values().iter().all(Option::is_none)
    }

    /// Oracle `_validators_are_usable`: at least one validator and no empty value.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        !self.is_empty() && self.values().iter().flatten().all(|text| !text.is_empty())
    }

    /// Oracle `bundle.validators_are_valid`: no empty value, `content-length` ASCII digits.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.values().iter().flatten().all(|text| !text.is_empty())
            && self
                .content_length
                .as_deref()
                .is_none_or(|text| text.bytes().all(|b| b.is_ascii_digit()))
    }
}

/// Every key of `dataset-meta.json` (schema is always 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleMeta {
    /// SHA-256 of the canonical `countries` JSON.
    pub dataset_sha256: Sha256Hex,
    /// Equal to `dataset_sha256` (bundle directory name).
    pub bundle_sha256: Sha256Hex,
    /// `bundle.catalog_identity` of `catalog`.
    pub catalog_identity: Sha256Hex,
    /// The catalog (stored as `[code, ipv4 count, ipv6 count]` rows, codes unique).
    pub catalog: CatalogCounts,
    /// SHA-256 of the decompressed MMDB.
    pub raw_sha256: Sha256Hex,
    /// SHA-256 of the downloaded `.gz`; `None` is stored as `""`.
    pub compressed_sha256: Option<Sha256Hex>,
    /// Download URL.
    pub source_url: String,
    /// HTTP validators of the download.
    pub validators: Validators,
    /// Compact JSON of the HEAD validators (oracle `_check_info`), free text.
    pub last_check: String,
    /// Publication instant (second precision).
    pub published_at: UtcSecond,
}

/// The document as stored. Unknown keys are ignored, like the oracle.
#[derive(Serialize, Deserialize)]
struct MetaFile {
    schema: u64,
    dataset_sha256: Sha256Hex,
    bundle_sha256: Sha256Hex,
    catalog_identity: Sha256Hex,
    catalog: CatalogCounts,
    raw_sha256: Sha256Hex,
    compressed_sha256: String,
    source_url: String,
    validators: Validators,
    last_check: String,
    published_at: UtcSecond,
}

impl BundleMeta {
    /// Parse and shape-validate `dataset-meta.json`.
    pub fn parse(bytes: &[u8]) -> Result<Self, DatasetError> {
        let file: MetaFile = serde_json::from_slice(bytes).map_err(|error| {
            DatasetError::invalid(format!("dataset metadata is invalid: {error}"))
        })?;
        if file.schema != 1 {
            return Err(DatasetError::invalid(
                "dataset metadata schema is unsupported",
            ));
        }
        if file.source_url.is_empty() {
            return Err(DatasetError::invalid(
                "dataset metadata source_url is empty",
            ));
        }
        let compressed_sha256 = match file.compressed_sha256.as_str() {
            "" => None,
            text => Some(Sha256Hex::parse(text).map_err(|_| {
                DatasetError::invalid("dataset metadata compressed_sha256 is not a sha256")
            })?),
        };
        if !file.validators.is_valid() {
            return Err(DatasetError::invalid(
                "dataset metadata validators are invalid",
            ));
        }
        Ok(Self {
            dataset_sha256: file.dataset_sha256,
            bundle_sha256: file.bundle_sha256,
            catalog_identity: file.catalog_identity,
            catalog: file.catalog,
            raw_sha256: file.raw_sha256,
            compressed_sha256,
            source_url: file.source_url,
            validators: file.validators,
            last_check: file.last_check,
            published_at: file.published_at,
        })
    }

    /// The exact bytes the oracle writes for this metadata.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, DatasetError> {
        let file = MetaFile {
            schema: 1,
            dataset_sha256: self.dataset_sha256.clone(),
            bundle_sha256: self.bundle_sha256.clone(),
            catalog_identity: self.catalog_identity.clone(),
            catalog: self.catalog.clone(),
            raw_sha256: self.raw_sha256.clone(),
            compressed_sha256: self
                .compressed_sha256
                .as_ref()
                .map_or_else(String::new, |sha| sha.as_str().to_owned()),
            source_url: self.source_url.clone(),
            validators: self.validators.clone(),
            last_check: self.last_check.clone(),
            published_at: self.published_at,
        };
        let value = serde_json::to_value(&file)
            .map_err(|error| DatasetError::invalid(format!("dataset metadata: {error}")))?;
        let mut bytes = canonical_json(&value).into_bytes();
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::BundleMeta;
    use serde_json::{Value, json};

    fn base() -> Value {
        json!({
            "schema": 1,
            "dataset_sha256": "a".repeat(64),
            "bundle_sha256": "a".repeat(64),
            "catalog_identity": "c".repeat(64),
            "catalog": [["KR", 1, 1]],
            "raw_sha256": "b".repeat(64),
            "compressed_sha256": "",
            "source_url": "fixture",
            "validators": {"etag": "abc", "content-length": "123"},
            "last_check": "",
            "published_at": "2026-07-30T00:00:00Z",
        })
    }

    fn parse(value: &Value) -> bool {
        BundleMeta::parse(value.to_string().as_bytes()).is_ok()
    }

    #[test]
    fn accepts_the_oracle_shape_and_round_trips_bytes() {
        let meta = BundleMeta::parse(base().to_string().as_bytes()).expect("valid");
        let bytes = meta.to_json_bytes().expect("bytes");
        assert_eq!(BundleMeta::parse(&bytes).expect("reparse"), meta);
        assert!(bytes.starts_with(b"{\"bundle_sha256\":\""));
        assert!(
            bytes.ends_with(b"\"validators\":{\"content-length\":\"123\",\"etag\":\"abc\"}}\n")
        );
    }

    #[test]
    fn rejects_what_the_oracle_rejects() {
        let mutations: [(&str, Value); 16] = [
            ("schema", json!(true)),
            ("schema", json!(2)),
            ("schema", json!(1.0)),
            ("raw_sha256", json!("A".repeat(64))),
            ("compressed_sha256", json!("abc")),
            ("source_url", json!("")),
            ("validators", json!({"unexpected": "value"})),
            ("validators", json!({"etag": ""})),
            ("validators", json!({"content-length": "12x"})),
            ("last_check", json!(1)),
            ("published_at", json!("2026-7-30T00:00:00Z")),
            ("published_at", json!("2026-07-30T00:00:00+00:00")),
            ("published_at", json!("2026-02-30T00:00:00Z")),
            ("catalog", json!([["KR", 1, 1], ["KR", 1, 1]])),
            ("catalog", json!([["kr", 1, 1]])),
            ("catalog", json!([["KR", true, 1]])),
        ];
        for (key, value) in mutations {
            let mut document = base();
            document[key] = value.clone();
            assert!(!parse(&document), "{key}={value}");
        }
        for key in ["schema", "raw_sha256", "compressed_sha256", "catalog"] {
            let mut document = base();
            document.as_object_mut().expect("object").remove(key);
            assert!(!parse(&document), "missing {key}");
        }
        let mut document = base();
        document["catalog"] = json!([["KR", 1, -1]]);
        assert!(!parse(&document));
        document["catalog"] = json!({"KR": [1, 1]});
        assert!(!parse(&document));
        let mut empty_validators = base();
        empty_validators["validators"] = json!({});
        assert!(parse(&empty_validators));
    }
}
