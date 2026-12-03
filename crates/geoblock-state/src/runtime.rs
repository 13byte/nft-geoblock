//! Contract: names and encodings of `runtime_state` entries.
//! Inputs: `serde_json::Value`s to store, stored text to decode.
//! Outputs: key constants, `encode_value` (Python `json.dumps(v, ensure_ascii=False,
//! sort_keys=True)`, byte for byte, through `geoblock_core::canon`), `decode_value` (Python
//! `json.loads` with the oracle's fallback to the raw text), and the typed `NftProof`.
//! Invariants: keys owned by the Python implementation (`deep_proof`, `active_chains`,
//! `active_sets`) have no constant here and are never written by Rust.
//! Must not: touch the database (see `store::runtime`).

use std::collections::BTreeMap;

use geoblock_core::canon::{Sha256Hex, canonical_json_unicode};
use geoblock_core::compile::plan::MapName;
use geoblock_core::mapdigest::MapDigest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `healthy|unattached|drift|unknown` (Python vocabulary).
pub const FIREWALL_STATUS: &str = "firewall_status";
/// Human-readable detail of the last observation.
pub const FIREWALL_DETAIL: &str = "firewall_detail";
/// Policy hash of the last verified apply.
pub const ACTIVE_POLICY_HASH: &str = "active_policy_hash";
/// Number of overrides removed by the last reconcile.
pub const EXPIRED_OVERRIDES: &str = "expired_overrides";
/// Text of the last failure, `null` after a success.
pub const LAST_ERROR: &str = "last_error";
/// Catalog identity of the countries table. Stored as bare text (not JSON) by
/// `replace_countries`, exactly like the oracle.
pub const CATALOG_IDENTITY: &str = "catalog_identity";
/// Remote freshness evidence of the active dataset.
pub const DATASET_FRESHNESS: &str = "dataset_freshness";
/// New in 3.0: proof of the last verified nft apply (`NftProof`).
pub const NFT_PROOF: &str = "nft_proof";

/// Python `json.dumps(value, ensure_ascii=False, sort_keys=True)`.
#[must_use]
pub fn encode_value(value: &Value) -> String {
    canonical_json_unicode(value)
}

/// Python `json.loads(text)`, or the raw text when it is not JSON (the oracle's fallback, which
/// is how the bare `catalog_identity` text reads back).
#[must_use]
pub fn decode_value(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()))
}

/// Proof that the kernel table matched the compiled plan at `at` (PLAN 2.5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NftProof {
    /// Python `time.time()` of the verification.
    pub at: f64,
    /// nftables generation id after the apply.
    pub genid: u32,
    /// `/proc/sys/kernel/random/boot_id` at the time.
    pub boot_id: String,
    /// Inode of the network namespace.
    pub netns_inode: u64,
    pub dataset_sha256: Sha256Hex,
    pub policy_hash: Sha256Hex,
    /// SHA-256 of `nft -s -t list table inet geoblock`.
    pub fingerprint: Sha256Hex,
    /// Expected interval digests of the verdict maps (from the compiled plan). A proof that
    /// names anything but a verdict map does not parse, and reads as no proof.
    pub elements: BTreeMap<MapName, MapDigest>,
    /// Element counts the kernel reported for those maps right after the apply (empty when the
    /// kernel does not report counts). The per-tick check compares against these.
    pub kernel_counts: BTreeMap<MapName, u32>,
    /// Python `time.time()` of the last full element dump that matched `elements`; `None` until
    /// one has run for this apply.
    pub deep_at: Option<f64>,
    pub layout: u32,
    pub overlap_free: bool,
    /// Accept-log rate the table was rendered with (oracle spelling, e.g. `1/min`); absent in
    /// proofs written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_log_rate: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{NftProof, decode_value, encode_value};
    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::compile::plan::MapName;
    use geoblock_core::mapdigest::MapDigest;
    use serde_json::{Value, json};
    use std::collections::BTreeMap;

    fn hex(c: char) -> Sha256Hex {
        Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
    }

    fn sample_proof() -> NftProof {
        let digest = |n| MapDigest {
            count: n,
            sha256: hex('d'),
        };
        NftProof {
            at: 1_764_633_600.123_456,
            genid: 4_000_000_000,
            boot_id: "00000000-0000-4000-8000-000000000000".to_owned(),
            netns_inode: 4_026_531_840,
            dataset_sha256: hex('a'),
            policy_hash: hex('b'),
            fingerprint: hex('c'),
            elements: BTreeMap::from([
                (MapName::Always4, digest(1)),
                (MapName::Always6, digest(2)),
                (MapName::Src4, digest(3)),
                (MapName::Src6, digest(4)),
            ]),
            kernel_counts: BTreeMap::from([(MapName::Src4, 7), (MapName::Src6, 9)]),
            deep_at: Some(1_764_633_700.5),
            layout: 1,
            overlap_free: true,
            accept_log_rate: None,
        }
    }

    #[test]
    fn encoding_is_python_default_separators_sorted_unicode() {
        let value =
            json!({"b": [1, 2.5, null, true], "a": "\u{d55c}\n", "c": {"z": 1e16, "y": 600.0}});
        assert_eq!(
            encode_value(&value),
            "{\"a\": \"\u{d55c}\\n\", \"b\": [1, 2.5, null, true], \"c\": {\"y\": 600.0, \"z\": 1e+16}}"
        );
    }

    #[test]
    fn decoding_falls_back_to_raw_text_like_the_oracle() {
        assert_eq!(decode_value("\"healthy\""), json!("healthy"));
        assert_eq!(decode_value("null"), Value::Null);
        let identity = "0a".repeat(32);
        assert_eq!(decode_value(&identity), Value::String(identity.clone()));
    }

    #[test]
    fn maps_are_stored_under_their_nft_names_and_no_other_name_is_a_proof() {
        let stored = serde_json::to_value(sample_proof()).unwrap();
        assert_eq!(
            stored["elements"]
                .as_object()
                .unwrap()
                .keys()
                .collect::<Vec<_>>(),
            ["always4", "always6", "src4", "src6"]
        );
        assert_eq!(stored["kernel_counts"], json!({"src4": 7, "src6": 9}));
        assert_eq!(
            serde_json::from_value::<NftProof>(stored.clone()).unwrap(),
            sample_proof()
        );
        let mut foreign = stored;
        foreign["kernel_counts"]["src5"] = json!(1);
        assert!(serde_json::from_value::<NftProof>(foreign).is_err());
    }

    #[test]
    fn proof_round_trips_exactly_including_the_float_timestamp() {
        let proof = sample_proof();
        let text = encode_value(&serde_json::to_value(&proof).unwrap());
        assert!(
            text.starts_with("{\"at\": 1764633600.123456, \"boot_id\": "),
            "{text}"
        );
        assert_eq!(
            serde_json::from_value::<NftProof>(decode_value(&text)).unwrap(),
            proof
        );
    }
}
