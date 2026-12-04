//! Contract: the oracle's `desired_policy_hash`, byte for byte, of an already computed policy
//! shape.
//! Inputs: the `PolicyShape` (its protected countries are `always_allow`) and the DATASET sha256 (the oracle's `DatasetCatalog.sha256` is
//! the dataset hash, not `CatalogCounts::sha256`, which is the catalog identity).
//! Outputs: `Sha256Hex` of the canonical JSON of
//! `{"always_allow", "cloudflare4", "cloudflare6", "dataset", "default" ("ACCEPT"|"DROP"),
//! "exceptions", "private4", "private6"}` (tuples are lists).
//! Must not: use any other spelling or order of the static networks.

use serde_json::{Map, Value};

use crate::canon::{Sha256Hex, canonical_json, sha256_hex};
use crate::country::CountryCode;
use crate::policy::shape::PolicyShape;
use crate::statics::{
    CLOUDFLARE_NETWORKS_V4, CLOUDFLARE_NETWORKS_V6, PRIVATE_NETWORKS_V4, PRIVATE_NETWORKS_V6,
};

fn texts(items: &[&str]) -> Value {
    Value::from(items.to_vec())
}

fn codes(items: &[CountryCode]) -> Value {
    items.iter().map(CountryCode::as_str).collect()
}

/// Hash of an already computed shape over the dataset `dataset_sha256`.
#[must_use]
pub fn shape_hash(shape: &PolicyShape, dataset_sha256: &Sha256Hex) -> Sha256Hex {
    let object = Map::from_iter([
        ("always_allow".to_owned(), codes(shape.protected.as_slice())),
        ("cloudflare4".to_owned(), texts(CLOUDFLARE_NETWORKS_V4)),
        ("cloudflare6".to_owned(), texts(CLOUDFLARE_NETWORKS_V6)),
        ("dataset".to_owned(), dataset_sha256.as_str().into()),
        ("default".to_owned(), shape.default.as_python().into()),
        ("exceptions".to_owned(), codes(&shape.exceptions)),
        ("private4".to_owned(), texts(PRIVATE_NETWORKS_V4)),
        ("private6".to_owned(), texts(PRIVATE_NETWORKS_V6)),
    ]);
    sha256_hex(canonical_json(&Value::Object(object)).as_bytes())
}
