//! Contract: the policy hash of an already computed policy shape: the oracle's
//! `desired_policy_hash` without its two Cloudflare keys, which this tool does not accept as
//! static networks.
//! Inputs: the `PolicyShape` (its protected countries are `always_allow`) and the DATASET sha256 (the oracle's `DatasetCatalog.sha256` is
//! the dataset hash, not `CatalogCounts::sha256`, which is the catalog identity).
//! Outputs: `shape_object`, the object
//! `{"always_allow", "dataset", "default" ("ACCEPT"|"DROP"), "exceptions", "private4", "private6"}`
//! (tuples are lists); `shape_hash`, the `Sha256Hex` of its canonical JSON. The oracle's object
//! is this one plus `"cloudflare4"` and `"cloudflare6"`, which the vector test proves. A hash
//! recorded before the Cloudflare ranges left (by this tool or the oracle) therefore differs from
//! every new one, so the next reconcile rebuilds the table without them.
//! Must not: use any other spelling or order of the static networks.

use serde_json::{Map, Value};

use crate::canon::{Sha256Hex, canonical_json, sha256_hex};
use crate::country::CountryCode;
use crate::policy::shape::PolicyShape;
use crate::statics::{PRIVATE_NETWORKS_V4, PRIVATE_NETWORKS_V6};

fn texts(items: &[&str]) -> Value {
    Value::from(items.to_vec())
}

fn codes(items: &[CountryCode]) -> Value {
    items.iter().map(CountryCode::as_str).collect()
}

/// The object `shape_hash` hashes, for the shape `shape` over the dataset `dataset_sha256`.
#[must_use]
pub fn shape_object(shape: &PolicyShape, dataset_sha256: &Sha256Hex) -> Map<String, Value> {
    Map::from_iter([
        ("always_allow".to_owned(), codes(shape.protected.as_slice())),
        ("dataset".to_owned(), dataset_sha256.as_str().into()),
        ("default".to_owned(), shape.default.as_python().into()),
        ("exceptions".to_owned(), codes(&shape.exceptions)),
        ("private4".to_owned(), texts(PRIVATE_NETWORKS_V4)),
        ("private6".to_owned(), texts(PRIVATE_NETWORKS_V6)),
    ])
}

/// Hash of an already computed shape over the dataset `dataset_sha256`.
#[must_use]
pub fn shape_hash(shape: &PolicyShape, dataset_sha256: &Sha256Hex) -> Sha256Hex {
    let object = Value::Object(shape_object(shape, dataset_sha256));
    sha256_hex(canonical_json(&object).as_bytes())
}
