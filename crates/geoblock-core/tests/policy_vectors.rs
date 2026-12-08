//! Contract: proves `policy::{effective, shape, hash}` reproduce the committed compatibility
//! vectors: policy shape, policy hash, effective rules and their listing, as recorded from the
//! Python implementation. The oracle's hash also covered its Cloudflare ranges, which this tool
//! left out: the hashed object plus those two keys (from `statics.jsonl`) gives the oracle's
//! hash, and the tool's own hash differs from it. The vectors are fixed data; nothing
//! regenerates them.
//! Inputs: `tests/vectors/policy.jsonl`, `tests/vectors/effective.jsonl`,
//! `tests/vectors/statics.jsonl`.
//! Outputs: test failures naming the differing row.
//! Must not: rewrite vectors or call Python.

#![expect(
    clippy::panic,
    reason = "test helpers outside #[test] fns name the failing vector"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::{Sha256Hex, canonical_json, sha256_hex};
use geoblock_core::country::{CountryCode, ProtectedCountries};
use geoblock_core::dataset::CatalogCounts;
use geoblock_core::error::CoreError;
use geoblock_core::policy::effective::{OverrideInput, actions, effective_rules};
use geoblock_core::policy::hash::{shape_hash, shape_object};
use geoblock_core::policy::shape::policy_shape;
use geoblock_core::time::UtcSecond;
use serde_json::{Map, Value};

fn rows(name: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{name}: {e}: {line}")))
        .collect()
}

fn code(value: &Value) -> CountryCode {
    let text = value
        .as_str()
        .unwrap_or_else(|| panic!("not a string: {value}"));
    CountryCode::from_canonical(text).unwrap_or_else(|e| panic!("{e}"))
}

fn action(value: &Value) -> Action {
    Action::parse(value.as_str().unwrap_or_default()).unwrap_or_else(|e| panic!("{e}"))
}

fn instant(value: &Value) -> UtcSecond {
    UtcSecond::parse_iso_z(value.as_str().unwrap_or_default()).unwrap_or_else(|e| panic!("{e}"))
}

fn rules_of(value: &Value) -> BTreeMap<CountryCode, Action> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("rules: {value}"))
        .iter()
        .map(|(k, v)| (code(&Value::String(k.clone())), action(v)))
        .collect()
}

#[test]
fn policy_shape_and_hash_match_the_oracle() {
    let statics = rows("statics.jsonl").swap_remove(0);
    let oracle_cloudflare: Map<String, Value> = ["cloudflare4", "cloudflare6"]
        .into_iter()
        .map(|key| {
            assert!(statics[key].as_array().is_some_and(|list| !list.is_empty()));
            (key.to_owned(), statics[key].clone())
        })
        .collect();
    let rows = rows("policy.jsonl");
    assert!(rows.len() >= 200);
    let mut shapes = BTreeSet::new();
    for row in rows {
        let catalog: CatalogCounts = serde_json::from_value(row["counts"].clone())
            .unwrap_or_else(|e| panic!("counts: {e}: {row}"));
        let rules = rules_of(&row["rules"]);
        let dataset = Sha256Hex::parse(row["dataset"].as_str().unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
        let shape = policy_shape(&rules, &catalog, &ProtectedCountries::default());
        if row["ok"].as_bool() == Some(true) {
            let shape = shape.unwrap_or_else(|e| panic!("{e}: {row}"));
            let default = match shape.default {
                Verdict::Accept => "ACCEPT",
                Verdict::Drop => "DROP",
            };
            shapes.insert(default);
            assert_eq!(default, row["default"], "{row}");
            let exceptions: Vec<CountryCode> = row["exceptions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(code)
                .collect();
            assert_eq!(shape.exceptions, exceptions, "{row}");
            // The oracle hashed the same object plus its Cloudflare ranges, which this tool
            // left out (see `policy::hash`): with them added back the hash is the oracle's.
            let object = shape_object(&shape, &dataset);
            assert_eq!(
                shape_hash(&shape, &dataset),
                sha256_hex(canonical_json(&Value::Object(object.clone())).as_bytes())
            );
            assert_ne!(
                Some(shape_hash(&shape, &dataset).as_str()),
                row["hash"].as_str()
            );
            let mut oracle = object;
            oracle.extend(oracle_cloudflare.clone());
            assert_eq!(
                Some(sha256_hex(canonical_json(&Value::Object(oracle)).as_bytes()).as_str()),
                row["hash"].as_str(),
                "{row}"
            );
        } else {
            let message = row["error"].as_str().unwrap_or_default();
            let error = shape
                .err()
                .unwrap_or_else(|| panic!("expected an error: {row}"));
            match error {
                CoreError::ProtectedCountryWithoutRanges(_) => {
                    assert!(message.starts_with("always-allowed country"), "{row}");
                    assert_eq!(error.to_string(), message, "{row}");
                }
                CoreError::PolicyCountryNotInDataset(_) => {
                    assert_eq!(
                        message,
                        "policy references countries missing from the dataset"
                    );
                }
                other => panic!("unexpected {other:?}: {row}"),
            }
        }
    }
    assert_eq!(shapes.len(), 2, "both shapes are covered");
}

#[test]
fn effective_rules_match_the_oracle() {
    let rows = rows("effective.jsonl");
    assert!(rows.len() >= 100);
    for row in rows {
        let catalog: BTreeSet<CountryCode> = row["catalog"]
            .as_array()
            .into_iter()
            .flatten()
            .map(code)
            .collect();
        let policies = rules_of(&row["policies"]);
        let overrides: Vec<OverrideInput> = row["overrides"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|o| OverrideInput {
                id: o["id"].as_i64().unwrap_or_else(|| panic!("id: {o}")),
                country: code(&o["country"]),
                action: action(&o["action"]),
                expires_at: instant(&o["expires_at"]),
            })
            .collect();
        let now = instant(&row["now"]);
        let rules = effective_rules(
            &catalog,
            &policies,
            &overrides,
            &ProtectedCountries::default(),
            now,
        );
        let expected = rules_of(&row["effective"]);
        assert_eq!(actions(&rules), expected, "{row}");
        for status in row["status"].as_array().into_iter().flatten() {
            let rule = rules.get(&code(&status["code"]));
            let rule = rule.unwrap_or_else(|| panic!("missing {status}"));
            assert_eq!(rule.action.as_str(), status["action"], "{row}");
            assert_eq!(rule.kind.as_str(), status["kind"], "{row}");
            assert_eq!(
                rule.expires_at.map(UtcSecond::format_iso).as_deref(),
                status["expires_at"].as_str(),
                "{row}"
            );
        }
    }
}
