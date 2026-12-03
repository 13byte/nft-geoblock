//! Contract: byte-level compatibility with the Python implementation (the oracle), from the
//! committed vectors: dataset encoding, catalog identity, publication, bundle validation and
//! MMDB conversion as recorded from it. The vectors are fixed data; nothing regenerates them.
//! Inputs: `tests/vectors/*.json`. Outputs: assertions.
//! Invariants: Rust-encoded files and hashes equal the oracle's bytes; Rust accepts exactly the
//! bundles the oracle accepts; MMDB conversion yields the oracle's lists in the oracle's order.
//! Must not: write outside `/tmp`.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::{Fixture, families, load_vector};
use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::bundle::validate_bundle;
use geoblock_dataset::{SourceInfo, convert_mmdb, encode_dataset, load_active_bundle, publish};

#[test]
fn rust_encoding_is_byte_identical_to_the_oracle() {
    let vectors = load_vector("encode.json");
    let cases = vectors.as_array().expect("list");
    assert!(cases.len() >= 5);
    for case in cases {
        let name = case["name"].as_str().expect("name");
        let encoded = encode_dataset(families(&case["input"])).expect(name);
        assert_eq!(
            String::from_utf8(encoded.json.clone()).expect("ascii"),
            case["file"].as_str().expect("file"),
            "{name}"
        );
        assert_eq!(
            encoded.sha256.as_str(),
            case["sha256"].as_str().expect("sha"),
            "{name}"
        );
        let catalog = encoded.ranges.catalog();
        assert_eq!(catalog.sha256.as_str(), case["catalog_identity"], "{name}");
        assert_eq!(
            serde_json::to_value(&catalog).expect("rows"),
            case["catalog"],
            "{name}"
        );
        // The oracle's file loads back to the same ranges.
        let loaded = geoblock_dataset::bundle::parse_dataset(
            case["file"].as_str().expect("file").as_bytes(),
        )
        .expect(name);
        assert_eq!(loaded, encoded.ranges, "{name}");
    }
}

#[test]
fn rust_accepts_exactly_the_bundles_the_oracle_accepts() {
    let vectors = load_vector("bundles.json");
    let mut checked = 0;
    for case in vectors.as_array().expect("list") {
        let sha = case["sha256"].as_str().expect("sha");
        for variant in case["variants"].as_array().expect("variants") {
            let label = format!("{}/{}", case["name"], variant["name"]);
            let state = Fixture::new("bundle-vector");
            let datasets = &state.settings.datasets_dir;
            let bundle = datasets.join(sha);
            fs::create_dir_all(&bundle).expect("mkdir");
            fs::write(
                bundle.join("country-ranges.json"),
                variant["ranges"].as_str().expect("ranges"),
            )
            .expect("write");
            fs::write(
                bundle.join("dataset-meta.json"),
                variant["meta"].as_str().expect("meta"),
            )
            .expect("write");
            let oracle_valid = variant["oracle_valid"].as_bool().expect("bool");
            let result = validate_bundle(&bundle, datasets, None);
            assert_eq!(result.is_ok(), oracle_valid, "{label}: {:?}", result.err());
            if oracle_valid {
                symlink(format!("datasets/{sha}"), &state.settings.dataset_current).expect("link");
                let active = load_active_bundle(&state.settings).expect(&label);
                let expected = encode_dataset(families(&case["input"])).expect("encode");
                assert_eq!(active.ranges, expected.ranges, "{label}");
            }
            checked += 1;
        }
    }
    assert!(checked >= 20, "{checked}");
}

#[test]
fn rust_publication_writes_the_oracle_bundle_bytes() {
    let vectors = load_vector("bundles.json");
    for case in vectors.as_array().expect("list") {
        let name = case["name"].as_str().expect("name");
        let source = &case["source"];
        let text = |key: &str| source[key].as_str().expect(key).to_owned();
        let info = SourceInfo {
            source_url: text("source_url"),
            validators: serde_json::from_value(source["validators"].clone()).expect("validators"),
            raw_sha256: Sha256Hex::parse(&text("raw_sha256")).expect("sha"),
            compressed_sha256: Some(Sha256Hex::parse(&text("compressed_sha256")).expect("sha")),
            last_check: text("last_check"),
        };
        let now = UtcSecond::parse_iso_z(case["published_at"].as_str().expect("at")).expect("now");
        let encoded = encode_dataset(families(&case["input"])).expect("encode");
        let mut state = Fixture::new("publish-vector");
        let outcome = publish(
            &state.settings,
            &mut state.store,
            state.lock.as_ref().expect("lock"),
            &encoded,
            &info,
            now,
        )
        .expect(name);
        assert_eq!(
            outcome.dataset_sha256.as_str(),
            case["sha256"].as_str().expect("sha")
        );
        let published = &case["variants"][0];
        assert_eq!(published["name"], "published");
        let pointer = &state.settings.dataset_current;
        assert_eq!(
            fs::read_to_string(pointer.join("country-ranges.json")).expect("ranges"),
            published["ranges"].as_str().expect("ranges"),
            "{name}"
        );
        assert_eq!(
            fs::read_to_string(pointer.join("dataset-meta.json")).expect("meta"),
            published["meta"].as_str().expect("meta"),
            "{name}"
        );
        assert_eq!(
            fs::read_link(pointer).expect("link").to_string_lossy(),
            format!("datasets/{}", encoded.sha256.as_str())
        );
    }
}

#[test]
fn mmdb_conversion_matches_the_oracle_on_a_crafted_database() {
    let vector = load_vector("mmdb.json");
    let hex = vector["database_hex"].as_str().expect("hex");
    let bytes: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex byte"))
        .collect();
    let state = Fixture::new("mmdb-vector");
    let path = state.dir.join("crafted.mmdb");
    fs::write(&path, bytes).expect("write");
    let converted = convert_mmdb(&path).expect("convert");
    let oracle = vector["oracle"].as_object().expect("map");
    assert_eq!(
        converted.keys().collect::<Vec<_>>(),
        oracle.keys().collect::<Vec<_>>()
    );
    for (code, networks) in oracle {
        let expected: Vec<&str> = networks
            .as_array()
            .expect("list")
            .iter()
            .map(|value| value.as_str().expect("text"))
            .collect();
        let raw = &converted[code];
        let (v6, v4): (Vec<&str>, Vec<&str>) = expected.iter().partition(|n| n.contains(':'));
        assert_eq!(raw.v4, v4, "{code}");
        assert_eq!(raw.v6, v6, "{code}");
    }
}
