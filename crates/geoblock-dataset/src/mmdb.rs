//! Contract: MMDB to per-country CIDR text (oracle `main.parse_mmdb_to_country_ipranges` with
//! the `maxminddb` 3.1.1 C extension iterator).
//! Inputs: a local MMDB file. Outputs: `country code -> RawCountry` with the same set of networks
//! the oracle yields, split by family.
//! Invariants (oracle behaviour reproduced):
//! - networks come from a depth-first walk that skips internal nodes aliased to the IPv4 subtree
//!   (`::ffff:0:0/96`, `2001::/32`, `2002::/16`) and nodes without data;
//! - in an IPv6 database a network whose first 96 bits are zero is IPv4 with prefix `len - 96`;
//!   such a network shorter than /96 makes the oracle raise, so it fails here too;
//! - a record that is falsy (null, false, 0, "", [], {}) is skipped; a truthy non-map record makes
//!   the oracle raise (`.get` on a non-dict), so it fails here too;
//! - `country` must be a map and `country.iso_code` a string of exactly two characters, which is
//!   upper-cased (Unicode `upper`); anything else skips the network.
//!
//! Bound: tree nodes shared between subtrees could make a walk visit up to 2^128 positions, and
//! the oracle's walk passes aliases and nodes without data without yielding them. Before that
//! walk, a counting walk that yields every position (with and without data, aliases included)
//! stops with `mmdb_too_many_networks` after `MAX_TREE_POSITIONS`; it visits a superset of the
//! oracle walk's nodes, at most two per yielded position. The conversion walk then stops after
//! `MAX_NETWORKS` networks with data (the real dataset has about 1.4 million, of about 3.2
//! million positions).
//!
//! Must not: deduplicate or sort (that is `encode_dataset`'s job), or read the network.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use geoblock_core::net::{Range4, Range6, format_cidr4, format_cidr6};
use maxminddb::{Reader, WithinOptions};
use serde_json::Value;

use crate::encode::RawCountry;
use crate::error::DatasetError;

/// Most networks with data one conversion may yield.
pub const MAX_NETWORKS: u64 = 6_000_000;

/// Most tree positions (networks with or without data, aliases included) one conversion may
/// visit.
pub const MAX_TREE_POSITIONS: u64 = 32_000_000;

/// Convert an MMDB file like the oracle.
pub fn convert_mmdb(path: &Path) -> Result<BTreeMap<String, RawCountry>, DatasetError> {
    convert_bounded(path, MAX_NETWORKS, MAX_TREE_POSITIONS)
}

fn convert_bounded(
    path: &Path,
    max_networks: u64,
    max_positions: u64,
) -> Result<BTreeMap<String, RawCountry>, DatasetError> {
    let invalid = |error: maxminddb::MaxMindDbError| DatasetError::MmdbInvalid(error.to_string());
    let reader = Reader::open_readfile(path).map_err(invalid)?;
    let every_position = WithinOptions::default()
        .include_networks_without_data()
        .include_aliased_networks();
    let mut positions: u64 = 0;
    // Items are only counted: an error here is reported by the conversion walk if it meets it.
    for _item in reader.networks(every_position).map_err(invalid)? {
        positions = positions.saturating_add(1);
        if positions > max_positions {
            return Err(DatasetError::MmdbTooManyNetworks {
                limit: max_positions,
            });
        }
    }
    let ipv6_database = reader.metadata().ip_version == 6;
    let mut output: BTreeMap<String, RawCountry> = BTreeMap::new();
    // Records are shared by many networks; decode each data offset once.
    let mut codes: BTreeMap<usize, Option<String>> = BTreeMap::new();
    let mut walked: u64 = 0;
    for item in reader.networks(WithinOptions::default()).map_err(invalid)? {
        walked = walked.saturating_add(1);
        if walked > max_networks {
            return Err(DatasetError::MmdbTooManyNetworks {
                limit: max_networks,
            });
        }
        let lookup = item.map_err(invalid)?;
        let Some(offset) = lookup.offset() else {
            continue;
        };
        let code = match codes.get(&offset) {
            Some(code) => code.clone(),
            None => {
                let record: Option<Value> = lookup.decode().map_err(invalid)?;
                let code = record_code(record.as_ref())?;
                codes.insert(offset, code.clone());
                code
            }
        };
        let Some(code) = code else {
            continue;
        };
        let network = lookup.network().map_err(invalid)?;
        push_oracle_network(
            output.entry(code).or_default(),
            network.ip(),
            network.prefix(),
            ipv6_database,
        )?;
    }
    Ok(output)
}

/// Append the text `str(network)` the oracle produces for a tree position to the family list
/// it belongs to.
fn push_oracle_network(
    entry: &mut RawCountry,
    ip: IpAddr,
    prefix: u8,
    ipv6_database: bool,
) -> Result<(), DatasetError> {
    let bad = |detail: String| DatasetError::MmdbInvalid(detail);
    match ip {
        IpAddr::V4(v4) => Range4::from_prefix(u32::from(v4), prefix)
            .ok()
            .and_then(format_cidr4)
            .map(|text| entry.v4.push(text))
            .ok_or_else(|| bad(format!("invalid network {v4}/{prefix}"))),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            if ipv6_database && let Ok(v4) = u32::try_from(bits) {
                // First 96 bits zero: the oracle builds an IPv4 network of `prefix - 96`.
                let v4_prefix = prefix.checked_sub(96).ok_or_else(|| {
                    bad(format!("network ::{v4:x}/{prefix} above the IPv4 subtree"))
                })?;
                return Range4::from_prefix(v4, v4_prefix)
                    .ok()
                    .and_then(format_cidr4)
                    .map(|text| entry.v4.push(text))
                    .ok_or_else(|| bad(format!("invalid network {v4}/{v4_prefix}")));
            }
            Range6::from_prefix(bits, prefix)
                .ok()
                .and_then(format_cidr6)
                .map(|text| entry.v6.push(text))
                .ok_or_else(|| bad(format!("invalid network {v6}/{prefix}")))
        }
    }
}

/// Python truthiness of a decoded record.
fn is_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|n| n != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// Oracle per-record logic; `Ok(None)` skips the network.
fn record_code(record: Option<&Value>) -> Result<Option<String>, DatasetError> {
    let Some(record) = record.filter(|value| is_truthy(value)) else {
        return Ok(None);
    };
    let Value::Object(map) = record else {
        return Err(DatasetError::MmdbInvalid(
            "record is not a map ('get' on a non-dict)".to_owned(),
        ));
    };
    let Some(Value::Object(country)) = map.get("country") else {
        return Ok(None);
    };
    let Some(Value::String(code)) = country.get("iso_code") else {
        return Ok(None);
    };
    if code.chars().count() != 2 {
        return Ok(None);
    }
    Ok(Some(code.to_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::{MAX_NETWORKS, convert_bounded, push_oracle_network, record_code};
    use crate::encode::RawCountry;
    use crate::error::Code;
    use serde_json::json;
    use std::net::IpAddr;
    use std::path::{Path, PathBuf};

    /// MMDB data-section bytes of an unsigned integer of `type_number` (5, 6 or 9).
    fn uint(type_number: u8, value: u64) -> Vec<u8> {
        let bytes: Vec<u8> = value
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        let size = u8::try_from(bytes.len()).expect("size");
        let mut out = if type_number <= 7 {
            vec![(type_number << 5) | size]
        } else {
            vec![size, type_number - 7]
        };
        out.extend(bytes);
        out
    }

    fn utf8(value: &str) -> Vec<u8> {
        let mut out = vec![0x40 | u8::try_from(value.len()).expect("short")];
        out.extend_from_slice(value.as_bytes());
        out
    }

    /// A database with record size 24 whose node `n` points at `records[n]`; `DATA` in a record
    /// is the one data record `{"country": {"iso_code": "KR"}}`, `EMPTY` the no-data sentinel.
    fn database(ip_version: u64, records: &[[u32; 2]]) -> Vec<u8> {
        let node_count = u32::try_from(records.len()).expect("nodes");
        let mut out = Vec::new();
        for record in records {
            for value in record {
                let value = match *value {
                    DATA => node_count + 16,
                    EMPTY => node_count,
                    node => node,
                };
                out.extend_from_slice(&value.to_be_bytes()[1..]);
            }
        }
        out.extend([0; 16]);
        out.push(0xe1);
        out.extend(utf8("country"));
        out.push(0xe1);
        out.extend(utf8("iso_code"));
        out.extend(utf8("KR"));
        out.extend(b"\xab\xcd\xefMaxMind.com");
        out.push(0xe9);
        for (key, value) in [
            ("binary_format_major_version", uint(5, 2)),
            ("binary_format_minor_version", uint(5, 0)),
            ("build_epoch", uint(9, 1)),
            ("database_type", utf8("Test")),
            ("description", [vec![0xe1], utf8("en"), utf8("t")].concat()),
            ("ip_version", uint(5, ip_version)),
            ("languages", [vec![1, 4], utf8("en")].concat()),
            ("node_count", uint(6, u64::from(node_count))),
            ("record_size", uint(5, 24)),
        ] {
            out.extend(utf8(key));
            out.extend(value);
        }
        out
    }

    const DATA: u32 = u32::MAX;
    const EMPTY: u32 = u32::MAX - 1;

    fn write(name: &str, bytes: &[u8]) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("geoblock-mmdb-{name}-{}", std::process::id()));
        std::fs::write(&path, bytes).expect("write");
        path
    }

    fn positions_error(path: &Path, limit: u64) -> String {
        let error = convert_bounded(path, MAX_NETWORKS, limit).expect_err("over the limit");
        assert_eq!(error.code(), Code::MmdbTooManyNetworks);
        error.to_string()
    }

    #[test]
    fn positions_without_data_count_against_the_walk_bound() {
        // Every node points both records at the next one: 2^20 positions, none with data.
        let mut records: Vec<[u32; 2]> = (1..=20).map(|next| [next, next]).collect();
        records.push([EMPTY, EMPTY]);
        let path = write("empty", &database(4, &records));
        assert!(
            convert_bounded(&path, MAX_NETWORKS, 1 << 22)
                .expect("convert")
                .is_empty()
        );
        assert!(positions_error(&path, 1 << 20).contains(&(1_u64 << 20).to_string()));
        std::fs::remove_file(&path).expect("remove");
    }

    #[test]
    fn aliases_of_the_ipv4_subtree_count_against_the_walk_bound() {
        // Nodes 0..96 lead to the IPv4 subtree (node 96) along `::/96`; nodes 76..96 also on
        // their right, so 2^20 prefixes reach it and all but `::/96` are aliases.
        let mut records: Vec<[u32; 2]> = (0..96)
            .map(|node| [node + 1, if node >= 76 { node + 1 } else { EMPTY }])
            .collect();
        records.push([DATA, EMPTY]);
        let path = write("alias", &database(6, &records));
        let converted = convert_bounded(&path, MAX_NETWORKS, 1 << 22).expect("convert");
        assert_eq!(
            serde_json::to_value(&converted["KR"].v4).expect("json"),
            json!(["0.0.0.0/1"])
        );
        assert!(converted["KR"].v6.is_empty());
        assert_eq!(converted.len(), 1);
        positions_error(&path, 1 << 20);
        std::fs::remove_file(&path).expect("remove");
    }

    #[test]
    fn the_walk_stops_at_the_network_limit() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let vector: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join("tests/vectors/mmdb.json")).expect("vector"),
        )
        .expect("json");
        let hex = vector["database_hex"].as_str().expect("hex");
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect();
        let path = std::env::temp_dir().join(format!("geoblock-mmdb-limit-{}", std::process::id()));
        std::fs::write(&path, bytes).expect("write");
        let networks: u64 = convert_bounded(&path, u64::MAX, u64::MAX)
            .expect("convert")
            .values()
            .map(|raw| u64::try_from(raw.v4.len() + raw.v6.len()).expect("count"))
            .sum();
        assert!(networks > 1);
        let error = convert_bounded(&path, networks - 1, u64::MAX).expect_err("over the limit");
        assert_eq!(error.code(), Code::MmdbTooManyNetworks);
        std::fs::remove_file(&path).expect("remove");
    }

    fn text(ip: &str, prefix: u8, ipv6: bool) -> Option<(bool, String)> {
        let ip: IpAddr = ip.parse().ok()?;
        let mut entry = RawCountry::default();
        push_oracle_network(&mut entry, ip, prefix, ipv6).ok()?;
        match (entry.v4.pop(), entry.v6.pop()) {
            (Some(text), None) => Some((true, text)),
            (None, Some(text)) => Some((false, text)),
            _ => None,
        }
    }

    #[test]
    fn ipv4_subtree_of_an_ipv6_database_prints_as_ipv4() {
        assert_eq!(
            text("::c000:200", 120, true),
            Some((true, "192.0.2.0/24".to_owned()))
        );
        assert_eq!(text("::", 96, true), Some((true, "0.0.0.0/0".to_owned())));
        assert_eq!(text("::", 64, true), None, "oracle raises above /96");
        assert_eq!(
            text("192.0.2.0", 24, true),
            Some((true, "192.0.2.0/24".to_owned()))
        );
        assert_eq!(
            text("2001:db8::", 32, true),
            Some((false, "2001:db8::/32".to_owned()))
        );
        assert_eq!(
            text("::1:0:0", 96, true),
            Some((false, "::1:0:0/96".to_owned()))
        );
        assert_eq!(
            text("::ffff:0:0", 96, true),
            Some((false, "::ffff:0.0.0.0/96".to_owned()))
        );
    }

    #[test]
    fn record_rules_follow_the_oracle() {
        let code = |value: serde_json::Value| record_code(Some(&value));
        assert_eq!(
            code(json!({"country": {"iso_code": "kr"}})).ok(),
            Some(Some("KR".to_owned()))
        );
        assert_eq!(
            code(json!({"country": {"iso_code": "KOR"}})).ok(),
            Some(None)
        );
        assert_eq!(code(json!({"country": {"iso_code": 1}})).ok(), Some(None));
        assert_eq!(code(json!({"country": "KR"})).ok(), Some(None));
        assert_eq!(
            code(json!({"registered_country": {"iso_code": "KR"}})).ok(),
            Some(None)
        );
        assert_eq!(code(json!({})).ok(), Some(None));
        assert_eq!(code(json!("")).ok(), Some(None));
        assert_eq!(code(json!(0)).ok(), Some(None));
        assert!(code(json!(["KR"])).is_err());
        assert!(code(json!("KR")).is_err());
        assert_eq!(record_code(None).ok(), Some(None));
    }
}
