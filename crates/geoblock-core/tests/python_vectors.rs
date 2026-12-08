//! Contract: proves `geoblock-core` reproduces the text behaviour of the Python implementation
//! on the committed compatibility vectors (recorded with Python 3.14; fixed data, nothing
//! regenerates them).
//! Inputs: `tests/vectors/*.jsonl`. Outputs: test failures naming the first differing case.
//! Invariants: every vector file is read completely and must be non-empty; IPv6 zone ids are
//! absent from the vectors (the crate rejects them by design); country names are compared after
//! one explicit rule removes the oracle's Korean suffix (the crate keeps English only).
//! Must not: rewrite vectors or call Python.

#![expect(
    clippy::panic,
    reason = "test helpers outside #[test] fns name the failing vector"
)]

use std::path::Path;

use geoblock_core::action::Action;
use geoblock_core::canon::{canonical_json, canonical_json_unicode, python_float_repr};
use geoblock_core::country::{CountryCode, ProtectedCountries};
use geoblock_core::duration::parse_duration;
use geoblock_core::names::{COUNTRY_NAMES, country_name};
use geoblock_core::net::{
    Addr, format_addr4, format_addr6, format_cidr4, format_cidr6, parse_addr, parse_cidr4,
    parse_cidr6,
};
use geoblock_core::rate::LogRate;
use geoblock_core::statics;
use geoblock_core::time::UtcSecond;
use serde_json::Value;

fn rows(name: &str) -> Vec<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let rows: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap_or_else(|e| panic!("{name}: {e}: {line}")))
        .collect();
    assert!(!rows.is_empty(), "{name} is empty");
    rows
}

fn text_field<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} missing in {row}"))
}

fn ok(row: &Value) -> bool {
    row["ok"]
        .as_bool()
        .unwrap_or_else(|| panic!("ok missing in {row}"))
}

fn hex(row: &Value, key: &str) -> u128 {
    u128::from_str_radix(text_field(row, key), 16).unwrap_or_else(|e| panic!("{key}: {e}"))
}

fn v4(value: u128) -> u32 {
    u32::try_from(value).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn address_formatting() {
    for row in rows("addr4_format.jsonl") {
        assert_eq!(
            format_addr4(v4(hex(&row, "int"))),
            text_field(&row, "text"),
            "{row}"
        );
    }
    let six = rows("addr6_format.jsonl");
    assert!(six.len() >= 300);
    for row in six {
        assert_eq!(
            format_addr6(hex(&row, "int")),
            text_field(&row, "text"),
            "{row}"
        );
    }
}

#[test]
fn address_parsing() {
    for row in rows("addr_parse.jsonl") {
        let input = text_field(&row, "input");
        let parsed = parse_addr(input);
        if !ok(&row) {
            assert!(parsed.is_err(), "{row} parsed as {parsed:?}");
            continue;
        }
        let expected = match row["family"].as_u64() {
            Some(4) => Addr::V4(v4(hex(&row, "int"))),
            _ => Addr::V6(hex(&row, "int")),
        };
        assert_eq!(parsed, Ok(expected), "{row}");
        assert_eq!(expected.to_string(), text_field(&row, "text"), "{row}");
    }
}

#[test]
fn strict_cidr_parsing() {
    let mut accepted = 0;
    for row in rows("cidr_parse.jsonl") {
        let input = text_field(&row, "input");
        let family = row["family"].as_u64();
        let result: Result<(u128, u128, Option<String>), _> = if family == Some(4) {
            parse_cidr4(input).map(|r| (r.first().into(), r.last().into(), format_cidr4(r)))
        } else {
            parse_cidr6(input).map(|r| (r.first(), r.last(), format_cidr6(r)))
        };
        if ok(&row) {
            accepted += 1;
            let expected = (
                hex(&row, "first"),
                hex(&row, "last"),
                Some(text_field(&row, "text").to_owned()),
            );
            assert_eq!(result, Ok(expected), "{row}");
        } else {
            assert!(result.is_err(), "{row} accepted as {result:?}");
        }
    }
    assert!(accepted > 300);
}

#[test]
fn canonical_json_strings() {
    for row in rows("canon.jsonl") {
        let value = &row["value"];
        assert_eq!(
            canonical_json(value),
            text_field(&row, "compact_ascii"),
            "{row}"
        );
        assert_eq!(
            canonical_json_unicode(value),
            text_field(&row, "default_unicode"),
            "{row}"
        );
    }
}

#[test]
fn float_repr() {
    for row in rows("float_repr.jsonl") {
        let bits =
            u64::from_str_radix(text_field(&row, "bits"), 16).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            python_float_repr(f64::from_bits(bits)),
            text_field(&row, "json"),
            "{row}"
        );
    }
}

#[test]
fn expiry_normalisation() {
    for row in rows("expiry.jsonl") {
        let parsed = UtcSecond::parse_expiry(text_field(&row, "input")).map(UtcSecond::format_iso);
        if ok(&row) {
            assert_eq!(parsed.as_deref(), Ok(text_field(&row, "utc")), "{row}");
        } else {
            assert!(parsed.is_err(), "{row} accepted as {parsed:?}");
        }
    }
}

#[test]
fn time_formatting() {
    for row in rows("time_format.jsonl") {
        let unix = row["unix"].as_i64().unwrap_or_else(|| panic!("{row}"));
        let instant = UtcSecond::from_unix(unix);
        assert_eq!(
            instant.map(UtcSecond::format_iso).as_deref(),
            Ok(text_field(&row, "text")),
            "{row}"
        );
        assert_eq!(
            UtcSecond::parse_iso_z(text_field(&row, "text")).map(UtcSecond::unix),
            Ok(unix)
        );
    }
}

#[test]
fn duration_parsing() {
    for row in rows("duration.jsonl") {
        let parsed = parse_duration(text_field(&row, "input")).map(|d| d.seconds);
        if ok(&row) {
            assert_eq!(parsed.ok(), row["seconds"].as_u64(), "{row}");
        } else {
            assert!(parsed.is_err(), "{row} accepted as {parsed:?}");
        }
    }
}

#[test]
fn country_and_action_normalisation() {
    for row in rows("country.jsonl") {
        let parsed = CountryCode::parse(text_field(&row, "input")).map(|c| c.to_string());
        if ok(&row) {
            assert_eq!(parsed.as_deref(), Ok(text_field(&row, "value")), "{row}");
        } else {
            assert!(parsed.is_err(), "{row} accepted as {parsed:?}");
        }
    }
    for row in rows("action.jsonl") {
        let parsed = Action::parse(text_field(&row, "input")).map(Action::as_str);
        if ok(&row) {
            assert_eq!(parsed, Ok(text_field(&row, "value")), "{row}");
        } else {
            assert!(parsed.is_err(), "{row} accepted as {parsed:?}");
        }
    }
}

/// The oracle normalised a rate it could read and fell back to its default (`1/min`) for one
/// it could not. This tool reads the same rates the same way and refuses the others (its own
/// default is "no limit", which must never be reached through a typo).
#[test]
fn log_rate() {
    let oracle_default = rows("statics.jsonl")
        .first()
        .map(|row| text_field(row, "default_rate").to_owned());
    let mut refused = 0;
    for row in rows("rate.jsonl") {
        match LogRate::parse(text_field(&row, "input")) {
            Ok(rate) => assert_eq!(rate.as_python(), text_field(&row, "value"), "{row}"),
            Err(_) => {
                assert_eq!(
                    Some(text_field(&row, "value")),
                    oracle_default.as_deref(),
                    "{row}"
                );
                refused += 1;
            }
        }
    }
    assert!(refused > 0, "the vectors hold unreadable rates");
}

fn is_hangul(c: char) -> bool {
    matches!(c, '\u{AC00}'..='\u{D7A3}' | '\u{3131}'..='\u{318E}')
}

/// The oracle's `English(Korean)` name with its Korean part removed. The one rule: when the name
/// ends in a parenthesised group that contains Hangul, drop that group; anything else is kept.
/// Every name that contains Hangul must lose it to this rule.
fn english(oracle: &str) -> &str {
    let stripped = oracle
        .strip_suffix(')')
        .and_then(|body| body.rsplit_once('('))
        .filter(|(_, group)| group.chars().any(is_hangul))
        .map_or(oracle, |(name, _)| name);
    if oracle.chars().any(is_hangul) {
        assert_ne!(stripped, oracle, "the rule removed nothing from {oracle:?}");
    }
    assert!(
        !stripped.chars().any(is_hangul),
        "{oracle:?} -> {stripped:?}"
    );
    stripped
}

#[test]
fn country_names() {
    let names = rows("country_names.jsonl");
    assert_eq!(names.len(), COUNTRY_NAMES.len());
    for (row, (code, name)) in names.iter().zip(COUNTRY_NAMES.iter()) {
        assert_eq!(
            (text_field(row, "code"), english(text_field(row, "name"))),
            (*code, *name)
        );
    }
    for row in rows("country_name_lookup.jsonl") {
        assert_eq!(
            country_name(text_field(&row, "input")),
            english(text_field(&row, "value")),
            "{row}"
        );
    }
}

#[test]
fn static_networks_and_settings() {
    let all = rows("statics.jsonl");
    let row = &all[0];
    let list = |key: &str| -> Vec<String> {
        row[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key}"))
            .iter()
            .map(|v| v.as_str().unwrap_or_default().to_owned())
            .collect()
    };
    assert_eq!(list("private4"), statics::PRIVATE_NETWORKS_V4);
    assert_eq!(list("private6"), statics::PRIVATE_NETWORKS_V6);
    // The oracle's Cloudflare ranges are deliberately not static networks here: no address of
    // them, first or last, is in a static range.
    let static4 = statics::static_ranges4();
    let cloudflare4 = list("cloudflare4");
    assert!(!cloudflare4.is_empty());
    for text in &cloudflare4 {
        let range = parse_cidr4(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        for addr in [range.first(), range.last()] {
            assert!(!static4.iter().any(|r| r.contains(addr)), "{text}");
        }
    }
    let static6 = statics::static_ranges6();
    let cloudflare6 = list("cloudflare6");
    assert!(!cloudflare6.is_empty());
    for text in &cloudflare6 {
        let range = parse_cidr6(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        for addr in [range.first(), range.last()] {
            assert!(!static6.iter().any(|r| r.contains(addr)), "{text}");
        }
    }
    let protected: Vec<String> = ProtectedCountries::default()
        .iter()
        .map(|code| code.to_string())
        .collect();
    assert_eq!(list("protected"), protected);
}
