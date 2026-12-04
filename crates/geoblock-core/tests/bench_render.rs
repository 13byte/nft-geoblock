//! Contract: timing report for compiling and rendering a production-sized table
//! (250 countries, 0.6 M IPv4 + 0.8 M IPv6 ranges, overlap-free like MMDB data).
//! Inputs: a synthetic dataset over documentation-free synthetic space (no host data).
//! Outputs: printed timings and script size; ignored by default, run with
//! `cargo test --release -p geoblock-core --test bench_render -- --ignored --nocapture`.
//! Must not: run nft.

mod common;

use std::collections::BTreeMap;
use std::time::Instant;

use geoblock_core::canon::sha256_hex;
use geoblock_core::compile::plan::{compile, compile_policy};
use geoblock_core::compile::render::{render_full, render_policy};
use geoblock_core::country::{CountryCode, KR, ProtectedCountries};
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Range4, Range6};
use geoblock_core::rate::AcceptLogRate;

fn code(index: usize) -> CountryCode {
    let a = u8::try_from(index / 26 % 26).unwrap_or(0);
    let b = u8::try_from(index % 26).unwrap_or(0);
    CountryCode::from_canonical(core::str::from_utf8(&[b'A' + a, b'A' + b]).unwrap_or("KR"))
        .unwrap_or(KR)
}

fn synthetic() -> DatasetRanges {
    let mut codes: Vec<CountryCode> = (0..260).map(code).filter(|c| *c != KR).take(249).collect();
    codes.push(KR);
    let mut countries: BTreeMap<CountryCode, CountryRanges> = codes
        .iter()
        .map(|c| (*c, CountryRanges::default()))
        .collect();
    for k in 0..600_000_u32 {
        let first = 0x0100_0000 + k * 4_096;
        let owner = codes[usize::try_from(k).unwrap_or(0) % codes.len()];
        if let (Some(list), Some(range)) =
            (countries.get_mut(&owner), Range4::new(first, first + 255))
        {
            list.v4.push(range);
        }
    }
    for k in 0..800_000_u128 {
        let first = (0x2000_u128 << 112) | (k << 82);
        let owner = codes[usize::try_from(k).unwrap_or(0) % codes.len()];
        if let (Some(list), Some(range)) = (
            countries.get_mut(&owner),
            Range6::new(first, first | ((1 << 80) - 1)),
        ) {
            list.v6.push(range);
        }
    }
    DatasetRanges {
        sha256: sha256_hex(b"synthetic"),
        countries,
    }
}

#[test]
#[ignore = "timing report"]
fn bench_compile_and_render_1_4m() {
    let dataset = synthetic();
    let rules = BTreeMap::new();
    let started = Instant::now();
    let plan = compile(
        &dataset,
        &rules,
        &ProtectedCountries::default(),
        AcceptLogRate::DEFAULT,
    );
    let compiled = started.elapsed();
    assert!(plan.is_ok());
    let Ok(plan) = plan else { return };
    assert!(plan.overlap_free());
    let started = Instant::now();
    let script = render_full(&plan);
    let rendered = started.elapsed();
    assert!(script.is_ok());
    let size = script
        .as_ref()
        .map(|s| s.as_str().len())
        .unwrap_or_default();
    let started = Instant::now();
    let digests = plan.map_digests();
    let digested = started.elapsed();
    let started = Instant::now();
    let policy = compile_policy(
        &dataset.sha256,
        &dataset.catalog(),
        &rules,
        &ProtectedCountries::default(),
        AcceptLogRate::DEFAULT,
    )
    .and_then(|p| render_policy(&p));
    let policy_time = started.elapsed();
    println!(
        "elements {:?}; compile {compiled:?}; render_full {rendered:?} ({size} bytes, {} chains); \
         map_digests {digested:?}; compile_policy+render_policy {policy_time:?} ({} bytes)",
        plan.element_counts(),
        plan.chains().len(),
        policy.map(|s| s.as_str().len()).unwrap_or_default()
    );
    assert_eq!(digests.src4.count, plan.element_counts().src4);
}
