//! Contract: measure `load_active_dataset` and `load_active_catalog` on a state directory (for
//! example a copy of the live dataset under `/tmp`).
//! Inputs: `GEOBLOCK_BENCH_VAR_DIR` (a directory with `dataset-current` and `datasets/`).
//! Outputs: one JSON line with timings, counts and the dataset hash; exit 2 on errors.
//! Must not: write anything.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use geoblock_dataset::{load_active_catalog, load_active_dataset};
use geoblock_state::Settings;

/// `VmHWM` (peak resident set) of this process from `/proc/self/status`.
fn peak_rss() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find_map(|line| line.strip_prefix("VmHWM:").map(|v| v.trim().to_owned()))
        })
        .unwrap_or_default()
}

fn main() -> ExitCode {
    let Some(var) = std::env::var_os("GEOBLOCK_BENCH_VAR_DIR").map(PathBuf::from) else {
        eprintln!("load_bench: set GEOBLOCK_BENCH_VAR_DIR");
        return ExitCode::from(2);
    };
    let settings = match Settings::for_var_dir(&var) {
        Ok(settings) => settings,
        Err(error) => {
            eprintln!("load_bench: {error}");
            return ExitCode::from(2);
        }
    };
    let started = Instant::now();
    let catalog = load_active_catalog(&settings);
    let catalog_us = started.elapsed().as_micros();
    let started = Instant::now();
    let dataset = load_active_dataset(&settings);
    let dataset_ms = started.elapsed().as_millis();
    match (catalog, dataset) {
        (Ok((catalog, _)), Ok(dataset)) => {
            let (v4, v6) = dataset
                .countries
                .values()
                .fold((0, 0), |(n4, n6), country| {
                    (n4 + country.v4.len(), n6 + country.v6.len())
                });
            println!(
                "{{\"dataset_sha256\":\"{}\",\"countries\":{},\"v4_ranges\":{v4},\"v6_ranges\":{v6},\
                 \"load_dataset_ms\":{dataset_ms},\"load_catalog_us\":{catalog_us},\
                 \"catalog_identity\":\"{}\",\"peak_rss\":\"{}\"}}",
                dataset.sha256,
                dataset.countries.len(),
                catalog.sha256,
                peak_rss()
            );
            ExitCode::SUCCESS
        }
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("load_bench: {error}");
            ExitCode::from(2)
        }
    }
}
