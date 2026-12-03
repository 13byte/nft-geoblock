//! Contract: opt-in real-data check of the conversion pipeline against the hash of a dataset
//! published earlier from the same MMDB file (PLAN.md section 10).
//! Inputs (environment, read here because this is a developer tool, not the product):
//! `GEOBLOCK_PARITY_MMDB` (decompressed `.mmdb` path, or `.mmdb.gz`), `GEOBLOCK_PARITY_EXPECT_SHA`
//! (the live `dataset_sha256`), optional `GEOBLOCK_PARITY_EXPECT_RAW_SHA` (`raw_sha256`).
//! Outputs: one JSON line with hashes, counts and timings; exit 0 on parity, 1 on mismatch,
//! 2 on usage or I/O errors.
//! Must not: write anything except a temporary decompressed copy under `/tmp` (removed).

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use geoblock_core::canon::sha256_hex;
use geoblock_dataset::{convert_mmdb, encode_dataset};

fn fail(message: &str) -> ExitCode {
    eprintln!("parity: {message}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let (Some(path), Some(expect)) = (
        std::env::var_os("GEOBLOCK_PARITY_MMDB").map(PathBuf::from),
        std::env::var("GEOBLOCK_PARITY_EXPECT_SHA").ok(),
    ) else {
        return fail("set GEOBLOCK_PARITY_MMDB and GEOBLOCK_PARITY_EXPECT_SHA");
    };
    let started = Instant::now();
    let mut raw = Vec::new();
    let read = File::open(&path).and_then(|file| {
        if path.extension().is_some_and(|ext| ext == "gz") {
            flate2::read::MultiGzDecoder::new(BufReader::new(file)).read_to_end(&mut raw)
        } else {
            BufReader::new(file).read_to_end(&mut raw)
        }
    });
    if let Err(error) = read {
        return fail(&format!("cannot read {}: {error}", path.display()));
    }
    let raw_sha = sha256_hex(&raw);
    let temporary =
        std::env::temp_dir().join(format!("geoblock-parity-{}.mmdb", std::process::id()));
    if let Err(error) = std::fs::write(&temporary, &raw) {
        return fail(&format!("cannot write {}: {error}", temporary.display()));
    }
    drop(raw);
    let convert_started = Instant::now();
    let converted = convert_mmdb(&temporary);
    let _ = std::fs::remove_file(&temporary);
    let converted = match converted {
        Ok(converted) => converted,
        Err(error) => return fail(&error.to_string()),
    };
    let convert_ms = convert_started.elapsed().as_millis();
    let encode_started = Instant::now();
    let encoded = match encode_dataset(converted) {
        Ok(encoded) => encoded,
        Err(error) => return fail(&error.to_string()),
    };
    let encode_ms = encode_started.elapsed().as_millis();
    let (v4, v6) = encoded
        .ranges
        .countries
        .values()
        .fold((0, 0), |(n4, n6), country| {
            (n4 + country.v4.len(), n6 + country.v6.len())
        });
    let raw_ok = std::env::var("GEOBLOCK_PARITY_EXPECT_RAW_SHA")
        .map_or(true, |expected| expected == raw_sha.as_str());
    let parity = encoded.sha256.as_str() == expect && raw_ok;
    println!(
        "{{\"parity\":{parity},\"raw_sha256\":\"{}\",\"raw_sha256_ok\":{raw_ok},\
         \"dataset_sha256\":\"{}\",\"expected_sha256\":\"{expect}\",\"countries\":{},\
         \"v4_ranges\":{v4},\"v6_ranges\":{v6},\"json_bytes\":{},\"convert_ms\":{convert_ms},\
         \"encode_ms\":{encode_ms},\"total_ms\":{}}}",
        raw_sha.as_str(),
        encoded.sha256.as_str(),
        encoded.ranges.countries.len(),
        encoded.json.len(),
        started.elapsed().as_millis()
    );
    if parity {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
