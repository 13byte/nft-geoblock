//! Contract: a policy request is validated against the catalog of the ACTIVE dataset: when the
//! store catalog is not bound to it (a publication interrupted between the pointer switch and
//! the catalog rewrite), `apply_request` repairs the catalog first, as the oracle's
//! `repair_active_catalog`.
//! Inputs: a temporary state directory, two published datasets, `nft` and `sshd` replaced by
//! `/bin/false` (the kernel is never written; the apply fails and the change is saved), an
//! absent proc directory (no session of the machine running the test is ever seen).
//! Outputs: assertions on the stored policies.
//! Must not: write outside the temporary directory or run a kernel-changing program.

#![expect(
    clippy::unwrap_used,
    reason = "the setup helper fails the test on any error"
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use geoblock_core::action::Action;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::CountryCode;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{RawCountry, SourceInfo, encode_dataset, publish};
use geoblock_ops::{Ctx, PolicyRequest, apply_request};
use geoblock_state::{OpLog, Store, WriterLock};

fn publish_dataset(ctx: &Ctx, countries: &[(&str, &str, &str)], tag: &str, now: UtcSecond) {
    let raw: BTreeMap<String, RawCountry> = countries
        .iter()
        .map(|(code, v4, v6)| {
            (
                (*code).to_owned(),
                RawCountry {
                    v4: vec![(*v4).to_owned()],
                    v6: vec![(*v6).to_owned()],
                },
            )
        })
        .collect();
    let encoded = encode_dataset(raw).unwrap();
    let mut store = Store::open(&ctx.settings).unwrap();
    let lock = WriterLock::acquire(&ctx.settings, Some(Duration::from_secs(5))).unwrap();
    let source = SourceInfo {
        source_url: format!("fixture-{tag}"),
        validators: geoblock_dataset::Validators {
            etag: Some(format!("\"{tag}\"")),
            ..Default::default()
        },
        raw_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        compressed_sha256: None,
        last_check: String::new(),
    };
    publish(&ctx.settings, &mut store, &lock, &encoded, &source, now).unwrap();
}

#[test]
fn a_request_is_validated_against_the_repaired_catalog() {
    let dir = PathBuf::from(format!(
        "{}/geoblock-ops-mutate-catalog-{}",
        std::env::temp_dir().display(),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let var = dir.join("var");
    let env = BTreeMap::from([
        ("GEOBLOCK_VAR_DIR".to_owned(), var.display().to_string()),
        (
            "GEOBLOCK_LOG_DIR".to_owned(),
            var.join("logs").display().to_string(),
        ),
        ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD".to_owned(), "1".to_owned()),
        (
            "GEOBLOCK_PROC_DIR".to_owned(),
            var.join("proc").display().to_string(),
        ),
        ("GEOBLOCK_NFT".to_owned(), "/bin/false".to_owned()),
        ("GEOBLOCK_SSHD".to_owned(), "/bin/false".to_owned()),
    ]);
    let ctx = Ctx::from_map(&env).unwrap();
    Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
    let now = UtcSecond::from_unix(1_800_000_000).unwrap();
    let kr = ("KR", "198.18.0.0/24", "2001:db8:1::/48");
    let jp = ("JP", "198.51.100.0/24", "2001:db8:2::/48");
    let us = ("US", "203.0.113.0/24", "2001:db8:3::/48");

    publish_dataset(&ctx, &[kr, jp], "a", now);
    let old_catalog = Store::open(&ctx.settings)
        .unwrap()
        .list_countries()
        .unwrap();
    publish_dataset(&ctx, &[kr, jp, us], "b", now);
    // The pointer names the new bundle, the store still holds the old catalog.
    Store::open(&ctx.settings)
        .unwrap()
        .replace_countries(&old_catalog)
        .unwrap();

    let mut oplog = OpLog::start(&ctx.settings, "allow-all");
    let result = apply_request(&ctx, &mut oplog, &PolicyRequest::AllowAll, false, now);
    assert_eq!(
        result
            .as_ref()
            .map(|_| "ok")
            .unwrap_or_else(|e| e.code().as_str()),
        "saved_not_applied",
        "{result:?}"
    );
    let policies = Store::open(&ctx.settings)
        .unwrap()
        .snapshot()
        .unwrap()
        .policies;
    let us = CountryCode::from_canonical("US").unwrap();
    assert_eq!(
        policies.get(&us),
        Some(&Action::Allow),
        "a country new in the active dataset must be covered: {policies:?}"
    );
    drop(oplog);
    let _ = std::fs::remove_dir_all(&dir);
}
