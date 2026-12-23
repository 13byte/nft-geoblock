//! Contract: the read-only views against a published dataset, without root and without a kernel:
//! `check` reports a script nft rejected as data and every other `nft` failure as an error;
//! `explain`'s log prefix is the prefix of a log rule of the rendered script with the same
//! verdict, and its `log_cc` the country a record of the packet carries, and it says the same
//! from the country index file and from the ranges; `render` gives the
//! script of the ranges whether it reads them or the country index file, reads the ranges
//! whenever the index could differ from them or the metadata contradicts it, and writes nothing;
//! `doctor` reports damaged ranges next to an intact index with `deep` only.
//! Inputs: a temporary state directory with a published dataset and stored policies; `nft`
//! replaced by shell scripts that print what nft prints.
//! Outputs: assertions on `CheckReport`, error codes, scripts, `Explanation::log_prefix` and
//! `log_cc`, the dataset section and problems of `DoctorReport`.
//! Must not: write outside the temporary directory or run a kernel-changing program.

#![expect(
    clippy::unwrap_used,
    reason = "the setup helper fails the test on any error"
)]

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{TempDir, now, publish_dataset, state_ctx, write_program};
use geoblock_core::action::{Action, Verdict};
use geoblock_core::compile::plan::compile;
use geoblock_core::compile::render::render_full;
use geoblock_core::country::{BlockableCountry, CountryCode};
use geoblock_dataset::error::Code as DatasetCode;
use geoblock_dataset::load_active_dataset;
use geoblock_kernel::error::Code as KernelCode;
use geoblock_ops::{Code, Ctx, MatchedRule, Problem, Severity, check, doctor, explain, render};
use geoblock_state::store::Mutation;
use geoblock_state::{Store, WriterLock};

/// A state directory with KR, DE, US, JP, FR published, DE allowed and the others blocked (a
/// drop default); `nft` is `nft`.
fn state(label: &str, nft: &Path) -> (TempDir, Ctx) {
    let dir = TempDir::new(&format!("views-{label}"));
    let var = dir.0.join("var");
    let ctx = state_ctx(&var, &var.join("proc"), nft, &[]);
    publish_dataset(
        &ctx,
        &[
            ("KR", "198.18.0.0/24", "2001:db8:1::/48"),
            ("DE", "198.51.100.0/24", "2001:db8:2::/48"),
            ("US", "203.0.113.0/24", "2001:db8:3::/48"),
            ("JP", "198.18.1.0/24", "2001:db8:4::/48"),
            ("FR", "198.18.2.0/24", "2001:db8:5::/48"),
        ],
        "fixture",
        "a",
        now(),
    );
    let mut store = Store::open(&ctx.settings).unwrap();
    let lock = WriterLock::acquire(&ctx.settings, Some(Duration::from_secs(5))).unwrap();
    let code = |text: &str| CountryCode::from_canonical(text).unwrap();
    store
        .apply(
            &[
                Mutation::SetAllow(code("DE")),
                Mutation::SetBlock(
                    BlockableCountry::new(code("US"), &ctx.settings.protected).unwrap(),
                ),
                Mutation::SetBlock(
                    BlockableCountry::new(code("JP"), &ctx.settings.protected).unwrap(),
                ),
                Mutation::SetBlock(
                    BlockableCountry::new(code("FR"), &ctx.settings.protected).unwrap(),
                ),
            ],
            None,
        )
        .unwrap();
    drop(lock);
    (dir, ctx)
}

/// The script of the policy of `state` compiled from the active ranges.
fn script_of_the_ranges(ctx: &Ctx) -> String {
    let dataset = load_active_dataset(&ctx.settings).unwrap();
    let rules = dataset
        .countries
        .keys()
        .map(|code| {
            let allowed = ["DE", "KR"].contains(&code.as_str());
            (
                *code,
                if allowed {
                    Action::Allow
                } else {
                    Action::Block
                },
            )
        })
        .collect();
    let settings = &ctx.settings;
    let plan = compile(&dataset, &rules, &settings.protected, settings.logging).unwrap();
    render_full(&plan).unwrap().as_str().to_owned()
}

/// A stand-in `nft` that reads the script, prints `stderr` and exits with `status`.
fn fake_nft(dir: &Path, status: i32, stderr: &str) -> PathBuf {
    let path = dir.join(format!("nft-{status}-{}", stderr.len()));
    write_program(
        &path,
        &format!("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{stderr}' >&2\nexit {status}\n"),
    );
    path
}

#[test]
fn check_reports_only_an_evaluated_rejection_as_data() {
    let scripts = TempDir::new("views-nft");

    let rejected = "/dev/stdin:3:9-14: Error: syntax error, unexpected newline";
    let (_dir, ctx) = state("rejected", &fake_nft(&scripts.0, 1, rejected));
    let report = check(&ctx, now()).unwrap();
    assert!(!report.ok);
    assert_eq!(report.stderr.as_deref(), Some(rejected));
    assert!(report.script_bytes > 0);

    let (_dir, ctx) = state("accepted", &fake_nft(&scripts.0, 0, ""));
    let report = check(&ctx, now()).unwrap();
    assert!(report.ok);
    assert_eq!(report.stderr, None);

    for stderr in [
        "netlink: Error: cache initialization failed: No buffer space available",
        "netlink: Error: cache initialization failed: Operation not permitted",
        "Error: syntax error",
    ] {
        let (_dir, ctx) = state("failed", &fake_nft(&scripts.0, 1, stderr));
        let error = check(&ctx, now()).unwrap_err();
        assert_eq!(
            error.code(),
            Code::Kernel(KernelCode::ProgramFailed),
            "{stderr}"
        );
    }
}

#[test]
fn render_gives_the_script_of_the_ranges_from_the_index_too() {
    let (_dir, ctx) = state("index", Path::new("/bin/false"));
    let expected = script_of_the_ranges(&ctx);
    let bundle = std::fs::canonicalize(&ctx.settings.dataset_current).unwrap();
    let (index, ranges) = (
        bundle.join("country-index.bin"),
        bundle.join("country-ranges.json"),
    );
    let (index_bytes, ranges_bytes) = (
        std::fs::read(&index).unwrap(),
        std::fs::read(&ranges).unwrap(),
    );
    let rendered = || render(&ctx, now()).map(|script| script.as_str().to_owned());

    // The publication left the index: the ranges are not needed.
    std::fs::write(&ranges, b"damaged").unwrap();
    assert_eq!(rendered().unwrap(), expected);
    // Without a usable index they are, and they are validated.
    std::fs::write(&index, b"damaged").unwrap();
    assert_eq!(
        rendered().unwrap_err().code(),
        Code::Dataset(DatasetCode::InvalidBundle)
    );
    std::fs::write(&ranges, &ranges_bytes).unwrap();
    assert_eq!(rendered().unwrap(), expected);
    assert_eq!(
        std::fs::read(&index).unwrap(),
        b"damaged",
        "render writes nothing"
    );
    std::fs::remove_file(&index).unwrap();
    assert_eq!(rendered().unwrap(), expected);
    assert!(!index.exists(), "render writes nothing");
    std::fs::write(&index, &index_bytes).unwrap();

    // Metadata that contradicts itself or the index is not used with it: the whole bundle is
    // validated and refused, although index and ranges are intact.
    let meta = bundle.join("dataset-meta.json");
    let text = std::fs::read_to_string(&meta).unwrap();
    let original: serde_json::Value = serde_json::from_str(&text).unwrap();
    let rows = serde_json::json!([
        ["DE", 1, 1],
        ["FR", 1, 1],
        ["JP", 1, 1],
        ["KR", 1, 1],
        ["US", 1, 1],
        ["ZZ", 1, 1]
    ]);
    let catalog: geoblock_core::dataset::CatalogCounts =
        serde_json::from_value(rows.clone()).unwrap();
    for changes in [
        vec![("bundle_sha256", serde_json::json!("e".repeat(64)))],
        vec![("catalog_identity", serde_json::json!("e".repeat(64)))],
        vec![
            ("catalog", rows),
            ("catalog_identity", serde_json::json!(catalog.sha256)),
        ],
    ] {
        let mut changed = original.clone();
        for (key, value) in &changes {
            changed[*key] = value.clone();
        }
        std::fs::write(&meta, changed.to_string()).unwrap();
        let error = rendered().unwrap_err();
        assert_eq!(
            error.code(),
            Code::Dataset(DatasetCode::InvalidBundle),
            "{changes:?}"
        );
    }
    std::fs::write(&meta, &text).unwrap();
    assert_eq!(rendered().unwrap(), expected);
}

#[test]
fn a_dataset_whose_countries_overlap_is_rendered_from_its_ranges() {
    let (_dir, ctx) = state("overlap", Path::new("/bin/false"));
    // CN, blocked, lists KR's network first (ascending) and a private network.
    for (tag, cn4) in [("kr", "198.18.0.0/24"), ("static", "10.1.0.0/16")] {
        publish_dataset(
            &ctx,
            &[
                ("CN", cn4, "2001:db8:6::/48"),
                ("DE", "198.51.100.0/24", "2001:db8:2::/48"),
                ("KR", "198.18.0.0/24", "2001:db8:1::/48"),
                ("US", "203.0.113.0/24", "2001:db8:3::/48"),
            ],
            "fixture",
            tag,
            now(),
        );
        let script = render(&ctx, now()).unwrap();
        assert_eq!(script.as_str(), script_of_the_ranges(&ctx), "{tag}");
        assert!(script.as_str().contains("198.18.0.0/24"), "{tag}");
        // The intact index is not enough for this dataset.
        let bundle = &ctx.settings.dataset_current;
        assert!(bundle.join("country-index.bin").exists());
        let ranges = bundle.join("country-ranges.json");
        let bytes = std::fs::read(&ranges).unwrap();
        std::fs::write(&ranges, b"damaged").unwrap();
        assert_eq!(
            render(&ctx, now()).unwrap_err().code(),
            Code::Dataset(DatasetCode::InvalidBundle),
            "{tag}"
        );
        std::fs::write(&ranges, bytes).unwrap();
    }
}

#[test]
fn doctor_validates_the_ranges_behind_an_intact_index_with_deep_only() {
    let (_dir, ctx) = state("doctor", Path::new("/bin/false"));
    let dataset = |deep: bool| {
        let report = doctor(&ctx, deep, now());
        let mut problems = report.problems;
        problems.retain(|problem| problem.code.starts_with("dataset_"));
        (report.dataset, problems)
    };
    let (intact, problems) = dataset(true);
    assert!(intact.ok && intact.error.is_none(), "{intact:?}");
    assert!(problems.is_empty(), "{problems:?}");

    // Well-formed ranges that are not the ones the bundle is named after.
    let ranges = ctx.settings.dataset_current.join("country-ranges.json");
    let text = std::fs::read_to_string(&ranges).unwrap();
    let damaged = text.replace("198.51.100.0/24", "198.51.100.0/25");
    assert_ne!(damaged, text);
    std::fs::write(&ranges, damaged).unwrap();
    render(&ctx, now()).unwrap();

    let (shallow, problems) = dataset(false);
    assert_eq!(shallow, intact);
    assert!(problems.is_empty(), "{problems:?}");
    let (deep, problems) = dataset(true);
    assert!(!deep.ok, "{deep:?}");
    assert_eq!(deep.sha256, intact.sha256);
    let error = deep.error.unwrap();
    assert!(
        error.starts_with(DatasetCode::HashMismatch.as_str()),
        "{error}"
    );
    assert_eq!(
        problems,
        [Problem {
            code: "dataset_unavailable".to_owned(),
            severity: Severity::Error,
            message: error,
        }]
    );
}

/// The log prefixes of the chains of `script` that end in `verdict`.
fn log_prefixes(script: &str, verdict: &str) -> Vec<String> {
    script
        .split("\tchain ")
        .skip(1)
        .filter(|chain| chain.contains(&format!("\t\tcounter {verdict}")))
        .filter_map(|chain| {
            let after = chain.split_once("log prefix \"")?.1;
            Some(after.split_once('"')?.0.to_owned())
        })
        .collect()
}

#[test]
fn explain_names_the_log_prefix_of_the_rendered_rules_and_the_country_of_the_record() {
    let (_dir, ctx) = state("explain", Path::new("/bin/false"));
    let script = render(&ctx, now()).unwrap();
    let mut seen = Vec::new();
    for (address, cc) in [
        ("198.51.100.7", "DE"),
        ("2001:db8:2::1", "DE"),
        ("203.0.113.9", "US"),
        ("2001:db8:3::1", "US"),
        ("198.18.1.1", "JP"),
        ("10.1.2.3", "STATIC"),
        ("192.0.2.1", "UNKNOWN"),
        ("2001:db8:9::1", "UNKNOWN"),
        ("198.18.0.9", "KR"),
    ] {
        let explanation = explain(&ctx, address, now()).unwrap();
        let prefix = explanation.log_prefix.unwrap();
        let rendered = log_prefixes(script.as_str(), explanation.verdict.as_nft());
        assert!(!rendered.is_empty(), "{address}");
        assert!(
            rendered.iter().all(|found| *found == prefix),
            "{address}: {prefix} is not the prefix of {rendered:?}"
        );
        assert_eq!(explanation.log_cc.as_deref(), Some(cc), "{address}");
        seen.push((explanation.matched, explanation.verdict));
    }
    // The index file stands for damaged ranges, and the ranges for a damaged index.
    let explained = || {
        [
            "198.51.100.7",
            "2001:db8:3::1",
            "10.1.2.3",
            "192.0.2.1",
            "198.18.0.9",
        ]
        .map(|address| explain(&ctx, address, now()).map_err(|error| error.code()))
    };
    let expected = explained();
    let file = |name: &str| ctx.settings.dataset_current.join(name);
    let ranges = std::fs::read(file("country-ranges.json")).unwrap();
    std::fs::write(file("country-ranges.json"), b"damaged").unwrap();
    assert_eq!(explained(), expected);
    std::fs::write(file("country-index.bin"), b"damaged").unwrap();
    let unanswered = Err(Code::Dataset(DatasetCode::InvalidBundle));
    assert!(explained().iter().all(|found| *found == unanswered));
    std::fs::write(file("country-ranges.json"), ranges).unwrap();
    assert_eq!(explained(), expected);
    for wanted in [
        (MatchedRule::Country, Verdict::Accept),
        (MatchedRule::Country, Verdict::Drop),
        (MatchedRule::Static, Verdict::Accept),
        (MatchedRule::Default, Verdict::Drop),
    ] {
        assert!(seen.contains(&wanted), "{wanted:?} not covered: {seen:?}");
    }
}
