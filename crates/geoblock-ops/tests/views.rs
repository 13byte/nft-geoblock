//! Contract: the read-only views against a published dataset, without root and without a kernel:
//! `check` reports a script nft rejected as data and every other `nft` failure as an error;
//! `explain`'s log prefix is the prefix of a log rule of the rendered script with the same
//! verdict, and its `log_cc` the country a record of the packet carries.
//! Inputs: a temporary state directory with a published dataset and stored policies; `nft`
//! replaced by shell scripts that print what nft prints.
//! Outputs: assertions on `CheckReport`, error codes, `Explanation::log_prefix` and `log_cc`.
//! Must not: write outside the temporary directory or run a kernel-changing program.

#![expect(
    clippy::unwrap_used,
    reason = "the setup helper fails the test on any error"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use geoblock_core::action::Verdict;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::{BlockableCountry, CountryCode};
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{RawCountry, SourceInfo, encode_dataset, publish};
use geoblock_kernel::error::Code as KernelCode;
use geoblock_ops::{Code, Ctx, MatchedRule, check, explain, render};
use geoblock_state::store::Mutation;
use geoblock_state::{Store, WriterLock};

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now() -> UtcSecond {
    UtcSecond::from_unix(1_800_000_000).unwrap()
}

/// A state directory with KR, DE, US, JP, FR published, DE allowed and the others blocked (a
/// drop default); `nft` is `nft`.
fn state(label: &str, nft: &Path) -> (Dir, Ctx) {
    let dir = Dir(
        std::env::temp_dir().join(format!("geoblock-ops-views-{label}-{}", std::process::id()))
    );
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir_all(&dir.0).unwrap();
    let var = dir.0.join("var");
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
        ("GEOBLOCK_NFT".to_owned(), nft.display().to_string()),
        ("GEOBLOCK_SSHD".to_owned(), "/bin/false".to_owned()),
    ]);
    let ctx = Ctx::from_map(&env).unwrap();
    Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
    let raw: BTreeMap<String, RawCountry> = [
        ("KR", "198.18.0.0/24", "2001:db8:1::/48"),
        ("DE", "198.51.100.0/24", "2001:db8:2::/48"),
        ("US", "203.0.113.0/24", "2001:db8:3::/48"),
        ("JP", "198.18.1.0/24", "2001:db8:4::/48"),
        ("FR", "198.18.2.0/24", "2001:db8:5::/48"),
    ]
    .into_iter()
    .map(|(code, v4, v6)| {
        let ranges = RawCountry {
            v4: vec![v4.to_owned()],
            v6: vec![v6.to_owned()],
        };
        (code.to_owned(), ranges)
    })
    .collect();
    let mut store = Store::open(&ctx.settings).unwrap();
    let lock = WriterLock::acquire(&ctx.settings, Some(Duration::from_secs(5))).unwrap();
    let source = SourceInfo {
        source_url: "fixture".to_owned(),
        validators: geoblock_dataset::Validators {
            etag: Some("\"a\"".to_owned()),
            ..Default::default()
        },
        raw_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        compressed_sha256: None,
        last_check: String::new(),
    };
    let encoded = encode_dataset(raw).unwrap();
    publish(&ctx.settings, &mut store, &lock, &encoded, &source, now()).unwrap();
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
            now(),
            None,
        )
        .unwrap();
    drop(lock);
    (dir, ctx)
}

/// A stand-in `nft` that reads the script, prints `stderr` and exits with `status`.
fn fake_nft(dir: &Path, status: i32, stderr: &str) -> PathBuf {
    let path = dir.join(format!("nft-{status}-{}", stderr.len()));
    std::fs::write(
        &path,
        format!("#!/bin/sh\ncat >/dev/null\nprintf '%s\\n' '{stderr}' >&2\nexit {status}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn check_reports_only_an_evaluated_rejection_as_data() {
    let scripts =
        Dir(std::env::temp_dir().join(format!("geoblock-ops-views-nft-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&scripts.0);
    std::fs::create_dir_all(&scripts.0).unwrap();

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
    for wanted in [
        (MatchedRule::Country, Verdict::Accept),
        (MatchedRule::Country, Verdict::Drop),
        (MatchedRule::Static, Verdict::Accept),
        (MatchedRule::Default, Verdict::Drop),
    ] {
        assert!(seen.contains(&wanted), "{wanted:?} not covered: {seen:?}");
    }
}
