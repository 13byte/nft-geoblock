//! Contract: the read-only views against a published dataset, without root and without a kernel:
//! `check` reports a script nft rejected as data and every other `nft` failure as an error;
//! `explain`'s log prefix is the prefix of the log rule of the same chain in the rendered script.
//! Inputs: a temporary state directory with a published dataset and stored policies; `nft`
//! replaced by shell scripts that print what nft prints.
//! Outputs: assertions on `CheckReport`, error codes and `Explanation::log_prefix`.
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
use geoblock_core::compile::plan::{ChainKind, chain_name};
use geoblock_core::country::{BlockableCountry, CountryCode};
use geoblock_core::net::Family;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{RawCountry, SourceInfo, encode_dataset, publish};
use geoblock_kernel::error::Code as KernelCode;
use geoblock_ops::{Code, Ctx, MatchedRule, RenderKind, check, explain, render};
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

/// The text inside `log prefix "..."` of the chain `name` in a full script.
fn chain_log_prefix(script: &str, name: &str) -> String {
    let start = script.find(&format!("\tchain {name} {{\n")).unwrap();
    let body = &script[start..start + script[start..].find("\n\t}").unwrap()];
    let after = &body[body.find("log prefix \"").unwrap() + "log prefix \"".len()..];
    after[..after.find('"').unwrap()].to_owned()
}

#[test]
fn explain_names_the_log_prefix_of_the_rendered_chain() {
    let (_dir, ctx) = state("explain", Path::new("/bin/false"));
    let script = render(&ctx, RenderKind::Full, now()).unwrap();
    let mut seen = Vec::new();
    for address in [
        "198.51.100.7",
        "2001:db8:2::1",
        "203.0.113.9",
        "2001:db8:3::1",
        "198.18.1.1",
        "10.1.2.3",
        "192.0.2.1",
        "2001:db8:9::1",
    ] {
        let explanation = explain(&ctx, address, now()).unwrap();
        let family = match explanation.family {
            4 => Family::V4,
            _ => Family::V6,
        };
        let kind = match explanation.matched {
            MatchedRule::Country => ChainKind::Country(explanation.country.unwrap()),
            MatchedRule::Static => ChainKind::Static,
            MatchedRule::Protected | MatchedRule::Default => ChainKind::Default,
        };
        let name = chain_name(family, kind);
        let prefix = explanation.log_prefix.unwrap();
        assert_eq!(
            prefix,
            chain_log_prefix(script.as_str(), &name),
            "{address} ({name})"
        );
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
