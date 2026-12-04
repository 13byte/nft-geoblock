//! Contract: golden nft scripts for every transaction variant (PLAN 6), from a small fixed
//! fixture: `full_drop_default`, `full_accept_default`, `full_overlap`, `policy`, `rescue`,
//! `delete` under `tests/golden/`.
//! Inputs: the fixture below; `GEOBLOCK_BLESS=1` rewrites the files instead of comparing.
//! Outputs: byte comparison failures; a second test runs `nft -c -f` (check only, never
//! commits) on each golden when `/usr/sbin/nft` exists and we are root, and says so when it
//! skips. Scripts that need the table to exist (`policy`, `delete`) are checked appended to the
//! full script they apply to, in one batch.
//! Must not: run `nft -f` without `-c`, or touch any table.

#![expect(clippy::panic, reason = "helpers name the failing golden")]

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use common::{dataset, rules};
use geoblock_core::action::Action;
use geoblock_core::compile::plan::{compile, compile_policy};
use geoblock_core::compile::render::{
    ManagementPorts, render_delete, render_full, render_policy, render_rescue,
};
use geoblock_core::country::ProtectedCountries;
use geoblock_core::dataset::DatasetRanges;
use geoblock_core::rate::AcceptLogRate;
use geoblock_core::script::{NftScript, ScriptKind};

fn fixture(overlap: bool) -> DatasetRanges {
    let jp4: &[&str] = if overlap {
        &["198.19.0.0/16", "10.1.0.0/16", "198.18.128.0/17"]
    } else {
        &["198.19.0.0/16", "10.1.0.0/16"]
    };
    dataset(
        "golden",
        &[
            (
                "KR",
                &["203.0.113.0/24", "104.16.0.0/24"],
                &["2001:db8:1::/48"],
            ),
            (
                "US",
                &["198.51.100.0/24", "198.18.0.0/16"],
                &["2001:db8:2::/48"],
            ),
            ("JP", jp4, &["2001:db8:3::/48"]),
            ("DE", &["192.0.2.0/25"], &[]),
            ("FR", &[], &["2001:db8:4::/48", "ffff::/16"]),
            ("ZZ", &["0.0.0.0/8", "240.0.0.0/4"], &["::/16"]),
        ],
    )
}

/// allowed {KR, US} (2) <= blocked {DE, FR, JP, ZZ} (4): default drop.
fn drop_rules() -> std::collections::BTreeMap<geoblock_core::country::CountryCode, Action> {
    rules(&[("US", Action::Allow), ("KR", Action::Block)])
}

/// allowed {KR, US, JP, DE, FR} (5) > blocked {ZZ} (1): default accept.
fn accept_rules() -> std::collections::BTreeMap<geoblock_core::country::CountryCode, Action> {
    rules(&[
        ("US", Action::Allow),
        ("JP", Action::Allow),
        ("DE", Action::Allow),
        ("FR", Action::Allow),
        ("ZZ", Action::Block),
    ])
}

fn ok(script: Result<NftScript, geoblock_core::error::CoreError>, name: &str) -> NftScript {
    script.unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn full(overlap: bool, accept: bool, name: &str) -> NftScript {
    let rule_map = if accept { accept_rules() } else { drop_rules() };
    let plan = compile(
        &fixture(overlap),
        &rule_map,
        &ProtectedCountries::default(),
        AcceptLogRate::DEFAULT,
    );
    let plan = plan.unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(plan.overlap_free(), !overlap, "{name}");
    ok(render_full(&plan), name)
}

fn goldens() -> Vec<(&'static str, NftScript)> {
    let data = fixture(false);
    let policy = compile_policy(
        &data.sha256,
        &data.catalog(),
        &accept_rules(),
        &ProtectedCountries::default(),
        AcceptLogRate::DEFAULT,
    );
    let policy = policy.unwrap_or_else(|e| panic!("policy: {e}"));
    let ports = ManagementPorts::new(&[2222, 22, 22]).unwrap_or_else(|| panic!("rescue ports"));
    vec![
        ("full_drop_default.nft", full(false, false, "drop")),
        ("full_accept_default.nft", full(false, true, "accept")),
        ("full_overlap.nft", full(true, true, "overlap")),
        ("policy.nft", ok(render_policy(&policy), "policy")),
        ("rescue.nft", ok(render_rescue(&ports), "rescue")),
        ("delete.nft", ok(render_delete(), "delete")),
    ]
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

#[test]
fn golden_scripts() {
    let bless = std::env::var_os("GEOBLOCK_BLESS").is_some_and(|v| v == "1");
    let dir = golden_dir();
    for (name, script) in goldens() {
        let path = dir.join(name);
        if bless {
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
            std::fs::write(&path, script.as_str()).unwrap_or_else(|e| panic!("{e}"));
            continue;
        }
        let expected = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{}: {e} (run with GEOBLOCK_BLESS=1)", path.display()));
        assert_eq!(
            script.as_str(),
            expected,
            "{name} differs (GEOBLOCK_BLESS=1 rewrites)"
        );
    }
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status").is_ok_and(|status| {
        status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|ids| ids.split_whitespace().nth(1))
            == Some("0")
    })
}

#[test]
fn goldens_pass_nft_check() {
    let nft = Path::new("/usr/sbin/nft");
    if !nft.exists() || !is_root() {
        eprintln!("SKIPPED goldens_pass_nft_check: needs /usr/sbin/nft and root");
        return;
    }
    let dir = golden_dir();
    let read = |name: &str| {
        let path = dir.join(name);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    let base = read("full_accept_default.nft");
    let scratch = std::env::temp_dir().join(format!("geoblock-core-golden-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap_or_else(|e| panic!("{e}"));
    for (name, script) in &goldens() {
        let text = match script.kind() {
            ScriptKind::Policy | ScriptKind::Delete => format!("{base}{}", read(name)),
            ScriptKind::Full | ScriptKind::Rescue => read(name),
        };
        let path = scratch.join(name);
        std::fs::write(&path, text).unwrap_or_else(|e| panic!("{e}"));
        let output = Command::new(nft)
            .arg("-c")
            .arg("-f")
            .arg(&path)
            .output()
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            output.status.success(),
            "nft -c -f {name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&scratch);
}
