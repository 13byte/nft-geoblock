//! Contract: namespace integration tests of `geoblock-kernel` against the real kernel.
//! Inputs: `GEOBLOCK_NETNS_TESTS=1`, root, a private network namespace (each test is meant to run
//! in its own fresh `unshare --net --mount`, see `tests/netns/kernel/run.sh`), `nft`,
//! `iptables-nft` (foreign objects) and `python3`.
//! Outputs: pass/fail; timing lines on stderr.
//! Invariants: every test is `#[ignore]`d, returns early without `GEOBLOCK_NETNS_TESTS=1`, and
//! exits 6 before touching the kernel when it runs in the host network namespace.
//! Must not: run kernel-changing commands in the host namespace; write outside /tmp.
#![cfg(test)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::render::{ManagementPorts, render_delete, render_rescue};
use geoblock_core::mapdigest;
use geoblock_core::net::{Family, Range4, Range6};
use geoblock_kernel::verify::{self, Expected, ExpectedMap, KernelState};
use geoblock_kernel::{KernelError, Programs, foreign, netlink, netns, nft};

const TABLE: &str = "geoblock";

fn enabled() -> bool {
    if std::env::var("GEOBLOCK_NETNS_TESTS").as_deref() != Ok("1") {
        eprintln!("skipped: set GEOBLOCK_NETNS_TESTS=1 and run in a private network namespace");
        return false;
    }
    if netns::require_private().is_err() {
        eprintln!("refusing: host network namespace");
        std::process::exit(6);
    }
    true
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn kernel_dir() -> PathBuf {
    repo().join("tests/netns/kernel")
}

/// Runs a bash snippet with the shared helpers sourced; panics on failure, returns stdout.
fn sh(script: &str) -> String {
    let lib = kernel_dir().join("lib.sh");
    let output = Command::new("/bin/bash")
        .arg("-c")
        .arg(format!(
            "set -euo pipefail\nsource {}\n{script}",
            lib.display()
        ))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{script}\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn load_fixture() {
    sh(&format!(
        "nft -f {}",
        kernel_dir().join("fixtures/owned.nft").display()
    ));
}

fn sha(fill: char) -> Sha256Hex {
    Sha256Hex::parse(&fill.to_string().repeat(64)).unwrap()
}

fn r4(first: u32, last: u32, target: &str) -> (Range4, String) {
    (Range4::new(first, last).unwrap(), target.to_owned())
}

fn r6(first: u128, last: u128, target: &str) -> (Range6, String) {
    (Range6::new(first, last).unwrap(), target.to_owned())
}

fn expected_src4() -> Vec<(Range4, String)> {
    vec![
        r4(0x0000_0000, 0x00ff_ffff, "c4_ZZ"),
        r4(0x0a00_0000, 0x0aff_ffff, "c4_STATIC"),
        r4(0xc612_0000, 0xc612_ffff, "c4_US"),
        r4(0xc613_0000, 0xc613_ffff, "c4_JP"),
        r4(0xc633_6400, 0xc633_647f, "c4_US"),
        r4(0xc633_6480, 0xc633_64ff, "c4_US"),
        r4(0xcb00_7100, 0xcb00_71ff, "c4_KR"),
        r4(0xf000_0000, 0xffff_ffff, "c4_ZZ"),
    ]
}

fn expected_src6() -> Vec<(Range6, String)> {
    let net = |hi: u128| hi << 80;
    vec![
        r6(0, (1 << 112) - 1, "c6_ZZ"),
        r6(net(0x2001_0db8_0001), net(0x2001_0db8_0002) - 1, "c6_KR"),
        r6(net(0x2001_0db8_0002), net(0x2001_0db8_0003) - 1, "c6_US"),
        r6(net(0x2001_0db8_0003), net(0x2001_0db8_0004) - 1, "c6_JP"),
        r6(net(0x2001_0db8_0004), net(0x2001_0db8_0005) - 1, "c6_US"),
        r6(net(0x2001_0db8_0005), net(0x2001_0db8_0006) - 1, "c6_US"),
        r6(0xfc00 << 112, (0xfe00 << 112) - 1, "c6_STATIC"),
        r6(0xffff << 112, u128::MAX, "c6_ZZ"),
    ]
}

fn expected_maps() -> Vec<ExpectedMap> {
    let d4 =
        |items: Vec<(Range4, String)>| mapdigest::digest4(&mapdigest::normalize4(items).unwrap());
    let d6 =
        |items: Vec<(Range6, String)>| mapdigest::digest6(&mapdigest::normalize6(items).unwrap());
    let net = |hi: u128| hi << 80;
    let map = |name: &str, family, digest| ExpectedMap {
        name: name.to_owned(),
        family,
        digest,
    };
    vec![
        map(
            "always4",
            Family::V4,
            d4(vec![r4(0xcb00_7100, 0xcb00_71ff, "c4_KR")]),
        ),
        map(
            "always6",
            Family::V6,
            d6(vec![r6(
                net(0x2001_0db8_0001),
                net(0x2001_0db8_0002) - 1,
                "c6_KR",
            )]),
        ),
        map("src4", Family::V4, d4(expected_src4())),
        map("src6", Family::V6, d6(expected_src6())),
    ]
}

const MAPS: [&str; 4] = ["always4", "always6", "src4", "src6"];

fn recorded_counts() -> BTreeMap<String, u32> {
    netlink::owned_set_counts(&MAPS)
        .unwrap()
        .into_iter()
        .map(|(name, count)| (name, count.unwrap()))
        .collect()
}

/// KR-sourced TCP SYNs over loopback (packet path only: conntrack, dynamic set, counters).
fn kr_traffic() {
    sh(
        "loopback_up\nfor _ in 1 2 3; do timeout 2 bash -c 'exec 3<>/dev/tcp/203.0.113.1/9' 2>/dev/null || true; done",
    );
}

#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn owned_table_netlink_listing_and_verification() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    assert_eq!(nft::list_owned(&programs).unwrap(), None);
    assert_eq!(
        nft::owned_counters(&programs).unwrap_err(),
        KernelError::TableAbsent
    );
    let expected = Expected {
        dataset_sha256: sha('a'),
        policy_hash: sha('b'),
        layout: 1,
    };
    assert_eq!(
        verify::shallow(&programs, &expected, None, None).state,
        KernelState::Unattached
    );

    load_fixture();
    // Element dumps equal what was loaded, including the address-space edges.
    let src4 = netlink::dump_verdict_map4(TABLE, "src4").unwrap();
    assert_eq!(src4.intervals, expected_src4());
    assert!(!src4.interrupted);
    assert_eq!(
        netlink::dump_verdict_map6(TABLE, "src6").unwrap().intervals,
        expected_src6()
    );
    assert_eq!(
        netlink::dump_verdict_map4(TABLE, "always4")
            .unwrap()
            .intervals,
        vec![r4(0xcb00_7100, 0xcb00_71ff, "c4_KR")]
    );
    assert!(matches!(
        netlink::dump_verdict_map4(TABLE, "nosuch").unwrap_err(),
        KernelError::SetMissing { .. }
    ));
    let deep = verify::deep(&expected_maps()).unwrap();
    assert!(deep.matches, "{deep:?}");
    assert_eq!(deep.interrupted_retries, 0);

    // NFTA_SET_COUNT: (start + end elements) / 2 for interval maps without a declared size.
    let counts = recorded_counts();
    assert_eq!(
        counts,
        BTreeMap::from([
            ("always4".to_owned(), 1),
            ("always6".to_owned(), 1),
            ("src4".to_owned(), 7),
            ("src6".to_owned(), 7),
        ])
    );
    assert_eq!(netlink::set_count(TABLE, "acc4").unwrap(), Some(0));
    assert!(matches!(
        netlink::set_count(TABLE, "nosuch").unwrap_err(),
        KernelError::SetMissing { .. }
    ));

    // Packet-path updates change neither the generation id nor the fingerprint.
    let generation = netlink::genid().unwrap();
    let before = nft::list_owned(&programs).unwrap().unwrap();
    kr_traffic();
    let acc4 = sh("nft list set inet geoblock acc4");
    assert!(
        acc4.contains("203.0.113.1"),
        "dynamic set was not updated: {acc4}"
    );
    assert_eq!(netlink::genid().unwrap(), generation);
    let after = nft::list_owned(&programs).unwrap().unwrap();
    assert_eq!(after.fingerprint, before.fingerprint);
    let counters = nft::owned_counters(&programs).unwrap();
    let kr = counters
        .iter()
        .find(|chain| chain.chain == "c4_KR")
        .unwrap();
    assert!(kr.rules.iter().all(|rule| rule.packets > 0), "{kr:?}");

    // Shallow verification.
    let status = verify::shallow(
        &programs,
        &expected,
        Some(&before.fingerprint),
        Some(&counts),
    );
    assert_eq!(status.state, KernelState::Healthy, "{}", status.detail);
    assert_eq!(status.counts, counts);
    let wrong = Expected {
        policy_hash: sha('c'),
        ..expected.clone()
    };
    assert_eq!(
        verify::shallow(&programs, &wrong, None, None).state,
        KernelState::Drift
    );

    // A transaction changes the generation id; adding a rule changes the fingerprint, and
    // deleting it again restores it.
    sh("nft add rule inet geoblock c4_JP counter drop comment \\\"drift\\\"");
    assert_ne!(netlink::genid().unwrap(), generation);
    let added = nft::list_owned(&programs).unwrap().unwrap();
    assert_ne!(added.fingerprint, before.fingerprint);
    let drift = verify::shallow(&programs, &expected, Some(&before.fingerprint), None);
    assert_eq!(drift.state, KernelState::Drift);
    assert!(drift.detail.contains("fingerprint"), "{}", drift.detail);
    sh(
        "h=$(nft -a list chain inet geoblock c4_JP | sed -n 's/.*comment \"drift\" # handle \\([0-9]*\\)/\\1/p'); nft delete rule inet geoblock c4_JP handle \"$h\"",
    );
    assert_eq!(
        nft::list_owned(&programs).unwrap().unwrap().fingerprint,
        before.fingerprint
    );

    // Same-count element swap is caught by the deep tier only.
    let generation = netlink::genid().unwrap();
    sh(
        "nft delete element inet geoblock src4 '{ 198.19.0.0/16 }'\nnft add element inet geoblock src4 '{ 198.19.0.0/16 : goto c4_US }'",
    );
    assert_ne!(netlink::genid().unwrap(), generation);
    assert_eq!(
        nft::list_owned(&programs).unwrap().unwrap().fingerprint,
        before.fingerprint
    );
    let deep = verify::deep(&expected_maps()).unwrap();
    assert!(!deep.matches);
    assert_eq!(deep.mismatched, ["src4"]);
    // ... and the count tier does not see it (same count), as designed.
    let same = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(same.state, KernelState::Healthy, "{}", same.detail);

    // goto -> jump swap with the same chain changes the digest.
    sh(
        "nft delete element inet geoblock always4 '{ 203.0.113.0/24 }'\nnft add element inet geoblock always4 '{ 203.0.113.0/24 : jump c4_KR }'",
    );
    assert_eq!(
        netlink::dump_verdict_map4(TABLE, "always4")
            .unwrap()
            .intervals,
        vec![r4(0xcb00_7100, 0xcb00_71ff, "jump c4_KR")]
    );
    let deep = verify::deep(&expected_maps()).unwrap();
    assert_eq!(deep.mismatched, ["always4", "src4"]);

    // A removed element changes the count: shallow drift naming the map.
    sh("nft delete element inet geoblock src6 '{ fc00::/7 }'");
    let fewer = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(fewer.state, KernelState::Drift);
    assert!(fewer.detail.contains("map src6 holds"), "{}", fewer.detail);

    // A catch-all element cannot be decoded as an interval: that map is a mismatch, not an error.
    sh("nft add element inet geoblock src6 '{ * : accept }'");
    let deep = verify::deep(&expected_maps()).unwrap();
    assert_eq!(deep.mismatched, ["always4", "src4", "src6"]);
    assert!(!deep.observed.contains_key("src6"));
    assert!(matches!(
        netlink::dump_verdict_map6(TABLE, "src6").unwrap_err(),
        KernelError::MapInvalid {
            interrupted: false,
            ..
        }
    ));

    sh(
        "nft delete map inet geoblock always6 2>/dev/null || { nft flush chain inet geoblock input; nft delete map inet geoblock always6; }",
    );
    let deep = verify::deep(&expected_maps()).unwrap();
    assert!(deep.mismatched.contains(&"always6".to_owned()));
    assert!(!deep.observed.contains_key("always6"));
    let missing = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(missing.state, KernelState::Drift);
    assert!(
        missing.detail.contains("map always6 is missing"),
        "{}",
        missing.detail
    );

    sh("nft delete table inet geoblock");
    assert_eq!(
        verify::shallow(&programs, &expected, None, Some(&counts)).state,
        KernelState::Unattached
    );
    assert!(matches!(
        netlink::dump_verdict_map4(TABLE, "src4").unwrap_err(),
        KernelError::SetMissing { .. }
    ));
}

#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn apply_and_check_rendered_scripts() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    let rescue = render_rescue(&ManagementPorts::new(&[2222, 22]).unwrap()).unwrap();
    let delete = render_delete().unwrap();
    nft::check(&programs, &rescue).unwrap();
    assert_eq!(
        nft::list_owned(&programs).unwrap(),
        None,
        "nft -c must not commit"
    );
    let generation = netlink::genid().unwrap();
    nft::apply(&programs, &rescue).unwrap();
    assert_ne!(netlink::genid().unwrap(), generation);
    let listing = nft::list_owned(&programs).unwrap().unwrap();
    assert!(nft::markers(&listing.text).rescue, "{}", listing.text);
    let expected = Expected {
        dataset_sha256: sha('a'),
        policy_hash: sha('b'),
        layout: 1,
    };
    assert_eq!(
        verify::shallow(&programs, &expected, None, None).state,
        KernelState::Rescue
    );
    // Applying the same full replace again is idempotent for the listing.
    nft::apply(&programs, &rescue).unwrap();
    assert_eq!(
        nft::list_owned(&programs).unwrap().unwrap().fingerprint,
        listing.fingerprint
    );

    nft::apply(&programs, &delete).unwrap();
    assert_eq!(nft::list_owned(&programs).unwrap(), None);
    // Deleting an absent table fails with nft's message, never the script body.
    match nft::apply(&programs, &delete).unwrap_err() {
        KernelError::ProgramFailed {
            program,
            status,
            stderr,
        } => {
            assert!(program.ends_with("nft"));
            assert_ne!(status, 0);
            assert!(stderr.contains("No such file or directory"), "{stderr}");
        }
        other => panic!("unexpected {other:?}"),
    }
}

fn view_text(view: &foreign::ForeignView) -> String {
    view.tables
        .iter()
        .map(|table| table.text.as_str())
        .collect()
}

#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn foreign_view_is_stable_while_the_owned_table_changes() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    sh("foreign_setup\nloopback_up");
    let first = foreign::view(&programs, false).unwrap();
    let first_elements = foreign::view(&programs, true).unwrap();
    let names: Vec<String> = first
        .tables
        .iter()
        .map(|table| format!("{} {}", table.family, table.name))
        .collect();
    assert_eq!(
        names,
        [
            "inet friends_sandbox",
            "ip filter",
            "ip nat",
            "ip sshguard",
            "ip6 filter",
            "ip6 sshguard"
        ]
    );
    assert!(view_text(&first).contains("chain DOCKER"));
    assert!(view_text(&first_elements).contains("192.0.2.66"));
    assert!(!view_text(&first).contains("192.0.2.66"));

    load_fixture();
    kr_traffic();
    sh("nft add rule inet geoblock c4_JP counter drop\nnft flush chain inet geoblock c4_US");
    assert_eq!(foreign::view(&programs, false).unwrap(), first);
    sh(&format!(
        "nft -f {}",
        kernel_dir().join("fixtures/owned.nft").display()
    ));
    assert_eq!(foreign::view(&programs, true).unwrap(), first_elements);
    sh("nft delete table inet geoblock");
    assert_eq!(foreign::view(&programs, false).unwrap(), first);

    // A change of a part Docker rewrites is visible in the whole view only; any other foreign
    // change is visible in the strict digest too.
    sh("iptables -w -A DOCKER-USER -s 198.51.100.7 -j DROP");
    let docker = foreign::view(&programs, false).unwrap();
    assert_eq!(docker.digest, first.digest);
    assert_ne!(docker.full_digest, first.full_digest);
    sh("iptables -w -A OUTPUT -d 198.51.100.7 -j DROP");
    assert_ne!(
        foreign::view(&programs, false).unwrap().digest,
        first.digest
    );
}
