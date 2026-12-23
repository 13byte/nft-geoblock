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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_core::compile::plan::{SetName, compile};
use geoblock_core::compile::render::{ManagementPorts, render_delete, render_full, render_rescue};
use geoblock_core::country::{KR, ProtectedCountries};
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Range4, Range6};
use geoblock_core::rate::LogSettings;
use geoblock_core::script::LAYOUT_VERSION;
use geoblock_core::setdigest;
use geoblock_kernel::verify::{self, Expected, ExpectedSet, KernelState};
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

fn r4(first: u32, last: u32) -> Range4 {
    Range4::new(first, last).unwrap()
}

fn r6(first: u128, last: u128) -> Range6 {
    Range6::new(first, last).unwrap()
}

fn expected_src4() -> Vec<Range4> {
    vec![
        r4(0x0000_0000, 0x00ff_ffff),
        r4(0x0a00_0000, 0x0aff_ffff),
        r4(0xc612_0000, 0xc612_ffff),
        r4(0xc613_0000, 0xc613_ffff),
        r4(0xc633_6400, 0xc633_647f),
        r4(0xc633_6480, 0xc633_64ff),
        r4(0xcb00_7100, 0xcb00_71ff),
        r4(0xf000_0000, 0xffff_ffff),
    ]
}

fn expected_src6() -> Vec<Range6> {
    let net = |hi: u128| hi << 80;
    vec![
        r6(0, (1 << 112) - 1),
        r6(net(0x2001_0db8_0001), net(0x2001_0db8_0002) - 1),
        r6(net(0x2001_0db8_0002), net(0x2001_0db8_0003) - 1),
        r6(net(0x2001_0db8_0003), net(0x2001_0db8_0004) - 1),
        r6(net(0x2001_0db8_0004), net(0x2001_0db8_0005) - 1),
        r6(net(0x2001_0db8_0005), net(0x2001_0db8_0006) - 1),
        r6(0xfc00 << 112, (0xfe00 << 112) - 1),
        r6(0xffff << 112, u128::MAX),
    ]
}

fn expected_sets() -> Vec<ExpectedSet> {
    let d4 = |ranges: Vec<Range4>| setdigest::digest4(&setdigest::normalize4(ranges).unwrap());
    let d6 = |ranges: Vec<Range6>| setdigest::digest6(&setdigest::normalize6(ranges).unwrap());
    let net = |hi: u128| hi << 80;
    let set = |name, digest| ExpectedSet { name, digest };
    vec![
        set(SetName::Always4, d4(vec![r4(0xcb00_7100, 0xcb00_71ff)])),
        set(
            SetName::Always6,
            d6(vec![r6(net(0x2001_0db8_0001), net(0x2001_0db8_0002) - 1)]),
        ),
        set(SetName::Src4, d4(expected_src4())),
        set(SetName::Src6, d6(expected_src6())),
    ]
}

fn recorded_counts() -> BTreeMap<SetName, u32> {
    netlink::owned_set_counts(&SetName::ALL)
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
        layout: LAYOUT_VERSION,
    };
    assert_eq!(
        verify::shallow(&programs, &expected, None, None).state,
        KernelState::Unattached
    );

    load_fixture();
    // Element dumps equal what was loaded, including the address-space edges.
    let src4 = netlink::dump_set4(TABLE, "src4").unwrap();
    assert_eq!(src4.ranges, expected_src4());
    assert!(!src4.interrupted);
    assert_eq!(
        netlink::dump_set6(TABLE, "src6").unwrap().ranges,
        expected_src6()
    );
    assert_eq!(
        netlink::dump_set4(TABLE, "always4").unwrap().ranges,
        vec![r4(0xcb00_7100, 0xcb00_71ff)]
    );
    assert!(matches!(
        netlink::dump_set4(TABLE, "nosuch").unwrap_err(),
        KernelError::SetMissing { .. }
    ));
    let deep = verify::deep(&expected_sets()).unwrap();
    assert!(deep.matches, "{deep:?}");
    assert_eq!(deep.interrupted_retries, 0);

    // NFTA_SET_COUNT: (start + end elements) / 2 for interval sets without a declared size.
    let counts = recorded_counts();
    assert_eq!(
        counts,
        BTreeMap::from([
            (SetName::Always4, 1),
            (SetName::Always6, 1),
            (SetName::Src4, 7),
            (SetName::Src6, 7),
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
        .find(|chain| chain.chain == "allow4")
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
    sh("nft add rule inet geoblock deny4 counter drop comment \\\"drift\\\"");
    assert_ne!(netlink::genid().unwrap(), generation);
    let added = nft::list_owned(&programs).unwrap().unwrap();
    assert_ne!(added.fingerprint, before.fingerprint);
    let drift = verify::shallow(&programs, &expected, Some(&before.fingerprint), None);
    assert_eq!(drift.state, KernelState::Drift);
    assert!(drift.detail.contains("fingerprint"), "{}", drift.detail);
    sh(
        "h=$(nft -a list chain inet geoblock deny4 | sed -n 's/.*comment \"drift\" # handle \\([0-9]*\\)/\\1/p'); nft delete rule inet geoblock deny4 handle \"$h\"",
    );
    assert_eq!(
        nft::list_owned(&programs).unwrap().unwrap().fingerprint,
        before.fingerprint
    );

    // Same-count element swap is caught by the deep tier only.
    let generation = netlink::genid().unwrap();
    sh(
        "nft delete element inet geoblock src4 '{ 10.0.0.0/8 }'\nnft add element inet geoblock src4 '{ 192.0.2.0/24 }'",
    );
    assert_ne!(netlink::genid().unwrap(), generation);
    assert_eq!(
        nft::list_owned(&programs).unwrap().unwrap().fingerprint,
        before.fingerprint
    );
    let deep = verify::deep(&expected_sets()).unwrap();
    assert!(!deep.matches);
    assert_eq!(deep.mismatched, [SetName::Src4]);
    // ... and the count tier does not see it (same count), as designed.
    let same = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(same.state, KernelState::Healthy, "{}", same.detail);

    // The same addresses split into two elements are the same set; half of them are not.
    sh(
        "nft delete element inet geoblock always4 '{ 203.0.113.0/24 }'\nnft add element inet geoblock always4 '{ 203.0.113.0/25, 203.0.113.128/25 }'",
    );
    let deep = verify::deep(&expected_sets()).unwrap();
    assert_eq!(deep.mismatched, [SetName::Src4]);
    sh("nft delete element inet geoblock always4 '{ 203.0.113.128/25 }'");
    assert_eq!(
        netlink::dump_set4(TABLE, "always4").unwrap().ranges,
        vec![r4(0xcb00_7100, 0xcb00_717f)]
    );
    let deep = verify::deep(&expected_sets()).unwrap();
    assert_eq!(deep.mismatched, [SetName::Always4, SetName::Src4]);

    // A map is not one of this tool's sets, whatever addresses its elements have.
    sh(
        "nft add table inet ngbk_map\nnft add map inet ngbk_map verdicts '{ type ipv4_addr : verdict; flags interval; elements = { 203.0.113.0/24 : accept }; }'",
    );
    assert!(matches!(
        netlink::dump_set4("ngbk_map", "verdicts").unwrap_err(),
        KernelError::SetInvalid {
            interrupted: false,
            ..
        }
    ));
    sh("nft delete table inet ngbk_map");

    // A removed element changes the count: shallow drift naming the set.
    sh("nft delete element inet geoblock src6 '{ fc00::/7 }'");
    let fewer = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(fewer.state, KernelState::Drift);
    assert!(fewer.detail.contains("set src6 holds"), "{}", fewer.detail);

    // A catch-all element cannot be decoded as an interval: that set is a mismatch, not an error.
    sh("nft add element inet geoblock src6 '{ * }'");
    let deep = verify::deep(&expected_sets()).unwrap();
    assert_eq!(
        deep.mismatched,
        [SetName::Always4, SetName::Src4, SetName::Src6]
    );
    assert!(!deep.observed.contains_key(&SetName::Src6));
    assert!(matches!(
        netlink::dump_set6(TABLE, "src6").unwrap_err(),
        KernelError::SetInvalid {
            interrupted: false,
            ..
        }
    ));

    sh(
        "nft delete set inet geoblock always6 2>/dev/null || { nft flush chain inet geoblock input; nft delete set inet geoblock always6; }",
    );
    let deep = verify::deep(&expected_sets()).unwrap();
    assert!(deep.mismatched.contains(&SetName::Always6));
    assert!(!deep.observed.contains_key(&SetName::Always6));
    let missing = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(missing.state, KernelState::Drift);
    assert!(
        missing.detail.contains("set always6 is missing"),
        "{}",
        missing.detail
    );

    sh("nft delete table inet geoblock");
    assert_eq!(
        verify::shallow(&programs, &expected, None, Some(&counts)).state,
        KernelState::Unattached
    );
    assert!(matches!(
        netlink::dump_set4(TABLE, "src4").unwrap_err(),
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
        layout: LAYOUT_VERSION,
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
    sh("nft add rule inet geoblock deny4 counter drop\nnft flush chain inet geoblock allow4");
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

/// Equal tables are applied until a few dumps had their set replaced under them: such a dump
/// ends with ENOENT, and the set in force is the expected one all the same.
#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn a_deep_check_does_not_take_a_replaced_table_for_a_mismatch() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    let ranges = CountryRanges {
        v4: (0..20_000_u32)
            .map(|i| r4(0x2000_0000 + i * 512, 0x2000_00ff + i * 512))
            .collect(),
        v6: vec![r6(0x2001_0db8 << 96, (0x2001_0db9 << 96) - 1)],
    };
    let dataset = DatasetRanges {
        sha256: sha256_hex(b"replaced"),
        countries: BTreeMap::from([(KR, ranges)]),
    };
    let protected = ProtectedCountries::default();
    let logging = LogSettings::default();
    let plan = compile(&dataset, &BTreeMap::new(), &protected, logging).unwrap();
    let script = render_full(&plan).unwrap();
    let expected = [ExpectedSet {
        name: SetName::Always4,
        digest: plan.set_digests().always4,
    }];
    nft::apply(&programs, &script).unwrap();
    let mut retries = 0;
    let deadline = Instant::now() + Duration::from_secs(120);
    while retries < 3 {
        assert!(
            Instant::now() < deadline,
            "{retries} applies fell into a dump"
        );
        // The next apply starts after the last check has ended: one replacement per check. The
        // checks run side by side, so that one of them is likely to be reading then.
        let applied = AtomicBool::new(false);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let result = nft::apply(&programs, &script);
                applied.store(true, Ordering::Relaxed);
                result.unwrap();
            });
            let checks = [(); 4].map(|()| {
                scope.spawn(|| {
                    let mut retries = 0;
                    while !applied.load(Ordering::Relaxed) {
                        let deep = verify::deep(&expected).unwrap();
                        assert!(deep.matches, "a mismatch of an equal set");
                        retries += deep.interrupted_retries;
                    }
                    retries
                })
            });
            retries += checks
                .map(|check| check.join().unwrap())
                .iter()
                .sum::<u32>();
        });
    }
    // Missing while the generation rests: a mismatch at once.
    sh("nft delete table inet geoblock");
    let deep = verify::deep(&expected).unwrap();
    assert_eq!(deep.mismatched, [SetName::Always4]);
    assert_eq!(deep.interrupted_retries, 0);
}
