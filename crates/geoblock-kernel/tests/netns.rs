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

use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_core::compile::plan::{SetName, TablePlan, compile};
use geoblock_core::compile::render::{ManagementPorts, render_delete, render_full, render_rescue};
use geoblock_core::country::{CountryCode, KR, ProtectedCountries};
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Family, Range4, Range6, parse_addr};
use geoblock_core::rate::{LogRate, LogSettings};
use geoblock_core::script::LAYOUT_VERSION;
use geoblock_core::setdigest;
use geoblock_kernel::netlink::TableBatch;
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
        set(SetName::Full4, d4(Vec::new())),
        set(SetName::Near4, d4(Vec::new())),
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
            (SetName::Full4, 0),
            (SetName::Near4, 0),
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

    // Single addresses against the sets, and the verdict of what no set holds.
    let holds = |set, address: &str| {
        nft::owned_set_holds(&programs, set, parse_addr(address).unwrap()).unwrap()
    };
    assert!(holds(SetName::Src4, "198.51.100.200") && holds(SetName::Src4, "10.0.0.0"));
    assert!(!holds(SetName::Src4, "192.0.2.1") && !holds(SetName::Src4, "9.255.255.255"));
    assert!(holds(SetName::Src6, "2001:db8:3::7") && !holds(SetName::Src6, "2001:db8:9::7"));
    for family in [Family::V4, Family::V6] {
        assert_eq!(
            nft::default_verdict(&before.text, family),
            Some(Verdict::Accept)
        );
    }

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
    assert!(matches!(
        netlink::dump_set6(TABLE, "src6").unwrap_err(),
        KernelError::SetInvalid {
            interrupted: false,
            ..
        }
    ));

    sh(
        "nft delete set inet geoblock always6 2>/dev/null || { nft flush chain inet geoblock input; nft flush chain inet geoblock local; nft delete set inet geoblock always6; }",
    );
    let deep = verify::deep(&expected_sets()).unwrap();
    assert!(deep.mismatched.contains(&SetName::Always6));
    let missing = verify::shallow(&programs, &expected, None, Some(&counts));
    assert_eq!(missing.state, KernelState::Drift);
    assert!(
        missing.detail.contains("set always6 is missing"),
        "{}",
        missing.detail
    );

    // A set that is gone is not one that does not hold the address.
    let address = parse_addr("192.0.2.1").unwrap();
    let six = parse_addr("2001:db8::1").unwrap();
    assert!(nft::owned_set_holds(&programs, SetName::Always6, six).is_err());
    sh("nft delete table inet geoblock");
    assert!(nft::owned_set_holds(&programs, SetName::Src4, address).is_err());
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
    // Applying the same full replace again is idempotent for the listing; the handles tell that
    // it is another table.
    let handles = nft::list_owned_handles(&programs).unwrap();
    assert!(handles.is_some());
    assert_eq!(nft::list_owned_handles(&programs).unwrap(), handles);
    nft::apply(&programs, &rescue).unwrap();
    assert_ne!(nft::list_owned_handles(&programs).unwrap(), handles);
    assert_eq!(
        nft::list_owned(&programs).unwrap().unwrap().fingerprint,
        listing.fingerprint
    );

    nft::apply(&programs, &delete).unwrap();
    assert_eq!(nft::list_owned(&programs).unwrap(), None);
    assert_eq!(nft::list_owned_handles(&programs).unwrap(), None);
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

/// Every table but the owned one, as nft lists it by its name.
fn listed_by_name(names: &[&str], flags: &str) -> Vec<(String, String)> {
    names
        .iter()
        .map(|name| {
            let text = sh(&format!("nft {flags} list table {name}"));
            ((*name).to_owned(), nft::stable_listing(&text))
        })
        .collect()
}

/// `(family name, text)` of every table of a view, whose digests must be those of the texts.
fn texts(view: &foreign::ForeignView) -> Vec<(String, String)> {
    let mut full = String::new();
    let texts = view
        .tables
        .iter()
        .map(|table| {
            let name = format!("{} {}", table.family, table.name);
            assert_eq!(table.sha256, sha256_hex(table.text.as_bytes()), "{name}");
            full.push_str(&format!("{name} {}\n", table.sha256.as_str()));
            (name, table.text.clone())
        })
        .collect();
    assert_eq!(view.full_digest, sha256_hex(full.as_bytes()));
    texts
}

/// The kernel takes any table name; nft's command line only an identifier that is no keyword. A
/// program that talks netlink (or `nft -j`) can create the others. They are listed like every
/// table, and the text of the others stays what `nft list table` prints.
#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn the_foreign_view_lists_tables_nft_cannot_name() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    sh("foreign_setup");
    load_fixture();
    let plain = [
        "inet friends_sandbox",
        "ip filter",
        "ip nat",
        "ip sshguard",
        "ip6 filter",
        "ip6 sshguard",
    ];
    let view = |elements| texts(&foreign::view(&programs, elements).unwrap());
    let ordinary = [
        listed_by_name(&plain, "-s -t"),
        listed_by_name(&plain, "-s"),
    ];
    assert_eq!([view(false), view(true)], ordinary);

    // Tables with the content of `model`, each under a name nft does not read.
    let odd = [
        "4in6",
        "counter",
        "my table",
        "q\"x",
        "x; add table ip injected",
    ];
    sh(r#"nft -f - <<'EOF'
table inet model {
	set seen {
		type ipv4_addr
		flags interval
		elements = { 192.0.2.0/24, 198.51.100.7 }
	}
	chain input {
		type filter hook input priority 10; policy accept;
		ip saddr @seen counter drop comment "}"
	}
}
EOF"#);
    let model = [false, true].map(|elements| {
        let tables = view(elements);
        let text = tables.into_iter().find(|(name, _)| name == "inet model");
        text.unwrap().1
    });
    assert!(!model[0].contains("192.0.2.0/24") && model[1].contains("192.0.2.0/24"));
    let names = serde_json::to_string(&odd).unwrap();
    sh(&format!(
        r#"nft -j list table inet model | python3 -c '
import json, subprocess, sys
model = json.load(sys.stdin)["nftables"][1:]
for name in json.loads(sys.argv[1]):
    commands = []
    for item in model:
        (kind, value), = json.loads(json.dumps(item)).items()
        value["name" if kind == "table" else "table"] = name
        value.pop("handle")
        commands.append({{"add": {{kind: value}}}})
    script = json.dumps({{"nftables": commands}})
    subprocess.run(["nft", "-j", "-f", "-"], input=script, text=True, check=True)
' '{names}'
nft delete table inet model"#
    ));
    for (elements, (mut want, model)) in [false, true]
        .into_iter()
        .zip(ordinary.into_iter().zip(model))
    {
        for name in odd {
            let text = model.replacen("inet model", &format!("inet {name}"), 1);
            want.push((format!("inet {name}"), text));
        }
        want.sort();
        assert_eq!(view(elements), want, "elements: {elements}");
    }
}

/// Another program may delete its table while the view is taken (sshguard and Docker do when
/// they stop): that table is no foreign state any more, the others still are. A table that is
/// there and cannot be listed is an error.
#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn the_foreign_view_leaves_out_only_a_table_that_is_gone() {
    use std::os::unix::fs::PermissionsExt as _;
    if !enabled() {
        return;
    }
    let dir = PathBuf::from(format!("/tmp/ngbk-vanishing-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let shim = dir.join("nft");
    // Deletes the table `leaving` right after the first listing of the table names, and cannot
    // list the table `broken`.
    std::fs::write(
        &shim,
        r#"#!/bin/bash
if [[ "$*" == *"list table ip broken" ]]; then
    echo "Error: No such file or directory" >&2
    exit 1
fi
/usr/sbin/nft "$@" || exit
if [[ "$*" == *"list tables" && ! -e "$0.done" ]]; then
    touch "$0.done"
    /usr/sbin/nft delete table ip leaving
fi
"#,
    )
    .unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
    let programs = Programs::from_map(&BTreeMap::from([(
        "GEOBLOCK_NFT".to_owned(),
        shim.display().to_string(),
    )]))
    .unwrap();
    sh("nft add table ip leaving\nnft add table ip staying");
    let left = foreign::view(&programs, false);
    sh("nft add table ip broken");
    let broken = foreign::view(&programs, false);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(
        texts(&left.unwrap()),
        listed_by_name(&["ip staying"], "-s -t")
    );
    assert!(
        matches!(&broken, Err(KernelError::ProgramFailed { status: 1, .. })),
        "{broken:?}"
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

/// One country of a test dataset: its code, its ranges, and whether the policy allows it.
type Row<'a> = (&'a str, Vec<Range4>, Vec<Range6>, bool);

fn compiled(rows: Vec<Row<'_>>, logging: LogSettings) -> TablePlan {
    let code = |text: &str| CountryCode::from_canonical(text).unwrap();
    let mut countries = BTreeMap::new();
    let mut rules = BTreeMap::new();
    for (name, v4, v6, allowed) in rows {
        let action = if allowed {
            Action::Allow
        } else {
            Action::Block
        };
        rules.insert(code(name), action);
        countries.insert(code(name), CountryRanges { v4, v6 });
    }
    let dataset = DatasetRanges {
        sha256: sha('d'),
        countries,
    };
    compile(&dataset, &rules, &ProtectedCountries::default(), logging).unwrap()
}

/// `count` ranges per family of 1 to 3 addresses that never touch.
fn many(count: u32, step: u32) -> (Vec<Range4>, Vec<Range6>) {
    let v4 = |i: u32| r4(0x0b00_0000 + step * i, 0x0b00_0000 + step * i + i % 3);
    let v6 = |i: u32| {
        let first = (0x2001_0db8 << 96) + (u128::from(step * i) << 40);
        r6(first, first + u128::from(i % 3))
    };
    ((0..count).map(v4).collect(), (0..count).map(v6).collect())
}

/// Datasets for the equality test, by name: every one is compiled for both default verdicts.
fn datasets() -> Vec<(&'static str, Vec<Row<'static>>)> {
    let kr = || {
        (
            vec![r4(0xcb00_7100, 0xcb00_71ff)],
            vec![r6(0x2001_0db8_0001 << 80, (0x2001_0db8_0002 << 80) - 1)],
        )
    };
    let row = |name, (v4, v6): (Vec<Range4>, Vec<Range6>), allowed| (name, v4, v6, allowed);
    let empty = |name, allowed| row(name, (Vec::new(), Vec::new()), allowed);
    // Both ends of both address spaces, single addresses, and a range that is no prefix.
    let edges = (
        vec![
            r4(0, 0),
            r4(0x0102_0300, 0x0102_0304),
            r4(0xc612_0007, 0xc612_0007),
            r4(0xffff_ffff, 0xffff_ffff),
        ],
        vec![
            r6(0, 0),
            r6(5 << 64, (5 << 64) + 9),
            r6(u128::MAX, u128::MAX),
        ],
    );
    let wide = (
        vec![r4(0, 0x00ff_ffff), r4(0xf000_0000, 0xffff_ffff)],
        vec![r6(0, (1 << 112) - 1), r6(0xffff << 112, u128::MAX)],
    );
    vec![
        // No exceptions beyond the protected and the private networks; under an accept default
        // `src4` and `src6` are empty.
        ("empty", vec![row("KR", kr(), true), empty("US", false)]),
        (
            "edges",
            vec![row("KR", kr(), true), row("US", edges, false)],
        ),
        (
            "wide",
            vec![row("KR", kr(), true), row("US", wide.clone(), false)],
        ),
        // The edges in the sets of the protected country.
        (
            "protected",
            vec![row("KR", wide, true), row("US", kr(), false)],
        ),
        // Every address of both families in one element.
        (
            "everything",
            vec![
                row("KR", (vec![r4(0, u32::MAX)], vec![r6(0, u128::MAX)]), true),
                empty("US", false),
            ],
        ),
        // Several element messages per set.
        (
            "many",
            vec![row("KR", kr(), true), row("US", many(4_000, 7), false)],
        ),
    ]
}

/// Everything `nft` can say about the owned table: the listing with elements, the JSON listing
/// (handles included, except the table's own: the kernel counts every table ever made) and the
/// expressions and elements as netlink delivers them. The kernel delivers those of an interval set
/// by address, whatever order they were inserted in, and those of the hash sets `full4` and
/// `near4` in an order of its own for every set it makes: the latter are sorted here.
fn readings() -> [String; 3] {
    let raw = sh("nft --debug=netlink list table inet geoblock");
    let mut lines: Vec<&str> = raw.split_inclusive('\n').collect();
    for set in ["inet geoblock @full4\n", "inet geoblock @near4\n"] {
        let start = lines.iter().position(|line| *line == set).unwrap() + 1;
        let elements = lines[start..].iter().take_while(|l| l.starts_with('\t'));
        let end = start + elements.count();
        lines[start..end].sort_unstable();
    }
    [
        sh("nft -s list table inet geoblock"),
        sh(
            r#"nft -j list table inet geoblock | sed -E 's/(\{"table": \{[^}]*"handle": )[0-9]+/\1N/'"#,
        ),
        lines.concat(),
    ]
}

/// Where two readings part, with what surrounds it: they are too long to print whole.
fn difference(native: &str, rendered: &str) -> Option<String> {
    if native == rendered {
        return None;
    }
    let same = native
        .bytes()
        .zip(rendered.bytes())
        .take_while(|(left, right)| left == right)
        .count();
    let part = |text: &str| -> String {
        text.chars()
            .skip(same.saturating_sub(150))
            .take(300)
            .collect()
    };
    Some(format!(
        "\nnative:   {}\nrendered: {}",
        part(native),
        part(rendered)
    ))
}

/// Every set of an applied table has the digest and the count of the plan, and the deep check sees
/// what is done to `full4` and `near4`: a missing network (the count tier sees it, too), one put in
/// its place that belongs to no element, and an element that is no address.
#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn a_deep_check_reads_the_network_sets() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    // More networks than one netlink datagram of the dump holds, up to both ends of the space.
    let kr = vec![
        r4(0, 0),
        r4(0x2000_0000, 0x4000_0000 - 1),
        r4(u32::MAX, u32::MAX),
    ];
    let rows = vec![
        ("KR", kr, vec![r6(5 << 64, 6 << 64)], true),
        ("US", vec![r4(0xc612_0000, 0xc612_00ff)], Vec::new(), false),
    ];
    let plan = compiled(rows, LogSettings::default());
    assert_eq!(plan.near4().len(), 1 + 0x2000 + 1 + 256 + 16 + 1 + 1);
    assert_eq!(plan.full4().len(), 0x2000 + 256 + 16 + 1 + 1);
    nft::replace(&programs, TableBatch::new(&plan).unwrap()).unwrap();
    let digests = plan.set_digests();
    let expected: Vec<ExpectedSet> = digests
        .iter()
        .map(|(name, digest)| ExpectedSet {
            name,
            digest: digest.clone(),
        })
        .collect();
    let mismatched = || verify::deep(&expected).unwrap().mismatched;
    assert_eq!(mismatched(), []);
    let counts = recorded_counts();
    assert_eq!(counts.len(), SetName::ALL.len());
    assert_eq!(u64::from(counts[&SetName::Full4]), digests.full4.count);
    assert_eq!(u64::from(counts[&SetName::Near4]), digests.near4.count);
    let healthy = |counts| {
        let expected = Expected {
            dataset_sha256: sha('d'),
            policy_hash: plan.policy_hash().clone(),
            layout: LAYOUT_VERSION,
        };
        verify::shallow(&programs, &expected, None, Some(counts))
    };
    assert_eq!(healthy(&counts).state, KernelState::Healthy);

    for set in [SetName::Full4, SetName::Near4] {
        let change = |action: &str, element: &str| {
            sh(&format!(
                "nft {action} element inet geoblock {set} '{{ {element} }}'"
            ));
        };
        change("delete", "10.5.0.0");
        assert_eq!(mismatched(), [set]);
        let drift = healthy(&counts);
        assert_eq!(drift.state, KernelState::Drift);
        let holds = format!("set {set} holds");
        assert!(drift.detail.contains(&holds), "{}", drift.detail);
        for (element, what) in [
            ("198.18.0.0", "the network of a blocked country"),
            ("10.5.0.1", "an address in the network that is missing"),
            ("*", "every address"),
        ] {
            change("add", element);
            assert_eq!(mismatched(), [set], "{what}");
            change("delete", element);
        }
        change("add", "10.5.0.0");
        assert_eq!(mismatched(), []);
    }
}

#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn a_native_replace_equals_the_rendered_script() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    let rate = |text: &str| LogRate::parse(text).ok();
    let settings = |group, accept_rate, drop_rate| LogSettings {
        group,
        accept_rate,
        drop_rate,
    };
    let loggings = [
        LogSettings::default(),
        settings(1, None, None),
        settings(65_535, rate("1/min"), rate("30/min")),
        settings(7, rate("5/sec"), None),
        settings(7, rate("4294967295/day"), rate("2/hour")),
    ];
    let mut defaults = std::collections::BTreeSet::new();
    let mut empty_sets = 0;
    // Whether tables of a drop default use `near4` and `full4`: "everything" touches too many
    // networks.
    let mut near = std::collections::BTreeSet::new();
    for logging in loggings {
        for (name, rows) in datasets() {
            // More blocked than allowed countries make a drop default, and the reverse.
            for (allowed, fillers) in [(false, ["DE", "FR", "JP"]), (true, ["DE", "FR", "JP"])] {
                let mut rows = rows.clone();
                rows.extend(fillers.map(|code| (code, Vec::new(), Vec::new(), allowed)));
                let mut plans = vec![compiled(rows.clone(), logging)];
                // The exceptions of a drop default are what is allowed.
                rows.iter_mut().for_each(|row| row.3 |= row.0 == "US");
                plans.push(compiled(rows, logging));
                for plan in plans {
                    let default = plan.default_verdict();
                    let label = format!("{name}, {default:?}, {}", logging.identity());
                    defaults.insert(default);
                    let counts = plan.element_counts();
                    empty_sets += usize::from(counts.src4 == 0 && counts.src6 == 0);
                    near.insert((default, counts.near4 > 0));
                    assert_eq!(counts.full4 > 0, counts.near4 > 0, "{label}");
                    nft::apply(&programs, &render_full(&plan).unwrap()).unwrap();
                    let rendered = readings();
                    let kernel_counts = recorded_counts();
                    sh("nft delete table inet geoblock");
                    // Once into an empty kernel, once over the table before.
                    for round in ["absent", "present"] {
                        let batch = TableBatch::new(&plan).unwrap();
                        nft::replace(&programs, batch).unwrap();
                        let native = readings();
                        for (native, rendered) in native.iter().zip(&rendered) {
                            assert!(!native.is_empty());
                            if let Some(difference) = difference(native, rendered) {
                                panic!("{label}, table {round}: {difference}");
                            }
                        }
                        assert_eq!(recorded_counts(), kernel_counts, "{label}");
                    }
                }
            }
        }
    }
    assert_eq!(defaults.len(), 2, "both default verdicts were compared");
    assert!(empty_sets > 0, "a plan with empty sets was compared");
    let (accept, drop) = (Verdict::Accept, Verdict::Drop);
    let compared = [(accept, false), (drop, false), (drop, true)].into();
    assert_eq!(near, compared, "with and without near4");
}

#[test]
#[ignore = "kernel: run through tests/netns/kernel/run.sh"]
fn a_refused_replace_keeps_the_table_and_names_the_object() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    let plan = |logging| {
        let (_, rows) = datasets().remove(1);
        compiled(rows, logging)
    };
    let batch = || TableBatch::new(&plan(LogSettings::default())).unwrap();
    let no_drop_limit = LogSettings {
        drop_rate: None,
        ..LogSettings::default()
    };

    // A commit of another program between the encoding and the replace changes nothing.
    let encoded = batch();
    sh("nft add table ip ngbk_other\nnft delete table ip ngbk_other");
    nft::replace(&programs, encoded).unwrap();
    let before = readings();
    let generation = netlink::genid().unwrap();

    // A kernel that has no room for the new chain `early` next to the old one.
    let refuse = format!("source {}/tests/netns/lib.sh", repo().display());
    sh(&format!("{refuse}\nngbt_refuse_apply"));
    let other = TableBatch::new(&plan(no_drop_limit)).unwrap();
    match nft::replace(&programs, other).unwrap_err() {
        KernelError::Netlink { errno, context } => {
            assert_eq!(errno, 7, "E2BIG: {context}");
            assert!(context.ends_with("(chain early)"), "{context}");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_ne!(netlink::genid().unwrap(), generation, "the foreign commits");
    sh(&format!("{refuse}\nngbt_accept_apply"));
    assert_eq!(readings(), before);

    // An nft that does not run, or a program that is not nft: nothing is sent.
    let dir = PathBuf::from(format!("/tmp/ngbk-shims-{}", std::process::id()));
    let generation = netlink::genid().unwrap();
    for (name, body) in [("fails", "exit 1"), ("silent", "exit 0")] {
        let shim = dir.join(name);
        sh(&format!(
            "mkdir -p {dir}\nprintf '#!/bin/sh\\n{body}\\n' > {shim}\nchmod 0755 {shim}",
            dir = dir.display(),
            shim = shim.display()
        ));
        let map = BTreeMap::from([("GEOBLOCK_NFT".to_owned(), shim.display().to_string())]);
        let programs = Programs::from_map(&map).unwrap();
        nft::replace(&programs, batch()).unwrap_err();
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(netlink::genid().unwrap(), generation);

    // Without CAP_NET_ADMIN the kernel refuses the transaction as a whole.
    let output = Command::new("setpriv")
        .args(["--bounding-set", "-net_admin", "--inh-caps", "-net_admin"])
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "replace_without_the_capability"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && text.contains("1 passed"),
        "{text}"
    );
    assert_eq!(readings(), before);
}

/// Started by `a_refused_replace_keeps_the_table_and_names_the_object` without the capability.
#[test]
#[ignore = "kernel: run by another test of this suite"]
fn replace_without_the_capability() {
    if !enabled() {
        return;
    }
    let programs = Programs::from_map(&BTreeMap::new()).unwrap();
    let (_, rows) = datasets().remove(1);
    let batch = TableBatch::new(&compiled(rows, LogSettings::default())).unwrap();
    let refused = nft::replace(&programs, batch).unwrap_err();
    assert_eq!(
        refused.to_string(),
        "netlink replace of table inet geoblock (the transaction) failed: errno 1 \
         (Operation not permitted)"
    );
}
