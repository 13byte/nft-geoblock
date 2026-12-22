//! Contract: namespace scenario of the log daemon against the real kernel and the table this
//! tool applies: every packet the table logs comes out as one record with the verdict of its
//! rule and the country of its source (protected, allowed, static, blocked, outside the
//! dataset; both families); a new dataset's index is taken into use without a restart; the
//! files rotate; a second listener on the same group is refused; a drop-log rate bounds the
//! records of a burst to exactly 100 per address family, while the counters count every packet.
//! Inputs: the fake host + peer topology; a private state directory.
//! Must not: run outside a private namespace (`support::enabled`).

use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use geoblock_core::action::Verdict;
use geoblock_core::logline::LogRecord;
use geoblock_core::rate::LogRate;
use geoblock_ops::{ApplyMode, Ctx, OpsError, ReconcileOptions, counters, logd, reconcile};
use geoblock_state::oplog::OpEvent;
use geoblock_state::settings::LogRotation;
use geoblock_state::{Store, clock};

use crate::reconcile::DATASET_A;
use crate::support::{Env, HOST4, PORT, at, enabled, listen, reachable};

/// Reconcile under `ctx` and return the mode of the apply.
fn apply(env: &Env, ctx: &Ctx) -> ApplyMode {
    let mut log = env.oplog("reconcile");
    let report = reconcile(ctx, &mut log, ReconcileOptions::default(), clock::now()).unwrap();
    log.finish(true, None);
    report.apply.mode
}

/// The records of `path` whose source is `src`.
fn from(path: &Path, src: &str) -> Vec<Seen> {
    records(path).into_iter().filter(|r| r.src == src).collect()
}

/// Owned copies of the fields the scenario looks at.
#[derive(Debug)]
struct Seen {
    verdict: Verdict,
    cc: String,
    src: String,
    dport: Option<u16>,
    proto: Option<String>,
    flags: Vec<String>,
    iface: Option<String>,
}

fn records(path: &Path) -> Vec<Seen> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .map(|line| {
            let record: LogRecord<'_> = serde_json::from_str(line).unwrap();
            Seen {
                verdict: record.verdict,
                cc: record.cc.into_owned(),
                src: record.src.unwrap().into_owned(),
                dport: record.dport,
                proto: record.proto.map(std::borrow::Cow::into_owned),
                flags: record.flags.iter().map(|f| f.to_string()).collect(),
                iface: record.iface.map(std::borrow::Cow::into_owned),
            }
        })
        .collect()
}

fn events(env: &Env, step: &str) -> Vec<OpEvent> {
    let text = std::fs::read_to_string(&env.ctx.settings.ops_log_file).unwrap_or_default();
    text.lines()
        .filter_map(|line| serde_json::from_str::<OpEvent>(line).ok())
        .filter(|event| event.command == "logd" && event.step == step)
        .collect()
}

/// Ends the daemon when the scenario leaves its scope, also by a failed assertion (the scope
/// would otherwise wait for the daemon forever).
struct StopOnDrop<'a>(&'a AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Poll `condition` for up to five seconds.
fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Send `count` UDP datagrams from `src` (bound in the peer namespace) to a closed port of the
/// fake host.
fn send_datagrams(src: &str, count: u32) {
    let script = format!(
        "import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\ns.bind(('{src}',0))\nfor _ in range({count}):\n s.sendto(b'x',('{HOST4}',{PORT}))\n"
    );
    let status = Command::new("ip")
        .args(["netns", "exec", "peer", "python3", "-c", &script])
        .status()
        .unwrap();
    assert!(status.success(), "{src}");
}

/// The packets the IPv4 default chain (a drop) has (logged, dropped).
fn dropped4(ctx: &Ctx) -> (u64, u64) {
    let chains = counters(ctx).unwrap();
    let chain = chains.iter().find(|chain| chain.chain == "dflt4").unwrap();
    let [log, verdict] = chain.rules.as_slice() else {
        panic!("a log rule and a verdict rule: {chain:?}");
    };
    (log.packets, verdict.packets)
}

/// A drop-log rate: the table is replaced, and of a burst exactly the first 100 packets leave a
/// record while the counter of the drop rule counts them all. A daemon of its own with the
/// default rotation, so that every record stays in the live file.
fn a_drop_rate_bounds_a_burst(env: &Env, ctx: &Ctx) {
    const SENT: u32 = 250;
    let mut limited = ctx.clone();
    limited.settings.logging.drop_rate = LogRate::parse("1/day").ok();
    limited.settings.log_rotation = LogRotation::default();
    let limited = &limited;
    let drop = &limited.settings.drop_log_file;
    assert_eq!(apply(env, limited), ApplyMode::Full);
    let listening = || events(env, "listen").iter().filter(|e| e.ok).count();
    let before = listening();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let daemon = scope.spawn(|| logd(limited, &|| stop.load(Ordering::Relaxed)));
        let _stop = StopOnDrop(&stop);
        eventually("the listener", || listening() > before);

        send_datagrams("198.18.80.40", SENT);
        eventually("the burst at the drop rule", || {
            dropped4(limited).1 >= u64::from(SENT)
        });
        assert_eq!(dropped4(limited), (100, u64::from(SENT)));
        // The kernel hands the records over in order, so once a later one is written (IPv6
        // has a limit of its own) every record of the burst is.
        assert!(!reachable("2001:db8:40::10"));
        eventually("the IPv6 record", || {
            !from(drop, "2001:0db8:0040:0000:0000:0000:0000:0010").is_empty()
        });
        let burst = from(drop, "198.18.80.40");
        assert_eq!(burst.len(), 100);
        for record in burst {
            assert_eq!(record.verdict, Verdict::Drop, "{record:?}");
            assert_eq!(record.cc, "DE", "{record:?}");
            assert_eq!(record.proto.as_deref(), Some("UDP"), "{record:?}");
        }

        stop.store(true, Ordering::Relaxed);
        let report = daemon.join().unwrap().unwrap();
        assert_eq!(report.tally.lost, 0, "{report:?}");
    });
}

#[test]
#[ignore = "run through tests/netns/ops/run.sh"]
fn records_packets_with_their_country() {
    if !enabled() {
        return;
    }
    let env = Env::new("logd");
    let t0 = clock::now().unix();
    let first = env.publish(&DATASET_A, "a", at(t0));
    let mut store = Store::open(&env.ctx.settings).unwrap();
    store
        .apply(
            &[geoblock_state::Mutation::SetAllow(
                geoblock_core::country::CountryCode::from_canonical("JP").unwrap(),
            )],
            at(t0),
            None,
        )
        .unwrap();
    drop(store);
    // Files small enough for the scenario to rotate the access log, large enough for every
    // record it looks at before to stay in the live files (about 200 bytes each).
    let mut ctx = env.ctx.clone();
    ctx.settings.log_rotation = LogRotation {
        max_bytes: 6000,
        keep: 2,
    };
    let ctx = &ctx;
    assert_eq!(apply(&env, ctx), ApplyMode::Full);
    listen();
    let stop = AtomicBool::new(false);
    let access = &ctx.settings.access_log_file;
    let drop = &ctx.settings.drop_log_file;
    std::thread::scope(|scope| {
        let daemon = scope.spawn(|| logd(ctx, &|| stop.load(Ordering::Relaxed)));
        let _stop = StopOnDrop(&stop);
        eventually("the listener", || !events(&env, "listen").is_empty());

        // The group is taken: a second daemon is refused and the first keeps running.
        match logd(ctx, &|| true) {
            Err(OpsError::Kernel(error)) => {
                assert_eq!(error.code().as_str(), "netlink_error", "{error}");
            }
            other => panic!("a second listener must be refused: {other:?}"),
        }

        // (source, reachable, cc): protected, allowed, static; blocked, outside the dataset.
        let probes = [
            ("198.18.16.10", true, "KR"),
            ("2001:db8:10::10", true, "KR"),
            ("198.18.64.10", true, "JP"),
            ("10.9.9.9", true, "STATIC"),
            ("198.18.96.10", false, "CN"),
            ("2001:db8:50::10", false, "CN"),
            ("198.19.1.1", false, "UNKNOWN"),
        ];
        // As the records spell the IPv6 sources.
        let stored = |src: &str| match src {
            "2001:db8:10::10" => "2001:0db8:0010:0000:0000:0000:0000:0010".to_owned(),
            "2001:db8:50::10" => "2001:0db8:0050:0000:0000:0000:0000:0010".to_owned(),
            other => other.to_owned(),
        };
        for (src, open, _) in probes {
            assert_eq!(reachable(src), open, "{src}");
        }
        eventually("the records", || {
            probes.iter().all(|(src, open, _)| {
                !from(if *open { access } else { drop }, &stored(src)).is_empty()
            })
        });
        for (src, open, cc) in probes {
            let (own, other) = if open { (access, drop) } else { (drop, access) };
            let found = from(own, &stored(src));
            assert!(from(other, &stored(src)).is_empty(), "{src}");
            // One record per accepted connection; a dropped SYN may have been sent again.
            assert!(!open || found.len() == 1, "{src}: {found:?}");
            for record in found {
                let verdict = if open { Verdict::Accept } else { Verdict::Drop };
                assert_eq!(record.verdict, verdict, "{record:?}");
                assert_eq!(record.cc, cc, "{record:?}");
                assert_eq!(record.dport, Some(PORT), "{record:?}");
                assert_eq!(record.proto.as_deref(), Some("TCP"), "{record:?}");
                assert_eq!(record.flags, ["SYN"], "{record:?}");
                assert_eq!(record.iface.as_deref(), Some("ngbt0"), "{record:?}");
            }
        }

        // A new dataset: its index is in use about a second later, without a restart.
        let mut dataset_b = DATASET_A.to_vec();
        dataset_b.push(("FR", &["198.18.112.0/24", "2001:db8:70::/48"]));
        let second = env.publish(&dataset_b, "b", at(t0 + 1));
        assert_eq!(apply(&env, ctx), ApplyMode::Full);
        eventually("the new index", || events(&env, "index").len() == 2);
        let loaded: Vec<(String, String)> = events(&env, "index")
            .iter()
            .map(|event| {
                (
                    event.detail["dataset_sha256"].as_str().unwrap().to_owned(),
                    event.detail["origin"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        // Both read from the index file the publication left in the bundle.
        assert_eq!(
            loaded,
            [
                (first.as_str().to_owned(), "file".to_owned()),
                (second.as_str().to_owned(), "file".to_owned())
            ]
        );
        assert!(!reachable("198.18.112.10"));
        eventually("the record of the new country", || {
            from(drop, "198.18.112.10").iter().any(|r| r.cc == "FR")
        });

        // Enough accepted connections (one record each) to pass the size limit twice.
        for host in 20..100 {
            assert!(reachable(&format!("198.18.64.{host}")));
        }
        eventually("a rotation", || {
            access.with_added_extension("1").exists()
                && access.with_added_extension("2.gz").exists()
        });
        assert!(!access.with_added_extension("3.gz").exists());

        stop.store(true, Ordering::Relaxed);
        let report = daemon.join().unwrap().unwrap();
        assert_eq!(report.group, 4237);
        assert_eq!(report.tally.access, 84, "{report:?}");
        // Three probes and the source of the new country.
        assert!(report.tally.drop >= 4, "{report:?}");
        assert_eq!(
            (
                report.tally.lost,
                report.tally.overruns,
                report.tally.write_errors,
                report.tally.foreign,
                report.tally.unparsed
            ),
            (0, 0, 0, 0, 0),
            "{report:?}"
        );
        assert!(report.receive_buffer >= 8 << 20, "{report:?}");
    });
    a_drop_rate_bounds_a_burst(&env, ctx);
    assert!(events(&env, "lost").is_empty());
    let end = events(&env, "end");
    assert!(end.iter().any(|event| event.ok));
}
