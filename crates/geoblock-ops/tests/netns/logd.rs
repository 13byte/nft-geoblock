//! Contract: namespace scenario of the log daemon against the real kernel: packets logged by
//! `log group N` rules come out as records with the verdict of their rule and the country of
//! their source, a new dataset's index is taken into use, the files rotate, and a second
//! listener on the same group is refused.
//! Inputs: the fake host + peer topology; a private state directory.
//! Must not: run outside a private namespace (`support::enabled`).

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use geoblock_core::action::Verdict;
use geoblock_core::logline::LogRecord;
use geoblock_ops::{LogdOptions, OpsError, Rotation, logd};
use geoblock_state::oplog::OpEvent;

use crate::support::{Env, PORT, at, enabled, listen, reachable, sh};

const GROUP: u16 = 4237;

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

#[test]
#[ignore = "run through tests/netns/ops/run.sh"]
fn records_packets_with_their_country() {
    if !enabled() {
        return;
    }
    let env = Env::new("logd");
    let first = env.publish(
        &[
            ("KR", &["203.0.113.0/24", "2001:db8:1::/48"]),
            ("US", &["198.51.100.0/24", "2001:db8:2::/48"]),
        ],
        "one",
        at(1_785_000_000),
    );
    sh(&format!(
        "nft -f - <<'NFT'\n\
         table inet logd_scenario {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy accept;\n\
         \t\tct state established,related accept\n\
         \t\ttcp dport != {PORT} accept\n\
         \t\tip saddr 203.0.113.0/24 log prefix \"GEOBLOCK-ACCEPT\" group {GROUP} accept\n\
         \t\tlog prefix \"GEOBLOCK-DROP\" group {GROUP} drop\n\
         \t}}\n\
         }}\n\
         NFT"
    ));
    listen();
    let options = LogdOptions {
        group: GROUP,
        rotation: Rotation {
            max_bytes: 700,
            keep: 2,
            compress: true,
        },
    };
    let stop = AtomicBool::new(false);
    let access = &env.ctx.settings.access_log_file;
    let drop = &env.ctx.settings.drop_log_file;
    std::thread::scope(|scope| {
        let daemon = scope.spawn(|| logd(&env.ctx, &options, &|| stop.load(Ordering::Relaxed)));
        let _stop = StopOnDrop(&stop);
        eventually("the listener", || !events(&env, "listen").is_empty());

        // The group is taken: a second daemon is refused and the first keeps running.
        match logd(&env.ctx, &options, &|| true) {
            Err(OpsError::Kernel(error)) => {
                assert_eq!(error.code().as_str(), "netlink_error", "{error}");
            }
            other => panic!("a second listener must be refused: {other:?}"),
        }

        assert!(reachable("203.0.113.9"));
        assert!(!reachable("198.51.100.7"));
        assert!(!reachable("192.0.2.200"));
        assert!(!reachable("2001:db8:2::5"));
        eventually("the records", || {
            let dropped = records(drop);
            records(access).len() == 1
                && [
                    "198.51.100.7",
                    "192.0.2.200",
                    "2001:0db8:0002:0000:0000:0000:0000:0005",
                ]
                .iter()
                .all(|src| dropped.iter().any(|r| r.src == *src))
        });
        let accepted = records(access);
        assert_eq!(accepted[0].verdict, Verdict::Accept);
        assert_eq!(
            (accepted[0].cc.as_str(), accepted[0].src.as_str()),
            ("KR", "203.0.113.9")
        );
        assert_eq!(accepted[0].dport, Some(PORT));
        assert_eq!(accepted[0].proto.as_deref(), Some("TCP"));
        assert_eq!(accepted[0].flags, ["SYN"]);
        assert_eq!(accepted[0].iface.as_deref(), Some("ngbt0"));
        for record in records(drop) {
            assert_eq!(record.verdict, Verdict::Drop);
            let want = match record.src.as_str() {
                "198.51.100.7" | "2001:0db8:0002:0000:0000:0000:0000:0005" => "US",
                _ => "UNKNOWN",
            };
            assert_eq!(record.cc, want, "{record:?}");
            assert_eq!(record.flags, ["SYN"]);
        }

        // A new dataset: its index is in use about a second later, without a restart.
        let second = env.publish(
            &[
                ("JP", &["192.0.2.0/24"]),
                ("KR", &["203.0.113.0/24", "2001:db8:1::/48"]),
                ("US", &["198.51.100.0/24", "2001:db8:2::/48"]),
            ],
            "two",
            at(1_785_000_100),
        );
        eventually("the new index", || events(&env, "index").len() == 2);
        let loaded: Vec<String> = events(&env, "index")
            .iter()
            .map(|event| event.detail["dataset_sha256"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(loaded, [first.as_str(), second.as_str()]);
        assert!(!reachable("192.0.2.201"));
        eventually("the record of the new country", || {
            records(drop)
                .iter()
                .any(|r| r.src == "192.0.2.201" && r.cc == "JP")
        });

        // Enough records to pass the size limit several times.
        for host in 10..22 {
            assert!(!reachable(&format!("198.51.100.{host}")));
        }
        eventually("a rotation", || {
            drop.with_added_extension("1").exists() && drop.with_added_extension("2.gz").exists()
        });

        stop.store(true, Ordering::Relaxed);
        let report = daemon.join().unwrap().unwrap();
        assert_eq!(report.group, GROUP);
        assert_eq!(report.tally.access, 1);
        assert!(report.tally.drop >= 16, "{report:?}");
        assert_eq!(
            (
                report.tally.lost,
                report.tally.overruns,
                report.tally.write_errors
            ),
            (0, 0, 0),
            "{report:?}"
        );
        assert!(report.receive_buffer >= 8 << 20, "{report:?}");
    });
    assert!(events(&env, "lost").is_empty());
    let end = events(&env, "end");
    assert!(end.iter().any(|event| event.ok));
}
