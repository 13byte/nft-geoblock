//! Contract: helpers of the geoblock-ops namespace suite.
//! Inputs: `GEOBLOCK_NETNS_TESTS=1`, root, a private network namespace prepared by
//! `tests/netns/ops/scenario.sh` (fake host + peer namespace + foreign objects).
//! Outputs: per-test state directories under /tmp with shims (`nft` that logs every call and
//! runs the installed hook, a bash script, before a listing of the owned table and before
//! `nft --version` (which a full apply asks right before it sends its transaction), with its output
//! discarded and without being logged; `sshd` that prints fixed ports), a kernel that refuses
//! full applies, the count of full applies from the operation log, published datasets, TCP reachability probes from the peer namespace, a bounded poll, a private proc
//! directory (`<dir>/proc`, absent until a test writes live SSH sessions into it).
//! Invariants: nothing kernel-changing runs before `enabled()` proved a private namespace.
//! Must not: write outside /tmp; run in the host namespace.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::encode::{RawCountry, encode_dataset};
use geoblock_dataset::publish::{SourceInfo, publish};
use geoblock_kernel::netns;
use geoblock_ops::Ctx;
use geoblock_state::{OpLog, Store, WriterLock};

/// Fake host addresses (tests/netns/lib.sh).
pub const HOST4: &str = "198.18.0.1";
pub const HOST6: &str = "2001:db8:ffff::1";
pub const PORT: u16 = 47_100;

pub fn enabled() -> bool {
    if std::env::var("GEOBLOCK_NETNS_TESTS").as_deref() != Ok("1") {
        eprintln!("skipped: run through tests/netns/ops/run.sh");
        return false;
    }
    if netns::require_private().is_err() {
        eprintln!("refusing: host network namespace");
        std::process::exit(6);
    }
    true
}

pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Runs a bash snippet; panics on failure; returns stdout.
pub fn sh(script: &str) -> String {
    let output = Command::new("/bin/bash")
        .arg("-c")
        .arg(format!("set -euo pipefail\n{script}"))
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

pub struct Env {
    pub dir: PathBuf,
    pub ctx: Ctx,
    pub nft_log: PathBuf,
    /// Full applies counted by `take_applies` so far.
    counted: Cell<usize>,
    /// The real `nft`, for hook scripts (their commits are not logged).
    pub real_nft: String,
}

/// The hook script of the `nft` shim, in the directory of the test.
const HOOK: &str = "hook-on-list";

impl Env {
    pub fn new(name: &str) -> Env {
        let dir = PathBuf::from(format!(
            "/tmp/geoblock-ops-netns-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        let nft_log = dir.join("nft-calls.log");
        let real_nft = sh("command -v nft").trim().to_owned();
        let nft = dir.join("bin/nft");
        std::fs::write(
            &nft,
            format!(
                "#!/bin/bash\nprintf '%s\\n' \"$*\" >> {log}\nif [[ ( \"$*\" == *'list table inet geoblock'* || $1 == --version ) && -e {hook} ]]; then\n  bash {hook} </dev/null >/dev/null\nfi\nexec {real_nft} \"$@\"\n",
                log = nft_log.display(),
                hook = dir.join(HOOK).display(),
            ),
        )
        .unwrap();
        let sshd = dir.join("bin/sshd");
        std::fs::write(&sshd, "#!/bin/bash\nprintf 'port 22\\nport 2222\\n'\n").unwrap();
        sh(&format!("chmod 0755 {} {}", nft.display(), sshd.display()));
        let var = dir.join("var");
        let map = BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), var.display().to_string()),
            (
                "GEOBLOCK_LOG_DIR".to_owned(),
                var.join("logs").display().to_string(),
            ),
            ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD".to_owned(), "1".to_owned()),
            (
                "GEOBLOCK_PROC_DIR".to_owned(),
                dir.join("proc").display().to_string(),
            ),
            ("GEOBLOCK_NFT".to_owned(), nft.display().to_string()),
            ("GEOBLOCK_SSHD".to_owned(), sshd.display().to_string()),
        ]);
        let ctx = Ctx::from_map(&map).unwrap();
        Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
        Env {
            dir,
            ctx,
            nft_log,
            counted: Cell::new(0),
            real_nft,
        }
    }

    /// Runs `script` (bash) before every listing of the owned table and every full apply; one that removes `$0` runs
    /// once.
    pub fn hook(&self, script: &str) {
        std::fs::write(self.dir.join(HOOK), script).unwrap();
    }

    pub fn unhook(&self) {
        let _ = std::fs::remove_file(self.dir.join(HOOK));
    }

    pub fn oplog(&self, command: &str) -> OpLog {
        OpLog::start(&self.ctx.settings, command)
    }

    /// `nft` invocations through the shim since the last call.
    pub fn take_nft_calls(&self) -> Vec<String> {
        let text = std::fs::read_to_string(&self.nft_log).unwrap_or_default();
        let _ = std::fs::remove_file(&self.nft_log);
        text.lines().map(str::to_owned).collect()
    }

    /// Full applies tried (events `nft_apply` of the operation log) since the last call.
    pub fn take_applies(&self) -> usize {
        let text = std::fs::read_to_string(&self.ctx.settings.ops_log_file).unwrap_or_default();
        let total = text.matches("\"step\":\"nft_apply\"").count();
        total - self.counted.replace(total)
    }

    /// Makes the kernel refuse full applies, or accept them again (`tests/netns/lib.sh`).
    pub fn refuse_applies(&self, refuse: bool) {
        let action = if refuse { "refuse" } else { "accept" };
        sh(&format!(
            "source {}/tests/netns/lib.sh\nngbt_{action}_apply",
            repo().display()
        ));
    }

    /// Publish a dataset through `geoblock_dataset::publish` (takes and releases the writer lock).
    pub fn publish(&self, countries: &[(&str, &[&str])], tag: &str, now: UtcSecond) -> Sha256Hex {
        let raw: BTreeMap<String, RawCountry> = countries
            .iter()
            .map(|(code, nets)| {
                let (v6, v4): (Vec<&str>, Vec<&str>) = nets.iter().partition(|n| n.contains(':'));
                let to = |v: Vec<&str>| v.into_iter().map(str::to_owned).collect();
                (
                    (*code).to_owned(),
                    RawCountry {
                        v4: to(v4),
                        v6: to(v6),
                    },
                )
            })
            .collect();
        self.publish_raw(raw, tag, now)
    }

    pub fn publish_raw(
        &self,
        raw: BTreeMap<String, RawCountry>,
        tag: &str,
        now: UtcSecond,
    ) -> Sha256Hex {
        let encoded = encode_dataset(raw).unwrap();
        let settings = &self.ctx.settings;
        let mut store = Store::open(settings).unwrap();
        let lock = WriterLock::acquire(settings, Some(Duration::from_secs(5))).unwrap();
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
        publish(settings, &mut store, &lock, &encoded, &source, now)
            .unwrap()
            .dataset_sha256
    }
}

/// TCP listeners on the fake host's veth addresses; accepted connections are dropped.
pub fn listen() {
    for address in [format!("{HOST4}:{PORT}"), format!("[{HOST6}]:{PORT}")] {
        let listener = TcpListener::bind(&address).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                drop(stream);
            }
        });
    }
}

/// True when a TCP connection from `src` (bound in the peer namespace) reaches the fake host.
pub fn reachable(src: &str) -> bool {
    let (dst, family) = if src.contains(':') {
        (HOST6, "AF_INET6")
    } else {
        (HOST4, "AF_INET")
    };
    let script = format!(
        "import socket,sys\ns=socket.socket(socket.{family},socket.SOCK_STREAM)\ns.settimeout(1.0)\ns.bind(('{src}',0))\ntry:\n s.connect(('{dst}',{PORT}))\nexcept OSError:\n sys.exit(1)\n"
    );
    Command::new("ip")
        .args(["netns", "exec", "peer", "python3", "-c", &script])
        .status()
        .unwrap()
        .success()
}

/// Poll `condition` for up to five seconds.
pub fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn at(seconds: i64) -> UtcSecond {
    UtcSecond::from_unix(seconds).unwrap()
}
