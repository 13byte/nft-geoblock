//! Contract: shared setup of the `geoblock-ops` integration tests: private temporary
//! directories removed on drop, stand-in programs, and a state directory with a database and
//! published fixture datasets.
//! Inputs: a directory name per test, fixture countries (code, one IPv4 and one IPv6 range).
//! Outputs: `TempDir`, `Ctx` values whose every path lies below the temporary directory.
//! Invariants: nothing outside the temporary directory is written; the state's `sshd` is
//! `/bin/false` and its proc directory is private, so no session of the machine running the
//! tests is ever seen.
//! Must not: run a kernel-changing program or touch the live state directory.
#![allow(dead_code, reason = "each test crate uses a different subset")]
#![allow(
    clippy::unwrap_used,
    reason = "the setup helpers fail the test on any error"
)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{RawCountry, SourceInfo, Validators, encode_dataset, publish};
use geoblock_ops::Ctx;
use geoblock_state::{Store, WriterLock};

/// `geoblock-ops-<name>-<pid>` under the system temporary directory, created empty and removed
/// on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let dir =
            Self(std::env::temp_dir().join(format!("geoblock-ops-{name}-{}", std::process::id())));
        let _ = std::fs::remove_dir_all(&dir.0);
        std::fs::create_dir_all(&dir.0).unwrap();
        dir
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The fixed clock of the tests.
pub fn now() -> UtcSecond {
    UtcSecond::from_unix(1_800_000_000).unwrap()
}

/// Write an executable shell script `body` to `path`.
pub fn write_program(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A context for the state directory `var` (logs in `var/logs`, live sessions read from
/// `proc_dir`, `nft` as given, `sshd` `/bin/false`, a `KR` sanity threshold of one range for
/// the fixture datasets) and `extra` variables on top, with its database created.
pub fn state_ctx(var: &Path, proc_dir: &Path, nft: &Path, extra: &[(&str, &str)]) -> Ctx {
    let mut env = BTreeMap::from([
        ("GEOBLOCK_VAR_DIR".to_owned(), var.display().to_string()),
        (
            "GEOBLOCK_LOG_DIR".to_owned(),
            var.join("logs").display().to_string(),
        ),
        ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD".to_owned(), "1".to_owned()),
        (
            "GEOBLOCK_PROC_DIR".to_owned(),
            proc_dir.display().to_string(),
        ),
        ("GEOBLOCK_NFT".to_owned(), nft.display().to_string()),
        ("GEOBLOCK_SSHD".to_owned(), "/bin/false".to_owned()),
    ]);
    for (name, value) in extra {
        env.insert((*name).to_owned(), (*value).to_owned());
    }
    let ctx = Ctx::from_map(&env).unwrap();
    Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
    ctx
}

/// Publish a dataset of `countries` (code, IPv4 range, IPv6 range) under the writer lock, as
/// fetched from `source_url` with the entity tag `etag`.
pub fn publish_dataset(
    ctx: &Ctx,
    countries: &[(&str, &str, &str)],
    source_url: &str,
    etag: &str,
    now: UtcSecond,
) {
    let raw: BTreeMap<String, RawCountry> = countries
        .iter()
        .map(|(code, v4, v6)| {
            let ranges = RawCountry {
                v4: vec![(*v4).to_owned()],
                v6: vec![(*v6).to_owned()],
            };
            ((*code).to_owned(), ranges)
        })
        .collect();
    let encoded = encode_dataset(raw).unwrap();
    let mut store = Store::open(&ctx.settings).unwrap();
    let lock = WriterLock::acquire(&ctx.settings, Some(Duration::from_secs(5))).unwrap();
    let source = SourceInfo {
        source_url: source_url.to_owned(),
        validators: Validators {
            etag: Some(format!("\"{etag}\"")),
            ..Default::default()
        },
        raw_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
        compressed_sha256: None,
        last_check: String::new(),
    };
    publish(&ctx.settings, &mut store, &lock, &encoded, &source, now).unwrap();
}
