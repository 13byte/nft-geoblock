//! Contract: shared unit-test fixtures: a private state directory under `/tmp` with settings, a
//! created store and a held writer lock; small datasets built from documentation ranges.
//! Inputs: a test name. Outputs: `Fixture` (removed on drop), `EncodedDataset`, `SourceInfo`.
//! Invariants: every fixture has its own directory; nothing outside `/tmp` is written.
//! Must not: touch the live state directory.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::KR;
use geoblock_core::time::UtcSecond;
use geoblock_state::{Settings, Store, WriterLock};

use crate::encode::{EncodedDataset, RawCountry, encode_dataset};
use crate::meta::Validators;
use crate::publish::SourceInfo;

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) struct Fixture {
    pub(crate) dir: PathBuf,
    pub(crate) settings: Settings,
    pub(crate) store: Store,
    pub(crate) lock: WriterLock,
}

impl Fixture {
    pub(crate) fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "geoblock-dataset-unit-{}-{}-{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let mut settings = Settings::for_var_dir(&dir).expect("settings");
        settings.sanity.entry(KR).or_default().min_ipv4_ranges = Some(1);
        Store::create_or_migrate(&settings.db_path, false).expect("create db");
        let store = Store::open(&settings).expect("open db");
        let lock = WriterLock::acquire(&settings, Some(Duration::ZERO)).expect("lock");
        Self {
            dir,
            settings,
            store,
            lock,
        }
    }

    /// Reopen the store (a fresh connection, as after a crash).
    pub(crate) fn reopen(&mut self) {
        self.store = Store::open(&self.settings).expect("reopen db");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `(code, IPv4 CIDRs, IPv6 CIDRs)` rows as the encoder's input.
pub(crate) fn raw(entries: &[(&str, &[&str], &[&str])]) -> BTreeMap<String, RawCountry> {
    let owned = |list: &[&str]| list.iter().map(|text| (*text).to_owned()).collect();
    entries
        .iter()
        .map(|(code, v4, v6)| {
            (
                (*code).to_owned(),
                RawCountry {
                    v4: owned(v4),
                    v6: owned(v6),
                },
            )
        })
        .collect()
}

pub(crate) fn encoded(entries: &[(&str, &[&str], &[&str])]) -> EncodedDataset {
    encode_dataset(raw(entries)).expect("encode")
}

/// Dataset A: KR only.
pub(crate) fn dataset_a() -> EncodedDataset {
    encoded(&[("KR", &["203.0.113.0/24"], &["2001:db8:1::/48"])])
}

/// Dataset B: KR and US.
pub(crate) fn dataset_b() -> EncodedDataset {
    encoded(&[
        ("KR", &["203.0.113.0/24"], &["2001:db8:1::/48"]),
        ("US", &["198.51.100.0/24"], &["2001:db8:2::/48"]),
    ])
}

/// Dataset C: KR, US and JP.
pub(crate) fn dataset_c() -> EncodedDataset {
    encoded(&[
        ("JP", &["192.0.2.0/24"], &[]),
        ("KR", &["203.0.113.0/24"], &["2001:db8:1::/48"]),
        ("US", &["198.51.100.0/24"], &["2001:db8:2::/48"]),
    ])
}

pub(crate) fn source(tag: &str) -> SourceInfo {
    SourceInfo {
        source_url: format!("fixture-{tag}"),
        validators: Validators {
            etag: Some(format!("\"{tag}\"")),
            ..Validators::default()
        },
        raw_sha256: Sha256Hex::parse(&"a".repeat(64)).expect("sha"),
        compressed_sha256: None,
        last_check: format!("{tag}|1"),
    }
}

pub(crate) fn now() -> UtcSecond {
    UtcSecond::from_unix(1_785_000_000).expect("instant")
}
