//! Contract: shared helpers of the `geoblock-dataset` integration tests: private state directories
//! under `/tmp` with settings, store and (unless `unlocked`) the writer lock, vector loading, the
//! encoder input builder.
//! Inputs: a test name. Outputs: `Fixture` (removed on drop), parsed vector files.
//! Invariants: nothing outside `/tmp` is written; every `Fixture` has its own directory.
//! Must not: touch the live state directory.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use geoblock_core::country::KR;
use geoblock_dataset::RawCountry;
use geoblock_state::{Settings, Store, WriterLock};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct Fixture {
    pub dir: PathBuf,
    pub settings: Settings,
    pub store: Store,
    pub lock: Option<WriterLock>,
}

impl Fixture {
    /// A state directory whose writer lock this test holds.
    pub fn new(name: &str) -> Self {
        let mut state = Self::unlocked(name);
        state.lock =
            Some(WriterLock::acquire(&state.settings, Some(Duration::ZERO)).expect("lock"));
        state
    }

    /// A state directory whose lock file exists but is not held.
    pub fn unlocked(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "geoblock-dataset-it-{}-{}-{name}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("state dir");
        let mut settings = Settings::for_var_dir(&dir).expect("settings");
        settings.sanity.entry(KR).or_default().min_ipv4_ranges = Some(1);
        Store::create_or_migrate(&settings.db_path, false).expect("create db");
        let store = Store::open(&settings).expect("open db");
        drop(WriterLock::acquire(&settings, Some(Duration::ZERO)).expect("lock"));
        Self {
            dir,
            settings,
            store,
            lock: None,
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("vectors")
}

pub fn load_vector(name: &str) -> serde_json::Value {
    let path = vectors_dir().join(name);
    let bytes = std::fs::read(&path).expect("vector file");
    serde_json::from_slice(&bytes).expect("vector json")
}

/// `(code, IPv4 CIDRs, IPv6 CIDRs)` rows as the encoder's input.
pub fn raw(entries: &[(&str, &[&str], &[&str])]) -> BTreeMap<String, RawCountry> {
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

/// Oracle `_families` of a vector's `{code: [cidr, ...]}` input: split by `:`.
pub fn families(input: &serde_json::Value) -> BTreeMap<String, RawCountry> {
    let split: Vec<(&str, Vec<&str>, Vec<&str>)> = input
        .as_object()
        .expect("input map")
        .iter()
        .map(|(code, networks)| {
            let (v6, v4) = networks
                .as_array()
                .expect("list")
                .iter()
                .map(|network| network.as_str().expect("string"))
                .partition(|text| text.contains(':'));
            (code.as_str(), v4, v6)
        })
        .collect();
    let rows: Vec<(&str, &[&str], &[&str])> = split
        .iter()
        .map(|(code, v4, v6)| (*code, v4.as_slice(), v6.as_slice()))
        .collect();
    raw(&rows)
}
