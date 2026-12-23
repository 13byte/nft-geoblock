//! Contract: publication on a file system without free space or free inodes.
//! Inputs: `GEOBLOCK_DISK_FULL_TESTS=1` and a small private tmpfs as `TMPDIR`
//! (`tests/netns/ops/disk_full.sh`). Outputs: assertions on what a publication or an index
//! write that ran out of space leaves behind.
//! Invariants: every test is `#[ignore]`d and refuses to fill any file system larger than
//! 16 MiB or with more than 1024 inodes.
//! Must not: write outside `TMPDIR`.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::path::{Path, PathBuf};

use common::{Fixture, raw};
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{
    DatasetError, EncodedDataset, PublishOutcome, SourceInfo, Validators, encode_dataset,
    ensure_active_index_from, publish,
};
use geoblock_state::WriterLock;

const PAGE: u64 = 4096;

fn now() -> UtcSecond {
    UtcSecond::parse_iso_z("2026-12-02T03:00:00Z").expect("now")
}

/// KR and `count` single addresses of `code`.
fn dataset(code: &str, count: u32) -> EncodedDataset {
    let addresses: Vec<String> = (0..count)
        .map(|index| format!("{}/32", std::net::Ipv4Addr::from(0xC612_0000 + 2 * index)))
        .collect();
    let addresses: Vec<&str> = addresses.iter().map(String::as_str).collect();
    encode_dataset(raw(&[
        ("KR", &["203.0.113.0/24"], &["2001:db8:1::/48"]),
        (code, &addresses, &[]),
    ]))
    .expect("encode")
}

fn put(
    state: &mut Fixture,
    lock: &WriterLock,
    dataset: &EncodedDataset,
) -> Result<PublishOutcome, DatasetError> {
    let source = SourceInfo {
        source_url: "fixture".to_owned(),
        validators: Validators::default(),
        raw_sha256: dataset.sha256.clone(),
        compressed_sha256: None,
        last_check: String::new(),
    };
    publish(
        &state.settings,
        &mut state.store,
        lock,
        dataset,
        &source,
        now(),
    )
}

/// The private tmpfs; any other file system is refused.
fn tmpfs() -> rustix::fs::StatVfs {
    let stat = rustix::fs::statvfs(std::env::temp_dir()).expect("statvfs");
    assert!(
        std::env::var("GEOBLOCK_DISK_FULL_TESTS").as_deref() == Ok("1")
            && stat.f_blocks * stat.f_frsize <= 16 << 20
            && stat.f_files <= 1024,
        "run tests/netns/ops/disk_full.sh"
    );
    stat
}

fn available() -> u64 {
    let stat = tmpfs();
    stat.f_bavail * stat.f_frsize
}

/// Takes all space but `free` bytes; dropping the value gives it back.
struct Ballast(PathBuf);

impl Ballast {
    fn leaving(free: u64) -> Self {
        let path = std::env::temp_dir().join("ballast");
        let length = usize::try_from(available() - free).expect("size");
        std::fs::write(&path, vec![0; length]).expect("ballast");
        Self(path)
    }
}

impl Drop for Ballast {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Takes all inodes but `free`; dropping the value gives them back.
struct Crowd(PathBuf);

impl Crowd {
    fn leaving(free: u64) -> Self {
        let crowd = Self(std::env::temp_dir().join("crowd"));
        std::fs::create_dir(&crowd.0).expect("crowd");
        for index in free..tmpfs().f_ffree {
            std::fs::write(crowd.0.join(index.to_string()), "").expect("crowd");
        }
        assert_eq!(tmpfs().f_ffree, free);
        crowd
    }
}

impl Drop for Crowd {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf8")
        })
        .collect();
    names.sort();
    names
}

/// The pages of the two files every bundle has.
fn bundle_space(dataset: &EncodedDataset) -> u64 {
    (u64::try_from(dataset.json.len())
        .expect("size")
        .div_ceil(PAGE)
        + 1)
        * PAGE
}

/// "Never fails a publication" (`publish`): everything but the index fits.
#[test]
#[ignore = "needs a private tmpfs: tests/netns/ops/disk_full.sh"]
fn an_index_without_space_does_not_fail_the_publication() {
    let mut state = Fixture::new("index-space");
    let settings = state.settings.clone();
    let lock = state.lock.take().expect("lock");
    let (old, new) = (dataset("US", 100), dataset("JP", 20_000));
    put(&mut state, &lock, &old).expect("old");

    let _ballast = Ballast::leaving(bundle_space(&new) + 25 * PAGE);
    let outcome = put(&mut state, &lock, &new).expect("the index never fails a publication");
    assert_eq!(outcome.dataset_sha256, new.sha256);
    assert!(
        outcome
            .warnings
            .iter()
            .any(|text| text.contains("country index")),
        "{:?}",
        outcome.warnings
    );
    assert_eq!(
        names(&settings.dataset_current),
        ["country-ranges.json", "dataset-meta.json"],
        "no partial index is left"
    );
}

/// A publication that runs out of space gives back what it took: the host is not left with a
/// full disk and an unreferenced bundle.
#[test]
#[ignore = "needs a private tmpfs: tests/netns/ops/disk_full.sh"]
fn a_publication_without_space_is_rolled_back_and_removes_its_bundle() {
    let (old, new) = (dataset("US", 100), dataset("JP", 20_000));
    for prior in [true, false] {
        // Room for the bundle alone, then for the journal too, never for the catalog.
        for pages in [0, 1] {
            let mut state = Fixture::new("rollback-space");
            let settings = state.settings.clone();
            let lock = state.lock.take().expect("lock");
            std::fs::create_dir_all(&settings.datasets_dir).expect("datasets");
            if prior {
                put(&mut state, &lock, &old).expect("old");
            }
            let label = format!("prior={prior}, pages={pages}");
            let kept = (names(&state.dir), names(&settings.datasets_dir));
            let ballast = Ballast::leaving(bundle_space(&new) + pages * PAGE);
            let error = put(&mut state, &lock, &new).expect_err("no space");
            assert!(
                matches!(
                    error,
                    DatasetError::PublicationFailed {
                        rolled_back: true,
                        ..
                    }
                ),
                "{label}: {error}; free bytes: {}",
                available()
            );
            assert_eq!(
                (names(&state.dir), names(&settings.datasets_dir)),
                kept,
                "{label}"
            );
            drop(ballast);
            put(&mut state, &lock, &new).expect("with space again");
        }
    }
}

/// The same without inodes: a pointer that never moved needs no new link to be put back.
#[test]
#[ignore = "needs a private tmpfs: tests/netns/ops/disk_full.sh"]
fn a_publication_without_inodes_is_rolled_back_and_removes_its_bundle() {
    let (old, new) = (dataset("US", 100), dataset("JP", 200));
    let mut failures = Vec::new();
    for prior in [true, false] {
        // One inode each: the staging directory, its two files, the index, the journal, the
        // new pointer.
        for free in 0..6 {
            let mut state = Fixture::new("rollback-inodes");
            let settings = state.settings.clone();
            let lock = state.lock.take().expect("lock");
            std::fs::create_dir_all(&settings.datasets_dir).expect("datasets");
            if prior {
                put(&mut state, &lock, &old).expect("old");
            }
            let label = format!("prior={prior}, free={free}");
            let content = |state: &Fixture| {
                (
                    names(&state.dir),
                    names(&settings.datasets_dir),
                    std::fs::read_link(&settings.dataset_current).ok(),
                )
            };
            let kept = content(&state);
            let crowd = Crowd::leaving(free);
            let error = put(&mut state, &lock, &new).expect_err(&label);
            let rolled_back = matches!(
                error,
                DatasetError::PublicationFailed {
                    rolled_back: true,
                    ..
                }
            );
            if !rolled_back || content(&state) != kept || tmpfs().f_ffree != free {
                failures.push(format!("{label}: {error}"));
            }
            drop(crowd);
            put(&mut state, &lock, &new).expect("with inodes again");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The index an apply writes on the way ("best effort") takes no space when it fails.
#[test]
#[ignore = "needs a private tmpfs: tests/netns/ops/disk_full.sh"]
fn a_failed_index_write_gives_its_space_back() {
    let mut state = Fixture::new("index-leftover");
    let settings = state.settings.clone();
    let lock = state.lock.take().expect("lock");
    let new = dataset("JP", 20_000);
    put(&mut state, &lock, &new).expect("publish");
    let index = settings.dataset_current.join("country-index.bin");
    std::fs::remove_file(&index).expect("an index lost");

    let _ballast = Ballast::leaving(25 * PAGE);
    let error = ensure_active_index_from(&settings, &new.ranges).expect_err("no space");
    assert_eq!(error.code(), geoblock_dataset::error::Code::Io, "{error}");
    assert_eq!(
        available(),
        25 * PAGE,
        "left: {:?}",
        names(&settings.dataset_current)
    );
}
