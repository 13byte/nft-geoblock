//! Contract: the country index file of a bundle (`datasets/<sha256>/country-index.bin`), which
//! the log daemon reads to name the source country of a logged packet and a full apply to
//! compile the table.
//! Inputs: `Settings` paths; for `ensure_active_index` the caller holds the writer lock.
//! Outputs: `open_active_index`: the index file of the active bundle, checked and held open with
//! its addresses still on disk (`None` when there is no intact file of this format for this
//! dataset, or when the active pointer is not a link to a bundle directory below
//! `datasets_dir`, which `validate_bundle` refuses too); it never reads the ranges, so it says
//! nothing about them; `load_active_index`: the index of the active bundle in memory and where
//! it came from (`File`, or `Built` from the ranges when the file is absent, damaged or of another dataset;
//! a built index is not written, so a reader needs no write access); `ensure_active_index`
//! and `ensure_active_index_from` (for a caller that already holds the active ranges):
//! whether the file had to be written (it is when `load_active_index` would have had to
//! build).
//! Invariants: the file is the bundle's third file, written 0600 through a hidden temporary
//! file and an atomic rename, after the bundle itself is complete (a publication writes it
//! before the active pointer moves to the bundle, so a reader that follows the pointer finds
//! it), and removed with the bundle; since the file is only ever replaced by a rename, an open
//! one keeps the bytes that were checked; it never takes part in the bundle's identity (`validate_bundle` ignores it), so a
//! bundle published without one, or one whose index is lost, stays valid; an index is used only
//! when its recorded dataset SHA-256 equals the name of the bundle directory.
//! Must not: change `country-ranges.json`, `dataset-meta.json` or the active pointer.

use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::Path;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::ccindex::{CountryIndex, IndexBytes, IndexFile};
use geoblock_core::dataset::DatasetRanges;
use geoblock_state::Settings;
use serde::Serialize;

use crate::bundle::{active_dataset_sha, load_active_dataset};
use crate::error::DatasetError;
use crate::fsutil::{fsync_dir, hidden_sibling, is_symlink, parent_of, rename, write_synced};

/// File name of the index inside a bundle directory.
pub const INDEX_FILE: &str = "country-index.bin";

/// Where a loaded index came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IndexOrigin {
    /// Read from the bundle's index file.
    File,
    /// Built from the bundle's ranges (no usable index file).
    Built,
}

/// The index of the active bundle.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LoadedIndex {
    pub index: CountryIndex,
    pub origin: IndexOrigin,
}

/// An index file held open.
#[derive(Debug)]
pub struct IndexHandle {
    file: File,
    size: usize,
}

impl IndexBytes for IndexHandle {
    fn size(&self) -> usize {
        self.size
    }

    fn read_at(&self, at: usize, out: &mut [u8]) -> Option<()> {
        self.file.read_exact_at(out, u64::try_from(at).ok()?).ok()
    }
}

/// The index file at `path`, when it is intact and belongs to dataset `sha`.
fn open_index(path: &Path, sha: &Sha256Hex) -> Option<IndexFile<IndexHandle>> {
    let file = File::open(path).ok()?;
    let size = usize::try_from(file.metadata().ok()?.len()).ok()?;
    IndexFile::open(IndexHandle { file, size }).filter(|index| index.dataset_sha256() == sha)
}

/// The index file of the active bundle (see the module contract).
#[must_use]
pub fn open_active_index(settings: &Settings) -> Option<IndexFile<IndexHandle>> {
    let sha = active_dataset_sha(settings).ok()??;
    let bundle = active_bundle(settings).ok()?;
    let datasets = fs::canonicalize(&settings.datasets_dir).ok()?;
    if !is_symlink(&settings.dataset_current) || bundle.parent() != Some(datasets.as_path()) {
        return None;
    }
    open_index(&bundle.join(INDEX_FILE), &sha)
}

/// The index of the active bundle (see the module contract).
///
/// # Errors
/// `DatasetMissing` without an active bundle; the bundle's own errors when the index has to
/// be built and the bundle does not validate.
pub fn load_active_index(settings: &Settings) -> Result<LoadedIndex, DatasetError> {
    let sha = active_dataset_sha(settings)?.ok_or(DatasetError::DatasetMissing)?;
    let file = open_index(&settings.dataset_current.join(INDEX_FILE), &sha);
    if let Some(index) = file.and_then(IndexFile::load) {
        return Ok(LoadedIndex {
            index,
            origin: IndexOrigin::File,
        });
    }
    Ok(LoadedIndex {
        index: CountryIndex::build(&load_active_dataset(settings)?),
        origin: IndexOrigin::Built,
    })
}

/// Write `index` as the index file of the bundle directory `bundle`.
pub(crate) fn write_index(bundle: &Path, index: &CountryIndex) -> Result<(), DatasetError> {
    let path = bundle.join(INDEX_FILE);
    let temporary = hidden_sibling(&path, ".tmp");
    write_synced(&temporary, &index.encode())?;
    rename(&temporary, &path)?;
    fsync_dir(parent_of(&path))
}

fn active_bundle(settings: &Settings) -> Result<std::path::PathBuf, DatasetError> {
    fs::canonicalize(&settings.dataset_current)
        .map_err(|error| DatasetError::io("cannot resolve", &settings.dataset_current, error))
}

/// Make sure the active bundle has a usable index file; true when one was written.
///
/// # Errors
/// `DatasetMissing` without an active bundle; the bundle's validation errors; `Io` when the
/// file cannot be written.
pub fn ensure_active_index(settings: &Settings) -> Result<bool, DatasetError> {
    let loaded = load_active_index(settings)?;
    if loaded.origin == IndexOrigin::File {
        return Ok(false);
    }
    write_index(&active_bundle(settings)?, &loaded.index)?;
    Ok(true)
}

/// Make sure the bundle directory `bundle`, which holds `dataset`, has its index file; true
/// when it had to be written.
pub(crate) fn ensure_index(bundle: &Path, dataset: &DatasetRanges) -> Result<bool, DatasetError> {
    if open_index(&bundle.join(INDEX_FILE), &dataset.sha256).is_some() {
        return Ok(false);
    }
    write_index(bundle, &CountryIndex::build(dataset))?;
    Ok(true)
}

/// `ensure_active_index` for a caller that holds `dataset`, the validated ranges of the
/// active bundle (they are not read again).
///
/// # Errors
/// `DatasetMissing` without an active bundle; `InvalidBundle` when `dataset` is not the
/// active one; `Io` when the file cannot be written.
pub fn ensure_active_index_from(
    settings: &Settings,
    dataset: &DatasetRanges,
) -> Result<bool, DatasetError> {
    let sha = active_dataset_sha(settings)?.ok_or(DatasetError::DatasetMissing)?;
    if sha != dataset.sha256 {
        return Err(DatasetError::invalid(
            "the ranges are not those of the active dataset",
        ));
    }
    ensure_index(&active_bundle(settings)?, dataset)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use geoblock_core::ccindex::{CountryIndex, IndexFile};
    use geoblock_core::net::parse_addr;
    use geoblock_state::Settings;
    use sha2::{Digest, Sha256};

    use super::{
        INDEX_FILE, IndexOrigin, ensure_active_index, ensure_active_index_from, load_active_index,
        open_active_index,
    };
    use crate::bundle::{RANGES_FILE, load_active_dataset};
    use crate::error::DatasetError;
    use crate::publish::publish;
    use crate::testutil::{Fixture, dataset_b, now, source};

    /// A fixture whose active bundle (KR and US) has no index file.
    fn published(name: &str) -> Fixture {
        let mut fx = Fixture::new(name);
        publish(
            &fx.settings,
            &mut fx.store,
            &fx.lock,
            &dataset_b(),
            &source("b"),
            now(),
        )
        .expect("publish");
        let _ = fs::remove_file(fx.settings.dataset_current.join(INDEX_FILE));
        fx
    }

    /// The index of the active bundle, from its file only.
    fn read_active_index(settings: &Settings) -> Option<CountryIndex> {
        open_active_index(settings).and_then(IndexFile::load)
    }

    #[test]
    fn a_publication_leaves_the_index_in_the_bundle() {
        let mut fx = Fixture::new("index-publish");
        let outcome = publish(
            &fx.settings,
            &mut fx.store,
            &fx.lock,
            &dataset_b(),
            &source("b"),
            now(),
        )
        .expect("publish");
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        let loaded = load_active_index(&fx.settings).unwrap();
        assert_eq!(loaded.origin, IndexOrigin::File);
        assert_eq!(loaded.index.dataset_sha256(), &outcome.dataset_sha256);
        assert!(!ensure_active_index(&fx.settings).unwrap());
    }

    #[test]
    fn the_index_is_built_until_it_is_written_then_read_from_the_file() {
        let fx = published("index-write");
        let settings = &fx.settings;
        let built = load_active_index(settings).unwrap();
        assert_eq!(built.origin, IndexOrigin::Built);
        assert!(!settings.dataset_current.join(INDEX_FILE).exists());

        assert!(ensure_active_index(settings).unwrap());
        assert!(!ensure_active_index(settings).unwrap());
        let read = load_active_index(settings).unwrap();
        assert_eq!(read.origin, IndexOrigin::File);
        assert_eq!(read.index, built.index);
        assert_eq!(read.index.token(parse_addr("203.0.113.9").unwrap()), "KR");
        assert_eq!(read.index.token(parse_addr("2001:db8:2::1").unwrap()), "US");
        assert_eq!(
            read.index.token(parse_addr("192.0.2.1").unwrap()),
            "UNKNOWN"
        );
        // Only the index file was added to the bundle directory.
        let mut names: Vec<String> = fs::read_dir(&settings.dataset_current)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "country-index.bin",
                "country-ranges.json",
                "dataset-meta.json"
            ]
        );
    }

    #[test]
    fn a_damaged_or_empty_index_file_is_rebuilt() {
        let fx = published("index-damage");
        let settings = &fx.settings;
        assert!(ensure_active_index(settings).unwrap());
        let path = settings.dataset_current.join(INDEX_FILE);
        let good = fs::read(&path).unwrap();

        let mut damaged = good.clone();
        damaged[40] ^= 0xff;
        fs::write(&path, &damaged).unwrap();
        assert_eq!(
            load_active_index(settings).unwrap().origin,
            IndexOrigin::Built
        );
        assert!(ensure_active_index(settings).unwrap());
        assert_eq!(fs::read(&path).unwrap(), good);

        fs::write(&path, b"").unwrap();
        assert_eq!(
            load_active_index(settings).unwrap().origin,
            IndexOrigin::Built
        );
    }

    #[test]
    fn reading_the_index_file_never_needs_the_ranges() {
        let fx = published("index-read");
        let settings = &fx.settings;
        let path = settings.dataset_current.join(INDEX_FILE);
        assert_eq!(read_active_index(settings), None, "no file");
        assert!(ensure_active_index(settings).unwrap());
        let index = load_active_index(settings).unwrap().index;

        // The ranges are gone: only the file is read.
        let ranges = settings.dataset_current.join(RANGES_FILE);
        let text = fs::read(&ranges).unwrap();
        fs::remove_file(&ranges).unwrap();
        assert_eq!(read_active_index(settings), Some(index.clone()));
        fs::write(&ranges, &text).unwrap();

        // A damaged file and a file of another dataset are no index, and nothing is written.
        let good = fs::read(&path).unwrap();
        let mut damaged = good.clone();
        damaged[80] ^= 0xff;
        let mut other = load_active_dataset(settings).unwrap();
        other.sha256 = geoblock_core::canon::Sha256Hex::parse(&"e".repeat(64)).unwrap();
        let foreign = geoblock_core::ccindex::CountryIndex::build(&other).encode();
        for bytes in [damaged, foreign] {
            fs::write(&path, &bytes).unwrap();
            assert_eq!(read_active_index(settings), None);
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::write(&path, &good).unwrap();
        assert_eq!(read_active_index(settings), Some(index));

        // A pointer to a copy of the bundle outside the datasets directory.
        let bundle = fs::canonicalize(&settings.dataset_current).unwrap();
        let outside = fx.dir.join("elsewhere").join(bundle.file_name().unwrap());
        fs::create_dir_all(&outside).unwrap();
        for name in [INDEX_FILE, RANGES_FILE, "dataset-meta.json"] {
            fs::copy(bundle.join(name), outside.join(name)).unwrap();
        }
        fs::remove_file(&settings.dataset_current).unwrap();
        std::os::unix::fs::symlink(&outside, &settings.dataset_current).unwrap();
        assert_eq!(read_active_index(settings), None);
        assert!(load_active_dataset(settings).is_err());
    }

    #[test]
    fn an_index_file_of_an_older_release_for_the_same_dataset_is_rebuilt() {
        // 4.1.0 wrote `NGBCIDX1` files in which Cloudflare's ranges are `STATIC`, 4.2.0 wrote
        // `NGBCIDX2` files without the disjoint byte after the dataset SHA-256; after an
        // upgrade the bundle (same dataset) still holds one, intact and of the right dataset.
        let fx = published("index-old-format");
        let settings = &fx.settings;
        assert!(ensure_active_index(settings).unwrap());
        let path = settings.dataset_current.join(INDEX_FILE);
        let current = fs::read(&path).unwrap();
        for magic in [b"NGBCIDX1", b"NGBCIDX2"] {
            let mut old = current[..current.len() - 32].to_vec();
            old[..8].copy_from_slice(magic);
            old.remove(8 + 64);
            let digest = Sha256::digest(&old);
            old.extend_from_slice(&digest);
            fs::write(&path, &old).unwrap();

            assert_eq!(read_active_index(settings), None);
            assert_eq!(
                load_active_index(settings).unwrap().origin,
                IndexOrigin::Built
            );
            assert!(ensure_active_index(settings).unwrap());
            assert_eq!(fs::read(&path).unwrap(), current);
            assert_eq!(
                load_active_index(settings).unwrap().origin,
                IndexOrigin::File
            );
        }
    }

    #[test]
    fn a_caller_that_holds_the_ranges_writes_the_same_file() {
        let fx = published("index-from");
        let settings = &fx.settings;
        let dataset = load_active_dataset(settings).unwrap();
        assert!(ensure_active_index_from(settings, &dataset).unwrap());
        assert!(!ensure_active_index_from(settings, &dataset).unwrap());
        assert!(!ensure_active_index(settings).unwrap());
        assert_eq!(
            load_active_index(settings).unwrap().origin,
            IndexOrigin::File
        );
        // Ranges of another dataset are refused, and nothing is written for them.
        let mut other = dataset.clone();
        other.sha256 = geoblock_core::canon::Sha256Hex::parse(&"e".repeat(64)).unwrap();
        fs::remove_file(settings.dataset_current.join(INDEX_FILE)).unwrap();
        assert!(matches!(
            ensure_active_index_from(settings, &other),
            Err(DatasetError::InvalidBundle(_))
        ));
        assert!(!settings.dataset_current.join(INDEX_FILE).exists());
    }

    #[test]
    fn without_an_active_bundle_there_is_no_index() {
        let fx = Fixture::new("index-none");
        assert_eq!(read_active_index(&fx.settings), None);
        assert!(matches!(
            load_active_index(&fx.settings),
            Err(DatasetError::DatasetMissing)
        ));
        assert!(matches!(
            ensure_active_index(&fx.settings),
            Err(DatasetError::DatasetMissing)
        ));
    }
}
