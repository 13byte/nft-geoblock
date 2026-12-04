//! Contract: the country index file of a bundle (`datasets/<sha256>/country-index.bin`), which
//! the log daemon reads to name the source country of a logged packet.
//! Inputs: `Settings` paths; for `ensure_active_index` the caller holds the writer lock.
//! Outputs: `load_active_index`: the index of the active bundle and where it came from
//! (`File`, or `Built` from the ranges when the file is absent, damaged or of another dataset;
//! a built index is not written, so a reader needs no write access); `ensure_active_index`:
//! whether it wrote the file (it does when `load_active_index` would have had to build).
//! Invariants: the file is the bundle's third file, written 0600 through a hidden temporary
//! file and an atomic rename, after the bundle itself is complete, and removed with the
//! bundle; it never takes part in the bundle's identity (`validate_bundle` ignores it), so a
//! bundle published before 3.1, or one whose index is lost, stays valid; an index is used only
//! when its recorded dataset SHA-256 equals the name of the bundle directory.
//! Must not: change `country-ranges.json`, `dataset-meta.json` or the active pointer.

use std::fs;
use std::path::Path;

use geoblock_core::ccindex::CountryIndex;
use geoblock_state::Settings;
use serde::Serialize;

use crate::bundle::{active_dataset_sha, load_active_dataset};
use crate::error::DatasetError;
use crate::fsutil::{fsync_dir, hidden_sibling, parent_of, rename, write_synced};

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

/// The index stored at `path`, when it is intact and belongs to dataset `sha`.
fn read_index(path: &Path, sha: &geoblock_core::canon::Sha256Hex) -> Option<CountryIndex> {
    let bytes = fs::read(path).ok()?;
    CountryIndex::decode(&bytes).filter(|index| index.dataset_sha256() == sha)
}

/// The index of the active bundle (see the module contract).
///
/// # Errors
/// `DatasetMissing` without an active bundle; the bundle's own errors when the index has to
/// be built and the bundle does not validate.
pub fn load_active_index(settings: &Settings) -> Result<LoadedIndex, DatasetError> {
    let sha = active_dataset_sha(settings)?.ok_or(DatasetError::DatasetMissing)?;
    if let Some(index) = read_index(&settings.dataset_current.join(INDEX_FILE), &sha) {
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
    let bundle = fs::canonicalize(&settings.dataset_current)
        .map_err(|error| DatasetError::io("cannot resolve", &settings.dataset_current, error))?;
    write_index(&bundle, &loaded.index)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use geoblock_core::net::parse_addr;

    use super::{INDEX_FILE, IndexOrigin, ensure_active_index, load_active_index};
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
    fn without_an_active_bundle_there_is_no_index() {
        let fx = Fixture::new("index-none");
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
