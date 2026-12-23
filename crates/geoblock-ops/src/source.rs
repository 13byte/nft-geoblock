//! Contract: what answers questions about the active dataset: the country index file of its
//! bundle, or its ranges. The one path of `apply::full` and of `render` (so of `check`), which
//! therefore see the same script, and of the lookups of the SSH pre-check and of `explain`,
//! which therefore judge by the data the table is compiled from.
//! Inputs: `Settings` paths, the `Desired` state (catalog, metadata, policy hash), an index an
//! earlier step of the command opened.
//! Outputs: `TableSource::load`, then `TableSource::compile`: the `TablePlan` of the desired
//! state; `TableSource::restricted_to`: the dataset as far as it concerns given addresses.
//! Invariants:
//! - the index is used only when its file is intact, of this format and of the desired dataset,
//!   when it gives the same table as the ranges (`geoblock_core::ccindex::TableIndex`: no
//!   address has two sources, and its countries and their families are those of the desired
//!   catalog), and when the metadata the catalog comes from is consistent (`bundle_sha256` and
//!   `catalog_identity`). `country-ranges.json` is not read then: that it is intact and has the
//!   dataset SHA-256 was checked when the index was built from it. Its addresses are not held
//!   in memory;
//! - an index that is already open is used again only when all of this holds for it;
//! - otherwise, whatever the reason, the ranges are read and the whole bundle validated
//!   (`geoblock_dataset::validate_bundle`), which reports what is wrong with it. That includes
//!   an open index whose addresses can no longer be read: `compile` and `restricted_to` read
//!   the ranges then;
//! - a plan is returned only with the desired policy hash, which covers the dataset SHA-256.
//!
//! Must not: write anything (the caller of an apply writes a missing index file); touch the
//! kernel.

use geoblock_core::canon::Sha256Hex;
use geoblock_core::ccindex::TableIndex;
use geoblock_core::compile::plan::{TablePlan, compile, compile_index};
use geoblock_core::dataset::DatasetRanges;
use geoblock_core::net::Addr;
use geoblock_dataset::{DatasetError, IndexHandle, load_active_dataset, open_active_index};
use geoblock_kernel::verify::KernelState;
use geoblock_state::Settings;

use crate::desired::Desired;
use crate::error::OpsError;

/// The index file of a bundle, held open, that can stand for the ranges.
pub(crate) type OpenIndex = TableIndex<IndexHandle>;

/// The data of the active dataset a table is compiled from.
pub(crate) enum TableSource {
    Index(OpenIndex),
    Ranges(DatasetRanges),
}

/// `opened`, or else the index of the active bundle, when it can stand for the ranges of
/// `desired`.
fn usable_index(
    settings: &Settings,
    desired: &Desired,
    opened: Option<OpenIndex>,
) -> Option<OpenIndex> {
    let meta = &desired.meta;
    if meta.bundle_sha256 != meta.dataset_sha256 || meta.catalog_identity != desired.catalog.sha256
    {
        return None;
    }
    let sha = desired.dataset_sha256();
    opened
        .filter(|index| index.dataset_sha256() == sha && index.catalog() == &desired.catalog)
        .or_else(|| {
            open_active_index(settings)
                .filter(|index| index.dataset_sha256() == sha)?
                .into_table_index(&desired.catalog)
        })
}

/// The validated ranges of the active bundle, which must be those of `desired`.
fn load_ranges(settings: &Settings, desired: &Desired) -> Result<DatasetRanges, OpsError> {
    let dataset = load_active_dataset(settings)?;
    if &dataset.sha256 != desired.dataset_sha256() {
        return Err(OpsError::from(DatasetError::InvalidBundle(format!(
            "active dataset {} differs from its metadata {}",
            dataset.sha256,
            desired.dataset_sha256()
        ))));
    }
    Ok(dataset)
}

impl TableSource {
    /// The index file of the active bundle (`opened`, when an earlier step left it open), or its
    /// validated ranges (see the module contract).
    pub(crate) fn load(
        settings: &Settings,
        desired: &Desired,
        opened: Option<OpenIndex>,
    ) -> Result<Self, OpsError> {
        match usable_index(settings, desired, opened) {
            Some(index) => Ok(Self::Index(index)),
            None => load_ranges(settings, desired).map(Self::Ranges),
        }
    }

    /// The index, for a later `load` of the same command.
    pub(crate) fn into_index(self) -> Option<OpenIndex> {
        match self {
            Self::Index(index) => Some(index),
            Self::Ranges(_) => None,
        }
    }

    /// The dataset of `desired` as far as it concerns `addrs`.
    pub(crate) fn restricted_to(
        &self,
        settings: &Settings,
        desired: &Desired,
        addrs: &[Addr],
    ) -> Result<DatasetRanges, OpsError> {
        match self {
            Self::Index(index) => match index.restricted_to(addrs) {
                Some(found) => Ok(found),
                None => Ok(load_ranges(settings, desired)?.restricted_to(addrs)),
            },
            Self::Ranges(dataset) => Ok(dataset.restricted_to(addrs)),
        }
    }

    /// `index` or `ranges`, as the operation log names it.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Index(_) => "index",
            Self::Ranges(_) => "ranges",
        }
    }

    /// The dataset it holds.
    pub(crate) fn dataset_sha256(&self) -> &Sha256Hex {
        match self {
            Self::Index(index) => index.dataset_sha256(),
            Self::Ranges(dataset) => &dataset.sha256,
        }
    }

    /// The number of countries in the dataset.
    pub(crate) fn countries(&self) -> usize {
        match self {
            Self::Index(index) => index.catalog().counts.len(),
            Self::Ranges(dataset) => dataset.countries.len(),
        }
    }

    /// The table of `desired`, compiled from this source.
    pub(crate) fn compile(
        &self,
        settings: &Settings,
        desired: &Desired,
    ) -> Result<TablePlan, OpsError> {
        let (rules, protected) = (&desired.view.actions, &settings.protected);
        let logging = settings.logging;
        let plan = match self {
            Self::Index(index) => match compile_index(index, rules, protected, logging)? {
                Some(plan) => plan,
                None => compile(&load_ranges(settings, desired)?, rules, protected, logging)?,
            },
            Self::Ranges(dataset) => compile(dataset, rules, protected, logging)?,
        };
        if plan.policy_hash() != &desired.policy_hash {
            return Err(OpsError::KernelUnhealthy {
                state: KernelState::Unknown,
                detail: "compiled policy hash differs from the desired hash".to_owned(),
            });
        }
        Ok(plan)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::net::{Addr, parse_addr};
    use geoblock_core::time::UtcSecond;
    use geoblock_dataset::{RawCountry, SourceInfo, Validators, encode_dataset, publish};
    use geoblock_state::{Settings, Store, WriterLock};

    use super::TableSource;
    use crate::desired::{Desired, desired};

    fn now() -> UtcSecond {
        UtcSecond::from_unix(1_800_000_000).unwrap()
    }

    /// Publish KR and US (`us4`) and return the desired state of the default policy.
    fn published(settings: &Settings, us4: &str) -> Desired {
        let country = |v4: &str, v6: &str| RawCountry {
            v4: vec![v4.to_owned()],
            v6: vec![v6.to_owned()],
        };
        let encoded = encode_dataset(BTreeMap::from([
            ("KR".to_owned(), country("192.0.2.0/24", "2001:db8:1::/48")),
            ("US".to_owned(), country(us4, "2001:db8:3::/48")),
        ]))
        .unwrap();
        let mut store = Store::open(settings).unwrap();
        let lock = WriterLock::acquire(settings, None).unwrap();
        let source = SourceInfo {
            source_url: "fixture".to_owned(),
            validators: Validators::default(),
            raw_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            compressed_sha256: None,
            last_check: String::new(),
        };
        publish(settings, &mut store, &lock, &encoded, &source, now()).unwrap();
        desired(settings, &store, now()).unwrap()
    }

    fn file(settings: &Settings, name: &str) -> PathBuf {
        std::fs::canonicalize(&settings.dataset_current)
            .unwrap()
            .join(name)
    }

    fn state(dir: &Path) -> Settings {
        let _ = std::fs::remove_dir_all(dir);
        let env = BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), dir.display().to_string()),
            ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD".to_owned(), "1".to_owned()),
        ]);
        let settings = Settings::from_map(&env).unwrap();
        std::fs::create_dir(dir).unwrap();
        Store::create_or_migrate(&settings.db_path, false).unwrap();
        settings
    }

    #[test]
    fn an_open_index_that_cannot_be_read_any_more_gives_way_to_the_ranges() {
        let dir = std::env::temp_dir().join(format!("geoblock-source-cut-{}", std::process::id()));
        let settings = state(&dir);
        let desired = published(&settings, "203.0.113.0/24");
        let addrs: Vec<Addr> = ["203.0.113.5", "192.0.2.1", "198.18.0.1", "2001:db8:3::1"]
            .iter()
            .map(|text| parse_addr(text).unwrap())
            .collect();
        let load = || TableSource::load(&settings, &desired, None).unwrap();
        let index = load();
        assert_eq!(index.name(), "index");
        let (plan, found) = (
            index.compile(&settings, &desired).unwrap(),
            index.restricted_to(&settings, &desired, &addrs).unwrap(),
        );
        assert_eq!(found.countries.len(), 2);

        // Cut the very file that is open.
        std::fs::write(file(&settings, "country-index.bin"), b"NGBCIDX3").unwrap();
        let ranges = load();
        assert_eq!(ranges.name(), "ranges");
        for source in [&index, &ranges] {
            assert_eq!(source.compile(&settings, &desired).unwrap(), plan);
            let again = source.restricted_to(&settings, &desired, &addrs).unwrap();
            assert_eq!(again, found);
        }
        // With damaged ranges too there is no answer, and no empty one.
        std::fs::write(file(&settings, "country-ranges.json"), b"damaged").unwrap();
        assert!(index.compile(&settings, &desired).is_err());
        assert!(index.restricted_to(&settings, &desired, &addrs).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_open_index_serves_the_dataset_it_belongs_to_only() {
        let dir = std::env::temp_dir().join(format!("geoblock-source-old-{}", std::process::id()));
        let settings = state(&dir);
        let before = published(&settings, "203.0.113.0/24");
        let open = || {
            let source = TableSource::load(&settings, &before, None).unwrap();
            let index = source.into_index();
            assert!(index.is_some());
            index
        };
        // The file is gone from the directory: only the open one can serve.
        let opened = [open(), open()];
        let path = file(&settings, "country-index.bin");
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let [first, second] = opened;
        let source = TableSource::load(&settings, &before, first).unwrap();
        assert_eq!(source.name(), "index");
        std::fs::write(&path, bytes).unwrap();

        let after = published(&settings, "203.0.113.0/25");
        assert_ne!(after.dataset_sha256(), before.dataset_sha256());
        let source = TableSource::load(&settings, &after, second).unwrap();
        assert_eq!(source.name(), "index");
        assert_eq!(source.dataset_sha256(), after.dataset_sha256());
        let expected = TableSource::load(&settings, &after, None).unwrap();
        assert_eq!(
            source.compile(&settings, &after).unwrap(),
            expected.compile(&settings, &after).unwrap()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
