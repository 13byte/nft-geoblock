//! Contract: where a full table is compiled from: the country index file of the active bundle,
//! or its ranges. The one path of `apply::full` and of `render` (so of `check`), which
//! therefore see the same script.
//! Inputs: `Settings` paths, the `Desired` state (catalog, metadata, policy hash).
//! Outputs: `TableSource::load`, then `TableSource::compile`: the `TablePlan` of the desired
//! state.
//! Invariants:
//! - the index is used only when its file is intact, of this format and of the desired dataset,
//!   when it gives the same table as the ranges (`geoblock_core::ccindex::TableIndex`: no
//!   address has two sources, and its countries and their families are those of the desired
//!   catalog), and when the metadata the catalog comes from is consistent (`bundle_sha256` and
//!   `catalog_identity`). `country-ranges.json` is not read then: that it is intact and has the
//!   dataset SHA-256 was checked when the index was built from it;
//!   Its addresses are not held in memory; when they can no longer be read, `compile` reads
//!   the ranges;
//! - otherwise, whatever the reason, the ranges are read and the whole bundle validated
//!   (`geoblock_dataset::validate_bundle`), which reports what is wrong with it;
//! - a plan is returned only with the desired policy hash, which covers the dataset SHA-256.
//!
//! Must not: write anything (the caller of an apply writes a missing index file); touch the
//! kernel.

use geoblock_core::canon::Sha256Hex;
use geoblock_core::ccindex::TableIndex;
use geoblock_core::compile::plan::{TablePlan, compile, compile_index};
use geoblock_core::dataset::DatasetRanges;
use geoblock_dataset::{DatasetError, IndexHandle, load_active_dataset, open_active_index};
use geoblock_kernel::verify::KernelState;
use geoblock_state::Settings;

use crate::desired::Desired;
use crate::error::OpsError;

/// The data of the active dataset a table is compiled from.
pub(crate) enum TableSource {
    Index(TableIndex<IndexHandle>),
    Ranges(DatasetRanges),
}

/// The index of the active bundle, when it can stand for the ranges of `desired`.
fn usable_index(settings: &Settings, desired: &Desired) -> Option<TableIndex<IndexHandle>> {
    let meta = &desired.meta;
    if meta.bundle_sha256 != meta.dataset_sha256 || meta.catalog_identity != desired.catalog.sha256
    {
        return None;
    }
    let index = open_active_index(settings)?;
    if index.dataset_sha256() != desired.dataset_sha256() {
        return None;
    }
    index.into_table_index(&desired.catalog)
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
    /// The index file of the active bundle, or its validated ranges (see the module contract).
    pub(crate) fn load(settings: &Settings, desired: &Desired) -> Result<Self, OpsError> {
        if let Some(index) = usable_index(settings, desired) {
            return Ok(Self::Index(index));
        }
        load_ranges(settings, desired).map(Self::Ranges)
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
