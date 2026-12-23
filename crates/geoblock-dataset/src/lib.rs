//! Contract: crate root of `geoblock-dataset`. Declares the module tree and re-exports the public API;
//! see AGENTS.md ("Where each concern lives") for what this crate owns and what it must not do.
//! Inputs: `geoblock_state::Settings` paths, a `Store`, a held `WriterLock`, network sources.
//! Outputs: validated datasets, published bundles, recovery outcomes, update runs.
//! Invariants: on-disk formats are byte-compatible with the Python oracle.
//! Must not: touch the kernel, spawn processes, or read the environment (callers pass values).
#![forbid(unsafe_code)]

pub mod bundle;
pub mod encode;
pub mod error;
pub mod fetch;
mod fsutil;
pub mod index;
mod journal;
pub mod meta;
pub mod mmdb;
pub mod publish;
pub mod recover;
mod step;
pub mod update;

#[cfg(test)]
mod publish_tests;
#[cfg(test)]
mod testutil;

pub use bundle::{
    ValidatedBundle, active_dataset_sha, load_active_bundle, load_active_catalog,
    load_active_dataset, validate_bundle,
};
pub use encode::{EncodedDataset, RawCountry, encode_dataset};
pub use error::{DatasetError, FetchedBytes, HttpMethod};
pub use fetch::USER_AGENT;
pub use index::{
    IndexHandle, IndexOrigin, LoadedIndex, ensure_active_index, ensure_active_index_from,
    load_active_index, open_active_index,
};
pub use meta::{BundleMeta, Validators};
pub use mmdb::convert_mmdb;
pub use publish::{PublishOutcome, SourceInfo, publish};
pub use recover::{JournalRecovery, RecoveryOutcome, recover_publication};
pub use update::{StepName, UpdateOutcome, UpdateRun, UpdateStep, update};
