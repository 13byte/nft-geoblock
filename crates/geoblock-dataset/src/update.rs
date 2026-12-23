//! Contract: the dataset half of the monthly update (oracle `main.smart_update` without the
//! kernel reconcile and without legacy import).
//! Inputs: `Settings`, the policy `Store`, a way to acquire the writer lock, the current instant,
//! an optional URL override (`--url`; else `fetch::source_url` of the month, as the oracle).
//! Outputs: `UpdateRun` = per-step timings plus `Unchanged` or `Published`, or the first error,
//! and the writer lock taken for publication (still held, for the caller's reconcile).
//! Order: recover a pending publication journal (only when one exists, under the lock, released
//! afterwards); HEAD and compare the validators with the active ones (`dataset_freshness` bound
//! to the active bundle, else the bundle metadata); `Unchanged` only if the comparison says so
//! AND the active bundle fully validates; otherwise download, convert and encode without the lock,
//! then acquire it and publish (preconditions included), like the oracle's `smart_update`;
//! publication replaces a damaged active bundle, so an update repairs one.
//! Must not: touch the kernel, hold the writer lock across network or conversion work, or
//! publish after any earlier step failed.

use std::fs;
use std::time::Instant;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_state::runtime::DATASET_FRESHNESS;
use geoblock_state::{Settings, StateError, Store, WriterLock};
use serde::Deserialize;
use serde_json::Value;

use crate::bundle::load_active_bundle;
use crate::encode::{EncodedDataset, encode_dataset};
use crate::error::DatasetError;
use crate::fetch::{
    RemoteStatus, check_info, compare_validators, download, head_validators, source_url,
};
use crate::fsutil::lexists;
use crate::meta::Validators;
use crate::mmdb::convert_mmdb;
use crate::publish::{Freshness, PublishOutcome, SourceInfo, publish};
use crate::recover::recover_before_publication;

/// The steps of an update, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepName {
    Recover,
    Check,
    Download,
    Convert,
    Encode,
    Publish,
}

impl StepName {
    /// The operation-log spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recover => "recover",
            Self::Check => "check",
            Self::Download => "download",
            Self::Convert => "convert",
            Self::Encode => "encode",
            Self::Publish => "publish",
        }
    }
}

/// One timed step of an update, for the operation log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateStep {
    pub name: StepName,
    /// Whether the step succeeded.
    pub ok: bool,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// What an update achieved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// The remote file is the active dataset's source and the active bundle is valid.
    Unchanged {
        /// The active dataset.
        dataset_sha256: Sha256Hex,
    },
    /// A new dataset is active (or an identical one was re-published with new freshness).
    Published {
        /// The now-active dataset.
        dataset_sha256: Sha256Hex,
        /// The dataset active before, if any.
        prior: Option<Sha256Hex>,
        /// Number of countries.
        countries: usize,
        /// IPv4 ranges over all countries.
        v4_ranges: u64,
        /// IPv6 ranges over all countries.
        v6_ranges: u64,
        /// The URL the data came from.
        source_url: String,
        /// Post-commit warnings from `publish`.
        warnings: Vec<String>,
    },
}

/// Step timings, the result and the publication lock.
#[derive(Debug)]
pub struct UpdateRun {
    /// Every step that ran, in order (the failed one last).
    pub steps: Vec<UpdateStep>,
    /// The outcome or the first error.
    pub result: Result<UpdateOutcome, DatasetError>,
    /// The writer lock acquired for the `publish` step, whether or not publication succeeded;
    /// `None` when the run ended before it.
    pub lock: Option<WriterLock>,
}

/// Run `action` as step `name`, recording its outcome and duration in `steps`.
fn timed<T>(
    steps: &mut Vec<UpdateStep>,
    name: StepName,
    action: impl FnOnce() -> Result<T, DatasetError>,
) -> Result<T, DatasetError> {
    let started = Instant::now();
    let result = action();
    steps.push(UpdateStep {
        name,
        ok: result.is_ok(),
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
    result
}

/// A converted dataset ready to publish, or the proof that nothing changed.
enum Prepared {
    Unchanged(Sha256Hex),
    Ready(Box<(EncodedDataset, SourceInfo)>),
}

/// Oracle `smart_update(apply=False)` semantics, returning structured results. `acquire` is
/// called for journal recovery and for publication, each time with no lock held by this run.
pub fn update(
    settings: &Settings,
    store: &mut Store,
    now: UtcSecond,
    url_override: Option<&str>,
    mut acquire: impl FnMut() -> Result<WriterLock, StateError>,
) -> UpdateRun {
    let mut steps = Vec::new();
    let prepared = prepare(settings, store, now, url_override, &mut acquire, &mut steps);
    let (encoded, source) = match prepared {
        Ok(Prepared::Ready(ready)) => *ready,
        Ok(Prepared::Unchanged(dataset_sha256)) => {
            return UpdateRun {
                steps,
                result: Ok(UpdateOutcome::Unchanged { dataset_sha256 }),
                lock: None,
            };
        }
        Err(error) => {
            return UpdateRun {
                steps,
                result: Err(error),
                lock: None,
            };
        }
    };
    let mut lock = None;
    let result = timed(&mut steps, StepName::Publish, || {
        let lock = lock.insert(acquire()?);
        publish(settings, store, lock, &encoded, &source, now)
    })
    .map(|outcome| published(outcome, &encoded, source));
    UpdateRun {
        steps,
        result,
        lock,
    }
}

/// Every step before publication (see the module contract).
fn prepare(
    settings: &Settings,
    store: &mut Store,
    now: UtcSecond,
    url_override: Option<&str>,
    acquire: &mut impl FnMut() -> Result<WriterLock, StateError>,
    steps: &mut Vec<UpdateStep>,
) -> Result<Prepared, DatasetError> {
    let url = url_override.map_or_else(|| source_url(now), str::to_owned);
    if lexists(&settings.publication_journal) {
        timed(steps, StepName::Recover, || {
            let _lock = acquire()?;
            recover_before_publication(settings, store)
        })?;
    }
    let (remote, unchanged) = timed(steps, StepName::Check, || {
        let remote = head_validators(&url)?;
        let status = compare_validators(&remote, &active_validators(settings, store));
        let unchanged = match status {
            RemoteStatus::Unchanged => load_active_bundle(settings)
                .ok()
                .map(|bundle| bundle.ranges.sha256),
            RemoteStatus::Changed => None,
        };
        Ok((remote, unchanged))
    })?;
    if let Some(dataset_sha256) = unchanged {
        return Ok(Prepared::Unchanged(dataset_sha256));
    }
    let candidate = timed(steps, StepName::Download, || download(settings, &url))?;
    let raw = timed(steps, StepName::Convert, || {
        let raw = convert_mmdb(candidate.mmdb_path())?;
        if raw.is_empty() {
            // Oracle: an empty parse result is "downloaded database parsing failed".
            return Err(DatasetError::MmdbInvalid(
                "no country networks in the database".to_owned(),
            ));
        }
        Ok(raw)
    })?;
    let encoded = timed(steps, StepName::Encode, || encode_dataset(raw))?;
    let source = SourceInfo {
        source_url: candidate.source_url.clone(),
        validators: candidate.validators.clone(),
        raw_sha256: candidate.raw_sha256.clone(),
        compressed_sha256: Some(candidate.compressed_sha256.clone()),
        last_check: check_info(&remote)?,
    };
    Ok(Prepared::Ready(Box::new((encoded, source))))
}

fn published(
    outcome: PublishOutcome,
    encoded: &EncodedDataset,
    source: SourceInfo,
) -> UpdateOutcome {
    let (v4_ranges, v6_ranges) =
        encoded
            .ranges
            .countries
            .values()
            .fold((0_u64, 0_u64), |(n4, n6), ranges| {
                (
                    n4.saturating_add(u64::try_from(ranges.v4.len()).unwrap_or(u64::MAX)),
                    n6.saturating_add(u64::try_from(ranges.v6.len()).unwrap_or(u64::MAX)),
                )
            });
    UpdateOutcome::Published {
        dataset_sha256: outcome.dataset_sha256,
        prior: outcome.prior,
        countries: encoded.ranges.countries.len(),
        v4_ranges,
        v6_ranges,
        source_url: source.source_url,
        warnings: outcome.warnings,
    }
}

/// Oracle `_validators_are_usable`: a non-empty object of known keys to non-empty strings.
fn usable_validators(value: Option<&Value>) -> Option<Validators> {
    Validators::deserialize(value?)
        .ok()
        .filter(Validators::is_usable)
}

/// Oracle `_active_validators`: freshness bound to the active bundle, else the metadata, else
/// none.
pub(crate) fn active_validators(settings: &Settings, store: &Store) -> Validators {
    let bundle = fs::canonicalize(&settings.dataset_current).ok();
    let bundle_name = bundle
        .as_deref()
        .and_then(|bundle| bundle.file_name())
        .and_then(|name| name.to_str());
    let from_freshness = store
        .runtime_get::<Freshness>(DATASET_FRESHNESS)
        .ok()
        .flatten()
        .filter(|freshness| {
            Some(freshness.dataset_sha256.as_str()) == bundle_name
                && freshness.validators.is_usable()
        });
    if let Some(freshness) = from_freshness {
        return freshness.validators;
    }
    fs::read(&settings.dataset_meta_file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|meta| usable_validators(meta.get("validators")))
        .unwrap_or_default()
}
