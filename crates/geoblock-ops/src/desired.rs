//! Contract: the desired firewall state from one store snapshot and the active bundle metadata.
//! Inputs: `Settings`, an open `Store`, `now`; under the writer lock also the lock and a step
//! recorder (`bound_desired`).
//! Outputs: `PolicyView` (store-only: revision, effective rules over the STORE catalog, counts;
//! `view_of` builds it from a snapshot, which may be one a transaction has not committed yet)
//! and `Desired` (plus the bundle catalog/metadata, shape and the policy hash of
//! `geoblock_core::policy::hash`). The protected countries are `Settings::protected` throughout.
//! Invariants: the 27 MB dataset is never parsed here (only `dataset-meta.json`); `bound` is
//! true exactly when the store's `catalog_identity` equals the bundle's; `bound_desired`
//! returns only a bound `Desired`, running `recover_publication` first when a journal exists
//! or the catalog is unbound; `repaired_desired` runs the same recovery but tolerates a state
//! with no desired table (mutations validate against the repaired catalog).
//! Must not: write anything except through `recover_publication` (writer path only).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::{CountryCode, ProtectedCountries};
use geoblock_core::dataset::CatalogCounts;
use geoblock_core::policy::effective::{EffectiveRule, OverrideInput, actions, effective_rules};
use geoblock_core::policy::hash::shape_hash;
use geoblock_core::policy::shape::{PolicyShape, policy_shape};
use geoblock_core::script::LAYOUT_VERSION;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{BundleMeta, load_active_catalog, recover_publication};
use geoblock_kernel::verify::Expected;
use geoblock_state::{PolicySnapshot, Settings, Store, WriterLock};

use crate::error::OpsError;
use crate::report::Steps;
use crate::steplog::StepDetail;

/// What the store alone says.
#[derive(Debug, Clone)]
pub(crate) struct PolicyView {
    pub revision: u64,
    pub catalog: CatalogCounts,
    pub rules: BTreeMap<CountryCode, EffectiveRule>,
    pub actions: BTreeMap<CountryCode, Action>,
    pub policies: u64,
    pub overrides: u64,
    pub overrides_active: u64,
    pub protected: ProtectedCountries,
}

impl PolicyView {
    pub(crate) fn allowed(&self) -> u64 {
        count(
            self.actions
                .values()
                .filter(|a| **a == Action::Allow)
                .count(),
        )
    }

    pub(crate) fn blocked(&self) -> u64 {
        count(
            self.actions
                .values()
                .filter(|a| **a == Action::Block)
                .count(),
        )
    }

    /// Default verdict of the shape over the store catalog, if it can be computed.
    pub(crate) fn default_verdict(&self) -> Option<Verdict> {
        policy_shape(&self.actions, &self.catalog, &self.protected)
            .ok()
            .map(|shape| shape.default)
    }
}

/// The complete desired state.
#[derive(Debug, Clone)]
pub(crate) struct Desired {
    pub view: PolicyView,
    pub catalog: CatalogCounts,
    pub meta: BundleMeta,
    pub shape: PolicyShape,
    pub policy_hash: Sha256Hex,
    pub bound: bool,
}

impl Desired {
    pub(crate) fn dataset_sha256(&self) -> &Sha256Hex {
        &self.meta.dataset_sha256
    }

    /// The table identity a kernel check compares with.
    pub(crate) fn expected(&self) -> Expected {
        Expected {
            dataset_sha256: self.dataset_sha256().clone(),
            policy_hash: self.policy_hash.clone(),
            layout: LAYOUT_VERSION,
        }
    }
}

pub(crate) fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Effective rules from one store snapshot.
pub(crate) fn policy_view(
    store: &Store,
    protected: &ProtectedCountries,
    now: UtcSecond,
) -> Result<PolicyView, OpsError> {
    Ok(view_of(store.snapshot()?, protected, now))
}

/// Effective rules of `snapshot`.
pub(crate) fn view_of(
    snapshot: PolicySnapshot,
    protected: &ProtectedCountries,
    now: UtcSecond,
) -> PolicyView {
    let codes: BTreeSet<CountryCode> = snapshot.catalog.counts.keys().copied().collect();
    let overrides: Vec<OverrideInput> = snapshot
        .overrides
        .iter()
        .map(|row| OverrideInput {
            id: row.id,
            country: row.country,
            action: row.action,
            expires_at: row.expires_at,
        })
        .collect();
    let rules = effective_rules(&codes, &snapshot.policies, &overrides, protected, now);
    PolicyView {
        revision: snapshot.revision,
        actions: actions(&rules),
        rules,
        policies: count(snapshot.policies.len()),
        overrides: count(snapshot.overrides.len()),
        overrides_active: count(
            snapshot
                .overrides
                .iter()
                .filter(|row| row.expires_at > now)
                .count(),
        ),
        catalog: snapshot.catalog,
        protected: protected.clone(),
    }
}

/// Desired state; `bound` tells whether the store catalog belongs to the active bundle.
pub(crate) fn desired(
    settings: &Settings,
    store: &Store,
    now: UtcSecond,
) -> Result<Desired, OpsError> {
    let view = policy_view(store, &settings.protected, now)?;
    let (catalog, meta) = load_active_catalog(settings)?;
    let bound = store.catalog_identity()?.as_deref() == Some(meta.catalog_identity.as_str());
    let shape = policy_shape(&view.actions, &catalog, &settings.protected)?;
    let policy_hash = shape_hash(&shape, &meta.dataset_sha256);
    Ok(Desired {
        view,
        catalog,
        meta,
        shape,
        policy_hash,
        bound,
    })
}

/// True when a publication journal (file or dangling link) exists.
pub(crate) fn journal_pending(settings: &Settings) -> bool {
    std::fs::symlink_metadata(&settings.publication_journal).is_ok()
}

/// `recover_publication`, recorded as step `recover`.
fn recover(
    settings: &Settings,
    store: &mut Store,
    lock: &WriterLock,
    steps: &mut Steps<'_>,
) -> Result<(), OpsError> {
    let started = Instant::now();
    let recovered = recover_publication(settings, store, lock);
    let detail = match &recovered {
        Ok(outcome) => StepDetail::Recovered {
            catalog_rewritten: outcome.catalog_rewritten,
            journal: outcome.journal,
        },
        Err(error) => StepDetail::failed(error.code().as_str(), error),
    };
    steps.record("recover", recovered.is_ok(), started, &detail);
    recovered?;
    Ok(())
}

/// The oracle's `repair_active_catalog` before a request is validated against the store
/// catalog: recovers the publication when a journal exists or the catalog is not bound to the
/// active bundle. Returns the desired state when it can be computed afterwards (`None`, e.g.,
/// without any dataset); only a failed recovery is an error.
pub(crate) fn repaired_desired(
    settings: &Settings,
    store: &mut Store,
    lock: &WriterLock,
    steps: &mut Steps<'_>,
    now: UtcSecond,
) -> Result<Option<Desired>, OpsError> {
    let found = desired(settings, store, now).ok();
    if !journal_pending(settings) && found.as_ref().is_some_and(|d| d.bound) {
        return Ok(found);
    }
    recover(settings, store, lock, steps)?;
    Ok(desired(settings, store, now).ok())
}

/// Desired state bound to the active bundle, recovering the publication when needed.
pub(crate) fn bound_desired(
    settings: &Settings,
    store: &mut Store,
    lock: &WriterLock,
    steps: &mut Steps<'_>,
    now: UtcSecond,
) -> Result<Desired, OpsError> {
    if !journal_pending(settings)
        && let Ok(found) = desired(settings, store, now)
        && found.bound
    {
        return Ok(found);
    }
    recover(settings, store, lock, steps)?;
    let found = desired(settings, store, now)?;
    if !found.bound {
        return Err(OpsError::Dataset(
            geoblock_dataset::DatasetError::InvalidBundle(
                "the store catalog is not bound to the active dataset after recovery".to_owned(),
            ),
        ));
    }
    Ok(found)
}
