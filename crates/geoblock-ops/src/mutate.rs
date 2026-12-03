//! Contract: `apply_request`: translate a policy request into store mutations exactly like
//! the oracle's `cli.py`, store them in one transaction, then reconcile (phase 1).
//! Inputs: `Ctx`, `OpLog`, a `PolicyRequest`, `now`. Under the writer lock the publication is
//! recovered (journal or unbound catalog) BEFORE the request is validated against the store
//! catalog, as the oracle's `repair_active_catalog`; a failed recovery stores nothing.
//! Outputs: `MutationReport` (counts from the snapshot the reconcile applied, so nothing is
//! read after a successful apply), or `SavedNotApplied` when the store changed but the kernel
//! apply or its verification failed.
//! Invariants (`translate`, pure): a single-country request names a catalog country
//! (`unknown_country` otherwise); a block request carries a `BlockableCountry`, so a protected
//! country is refused when the request is built, before anything is opened; a duration makes an
//! override
//! expiring at `expiry_from(now, d)`; `remove` drops the permanent rule and, unless
//! `keep_overrides`, the country's overrides; `allow-all` = clear overrides + every catalog
//! country allowed; `block-all` = clear overrides + protected and `except` countries allowed,
//! every other catalog country blocked, refusing unknown `except` codes; both bulk requests
//! refuse an empty catalog and name every catalog country as affected (sorted).
//! Must not: store a mutation when translation fails (only the preceding publication recovery
//! may have written).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use geoblock_core::action::Action;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::{BlockableCountry, CountryCode, PROTECTED_COUNTRIES};
use geoblock_core::duration::{DurationSpec, expiry_from};
use geoblock_core::time::UtcSecond;
use geoblock_state::{Mutation, OpLog, PolicyMap, StateError, Store, WriterLock};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::repaired_desired;
use crate::error::OpsError;
use crate::reconcile::reconcile_locked;
use crate::report::{ApplyReport, ReconcileOptions, Steps};
use crate::steplog::StepDetail;

/// Writer-lock timeout of interactive mutations (oracle: 30 s).
pub(crate) const MUTATION_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// A policy change requested by the operator.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PolicyRequest {
    Allow {
        country: CountryCode,
        duration: Option<DurationSpec>,
        reason: String,
    },
    Block {
        country: BlockableCountry,
        duration: Option<DurationSpec>,
        reason: String,
    },
    Remove {
        country: CountryCode,
        keep_overrides: bool,
    },
    AllowAll,
    BlockAll {
        except: Vec<CountryCode>,
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct MutationReport {
    pub revision_old: u64,
    pub revision_new: u64,
    pub policy_hash_old: Option<Sha256Hex>,
    pub policy_hash_new: Sha256Hex,
    pub changed: bool,
    pub countries: Vec<CountryCode>,
    pub policies: u64,
    pub overrides: u64,
    pub expires_at: Option<UtcSecond>,
    pub apply: ApplyReport,
}

/// Mutations of a request, the countries it names and the expiry of a temporary rule.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Translation {
    pub mutations: Vec<Mutation>,
    pub countries: Vec<CountryCode>,
    pub expires_at: Option<UtcSecond>,
}

fn known(catalog: &BTreeSet<CountryCode>, code: CountryCode) -> Result<(), OpsError> {
    if catalog.contains(&code) {
        Ok(())
    } else {
        Err(OpsError::State(StateError::UnknownCountry(code)))
    }
}

fn single(
    mutations: Vec<Mutation>,
    country: CountryCode,
    expires_at: Option<UtcSecond>,
) -> Translation {
    Translation {
        mutations,
        countries: vec![country],
        expires_at,
    }
}

/// A bulk request replaces the rule of every catalog country: all of them are affected.
fn bulk(map: BTreeMap<CountryCode, Action>) -> Result<Translation, OpsError> {
    let countries = map.keys().copied().collect();
    Ok(Translation {
        mutations: vec![
            Mutation::ClearOverrides,
            Mutation::ReplacePolicies(PolicyMap::new(map)?),
        ],
        countries,
        expires_at: None,
    })
}

/// The oracle's request handling (see the module contract).
pub(crate) fn translate(
    request: &PolicyRequest,
    catalog: &BTreeSet<CountryCode>,
    now: UtcSecond,
) -> Result<Translation, OpsError> {
    match request {
        PolicyRequest::Allow {
            country,
            duration,
            reason,
        } => {
            known(catalog, *country)?;
            Ok(match duration {
                None => single(vec![Mutation::SetAllow(*country)], *country, None),
                Some(spec) => {
                    let expires_at = expiry_from(now, *spec)?;
                    let mutation = Mutation::AddOverrideAllow {
                        country: *country,
                        expires_at,
                        reason: reason.clone(),
                    };
                    single(vec![mutation], *country, Some(expires_at))
                }
            })
        }
        PolicyRequest::Block {
            country,
            duration,
            reason,
        } => {
            known(catalog, country.get())?;
            Ok(match duration {
                None => single(vec![Mutation::SetBlock(*country)], country.get(), None),
                Some(spec) => {
                    let expires_at = expiry_from(now, *spec)?;
                    let mutation = Mutation::AddOverrideBlock {
                        country: *country,
                        expires_at,
                        reason: reason.clone(),
                    };
                    single(vec![mutation], country.get(), Some(expires_at))
                }
            })
        }
        PolicyRequest::Remove {
            country,
            keep_overrides,
        } => {
            known(catalog, *country)?;
            let mut mutations = vec![Mutation::RemovePolicy(*country)];
            if !keep_overrides {
                mutations.push(Mutation::RemoveOverrides(*country));
            }
            Ok(single(mutations, *country, None))
        }
        PolicyRequest::AllowAll => {
            if catalog.is_empty() {
                return Err(OpsError::EmptyCatalog);
            }
            bulk(catalog.iter().map(|code| (*code, Action::Allow)).collect())
        }
        PolicyRequest::BlockAll { except } => {
            if catalog.is_empty() {
                return Err(OpsError::EmptyCatalog);
            }
            let keep: BTreeSet<CountryCode> =
                except.iter().copied().chain(PROTECTED_COUNTRIES).collect();
            let unknown: Vec<CountryCode> = keep.difference(catalog).copied().collect();
            if !unknown.is_empty() {
                return Err(OpsError::UnknownExceptCountry(unknown));
            }
            bulk(
                catalog
                    .iter()
                    .map(|code| {
                        let action = if keep.contains(code) {
                            Action::Allow
                        } else {
                            Action::Block
                        };
                        (*code, action)
                    })
                    .collect(),
            )
        }
    }
}

/// Store a policy request and reconcile (see the module contract).
pub fn apply_request(
    ctx: &Ctx,
    oplog: &mut OpLog,
    request: &PolicyRequest,
    now: UtcSecond,
) -> Result<MutationReport, OpsError> {
    let lock = WriterLock::acquire(&ctx.settings, Some(MUTATION_LOCK_TIMEOUT))?;
    let mut store = Store::open(&ctx.settings)?;
    // Like the oracle: repair the catalog before the request is validated against it.
    let before = repaired_desired(
        &ctx.settings,
        &mut store,
        &lock,
        &mut Steps::new(oplog),
        now,
    )?;
    let policy_hash_old = before.filter(|d| d.bound).map(|d| d.policy_hash);
    let catalog: BTreeSet<CountryCode> = store.list_countries()?.counts.into_keys().collect();
    let translation = translate(request, &catalog, now)?;
    let started = std::time::Instant::now();
    let outcome = store.apply(&translation.mutations, now, None);
    oplog.step(
        "store",
        outcome.is_ok(),
        started.elapsed(),
        &match &outcome {
            Ok(o) => StepDetail::Stored {
                mutations: translation.mutations.len(),
                revision_new: o.revision_new,
                revision_old: o.revision_old,
            },
            Err(error) => StepDetail::failed(error.code().as_str(), error),
        },
    );
    let outcome = outcome?;
    let options = ReconcileOptions::default();
    let phase1 = match reconcile_locked(ctx, &mut store, &lock, oplog, options, now) {
        Ok(phase1) => phase1,
        Err(error) => {
            return Err(OpsError::SavedNotApplied {
                revision: outcome.revision_new,
                dataset_sha256: None,
                cause_code: error.code(),
                cause: error.to_string(),
            });
        }
    };
    let apply = phase1.report.apply;
    let policy_hash_new = apply.policy_hash.clone();
    Ok(MutationReport {
        revision_old: outcome.revision_old,
        revision_new: outcome.revision_new,
        changed: policy_hash_old.as_ref() != Some(&policy_hash_new),
        policy_hash_old,
        policy_hash_new,
        countries: translation.countries,
        policies: phase1.policies,
        overrides: phase1.overrides,
        expires_at: translation.expires_at,
        apply,
    })
}

#[cfg(test)]
mod tests;
