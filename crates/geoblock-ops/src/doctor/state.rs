//! Contract: doctor sections about stored state: database, dataset and policy.
//! Inputs: `Ctx`, the read-only store (or its open error), the desired state (or its error
//! text), `deep`, `now`. Outputs: section values.
//! Invariants: `integrity_check` runs only with `deep`; dataset counts come from the bundle
//! metadata; the ranges file is read only with `deep`, which validates the whole active bundle
//! (an apply that finds the country index intact does not) and reports damage as `error`.
//! Must not: write anything.

use geoblock_core::time::UtcSecond;
use geoblock_dataset::load_active_bundle;
use geoblock_state::{StateError, Store};

use super::sections::{DatabaseSection, DatasetSection, PolicySection};
use crate::ctx::Ctx;
use crate::desired::{Desired, count, journal_pending, policy_view};
use crate::error::OpsError;

pub(super) fn database(
    ctx: &Ctx,
    store: Result<&Store, &StateError>,
    deep: bool,
    now: UtcSecond,
) -> DatabaseSection {
    let path = ctx.settings.db_path.display().to_string();
    let store = match store {
        Ok(store) => store,
        Err(error) => {
            return DatabaseSection {
                path,
                error: Some(format!("{}: {error}", error.code().as_str())),
                ..DatabaseSection::default()
            };
        }
    };
    let view = match policy_view(store, &ctx.settings.protected, now) {
        Ok(view) => view,
        Err(error) => {
            return DatabaseSection {
                path,
                error: Some(format!("{}: {error}", error.code().as_str())),
                ..DatabaseSection::default()
            };
        }
    };
    let (integrity, error) = if deep {
        match store.integrity_check() {
            Ok(text) => (Some(text), None),
            Err(error) => (None, Some(error.to_string())),
        }
    } else {
        (None, None)
    };
    DatabaseSection {
        ok: error.is_none() && integrity.as_deref().is_none_or(|text| text == "ok"),
        error,
        path,
        revision: Some(view.revision),
        countries: Some(count(view.catalog.counts.len())),
        policies: Some(view.policies),
        overrides: Some(view.overrides),
        integrity,
    }
}

pub(super) fn dataset(
    ctx: &Ctx,
    found: &Result<Desired, String>,
    store: Option<&Store>,
    deep: bool,
    now: UtcSecond,
) -> DatasetSection {
    let journal = journal_pending(&ctx.settings);
    match found {
        Ok(desired) => {
            let damage = if deep {
                load_active_bundle(&ctx.settings).err().map(|error| {
                    let error = OpsError::from(error);
                    format!("{}: {error}", error.code().as_str())
                })
            } else {
                None
            };
            let meta = &desired.meta;
            let (v4, v6) = meta
                .catalog
                .counts
                .values()
                .fold((0_u64, 0_u64), |(a, b), n| {
                    (a.saturating_add(n.v4), b.saturating_add(n.v6))
                });
            DatasetSection {
                ok: damage.is_none(),
                error: damage,
                sha256: Some(meta.dataset_sha256.clone()),
                published_at: Some(meta.published_at),
                age_seconds: Some(
                    u64::try_from(now.unix().saturating_sub(meta.published_at.unix())).unwrap_or(0),
                ),
                source_url: Some(meta.source_url.clone()),
                countries: Some(count(meta.catalog.counts.len())),
                v4_ranges: Some(v4),
                v6_ranges: Some(v6),
                journal_pending: journal,
                catalog_bound: store.map(|_| desired.bound),
            }
        }
        Err(error) => DatasetSection {
            error: Some(error.clone()),
            journal_pending: journal,
            ..DatasetSection::default()
        },
    }
}

pub(super) fn policy(
    ctx: &Ctx,
    store: Result<&Store, &StateError>,
    found: &Result<Desired, String>,
    now: UtcSecond,
) -> PolicySection {
    let view = match store
        .map_err(ToString::to_string)
        .and_then(|s| policy_view(s, &ctx.settings.protected, now).map_err(|e| e.to_string()))
    {
        Ok(view) => view,
        Err(error) => {
            return PolicySection {
                error: Some(error),
                ..PolicySection::default()
            };
        }
    };
    PolicySection {
        ok: true,
        error: None,
        countries: count(view.catalog.counts.len()),
        allowed: view.allowed(),
        blocked: view.blocked(),
        overrides_active: view.overrides_active,
        default_verdict: view.default_verdict(),
        desired_hash: found.as_ref().ok().map(|d| d.policy_hash.clone()),
    }
}
