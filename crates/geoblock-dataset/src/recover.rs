//! Contract: publication-journal recovery and active-catalog repair (oracle
//! `Store.repair_active_catalog`, `_recover_publication_journal`, `_repair_active_catalog`).
//! Inputs: `Settings` paths, the policy `Store`, a held `WriterLock`.
//! Outputs: `RecoveryOutcome` (what the journal said and whether the catalog was rewritten).
//! Invariants: a journal whose pointer equals the target is completed forward (catalog bound to
//! the target, journal removed); a journal whose pointer equals the prior link is rolled back
//! (prior catalog restored, from the prior bundle or, when that is damaged, from the journal;
//! journal removed, then a target this publication created is removed); any other pointer state, a malformed journal or an invalid target is an error and
//! leaves the journal in place. After the journal, the store catalog is bound to the active
//! bundle (`countries` rows and `catalog_identity`); an active bundle that does not validate is
//! an error, except before a publication, which replaces it (`recover_before_publication`).
//! Must not: switch the pointer, or remove the journal before the catalog proof holds.

use std::path::Path;

use geoblock_core::dataset::CatalogCounts;
use geoblock_state::{Settings, Store, WriterLock};
use serde::Serialize;

use crate::bundle::{load_active_bundle, validate_bundle};
use crate::error::DatasetError;
use crate::fsutil::{fsync_dir, is_symlink, lexists, parent_of, relpath, remove_tree};
use crate::journal::{self, Journal};

/// What journal recovery did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalRecovery {
    /// No journal was present.
    None,
    /// The pointer already named the target: the catalog was bound to it.
    RolledForward,
    /// The pointer still named the prior bundle: the prior catalog was restored.
    RolledBack,
}

/// Result of `recover_publication`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryOutcome {
    /// Journal handling.
    pub journal: JournalRecovery,
    /// True when the store catalog was rewritten (by either step).
    pub catalog_rewritten: bool,
}

/// Oracle `Store.repair_active_catalog`, under the writer lock.
pub fn recover_publication(
    settings: &Settings,
    store: &mut Store,
    _lock: &WriterLock,
) -> Result<RecoveryOutcome, DatasetError> {
    repair_active_catalog(settings, store)
}

pub(crate) fn repair_active_catalog(
    settings: &Settings,
    store: &mut Store,
) -> Result<RecoveryOutcome, DatasetError> {
    let mut outcome = match journal::read(&settings.publication_journal)? {
        Some(journal) => recover_journal(settings, store, &journal)?,
        None => RecoveryOutcome {
            journal: JournalRecovery::None,
            catalog_rewritten: false,
        },
    };
    outcome.catalog_rewritten |= repair_catalog(settings, store)?;
    Ok(outcome)
}

/// `repair_active_catalog` before a publication: an active bundle that does not validate leaves
/// the catalog as it is, because the publication replaces that bundle.
pub(crate) fn recover_before_publication(
    settings: &Settings,
    store: &mut Store,
) -> Result<(), DatasetError> {
    if let Some(journal) = journal::read(&settings.publication_journal)? {
        recover_journal(settings, store, &journal)?;
    }
    if let Ok(bundle) = load_active_bundle(settings) {
        bind_catalog(store, &bundle.catalog)?;
    }
    Ok(())
}

/// The store's rows equal `expected` and its stored `catalog_identity` is `expected`'s.
pub(crate) fn catalog_matches(
    store: &Store,
    expected: &CatalogCounts,
) -> Result<bool, DatasetError> {
    Ok(store.list_countries()? == *expected
        && store.catalog_identity()?.as_deref() == Some(expected.sha256.as_str()))
}

/// Oracle `_repair_active_catalog`; true when the catalog was rewritten.
fn repair_catalog(settings: &Settings, store: &mut Store) -> Result<bool, DatasetError> {
    let pointer = &settings.dataset_current;
    if !lexists(pointer) {
        return Ok(false);
    }
    let bundle = validate_bundle(pointer, &settings.datasets_dir, Some(pointer))?;
    bind_catalog(store, &bundle.catalog)
}

/// Make `catalog` the store's; true when it was rewritten.
fn bind_catalog(store: &mut Store, catalog: &CatalogCounts) -> Result<bool, DatasetError> {
    if catalog_matches(store, catalog)? {
        return Ok(false);
    }
    store.replace_countries(catalog)?;
    Ok(true)
}

/// Make the rows of the journal's `prior_catalog` the store's; true when they were rewritten.
fn restore_prior_catalog(
    store: &mut Store,
    baseline: &CatalogCounts,
) -> Result<bool, DatasetError> {
    let differs = store.list_countries()? != *baseline;
    if differs {
        store.replace_countries(baseline)?;
    }
    if store.list_countries()? != *baseline {
        return Err(DatasetError::journal(
            "publication journal baseline catalog proof failed",
        ));
    }
    Ok(differs)
}

fn recover_journal(
    settings: &Settings,
    store: &mut Store,
    journal: &Journal,
) -> Result<RecoveryOutcome, DatasetError> {
    let pointer = &settings.dataset_current;
    let pointer_dir = parent_of(pointer);
    let target = settings.datasets_dir.join(journal.target_bundle.as_str());
    if journal.target_link != relpath(&target, pointer_dir)? {
        return Err(DatasetError::journal("publication journal is malformed"));
    }
    let validated = validate_bundle(&target, &settings.datasets_dir, None).map_err(|error| {
        DatasetError::journal(format!("publication journal target is invalid: {error}"))
    })?;
    if validated.catalog.sha256 != journal.target_catalog_identity {
        return Err(DatasetError::journal(
            "publication journal target identity is invalid",
        ));
    }
    let current_link = current_link(pointer)?;
    if current_link.as_deref() == Some(journal.target_link.as_str()) {
        let catalog_rewritten = repair_catalog(settings, store)?;
        if !catalog_matches(store, &validated.catalog)? {
            return Err(DatasetError::journal(
                "publication journal target catalog proof failed",
            ));
        }
        journal::clear(&settings.publication_journal, false)?;
        return Ok(RecoveryOutcome {
            journal: JournalRecovery::RolledForward,
            catalog_rewritten,
        });
    }
    if current_link != journal.prior_link {
        return Err(DatasetError::journal(
            "publication journal pointer state is unexpected",
        ));
    }
    let catalog_rewritten = match (&journal.prior_link, &journal.prior_bundle) {
        (Some(prior_link), Some(prior_bundle)) => {
            let prior = settings.datasets_dir.join(prior_bundle.as_str());
            if *prior_link != relpath(&prior, pointer_dir)? {
                return Err(DatasetError::journal("publication journal is malformed"));
            }
            match load_active_bundle(settings) {
                Ok(bundle) => bind_catalog(store, &bundle.catalog)?,
                // The publication was to replace a damaged bundle.
                Err(_) => restore_prior_catalog(store, &journal.prior_catalog)?,
            }
        }
        _ => restore_prior_catalog(store, &journal.prior_catalog)?,
    };
    journal::clear(&settings.publication_journal, false)?;
    if journal.target_created {
        // Recovery is complete; a later publication prunes an orphan this fails to remove.
        if remove_tree(&target).is_ok() {
            let _ = fsync_dir(&settings.datasets_dir);
        }
    }
    Ok(RecoveryOutcome {
        journal: JournalRecovery::RolledBack,
        catalog_rewritten,
    })
}

/// `os.readlink(pointer)` when it is a symlink, `None` when absent, an error otherwise.
fn current_link(pointer: &Path) -> Result<Option<String>, DatasetError> {
    if is_symlink(pointer) {
        let target = std::fs::read_link(pointer)
            .map_err(|_| DatasetError::journal("publication journal pointer is invalid"))?;
        return target
            .into_os_string()
            .into_string()
            .map(Some)
            .map_err(|_| DatasetError::journal("publication journal pointer is invalid"));
    }
    if lexists(pointer) {
        return Err(DatasetError::journal(
            "publication journal pointer state is unexpected",
        ));
    }
    Ok(None)
}
