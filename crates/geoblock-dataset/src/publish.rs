//! Contract: crash-safe dataset publication (oracle `main.publish_dataset`).
//! Inputs: `Settings`, the policy `Store`, a held `WriterLock`, an `EncodedDataset`, its
//! `SourceInfo`, the current instant.
//! Outputs: `PublishOutcome` or `DatasetError` (`dataset_incomplete`, `dataset_kr_sanity`,
//! `dataset_kr_ceiling`, `publication_failed` with `rolled_back`, or a precondition error before
//! anything changed).
//! Protocol (same files and order as the oracle): preconditions (every protected country has
//! ranges in both families; each one's sanity limits, `Settings::sanity`: at least so many IPv4
//! ranges, the oracle's check for `KR`, and, new in 3.0, at most so many IPv4 addresses);
//! reap abandoned `.bundle-*` staging directories; capture the baseline (pointer must be absent
//! or a symlink that names a bundle, which may be damaged or gone: a publication is how it is
//! repaired; journal recovery, catalog repair when the active bundle is intact, prior catalog);
//! stage in `datasets/.bundle-XXXXXXXX` (files 0600, fsynced, directory fsynced) and rename to
//! `datasets/<sha256>` (or reuse a valid existing bundle, or swap places in one step with a
//! damaged one, the active one or what a killed removal left, which is then removed under the
//! staging name); validate; write the journal; switch `dataset-current` to the RELATIVE target by
//! atomic rename; validate through the pointer; `replace_countries`; prove the catalog; clear the
//! journal. Any failure in that window restores pointer and catalog (writing the catalog only
//! when it changed, so that a full disk does not stop the rollback), proves both, clears the
//! journal and removes a bundle this call created once it is detached; if any proof fails the
//! journal and the bundle stay for `recover_publication`. The bundle's country index
//! (`index`) is written into the staged bundle before the pointer moves and never fails a
//! publication: a failed write is tried once more after the commit and then reported as a
//! warning (readers build the index themselves when the file is missing). After commit: record
//! `dataset_freshness` and prune bundles other than active + prior (both best effort, reported as
//! warnings; pruning deletes nothing when active or prior cannot be resolved).
//! Must not: change anything before the preconditions and the baseline hold, or delete a bundle
//! the pointer still references.

use std::fs;
use std::path::{Path, PathBuf};

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::CatalogCounts;
use geoblock_core::time::UtcSecond;
use geoblock_state::runtime::DATASET_FRESHNESS;
use geoblock_state::{Settings, Store, WriterLock};
use serde::{Deserialize, Serialize};

use crate::bundle::{META_FILE, RANGES_FILE, read_contents, validate_bundle};
use crate::encode::EncodedDataset;
use crate::error::DatasetError;
use crate::fsutil::{
    abspath, create_dir_all, exchange, fsync_dir, hidden_sibling, is_symlink, lexists,
    make_temp_dir, parent_of, read_link_text, relpath, remove_file_if_present, remove_tree, rename,
    replace_symlink, write_synced,
};
use crate::index::ensure_index;
use crate::journal::{self, Journal};
use crate::meta::{BundleMeta, Validators};
use crate::recover::{catalog_matches, recover_before_publication};
use crate::step::{Step, checkpoint};

/// `runtime_state.dataset_freshness`: the remote evidence the active dataset was checked
/// against (oracle `publish_dataset`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Freshness {
    pub(crate) dataset_sha256: Sha256Hex,
    #[serde(default)]
    pub(crate) last_check: String,
    pub(crate) validators: Validators,
}

/// Provenance recorded in `dataset-meta.json` and `dataset_freshness`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceInfo {
    /// Download URL.
    pub source_url: String,
    /// HTTP validators of the download.
    pub validators: Validators,
    /// SHA-256 of the decompressed MMDB.
    pub raw_sha256: Sha256Hex,
    /// SHA-256 of the downloaded `.gz` (`None` is recorded as `""`).
    pub compressed_sha256: Option<Sha256Hex>,
    /// Compact JSON of the HEAD validators (oracle `_check_info`).
    pub last_check: String,
}

/// A committed publication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishOutcome {
    /// The now-active dataset.
    pub dataset_sha256: Sha256Hex,
    /// The dataset active before, if any.
    pub prior: Option<Sha256Hex>,
    /// False when an identical bundle already existed and was reused unchanged.
    pub bundle_created: bool,
    /// True when `replace_countries` bumped the policy revision.
    pub revision_bumped: bool,
    /// Post-commit problems (freshness not recorded, pruning failures).
    pub warnings: Vec<String>,
}

/// The state captured before anything changes.
struct Baseline {
    prior_link: Option<String>,
    prior: Option<PathBuf>,
    catalog: CatalogCounts,
    /// The stored `catalog_identity` (`None` before the first publication).
    identity: Option<String>,
}

/// Distinct IPv4 addresses covered by `ranges` (sorted by first address, possibly overlapping).
fn covered_addresses(ranges: &[geoblock_core::net::Range4]) -> u64 {
    let mut total: u64 = 0;
    let mut next: u64 = 0;
    for range in ranges {
        let first = u64::from(range.first()).max(next);
        let end = u64::from(range.last()).saturating_add(1);
        if end > first {
            total = total.saturating_add(end.saturating_sub(first));
            next = end;
        }
    }
    total
}

/// Oracle `_validate_policy_preconditions` and the sanity limits of every protected country
/// (the first country, ascending, that fails a limit is reported: its range count first).
pub fn check_preconditions(
    settings: &Settings,
    encoded: &EncodedDataset,
) -> Result<(), DatasetError> {
    let countries = &encoded.ranges.countries;
    let incomplete: Vec<CountryCode> = settings
        .protected
        .iter()
        .filter(|code| {
            countries
                .get(code)
                .is_none_or(|ranges| ranges.v4.is_empty() || ranges.v6.is_empty())
        })
        .collect();
    if !incomplete.is_empty() {
        return Err(DatasetError::DatasetIncomplete(incomplete));
    }
    for country in settings.protected.iter() {
        let limits = settings.sanity_limits(country);
        let v4 = countries.get(&country).map_or(&[][..], |ranges| &ranges.v4);
        let observed = u64::try_from(v4.len()).unwrap_or(u64::MAX);
        if let Some(threshold) = limits.min_ipv4_ranges
            && u64::try_from(threshold).is_ok_and(|minimum| observed < minimum)
        {
            return Err(DatasetError::KrSanityThreshold {
                country,
                observed,
                threshold,
            });
        }
        if let Some(ceiling) = limits.max_ipv4_addresses {
            let observed = covered_addresses(v4);
            if observed > ceiling {
                return Err(DatasetError::KrAddressCeiling {
                    country,
                    observed,
                    ceiling,
                });
            }
        }
    }
    Ok(())
}

/// Oracle `publish_dataset` under a held writer lock.
pub fn publish(
    settings: &Settings,
    store: &mut Store,
    _lock: &WriterLock,
    encoded: &EncodedDataset,
    source: &SourceInfo,
    now: UtcSecond,
) -> Result<PublishOutcome, DatasetError> {
    check_preconditions(settings, encoded)?;
    let catalog = encoded.ranges.catalog();
    let meta = BundleMeta {
        dataset_sha256: encoded.sha256.clone(),
        bundle_sha256: encoded.sha256.clone(),
        catalog_identity: catalog.sha256.clone(),
        catalog: catalog.clone(),
        raw_sha256: source.raw_sha256.clone(),
        compressed_sha256: source.compressed_sha256.clone(),
        source_url: source.source_url.clone(),
        validators: source.validators.clone(),
        last_check: source.last_check.clone(),
        published_at: now,
    };
    let meta_bytes = meta.to_json_bytes()?;
    reap_stale_staging(&settings.datasets_dir)?;
    let baseline = capture_baseline(settings, store)?;

    let committed = commit(settings, store, encoded, &meta_bytes, &catalog, &baseline);
    let (staged, revision_bumped) = match committed {
        Ok(committed) => committed,
        Err((error, staged)) => {
            return Err(rollback(
                settings,
                store,
                &baseline,
                staged.as_ref(),
                &error,
            ));
        }
    };

    let mut warnings = Vec::new();
    if let Err(error) = record_freshness(store, encoded, source, now) {
        warnings.push(format!(
            "dataset publication committed but remote freshness evidence was not recorded: {error}"
        ));
    }
    if let Err(error) = ensure_index(&staged.path, &encoded.ranges) {
        warnings.push(format!(
            "dataset publication committed but the country index was not written: {error}"
        ));
    }
    for error in prune(
        &settings.datasets_dir,
        &staged.path,
        baseline.prior.as_deref(),
    ) {
        warnings.push(format!(
            "dataset bundle pruning failed after publication: {error}"
        ));
    }
    Ok(PublishOutcome {
        dataset_sha256: encoded.sha256.clone(),
        prior: baseline
            .prior
            .as_deref()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .and_then(|name| Sha256Hex::parse(name).ok()),
        bundle_created: staged.created,
        revision_bumped,
        warnings,
    })
}

/// A bundle directory in place, and whether this call created it, so that undoing the
/// publication removes it.
struct Staged {
    path: PathBuf,
    created: bool,
}

/// Everything between staging and clearing the journal: the staged bundle and whether the
/// catalog revision moved. A failure after staging returns the staged bundle with the error,
/// so that rollback knows what this call created.
fn commit(
    settings: &Settings,
    store: &mut Store,
    encoded: &EncodedDataset,
    meta_bytes: &[u8],
    catalog: &CatalogCounts,
    baseline: &Baseline,
) -> Result<(Staged, bool), (DatasetError, Option<Staged>)> {
    let mut staged =
        stage_bundle(&settings.datasets_dir, encoded, meta_bytes).map_err(|error| (error, None))?;
    // The repaired active bundle itself: no rollback may remove it.
    staged.created &= baseline.prior.as_ref() != Some(&staged.path);
    // Before the pointer moves; a failure is retried and reported after the commit.
    let _ = ensure_index(&staged.path, &encoded.ranges);
    match switch(settings, store, encoded, catalog, baseline, &staged) {
        Ok(bumped) => Ok((staged, bumped)),
        Err(error) => Err((error, Some(staged))),
    }
}

/// Journal, pointer switch, catalog replacement and journal removal for a staged bundle.
fn switch(
    settings: &Settings,
    store: &mut Store,
    encoded: &EncodedDataset,
    catalog: &CatalogCounts,
    baseline: &Baseline,
    staged: &Staged,
) -> Result<bool, DatasetError> {
    let bundle = &staged.path;
    let created = staged.created;
    checkpoint(Step::Staged)?;
    let pointer = &settings.dataset_current;
    let target_link = relpath(bundle, parent_of(pointer))?;
    journal::write(
        &settings.publication_journal,
        &Journal {
            prior_link: baseline.prior_link.clone(),
            prior_bundle: baseline
                .prior
                .as_deref()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .map(Sha256Hex::parse)
                .transpose()?,
            prior_catalog: baseline.catalog.clone(),
            target_link: target_link.clone(),
            target_bundle: encoded.sha256.clone(),
            target_catalog_identity: catalog.sha256.clone(),
            target_created: created,
        },
    )?;
    checkpoint(Step::JournalWritten)?;
    create_dir_all(parent_of(pointer))?;
    replace_symlink(
        pointer,
        &hidden_sibling(pointer, &format!(".{}", std::process::id())),
        &target_link,
    )?;
    checkpoint(Step::PointerSwitched)?;
    let validated = validate_bundle(bundle, &settings.datasets_dir, Some(pointer))?;
    if validated.catalog != *catalog {
        return Err(DatasetError::invalid(
            "published pointer validation differs from staged catalog",
        ));
    }
    checkpoint(Step::CatalogReplace)?;
    let bumped = store.replace_countries(catalog)?;
    checkpoint(Step::CatalogReplaced)?;
    if !catalog_matches(store, catalog)? {
        return Err(DatasetError::invalid(
            "published catalog binding proof failed",
        ));
    }
    journal::clear(&settings.publication_journal, true)?;
    checkpoint(Step::JournalCleared)?;
    Ok(bumped)
}

/// The store holds the catalog and the identity captured before the publication.
fn catalog_unchanged(store: &Store, baseline: &Baseline) -> Result<bool, DatasetError> {
    Ok(store.list_countries()? == baseline.catalog
        && store.catalog_identity()? == baseline.identity)
}

/// Oracle rollback branch of `publish_dataset`.
fn rollback(
    settings: &Settings,
    store: &mut Store,
    baseline: &Baseline,
    staged: Option<&Staged>,
    error: &DatasetError,
) -> DatasetError {
    let mut diagnostics: Vec<String> = Vec::new();
    let pointer = &settings.dataset_current;
    if let Err(rollback_error) = checkpoint(Step::RollbackPointer)
        .and_then(|()| restore_pointer(pointer, baseline.prior_link.as_deref()))
    {
        diagnostics.push(format!("pointer restoration raised: {rollback_error}"));
    }
    if let Err(rollback_error) = checkpoint(Step::RollbackCatalog).and_then(|()| {
        // A catalog that never changed is not written again: on a full disk, where it was not
        // reached or its write failed, that write would fail too and keep the new bundle.
        if !catalog_unchanged(store, baseline)? {
            store.replace_countries(&baseline.catalog)?;
        }
        Ok(())
    }) {
        diagnostics.push(format!("catalog restoration raised: {rollback_error}"));
    }
    if !pointer_matches(pointer, baseline.prior_link.as_deref()) {
        diagnostics.push("pointer restoration proof failed".to_owned());
    }
    match catalog_unchanged(store, baseline)
        .and_then(|same| Ok(same || catalog_matches(store, &baseline.catalog)?))
    {
        Ok(true) => {}
        Ok(false) => diagnostics.push("catalog restoration proof failed".to_owned()),
        Err(proof_error) => {
            diagnostics.push(format!("catalog restoration proof raised: {proof_error}"));
        }
    }
    if diagnostics.is_empty()
        && let Err(journal_error) = journal::clear(&settings.publication_journal, true)
    {
        diagnostics.push(format!("journal removal raised: {journal_error}"));
    }
    if diagnostics.is_empty()
        && let Some(Staged {
            path: bundle,
            created: true,
        }) = staged
    {
        if !bundle_is_detached(pointer, bundle) {
            diagnostics.push(
                "invocation-created bundle removal blocked: active pointer still references it"
                    .to_owned(),
            );
        } else if let Err(cleanup_error) = remove_bundle_dir(&settings.datasets_dir, bundle) {
            diagnostics.push(format!(
                "invocation-created bundle removal failed: {cleanup_error}"
            ));
        }
    }
    if diagnostics.is_empty() {
        DatasetError::PublicationFailed {
            rolled_back: true,
            detail: error.to_string(),
        }
    } else {
        DatasetError::PublicationFailed {
            rolled_back: false,
            detail: format!("{error}; {}", diagnostics.join("; ")),
        }
    }
}

/// The bundle the active pointer names, whether it is intact, damaged or gone.
fn pointer_bundle(settings: &Settings) -> Result<Sha256Hex, DatasetError> {
    let pointer = &settings.dataset_current;
    let datasets_dir = &settings.datasets_dir;
    let (named, below) = match fs::canonicalize(pointer) {
        Ok(resolved) => {
            let below = fs::canonicalize(datasets_dir)
                .is_ok_and(|datasets| resolved.parent().is_some_and(|parent| parent == datasets));
            (resolved, below)
        }
        // The bundle is gone: only the text of the link tells its name.
        Err(_) => {
            let target = fs::read_link(pointer)
                .map_err(|error| DatasetError::io("cannot resolve", pointer, error))?;
            let named = abspath(&parent_of(pointer).join(target))?;
            let below = named.parent() == Some(abspath(datasets_dir)?.as_path());
            (named, below)
        }
    };
    named
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| Sha256Hex::parse(name).ok())
        .filter(|_| below)
        .ok_or_else(|| DatasetError::invalid("active dataset pointer does not name a bundle"))
}

/// Oracle `_capture_publication_baseline`.
fn capture_baseline(settings: &Settings, store: &mut Store) -> Result<Baseline, DatasetError> {
    let pointer = &settings.dataset_current;
    let (prior_link, prior) = if is_symlink(pointer) {
        let prior = settings
            .datasets_dir
            .join(pointer_bundle(settings)?.as_str());
        // Recorded relative even for a hand-built absolute link, and below `datasets_dir` as
        // configured even when that is a link: recovery compares this text with the pointer's.
        (Some(relpath(&prior, parent_of(pointer))?), Some(prior))
    } else if lexists(pointer) {
        return Err(DatasetError::invalid(
            "active dataset pointer is not a symlink",
        ));
    } else {
        (None, None)
    };
    recover_before_publication(settings, store)?;
    Ok(Baseline {
        prior_link,
        prior,
        catalog: store.list_countries()?,
        identity: store.catalog_identity()?,
    })
}

/// Oracle `_stage_bundle`: the final bundle path and whether this call created it.
fn stage_bundle(
    datasets_dir: &Path,
    encoded: &EncodedDataset,
    meta_bytes: &[u8],
) -> Result<Staged, DatasetError> {
    create_dir_all(datasets_dir)?;
    let temporary = make_temp_dir(datasets_dir, ".bundle-")?;
    stage_into(datasets_dir, &temporary, encoded, meta_bytes).or_else(|(error, created_final)| {
        // Oracle: remove a bundle this call renamed into place, then the staging directory.
        for path in created_final.iter().chain(std::iter::once(&temporary)) {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                _ => remove_bundle_dir(datasets_dir, path).map_err(|cleanup| {
                    DatasetError::invalid(format!("staged dataset cleanup failed: {cleanup}"))
                })?,
            }
        }
        Err(error)
    })
}

/// Write the bundle files into `temporary` and check them.
fn write_staging(
    temporary: &Path,
    encoded: &EncodedDataset,
    meta_bytes: &[u8],
) -> Result<(), DatasetError> {
    let ranges_path = temporary.join(RANGES_FILE);
    write_synced(&ranges_path, &encoded.json)?;
    write_synced(&temporary.join(META_FILE), meta_bytes)?;
    // Read back what the disk holds; `encoded.json` is canonical by construction.
    let written = fs::read(&ranges_path)
        .map_err(|error| DatasetError::io("cannot read back", &ranges_path, error))?;
    if written != encoded.json {
        return Err(DatasetError::invalid("staged dataset bundle is invalid"));
    }
    fsync_dir(temporary)?;
    checkpoint(Step::StageWritten)
}

/// Stage into the final path; a failure carries the final path when this call created it.
fn stage_into(
    datasets_dir: &Path,
    temporary: &Path,
    encoded: &EncodedDataset,
    meta_bytes: &[u8],
) -> Result<Staged, (DatasetError, Option<PathBuf>)> {
    write_staging(temporary, encoded, meta_bytes).map_err(|error| (error, None))?;
    let final_path = datasets_dir.join(encoded.sha256.as_str());
    if lexists(&final_path) {
        let reuse = if is_symlink(&final_path) || !final_path.is_dir() {
            Err(DatasetError::invalid(
                "dataset bundle path is not an immutable directory",
            ))
        } else if validate_bundle(&final_path, datasets_dir, None).is_ok() {
            remove_bundle_dir(datasets_dir, temporary).map(|()| false)
        } else {
            replace_damaged(datasets_dir, temporary, &final_path, encoded).map(|()| true)
        };
        return reuse
            .map(|created| Staged {
                path: final_path,
                created,
            })
            .map_err(|error| (error, None));
    }
    rename(temporary, &final_path).map_err(|error| (error, None))?;
    match fsync_dir(datasets_dir).and_then(|()| validate_bundle(&final_path, datasets_dir, None)) {
        Ok(_) => Ok(Staged {
            path: final_path,
            created: true,
        }),
        Err(error) => Err((error, Some(final_path))),
    }
}

/// Put the complete staged bundle `temporary` in the place of the damaged bundle at
/// `final_path`, in one step: a crash leaves the damaged one or the new one there. The damaged
/// one gets the staging name, under which this call or the next publication removes it.
fn replace_damaged(
    datasets_dir: &Path,
    temporary: &Path,
    final_path: &Path,
    encoded: &EncodedDataset,
) -> Result<(), DatasetError> {
    if read_contents(temporary)?.0.sha256 != encoded.sha256 {
        return Err(DatasetError::invalid("staged dataset bundle is invalid"));
    }
    exchange(temporary, final_path)?;
    fsync_dir(datasets_dir)?;
    checkpoint(Step::DamagedReplaced)?;
    validate_bundle(final_path, datasets_dir, None)?;
    remove_bundle_dir(datasets_dir, temporary)
}

/// Oracle `_restore_pointer`.
fn restore_pointer(pointer: &Path, target: Option<&str>) -> Result<(), DatasetError> {
    match target {
        None => {
            remove_file_if_present(pointer)?;
            fsync_dir(parent_of(pointer))
        }
        Some(target) => replace_symlink(
            pointer,
            &hidden_sibling(pointer, &format!(".restore-{}", std::process::id())),
            target,
        ),
    }
}

/// Oracle `_pointer_matches`.
fn pointer_matches(pointer: &Path, target: Option<&str>) -> bool {
    match target {
        None => !lexists(pointer),
        Some(target) => is_symlink(pointer) && read_link_text(pointer).as_deref() == Some(target),
    }
}

/// Oracle `_bundle_is_detached`: false when either side cannot be resolved, except for a pointer
/// to a bundle that is gone, which is not `bundle`.
fn bundle_is_detached(pointer: &Path, bundle: &Path) -> bool {
    if !is_symlink(pointer) {
        return true;
    }
    match (fs::canonicalize(pointer), fs::canonicalize(bundle)) {
        (Ok(active), Ok(bundle)) => active != bundle,
        (Err(error), Ok(_)) => error.kind() == std::io::ErrorKind::NotFound,
        _ => false,
    }
}

/// Oracle `_remove_bundle_directory`: `rmtree` then fsync of the datasets directory.
fn remove_bundle_dir(datasets_dir: &Path, path: &Path) -> Result<(), DatasetError> {
    remove_tree(path)?;
    fsync_dir(datasets_dir)
}

/// `\.bundle-[a-z0-9_]{8}` (names `tempfile.mkdtemp` creates).
pub(crate) fn is_staging_name(name: &str) -> bool {
    name.strip_prefix(".bundle-").is_some_and(|rest| {
        rest.len() == 8
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

/// Oracle `_reap_stale_bundle_directories`: only real directories with staging names.
fn reap_stale_staging(datasets_dir: &Path) -> Result<(), DatasetError> {
    let entries = match fs::read_dir(datasets_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(DatasetError::io("cannot list", datasets_dir, error)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| DatasetError::io("cannot list", datasets_dir, error))?;
        let path = entry.path();
        let is_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
        if is_dir && entry.file_name().to_str().is_some_and(is_staging_name) {
            remove_bundle_dir(datasets_dir, &path)?;
        }
    }
    Ok(())
}

/// Oracle `_prune_bundles`: remove finalized bundle directories other than active and prior.
/// Returns the failures (best effort). Nothing is removed when active or prior cannot be
/// resolved: the oracle's non-strict `resolve()` never fails, so an unresolvable path here must
/// not let its bundle look unreferenced.
pub(crate) fn prune(datasets_dir: &Path, active: &Path, prior: Option<&Path>) -> Vec<DatasetError> {
    let mut failures = Vec::new();
    if let Err(error) = checkpoint(Step::Prune) {
        failures.push(error);
        return failures;
    }
    let mut keep: Vec<PathBuf> = Vec::new();
    for path in std::iter::once(active).chain(prior) {
        match fs::canonicalize(path) {
            Ok(resolved) => keep.push(resolved),
            Err(error) => {
                failures.push(DatasetError::io("cannot resolve", path, error));
                return failures;
            }
        }
    }
    let entries = match fs::read_dir(datasets_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return failures,
        Err(error) => {
            failures.push(DatasetError::io("cannot list", datasets_dir, error));
            return failures;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_bundle_name = entry
            .file_name()
            .to_str()
            .is_some_and(|name| Sha256Hex::parse(name).is_ok());
        if !is_bundle_name || is_symlink(&path) || !path.is_dir() {
            continue;
        }
        if fs::canonicalize(&path).is_ok_and(|resolved| keep.contains(&resolved)) {
            continue;
        }
        if let Err(error) = remove_bundle_dir(datasets_dir, &path) {
            failures.push(error);
        }
    }
    failures
}

/// `store.set_runtime_state(dataset_freshness={...})`.
fn record_freshness(
    store: &mut Store,
    encoded: &EncodedDataset,
    source: &SourceInfo,
    now: UtcSecond,
) -> Result<(), DatasetError> {
    checkpoint(Step::Freshness)?;
    let freshness = Freshness {
        dataset_sha256: encoded.sha256.clone(),
        last_check: source.last_check.clone(),
        validators: source.validators.clone(),
    };
    store.runtime_set(DATASET_FRESHNESS, &freshness, now)?;
    Ok(())
}
