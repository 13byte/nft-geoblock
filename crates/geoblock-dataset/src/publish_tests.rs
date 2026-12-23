//! Contract: crash-safety tests of publication and recovery (ports of the oracle `test_main.py`
//! publication/journal tests plus a failure and a crash injected at every protocol step).
//! Inputs: fixtures under `/tmp`. Outputs: assertions on pointer, journal, catalog and bundle
//! directories. Invariants: each test owns its fixture; failpoints are thread-local.
//! Must not: touch the live state directory.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};

use serde_json::Value;

use crate::bundle::{META_FILE, RANGES_FILE, load_active_bundle, load_active_catalog};
use crate::encode::EncodedDataset;
use crate::error::{Code, DatasetError};
use crate::publish::{PublishOutcome, is_staging_name, prune, publish};
use crate::recover::{JournalRecovery, recover_publication};
use crate::step::{Mode, Step, inject};
use crate::testutil::{Fixture, dataset_a, dataset_b, dataset_c, encoded, now, source};
use geoblock_core::country::{CountryCode, KR, ProtectedCountries};
use geoblock_core::dataset::CatalogCounts;
use geoblock_state::SanityLimits;
use geoblock_state::runtime::DATASET_FRESHNESS;

fn run(
    fx: &mut Fixture,
    dataset: &EncodedDataset,
    tag: &str,
) -> Result<PublishOutcome, DatasetError> {
    publish(
        &fx.settings,
        &mut fx.store,
        &fx.lock,
        dataset,
        &source(tag),
        now(),
    )
}

fn publish_ok(fx: &mut Fixture, dataset: &EncodedDataset, tag: &str) -> PublishOutcome {
    run(fx, dataset, tag).expect("publish")
}

/// Run with failpoints armed; a `Mode::Crash` unwinds and returns `None`.
fn run_armed(
    fx: &mut Fixture,
    dataset: &EncodedDataset,
    points: &[(Step, Mode)],
) -> Option<Result<PublishOutcome, DatasetError>> {
    inject(points);
    let result = catch_unwind(AssertUnwindSafe(|| run(fx, dataset, "injected")));
    inject(&[]);
    result.ok()
}

fn run_injected(
    fx: &mut Fixture,
    dataset: &EncodedDataset,
    step: Step,
    mode: Mode,
) -> Option<Result<PublishOutcome, DatasetError>> {
    run_armed(fx, dataset, &[(step, mode)])
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    link: Option<String>,
    ranges: Option<Vec<u8>>,
    meta: Option<Vec<u8>>,
    catalog: CatalogCounts,
    identity: Option<String>,
    journal: bool,
    datasets: Vec<String>,
}

fn snapshot(fx: &Fixture) -> Snapshot {
    let pointer = &fx.settings.dataset_current;
    let mut datasets: Vec<String> = fs::read_dir(&fx.settings.datasets_dir)
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    datasets.sort();
    Snapshot {
        link: fs::read_link(pointer)
            .ok()
            .map(|t| t.to_string_lossy().into_owned()),
        ranges: fs::read(pointer.join(RANGES_FILE)).ok(),
        meta: fs::read(pointer.join(META_FILE)).ok(),
        catalog: fx.store.list_countries().expect("catalog"),
        identity: fx.store.catalog_identity().expect("identity"),
        journal: fs::symlink_metadata(&fx.settings.publication_journal).is_ok(),
        datasets,
    }
}

fn link_to(dataset: &EncodedDataset) -> String {
    format!("datasets/{}", dataset.sha256.as_str())
}

#[test]
fn publish_writes_oracle_files_relative_pointer_and_catalog() {
    let mut fx = Fixture::new("publish");
    let dataset = dataset_b();
    let outcome = publish_ok(&mut fx, &dataset, "first");
    assert_eq!(outcome.dataset_sha256, dataset.sha256);
    assert!(outcome.prior.is_none() && outcome.warnings.is_empty());
    let state = snapshot(&fx);
    assert_eq!(state.link.as_deref(), Some(link_to(&dataset).as_str()));
    assert_eq!(state.ranges.as_deref(), Some(dataset.json.as_slice()));
    assert!(!state.journal);
    assert_eq!(state.datasets, vec![dataset.sha256.as_str().to_owned()]);
    let catalog = dataset.ranges.catalog();
    assert_eq!(state.catalog, catalog);
    assert_eq!(state.identity.as_deref(), Some(catalog.sha256.as_str()));
    let bundle_dir = fx.settings.datasets_dir.join(dataset.sha256.as_str());
    let mode =
        |path: &std::path::Path| fs::metadata(path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&bundle_dir), 0o700);
    assert_eq!(mode(&bundle_dir.join(RANGES_FILE)), 0o600);
    assert_eq!(mode(&bundle_dir.join(META_FILE)), 0o600);
    let (counts, meta) = load_active_catalog(&fx.settings).expect("catalog");
    assert_eq!(counts, catalog);
    assert_eq!(meta.last_check, "first|1");
    assert_eq!(meta.published_at, now());
    let freshness = fx
        .store
        .runtime_get::<Value>(DATASET_FRESHNESS)
        .expect("get")
        .expect("set");
    assert_eq!(
        freshness,
        serde_json::json!({"dataset_sha256": dataset.sha256.as_str(), "last_check": "first|1",
                           "validators": {"etag": "\"first\""}})
    );
    assert_eq!(
        load_active_bundle(&fx.settings).expect("valid").ranges,
        dataset.ranges
    );
}

#[test]
fn preconditions_fail_before_anything_changes() {
    let mut fx = Fixture::new("preconditions");
    let ipv4_only = encoded(&[("KR", &["203.0.113.0/24"], &[])]);
    let error = run(&mut fx, &ipv4_only, "x").expect_err("incomplete");
    assert!(
        matches!(&error, DatasetError::DatasetIncomplete(codes) if codes == &[KR]),
        "{error:?}"
    );
    let no_kr = encoded(&[("US", &["198.51.100.0/24"], &["2001:db8:2::/48"])]);
    assert_eq!(
        run(&mut fx, &no_kr, "x").expect_err("no KR").code(),
        Code::DatasetIncomplete
    );
    assert!(!fx.settings.datasets_dir.exists());

    fx.settings.sanity.entry(KR).or_default().min_ipv4_ranges = Some(2);
    let error = run(&mut fx, &dataset_a(), "x").expect_err("threshold");
    assert_eq!(error.code(), Code::KrSanityThreshold);
    assert_eq!(
        error.to_string(),
        "MMDB sanity check failed: KR has 1 IPv4 ranges (expected >= 2)"
    );
    fx.settings.sanity.entry(KR).or_default().min_ipv4_ranges = Some(-5);
    publish_ok(&mut fx, &dataset_a(), "negative threshold never fails");

    let mut fx = Fixture::new("ceiling");
    let overlapping = encoded(&[(
        "KR",
        &["203.0.113.0/24", "203.0.113.0/25"],
        &["2001:db8:1::/48"],
    )]);
    fx.settings.sanity.entry(KR).or_default().max_ipv4_addresses = Some(255);
    let error = run(&mut fx, &overlapping, "x").expect_err("ceiling");
    assert!(
        matches!(
            error,
            DatasetError::KrAddressCeiling {
                country: KR,
                observed: 256,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(!fx.settings.datasets_dir.exists());
    fx.settings.sanity.entry(KR).or_default().max_ipv4_addresses = Some(256);
    publish_ok(&mut fx, &overlapping, "overlaps count once");

    let mut fx = Fixture::new("not-a-pointer");
    fs::write(&fx.settings.dataset_current, "not a pointer").expect("write");
    let error = run(&mut fx, &dataset_a(), "x").expect_err("pointer");
    assert!(error.to_string().contains("not a symlink"), "{error}");
    assert!(!fx.settings.datasets_dir.exists());
}

/// Settings whose protected countries are `codes`, each with `limits`.
fn protecting(fx: &mut Fixture, codes: &[&str], limits: SanityLimits) {
    let codes = codes
        .iter()
        .map(|code| CountryCode::from_canonical(code).expect("code"));
    fx.settings.protected = ProtectedCountries::new(codes).expect("protected");
    fx.settings.sanity = fx
        .settings
        .protected
        .iter()
        .map(|code| (code, limits))
        .collect();
}

#[test]
fn preconditions_follow_the_configured_protected_countries() {
    let us = CountryCode::from_canonical("US").expect("code");
    let none = SanityLimits::default();

    // KR is an ordinary country now: a dataset without it publishes, one without US does not.
    let mut fx = Fixture::new("protected-us");
    protecting(&mut fx, &["US"], none);
    let error = run(&mut fx, &dataset_a(), "x").expect_err("no US");
    assert!(
        matches!(&error, DatasetError::DatasetIncomplete(codes) if codes == &[us]),
        "{error:?}"
    );
    let no_kr = encoded(&[("US", &["198.51.100.0/24"], &["2001:db8:2::/48"])]);
    publish_ok(&mut fx, &no_kr, "KR is not needed");

    // Every protected country needs both families; all the missing ones are named.
    let mut fx = Fixture::new("protected-both");
    protecting(&mut fx, &["US", "KR"], none);
    let us_v4_only = encoded(&[("US", &["198.51.100.0/24"], &[])]);
    let error = run(&mut fx, &us_v4_only, "x").expect_err("incomplete");
    assert!(
        matches!(&error, DatasetError::DatasetIncomplete(codes) if codes == &[KR, us]),
        "{error:?}"
    );

    // The limits are each country's own, and the failing country is named.
    let mut fx = Fixture::new("protected-limits");
    protecting(&mut fx, &["KR", "US"], none);
    let floor = fx.settings.sanity.entry(us).or_default();
    floor.min_ipv4_ranges = Some(2);
    let error = run(&mut fx, &dataset_b(), "x").expect_err("US threshold");
    assert!(
        matches!(
            error,
            DatasetError::KrSanityThreshold {
                country,
                observed: 1,
                threshold: 2
            } if country == us
        ),
        "{error:?}"
    );
    assert_eq!(
        error.to_string(),
        "MMDB sanity check failed: US has 1 IPv4 ranges (expected >= 2)"
    );
    let limits = fx.settings.sanity.entry(us).or_default();
    limits.min_ipv4_ranges = Some(1);
    limits.max_ipv4_addresses = Some(255);
    let error = run(&mut fx, &dataset_b(), "x").expect_err("US ceiling");
    assert_eq!(
        error.to_string(),
        "MMDB sanity check failed: US covers 256 IPv4 addresses (expected <= 255)"
    );
    assert!(!fx.settings.datasets_dir.exists());
    fx.settings.sanity.entry(us).or_default().max_ipv4_addresses = Some(256);
    publish_ok(&mut fx, &dataset_b(), "within every limit");
}

#[test]
fn reaps_only_owned_staging_directories() {
    let mut fx = Fixture::new("reap");
    let datasets = fx.settings.datasets_dir.clone();
    fs::create_dir_all(&datasets).expect("mkdir");
    let stale = datasets.join(".bundle-ab_9xyz0");
    let near = datasets.join(".bundle-short");
    let operator = datasets.join("operator-data");
    let link = datasets.join(".bundle-abcdefgh");
    for path in [&stale, &near, &operator] {
        fs::create_dir(path).expect("mkdir");
        fs::write(path.join("keep"), "data").expect("write");
    }
    symlink(&operator, &link).expect("symlink");
    publish_ok(&mut fx, &dataset_a(), "x");
    assert!(!stale.exists());
    assert!(near.join("keep").exists() && operator.join("keep").exists());
    assert!(
        fs::symlink_metadata(&link)
            .expect("link")
            .file_type()
            .is_symlink()
    );
    assert!(is_staging_name(".bundle-abc_1234") && !is_staging_name(".bundle-ABCDEFGH"));
}

#[test]
fn identical_dataset_keeps_bundle_bytes_and_records_new_freshness() {
    let mut fx = Fixture::new("identical");
    let dataset = dataset_a();
    publish_ok(&mut fx, &dataset, "old");
    let before = snapshot(&fx);
    let revision = fx.store.revision().expect("revision");
    let outcome = publish_ok(&mut fx, &dataset, "new");
    assert_eq!(fx.store.revision().expect("revision"), revision);
    assert_eq!(outcome.prior.as_ref(), Some(&dataset.sha256));
    assert_eq!(snapshot(&fx), before);
    let freshness = fx
        .store
        .runtime_get::<Value>(DATASET_FRESHNESS)
        .expect("get")
        .expect("set");
    assert_eq!(freshness["validators"]["etag"], Value::from("\"new\""));
    assert_eq!(freshness["last_check"], Value::from("new|1"));
}

#[test]
fn prune_keeps_active_and_prior_only() {
    let mut fx = Fixture::new("prune");
    let (a, b, c) = (dataset_a(), dataset_b(), dataset_c());
    publish_ok(&mut fx, &a, "a");
    let foreign = fx.settings.datasets_dir.join("operator-data");
    fs::create_dir(&foreign).expect("mkdir");
    publish_ok(&mut fx, &b, "b");
    assert_eq!(snapshot(&fx).datasets.len(), 3);
    let outcome = publish_ok(&mut fx, &c, "c");
    assert_eq!(outcome.prior.as_ref(), Some(&b.sha256));
    let mut expected = vec![
        b.sha256.as_str().to_owned(),
        c.sha256.as_str().to_owned(),
        "operator-data".to_owned(),
    ];
    expected.sort();
    assert_eq!(snapshot(&fx).datasets, expected);
    assert!(
        prune(
            &fx.settings.datasets_dir,
            &fx.settings.datasets_dir.join(c.sha256.as_str()),
            None
        )
        .is_empty()
    );
    assert_eq!(snapshot(&fx).datasets.len(), 2);

    publish_ok(&mut fx, &b, "b again");
    let failures = prune(
        &fx.settings.datasets_dir,
        &fx.settings.datasets_dir.join("0".repeat(64)),
        None,
    );
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0].code(), Code::Io);
    assert_eq!(
        snapshot(&fx).datasets.len(),
        3,
        "an unresolvable active path deletes nothing"
    );
}

/// Every failure in the commit window rolls back to the exact prior state.
#[test]
fn failure_at_every_step_rolls_back_to_the_prior_state() {
    for step in [
        Step::StageWritten,
        Step::Staged,
        Step::JournalWritten,
        Step::PointerSwitched,
        Step::CatalogReplace,
        Step::CatalogReplaced,
    ] {
        let mut fx = Fixture::new("rollback");
        publish_ok(&mut fx, &dataset_a(), "prior");
        let before = snapshot(&fx);
        let error = run_injected(&mut fx, &dataset_b(), step, Mode::Fail)
            .expect("no crash")
            .expect_err("injected");
        assert!(
            matches!(
                error,
                DatasetError::PublicationFailed {
                    rolled_back: true,
                    ..
                }
            ),
            "{step:?}: {error}"
        );
        assert_eq!(snapshot(&fx), before, "{step:?}");
    }
}

#[test]
fn failure_on_first_publication_leaves_no_pointer_and_no_bundle() {
    for step in [
        Step::JournalWritten,
        Step::PointerSwitched,
        Step::CatalogReplace,
    ] {
        let mut fx = Fixture::new("first-rollback");
        let before = snapshot(&fx);
        let error = run_injected(&mut fx, &dataset_a(), step, Mode::Fail)
            .expect("no crash")
            .expect_err("injected");
        assert_eq!(error.code(), Code::PublicationFailed);
        let after = snapshot(&fx);
        assert_eq!(after.link, None);
        assert!(after.datasets.is_empty(), "{step:?}: {:?}", after.datasets);
        assert_eq!((after.catalog, after.journal), (before.catalog, false));
    }
}

#[test]
fn post_commit_failures_are_warnings() {
    let mut fx = Fixture::new("warnings");
    let dataset = dataset_a();
    let outcome = run_injected(&mut fx, &dataset, Step::Freshness, Mode::Fail)
        .expect("no crash")
        .expect("committed");
    assert!(outcome.warnings[0].contains("remote freshness evidence was not recorded"));
    assert_eq!(
        fx.store
            .runtime_get::<Value>(DATASET_FRESHNESS)
            .expect("get"),
        None
    );
    assert_eq!(
        snapshot(&fx).link.as_deref(),
        Some(link_to(&dataset).as_str())
    );
    let outcome = run_injected(&mut fx, &dataset_b(), Step::Prune, Mode::Fail)
        .expect("no crash")
        .expect("committed");
    assert!(outcome.warnings[0].contains("pruning failed after publication"));
}

/// The commit fails and so does one rollback step: the journal and the new bundle stay, and
/// recovery completes in the direction the pointer shows (oracle
/// `test_incomplete_catalog_rollback_retains_target_for_journal_recovery`,
/// `test_publish_dataset_retains_prior_bundle_when_pointer_restore_fails`).
#[test]
fn incomplete_rollback_retains_journal_and_target_for_recovery() {
    let (a, b) = (dataset_a(), dataset_b());
    for (step, expected) in [
        (Step::RollbackCatalog, "catalog restoration raised"),
        (Step::RollbackPointer, "pointer restoration raised"),
    ] {
        let mut fx = Fixture::new("incomplete");
        publish_ok(&mut fx, &a, "prior");
        let before = snapshot(&fx);
        let error = run_armed(
            &mut fx,
            &b,
            &[(Step::CatalogReplace, Mode::Fail), (step, Mode::Fail)],
        )
        .expect("no crash")
        .expect_err("fails");
        assert!(
            matches!(
                error,
                DatasetError::PublicationFailed {
                    rolled_back: false,
                    ..
                }
            ),
            "{error}"
        );
        assert!(error.to_string().contains(expected), "{error}");
        let mid = snapshot(&fx);
        assert!(mid.journal);
        assert!(mid.datasets.contains(&b.sha256.as_str().to_owned()));
        assert!(mid.datasets.contains(&a.sha256.as_str().to_owned()));
        fx.reopen();
        let recovered =
            recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
        let after = snapshot(&fx);
        assert!(!after.journal);
        if step == Step::RollbackCatalog {
            // Pointer was restored to the prior bundle: roll back, target removed.
            assert_eq!(recovered.journal, JournalRecovery::RolledBack);
            assert_eq!(after, before);
        } else {
            // Pointer stayed on the target: roll forward, prior bundle kept.
            assert_eq!(recovered.journal, JournalRecovery::RolledForward);
            assert_eq!(after.link.as_deref(), Some(link_to(&b).as_str()));
            assert_eq!(after.catalog, b.ranges.catalog());
            assert!(after.datasets.contains(&a.sha256.as_str().to_owned()));
        }
    }
}

/// A crash (no rollback) at every step leaves a state that recovery completes or undoes.
#[test]
fn crash_at_every_step_is_recovered() {
    let cases = [
        (Step::StageWritten, JournalRecovery::None, false),
        (Step::Staged, JournalRecovery::None, false),
        (Step::JournalWritten, JournalRecovery::RolledBack, false),
        (Step::PointerSwitched, JournalRecovery::RolledForward, true),
        (Step::CatalogReplace, JournalRecovery::RolledForward, true),
        (Step::CatalogReplaced, JournalRecovery::RolledForward, true),
        (Step::JournalCleared, JournalRecovery::None, true),
    ];
    let (a, b) = (dataset_a(), dataset_b());
    for (step, expected, forward) in cases {
        let mut fx = Fixture::new("crash");
        publish_ok(&mut fx, &a, "prior");
        let before = snapshot(&fx);
        assert!(
            run_injected(&mut fx, &b, step, Mode::Crash).is_none(),
            "{step:?} did not crash"
        );
        fx.reopen();
        let recovered =
            recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
        assert_eq!(recovered.journal, expected, "{step:?}");
        let after = snapshot(&fx);
        assert!(!after.journal);
        if forward {
            assert_eq!(
                after.link.as_deref(),
                Some(link_to(&b).as_str()),
                "{step:?}"
            );
            assert_eq!(after.catalog, b.ranges.catalog(), "{step:?}");
            assert_eq!(
                after.identity.as_deref(),
                Some(b.ranges.catalog().sha256.as_str())
            );
        } else {
            assert_eq!(
                (&after.link, &after.catalog, &after.identity),
                (&before.link, &before.catalog, &before.identity),
                "{step:?}"
            );
            assert_eq!(after.ranges, before.ranges);
        }
        // The next publication reaps staging leftovers and prunes orphans.
        publish_ok(&mut fx, &dataset_c(), "next");
        let names = snapshot(&fx).datasets;
        assert!(
            names.iter().all(|name| !name.starts_with(".bundle-")),
            "{step:?}: {names:?}"
        );
        assert_eq!(names.len(), 2, "{step:?}: {names:?}");
    }
}

#[test]
fn crash_on_first_publication_recovers_to_no_dataset() {
    let mut fx = Fixture::new("crash-first");
    assert!(run_injected(&mut fx, &dataset_a(), Step::JournalWritten, Mode::Crash).is_none());
    fx.reopen();
    let journal: Value =
        serde_json::from_slice(&fs::read(&fx.settings.publication_journal).expect("journal"))
            .expect("json");
    assert_eq!(journal["prior_link"], Value::Null);
    assert_eq!(journal["prior_catalog"], serde_json::json!([]));
    assert_eq!(journal["target_created"], Value::Bool(true));
    let recovered = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
    assert_eq!(recovered.journal, JournalRecovery::RolledBack);
    let after = snapshot(&fx);
    assert_eq!((after.link, after.journal), (None, false));
    assert!(after.datasets.is_empty(), "{:?}", after.datasets);
}

#[test]
fn absolute_pointer_is_journaled_as_a_relative_link() {
    let mut fx = Fixture::new("absolute");
    let a = dataset_a();
    publish_ok(&mut fx, &a, "prior");
    let pointer = fx.settings.dataset_current.clone();
    fs::remove_file(&pointer).expect("unlink");
    symlink(fx.settings.datasets_dir.join(a.sha256.as_str()), &pointer).expect("absolute link");
    assert!(run_injected(&mut fx, &dataset_b(), Step::JournalWritten, Mode::Crash).is_none());
    let journal: Value =
        serde_json::from_slice(&fs::read(&fx.settings.publication_journal).expect("journal"))
            .expect("json");
    assert_eq!(journal["prior_link"], Value::from(link_to(&a)));
    fx.reopen();
    // The pointer is still absolute, so it equals neither link: recovery refuses.
    let error = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect_err("unexpected");
    assert!(
        error.to_string().contains("pointer state is unexpected"),
        "{error}"
    );
}

#[test]
fn recovery_refuses_malformed_journals_and_unexpected_pointers() {
    let mut fx = Fixture::new("malformed");
    fs::write(&fx.settings.publication_journal, "{}").expect("write");
    let error = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect_err("malformed");
    assert_eq!(error.code(), Code::JournalInvalid);
    assert!(fx.settings.publication_journal.exists());
    fs::remove_file(&fx.settings.publication_journal).expect("rm");

    // Journal for A (no prior) while the pointer names B.
    let (a, b) = (dataset_a(), dataset_b());
    assert!(run_injected(&mut fx, &a, Step::JournalWritten, Mode::Crash).is_none());
    let journal = fs::read(&fx.settings.publication_journal).expect("journal");
    fx.reopen();
    recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
    publish_ok(&mut fx, &a, "a");
    publish_ok(&mut fx, &b, "b");
    fs::write(&fx.settings.publication_journal, journal).expect("restore journal");
    let error = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect_err("pointer");
    assert!(
        error.to_string().contains("pointer state is unexpected"),
        "{error}"
    );
    assert!(fx.settings.publication_journal.exists());
}

#[test]
fn recovery_repairs_a_stale_store_catalog() {
    let mut fx = Fixture::new("repair");
    let b = dataset_b();
    publish_ok(&mut fx, &b, "b");
    fx.store
        .replace_countries(&CatalogCounts::from_counts(BTreeMap::new()))
        .expect("clear");
    let outcome = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
    assert!(outcome.catalog_rewritten && outcome.journal == JournalRecovery::None);
    assert_eq!(
        fx.store.list_countries().expect("catalog"),
        b.ranges.catalog()
    );
    let again = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
    assert!(!again.catalog_rewritten);
}

/// `datasets/` may be a link to a directory elsewhere (bundles are validated by their resolved
/// path): an interrupted publication is undone there like anywhere else.
#[test]
fn a_publication_is_undone_when_the_datasets_directory_is_a_link() {
    let mut fx = Fixture::new("linked-datasets");
    let storage = fx.dir.join("storage/datasets");
    fs::create_dir_all(&storage).expect("mkdir");
    symlink(&storage, &fx.settings.datasets_dir).expect("symlink");
    let (a, b) = (dataset_a(), dataset_b());
    publish_ok(&mut fx, &a, "a");
    let before = snapshot(&fx);
    assert_eq!(before.link.as_deref(), Some(link_to(&a).as_str()));
    run_injected(&mut fx, &b, Step::PointerSwitched, Mode::Fail)
        .expect("no crash")
        .expect_err("injected");
    assert_eq!(snapshot(&fx), before);
    assert!(run_injected(&mut fx, &b, Step::JournalWritten, Mode::Crash).is_none());
    fx.reopen();
    let recovered = recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect("recover");
    assert_eq!(recovered.journal, JournalRecovery::RolledBack);
    assert_eq!(snapshot(&fx), before);
}

/// A bundle directory that a killed run left half removed (a rollback, a recovery and pruning
/// all remove bundles file by file) does not stop the publication of the same dataset, and a
/// crash or a failure at any step on the way leaves a state the next publication completes.
#[test]
fn a_half_removed_bundle_of_the_new_dataset_is_replaced() {
    let (a, b) = (dataset_a(), dataset_b());
    let half_removed = || {
        let mut fx = Fixture::new("half-removed");
        publish_ok(&mut fx, &a, "a");
        let left = fx.settings.datasets_dir.join(b.sha256.as_str());
        fs::create_dir(&left).expect("mkdir");
        fs::write(left.join(RANGES_FILE), &b.json).expect("ranges");
        fx
    };
    let complete = |fx: &mut Fixture, label: &str| {
        publish_ok(fx, &b, "again");
        let active = load_active_bundle(&fx.settings).expect(label);
        assert_eq!(active.ranges, b.ranges, "{label}");
        let names = snapshot(fx).datasets;
        assert!(
            names.iter().all(|name| !is_staging_name(name)),
            "{label}: {names:?}"
        );
    };
    complete(&mut half_removed(), "no failure");
    for (step, forward) in [
        (Step::StageWritten, false),
        (Step::DamagedReplaced, false),
        (Step::Staged, false),
        (Step::JournalWritten, false),
        (Step::PointerSwitched, true),
        (Step::CatalogReplaced, true),
    ] {
        for mode in [Mode::Fail, Mode::Crash] {
            let label = format!("{step:?} {mode:?}");
            let mut fx = half_removed();
            let before = snapshot(&fx);
            let result = run_injected(&mut fx, &b, step, mode);
            assert_eq!(result.is_none(), mode == Mode::Crash, "{label}");
            if let Some(result) = result {
                assert!(
                    matches!(
                        result,
                        Err(DatasetError::PublicationFailed {
                            rolled_back: true,
                            ..
                        })
                    ),
                    "{label}: {result:?}"
                );
            }
            fx.reopen();
            recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect(&label);
            let after = snapshot(&fx);
            assert!(!after.journal, "{label}");
            if forward && mode == Mode::Crash {
                assert_eq!(after.link.as_deref(), Some(link_to(&b).as_str()), "{label}");
                assert_eq!(after.catalog, b.ranges.catalog(), "{label}");
            } else {
                assert_eq!(
                    (&after.link, &after.ranges, &after.catalog),
                    (&before.link, &before.ranges, &before.catalog),
                    "{label}"
                );
            }
            complete(&mut fx, &label);
        }
    }
}

/// The ways the active bundle can be damaged.
#[derive(Clone, Copy, Debug)]
enum Damage {
    Ranges,
    Metadata,
    BundleGone,
    DatasetsGone,
}

/// Dataset A active, then damaged.
fn damaged_active(damage: Damage) -> Fixture {
    let mut fx = Fixture::new("damaged");
    publish_ok(&mut fx, &dataset_a(), "a");
    let bundle = fs::canonicalize(&fx.settings.dataset_current).expect("bundle");
    match damage {
        Damage::Ranges => fs::write(bundle.join(RANGES_FILE), "{").expect("damage"),
        Damage::Metadata => fs::remove_file(bundle.join(META_FILE)).expect("damage"),
        Damage::BundleGone => fs::remove_dir_all(&bundle).expect("damage"),
        Damage::DatasetsGone => fs::remove_dir_all(&fx.settings.datasets_dir).expect("damage"),
    }
    fx
}

/// The journal's keys are what 5.0.1 reads: exactly these, with the prior pair set.
fn assert_journal_of(fx: &Fixture, prior: &EncodedDataset, target: &EncodedDataset, label: &str) {
    let bytes = fs::read(&fx.settings.publication_journal).expect(label);
    let journal: Value = serde_json::from_slice(&bytes).expect("json");
    let keys: Vec<&str> = journal
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        [
            "prior_bundle",
            "prior_catalog",
            "prior_link",
            "schema",
            "target_bundle",
            "target_catalog_identity",
            "target_created",
            "target_link"
        ],
        "{label}"
    );
    assert_eq!(
        journal["prior_link"],
        Value::from(link_to(prior)),
        "{label}"
    );
    assert_eq!(journal["prior_bundle"], prior.sha256.as_str(), "{label}");
    assert_eq!(journal["prior_catalog"], serde_json::json!([["KR", 1, 1]]));
    assert_eq!(
        journal["target_link"],
        Value::from(link_to(target)),
        "{label}"
    );
    // The active bundle must survive a recovery by any version.
    assert_eq!(
        journal["target_created"],
        Value::from(prior.sha256 != target.sha256),
        "{label}"
    );
}

/// A failure or a crash at any step of replacing a damaged active bundle, by the same dataset or
/// a newer one, leaves the damaged bundle or the complete new one active, and the next
/// publication completes the repair.
#[test]
fn replacing_a_damaged_active_bundle_survives_every_failure_and_crash() {
    let (a, b) = (dataset_a(), dataset_b());
    for damage in [
        Damage::Ranges,
        Damage::Metadata,
        Damage::BundleGone,
        Damage::DatasetsGone,
    ] {
        for target in [&a, &b] {
            for step in [
                Step::StageWritten,
                Step::DamagedReplaced,
                Step::Staged,
                Step::JournalWritten,
                Step::PointerSwitched,
                Step::CatalogReplaced,
                Step::JournalCleared,
            ] {
                for mode in [Mode::Fail, Mode::Crash] {
                    let same = target.sha256 == a.sha256;
                    let label = format!("{damage:?}, same={same}, {step:?} {mode:?}");
                    let mut fx = damaged_active(damage);
                    let before = snapshot(&fx);
                    let result = run_injected(&mut fx, target, step, mode);
                    fx.reopen();
                    let mut left = snapshot(&fx);
                    // The swap happens only where a damaged directory of the target is.
                    let swapped = same && matches!(damage, Damage::Ranges | Damage::Metadata);
                    if step == Step::DamagedReplaced && !swapped {
                        result.expect(&label).expect(&label);
                        continue;
                    }
                    match result {
                        None => {
                            assert_eq!(mode, Mode::Crash, "{label}");
                            let journaled = matches!(
                                step,
                                Step::JournalWritten
                                    | Step::PointerSwitched
                                    | Step::CatalogReplaced
                            );
                            assert_eq!(left.journal, journaled, "{label}");
                            if journaled {
                                assert_journal_of(&fx, &a, target, &label);
                            }
                        }
                        Some(result) => {
                            assert!(
                                matches!(
                                    result,
                                    Err(DatasetError::PublicationFailed {
                                        rolled_back: true,
                                        ..
                                    })
                                ),
                                "{label}: {result:?}"
                            );
                            assert!(!left.journal, "{label}");
                            assert_eq!(left.link, before.link, "{label}");
                            assert_eq!(left.catalog, before.catalog, "{label}");
                        }
                    }
                    // Old or new, nothing in between.
                    if load_active_bundle(&fx.settings).is_ok() {
                        let link = link_to(target);
                        assert_eq!(left.link.as_deref(), Some(link.as_str()), "{label}");
                    } else {
                        left.datasets.clone_from(&before.datasets);
                        left.journal = false;
                        assert_eq!(left, before, "{label}");
                    }

                    publish_ok(&mut fx, target, "again");
                    let after = snapshot(&fx);
                    let active = load_active_bundle(&fx.settings).expect(&label);
                    assert_eq!(active.ranges, target.ranges, "{label}");
                    assert_eq!(after.catalog, target.ranges.catalog(), "{label}");
                    assert!(!after.journal, "{label}");
                    assert!(
                        after.datasets.iter().all(|name| !is_staging_name(name)),
                        "{label}: {:?}",
                        after.datasets
                    );
                }
            }
        }
    }
}

/// Recovery without a publication clears the journal of an interrupted repair and still reports
/// that the active bundle is damaged.
#[test]
fn recovery_reports_a_damaged_active_bundle() {
    let mut fx = damaged_active(Damage::Ranges);
    let before = snapshot(&fx);
    let crashed = run_injected(&mut fx, &dataset_b(), Step::JournalWritten, Mode::Crash);
    assert!(crashed.is_none());
    fx.reopen();
    recover_publication(&fx.settings, &mut fx.store, &fx.lock).expect_err("damaged");
    assert_eq!(snapshot(&fx), before);
}
