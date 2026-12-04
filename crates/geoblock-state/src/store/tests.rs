//! Contract: store tests: the oracle's store regressions ported, and the committed
//! compatibility vectors (`tests/vectors/*.json`, recorded from the Python implementation; fixed
//! data, nothing regenerates them).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use geoblock_core::action::Action;
use geoblock_core::country::{BlockableCountry, CountryCode, KR, ProtectedCountries};
use geoblock_core::time::UtcSecond;
use rusqlite::Connection;
use serde_json::{Value, json};

use super::{Mutation, PolicyMap, Store};
use crate::error::{Code, StateError};
use crate::testutil::TempDir;
use geoblock_core::dataset::CatalogCounts;

fn cc(text: &str) -> CountryCode {
    CountryCode::from_canonical(text).unwrap()
}

fn kr() -> ProtectedCountries {
    ProtectedCountries::default()
}

fn blockable(text: &str) -> BlockableCountry {
    BlockableCountry::new(cc(text), &kr()).unwrap()
}

fn at(text: &str) -> UtcSecond {
    UtcSecond::parse_iso_z(text).unwrap()
}

fn catalog(rows: &[(&str, u64, u64)]) -> CatalogCounts {
    rows.iter()
        .map(|&(code, v4, v6)| (cc(code), v4, v6))
        .collect()
}

const NOW: &str = "2026-12-02T00:00:00Z";
const FUTURE: &str = "2030-01-01T00:00:00Z";
const PAST: &str = "2020-01-01T00:00:00Z";

/// The oracle's `store` fixture: KR(3,1), US(5,2), CN(4,1).
fn fixture(dir: &TempDir) -> (Store, PathBuf) {
    let path = dir.path().join("rules.db");
    Store::create_or_migrate(&path, false).unwrap();
    let mut store = Store::open_at(&path).unwrap();
    store
        .replace_countries(&catalog(&[("KR", 3, 1), ("US", 5, 2), ("CN", 4, 1)]))
        .unwrap();
    (store, path)
}

fn allow_override(code: &str, expiry: &str) -> Mutation {
    Mutation::AddOverrideAllow {
        country: cc(code),
        expires_at: at(expiry),
        reason: String::new(),
    }
}

fn raw(path: &Path) -> Connection {
    Connection::open(path).unwrap()
}

#[test]
fn open_never_creates_a_missing_database() {
    let dir = TempDir::new("store-missing");
    let path = dir.path().join("missing.db");
    assert_eq!(
        Store::open_at(&path).unwrap_err().code(),
        Code::DatabaseUnavailable
    );
    assert_eq!(
        Store::open_read_only_at(&path).unwrap_err().code(),
        Code::DatabaseUnavailable
    );
    assert!(!path.exists());
    std::fs::write(
        &path,
        b"not a database at all, just text that is long enough",
    )
    .unwrap();
    assert_eq!(
        Store::open_at(&path).unwrap_err().code(),
        Code::DatabaseUnavailable
    );
}

#[test]
fn unversioned_or_incomplete_schema_needs_migration() {
    let dir = TempDir::new("store-version");
    let path = dir.path().join("old.db");
    raw(&path)
        .execute_batch("CREATE TABLE countries(country_code TEXT PRIMARY KEY);")
        .unwrap();
    assert_eq!(
        Store::open_at(&path).unwrap_err().code(),
        Code::DatabaseNeedsMigration
    );
    let (_store, path) = fixture(&dir);
    raw(&path)
        .execute_batch("DROP TABLE runtime_state;")
        .unwrap();
    assert_eq!(
        Store::open_at(&path).unwrap_err().code(),
        Code::DatabaseNeedsMigration
    );
}

#[test]
fn fresh_database_has_revision_zero_wal_and_version_one() {
    let dir = TempDir::new("store-fresh");
    let path = dir.path().join("nested/dir/rules.db");
    let report = Store::create_or_migrate(&path, true).unwrap();
    assert!(report.legacy_tables.is_empty() && !report.dropped_legacy);
    let store = Store::open_at(&path).unwrap();
    assert_eq!(store.revision().unwrap(), 0);
    assert_eq!(store.integrity_check().unwrap(), "ok");
    let conn = raw(&path);
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!((mode.as_str(), version), ("wal", 1));
    // Re-running the migration on a current database changes nothing.
    Store::create_or_migrate(&path, false).unwrap();
    assert_eq!(Store::open_at(&path).unwrap().revision().unwrap(), 0);
}

#[test]
fn created_state_is_private_whatever_the_umask_and_existing_modes_stay() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = TempDir::new("store-mode");
    let path = dir.path().join("var/rules.db");
    let previous = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let created = Store::create_or_migrate(&path, false);
    rustix::process::umask(previous);
    created.unwrap();
    let mut store = Store::open_at(&path).unwrap();
    store
        .runtime_set("k", &json!(1), at("2026-12-02T00:00:00Z"))
        .unwrap();
    assert_eq!(mode(&dir.path().join("var")), 0o700);
    for file in ["rules.db", "rules.db-wal", "rules.db-shm"] {
        assert_eq!(mode(&dir.path().join("var").join(file)), 0o600, "{file}");
    }
    drop(store);

    let existing = dir.path().join("old/rules.db");
    std::fs::create_dir(dir.path().join("old")).unwrap();
    std::fs::write(&existing, b"").unwrap();
    std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o640)).unwrap();
    Store::create_or_migrate(&existing, false).unwrap();
    assert_eq!(mode(&existing), 0o640);
}

#[test]
fn schema_initialization_is_atomic() {
    let dir = TempDir::new("store-atomic");
    let path = dir.path().join("rules.db");
    // A pre-existing overrides table with an unreadable expiry makes initialisation fail after
    // the CREATE statements ran: none of them may survive.
    raw(&path)
        .execute_batch(
            "CREATE TABLE overrides(id INTEGER PRIMARY KEY, country_code TEXT, action TEXT, \
             expires_at TEXT, reason TEXT, created_at TEXT); \
             INSERT INTO overrides VALUES (1,'KR','allow','tomorrow','',''); ",
        )
        .unwrap();
    let error = Store::create_or_migrate(&path, false).unwrap_err();
    assert_eq!(error, crate::StateError::InvalidPersistedExpiry { id: 1 });
    let conn = raw(&path);
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    let mut statement = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .unwrap();
    let tables: Vec<String> = statement
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(version, 0);
    assert_eq!(tables, ["overrides"]);
}

#[test]
fn invalid_persisted_expiry_is_rejected_on_open_and_on_migration() {
    let dir = TempDir::new("store-badexp");
    let (mut store, path) = fixture(&dir);
    store
        .apply(&[allow_override("KR", FUTURE)], at(NOW), None)
        .unwrap();
    drop(store);
    raw(&path)
        .execute_batch("UPDATE overrides SET expires_at='tomorrow'")
        .unwrap();
    let id = 1;
    assert_eq!(
        Store::open_at(&path).unwrap_err(),
        crate::StateError::InvalidPersistedExpiry { id }
    );
    assert_eq!(
        Store::create_or_migrate(&path, false).unwrap_err(),
        crate::StateError::InvalidPersistedExpiry { id }
    );
}

#[test]
fn offset_expiries_need_migration_and_migration_canonicalises_them() {
    let dir = TempDir::new("store-offset");
    let (store, path) = fixture(&dir);
    drop(store);
    raw(&path)
        .execute_batch(
            "INSERT INTO overrides(country_code,action,expires_at) \
             VALUES ('US','allow','2030-01-01T02:30:00+02:30')",
        )
        .unwrap();
    assert_eq!(
        Store::open_at(&path).unwrap_err().code(),
        Code::DatabaseNeedsMigration
    );
    let report = Store::create_or_migrate(&path, false).unwrap();
    assert_eq!(report.repaired_expiries, 1);
    let snapshot = Store::open_at(&path).unwrap().snapshot().unwrap();
    assert_eq!(snapshot.overrides[0].expires_at, at("2030-01-01T00:00:00Z"));
}

#[test]
fn permanent_policy_supersedes_a_temporary_override() {
    let dir = TempDir::new("store-supersede");
    let (mut store, _) = fixture(&dir);
    store
        .apply(
            &[Mutation::AddOverrideBlock {
                country: blockable("US"),
                expires_at: at(FUTURE),
                reason: "maintenance".to_owned(),
            }],
            at(NOW),
            None,
        )
        .unwrap();
    let outcome = store
        .apply(&[Mutation::SetAllow(cc("US"))], at(NOW), None)
        .unwrap();
    assert_eq!((outcome.policies, outcome.overrides), (1, 1));
    let snapshot = store.snapshot().unwrap();
    assert!(snapshot.overrides.is_empty());
    assert_eq!(
        snapshot.policies,
        BTreeMap::from([(cc("US"), Action::Allow)])
    );
}

#[test]
fn apply_bumps_once_checks_the_revision_and_rolls_back_everything_on_failure() {
    let dir = TempDir::new("store-apply");
    let (mut store, _) = fixture(&dir);
    let start = store.revision().unwrap();
    let outcome = store
        .apply(
            &[Mutation::SetAllow(cc("US")), allow_override("CN", FUTURE)],
            at(NOW),
            Some(start),
        )
        .unwrap();
    assert_eq!(
        (outcome.revision_old, outcome.revision_new),
        (start, start + 1)
    );
    assert_eq!(store.revision().unwrap(), start + 1);

    let error = store.apply(&[], at(NOW), Some(start)).unwrap_err();
    assert_eq!(
        error,
        crate::StateError::RevisionConflict {
            expected: start,
            actual: start + 1
        }
    );
    // An empty successful operation still bumps (oracle rule).
    let outcome = store.apply(&[], at(NOW), None).unwrap();
    assert_eq!(outcome.revision_new, start + 2);

    let before = store.snapshot().unwrap();
    let error = store
        .apply(
            &[
                Mutation::SetBlock(blockable("CN")),
                Mutation::ClearOverrides,
                Mutation::SetAllow(cc("ZZ")),
            ],
            at(NOW),
            None,
        )
        .unwrap_err();
    assert_eq!(error, crate::StateError::UnknownCountry(cc("ZZ")));
    assert_eq!(
        store.snapshot().unwrap(),
        before,
        "no partial write, no bump"
    );
}

#[test]
fn writes_require_catalog_countries_but_removals_do_not() {
    let dir = TempDir::new("store-catalog");
    let (mut store, _) = fixture(&dir);
    let start = store.revision().unwrap();
    for mutation in [
        Mutation::SetBlock(blockable("ZZ")),
        allow_override("ZZ", FUTURE),
        Mutation::ReplacePolicies(
            PolicyMap::new(
                BTreeMap::from([(cc("US"), Action::Allow), (cc("ZZ"), Action::Block)]),
                &kr(),
            )
            .unwrap(),
        ),
    ] {
        let error = store.apply(&[mutation], at(NOW), None).unwrap_err();
        assert_eq!(error.code(), Code::UnknownCountry);
    }
    assert_eq!(store.revision().unwrap(), start);
    let outcome = store
        .apply(&[Mutation::RemovePolicy(cc("ZZ"))], at(NOW), None)
        .unwrap();
    assert_eq!(outcome.policies, 0);
}

#[test]
fn protected_countries_cannot_be_blocked_by_any_mutation_shape() {
    assert!(BlockableCountry::new(KR, &kr()).is_err());
    let blocked_kr = BTreeMap::from([(KR, Action::Block), (cc("US"), Action::Allow)]);
    let error = PolicyMap::new(blocked_kr.clone(), &kr()).unwrap_err();
    assert_eq!(error.code(), geoblock_core::error::Code::ProtectedCountry);
    assert!(PolicyMap::new(BTreeMap::from([(KR, Action::Allow)]), &kr()).is_ok());
    // The protected set decides, not the code: with US protected, KR may be blocked and US
    // may not.
    let us = ProtectedCountries::new([cc("US")]).unwrap();
    assert!(PolicyMap::new(blocked_kr, &us).is_ok());
    let blocked_us = BTreeMap::from([(cc("US"), Action::Block)]);
    assert!(PolicyMap::new(blocked_us, &us).is_err());
    assert!(BlockableCountry::new(cc("US"), &us).is_err());
}

#[test]
fn a_refused_check_rolls_the_whole_operation_back() {
    let dir = TempDir::new("store-checked");
    let (mut store, _) = fixture(&dir);
    let before = store.snapshot().unwrap();
    let mutations = [
        Mutation::SetBlock(blockable("US")),
        Mutation::SetAllow(cc("CN")),
    ];
    // The check sees the rows as they would be committed, with the bumped revision.
    let mut seen = None;
    let refused: Result<_, StateError> =
        store.apply_checked(&mutations, at(NOW), None, |snapshot| {
            seen = Some(snapshot);
            Err(StateError::InvalidSetting {
                name: "refused".to_owned(),
                value: String::new(),
            })
        });
    assert_eq!(refused.unwrap_err().code(), Code::InvalidSetting);
    let seen = seen.unwrap();
    assert_eq!(seen.revision, before.revision + 1);
    assert_eq!(seen.policies.get(&cc("US")), Some(&Action::Block));
    assert_eq!(seen.policies.get(&cc("CN")), Some(&Action::Allow));
    assert_eq!(store.snapshot().unwrap(), before, "nothing was stored");

    let accepted: Result<_, StateError> =
        store.apply_checked(&mutations, at(NOW), None, |_| Ok(()));
    assert_eq!(accepted.unwrap().revision_new, before.revision + 1);
    assert_eq!(store.snapshot().unwrap(), seen);
}

#[test]
fn replace_policies_and_override_kinds_count_like_the_oracle() {
    let dir = TempDir::new("store-counts");
    let (mut store, _) = fixture(&dir);
    store
        .apply(
            &[
                allow_override("US", FUTURE),
                allow_override("US", PAST),
                allow_override("CN", FUTURE),
            ],
            at(NOW),
            None,
        )
        .unwrap();
    let map = PolicyMap::new(
        BTreeMap::from([
            (KR, Action::Allow),
            (cc("US"), Action::Block),
            (cc("CN"), Action::Block),
        ]),
        &kr(),
    )
    .unwrap();
    let outcome = store
        .apply(
            &[
                Mutation::DeleteExpiredOverrides,
                Mutation::RemoveOverride { id: 1 },
                Mutation::RemoveOverride { id: 99 },
                Mutation::RemoveOverrides(cc("CN")),
                Mutation::ReplacePolicies(map),
                Mutation::RemovePolicy(cc("US")),
            ],
            at(NOW),
            None,
        )
        .unwrap();
    assert_eq!(
        (
            outcome.policies,
            outcome.overrides,
            outcome.expired_overrides
        ),
        (4, 2, 1)
    );
    let snapshot = store.snapshot().unwrap();
    assert_eq!(
        snapshot.policies,
        BTreeMap::from([(KR, Action::Allow), (cc("CN"), Action::Block)])
    );
    assert!(snapshot.overrides.is_empty());
}

#[test]
fn delete_expired_overrides_bumps_only_when_something_expired() {
    let dir = TempDir::new("store-expire");
    let (mut store, _) = fixture(&dir);
    store
        .apply(
            &[allow_override("US", PAST), allow_override("CN", NOW)],
            at(NOW),
            None,
        )
        .unwrap();
    let before = store.revision().unwrap();
    // `expires_at <= now` expires, so an override ending exactly now is gone.
    assert_eq!(store.delete_expired_overrides(at(NOW)).unwrap(), 2);
    assert_eq!(store.revision().unwrap(), before + 1);
    assert_eq!(store.delete_expired_overrides(at(NOW)).unwrap(), 0);
    assert_eq!(store.revision().unwrap(), before + 1);
}

#[test]
fn catalog_replacement_bumps_only_on_identity_change_and_keeps_orphaned_intent() {
    let dir = TempDir::new("store-replace");
    let (mut store, _) = fixture(&dir);
    store
        .apply(
            &[Mutation::SetAllow(cc("US")), allow_override("CN", FUTURE)],
            at(NOW),
            None,
        )
        .unwrap();
    let revision = store.revision().unwrap();
    let same = catalog(&[("CN", 4, 1), ("KR", 3, 1), ("US", 5, 2)]);
    assert!(!store.replace_countries(&same).unwrap());
    assert_eq!(store.revision().unwrap(), revision);

    let kr_only = catalog(&[("KR", 1, 1)]);
    assert!(store.replace_countries(&kr_only).unwrap());
    assert_eq!(store.revision().unwrap(), revision + 1);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.catalog, kr_only);
    assert_eq!(
        snapshot.policies,
        BTreeMap::from([(cc("US"), Action::Allow)])
    );
    assert_eq!(snapshot.overrides[0].country, cc("CN"));
    let identity = kr_only.sha256.as_str().to_owned();
    assert_eq!(store.catalog_identity().unwrap(), Some(identity.clone()));
    // Stored bare, not as JSON text, like the oracle; the generic reader falls back to the text.
    assert_eq!(
        store.runtime_get("catalog_identity").unwrap(),
        Some(json!(identity))
    );
    assert_eq!(store.list_countries().unwrap(), kr_only);
}

#[test]
fn legacy_kr_block_rows_are_returned_as_stored() {
    let dir = TempDir::new("store-legacy-kr");
    let (store, path) = fixture(&dir);
    raw(&path)
        .execute_batch(
            "INSERT INTO policies(country_code,action) VALUES ('KR','block'); \
             INSERT INTO overrides(country_code,action,expires_at,reason) \
             VALUES ('KR','block','2030-01-01T00:00:00Z','legacy');",
        )
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.policies.get(&KR), Some(&Action::Block));
    assert_eq!(
        (snapshot.overrides[0].country, snapshot.overrides[0].action),
        (KR, Action::Block)
    );
    assert_eq!(snapshot.overrides[0].reason, "legacy");
    assert_eq!(snapshot.overrides[0].created_at.len(), 20);
}

#[test]
fn undecodable_rows_are_errors_not_dropped() {
    let dir = TempDir::new("store-badrow");
    let (store, path) = fixture(&dir);
    raw(&path)
        .execute_batch("INSERT INTO countries VALUES ('kr', 1, 1)")
        .unwrap();
    assert_eq!(
        store.snapshot().unwrap_err().code(),
        Code::InvalidPersistedRow
    );
}

#[test]
fn ensure_protected_policies_materialises_kr_once() {
    let dir = TempDir::new("store-protect");
    let (mut store, _) = fixture(&dir);
    store
        .apply(&[allow_override("KR", FUTURE)], at(NOW), None)
        .unwrap();
    let revision = store.revision().unwrap();
    assert_eq!(store.ensure_protected_policies(&kr()).unwrap(), [KR]);
    assert_eq!(store.revision().unwrap(), revision + 1);
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.policies.get(&KR), Some(&Action::Allow));
    assert!(
        snapshot.overrides.is_empty(),
        "set_policy semantics clear KR overrides"
    );
    assert!(store.ensure_protected_policies(&kr()).unwrap().is_empty());
    assert_eq!(store.revision().unwrap(), revision + 1);

    store.replace_countries(&catalog(&[("US", 1, 1)])).unwrap();
    store
        .apply(&[Mutation::RemovePolicy(KR)], at(NOW), None)
        .unwrap();
    assert!(
        store.ensure_protected_policies(&kr()).unwrap().is_empty(),
        "KR not in catalog"
    );
}

#[test]
fn snapshot_orders_catalog_and_overrides() {
    let dir = TempDir::new("store-order");
    let (mut store, _) = fixture(&dir);
    store
        .apply(
            &[
                allow_override("US", FUTURE),
                allow_override("CN", PAST),
                allow_override("US", NOW),
            ],
            at(NOW),
            None,
        )
        .unwrap();
    let snapshot = store.snapshot().unwrap();
    let codes: Vec<&str> = snapshot
        .catalog
        .counts
        .keys()
        .map(|code| code.as_str())
        .collect();
    assert_eq!(codes, ["CN", "KR", "US"]);
    let ids: Vec<i64> = snapshot.overrides.iter().map(|o| o.id).collect();
    assert_eq!(ids, [1, 2, 3], "expired rows included, ascending id");
    assert_eq!(snapshot.overrides[1].expires_at, at(PAST));
}

#[test]
fn runtime_state_round_trips() {
    let dir = TempDir::new("store-runtime");
    let (mut store, path) = fixture(&dir);
    let chains = json!(["GFW4_test"]);
    store
        .runtime_set("firewall_status", &json!("healthy"), at(NOW))
        .unwrap();
    store
        .runtime_set_many(
            &[("active_chains", &chains), ("last_error", &Value::Null)],
            at(NOW),
        )
        .unwrap();
    assert_eq!(store.runtime_get("active_chains").unwrap(), Some(chains));
    assert_eq!(store.runtime_get::<Value>("absent").unwrap(), None);
    let updated: String = raw(&path)
        .query_row(
            "SELECT updated_at FROM runtime_state WHERE key='last_error'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(updated, NOW);
}

#[test]
fn read_only_store_reads_and_refuses_writes() {
    let dir = TempDir::new("store-ro");
    let (store, path) = fixture(&dir);
    drop(store);
    let mut reader = Store::open_read_only_at(&path).unwrap();
    assert_eq!(reader.snapshot().unwrap().catalog.counts.len(), 3);
    assert_eq!(
        reader.apply(&[], at(NOW), None).unwrap_err().code(),
        Code::Sqlite
    );
}

#[test]
fn legacy_migration_preserves_user_tables_and_removes_only_ledgers() {
    let dir = TempDir::new("store-ledger");
    let path = dir.path().join("legacy.db");
    raw(&path)
        .execute_batch(
            "CREATE TABLE countries(country_code TEXT PRIMARY KEY, ipv4_count INTEGER, ipv6_count INTEGER);
             CREATE TABLE policies(country_code TEXT PRIMARY KEY, action TEXT NOT NULL);
             CREATE TABLE overrides(id INTEGER PRIMARY KEY AUTOINCREMENT, country_code TEXT,
               action TEXT, expires_at TEXT, reason TEXT, created_at TEXT);
             CREATE TABLE g_records(id TEXT PRIMARY KEY);
             CREATE TABLE q_records(id TEXT PRIMARY KEY);
             CREATE TABLE terminal_outcomes(g_id TEXT PRIMARY KEY, outcome TEXT);
             CREATE TABLE desired_vectors(singleton INTEGER PRIMARY KEY, g_id TEXT);
             CREATE TABLE legacy_payload(data BLOB);
             INSERT INTO countries VALUES ('KR', 3, 1);
             INSERT INTO policies VALUES ('KR', 'allow');
             INSERT INTO overrides(country_code,action,expires_at,reason,created_at)
               VALUES ('KR','block','9999-01-01T01:00:00+01:00','test','2026-01-01T00:00:00Z');
             INSERT INTO legacy_payload VALUES (zeroblob(1048576));",
        )
        .unwrap();
    let report = Store::create_or_migrate(&path, true).unwrap();
    assert_eq!(
        report.legacy_tables,
        [
            "desired_vectors",
            "g_records",
            "q_records",
            "terminal_outcomes"
        ]
    );
    assert!(report.dropped_legacy);
    assert_eq!(report.repaired_expiries, 1);
    let store = Store::open_at(&path).unwrap();
    let snapshot = store.snapshot().unwrap();
    assert_eq!(snapshot.catalog, catalog(&[("KR", 3, 1)]));
    assert_eq!(snapshot.overrides[0].expires_at, at("9999-01-01T00:00:00Z"));
    assert_eq!(snapshot.overrides[0].reason, "test");
    let conn = raw(&path);
    let mut statement = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap();
    let tables: Vec<String> = statement
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(tables.contains(&"legacy_payload".to_owned()));
    assert!(
        !tables
            .iter()
            .any(|t| super::schema::RETIRED_LEDGER_TABLES.contains(&t.as_str()))
    );

    // Without drop_legacy the tables are only listed.
    let path2 = dir.path().join("listed.db");
    raw(&path2)
        .execute_batch("CREATE TABLE fences(x);")
        .unwrap();
    let report = Store::create_or_migrate(&path2, false).unwrap();
    assert_eq!(
        (report.legacy_tables, report.dropped_legacy),
        (vec!["fences".to_owned()], false)
    );
}

// ---- committed oracle vectors ---------------------------------------------------------------

fn vector(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn sqlite_master(path: &Path) -> Value {
    let conn = raw(path);
    let mut statement = conn
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")
        .unwrap();
    let rows = statement
        .query_map([], |r| {
            Ok(json!({
                "type": r.get::<_, String>(0)?,
                "name": r.get::<_, String>(1)?,
                "tbl_name": r.get::<_, String>(2)?,
                "sql": r.get::<_, Option<String>>(3)?,
            }))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect::<Vec<_>>();
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    let journal: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    json!({"objects": rows, "user_version": version, "journal_mode": journal})
}

#[test]
fn schema_text_equals_the_oracle_vector() {
    let dir = TempDir::new("store-schema-vec");
    let path = dir.path().join("rules.db");
    Store::create_or_migrate(&path, false).unwrap();
    assert_eq!(sqlite_master(&path), vector("schema.json"));
}

#[test]
fn runtime_encoding_equals_the_oracle_vector() {
    let dir = TempDir::new("store-runtime-vec");
    let (mut store, path) = fixture(&dir);
    let rows = vector("runtime-values.json");
    for row in rows.as_array().unwrap() {
        let key = row["key"].as_str().unwrap();
        let value: Value = serde_json::from_str(row["value"].as_str().unwrap()).unwrap();
        store.runtime_set(key, &value, at(NOW)).unwrap();
        let stored: String = raw(&path)
            .query_row("SELECT value FROM runtime_state WHERE key=?", [key], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(stored, row["stored"].as_str().unwrap(), "{key}");
        assert_eq!(
            store.runtime_get(key).unwrap(),
            Some(value),
            "{key} decodes back"
        );
    }
}

#[test]
fn persisted_expiry_validation_equals_the_oracle_vector() {
    let dir = TempDir::new("store-expiry-vec");
    for (index, row) in vector("expiry-validation.json")
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let stored = row["stored"].as_str().unwrap();
        let path = dir.path().join(format!("e{index}.db"));
        Store::create_or_migrate(&path, false).unwrap();
        Store::open_at(&path)
            .unwrap()
            .replace_countries(&catalog(&[("KR", 1, 1)]))
            .unwrap();
        raw(&path)
            .execute(
                "INSERT INTO overrides(country_code,action,expires_at,reason) VALUES ('KR','allow',?,'vector')",
                [stored],
            )
            .unwrap();
        let opened = match Store::open_at(&path) {
            Ok(_) => "ok",
            Err(error) if error.code() == Code::InvalidPersistedExpiry => "invalid_expiry",
            Err(error) if error.code() == Code::DatabaseNeedsMigration => "needs_migration",
            Err(error) => panic!("{stored:?}: {error}"),
        };
        assert_eq!(opened, row["open"].as_str().unwrap(), "open {stored:?}");
        let migrated = match Store::create_or_migrate(&path, false) {
            Ok(_) => {
                let snapshot = Store::open_at(&path).unwrap().snapshot().unwrap();
                Value::String(snapshot.overrides[0].expires_at.format_iso())
            }
            Err(error) => {
                assert_eq!(error.code(), Code::InvalidPersistedExpiry, "{stored:?}");
                Value::Null
            }
        };
        assert_eq!(migrated, row["migrated"], "migrate {stored:?}");
    }
}
