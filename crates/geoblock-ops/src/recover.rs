//! Contract: support writers `recover_publication` and `migrate_db`.
//! Inputs: `Ctx`, `OpLog`; for `migrate_db` an optional database path (default
//! `settings.db_path`) and `drop_legacy`.
//! Outputs: `RecoverReport`, `MigrateDbReport`.
//! Invariants: both run under the writer lock (30 s); `migrate_db` = `create_or_migrate`, the
//! oracle's `repair_active_catalog`, then the protected-country materialisation; neither
//! touches the kernel.
//! Must not: create a database anywhere but the requested path.

use std::path::Path;
use std::time::Instant;

use geoblock_core::country::CountryCode;
use geoblock_dataset::JournalRecovery;
use geoblock_state::{OpLog, Store, WriterLock};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::error::OpsError;
use crate::mutate::MUTATION_LOCK_TIMEOUT;
use crate::steplog::StepDetail;

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct RecoverReport {
    pub journal: JournalRecovery,
    pub catalog_rewritten: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct MigrateDbReport {
    pub legacy_tables: Vec<String>,
    pub dropped_legacy: bool,
    pub protected_added: Vec<CountryCode>,
}

/// Finish or undo an interrupted dataset publication and bind the catalog.
pub fn recover_publication(ctx: &Ctx, oplog: &mut OpLog) -> Result<RecoverReport, OpsError> {
    let lock = WriterLock::acquire(&ctx.settings, Some(MUTATION_LOCK_TIMEOUT))?;
    let mut store = Store::open(&ctx.settings)?;
    let started = Instant::now();
    let outcome = geoblock_dataset::recover_publication(&ctx.settings, &mut store, &lock);
    let report = outcome.map(|recovered| RecoverReport {
        journal: recovered.journal,
        catalog_rewritten: recovered.catalog_rewritten,
    });
    oplog.step(
        "recover",
        report.is_ok(),
        started.elapsed(),
        &match &report {
            Ok(done) => StepDetail::Recovered {
                catalog_rewritten: done.catalog_rewritten,
                journal: done.journal,
            },
            Err(error) => StepDetail::failed(error.code().as_str(), error),
        },
    );
    Ok(report?)
}

/// Create or migrate the policy database (oracle `admin migrate-core`).
pub fn migrate_db(
    ctx: &Ctx,
    oplog: &mut OpLog,
    database: Option<&Path>,
    drop_legacy: bool,
) -> Result<MigrateDbReport, OpsError> {
    let path = database.unwrap_or(&ctx.settings.db_path);
    let lock = WriterLock::acquire(&ctx.settings, Some(MUTATION_LOCK_TIMEOUT))?;
    let started = Instant::now();
    let migrated = Store::create_or_migrate(path, drop_legacy);
    oplog.step(
        "migrate_schema",
        migrated.is_ok(),
        started.elapsed(),
        &match &migrated {
            Ok(m) => StepDetail::SchemaMigrated {
                dropped_legacy: m.dropped_legacy,
                legacy_tables: &m.legacy_tables,
                repaired_expiries: m.repaired_expiries,
            },
            Err(error) => StepDetail::failed(error.code().as_str(), error),
        },
    );
    let migrated = migrated?;
    let mut store = Store::open_at(path)?;
    let started = Instant::now();
    let repaired = geoblock_dataset::recover_publication(&ctx.settings, &mut store, &lock);
    oplog.step(
        "recover",
        repaired.is_ok(),
        started.elapsed(),
        &StepDetail::Empty {},
    );
    repaired?;
    let protected_added = store.ensure_protected_policies(&ctx.settings.protected)?;
    oplog.step(
        "protected_policies",
        true,
        std::time::Duration::ZERO,
        &StepDetail::ProtectedPolicies {
            added: &protected_added,
        },
    );
    Ok(MigrateDbReport {
        legacy_tables: migrated.legacy_tables,
        dropped_legacy: migrated.dropped_legacy,
        protected_added,
    })
}
