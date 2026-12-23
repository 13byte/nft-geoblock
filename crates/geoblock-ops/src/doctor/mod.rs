//! Contract: `doctor`: one read-only document about everything the firewall depends on.
//! Inputs: `Ctx`, `deep` (database integrity check, validation of the whole active dataset
//! bundle, element dump), `now`.
//! Outputs: `DoctorReport` with every section and the derived `problems`; `ok` = no problem of
//! severity `error`.
//! Invariants: never fails (each section catches its own errors into `error`); never writes
//! the database, the kernel or the proof (the `--deep` dump is reported, not recorded); the
//! store is opened read-only once. An apply may replace the table and its proof while the
//! document is built: when it shows a kernel problem and the stored proof is another one by then,
//! the document is built once more, so a finished apply never shows as drift.
//! Must not: take the writer lock or change any state.

mod hooks;
mod kernel;
mod local;

mod problems;
mod sections;
mod state;

use geoblock_core::time::UtcSecond;
use geoblock_state::runtime::NftProof;
use geoblock_state::{StateError, Store};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::desired;
use crate::record;
use crate::report::{Problem, Severity};

pub use sections::{
    ConfigSection, DatabaseSection, DatasetSection, DeepSummary, FileFacts, ForeignTableEntry,
    ForeignTablesSection, HooksSection, KernelSection, LockSection, LogPipelineSection,
    OperationsSection, PathEntry, PathsSection, PerFamily, PolicySection, SshSection, UnitsSection,
    VersionSection,
};

/// The complete doctor document.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct DoctorReport {
    pub ok: bool,
    pub problems: Vec<Problem>,
    pub version: VersionSection,
    pub config: ConfigSection,
    pub paths: PathsSection,
    pub database: DatabaseSection,
    pub dataset: DatasetSection,
    pub policy: PolicySection,
    pub kernel: KernelSection,
    pub hooks: HooksSection,
    pub foreign_tables: ForeignTablesSection,
    pub lock: LockSection,
    pub units: UnitsSection,
    pub ssh: SshSection,
    pub log_pipeline: LogPipelineSection,
    pub operations: OperationsSection,
}

/// Units whose state doctor reports.
pub const UNITS: [&str; 6] = [
    "nft-geoblock.service",
    "nft-geoblock-logd.service",
    "nft-geoblock-reconcile.service",
    "nft-geoblock-reconcile.timer",
    "nft-geoblock-update.service",
    "nft-geoblock-update.timer",
];

/// Build the doctor document (see the module contract).
#[must_use]
pub fn doctor(ctx: &Ctx, deep: bool, now: UtcSecond) -> DoctorReport {
    let store = Store::open_read_only(&ctx.settings);
    let read_proof = || store.as_ref().ok().and_then(record::read_proof);
    let proof = read_proof();
    let report = build(ctx, &store, proof.as_ref(), deep, now);
    if !report
        .problems
        .iter()
        .any(|p| p.code.starts_with("kernel_"))
    {
        return report;
    }
    let current = read_proof();
    if current == proof {
        return report;
    }
    build(ctx, &store, current.as_ref(), deep, now)
}

/// One reading of every section, the kernel checked against `proof`.
fn build(
    ctx: &Ctx,
    store: &Result<Store, StateError>,
    proof: Option<&NftProof>,
    deep: bool,
    now: UtcSecond,
) -> DoctorReport {
    let found = store.as_ref().map_err(|e| e.to_string()).and_then(|s| {
        desired(&ctx.settings, s, now).map_err(|e| format!("{}: {e}", e.code().as_str()))
    });
    let (foreign_tables, foreign_view) = hooks::foreign_tables(ctx);
    let mut report = DoctorReport {
        ok: false,
        problems: Vec::new(),
        version: local::version(),
        config: local::config(ctx),
        paths: local::paths(ctx),
        database: state::database(ctx, store.as_ref(), deep, now),
        dataset: state::dataset(ctx, &found, store.as_ref().ok(), deep, now),
        policy: state::policy(ctx, store.as_ref(), &found, now),
        kernel: kernel::kernel(
            ctx,
            proof,
            found.as_ref().ok(),
            store.as_ref().ok().and_then(record::last_error),
            deep,
        ),
        hooks: hooks::hooks(ctx, foreign_view.as_ref()),
        foreign_tables,
        lock: local::lock(ctx),
        units: local::units(ctx),
        ssh: local::ssh(ctx, found.as_ref().ok()),
        log_pipeline: local::log_pipeline(ctx),
        operations: local::operations(ctx),
    };
    report.problems = problems::derive(&report);
    report.ok = !report
        .problems
        .iter()
        .any(|p| p.severity == Severity::Error);
    report
}
