//! Contract: crate root of `geoblock-ops`, the orchestration layer (PLAN.md sections 2.4, 2.5, 4):
//! desired state, apply (full, policy, rescue), reconcile tiers, mutate-and-apply, the SSH
//! pre-check, status, doctor, the effective configuration, boot restore, update and the
//! installation of the binary and its units. Every operation returns data
//! (`Serialize` reports) or `OpsError`.
//! Inputs: `Ctx` (settings + program paths), an `OpLog` for writers, `now`.
//! Invariants: writers take the writer lock themselves; the kernel is written only through
//! `geoblock_kernel::nft::apply` with scripts rendered by `geoblock-core`.
//! Must not: parse arguments, print, or exit the process.

#![forbid(unsafe_code)]

mod apply;
mod boot;
mod config;
mod ctx;
mod decide;
mod deep;
mod desired;
mod doctor;
mod error;
mod explain;
mod install;
mod legacy;
mod list;
mod logd;
mod mutate;
mod observe;
mod reconcile;
mod record;
mod recover;
mod render;
mod report;
mod sshguard;
mod status;
mod steplog;
#[cfg(test)]
mod unit_limits;
mod update;

pub use boot::{BootReport, boot_restore};
pub use config::{ConfigEntry, ConfigReport, config_report};
pub use ctx::{Ctx, Origin};
pub use doctor::{
    ConfigSection, DatabaseSection, DatasetSection, DeepSummary, DoctorReport, FileFacts,
    ForeignTableEntry, ForeignTablesSection, HooksSection, KernelSection, LockSection,
    LogPipelineSection, OperationsSection, PathEntry, PathsSection, PerFamily, PolicySection,
    SshSection, UNITS, UnitsSection, VersionSection, doctor,
};
pub use error::{Code, ErrorClass, OpsError};
pub use explain::{Explanation, MatchedRule, explain};
pub use install::{
    INSTALLED_BINARY, InstallAction, InstallFile, InstallKind, InstallOptions, InstallReport,
    install,
};
pub use legacy::{LegacyFile, LegacyLoggingReport, LegacyOutcome, remove_legacy_logging};
pub use list::{CountryRow, list};
pub use logd::{LOGD_COMMAND, LogdReport, Tally, logd};
pub use mutate::{MutationReport, PolicyRequest, apply_request};
pub use reconcile::reconcile;
pub use recover::{MigrateDbReport, RecoverReport, migrate_db, recover_publication};
pub use render::{CheckReport, check, counters, foreign_view, render};
pub use report::{
    ApplyMode, ApplyReport, DeepReport, Problem, ReconcileOptions, ReconcileReport, Severity,
    StepReport, VerifyTier,
};
pub use sshguard::{LockedOutSession, SessionVerdict};
pub use status::{DatasetStatus, KernelStatus, StatusReport, status};
pub use update::{Publication, UpdateReport, update};
