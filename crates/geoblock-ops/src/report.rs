//! Contract: report types shared by several operations (apply, reconcile, problems) and the
//! step recorder that feeds both a report and the operation log.
//! Inputs: step names, timings, details. Outputs: serde-serialisable reports with snake_case
//! keys in declaration order; `Steps` writes one oplog event per recorded step.
//! Invariants: a `StepReport` is pushed for every step that ran, the failed one last.
//! Must not: print or read the clock other than through `Instant` for durations.

use std::time::{Duration, Instant};

use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::MapName;
use geoblock_kernel::verify::KernelState;
use geoblock_state::OpLog;
use serde::Serialize;

use crate::error::{Code, OpsError};
use crate::steplog::StepDetail;

/// Which transaction an apply ran.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApplyMode {
    None,
    Policy,
    Full,
    Rescue,
}

/// How the kernel was verified before the decision.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VerifyTier {
    Quick,
    Shallow,
    Deep,
    None,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct StepReport {
    pub name: String,
    pub ok: bool,
    pub duration_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ApplyReport {
    pub mode: ApplyMode,
    pub tier: VerifyTier,
    /// Always `healthy`: a report exists only when the applied table verified (`geoblock.v1`
    /// keeps the key).
    pub kernel_state: KernelState,
    pub detail: String,
    pub policy_hash: Sha256Hex,
    pub dataset_sha256: Sha256Hex,
    pub duration_ms: u64,
    pub steps: Vec<StepReport>,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct DeepReport {
    pub ran: bool,
    pub matches: Option<bool>,
    pub duration_ms: u64,
    pub mismatched: Vec<MapName>,
    pub repaired: bool,
    /// Code of the error that stopped the deep phase (`null` when it completed or did not
    /// run); phase 1 stays applied and reported.
    pub error_code: Option<Code>,
    /// Text of that error.
    pub error: Option<String>,
}

impl DeepReport {
    pub(crate) fn not_run() -> DeepReport {
        DeepReport {
            ran: false,
            matches: None,
            duration_ms: 0,
            mismatched: Vec::new(),
            repaired: false,
            error_code: None,
            error: None,
        }
    }

    /// Record `error` as the reason the deep phase stopped.
    pub(crate) fn fail(&mut self, error: &OpsError) {
        self.error_code = Some(error.code());
        self.error = Some(error.to_string());
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ReconcileReport {
    pub revision: u64,
    pub expired_overrides: u64,
    pub apply: ApplyReport,
    pub deep: DeepReport,
}

/// Options of `reconcile`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ReconcileOptions {
    /// Run the element dump now, whatever the age of the last deep proof.
    pub deep: bool,
    /// Skip every tier and replace the table.
    pub force_full: bool,
    /// Apply even when the SSH pre-check finds a live session the table would lock out.
    pub allow_lockout: bool,
}

/// How much a `Problem` matters; doctor is unhealthy with any `Error`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// A machine-readable finding of `doctor`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Problem {
    pub code: String,
    pub severity: Severity,
    pub message: String,
}

impl Problem {
    pub(crate) fn new(code: &str, severity: Severity, message: impl Into<String>) -> Problem {
        Problem {
            code: code.to_owned(),
            severity,
            message: message.into(),
        }
    }
}

pub(crate) fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Collects step reports and mirrors each into the operation log.
pub(crate) struct Steps<'a> {
    pub(crate) oplog: &'a mut OpLog,
    pub(crate) list: Vec<StepReport>,
}

impl<'a> Steps<'a> {
    pub(crate) fn new(oplog: &'a mut OpLog) -> Steps<'a> {
        Steps {
            oplog,
            list: Vec::new(),
        }
    }

    /// Record a step that started at `started`.
    pub(crate) fn record(
        &mut self,
        name: &str,
        ok: bool,
        started: Instant,
        detail: &StepDetail<'_>,
    ) {
        let elapsed = started.elapsed();
        self.oplog.step(name, ok, elapsed, detail);
        self.list.push(StepReport {
            name: name.to_owned(),
            ok,
            duration_ms: millis(elapsed),
        });
    }

    /// Run `action` as step `name`; `detail` describes a success, failures log the error code.
    pub(crate) fn run<T>(
        &mut self,
        name: &str,
        action: impl FnOnce() -> Result<T, OpsError>,
        detail: impl for<'t> FnOnce(&'t T) -> StepDetail<'t>,
    ) -> Result<T, OpsError> {
        let started = Instant::now();
        let result = action();
        match &result {
            Ok(item) => self.record(name, true, started, &detail(item)),
            Err(error) => {
                let failed = StepDetail::failed(error.code().as_str(), error);
                self.record(name, false, started, &failed);
            }
        }
        result
    }
}
