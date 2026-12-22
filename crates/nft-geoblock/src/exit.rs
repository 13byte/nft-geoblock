//! Contract: the documented process exit codes of `nft-geoblock` (`docs/cli-schema.md`).
//! Inputs: an `ErrorClass` from `geoblock-ops`, or a command's own health verdict.
//! Outputs: `ExitStatus`, its numeric code, stable name and meaning (listed by `nft-geoblock schema`).
//! Invariants: codes 0..=6 are fixed forever; `ALL` lists each exactly once in code order.
//! Must not: call `process::exit` (the binary returns `ExitCode` from `main`).

use std::process::ExitCode;

use geoblock_ops::ErrorClass;

/// One documented exit code: success, or the class of the error (or of the unhealthy report).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitStatus {
    Success,
    Error(ErrorClass),
}

impl ExitStatus {
    /// Every exit status in code order.
    pub const ALL: [ExitStatus; 7] = [
        Self::Success,
        Self::Error(ErrorClass::Failed),
        Self::Error(ErrorClass::Usage),
        Self::Error(ErrorClass::Unhealthy),
        Self::Error(ErrorClass::Busy),
        Self::Error(ErrorClass::SavedNotApplied),
        Self::Error(ErrorClass::Precondition),
    ];

    /// Numeric process exit code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Error(ErrorClass::Failed) => 1,
            Self::Error(ErrorClass::Usage) => 2,
            Self::Error(ErrorClass::Unhealthy) => 3,
            Self::Error(ErrorClass::Busy) => 4,
            Self::Error(ErrorClass::SavedNotApplied) => 5,
            Self::Error(ErrorClass::Precondition) => 6,
        }
    }

    /// Stable lower snake case name (also the error class name in `nft-geoblock schema`).
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error(ErrorClass::Failed) => "failed",
            Self::Error(ErrorClass::Usage) => "usage",
            Self::Error(ErrorClass::Unhealthy) => "unhealthy",
            Self::Error(ErrorClass::Busy) => "busy",
            Self::Error(ErrorClass::SavedNotApplied) => "saved_not_applied",
            Self::Error(ErrorClass::Precondition) => "precondition",
        }
    }

    /// One English sentence for `nft-geoblock schema` and the generated documentation.
    #[must_use]
    pub fn meaning(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Error(ErrorClass::Failed) => "operation failed (I/O, kernel, network)",
            Self::Error(ErrorClass::Usage) => {
                "usage or validation error (unknown command or flag, bad country, bad duration, \
                 protected country, refused fetch URL)"
            }
            Self::Error(ErrorClass::Unhealthy) => {
                "unhealthy: status, doctor or check reported drift, a bad dataset or a rejected \
                 script, or reconcile's deep check stopped on an error (the report is still \
                 printed with ok:true), or an apply left a table that does not verify (error \
                 kernel_unhealthy or deep_repair_unverified; exit 5 when a policy change or a \
                 dataset had been saved)"
            }
            Self::Error(ErrorClass::Busy) => "busy: the writer lock is held by another process",
            Self::Error(ErrorClass::SavedNotApplied) => {
                "state saved but kernel apply or verification failed"
            }
            Self::Error(ErrorClass::Precondition) => {
                "precondition: missing database or dataset, not root, installer transaction \
                 pending, a change refused by the SSH pre-check (ssh_lockout)"
            }
        }
    }

    /// The process exit code.
    pub fn exit_code(self) -> ExitCode {
        ExitCode::from(self.code())
    }
}
