//! Contract: the single error type of `geoblock-ops` and its mapping to error classes.
//! Inputs: errors of the inner crates (`CoreError`, `StateError`, `DatasetError`, `KernelError`)
//! and orchestration failures. Outputs: `OpsError` with a hand-written `Display`, a stable
//! `Code` (wrapped errors return the inner crate's code) and structured `detail()`.
//! Invariants: the class of an error is `Code::class`, one exhaustive match over every code of every crate;
//! `Code::all()` is built from the inner crates' `Code::ALL` and this crate's own codes; a `DatasetError::Core`/`State` is unwrapped into `OpsError::Core`/`State`
//! on conversion, so the inner code reaches the caller; a `SavedNotApplied` is made from its
//! cause by `OpsError::saved_not_applied`, whose text claims nothing the failed apply does not
//! prove (not that nothing was changed, nor which table the kernel holds).
//! Must not: box foreign errors, panic, or hide the inner error's text.

use core::fmt;
use std::collections::BTreeSet;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::SetName;
use geoblock_core::country::CountryCode;
use geoblock_core::error::{Code as CoreCode, CoreError};
use geoblock_dataset::DatasetError;
use geoblock_dataset::error::Code as DatasetCode;
use geoblock_kernel::KernelError;
use geoblock_kernel::error::Code as KernelCode;
use geoblock_kernel::verify::KernelState;
use geoblock_state::StateError;
use geoblock_state::error::Code as StateCode;
use serde::{Serialize, Serializer};
use serde_json::{Value, json};

use crate::sshguard::LockedOutSession;

/// How the CLI maps an error to an exit code (`docs/cli-schema.md`, "Exit codes").
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Failed,
    Usage,
    Unhealthy,
    Busy,
    SavedNotApplied,
    Precondition,
}

/// Every failure `geoblock-ops` reports.
#[derive(Debug)]
pub enum OpsError {
    Core(CoreError),
    State(StateError),
    Dataset(DatasetError),
    Kernel(KernelError),
    /// The operation needs root.
    NotRoot,
    /// The store catalog is empty (no dataset was ever published).
    EmptyCatalog,
    /// `block-all --except` named countries outside the catalog (sorted).
    UnknownExceptCountry(Vec<CountryCode>),
    /// The kernel is not in the required state.
    KernelUnhealthy {
        state: KernelState,
        detail: String,
    },
    /// The policy was stored (at `revision`), or the dataset `dataset_sha256` was published,
    /// but applying or verifying it failed.
    SavedNotApplied {
        revision: u64,
        dataset_sha256: Option<Sha256Hex>,
        cause_code: Code,
        cause: String,
    },
    /// Neither the policy nor the rescue table could be installed at boot.
    RescueFailed(String),
    /// A deep mismatch was repaired by a full apply, and a dump of the new table still differs
    /// in these sets (sorted).
    DeepRepairUnverified(Vec<SetName>),
    /// The table about to be enforced would refuse new connections from the source of a live
    /// SSH session of this host; nothing was stored or applied. `unread` is why the table in
    /// force could not be asked whether it accepts them, when it could not.
    SshLockout {
        sessions: Vec<LockedOutSession>,
        unread: Option<String>,
    },
    /// `admin install` could not put the installation in place; the text says which path,
    /// why, and what state it left.
    InstallFailed(String),
}

impl From<CoreError> for OpsError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}

impl From<StateError> for OpsError {
    fn from(error: StateError) -> Self {
        Self::State(error)
    }
}

impl From<KernelError> for OpsError {
    fn from(error: KernelError) -> Self {
        Self::Kernel(error)
    }
}

impl From<DatasetError> for OpsError {
    fn from(error: DatasetError) -> Self {
        match error {
            DatasetError::Core(inner) => Self::Core(inner),
            DatasetError::State(inner) => Self::State(inner),
            other => Self::Dataset(other),
        }
    }
}

/// The machine-readable identity of an `OpsError`: the inner crate's code for a wrapped error,
/// or one of this crate's own codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    Core(CoreCode),
    State(StateCode),
    Dataset(DatasetCode),
    Kernel(KernelCode),
    NotRoot,
    EmptyCatalog,
    UnknownExceptCountry,
    KernelUnhealthy,
    SavedNotApplied,
    RescueFailed,
    DeepRepairUnverified,
    SshLockout,
    InstallFailed,
}

impl Code {
    /// This crate's own codes.
    const OWN: [Code; 9] = [
        Self::NotRoot,
        Self::EmptyCatalog,
        Self::UnknownExceptCountry,
        Self::KernelUnhealthy,
        Self::SavedNotApplied,
        Self::RescueFailed,
        Self::DeepRepairUnverified,
        Self::SshLockout,
        Self::InstallFailed,
    ];

    /// Every code an `OpsError` can carry. `DatasetError::Core`/`State` are unwrapped by
    /// `From`, so their own codes never surface.
    #[must_use]
    pub fn all() -> Vec<Code> {
        let dataset = DatasetCode::ALL
            .into_iter()
            .filter(|code| !matches!(code, DatasetCode::Core | DatasetCode::State))
            .map(Self::Dataset);
        CoreCode::ALL
            .map(Self::Core)
            .into_iter()
            .chain(StateCode::ALL.map(Self::State))
            .chain(dataset)
            .chain(KernelCode::ALL.map(Self::Kernel))
            .chain(Self::OWN)
            .collect()
    }

    /// Lower snake case text, listed by `nft-geoblock schema`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core(code) => code.as_str(),
            Self::State(code) => code.as_str(),
            Self::Dataset(code) => code.as_str(),
            Self::Kernel(code) => code.as_str(),
            Self::NotRoot => "not_root",
            Self::EmptyCatalog => "empty_catalog",
            Self::UnknownExceptCountry => "unknown_except_country",
            Self::KernelUnhealthy => "kernel_unhealthy",
            Self::SavedNotApplied => "saved_not_applied",
            Self::RescueFailed => "rescue_failed",
            Self::DeepRepairUnverified => "deep_repair_unverified",
            Self::SshLockout => "ssh_lockout",
            Self::InstallFailed => "install_failed",
        }
    }

    /// The class of an error with this code.
    #[must_use]
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::State(StateCode::LockBusy) => ErrorClass::Busy,
            Self::State(
                StateCode::DatabaseUnavailable
                | StateCode::DatabaseNeedsMigration
                | StateCode::InstallTransactionPending,
            )
            | Self::Dataset(DatasetCode::DatasetMissing)
            | Self::Kernel(KernelCode::HostNetnsRefused)
            | Self::NotRoot
            | Self::EmptyCatalog
            | Self::SshLockout => ErrorClass::Precondition,
            Self::Core(
                CoreCode::InvalidCountryCode
                | CoreCode::ProtectedCountry
                | CoreCode::InvalidAction
                | CoreCode::InvalidDuration
                | CoreCode::DurationOutOfRange
                | CoreCode::InvalidTimestamp
                | CoreCode::InvalidCidr
                | CoreCode::InvalidAddress,
            )
            | Self::State(StateCode::UnknownCountry)
            | Self::Dataset(DatasetCode::FetchUrlRefused)
            | Self::UnknownExceptCountry => ErrorClass::Usage,
            Self::KernelUnhealthy | Self::DeepRepairUnverified => ErrorClass::Unhealthy,
            Self::SavedNotApplied => ErrorClass::SavedNotApplied,
            Self::Core(
                CoreCode::InvalidSha256
                | CoreCode::InvalidRate
                | CoreCode::UncoveredNetwork
                | CoreCode::ForeignTableInScript
                | CoreCode::OverlappingIntervals
                | CoreCode::ProtectedCountryWithoutRanges
                | CoreCode::PolicyCountryNotInDataset,
            )
            | Self::State(
                StateCode::InvalidPersistedExpiry
                | StateCode::InvalidPersistedRow
                | StateCode::Sqlite
                | StateCode::IntegrityCheckFailed
                | StateCode::RevisionConflict
                | StateCode::InvalidRuntimeValue
                | StateCode::LockUnsafe
                | StateCode::LockNested
                | StateCode::Io
                | StateCode::InvalidSetting
                | StateCode::InvalidConfig,
            )
            | Self::Dataset(
                DatasetCode::InvalidBundle
                | DatasetCode::HashMismatch
                | DatasetCode::DatasetIncomplete
                | DatasetCode::KrSanityThreshold
                | DatasetCode::KrAddressCeiling
                | DatasetCode::JournalInvalid
                | DatasetCode::PublicationFailed
                | DatasetCode::FetchHttpStatus
                | DatasetCode::FetchFailed
                | DatasetCode::FetchTooLarge
                | DatasetCode::FetchNoValidators
                | DatasetCode::MmdbInvalid
                | DatasetCode::MmdbTooManyNetworks
                | DatasetCode::Io
                | DatasetCode::Core
                | DatasetCode::State,
            )
            | Self::Kernel(
                KernelCode::ProgramMissing
                | KernelCode::ProgramFailed
                | KernelCode::Timeout
                | KernelCode::OutputParse
                | KernelCode::Netlink
                | KernelCode::SetMissing
                | KernelCode::SetInvalid
                | KernelCode::TableAbsent
                | KernelCode::ForeignObjectRefused
                | KernelCode::SshConfig
                | KernelCode::Io
                | KernelCode::InvalidProgramPath,
            )
            | Self::RescueFailed
            | Self::InstallFailed => ErrorClass::Failed,
        }
    }
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl OpsError {
    /// The machine-readable code; wrapped errors return the inner code.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::Core(inner) => Code::Core(inner.code()),
            Self::State(inner) => Code::State(inner.code()),
            Self::Dataset(inner) => Code::Dataset(inner.code()),
            Self::Kernel(inner) => Code::Kernel(inner.code()),
            Self::NotRoot => Code::NotRoot,
            Self::EmptyCatalog => Code::EmptyCatalog,
            Self::UnknownExceptCountry(_) => Code::UnknownExceptCountry,
            Self::KernelUnhealthy { .. } => Code::KernelUnhealthy,
            Self::SavedNotApplied { .. } => Code::SavedNotApplied,
            Self::RescueFailed(_) => Code::RescueFailed,
            Self::DeepRepairUnverified(_) => Code::DeepRepairUnverified,
            Self::SshLockout { .. } => Code::SshLockout,
            Self::InstallFailed(_) => Code::InstallFailed,
        }
    }

    /// `SavedNotApplied` for the reconcile failure `error` after the policy was stored (at
    /// `revision`) or the dataset `dataset_sha256` was published.
    pub(crate) fn saved_not_applied(
        revision: u64,
        dataset_sha256: Option<Sha256Hex>,
        error: &OpsError,
    ) -> OpsError {
        let cause = match error {
            // The refusal alone would say that nothing was changed.
            Self::SshLockout { sessions, unread } => lockout_text(sessions, unread.as_deref(), ""),
            other => other.to_string(),
        };
        Self::SavedNotApplied {
            revision,
            dataset_sha256,
            cause_code: error.code(),
            cause,
        }
    }

    /// Structured extras; `{}` when there are none.
    #[must_use]
    pub fn detail(&self) -> Value {
        match self {
            Self::State(StateError::LockBusy { path, holder_pid }) => {
                json!({"lock_path": path.display().to_string(), "holder_pid": holder_pid})
            }
            Self::UnknownExceptCountry(codes) => json!({ "countries": codes }),
            Self::KernelUnhealthy { state, detail } => json!({"state": state, "detail": detail}),
            Self::DeepRepairUnverified(sets) => json!({ "mismatched": sets }),
            Self::SshLockout { sessions, .. } => json!({ "sessions": sessions }),
            Self::SavedNotApplied {
                revision,
                dataset_sha256,
                cause_code,
                ..
            } => match dataset_sha256 {
                Some(sha) => json!({
                    "revision": revision,
                    "dataset_sha256": sha,
                    "cause_code": cause_code,
                }),
                None => json!({"revision": revision, "cause_code": cause_code}),
            },
            _ => json!({}),
        }
    }
}

/// The text of an SSH pre-check refusal: the sessions and the ways out. `outcome` follows the
/// sentence that names the sessions (`"; nothing was changed"`, or nothing); `unread` is why the
/// table in force could not be asked about them.
fn lockout_text(sessions: &[LockedOutSession], unread: Option<&str>, outcome: &str) -> String {
    let sources: Vec<String> = sessions
        .iter()
        .map(|session| match session.country {
            Some(code) => format!("{} ({code})", session.address),
            None => format!("{} (no country)", session.address),
        })
        .collect();
    let countries: BTreeSet<CountryCode> = sessions.iter().filter_map(|s| s.country).collect();
    let allow = if countries.is_empty() {
        String::new()
    } else {
        let commands: Vec<String> = countries
            .iter()
            .map(|code| format!("nft-geoblock allow {code}"))
            .collect();
        format!("Allow the source first ({}), or ", commands.join(", "))
    };
    let unread = unread.map_or_else(String::new, |cause| {
        format!(
            "The table in force could not be read, so it counts as accepting them now ({cause}). "
        )
    });
    format!(
        "refused: new SSH connections from {} would be dropped, and a live SSH session of this \
         host comes from there{outcome}. {unread}{allow}repeat with --allow-lockout to apply \
         anyway (the established session stays open, new connections from there are dropped)",
        sources.join(", ")
    )
}

impl fmt::Display for OpsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(inner) => inner.fmt(f),
            Self::State(inner) => inner.fmt(f),
            Self::Dataset(inner) => inner.fmt(f),
            Self::Kernel(inner) => inner.fmt(f),
            Self::NotRoot => write!(f, "this command must run as root"),
            Self::EmptyCatalog => write!(
                f,
                "the country catalog is empty: run nft-geoblock update first"
            ),
            Self::UnknownExceptCountry(codes) => {
                let names: Vec<&str> = codes.iter().map(CountryCode::as_str).collect();
                write!(f, "unknown excepted countries: {}", names.join(", "))
            }
            Self::KernelUnhealthy { state, detail } => {
                write!(f, "kernel firewall is {}: {detail}", state.as_str())
            }
            Self::SavedNotApplied {
                revision,
                dataset_sha256,
                cause,
                ..
            } => {
                match dataset_sha256 {
                    Some(sha) => write!(f, "dataset {sha} published (revision {revision})")?,
                    None => write!(f, "policy saved (revision {revision})")?,
                }
                write!(
                    f,
                    " but not applied: {cause}; fix the cause and run nft-geoblock reconcile \
                     (nft-geoblock status shows what the kernel enforces)"
                )
            }
            Self::RescueFailed(text) => {
                write!(f, "boot rescue table could not be installed: {text}")
            }
            Self::InstallFailed(text) => write!(f, "installation failed: {text}"),
            Self::DeepRepairUnverified(sets) => write!(
                f,
                "the table applied to repair a deep mismatch still differs in set elements: {}; \
                 drift is recorded",
                SetName::join(sets)
            ),
            Self::SshLockout { sessions, unread } => f.write_str(&lockout_text(
                sessions,
                unread.as_deref(),
                "; nothing was changed",
            )),
        }
    }
}

impl std::error::Error for OpsError {}

#[cfg(test)]
mod tests;
