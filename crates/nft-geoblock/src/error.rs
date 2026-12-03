//! Contract: `CliError`, the one error type of the `nft-geoblock` crate.
//! Inputs: usage failures found by the argument parser, `OpsError` values (which also carry the
//! inner crates' errors, including argument validation done with `geoblock-core` types), log file
//! failures, stdout failures.
//! Outputs: a `Code` (its `as_str` is lower snake case), an English `Display` message, the
//! documented `ExitStatus`, and a structured `detail()` object for the JSON envelope.
//! Invariants: the exit status follows `Code::class`, one exhaustive match; wrapped `OpsError`s
//! keep their own code and class; `Code::all()` lists every code any command can report.
//! Must not: box foreign errors, print, or exit.

use core::fmt;
use std::path::PathBuf;

use geoblock_ops::ErrorClass;
use serde_json::{Value, json};

use crate::exit::ExitStatus;

/// The kind of usage error.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UsageCode {
    UnknownCommand,
    UnknownFlag,
    MissingArgument,
    UnexpectedArgument,
    InvalidValue,
}

impl UsageCode {
    /// Every usage code, in declaration order.
    pub const ALL: [UsageCode; 5] = [
        Self::UnknownCommand,
        Self::UnknownFlag,
        Self::MissingArgument,
        Self::UnexpectedArgument,
        Self::InvalidValue,
    ];

    /// Lower snake case text, listed by `nft-geoblock schema`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownCommand => "unknown_command",
            Self::UnknownFlag => "unknown_flag",
            Self::MissingArgument => "missing_argument",
            Self::UnexpectedArgument => "unexpected_argument",
            Self::InvalidValue => "invalid_value",
        }
    }
}

/// The machine-readable identity of a `CliError`: a usage code, the code of a wrapped
/// `OpsError`, or one of this crate's own codes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    Usage(UsageCode),
    Ops(geoblock_ops::Code),
    LogFileUnsafe,
    LogReadFailed,
    OutputFailed,
}

impl Code {
    /// Every code any command can report.
    #[must_use]
    pub fn all() -> Vec<Code> {
        UsageCode::ALL
            .map(Self::Usage)
            .into_iter()
            .chain(geoblock_ops::Code::all().into_iter().map(Self::Ops))
            .chain([Self::LogFileUnsafe, Self::LogReadFailed, Self::OutputFailed])
            .collect()
    }

    /// Lower snake case text, listed by `nft-geoblock schema`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Usage(code) => code.as_str(),
            Self::Ops(code) => code.as_str(),
            Self::LogFileUnsafe => "log_file_unsafe",
            Self::LogReadFailed => "log_read_failed",
            Self::OutputFailed => "output_failed",
        }
    }

    /// The class of an error with this code.
    #[must_use]
    pub const fn class(self) -> ErrorClass {
        match self {
            Self::Usage(_) => ErrorClass::Usage,
            Self::Ops(code) => code.class(),
            Self::LogFileUnsafe | Self::LogReadFailed | Self::OutputFailed => ErrorClass::Failed,
        }
    }
}

/// Every failure the CLI reports.
#[derive(Debug)]
pub enum CliError {
    /// The command line does not match the documented surface.
    Usage { code: UsageCode, message: String },
    /// An error from `geoblock-ops` or, wrapped by it, an inner crate.
    Ops(geoblock_ops::OpsError),
    /// A log file is a symlink or not a regular file.
    LogFileUnsafe { path: PathBuf, reason: String },
    /// A log file could not be read.
    LogReadFailed { path: PathBuf, message: String },
    /// Writing the result to stdout failed (other than a closed pipe).
    OutputFailed { message: String },
}

impl CliError {
    /// A usage error.
    #[must_use]
    pub fn usage(code: UsageCode, message: impl Into<String>) -> Self {
        Self::Usage {
            code,
            message: message.into(),
        }
    }

    /// The machine-readable code.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::Usage { code, .. } => Code::Usage(*code),
            Self::Ops(error) => Code::Ops(error.code()),
            Self::LogFileUnsafe { .. } => Code::LogFileUnsafe,
            Self::LogReadFailed { .. } => Code::LogReadFailed,
            Self::OutputFailed { .. } => Code::OutputFailed,
        }
    }

    /// The documented exit status.
    #[must_use]
    pub fn exit(&self) -> ExitStatus {
        ExitStatus::Error(self.code().class())
    }

    /// Structured extras for the JSON envelope; `{}` when there are none.
    #[must_use]
    pub fn detail(&self) -> Value {
        match self {
            Self::Usage { .. } | Self::OutputFailed { .. } => json!({}),
            Self::Ops(error) => error.detail(),
            Self::LogFileUnsafe { path, .. } | Self::LogReadFailed { path, .. } => {
                json!({"path": path.to_string_lossy()})
            }
        }
    }
}

impl From<geoblock_ops::OpsError> for CliError {
    fn from(error: geoblock_ops::OpsError) -> Self {
        Self::Ops(error)
    }
}

impl From<geoblock_core::error::CoreError> for CliError {
    fn from(error: geoblock_core::error::CoreError) -> Self {
        Self::Ops(geoblock_ops::OpsError::Core(error))
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage { message, .. } => f.write_str(message),
            Self::Ops(error) => write!(f, "{error}"),
            Self::LogFileUnsafe { path, reason } => {
                write!(f, "refusing to read log file {}: {reason}", path.display())
            }
            Self::LogReadFailed { path, message } => {
                write!(f, "cannot read log file {}: {message}", path.display())
            }
            Self::OutputFailed { message } => write!(f, "cannot write the result: {message}"),
        }
    }
}
