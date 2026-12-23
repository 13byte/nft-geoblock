//! Contract: the single error type of `geoblock-kernel`.
//! Inputs: failures of child programs, netlink, file I/O and parsers in this crate.
//! Outputs: `KernelError` with a hand-written `Display` and a `code()`: one `Code` per variant,
//! whose `as_str` is lower snake case.
//! Invariants: `Code::ALL` lists every code; messages never contain an nft script body or
//! the stdin of a child program, only argv[0], exit status and trimmed stderr.
//! Must not: wrap foreign error types by value (`io::Error` is reduced to kind + text).

use std::fmt;

use serde::{Serialize, Serializer};

/// Longest stderr excerpt kept in an error message, in bytes.
pub const STDERR_LIMIT: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KernelError {
    /// The program could not be started because it does not exist.
    ProgramMissing { program: String },
    /// The program ran and exited non-zero (or was killed by a signal: status 128 + signal).
    ProgramFailed {
        program: String,
        status: i32,
        stderr: String,
    },
    /// The program did not finish in time; it was killed and reaped.
    Timeout { program: String, seconds: u64 },
    /// A program or the kernel produced output this crate cannot interpret.
    OutputParse { what: String, detail: String },
    /// A netlink socket operation or a kernel netlink reply failed with `errno`.
    Netlink { errno: i32, context: String },
    /// A netlink dump named a set that does not exist (ENOENT).
    SetMissing { table: String, set: String },
    /// A set dump decoded, but its elements are not those of a plain interval set;
    /// `interrupted` is the dump's `NLM_F_DUMP_INTR` flag.
    SetInvalid {
        set: String,
        detail: String,
        interrupted: bool,
    },
    /// The owned table `inet geoblock` does not exist.
    TableAbsent,
    /// A kernel-changing entry point was called in the host network namespace.
    HostNetnsRefused,
    /// An operation would have touched an object this tool does not own.
    ForeignObjectRefused { object: String },
    /// The effective sshd configuration is unreadable or malformed.
    SshConfig { detail: String },
    /// A file or process I/O operation failed.
    Io { context: String, detail: String },
    /// A program path override (`GEOBLOCK_NFT`, ...) is refused: not an absolute path, or not a
    /// regular file owned by root or the effective user and writable by its owner only.
    InvalidProgramPath {
        name: String,
        value: String,
        reason: String,
    },
}

/// The stable machine-readable identity of a `KernelError` (one per variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    ProgramMissing,
    ProgramFailed,
    Timeout,
    OutputParse,
    Netlink,
    SetMissing,
    SetInvalid,
    TableAbsent,
    HostNetnsRefused,
    ForeignObjectRefused,
    SshConfig,
    Io,
    InvalidProgramPath,
}

impl Code {
    /// Every code, in declaration order.
    pub const ALL: [Code; 13] = [
        Self::ProgramMissing,
        Self::ProgramFailed,
        Self::Timeout,
        Self::OutputParse,
        Self::Netlink,
        Self::SetMissing,
        Self::SetInvalid,
        Self::TableAbsent,
        Self::HostNetnsRefused,
        Self::ForeignObjectRefused,
        Self::SshConfig,
        Self::Io,
        Self::InvalidProgramPath,
    ];

    /// Lower snake case text, listed by `nft-geoblock schema`; never changes once published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProgramMissing => "program_missing",
            Self::ProgramFailed => "program_failed",
            Self::Timeout => "program_timeout",
            Self::OutputParse => "kernel_output_parse",
            Self::Netlink => "netlink_error",
            Self::SetMissing => "netlink_set_missing",
            Self::SetInvalid => "map_elements_invalid",
            Self::TableAbsent => "owned_table_absent",
            Self::HostNetnsRefused => "host_netns_refused",
            Self::ForeignObjectRefused => "foreign_object_refused",
            Self::SshConfig => "sshd_config_invalid",
            Self::Io => "kernel_io",
            Self::InvalidProgramPath => "invalid_program_path",
        }
    }
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl KernelError {
    /// The machine-readable code of this variant.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::ProgramMissing { .. } => Code::ProgramMissing,
            Self::ProgramFailed { .. } => Code::ProgramFailed,
            Self::Timeout { .. } => Code::Timeout,
            Self::OutputParse { .. } => Code::OutputParse,
            Self::Netlink { .. } => Code::Netlink,
            Self::SetMissing { .. } => Code::SetMissing,
            Self::SetInvalid { .. } => Code::SetInvalid,
            Self::TableAbsent => Code::TableAbsent,
            Self::HostNetnsRefused => Code::HostNetnsRefused,
            Self::ForeignObjectRefused { .. } => Code::ForeignObjectRefused,
            Self::SshConfig { .. } => Code::SshConfig,
            Self::Io { .. } => Code::Io,
            Self::InvalidProgramPath { .. } => Code::InvalidProgramPath,
        }
    }

    pub(crate) fn io(context: impl Into<String>, error: &std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            detail: error.to_string(),
        }
    }

    pub(crate) fn parse(what: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::OutputParse {
            what: what.into(),
            detail: detail.into(),
        }
    }

    pub(crate) fn netlink(context: impl Into<String>, error: &std::io::Error) -> Self {
        Self::Netlink {
            errno: error.raw_os_error().unwrap_or(0),
            context: context.into(),
        }
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProgramMissing { program } => write!(f, "program not found: {program}"),
            Self::ProgramFailed {
                program,
                status,
                stderr,
            } => {
                if stderr.is_empty() {
                    write!(f, "{program} exited with status {status}")
                } else {
                    write!(f, "{program} exited with status {status}: {stderr}")
                }
            }
            Self::Timeout { program, seconds } => {
                write!(
                    f,
                    "{program} did not finish within {seconds} s and was killed"
                )
            }
            Self::OutputParse { what, detail } => write!(f, "cannot parse {what}: {detail}"),
            Self::Netlink { errno, context } => {
                write!(f, "netlink {context} failed: errno {errno}")?;
                // `io::Error` says "<text> (os error <n>)".
                let text = std::io::Error::from_raw_os_error(*errno).to_string();
                match text.split_once(" (os error") {
                    Some((text, _)) if *errno != 0 => write!(f, " ({text})"),
                    _ => Ok(()),
                }
            }
            Self::SetMissing { table, set } => {
                write!(f, "set {set} does not exist in table {table}")
            }
            Self::SetInvalid {
                set,
                detail,
                interrupted,
            } => {
                write!(f, "set {set} is not a valid interval set: {detail}")?;
                if *interrupted {
                    write!(f, " (the dump was interrupted)")?;
                }
                Ok(())
            }
            Self::TableAbsent => write!(f, "table inet geoblock does not exist"),
            Self::HostNetnsRefused => {
                write!(
                    f,
                    "refusing to change kernel state in the host network namespace"
                )
            }
            Self::ForeignObjectRefused { object } => {
                write!(
                    f,
                    "refusing to touch an object this tool does not own: {object}"
                )
            }
            Self::SshConfig { detail } => write!(f, "{detail}"),
            Self::Io { context, detail } => write!(f, "{context}: {detail}"),
            Self::InvalidProgramPath {
                name,
                value,
                reason,
            } => write!(f, "invalid setting {name}={value:?}: {reason}"),
        }
    }
}

impl std::error::Error for KernelError {}

/// Trims surrounding whitespace and caps the excerpt at `STDERR_LIMIT` bytes on a char boundary.
pub(crate) fn trimmed_excerpt(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    if trimmed.len() <= STDERR_LIMIT {
        return trimmed.to_owned();
    }
    let cut = trimmed.floor_char_boundary(STDERR_LIMIT);
    format!("{}...", &trimmed[..cut])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn excerpt_is_trimmed_and_bounded_on_char_boundary() {
        assert_eq!(trimmed_excerpt(b"  Error: x\n\n"), "Error: x");
        let long = "\u{e9}".repeat(STDERR_LIMIT);
        let excerpt = trimmed_excerpt(long.as_bytes());
        assert!(excerpt.len() <= STDERR_LIMIT + 3);
        assert!(excerpt.ends_with("..."));
    }
}
