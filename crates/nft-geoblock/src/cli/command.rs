//! Contract: the parsed form of a `nft-geoblock` command line: `GlobalOptions`, `Command` (one
//! variant per documented command) and `Invocation`.
//! Inputs: built by `args`/`build` only. Outputs: values matched by `cmd::execute`.
//! Invariants: every value inside a `Command` is already validated (country codes, durations,
//! addresses).
//! Must not: carry unvalidated text where a domain type exists.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use geoblock_core::action::{Action, RuleKind};
use geoblock_ops::{InstallOptions, PolicyRequest};

use crate::cli::spec::CommandSpec;
use crate::logs::LogsOptions;

/// Default of `admin probe-tcp --timeout-ms`.
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 3_000;

/// Flags that apply to every command.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct GlobalOptions {
    pub json: bool,
}

/// One parsed command.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Command {
    /// Help for nft-geoblock (`None`), a group (`admin`) or one command.
    Help {
        topic: Option<&'static str>,
    },
    Version,
    Schema {
        markdown: bool,
    },
    Status,
    Doctor {
        deep: bool,
    },
    List {
        filter: Option<String>,
        action: Option<Action>,
        kind: Option<RuleKind>,
    },
    /// `allow`, `block`, `remove`, `allow-all`, `block-all`.
    Policy {
        request: PolicyRequest,
        allow_lockout: bool,
    },
    Explain {
        address: String,
    },
    Counters {
        nonzero: bool,
    },
    Render {
        include_script: bool,
    },
    Check,
    Reconcile {
        deep: bool,
        force_full: bool,
        allow_lockout: bool,
    },
    Update {
        apply: bool,
        allow_lockout: bool,
        url: Option<String>,
    },
    Config,
    Logs(LogsOptions),
    Logd,
    AdminBootRestore,
    AdminRecoverPublication,
    AdminRemoveLegacyLogging,
    AdminMigrateDb {
        database: Option<PathBuf>,
        drop_legacy: bool,
    },
    AdminProbeTcp {
        target: SocketAddr,
        source: Option<IpAddr>,
        timeout_ms: u64,
        expect_prefix: Option<String>,
    },
    AdminForeignView {
        elements: bool,
    },
    AdminInstall(InstallOptions),
}

/// A successful parse.
#[derive(Clone, Debug)]
pub struct Invocation {
    pub globals: GlobalOptions,
    /// The spec of the command (`spec::HELP` for every help form); its name is the envelope
    /// `command`.
    pub spec: &'static CommandSpec,
    pub command: Command,
}
