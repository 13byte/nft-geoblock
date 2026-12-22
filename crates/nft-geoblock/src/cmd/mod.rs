//! Contract: dispatch of one parsed `Command` to its module, and the helpers they share.
//! Inputs: the `Invocation`, the process environment, stdout for streaming commands.
//! Outputs: a `Reply` (what to print and the exit status) or a `CliError`.
//! Invariants: a command whose spec says `needs_root` fails with `not_root` for a non-root
//! caller before the environment is read or anything is opened (`admin install` only when it
//! installs into the running system: not with `--dry-run` or `--root`); the `GEOBLOCK_*` variables and
//! the configuration file they locate are resolved only by commands that build a `Ctx` and by
//! `config` (`help`, `version`, `schema` and `admin probe-tcp` never read them); when they
//! cannot be resolved the command fails with that error, except `admin boot-restore`, which
//! then installs the rescue table on a host without a table (`geoblock_ops::boot_rescue`); the clock is read once per command,
//! by the caller, and passed down; writer commands open the operation log before calling
//! `geoblock-ops` and finish it after rendering (ok when the exit status is 0; a failure with
//! its error code), and so does `admin install` when it changes the running system; JSON or text is chosen once from `GlobalOptions::json`.
//! Must not: contain policy, kernel or orchestration logic (that is `geoblock-ops`), or print
//! (except `logs`, which streams).

pub mod admin;
pub mod check;
pub mod config;
pub mod counters;
pub mod doctor;
pub mod explain;
pub mod info;
pub mod list;
pub mod logd;
pub mod logs;
pub mod policy;
pub mod reconcile;
pub mod render;
pub mod status;
pub mod update;

use std::collections::BTreeMap;
use std::ffi::OsString;

use geoblock_core::script::NftScript;
use geoblock_core::time::UtcSecond;
use geoblock_ops::{Ctx, ErrorClass, OpsError, ReconcileOptions};
use geoblock_state::StateError;
use geoblock_state::oplog::OpLog;
use serde::Serialize;

use crate::cli::command::{Command, Invocation};
use crate::cli::{output, text};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// What a command prints on stdout.
#[derive(Debug)]
pub enum Body {
    /// Printed as is, followed by a newline when it does not end with one.
    Text(String),
    /// The nft script text, printed as is.
    Script(NftScript),
    /// Already streamed (`logs`).
    Empty,
}

/// The result of a command that worked.
#[derive(Debug)]
pub struct Reply {
    pub body: Body,
    pub exit: ExitStatus,
}

/// Output mode and command name of the current invocation.
#[derive(Clone, Copy, Debug)]
pub struct Out {
    pub json: bool,
    pub command: &'static str,
}

impl Out {
    /// A data reply: the envelope in JSON mode, `text(data)` otherwise.
    pub fn data<T: Serialize>(
        self,
        data: &T,
        exit: ExitStatus,
        text: impl FnOnce(&T) -> String,
    ) -> Reply {
        let body = if self.json {
            output::success(self.command, data)
        } else {
            text(data)
        };
        Reply {
            body: Body::Text(body),
            exit,
        }
    }

    /// A data reply rendered as `key: value` lines in text mode.
    pub fn plain<T: Serialize>(self, data: &T, exit: ExitStatus) -> Reply {
        self.data(data, exit, text::key_values)
    }
}

/// Exit status from a health verdict (`HEALTH_COMMANDS`).
#[must_use]
pub fn health(healthy: bool) -> ExitStatus {
    if healthy {
        ExitStatus::Success
    } else {
        ExitStatus::Error(ErrorClass::Unhealthy)
    }
}

/// The `GEOBLOCK_*` variables of `env`; a non-UTF-8 one is `invalid_setting`.
pub fn nft_geoblock_env(
    env: &[(OsString, OsString)],
) -> Result<BTreeMap<String, String>, OpsError> {
    let mut map = BTreeMap::new();
    for (name, value) in env {
        let Some(name) = name.to_str().filter(|name| name.starts_with("GEOBLOCK_")) else {
            continue;
        };
        let text = value.to_str().ok_or_else(|| StateError::InvalidSetting {
            name: name.to_owned(),
            value: value.to_string_lossy().into_owned(),
        })?;
        map.insert(name.to_owned(), text.to_owned());
    }
    Ok(map)
}

/// The `Ctx` for this invocation: the configuration file, overridden by the environment.
pub fn context(env: &[(OsString, OsString)]) -> Result<Ctx, OpsError> {
    Ctx::load(&nft_geoblock_env(env)?)
}

/// Run a writer: open the operation log, call `geoblock-ops`, render, finish the log (ok when
/// the reply exits 0; a failure with its error code).
pub fn write<T>(
    ctx: &Ctx,
    out: Out,
    call: impl FnOnce(&mut OpLog) -> Result<T, OpsError>,
    render: impl FnOnce(&T) -> Reply,
) -> Result<Reply, CliError> {
    let mut log = OpLog::start(&ctx.settings, out.command);
    match call(&mut log) {
        Ok(report) => {
            let reply = render(&report);
            log.finish(reply.exit == ExitStatus::Success, None);
            Ok(reply)
        }
        Err(error) => {
            log.finish(false, Some(error.code().as_str()));
            Err(error.into())
        }
    }
}

/// Execute one invocation. `now` is the single clock reading of this command.
pub fn execute(
    invocation: &Invocation,
    env: Vec<(OsString, OsString)>,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    let globals = &invocation.globals;
    let out = Out {
        json: globals.json,
        command: invocation.spec.name,
    };
    let needs_root = match &invocation.command {
        // Only an installation into the running system needs root.
        Command::AdminInstall(options) => options.changes_host(),
        _ => invocation.spec.needs_root,
    };
    if needs_root && geoblock_kernel::effective_uid() != 0 {
        return Err(OpsError::NotRoot.into());
    }
    let ctx = || context(&env);
    match &invocation.command {
        Command::Help { topic } => Ok(info::help(out, *topic)),
        Command::Version => Ok(info::version(out)),
        Command::Schema { markdown } => Ok(info::schema(out, *markdown)),
        Command::AdminProbeTcp {
            target,
            source,
            timeout_ms,
            expect_prefix,
        } => Ok(admin::probe_tcp(
            out,
            *target,
            *source,
            *timeout_ms,
            expect_prefix.as_deref(),
        )),
        Command::Logs(options) => logs::run(&ctx()?, options, out.json),
        Command::Logd => logd::run(&ctx()?),
        Command::Status => status::run(&ctx()?, out, now),
        Command::Doctor { deep } => Ok(doctor::run(&ctx()?, out, *deep, now)),
        Command::List {
            filter,
            action,
            kind,
        } => list::run(&ctx()?, out, now, filter.as_deref(), *action, *kind),
        Command::Policy {
            request,
            allow_lockout,
        } => policy::run(&ctx()?, out, request, *allow_lockout, now),
        Command::Config => Ok(config::run(&ctx()?, out)),
        Command::Explain { address } => explain::run(&ctx()?, out, address, now),
        Command::Counters { nonzero } => counters::run(&ctx()?, out, *nonzero),
        Command::Render { include_script } => render::run(&ctx()?, out, *include_script, now),
        Command::Check => check::run(&ctx()?, out, now),
        Command::Reconcile {
            deep,
            force_full,
            allow_lockout,
        } => {
            let options = ReconcileOptions {
                deep: *deep,
                force_full: *force_full,
                allow_lockout: *allow_lockout,
            };
            reconcile::run(&ctx()?, out, options, now)
        }
        Command::Update {
            apply,
            allow_lockout,
            url,
        } => update::run(&ctx()?, out, *apply, *allow_lockout, url.as_deref(), now),
        Command::AdminBootRestore => admin::boot_restore(&env, out, now),
        Command::AdminRecoverPublication => admin::recover_publication(&ctx()?, out),
        Command::AdminRemoveLegacyLogging => admin::remove_legacy_logging(&ctx()?, out),
        Command::AdminMigrateDb {
            database,
            drop_legacy,
        } => admin::migrate_db(&ctx()?, out, database.as_deref(), *drop_legacy),
        Command::AdminForeignView { elements } => admin::foreign_view(&ctx()?, out, *elements),
        Command::AdminInstall(options) => admin::install(&ctx()?, out, options),
    }
}
