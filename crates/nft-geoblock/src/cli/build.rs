//! Contract: the builders that turn the checked flags and positionals of one command into a
//! `Command`; each `spec::CommandSpec` names its builder.
//! Inputs: `Collected` (already validated against the spec by `args`).
//! Outputs: `Command` or a usage/validation `CliError`.
//! Invariants: country codes go
//! through `CountryCode::parse`, durations through `parse_duration` (whether a country may be
//! blocked depends on the configuration, which `geoblock-ops` checks before it opens anything);
//! `--reason` without `--duration` is `missing_argument` (only temporary rules store it);
//! `admin install` without `--root` installs into `/`, the running system, whose systemd
//! reloads, and with `--root` (an absolute path) into a tree no systemd runs from.
//! Must not: read the environment, touch files, or call `geoblock-ops` functions.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use geoblock_core::action::{Action, RuleKind, Verdict};
use geoblock_core::country::CountryCode;
use geoblock_core::duration::{DurationSpec, parse_duration};
use geoblock_ops::{InstallOptions, PolicyRequest};

use crate::cli::args::Collected;
use crate::cli::command::{Command, DEFAULT_PROBE_TIMEOUT_MS};
use crate::error::{CliError, UsageCode};
use crate::logs::{Filter, LogsOptions, StreamSelect};

fn usage(code: UsageCode, message: impl Into<String>) -> CliError {
    CliError::usage(code, message)
}

fn invalid(flag: &str, value: &str, expected: &str) -> CliError {
    usage(
        UsageCode::InvalidValue,
        format!("invalid value {value:?} for {flag}: expected {expected}"),
    )
}

fn duration(collected: &Collected) -> Result<Option<DurationSpec>, CliError> {
    collected
        .value("--duration")
        .map(parse_duration)
        .transpose()
        .map_err(CliError::from)
}

/// `--reason`, which is stored only with a temporary rule and so needs `--duration`.
fn reason(collected: &Collected) -> Result<String, CliError> {
    match collected.value("--reason") {
        Some(_) if collected.value("--duration").is_none() => Err(usage(
            UsageCode::MissingArgument,
            "--reason needs --duration (only temporary rules store a reason)",
        )),
        text => Ok(text.unwrap_or_default().to_owned()),
    }
}

fn parsed<T>(
    collected: &Collected,
    flag: &str,
    expected: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>, CliError> {
    collected
        .value(flag)
        .map(|text| parse(text).ok_or_else(|| invalid(flag, text, expected)))
        .transpose()
}

pub(crate) fn logs(collected: &Collected) -> Result<Command, CliError> {
    let defaults = LogsOptions::default();
    let country = collected
        .value("--country")
        .map(CountryCode::parse)
        .transpose()?;
    Ok(Command::Logs(LogsOptions {
        streams: parsed(
            collected,
            "--stream",
            "drop, access, ops, update or all",
            StreamSelect::parse,
        )?
        .unwrap_or(defaults.streams),
        lines: parsed(collected, "--lines", "a number of lines", |text| {
            text.parse::<usize>().ok()
        })?
        .unwrap_or(defaults.lines),
        follow: collected.switch("--follow"),
        since_start: collected.switch("--since-start"),
        filter: Filter {
            country,
            verdict: parsed(
                collected,
                "--verdict",
                "accept or drop",
                |text| match text {
                    "accept" => Some(Verdict::Accept),
                    "drop" => Some(Verdict::Drop),
                    _ => None,
                },
            )?,
            src: collected.value("--src").map(str::to_owned),
        },
    }))
}

pub(crate) fn admin_probe_tcp(collected: &Collected) -> Result<Command, CliError> {
    let text = collected.required("--target");
    let target = text
        .parse::<SocketAddr>()
        .map_err(|_| invalid("--target", text, "ADDR:PORT"))?;
    Ok(Command::AdminProbeTcp {
        target,
        source: parsed(collected, "--source", "an IP address", |text| {
            text.parse::<IpAddr>().ok()
        })?,
        timeout_ms: parsed(collected, "--timeout-ms", "a positive number", |text| {
            text.parse::<u64>().ok().filter(|ms| *ms > 0)
        })?
        .unwrap_or(DEFAULT_PROBE_TIMEOUT_MS),
        expect_prefix: collected.value("--expect-prefix").map(str::to_owned),
    })
}

pub(crate) fn list(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::List {
        filter: collected.value("--filter").map(str::to_owned),
        action: collected.value("--action").map(Action::parse).transpose()?,
        kind: parsed(
            collected,
            "--kind",
            "default, permanent or override",
            |text| match text {
                "default" => Some(RuleKind::Default),
                "permanent" => Some(RuleKind::Permanent),
                "override" => Some(RuleKind::Override),
                _ => None,
            },
        )?,
    })
}

pub(crate) fn render(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Render {
        include_script: collected.switch("--include-script"),
    })
}

pub(crate) fn logd(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::Logd)
}

pub(crate) fn help(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::Help { topic: None })
}

pub(crate) fn version(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::Version)
}

pub(crate) fn schema(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Schema {
        markdown: collected.switch("--markdown"),
    })
}

pub(crate) fn status(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::Status)
}

pub(crate) fn doctor(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Doctor {
        deep: collected.switch("--deep"),
    })
}

fn policy(collected: &Collected, request: PolicyRequest) -> Command {
    Command::Policy {
        request,
        allow_lockout: collected.switch("--allow-lockout"),
    }
}

pub(crate) fn allow(collected: &Collected) -> Result<Command, CliError> {
    let request = PolicyRequest::Allow {
        country: CountryCode::parse(collected.required("CC"))?,
        duration: duration(collected)?,
        reason: reason(collected)?,
    };
    Ok(policy(collected, request))
}

pub(crate) fn block(collected: &Collected) -> Result<Command, CliError> {
    let request = PolicyRequest::Block {
        country: CountryCode::parse(collected.required("CC"))?,
        duration: duration(collected)?,
        reason: reason(collected)?,
    };
    Ok(policy(collected, request))
}

pub(crate) fn remove(collected: &Collected) -> Result<Command, CliError> {
    let request = PolicyRequest::Remove {
        country: CountryCode::parse(collected.required("CC"))?,
        keep_overrides: collected.switch("--keep-overrides"),
    };
    Ok(policy(collected, request))
}

pub(crate) fn allow_all(collected: &Collected) -> Result<Command, CliError> {
    Ok(policy(collected, PolicyRequest::AllowAll))
}

pub(crate) fn block_all(collected: &Collected) -> Result<Command, CliError> {
    let request = PolicyRequest::BlockAll {
        except: collected
            .values("--except")
            .iter()
            .map(|text| CountryCode::parse(text))
            .collect::<Result<_, _>>()?,
    };
    Ok(policy(collected, request))
}

pub(crate) fn explain(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Explain {
        address: collected.required("IP").to_owned(),
    })
}

pub(crate) fn counters(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Counters {
        nonzero: collected.switch("--nonzero"),
    })
}

pub(crate) fn check(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::Check)
}

pub(crate) fn reconcile(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Reconcile {
        deep: collected.switch("--deep"),
        force_full: collected.switch("--force-full"),
        allow_lockout: collected.switch("--allow-lockout"),
    })
}

pub(crate) fn update(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::Update {
        apply: !collected.switch("--no-apply"),
        allow_lockout: collected.switch("--allow-lockout"),
        url: collected.value("--url").map(str::to_owned),
    })
}

pub(crate) fn config(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::Config)
}

pub(crate) fn admin_boot_restore(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::AdminBootRestore)
}

pub(crate) fn admin_recover_publication(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::AdminRecoverPublication)
}

pub(crate) fn admin_remove_legacy_logging(_: &Collected) -> Result<Command, CliError> {
    Ok(Command::AdminRemoveLegacyLogging)
}

pub(crate) fn admin_migrate_db(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::AdminMigrateDb {
        database: collected.value("--database").map(PathBuf::from),
        drop_legacy: collected.switch("--drop-legacy"),
    })
}

pub(crate) fn admin_foreign_view(collected: &Collected) -> Result<Command, CliError> {
    Ok(Command::AdminForeignView {
        elements: collected.switch("--elements"),
    })
}

pub(crate) fn admin_install(collected: &Collected) -> Result<Command, CliError> {
    let root = parsed(collected, "--root", "an absolute directory path", |text| {
        Some(PathBuf::from(text)).filter(|path| path.is_absolute())
    })?;
    Ok(Command::AdminInstall(InstallOptions {
        reload: root.is_none(),
        root: root.unwrap_or_else(|| PathBuf::from("/")),
        dry_run: collected.switch("--dry-run"),
    }))
}
