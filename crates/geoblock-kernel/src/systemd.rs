//! Contract: systemd unit states, the one request this tool ever makes of another unit (a
//! configuration reload), and the one it makes of the manager (re-read the unit files).
//! Inputs: `Programs`, unit names or name patterns.
//! Outputs: one `UnitState` per requested name, in the requested order; the active service
//! units matching patterns; the main process of a unit; the result of
//! `systemctl reload <unit>` and of `systemctl daemon-reload`.
//! Invariants: states come from `systemctl show <unit> -p LoadState,ActiveState,UnitFileState`
//! only; any failure (program missing, non-zero exit, missing property) yields `unknown` for
//! the affected fields instead of an error; an empty property value is reported as `unknown`.
//! `active_services` lists with `systemctl list-units --type=service --state=active` and
//! returns nothing when that fails. `main_pid` reads `systemctl show <unit> -p MainPID
//! --value` and is `None` for a unit without a main process or a failed query. `reload` asks one named unit to re-read its
//! configuration (the unit's own `ExecReload`); it is only called for a syslog-ng unit after
//! this tool's former snippet was removed from its configuration. `daemon_reload` is only
//! called by `admin install`, after it wrote this tool's unit files.
//! Must not: start, stop, restart or enable anything.

use std::time::Duration;

use serde::Serialize;

use crate::error::KernelError;
use crate::exec;
use crate::programs::Programs;

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
/// The manager re-runs every generator and re-reads every unit of the host.
const DAEMON_RELOAD_TIMEOUT: Duration = Duration::from_secs(90);
pub const UNKNOWN: &str = "unknown";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnitState {
    pub name: String,
    pub load_state: String,
    pub active_state: String,
    pub unit_file_state: String,
}

impl UnitState {
    fn unknown(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            load_state: UNKNOWN.to_owned(),
            active_state: UNKNOWN.to_owned(),
            unit_file_state: UNKNOWN.to_owned(),
        }
    }
}

/// Parses `systemctl show -p ...` output (pure).
pub(crate) fn parse_show(name: &str, text: &str) -> UnitState {
    let mut state = UnitState::unknown(name);
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let slot = match key {
            "LoadState" => &mut state.load_state,
            "ActiveState" => &mut state.active_state,
            "UnitFileState" => &mut state.unit_file_state,
            _ => continue,
        };
        value.clone_into(slot);
    }
    state
}

/// States of `names`, never failing.
#[must_use]
pub fn unit_states(programs: &Programs, names: &[&str]) -> Vec<UnitState> {
    names
        .iter()
        .map(|name| {
            let args = ["show", name, "-p", "LoadState,ActiveState,UnitFileState"];
            match exec::run(&programs.systemctl, &args, None, SYSTEMCTL_TIMEOUT) {
                Ok(output) if output.success() => {
                    parse_show(name, &String::from_utf8_lossy(&output.stdout))
                }
                _ => UnitState::unknown(name),
            }
        })
        .collect()
}

/// Unit names of `systemctl list-units --plain --no-legend` output (pure): the first word of
/// each line that names a service.
pub(crate) fn parse_units(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| name.ends_with(".service"))
        .map(str::to_owned)
        .collect()
}

/// The active service units matching `patterns` (systemd glob patterns), in listing order;
/// empty when the listing fails.
#[must_use]
pub fn active_services(programs: &Programs, patterns: &[&str]) -> Vec<String> {
    let mut args = vec![
        "list-units",
        "--type=service",
        "--state=active",
        "--plain",
        "--no-legend",
    ];
    args.extend_from_slice(patterns);
    match exec::run(&programs.systemctl, &args, None, SYSTEMCTL_TIMEOUT) {
        Ok(output) if output.success() => parse_units(&String::from_utf8_lossy(&output.stdout)),
        _ => Vec::new(),
    }
}

/// The main process of `unit`; `None` when it has none (it is not running) or systemd cannot
/// be asked.
#[must_use]
pub fn main_pid(programs: &Programs, unit: &str) -> Option<u32> {
    let args = ["show", unit, "-p", "MainPID", "--value"];
    let output = exec::run(&programs.systemctl, &args, None, SYSTEMCTL_TIMEOUT).ok()?;
    if !output.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid != 0)
}

/// Ask `unit` to re-read its configuration (`systemctl reload <unit>`).
///
/// # Errors
/// `ProgramMissing`, `ProgramFailed` (systemctl's trimmed stderr), `Timeout`.
pub fn reload(programs: &Programs, unit: &str) -> Result<(), KernelError> {
    exec::run_checked(
        &programs.systemctl,
        &["reload", unit],
        None,
        SYSTEMCTL_TIMEOUT,
    )
    .map(drop)
}

/// Ask the system manager to re-read its unit files (`systemctl daemon-reload`).
///
/// # Errors
/// `ProgramMissing`, `ProgramFailed` (systemctl's trimmed stderr), `Timeout`.
pub fn daemon_reload(programs: &Programs) -> Result<(), KernelError> {
    exec::run_checked(
        &programs.systemctl,
        &["daemon-reload"],
        None,
        DAEMON_RELOAD_TIMEOUT,
    )
    .map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_properties_in_any_order() {
        let state = parse_show(
            "nft-geoblock-update.timer",
            "UnitFileState=enabled\nLoadState=loaded\nActiveState=active\nOther=x\n",
        );
        assert_eq!(state.load_state, "loaded");
        assert_eq!(state.active_state, "active");
        assert_eq!(state.unit_file_state, "enabled");
    }

    #[test]
    fn missing_or_empty_properties_are_unknown() {
        let state = parse_show(
            "x.service",
            "LoadState=not-found\nActiveState=inactive\nUnitFileState=\n",
        );
        assert_eq!(state.load_state, "not-found");
        assert_eq!(state.unit_file_state, UNKNOWN);
        assert_eq!(parse_show("y", "garbage").active_state, UNKNOWN);
    }

    #[test]
    fn unit_listings_keep_the_service_names() {
        let text = "syslog-ng@default.service loaded active running System Logger Daemon\n\
                    \u{25cf} broken.service loaded failed failed x\n\
                    syslog-ng.service loaded active running y\n\nsome.socket loaded active z\n";
        assert_eq!(
            parse_units(text),
            ["syslog-ng@default.service", "syslog-ng.service"]
        );
        assert!(parse_units("").is_empty());
    }

    #[test]
    fn a_missing_systemctl_lists_nothing_and_fails_a_reload() {
        let mut programs = Programs::from_map(&std::collections::BTreeMap::new()).unwrap();
        programs.systemctl = "/nonexistent/systemctl".into();
        assert!(active_services(&programs, &["syslog-ng.service"]).is_empty());
        assert!(matches!(
            reload(&programs, "syslog-ng.service"),
            Err(KernelError::ProgramMissing { .. })
        ));
    }

    #[test]
    fn missing_program_gives_unknown_states_in_order() {
        let mut programs = Programs::from_map(&std::collections::BTreeMap::new()).unwrap();
        programs.systemctl = "/nonexistent/systemctl".into();
        let states = unit_states(&programs, &["b.service", "a.service"]);
        let names: Vec<&str> = states.iter().map(|state| state.name.as_str()).collect();
        assert_eq!(names, ["b.service", "a.service"]);
        assert!(states.iter().all(|state| state.load_state == UNKNOWN));
    }
}
