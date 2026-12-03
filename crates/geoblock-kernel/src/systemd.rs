//! Contract: read-only systemd unit states.
//! Inputs: `Programs`, unit names.
//! Outputs: one `UnitState` per requested name, in the requested order.
//! Invariants: runs only `systemctl show <unit> -p LoadState,ActiveState,UnitFileState`; any
//! failure (program missing, non-zero exit, missing property) yields `unknown` for the
//! affected fields instead of an error; an empty property value is reported as `unknown`.
//! Must not: start, stop, enable or reload anything.

use std::time::Duration;

use serde::Serialize;

use crate::exec;
use crate::programs::Programs;

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(15);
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
    fn missing_program_gives_unknown_states_in_order() {
        let mut programs = Programs::from_map(&std::collections::BTreeMap::new()).unwrap();
        programs.systemctl = "/nonexistent/systemctl".into();
        let states = unit_states(&programs, &["b.service", "a.service"]);
        let names: Vec<&str> = states.iter().map(|state| state.name.as_str()).collect();
        assert_eq!(names, ["b.service", "a.service"]);
        assert!(states.iter().all(|state| state.load_state == UNKNOWN));
    }
}
