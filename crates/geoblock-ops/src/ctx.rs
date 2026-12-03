//! Contract: the operation context: resolved settings plus external program paths.
//! Inputs: an explicit variable map. Outputs: `Ctx`. Invariants: `programs` and `settings`
//! are resolved from the same map.
//! Must not: mutate the environment.

use std::collections::BTreeMap;

use geoblock_kernel::Programs;
use geoblock_state::Settings;

use crate::error::OpsError;

/// Everything an operation reads its configuration from.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub settings: Settings,
    pub programs: Programs,
}

impl Ctx {
    /// Resolve from an explicit variable map (the binary's `GEOBLOCK_*` variables, tests).
    pub fn from_map(env: &BTreeMap<String, String>) -> Result<Ctx, OpsError> {
        Ok(Ctx {
            settings: Settings::from_map(env)?,
            programs: Programs::from_map(env)?,
        })
    }
}
