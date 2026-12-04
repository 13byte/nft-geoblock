//! Contract: the operation context: resolved settings plus external program paths, and where
//! each of them comes from.
//! Inputs: an explicit variable map (`from_map`, pure), or the process variables plus the
//! configuration file they locate (`load`). Outputs: `Ctx`. Invariants: `programs` and
//! `settings` are resolved from the same map; `load` resolves from the file's variables
//! overridden by the process variables (`geoblock_state::config`), so a built-in default
//! yields to the file and the file to the environment; `origin` names the file and the
//! variables each side set, nothing else is remembered of either.
//! Must not: mutate the environment.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use geoblock_kernel::Programs;
use geoblock_state::Settings;
use geoblock_state::config::{self, Source};

use crate::error::OpsError;

/// Where the configuration of a `Ctx` comes from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Origin {
    /// Where the configuration file is looked for; `None` for a `Ctx` built from a map alone.
    pub file: Option<PathBuf>,
    /// The file exists and was read.
    pub file_present: bool,
    file_vars: BTreeSet<String>,
    env_vars: BTreeSet<String>,
}

impl Origin {
    /// Where the value of the variable `var` comes from.
    #[must_use]
    pub fn source(&self, var: &str) -> Source {
        if self.env_vars.contains(var) {
            Source::Env
        } else if self.file_vars.contains(var) {
            Source::File
        } else {
            Source::Default
        }
    }
}

/// Everything an operation reads its configuration from.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub settings: Settings,
    pub programs: Programs,
    pub origin: Origin,
}

impl Ctx {
    /// Resolve from an explicit variable map (the binary's `GEOBLOCK_*` variables, tests).
    pub fn from_map(env: &BTreeMap<String, String>) -> Result<Ctx, OpsError> {
        Ok(Ctx {
            settings: Settings::from_map(env)?,
            programs: Programs::from_map(env)?,
            origin: Origin {
                env_vars: env.keys().cloned().collect(),
                ..Origin::default()
            },
        })
    }

    /// Resolve from the process variables `env` and the configuration file they locate.
    pub fn load(env: &BTreeMap<String, String>) -> Result<Ctx, OpsError> {
        let loaded = config::load(env)?;
        let mut ctx = Ctx::from_map(&loaded.variables(env))?;
        ctx.origin = Origin {
            file_present: loaded.present,
            file_vars: loaded.file.variables().keys().cloned().collect(),
            env_vars: env.keys().cloned().collect(),
            file: Some(loaded.path),
        };
        Ok(ctx)
    }
}
