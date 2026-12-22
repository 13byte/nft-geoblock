//! Contract: the operation context: resolved settings plus external program paths, and where
//! each of them comes from.
//! Inputs: an explicit variable map (`from_map`, pure), or the process variables plus the
//! configuration file they locate (`load`), or the process variables alone after `load` failed
//! (`for_boot_rescue`, for the boot rescue only). Outputs: `Ctx`. Invariants: `programs` and
//! `settings` are resolved from the same map; `load` resolves from the file's variables
//! overridden by the process variables (`geoblock_state::config`), so a built-in default
//! yields to the file and the file to the environment; `origin` names the file and the
//! variables each side set, nothing else is remembered of either. `for_boot_rescue` reads no
//! file and takes from the environment the state paths and program paths only, so what made
//! `load` fail cannot make it fail.
//! Must not: mutate the environment.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

use geoblock_kernel::Programs;
use geoblock_state::Settings;
use geoblock_state::config::{self, KEYS, Source};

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

    /// The context of `boot_rescue` when `load` failed, for nothing else: it knows where the
    /// writer lock and the operation log are and which programs to run, not the policy
    /// settings the operator wrote. No configuration file is read. Of the raw process
    /// variables `env` only those of the `paths` and `programs` keys count, and only with
    /// valid text; when a program path among them is refused, every program is the built-in
    /// one.
    ///
    /// # Errors
    /// None in practice: a path variable is taken as it is, and without program variables no
    /// program path can be refused.
    pub fn for_boot_rescue(env: &[(OsString, OsString)]) -> Result<Ctx, OpsError> {
        let variables = |table: &str| -> BTreeMap<String, String> {
            KEYS.iter()
                .filter(|key| key.table == table)
                .filter_map(|key| {
                    let (_, value) = env.iter().rfind(|(name, _)| name == key.var)?;
                    Some((key.var.to_owned(), value.to_str()?.to_owned()))
                })
                .collect()
        };
        let paths = variables("paths");
        let mut all = variables("programs");
        all.extend(paths.clone());
        Ctx::from_map(&all).or_else(|_| Ctx::from_map(&paths))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use geoblock_kernel::Programs;
    use geoblock_state::Settings;

    use super::Ctx;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let dir = std::env::temp_dir()
                .join(format!("geoblock-ops-ctx-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        /// A file with `mode`, whatever the umask of the test run.
        fn file(&self, name: &str, text: &str, mode: u32) -> String {
            let path = self.0.join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path.display().to_string()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn raw(pairs: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        pairs
            .iter()
            .map(|(name, value)| (OsString::from(name), OsString::from(value)))
            .collect()
    }

    /// The code `load` fails with for `pairs`.
    fn load_error(pairs: &[(&str, &str)]) -> &'static str {
        let env = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        Ctx::load(&env).unwrap_err().code().as_str()
    }

    fn builtin_programs() -> Programs {
        Programs::from_map(&BTreeMap::new()).unwrap()
    }

    #[test]
    fn the_boot_rescue_uses_nothing_of_a_file_that_cannot_be_used() {
        let dir = TempDir::new("file");
        let var = dir.0.join("var").display().to_string();
        let log = dir.0.join("log").display().to_string();
        std::fs::create_dir_all(&var).unwrap();
        let loose = dir.file("loose-nft", "#!/bin/sh\n", 0o777);
        let refused_program = format!("[programs]\nnft = \"{loose}\"\n");
        let paths = "[paths]\ndb_path = \"/elsewhere/rules.db\"\nlock_dir = \"/elsewhere\"\n";
        for (text, mode, code) in [
            (
                format!("{paths}[logging]\nkeep_files = 0\n"),
                0o644,
                "invalid_config",
            ),
            (paths.to_owned(), 0o666, "invalid_config"),
            (
                format!("{paths}{refused_program}"),
                0o644,
                "invalid_program_path",
            ),
        ] {
            let config = dir.file("config.toml", &text, mode);
            let env = [
                ("GEOBLOCK_VAR_DIR", var.as_str()),
                ("GEOBLOCK_LOG_DIR", log.as_str()),
                ("GEOBLOCK_CONFIG", config.as_str()),
            ];
            assert_eq!(load_error(&env), code, "{text}");
            let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
            // The state and log directories of the environment, and defaults below them.
            let expected = Settings::from_map(&BTreeMap::from([
                ("GEOBLOCK_VAR_DIR".to_owned(), var.clone()),
                ("GEOBLOCK_LOG_DIR".to_owned(), log.clone()),
            ]))
            .unwrap();
            assert_eq!(ctx.settings, expected, "{text}");
            assert_eq!(
                ctx.settings.lock_file.parent(),
                Some(&*dir.0.join("var/locks"))
            );
            assert_eq!(ctx.settings.ops_log_file, dir.0.join("log/ops.jsonl"));
            assert_eq!(ctx.programs, builtin_programs(), "{text}");
            assert_eq!((ctx.origin.file, ctx.origin.file_present), (None, false));
        }
    }

    #[test]
    fn the_boot_rescue_ignores_unusable_variables_and_keeps_the_others() {
        let dir = TempDir::new("env");
        let var = dir.0.display().to_string();
        let sshd = dir.file("sshd", "#!/bin/sh\n", 0o755);
        let loose = dir.file("nft", "#!/bin/sh\n", 0o777);

        // A value that is not a path does not count, the good program does.
        let env = [
            ("GEOBLOCK_VAR_DIR", var.as_str()),
            ("GEOBLOCK_SSHD", sshd.as_str()),
            ("GEOBLOCK_PROTECTED_COUNTRIES", "kr"),
            ("GEOBLOCK_RECONCILE_LOCK_TIMEOUT", "soon"),
            ("GEOBLOCK_NFLOG_GROUP", "-1"),
        ];
        assert_eq!(load_error(&env), "invalid_setting");
        let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
        assert_eq!(ctx.settings.var_dir, dir.0);
        assert_eq!(ctx.settings.log_dir, dir.0.join("logs"));
        assert_eq!(
            ctx.settings.protected,
            geoblock_core::country::ProtectedCountries::default()
        );
        assert_eq!(ctx.programs.sshd, Path::new(&sshd));
        assert_eq!(ctx.programs.nft, builtin_programs().nft);

        // One refused program: every built-in one, and the paths stay.
        let env = [
            ("GEOBLOCK_VAR_DIR", var.as_str()),
            ("GEOBLOCK_SSHD", sshd.as_str()),
            ("GEOBLOCK_NFT", loose.as_str()),
        ];
        assert_eq!(load_error(&env), "invalid_program_path");
        let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
        assert_eq!(ctx.programs, builtin_programs());
        assert_eq!(ctx.settings.var_dir, dir.0);

        // A value that is not UTF-8 is as good as unset.
        let mut env = raw(&[("GEOBLOCK_VAR_DIR", &var)]);
        env.push((
            OsString::from("GEOBLOCK_LOG_DIR"),
            OsString::from_vec(b"/x/\xff".to_vec()),
        ));
        let ctx = Ctx::for_boot_rescue(&env).unwrap();
        assert_eq!(ctx.settings.var_dir, dir.0);
        assert_eq!(ctx.settings.log_dir, dir.0.join("logs"));
    }
}
