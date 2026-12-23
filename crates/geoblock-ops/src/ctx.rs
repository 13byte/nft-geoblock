//! Contract: the operation context: resolved settings plus external program paths, and where
//! each of them comes from.
//! Inputs: an explicit variable map (`from_map`, pure), or the process variables plus the
//! configuration file they locate (`load`), or after `load` failed what is still usable of both
//! (`for_boot_rescue`, for the boot rescue only). Outputs: `Ctx`. Invariants: `programs` and
//! `settings` are resolved from the same map; `load` resolves from the file's variables
//! overridden by the process variables (`geoblock_state::config`), so a built-in default
//! yields to the file and the file to the environment; `origin` names the file and the
//! variables each side set, nothing else is remembered of either. `for_boot_rescue` takes
//! the state paths and program paths only, each on its own, so what made `load` fail makes it
//! fail only when it concerns sshd.
//! Must not: mutate the environment; let the boot rescue ask another sshd than the configured one.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

use geoblock_kernel::Programs;
use geoblock_kernel::programs::PROGRAM_KEYS;
use geoblock_state::Settings;
use geoblock_state::config::{self, CONFIG_VAR, SSHD_VAR, Source, overrides};
use geoblock_state::settings::{DEEP_INTERVAL_VAR, deep_interval, variable_text};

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
    /// The origin of values resolved from the variables `env`, over those `file_vars` names.
    fn new(env: &BTreeMap<String, String>, file_vars: BTreeSet<String>) -> Self {
        let mut origin = Self {
            env_vars: set_variables(env),
            file_vars,
            ..Self::default()
        };
        // An unusable deep interval in the environment means the built-in default.
        if env
            .get(DEEP_INTERVAL_VAR)
            .is_some_and(|raw| deep_interval(raw).is_none())
        {
            origin.env_vars.remove(DEEP_INTERVAL_VAR);
            origin.file_vars.remove(DEEP_INTERVAL_VAR);
        }
        origin
    }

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

/// The variables of `env` that say something (`config::overrides`).
fn set_variables(env: &BTreeMap<String, String>) -> BTreeSet<String> {
    env.iter()
        .filter(|(var, value)| overrides(var, value))
        .map(|(var, _)| var.clone())
        .collect()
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
            origin: Origin::new(env, BTreeSet::new()),
        })
    }

    /// Resolve from the process variables `env` and the configuration file they locate.
    pub fn load(env: &BTreeMap<String, String>) -> Result<Ctx, OpsError> {
        let loaded = config::load(env)?;
        let mut ctx = Ctx::from_map(&loaded.variables(env))?;
        ctx.origin = Origin {
            file_present: loaded.present,
            file: Some(loaded.path),
            ..Origin::new(env, loaded.file.variables().keys().cloned().collect())
        };
        Ok(ctx)
    }

    /// The context of `boot_rescue` when `load` failed, for nothing else: where the writer lock
    /// and the operation log are and which programs to run, not the policy settings. The
    /// variables are what `config::rescue_variables` finds in the file, overridden by those of
    /// the raw process variables `env` that name the same keys with valid text. A refused
    /// `nft` or `systemctl` is replaced by the built-in one; sshd never is, because the ports of
    /// another sshd are not the ones to keep open. `origin` is left empty.
    ///
    /// # Errors
    /// The configured sshd cannot be told or run: `invalid_config` (without a `GEOBLOCK_SSHD`, a
    /// file that leaves it unclear, see `config::rescue_variables`), `invalid_setting`
    /// (`GEOBLOCK_SSHD` is not UTF-8), `invalid_program_path`.
    pub fn for_boot_rescue(env: &[(OsString, OsString)]) -> Result<Ctx, OpsError> {
        let raw = |var: &str| {
            env.iter()
                .rfind(|(name, _)| name == var)
                .map(|(_, value)| value)
        };
        // Lossy, so that a location that is not UTF-8 finds no file rather than the default one
        // (and such a `GEOBLOCK_SSHD` counts as set until it is refused below).
        let reading = [CONFIG_VAR, "GEOBLOCK_VAR_DIR", SSHD_VAR]
            .into_iter()
            .filter_map(|var| Some((var.to_owned(), raw(var)?.to_string_lossy().into_owned())))
            .collect();
        let mut variables = config::rescue_variables(&reading)?;
        for key in config::rescue_keys() {
            let Some(value) = raw(key.var) else { continue };
            match variable_text(key.var, value) {
                // As good as unset, so the file's path or program stays the configured one.
                Ok(text) if !overrides(key.var, &text) => {}
                Ok(text) => {
                    variables.insert(key.var.to_owned(), text);
                }
                Err(error) if key.var == SSHD_VAR => return Err(error.into()),
                Err(_) => {}
            }
        }
        for (var, _) in PROGRAM_KEYS.iter().filter(|(var, _)| *var != SSHD_VAR) {
            if let Some(value) = variables.get(*var)
                && Programs::from_map(&BTreeMap::from([((*var).to_owned(), value.clone())]))
                    .is_err()
            {
                variables.remove(*var);
            }
        }
        Ok(Ctx {
            origin: Origin::default(),
            ..Ctx::from_map(&variables)?
        })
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
    use geoblock_state::config::Source;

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

    /// The code `for_boot_rescue` fails with.
    fn rescue_error(env: &[(OsString, OsString)]) -> &'static str {
        Ctx::for_boot_rescue(env).unwrap_err().code().as_str()
    }

    #[test]
    fn the_boot_rescue_keeps_the_paths_and_programs_of_an_invalid_file() {
        let dir = TempDir::new("file");
        let var = dir.0.join("var").display().to_string();
        let sshd = dir.file("sshd", "#!/bin/sh\n", 0o755);
        let other = dir.file("other-sshd", "#!/bin/sh\n", 0o755);
        let loose = dir.file("loose", "#!/bin/sh\n", 0o777);
        let paths = "[paths]\nlog_dir = \"/elsewhere/log\"\nlock_dir = \"/elsewhere/locks\"\n";
        let text = format!(
            "{paths}[programs]\nsshd = \"{sshd}\"\nnft = \"{loose}\"\n[logging]\nkeep_file = 3\n"
        );
        let config = dir.file("config.toml", &text, 0o644);
        let env = [
            ("GEOBLOCK_VAR_DIR", var.as_str()),
            ("GEOBLOCK_CONFIG", config.as_str()),
        ];
        assert_eq!(load_error(&env), "invalid_config");
        let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
        let expected = Settings::from_map(&BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), var.clone()),
            ("GEOBLOCK_LOG_DIR".to_owned(), "/elsewhere/log".to_owned()),
            (
                "GEOBLOCK_LOCK_DIR".to_owned(),
                "/elsewhere/locks".to_owned(),
            ),
        ]))
        .unwrap();
        assert_eq!(ctx.settings, expected);
        // The refused nft is the built-in one, and sshd is the configured one all the same.
        let programs = Programs {
            sshd: PathBuf::from(&sshd),
            ..builtin_programs()
        };
        assert_eq!(ctx.programs, programs);

        // The environment wins over the file.
        let mut over = env.to_vec();
        over.push(("GEOBLOCK_SSHD", other.as_str()));
        over.push(("GEOBLOCK_LOCK_DIR", "/env/locks"));
        let ctx = Ctx::for_boot_rescue(&raw(&over)).unwrap();
        assert_eq!(ctx.programs.sshd, Path::new(&other));
        assert_eq!(ctx.settings.lock_dir, Path::new("/env/locks"));
        assert_eq!(ctx.settings.log_dir, Path::new("/elsewhere/log"));

        // A file that others can write names nothing.
        dir.file("config.toml", &text, 0o666);
        let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
        assert_eq!(ctx.programs, builtin_programs());
        assert_eq!(ctx.settings.lock_dir, dir.0.join("var/locks"));
    }

    #[test]
    fn the_boot_rescue_never_asks_another_sshd_than_the_configured_one() {
        let dir = TempDir::new("sshd");
        let sshd = dir.file("sshd", "#!/bin/sh\n", 0o755);
        let loose = dir.file("loose", "#!/bin/sh\n", 0o777);
        for (value, code) in [
            (format!("\"{loose}\""), "invalid_program_path"),
            (
                format!("\"{}/missing\"", dir.0.display()),
                "invalid_program_path",
            ),
            ("\"sshd\"".to_owned(), "invalid_config"),
            (format!("\"{sshd}\"\n[logging]\nsshd = 1"), "invalid_config"),
        ] {
            let text = format!("surprise = 1\n[programs]\nsshd = {value}\n");
            let config = dir.file("config.toml", &text, 0o644);
            let mut env = vec![("GEOBLOCK_CONFIG", config.as_str())];
            assert_eq!(rescue_error(&raw(&env)), code, "{value}");
            // A usable one in the environment settles it, whatever the file says.
            env.push(("GEOBLOCK_SSHD", &sshd));
            let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
            assert_eq!(ctx.programs.sshd, Path::new(&sshd), "{value}");
        }

        // The file names a good one, the environment that overrides it does not.
        let text = format!("[programs]\nsshd = \"{sshd}\"\n");
        let config = dir.file("config.toml", &text, 0o644);
        let env = raw(&[("GEOBLOCK_CONFIG", &config), ("GEOBLOCK_SSHD", &loose)]);
        assert_eq!(rescue_error(&env), "invalid_program_path");
        // An empty variable overrides nothing.
        let env = raw(&[("GEOBLOCK_CONFIG", &config), ("GEOBLOCK_SSHD", "")]);
        let ctx = Ctx::for_boot_rescue(&env).unwrap();
        assert_eq!(ctx.programs.sshd, Path::new(&sshd));
        let mut env = raw(&[("GEOBLOCK_CONFIG", &config)]);
        env.push((
            OsString::from("GEOBLOCK_SSHD"),
            OsString::from_vec(b"/x/\xff".to_vec()),
        ));
        assert_eq!(rescue_error(&env), "invalid_setting");
    }

    #[test]
    fn an_empty_program_variable_leaves_the_program_of_the_file() {
        let dir = TempDir::new("empty");
        let sshd = dir.file("sshd", "#!/bin/sh\n", 0o755);
        let text = format!("[programs]\nsshd = \"{sshd}\"\n");
        let config = dir.file("config.toml", &text, 0o644);
        let pairs = [("GEOBLOCK_CONFIG", config.as_str()), ("GEOBLOCK_SSHD", "")];
        let rescue = Ctx::for_boot_rescue(&raw(&pairs)).unwrap();
        assert_eq!(rescue.programs.sshd, Path::new(&sshd));
        // A valid file means the same sshd as an invalid one: a boot that cannot apply the
        // policy for another reason asks it for the ports to keep open.
        let env = pairs.map(|(name, value)| (name.to_owned(), value.to_owned()));
        let loaded = Ctx::load(&BTreeMap::from(env)).unwrap();
        assert_eq!(loaded.programs.sshd, Path::new(&sshd));
        assert_eq!(loaded.origin.source("GEOBLOCK_SSHD"), Source::File);
    }

    #[test]
    fn the_boot_rescue_ignores_unusable_variables_and_keeps_the_others() {
        let dir = TempDir::new("env");
        let var = dir.0.display().to_string();
        let sshd = dir.file("sshd", "#!/bin/sh\n", 0o755);
        let systemctl = dir.file("systemctl", "#!/bin/sh\n", 0o755);
        let loose = dir.file("nft", "#!/bin/sh\n", 0o777);

        // A value that is not a path does not count.
        let env = [
            ("GEOBLOCK_VAR_DIR", var.as_str()),
            ("GEOBLOCK_PROTECTED_COUNTRIES", "kr"),
            ("GEOBLOCK_RECONCILE_LOCK_TIMEOUT", "soon"),
            ("GEOBLOCK_NFLOG_GROUP", "-1"),
        ];
        assert_eq!(load_error(&env), "invalid_setting");
        let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
        let expected = Settings::from_map(&BTreeMap::from([(
            "GEOBLOCK_VAR_DIR".to_owned(),
            var.clone(),
        )]))
        .unwrap();
        assert_eq!(ctx.settings, expected);
        assert_eq!(ctx.programs, builtin_programs());

        // One refused program does not take the others with it.
        let env = [
            ("GEOBLOCK_VAR_DIR", var.as_str()),
            ("GEOBLOCK_SSHD", sshd.as_str()),
            ("GEOBLOCK_SYSTEMCTL", systemctl.as_str()),
            ("GEOBLOCK_NFT", loose.as_str()),
        ];
        assert_eq!(load_error(&env), "invalid_program_path");
        let ctx = Ctx::for_boot_rescue(&raw(&env)).unwrap();
        assert_eq!(
            ctx.programs,
            Programs {
                nft: builtin_programs().nft,
                sshd: PathBuf::from(&sshd),
                systemctl: PathBuf::from(&systemctl),
            }
        );

        // A path that is not UTF-8 is as good as unset.
        let not_utf8 = || OsString::from_vec(b"/x/\xff".to_vec());
        let mut env = raw(&[("GEOBLOCK_VAR_DIR", &var)]);
        env.push((OsString::from("GEOBLOCK_LOG_DIR"), not_utf8()));
        let ctx = Ctx::for_boot_rescue(&env).unwrap();
        assert_eq!(ctx.settings.var_dir, dir.0);
        assert_eq!(ctx.settings.log_dir, dir.0.join("logs"));

        // As the name of the file it finds none, not the one at the default place.
        dir.file(
            "config.toml",
            &format!("[programs]\nsshd = \"{sshd}\"\n"),
            0o644,
        );
        let env = raw(&[("GEOBLOCK_VAR_DIR", &var)]);
        let ctx = Ctx::for_boot_rescue(&env).unwrap();
        assert_eq!(ctx.programs.sshd, Path::new(&sshd));
        let mut env = env;
        env.push((OsString::from("GEOBLOCK_CONFIG"), not_utf8()));
        let ctx = Ctx::for_boot_rescue(&env).unwrap();
        assert_eq!(ctx.programs, builtin_programs());
    }
}
