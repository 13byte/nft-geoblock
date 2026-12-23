//! Contract: the configuration file, a strict TOML front end to the `GEOBLOCK_*` variables.
//! Inputs: the process variables (to locate the file), the file's text.
//! Outputs: `Loaded` (where the file is, whether it exists, its settings lowered into variable
//! names and values) and `Loaded::variables`, the map `Settings::from_map` and
//! `geoblock_kernel::Programs::from_map` resolve from: built-in default < file < environment
//! (`overrides`: an empty variable of a path or a program counts as unset);
//! `rescue_variables`, for the boot rescue only, after `load` or what is resolved from it failed.
//! Location: `GEOBLOCK_CONFIG` when set (the file must then exist); else
//! `/etc/nft-geoblock/config.toml` when the state directory is the default one (`GEOBLOCK_VAR_DIR`
//! unset, empty or `/var/lib/nft-geoblock`), else `<GEOBLOCK_VAR_DIR>/config.toml`, so pointing only the
//! state directory elsewhere (a test, a harness, a second instance) never reads the host's
//! `/etc`. Without `GEOBLOCK_CONFIG` an absent file means "every default".
//! Invariants: parsing is strict: an unknown table or key, a value of the wrong type, an
//! invalid, repeated or missing country code, a sanity entry of a country the file does not
//! protect, a negative or NaN duration, an unusable rate and a relative path are errors that
//! name the key; nothing falls back silently (the environment's lenient fallbacks apply to the
//! environment only). The file is honoured only when it is a regular file owned by root or by
//! the effective user and not writable by group or others (it decides which sources are
//! always accepted and which programs a privileged run executes). `KEYS` lists every fixed
//! key with its variable, in documentation order; the per-country sanity keys are
//! `sanity_keys`. `rescue_variables` reads the file under the same trust check and size limit,
//! and is lenient in one way: of a file that parses as TOML it takes every `paths` and
//! `programs` entry that is valid on its own, whatever else is wrong; any other file yields
//! nothing. What leaves unclear which sshd a trusted file means is an error, because no other
//! sshd may be asked for the ports to keep open: an invalid `programs.sshd`, `programs` that is
//! no table or holds an unknown key, a key `sshd` anywhere but there, and in a file that is not TOML
//! a line that sets `sshd` or `programs.sshd` (also in an inline table `programs = { ... }`,
//! behind `[programs]` on the same line, or after a byte order mark). A `GEOBLOCK_SSHD` that is
//! not empty settles it, and then none of these is an error.
//! Must not: read the environment itself, resolve settings (that is `Settings::from_map`),
//! write anything.

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use geoblock_core::country::{CountryCode, ProtectedCountries};
use geoblock_core::rate::LogRate;
use serde::Serialize;
use toml::{Table, Value};

use crate::error::StateError;
use crate::settings::{
    DEFAULT_VAR_DIR, PROTECTED_COUNTRIES_VAR, max_ipv4_addresses_var, min_ipv4_threshold_var,
};

/// The variable naming the configuration file.
pub const CONFIG_VAR: &str = "GEOBLOCK_CONFIG";
/// The configuration file of the default state directory.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/nft-geoblock/config.toml";
/// Name of the configuration file inside a state directory that is not the default one.
pub const CONFIG_FILE_NAME: &str = "config.toml";
/// The key of the protected-country list.
pub const PROTECTED_COUNTRIES_KEY: &str = "protected_countries";
/// The variable naming sshd, whose ports the boot rescue keeps open.
pub const SSHD_VAR: &str = "GEOBLOCK_SSHD";
/// Largest configuration file that is read.
const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// What a key's value must be.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// `N/sec|min|hour|day`, or `unlimited`.
    Rate,
    /// A whole number within the bounds.
    Integer { min: i64, max: i64 },
    /// A number of seconds, zero or more.
    Seconds,
    /// A number of seconds, zero or more, or `inf` (wait forever).
    Timeout,
    /// An absolute path.
    Path,
}

/// One fixed key of the file: `<table>.<name>` sets `var`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key {
    pub table: &'static str,
    pub name: &'static str,
    pub var: &'static str,
    kind: Kind,
}

impl Key {
    /// The dotted key (`paths.var_dir`).
    #[must_use]
    pub fn dotted(&self) -> String {
        format!("{}.{}", self.table, self.name)
    }
}

const fn key(table: &'static str, name: &'static str, var: &'static str, kind: Kind) -> Key {
    Key {
        table,
        name,
        var,
        kind,
    }
}

/// Every fixed key below a table, in documentation order (`protected_countries` and the
/// `dataset.sanity.<CC>` entries are the keys that are not here).
pub const KEYS: [Key; 25] = [
    key(
        "logging",
        "accept_log_rate",
        "GEOBLOCK_ACCEPT_LOG_RATE",
        Kind::Rate,
    ),
    key(
        "logging",
        "drop_log_rate",
        "GEOBLOCK_DROP_LOG_RATE",
        Kind::Rate,
    ),
    key(
        "logging",
        "nflog_group",
        "GEOBLOCK_NFLOG_GROUP",
        Kind::Integer {
            min: 0,
            max: 65_535,
        },
    ),
    key(
        "logging",
        "max_file_bytes",
        "GEOBLOCK_LOG_MAX_BYTES",
        Kind::Integer {
            min: 4096,
            max: i64::MAX,
        },
    ),
    key(
        "logging",
        "keep_files",
        "GEOBLOCK_LOG_KEEP_FILES",
        Kind::Integer { min: 1, max: 1000 },
    ),
    key(
        "reconcile",
        "deep_interval",
        "GEOBLOCK_RECONCILE_DEEP_INTERVAL",
        Kind::Seconds,
    ),
    key(
        "reconcile",
        "lock_timeout",
        "GEOBLOCK_RECONCILE_LOCK_TIMEOUT",
        Kind::Timeout,
    ),
    key(
        "update",
        "lock_timeout",
        "GEOBLOCK_UPDATE_LOCK_TIMEOUT",
        Kind::Timeout,
    ),
    key("paths", "var_dir", "GEOBLOCK_VAR_DIR", Kind::Path),
    key("paths", "log_dir", "GEOBLOCK_LOG_DIR", Kind::Path),
    key("paths", "db_path", "GEOBLOCK_DB_PATH", Kind::Path),
    key("paths", "datasets_dir", "GEOBLOCK_DATASETS_DIR", Kind::Path),
    key(
        "paths",
        "dataset_current",
        "GEOBLOCK_DATASET_CURRENT",
        Kind::Path,
    ),
    key("paths", "dataset_file", "GEOBLOCK_DATASET_FILE", Kind::Path),
    key(
        "paths",
        "dataset_meta_file",
        "GEOBLOCK_DATASET_META_FILE",
        Kind::Path,
    ),
    key(
        "paths",
        "candidates_dir",
        "GEOBLOCK_CANDIDATES_DIR",
        Kind::Path,
    ),
    key(
        "paths",
        "publication_journal",
        "GEOBLOCK_PUBLICATION_JOURNAL",
        Kind::Path,
    ),
    key(
        "paths",
        "install_transaction",
        "GEOBLOCK_INSTALL_TRANSACTION",
        Kind::Path,
    ),
    key("paths", "lock_dir", "GEOBLOCK_LOCK_DIR", Kind::Path),
    key("paths", "ops_log_file", "GEOBLOCK_OPS_LOG_FILE", Kind::Path),
    key(
        "paths",
        "update_log_file",
        "GEOBLOCK_UPDATE_LOG_FILE",
        Kind::Path,
    ),
    key("paths", "proc_dir", "GEOBLOCK_PROC_DIR", Kind::Path),
    key("programs", "nft", "GEOBLOCK_NFT", Kind::Path),
    key("programs", "sshd", SSHD_VAR, Kind::Path),
    key("programs", "systemctl", "GEOBLOCK_SYSTEMCTL", Kind::Path),
];

/// The keys the boot rescue uses: where the state and the logs are, and which programs to run.
pub fn rescue_keys() -> impl Iterator<Item = &'static Key> {
    KEYS.iter()
        .filter(|key| matches!(key.table, "paths" | "programs"))
}

/// Whether the process variable `var` with `value` overrides the file: an empty one names no
/// path and no program, so it counts as unset.
#[must_use]
pub fn overrides(var: &str, value: &str) -> bool {
    !value.is_empty() || !rescue_keys().any(|key| key.var == var)
}

/// The two sanity keys of `code` with their variables: `dataset.sanity.<CC>.min_ipv4_ranges`
/// and `dataset.sanity.<CC>.max_ipv4_addresses`.
#[must_use]
pub fn sanity_keys(code: CountryCode) -> [(String, String); 2] {
    [
        (
            format!("dataset.sanity.{code}.min_ipv4_ranges"),
            min_ipv4_threshold_var(code),
        ),
        (
            format!("dataset.sanity.{code}.max_ipv4_addresses"),
            max_ipv4_addresses_var(code),
        ),
    ]
}

/// Where a setting's value comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Default,
    File,
    Env,
}

/// A validated configuration file, as the variables it sets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConfigFile {
    variables: BTreeMap<String, String>,
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::String(_) => "a string",
        Value::Integer(_) => "an integer",
        Value::Float(_) => "a float",
        Value::Boolean(_) => "a boolean",
        Value::Datetime(_) => "a date",
        Value::Array(_) => "an array",
        Value::Table(_) => "a table",
    }
}

fn wrong(key: &str, expected: &str, value: &Value) -> String {
    format!("{key}: expected {expected}, found {}", type_name(value))
}

fn table<'a>(key: &str, value: &'a Value) -> Result<&'a Table, String> {
    value.as_table().ok_or_else(|| wrong(key, "a table", value))
}

fn country(key: &str, text: &str) -> Result<CountryCode, String> {
    CountryCode::from_canonical(text).map_err(|_| {
        format!("{key}: {text:?} is not a country code (two upper-case letters, such as \"KR\")")
    })
}

/// The document `text` holds, or the TOML parser's message with its line.
fn document(text: &str) -> Result<Table, String> {
    text.parse().map_err(|error: toml::de::Error| {
        // The parser's message carries the line and a source excerpt; keep it on one line.
        let message = error.message().to_owned();
        match error.span() {
            Some(span) => {
                let line = text[..span.start.min(text.len())].matches('\n').count() + 1;
                format!("line {line}: {message}")
            }
            None => message,
        }
    })
}

/// The fixed key `name` of the table `section`.
fn fixed_key(section: &str, name: &str) -> Result<&'static Key, String> {
    KEYS.iter()
        .find(|spec| spec.table == section && spec.name == name)
        .ok_or_else(|| format!("unknown key {section}.{name}"))
}

/// The `protected_countries` array: at least one code, none twice.
fn protected(value: &Value) -> Result<Vec<CountryCode>, String> {
    let key = PROTECTED_COUNTRIES_KEY;
    let items = value
        .as_array()
        .ok_or_else(|| wrong(key, "an array of country codes", value))?;
    let mut codes = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let at = format!("{key}[{index}]");
        let text = item
            .as_str()
            .ok_or_else(|| wrong(&at, "a country code", item))?;
        let code = country(&at, text)?;
        if codes.contains(&code) {
            return Err(format!("{at}: {code} is listed twice"));
        }
        codes.push(code);
    }
    if codes.is_empty() {
        return Err(format!(
            "{key}: at least one country is needed (the protected countries keep the \
             management path open in every table)"
        ));
    }
    Ok(codes)
}

/// A number of seconds as variable text; `infinite` tells whether `inf` is a value.
fn seconds(key: &str, value: &Value, infinite: bool) -> Result<String, String> {
    let expected = if infinite {
        "a number of seconds (0 or more, or inf)"
    } else {
        "a number of seconds (0 or more)"
    };
    match value {
        Value::Integer(n) if *n >= 0 => Ok(n.to_string()),
        Value::Float(f) if f.is_finite() && *f >= 0.0 => Ok(f.to_string()),
        Value::Float(f) if infinite && f.is_infinite() && *f > 0.0 => Ok("inf".to_owned()),
        Value::Integer(_) | Value::Float(_) => Err(format!("{key}: expected {expected}")),
        other => Err(wrong(key, expected, other)),
    }
}

/// The value of a fixed key as variable text.
fn fixed(spec: &Key, value: &Value) -> Result<String, String> {
    let key = spec.dotted();
    match spec.kind {
        Kind::Seconds => seconds(&key, value, false),
        Kind::Timeout => seconds(&key, value, true),
        Kind::Rate => {
            let text = value
                .as_str()
                .ok_or_else(|| wrong(&key, "a rate such as \"1/min\", or \"unlimited\"", value))?;
            LogRate::parse_optional(text)
                .map(LogRate::text_of)
                .map_err(|_| {
                    format!(
                        "{key}: {text:?} is not a rate (N/sec, N/min, N/hour, N/day or unlimited)"
                    )
                })
        }
        Kind::Integer { min, max } => match value {
            Value::Integer(n) if (min..=max).contains(n) => Ok(n.to_string()),
            Value::Integer(_) => Err(format!("{key}: expected an integer from {min} to {max}")),
            other => Err(wrong(
                &key,
                &format!("an integer from {min} to {max}"),
                other,
            )),
        },
        Kind::Path => {
            let text = value.as_str().ok_or_else(|| wrong(&key, "a path", value))?;
            if Path::new(text).is_absolute() {
                Ok(text.to_owned())
            } else {
                Err(format!("{key}: {text:?} is not an absolute path"))
            }
        }
    }
}

/// One `dataset.sanity.<CC>` table.
fn sanity_entry(
    code: CountryCode,
    value: &Value,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let [(min_key, min_var), (max_key, max_var)] = sanity_keys(code);
    let entry = table(&format!("dataset.sanity.{code}"), value)?;
    for (name, value) in entry {
        match (name.as_str(), value) {
            ("min_ipv4_ranges", Value::Integer(n)) => {
                out.insert(min_var.clone(), n.to_string());
            }
            ("min_ipv4_ranges", other) => return Err(wrong(&min_key, "an integer", other)),
            ("max_ipv4_addresses", Value::Integer(n)) if *n >= 0 => {
                out.insert(max_var.clone(), n.to_string());
            }
            ("max_ipv4_addresses", other) => {
                return Err(wrong(&max_key, "an integer, 0 or more", other));
            }
            (other, _) => return Err(format!("unknown key dataset.sanity.{code}.{other}")),
        }
    }
    Ok(())
}

/// The `dataset` table: only `sanity`, one table per protected country.
fn dataset(
    value: &Value,
    protected: &ProtectedCountries,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    for (name, value) in table("dataset", value)? {
        if name != "sanity" {
            return Err(format!("unknown key dataset.{name}"));
        }
        for (text, entry) in table("dataset.sanity", value)? {
            let code = country(&format!("dataset.sanity.{text}"), text)?;
            if !protected.contains(code) {
                return Err(format!(
                    "dataset.sanity.{code}: {code} is not in {PROTECTED_COUNTRIES_KEY} (sanity \
                     limits exist for protected countries only)"
                ));
            }
            sanity_entry(code, entry, out)?;
        }
    }
    Ok(())
}

impl ConfigFile {
    /// Parse and validate the text of a configuration file (see the module contract). The
    /// error is one line naming the key, or the TOML parser's message with its position.
    pub fn parse(text: &str) -> Result<Self, String> {
        let document = document(text)?;
        let mut variables = BTreeMap::new();
        let codes = document
            .get(PROTECTED_COUNTRIES_KEY)
            .map(protected)
            .transpose()?;
        let protected_set = match &codes {
            Some(codes) => {
                let list: Vec<&str> = codes.iter().map(CountryCode::as_str).collect();
                variables.insert(PROTECTED_COUNTRIES_VAR.to_owned(), list.join(","));
                ProtectedCountries::new(codes.iter().copied()).unwrap_or_default()
            }
            None => ProtectedCountries::default(),
        };
        for (name, value) in &document {
            match name.as_str() {
                PROTECTED_COUNTRIES_KEY => {}
                "dataset" => dataset(value, &protected_set, &mut variables)?,
                section if KEYS.iter().any(|spec| spec.table == section) => {
                    for (name, value) in table(section, value)? {
                        let spec = fixed_key(section, name)?;
                        variables.insert(spec.var.to_owned(), fixed(spec, value)?);
                    }
                }
                other => return Err(format!("unknown key {other}")),
            }
        }
        Ok(Self { variables })
    }

    /// The variables the file sets (names as in the environment).
    #[must_use]
    pub fn variables(&self) -> &BTreeMap<String, String> {
        &self.variables
    }
}

/// The configuration file of one invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// Where the file is looked for.
    pub path: PathBuf,
    /// The file exists (and was valid).
    pub present: bool,
    pub file: ConfigFile,
}

impl Loaded {
    /// The variables settings are resolved from: the file's, overridden by `env`'s.
    #[must_use]
    pub fn variables(&self, env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut merged = self.file.variables.clone();
        merged.extend(
            env.iter()
                .filter(|(name, value)| overrides(name, value))
                .map(|(name, value)| (name.clone(), value.clone())),
        );
        merged
    }

    /// Where the value of `var` comes from.
    #[must_use]
    pub fn source(&self, env: &BTreeMap<String, String>, var: &str) -> Source {
        if env.get(var).is_some_and(|value| overrides(var, value)) {
            Source::Env
        } else if self.file.variables.contains_key(var) {
            Source::File
        } else {
            Source::Default
        }
    }
}

/// The path the configuration file is looked for at, and whether `GEOBLOCK_CONFIG` named it.
#[must_use]
pub fn locate(env: &BTreeMap<String, String>) -> (PathBuf, bool) {
    if let Some(path) = env.get(CONFIG_VAR).filter(|path| !path.is_empty()) {
        return (PathBuf::from(path), true);
    }
    let var_dir = env.get("GEOBLOCK_VAR_DIR").filter(|path| !path.is_empty());
    let path = match var_dir.map(Path::new) {
        Some(var_dir) if var_dir != Path::new(DEFAULT_VAR_DIR) => var_dir.join(CONFIG_FILE_NAME),
        _ => PathBuf::from(DEFAULT_CONFIG_PATH),
    };
    (path, false)
}

/// Why the file may not be trusted, from its metadata (pure); `None` when it may.
fn refusal(is_file: bool, owner: u32, mode: u32, euid: u32) -> Option<String> {
    if !is_file {
        return Some("it is not a regular file".to_owned());
    }
    if owner != 0 && owner != euid {
        return Some(format!(
            "it is owned by uid {owner}, neither root nor the effective user"
        ));
    }
    if mode & 0o022 != 0 {
        return Some(format!(
            "it is writable by group or others (mode {:o})",
            mode & 0o7777
        ));
    }
    None
}

fn invalid_config(path: &Path, message: String) -> StateError {
    StateError::InvalidConfig {
        path: path.to_owned(),
        message,
    }
}

/// The content of the file at `path`, once it may be trusted; `None` when there is none and
/// `GEOBLOCK_CONFIG` did not name it (`explicit`).
fn read(path: &Path, explicit: bool) -> Result<Option<Vec<u8>>, StateError> {
    let invalid = |message: String| invalid_config(path, message);
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && !explicit => {
            return Ok(None);
        }
        Err(error) => return Err(invalid(error.to_string())),
    };
    let euid = rustix::process::geteuid().as_raw();
    if let Some(reason) = refusal(meta.is_file(), meta.uid(), meta.mode(), euid) {
        return Err(invalid(reason));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(invalid(format!(
            "it is larger than {MAX_CONFIG_BYTES} bytes"
        )));
    }
    std::fs::read(path)
        .map(Some)
        .map_err(|error| invalid(error.to_string()))
}

fn utf8(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|error| error.to_string())
}

/// Locate, check and parse the configuration file (see the module contract).
///
/// # Errors
/// `InvalidConfig` with the file's path: a file named by `GEOBLOCK_CONFIG` that does not
/// exist, a file that cannot be read or trusted, and every parse or validation error.
pub fn load(env: &BTreeMap<String, String>) -> Result<Loaded, StateError> {
    let (path, explicit) = locate(env);
    let content = read(&path, explicit)?;
    let file = match &content {
        Some(bytes) => utf8(bytes)
            .and_then(ConfigFile::parse)
            .map_err(|message| invalid_config(&path, message))?,
        None => ConfigFile::default(),
    };
    Ok(Loaded {
        path,
        present: content.is_some(),
        file,
    })
}

/// Where `value` (at `key`) holds a key `sshd`.
fn sshd_within(key: &str, value: &Value) -> Option<String> {
    match value {
        Value::Table(table) => table.iter().find_map(|(name, value)| {
            let key = format!("{key}.{name}");
            if name == "sshd" {
                Some(key)
            } else {
                sshd_within(&key, value)
            }
        }),
        Value::Array(items) => items.iter().find_map(|item| sshd_within(key, item)),
        _ => None,
    }
}

/// Fails when it is unclear which sshd `document` means (see the module contract).
fn check_sshd(document: &Table) -> Result<(), String> {
    for (section, value) in document {
        let misplaced = if section == "programs" {
            let mut misplaced = None;
            for (name, value) in table(section, value)? {
                let spec = fixed_key(section, name)?;
                if spec.var == SSHD_VAR {
                    fixed(spec, value)?;
                } else {
                    misplaced = misplaced.or_else(|| sshd_within(&spec.dotted(), value));
                }
            }
            misplaced
        } else if section == "sshd" {
            Some(section.clone())
        } else {
            sshd_within(section, value)
        };
        if let Some(key) = misplaced {
            return Err(format!(
                "unknown key {key} (sshd is a key of the table [programs])"
            ));
        }
    }
    Ok(())
}

/// Whether `line`, of a file that is not TOML, begins with the key `sshd` or `programs.sshd`,
/// each part bare or quoted, and a blank or `=` after it, or gives `programs` such a key
/// `sshd` in an inline table or behind `[programs]`.
fn sets_sshd(line: &str) -> bool {
    const BLANKS: [char; 2] = [' ', '\t'];
    /// What follows the key `name` at the start of `text`, without the blanks around it.
    fn after<'a>(text: &'a str, name: &str) -> Option<&'a str> {
        ["", "\"", "'"].iter().find_map(|quote| {
            text.trim_start_matches(BLANKS)
                .strip_prefix(quote)?
                .strip_prefix(name)?
                .strip_prefix(quote)
        })
    }
    let is_sshd =
        |text: &str| after(text, "sshd").is_some_and(|rest| rest.starts_with([' ', '\t', '=']));
    let header = line.trim_start_matches(BLANKS).strip_prefix('[');
    if let Some(rest) = header.and_then(|text| after(text, "programs")) {
        let rest = rest.trim_start_matches(BLANKS).strip_prefix(']');
        return rest.is_some_and(is_sshd);
    }
    let Some(rest) = after(line, "programs").map(|rest| rest.trim_start_matches(BLANKS)) else {
        return is_sshd(line);
    };
    match rest.strip_prefix('.') {
        Some(name) => is_sshd(name),
        None => rest.starts_with('=') && rest.split(['{', ',']).skip(1).any(is_sshd),
    }
}

/// What the boot rescue can use of the file `env` locates (see the module contract): the
/// variables of its valid `rescue_keys`; none when the file is absent, cannot be read or
/// trusted, or is not TOML (`load` reports why).
///
/// # Errors
/// `InvalidConfig` when `env` holds no `GEOBLOCK_SSHD` (or an empty one) and it is unclear
/// which sshd the file means.
pub fn rescue_variables(
    env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StateError> {
    let (path, explicit) = locate(env);
    let mut variables = BTreeMap::new();
    let Ok(Some(content)) = read(&path, explicit) else {
        return Ok(variables);
    };
    let sshd_is_set = env.get(SSHD_VAR).is_some_and(|value| !value.is_empty());
    let document = match utf8(&content).and_then(document) {
        Ok(document) => document,
        Err(message) => {
            let text = String::from_utf8_lossy(&content);
            // TOML allows a byte order mark at the start.
            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
            return match text.lines().position(sets_sshd) {
                Some(index) if !sshd_is_set => Err(invalid_config(
                    &path,
                    format!(
                        "{message}; the file is not TOML, so the sshd of line {} is unclear",
                        index + 1
                    ),
                )),
                _ => Ok(variables),
            };
        }
    };
    if !sshd_is_set {
        check_sshd(&document).map_err(|message| invalid_config(&path, message))?;
    }
    for spec in rescue_keys() {
        let Some(value) = document
            .get(spec.table)
            .and_then(|section| section.get(spec.name))
        else {
            continue;
        };
        // An invalid entry is as good as absent; an invalid sshd was refused above.
        if let Ok(text) = fixed(spec, value) {
            variables.insert(spec.var.to_owned(), text);
        }
    }
    Ok(variables)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use super::{
        ConfigFile, KEYS, Kind, MAX_CONFIG_BYTES, Source, load, locate, refusal, rescue_keys,
        rescue_variables,
    };
    use crate::error::Code;
    use crate::settings::Settings;
    use crate::testutil::TempDir;

    /// Write a configuration file with the mode an administrator gives it, whatever the
    /// umask of the test run.
    fn write_config(path: &std::path::Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    const FULL: &str = r#"
# Every key the file knows.
protected_countries = ["US", "KR"]

[dataset.sanity.KR]
min_ipv4_ranges = 500

[dataset.sanity.US]
min_ipv4_ranges = 20000
max_ipv4_addresses = 2000000000

[logging]
accept_log_rate = "2/hours"
drop_log_rate = "unlimited"
nflog_group = 12
max_file_bytes = 1048576
keep_files = 3

[reconcile]
deep_interval = 3600
lock_timeout = 12.5

[update]
lock_timeout = inf

[paths]
var_dir = "/srv/geoblock"
log_dir = "/srv/geoblock-logs"
db_path = "/srv/db/rules.db"
datasets_dir = "/srv/data"
dataset_current = "/srv/current"
dataset_file = "/srv/ranges.json"
dataset_meta_file = "/srv/meta.json"
candidates_dir = "/srv/candidates"
publication_journal = "/srv/journal.json"
install_transaction = "/srv/install-transaction"
lock_dir = "/srv/locks"
ops_log_file = "/srv/ops.jsonl"
update_log_file = "/srv/update.jsonl"
proc_dir = "/srv/proc"

[programs]
nft = "/opt/sbin/nft"
sshd = "/opt/sbin/sshd"
systemctl = "/opt/bin/systemctl"
"#;

    #[test]
    fn every_key_lowers_into_its_variable() {
        let file = ConfigFile::parse(FULL).unwrap();
        let vars = file.variables();
        // 25 fixed keys, the protected list and three sanity limits.
        assert_eq!(vars.len(), KEYS.len() + 1 + 3);
        for spec in KEYS {
            assert!(vars.contains_key(spec.var), "{}", spec.dotted());
        }
        assert_eq!(vars["GEOBLOCK_PROTECTED_COUNTRIES"], "US,KR");
        assert_eq!(vars["GEOBLOCK_KR_MIN_IPV4_THRESHOLD"], "500");
        assert_eq!(vars["GEOBLOCK_US_MIN_IPV4_THRESHOLD"], "20000");
        assert_eq!(vars["GEOBLOCK_US_MAX_IPV4_ADDRESSES"], "2000000000");
        assert_eq!(vars["GEOBLOCK_ACCEPT_LOG_RATE"], "2/hour");
        assert_eq!(vars["GEOBLOCK_DROP_LOG_RATE"], "unlimited");
        assert_eq!(vars["GEOBLOCK_NFLOG_GROUP"], "12");
        assert_eq!(vars["GEOBLOCK_LOG_MAX_BYTES"], "1048576");
        assert_eq!(vars["GEOBLOCK_LOG_KEEP_FILES"], "3");
        assert_eq!(vars["GEOBLOCK_RECONCILE_DEEP_INTERVAL"], "3600");
        assert_eq!(vars["GEOBLOCK_RECONCILE_LOCK_TIMEOUT"], "12.5");
        assert_eq!(vars["GEOBLOCK_UPDATE_LOCK_TIMEOUT"], "inf");
        assert_eq!(vars["GEOBLOCK_NFT"], "/opt/sbin/nft");

        // What the file says is what the settings hold.
        let settings = Settings::from_map(vars).unwrap();
        let codes: Vec<String> = settings.protected.iter().map(|c| c.to_string()).collect();
        assert_eq!(codes, ["KR", "US"]);
        assert_eq!(settings.var_dir, PathBuf::from("/srv/geoblock"));
        assert_eq!(settings.log_dir, PathBuf::from("/srv/geoblock-logs"));
        assert_eq!(settings.db_path, PathBuf::from("/srv/db/rules.db"));
        assert_eq!(settings.lock_file.parent(), Some("/srv/locks".as_ref()));
        assert_eq!(settings.proc_dir, PathBuf::from("/srv/proc"));
        assert_eq!(
            settings.logging.identity(),
            "group=12 accept=2/hour drop=unlimited"
        );
        assert_eq!(
            (settings.log_rotation.max_bytes, settings.log_rotation.keep),
            (1_048_576, 3)
        );
        assert!((settings.reconcile_deep_interval - 3600.0).abs() < 1e-9);
        assert_eq!(
            settings.reconcile_lock_timeout,
            Some(std::time::Duration::from_millis(12_500))
        );
        assert_eq!(settings.update_lock_timeout, None);
    }

    #[test]
    fn every_fixed_key_is_one_the_settings_or_the_programs_read() {
        let defaults = Settings::from_map(&BTreeMap::new()).unwrap();
        for spec in KEYS.iter().filter(|spec| spec.table != "programs") {
            let value = match (spec.table, spec.kind) {
                ("paths", _) => "/elsewhere".to_owned(),
                (_, Kind::Rate) => "7/day".to_owned(),
                (_, Kind::Integer { min, .. }) => (min + 1).to_string(),
                _ => "4242".to_owned(),
            };
            let changed = Settings::from_map(&map(&[(spec.var, &value)])).unwrap();
            assert_ne!(changed, defaults, "{} is not read", spec.var);
        }
    }

    /// The file shipped as `config/config.toml`: as it is it sets nothing, and with every
    /// commented setting switched on it says exactly what the built-in defaults are.
    #[test]
    fn the_shipped_file_documents_the_built_in_defaults() {
        let shipped = include_str!("../../../config/config.toml");
        assert!(ConfigFile::parse(shipped).unwrap().variables().is_empty());
        let enabled: String = shipped
            .lines()
            .map(|line| {
                let setting = line.strip_prefix("# ").filter(|rest| {
                    rest.starts_with('[')
                        || rest.split_once(" = ").is_some_and(|(key, _)| {
                            key.bytes()
                                .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
                        })
                });
                format!("{}\n", setting.unwrap_or(line))
            })
            .collect();
        let file = ConfigFile::parse(&enabled).unwrap();
        // The protected list, KR's two limits, the five log settings, three durations, two
        // paths and the three programs.
        assert_eq!(file.variables().len(), 16, "{:?}", file.variables());
        let defaults = Settings::from_map(&BTreeMap::new()).unwrap();
        assert_eq!(Settings::from_map(file.variables()).unwrap(), defaults);
        for (var, default) in [
            ("GEOBLOCK_NFT", "/usr/sbin/nft"),
            ("GEOBLOCK_SSHD", "/usr/sbin/sshd"),
            ("GEOBLOCK_SYSTEMCTL", "/usr/bin/systemctl"),
        ] {
            assert_eq!(file.variables()[var], default);
        }
    }

    #[test]
    fn an_empty_file_sets_nothing() {
        for text in ["", "# only a comment\n", "[paths]\n", "[dataset.sanity]\n"] {
            let file = ConfigFile::parse(text).unwrap();
            assert!(file.variables().is_empty(), "{text:?}");
        }
    }

    #[test]
    fn mistakes_are_errors_that_name_the_key() {
        for (text, needle) in [
            ("protected = [\"KR\"]", "unknown key protected"),
            ("[paths]\nvar = \"/x\"", "unknown key paths.var"),
            ("[log]\naccept_log_rate = \"1/min\"", "unknown key log"),
            ("[dataset]\nthreshold = 1", "unknown key dataset.threshold"),
            (
                "[dataset.sanity.KR]\nmin = 1",
                "unknown key dataset.sanity.KR.min",
            ),
            (
                "protected_countries = [\"kr\"]",
                "protected_countries[0]: \"kr\" is not a country code",
            ),
            (
                "protected_countries = [\"KR\", \"KOR\"]",
                "protected_countries[1]: \"KOR\" is not a country code",
            ),
            (
                "protected_countries = [\"KR\", \"US\", \"KR\"]",
                "protected_countries[2]: KR is listed twice",
            ),
            ("protected_countries = []", "at least one country is needed"),
            (
                "protected_countries = \"KR\"",
                "protected_countries: expected an array of country codes, found a string",
            ),
            (
                "protected_countries = [1]",
                "protected_countries[0]: expected a country code, found an integer",
            ),
            (
                "protected_countries = [\"US\"]\n[dataset.sanity.KR]\nmin_ipv4_ranges = 1",
                "dataset.sanity.KR: KR is not in protected_countries",
            ),
            (
                "[dataset.sanity.US]\nmin_ipv4_ranges = 1",
                "dataset.sanity.US: US is not in protected_countries",
            ),
            (
                "[dataset.sanity.kr]\nmin_ipv4_ranges = 1",
                "dataset.sanity.kr: \"kr\" is not a country code",
            ),
            (
                "[dataset.sanity.KR]\nmin_ipv4_ranges = \"1000\"",
                "dataset.sanity.KR.min_ipv4_ranges: expected an integer, found a string",
            ),
            (
                "[dataset.sanity.KR]\nmax_ipv4_addresses = -1",
                "dataset.sanity.KR.max_ipv4_addresses: expected an integer, 0 or more",
            ),
            (
                "[logging]\naccept_log_rate = \"fast\"",
                "logging.accept_log_rate: \"fast\" is not a rate",
            ),
            (
                "[logging]\naccept_log_rate = 1",
                "logging.accept_log_rate: expected a rate",
            ),
            (
                "[logging]\ndrop_log_rate = \"none\"",
                "logging.drop_log_rate: \"none\" is not a rate (N/sec, N/min, N/hour, N/day or \
                 unlimited)",
            ),
            (
                "[logging]\nnflog_group = 65536",
                "logging.nflog_group: expected an integer from 0 to 65535",
            ),
            (
                "[logging]\nnflog_group = \"7\"",
                "logging.nflog_group: expected an integer from 0 to 65535, found a string",
            ),
            (
                "[logging]\nmax_file_bytes = 1024",
                "logging.max_file_bytes: expected an integer from 4096 to",
            ),
            (
                "[logging]\nkeep_files = 0",
                "logging.keep_files: expected an integer from 1 to 1000",
            ),
            (
                "[paths]\nsyslog_ng_config = \"/etc/x.conf\"",
                "unknown key paths.syslog_ng_config",
            ),
            (
                "[reconcile]\ndeep_interval = -1",
                "reconcile.deep_interval: expected a number of seconds (0 or more)",
            ),
            (
                "[reconcile]\ndeep_interval = inf",
                "reconcile.deep_interval: expected a number of seconds (0 or more)",
            ),
            (
                "[reconcile]\nlock_timeout = nan",
                "reconcile.lock_timeout: expected a number of seconds (0 or more, or inf)",
            ),
            (
                "[update]\nlock_timeout = \"30\"",
                "update.lock_timeout: expected a number of seconds (0 or more, or inf), found a \
                 string",
            ),
            (
                "[paths]\nvar_dir = \"state\"",
                "paths.var_dir: \"state\" is not an absolute path",
            ),
            ("[paths]\nvar_dir = 3", "paths.var_dir: expected a path"),
            ("paths = \"/x\"", "paths: expected a table, found a string"),
            ("[programs]\nnft = \"nft\"", "programs.nft: \"nft\" is not"),
            ("protected_countries = [\"KR\"", "line 1: "),
            ("[paths]\nvar_dir = /x", "line 2: "),
            ("[paths]\nvar_dir = \"/a\"\nvar_dir = \"/b\"", "line 3: "),
        ] {
            let error = ConfigFile::parse(text).unwrap_err();
            assert!(error.contains(needle), "{text:?}: {error}");
            assert!(!error.contains('\n'), "{text:?}: {error}");
        }
    }

    #[test]
    fn the_file_is_found_beside_the_state_it_configures() {
        let path = |env: &[(&str, &str)]| locate(&map(env));
        let etc = PathBuf::from("/etc/nft-geoblock/config.toml");
        assert_eq!(path(&[]), (etc.clone(), false));
        for var in ["/var/lib/nft-geoblock", "/var/lib/nft-geoblock/"] {
            assert_eq!(path(&[("GEOBLOCK_VAR_DIR", var)]), (etc.clone(), false));
        }
        // Another state directory never reads the host's /etc.
        assert_eq!(
            path(&[("GEOBLOCK_VAR_DIR", "/tmp/v")]),
            (PathBuf::from("/tmp/v/config.toml"), false)
        );
        assert_eq!(
            path(&[
                ("GEOBLOCK_VAR_DIR", "/tmp/v"),
                ("GEOBLOCK_CONFIG", "/c.toml")
            ]),
            (PathBuf::from("/c.toml"), true)
        );
        assert_eq!(path(&[("GEOBLOCK_CONFIG", "")]), (etc.clone(), false));
        assert_eq!(path(&[("GEOBLOCK_VAR_DIR", "")]), (etc, false));
    }

    #[test]
    fn default_then_file_then_environment() {
        let dir = TempDir::new("config-precedence");
        let var = dir.path().join("var");
        std::fs::create_dir_all(&var).unwrap();
        let var_text = var.display().to_string();
        let env = map(&[("GEOBLOCK_VAR_DIR", &var_text)]);

        // No file: every default.
        let loaded = load(&env).unwrap();
        assert!(!loaded.present);
        assert_eq!(loaded.path, var.join("config.toml"));
        assert_eq!(loaded.variables(&env), env);
        assert_eq!(loaded.source(&env, "GEOBLOCK_VAR_DIR"), Source::Env);
        assert_eq!(
            loaded.source(&env, "GEOBLOCK_PROTECTED_COUNTRIES"),
            Source::Default
        );

        write_config(
            &var.join("config.toml"),
            "protected_countries = [\"US\"]\n[reconcile]\ndeep_interval = 60\n\
             [paths]\nvar_dir = \"/ignored/by/the/environment\"\n",
        );
        let loaded = load(&env).unwrap();
        assert!(loaded.present);
        let settings = Settings::from_map(&loaded.variables(&env)).unwrap();
        assert_eq!(settings.protected.iter().next().unwrap().as_str(), "US");
        assert!((settings.reconcile_deep_interval - 60.0).abs() < 1e-9);
        assert_eq!(settings.var_dir, var, "the environment wins over the file");
        assert_eq!(
            loaded.source(&env, "GEOBLOCK_PROTECTED_COUNTRIES"),
            Source::File
        );
        assert_eq!(loaded.source(&env, "GEOBLOCK_VAR_DIR"), Source::Env);
        assert_eq!(loaded.source(&env, "GEOBLOCK_LOG_DIR"), Source::Default);

        let mut env = env;
        env.insert("GEOBLOCK_PROTECTED_COUNTRIES".to_owned(), "JP".to_owned());
        env.insert(
            "GEOBLOCK_RECONCILE_DEEP_INTERVAL".to_owned(),
            "5".to_owned(),
        );
        let settings = Settings::from_map(&loaded.variables(&env)).unwrap();
        assert_eq!(settings.protected.iter().next().unwrap().as_str(), "JP");
        assert!((settings.reconcile_deep_interval - 5.0).abs() < 1e-9);
        assert_eq!(
            loaded.source(&env, "GEOBLOCK_PROTECTED_COUNTRIES"),
            Source::Env
        );
    }

    #[test]
    fn every_number_of_seconds_the_file_accepts_is_a_usable_lock_timeout() {
        for (seconds, endless) in [
            ("0", false),
            ("9223372036854775807", false),
            ("1e20", true),
            ("1e300", true),
        ] {
            let text = format!("[reconcile]\nlock_timeout = {seconds}\n");
            let file = ConfigFile::parse(&text).unwrap();
            let settings = Settings::from_map(file.variables()).unwrap();
            assert_eq!(
                settings.reconcile_lock_timeout.is_none(),
                endless,
                "{seconds}"
            );
        }
    }

    #[test]
    fn the_boot_rescue_takes_every_path_and_program_that_is_valid_on_its_own() {
        let dir = TempDir::new("config-rescue");
        let file = dir.path().join("config.toml");
        let env = map(&[("GEOBLOCK_CONFIG", &file.display().to_string())]);

        // Every key of the two tables, and nothing else of a file `load` refuses.
        write_config(&file, &format!("{FULL}\n[surprise]\nx = 1\n"));
        assert_eq!(load(&env).unwrap_err().code(), Code::InvalidConfig);
        let full = ConfigFile::parse(FULL).unwrap();
        let expected: BTreeMap<String, String> = rescue_keys()
            .map(|key| (key.var.to_owned(), full.variables()[key.var].clone()))
            .collect();
        assert_eq!(expected.len(), 17);
        assert_eq!(rescue_variables(&env).unwrap(), expected);

        // An invalid neighbour does not take the valid entries with it.
        write_config(
            &file,
            "protected_countries = 1\nlogging = 2\n[paths]\nvar_dir = \"relative\"\n\
             db_path = 7\nlock_dir = \"/srv/locks\"\nunknown = \"/x\"\n\
             # sshd = \"/commented/out\"\n[programs]\nnft = []\nsshd = \"/opt/sshd\"\n",
        );
        assert_eq!(
            rescue_variables(&env).unwrap(),
            map(&[
                ("GEOBLOCK_LOCK_DIR", "/srv/locks"),
                ("GEOBLOCK_SSHD", "/opt/sshd")
            ])
        );
        write_config(&file, "paths = \"/x\"\n");
        assert!(rescue_variables(&env).unwrap().is_empty());
    }

    #[test]
    fn an_unclear_sshd_stops_the_boot_rescue_unless_the_environment_names_one() {
        let dir = TempDir::new("config-rescue-sshd");
        let file = dir.path().join("config.toml");
        let env = map(&[("GEOBLOCK_CONFIG", &file.display().to_string())]);
        let with_sshd = |value: &str| {
            let mut env = env.clone();
            env.insert("GEOBLOCK_SSHD".to_owned(), value.to_owned());
            env
        };
        let locks = map(&[("GEOBLOCK_LOCK_DIR", "/l")]);
        let paths = "[paths]\nlock_dir = \"/l\"\n";
        let not_toml = "the file is not TOML, so the sshd of line 4 is unclear";
        for (text, needle, usable) in [
            // An invalid value.
            (
                format!("{paths}[programs]\nsshd = \"sshd\"\n"),
                "programs.sshd: \"sshd\" is not an absolute path",
                &locks,
            ),
            (
                format!("{paths}[programs]\nsshd = 22\n"),
                "programs.sshd: expected a path, found an integer",
                &locks,
            ),
            // `programs` is not a table, or holds what may be a misspelt sshd.
            (
                format!("programs = 3\n{paths}"),
                "programs: expected a table, found an integer",
                &locks,
            ),
            (
                format!("{paths}[[programs]]\nsshd = \"/opt/sshd\"\n"),
                "programs: expected a table, found an array",
                &locks,
            ),
            (
                format!("{paths}[programs]\nshsd = \"/opt/sshd\"\n"),
                "unknown key programs.shsd",
                &locks,
            ),
            // sshd in the wrong place: the line of the template without its table line.
            (
                format!("{paths}sshd = \"/opt/sshd\"\n"),
                "unknown key paths.sshd (sshd is a key of the table [programs])",
                &locks,
            ),
            (
                format!("sshd = \"/opt/sshd\"\n{paths}"),
                "unknown key sshd (",
                &locks,
            ),
            (
                format!("{paths}[program]\nsshd = \"/opt/sshd\"\n"),
                "unknown key program.sshd (",
                &locks,
            ),
            (
                format!("{paths}[[a.b]]\nc = [{{ sshd = 1 }}]\n"),
                "unknown key a.b.c.sshd (",
                &locks,
            ),
            (
                format!("{paths}[programs.nft]\nsshd = \"/opt/sshd\"\n"),
                "unknown key programs.nft.sshd (",
                &locks,
            ),
            // Not TOML: only a line can tell.
            (
                format!("{paths}[programs\nsshd = \"/opt/sshd\"\n"),
                not_toml,
                &BTreeMap::new(),
            ),
            (
                format!("{paths}[ programs ]\tsshd = \"/opt/sshd\"\n"),
                "the file is not TOML, so the sshd of line 3 is unclear",
                &BTreeMap::new(),
            ),
            (
                format!("{paths}[programs]\n \t\"sshd\"\t/opt/sshd\n"),
                not_toml,
                &BTreeMap::new(),
            ),
            (
                format!("{paths}=\n'programs' . sshd= \"/opt/sshd\"\n"),
                not_toml,
                &BTreeMap::new(),
            ),
        ] {
            write_config(&file, &text);
            for env in [&env, &with_sshd("")] {
                let error = rescue_variables(env).unwrap_err();
                assert_eq!(error.code(), Code::InvalidConfig);
                let message = error.to_string();
                assert!(message.contains(needle), "{text:?}: {message}");
                assert!(message.contains(&file.display().to_string()), "{message}");
            }
            // The other valid entries are kept.
            let variables = rescue_variables(&with_sshd("/env/sshd")).unwrap();
            assert_eq!(&variables, usable, "{text:?}");
        }

        // A byte that is not UTF-8, in a comment, makes the file no TOML either.
        std::fs::write(&file, b"# caf\xe9\n[programs]\nsshd = \"/opt/sshd\"\n").unwrap();
        assert_eq!(load(&env).unwrap_err().code(), Code::InvalidConfig);
        let message = rescue_variables(&env).unwrap_err().to_string();
        assert!(message.contains("the sshd of line 3"), "{message}");
    }

    #[test]
    fn a_line_that_sets_programs_sshd_is_seen_in_every_spelling() {
        let dir = TempDir::new("config-rescue-spelling");
        let file = dir.path().join("config.toml");
        let env = map(&[("GEOBLOCK_CONFIG", &file.display().to_string())]);
        for (line, sets) in [
            ("programs = { sshd = \"/opt/sshd\" }", true),
            (
                "\"programs\"={nft = \"/opt/nft\",'sshd'=\"/opt/sshd\"}",
                true,
            ),
            ("\u{feff}programs.sshd = \"/opt/sshd\"", true),
            // The nearest lines that do not name an sshd.
            ("programs = { nft = \"/opt/sshd\" }", false),
            ("\u{feff}programs.nft = \"/opt/sshd\"", false),
        ] {
            // Alone the line is TOML and means what it says ...
            write_config(&file, &format!("{line}\n"));
            let variables = rescue_variables(&env).unwrap();
            assert_eq!(variables.contains_key("GEOBLOCK_SSHD"), sets, "{line:?}");
            // ... and in a file that is not TOML it leaves unclear which sshd is meant.
            write_config(&file, &format!("{line}\nnot toml\n"));
            match rescue_variables(&env) {
                Ok(variables) => assert!(!sets && variables.is_empty(), "{line:?}"),
                Err(error) => {
                    assert!(sets, "{line:?}: {error}");
                    assert!(error.to_string().contains("the sshd of line 1"), "{error}");
                }
            }
        }
    }

    #[test]
    fn the_boot_rescue_takes_nothing_from_a_file_it_cannot_trust_or_parse() {
        let dir = TempDir::new("config-rescue-none");
        let file = dir.path().join("config.toml");
        let env = map(&[("GEOBLOCK_CONFIG", &file.display().to_string())]);
        let good = "[programs]\nsshd = \"/opt/sshd\"\n";
        let nothing = |case: &str| {
            assert!(load(&env).is_err(), "{case}");
            assert!(rescue_variables(&env).unwrap().is_empty(), "{case}");
        };
        nothing("absent");
        write_config(&file, good);
        assert_eq!(rescue_variables(&env).unwrap().len(), 1);
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        nothing("writable by others");
        write_config(
            &file,
            "[programs\n# sshd = \"/opt/sshd\"\nsshd_config = \"/x\"\nnft = \"/opt/sshd\"\n\
             [programs] nft = \"/opt/sshd\"\n",
        );
        nothing("not TOML, and no line sets sshd");
        let padding = "#".repeat(usize::try_from(MAX_CONFIG_BYTES).unwrap());
        write_config(&file, &format!("{good}{padding}"));
        nothing("too large");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        nothing("not a regular file");
    }

    #[test]
    fn a_file_that_cannot_be_used_is_an_error_with_its_path() {
        let dir = TempDir::new("config-refused");
        let var = dir.path().join("var");
        std::fs::create_dir_all(&var).unwrap();
        let file = var.join("config.toml");
        let env = map(&[("GEOBLOCK_VAR_DIR", &var.display().to_string())]);
        let failure = |env: &BTreeMap<String, String>| {
            let error = load(env).unwrap_err();
            assert_eq!(error.code(), Code::InvalidConfig);
            error.to_string()
        };

        write_config(&file, "protected_countries = [\"XYZ\"]\n");
        let text = failure(&env);
        assert!(text.contains(&file.display().to_string()), "{text}");
        assert!(text.contains("\"XYZ\" is not a country code"), "{text}");

        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(failure(&env).contains("writable by group or others (mode 666)"));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load(&env).unwrap().present);

        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(failure(&env).contains("not a regular file"));

        // A file named explicitly must exist.
        let missing = dir.path().join("absent.toml");
        let env = map(&[("GEOBLOCK_CONFIG", &missing.display().to_string())]);
        assert!(failure(&env).contains(&missing.display().to_string()));

        assert_eq!(
            refusal(true, 1234, 0o600, 1000),
            Some("it is owned by uid 1234, neither root nor the effective user".to_owned())
        );
        assert_eq!(refusal(true, 0, 0o644, 1000), None);
        assert_eq!(refusal(true, 1000, 0o600, 1000), None);
    }
}
