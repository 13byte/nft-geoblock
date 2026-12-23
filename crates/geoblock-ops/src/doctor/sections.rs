//! Contract: the section types of the `doctor` document.
//! Inputs: none (data shapes). Outputs: serde structs, each with `ok` and `error` first
//! (`SshSection` holds two independent probes and has `sessions_error` for the second).
//! Invariants: every section can be built empty (`Default`) so a failed probe still yields a
//! complete document; maps are `BTreeMap` for deterministic output.
//! Must not: hold behaviour beyond trivial constructors.

use std::collections::BTreeMap;

use geoblock_core::action::Verdict;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::SetName;
use geoblock_core::country::CountryCode;
use geoblock_core::time::UtcSecond;
use geoblock_kernel::nft::{InputHook, Markers};
use geoblock_kernel::systemd::UnitState;
use geoblock_kernel::verify::KernelState;
use geoblock_state::LockOwner;
use geoblock_state::oplog::OpEvent;
use serde::Serialize;

use crate::sshguard::SessionVerdict;

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct VersionSection {
    pub ok: bool,
    pub error: Option<String>,
    pub version: String,
    pub layout: u32,
    pub toolchain: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PathEntry {
    pub name: String,
    pub path: String,
    pub exists: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PathsSection {
    pub ok: bool,
    pub error: Option<String>,
    pub paths: Vec<PathEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DatabaseSection {
    pub ok: bool,
    pub error: Option<String>,
    pub path: String,
    pub revision: Option<u64>,
    pub countries: Option<u64>,
    pub policies: Option<u64>,
    pub overrides: Option<u64>,
    /// `PRAGMA integrity_check` (only with `--deep`).
    pub integrity: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DatasetSection {
    pub ok: bool,
    pub error: Option<String>,
    pub sha256: Option<Sha256Hex>,
    pub published_at: Option<UtcSecond>,
    pub age_seconds: Option<u64>,
    pub source_url: Option<String>,
    pub countries: Option<u64>,
    pub v4_ranges: Option<u64>,
    pub v6_ranges: Option<u64>,
    pub journal_pending: bool,
    pub catalog_bound: Option<bool>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PolicySection {
    pub ok: bool,
    pub error: Option<String>,
    pub countries: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub overrides_active: u64,
    pub default_verdict: Option<Verdict>,
    pub desired_hash: Option<Sha256Hex>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct DeepSummary {
    pub matches: Option<bool>,
    pub mismatched: Vec<SetName>,
    pub duration_ms: u64,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct KernelSection {
    pub ok: bool,
    pub error: Option<String>,
    pub state: KernelState,
    pub detail: String,
    pub markers: Option<Markers>,
    pub fingerprint_recorded: Option<Sha256Hex>,
    pub fingerprint_observed: Option<Sha256Hex>,
    pub genid_recorded: Option<u32>,
    pub genid_observed: Option<u32>,
    pub counts_recorded: BTreeMap<SetName, u32>,
    pub counts_observed: BTreeMap<SetName, u32>,
    pub proof_at: Option<UtcSecond>,
    pub proof_age_seconds: Option<f64>,
    pub deep_at: Option<UtcSecond>,
    /// The verified table's policy equals the desired one (a reconcile is pending otherwise).
    pub policy_matches_desired: Option<bool>,
    /// The verified table has this version's layout and the configured log settings (a
    /// reconcile is pending otherwise).
    pub settings_match_desired: Option<bool>,
    /// The error the last failed apply recorded (cleared by the next successful one).
    pub last_error: Option<String>,
    pub deep: Option<DeepSummary>,
}

/// One value per address family, keyed by the family digit (`"4"`, `"6"`) in JSON; a side
/// without a value is omitted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PerFamily<T> {
    #[serde(rename = "4", skip_serializing_if = "Option::is_none")]
    pub v4: Option<T>,
    #[serde(rename = "6", skip_serializing_if = "Option::is_none")]
    pub v6: Option<T>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HooksSection {
    pub ok: bool,
    pub error: Option<String>,
    /// Every base chain on the input hook, sorted by priority then family/table/chain.
    pub input_hooks: Vec<InputHook>,
    /// Priority of the owned table's input chain, when present.
    pub owned_priority: Option<i64>,
    /// Rules in `ip filter`/`ip6 filter` INPUT, for a family that has any.
    pub filter_input_rules: PerFamily<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ForeignTableEntry {
    pub family: String,
    pub name: String,
    pub sha256: Sha256Hex,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ForeignTablesSection {
    pub ok: bool,
    pub error: Option<String>,
    pub digest: Option<Sha256Hex>,
    pub tables: Vec<ForeignTableEntry>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LockSection {
    pub ok: bool,
    pub error: Option<String>,
    pub held: bool,
    pub owner: Option<LockOwner>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct UnitsSection {
    pub ok: bool,
    pub error: Option<String>,
    pub units: Vec<UnitState>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SshSection {
    pub ok: bool,
    pub error: Option<String>,
    pub ports: Vec<u16>,
    /// The sources of the live SSH sessions of this host, each with the verdict the desired
    /// policy gives a new connection from it (empty when the policy cannot be computed, and
    /// when `sessions_error` is set).
    pub sessions: Vec<SessionVerdict>,
    /// Why the live sessions could not be judged although the policy could be computed: a
    /// source needs a country lookup and the active dataset cannot be read.
    pub sessions_error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ConfigSection {
    pub ok: bool,
    pub error: Option<String>,
    /// The configuration file that was read; `None` when there is none (built-in defaults
    /// and the environment only).
    pub file: Option<String>,
    pub protected_countries: Vec<CountryCode>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FileFacts {
    pub name: String,
    pub path: String,
    pub exists: bool,
    pub size: Option<u64>,
    pub mtime: Option<UtcSecond>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct LogPipelineSection {
    pub ok: bool,
    pub error: Option<String>,
    pub files: Vec<FileFacts>,
    /// The nflog group the table's log rules send to and the log daemon binds.
    pub nflog_group: u16,
    /// `N/unit`, or `unlimited`.
    pub accept_log_rate: String,
    pub drop_log_rate: String,
    /// Files of the 3.0 log pipeline (syslog-ng snippet, logrotate configuration) that are
    /// still installed.
    pub legacy_configs: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct OperationsSection {
    pub ok: bool,
    pub error: Option<String>,
    pub events: Vec<OpEvent>,
}
