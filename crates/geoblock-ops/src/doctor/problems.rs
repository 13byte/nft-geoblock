//! Contract: derive machine-readable problems from the doctor sections (pure).
//! Inputs: a `DoctorReport` with its sections filled. Outputs: problems in section order.
//! Invariants: severities are `error` (the firewall or its state is broken: database, dataset,
//! policy, kernel not healthy, deep mismatch, a pending policy (`kernel_policy_pending`) or
//! pending log settings or layout (`kernel_settings_pending`) whose last apply failed and
//! recorded `last_error`, live SSH sessions that cannot be judged), `warning` (degraded or needs
//! attention, e.g. either of them pending with no recorded failure) or `info`;
//! a dataset without usable metadata and, with `--deep`, a damaged bundle are
//! `dataset_unavailable`; sets that `--deep` could not compare are `kernel_deep_unavailable`;
//! a dataset is stale after 45 days; the owned input hook must sit at `filter - 5`; any
//! `ip filter`/`ip6 filter` INPUT rule runs after this tool accepted a packet and can still
//! drop it (`foreign_input_rule`); a live SSH session whose source the desired policy drops as
//! a new connection is `ssh_session_blocked` (the session stays, the next login fails); live
//! sessions whose sources cannot be looked up in the active dataset are `ssh_sessions_unknown`
//! (the SSH pre-check of a policy command fails for the same reason); every
//! missing log file is `log_file_missing` except the update log, which appears with the first
//! `update`; a file of the 3.0 log pipeline that is still installed is `legacy_log_config`;
//! a log rate without a limit is `log_rate_unlimited`, naming only the unlimited keys (`info`:
//! only the accept rate is unlimited by default, and the owner of an exposed host should know
//! what a flood costs); a `lost` event of the log daemon among the recent operations is
//! `log_records_lost`.
//! Must not: probe anything.

use geoblock_core::action::Verdict;
use geoblock_core::compile::plan::SetName;
use geoblock_core::rate::UNLIMITED;
use geoblock_kernel::verify::KernelState;

use crate::logd::LOGD_COMMAND;
use crate::report::{Problem, Severity};

use super::DoctorReport;

/// Age after which the dataset is reported stale.
pub const DATASET_STALE_SECONDS: u64 = 45 * 86_400;
/// Units that must be active on a deployed host.
const MUST_BE_ACTIVE: [&str; 4] = [
    "nft-geoblock.service",
    "nft-geoblock-logd.service",
    "nft-geoblock-reconcile.timer",
    "nft-geoblock-update.timer",
];
/// Priority of the owned input chain (`filter - 5`).
const OWNED_PRIORITY: i64 = -5;

fn section_error(out: &mut Vec<Problem>, name: &str, error: Option<&String>) {
    if let Some(error) = error {
        out.push(Problem::new(
            &format!("{name}_unavailable"),
            Severity::Warning,
            format!("{name}: {error}"),
        ));
    }
}

/// Every problem the sections show (see the module contract).
pub(crate) fn derive(report: &DoctorReport) -> Vec<Problem> {
    let mut out = Vec::new();
    if let Some(error) = &report.database.error {
        out.push(Problem::new(
            "database_unavailable",
            Severity::Error,
            error.clone(),
        ));
    }
    if let Some(result) = report.database.integrity.as_ref().filter(|r| *r != "ok") {
        out.push(Problem::new(
            "database_integrity",
            Severity::Error,
            format!("integrity_check: {result}"),
        ));
    }
    let dataset = &report.dataset;
    if let Some(error) = &dataset.error {
        out.push(Problem::new(
            "dataset_unavailable",
            Severity::Error,
            error.clone(),
        ));
    }
    if let Some(age) = dataset
        .age_seconds
        .filter(|age| *age > DATASET_STALE_SECONDS)
    {
        let days = age / 86_400;
        out.push(Problem::new(
            "dataset_stale",
            Severity::Warning,
            format!("the dataset is {days} days old"),
        ));
    }
    if dataset.journal_pending {
        out.push(Problem::new(
            "publication_pending",
            Severity::Warning,
            "a dataset publication journal is pending recovery",
        ));
    }
    if dataset.catalog_bound == Some(false) {
        out.push(Problem::new(
            "catalog_unbound",
            Severity::Warning,
            "the store catalog is not bound to the active dataset",
        ));
    }
    if let Some(error) = &report.policy.error {
        out.push(Problem::new(
            "policy_unavailable",
            Severity::Error,
            error.clone(),
        ));
    }
    let kernel = &report.kernel;
    let kernel_code = match kernel.state {
        KernelState::Healthy => None,
        KernelState::Drift => Some("kernel_drift"),
        KernelState::Unattached => Some("kernel_unattached"),
        KernelState::Rescue => Some("kernel_rescue"),
        KernelState::Unknown => Some("kernel_unknown"),
    };
    if let Some(code) = kernel_code {
        out.push(Problem::new(code, Severity::Error, kernel.detail.clone()));
    }
    for (code, matches, what) in [
        (
            "kernel_policy_pending",
            kernel.policy_matches_desired,
            "enforces an older policy or dataset",
        ),
        (
            "kernel_settings_pending",
            kernel.settings_match_desired,
            "has other log settings than the configured ones, or an older layout",
        ),
    ] {
        if matches == Some(false) {
            out.push(match &kernel.last_error {
                Some(error) => Problem::new(
                    code,
                    Severity::Error,
                    format!("the verified table {what} and the last apply failed: {error}"),
                ),
                None => Problem::new(
                    code,
                    Severity::Warning,
                    format!("the verified table {what}; a reconcile is pending"),
                ),
            });
        }
    }
    if let Some(deep) = &kernel.deep {
        if deep.matches == Some(false) {
            out.push(Problem::new(
                "kernel_deep_mismatch",
                Severity::Error,
                format!("set elements differ: {}", SetName::join(&deep.mismatched)),
            ));
        }
        if let Some(error) = &deep.error {
            out.push(Problem::new(
                "kernel_deep_unavailable",
                Severity::Warning,
                error.clone(),
            ));
        }
    }
    let hooks = &report.hooks;
    section_error(&mut out, "hooks", hooks.error.as_ref());
    if let Some(priority) = hooks.owned_priority.filter(|p| *p != OWNED_PRIORITY) {
        out.push(Problem::new(
            "hook_priority_unexpected",
            Severity::Warning,
            format!("the owned input chain has priority {priority}, expected filter - 5"),
        ));
    }
    let rules = &hooks.filter_input_rules;
    for (family, rules) in [(4, &rules.v4), (6, &rules.v6)] {
        let Some(rules) = rules else { continue };
        out.push(Problem::new(
            "foreign_input_rule",
            Severity::Warning,
            format!(
                "IPv{family} filter INPUT holds {} rule(s), evaluated after this tool's chain: {}",
                rules.len(),
                rules.join(" | ")
            ),
        ));
    }
    section_error(
        &mut out,
        "foreign_tables",
        report.foreign_tables.error.as_ref(),
    );
    section_error(&mut out, "lock", report.lock.error.as_ref());
    if report.lock.held {
        let pid = report
            .lock
            .owner
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |o| o.pid.to_string());
        out.push(Problem::new(
            "lock_held",
            Severity::Warning,
            format!("the writer lock is held (pid {pid})"),
        ));
    }
    for unit in &report.units.units {
        if MUST_BE_ACTIVE.contains(&unit.name.as_str()) && unit.active_state != "active" {
            out.push(Problem::new(
                "unit_inactive",
                Severity::Warning,
                format!("{} is {}", unit.name, unit.active_state),
            ));
        }
    }
    if let Some(error) = &report.ssh.error {
        out.push(Problem::new(
            "ssh_ports_unknown",
            Severity::Warning,
            error.clone(),
        ));
    }
    if let Some(error) = &report.ssh.sessions_error {
        out.push(Problem::new(
            "ssh_sessions_unknown",
            Severity::Error,
            format!(
                "the live SSH sessions cannot be looked up in the active dataset, so every policy \
                 command without --allow-lockout fails: {error}"
            ),
        ));
    }
    for session in report
        .ssh
        .sessions
        .iter()
        .filter(|session| session.verdict == Verdict::Drop)
    {
        let country = session
            .country
            .map_or_else(|| "no country".to_owned(), |code| code.to_string());
        out.push(Problem::new(
            "ssh_session_blocked",
            Severity::Warning,
            format!(
                "a live SSH session comes from {} ({country}); the policy drops new \
                 connections from there",
                session.address
            ),
        ));
    }
    let pipeline = &report.log_pipeline;
    for file in pipeline
        .files
        .iter()
        .filter(|f| !f.exists && f.name != super::local::UPDATE_LOG)
    {
        out.push(Problem::new(
            "log_file_missing",
            Severity::Warning,
            format!("{} is missing: {}", file.name, file.path),
        ));
    }
    if !pipeline.legacy_configs.is_empty() {
        out.push(Problem::new(
            "legacy_log_config",
            Severity::Warning,
            format!(
                "the log pipeline of 3.0 is still installed and no longer used: {} (run \
                 nft-geoblock admin remove-legacy-logging; see \"Upgrading from 3.0\" in the \
                 README)",
                pipeline.legacy_configs.join(", ")
            ),
        ));
    }
    let unlimited: Vec<&str> = [
        ("logging.accept_log_rate", &pipeline.accept_log_rate),
        ("logging.drop_log_rate", &pipeline.drop_log_rate),
    ]
    .into_iter()
    .filter(|(_, rate)| rate.as_str() == UNLIMITED)
    .map(|(key, _)| key)
    .collect();
    if !unlimited.is_empty() {
        out.push(Problem::new(
            "log_rate_unlimited",
            Severity::Info,
            format!(
                "packet logging is not rate limited ({} unlimited): under a flood every packet \
                 logged without a limit costs CPU and a record, and its log keeps only the most \
                 recent records",
                unlimited.join(", ")
            ),
        ));
    }
    if let Some(event) = report
        .operations
        .events
        .iter()
        .rev()
        .find(|event| event.command == LOGD_COMMAND && event.step == "lost")
    {
        out.push(Problem::new(
            "log_records_lost",
            Severity::Warning,
            format!(
                "the log daemon lost packet records (last report {}: {})",
                event.ts, event.detail
            ),
        ));
    }
    section_error(&mut out, "operations", report.operations.error.as_ref());
    out
}

#[cfg(test)]
mod tests;
