//! Contract: doctor sections about the host around the firewall: version, configuration,
//! paths, writer lock, units, sshd ports and live SSH sessions, log pipeline and recent
//! operations.
//! Inputs: `Ctx` (settings, programs). Outputs: section values.
//! Invariants: read-only probes; each failure lands in the section's `error`, the failed check of
//! the SSH sessions in `sessions_error` (the ports are reported all the same).
//! Must not: change files, units or the kernel.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use geoblock_core::rate::LogRate;
use geoblock_core::script::LAYOUT_VERSION;
use geoblock_core::time::UtcSecond;
use geoblock_kernel::{sshd, systemd};
use geoblock_state::{lock_status, oplog};

use super::UNITS;
use super::sections::{
    ConfigSection, FileFacts, LockSection, LogPipelineSection, OperationsSection, PathEntry,
    PathsSection, SshSection, UnitsSection, VersionSection,
};
use crate::ctx::Ctx;
use crate::desired::Desired;
use crate::sshguard::SshGuard;

/// Name of the update log's facts: it appears with the first `update`, so its absence is no
/// problem.
pub(super) const UPDATE_LOG: &str = "update_log";

pub(super) fn version() -> VersionSection {
    VersionSection {
        ok: true,
        error: None,
        version: env!("CARGO_PKG_VERSION").to_owned(),
        layout: LAYOUT_VERSION,
        toolchain: format!("rustc {}", env!("CARGO_PKG_RUST_VERSION")),
    }
}

fn exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

pub(super) fn paths(ctx: &Ctx) -> PathsSection {
    let settings = &ctx.settings;
    let programs = &ctx.programs;
    let entries: [(&str, &Path); 13] = [
        ("var_dir", &settings.var_dir),
        ("db_path", &settings.db_path),
        ("datasets_dir", &settings.datasets_dir),
        ("dataset_current", &settings.dataset_current),
        ("publication_journal", &settings.publication_journal),
        ("install_transaction", &settings.install_transaction),
        ("lock_file", &settings.lock_file),
        ("log_dir", &settings.log_dir),
        ("ops_log_file", &settings.ops_log_file),
        ("update_log_file", &settings.update_log_file),
        ("nft", &programs.nft),
        ("sshd", &programs.sshd),
        ("systemctl", &programs.systemctl),
    ];
    PathsSection {
        ok: true,
        error: None,
        paths: entries
            .iter()
            .map(|(name, path)| PathEntry {
                name: (*name).to_owned(),
                path: path.display().to_string(),
                exists: exists(path),
            })
            .collect(),
    }
}

pub(super) fn lock(ctx: &Ctx) -> LockSection {
    match lock_status(&ctx.settings) {
        Ok(status) => LockSection {
            ok: true,
            error: None,
            held: status.held,
            owner: status.owner,
        },
        Err(error) => LockSection {
            error: Some(error.to_string()),
            ..LockSection::default()
        },
    }
}

pub(super) fn units(ctx: &Ctx) -> UnitsSection {
    UnitsSection {
        ok: true,
        error: None,
        units: systemd::unit_states(&ctx.programs, &UNITS),
    }
}

pub(super) fn config(ctx: &Ctx) -> ConfigSection {
    ConfigSection {
        ok: true,
        error: None,
        file: ctx
            .origin
            .file
            .as_ref()
            .filter(|_| ctx.origin.file_present)
            .map(|path| path.display().to_string()),
        protected_countries: ctx.settings.protected.as_slice().to_vec(),
    }
}

pub(super) fn ssh(ctx: &Ctx, desired: Option<&Desired>) -> SshSection {
    // Without a policy there is no verdict to show; the policy section reports why.
    let observed = desired
        .map(|desired| SshGuard::observe(ctx, desired).map(|guard| guard.verdicts(&desired.shape)))
        .transpose();
    let (sessions, sessions_error) = match observed {
        Ok(sessions) => (sessions.unwrap_or_default(), None),
        Err(error) => (
            Vec::new(),
            Some(format!("{}: {error}", error.code().as_str())),
        ),
    };
    let (ports, error) = match sshd::effective_ports(&ctx.programs) {
        Ok(ports) => (ports.as_slice().to_vec(), None),
        Err(error) => (Vec::new(), Some(error.to_string())),
    };
    SshSection {
        ok: error.is_none() && sessions_error.is_none(),
        error,
        ports,
        sessions,
        sessions_error,
    }
}

fn file_facts(name: &str, path: &Path) -> FileFacts {
    let meta = std::fs::metadata(path).ok();
    FileFacts {
        name: name.to_owned(),
        path: path.display().to_string(),
        exists: meta.is_some(),
        size: meta.as_ref().map(std::fs::Metadata::len),
        mtime: meta.and_then(|m| UtcSecond::from_unix(m.mtime()).ok()),
    }
}

pub(super) fn log_pipeline(ctx: &Ctx) -> LogPipelineSection {
    let s = &ctx.settings;
    LogPipelineSection {
        ok: true,
        error: None,
        files: vec![
            file_facts("drop_log", &s.drop_log_file),
            file_facts("access_log", &s.access_log_file),
            file_facts("ops_log", &s.ops_log_file),
            file_facts(UPDATE_LOG, &s.update_log_file),
        ],
        nflog_group: s.logging.group,
        accept_log_rate: LogRate::text_of(s.logging.accept_rate),
        drop_log_rate: LogRate::text_of(s.logging.drop_rate),
        legacy_configs: s
            .legacy_log_configs
            .iter()
            .filter(|path| std::fs::symlink_metadata(path).is_ok())
            .map(|path| path.display().to_string())
            .collect(),
    }
}

pub(super) fn operations(ctx: &Ctx) -> OperationsSection {
    match oplog::read_tail(&ctx.settings, 20) {
        Ok(events) => OperationsSection {
            ok: true,
            error: None,
            events,
        },
        Err(error) => OperationsSection {
            error: Some(error.to_string()),
            ..OperationsSection::default()
        },
    }
}
