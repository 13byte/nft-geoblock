//! Contract: the `detail` object of every step this crate writes to the operation log.
//! Inputs: the values a step reports.
//! Outputs: `StepDetail`, one variant per shape, serialized as a bare JSON object (the variant
//! name is not written) with its keys in alphabetical order, the order every stored line has.
//! Invariants: a step of this crate logs nothing but a `StepDetail`
//! (`geoblock_state::oplog::Detail`), the log daemon's own events aside (`logd`); a failed step
//! logs `Failed` (`error`, `error_code`).
//! Must not: do I/O or read the clock.

use std::collections::BTreeMap;
use std::fmt::Display;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::{PerSet, SetName};
use geoblock_core::country::CountryCode;
use geoblock_dataset::JournalRecovery;
use geoblock_kernel::verify::KernelState;
use geoblock_state::oplog::Detail;
use serde::Serialize;

use crate::report::VerifyTier;

/// What one step adds to its log line.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub(crate) enum StepDetail<'a> {
    /// Nothing to add: `{}`.
    Empty {},
    /// The step failed.
    Failed {
        error: String,
        error_code: &'static str,
    },
    /// `nft_apply`: the size of the netlink message sent to the kernel (up to 5.0.1: of the
    /// script handed to nft).
    Applied { bytes: u64, kind: &'static str },
    /// `load_dataset`; `source` is what was read, `index` (the country index file) or
    /// `ranges`.
    DatasetLoaded {
        countries: usize,
        sha256: &'a Sha256Hex,
        source: &'static str,
    },
    /// `compile`.
    Compiled {
        chains: usize,
        elements: PerSet<u64>,
    },
    /// `index` (only after the ranges were loaded): whether the country index file of the
    /// active bundle had to be written.
    IndexEnsured { written: bool },
    /// `render`: the size of the same message.
    Rendered { bytes: usize },
    /// `verify` after a full apply.
    FullVerified {
        fingerprint: &'a Sha256Hex,
        genid: u32,
        kernel_counts: &'a BTreeMap<SetName, u32>,
    },
    /// `verify` by generation id (`tier` is `quick`).
    QuickChecked {
        genid: Option<u32>,
        tier: VerifyTier,
    },
    /// `verify` by listing and counts (`tier` is `shallow`).
    ShallowChecked {
        detail: &'a str,
        state: KernelState,
        tier: VerifyTier,
    },
    /// A full element dump.
    DeepChecked {
        interrupted_retries: u32,
        matches: bool,
        mismatched: &'a [SetName],
    },
    /// `expire`.
    Expired { removed: u64 },
    /// `recover`.
    Recovered {
        catalog_rewritten: bool,
        journal: JournalRecovery,
    },
    /// `store`.
    Stored {
        mutations: usize,
        revision_new: u64,
        revision_old: u64,
    },
    /// `record` of an observation (`detail` only when one was stored with it).
    Observed {
        #[serde(skip_serializing_if = "Option::is_none")]
        detail: Option<&'a str>,
        firewall_status: &'a str,
    },
    /// `record` after a successful reconcile.
    ProofRecorded { proof_written: bool },
    /// `rescue` (`error` only when the sshd ports could not be determined).
    Rescue {
        cause: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a str>,
        ports: &'a [u16],
    },
    /// `migrate_schema`.
    SchemaMigrated {
        dropped_legacy: bool,
        legacy_tables: &'a [String],
        repaired_expiries: u64,
    },
    /// `protected_policies`.
    ProtectedPolicies { added: &'a [CountryCode] },
    /// `ssh_check`: the live SSH sessions found, none of which the change locks out.
    SshChecked { sessions: usize },
    /// `publish_warnings`.
    PublishWarnings { warnings: &'a [String] },
    /// `remove_legacy_logging`: the files of the 3.0 log pipeline and the syslog-ng reloads.
    LegacyLogging {
        kept: &'a [&'a str],
        reloaded: &'a [String],
        removed: &'a [&'a str],
    },
    /// `install`: the paths `admin install` created or replaced, and the release it selected.
    Installed {
        changed: &'a [&'a str],
        daemon_reload: bool,
        release: &'a Sha256Hex,
    },
}

impl Detail for StepDetail<'_> {}

impl StepDetail<'_> {
    /// The detail of a step that failed with `error`, whose machine code is `code`.
    pub(crate) fn failed(code: &'static str, error: &dyn Display) -> StepDetail<'static> {
        StepDetail::Failed {
            error: error.to_string(),
            error_code: code,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::compile::plan::{PerSet, SetName};
    use geoblock_core::country::CountryCode;
    use geoblock_dataset::JournalRecovery;
    use geoblock_kernel::verify::KernelState;
    use serde_json::Value;

    use super::StepDetail;
    use crate::error::OpsError;
    use crate::report::VerifyTier;

    #[test]
    fn every_detail_is_the_object_the_log_has_always_held() {
        let sha = Sha256Hex::parse(&"a".repeat(64)).unwrap();
        let a = "a".repeat(64);
        let counts = BTreeMap::from([(SetName::Src6, 9), (SetName::Always4, 1)]);
        let tables = ["old".to_owned()];
        let added = [CountryCode::parse("KR").unwrap()];
        let warnings = ["w".to_owned()];
        let failure = OpsError::RescueFailed("x".to_owned());
        let cases: Vec<(StepDetail<'_>, String)> = vec![
            (StepDetail::Empty {}, "{}".to_owned()),
            (
                StepDetail::failed(failure.code().as_str(), &failure),
                "{\"error\":\"boot rescue table could not be installed: x\",\
                 \"error_code\":\"rescue_failed\"}"
                    .to_owned(),
            ),
            (
                StepDetail::Applied {
                    bytes: 5,
                    kind: "full",
                },
                "{\"bytes\":5,\"kind\":\"full\"}".to_owned(),
            ),
            (
                StepDetail::DatasetLoaded {
                    countries: 2,
                    sha256: &sha,
                    source: "index",
                },
                format!("{{\"countries\":2,\"sha256\":\"{a}\",\"source\":\"index\"}}"),
            ),
            (
                StepDetail::Compiled {
                    chains: 3,
                    elements: PerSet {
                        always4: 1,
                        always6: 2,
                        full4: 6,
                        near4: 5,
                        src4: 3,
                        src6: 4,
                    },
                },
                "{\"chains\":3,\"elements\":{\"always4\":1,\"always6\":2,\"full4\":6,\"near4\":5,\
                 \"src4\":3,\"src6\":4}}"
                    .to_owned(),
            ),
            (
                StepDetail::IndexEnsured { written: true },
                "{\"written\":true}".to_owned(),
            ),
            (
                StepDetail::Rendered { bytes: 8 },
                "{\"bytes\":8}".to_owned(),
            ),
            (
                StepDetail::FullVerified {
                    fingerprint: &sha,
                    genid: 7,
                    kernel_counts: &counts,
                },
                format!(
                    "{{\"fingerprint\":\"{a}\",\"genid\":7,\
                     \"kernel_counts\":{{\"always4\":1,\"src6\":9}}}}"
                ),
            ),
            (
                StepDetail::QuickChecked {
                    genid: Some(8),
                    tier: VerifyTier::Quick,
                },
                "{\"genid\":8,\"tier\":\"quick\"}".to_owned(),
            ),
            (
                StepDetail::ShallowChecked {
                    detail: "d",
                    state: KernelState::Drift,
                    tier: VerifyTier::Shallow,
                },
                "{\"detail\":\"d\",\"state\":\"drift\",\"tier\":\"shallow\"}".to_owned(),
            ),
            (
                StepDetail::DeepChecked {
                    interrupted_retries: 1,
                    matches: false,
                    mismatched: &[SetName::Src4],
                },
                "{\"interrupted_retries\":1,\"matches\":false,\"mismatched\":[\"src4\"]}"
                    .to_owned(),
            ),
            (
                StepDetail::Expired { removed: 2 },
                "{\"removed\":2}".to_owned(),
            ),
            (
                StepDetail::Recovered {
                    catalog_rewritten: true,
                    journal: JournalRecovery::RolledBack,
                },
                "{\"catalog_rewritten\":true,\"journal\":\"rolled_back\"}".to_owned(),
            ),
            (
                StepDetail::Stored {
                    mutations: 1,
                    revision_new: 5,
                    revision_old: 4,
                },
                "{\"mutations\":1,\"revision_new\":5,\"revision_old\":4}".to_owned(),
            ),
            (
                StepDetail::Observed {
                    detail: None,
                    firewall_status: "unattached",
                },
                "{\"firewall_status\":\"unattached\"}".to_owned(),
            ),
            (
                StepDetail::Observed {
                    detail: Some("d"),
                    firewall_status: "drift",
                },
                "{\"detail\":\"d\",\"firewall_status\":\"drift\"}".to_owned(),
            ),
            (
                StepDetail::ProofRecorded {
                    proof_written: true,
                },
                "{\"proof_written\":true}".to_owned(),
            ),
            (
                StepDetail::Rescue {
                    cause: "c",
                    error: None,
                    ports: &[22, 2222],
                },
                "{\"cause\":\"c\",\"ports\":[22,2222]}".to_owned(),
            ),
            (
                StepDetail::Rescue {
                    cause: "c",
                    error: Some("e"),
                    ports: &[],
                },
                "{\"cause\":\"c\",\"error\":\"e\",\"ports\":[]}".to_owned(),
            ),
            (
                StepDetail::SchemaMigrated {
                    dropped_legacy: true,
                    legacy_tables: &tables,
                    repaired_expiries: 3,
                },
                "{\"dropped_legacy\":true,\"legacy_tables\":[\"old\"],\"repaired_expiries\":3}"
                    .to_owned(),
            ),
            (
                StepDetail::ProtectedPolicies { added: &added },
                "{\"added\":[\"KR\"]}".to_owned(),
            ),
            (
                StepDetail::PublishWarnings {
                    warnings: &warnings,
                },
                "{\"warnings\":[\"w\"]}".to_owned(),
            ),
            (
                StepDetail::SshChecked { sessions: 2 },
                "{\"sessions\":2}".to_owned(),
            ),
            (
                StepDetail::Installed {
                    changed: &["/etc/systemd/system/nft-geoblock.service"],
                    daemon_reload: true,
                    release: &sha,
                },
                format!(
                    "{{\"changed\":[\"/etc/systemd/system/nft-geoblock.service\"],\
                     \"daemon_reload\":true,\"release\":\"{a}\"}}"
                ),
            ),
        ];
        for (detail, expected) in cases {
            let text = serde_json::to_string(&detail).unwrap();
            assert_eq!(text, expected, "{detail:?}");
            // Keys sorted at every level: the text is what a `serde_json::Value` of it prints.
            let sorted = serde_json::from_str::<Value>(&text).unwrap().to_string();
            assert_eq!(text, sorted, "{detail:?}");
        }
    }
}
