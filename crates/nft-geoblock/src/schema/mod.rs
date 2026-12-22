//! Contract: the machine-readable description of the `nft-geoblock` surface (`nft-geoblock schema`).
//! Inputs: `spec::COMMANDS`, `spec::GLOBAL_FLAGS`, `ExitStatus::ALL`, `error::Code::all()` (the
//! codes of this crate and of `geoblock-ops`, which cover every inner crate).
//! Outputs: `SchemaDoc` (serialised as the `data` of the envelope) and, via `markdown`, the
//! text of `docs/cli-schema.md`.
//! Invariants: error codes are sorted and unique (tested), each with its class and exit code;
//! exit codes are 0..=6 in order; commands keep documentation order; nothing depends on the
//! host, the clock or the build (so the generated document is stable).
//! Must not: read files or the environment.

pub mod markdown;

use serde::Serialize;

use geoblock_core::script::LAYOUT_VERSION;

use crate::cli::output::ENVELOPE_SCHEMA;
use crate::cli::spec::{COMMANDS, FlagSpec, GLOBAL_FLAGS};
use crate::error::Code;
use crate::exit::ExitStatus;

/// Commands whose exit code alone carries health (3) while the document stays `ok:true`.
pub const HEALTH_COMMANDS: [&str; 4] = ["status", "doctor", "check", "reconcile"];

/// The health rule in words (schema and documentation).
pub const HEALTH_RULE: &str = "status, doctor, check and reconcile print their full report \
     with ok:true whenever the command itself worked; the exit code alone carries health: 3 \
     when the report says unhealthy (status: healthy=false; doctor: ok=false, a problem of \
     severity error; check: ok=false, nft -c rejected the script and stderr holds its message; \
     reconcile: deep.error_code is set, the dump, the lock, the recording or the repair of a \
     mismatch failed while phase 1 stayed applied), 0 otherwise. update and admin boot-restore \
     print their report with exit 0. An apply whose table does not verify \
     fails with kernel_unhealthy (ok:false, exit 3), or with saved_not_applied after a stored \
     policy change or a published dataset (exit 5, error.detail.cause_code holds the cause); \
     a reconcile whose deep repair still differs when the repaired table is dumped again \
     fails with deep_repair_unverified (ok:false, exit 3, error.detail.mismatched names the sets)";

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct SchemaVersions {
    pub envelope: &'static str,
    pub op: &'static str,
}

#[derive(Serialize, Debug)]
pub struct FlagDoc {
    pub name: &'static str,
    pub value: Option<&'static str>,
    pub repeatable: bool,
    pub required: bool,
    pub summary: &'static str,
}

#[derive(Serialize, Debug)]
pub struct ArgDoc {
    pub name: &'static str,
    pub summary: &'static str,
}

#[derive(Serialize, Debug)]
pub struct CommandDoc {
    pub name: &'static str,
    pub summary: &'static str,
    pub usage: String,
    pub args: Vec<ArgDoc>,
    pub flags: Vec<FlagDoc>,
    pub writes: bool,
    pub needs_root: bool,
    pub exit_codes: Vec<u8>,
}

#[derive(Serialize, Debug)]
pub struct ExitDoc {
    pub code: u8,
    pub name: &'static str,
    pub meaning: &'static str,
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct ErrorDoc {
    pub code: &'static str,
    pub class: &'static str,
    pub exit_code: u8,
}

#[derive(Serialize, Debug)]
pub struct HealthDoc {
    pub commands: Vec<&'static str>,
    pub rule: &'static str,
}

#[derive(Serialize, Debug)]
pub struct SchemaDoc {
    pub schema_versions: SchemaVersions,
    pub layout: u32,
    pub global_flags: Vec<FlagDoc>,
    pub exit_codes: Vec<ExitDoc>,
    pub health: HealthDoc,
    pub error_codes: Vec<ErrorDoc>,
    pub commands: Vec<CommandDoc>,
}

fn flag_doc(flag: &FlagSpec) -> FlagDoc {
    FlagDoc {
        name: flag.name,
        value: flag.value,
        repeatable: flag.repeatable,
        required: flag.required,
        summary: flag.summary,
    }
}

/// The schema document.
#[must_use]
pub fn document() -> SchemaDoc {
    let mut error_codes: Vec<ErrorDoc> = Code::all()
        .into_iter()
        .map(|code| {
            let status = ExitStatus::Error(code.class());
            ErrorDoc {
                code: code.as_str(),
                class: status.name(),
                exit_code: status.code(),
            }
        })
        .collect();
    error_codes.sort_by(|a, b| a.code.cmp(b.code));
    SchemaDoc {
        schema_versions: SchemaVersions {
            envelope: ENVELOPE_SCHEMA,
            op: geoblock_state::oplog::SCHEMA,
        },
        layout: LAYOUT_VERSION,
        global_flags: GLOBAL_FLAGS.iter().map(flag_doc).collect(),
        exit_codes: ExitStatus::ALL
            .iter()
            .map(|status| ExitDoc {
                code: status.code(),
                name: status.name(),
                meaning: status.meaning(),
            })
            .collect(),
        health: HealthDoc {
            commands: HEALTH_COMMANDS.to_vec(),
            rule: HEALTH_RULE,
        },
        error_codes,
        commands: COMMANDS
            .iter()
            .map(|spec| CommandDoc {
                name: spec.name,
                summary: spec.summary,
                usage: crate::cli::help::usage_line(spec),
                args: spec
                    .args
                    .iter()
                    .map(|arg| ArgDoc {
                        name: arg.name,
                        summary: arg.summary,
                    })
                    .collect(),
                flags: spec.flags.iter().map(flag_doc).collect(),
                writes: spec.writes,
                needs_root: spec.needs_root,
                exit_codes: spec.exit_codes.to_vec(),
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::document;

    #[test]
    fn error_codes_are_unique() {
        let codes: Vec<&str> = document().error_codes.iter().map(|doc| doc.code).collect();
        let unique: BTreeSet<&str> = codes.iter().copied().collect();
        assert_eq!(unique.len(), codes.len(), "a code is defined twice");
    }
}
