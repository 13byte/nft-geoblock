//! Contract: the commands that need no state: `help`, `version`, `schema`.
//! Inputs: the output mode, a help topic, the `--markdown` switch.
//! Outputs: a `Reply` (exit 0). `help` prints the help text (in JSON mode inside the envelope
//! as `{topic, text}`); `version` prints version, toolchain, layout and schema versions;
//! `schema` prints the schema document (JSON) or the generated Markdown (text mode and
//! `--markdown`, which ignores `--json` because it is the documentation file itself).
//! Must not: build a `Ctx` or read any file.

use serde::Serialize;

use geoblock_core::script::LAYOUT_VERSION;

use crate::cli::help;
use crate::cli::output::ENVELOPE_SCHEMA;
use crate::cmd::{Body, Out, Reply};
use crate::exit::ExitStatus;
use crate::schema::{self, markdown};

#[derive(Serialize)]
struct HelpDoc<'a> {
    topic: Option<&'a str>,
    text: String,
}

/// `nft-geoblock help [TOPIC]`, `nft-geoblock --help`, `nft-geoblock <command> --help`, bare `nft-geoblock`.
#[must_use]
pub fn help(out: Out, topic: Option<&str>) -> Reply {
    let text = help::text(topic);
    if out.json {
        out.data(&HelpDoc { topic, text }, ExitStatus::Success, |doc| {
            doc.text.clone()
        })
    } else {
        Reply {
            body: Body::Text(text),
            exit: ExitStatus::Success,
        }
    }
}

/// `data` of `nft-geoblock version`.
#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct VersionDoc {
    pub version: &'static str,
    pub toolchain: &'static str,
    pub layout: u32,
    pub schema_versions: schema::SchemaVersions,
}

/// The version document of this build.
#[must_use]
pub fn version_doc() -> VersionDoc {
    VersionDoc {
        version: env!("CARGO_PKG_VERSION"),
        toolchain: env!("CARGO_PKG_RUST_VERSION"),
        layout: LAYOUT_VERSION,
        schema_versions: schema::SchemaVersions {
            envelope: ENVELOPE_SCHEMA,
            op: geoblock_state::oplog::SCHEMA,
        },
    }
}

/// `nft-geoblock version`.
#[must_use]
pub fn version(out: Out) -> Reply {
    out.plain(&version_doc(), ExitStatus::Success)
}

/// `nft-geoblock schema [--markdown]`.
#[must_use]
pub fn schema(out: Out, markdown: bool) -> Reply {
    let doc = schema::document();
    if markdown || !out.json {
        return Reply {
            body: Body::Text(markdown::render(&doc)),
            exit: ExitStatus::Success,
        };
    }
    out.plain(&doc, ExitStatus::Success)
}
