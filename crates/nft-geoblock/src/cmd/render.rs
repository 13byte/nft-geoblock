//! Contract: `nft-geoblock render [--full|--policy] [--include-script]`.
//! Inputs: `Ctx`, the script kind, `--include-script`, the clock reading.
//! Outputs: text mode: the script itself on stdout (tens of MB; never copied); JSON mode: data
//! `{"kind","bytes","sha256"}` plus `"script"` only with `--include-script`.
//! Must not: apply or check the script.

use serde::Serialize;

use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_core::script::NftScript;
use geoblock_core::time::UtcSecond;
use geoblock_ops::{Ctx, RenderKind};

use crate::cmd::{Body, Out, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// `data` of `nft-geoblock render --json`.
#[derive(Serialize, Debug)]
pub struct RenderDoc<'a> {
    pub kind: &'static str,
    pub bytes: u64,
    pub sha256: Sha256Hex,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<&'a str>,
}

/// The JSON data for a script.
#[must_use]
pub fn doc(script: &NftScript, include_script: bool) -> RenderDoc<'_> {
    let text = script.as_str();
    RenderDoc {
        kind: script.kind().as_str(),
        bytes: u64::try_from(text.len()).unwrap_or(u64::MAX),
        sha256: sha256_hex(text.as_bytes()),
        script: include_script.then_some(text),
    }
}

/// Render a script: the text itself in text mode, the summary document in JSON mode.
#[must_use]
pub fn reply(out: Out, script: NftScript, include_script: bool) -> Reply {
    if out.json {
        return out.plain(&doc(&script, include_script), ExitStatus::Success);
    }
    Reply {
        body: Body::Script(script),
        exit: ExitStatus::Success,
    }
}

pub fn run(
    ctx: &Ctx,
    out: Out,
    kind: RenderKind,
    include_script: bool,
    now: UtcSecond,
) -> Result<Reply, CliError> {
    Ok(reply(
        out,
        geoblock_ops::render(ctx, kind, now)?,
        include_script,
    ))
}
