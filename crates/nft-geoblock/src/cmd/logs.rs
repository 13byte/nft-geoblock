//! Contract: `nft-geoblock logs`: the drop, access, ops and update logs streamed to stdout, one line
//! per stored record (a human view, or with `--json` the stored JSON object; no envelope).
//! Inputs: `Ctx` (for the four log paths), `LogsOptions`, the global `--json`.
//! Outputs: lines on stdout, the count of skipped malformed lines on stderr; `Reply` with an empty
//! body and exit 0 (also when stdout closes, which `--follow` notices without a new line).
//! Must not: write files.

use geoblock_ops::Ctx;

use crate::cmd::{Body, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;
use crate::logs::run::FdOutput;
use crate::logs::{LogsOptions, Source};

pub fn run(ctx: &Ctx, options: &LogsOptions, json: bool) -> Result<Reply, CliError> {
    let sources: Vec<Source> = options
        .streams
        .streams()
        .into_iter()
        .map(|stream| Source::new(stream, &ctx.settings))
        .collect();
    crate::logs::run::run(
        &sources,
        options,
        json,
        &mut FdOutput(std::io::stdout().lock()),
        &mut std::io::stderr().lock(),
    )?;
    Ok(Reply {
        body: Body::Empty,
        exit: ExitStatus::Success,
    })
}
