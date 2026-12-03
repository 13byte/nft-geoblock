//! Contract: `nft-geoblock counters [--nonzero]`: per-chain rule counters of the owned table.
//! Inputs: `Ctx`, `--nonzero`. Outputs: data `{"chains":[ChainCounters...]}` in kernel order;
//! text: an aligned table `CHAIN PACKETS BYTES VERDICT LOG_PREFIX COMMENT`, one row per rule.
//! Invariants: `--nonzero` drops rules with zero packets and then chains with no rule left.
//! Must not: read the kernel itself (that is `geoblock-ops`).

use serde::Serialize;

use geoblock_kernel::nft::ChainCounters;
use geoblock_ops::Ctx;

use crate::cli::text;
use crate::cmd::{Out, Reply};
use crate::error::CliError;
use crate::exit::ExitStatus;

/// `data` of `nft-geoblock counters`.
#[derive(Serialize, Debug)]
pub struct CountersDoc {
    pub chains: Vec<ChainCounters>,
}

/// Apply `--nonzero`.
#[must_use]
pub fn select(chains: Vec<ChainCounters>, nonzero: bool) -> Vec<ChainCounters> {
    if !nonzero {
        return chains;
    }
    chains
        .into_iter()
        .filter_map(|mut chain| {
            chain.rules.retain(|rule| rule.packets > 0);
            (!chain.rules.is_empty()).then_some(chain)
        })
        .collect()
}

/// The text table.
#[must_use]
pub fn table(doc: &CountersDoc) -> String {
    let dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_owned());
    let rows: Vec<Vec<String>> = doc
        .chains
        .iter()
        .flat_map(|chain| {
            chain.rules.iter().map(|rule| {
                vec![
                    chain.chain.clone(),
                    rule.packets.to_string(),
                    rule.bytes.to_string(),
                    dash(&rule.verdict),
                    dash(&rule.log_prefix),
                    dash(&rule.comment),
                ]
            })
        })
        .collect();
    text::table(
        &[
            "CHAIN",
            "PACKETS",
            "BYTES",
            "VERDICT",
            "LOG_PREFIX",
            "COMMENT",
        ],
        &rows,
    )
}

/// Render the selected counters.
#[must_use]
pub fn reply(out: Out, doc: &CountersDoc) -> Reply {
    out.data(doc, ExitStatus::Success, table)
}

pub fn run(ctx: &Ctx, out: Out, nonzero: bool) -> Result<Reply, CliError> {
    let chains = geoblock_ops::counters(ctx)?;
    Ok(reply(
        out,
        &CountersDoc {
            chains: select(chains, nonzero),
        },
    ))
}
