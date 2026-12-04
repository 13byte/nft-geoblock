//! Contract: `explain`: what the policy does with a new unicast connection from an address.
//! Inputs: `Ctx`, address text, `now`. Outputs: `Explanation`.
//! Invariants: the decision is `geoblock_core::verdict::decide` (the reference model) over the
//! active dataset and the desired shape, for a packet that is `ct state new`, not from `lo`
//! and not multicast; `country` is the deciding country, else the first catalog country (by
//! code) containing the address; `log_prefix` is the prefix of the rule that logs the packet
//! (`GEOBLOCK-ACCEPT`, `GEOBLOCK-DROP`; the text `counters` reports) and `log_cc` the `cc` of
//! its record (`STATIC`, the first country that lists the address, or `UNKNOWN`, as the
//! country index gives it), both `null` when no log rule fires.
//! Must not: touch the kernel or write anything.

use geoblock_core::action::Verdict;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::ccindex::{TOKEN_STATIC, TOKEN_UNKNOWN};
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::DatasetRanges;
use geoblock_core::logline::{NFLOG_PREFIX_ACCEPT, NFLOG_PREFIX_DROP};
use geoblock_core::net::{Addr, parse_addr};
use geoblock_core::statics::{static_ranges4, static_ranges6};
use geoblock_core::time::UtcSecond;
use geoblock_core::verdict::{CtState, Decision, Matched, Packet, decide};
use geoblock_dataset::{DatasetError, load_active_dataset};
use geoblock_state::Store;
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::desired;
use crate::error::OpsError;

/// Which rule of the table decides a new connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MatchedRule {
    Protected,
    Static,
    Country,
    Default,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Explanation {
    pub address: String,
    pub family: u8,
    pub country: Option<CountryCode>,
    pub matched: MatchedRule,
    pub verdict: Verdict,
    pub log_prefix: Option<String>,
    pub log_cc: Option<String>,
    pub policy_hash: Sha256Hex,
    pub dataset_sha256: Sha256Hex,
}

/// First country (ascending code) whose ranges contain `src`.
pub(crate) fn containing_country(dataset: &DatasetRanges, src: Addr) -> Option<CountryCode> {
    dataset
        .countries
        .iter()
        .find(|(_, ranges)| match src {
            Addr::V4(a) => ranges.v4.iter().any(|r| r.contains(a)),
            Addr::V6(a) => ranges.v6.iter().any(|r| r.contains(a)),
        })
        .map(|(code, _)| *code)
}

/// A new, unicast, non-loopback connection attempt from `src`.
pub(crate) fn new_connection(src: Addr) -> Packet {
    Packet {
        src,
        ct: CtState::New,
        iif_lo: false,
        dst_multicast: false,
    }
}

/// Explain the verdict for `address` (see the module contract).
pub fn explain(ctx: &Ctx, address: &str, now: UtcSecond) -> Result<Explanation, OpsError> {
    let src = parse_addr(address)?;
    let store = Store::open_read_only(&ctx.settings)?;
    let desired = desired(&ctx.settings, &store, now)?;
    let dataset = load_active_dataset(&ctx.settings)?;
    if &dataset.sha256 != desired.dataset_sha256() {
        return Err(OpsError::from(DatasetError::InvalidBundle(
            "the active dataset changed while it was read".to_owned(),
        )));
    }
    let decision = decide(&dataset, &desired.shape, &new_connection(src));
    let (matched, country) = match decision.matched {
        Matched::Protected(code) => (MatchedRule::Protected, Some(code)),
        Matched::Country(code) => (MatchedRule::Country, Some(code)),
        Matched::Static => (MatchedRule::Static, containing_country(&dataset, src)),
        Matched::Default | Matched::Established | Matched::Loopback => {
            (MatchedRule::Default, containing_country(&dataset, src))
        }
    };
    Ok(Explanation {
        address: src.to_string(),
        family: match src {
            Addr::V4(_) => 4,
            Addr::V6(_) => 6,
        },
        country,
        matched,
        verdict: decision.verdict,
        log_prefix: logged_prefix(&decision),
        log_cc: decision
            .log_token
            .is_some()
            .then(|| record_cc(&dataset, src)),
        policy_hash: desired.policy_hash,
        dataset_sha256: dataset.sha256,
    })
}

/// The log prefix of the rule that logs a packet decided as `decision`; `None` when no log
/// rule fires for it.
pub(crate) fn logged_prefix(decision: &Decision) -> Option<String> {
    decision.log_token.as_ref().map(|_| {
        match decision.verdict {
            Verdict::Accept => NFLOG_PREFIX_ACCEPT,
            Verdict::Drop => NFLOG_PREFIX_DROP,
        }
        .to_owned()
    })
}

/// The `cc` a record of a packet from `src` carries (the country index's token).
pub(crate) fn record_cc(dataset: &DatasetRanges, src: Addr) -> String {
    let in_static = match src {
        Addr::V4(a) => static_ranges4().iter().any(|r| r.contains(a)),
        Addr::V6(a) => static_ranges6().iter().any(|r| r.contains(a)),
    };
    if in_static {
        return TOKEN_STATIC.to_owned();
    }
    containing_country(dataset, src)
        .map_or_else(|| TOKEN_UNKNOWN.to_owned(), |code| code.to_string())
}
