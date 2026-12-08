//! Contract: the REFERENCE MODEL of a packet decision: a literal, linear transcription of the
//! oracle's per-family iptables rule list (`firewall.py` `_chain_rules`), deliberately
//! independent of `compile` (no maps, no flattening, no chains).
//! Inputs: the dataset ranges, the policy shape, one packet. Outputs: `Decision` (verdict,
//! the log prefix token a log rule would emit ignoring rate limits, the matching rule class).
//! Invariants (oracle order, per family of the source address):
//! 1. each protected country of the shape (ascending): accept-log, then accept;
//! 2. `ct state related,established` accept; 3. `-i lo` accept;
//! 4. static networks (the private networks; the oracle also listed Cloudflare's ranges here,
//!    which this tool does not, see `statics`): accept-log `STATIC`, then accept;
//! 5. every country with a set, ascending code, skipping protected ones: under a drop default
//!    every catalog country has a set, under an accept default only the exceptions; action is
//!    the exception action for exceptions, else the default; drop logs carry the code;
//! 6. default: accept-log `OTHER` + accept, or drop-log `UNKNOWN` + drop.
//!
//! A country without ranges in the packet's family has no set there. Accept logs fire only for
//! `ct state new` packets whose destination is not multicast; drop logs fire for every packet.
//! Must not: share code with `compile` beyond the domain types.

use serde::Serialize;

use crate::action::Verdict;
use crate::country::CountryCode;
use crate::dataset::{CountryRanges, DatasetRanges};
use crate::net::Addr;
use crate::policy::shape::PolicyShape;
use crate::statics::{static_ranges4, static_ranges6};

/// Connection-tracking state of a packet.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CtState {
    New,
    Established,
    Related,
    /// Invalid or untracked.
    Other,
}

/// The facts of a packet the policy looks at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Packet {
    pub src: Addr,
    pub ct: CtState,
    /// Arrived on the loopback interface.
    pub iif_lo: bool,
    /// Destination is multicast (`224.0.0.0/4`, `ff00::/8`).
    pub dst_multicast: bool,
}

/// Which rule class decided.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize)]
pub enum Matched {
    Protected(CountryCode),
    Established,
    Loopback,
    Static,
    Country(CountryCode),
    Default,
}

/// Verdict, log token (`"ACCEPT-KR"`, `"DROP-UNKNOWN"`, ...) and the deciding rule class.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Decision {
    pub verdict: Verdict,
    /// `None` when no log rule fires (rate limits ignored).
    pub log_token: Option<String>,
    pub matched: Matched,
}

impl Decision {
    /// The decision of an accept chain (`<accept-log>; accept`) or drop chain (`<drop-log>; drop`)
    /// with prefix token `token`.
    #[must_use]
    pub fn logged(verdict: Verdict, token: &str, packet: &Packet, matched: Matched) -> Decision {
        let fires = match verdict {
            Verdict::Accept => packet.ct == CtState::New && !packet.dst_multicast,
            Verdict::Drop => true,
        };
        Decision {
            verdict,
            log_token: fires.then(|| format!("{}-{token}", verdict.as_python())),
            matched,
        }
    }

    /// An accept without any log rule.
    #[must_use]
    pub fn silent_accept(matched: Matched) -> Decision {
        Decision {
            verdict: Verdict::Accept,
            log_token: None,
            matched,
        }
    }
}

fn country_contains(ranges: &CountryRanges, src: Addr) -> Option<bool> {
    match src {
        Addr::V4(a) if !ranges.v4.is_empty() => Some(ranges.v4.iter().any(|r| r.contains(a))),
        Addr::V6(a) if !ranges.v6.is_empty() => Some(ranges.v6.iter().any(|r| r.contains(a))),
        // No set in this family.
        _ => None,
    }
}

fn static_contains(src: Addr) -> bool {
    match src {
        Addr::V4(a) => static_ranges4().iter().any(|r| r.contains(a)),
        Addr::V6(a) => static_ranges6().iter().any(|r| r.contains(a)),
    }
}

/// Decide `packet` the way the oracle's rule list does (see the module contract).
#[must_use]
pub fn decide(dataset: &DatasetRanges, shape: &PolicyShape, packet: &Packet) -> Decision {
    let src = packet.src;
    for code in shape.protected.iter() {
        let hit = dataset
            .countries
            .get(&code)
            .and_then(|ranges| country_contains(ranges, src));
        if hit == Some(true) {
            return Decision::logged(
                Verdict::Accept,
                code.as_str(),
                packet,
                Matched::Protected(code),
            );
        }
    }
    if matches!(packet.ct, CtState::Established | CtState::Related) {
        return Decision::silent_accept(Matched::Established);
    }
    if packet.iif_lo {
        return Decision::silent_accept(Matched::Loopback);
    }
    if static_contains(src) {
        return Decision::logged(Verdict::Accept, "STATIC", packet, Matched::Static);
    }
    let exception_verdict = match shape.default {
        Verdict::Drop => Verdict::Accept,
        Verdict::Accept => Verdict::Drop,
    };
    for (&code, ranges) in &dataset.countries {
        let has_set = !shape.protected.contains(code)
            && match shape.default {
                Verdict::Drop => true,
                Verdict::Accept => shape.exceptions.contains(&code),
            };
        if has_set && country_contains(ranges, src) == Some(true) {
            let verdict = if shape.exceptions.contains(&code) {
                exception_verdict
            } else {
                shape.default
            };
            return Decision::logged(verdict, code.as_str(), packet, Matched::Country(code));
        }
    }
    let token = match shape.default {
        Verdict::Accept => "OTHER",
        Verdict::Drop => "UNKNOWN",
    };
    Decision::logged(shape.default, token, packet, Matched::Default)
}
