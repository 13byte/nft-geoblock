//! Contract: fixture builders shared by the integration tests (documentation addresses,
//! product constants and the `KR` protected country only).
//! Inputs: literal codes and CIDR text. Outputs: `DatasetRanges`, rule maps, packets, and the
//! kernel-order evaluation of a compiled `TablePlan`: `lookup` (the chain `input`) and `early`
//! (the chains `early` and `syn`, for a TCP SYN), each also without the rules that use `near4` and
//! `full4` (`lookup_without_networks`, `early_without_networks`).
//! Must not: hold host data.

#![allow(dead_code, reason = "each test crate uses a different subset")]
#![expect(clippy::panic, reason = "fixture literals are known to be valid")]

use std::collections::BTreeMap;

use geoblock_core::action::{Action, Verdict};
use geoblock_core::canon::sha256_hex;
use geoblock_core::compile::plan::{ChainKind, TablePlan};
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::{CountryRanges, DatasetRanges};
use geoblock_core::net::{Addr, Family, Range4, Range6, parse_addr, parse_cidr4, parse_cidr6};
use geoblock_core::verdict::{CtState, Packet};

pub fn cc(text: &str) -> CountryCode {
    CountryCode::from_canonical(text).unwrap_or_else(|e| panic!("{e}"))
}

pub fn v4(text: &str) -> Range4 {
    parse_cidr4(text).unwrap_or_else(|e| panic!("{e}"))
}

pub fn v6(text: &str) -> Range6 {
    parse_cidr6(text).unwrap_or_else(|e| panic!("{e}"))
}

pub fn addr(text: &str) -> Addr {
    parse_addr(text).unwrap_or_else(|e| panic!("{e}"))
}

/// `(code, IPv4 CIDRs, IPv6 CIDRs)` rows; the sha256 is a stand-in derived from `name`.
pub fn dataset(name: &str, rows: &[(&str, &[&str], &[&str])]) -> DatasetRanges {
    let countries = rows
        .iter()
        .map(|(code, four, six)| {
            let ranges = CountryRanges {
                v4: four.iter().map(|t| v4(t)).collect(),
                v6: six.iter().map(|t| v6(t)).collect(),
            };
            (cc(code), ranges)
        })
        .collect();
    DatasetRanges {
        sha256: sha256_hex(name.as_bytes()),
        countries,
    }
}

pub fn rules(items: &[(&str, Action)]) -> BTreeMap<CountryCode, Action> {
    items.iter().map(|(c, a)| (cc(c), *a)).collect()
}

pub fn packet(src: &str, ct: CtState) -> Packet {
    Packet {
        src: addr(src),
        ct,
        iif_lo: false,
        dst_multicast: false,
    }
}

/// What the kernel does with a packet: the verdict, and whether a log rule fires (rate
/// limits ignored).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Kernel {
    pub verdict: Verdict,
    pub logged: bool,
}

impl Kernel {
    const SILENT_ACCEPT: Kernel = Kernel {
        verdict: Verdict::Accept,
        logged: false,
    };
}

fn holds<A: Copy + Ord, R>(set: &[R], bounds: impl Fn(&R) -> (A, A), addr: A) -> bool {
    let index = set.partition_point(|r| bounds(r).1 < addr);
    set.get(index).is_some_and(|r| bounds(r).0 <= addr)
}

fn in_always(plan: &TablePlan, src: Addr) -> bool {
    match src {
        Addr::V4(a) => holds(plan.always4(), |r| (r.first(), r.last()), a),
        Addr::V6(a) => holds(plan.always6(), |r| (r.first(), r.last()), a),
    }
}

fn in_src(plan: &TablePlan, src: Addr) -> bool {
    match src {
        Addr::V4(a) => holds(plan.src4(), |r| (r.first(), r.last()), a),
        Addr::V6(a) => holds(plan.src6(), |r| (r.first(), r.last()), a),
    }
}

/// Run the two rules of chain `kind`: an accept log fires for a new connection to a
/// non-multicast destination, a drop log for every packet. A `goto` to a chain the plan does
/// not have is a renderer bug.
fn run_chain(plan: &TablePlan, packet: &Packet, family: Family, kind: ChainKind) -> Kernel {
    let chain = plan
        .chains()
        .iter()
        .find(|c| c.family == family && c.kind == kind)
        .unwrap_or_else(|| panic!("plan has no {kind:?} chain for {family:?}"));
    Kernel {
        verdict: chain.verdict,
        logged: match chain.verdict {
            Verdict::Accept => packet.ct == CtState::New && !packet.dst_multicast,
            Verdict::Drop => true,
        },
    }
}

fn family_of(src: Addr) -> Family {
    match src {
        Addr::V4(_) => Family::V4,
        Addr::V6(_) => Family::V6,
    }
}

/// The rule about the /16 network of its source that a packet matches.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Network {
    /// `ip saddr & 255.255.0.0 != @near4`, the first of the two rules.
    Far,
    /// `ip saddr & 255.255.0.0 @full4`.
    Full,
    Neither,
}

/// A plan has neither rule when the set of the rule is empty.
fn network(plan: &TablePlan, src: Addr) -> Network {
    let Addr::V4(a) = src else {
        return Network::Neither;
    };
    let first = a & 0xffff_0000;
    if !plan.near4().is_empty() && !plan.near4().contains(&first) {
        Network::Far
    } else if plan.full4().contains(&first) {
        Network::Full
    } else {
        Network::Neither
    }
}

/// Evaluate the chain `input` of a compiled plan the way the kernel does (established, `lo`,
/// `near4`, `full4`, always set, src set, default chain).
pub fn lookup(plan: &TablePlan, packet: &Packet) -> Kernel {
    input(plan, packet, network(plan, packet.src))
}

/// `lookup` in a table that has neither `near4` nor `full4`.
pub fn lookup_without_networks(plan: &TablePlan, packet: &Packet) -> Kernel {
    input(plan, packet, Network::Neither)
}

fn input(plan: &TablePlan, packet: &Packet, network: Network) -> Kernel {
    if matches!(packet.ct, CtState::Established | CtState::Related) {
        return Kernel::SILENT_ACCEPT;
    }
    let family = family_of(packet.src);
    if packet.iif_lo {
        // The chain `local`.
        return if in_always(plan, packet.src) {
            run_chain(plan, packet, family, ChainKind::Allow)
        } else {
            Kernel::SILENT_ACCEPT
        };
    }
    let kind = if network == Network::Far {
        ChainKind::Default
    } else if network == Network::Full || in_always(plan, packet.src) {
        ChainKind::Allow
    } else if in_src(plan, packet.src) {
        plan.exception_kind()
    } else {
        ChainKind::Default
    };
    run_chain(plan, packet, family, kind)
}

/// Evaluate the chains `early` and `syn` for `packet` as a TCP SYN to an address of the host (to a
/// multicast group when `dst_multicast`): what the policy chain it ends in does, or `None` when
/// it leaves the packet to `input`. It runs before connection tracking, so `ct` plays no part.
pub fn early(plan: &TablePlan, packet: &Packet) -> Option<Kernel> {
    syn(plan, packet, network(plan, packet.src))
}

/// `early` in a table that has neither `near4` nor `full4`.
pub fn early_without_networks(plan: &TablePlan, packet: &Packet) -> Option<Kernel> {
    syn(plan, packet, Network::Neither)
}

fn syn(plan: &TablePlan, packet: &Packet, network: Network) -> Option<Kernel> {
    let family = family_of(packet.src);
    if network == Network::Far && !packet.iif_lo && !packet.dst_multicast {
        return Some(run_chain(plan, packet, family, ChainKind::Default));
    }
    if network == Network::Full || packet.iif_lo {
        return None;
    }
    match plan.default_verdict() {
        Verdict::Drop => {
            if in_src(plan, packet.src) || packet.dst_multicast {
                return None;
            }
            Some(run_chain(plan, packet, family, ChainKind::Default))
        }
        Verdict::Accept => {
            if packet.dst_multicast || !in_src(plan, packet.src) {
                return None;
            }
            Some(run_chain(plan, packet, family, ChainKind::Deny))
        }
    }
}
