//! Contract: fixture builders shared by the integration tests (documentation addresses,
//! product constants and the `KR` protected country only).
//! Inputs: literal codes and CIDR text. Outputs: `DatasetRanges`, rule maps, packets, and the
//! kernel-order evaluation of a compiled `TablePlan`: `lookup` (the chain `input`) and `early`
//! (the chain `early`, for a TCP SYN).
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

/// Evaluate the chain `input` of a compiled plan the way the kernel does (established, always
/// set, lo, src set, default chain).
pub fn lookup(plan: &TablePlan, packet: &Packet) -> Kernel {
    if matches!(packet.ct, CtState::Established | CtState::Related) {
        return Kernel::SILENT_ACCEPT;
    }
    let family = family_of(packet.src);
    if in_always(plan, packet.src) {
        return run_chain(plan, packet, family, ChainKind::Allow);
    }
    if packet.iif_lo {
        return Kernel::SILENT_ACCEPT;
    }
    let kind = if in_src(plan, packet.src) {
        plan.exception_kind()
    } else {
        ChainKind::Default
    };
    run_chain(plan, packet, family, kind)
}

/// Evaluate the chain `early` for `packet` as a TCP SYN to an address of the host (to a
/// multicast group when `dst_multicast`): what the policy chain it ends in does, or `None` when
/// it leaves the packet to `input`. It runs before connection tracking, so `ct` plays no part.
pub fn early(plan: &TablePlan, packet: &Packet) -> Option<Kernel> {
    if packet.iif_lo {
        return None;
    }
    let family = family_of(packet.src);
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
