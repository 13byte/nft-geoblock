//! Contract: fixture builders shared by the integration tests (documentation addresses,
//! product constants and the `KR` protected country only).
//! Inputs: literal codes and CIDR text. Outputs: `DatasetRanges`, rule maps, packets, and
//! `lookup`, the kernel-order evaluation of a compiled `TablePlan`.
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

fn map_lookup<A: Copy + Ord, R>(
    map: &[(R, ChainKind)],
    bounds: impl Fn(&R) -> (A, A),
    addr: A,
) -> Option<ChainKind> {
    let index = map.partition_point(|(r, _)| bounds(r).1 < addr);
    let (range, target) = map.get(index)?;
    (bounds(range).0 <= addr).then_some(*target)
}

/// Run the two rules of chain `kind`: an accept log fires for a new connection to a
/// non-multicast destination, a drop log for every packet. A map element whose chain the plan
/// does not have is a compiler bug.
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

/// Evaluate a compiled plan the way the kernel does (input chain order of the table:
/// established, always map, lo, src map, default chain).
pub fn lookup(plan: &TablePlan, packet: &Packet) -> Kernel {
    if matches!(packet.ct, CtState::Established | CtState::Related) {
        return Kernel::SILENT_ACCEPT;
    }
    let family = packet.src.family();
    let always = match packet.src {
        Addr::V4(a) => map_lookup(plan.always4(), |r| (r.first(), r.last()), a),
        Addr::V6(a) => map_lookup(plan.always6(), |r| (r.first(), r.last()), a),
    };
    if let Some(kind) = always {
        return run_chain(plan, packet, family, kind);
    }
    if packet.iif_lo {
        return Kernel::SILENT_ACCEPT;
    }
    let src = match packet.src {
        Addr::V4(a) => map_lookup(plan.src4(), |r| (r.first(), r.last()), a),
        Addr::V6(a) => map_lookup(plan.src6(), |r| (r.first(), r.last()), a),
    };
    run_chain(plan, packet, family, src.unwrap_or(ChainKind::Default))
}
