//! Contract: the expressions the rules of the owned table are made of (pure).
//! Inputs: an open expression list of an `Encoder`. Outputs: one method per expression, each
//! the netlink form nft gives to the piece of rule text named in its comment
//! (`geoblock_core::compile::render`).
//! Invariants: a rule reads left to right as its text does; register 1 holds what is compared.
//! That a rule here and its text are the same rule is proven in the kernel by the namespace
//! test `a_native_replace_equals_the_rendered_script`.
//! Must not: know which rules a table has (`batch` does).

use geoblock_core::action::Verdict;
use geoblock_core::compile::plan::SetName;
use geoblock_core::net::Family;
use geoblock_core::rate::LogRate;

use super::encode::Encoder;
use super::wire::NFTA_LIST_ELEM;

const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

const REG_VERDICT: u32 = 0;
/// The first 16-byte register.
const REG_1: u32 = 1;
/// The second 16-byte register: what follows an IPv6 address in a concatenation.
const REG_2: u32 = 2;
/// The second 4-byte part of `REG_1`: what follows an IPv4 address in a concatenation.
const REG32_01: u32 = 9;

const CMP_EQ: u32 = 0;
const CMP_NEQ: u32 = 1;

const META_IIF: u32 = 4;
const META_NFPROTO: u32 = 15;
const META_L4PROTO: u32 = 16;

const PAYLOAD_NETWORK: u32 = 1;
const PAYLOAD_TRANSPORT: u32 = 2;

const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;
const IPPROTO_TCP: u8 = 6;
/// The interface index of `lo`, the same in every network namespace (`LOOPBACK_IFINDEX`).
const LOOPBACK: u32 = 1;
/// `NFT_LOOKUP_F_INV`: match what the set does not hold.
const LOOKUP_INVERTED: u32 = 1;

const CT_STATE: u32 = 0;
/// Conntrack state bits, as the kernel holds them in a register (native byte order).
pub(super) const CT_ESTABLISHED: u32 = 2;
pub(super) const CT_RELATED: u32 = 4;
pub(super) const CT_NEW: u32 = 8;

const FIB_RESULT_ADDRTYPE: u32 = 3;
const FIB_F_DADDR: u32 = 2;
const RTN_LOCAL: u32 = 2;

const VERDICT_DROP: u32 = 0;
const VERDICT_ACCEPT: u32 = 1;
/// `NFT_GOTO` (-4).
const VERDICT_GOTO: u32 = 0xffff_fffc;

const DYNSET_OP_UPDATE: u32 = 1;

/// `NF_ACCEPT` as a chain policy.
pub(super) const POLICY_ACCEPT: u32 = VERDICT_ACCEPT;

/// The open expression list of one rule.
pub(super) struct Expressions<'a>(pub(super) &'a mut Encoder);

impl Expressions<'_> {
    fn push(self, name: &str, data: impl FnOnce(&mut Encoder)) -> Self {
        self.0.nest(NFTA_LIST_ELEM, |e| {
            e.text(NFTA_EXPR_NAME, name);
            e.nest(NFTA_EXPR_DATA, data);
        });
        self
    }

    // The parts: load a value into a register, transform it, compare it.

    fn meta(self, key: u32) -> Self {
        self.push("meta", |e| {
            e.u32(1, REG_1);
            e.u32(2, key);
        })
    }

    fn payload(self, register: u32, base: u32, offset: u32, length: u32) -> Self {
        self.push("payload", |e| {
            e.u32(1, register);
            e.u32(2, base);
            e.u32(3, offset);
            e.u32(4, length);
        })
    }

    fn mask<const N: usize>(self, mask: [u8; N]) -> Self {
        self.push("bitwise", |e| {
            e.u32(1, REG_1);
            e.u32(2, REG_1);
            e.u32(3, u32::try_from(N).unwrap_or(u32::MAX));
            e.data(4, &mask);
            e.data(5, &[0; N]);
        })
    }

    fn compare(self, op: u32, value: &[u8]) -> Self {
        self.push("cmp", |e| {
            e.u32(1, REG_1);
            e.u32(2, op);
            e.data(3, value);
        })
    }

    /// The source address of a packet of `family` in the first register.
    fn load_source(self, family: Family) -> Self {
        match family {
            Family::V4 => self.payload(REG_1, PAYLOAD_NETWORK, 12, 4),
            Family::V6 => self.payload(REG_1, PAYLOAD_NETWORK, 8, 16),
        }
    }

    // The matches.

    /// `meta nfproto ipv4`; nft puts it before every match on an address, too.
    pub(super) fn family(self, family: Family) -> Self {
        let protocol = match family {
            Family::V4 => NFPROTO_IPV4,
            Family::V6 => NFPROTO_IPV6,
        };
        self.meta(META_NFPROTO).compare(CMP_EQ, &[protocol])
    }

    /// `ip saddr @<set>`, `ip6 saddr @<set>`.
    pub(super) fn source_in(self, set: SetName) -> Self {
        self.family(set.family())
            .load_source(set.family())
            .push("lookup", |e| {
                e.text(1, set.as_str());
                e.u32(2, REG_1);
            })
    }

    /// `ip saddr & 255.255.0.0`: the first address of the /16 network of an IPv4 source.
    fn load_source_network(self) -> Self {
        self.family(Family::V4)
            .load_source(Family::V4)
            .mask([0xff, 0xff, 0, 0])
    }

    /// `ip saddr & 255.255.0.0 @full4`.
    pub(super) fn source_full(self) -> Self {
        self.load_source_network().push("lookup", |e| {
            e.text(1, SetName::Full4.as_str());
            e.u32(2, REG_1);
        })
    }

    /// `ip saddr & 255.255.0.0 != @near4`.
    pub(super) fn source_far(self) -> Self {
        self.load_source_network().push("lookup", |e| {
            e.text(1, SetName::Near4.as_str());
            e.u32(2, REG_1);
            e.u32(5, LOOKUP_INVERTED);
        })
    }

    /// `ip daddr != 224.0.0.0/4`, `ip6 daddr != ff00::/8` (`statics::MULTICAST4`, `MULTICAST6`).
    pub(super) fn destination_not_multicast(self, family: Family) -> Self {
        let expressions = self.family(family);
        match family {
            Family::V4 => expressions
                .payload(REG_1, PAYLOAD_NETWORK, 16, 4)
                .mask([0xf0, 0, 0, 0])
                .compare(CMP_NEQ, &[0xe0, 0, 0, 0]),
            // A prefix of whole bytes: nft compares only those.
            Family::V6 => expressions
                .payload(REG_1, PAYLOAD_NETWORK, 24, 1)
                .compare(CMP_NEQ, &[0xff]),
        }
    }

    /// `ct state <any of bits>`.
    pub(super) fn ct_state(self, bits: u32) -> Self {
        self.push("ct", |e| {
            e.u32(1, REG_1);
            e.u32(2, CT_STATE);
        })
        .mask(bits.to_ne_bytes())
        .compare(CMP_NEQ, &[0; 4])
    }

    /// `iif "lo"`.
    pub(super) fn loopback(self) -> Self {
        self.meta(META_IIF).compare(CMP_EQ, &LOOPBACK.to_ne_bytes())
    }

    /// `iif != "lo"`.
    pub(super) fn not_loopback(self) -> Self {
        self.meta(META_IIF)
            .compare(CMP_NEQ, &LOOPBACK.to_ne_bytes())
    }

    /// `meta l4proto != tcp`.
    pub(super) fn not_tcp(self) -> Self {
        self.meta(META_L4PROTO).compare(CMP_NEQ, &[IPPROTO_TCP])
    }

    /// `tcp flags & (fin | syn | rst | ack) != syn`. A header that is too short to hold the flags
    /// does not match.
    pub(super) fn tcp_not_syn(self) -> Self {
        self.meta(META_L4PROTO)
            .compare(CMP_EQ, &[IPPROTO_TCP])
            .payload(REG_1, PAYLOAD_TRANSPORT, 13, 1)
            .mask([0x17])
            .compare(CMP_NEQ, &[0x02])
    }

    fn destination_type(self) -> Self {
        self.push("fib", |e| {
            e.u32(1, REG_1);
            e.u32(2, FIB_RESULT_ADDRTYPE);
            e.u32(3, FIB_F_DADDR);
        })
    }

    /// `fib daddr type local`.
    pub(super) fn destination_local(self) -> Self {
        self.destination_type()
            .compare(CMP_EQ, &RTN_LOCAL.to_ne_bytes())
    }

    /// `fib daddr type != local`.
    pub(super) fn destination_not_local(self) -> Self {
        self.destination_type()
            .compare(CMP_NEQ, &RTN_LOCAL.to_ne_bytes())
    }

    /// `limit rate <rate> burst <burst> packets`.
    pub(super) fn limit(self, rate: LogRate, burst: u32) -> Self {
        self.push("limit", |e| limit_data(e, rate, burst))
    }

    /// `update @<set> { ip saddr . th sport limit rate <rate> burst 1 packets }`.
    pub(super) fn limit_per_source(self, set: &str, family: Family, rate: LogRate) -> Self {
        let port_register = match family {
            Family::V4 => REG32_01,
            Family::V6 => REG_2,
        };
        self.load_source(family)
            .payload(port_register, PAYLOAD_TRANSPORT, 0, 2)
            .push("dynset", |e| {
                e.text(1, set);
                e.u32(3, DYNSET_OP_UPDATE);
                e.u32(4, REG_1);
                e.nest(7, |e| {
                    e.text(NFTA_EXPR_NAME, "limit");
                    e.nest(NFTA_EXPR_DATA, |e| limit_data(e, rate, 1));
                });
            })
    }

    // The statements.

    /// `counter`.
    pub(super) fn counter(self) -> Self {
        self.push("counter", |_| {})
    }

    /// `log prefix "<prefix>" group <group>`.
    pub(super) fn log(self, prefix: &str, group: u16) -> Self {
        self.push("log", |e| {
            e.u16(1, group);
            e.text(2, prefix);
        })
    }

    /// `accept`, `drop`.
    pub(super) fn verdict(self, verdict: Verdict) -> Self {
        let code = match verdict {
            Verdict::Accept => VERDICT_ACCEPT,
            Verdict::Drop => VERDICT_DROP,
        };
        self.decide(code, None)
    }

    /// `accept`.
    pub(super) fn accept(self) -> Self {
        self.verdict(Verdict::Accept)
    }

    /// `goto <chain>`.
    pub(super) fn goto(self, chain: &str) -> Self {
        self.decide(VERDICT_GOTO, Some(chain))
    }

    fn decide(self, code: u32, chain: Option<&str>) -> Self {
        self.push("immediate", |e| {
            e.u32(1, REG_VERDICT);
            // NFTA_IMMEDIATE_DATA { NFTA_DATA_VERDICT { code, chain } }
            e.nest(2, |e| {
                e.nest(2, |e| {
                    e.u32(1, code);
                    if let Some(chain) = chain {
                        e.text(2, chain);
                    }
                });
            });
        })
    }
}

fn limit_data(e: &mut Encoder, rate: LogRate, burst: u32) {
    e.u64(1, u64::from(rate.count()));
    e.u64(2, rate.unit().seconds());
    e.u32(3, burst);
    // Packets, not bytes; match under the limit, not over it.
    e.u32(4, 0);
    e.u32(5, 0);
}

#[cfg(test)]
mod tests {
    use geoblock_core::net::{Range4, Range6, parse_cidr4, parse_cidr6};
    use geoblock_core::statics::{MULTICAST4, MULTICAST6};

    #[test]
    fn the_multicast_match_is_the_excluded_network() {
        // What `destination_not_multicast` compares: value under mask.
        let v4 = Range4::new(0xe000_0000, 0xefff_ffff);
        assert_eq!(parse_cidr4(MULTICAST4).ok(), v4);
        let v6 = Range6::new(0xff << 120, u128::MAX);
        assert_eq!(parse_cidr6(MULTICAST6).ok(), v6);
    }
}
