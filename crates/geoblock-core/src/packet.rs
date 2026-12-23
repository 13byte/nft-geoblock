//! Contract: the facts a log record carries about one packet, read from the bytes the kernel
//! copies to an nflog listener (the packet from its network header on, possibly cut short).
//! Inputs: those bytes. Outputs: `PacketFacts`, or `None` when the bytes do not hold a complete
//! IPv4 or IPv6 header.
//! Invariants (the fields the kernel's own packet log printed, so the records stay the same):
//! - `len` is the IPv4 total length, or the IPv6 payload length plus the 40 header bytes; `ttl`
//!   is the IPv4 TTL or the IPv6 hop limit;
//! - IPv4 `proto` is the protocol field; IPv6 `proto` is the first header after the extension
//!   headers that are walked (hop-by-hop, routing, fragment, destination options,
//!   authentication); ESP and "no next header" end the walk, as does a later fragment (what
//!   follows its fragment header is payload) and a header the bytes do not hold in full (the
//!   protocol number reached so far is reported);
//! - ports are present only for TCP, UDP and UDP-Lite, only in the first fragment, and only when
//!   the bytes hold the whole transport header (20 bytes of TCP, 8 of UDP), as the kernel log
//!   printed `INCOMPLETE` instead of ports otherwise; TCP flags come with the ports;
//! - the protocol name is `TCP`, `UDP`, `UDPLITE`, `ICMP` (IPv4), `ICMPv6` (IPv6), `AH` (IPv4),
//!   `ESP`, otherwise the decimal number.
//!
//! Must not: allocate, read past the given bytes, or interpret the payload after the transport
//! header.

use crate::net::Addr;

/// TCP flag words in the order the kernel prints them, with their bit in the flag byte.
pub const TCP_FLAG_WORDS: [(&str, u8); 8] = [
    ("CWR", 0x80),
    ("ECE", 0x40),
    ("URG", 0x20),
    ("ACK", 0x10),
    ("PSH", 0x08),
    ("RST", 0x04),
    ("SYN", 0x02),
    ("FIN", 0x01),
];

const TCP: u8 = 6;
const UDP: u8 = 17;
const UDPLITE: u8 = 136;
const ICMP: u8 = 1;
const ICMPV6: u8 = 58;
const AH: u8 = 51;
const ESP: u8 = 50;
const HOP_BY_HOP: u8 = 0;
const ROUTING: u8 = 43;
const FRAGMENT: u8 = 44;
const DEST_OPTS: u8 = 60;
/// Extension headers walked before giving up (a packet with more is reported by the header
/// reached).
const MAX_EXTENSION_HEADERS: usize = 16;

/// What a record says about a packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PacketFacts {
    pub src: Addr,
    pub dst: Addr,
    /// Transport protocol number (see the module contract for IPv6).
    pub proto: u8,
    /// Source and destination port.
    pub ports: Option<(u16, u16)>,
    /// The TCP flag byte (`CWR` .. `FIN`); 0 when not TCP or not available.
    pub tcp_flags: u8,
    pub len: u32,
    pub ttl: u8,
}

impl PacketFacts {
    /// The protocol name the kernel log uses, `None` when it prints the number.
    #[must_use]
    pub fn proto_name(&self) -> Option<&'static str> {
        let v6 = matches!(self.src, Addr::V6(_));
        match self.proto {
            TCP => Some("TCP"),
            UDP => Some("UDP"),
            UDPLITE => Some("UDPLITE"),
            ESP => Some("ESP"),
            ICMP if !v6 => Some("ICMP"),
            AH if !v6 => Some("AH"),
            ICMPV6 if v6 => Some("ICMPv6"),
            _ => None,
        }
    }
}

fn be16(bytes: &[u8], at: usize) -> Option<u16> {
    let pair = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([*pair.first()?, *pair.get(1)?]))
}

/// Ports and TCP flags from the transport header `l4` of protocol `proto`.
fn transport(proto: u8, l4: &[u8], first_fragment: bool) -> (Option<(u16, u16)>, u8) {
    let header_len = match proto {
        TCP => 20,
        UDP | UDPLITE => 8,
        _ => return (None, 0),
    };
    if !first_fragment || l4.len() < header_len {
        return (None, 0);
    }
    let ports = be16(l4, 0).zip(be16(l4, 2));
    let flags = if proto == TCP {
        l4.get(13).copied().unwrap_or(0)
    } else {
        0
    };
    (ports, flags)
}

fn parse4(bytes: &[u8]) -> Option<PacketFacts> {
    let header = bytes.get(..20)?;
    let header_len = usize::from(*header.first()? & 0x0f) * 4;
    if header_len < 20 {
        return None;
    }
    let word = |at: usize| -> Option<u32> {
        let quad = header.get(at..at + 4)?;
        Some(u32::from_be_bytes(quad.try_into().ok()?))
    };
    let proto = *header.get(9)?;
    let first_fragment = be16(header, 6)? & 0x1fff == 0;
    let l4 = bytes.get(header_len..).unwrap_or(&[]);
    let (ports, tcp_flags) = transport(proto, l4, first_fragment);
    Some(PacketFacts {
        src: Addr::V4(word(12)?),
        dst: Addr::V4(word(16)?),
        proto,
        ports,
        tcp_flags,
        len: u32::from(be16(header, 2)?),
        ttl: *header.get(8)?,
    })
}

fn parse6(bytes: &[u8]) -> Option<PacketFacts> {
    let header = bytes.get(..40)?;
    let addr = |at: usize| -> Option<u128> {
        let raw = header.get(at..at + 16)?;
        Some(u128::from_be_bytes(raw.try_into().ok()?))
    };
    let mut proto = *header.get(6)?;
    let mut at = 40_usize;
    let mut first_fragment = true;
    for _ in 0..MAX_EXTENSION_HEADERS {
        if !first_fragment {
            break;
        }
        let step = match proto {
            HOP_BY_HOP | ROUTING | DEST_OPTS => {
                bytes.get(at + 1).map(|units| (usize::from(*units) + 1) * 8)
            }
            AH => bytes.get(at + 1).map(|units| (usize::from(*units) + 2) * 4),
            FRAGMENT => {
                if let Some(offset) = be16(bytes, at + 2)
                    && offset & 0xfff8 != 0
                {
                    first_fragment = false;
                }
                Some(8)
            }
            _ => break,
        };
        // The header must be there in full, or the walk stops at it.
        let Some(step) = step else { break };
        let Some(next) = bytes.get(at) else { break };
        if bytes.len() < at + step {
            break;
        }
        proto = *next;
        at += step;
    }
    let l4 = bytes.get(at..).unwrap_or(&[]);
    let (ports, tcp_flags) = transport(proto, l4, first_fragment);
    Some(PacketFacts {
        src: Addr::V6(addr(8)?),
        dst: Addr::V6(addr(24)?),
        proto,
        ports,
        tcp_flags,
        len: u32::from(be16(header, 4)?) + 40,
        ttl: *header.get(7)?,
    })
}

/// The facts of the packet starting at its network header (see the module contract).
#[must_use]
pub fn parse(bytes: &[u8]) -> Option<PacketFacts> {
    match bytes.first()? >> 4 {
        4 => parse4(bytes),
        6 => parse6(bytes),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{PacketFacts, parse};
    use crate::net::Addr;

    fn ipv4(proto: u8, frag: u16, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 50, proto, 0, 0];
        let total = u16::try_from(20 + l4.len()).unwrap();
        p[2..4].copy_from_slice(&total.to_be_bytes());
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p.extend_from_slice(&[192, 0, 2, 57]);
        p.extend_from_slice(&[198, 51, 100, 1]);
        p.extend_from_slice(l4);
        p
    }

    fn ipv6(next: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0];
        p.extend_from_slice(&u16::try_from(rest.len()).unwrap().to_be_bytes());
        p.push(next);
        p.push(61);
        p.extend_from_slice(&0x2001_0db8_0000_0000_0000_0000_0000_0001_u128.to_be_bytes());
        p.extend_from_slice(&0x2001_0db8_0000_0000_0000_0000_0000_0002_u128.to_be_bytes());
        p.extend_from_slice(rest);
        p
    }

    fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut h = vec![0; 20];
        h[0..2].copy_from_slice(&sport.to_be_bytes());
        h[2..4].copy_from_slice(&dport.to_be_bytes());
        h[12] = 0x50;
        h[13] = flags;
        h
    }

    #[test]
    fn ipv4_tcp_syn() {
        let facts = parse(&ipv4(6, 0x4000, &tcp(59248, 22, 0x02))).unwrap();
        assert_eq!(
            facts,
            PacketFacts {
                src: Addr::V4(0xc000_0239),
                dst: Addr::V4(0xc633_6401),
                proto: 6,
                ports: Some((59248, 22)),
                tcp_flags: 0x02,
                len: 40,
                ttl: 50,
            }
        );
        assert_eq!(facts.proto_name(), Some("TCP"));
    }

    #[test]
    fn ipv4_options_move_the_transport_header() {
        let mut packet = ipv4(17, 0, &[]);
        packet[0] = 0x46;
        packet.extend_from_slice(&[1, 1, 1, 1]);
        packet.extend_from_slice(&[0x12, 0x34, 0x00, 0x35, 0, 8, 0, 0]);
        let facts = parse(&packet).unwrap();
        assert_eq!(facts.ports, Some((0x1234, 53)));
        assert_eq!(facts.proto_name(), Some("UDP"));
    }

    #[test]
    fn later_fragments_and_cut_headers_have_no_ports() {
        let later = parse(&ipv4(6, 0x0010, &tcp(1, 2, 0x10))).unwrap();
        assert_eq!((later.ports, later.tcp_flags), (None, 0));
        // A TCP header of 19 bytes, a UDP header of 7: incomplete, no ports.
        let cut = parse(&ipv4(6, 0, &tcp(1, 2, 0x12)[..19])).unwrap();
        assert_eq!((cut.ports, cut.tcp_flags), (None, 0));
        let cut = parse(&ipv4(17, 0, &[0, 53, 0, 53, 0, 8, 0])).unwrap();
        assert_eq!(cut.ports, None);
    }

    #[test]
    fn protocols_without_ports() {
        let icmp = parse(&ipv4(1, 0, &[8, 0, 0, 0, 0, 1, 0, 1])).unwrap();
        assert_eq!((icmp.ports, icmp.proto_name()), (None, Some("ICMP")));
        assert_eq!(parse(&ipv4(51, 0, &[])).unwrap().proto_name(), Some("AH"));
        assert_eq!(parse(&ipv4(50, 0, &[])).unwrap().proto_name(), Some("ESP"));
        assert_eq!(parse(&ipv4(47, 0, &[])).unwrap().proto_name(), None);
        // ICMPv6 inside IPv4 is just a number, as is ICMP inside IPv6.
        assert_eq!(parse(&ipv4(58, 0, &[])).unwrap().proto_name(), None);
        assert_eq!(parse(&ipv6(1, &[])).unwrap().proto_name(), None);
    }

    #[test]
    fn ipv6_plain_and_with_extension_headers() {
        let plain = parse(&ipv6(6, &tcp(443, 50000, 0x12))).unwrap();
        assert_eq!(plain.ports, Some((443, 50000)));
        assert_eq!(plain.tcp_flags, 0x12);
        assert_eq!((plain.len, plain.ttl), (60, 61));

        // hop-by-hop (8 bytes) -> destination options (16 bytes) -> UDP
        let mut rest = vec![60, 0, 0, 0, 0, 0, 0, 0];
        rest.extend_from_slice(&[17, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        rest.extend_from_slice(&[0, 53, 0x30, 0x39, 0, 8, 0, 0]);
        let walked = parse(&ipv6(0, &rest)).unwrap();
        assert_eq!((walked.proto, walked.ports), (17, Some((53, 12345))));

        let icmp = parse(&ipv6(58, &[128, 0, 0, 0])).unwrap();
        assert_eq!((icmp.ports, icmp.proto_name()), (None, Some("ICMPv6")));
    }

    #[test]
    fn ipv6_fragments_and_authentication_header() {
        // First fragment: ports are read.
        let mut first = vec![6, 0, 0, 1, 0, 0, 0, 7];
        first.extend_from_slice(&tcp(1, 2, 0x02));
        assert_eq!(parse(&ipv6(44, &first)).unwrap().ports, Some((1, 2)));
        // Later fragment: none.
        let mut later = vec![6, 0, 0, 0x08, 0, 0, 0, 7];
        later.extend_from_slice(&tcp(1, 2, 0x02));
        let facts = parse(&ipv6(44, &later)).unwrap();
        assert_eq!((facts.proto, facts.ports), (6, None));
        // AH: length in 4-byte units minus 2.
        let mut ah = vec![17, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2];
        ah.extend_from_slice(&[0, 7, 0, 9, 0, 8, 0, 0]);
        let facts = parse(&ipv6(51, &ah)).unwrap();
        assert_eq!((facts.proto, facts.ports), (17, Some((7, 9))));
        // ESP ends the walk.
        assert_eq!(parse(&ipv6(50, &[0; 8])).unwrap().proto_name(), Some("ESP"));
    }

    /// What follows the fragment header of a later fragment is the middle of the payload, not
    /// an extension header.
    #[test]
    fn a_later_ipv6_fragment_is_not_walked_into() {
        let mut later = vec![60, 0, 0, 0x08, 0, 0, 0, 7];
        later.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
        let facts = parse(&ipv6(44, &later)).unwrap();
        assert_eq!((facts.proto, facts.ports), (60, None));
        // The first fragment holds that header.
        later[3] = 1;
        assert_eq!(parse(&ipv6(44, &later)).unwrap().proto, 6);
    }

    #[test]
    fn a_cut_extension_header_stops_the_walk_at_it() {
        let facts = parse(&ipv6(0, &[6, 0, 0])).unwrap();
        assert_eq!((facts.proto, facts.ports), (0, None));
        assert_eq!(facts.proto_name(), None);
    }

    #[test]
    fn not_a_packet() {
        assert_eq!(parse(&[]), None);
        assert_eq!(parse(&[0x45; 19]), None);
        assert_eq!(parse(&[0x60; 39]), None);
        assert_eq!(parse(&[0x50; 64]), None);
        // An IPv4 header length below the minimum.
        let mut short = ipv4(6, 0, &tcp(1, 2, 0));
        short[0] = 0x44;
        assert_eq!(parse(&short), None);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let _ = parse(&bytes);
        }

        #[test]
        fn a_prefix_never_reports_more_than_the_whole(
            sport in any::<u16>(), dport in any::<u16>(), flags in any::<u8>(), cut in 0_usize..60,
        ) {
            let whole = ipv6(6, &tcp(sport, dport, flags));
            let cut = &whole[..whole.len().min(40 + cut)];
            let facts = parse(cut).unwrap();
            let full = parse(&whole).unwrap();
            prop_assert_eq!(facts.src, full.src);
            prop_assert_eq!(facts.len, full.len);
            if let Some(ports) = facts.ports {
                prop_assert_eq!(Some(ports), full.ports);
            }
            prop_assert!(facts.tcp_flags == 0 || facts.tcp_flags == full.tcp_flags);
        }
    }
}
