//! Contract: byte-level encoding and decoding of nfnetlink_log (`NFNL_SUBSYS_ULOG`) messages
//! (pure, no sockets).
//! Inputs: the listener configuration; datagrams as received.
//! Outputs: the one configuration request (bind the group, copy mode with a byte range, buffer
//! size, flush timeout, queue threshold, per-group sequence numbers); for each datagram its
//! logged packets (`Packet`: prefix, input interface index, sequence number, packet bytes from
//! the network header on) or the acknowledgement it carries.
//! Invariants: every length is bounds-checked before slicing; attribute types are masked with
//! `NLA_TYPE_MASK`; integers inside attributes are big endian, netlink headers native; decoding
//! a datagram allocates nothing; a message that is not a packet (the `NLMSG_DONE` that ends a
//! batch, anything of another subsystem) is skipped; a truncated message or attribute ends the
//! datagram with `OutputParse` after the packets before it were delivered.
//! Must not: panic on malformed input; interpret the packet bytes.

use crate::error::KernelError;
use crate::netlink::wire::{NLM_F_REQUEST, NLMSG_ERROR, NLMSG_HDRLEN};

const NLM_F_ACK: u16 = 0x4;
const NFNL_SUBSYS_ULOG: u16 = 4;
const NFULNL_MSG_PACKET: u16 = 0;
const NFULNL_MSG_CONFIG: u16 = 1;
const NLA_TYPE_MASK: u16 = 0x3fff;

const NFULA_CFG_CMD: u16 = 1;
const NFULA_CFG_MODE: u16 = 2;
const NFULA_CFG_NLBUFSIZ: u16 = 3;
const NFULA_CFG_TIMEOUT: u16 = 4;
const NFULA_CFG_QTHRESH: u16 = 5;
const NFULA_CFG_FLAGS: u16 = 6;
const NFULNL_CFG_CMD_BIND: u8 = 1;
const NFULNL_COPY_PACKET: u8 = 2;
const NFULNL_CFG_F_SEQ: u16 = 0x0001;

const NFULA_IFINDEX_INDEV: u16 = 4;
const NFULA_PAYLOAD: u16 = 9;
const NFULA_PREFIX: u16 = 10;
const NFULA_SEQ: u16 = 12;

/// How the kernel batches and copies packets for the listener.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Batching {
    /// Bytes of each packet to copy, from the network header on.
    pub copy_range: u32,
    /// Size of the kernel's batch buffer, in bytes (4096 ..= 131072).
    pub buffer_bytes: u32,
    /// Longest time a packet waits in a batch, in hundredths of a second.
    pub timeout_centiseconds: u32,
    /// Packets per batch before it is sent.
    pub queue_threshold: u32,
}

/// One logged packet of a datagram.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Packet<'a> {
    /// The rule's log prefix, without the terminating NUL.
    pub prefix: &'a [u8],
    /// Index of the input interface, when the kernel reported one.
    pub indev: Option<u32>,
    /// Per-group sequence number (present once the listener asked for it).
    pub seq: Option<u32>,
    /// The packet from its network header on, cut at the copy range.
    pub payload: &'a [u8],
}

fn malformed(detail: impl Into<String>) -> KernelError {
    KernelError::parse("nflog datagram", detail)
}

fn push_attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    // Every value written here is at most 6 bytes.
    let length = u16::try_from(value.len() + 4).unwrap_or(u16::MAX);
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().div_ceil(4) * 4, 0);
}

/// The request that binds `group` to the sending socket and sets `batching`, acknowledged by
/// the kernel (`NLM_F_ACK`) under sequence number `seq`.
#[must_use]
pub fn config_request(group: u16, batching: &Batching, seq: u32) -> Vec<u8> {
    // nfgenmsg: family (unspecified), version 0, the group number in network byte order.
    let mut body = vec![0, 0];
    body.extend_from_slice(&group.to_be_bytes());
    push_attribute(&mut body, NFULA_CFG_CMD, &[NFULNL_CFG_CMD_BIND]);
    let mut mode = batching.copy_range.to_be_bytes().to_vec();
    mode.extend_from_slice(&[NFULNL_COPY_PACKET, 0]);
    push_attribute(&mut body, NFULA_CFG_MODE, &mode);
    push_attribute(
        &mut body,
        NFULA_CFG_NLBUFSIZ,
        &batching.buffer_bytes.to_be_bytes(),
    );
    push_attribute(
        &mut body,
        NFULA_CFG_TIMEOUT,
        &batching.timeout_centiseconds.to_be_bytes(),
    );
    push_attribute(
        &mut body,
        NFULA_CFG_QTHRESH,
        &batching.queue_threshold.to_be_bytes(),
    );
    push_attribute(&mut body, NFULA_CFG_FLAGS, &NFULNL_CFG_F_SEQ.to_be_bytes());
    let length = u32::try_from(NLMSG_HDRLEN + body.len()).unwrap_or(u32::MAX);
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + body.len());
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG).to_ne_bytes());
    out.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0_u32.to_ne_bytes());
    out.extend_from_slice(&body);
    out
}

fn ne16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn ne32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn be32(value: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(value.get(..4)?.try_into().ok()?))
}

/// The kernel's answer to the request with sequence number `seq`, if `datagram` carries it:
/// `Ok(())` for an acknowledgement, `Err(errno)` for a refusal.
#[must_use]
pub fn acknowledgement(datagram: &[u8], seq: u32) -> Option<Result<(), i32>> {
    let length = usize::try_from(ne32(datagram, 0)?).ok()?;
    if length < NLMSG_HDRLEN + 4
        || length > datagram.len()
        || ne16(datagram, 4)? != NLMSG_ERROR
        || ne32(datagram, 8)? != seq
    {
        return None;
    }
    let code = i32::from_ne_bytes(
        datagram
            .get(NLMSG_HDRLEN..NLMSG_HDRLEN + 4)?
            .try_into()
            .ok()?,
    );
    Some(if code == 0 {
        Ok(())
    } else {
        Err(code.saturating_neg())
    })
}

fn packet(payload: &[u8]) -> Result<Packet<'_>, KernelError> {
    let mut found = Packet {
        prefix: &[],
        indev: None,
        seq: None,
        payload: &[],
    };
    // Attributes follow the 4-byte nfgenmsg.
    let mut at = 4;
    while at + 4 <= payload.len() {
        let length = usize::from(ne16(payload, at).unwrap_or(0));
        let kind = ne16(payload, at + 2).unwrap_or(0) & NLA_TYPE_MASK;
        let Some(value) = payload.get(at + 4..at + length).filter(|_| length >= 4) else {
            return Err(malformed(format!(
                "attribute length {length} at offset {at}"
            )));
        };
        match kind {
            NFULA_IFINDEX_INDEV => found.indev = be32(value),
            NFULA_SEQ => found.seq = be32(value),
            NFULA_PAYLOAD => found.payload = value,
            NFULA_PREFIX => {
                let end = value.iter().position(|b| *b == 0).unwrap_or(value.len());
                found.prefix = value.get(..end).unwrap_or(&[]);
            }
            _ => {}
        }
        at += length.div_ceil(4) * 4;
    }
    Ok(found)
}

/// Calls `visit` for every logged packet of `datagram`, in order.
///
/// # Errors
/// `OutputParse` at the first truncated message or attribute.
pub fn packets<'a>(
    datagram: &'a [u8],
    mut visit: impl FnMut(Packet<'a>),
) -> Result<(), KernelError> {
    let mut at = 0;
    while at < datagram.len() {
        let length = ne32(datagram, at)
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(0);
        let Some(message) = datagram
            .get(at..at + length)
            .filter(|_| length >= NLMSG_HDRLEN)
        else {
            return Err(malformed(format!("message length {length} at offset {at}")));
        };
        if ne16(message, 4) == Some((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET) {
            visit(packet(message.get(NLMSG_HDRLEN..).unwrap_or(&[]))?);
        }
        at += length.div_ceil(4) * 4;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Batching, Packet, acknowledgement, config_request, packets};

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u16::try_from(value.len() + 4).unwrap().to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().div_ceil(4) * 4, 0);
        out
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(16 + body.len()).unwrap().to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(body);
        out.resize(out.len().div_ceil(4) * 4, 0);
        out
    }

    /// One nflog packet message as the kernel builds it.
    fn packet_message(prefix: &str, indev: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![2, 0, 0x10, 0x8d];
        body.extend(attr(1, &[0x08, 0x00, 1, 0]));
        let mut text = prefix.as_bytes().to_vec();
        text.push(0);
        body.extend(attr(10, &text));
        body.extend(attr(4, &indev.to_be_bytes()));
        // Nested-flag bits in the type are masked away.
        body.extend(attr(9 | 0x8000, payload));
        body.extend(attr(12, &seq.to_be_bytes()));
        message(4 << 8, &body)
    }

    /// Prefix, input interface, sequence number and payload of a packet.
    type Seen = (String, Option<u32>, Option<u32>, Vec<u8>);

    fn collect(datagram: &[u8]) -> (Vec<Seen>, bool) {
        let mut found = Vec::new();
        let result = packets(datagram, |p: Packet<'_>| {
            found.push((
                String::from_utf8_lossy(p.prefix).into_owned(),
                p.indev,
                p.seq,
                p.payload.to_vec(),
            ));
        });
        (found, result.is_ok())
    }

    #[test]
    fn the_configuration_request_is_the_expected_bytes() {
        let batching = Batching {
            copy_range: 160,
            buffer_bytes: 131_072,
            timeout_centiseconds: 10,
            queue_threshold: 64,
        };
        let request = config_request(4237, &batching, 7);
        let mut want = Vec::new();
        want.extend_from_slice(&72_u32.to_ne_bytes());
        want.extend_from_slice(&((4_u16 << 8) | 1).to_ne_bytes());
        want.extend_from_slice(&5_u16.to_ne_bytes());
        want.extend_from_slice(&7_u32.to_ne_bytes());
        want.extend_from_slice(&0_u32.to_ne_bytes());
        want.extend_from_slice(&[0, 0, 0x10, 0x8d]);
        want.extend(attr(1, &[1]));
        want.extend(attr(2, &[0, 0, 0, 160, 2, 0]));
        want.extend(attr(3, &131_072_u32.to_be_bytes()));
        want.extend(attr(4, &10_u32.to_be_bytes()));
        want.extend(attr(5, &64_u32.to_be_bytes()));
        want.extend(attr(6, &[0, 1]));
        assert_eq!(request, want);
    }

    #[test]
    fn acknowledgements_and_refusals() {
        let mut ack = message(2, &[0; 20]);
        ack[8..12].copy_from_slice(&7_u32.to_ne_bytes());
        assert_eq!(acknowledgement(&ack, 7), Some(Ok(())));
        assert_eq!(acknowledgement(&ack, 8), None);
        let mut refused = ack.clone();
        refused[16..20].copy_from_slice(&(-1_i32).to_ne_bytes());
        assert_eq!(acknowledgement(&refused, 7), Some(Err(1)));
        assert_eq!(acknowledgement(&packet_message("p", 1, 1, &[]), 7), None);
        assert_eq!(acknowledgement(&ack[..18], 7), None);
    }

    #[test]
    fn a_batch_yields_its_packets_in_order_and_skips_the_end_marker() {
        let mut datagram = packet_message("GEOBLOCK-DROP", 3, 41, &[0x45, 1, 2]);
        datagram.extend(packet_message("GEOBLOCK-ACCEPT", 2, 42, &[0x60; 40]));
        datagram.extend(message(3, &[0; 4]));
        let (found, ok) = collect(&datagram);
        assert!(ok);
        assert_eq!(
            found,
            vec![
                (
                    "GEOBLOCK-DROP".to_owned(),
                    Some(3),
                    Some(41),
                    vec![0x45, 1, 2]
                ),
                (
                    "GEOBLOCK-ACCEPT".to_owned(),
                    Some(2),
                    Some(42),
                    vec![0x60; 40]
                ),
            ]
        );
    }

    #[test]
    fn a_packet_without_optional_attributes() {
        let datagram = message(4 << 8, &[2, 0, 0, 0]);
        let (found, ok) = collect(&datagram);
        assert!(ok);
        assert_eq!(found, vec![(String::new(), None, None, vec![])]);
    }

    #[test]
    fn truncation_is_an_error_after_the_packets_before_it() {
        let whole = packet_message("a", 1, 1, &[1, 2, 3, 4]);
        let mut datagram = whole.clone();
        datagram.extend_from_slice(&whole[..whole.len() - 6]);
        let (found, ok) = collect(&datagram);
        assert!(!ok);
        assert_eq!(found.len(), 1);
        // An attribute that claims more than the message holds.
        let mut bad = message(4 << 8, &[2, 0, 0, 0, 40, 0, 9, 0, 1, 2, 3, 4]);
        let (found, ok) = collect(&bad);
        assert!(!ok && found.is_empty());
        // An attribute length below its own header.
        bad[20] = 2;
        assert!(!collect(&bad).1);
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = collect(&bytes);
            let _ = acknowledgement(&bytes, 1);
        }
    }
}
