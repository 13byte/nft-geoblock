//! Contract: byte-level netlink/nfnetlink encoding and decoding (pure, no sockets).
//! Inputs: reply datagrams as received (one or more `nlmsghdr` messages each), request fields.
//! Outputs: request bytes; decoded messages, attributes, set elements and the generation id;
//! `DumpState`, which accumulates a multi-part set-element dump.
//! Invariants: every length is bounds-checked before slicing; attribute types are masked with
//! `NLA_TYPE_MASK`; integers inside nftables attributes are big endian, netlink headers native.
//! Messages with another sequence number are ignored (stale replies).
//! Must not: panic on malformed input; guess a missing verdict.

use crate::error::KernelError;

pub(crate) const NLMSG_HDRLEN: usize = 16;
pub(crate) const NLMSG_ERROR: u16 = 2;
pub(crate) const NLMSG_DONE: u16 = 3;
pub(crate) const NLMSG_OVERRUN: u16 = 4;
pub(crate) const NLM_F_REQUEST: u16 = 0x1;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
pub(crate) const NLM_F_DUMP_INTR: u16 = 0x10;

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWSET: u16 = 9;
pub(crate) const NFT_MSG_GETSET: u16 = 10;
const NFT_MSG_NEWSETELEM: u16 = 12;
pub(crate) const NFT_MSG_GETSETELEM: u16 = 13;
const NFT_MSG_NEWGEN: u16 = 15;
pub(crate) const NFT_MSG_GETGEN: u16 = 16;

pub(crate) const NFPROTO_UNSPEC: u8 = 0;
pub(crate) const NFPROTO_INET: u8 = 1;

const NLA_TYPE_MASK: u16 = 0x3fff;
const NFGENMSG_LEN: usize = 4;

pub(crate) const NFTA_SET_TABLE: u16 = 1;
pub(crate) const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_COUNT: u16 = 20;
pub(crate) const NFTA_SET_ELEM_LIST_TABLE: u16 = 1;
pub(crate) const NFTA_SET_ELEM_LIST_SET: u16 = 2;
const NFTA_SET_ELEM_LIST_ELEMENTS: u16 = 3;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_SET_ELEM_KEY: u16 = 1;
const NFTA_SET_ELEM_DATA: u16 = 2;
const NFTA_SET_ELEM_FLAGS: u16 = 3;
const NFTA_SET_ELEM_KEY_END: u16 = 10;
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;
const NFTA_VERDICT_CHAIN: u16 = 2;
const NFTA_GEN_ID: u16 = 1;

const NFT_SET_ELEM_INTERVAL_END: u32 = 0x1;
const NFT_SET_ELEM_CATCHALL: u32 = 0x2;

const NFT_JUMP: i32 = -3;
const NFT_GOTO: i32 = -4;

pub(crate) const ENOENT: i32 = 2;

/// One decoded `nlmsghdr` and its payload.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Message<'a> {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub payload: &'a [u8],
}

/// What a verdict-map element maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// `goto <chain>`.
    Goto(String),
    /// `jump <chain>`.
    Jump(String),
    /// Any other verdict (accept, drop, ...), by its numeric code.
    Verdict(i32),
}

/// One element as the kernel reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RawElement {
    pub key: u128,
    pub interval_end: bool,
    pub key_end: Option<u128>,
    pub target: Option<Target>,
}

fn malformed(detail: impl Into<String>) -> KernelError {
    KernelError::parse("netlink reply", detail)
}

fn read_u16(bytes: &[u8], at: usize) -> Result<u16, KernelError> {
    bytes
        .get(at..at + 2)
        .and_then(|slice| slice.try_into().ok())
        .map(u16::from_ne_bytes)
        .ok_or_else(|| malformed("truncated u16"))
}

fn read_u32(bytes: &[u8], at: usize) -> Result<u32, KernelError> {
    bytes
        .get(at..at + 4)
        .and_then(|slice| slice.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or_else(|| malformed("truncated u32"))
}

fn be32(bytes: &[u8]) -> Result<u32, KernelError> {
    let array: [u8; 4] = bytes
        .try_into()
        .map_err(|_| malformed("big-endian u32 of wrong size"))?;
    Ok(u32::from_be_bytes(array))
}

fn align4(length: usize) -> usize {
    length.div_ceil(4).saturating_mul(4)
}

/// Splits a datagram into netlink messages.
pub(crate) fn messages(buffer: &[u8]) -> Result<Vec<Message<'_>>, KernelError> {
    let mut found = Vec::new();
    let mut offset = 0;
    while offset < buffer.len() {
        let length =
            usize::try_from(read_u32(buffer, offset)?).map_err(|_| malformed("message length"))?;
        if length < NLMSG_HDRLEN || offset + length > buffer.len() {
            return Err(malformed(format!(
                "message length {length} at offset {offset}"
            )));
        }
        found.push(Message {
            kind: read_u16(buffer, offset + 4)?,
            flags: read_u16(buffer, offset + 6)?,
            seq: read_u32(buffer, offset + 8)?,
            payload: &buffer[offset + NLMSG_HDRLEN..offset + length],
        });
        offset += align4(length);
    }
    Ok(found)
}

/// Splits a netlink attribute stream into `(type, value)` pairs.
pub(crate) fn attributes(buffer: &[u8]) -> Result<Vec<(u16, &[u8])>, KernelError> {
    let mut found = Vec::new();
    let mut offset = 0;
    while offset + 4 <= buffer.len() {
        let length = usize::from(read_u16(buffer, offset)?);
        let kind = read_u16(buffer, offset + 2)? & NLA_TYPE_MASK;
        if length < 4 || offset + length > buffer.len() {
            return Err(malformed(format!(
                "attribute length {length} at offset {offset}"
            )));
        }
        found.push((kind, &buffer[offset + 4..offset + length]));
        offset += align4(length);
    }
    if offset < buffer.len() {
        return Err(malformed("trailing bytes after attributes"));
    }
    Ok(found)
}

fn attribute<'a>(list: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    list.iter()
        .find(|(found, _)| *found == kind)
        .map(|(_, value)| *value)
}

fn push_attribute(out: &mut Vec<u8>, kind: u16, value: &[u8]) -> Result<(), KernelError> {
    let length = u16::try_from(value.len() + 4).map_err(|_| malformed("attribute too long"))?;
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(align4(out.len()), 0);
    Ok(())
}

/// Builds one nfnetlink nftables request.
pub(crate) fn request(
    message: u16,
    flags: u16,
    seq: u32,
    family: u8,
    attrs: &[(u16, &[u8])],
) -> Result<Vec<u8>, KernelError> {
    let mut body = vec![family, 0, 0, 0];
    for (kind, value) in attrs {
        push_attribute(&mut body, *kind, value)?;
    }
    let length = u32::try_from(NLMSG_HDRLEN + body.len()).map_err(|_| malformed("request size"))?;
    let mut out = Vec::with_capacity(NLMSG_HDRLEN + body.len());
    out.extend_from_slice(&length.to_ne_bytes());
    out.extend_from_slice(&((NFNL_SUBSYS_NFTABLES << 8) | message).to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0_u32.to_ne_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// NUL-terminated string attribute value.
pub(crate) fn cstr(value: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(value.len() + 1);
    bytes.extend_from_slice(value.as_bytes());
    bytes.push(0);
    bytes
}

/// Negative errno carried by an `NLMSG_ERROR`/`NLMSG_DONE` payload (0 = success/ack).
fn payload_errno(payload: &[u8]) -> Result<i32, KernelError> {
    let raw = payload
        .first_chunk::<4>()
        .ok_or_else(|| malformed("short error payload"))?;
    Ok(i32::from_ne_bytes(*raw).saturating_neg())
}

fn nfnl_payload<'a>(message: &Message<'a>) -> Result<Vec<(u16, &'a [u8])>, KernelError> {
    let attrs = message
        .payload
        .get(NFGENMSG_LEN..)
        .ok_or_else(|| malformed("missing nfgenmsg"))?;
    attributes(attrs)
}

/// Why one dumped element is not part of the interval map.
#[derive(Debug)]
pub(crate) enum ElementError {
    /// The reply itself cannot be decoded (a transport-level failure).
    Malformed(KernelError),
    /// The reply decodes, but the element cannot belong to an interval map of this family.
    Invalid(String),
}

impl From<KernelError> for ElementError {
    fn from(error: KernelError) -> Self {
        Self::Malformed(error)
    }
}

fn data_value(nested: &[u8], width: usize) -> Result<u128, ElementError> {
    let attrs = attributes(nested)?;
    let value = attribute(&attrs, NFTA_DATA_VALUE).ok_or_else(|| malformed("key without value"))?;
    if value.len() != width {
        return Err(ElementError::Invalid(format!(
            "key of {} bytes, expected {width}",
            value.len()
        )));
    }
    Ok(value
        .iter()
        .fold(0_u128, |acc, byte| (acc << 8) | u128::from(*byte)))
}

fn verdict(nested: &[u8]) -> Result<Target, ElementError> {
    let data = attributes(nested)?;
    let verdict = attribute(&data, NFTA_DATA_VERDICT)
        .ok_or_else(|| ElementError::Invalid("element data is not a verdict".to_owned()))?;
    let fields = attributes(verdict)?;
    let code_bytes =
        attribute(&fields, NFTA_VERDICT_CODE).ok_or_else(|| malformed("verdict without code"))?;
    let code = i32::from_be_bytes(be32(code_bytes)?.to_be_bytes());
    if code == NFT_GOTO || code == NFT_JUMP {
        let chain = attribute(&fields, NFTA_VERDICT_CHAIN)
            .ok_or_else(|| malformed("goto/jump without chain"))?;
        let name = chain.split(|byte| *byte == 0).next().unwrap_or_default();
        let name = std::str::from_utf8(name)
            .map_err(|_| malformed("chain name is not UTF-8"))?
            .to_owned();
        return Ok(if code == NFT_GOTO {
            Target::Goto(name)
        } else {
            Target::Jump(name)
        });
    }
    Ok(Target::Verdict(code))
}

/// Decodes one `NFTA_LIST_ELEM`.
pub(crate) fn element(nested: &[u8], width: usize) -> Result<RawElement, ElementError> {
    let attrs = attributes(nested)?;
    let flags = attribute(&attrs, NFTA_SET_ELEM_FLAGS)
        .map(be32)
        .transpose()?
        .unwrap_or(0);
    if flags & NFT_SET_ELEM_CATCHALL != 0 {
        return Err(ElementError::Invalid(
            "catch-all element in an interval map".to_owned(),
        ));
    }
    let key =
        attribute(&attrs, NFTA_SET_ELEM_KEY).ok_or_else(|| malformed("element without key"))?;
    let key_end = attribute(&attrs, NFTA_SET_ELEM_KEY_END)
        .map(|raw| data_value(raw, width))
        .transpose()?;
    let target = attribute(&attrs, NFTA_SET_ELEM_DATA)
        .map(verdict)
        .transpose()?;
    Ok(RawElement {
        key: data_value(key, width)?,
        interval_end: flags & NFT_SET_ELEM_INTERVAL_END != 0,
        key_end,
        target,
    })
}

/// Accumulates one set-element dump across datagrams.
#[derive(Debug)]
pub(crate) struct DumpState {
    width: usize,
    seq: u32,
    pub elements: Vec<RawElement>,
    /// The first element that decoded but cannot belong to the map; the dump continues.
    pub invalid: Option<String>,
    pub interrupted: bool,
    pub done: bool,
}

impl DumpState {
    pub(crate) fn new(width: usize, seq: u32) -> Self {
        Self {
            width,
            seq,
            elements: Vec::new(),
            invalid: None,
            interrupted: false,
            done: false,
        }
    }

    /// Consumes one datagram. `Ok(Err(errno))` reports a kernel error reply (positive errno);
    /// `Err` a reply that
    /// cannot be decoded. An element that decodes but cannot belong to the map is recorded in
    /// `invalid` and the dump goes on, so `interrupted` and `done` stay exact.
    pub(crate) fn feed(&mut self, datagram: &[u8]) -> Result<Result<(), i32>, KernelError> {
        for message in messages(datagram)? {
            if message.seq != self.seq {
                continue;
            }
            if message.flags & NLM_F_DUMP_INTR != 0 {
                self.interrupted = true;
            }
            match message.kind {
                NLMSG_DONE => {
                    self.done = true;
                    // Older kernels send a zero-length DONE payload.
                    let errno = if message.payload.len() >= 4 {
                        payload_errno(message.payload)?
                    } else {
                        0
                    };
                    if errno != 0 {
                        return Ok(Err(errno));
                    }
                    return Ok(Ok(()));
                }
                NLMSG_ERROR => {
                    let errno = payload_errno(message.payload)?;
                    if errno != 0 {
                        self.done = true;
                        return Ok(Err(errno));
                    }
                }
                NLMSG_OVERRUN => return Err(malformed("netlink overrun")),
                kind if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM => {
                    let attrs = nfnl_payload(&message)?;
                    if let Some(list) = attribute(&attrs, NFTA_SET_ELEM_LIST_ELEMENTS) {
                        for (kind, nested) in attributes(list)? {
                            if kind != NFTA_LIST_ELEM {
                                continue;
                            }
                            match element(nested, self.width) {
                                Ok(element) => self.elements.push(element),
                                Err(ElementError::Invalid(detail)) => {
                                    self.invalid.get_or_insert(detail);
                                }
                                Err(ElementError::Malformed(error)) => return Err(error),
                            }
                        }
                    }
                }
                kind => return Err(malformed(format!("unexpected message type {kind:#x}"))),
            }
        }
        Ok(Ok(()))
    }
}

/// Outcome of feeding a datagram to a generation-id request.
pub(crate) fn genid_reply(
    datagram: &[u8],
    seq: u32,
) -> Result<Option<Result<u32, i32>>, KernelError> {
    for message in messages(datagram)? {
        if message.seq != seq {
            continue;
        }
        match message.kind {
            NLMSG_ERROR => {
                let errno = payload_errno(message.payload)?;
                if errno != 0 {
                    return Ok(Some(Err(errno)));
                }
            }
            kind if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN => {
                let attrs = nfnl_payload(&message)?;
                let id =
                    attribute(&attrs, NFTA_GEN_ID).ok_or_else(|| malformed("no generation id"))?;
                return Ok(Some(Ok(be32(id)?)));
            }
            kind => return Err(malformed(format!("unexpected message type {kind:#x}"))),
        }
    }
    Ok(None)
}

/// Outcome of feeding a datagram to a `NFT_MSG_GETSET` request: `Some(Ok(count))` with the
/// optional `NFTA_SET_COUNT`, `Some(Err(errno))` for a kernel error, `None` when not answered yet.
pub(crate) fn set_count_reply(
    datagram: &[u8],
    seq: u32,
) -> Result<Option<Result<Option<u32>, i32>>, KernelError> {
    for message in messages(datagram)? {
        if message.seq != seq {
            continue;
        }
        match message.kind {
            NLMSG_ERROR => {
                let errno = payload_errno(message.payload)?;
                if errno != 0 {
                    return Ok(Some(Err(errno)));
                }
            }
            kind if kind == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSET => {
                let attrs = nfnl_payload(&message)?;
                let count = attribute(&attrs, NFTA_SET_COUNT).map(be32).transpose()?;
                return Ok(Some(Ok(count)));
            }
            kind => return Err(malformed(format!("unexpected message type {kind:#x}"))),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;

    const SRC4: &[u8] = include_bytes!("../../tests/fixtures/src4.bin");
    const NOSUCH: &[u8] = include_bytes!("../../tests/fixtures/nosuch.bin");
    const GETGEN: &[u8] = include_bytes!("../../tests/fixtures/getgen.bin");

    #[test]
    fn request_layout_matches_the_kernel_abi() {
        let table = cstr("geoblock");
        let set = cstr("src4");
        let bytes = request(
            NFT_MSG_GETSETELEM,
            NLM_F_REQUEST | NLM_F_DUMP,
            7,
            NFPROTO_INET,
            &[
                (NFTA_SET_ELEM_LIST_TABLE, &table),
                (NFTA_SET_ELEM_LIST_SET, &set),
            ],
        )
        .unwrap();
        // 16 header + 4 nfgenmsg + (4 + 9 -> 16) + (4 + 5 -> 12)
        assert_eq!(bytes.len(), 48);
        assert_eq!(read_u32(&bytes, 0).unwrap(), 48);
        assert_eq!(read_u16(&bytes, 4).unwrap(), 0x0a0d);
        assert_eq!(read_u16(&bytes, 6).unwrap(), 0x0301);
        assert_eq!(read_u32(&bytes, 8).unwrap(), 7);
        assert_eq!(bytes[16], NFPROTO_INET);
        let attrs = attributes(&bytes[20..]).unwrap();
        assert_eq!(attrs, [(1, &b"geoblock\0"[..]), (2, &b"src4\0"[..])]);
    }

    #[test]
    fn captured_dump_decodes_starts_and_ends() {
        let mut state = DumpState::new(4, 1);
        assert_eq!(state.feed(SRC4).unwrap(), Ok(()));
        assert!(state.done);
        assert!(!state.interrupted);
        assert_eq!(state.elements.len(), 15);
        let starts = state
            .elements
            .iter()
            .filter(|element| !element.interval_end)
            .count();
        assert_eq!(starts, 8);
        let first = &state.elements[0];
        assert_eq!(first.key, 0xf000_0000);
        assert_eq!(first.target, Some(Target::Goto("c4_ZZ".into())));
        assert!(
            state
                .elements
                .iter()
                .all(|element| element.key_end.is_none())
        );
    }

    #[test]
    fn other_sequence_numbers_are_ignored() {
        let mut state = DumpState::new(4, 2);
        assert_eq!(state.feed(SRC4).unwrap(), Ok(()));
        assert!(!state.done);
        assert!(state.elements.is_empty());
    }

    #[test]
    fn dump_intr_flag_marks_the_dump_interrupted() {
        let mut copy = SRC4.to_vec();
        let flags = read_u16(&copy, 6).unwrap() | NLM_F_DUMP_INTR;
        copy[6..8].copy_from_slice(&flags.to_ne_bytes());
        let mut state = DumpState::new(4, 1);
        state.feed(&copy).unwrap().unwrap();
        assert!(state.interrupted);
    }

    #[test]
    fn missing_set_is_enoent() {
        let mut state = DumpState::new(4, 1);
        assert_eq!(state.feed(NOSUCH).unwrap(), Err(ENOENT));
    }

    #[test]
    fn wrong_key_width_is_invalid_content_not_a_transport_error() {
        let mut state = DumpState::new(16, 1);
        assert_eq!(state.feed(SRC4).unwrap(), Ok(()));
        assert!(state.done);
        assert!(state.elements.is_empty());
        assert_eq!(
            state.invalid.as_deref(),
            Some("key of 4 bytes, expected 16")
        );
    }

    #[test]
    fn a_catch_all_element_is_invalid_and_keeps_the_interrupted_flag() {
        // NFTA_LIST_ELEM { NFTA_SET_ELEM_FLAGS = CATCHALL, NFTA_SET_ELEM_DATA = accept }.
        let flags = [8, 0, 3, 0, 0, 0, 0, 2];
        let code = [8, 0, 1, 0, 0, 0, 0, 1];
        let mut verdict = vec![12, 0, 2, 0];
        verdict.extend_from_slice(&code);
        let mut data = vec![16, 0, 2, 0];
        data.extend_from_slice(&verdict);
        let mut elem = vec![28, 0, 1, 0];
        elem.extend_from_slice(&flags);
        elem.extend_from_slice(&data);
        let mut list = vec![32, 0, 3, 0];
        list.extend_from_slice(&elem);
        let mut payload = vec![NFPROTO_INET, 0, 0, 0];
        payload.extend_from_slice(&list);
        let mut datagram = Vec::new();
        let length = u32::try_from(NLMSG_HDRLEN + payload.len()).unwrap();
        datagram.extend_from_slice(&length.to_ne_bytes());
        datagram
            .extend_from_slice(&((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM).to_ne_bytes());
        datagram.extend_from_slice(&(NLM_F_DUMP_INTR | 0x2).to_ne_bytes());
        datagram.extend_from_slice(&1_u32.to_ne_bytes());
        datagram.extend_from_slice(&0_u32.to_ne_bytes());
        datagram.extend_from_slice(&payload);
        let mut state = DumpState::new(4, 1);
        assert_eq!(state.feed(&datagram).unwrap(), Ok(()));
        assert_eq!(
            state.invalid.as_deref(),
            Some("catch-all element in an interval map")
        );
        assert!(state.interrupted);
        assert!(!state.done);
        // The rest of the dump is still consumed.
        assert_eq!(state.feed(SRC4).unwrap(), Ok(()));
        assert!(state.done);
        assert_eq!(state.elements.len(), 15);
    }

    #[test]
    fn transport_failures_stay_errors() {
        let mut overrun = SRC4[..NLMSG_HDRLEN].to_vec();
        overrun[0..4].copy_from_slice(&u32::try_from(NLMSG_HDRLEN).unwrap().to_ne_bytes());
        overrun[4..6].copy_from_slice(&NLMSG_OVERRUN.to_ne_bytes());
        let error = DumpState::new(4, 1).feed(&overrun).unwrap_err();
        assert_eq!(error.code(), Code::OutputParse);
        let mut unexpected = overrun.clone();
        unexpected[4..6].copy_from_slice(&0x0a09_u16.to_ne_bytes());
        let error = DumpState::new(4, 1).feed(&unexpected).unwrap_err();
        assert_eq!(error.code(), Code::OutputParse);
    }

    #[test]
    fn truncated_datagrams_are_errors_not_panics() {
        for cut in 1..SRC4.len() {
            let mut state = DumpState::new(4, 1);
            // Must not panic; any cut inside a message is an error.
            let _ = state.feed(&SRC4[..cut]);
        }
        let mut state = DumpState::new(4, 1);
        assert!(state.feed(&SRC4[..100]).is_err());
    }

    #[test]
    fn set_count_replies() {
        let src4 = include_bytes!("../../tests/fixtures/getset-src4.bin");
        // 8 intervals stored as 8 starts + 7 ends: the kernel reports 15 / 2 = 7.
        assert_eq!(set_count_reply(src4, 1).unwrap(), Some(Ok(Some(7))));
        assert_eq!(set_count_reply(src4, 2).unwrap(), None);
        let missing = include_bytes!("../../tests/fixtures/getset-nosuch.bin");
        assert_eq!(set_count_reply(missing, 1).unwrap(), Some(Err(ENOENT)));
        assert!(
            set_count_reply(SRC4, 1).is_err(),
            "a set-element reply is not a set reply"
        );
    }

    #[test]
    fn generation_reply() {
        let id = genid_reply(GETGEN, 1).unwrap().unwrap().unwrap();
        assert!(id > 0);
        assert_eq!(genid_reply(GETGEN, 9).unwrap(), None);
    }
}
