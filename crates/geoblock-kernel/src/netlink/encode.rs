//! Contract: the encoder of one nfnetlink transaction on the owned table (pure, no sockets).
//! Inputs: message kinds, attributes and set elements. Outputs: the bytes of one datagram,
//! `NFNL_MSG_BATCH_BEGIN` to `NFNL_MSG_BATCH_END`, and what each message is about, by sequence
//! number, for the text of an error.
//! Invariants: every nftables message is written by `Encoder::message`, which starts it with
//! the family `inet` and the table attribute `geoblock` from constants: there is no parameter
//! for either, so no message can name another table; integers inside attributes are big endian,
//! netlink headers native; an attribute that outgrows its 16-bit length makes `finish` fail,
//! never a wrong length; only the last message before the end asks for an acknowledgement.
//! Must not: hold a second copy of the elements; use `unsafe`.

use geoblock_core::script::OWNED_TABLE_NAME;

use super::wire::{
    NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NFPROTO_UNSPEC, NFT_SET_ELEM_INTERVAL_END, NFTA_DATA_VALUE,
    NFTA_LIST_ELEM, NFTA_SET_ELEM_FLAGS, NFTA_SET_ELEM_KEY, NLM_F_REQUEST, align4,
};
use crate::error::KernelError;

pub(super) const NLM_F_ACK: u16 = 0x4;
pub(super) const NLM_F_CREATE: u16 = 0x400;
pub(super) const NLM_F_APPEND: u16 = 0x800;
pub(super) const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
pub(super) const NFNL_MSG_BATCH_END: u16 = 0x11;
const NLA_F_NESTED: u16 = 0x8000;
/// The attribute that names the table, the same number in every nftables message.
pub(super) const NFTA_TABLE: u16 = 1;
const NFTA_SET_ELEM_USERDATA: u16 = 6;

/// User data (`NFTNL_UDATA_SET_ELEM_FLAGS`, `SET_ELEM_F_INTERVAL_OPEN`) of an element whose
/// interval reaches the highest address and therefore has no end element: nft reads it back to
/// list the interval.
const ELEMENT_FLAGS: u8 = 1;
const OPEN_INTERVAL: u32 = 1;

/// Where `nlmsghdr` holds the flags.
const FLAGS_OFFSET: usize = 6;
/// Room for the largest pair of elements (two IPv6 keys with their headers and flags).
const ELEMENT_PAIR: usize = 80;

/// One transaction under construction.
pub(super) struct Encoder {
    bytes: Vec<u8>,
    objects: Vec<String>,
    /// Where the last message starts.
    last: usize,
    overflow: bool,
}

impl Encoder {
    /// An open transaction in one buffer of `capacity` bytes.
    pub(super) fn begin(capacity: usize) -> Self {
        let mut encoder = Self {
            bytes: Vec::with_capacity(capacity),
            objects: Vec::new(),
            last: 0,
            overflow: false,
        };
        encoder.batch_marker(NFNL_MSG_BATCH_BEGIN);
        encoder
    }

    /// Closes the transaction: the bytes, and what each message is about by sequence number.
    pub(super) fn finish(mut self) -> Result<(Vec<u8>, Vec<String>), KernelError> {
        let at = self.last + FLAGS_OFFSET;
        if let Some(&[low, high]) = self.bytes.get(at..at + 2) {
            let flags = u16::from_ne_bytes([low, high]) | NLM_F_ACK;
            self.patch(at, &flags.to_ne_bytes());
        }
        self.batch_marker(NFNL_MSG_BATCH_END);
        if self.overflow {
            return Err(KernelError::parse(
                "netlink request",
                "an attribute or a message is too long",
            ));
        }
        Ok((self.bytes, self.objects))
    }

    fn batch_marker(&mut self, kind: u16) {
        let [high, low] = NFNL_SUBSYS_NFTABLES.to_be_bytes();
        let header = [NFPROTO_UNSPEC, 0, high, low];
        let object = "the transaction".to_owned();
        self.header(kind, NLM_F_REQUEST, object, header, |_| {});
    }

    /// `nlmsghdr`, `nfgenmsg` (family, version, resource id), then `body`.
    fn header(
        &mut self,
        kind: u16,
        flags: u16,
        object: String,
        nfgenmsg: [u8; 4],
        body: impl FnOnce(&mut Self),
    ) {
        let start = self.bytes.len();
        let seq = u32::try_from(self.objects.len()).unwrap_or(u32::MAX);
        self.last = start;
        self.objects.push(object);
        self.bytes.extend_from_slice(&[0; 4]);
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        self.bytes.extend_from_slice(&flags.to_ne_bytes());
        self.bytes.extend_from_slice(&seq.to_ne_bytes());
        self.bytes.extend_from_slice(&[0; 4]);
        self.bytes.extend_from_slice(&nfgenmsg);
        body(self);
        match u32::try_from(self.bytes.len() - start) {
            Ok(length) => self.patch(start, &length.to_ne_bytes()),
            Err(_) => self.overflow = true,
        }
    }

    fn patch(&mut self, at: usize, value: &[u8]) {
        if let Some(field) = self.bytes.get_mut(at..at + value.len()) {
            field.copy_from_slice(value);
        }
    }

    /// One nftables message on the owned table; `object` is what an error calls it.
    pub(super) fn message(
        &mut self,
        kind: u16,
        flags: u16,
        object: String,
        body: impl FnOnce(&mut Self),
    ) {
        let kind = (NFNL_SUBSYS_NFTABLES << 8) | kind;
        self.header(
            kind,
            NLM_F_REQUEST | flags,
            object,
            [NFPROTO_INET, 0, 0, 0],
            |encoder| {
                encoder.text(NFTA_TABLE, OWNED_TABLE_NAME);
                body(encoder);
            },
        );
    }

    /// Writes an attribute header, `value`, then the length and the padding.
    #[inline]
    fn attribute(&mut self, kind: u16, value: impl FnOnce(&mut Self)) {
        let start = self.bytes.len();
        self.bytes.extend_from_slice(&[0; 2]);
        self.bytes.extend_from_slice(&kind.to_ne_bytes());
        value(self);
        match u16::try_from(self.bytes.len() - start) {
            Ok(length) => self.patch(start, &length.to_ne_bytes()),
            Err(_) => self.overflow = true,
        }
        self.bytes.resize(align4(self.bytes.len()), 0);
    }

    /// An attribute that holds attributes.
    #[inline]
    pub(super) fn nest(&mut self, kind: u16, body: impl FnOnce(&mut Self)) {
        self.attribute(kind | NLA_F_NESTED, body);
    }

    #[inline]
    pub(super) fn raw(&mut self, kind: u16, value: &[u8]) {
        self.attribute(kind, |encoder| encoder.bytes.extend_from_slice(value));
    }

    pub(super) fn u16(&mut self, kind: u16, value: u16) {
        self.raw(kind, &value.to_be_bytes());
    }

    #[inline]
    pub(super) fn u32(&mut self, kind: u16, value: u32) {
        self.raw(kind, &value.to_be_bytes());
    }

    pub(super) fn u64(&mut self, kind: u16, value: u64) {
        self.raw(kind, &value.to_be_bytes());
    }

    /// A NUL-terminated string.
    pub(super) fn text(&mut self, kind: u16, value: &str) {
        self.attribute(kind, |encoder| {
            encoder.bytes.extend_from_slice(value.as_bytes());
            encoder.bytes.push(0);
        });
    }

    /// User data for nft: one entry of type `entry` (type, length, value).
    pub(super) fn user_data(&mut self, kind: u16, entry: u8, value: &[u8]) {
        self.attribute(kind, |encoder| {
            let length = u8::try_from(value.len()).unwrap_or_else(|_| {
                encoder.overflow = true;
                0
            });
            encoder.bytes.extend_from_slice(&[entry, length]);
            encoder.bytes.extend_from_slice(value);
        });
    }

    /// A value compared or loaded (`NFTA_DATA_VALUE`) inside the attribute `kind`.
    #[inline]
    pub(super) fn data(&mut self, kind: u16, value: &[u8]) {
        self.nest(kind, |encoder| encoder.raw(NFTA_DATA_VALUE, value));
    }

    /// The attribute `kind` with as many of `elements` as it can hold.
    pub(super) fn elements<const N: usize>(
        &mut self,
        kind: u16,
        elements: &mut impl Iterator<Item = Element<N>>,
    ) {
        self.nest(kind, |encoder| {
            let limit = encoder.bytes.len() + usize::from(u16::MAX) - 4 - ELEMENT_PAIR;
            while encoder.bytes.len() < limit
                && let Some(element) = elements.next()
            {
                encoder.element(element);
            }
        });
    }

    #[inline]
    fn element<const N: usize>(&mut self, element: Element<N>) {
        match element {
            Element::Interval(first, Some(end)) => {
                self.nest(NFTA_LIST_ELEM, |e| e.data(NFTA_SET_ELEM_KEY, &first));
                self.element(Element::End(end));
            }
            Element::Interval(first, None) => self.nest(NFTA_LIST_ELEM, |e| {
                e.data(NFTA_SET_ELEM_KEY, &first);
                e.user_data(
                    NFTA_SET_ELEM_USERDATA,
                    ELEMENT_FLAGS,
                    &OPEN_INTERVAL.to_ne_bytes(),
                );
            }),
            Element::Key(key) => self.nest(NFTA_LIST_ELEM, |e| e.data(NFTA_SET_ELEM_KEY, &key)),
            Element::End(key) => self.nest(NFTA_LIST_ELEM, |e| {
                e.u32(NFTA_SET_ELEM_FLAGS, NFT_SET_ELEM_INTERVAL_END);
                e.data(NFTA_SET_ELEM_KEY, &key);
            }),
        }
    }
}

/// What a set is filled with; `N` is the length of an address.
pub(super) enum Element<const N: usize> {
    /// The first address, and the address after the last one (`None`: the interval reaches the
    /// highest address).
    Interval([u8; N], Option<[u8; N]>),
    /// A single address, in a set without intervals.
    Key([u8; N]),
    /// Only an interval end: where the addresses below the first interval stop.
    End([u8; N]),
}
