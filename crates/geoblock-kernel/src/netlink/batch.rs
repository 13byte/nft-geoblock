//! Contract: the full atomic replace of the owned table as one nfnetlink transaction (pure):
//! add the table (so that it exists), delete it, then the new table with its chains, sets,
//! elements and rules.
//! Inputs: a `TablePlan`. Outputs: `TableBatch`, the only value `commit` sends to the kernel.
//! Invariants: the table in the kernel is the one `geoblock_core::compile::render::render_full`
//! describes for the same plan (sets, elements, chains, rules, comments, their order and so
//! their handles), proven by the namespace test `a_native_replace_equals_the_rendered_script`;
//! `render` and `check` show that text, so a change of a rule is made in both places.
//! `TableBatch::new` is the only constructor and `Encoder::message` writes the name of the
//! table: nothing here names one. Elements are encoded straight from the ranges of the plan into
//! one buffer sized before the first byte is written.
//! The intervals of a set go out in level order: the middle one, the middles of both halves, and
//! so on, the start and the end of each next to each other. The kernel inserts them one by one
//! into a search tree, which then grows balanced; any other order costs it more. No listing and
//! no lookup depends on the order.
//! No listing shows the user data nft gives to a table and a set. Of these the byte order of a
//! set's key is sent as nft sends it; the version of nft that made the table and the `typeof`
//! form of a key are not.
//! Must not: do I/O; hold the ranges longer than `new` runs.

use std::collections::VecDeque;

use geoblock_core::action::Verdict;
use geoblock_core::canon::Sha256Hex;
use geoblock_core::compile::plan::{ChainKind, ChainPlan, SetName, TablePlan, chain_name};
use geoblock_core::compile::render::{ACC_SET_SIZE, DROP_LOG_BURST};
use geoblock_core::logline::{NFLOG_PREFIX_ACCEPT, NFLOG_PREFIX_DROP};
use geoblock_core::net::Family;
use geoblock_core::rate::{LogRate, LogSettings};
use geoblock_core::script::LAYOUT_VERSION;

use super::encode::{Element, Encoder, NLM_F_APPEND, NLM_F_CREATE};
use super::expr::{CT_ESTABLISHED, CT_NEW, CT_RELATED, Expressions, POLICY_ACCEPT};
use super::wire::{NFT_MSG_NEWSET, NFT_MSG_NEWSETELEM, NFTA_SET_ELEM_LIST_ELEMENTS};
use crate::error::KernelError;

const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;

const NFTA_TABLE_FLAGS: u16 = 2;

const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;
const NF_INET_PRE_ROUTING: u32 = 0;
const NF_INET_LOCAL_IN: u32 = 1;
/// `priority raw`.
const EARLY_PRIORITY: i32 = -300;
/// `priority filter - 5`.
const INPUT_PRIORITY: i32 = -5;

const NFTA_SET_NAME: u16 = 2;
const NFTA_SET_FLAGS: u16 = 3;
const NFTA_SET_KEY_TYPE: u16 = 4;
const NFTA_SET_KEY_LEN: u16 = 5;
const NFTA_SET_DESC: u16 = 9;
const NFTA_SET_ID: u16 = 10;
const NFTA_SET_TIMEOUT: u16 = 11;
const NFTA_SET_USERDATA: u16 = 13;
const NFTA_SET_DESC_SIZE: u16 = 1;
const SET_INTERVAL: u32 = 0x4;
const SET_TIMEOUT: u32 = 0x10;
const SET_EVAL: u32 = 0x20;
/// nft's numbers for the key types `ipv4_addr`, `ipv6_addr` and `inet_service`; those of a
/// concatenation are joined with `TYPE_BITS` bits each.
const TYPE_IPV4: u32 = 7;
const TYPE_IPV6: u32 = 8;
const TYPE_PORT: u32 = 13;
const TYPE_BITS: u32 = 6;
/// Bytes a port takes in a concatenated key.
const PORT_LEN: u32 = 4;
/// User data of a set (`NFTNL_UDATA_SET_KEYBYTEORDER`): the byte order of its key.
const KEY_BYTEORDER: u8 = 0;
/// A concatenation has none of its own.
const BYTEORDER_NONE: u32 = 0;
const BYTEORDER_BIG_ENDIAN: u32 = 2;

const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_RULE_USERDATA: u16 = 7;
/// User data of a rule: its comment (`NFTNL_UDATA_RULE_COMMENT`).
const RULE_COMMENT: u8 = 0;

/// Encoded bytes of one range: a start and an end element.
const RANGE4: usize = 40;
const RANGE6: usize = 64;
/// Encoded bytes of one element of `full4` or `near4`.
const NETWORK: usize = 16;
/// More than the messages without elements take (about 8 KiB).
const FIXED: usize = 16 << 10;

/// The encoded transaction that replaces the owned table.
#[derive(Debug)]
pub struct TableBatch {
    pub(super) bytes: Vec<u8>,
    /// What each message is about, by sequence number.
    pub(super) objects: Vec<String>,
}

impl TableBatch {
    /// The replace of the owned table by the table of `plan`.
    ///
    /// # Errors
    /// `OutputParse` when an attribute outgrows its length field (no plan does).
    pub fn new(plan: &TablePlan) -> Result<TableBatch, KernelError> {
        let mut table = Table {
            out: Encoder::begin(capacity(plan)),
            rules_of: (String::new(), 0),
        };
        table.replace_head();
        table.chains(plan);
        table.sets(plan);
        table.rules(plan);
        let (bytes, objects) = table.out.finish()?;
        Ok(TableBatch { bytes, objects })
    }

    /// Size of the message in bytes.
    #[must_use]
    pub fn size(&self) -> usize {
        self.bytes.len()
    }
}

/// An upper bound of the encoded size: the buffer never grows. (Every full element message
/// adds less than 100 bytes of headers to 64 KiB, hence the 1/256.)
fn capacity(plan: &TablePlan) -> usize {
    let v4 = (plan.always4().len() + plan.src4().len()) * RANGE4;
    let v6 = (plan.always6().len() + plan.src6().len()) * RANGE6;
    let networks = (plan.full4().len() + plan.near4().len()) * NETWORK;
    let elements = v4 + v6 + networks;
    FIXED + elements + elements / 256
}

/// The numbers below `count` in level order: the middle one, then the middles of what is left and
/// right of it, and so on. The queue holds the parts of one level.
fn level_order(count: usize) -> impl Iterator<Item = usize> {
    let mut parts = VecDeque::with_capacity(count / 2 + 1);
    parts.push_back(0..count);
    core::iter::from_fn(move || {
        while let Some(part) = parts.pop_front() {
            if part.is_empty() {
                continue;
            }
            let middle = part.start + part.len() / 2;
            for half in [part.start..middle, middle + 1..part.end] {
                if !half.is_empty() {
                    parts.push_back(half);
                }
            }
            return Some(middle);
        }
        None
    })
}

fn acc_set(family: Family) -> String {
    format!("acc{}", family.digit())
}

struct Table {
    out: Encoder,
    /// The chain the last rule went to and how many it has, for the text of an error.
    rules_of: (String, u32),
}

impl Table {
    fn replace_head(&mut self) {
        self.table(NFT_MSG_NEWTABLE);
        self.out
            .message(NFT_MSG_DELTABLE, 0, "the old table".to_owned(), |_| {});
        self.table(NFT_MSG_NEWTABLE);
    }

    fn table(&mut self, kind: u16) {
        self.out
            .message(kind, NLM_F_CREATE, "the table".to_owned(), |e| {
                e.u32(NFTA_TABLE_FLAGS, 0);
            });
    }

    fn chains(&mut self, plan: &TablePlan) {
        for chain in plan.chains() {
            self.chain(&chain.name, None);
        }
        self.chain("local", None);
        self.chain("syn", None);
        self.chain("early", Some((NF_INET_PRE_ROUTING, EARLY_PRIORITY)));
        self.chain("input", Some((NF_INET_LOCAL_IN, INPUT_PRIORITY)));
    }

    /// One chain; a base chain (`type filter`, `policy accept`) when it has a hook and priority.
    fn chain(&mut self, name: &str, base: Option<(u32, i32)>) {
        let object = format!("chain {name}");
        self.out
            .message(NFT_MSG_NEWCHAIN, NLM_F_CREATE, object, |e| {
                e.text(NFTA_CHAIN_NAME, name);
                if let Some((hook, priority)) = base {
                    e.u32(NFTA_CHAIN_POLICY, POLICY_ACCEPT);
                    e.text(NFTA_CHAIN_TYPE, "filter");
                    e.nest(NFTA_CHAIN_HOOK, |e| {
                        e.u32(NFTA_HOOK_HOOKNUM, hook);
                        e.raw(NFTA_HOOK_PRIORITY, &priority.to_be_bytes());
                    });
                }
            });
    }

    fn sets(&mut self, plan: &TablePlan) {
        let mut id = 0;
        if let Some(rate) = plan.logging().accept_rate {
            for family in Family::ALL {
                id += 1;
                self.acc_set(id, family, rate);
            }
        }
        let v4 = |first: u32, last: u32| {
            let end = last.checked_add(1).map(u32::to_be_bytes);
            Element::Interval(first.to_be_bytes(), end)
        };
        let v6 = |first: u128, last: u128| {
            let end = last.checked_add(1).map(u128::to_be_bytes);
            Element::Interval(first.to_be_bytes(), end)
        };
        for name in SetName::ALL {
            id += 1;
            let ranges4 = match name {
                SetName::Always4 => plan.always4(),
                SetName::Src4 => plan.src4(),
                SetName::Full4 => {
                    self.network_set(id, name, plan.full4());
                    continue;
                }
                SetName::Near4 => {
                    self.network_set(id, name, plan.near4());
                    continue;
                }
                SetName::Always6 | SetName::Src6 => &[],
            };
            let ranges6 = match name {
                SetName::Always6 => plan.always6(),
                SetName::Src6 => plan.src6(),
                SetName::Always4 | SetName::Full4 | SetName::Near4 | SetName::Src4 => &[],
            };
            self.interval_set(id, name);
            self.intervals(name, ranges4, |r| v4(r.first(), r.last()));
            self.intervals(name, ranges6, |r| v6(r.first(), r.last()));
        }
    }

    /// `type <addr> . inet_service; size ...; flags dynamic,timeout; timeout <one period>`.
    fn acc_set(&mut self, id: u32, family: Family, rate: LogRate) {
        let (addr_type, addr_len) = key(family);
        let name = acc_set(family);
        self.set(id, &name, |e| {
            e.u32(NFTA_SET_FLAGS, SET_TIMEOUT | SET_EVAL);
            e.u32(NFTA_SET_KEY_TYPE, (addr_type << TYPE_BITS) | TYPE_PORT);
            e.u32(NFTA_SET_KEY_LEN, addr_len + PORT_LEN);
            e.nest(NFTA_SET_DESC, |e| e.u32(NFTA_SET_DESC_SIZE, ACC_SET_SIZE));
            e.u64(NFTA_SET_TIMEOUT, rate.unit().seconds() * 1_000);
            key_byteorder(e, BYTEORDER_NONE);
        });
    }

    /// `type <addr>; flags interval`.
    fn interval_set(&mut self, id: u32, name: SetName) {
        let (addr_type, addr_len) = key(name.family());
        self.set(id, name.as_str(), |e| {
            e.u32(NFTA_SET_FLAGS, SET_INTERVAL);
            e.u32(NFTA_SET_KEY_TYPE, addr_type);
            e.u32(NFTA_SET_KEY_LEN, addr_len);
            key_byteorder(e, BYTEORDER_BIG_ENDIAN);
        });
    }

    /// `full4` or `near4` (`type ipv4_addr; size <networks>`, a hash set) with its elements; size 1
    /// when it has none.
    fn network_set(&mut self, id: u32, name: SetName, networks: &[u32]) {
        let (addr_type, addr_len) = key(Family::V4);
        let size = u32::try_from(networks.len().max(1)).unwrap_or(u32::MAX);
        self.set(id, name.as_str(), |e| {
            e.u32(NFTA_SET_FLAGS, 0);
            e.u32(NFTA_SET_KEY_TYPE, addr_type);
            e.u32(NFTA_SET_KEY_LEN, addr_len);
            e.nest(NFTA_SET_DESC, |e| e.u32(NFTA_SET_DESC_SIZE, size));
            key_byteorder(e, BYTEORDER_BIG_ENDIAN);
        });
        let keys = networks.iter().map(|addr| Element::Key(addr.to_be_bytes()));
        self.elements(name, keys);
    }

    fn set(&mut self, id: u32, name: &str, body: impl FnOnce(&mut Encoder)) {
        let object = format!("set {name}");
        self.out.message(NFT_MSG_NEWSET, NLM_F_CREATE, object, |e| {
            e.text(NFTA_SET_NAME, name);
            e.u32(NFTA_SET_ID, id);
            body(e);
        });
    }

    /// Fills `set` with the intervals `encode` makes of `ranges` (ascending, disjoint, not
    /// touching), in level order (see the module contract). Like nft, a set whose first interval
    /// does not start at the lowest address begins with an interval end there.
    fn intervals<R, const N: usize>(
        &mut self,
        set: SetName,
        ranges: &[R],
        encode: impl Fn(&R) -> Element<N>,
    ) {
        let below = match ranges.first().map(&encode) {
            Some(Element::Interval(first, _)) if first != [0; N] => Some(Element::End([0; N])),
            _ => None,
        };
        let intervals = level_order(ranges.len()).filter_map(|at| ranges.get(at).map(&encode));
        self.elements(set, below.into_iter().chain(intervals));
    }

    /// Fills `set` with `elements`, in as many messages as they need.
    fn elements<const N: usize>(
        &mut self,
        set: SetName,
        elements: impl Iterator<Item = Element<N>>,
    ) {
        let mut elements = elements.peekable();
        while elements.peek().is_some() {
            let object = format!("the elements of set {set}");
            self.out
                .message(NFT_MSG_NEWSETELEM, NLM_F_CREATE, object, |e| {
                    e.text(NFTA_SET_NAME, set.as_str());
                    e.elements(NFTA_SET_ELEM_LIST_ELEMENTS, &mut elements);
                });
        }
    }

    fn rules(&mut self, plan: &TablePlan) {
        for chain in plan.chains() {
            self.policy_chain(chain, plan.logging(), plan.policy_hash());
        }
        self.local();
        self.syn(plan);
        self.early();
        self.input(plan);
    }

    /// Log, then the verdict (with the policy marker on `dflt<f>`).
    fn policy_chain(&mut self, chain: &ChainPlan, logging: LogSettings, policy_hash: &Sha256Hex) {
        let (family, name) = (chain.family, chain.name.as_str());
        match chain.verdict {
            Verdict::Accept => self.rule(name, None, |r| {
                let new = r.destination_not_multicast(family).ct_state(CT_NEW);
                let logged = match logging.accept_rate {
                    Some(rate) => new.limit_per_source(&acc_set(family), family, rate),
                    None => new,
                };
                logged.counter().log(NFLOG_PREFIX_ACCEPT, logging.group)
            }),
            Verdict::Drop => self.rule(name, None, |r| {
                let logged = match logging.drop_rate {
                    Some(rate) => r.limit(rate, DROP_LOG_BURST),
                    None => r,
                };
                logged.counter().log(NFLOG_PREFIX_DROP, logging.group)
            }),
        }
        let marker = (chain.kind == ChainKind::Default).then(|| {
            let digit = family.digit();
            format!("nft-geoblock:policy={policy_hash} family={digit}")
        });
        self.rule(name, marker.as_deref(), |r| {
            r.counter().verdict(chain.verdict)
        });
    }

    fn local(&mut self) {
        let allow4 = chain_name(Family::V4, ChainKind::Allow);
        let allow6 = chain_name(Family::V6, ChainKind::Allow);
        self.rule("local", None, |r| {
            r.source_in(SetName::Always4).goto(&allow4)
        });
        self.rule("local", None, |r| {
            r.source_in(SetName::Always6).goto(&allow6)
        });
        self.rule("local", None, |r| r.accept());
    }

    fn syn(&mut self, plan: &TablePlan) {
        let dflt4 = chain_name(Family::V4, ChainKind::Default);
        let dflt6 = chain_name(Family::V6, ChainKind::Default);
        if !plan.near4().is_empty() {
            self.rule("syn", None, |r| {
                let far = r.source_far().not_loopback();
                far.destination_local().goto(&dflt4)
            });
        }
        if !plan.full4().is_empty() {
            self.rule("syn", None, |r| r.source_full().accept());
        }
        self.rule("syn", None, |r| r.loopback().accept());
        match plan.default_verdict() {
            Verdict::Drop => {
                self.rule("syn", None, |r| r.source_in(SetName::Src4).accept());
                self.rule("syn", None, |r| r.source_in(SetName::Src6).accept());
                self.rule("syn", None, |r| r.destination_not_local().accept());
                self.rule("syn", None, |r| r.family(Family::V4).goto(&dflt4));
                self.rule("syn", None, |r| r.goto(&dflt6));
            }
            Verdict::Accept => {
                let src4 = chain_name(Family::V4, plan.exception_kind());
                let src6 = chain_name(Family::V6, plan.exception_kind());
                self.rule("syn", None, |r| r.destination_not_local().accept());
                self.rule("syn", None, |r| r.source_in(SetName::Src4).goto(&src4));
                self.rule("syn", None, |r| r.source_in(SetName::Src6).goto(&src6));
            }
        }
    }

    fn early(&mut self) {
        self.rule("early", None, |r| r.not_tcp().accept());
        self.rule("early", None, |r| r.tcp_not_syn().accept());
        self.rule("early", None, |r| r.goto("syn"));
    }

    fn input(&mut self, plan: &TablePlan) {
        let allow4 = chain_name(Family::V4, ChainKind::Allow);
        let allow6 = chain_name(Family::V6, ChainKind::Allow);
        let src4 = chain_name(Family::V4, plan.exception_kind());
        let src6 = chain_name(Family::V6, plan.exception_kind());
        let dflt4 = chain_name(Family::V4, ChainKind::Default);
        let dflt6 = chain_name(Family::V6, ChainKind::Default);
        let marker = format!(
            "nft-geoblock:dataset={} layout={LAYOUT_VERSION}",
            plan.dataset_sha256()
        );
        self.rule("input", Some(&marker), |r| {
            r.ct_state(CT_ESTABLISHED | CT_RELATED).accept()
        });
        self.rule("input", None, |r| r.loopback().goto("local"));
        if !plan.near4().is_empty() {
            self.rule("input", None, |r| r.source_far().goto(&dflt4));
        }
        if !plan.full4().is_empty() {
            self.rule("input", None, |r| r.source_full().goto(&allow4));
        }
        self.rule("input", None, |r| {
            r.source_in(SetName::Always4).goto(&allow4)
        });
        self.rule("input", None, |r| {
            r.source_in(SetName::Always6).goto(&allow6)
        });
        self.rule("input", None, |r| r.source_in(SetName::Src4).goto(&src4));
        self.rule("input", None, |r| r.source_in(SetName::Src6).goto(&src6));
        self.rule("input", None, |r| r.family(Family::V4).goto(&dflt4));
        self.rule("input", None, |r| r.goto(&dflt6));
    }

    /// Appends one rule to `chain`.
    fn rule(
        &mut self,
        chain: &str,
        comment: Option<&str>,
        body: impl FnOnce(Expressions<'_>) -> Expressions<'_>,
    ) {
        if self.rules_of.0 != chain {
            self.rules_of = (chain.to_owned(), 0);
        }
        self.rules_of.1 += 1;
        let object = format!("rule {} of chain {chain}", self.rules_of.1);
        let flags = NLM_F_CREATE | NLM_F_APPEND;
        self.out.message(NFT_MSG_NEWRULE, flags, object, |e| {
            e.text(NFTA_RULE_CHAIN, chain);
            e.nest(NFTA_RULE_EXPRESSIONS, |e| {
                body(Expressions(e));
            });
            if let Some(comment) = comment {
                let text = [comment.as_bytes(), &[0]].concat();
                e.user_data(NFTA_RULE_USERDATA, RULE_COMMENT, &text);
            }
        });
    }
}

/// nft's type number and the length of an address of `family`.
fn key(family: Family) -> (u32, u32) {
    match family {
        Family::V4 => (TYPE_IPV4, 4),
        Family::V6 => (TYPE_IPV6, 16),
    }
}

fn key_byteorder(e: &mut Encoder, order: u32) {
    e.user_data(NFTA_SET_USERDATA, KEY_BYTEORDER, &order.to_ne_bytes());
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::action::Action;
    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::compile::plan::{SetName, TablePlan, compile};
    use geoblock_core::country::{CountryCode, ProtectedCountries};
    use geoblock_core::dataset::{CountryRanges, DatasetRanges};
    use geoblock_core::net::{Range4, Range6};
    use geoblock_core::rate::{LogRate, LogSettings};

    use super::super::encode::{NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFTA_TABLE, NLM_F_ACK};
    use super::super::wire::{self, Message, NFNL_SUBSYS_NFTABLES, NFPROTO_INET, NFTA_LIST_ELEM};
    use super::*;

    /// `count` single addresses of the protected country per family, two apart so that nothing
    /// merges, then one interval up to the highest address; US is allowed or blocked.
    fn plan(count: u32, us: Action, logging: LogSettings) -> TablePlan {
        let v4 = (0..count).map(|i| (0x0100_0000 + 2 * i, 0x0100_0000 + 2 * i));
        let v6 = (0..u128::from(count)).map(|i| ((0x2001 << 112) + 2 * i, (0x2001 << 112) + 2 * i));
        let kr = CountryRanges {
            v4: v4
                .chain([(0xf000_0000, u32::MAX)])
                .filter_map(|(first, last)| Range4::new(first, last))
                .collect(),
            v6: v6
                .chain([(0xffff << 112, u128::MAX)])
                .filter_map(|(first, last)| Range6::new(first, last))
                .collect(),
        };
        let us4 = Range4::new(0, 0xff);
        let us_ranges = CountryRanges {
            v4: us4.into_iter().collect(),
            v6: Vec::new(),
        };
        let code = |text: &str| CountryCode::from_canonical(text).unwrap();
        let dataset = DatasetRanges {
            sha256: Sha256Hex::parse(&"d".repeat(64)).unwrap(),
            countries: BTreeMap::from([(code("KR"), kr), (code("US"), us_ranges)]),
        };
        let rules = BTreeMap::from([(code("US"), us)]);
        compile(&dataset, &rules, &ProtectedCountries::default(), logging).unwrap()
    }

    fn limited() -> LogSettings {
        LogSettings {
            group: 7,
            accept_rate: LogRate::parse("1/min").ok(),
            drop_rate: LogRate::parse("30/hour").ok(),
        }
    }

    /// Every message names `inet geoblock` in its header and its first attribute and in no
    /// other place; the first and the last message are the batch markers. The counterpart of
    /// `geoblock_core::script::validate_owned_only`.
    fn assert_owned_only(batch: &[Message<'_>]) {
        let (first, rest) = batch.split_first().unwrap();
        let (last, tables) = rest.split_last().unwrap();
        for (marker, kind) in [(first, NFNL_MSG_BATCH_BEGIN), (last, NFNL_MSG_BATCH_END)] {
            assert_eq!(marker.kind, kind);
            assert_eq!(marker.payload, [0, 0, 0, 10], "the nftables subsystem");
        }
        assert!(!tables.is_empty());
        for (index, message) in tables.iter().enumerate() {
            assert_eq!(message.kind >> 8, NFNL_SUBSYS_NFTABLES);
            let kind = message.kind & 0xff;
            let known = [
                NFT_MSG_NEWTABLE,
                NFT_MSG_DELTABLE,
                NFT_MSG_NEWCHAIN,
                NFT_MSG_NEWRULE,
                NFT_MSG_NEWSET,
                NFT_MSG_NEWSETELEM,
            ];
            assert!(known.contains(&kind), "message {kind}");
            assert_eq!(kind == NFT_MSG_DELTABLE, index == 1, "one table is deleted");
            assert_eq!(message.payload[..4], [NFPROTO_INET, 0, 0, 0]);
            let attributes = wire::attributes(&message.payload[4..]).unwrap();
            assert_eq!(attributes[0], (NFTA_TABLE, &b"geoblock\0"[..]));
            let named = attributes.iter().filter(|(kind, _)| *kind == NFTA_TABLE);
            assert_eq!(named.count(), 1);
        }
    }

    #[test]
    fn every_message_names_only_the_owned_table() {
        for us in [Action::Allow, Action::Block] {
            for logging in [LogSettings::default(), limited()] {
                let plan = plan(3, us, logging);
                let batch = TableBatch::new(&plan).unwrap();
                let messages = wire::messages(&batch.bytes).unwrap();
                assert_owned_only(&messages);
                // Sequence numbers index the objects; the last rule asks for the answer.
                assert_eq!(messages.len(), batch.objects.len());
                for (seq, message) in messages.iter().enumerate() {
                    assert_eq!(usize::try_from(message.seq), Ok(seq));
                    let acknowledged = message.flags & NLM_F_ACK != 0;
                    assert_eq!(acknowledged, seq == messages.len() - 2, "{seq}");
                }
                let rules = if us == Action::Allow { 8 } else { 10 };
                let last = &batch.objects[messages.len() - 2];
                assert_eq!(*last, format!("rule {rules} of chain input"));
            }
        }
    }

    #[test]
    fn level_order_starts_in_the_middle_and_leaves_nothing_out() {
        let order = |count| level_order(count).collect::<Vec<_>>();
        assert_eq!(order(7), [3, 1, 5, 0, 2, 4, 6]);
        assert_eq!(order(6), [3, 1, 5, 0, 2, 4]);
        for count in 0..200 {
            let mut all = order(count);
            all.sort_unstable();
            assert_eq!(all, (0..count).collect::<Vec<_>>());
        }
    }

    #[test]
    fn element_messages_stay_below_64_kib_and_hold_every_range() {
        let plan = plan(5_000, Action::Block, LogSettings::default());
        let batch = TableBatch::new(&plan).unwrap();
        assert_eq!(batch.bytes.capacity(), capacity(&plan), "the buffer grew");
        // Decoded as the kernel would dump it: two elements per range, and an end at zero
        // unless the set starts there; one element per network of `full4` and `near4`.
        let mut counts = BTreeMap::new();
        for message in wire::messages(&batch.bytes).unwrap() {
            if message.kind != (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWSETELEM {
                continue;
            }
            assert!(message.payload.len() <= usize::from(u16::MAX) + 100);
            let attributes = wire::attributes(&message.payload[4..]).unwrap();
            let name = String::from_utf8(attributes[1].1.to_vec()).unwrap();
            let width = if name.contains('4') { 4 } else { 16 };
            let list = wire::attributes(attributes[2].1).unwrap();
            let entry: &mut (usize, Vec<u128>) = counts.entry(name).or_default();
            entry.0 += 1;
            for (kind, element) in list {
                assert_eq!(kind, NFTA_LIST_ELEM);
                entry.1.push(wire::element(element, width).unwrap().key);
            }
        }
        // The highest range of each set has no end element.
        let keys = |name: &str| counts[&format!("{name}\0")].1.clone();
        for name in SetName::ALL {
            let mut keys = keys(name.as_str());
            if !name.holds_networks() {
                // The end at zero, then the middle interval, which ends where it says.
                assert_eq!(keys[2], keys[1] + 1, "{name}");
                assert!(keys[3] < keys[1] && keys[5] > keys[1], "{name}");
            }
            keys.sort_unstable();
            keys.dedup();
            assert_eq!(keys.len(), counts[&format!("{name}\0")].1.len(), "{name}");
            assert_eq!(keys[0] == 0, !name.holds_networks(), "{name}");
        }
        // The /16 networks of the addresses, of the top interval (0xf000..=0xffff) and of the
        // private networks.
        assert_eq!(keys("near4").len(), 1 + 0x1000 + 256 + 16 + 1 + 1);
        assert_eq!(counts["near4\0"].0, 2, "4371 * 16 bytes");
        assert_eq!(keys("full4").len(), 0x1000 + 256 + 16 + 1 + 1);
        assert_eq!(keys("always4").len(), 1 + 2 * 5_001 - 1);
        assert_eq!(keys("always6").len(), 1 + 2 * 5_001 - 1);
        assert_eq!(counts["always4\0"].0, 4, "5000 * 40 bytes");
    }
}
