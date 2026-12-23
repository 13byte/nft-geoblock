//! Contract: the nfnetlink client: generation id, set element counts, interval set dumps, and
//! the full replace of the owned table (`TableBatch`, sent by `commit`, see their contracts;
//! the rest is about the reads).
//! Inputs: table and set names (family inet); the kernel over a `NETLINK_NETFILTER` socket.
//! Outputs: the ruleset generation id; a set's `NFTA_SET_COUNT`; a set's closed intervals,
//! sorted by first address, or the addresses of a set without intervals (`full4`,
//! `near4`), plus whether the kernel flagged the dump `NLM_F_DUMP_INTR`.
//! A dump whose reply cannot be decoded (overrun, unexpected message, truncated attributes) is
//! `OutputParse`; one whose elements decode but are not those of a plain interval set (a catch-all
//! element, an element that carries data as in a map, a key of the wrong width, inconsistent
//! intervals) is `SetInvalid`, carrying the interrupted flag of the complete dump.
//! Invariants: outside `commit` only GET requests are sent. An interrupted dump is NOT restarted
//! here: the kernel keeps dumping and the caller decides (a digest equal to the expected one
//! cannot come from a torn dump). `ENOBUFS` restarts the dump with a larger receive buffer (bounded); a truncated
//! datagram is an error, never silently cut; ENOENT is `SetMissing`. Every receive waits at most
//! `RECV_TIMEOUT` (`SO_RCVTIMEO`), so a kernel that stops answering is a `Netlink` error, not a
//! hang while the caller holds the writer lock.
//! Decoding and interval reconstruction live in the pure `wire` and `intervals` modules.
//! Must not: send anything that changes kernel state but a `TableBatch`; use `unsafe`.

mod batch;
mod commit;
mod encode;
mod expr;
mod intervals;
pub(crate) mod wire;

use std::collections::BTreeMap;
use std::time::Duration;

use geoblock_core::compile::plan::SetName;
use geoblock_core::net::{Range4, Range6};
use geoblock_core::script::OWNED_TABLE_NAME;
use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};

use crate::error::KernelError;
use intervals::{Interval, reconstruct};
use wire::DumpState;

pub use batch::TableBatch;
pub(crate) use commit::commit;

/// Dump restarts after `ENOBUFS`, each with a doubled socket buffer.
const BUFFER_ATTEMPTS: usize = 4;
/// Receive buffer for one datagram; the kernel caps dump skbs at 32 KiB.
const RECV_BUFFER: usize = 64 << 10;
/// Initial socket receive buffer (`SO_RCVBUF`).
const SOCKET_BUFFER: usize = 1 << 20;
/// Longest wait for one datagram; the kernel answers a GET or the next dump part at once.
pub const RECV_TIMEOUT: Duration = Duration::from_secs(10);
const MSG_TRUNC: i32 = 0x20;
pub(crate) const ENOBUFS: i32 = 105;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const SEQ: u32 = 1;

/// One dump of an IPv4 set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDump4 {
    pub ranges: Vec<Range4>,
    /// The kernel set `NLM_F_DUMP_INTR`: the ruleset changed while dumping.
    pub interrupted: bool,
}

/// One dump of an IPv6 interval set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDump6 {
    pub ranges: Vec<Range6>,
    pub interrupted: bool,
}

fn open(buffer: usize, timeout: Duration) -> Result<Socket, KernelError> {
    let mut socket =
        Socket::new(NETLINK_NETFILTER).map_err(|error| KernelError::netlink("socket", &error))?;
    socket
        .bind_auto()
        .map_err(|error| KernelError::netlink("bind", &error))?;
    socket
        .set_rx_buf_sz(buffer)
        .map_err(|error| KernelError::netlink("SO_RCVBUF", &error))?;
    socket2::SockRef::from(&socket)
        .set_read_timeout(Some(timeout))
        .map_err(|error| KernelError::netlink("SO_RCVTIMEO", &error))?;
    Ok(socket)
}

fn send(socket: &Socket, request: &[u8]) -> Result<(), KernelError> {
    let kernel = SocketAddr::new(0, 0);
    let sent = loop {
        match socket.send_to(request, &kernel, 0) {
            // Nothing was delivered: the kernel takes a request whole.
            Err(error) if error.raw_os_error() == Some(EINTR) => {}
            result => break result.map_err(|error| KernelError::netlink("send", &error))?,
        }
    };
    if sent != request.len() {
        return Err(KernelError::Netlink {
            errno: 0,
            context: "short send".into(),
        });
    }
    Ok(())
}

/// Receives one datagram into `buffer` (cleared first). `ENOBUFS` is returned as `Ok(false)`.
fn receive(socket: &Socket, buffer: &mut Vec<u8>) -> Result<bool, KernelError> {
    loop {
        buffer.clear();
        match socket.recv(buffer, MSG_TRUNC) {
            Ok(length) if length > buffer.capacity() => {
                return Err(KernelError::Netlink {
                    errno: 0,
                    context: format!("datagram of {length} bytes truncated"),
                });
            }
            Ok(_) => return Ok(true),
            Err(error) if error.raw_os_error() == Some(EINTR) => {}
            Err(error) if error.raw_os_error() == Some(ENOBUFS) => return Ok(false),
            Err(error) if error.raw_os_error() == Some(EAGAIN) => {
                return Err(KernelError::netlink("recv (no reply in time)", &error));
            }
            Err(error) => return Err(KernelError::netlink("recv", &error)),
        }
    }
}

/// Receives datagrams until `decode` returns a value.
fn answer<T>(
    socket: &Socket,
    context: &str,
    decode: impl Fn(&[u8]) -> Result<Option<T>, KernelError>,
) -> Result<T, KernelError> {
    let mut buffer = Vec::with_capacity(RECV_BUFFER);
    loop {
        if !receive(socket, &mut buffer)? {
            return Err(KernelError::Netlink {
                errno: ENOBUFS,
                context: context.to_owned(),
            });
        }
        if let Some(value) = decode(&buffer)? {
            return Ok(value);
        }
    }
}

/// Current nftables ruleset generation id (`NFT_MSG_GETGEN`).
///
/// # Errors
/// `Netlink` on socket failure or a kernel error reply; `OutputParse` on a malformed reply.
pub fn genid() -> Result<u32, KernelError> {
    let socket = open(SOCKET_BUFFER, RECV_TIMEOUT)?;
    let request = wire::request(
        wire::NFT_MSG_GETGEN,
        wire::NLM_F_REQUEST,
        SEQ,
        wire::NFPROTO_UNSPEC,
        &[],
    )?;
    send(&socket, &request)?;
    answer(&socket, "getgen", |datagram| {
        Ok(match wire::genid_reply(datagram, SEQ)? {
            Some(Ok(id)) => Some(Ok(id)),
            Some(Err(errno)) => Some(Err(KernelError::Netlink {
                errno,
                context: "getgen".into(),
            })),
            None => None,
        })
    })?
}

fn set_count_on(
    socket: &Socket,
    seq: u32,
    table: &str,
    set: &str,
) -> Result<Option<u32>, KernelError> {
    let table_name = wire::cstr(table);
    let set_name = wire::cstr(set);
    let request = wire::request(
        wire::NFT_MSG_GETSET,
        wire::NLM_F_REQUEST,
        seq,
        wire::NFPROTO_INET,
        &[
            (wire::NFTA_SET_TABLE, &table_name),
            (wire::NFTA_SET_NAME, &set_name),
        ],
    )?;
    send(socket, &request)?;
    let reply = answer(socket, "getset", |datagram| {
        wire::set_count_reply(datagram, seq)
    })?;
    match reply {
        Ok(count) => Ok(count),
        Err(wire::ENOENT) => Err(KernelError::SetMissing {
            table: table.to_owned(),
            set: set.to_owned(),
        }),
        Err(errno) => Err(KernelError::Netlink {
            errno,
            context: format!("getset {table} {set}"),
        }),
    }
}

/// Element count the kernel reports for set `inet <table> <set>` (`NFTA_SET_COUNT`); `None`
/// when the kernel does not report one. For interval sets (rbtree) kernel 7.3 reports the
/// number of kernel elements (starts plus interval ends) divided by two, rounded down.
///
/// # Errors
/// `SetMissing`, `Netlink`, `OutputParse`.
pub fn set_count(table: &str, set: &str) -> Result<Option<u32>, KernelError> {
    let socket = open(SOCKET_BUFFER, RECV_TIMEOUT)?;
    set_count_on(&socket, SEQ, table, set)
}

/// `set_count` for several sets of the owned table over one socket, keyed by name.
///
/// # Errors
/// As `set_count`, for the first failing set (a missing set is `SetMissing`).
pub fn owned_set_counts(names: &[SetName]) -> Result<BTreeMap<SetName, Option<u32>>, KernelError> {
    let socket = open(SOCKET_BUFFER, RECV_TIMEOUT)?;
    let mut counts = BTreeMap::new();
    for (index, set) in names.iter().enumerate() {
        let seq = u32::try_from(index).map_or(u32::MAX, |index| index.saturating_add(SEQ));
        counts.insert(
            *set,
            set_count_on(&socket, seq, OWNED_TABLE_NAME, set.as_str())?,
        );
    }
    Ok(counts)
}

enum Attempt {
    Complete {
        elements: Vec<wire::RawElement>,
        invalid: Option<String>,
        interrupted: bool,
    },
    Overrun,
}

fn dump_once(
    table: &str,
    set: &str,
    width: usize,
    buffer_size: usize,
) -> Result<Attempt, KernelError> {
    let socket = open(buffer_size, RECV_TIMEOUT)?;
    let table_name = wire::cstr(table);
    let set_name = wire::cstr(set);
    let request = wire::request(
        wire::NFT_MSG_GETSETELEM,
        wire::NLM_F_REQUEST | wire::NLM_F_DUMP,
        SEQ,
        wire::NFPROTO_INET,
        &[
            (wire::NFTA_SET_ELEM_LIST_TABLE, &table_name),
            (wire::NFTA_SET_ELEM_LIST_SET, &set_name),
        ],
    )?;
    send(&socket, &request)?;
    let mut state = DumpState::new(width, SEQ);
    let mut buffer = Vec::with_capacity(RECV_BUFFER);
    while !state.done {
        if !receive(&socket, &mut buffer)? {
            return Ok(Attempt::Overrun);
        }
        match state.feed(&buffer)? {
            Ok(()) => {}
            Err(wire::ENOENT) => {
                return Err(KernelError::SetMissing {
                    table: table.to_owned(),
                    set: set.to_owned(),
                });
            }
            Err(errno) => {
                return Err(KernelError::Netlink {
                    errno,
                    context: format!("dump of {table} {set}"),
                });
            }
        }
    }
    Ok(Attempt::Complete {
        elements: state.elements,
        invalid: state.invalid,
        interrupted: state.interrupted,
    })
}

fn invalid_set(set: &str, detail: String, interrupted: bool) -> KernelError {
    KernelError::SetInvalid {
        set: set.to_owned(),
        detail,
        interrupted,
    }
}

/// The elements of a set without intervals, each as an interval of one address.
fn single_addresses(elements: &[wire::RawElement]) -> Result<Vec<Interval>, String> {
    let single = |element: &wire::RawElement| {
        if element.interval_end || element.key_end.is_some() {
            return Err(format!("an interval at {:#x}", element.key));
        }
        Ok(Interval {
            first: element.key,
            last: element.key,
        })
    };
    let mut found: Vec<Interval> = elements.iter().map(single).collect::<Result<_, _>>()?;
    found.sort_unstable();
    Ok(found)
}

fn dump_intervals(
    table: &str,
    set: &str,
    width: usize,
    decode: impl Fn(&[wire::RawElement]) -> Result<Vec<Interval>, String>,
) -> Result<(Vec<Interval>, bool), KernelError> {
    let mut buffer_size = SOCKET_BUFFER;
    for _ in 0..BUFFER_ATTEMPTS {
        match dump_once(table, set, width, buffer_size)? {
            Attempt::Complete {
                elements,
                invalid,
                interrupted,
            } => {
                let intervals = match invalid {
                    Some(detail) => Err(detail),
                    None => decode(&elements),
                };
                return intervals
                    .map(|intervals| (intervals, interrupted))
                    .map_err(|detail| invalid_set(set, detail, interrupted));
            }
            Attempt::Overrun => buffer_size = buffer_size.saturating_mul(2),
        }
    }
    Err(KernelError::Netlink {
        errno: ENOBUFS,
        context: format!(
            "dump of {table} {set} overran the receive buffer {BUFFER_ATTEMPTS} times"
        ),
    })
}

/// Ranges of an `ipv4_addr` interval set in table `inet <table>`.
///
/// # Errors
/// `SetMissing`, `Netlink`, `OutputParse` (a reply that cannot be decoded), `SetInvalid` (the
/// elements decode but are not those of a plain interval set, e.g. a catch-all element).
pub fn dump_set4(table: &str, set: &str) -> Result<SetDump4, KernelError> {
    dump4(table, set, |elements| {
        reconstruct(elements, u128::from(u32::MAX))
    })
}

/// Addresses of an `ipv4_addr` set without intervals in table `inet <table>`, each as a range
/// of one address.
///
/// # Errors
/// As `dump_set4`; an element that is part of an interval is `SetInvalid`.
pub fn dump_addrs4(table: &str, set: &str) -> Result<SetDump4, KernelError> {
    dump4(table, set, single_addresses)
}

fn dump4(
    table: &str,
    set: &str,
    decode: impl Fn(&[wire::RawElement]) -> Result<Vec<Interval>, String>,
) -> Result<SetDump4, KernelError> {
    let (intervals, interrupted) = dump_intervals(table, set, 4, decode)?;
    let ranges = intervals
        .into_iter()
        .map(
            |interval| match (u32::try_from(interval.first), u32::try_from(interval.last)) {
                (Ok(first), Ok(last)) => Range4::new(first, last)
                    .ok_or_else(|| invalid_set(set, "empty range".to_owned(), interrupted)),
                _ => Err(invalid_set(
                    set,
                    "IPv4 key out of range".to_owned(),
                    interrupted,
                )),
            },
        )
        .collect::<Result<_, _>>()?;
    Ok(SetDump4 {
        ranges,
        interrupted,
    })
}

/// Ranges of an `ipv6_addr` interval set in table `inet <table>`.
///
/// # Errors
/// As `dump_set4`.
pub fn dump_set6(table: &str, set: &str) -> Result<SetDump6, KernelError> {
    let (intervals, interrupted) =
        dump_intervals(table, set, 16, |elements| reconstruct(elements, u128::MAX))?;
    let ranges = intervals
        .into_iter()
        .map(|interval| {
            Range6::new(interval.first, interval.last)
                .ok_or_else(|| invalid_set(set, "empty range".to_owned(), interrupted))
        })
        .collect::<Result<_, _>>()?;
    Ok(SetDump6 {
        ranges,
        interrupted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receive_without_reply_times_out() {
        let socket = open(SOCKET_BUFFER, Duration::from_millis(200)).unwrap();
        let started = std::time::Instant::now();
        let mut buffer = Vec::with_capacity(RECV_BUFFER);
        let error = receive(&socket, &mut buffer).unwrap_err();
        assert_eq!(
            error,
            KernelError::Netlink {
                errno: EAGAIN,
                context: "recv (no reply in time)".into()
            }
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
