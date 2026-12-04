//! Contract: the nflog listener: one `NETLINK_NETFILTER` socket bound to one log group, from
//! which the packets of `log group N` rules are read, and the interface-name lookup for them.
//! Inputs: the group number, `Batching`, the wanted socket receive buffer, the idle wait.
//! Outputs: `Listener::receive` yields one datagram (decode it with `wire::packets`), `Overrun`
//! when the kernel reports that it dropped messages because the socket buffer was full
//! (`ENOBUFS`; netlink delivery to user space is not reliable), or `Idle` when nothing arrived
//! within the idle wait; `InterfaceNames::name` maps an interface index to its name.
//! Invariants: the only request ever sent is the configuration of the group (bind, copy range,
//! batching, sequence numbers), acknowledged before `open` returns; the receive buffer is set
//! with `SO_RCVBUFFORCE` and, where that is refused, `SO_RCVBUF` (the size in effect is
//! reported); a datagram larger than the read buffer is an error, never silently cut;
//! `ENOBUFS` is never suppressed (`NETLINK_NO_ENOBUFS` stays off), so losses stay visible;
//! closing the socket unbinds the group.
//! Must not: touch nftables objects; use `unsafe`.

pub mod wire;

use std::collections::HashMap;
use std::time::{Duration, Instant};

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_NETFILTER};

use crate::error::KernelError;
pub use wire::{Batching, Packet};

const MSG_TRUNC: i32 = 0x20;
const ENOBUFS: i32 = 105;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;
const SEQ: u32 = 1;
/// Longest wait for the kernel's answer to the configuration request.
const CONFIG_TIMEOUT: Duration = Duration::from_secs(10);
/// Read buffer slack above the kernel's batch buffer.
const READ_SLACK: usize = 4096;
/// How long a resolved interface name is reused.
const NAME_TTL: Duration = Duration::from_secs(30);

/// What one `receive` call produced.
#[derive(Debug, PartialEq, Eq)]
pub enum Received<'a> {
    /// One datagram: a batch of packet messages.
    Datagram(&'a [u8]),
    /// The kernel dropped messages for this socket since the last read.
    Overrun,
    /// Nothing arrived within the idle wait.
    Idle,
}

/// An open, configured nflog listener.
#[derive(Debug)]
pub struct Listener {
    socket: Socket,
    buffer: Vec<u8>,
    receive_buffer: usize,
}

fn read_timeout(socket: &Socket, timeout: Duration) -> Result<(), KernelError> {
    socket2::SockRef::from(socket)
        .set_read_timeout(Some(timeout))
        .map_err(|error| KernelError::netlink("SO_RCVTIMEO", &error))
}

impl Listener {
    /// Binds `group` and configures it; afterwards `receive` waits at most `idle`.
    ///
    /// # Errors
    /// `Netlink` when the socket cannot be set up or the kernel refuses the configuration
    /// (`EPERM` without `CAP_NET_ADMIN` or when another socket holds the group, `ERANGE` for a
    /// batch buffer the kernel does not accept).
    pub fn open(
        group: u16,
        batching: &Batching,
        receive_buffer: usize,
        idle: Duration,
    ) -> Result<Listener, KernelError> {
        let mut socket = Socket::new(NETLINK_NETFILTER)
            .map_err(|error| KernelError::netlink("socket", &error))?;
        socket
            .bind_auto()
            .map_err(|error| KernelError::netlink("bind", &error))?;
        if rustix::net::sockopt::set_socket_recv_buffer_size_force(&socket, receive_buffer).is_err()
        {
            socket
                .set_rx_buf_sz(receive_buffer)
                .map_err(|error| KernelError::netlink("SO_RCVBUF", &error))?;
        }
        let receive_buffer = rustix::net::sockopt::socket_recv_buffer_size(&socket)
            .map_err(|error| KernelError::netlink("SO_RCVBUF", &error.into()))?;
        read_timeout(&socket, CONFIG_TIMEOUT)?;
        let request = wire::config_request(group, batching, SEQ);
        let sent = socket
            .send_to(&request, &SocketAddr::new(0, 0), 0)
            .map_err(|error| KernelError::netlink("send", &error))?;
        if sent != request.len() {
            return Err(KernelError::Netlink {
                errno: 0,
                context: "short send".into(),
            });
        }
        let capacity = usize::try_from(batching.buffer_bytes)
            .unwrap_or(usize::MAX)
            .saturating_add(READ_SLACK);
        let mut listener = Listener {
            socket,
            buffer: Vec::with_capacity(capacity),
            receive_buffer,
        };
        loop {
            match listener.receive()? {
                Received::Datagram(datagram) => match wire::acknowledgement(datagram, SEQ) {
                    Some(Ok(())) => break,
                    Some(Err(errno)) => {
                        return Err(KernelError::Netlink {
                            errno,
                            context: format!("nflog group {group} bind"),
                        });
                    }
                    // A packet of the freshly bound group can precede the acknowledgement.
                    None => {}
                },
                Received::Overrun => {}
                Received::Idle => {
                    return Err(KernelError::Netlink {
                        errno: EAGAIN,
                        context: format!("nflog group {group} bind (no reply in time)"),
                    });
                }
            }
        }
        read_timeout(&listener.socket, idle)?;
        Ok(listener)
    }

    /// The socket receive buffer size in effect, as the kernel reports it.
    #[must_use]
    pub fn receive_buffer(&self) -> usize {
        self.receive_buffer
    }

    /// Waits for the next datagram (see the module contract).
    ///
    /// # Errors
    /// `Netlink` for a socket failure or a datagram that does not fit the read buffer.
    pub fn receive(&mut self) -> Result<Received<'_>, KernelError> {
        loop {
            self.buffer.clear();
            match self.socket.recv(&mut self.buffer, MSG_TRUNC) {
                Ok(length) if length > self.buffer.capacity() => {
                    return Err(KernelError::Netlink {
                        errno: 0,
                        context: format!("nflog datagram of {length} bytes truncated"),
                    });
                }
                Ok(_) => return Ok(Received::Datagram(&self.buffer)),
                Err(error) => match error.raw_os_error() {
                    Some(EINTR) => {}
                    Some(ENOBUFS) => return Ok(Received::Overrun),
                    Some(EAGAIN) => return Ok(Received::Idle),
                    _ => return Err(KernelError::netlink("recv", &error)),
                },
            }
        }
    }
}

/// Interface names by index, resolved through the kernel and reused for a short time.
#[derive(Debug)]
pub struct InterfaceNames {
    socket: Option<socket2::Socket>,
    names: HashMap<u32, String>,
    resolved_at: Instant,
}

impl Default for InterfaceNames {
    fn default() -> Self {
        Self::new()
    }
}

impl InterfaceNames {
    /// An empty cache. Without a socket for the lookups every name is unknown.
    #[must_use]
    pub fn new() -> InterfaceNames {
        InterfaceNames {
            socket: socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).ok(),
            names: HashMap::new(),
            resolved_at: Instant::now(),
        }
    }

    /// The name of interface `index`; empty when the kernel does not know it (any more).
    pub fn name(&mut self, index: u32) -> &str {
        if self.resolved_at.elapsed() > NAME_TTL {
            self.names.clear();
            self.resolved_at = Instant::now();
        }
        let socket = &self.socket;
        self.names.entry(index).or_insert_with(|| {
            socket
                .as_ref()
                .and_then(|socket| rustix::net::netdevice::index_to_name(socket, index).ok())
                .unwrap_or_default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::InterfaceNames;

    #[test]
    fn loopback_has_index_one_and_unknown_indexes_are_empty() {
        let mut names = InterfaceNames::new();
        assert_eq!(names.name(1), "lo");
        assert_eq!(names.name(1), "lo");
        assert_eq!(names.name(u32::MAX - 7), "");
    }
}
