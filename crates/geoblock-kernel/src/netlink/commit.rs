//! Contract: the one netlink write of this crate: sends a `TableBatch` and reads the kernel's
//! verdict on it.
//! Inputs: a `TableBatch`. Outputs: `Ok` when the transaction is committed, else a `Netlink`
//! error with the errno and the object of the table the kernel refused.
//! Invariants: the whole batch goes out in one `sendmsg`, which the kernel takes as one atomic
//! transaction: after an error it gave, the previous table is in place, unchanged. The kernel
//! works on the transaction inside that call and has queued every answer when it returns; the
//! first error is the cause (a failed commit is reported before the acknowledgement of the
//! last message). A lost or missing answer (`ENOBUFS`, nothing within `RECV_TIMEOUT`) is an
//! error too: the table is then the previous or the new one, never a mixture, and the caller's
//! next look at the kernel tells which. No timeout ends the call itself: a process waiting in it
//! cannot be stopped, `nft` was no different.
//! The send buffer is raised with `SO_SNDBUFFORCE`, and with `SO_SNDBUF` where that is refused
//! (a batch above the system's limit then fails with `EMSGSIZE`).
//! Must not: take bytes that are not a `TableBatch`.

use netlink_sys::Socket;

use super::batch::TableBatch;
use super::{ENOBUFS, RECV_BUFFER, RECV_TIMEOUT, SOCKET_BUFFER, open, receive, send, wire};
use crate::error::KernelError;

fn failed(errno: i32, about: &str) -> KernelError {
    KernelError::Netlink {
        errno,
        context: format!("replace of table inet geoblock ({about})"),
    }
}

fn raise_send_buffer(socket: &Socket, size: usize) -> Result<(), KernelError> {
    use rustix::net::sockopt::{set_socket_send_buffer_size, set_socket_send_buffer_size_force};
    if set_socket_send_buffer_size_force(socket, size).is_err() {
        set_socket_send_buffer_size(socket, size)
            .map_err(|error| KernelError::netlink("SO_SNDBUF", &error.into()))?;
    }
    Ok(())
}

/// Replaces the owned table by `batch` (see the module contract).
///
/// # Errors
/// `Netlink` for a refusal (`EPERM` without `CAP_NET_ADMIN`), a socket failure or a missing
/// answer; `OutputParse` for an answer that cannot be decoded.
pub(crate) fn commit(batch: TableBatch) -> Result<(), KernelError> {
    let TableBatch { bytes, objects } = batch;
    let socket = open(SOCKET_BUFFER, RECV_TIMEOUT)?;
    // An error carries the header of the refused message only, not the message (up to 64 KiB).
    socket
        .set_cap_ack(true)
        .map_err(|error| KernelError::netlink("NETLINK_CAP_ACK", &error))?;
    raise_send_buffer(&socket, bytes.len())?;
    send(&socket, &bytes)?;
    drop(bytes);
    let mut buffer = Vec::with_capacity(RECV_BUFFER);
    loop {
        if !receive(&socket, &mut buffer)? {
            return Err(failed(ENOBUFS, "the kernel's answer was lost"));
        }
        if let Some(outcome) = outcome(&buffer, &objects)? {
            return outcome;
        }
    }
}

/// The verdict in one datagram: the first error, or the acknowledgement of the last message
/// before the end of the batch; `None` when it holds neither.
fn outcome(
    datagram: &[u8],
    objects: &[String],
) -> Result<Option<Result<(), KernelError>>, KernelError> {
    let last = objects.len().saturating_sub(2);
    for message in wire::messages(datagram)? {
        if message.kind != wire::NLMSG_ERROR {
            continue;
        }
        let errno = wire::payload_errno(message.payload)?;
        let index = usize::try_from(message.seq).unwrap_or(usize::MAX);
        if errno != 0 {
            let object = objects.get(index).map_or("?", String::as_str);
            return Ok(Some(Err(failed(errno, object))));
        }
        if index == last {
            return Ok(Some(Ok(())));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(seq: u32, errno: i32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&36_u32.to_ne_bytes());
        bytes.extend_from_slice(&wire::NLMSG_ERROR.to_ne_bytes());
        bytes.extend_from_slice(&[0; 2]);
        bytes.extend_from_slice(&seq.to_ne_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(&(-errno).to_ne_bytes());
        bytes.extend_from_slice(&[0; 16]);
        bytes
    }

    #[test]
    fn the_first_error_names_its_object_and_only_the_last_acknowledgement_is_success() {
        let objects = ["the transaction", "the table", "chain input", "end"].map(str::to_owned);
        let judge = |datagram: &[u8]| outcome(datagram, &objects).unwrap();
        assert_eq!(judge(&answer(2, 0)), Some(Ok(())));
        assert_eq!(judge(&answer(1, 0)), None);
        let refused = judge(&[answer(2, 7), answer(1, 22)].concat()).unwrap();
        assert_eq!(
            refused.unwrap_err().to_string(),
            "netlink replace of table inet geoblock (chain input) failed: errno 7 \
             (Argument list too long)"
        );
        // A failed commit: an error for the transaction, then the acknowledgement all the same.
        let failed = judge(&[answer(0, 12), answer(2, 0)].concat()).unwrap();
        assert!(failed.unwrap_err().to_string().contains("the transaction"));
        assert!(outcome(&answer(2, 0)[..18], &objects).is_err());
    }
}
