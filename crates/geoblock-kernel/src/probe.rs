//! Contract: a single TCP reachability probe, optionally from a chosen source address.
//! Inputs: optional source address, target socket address, timeout, optional banner prefix.
//! Outputs: `ProbeResult` (connected, first banner line, whether it matched, error, elapsed).
//! Invariants: never fails (errors are reported in the result); the whole probe (connect and
//! banner read) is bounded by `timeout`; the banner is read only when a prefix is expected;
//! without a prefix `matched` equals `connected`.
//! Must not: send any bytes to the target.

use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::Serialize;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Longest banner read, in bytes.
const BANNER_LIMIT: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProbeResult {
    pub connected: bool,
    pub banner: Option<String>,
    pub matched: bool,
    pub error: Option<String>,
    pub elapsed_ms: u64,
}

fn connect(
    source: Option<IpAddr>,
    target: SocketAddr,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let socket = Socket::new(
        Domain::for_address(target),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if let Some(source) = source {
        socket.bind(&SockAddr::from(SocketAddr::new(source, 0)))?;
    }
    socket.connect_timeout(&SockAddr::from(target), timeout)?;
    Ok(socket.into())
}

/// Reads up to the first newline (or `BANNER_LIMIT` bytes) before `deadline`.
fn read_banner(stream: &mut TcpStream, deadline: Instant) -> std::io::Result<String> {
    let mut banner = Vec::new();
    let mut chunk = [0_u8; 128];
    while banner.len() < BANNER_LIMIT && !banner.contains(&b'\n') {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "banner read timed out",
            ));
        }
        stream.set_read_timeout(Some(remaining))?;
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        banner.extend_from_slice(&chunk[..read]);
    }
    let line = banner
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    Ok(String::from_utf8_lossy(line)
        .trim_end_matches('\r')
        .to_owned())
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Connects to `target` (from `source` when given) and optionally checks the banner prefix.
#[must_use]
pub fn tcp_probe(
    source: Option<IpAddr>,
    target: SocketAddr,
    timeout: Duration,
    expect_prefix: Option<&str>,
) -> ProbeResult {
    let started = Instant::now();
    let deadline = started + timeout;
    let mut stream = match connect(source, target, timeout) {
        Ok(stream) => stream,
        Err(error) => {
            return ProbeResult {
                connected: false,
                banner: None,
                matched: false,
                error: Some(error.to_string()),
                elapsed_ms: elapsed_ms(started),
            };
        }
    };
    let Some(prefix) = expect_prefix else {
        return ProbeResult {
            connected: true,
            banner: None,
            matched: true,
            error: None,
            elapsed_ms: elapsed_ms(started),
        };
    };
    match read_banner(&mut stream, deadline) {
        Ok(banner) => ProbeResult {
            connected: true,
            matched: banner.starts_with(prefix),
            banner: Some(banner),
            error: None,
            elapsed_ms: elapsed_ms(started),
        },
        Err(error) => ProbeResult {
            connected: true,
            banner: None,
            matched: false,
            error: Some(error.to_string()),
            elapsed_ms: elapsed_ms(started),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{Ipv4Addr, TcpListener};

    fn server(reply: &'static [u8]) -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ = stream.write_all(reply);
                std::thread::sleep(Duration::from_millis(300));
            }
        });
        address
    }

    #[test]
    fn banner_prefix_matches() {
        let target = server(b"SSH-2.0-OpenSSH_9.9\r\nrest");
        let result = tcp_probe(None, target, Duration::from_secs(5), Some("SSH-2.0-"));
        assert!(result.connected && result.matched, "{result:?}");
        assert_eq!(result.banner.as_deref(), Some("SSH-2.0-OpenSSH_9.9"));
    }

    #[test]
    fn wrong_banner_does_not_match() {
        let target = server(b"HTTP/1.1 400\r\n");
        let result = tcp_probe(
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            target,
            Duration::from_secs(5),
            Some("SSH-"),
        );
        assert!(result.connected);
        assert!(!result.matched);
    }

    #[test]
    fn silent_server_times_out_within_budget() {
        let target = server(b"");
        let result = tcp_probe(None, target, Duration::from_millis(150), Some("SSH-"));
        assert!(result.connected && !result.matched);
        assert!(result.error.is_some());
        assert!(result.elapsed_ms < 2000);
    }

    #[test]
    fn refused_connection_is_reported() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let target = listener.local_addr().unwrap();
        drop(listener);
        let result = tcp_probe(None, target, Duration::from_secs(2), None);
        assert!(!result.connected && !result.matched);
        assert!(result.error.is_some());
    }

    #[test]
    fn unbindable_source_is_an_error_not_a_panic() {
        let target = server(b"x\n");
        let source = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
        let result = tcp_probe(Some(source), target, Duration::from_secs(2), None);
        assert!(!result.connected);
        assert!(result.error.is_some());
    }
}
