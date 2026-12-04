//! Contract: the live, authenticated SSH sessions of this host, read from a proc file system.
//! Inputs: the proc directory (`/proc`): `<pid>/environ` of every process and the TCP socket
//! tables `net/tcp` and `net/tcp6` of the current network namespace.
//! Outputs: `SshSession`s, sorted and without duplicates.
//! Invariants: a session is an `SSH_CONNECTION` (`client_ip client_port server_ip server_port`,
//! which sshd sets for the processes of a session it authenticated) whose four values are an
//! ESTABLISHED TCP connection of this namespace. So a connection that never logged in (a
//! scanner holding the port open) is not a session, and neither is the stale variable of a
//! process that outlived its session (a terminal multiplexer, a daemon) or of another network
//! namespace. IPv4-mapped IPv6 addresses are IPv4; an IPv6 zone (`%eth0`) is ignored.
//! Whatever cannot be read or parsed is skipped: a process that exits meanwhile, another
//! user's environment, a missing table, a sandbox that hides other processes (the result is
//! then empty). This is a best-effort view for a safety check, not an access decision.
//! `fixture` writes a proc directory holding given sessions, for the tests of this crate and
//! of the crates that depend on it.
//! Must not: write anything, run a program, follow symlinks out of the proc directory it was
//! given, or report a peer that is not an authenticated session.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

/// The variable sshd sets in the environment of an authenticated session.
pub const SSH_CONNECTION: &str = "SSH_CONNECTION";
/// `TCP_ESTABLISHED` as the socket tables print it.
const ESTABLISHED: &str = "01";

/// One authenticated SSH session with an established connection.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct SshSession {
    pub client: IpAddr,
    pub client_port: u16,
    pub server: IpAddr,
    pub server_port: u16,
}

/// `(local address, local port, remote address, remote port)`.
type Connection = (IpAddr, u16, IpAddr, u16);

/// An IPv4 address as the tables print it: the hexadecimal of the network-order word read as
/// a native integer.
fn table_v4(hex: &str) -> Option<Ipv4Addr> {
    (hex.len() == 8)
        .then(|| u32::from_str_radix(hex, 16).ok())
        .flatten()
        .map(|word| Ipv4Addr::from(word.to_ne_bytes()))
}

/// An IPv6 address as the tables print it: four such words.
fn table_v6(hex: &str) -> Option<Ipv6Addr> {
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0_u8; 16];
    for (index, chunk) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = u32::from_str_radix(hex.get(index * 8..index * 8 + 8)?, 16).ok()?;
        *chunk = word.to_ne_bytes();
    }
    Some(Ipv6Addr::from(bytes))
}

/// `ADDRESS:PORT` of a socket table.
fn endpoint(text: &str) -> Option<(IpAddr, u16)> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let address = match address.len() {
        8 => IpAddr::V4(table_v4(address)?),
        _ => IpAddr::V6(table_v6(address)?).to_canonical(),
    };
    Some((address, port))
}

/// The established connections of one socket table (`net/tcp` or `net/tcp6`).
fn established(table: &str) -> impl Iterator<Item = Connection> + '_ {
    table.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace().skip(1);
        let local = endpoint(fields.next()?)?;
        let remote = endpoint(fields.next()?)?;
        (fields.next()? == ESTABLISHED).then_some((local.0, local.1, remote.0, remote.1))
    })
}

/// An address of `SSH_CONNECTION`: an IP literal, an IPv6 one possibly with a zone.
fn session_address(text: &str) -> Option<IpAddr> {
    let literal = text.split_once('%').map_or(text, |(address, _)| address);
    literal.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// The value of `SSH_CONNECTION`: `client_ip client_port server_ip server_port`.
#[must_use]
pub fn parse_ssh_connection(value: &str) -> Option<SshSession> {
    let mut fields = value.split_ascii_whitespace();
    let session = SshSession {
        client: session_address(fields.next()?)?,
        client_port: fields.next()?.parse().ok()?,
        server: session_address(fields.next()?)?,
        server_port: fields.next()?.parse().ok()?,
    };
    fields.next().is_none().then_some(session)
}

/// The `SSH_CONNECTION` of one process environment (`NAME=value` entries separated by NUL).
fn environ_session(environ: &[u8]) -> Option<SshSession> {
    let prefix = format!("{SSH_CONNECTION}=");
    environ
        .split(|byte| *byte == 0)
        .find_map(|entry| entry.strip_prefix(prefix.as_bytes()))
        .and_then(|value| std::str::from_utf8(value).ok())
        .and_then(parse_ssh_connection)
}

/// The live SSH sessions `proc_dir` shows (see the module contract).
#[must_use]
pub fn live_ssh_sessions(proc_dir: &Path) -> Vec<SshSession> {
    let mut connections: BTreeSet<Connection> = BTreeSet::new();
    for table in ["net/tcp", "net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(proc_dir.join(table)) {
            connections.extend(established(&text));
        }
    }
    if connections.is_empty() {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(proc_dir) else {
        return Vec::new();
    };
    let sessions: BTreeSet<SshSession> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|entry| std::fs::read(entry.path().join("environ")).ok())
        .filter_map(|environ| environ_session(&environ))
        .filter(|s| connections.contains(&(s.server, s.server_port, s.client, s.client_port)))
        .collect();
    sessions.into_iter().collect()
}

/// Test support: a proc directory holding what `live_ssh_sessions` reads.
pub mod fixture {
    use std::net::IpAddr;
    use std::path::Path;

    use super::SshSession;

    fn table_address(address: IpAddr) -> String {
        let word = |bytes: &[u8; 4]| format!("{:08X}", u32::from_ne_bytes(*bytes));
        match address {
            IpAddr::V4(v4) => word(&v4.octets()),
            IpAddr::V6(v6) => v6.octets().as_chunks::<4>().0.iter().map(word).collect(),
        }
    }

    /// One line of `net/tcp` or `net/tcp6` for the connection of `session` in `state`
    /// (`01` = established).
    #[must_use]
    pub fn table_line(session: &SshSession, state: &str) -> String {
        format!(
            "   1: {}:{:04X} {}:{:04X} {state} 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n",
            table_address(session.server),
            session.server_port,
            table_address(session.client),
            session.client_port,
        )
    }

    /// `SSH_CONNECTION=...` as sshd writes it for `session`.
    #[must_use]
    pub fn variable(session: &SshSession) -> String {
        format!(
            "SSH_CONNECTION={} {} {} {}",
            session.client, session.client_port, session.server, session.server_port
        )
    }

    /// Write `<proc_dir>/<pid>/environ` holding `entries`.
    ///
    /// # Errors
    /// The I/O error of the directory or the file.
    pub fn write_environ(proc_dir: &Path, pid: u32, entries: &[&str]) -> std::io::Result<()> {
        let dir = proc_dir.join(pid.to_string());
        std::fs::create_dir_all(&dir)?;
        let mut bytes = Vec::new();
        for entry in entries {
            bytes.extend_from_slice(entry.as_bytes());
            bytes.push(0);
        }
        std::fs::write(dir.join("environ"), bytes)
    }

    /// Write a proc directory in which every one of `sessions` is live: a process holding its
    /// `SSH_CONNECTION` and an established connection in the matching socket table.
    ///
    /// # Errors
    /// The I/O error of a directory or a file.
    pub fn write_live(proc_dir: &Path, sessions: &[SshSession]) -> std::io::Result<()> {
        std::fs::create_dir_all(proc_dir.join("net"))?;
        let mut tables = [
            String::from("  sl  header\n"),
            String::from("  sl  header\n"),
        ];
        for (index, session) in sessions.iter().enumerate() {
            let table = usize::from(session.server.is_ipv6());
            tables[table].push_str(&table_line(session, "01"));
            let pid = 1000 + u32::try_from(index).unwrap_or(0);
            write_environ(proc_dir, pid, &["HOME=/root", &variable(session)])?;
        }
        std::fs::write(proc_dir.join("net/tcp"), &tables[0])?;
        std::fs::write(proc_dir.join("net/tcp6"), &tables[1])
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::path::PathBuf;

    use super::fixture::{table_line, variable, write_environ, write_live};
    use super::{SshSession, established, live_ssh_sessions, parse_ssh_connection};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn session(client: &str, client_port: u16, server: &str, server_port: u16) -> SshSession {
        SshSession {
            client: ip(client),
            client_port,
            server: ip(server),
            server_port,
        }
    }

    fn proc_dir(test: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("geoblock-sessions-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("net")).unwrap();
        dir
    }

    #[test]
    fn ssh_connection_is_four_fields() {
        assert_eq!(
            parse_ssh_connection("203.0.113.5 54321 198.51.100.1 22"),
            Some(session("203.0.113.5", 54321, "198.51.100.1", 22))
        );
        // A zone is dropped, a mapped address is IPv4.
        assert_eq!(
            parse_ssh_connection("fe80::1%eth0 40000 fe80::2%eth0 2222"),
            Some(session("fe80::1", 40000, "fe80::2", 2222))
        );
        assert_eq!(
            parse_ssh_connection("::ffff:203.0.113.5 1 ::ffff:198.51.100.1 22"),
            Some(session("203.0.113.5", 1, "198.51.100.1", 22))
        );
        for bad in [
            "",
            "203.0.113.5 54321 198.51.100.1",
            "203.0.113.5 54321 198.51.100.1 22 extra",
            "host.example 54321 198.51.100.1 22",
            "203.0.113.5 70000 198.51.100.1 22",
            "203.0.113.5 -1 198.51.100.1 22",
        ] {
            assert_eq!(parse_ssh_connection(bad), None, "{bad:?}");
        }
    }

    /// The tables' own spelling on a little-endian machine, as the kernel prints it.
    #[cfg(target_endian = "little")]
    #[test]
    fn socket_tables_parse_as_the_kernel_prints_them() {
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
                   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0\n   \
                   1: 016433C6:0016 057100CB:D431 01 00000000:00000000 02:000A0000 00000000     0        0 2 4 0000000000000000 20 4 30 10 -1\n   \
                   2: 016433C6:0016 067100CB:D432 08 00000000:00000000 00:00000000 00000000     0        0 3 1 0000000000000000 20 4 30 10 -1\n";
        assert_eq!(
            established(tcp).collect::<Vec<_>>(),
            [(ip("198.51.100.1"), 22, ip("203.0.113.5"), 54321)]
        );
        let tcp6 = "  sl  local_address                         remote_address                        st\n   \
                    0: B80D0120000000000000000001000000:0016 B80D0120000000000000000002000000:C000 01 0\n   \
                    1: 0000000000000000FFFF0000016433C6:0016 0000000000000000FFFF0000057100CB:D431 01 0\n";
        assert_eq!(
            established(tcp6).collect::<Vec<_>>(),
            [
                (ip("2001:db8::1"), 22, ip("2001:db8::2"), 49152),
                (ip("198.51.100.1"), 22, ip("203.0.113.5"), 54321),
            ]
        );
        assert_eq!(established("garbage\n  1: zz:1 yy:2 01\n").count(), 0);
    }

    #[test]
    fn a_session_needs_its_variable_and_its_established_connection() {
        let dir = proc_dir("live");
        let admin = session("203.0.113.5", 54321, "198.51.100.1", 22);
        let six = session("2001:db8::2", 49152, "2001:db8::1", 2222);
        let scanner = session("192.0.2.77", 40001, "198.51.100.1", 22);
        let stale = session("192.0.2.88", 40002, "198.51.100.1", 22);
        let closing = session("192.0.2.99", 40003, "198.51.100.1", 22);
        let tcp = [
            table_line(&admin, "01"),
            // Connected, never logged in: no process carries its SSH_CONNECTION.
            table_line(&scanner, "01"),
            // Logged in once, the connection is being closed.
            table_line(&closing, "08"),
        ]
        .concat();
        std::fs::write(dir.join("net/tcp"), tcp).unwrap();
        std::fs::write(dir.join("net/tcp6"), table_line(&six, "01")).unwrap();
        // The session's shell and a child of it carry the same variable: one session.
        write_environ(&dir, 100, &["HOME=/root", &variable(&admin), "TERM=xterm"]).unwrap();
        write_environ(&dir, 101, &[&variable(&admin)]).unwrap();
        write_environ(&dir, 102, &[&variable(&six)]).unwrap();
        // A process that outlived its session: the variable without a connection.
        write_environ(&dir, 103, &[&variable(&stale)]).unwrap();
        write_environ(&dir, 104, &[&variable(&closing)]).unwrap();
        write_environ(&dir, 105, &["SSH_CONNECTION=not a connection"]).unwrap();
        write_environ(
            &dir,
            106,
            &["XSSH_CONNECTION=192.0.2.77 40001 198.51.100.1 22"],
        )
        .unwrap();
        // Not a process directory.
        std::fs::create_dir_all(dir.join("self")).unwrap();
        std::fs::write(dir.join("self/environ"), variable(&scanner)).unwrap();
        std::fs::create_dir_all(dir.join("107")).unwrap();

        assert_eq!(live_ssh_sessions(&dir), [admin, six]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nothing_readable_is_no_session() {
        let dir = proc_dir("empty");
        assert!(live_ssh_sessions(&dir).is_empty());
        assert!(live_ssh_sessions(&dir.join("absent")).is_empty());
        // The variable alone (another network namespace, a sandbox without the tables).
        let admin = session("203.0.113.5", 54321, "198.51.100.1", 22);
        write_environ(&dir, 100, &[&variable(&admin)]).unwrap();
        assert!(live_ssh_sessions(&dir).is_empty());
        // The fixture writer produces exactly what is read back.
        write_live(&dir, &[admin]).unwrap();
        assert_eq!(live_ssh_sessions(&dir), [admin]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
