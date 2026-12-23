//! Contract: effective SSH listener ports, ported from the oracle's `ssh.py`.
//! Inputs: `sshd -T` output (pure parser), or `Programs` to run `sshd -T` (with
//! `-C` naming a connection, see `CONNECTION`).
//! Outputs: `ManagementPorts` (sorted, de-duplicated, never empty) from `port` and
//! `listenaddress` lines.
//! Invariants: same accept/reject decisions and messages as `parse_effective_ssh_ports`:
//! lines split like Python `str.splitlines`, fields like `str.split()`, keywords compared
//! after lower-casing, ports parsed like Python `int()` on ASCII text (sign, `_` separators)
//! and bounded to 1..=65535, listen hosts must be IP addresses (IPv6 may carry a `%scope`).
//! Must not: change sshd configuration.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use geoblock_core::compile::render::ManagementPorts;

use crate::error::KernelError;
use crate::exec;
use crate::programs::Programs;

/// Upper bound for one `sshd -T`.
pub const SSHD_TIMEOUT: Duration = Duration::from_secs(30);

fn invalid(detail: &str) -> KernelError {
    KernelError::SshConfig {
        detail: detail.to_owned(),
    }
}

/// Python `str.splitlines()` line boundaries.
fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r'
            | '\x0b'
            | '\x0c'
            | '\x1c'
            | '\x1d'
            | '\x1e'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// Python `str.isspace()`: Unicode White_Space plus the information separators.
fn is_python_space(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\x1c'..='\x1f')
}

fn python_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        if !is_line_break(c) {
            continue;
        }
        lines.push(&text[start..index]);
        let mut next = index + c.len_utf8();
        if c == '\r'
            && chars
                .peek()
                .is_some_and(|(_, following)| *following == '\n')
        {
            chars.next();
            next += 1;
        }
        start = next;
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Python `int(text)` for ASCII decimal text; `None` where Python raises.
fn python_int(text: &str) -> Option<i128> {
    let trimmed = text.trim_matches(is_python_space);
    let (negative, digits) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    let bytes = digits.as_bytes();
    if bytes.is_empty() || bytes[0] == b'_' || bytes[bytes.len() - 1] == b'_' {
        return None;
    }
    let mut value: i128 = 0;
    let mut previous_underscore = false;
    for byte in bytes {
        match byte {
            b'_' if previous_underscore => return None,
            b'_' => previous_underscore = true,
            b'0'..=b'9' => {
                previous_underscore = false;
                value = value
                    .checked_mul(10)?
                    .checked_add(i128::from(byte - b'0'))?;
            }
            _ => return None,
        }
    }
    Some(if negative { -value } else { value })
}

fn port(value: &str) -> Result<u16, KernelError> {
    python_int(value)
        .filter(|port| (1..=65535).contains(port))
        .and_then(|port| u16::try_from(port).ok())
        .ok_or_else(|| invalid("effective sshd port is invalid"))
}

/// Python `ipaddress.ip_address(host)` acceptance.
fn is_ip_address(host: &str) -> bool {
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    match host.split_once('%') {
        None => host.parse::<Ipv6Addr>().is_ok(),
        Some((address, scope)) => {
            !scope.is_empty() && !scope.contains('%') && address.parse::<Ipv6Addr>().is_ok()
        }
    }
}

fn listen_address_port(value: &str) -> Result<u16, KernelError> {
    let malformed = || invalid("effective sshd listenaddress is malformed");
    let (host, port_text) = if value.starts_with('[') {
        let closing = value
            .find(']')
            .filter(|closing| *closing >= 1)
            .ok_or_else(malformed)?;
        if value.get(closing + 1..closing + 2) != Some(":") {
            return Err(malformed());
        }
        (&value[1..closing], &value[closing + 2..])
    } else {
        if value.matches(':').count() != 1 {
            return Err(malformed());
        }
        value.rsplit_once(':').ok_or_else(malformed)?
    };
    if host.is_empty() || port_text.is_empty() {
        return Err(malformed());
    }
    if !is_ip_address(host) {
        return Err(invalid("effective sshd listenaddress is invalid"));
    }
    port(port_text)
}

/// Every TCP port `sshd -T` reports, including `listenaddress` forms, sorted.
///
/// # Errors
/// `SshConfig` with the oracle's message for malformed output or when no port is found.
pub fn parse_effective_ssh_ports(text: &str) -> Result<ManagementPorts, KernelError> {
    let mut ports = Vec::new();
    for line in python_lines(text) {
        let fields: Vec<&str> = line
            .split(is_python_space)
            .filter(|field| !field.is_empty())
            .collect();
        let Some(first) = fields.first() else {
            continue;
        };
        match first.to_lowercase().as_str() {
            "port" => {
                let [_, value] = fields.as_slice() else {
                    return Err(invalid("effective sshd port output is malformed"));
                };
                ports.push(port(value)?);
            }
            "listenaddress" => {
                let [_, value] = fields.as_slice() else {
                    return Err(invalid("effective sshd listenaddress output is malformed"));
                };
                ports.push(listen_address_port(value)?);
            }
            _ => {}
        }
    }
    ManagementPorts::new(&ports)
        .ok_or_else(|| invalid("effective sshd configuration has no TCP port"))
}

/// The connection `sshd -T` is told to judge `Match` blocks for. Without it OpenSSH refuses a
/// configuration with `Match LocalPort`; `Port` and `ListenAddress` cannot stand in a `Match`
/// block, so the ports are the same for every connection.
const CONNECTION: &str = "user=root,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22";

/// Runs `sshd -T` and parses its ports.
///
/// # Errors
/// `ProgramMissing`/`Timeout`/`Io` from running sshd; `SshConfig` when it exits non-zero or its
/// output is malformed.
pub fn effective_ports(programs: &Programs) -> Result<ManagementPorts, KernelError> {
    let output = exec::run(
        &programs.sshd,
        &["-T", "-C", CONNECTION],
        None,
        SSHD_TIMEOUT,
    )?;
    if !output.success() {
        let source = if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        };
        let detail = String::from_utf8_lossy(source).trim().to_owned();
        let detail = if detail.is_empty() {
            "unknown error".to_owned()
        } else {
            detail
        };
        return Err(KernelError::SshConfig {
            detail: format!("effective SSH configuration could not be read: {detail}"),
        });
    }
    parse_effective_ssh_ports(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Vector {
        input: String,
        ports: Option<Vec<u16>>,
        error: Option<String>,
    }

    #[test]
    fn oracle_vectors() {
        let vectors: Vec<Vector> =
            serde_json::from_str(include_str!("../tests/vectors/sshd.json")).unwrap();
        assert!(vectors.len() > 50);
        for vector in vectors {
            let got = parse_effective_ssh_ports(&vector.input);
            match (&vector.ports, &vector.error, got) {
                (Some(want), None, Ok(ports)) => {
                    assert_eq!(ports.as_slice(), want, "{:?}", vector.input);
                }
                (None, Some(want), Err(KernelError::SshConfig { detail })) => {
                    assert_eq!(&detail, want, "{:?}", vector.input);
                }
                (_, _, got) => panic!(
                    "{:?}: oracle {:?}/{:?}, got {got:?}",
                    vector.input, vector.ports, vector.error
                ),
            }
        }
    }

    /// What OpenSSH 8.9 to 10.6 does with a `Match LocalPort` block: `sshd -T` fails unless
    /// `-C` describes a connection (`tests/install/boot-rescue.sh` asks real ones).
    #[test]
    fn a_match_on_the_local_port_does_not_hide_the_ports() {
        use std::os::unix::fs::PermissionsExt;
        let sshd =
            std::env::temp_dir().join(format!("geoblock-kernel-sshd-match-{}", std::process::id()));
        std::fs::write(
            &sshd,
            "#!/bin/sh\nfor a in \"$@\"; do case $a in *lport=*) echo 'port 22'; echo 'port 2222'; \
             exit 0;; esac; done\necho \"'Match LocalPort' in configuration but 'lport' not in \
             connection test specification.\" >&2\nexit 255\n",
        )
        .unwrap();
        std::fs::set_permissions(&sshd, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut programs = Programs::from_map(&std::collections::BTreeMap::new()).unwrap();
        programs.sshd = sshd.clone();
        let ports = effective_ports(&programs);
        std::fs::remove_file(&sshd).unwrap();
        assert_eq!(ports.unwrap().as_slice(), [22, 2222]);
    }

    #[test]
    fn missing_sshd_is_program_missing() {
        let mut programs = Programs::from_map(&std::collections::BTreeMap::new()).unwrap();
        programs.sshd = "/nonexistent/sshd".into();
        assert_eq!(
            effective_ports(&programs).unwrap_err().code(),
            Code::ProgramMissing
        );
    }
}
