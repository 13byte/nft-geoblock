//! Contract: one record of the packet logs `access.jsonl` and `drop.jsonl`: the reader
//! (`LogRecord`) and the writer (`write_record`).
//! Inputs: one JSON object (deserialize with `serde_json`), e.g.
//! `{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57",
//! "sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0",
//! "len":60,"ttl":50}`; for the writer the facts of a packet (`packet::PacketFacts`), the time
//! text, the verdict, the country token and the input interface name.
//! Outputs: `LogRecord`, borrowing from the text where no JSON escape forces a copy; one
//! record line appended to a byte buffer.
//! Invariants: `ts`, `verdict` (`ACCEPT` or `DROP`) and `cc` (a country code, `STATIC` or
//! `UNKNOWN`; records of the 3.0 log pipeline also `OTHER`) are required; every other key may be
//! absent (a packet without ports, a non-TCP packet without flags); keys this struct does not
//! name are ignored, so the record may grow; a value of the wrong type fails the whole record.
//! The writer emits the keys in the order above, omits what the packet does not carry (ports,
//! flags when none is set, an empty interface name), prints IPv6 addresses in full
//! (`2001:0db8:0000:...`), and every line it writes is read back by `LogRecord` (tested against
//! the records of the 3.0 log pipeline, `tests/vectors/logrecords`).
//! Must not: interpret addresses or convert `ts`; allocate per record in the writer.

use std::borrow::Cow;
use std::io::Write as _;

use serde::Deserialize;

use crate::action::Verdict;
use crate::net::Addr;
use crate::packet::{PacketFacts, TCP_FLAG_WORDS};

/// One kernel log record.
#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
pub struct LogRecord<'a> {
    /// RFC 3339 local time with numeric offset, stamped when the record was written.
    #[serde(borrow)]
    pub ts: Cow<'a, str>,
    pub verdict: Verdict,
    #[serde(borrow)]
    pub cc: Cow<'a, str>,
    #[serde(borrow, default)]
    pub src: Option<Cow<'a, str>>,
    #[serde(default)]
    pub sport: Option<u16>,
    #[serde(borrow, default)]
    pub dst: Option<Cow<'a, str>>,
    #[serde(default)]
    pub dport: Option<u16>,
    #[serde(borrow, default)]
    pub proto: Option<Cow<'a, str>>,
    /// TCP flag words in kernel order (`CWR ECE URG ACK PSH RST SYN FIN`).
    #[serde(borrow, default)]
    pub flags: Vec<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub iface: Option<Cow<'a, str>>,
    #[serde(default)]
    pub len: Option<u32>,
    #[serde(default)]
    pub ttl: Option<u32>,
}

/// Log prefix of the rules that log an accepted packet (`log prefix ... group N`); the log
/// daemon takes the verdict of a record from it.
pub const NFLOG_PREFIX_ACCEPT: &str = "GEOBLOCK-ACCEPT";
/// Log prefix of the rules that log a dropped packet.
pub const NFLOG_PREFIX_DROP: &str = "GEOBLOCK-DROP";

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Append `text` as the inside of a JSON string.
fn push_json_text(out: &mut Vec<u8>, text: &str) {
    for &byte in text.as_bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x00..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
            _ => out.push(byte),
        }
    }
}

/// Append an address as the kernel log printed it: dotted IPv4, IPv6 as eight full groups.
fn push_addr(out: &mut Vec<u8>, addr: Addr) {
    match addr {
        Addr::V4(value) => {
            let [a, b, c, d] = value.to_be_bytes();
            let _ = write!(out, "{a}.{b}.{c}.{d}");
        }
        Addr::V6(value) => {
            for (index, byte) in value.to_be_bytes().into_iter().enumerate() {
                if index > 0 && index % 2 == 0 {
                    out.push(b':');
                }
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
        }
    }
}

/// Append one record line (with its newline) to `out`; see the module contract.
pub fn write_record(
    out: &mut Vec<u8>,
    ts: &str,
    verdict: Verdict,
    cc: &str,
    facts: &PacketFacts,
    iface: Option<&str>,
) {
    out.extend_from_slice(b"{\"ts\":\"");
    push_json_text(out, ts);
    out.extend_from_slice(b"\",\"verdict\":\"");
    out.extend_from_slice(verdict.as_python().as_bytes());
    out.extend_from_slice(b"\",\"cc\":\"");
    push_json_text(out, cc);
    out.extend_from_slice(b"\",\"src\":\"");
    push_addr(out, facts.src);
    out.push(b'"');
    if let Some((sport, _)) = facts.ports {
        let _ = write!(out, ",\"sport\":{sport}");
    }
    out.extend_from_slice(b",\"dst\":\"");
    push_addr(out, facts.dst);
    out.push(b'"');
    if let Some((_, dport)) = facts.ports {
        let _ = write!(out, ",\"dport\":{dport}");
    }
    out.extend_from_slice(b",\"proto\":\"");
    match facts.proto_name() {
        Some(name) => out.extend_from_slice(name.as_bytes()),
        None => {
            let _ = write!(out, "{}", facts.proto);
        }
    }
    out.push(b'"');
    if facts.tcp_flags != 0 {
        out.extend_from_slice(b",\"flags\":[");
        let mut first = true;
        for (word, bit) in TCP_FLAG_WORDS {
            if facts.tcp_flags & bit != 0 {
                if !first {
                    out.push(b',');
                }
                first = false;
                out.push(b'"');
                out.extend_from_slice(word.as_bytes());
                out.push(b'"');
            }
        }
        out.push(b']');
    }
    if let Some(name) = iface
        && !name.is_empty()
    {
        out.extend_from_slice(b",\"iface\":\"");
        push_json_text(out, name);
        out.push(b'"');
    }
    let _ = writeln!(out, ",\"len\":{},\"ttl\":{}}}", facts.len, facts.ttl);
}

#[cfg(test)]
mod tests {
    use super::{LogRecord, write_record};
    use crate::action::Verdict;
    use crate::net::Addr;
    use crate::packet::PacketFacts;

    #[test]
    fn a_full_record_and_a_record_without_ports() {
        let line = r#"{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["ACK","PSH"],"iface":"eth0","len":60,"ttl":50}"#;
        let record: LogRecord = serde_json::from_str(line).unwrap();
        assert_eq!(record.verdict, Verdict::Accept);
        assert_eq!(
            (record.sport, record.dport, record.len, record.ttl),
            (Some(59_248), Some(22), Some(60), Some(50))
        );
        assert_eq!(record.flags, ["ACK", "PSH"]);

        let icmp = r#"{"ts":"2026-12-03T00:42:07+09:00","verdict":"DROP","cc":"STATIC","src":"198.18.0.1","proto":"ICMP","icmp_type":8}"#;
        let record: LogRecord = serde_json::from_str(icmp).unwrap();
        assert_eq!(record.verdict, Verdict::Drop);
        assert_eq!((record.sport, record.dport), (None, None));
        assert!(record.flags.is_empty());
    }

    /// The records the 3.0 log pipeline (syslog-ng) wrote; old log files stay readable.
    #[test]
    fn every_record_of_the_previous_pipeline_is_read() {
        let access = include_str!("../tests/vectors/logrecords/access.jsonl");
        let drop = include_str!("../tests/vectors/logrecords/drop.jsonl");
        let mut escaped = 0;
        for (text, verdict) in [(access, Verdict::Accept), (drop, Verdict::Drop)] {
            for line in text.lines() {
                let record: LogRecord = serde_json::from_str(line).unwrap();
                assert_eq!(record.verdict, verdict, "{line}");
                if record.iface.as_deref() == Some("et\"h\\0") {
                    escaped += 1;
                }
            }
        }
        assert_eq!(escaped, 1);
    }

    #[test]
    fn the_writer_emits_the_documented_line() {
        let facts = PacketFacts {
            src: Addr::V4(0xc000_0239),
            dst: Addr::V4(0xc633_6401),
            proto: 6,
            ports: Some((59248, 22)),
            tcp_flags: 0x02,
            len: 60,
            ttl: 50,
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            "2026-12-03T00:42:04+09:00",
            Verdict::Accept,
            "KR",
            &facts,
            Some("eth0"),
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            concat!(
                r#"{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","#,
                r#""src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"#,
                r#""proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}"#,
                "\n"
            )
        );
    }

    #[test]
    fn absent_facts_are_omitted_and_odd_interface_names_are_escaped() {
        let facts = PacketFacts {
            src: Addr::V6(0x2001_0db8_0000_0000_0000_0000_0000_0099),
            dst: Addr::V6(1),
            proto: 47,
            ports: None,
            tcp_flags: 0,
            len: 72,
            ttl: 64,
        };
        let mut out = Vec::new();
        write_record(
            &mut out,
            "t",
            Verdict::Drop,
            "UNKNOWN",
            &facts,
            Some("et\"h\\0\u{1}"),
        );
        write_record(&mut out, "t", Verdict::Drop, "UNKNOWN", &facts, Some(""));
        write_record(&mut out, "t", Verdict::Drop, "UNKNOWN", &facts, None);
        let text = String::from_utf8(out).unwrap();
        let mut lines = text.lines();
        let first = lines.next().unwrap();
        assert_eq!(
            first,
            concat!(
                r#"{"ts":"t","verdict":"DROP","cc":"UNKNOWN","#,
                r#""src":"2001:0db8:0000:0000:0000:0000:0000:0099","#,
                r#""dst":"0000:0000:0000:0000:0000:0000:0000:0001","proto":"47","#,
                r#""iface":"et\"h\\0\u0001","len":72,"ttl":64}"#
            )
        );
        let record: LogRecord = serde_json::from_str(first).unwrap();
        assert_eq!(record.iface.as_deref(), Some("et\"h\\0\u{1}"));
        assert_eq!((record.sport, record.dport), (None, None));
        assert!(record.flags.is_empty());
        for line in lines {
            assert!(!line.contains("iface"), "{line}");
            let _: LogRecord = serde_json::from_str(line).unwrap();
        }
    }

    #[test]
    fn records_missing_a_required_key_or_with_a_wrong_type_are_rejected() {
        for line in [
            r#"{"verdict":"DROP","cc":"KR"}"#,
            r#"{"ts":"t","cc":"KR"}"#,
            r#"{"ts":"t","verdict":"REJECT","cc":"KR"}"#,
            r#"{"ts":"t","verdict":"DROP","cc":"KR","dport":"22"}"#,
            r#"{"ts":"t","verdict":"DROP","cc":"KR","dport":70000}"#,
            r#"{"ts":"t","verdict":"DROP","cc":"KR","flags":"SYN"}"#,
            "Dec  2 00:01:10 gw kernel: GEOBLOCK-DROP-US: IN=eth0",
        ] {
            assert!(serde_json::from_str::<LogRecord>(line).is_err(), "{line}");
        }
    }
}
