//! Contract: one record of the kernel logs `access.jsonl` and `drop.jsonl`, as syslog-ng writes it
//! from `config/syslog-ng-nft-geoblock.conf`.
//! Inputs: one JSON object (deserialize with `serde_json`), e.g.
//! `{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57",
//! "sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0",
//! "len":60,"ttl":50}`.
//! Outputs: `LogRecord`, borrowing from the text where no JSON escape forces a copy.
//! Invariants: `ts`, `verdict` (`ACCEPT` or `DROP`) and `cc` (the log token: `KR`, `STATIC`,
//! `OTHER`, `UNKNOWN`, ...) are required; every other key may be absent (a packet without ports,
//! a non-TCP packet without flags); keys this struct does not name are ignored, so the record
//! may grow; a value of the wrong type fails the whole record.
//! Must not: interpret addresses or convert `ts`.

use std::borrow::Cow;

use serde::Deserialize;

use crate::action::Verdict;

/// One kernel log record.
#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
pub struct LogRecord<'a> {
    /// RFC 3339 local time with numeric offset, as syslog-ng stamped the message.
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

#[cfg(test)]
mod tests {
    use super::LogRecord;
    use crate::action::Verdict;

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

    /// The records the real syslog-ng run of `tests/syslog-ng/run.sh` produced.
    #[test]
    fn every_record_syslog_ng_writes_is_read() {
        let access = include_str!("../../../tests/syslog-ng/expected/access.jsonl");
        let drop = include_str!("../../../tests/syslog-ng/expected/drop.jsonl");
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
