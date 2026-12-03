//! Contract: the output line for one stored line of a log stream.
//! Inputs: the stream, the line bytes (without newline, at most `LINE_CAP`), the filter, whether
//! `--json` was given.
//! Outputs: `Line::Show` (one line, no newline), `Line::Hidden` (blank or filtered out) or
//! `Line::Malformed` (not a record of its stream).
//! Shapes: with `--json` the stored object exactly as written (surrounding blanks and a trailing
//! `\r` dropped). Otherwise one human line: a kernel record as
//! `2026-12-03 00:42:04  ACCEPT  KR  192.0.2.57:59248 -> :22  TCP SYN` (the stored wall-clock
//! date and time of `ts`, unconverted; the verdict padded to six; the token; the source address
//! with `:port`, an IPv6 address in brackets when a port follows; the destination `:port`, or the
//! destination address for a packet without ports; the protocol and the TCP flags), an
//! operation or update event as
//! `2026-12-03 00:42:04  update  download  ok  1234 ms  op=0123456789abcdef  {"bytes":1}` (`FAILED`
//! for `ok:false`; the detail object as stored, left out when it is `{}` or `null`). A missing
//! value prints as `-`.
//! Invariants: a kernel line must deserialize into `LogRecord`, an event line into
//! `geoblock_state::oplog::StoredEvent` (a complete `geoblock.op.v1` object), or it is malformed
//! (invalid UTF-8 and cut lines included); events are hidden whenever a filter is given, before
//! they are parsed.
//! Must not: rewrite or reorder a stored object in `--json` output.

use std::fmt::Write as _;

use geoblock_core::logline::LogRecord;
use geoblock_state::oplog::StoredEvent;

use crate::logs::{Filter, Stream};

/// What one stored line becomes.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    Show(String),
    Hidden,
    Malformed,
}

/// `2026-12-03T00:42:04+09:00` -> `2026-12-03 00:42:04`; any other text as it is.
fn push_wall_clock(out: &mut String, ts: &str) {
    match (ts.get(..10), ts.as_bytes().get(10), ts.get(11..19)) {
        (Some(date), Some(b'T'), Some(time)) => {
            out.push_str(date);
            out.push(' ');
            out.push_str(time);
        }
        _ => out.push_str(ts),
    }
}

/// Format one stored line (see the module contract).
#[must_use]
pub fn format(stream: Stream, bytes: &[u8], filter: &Filter, json: bool) -> Line {
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes).trim_ascii();
    if bytes.is_empty() {
        return Line::Hidden;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Line::Malformed;
    };
    let mut out = String::with_capacity(128);
    match stream {
        Stream::Drop | Stream::Access => {
            let Ok(record) = serde_json::from_str::<LogRecord>(text) else {
                return Line::Malformed;
            };
            if !filter.matches(&record) {
                return Line::Hidden;
            }
            if json {
                return Line::Show(text.to_owned());
            }
            push_wall_clock(&mut out, &record.ts);
            let _ = write!(out, "  {:<6}  {}  ", record.verdict.as_python(), record.cc);
            match (record.src.as_deref(), record.sport) {
                (Some(src), Some(port)) if src.contains(':') => {
                    let _ = write!(out, "[{src}]:{port}");
                }
                (Some(src), Some(port)) => {
                    let _ = write!(out, "{src}:{port}");
                }
                (Some(src), None) => out.push_str(src),
                (None, Some(port)) => {
                    let _ = write!(out, "-:{port}");
                }
                (None, None) => out.push('-'),
            }
            out.push_str(" -> ");
            match record.dport {
                Some(port) => {
                    let _ = write!(out, ":{port}");
                }
                None => out.push_str(record.dst.as_deref().unwrap_or("-")),
            }
            out.push_str("  ");
            out.push_str(record.proto.as_deref().unwrap_or("-"));
            for flag in &record.flags {
                out.push(' ');
                out.push_str(flag);
            }
        }
        Stream::Ops | Stream::Update => {
            if filter.active() {
                return Line::Hidden;
            }
            let Some(event) = StoredEvent::parse(text) else {
                return Line::Malformed;
            };
            if json {
                return Line::Show(text.to_owned());
            }
            push_wall_clock(&mut out, &event.ts);
            let _ = write!(
                out,
                "  {}  {}  {}  {} ms  op={}",
                event.command,
                event.step,
                if event.ok { "ok" } else { "FAILED" },
                event.duration_ms,
                event.op_id
            );
            let detail = event.detail.get();
            if !matches!(detail, "{}" | "null") {
                out.push_str("  ");
                out.push_str(detail);
            }
        }
    }
    Line::Show(out)
}

#[cfg(test)]
mod tests {
    use geoblock_core::action::Verdict;
    use geoblock_core::country::CountryCode;

    use super::{Line, format};
    use crate::logs::{Filter, Stream};

    const SYN: &str = r#"{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.57","sport":59248,"dst":"198.51.100.1","dport":22,"proto":"TCP","flags":["SYN"],"iface":"eth0","len":60,"ttl":50}"#;
    const V6: &str = r#"{"verdict":"DROP","cc":"UNKNOWN","ts":"2026-12-03T00:42:10+09:00","src":"2001:0db8:0000:0000:0000:0000:0000:0099","sport":5000,"dst":"2001:0db8:0000:0000:0000:0000:0000:0001","dport":53,"proto":"UDP","future":1}"#;
    const ICMP: &str = r#"{"ts":"2026-12-03T00:42:07+09:00","verdict":"DROP","cc":"STATIC","src":"198.18.0.1","dst":"198.51.100.1","proto":"ICMP"}"#;
    const EVENT: &str = r#"{"schema":"geoblock.op.v1","ts":"2026-12-03T00:42:04+09:00","op_id":"0123456789abcdef","seq":3,"command":"update","step":"download","ok":false,"duration_ms":1234,"detail":{"bytes":1}}"#;

    fn show(stream: Stream, text: &str) -> String {
        match format(stream, text.as_bytes(), &Filter::default(), false) {
            Line::Show(text) => text,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn kernel_records_have_a_one_line_human_view() {
        assert_eq!(
            show(Stream::Access, SYN),
            "2026-12-03 00:42:04  ACCEPT  KR  192.0.2.57:59248 -> :22  TCP SYN"
        );
        assert_eq!(
            show(Stream::Drop, V6),
            "2026-12-03 00:42:10  DROP    UNKNOWN  \
             [2001:0db8:0000:0000:0000:0000:0000:0099]:5000 -> :53  UDP"
        );
        assert_eq!(
            show(Stream::Drop, ICMP),
            "2026-12-03 00:42:07  DROP    STATIC  198.18.0.1 -> 198.51.100.1  ICMP"
        );
    }

    #[test]
    fn events_have_a_one_line_human_view() {
        assert_eq!(
            show(Stream::Update, EVENT),
            "2026-12-03 00:42:04  update  download  FAILED  1234 ms  op=0123456789abcdef  \
             {\"bytes\":1}"
        );
        let quiet = EVENT
            .replace(r#"{"bytes":1}"#, "{}")
            .replace("false", "true");
        assert!(show(Stream::Ops, &quiet).ends_with("  ok  1234 ms  op=0123456789abcdef"));
    }

    #[test]
    fn json_passes_the_stored_object_through() {
        for (stream, text) in [
            (Stream::Access, SYN),
            (Stream::Drop, V6),
            (Stream::Ops, EVENT),
        ] {
            let stored = format!("  {text}\r");
            assert_eq!(
                format(stream, stored.as_bytes(), &Filter::default(), true),
                Line::Show(text.to_owned())
            );
        }
    }

    #[test]
    fn an_event_of_another_schema_is_not_an_event_of_the_stream() {
        let other = EVENT.replace("geoblock.op.v1", "geoblock.op.v2");
        assert_ne!(other, EVENT);
        for json in [false, true] {
            assert_eq!(
                format(Stream::Update, other.as_bytes(), &Filter::default(), json),
                Line::Malformed
            );
            assert!(matches!(
                format(Stream::Update, EVENT.as_bytes(), &Filter::default(), json),
                Line::Show(_)
            ));
        }
    }

    #[test]
    fn malformed_lines_are_reported_and_blank_lines_hidden() {
        for (stream, bytes) in [
            (
                Stream::Drop,
                &b"Dec  2 00:01:10 gw kernel: GEOBLOCK-DROP-US: IN=eth0"[..],
            ),
            (Stream::Drop, br#"{"ts":"t","verdict":"DROP"}"#),
            (
                Stream::Access,
                br#"{"ts":"t","verdict":"DROP","cc":"KR","sport":"1"}"#,
            ),
            (Stream::Access, &SYN.as_bytes()[..40]),
            (Stream::Ops, br#"{"schema":"geoblock.op.v1","seq":0}"#),
            (Stream::Update, b"[1]"),
            (Stream::Ops, b"{\"ts\":\"\xff\"}"),
        ] {
            assert_eq!(
                format(stream, bytes, &Filter::default(), true),
                Line::Malformed,
                "{}",
                String::from_utf8_lossy(bytes)
            );
        }
        assert_eq!(
            format(Stream::Ops, b"  \r", &Filter::default(), false),
            Line::Hidden
        );
    }

    #[test]
    fn filters_select_kernel_records_and_hide_events() {
        let with = |filter: Filter| format(Stream::Access, SYN.as_bytes(), &filter, true);
        let country = |code: &str| Filter {
            country: CountryCode::from_canonical(code).ok(),
            ..Filter::default()
        };
        assert!(matches!(with(country("KR")), Line::Show(_)));
        assert_eq!(with(country("CN")), Line::Hidden);
        let verdict = |verdict| Filter {
            verdict: Some(verdict),
            ..Filter::default()
        };
        assert!(matches!(with(verdict(Verdict::Accept)), Line::Show(_)));
        assert_eq!(with(verdict(Verdict::Drop)), Line::Hidden);
        let src = |prefix: &str| Filter {
            src: Some(prefix.to_owned()),
            ..Filter::default()
        };
        assert!(matches!(with(src("192.0.2.")), Line::Show(_)));
        assert_eq!(with(src("192.0.2.58")), Line::Hidden);
        assert_eq!(
            format(Stream::Ops, EVENT.as_bytes(), &country("KR"), true),
            Line::Hidden
        );
    }
}
