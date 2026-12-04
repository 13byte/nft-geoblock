//! Contract: turn one nflog datagram into record lines and keep count of what was lost.
//! Inputs: the datagram, the time text of its receipt, the country index (absent before the
//! first dataset), the interface-name cache.
//! Outputs: lines appended to `Batch::access` and `Batch::drop` (`geoblock_core::logline`);
//! `Tally`: records written per stream, packets skipped (`foreign`: a log prefix that is not
//! this tool's; `unparsed`: not an IPv4 or IPv6 packet), malformed datagrams, packets the
//! kernel logged but never delivered (`lost`, from gaps in the group's sequence numbers) and
//! overrun signals.
//! Invariants: the verdict comes from the rule's log prefix (`NFLOG_PREFIX_ACCEPT`,
//! `NFLOG_PREFIX_DROP`), never from the packet; the country token comes from the index
//! (`UNKNOWN` without one); a sequence number that goes backwards (the group was rebound)
//! restarts the count without adding to `lost`; one bad packet never drops the rest of its
//! datagram.
//! Must not: do I/O (interface names aside), or read the clock.

use geoblock_core::action::Verdict;
use geoblock_core::ccindex::{CountryIndex, TOKEN_UNKNOWN};
use geoblock_core::logline::{NFLOG_PREFIX_ACCEPT, NFLOG_PREFIX_DROP, write_record};
use geoblock_core::packet;
use geoblock_kernel::nflog::{InterfaceNames, wire};
use serde::Serialize;

/// Record lines of one datagram, per stream.
#[derive(Default)]
pub(crate) struct Batch {
    pub(crate) access: Vec<u8>,
    pub(crate) drop: Vec<u8>,
}

/// Counters of a listener run (see the module contract).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Serialize)]
pub struct Tally {
    pub access: u64,
    pub drop: u64,
    pub foreign: u64,
    pub unparsed: u64,
    pub malformed: u64,
    pub lost: u64,
    pub overruns: u64,
    pub write_errors: u64,
}

/// Gaps above this are a restarted sequence, not a loss.
const MAX_GAP: u32 = 1 << 31;

#[derive(Default)]
pub(crate) struct Recorder {
    next_seq: Option<u32>,
    pub(crate) tally: Tally,
}

impl Recorder {
    fn account(&mut self, seq: Option<u32>) {
        let Some(seq) = seq else { return };
        if let Some(expected) = self.next_seq {
            let gap = seq.wrapping_sub(expected);
            if gap < MAX_GAP {
                self.tally.lost = self.tally.lost.saturating_add(u64::from(gap));
            }
        }
        self.next_seq = Some(seq.wrapping_add(1));
    }

    /// Append the records of `datagram` to `batch`.
    pub(crate) fn record(
        &mut self,
        datagram: &[u8],
        ts: &str,
        index: Option<&CountryIndex>,
        names: &mut InterfaceNames,
        batch: &mut Batch,
    ) {
        let decoded = wire::packets(datagram, |logged| {
            self.account(logged.seq);
            let (verdict, out) = if logged.prefix == NFLOG_PREFIX_ACCEPT.as_bytes() {
                (Verdict::Accept, &mut batch.access)
            } else if logged.prefix == NFLOG_PREFIX_DROP.as_bytes() {
                (Verdict::Drop, &mut batch.drop)
            } else {
                self.tally.foreign = self.tally.foreign.saturating_add(1);
                return;
            };
            let Some(facts) = packet::parse(logged.payload) else {
                self.tally.unparsed = self.tally.unparsed.saturating_add(1);
                return;
            };
            let cc = index.map_or(TOKEN_UNKNOWN, |index| index.token(facts.src));
            let iface = logged.indev.map(|index| names.name(index));
            write_record(out, ts, verdict, cc, &facts, iface);
            match verdict {
                Verdict::Accept => self.tally.access = self.tally.access.saturating_add(1),
                Verdict::Drop => self.tally.drop = self.tally.drop.saturating_add(1),
            }
        });
        if decoded.is_err() {
            self.tally.malformed = self.tally.malformed.saturating_add(1);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::ccindex::CountryIndex;
    use geoblock_core::country::CountryCode;
    use geoblock_core::dataset::{CountryRanges, DatasetRanges};
    use geoblock_core::net::parse_cidr4;
    use geoblock_kernel::nflog::InterfaceNames;

    use super::{Batch, Recorder, Tally};

    fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u16::try_from(value.len() + 4).unwrap().to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(value);
        out.resize(out.len().div_ceil(4) * 4, 0);
        out
    }

    /// One nflog packet message.
    pub(crate) fn message(prefix: &str, indev: u32, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut body = vec![2, 0, 0x10, 0x8d];
        let mut text = prefix.as_bytes().to_vec();
        text.push(0);
        body.extend(attr(10, &text));
        body.extend(attr(4, &indev.to_be_bytes()));
        body.extend(attr(9, payload));
        body.extend(attr(12, &seq.to_be_bytes()));
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(16 + body.len()).unwrap().to_ne_bytes());
        out.extend_from_slice(&(4_u16 << 8).to_ne_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(&body);
        out
    }

    /// An IPv4 UDP packet from `src` to 198.51.100.1.
    pub(crate) fn udp4(src: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0];
        p.extend_from_slice(&src);
        p.extend_from_slice(&[198, 51, 100, 1]);
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&[0, 8, 0, 0]);
        p
    }

    pub(crate) fn index() -> CountryIndex {
        let mut countries: BTreeMap<CountryCode, CountryRanges> = BTreeMap::new();
        for (code, cidr) in [("KR", "192.0.2.0/24"), ("US", "203.0.113.0/24")] {
            countries
                .entry(CountryCode::from_canonical(code).unwrap())
                .or_default()
                .v4
                .push(parse_cidr4(cidr).unwrap());
        }
        CountryIndex::build(&DatasetRanges {
            sha256: Sha256Hex::parse(&"c".repeat(64)).unwrap(),
            countries,
        })
    }

    fn lines(bytes: &[u8]) -> Vec<String> {
        String::from_utf8(bytes.to_vec())
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn records_go_to_the_stream_of_their_prefix_with_the_country_of_their_source() {
        let index = index();
        let mut datagram = message("GEOBLOCK-ACCEPT", 1, 0, &udp4([192, 0, 2, 7], 1000, 53));
        datagram.extend(message(
            "GEOBLOCK-DROP",
            1,
            1,
            &udp4([203, 0, 113, 9], 2000, 9),
        ));
        datagram.extend(message(
            "GEOBLOCK-DROP",
            0x7fff_fff0,
            2,
            &udp4([198, 18, 5, 5], 3000, 9),
        ));
        let mut recorder = Recorder::default();
        let mut batch = Batch::default();
        let mut names = InterfaceNames::new();
        recorder.record(
            &datagram,
            "2026-12-03T00:42:04+09:00",
            Some(&index),
            &mut names,
            &mut batch,
        );
        assert_eq!(
            lines(&batch.access),
            [
                r#"{"ts":"2026-12-03T00:42:04+09:00","verdict":"ACCEPT","cc":"KR","src":"192.0.2.7","sport":1000,"dst":"198.51.100.1","dport":53,"proto":"UDP","iface":"lo","len":28,"ttl":64}"#
            ]
        );
        assert_eq!(
            lines(&batch.drop),
            [
                r#"{"ts":"2026-12-03T00:42:04+09:00","verdict":"DROP","cc":"US","src":"203.0.113.9","sport":2000,"dst":"198.51.100.1","dport":9,"proto":"UDP","iface":"lo","len":28,"ttl":64}"#,
                // An interface the kernel no longer knows: no `iface` key.
                r#"{"ts":"2026-12-03T00:42:04+09:00","verdict":"DROP","cc":"UNKNOWN","src":"198.18.5.5","sport":3000,"dst":"198.51.100.1","dport":9,"proto":"UDP","len":28,"ttl":64}"#,
            ]
        );
        assert_eq!(
            recorder.tally,
            Tally {
                access: 1,
                drop: 2,
                ..Tally::default()
            }
        );
    }

    #[test]
    fn without_an_index_every_source_is_unknown() {
        let mut recorder = Recorder::default();
        let mut batch = Batch::default();
        let datagram = message("GEOBLOCK-DROP", 1, 0, &udp4([192, 0, 2, 7], 1, 2));
        recorder.record(&datagram, "t", None, &mut InterfaceNames::new(), &mut batch);
        assert!(lines(&batch.drop)[0].contains(r#""cc":"UNKNOWN""#));
    }

    #[test]
    fn foreign_prefixes_and_non_ip_payloads_are_skipped_and_counted() {
        let mut datagram = message("OTHER-TOOL", 1, 0, &udp4([192, 0, 2, 7], 1, 2));
        datagram.extend(message("GEOBLOCK-DROP", 1, 1, &[0x10, 0x20]));
        datagram.extend(message(
            "GEOBLOCK-DROP-X",
            1,
            2,
            &udp4([192, 0, 2, 7], 1, 2),
        ));
        datagram.extend(message("GEOBLOCK-DROP", 1, 3, &udp4([192, 0, 2, 7], 1, 2)));
        let mut recorder = Recorder::default();
        let mut batch = Batch::default();
        recorder.record(&datagram, "t", None, &mut InterfaceNames::new(), &mut batch);
        assert_eq!(lines(&batch.drop).len(), 1);
        assert!(batch.access.is_empty());
        assert_eq!(
            recorder.tally,
            Tally {
                drop: 1,
                foreign: 2,
                unparsed: 1,
                ..Tally::default()
            }
        );
    }

    #[test]
    fn sequence_gaps_are_losses_and_a_restart_is_not() {
        let mut recorder = Recorder::default();
        let mut batch = Batch::default();
        let mut names = InterfaceNames::new();
        let packet = udp4([192, 0, 2, 7], 1, 2);
        let mut feed = |recorder: &mut Recorder, seq: u32| {
            let datagram = message("GEOBLOCK-DROP", 1, seq, &packet);
            recorder.record(&datagram, "t", None, &mut names, &mut batch);
        };
        // The first packet seen sets the start, whatever its number.
        feed(&mut recorder, 100);
        feed(&mut recorder, 101);
        assert_eq!(recorder.tally.lost, 0);
        feed(&mut recorder, 105);
        assert_eq!(recorder.tally.lost, 3);
        // Wrap-around is a plain successor.
        feed(&mut recorder, u32::MAX);
        let before = recorder.tally.lost;
        feed(&mut recorder, 0);
        assert_eq!(recorder.tally.lost, before);
        feed(&mut recorder, 2);
        assert_eq!(recorder.tally.lost, before + 1);
        // The group was rebound: numbers start again, nothing is counted.
        feed(&mut recorder, 50);
        feed(&mut recorder, 0);
        assert_eq!(recorder.tally.lost, before + 1 + 47);
    }

    #[test]
    fn a_torn_datagram_keeps_the_records_before_the_tear() {
        let whole = message("GEOBLOCK-DROP", 1, 0, &udp4([192, 0, 2, 7], 1, 2));
        let mut datagram = whole.clone();
        datagram.extend_from_slice(&whole[..20]);
        let mut recorder = Recorder::default();
        let mut batch = Batch::default();
        recorder.record(&datagram, "t", None, &mut InterfaceNames::new(), &mut batch);
        assert_eq!(lines(&batch.drop).len(), 1);
        assert_eq!(recorder.tally.malformed, 1);
    }
}
