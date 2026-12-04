//! Contract: the record `write_record` produces for a packet equals, key for key, the record
//! the 3.0 log pipeline (kernel packet log, converted by syslog-ng) produced for the same
//! packet.
//! Inputs: `tests/vectors/logrecords/{access,drop}.jsonl` (the records syslog-ng wrote from the
//! kernel lines of the 3.0 test: every packet shape, both verdicts; fixed data) and, here, the
//! bytes of each of those packets from the network header on.
//! Outputs: test results only.
//! Must not: compare key order (JSON objects are compared as values).

use geoblock_core::action::Verdict;
use geoblock_core::logline::write_record;
use geoblock_core::packet::parse;
use serde_json::Value;

const SRC6: u128 = 0x2001_0db8_0000_0000_0000_0000_0000_0000;

fn ipv4(
    src: [u8; 4],
    ttl: u8,
    proto: u8,
    total: u16,
    frag: u16,
    options: &[u8],
    l4: &[u8],
) -> Vec<u8> {
    let words = u8::try_from(5 + options.len() / 4).unwrap_or(5);
    let mut p = vec![0x40 | words, 0, 0, 0, 0, 0, 0, 0, ttl, proto, 0, 0];
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[6..8].copy_from_slice(&frag.to_be_bytes());
    p.extend_from_slice(&src);
    p.extend_from_slice(&[198, 51, 100, 1]);
    p.extend_from_slice(options);
    p.extend_from_slice(l4);
    p
}

fn ipv6(src_low: u128, hop_limit: u8, next: u8, payload_len: u16, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&payload_len.to_be_bytes());
    p.push(next);
    p.push(hop_limit);
    p.extend_from_slice(&(SRC6 | src_low).to_be_bytes());
    p.extend_from_slice(&(SRC6 | 1).to_be_bytes());
    p.extend_from_slice(l4);
    p
}

fn tcp(sport: u16, dport: u16, flags: u8) -> Vec<u8> {
    let mut h = vec![0; 20];
    h[0..2].copy_from_slice(&sport.to_be_bytes());
    h[2..4].copy_from_slice(&dport.to_be_bytes());
    h[12] = 0x50;
    h[13] = flags;
    h
}

fn udp(sport: u16, dport: u16) -> Vec<u8> {
    let mut h = vec![0; 8];
    h[0..2].copy_from_slice(&sport.to_be_bytes());
    h[2..4].copy_from_slice(&dport.to_be_bytes());
    h
}

/// The packets of the vectors, in file order (access, then drop), with the interface name.
fn packets() -> Vec<(Vec<u8>, &'static str)> {
    let icmp_echo = [8, 0, 0, 0, 0, 17, 0, 1];
    vec![
        // access.jsonl
        (
            ipv4(
                [192, 0, 2, 57],
                50,
                6,
                60,
                0x4000,
                &[],
                &tcp(59248, 22, 0x02),
            ),
            "eth0",
        ),
        (
            ipv4([198, 18, 0, 1], 64, 1, 84, 0x4000, &[], &icmp_echo),
            "eth0",
        ),
        (ipv6(0x57, 57, 6, 40, &tcp(50000, 443, 0x02)), "eth0"),
        (ipv6(0x58, 58, 58, 64, &[128, 0, 0, 0, 0, 3, 0, 1]), "eth0"),
        // drop.jsonl
        (
            ipv4(
                [203, 0, 113, 9],
                117,
                6,
                52,
                0x4000,
                &[],
                &tcp(443, 40001, 0x19),
            ),
            "eth0",
        ),
        (
            ipv4([198, 18, 0, 7], 55, 17, 76, 0, &[], &udp(123, 123)),
            "eth0",
        ),
        // An ICMP error: the nested header it quotes is not read.
        (
            ipv4(
                [203, 0, 113, 5],
                60,
                1,
                88,
                0,
                &[],
                &[
                    [3, 3, 0, 0, 0, 0, 0, 0].as_slice(),
                    &ipv4([198, 51, 100, 1], 1, 17, 60, 0, &[], &udp(5353, 33434)),
                ]
                .concat(),
            ),
            "eth0",
        ),
        (ipv6(0x99, 64, 17, 32, &udp(5000, 53)), "eth0"),
        (
            ipv4([192, 0, 2, 8], 9, 6, 40, 0, &[], &tcp(1, 22, 0x04)),
            "et\"h\\0",
        ),
        (
            ipv4([203, 0, 113, 20], 44, 6, 40, 0, &[], &tcp(40000, 23, 0)),
            "eth0",
        ),
        (
            ipv4(
                [203, 0, 113, 21],
                44,
                6,
                64,
                0x4000,
                &[1, 1, 1, 1],
                &tcp(40001, 23, 0xff),
            ),
            "eth0",
        ),
        // First fragment of a large datagram: only its head was copied.
        (
            ipv4(
                [203, 0, 113, 22],
                44,
                17,
                1500,
                0x2000,
                &[],
                &udp(4000, 4001),
            ),
            "eth0",
        ),
        // A TCP header cut to 8 bytes.
        (
            ipv4([203, 0, 113, 23], 44, 6, 28, 0, &[], &tcp(1, 2, 0x02)[..8]),
            "eth0",
        ),
        (
            ipv4([203, 0, 113, 24], 44, 47, 52, 0, &[], &[0; 32]),
            "eth0",
        ),
        // A later fragment (offset 185 * 8).
        (
            ipv4([203, 0, 113, 25], 44, 17, 40, 185, &[], &[0; 20]),
            "eth0",
        ),
    ]
}

#[test]
fn the_writer_reproduces_every_record_of_the_previous_pipeline() {
    let access = include_str!("vectors/logrecords/access.jsonl");
    let drop = include_str!("vectors/logrecords/drop.jsonl");
    let expected: Vec<Value> = access
        .lines()
        .chain(drop.lines())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let packets = packets();
    assert_eq!(expected.len(), packets.len());
    for (want, (bytes, iface)) in expected.iter().zip(&packets) {
        let facts = parse(bytes).unwrap();
        let verdict = match want["verdict"].as_str().unwrap() {
            "ACCEPT" => Verdict::Accept,
            _ => Verdict::Drop,
        };
        let mut line = Vec::new();
        write_record(
            &mut line,
            want["ts"].as_str().unwrap(),
            verdict,
            want["cc"].as_str().unwrap(),
            &facts,
            Some(iface),
        );
        let got: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(&got, want, "{}", String::from_utf8_lossy(&line));
    }
}
