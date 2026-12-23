//! Contract: namespace scenario of the chain `early` against the real kernel and real packets,
//! under a drop default and under an accept default, over IPv4 and IPv6:
//! - a TCP SYN from a blocked source to an address of the host is counted once, in the drop
//!   chain, and never gets past connection tracking; an accepted connection is counted once,
//!   for its SYN; a UDP datagram from a blocked source is counted once, by `input`;
//! - a TCP port published with DNAT to another namespace is refused to a blocked source and
//!   open to an accepted one; UDP to the same port is not filtered;
//! - a connection from a blocked source that is routed through the host without DNAT passes;
//! - the host's own TCP connections and UDP exchanges with an address of a blocked country work;
//! - the host's connections to its own addresses work, also from an address the policy blocks,
//!   and are counted only when it is one of the protected country;
//! - a TCP packet whose header is cut before the flags is judged by `early` like a SYN: from a
//!   blocked source it is dropped and counted there, once, and never gets past connection
//!   tracking; from an accepted one it is counted by `input`, which logs nothing because it
//!   opens no connection.
//!
//! Inputs: the fake host + peer topology, extended here by a third namespace `inner` behind the
//! fake host (documentation addresses) and two foreign tables: `published` (the DNAT rules) and
//! `watcher`, which counts the SYNs from the peer before the owned table sees them and again at
//! priority `filter`, after connection tracking and DNAT, and there the cut TCP packets as well.
//! Invariants: every packet a step causes is accounted for: the counters of the watcher and of
//! every chain of the owned table must equal the sum of what the steps so far expect, so a
//! packet counted twice, or in another chain, fails the step or the next one.
//! Must not: run outside a private namespace (`support::enabled`); wait for a fixed time.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use geoblock_core::action::Verdict;
use geoblock_core::country::CountryCode;
use geoblock_ops::{ApplyMode, ReconcileOptions, counters, explain, reconcile};
use geoblock_state::{Mutation, Store, clock};

use crate::reconcile::DATASET_A;
use crate::support::{Env, HOST4, HOST6, PORT, at, enabled, eventually, listen, sh};

/// The address of `inner`, a host behind the fake host.
const INNER4: &str = "192.0.2.2";
const INNER6: &str = "2001:db8:fffe::2";
/// The port `inner` serves, and the port of the fake host that DNAT leads there.
const SERVED: u16 = 47_300;
const PUBLISHED: u16 = 47_200;
/// Addresses of a blocked country (CN) at which the peer serves `SERVED`.
const ABROAD4: &str = "198.18.96.200";
const ABROAD6: &str = "2001:db8:50::200";

/// Serves TCP (a greeting, then close) and UDP (the greeting as the answer) on every address
/// given, and says so on stdout once all are bound.
const SERVER: &str = r#"
import selectors, socket, sys
port, ready = int(sys.argv[1]), selectors.DefaultSelector()
for address in sys.argv[2:]:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        s = socket.socket(family, kind)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((address, port))
        if kind == socket.SOCK_STREAM:
            s.listen()
        ready.register(s, selectors.EVENT_READ, kind)
print("ready", flush=True)
while True:
    for key, _ in ready.select():
        if key.data == socket.SOCK_STREAM:
            connection, _ = key.fileobj.accept()
            connection.sendall(b"served")
            connection.close()
        else:
            _, client = key.fileobj.recvfrom(64)
            key.fileobj.sendto(b"served", client)
"#;

/// One TCP connection or UDP exchange; exit 0 when the greeting came back within the patience.
const CLIENT: &str = r#"
import socket, sys
protocol, source, target, port, patience = sys.argv[1:]
family = socket.AF_INET6 if ":" in target else socket.AF_INET
s = socket.socket(family, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM)
s.settimeout(float(patience))
if source:
    s.bind((source, 0))
try:
    s.connect((target, int(port)))
    if protocol == "udp":
        s.send(b"x")
    sys.exit(0 if s.recv(64) == b"served" else 1)
except OSError:
    sys.exit(1)
"#;

/// Sends one TCP packet that ends after 10 bytes of its header, 3 before the flags.
const CUT: &str = r#"
import socket, struct, sys
source, target, port = sys.argv[1:]
family = socket.AF_INET6 if ":" in target else socket.AF_INET
s = socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_TCP)
s.bind((source, 0))
s.sendto(struct.pack("!HHIH", 40000, int(port), 1, 0), (target, 0))
"#;

/// Stops the server when the scenario ends, also by a failed assertion.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn serve(namespace: &str, addresses: [&str; 2]) -> Server {
    let mut child = Command::new("ip")
        .args(["netns", "exec", namespace, "python3", "-c", SERVER])
        .arg(SERVED.to_string())
        .args(addresses)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let stdout = child.stdout.take().unwrap();
    let server = Server(child);
    BufReader::new(stdout).read_line(&mut line).unwrap();
    assert_eq!(line, "ready\n", "the server in {namespace} did not start");
    server
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Protocol {
    Tcp,
    Udp,
}

/// Seconds a client waits where an answer is expected.
const PATIENT: &str = "5";
/// Seconds a client waits where none is: less than the first SYN retransmission (1 s), so an
/// attempt is exactly one packet.
const BRIEF: &str = "0.5";

/// True when a client with source `from` (in the peer; `None`: the fake host itself) is served.
fn served(protocol: Protocol, from: Option<&str>, target: &str, port: u16, patience: &str) -> bool {
    let mut command = match from {
        Some(_) => {
            let mut command = Command::new("ip");
            command.args(["netns", "exec", "peer", "python3"]);
            command
        }
        None => Command::new("python3"),
    };
    let protocol = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    let port = port.to_string();
    command
        .args(["-c", CLIENT, protocol, from.unwrap_or(""), target, &port])
        .arg(patience)
        .status()
        .unwrap()
        .success()
}

/// The namespace `inner` behind the fake host, forwarding, and the two foreign tables.
/// Neighbour entries are permanent, as between the fake host and the peer: no neighbour
/// discovery reaches the counters.
fn extend_topology() {
    sh(&format!(
        r#"
w() {{ printf '%s\n' "$2" > "/proc/sys/net/$1"; }}
w ipv4/ip_forward 1
w ipv6/conf/all/forwarding 1
ip netns add inner
ip netns exec inner bash -c 'cd /proc/sys/net
    for key in all default; do
        echo 0 > ipv4/conf/$key/rp_filter
        echo 0 > ipv6/conf/$key/accept_dad
        echo 0 > ipv6/conf/$key/accept_ra
        echo 0 > ipv6/conf/$key/router_solicitations
    done'
ip link add ngbt2 address 02:00:00:00:00:03 type veth \
    peer name ngbt3 address 02:00:00:00:00:04 netns inner
ip addr add 192.0.2.1/30 dev ngbt2
ip -6 addr add 2001:db8:fffe::1/64 dev ngbt2 nodad
ip link set ngbt2 up
ip neigh replace {INNER4} lladdr 02:00:00:00:00:04 dev ngbt2 nud permanent
ip -6 neigh replace {INNER6} lladdr 02:00:00:00:00:04 dev ngbt2 nud permanent
inner() {{ ip netns exec inner "$@"; }}
inner ip link set lo up
inner ip addr add {INNER4}/30 dev ngbt3
inner ip -6 addr add {INNER6}/64 dev ngbt3 nodad
inner ip link set ngbt3 up
inner ip neigh replace 192.0.2.1 lladdr 02:00:00:00:00:03 dev ngbt3 nud permanent
inner ip -6 neigh replace 2001:db8:fffe::1 lladdr 02:00:00:00:00:03 dev ngbt3 nud permanent
inner ip route add default via 192.0.2.1
inner ip -6 route add default via 2001:db8:fffe::1
# The peer holds every address itself; what is behind the fake host needs a route of its own.
ip netns exec peer ip route add {INNER4}/32 via {HOST4} dev ngbt1 onlink table local
ip netns exec peer ip -6 route add {INNER6}/128 via {HOST6} dev ngbt1 onlink table local
nft -f - <<'NFT'
table inet published {{
	chain prerouting {{
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local meta l4proto {{ tcp, udp }} th dport {PUBLISHED} dnat ip to {INNER4}:{SERVED}
		fib daddr type local meta l4proto {{ tcp, udp }} th dport {PUBLISHED} dnat ip6 to [{INNER6}]:{SERVED}
	}}
}}
table inet watcher {{
	counter arrived {{ }}
	counter tracked {{ }}
	counter cut {{ }}
	chain before {{
		type filter hook prerouting priority raw - 10; policy accept;
		iifname "ngbt0" tcp flags & (fin | syn | rst | ack) == syn counter name "arrived"
	}}
	chain after {{
		type filter hook prerouting priority filter; policy accept;
		iifname "ngbt0" tcp flags & (fin | syn | rst | ack) == syn counter name "tracked"
		iifname "ngbt0" ip length < 40 meta l4proto tcp counter name "cut"
		iifname "ngbt0" ip6 length < 20 meta l4proto tcp counter name "cut"
	}}
}}
NFT
"#
    ));
}

/// Packets counted since some moment: SYNs from the peer before the owned table and after
/// connection tracking, cut TCP packets there, and per policy chain (log rule, verdict rule). Chains without a packet
/// are left out.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct Seen {
    arrived: u64,
    tracked: u64,
    cut: u64,
    chains: BTreeMap<String, (u64, u64)>,
}

fn observe(env: &Env) -> Seen {
    let listing = sh("nft -j list counters table inet watcher");
    let listing: serde_json::Value = serde_json::from_str(&listing).unwrap();
    let watched = |name: &str| {
        listing["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["counter"]["name"] == name)
            .and_then(|item| item["counter"]["packets"].as_u64())
            .unwrap()
    };
    let chains = counters(&env.ctx).unwrap().into_iter().filter_map(|chain| {
        let [log, verdict] = chain.rules.as_slice() else {
            assert!(chain.rules.is_empty(), "{chain:?}");
            return None;
        };
        let packets = (log.packets, verdict.packets);
        (packets != (0, 0)).then_some((chain.chain, packets))
    });
    Seen {
        arrived: watched("arrived"),
        tracked: watched("tracked"),
        cut: watched("cut"),
        chains: chains.collect(),
    }
}

/// The expected counters: every step adds what it causes.
struct Ledger<'a> {
    env: &'a Env,
    expected: Seen,
}

impl<'a> Ledger<'a> {
    /// Starts right after an apply, when the chains of the new table have counted nothing.
    fn new(env: &'a Env) -> Ledger<'a> {
        let expected = observe(env);
        assert!(expected.chains.is_empty(), "{expected:?}");
        Ledger { env, expected }
    }

    /// The step `what` sent `arrived` SYNs, `tracked` of which passed `early`, and one packet to
    /// `chain`, if any.
    fn add(&mut self, what: &str, arrived: u64, tracked: u64, chain: Option<&str>) {
        self.expected.arrived += arrived;
        self.expected.tracked += tracked;
        if let Some(chain) = chain {
            let packets = self.expected.chains.entry(chain.to_owned()).or_default();
            packets.0 += 1;
            packets.1 += 1;
        }
        self.settle(what);
    }

    /// `src` sends a cut TCP packet to the host. `chain` drops it before connection tracking
    /// when `src` is blocked, and accepts it unlogged in `input` otherwise.
    fn cut(&mut self, default: &str, src: &str, chain: &str, blocked: bool) {
        let (host, _, digit) = targets(src);
        sh(&format!(
            "ip netns exec peer python3 -c '{CUT}' {src} {host} {PORT}"
        ));
        let chain = format!("{chain}{digit}");
        let packets = self.expected.chains.entry(chain).or_default();
        packets.0 += u64::from(blocked);
        packets.1 += 1;
        self.expected.cut += u64::from(!blocked);
        self.settle(&format!("{default} default, {src} sends a cut TCP packet"));
    }

    /// Waits until the counters are the expected ones.
    fn settle(&self, what: &str) {
        let mut last = Seen::default();
        eventually(
            &format!("the counters after: {what}; expected {:?}", self.expected),
            || {
                let now = observe(self.env);
                if now != last {
                    eprintln!("{what}: {now:?}");
                    last.clone_from(&now);
                }
                now == self.expected
            },
        );
    }
}

/// A source and the chain (without its family digit) that judges its packets.
type Judged = (&'static str, &'static str);

struct Policy {
    default: &'static str,
    accepted: &'static [Judged],
    blocked: &'static [Judged],
}

/// Allowed: KR (protected), JP; the private networks.
const DROP_DEFAULT: Policy = Policy {
    default: "drop",
    accepted: &[
        ("198.18.16.10", "allow"),
        ("2001:db8:10::10", "allow"),
        ("198.18.64.10", "allow"),
        ("2001:db8:30::10", "allow"),
        ("10.9.9.9", "allow"),
        ("fd00::9", "allow"),
    ],
    blocked: &[
        ("198.18.96.10", "dflt"),
        ("2001:db8:50::10", "dflt"),
        ("198.19.1.1", "dflt"),
        ("2001:db8:77::1", "dflt"),
    ],
};

/// Allowed: KR (protected), AU, JP, US, hence also what no country lists; blocked: CN, DE.
const ACCEPT_DEFAULT: Policy = Policy {
    default: "accept",
    accepted: &[
        ("198.18.16.10", "allow"),
        ("2001:db8:10::10", "allow"),
        ("198.18.64.10", "dflt"),
        ("2001:db8:30::10", "dflt"),
        ("10.9.9.9", "dflt"),
        ("198.19.1.1", "dflt"),
        ("2001:db8:77::1", "dflt"),
    ],
    blocked: &[
        ("198.18.96.10", "deny"),
        ("2001:db8:50::10", "deny"),
        ("198.18.80.10", "deny"),
        ("2001:db8:40::10", "deny"),
    ],
};

/// `(host, inner, digit)` of the family of `src`.
fn targets(src: &str) -> (&'static str, &'static str, char) {
    if src.contains(':') {
        (HOST6, INNER6, '6')
    } else {
        (HOST4, INNER4, '4')
    }
}

/// Every step of `policy`; returns the ledger for steps of one default only.
fn check<'a>(env: &'a Env, policy: &Policy) -> Ledger<'a> {
    use Protocol::{Tcp, Udp};
    let mut ledger = Ledger::new(env);
    for (src, policy_chain) in policy.accepted {
        let (host, inner, digit) = targets(src);
        let chain = format!("{policy_chain}{digit}");
        let what = |step: &str| format!("{} default, {src} {step}", policy.default);
        // The listener of the fake host closes without a greeting: connecting is the point.
        assert!(crate::support::reachable(src), "{}", what("to the host"));
        ledger.add(&what("to the host"), 1, 1, Some(&chain));
        assert!(
            served(Tcp, Some(src), host, PUBLISHED, PATIENT),
            "{}",
            what("to the published port")
        );
        ledger.add(&what("to the published port"), 1, 1, None);
        assert!(
            served(Tcp, Some(src), inner, SERVED, PATIENT),
            "{}",
            what("routed")
        );
        ledger.add(&what("routed"), 1, 1, None);
        ledger.cut(policy.default, src, policy_chain, false);
    }
    for (src, policy_chain) in policy.blocked {
        ledger.cut(policy.default, src, policy_chain, true);
        let (host, inner, digit) = targets(src);
        let chain = format!("{policy_chain}{digit}");
        let what = |step: &str| format!("{} default, {src} {step}", policy.default);
        for (port, step) in [(PORT, "to the host"), (PUBLISHED, "to the published port")] {
            assert!(!served(Tcp, Some(src), host, port, BRIEF), "{}", what(step));
            ledger.add(&what(step), 1, 0, Some(&chain));
        }
        assert!(!served(Udp, Some(src), host, PORT, BRIEF));
        ledger.add(&what("to the host over UDP"), 0, 0, Some(&chain));
        // Not filtered: UDP to a published port, and what is only routed through the host.
        assert!(
            served(Udp, Some(src), host, PUBLISHED, PATIENT),
            "{}",
            what("to the published port over UDP")
        );
        assert!(
            served(Tcp, Some(src), inner, SERVED, PATIENT),
            "{}",
            what("routed")
        );
        ledger.add(&what("routed"), 1, 1, None);
    }
    // The answers of a blocked country to the host itself: no SYN, and established for `input`.
    for abroad in [ABROAD4, ABROAD6] {
        for protocol in [Tcp, Udp] {
            let what = format!(
                "{} default, the host to {abroad} over {protocol:?}",
                policy.default
            );
            assert!(served(protocol, None, abroad, SERVED, PATIENT), "{what}");
            ledger.settle(&what);
        }
    }
    check_loopback(&mut ledger, policy.default);
    ledger
}

/// The host connects to own addresses of KR, which is protected, of CN, which every policy here
/// blocks, and of a network no country lists: `lo` lets all of them in, and only the protected one
/// is counted.
fn check_loopback(ledger: &mut Ledger<'_>, default: &str) {
    for (address, chain) in [
        ("198.18.16.77", Some("allow4")),
        ("2001:db8:10::77", Some("allow6")),
        ("198.18.96.77", None),
        ("2001:db8:50::77", None),
        ("192.0.2.1", None),
    ] {
        // The last one is the fake host's address towards `inner`.
        let added = address != "192.0.2.1";
        let change = |action: &str| {
            let options = if address.contains(':') { "nodad" } else { "" };
            sh(&format!("ip addr {action} {address} dev lo {options}"));
        };
        if added {
            change("add");
        }
        let listener = TcpListener::bind((address, PORT)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert_eq!(stream.local_addr().unwrap().ip().to_string(), address);
        ledger.add(
            &format!("{default} default, the host to its own {address}"),
            0,
            0,
            chain,
        );
        drop((stream, listener));
        if added {
            change("del");
        }
    }
}

/// The host connects to its own addresses. The policy blocks them as sources, so only the
/// interface (`lo`) lets the SYN through `early`, and no chain counts it.
fn check_own_addresses(ledger: &Ledger<'_>, now: i64) {
    for host in [HOST4, HOST6] {
        let what = format!("the host to its own address {host}");
        let judged = explain(&ledger.env.ctx, host, at(now)).unwrap();
        assert_eq!(judged.verdict, Verdict::Drop, "{host} is no blocked source");
        let address: IpAddr = host.parse().unwrap();
        let stream =
            TcpStream::connect_timeout(&SocketAddr::new(address, PORT), Duration::from_secs(1))
                .unwrap_or_else(|error| panic!("{what}: {error}"));
        assert_eq!(stream.local_addr().unwrap().ip(), address, "{what}");
        ledger.settle(&what);
    }
}

fn allow(env: &Env, codes: &[&str], now: i64) {
    let mutations: Vec<Mutation> = codes
        .iter()
        .map(|code| Mutation::SetAllow(CountryCode::from_canonical(code).unwrap()))
        .collect();
    let mut store = Store::open(&env.ctx.settings).unwrap();
    store.apply(&mutations, None).unwrap();
    drop(store);
    let mut log = env.oplog("reconcile");
    let report = reconcile(&env.ctx, &mut log, ReconcileOptions::default(), at(now)).unwrap();
    log.finish(true, None);
    assert_eq!(report.apply.mode, ApplyMode::Full, "{report:#?}");
}

#[test]
#[ignore = "kernel-changing: run through tests/netns/ops/run.sh"]
fn a_blocked_connection_is_dropped_before_connection_tracking() {
    if !enabled() {
        return;
    }
    let env = Env::new("early");
    let now = clock::now().unix();
    env.publish(&DATASET_A, "a", at(now));
    extend_topology();
    listen();
    let _inner = serve("inner", [INNER4, INNER6]);
    let _abroad = serve("peer", [ABROAD4, ABROAD6]);

    allow(&env, &["JP"], now);
    let ledger = check(&env, &DROP_DEFAULT);
    check_own_addresses(&ledger, now);
    allow(&env, &["AU", "US"], now);
    check(&env, &ACCEPT_DEFAULT);
    let _ = std::fs::remove_dir_all(&env.dir);
}
