//! Contract: nft script text for the three transactions (full, rescue; delete for tests),
//! each one `nft -f` file and therefore one atomic kernel transaction. The full script is what
//! `render` and `check` show; an apply sends the same table over netlink
//! (`geoblock_kernel::netlink`, which must change with every rule here).
//! Inputs: `TablePlan`, `ManagementPorts` (never empty, so a rescue table always accepts a
//! management port). Outputs: `NftScript` (validated by `script::validate_owned_only`).
//! Invariants: rule lines use the form nft 1.1.7 lists back (`nft -s list`); every log rule
//! sends to the plan's nflog group with the prefix `logline::NFLOG_PREFIX_ACCEPT` or
//! `NFLOG_PREFIX_DROP` and nothing else (no text reaches the kernel log); an accept log fires
//! for `ct state new` packets to a non-multicast destination, limited per source address and
//! source port only when an accept rate is set (the `acc4`/`acc6` sets exist only then); a
//! drop log fires for every packet, limited per chain (with a burst of `DROP_LOG_BURST`)
//! only when a drop rate is set; the dataset marker sits on the first `input` rule, the
//! policy marker on the verdict rule of `dflt4`/`dflt6`; set elements are one range per line
//! in ascending order and an empty set has no `elements` clause; the full script is built in
//! one pre-sized `String`; same input, same bytes.
//! Two base chains judge a packet:
//! - `early` (prerouting, before connection tracking) only drops: a TCP SYN to an address of
//!   this host, not from `lo`, whose source `input` would drop as a new connection. It ends in
//!   the same `dflt<f>`/`deny<f>` chain as `input` would, so counters, log and rate limit are
//!   shared, and a packet passes only one of the two. It looks at one set (`src<f>`) and
//!   accepts, without a counter, everything it does not drop;
//! - `input` decides whatever arrives there and is the only chain that logs an accept.
//!
//! Must not: name another table, emit `flush ruleset`, or log in the rescue table.

use core::fmt;
use core::fmt::Write as _;

use crate::action::Verdict;
use crate::canon::Sha256Hex;
use crate::compile::intervals::{RangeSource, flatten4, flatten6};
use crate::compile::plan::{ChainKind, ChainPlan, SetName, TablePlan, chain_name};
use crate::error::CoreError;
use crate::logline::{NFLOG_PREFIX_ACCEPT, NFLOG_PREFIX_DROP};
use crate::net::{Family, Interval, format_range4_nft, format_range6_nft};
use crate::rate::{LogRate, LogSettings, RateUnit};
use crate::script::{LAYOUT_VERSION, NftScript, OWNED_TABLE_FAMILY, OWNED_TABLE_NAME, ScriptKind};
use crate::statics::{MULTICAST4, MULTICAST6, static_ranges4, static_ranges6};

/// `inet geoblock`, spelled from the constants the script validator checks.
struct OwnedTable;

impl fmt::Display for OwnedTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{OWNED_TABLE_FAMILY} {OWNED_TABLE_NAME}")
    }
}

const TABLE: OwnedTable = OwnedTable;
/// Size of the accept-log dedup sets (oracle `--hashlimit-htable-max`).
pub const ACC_SET_SIZE: u32 = 65_536;
/// Burst of a limited drop log, whatever its rate: an ordinary port scan is recorded whole
/// (the oracle's `--limit-burst 10` cut it short).
pub const DROP_LOG_BURST: u32 = 100;
/// Comment marking a rescue table.
pub const RESCUE_MARKER: &str = "nft-geoblock:rescue";

fn ip_keyword(family: Family) -> &'static str {
    match family {
        Family::V4 => "ip",
        Family::V6 => "ip6",
    }
}

/// nft time spelling of one rate period (the dedup entry timeout).
fn period(rate: LogRate) -> &'static str {
    match rate.unit() {
        RateUnit::Second => "1s",
        RateUnit::Minute => "1m",
        RateUnit::Hour => "1h",
        RateUnit::Day => "1d",
    }
}

/// The two rules of a policy chain: log, then verdict (with the policy marker on `dflt<f>`).
fn chain_rules(chain: &ChainPlan, logging: LogSettings, policy_hash: &Sha256Hex) -> [String; 2] {
    let family = chain.family;
    let ip = ip_keyword(family);
    let digit = family.digit();
    let group = logging.group;
    let log = match chain.verdict {
        Verdict::Accept => {
            let multicast = match family {
                Family::V4 => MULTICAST4,
                Family::V6 => MULTICAST6,
            };
            let limit = logging.accept_rate.map_or_else(String::new, |rate| {
                format!(
                    " update @acc{digit} {{ {ip} saddr . th sport limit rate {} burst 1 packets }}",
                    rate.as_nft()
                )
            });
            format!(
                "{ip} daddr != {multicast} ct state new{limit} counter log prefix \"{NFLOG_PREFIX_ACCEPT}\" group {group}"
            )
        }
        Verdict::Drop => {
            let limit = logging.drop_rate.map_or_else(String::new, |rate| {
                format!(
                    "limit rate {} burst {DROP_LOG_BURST} packets ",
                    rate.as_nft()
                )
            });
            format!("{limit}counter log prefix \"{NFLOG_PREFIX_DROP}\" group {group}")
        }
    };
    let verdict = chain.verdict.as_nft();
    let decide = if chain.kind == ChainKind::Default {
        format!("counter {verdict} comment \"nft-geoblock:policy={policy_hash} family={digit}\"")
    } else {
        format!("counter {verdict}")
    };
    [log, decide]
}

/// The nft type of an address of `family`.
fn addr_type(family: Family) -> &'static str {
    match family {
        Family::V4 => "ipv4_addr",
        Family::V6 => "ipv6_addr",
    }
}

fn push_acc_set(out: &mut String, family: Family, rate: LogRate) {
    let addr = addr_type(family);
    let _ = write!(
        out,
        "\tset acc{} {{\n\t\ttype {addr} . inet_service\n\t\tsize {ACC_SET_SIZE}\n\t\tflags dynamic,timeout\n\t\ttimeout {}\n\t}}\n\n",
        family.digit(),
        period(rate)
    );
}

/// One interval set with `ranges` (ascending, disjoint) as its elements.
fn push_set<R: Interval>(out: &mut String, name: SetName, ranges: &[R]) {
    let addr = addr_type(name.family());
    let _ = write!(
        out,
        "\tset {name} {{\n\t\ttype {addr}\n\t\tflags interval\n"
    );
    for (index, range) in ranges.iter().enumerate() {
        out.push_str(if index == 0 {
            "\t\telements = {\n\t\t\t"
        } else {
            ",\n\t\t\t"
        });
        out.push_str(&range.nft_text());
    }
    out.push_str(if ranges.is_empty() {
        "\t}\n\n"
    } else {
        "\n\t\t}\n\t}\n\n"
    });
}

/// The chain `early` (see the module contract). The protocol test comes first: a packet that
/// is not TCP does not match the flags rule at all and would fall through it.
fn push_early(out: &mut String, plan: &TablePlan) {
    out.push_str(
        "\tchain early {\n\
         \t\ttype filter hook prerouting priority raw; policy accept;\n\
         \t\tmeta l4proto != tcp accept\n\
         \t\ttcp flags & (fin | syn | rst | ack) != syn accept\n\
         \t\tiifname \"lo\" accept\n",
    );
    match plan.default_verdict() {
        Verdict::Drop => {
            let _ = write!(
                out,
                "\t\tip saddr @src4 accept\n\
                 \t\tip6 saddr @src6 accept\n\
                 \t\tfib daddr type != local accept\n\
                 \t\tmeta nfproto ipv4 goto {}\n\
                 \t\tgoto {}\n",
                chain_name(Family::V4, ChainKind::Default),
                chain_name(Family::V6, ChainKind::Default),
            );
        }
        Verdict::Accept => {
            let _ = write!(
                out,
                "\t\tfib daddr type != local accept\n\
                 \t\tip saddr @src4 goto {}\n\
                 \t\tip6 saddr @src6 goto {}\n",
                chain_name(Family::V4, plan.exception_kind()),
                chain_name(Family::V6, plan.exception_kind()),
            );
        }
    }
    out.push_str("\t}\n\n");
}

fn push_replace_head(out: &mut String) {
    let _ = write!(
        out,
        "add table {TABLE}\ndelete table {TABLE}\ntable {TABLE} {{\n"
    );
}

/// Upper estimate of the full script size, so the build never reallocates in practice.
fn estimate(plan: &TablePlan) -> usize {
    let v4 = plan.always4().len() + plan.src4().len();
    let v6 = plan.always6().len() + plan.src6().len();
    4_096 + v4 * 36 + v6 * 84 + plan.chains().len() * 384
}

/// The full atomic replace: `add table`, `delete table`, the new table, in one file.
pub fn render_full(plan: &TablePlan) -> Result<NftScript, CoreError> {
    let mut out = String::with_capacity(estimate(plan));
    let logging = plan.logging();
    push_replace_head(&mut out);
    if let Some(rate) = logging.accept_rate {
        push_acc_set(&mut out, Family::V4, rate);
        push_acc_set(&mut out, Family::V6, rate);
    }
    push_set(&mut out, SetName::Always4, plan.always4());
    push_set(&mut out, SetName::Always6, plan.always6());
    push_set(&mut out, SetName::Src4, plan.src4());
    push_set(&mut out, SetName::Src6, plan.src6());
    for chain in plan.chains() {
        let [log, decide] = chain_rules(chain, logging, plan.policy_hash());
        let _ = write!(
            out,
            "\tchain {} {{\n\t\t{log}\n\t\t{decide}\n\t}}\n\n",
            chain.name
        );
    }
    push_early(&mut out, plan);
    let allow4 = chain_name(Family::V4, ChainKind::Allow);
    let allow6 = chain_name(Family::V6, ChainKind::Allow);
    let _ = write!(
        out,
        "\tchain input {{\n\
         \t\ttype filter hook input priority filter - 5; policy accept;\n\
         \t\tct state established,related accept comment \"nft-geoblock:dataset={} layout={LAYOUT_VERSION}\"\n\
         \t\tip saddr @always4 goto {allow4}\n\
         \t\tip6 saddr @always6 goto {allow6}\n\
         \t\tiifname \"lo\" accept\n\
         \t\tip saddr @src4 goto {}\n\
         \t\tip6 saddr @src6 goto {}\n\
         \t\tmeta nfproto ipv4 goto {}\n\
         \t\tgoto {}\n\
         \t}}\n}}\n",
        plan.dataset_sha256(),
        chain_name(Family::V4, plan.exception_kind()),
        chain_name(Family::V6, plan.exception_kind()),
        chain_name(Family::V4, ChainKind::Default),
        chain_name(Family::V6, ChainKind::Default),
    );
    NftScript::new(ScriptKind::Full, out)
}

/// Anonymous-set text of the static networks, sorted and merged as nft lists it back.
fn static_set4() -> String {
    let ranges = static_ranges4();
    let merged = flatten4(&[(RangeSource::Static, &ranges)]);
    let items: Vec<String> = merged
        .into_iter()
        .map(|(r, _)| format_range4_nft(r))
        .collect();
    items.join(", ")
}

fn static_set6() -> String {
    let ranges = static_ranges6();
    let merged = flatten6(&[(RangeSource::Static, &ranges)]);
    let items: Vec<String> = merged
        .into_iter()
        .map(|(r, _)| format_range6_nft(r))
        .collect();
    items.join(", ")
}

/// The TCP ports a rescue table keeps open: at least one, sorted, without duplicates.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ManagementPorts(Vec<u16>);

impl ManagementPorts {
    /// The sorted, deduplicated `ports`; `None` when there is none.
    #[must_use]
    pub fn new(ports: &[u16]) -> Option<Self> {
        if ports.is_empty() {
            return None;
        }
        let mut ports = ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        Some(Self(ports))
    }

    /// The ports in ascending order (never empty).
    #[must_use]
    pub fn as_slice(&self) -> &[u16] {
        &self.0
    }
}

/// The boot rescue table: established, `lo`, static networks, the
/// management ports, counter drop. No logs.
pub fn render_rescue(ports: &ManagementPorts) -> Result<NftScript, CoreError> {
    let mut out = String::with_capacity(1_024);
    push_replace_head(&mut out);
    let _ = write!(
        out,
        "\tchain input {{\n\
         \t\ttype filter hook input priority filter - 5; policy {};\n\
         \t\tct state established,related accept\n\
         \t\tiifname \"lo\" accept\n\
         \t\tip saddr {{ {} }} accept\n\
         \t\tip6 saddr {{ {} }} accept\n",
        Verdict::Drop.as_nft(),
        static_set4(),
        static_set6(),
    );
    match ports.as_slice() {
        // nft lists a one-element anonymous set as the plain value.
        [port] => {
            let _ = writeln!(out, "\t\ttcp dport {port} accept");
        }
        many => {
            let list: Vec<String> = many.iter().map(u16::to_string).collect();
            let _ = writeln!(out, "\t\ttcp dport {{ {} }} accept", list.join(", "));
        }
    }
    let _ = write!(
        out,
        "\t\tcounter drop comment \"{RESCUE_MARKER}\"\n\t}}\n}}\n"
    );
    NftScript::new(ScriptKind::Rescue, out)
}

/// Remove the owned table (tests only).
pub fn render_delete() -> Result<NftScript, CoreError> {
    NftScript::new(ScriptKind::Delete, format!("delete table {TABLE}\n"))
}

#[cfg(test)]
mod tests {
    use super::{ManagementPorts, render_rescue};

    #[test]
    fn management_ports_are_never_empty_and_render_sorted() {
        assert_eq!(ManagementPorts::new(&[]), None);
        let ports = ManagementPorts::new(&[2222, 22, 2222]).unwrap();
        assert_eq!(ports.as_slice(), &[22, 2222]);
        let script = render_rescue(&ports).unwrap();
        assert!(
            script
                .as_str()
                .contains("\t\ttcp dport { 22, 2222 } accept\n")
        );
        let one = render_rescue(&ManagementPorts::new(&[22]).unwrap()).unwrap();
        assert!(one.as_str().contains("\t\ttcp dport 22 accept\n"));
    }
}
