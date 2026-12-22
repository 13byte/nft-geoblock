//! Contract: the only module that writes nftables, and the reader of the owned table.
//! Inputs: `Programs`, rendered `NftScript` values (only `geoblock-core` can build them, and its
//! constructor guarantees they name only `inet geoblock`), raw `nft` output.
//! Outputs: apply/check results, the stateless owned listing and its fingerprint, rule
//! counters, the table list, the input-hook base chains with nft's numeric priorities, and the
//! markers parsed from a listing (pure).
//! Invariants: every write goes through `nft -f -` with an `NftScript`; listing reads use
//! `-s -t` so packet traffic and set elements never change the fingerprint; a missing owned
//! table is `None`/`TableAbsent`, distinct from any other `nft` failure.
//! Must not: accept a script as a plain string, name another table in a write, run
//! `nft flush ruleset`.

use std::collections::BTreeMap;
use std::time::Duration;

use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_core::net::Family;
use geoblock_core::script::{NftScript, OWNED_TABLE_FAMILY, OWNED_TABLE_NAME, ScriptKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::KernelError;
use crate::exec::{self, Output};
use crate::programs::Programs;

/// Upper bound for a full or policy apply or a check (a full-size apply takes about 6 s).
pub const APPLY_TIMEOUT: Duration = Duration::from_secs(120);
/// Upper bound for applying the rescue table (a few rules, no sets), short so the boot path
/// still installs it in time after a full apply that ran into `APPLY_TIMEOUT`
/// (see the timing in the contract of `geoblock_ops::boot`).
pub const RESCUE_APPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound for one `nft list` (the owned table without elements, the table list, or one
/// foreign table).
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

const MARKER_PREFIX: &str = "nft-geoblock:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OwnedListing {
    pub text: String,
    pub fingerprint: Sha256Hex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuleCounter {
    pub packets: u64,
    pub bytes: u64,
    pub log_prefix: Option<String>,
    pub verdict: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChainCounters {
    pub chain: String,
    pub rules: Vec<RuleCounter>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct TableId {
    pub family: String,
    pub name: String,
}

/// A base chain on the input hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputHook {
    pub family: String,
    pub table: String,
    pub chain: String,
    pub priority: i64,
    pub policy: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Markers {
    pub dataset_sha256: Option<Sha256Hex>,
    pub layout: Option<u32>,
    pub policy_hash4: Option<Sha256Hex>,
    pub policy_hash6: Option<Sha256Hex>,
    pub rescue: bool,
}

/// Applies `script` atomically (`nft -f -`), within `RESCUE_APPLY_TIMEOUT` for the rescue
/// table and `APPLY_TIMEOUT` otherwise.
///
/// # Errors
/// `ProgramMissing`, `ProgramFailed` (nft's trimmed stderr), `Timeout`, `Io`.
pub fn apply(programs: &Programs, script: &NftScript) -> Result<(), KernelError> {
    exec::run_checked(
        &programs.nft,
        &["-f", "-"],
        Some(script.as_str().as_bytes()),
        apply_timeout(script.kind()),
    )
    .map(drop)
}

fn apply_timeout(kind: ScriptKind) -> Duration {
    match kind {
        ScriptKind::Rescue => RESCUE_APPLY_TIMEOUT,
        ScriptKind::Full | ScriptKind::Delete => APPLY_TIMEOUT,
    }
}

/// Validates `script` without committing it (`nft -c -f -`).
///
/// # Errors
/// As `apply`.
pub fn check(programs: &Programs, script: &NftScript) -> Result<(), KernelError> {
    exec::run_checked(
        &programs.nft,
        &["-c", "-f", "-"],
        Some(script.as_str().as_bytes()),
        APPLY_TIMEOUT,
    )
    .map(drop)
}

fn owned_args<'a>(flags: &[&'a str]) -> Vec<&'a str> {
    let mut args = flags.to_vec();
    args.extend(["list", "table", OWNED_TABLE_FAMILY, OWNED_TABLE_NAME]);
    args
}

/// True when `nft list table inet geoblock` failed because the table does not exist.
fn reports_absent_table(stderr: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stderr);
    text.contains("No such file or directory")
        && text.contains(&format!(
            "list table {OWNED_TABLE_FAMILY} {OWNED_TABLE_NAME}"
        ))
}

/// Runs a read of the owned table; `Ok(None)` when the table does not exist.
fn read_owned(programs: &Programs, flags: &[&str]) -> Result<Option<Output>, KernelError> {
    let output = exec::run(&programs.nft, &owned_args(flags), None, READ_TIMEOUT)?;
    if output.success() {
        return Ok(Some(output));
    }
    if reports_absent_table(&output.stderr) {
        return Ok(None);
    }
    Err(exec::failure(
        &programs.nft,
        output.status,
        &output.stderr,
        &output.stdout,
    ))
}

fn utf8(bytes: Vec<u8>, what: &str) -> Result<String, KernelError> {
    String::from_utf8(bytes).map_err(|_| KernelError::parse(what, "output is not UTF-8"))
}

/// Removes the element-count annotation nft (1.1.x) appends to the `size` line of a set that
/// holds elements (`size 65536\t# count 2`), even with `-s -t`. Dynamic sets (`acc4/6`) are
/// filled by packets, so without this the listing would change with traffic (pure).
#[must_use]
pub fn stable_listing(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let (body, newline) = match line.strip_suffix('\n') {
            Some(body) => (body, "\n"),
            None => (line, ""),
        };
        let kept = match body.rsplit_once("\t# count ") {
            Some((head, count))
                if head.trim_start().starts_with("size ")
                    && !count.is_empty()
                    && count.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                head
            }
            _ => body,
        };
        out.push_str(kept);
        out.push_str(newline);
    }
    out
}

/// Stateless listing of the owned table without set elements (with `stable_listing` applied),
/// and the SHA-256 of that text.
///
/// # Errors
/// Any `nft` failure other than "table does not exist".
pub fn list_owned(programs: &Programs) -> Result<Option<OwnedListing>, KernelError> {
    let Some(output) = read_owned(programs, &["-s", "-t"])? else {
        return Ok(None);
    };
    let text = stable_listing(&utf8(output.stdout, "nft listing")?);
    let fingerprint = sha256_hex(text.as_bytes());
    Ok(Some(OwnedListing { text, fingerprint }))
}

/// Per-chain counters of rules that carry a `counter`, chains sorted by name.
///
/// # Errors
/// `TableAbsent` when the owned table does not exist; `OutputParse` for unexpected JSON.
pub fn owned_counters(programs: &Programs) -> Result<Vec<ChainCounters>, KernelError> {
    let Some(output) = read_owned(programs, &["-j", "-t"])? else {
        return Err(KernelError::TableAbsent);
    };
    parse_counters(&output.stdout)
}

/// Every nftables table, sorted by family then name.
///
/// # Errors
/// Any `nft` failure; `OutputParse` for an unexpected line.
pub fn list_tables(programs: &Programs) -> Result<Vec<TableId>, KernelError> {
    let output = exec::run_checked(&programs.nft, &["list", "tables"], None, READ_TIMEOUT)?;
    parse_tables(&utf8(output.stdout, "nft list tables")?)
}

/// Every base chain on the input hook of any table, in listing order, with nft's numeric
/// priority (`nft -j list chains`).
///
/// # Errors
/// Any `nft` failure; `OutputParse` for unexpected JSON.
pub fn input_hooks(programs: &Programs) -> Result<Vec<InputHook>, KernelError> {
    let output = exec::run_checked(&programs.nft, &["-j", "list", "chains"], None, READ_TIMEOUT)?;
    parse_input_hooks(&output.stdout)
}

#[derive(Deserialize)]
struct ChainListing {
    nftables: Vec<ChainItem>,
}

#[derive(Deserialize)]
struct ChainItem {
    chain: Option<ListedChain>,
}

#[derive(Deserialize)]
struct ListedChain {
    family: String,
    table: String,
    name: String,
    hook: Option<String>,
    prio: Option<i64>,
    policy: Option<String>,
}

/// Keeps the input-hook base chains of `nft -j list chains` output (pure).
pub(crate) fn parse_input_hooks(json: &[u8]) -> Result<Vec<InputHook>, KernelError> {
    let listing: ChainListing = serde_json::from_slice(json)
        .map_err(|error| KernelError::parse("nft -j list chains", error.to_string()))?;
    listing
        .nftables
        .into_iter()
        .filter_map(|item| item.chain)
        .filter(|chain| chain.hook.as_deref() == Some("input"))
        .map(|chain| {
            Ok(InputHook {
                priority: chain.prio.ok_or_else(|| {
                    KernelError::parse("nft -j list chains", "base chain without prio")
                })?,
                family: chain.family,
                table: chain.table,
                chain: chain.name,
                policy: chain.policy,
            })
        })
        .collect()
}

/// Lists one table (`nft -s [-t] list table <family> <name>`); used by the foreign view.
pub(crate) fn list_table(
    programs: &Programs,
    table: &TableId,
    elements: bool,
) -> Result<Vec<u8>, KernelError> {
    let mut args = vec!["-s"];
    if !elements {
        args.push("-t");
    }
    args.extend(["list", "table", table.family.as_str(), table.name.as_str()]);
    exec::run_checked(&programs.nft, &args, None, READ_TIMEOUT).map(|output| output.stdout)
}

pub(crate) fn parse_tables(text: &str) -> Result<Vec<TableId>, KernelError> {
    let mut tables = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let ["table", family, name] = fields.as_slice() else {
            return Err(KernelError::parse(
                "nft list tables",
                format!("unexpected line {line:?}"),
            ));
        };
        tables.push(TableId {
            family: (*family).to_owned(),
            name: (*name).to_owned(),
        });
    }
    tables.sort();
    tables.dedup();
    Ok(tables)
}

fn json_u64(value: &Value, key: &str) -> Result<u64, KernelError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| KernelError::parse("nft -j counter", format!("missing {key}")))
}

fn verdict_of(expression: &Value) -> Option<String> {
    let object = expression.as_object()?;
    for keyword in ["accept", "drop", "return", "continue", "reject", "queue"] {
        if object.contains_key(keyword) {
            return Some(keyword.to_owned());
        }
    }
    for keyword in ["goto", "jump"] {
        if let Some(target) = object.get(keyword) {
            let chain = target
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Some(format!("{keyword} {chain}"));
        }
    }
    None
}

fn rule_counter(rule: &Value) -> Result<Option<RuleCounter>, KernelError> {
    let mut counter = None;
    let mut log_prefix = None;
    let mut verdict = None;
    let expressions = rule
        .get("expr")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    for expression in expressions {
        if let Some(value) = expression.get("counter") {
            counter = Some((json_u64(value, "packets")?, json_u64(value, "bytes")?));
        } else if let Some(value) = expression.get("log") {
            log_prefix = value
                .get("prefix")
                .and_then(Value::as_str)
                .map(str::to_owned);
        } else if let Some(found) = verdict_of(expression) {
            verdict = Some(found);
        }
    }
    let comment = rule
        .get("comment")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(counter.map(|(packets, bytes)| RuleCounter {
        packets,
        bytes,
        log_prefix,
        verdict,
        comment,
    }))
}

/// Parses `nft -j list table inet geoblock` into per-chain counters (pure).
pub(crate) fn parse_counters(json: &[u8]) -> Result<Vec<ChainCounters>, KernelError> {
    let root: Value = serde_json::from_slice(json)
        .map_err(|error| KernelError::parse("nft -j output", error.to_string()))?;
    let items = root
        .get("nftables")
        .and_then(Value::as_array)
        .ok_or_else(|| KernelError::parse("nft -j output", "no nftables array"))?;
    let owned = |object: &Value| {
        object.get("family").and_then(Value::as_str) == Some(OWNED_TABLE_FAMILY)
            && object.get("table").and_then(Value::as_str) == Some(OWNED_TABLE_NAME)
    };
    let mut chains: BTreeMap<String, Vec<RuleCounter>> = BTreeMap::new();
    for item in items {
        if let Some(chain) = item.get("chain").filter(|chain| owned(chain))
            && let Some(name) = chain.get("name").and_then(Value::as_str)
        {
            chains.entry(name.to_owned()).or_default();
        }
        if let Some(rule) = item.get("rule").filter(|rule| owned(rule)) {
            let name = rule
                .get("chain")
                .and_then(Value::as_str)
                .ok_or_else(|| KernelError::parse("nft -j rule", "missing chain"))?;
            let entry = chains.entry(name.to_owned()).or_default();
            if let Some(counter) = rule_counter(rule)? {
                entry.push(counter);
            }
        }
    }
    Ok(chains
        .into_iter()
        .map(|(chain, rules)| ChainCounters { chain, rules })
        .collect())
}

/// Extracts every `comment "..."` text from a listing, in order.
fn comments(listing: &str) -> Vec<&str> {
    let mut found = Vec::new();
    for line in listing.lines() {
        let mut rest = line;
        while let Some(start) = rest.find("comment \"") {
            let tail = &rest[start + "comment \"".len()..];
            let Some(end) = tail.find('"') else { break };
            found.push(&tail[..end]);
            rest = &tail[end + 1..];
        }
    }
    found
}

/// One marker kind: the value seen, unless two different values were seen.
struct Slot<T> {
    value: Option<T>,
    conflict: bool,
}

impl<T: PartialEq> Slot<T> {
    const fn new() -> Self {
        Self {
            value: None,
            conflict: false,
        }
    }

    /// Records `value` unless a different value was seen before; a conflict is final.
    fn merge(&mut self, value: T) {
        if self.conflict {
            return;
        }
        match &self.value {
            None => self.value = Some(value),
            Some(existing) if *existing == value => {}
            Some(_) => {
                self.value = None;
                self.conflict = true;
            }
        }
    }
}

fn parse_dataset_marker(body: &str) -> Option<(Sha256Hex, u32)> {
    let (sha, layout) = body.strip_prefix("dataset=")?.split_once(" layout=")?;
    if layout.is_empty() || !layout.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some((Sha256Hex::parse(sha).ok()?, layout.parse().ok()?))
}

fn parse_policy_marker(body: &str) -> Option<(Sha256Hex, Family)> {
    let (sha, family) = body.strip_prefix("policy=")?.split_once(" family=")?;
    let family = match family {
        "4" => Family::V4,
        "6" => Family::V6,
        _ => return None,
    };
    Some((Sha256Hex::parse(sha).ok()?, family))
}

/// Parses the owned markers from a listing (pure). Malformed markers are ignored; two markers
/// of the same kind with different values yield `None` for that kind.
#[must_use]
pub fn markers(listing: &str) -> Markers {
    let mut rescue = false;
    let mut dataset_sha256 = Slot::new();
    let mut layout = Slot::new();
    let mut policy_hash4 = Slot::new();
    let mut policy_hash6 = Slot::new();
    for comment in comments(listing) {
        let Some(body) = comment.strip_prefix(MARKER_PREFIX) else {
            continue;
        };
        if body == "rescue" {
            rescue = true;
        } else if let Some((sha, version)) = parse_dataset_marker(body) {
            dataset_sha256.merge(sha);
            layout.merge(version);
        } else if let Some((sha, family)) = parse_policy_marker(body) {
            match family {
                Family::V4 => policy_hash4.merge(sha),
                Family::V6 => policy_hash6.merge(sha),
            }
        }
    }
    Markers {
        dataset_sha256: dataset_sha256.value,
        layout: layout.value,
        policy_hash4: policy_hash4.value,
        policy_hash6: policy_hash6.value,
        rescue,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    fn listing(dataset: &str, policy4: &str, policy6: &str) -> String {
        format!(
            "table inet geoblock {{\n\tchain dflt4 {{\n\t\tcounter accept comment \"nft-geoblock:policy={policy4} family=4\"\n\t}}\n\n\tchain dflt6 {{\n\t\tcounter drop comment \"nft-geoblock:policy={policy6} family=6\"\n\t}}\n\n\tchain input {{\n\t\ttype filter hook input priority filter - 5; policy accept;\n\t\tct state established,related accept comment \"nft-geoblock:dataset={dataset} layout=1\"\n\t}}\n}}\n"
        )
    }

    #[test]
    fn markers_of_a_full_table() {
        let parsed = markers(&listing(A, B, B));
        assert_eq!(
            parsed.dataset_sha256.as_ref().map(Sha256Hex::as_str),
            Some(A)
        );
        assert_eq!(parsed.layout, Some(1));
        assert_eq!(parsed.policy_hash4.as_ref().map(Sha256Hex::as_str), Some(B));
        assert_eq!(parsed.policy_hash6.as_ref().map(Sha256Hex::as_str), Some(B));
        assert!(!parsed.rescue);
    }

    #[test]
    fn families_are_kept_apart() {
        let parsed = markers(&listing(A, B, C));
        assert_eq!(parsed.policy_hash4.as_ref().map(Sha256Hex::as_str), Some(B));
        assert_eq!(parsed.policy_hash6.as_ref().map(Sha256Hex::as_str), Some(C));
    }

    #[test]
    fn rescue_and_absent_markers() {
        let text = "table inet geoblock {\n\tchain input {\n\t\tcounter drop comment \"nft-geoblock:rescue\"\n\t}\n}\n";
        let parsed = markers(text);
        assert!(parsed.rescue);
        assert_eq!(parsed.dataset_sha256, None);
        assert_eq!(parsed.policy_hash4, None);
        assert_eq!(markers(""), Markers::default());
    }

    #[test]
    fn malformed_markers_are_ignored() {
        for body in [
            format!("nft-geoblock:dataset={} layout=1", &A[..63]),
            format!("nft-geoblock:dataset={} layout=", A),
            format!("nft-geoblock:dataset={} layout=x1", A),
            format!("nft-geoblock:dataset={} layout=1", A.to_uppercase()),
            format!("nft-geoblock:policy={} family=5", B),
            format!("nft-geoblock:policy={} family=4 ", B),
            "nft-geoblock:rescue2".to_owned(),
            format!("nft-geoblok:policy={} family=4", B),
        ] {
            let text = format!("\t\tcounter accept comment \"{body}\"\n");
            assert_eq!(markers(&text), Markers::default(), "{body}");
        }
    }

    #[test]
    fn conflicting_markers_are_none() {
        let text = format!(
            "{}\t\taccept comment \"nft-geoblock:policy={C} family=4\"\n",
            listing(A, B, B)
        );
        let parsed = markers(&text);
        assert_eq!(parsed.policy_hash4, None);
        assert_eq!(parsed.policy_hash6.as_ref().map(Sha256Hex::as_str), Some(B));
        // A third, equal-to-first value must not resurrect the conflicted slot.
        let again = format!("{text}\t\taccept comment \"nft-geoblock:policy={B} family=4\"\n");
        assert_eq!(markers(&again).policy_hash4, None);
    }

    #[test]
    fn several_comments_on_one_line() {
        let text = format!(
            "comment \"x\" comment \"nft-geoblock:dataset={A} layout=12\" comment \"nft-geoblock:rescue\""
        );
        let parsed = markers(&text);
        assert_eq!(parsed.layout, Some(12));
        assert!(parsed.rescue);
    }

    #[test]
    fn stable_listing_drops_only_size_counts() {
        let raw = "table inet geoblock {\n\tset acc4 {\n\t\ttype ipv4_addr . inet_service\n\t\tsize 65536\t# count 2\n\t\tflags dynamic,timeout\n\t}\n\tchain c {\n\t\tcounter drop comment \"x\t# count 3\"\n\t\tsize\t# count 4\n\t}\n}";
        let want = "table inet geoblock {\n\tset acc4 {\n\t\ttype ipv4_addr . inet_service\n\t\tsize 65536\n\t\tflags dynamic,timeout\n\t}\n\tchain c {\n\t\tcounter drop comment \"x\t# count 3\"\n\t\tsize\t# count 4\n\t}\n}";
        assert_eq!(stable_listing(raw), want);
        assert_eq!(stable_listing(want), want);
        assert_eq!(
            stable_listing("\t\tsize 1\t# count \n"),
            "\t\tsize 1\t# count \n"
        );
    }

    #[test]
    fn absent_table_is_recognised_only_for_the_owned_table() {
        let absent = b"Error: No such file or directory\nlist table inet geoblock\n                ^^^^^^^^^^^^^^\n";
        assert!(reports_absent_table(absent));
        assert!(!reports_absent_table(
            b"Error: Operation not permitted\nlist table inet geoblock\n"
        ));
        assert!(!reports_absent_table(
            b"Error: No such file or directory\nlist table ip filter\n"
        ));
    }

    #[test]
    fn tables_are_parsed_and_sorted() {
        let tables =
            parse_tables("table ip6 filter\ntable inet geoblock\ntable ip filter\n\n").unwrap();
        let names: Vec<String> = tables
            .iter()
            .map(|table| format!("{} {}", table.family, table.name))
            .collect();
        assert_eq!(names, ["inet geoblock", "ip filter", "ip6 filter"]);
        assert!(parse_tables("table ip\n").is_err());
    }

    #[test]
    fn counters_from_captured_json() {
        let json = include_bytes!("../tests/fixtures/owned-counters.json");
        let chains = parse_counters(json).unwrap();
        let names: Vec<&str> = chains.iter().map(|chain| chain.chain.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
        let input = chains.iter().find(|chain| chain.chain == "input").unwrap();
        assert!(input.rules.is_empty(), "input rules carry no counter");
        let early = chains.iter().find(|chain| chain.chain == "early").unwrap();
        assert!(early.rules.is_empty(), "early rules carry no counter");
        let allow = chains.iter().find(|chain| chain.chain == "allow4").unwrap();
        assert_eq!(allow.rules.len(), 2);
        assert_eq!(
            allow.rules[0].log_prefix.as_deref(),
            Some("GEOBLOCK-ACCEPT")
        );
        assert_eq!(allow.rules[0].verdict, None);
        assert_eq!(allow.rules[1].verdict.as_deref(), Some("accept"));
        assert!(
            allow.rules[1].packets > 0,
            "fixture was captured after KR traffic"
        );
        let dflt4 = chains.iter().find(|chain| chain.chain == "dflt4").unwrap();
        assert_eq!(
            dflt4.rules[1].comment.as_deref(),
            Some(format!("nft-geoblock:policy={B} family=4").as_str())
        );
        let deny = chains.iter().find(|chain| chain.chain == "deny4").unwrap();
        assert_eq!(deny.rules[1].verdict.as_deref(), Some("drop"));
    }

    #[test]
    fn input_hooks_keep_the_numeric_priority_of_every_family() {
        let json = br#"{"nftables":[{"metainfo":{"version":"1.1.1","json_schema_version":1}},{"chain":{"family":"bridge","table":"br","name":"in","handle":1,"type":"filter","hook":"input","prio":-200,"policy":"accept"}},{"chain":{"family":"inet","table":"geoblock","name":"input","handle":2,"type":"filter","hook":"input","prio":-5,"policy":"accept"}},{"chain":{"family":"ip","table":"filter","name":"FORWARD","handle":3,"type":"filter","hook":"forward","prio":0,"policy":"drop"}},{"chain":{"family":"ip","table":"filter","name":"DOCKER","handle":4}}]}"#;
        let hooks = parse_input_hooks(json).unwrap();
        let found: Vec<(&str, &str, i64)> = hooks
            .iter()
            .map(|hook| (hook.family.as_str(), hook.chain.as_str(), hook.priority))
            .collect();
        assert_eq!(found, [("bridge", "in", -200), ("inet", "input", -5)]);
        assert_eq!(hooks[0].policy.as_deref(), Some("accept"));
        assert!(parse_input_hooks(br#"{"nftables":[{"chain":{"family":"ip","table":"t","name":"c","hook":"input"}}]}"#).is_err());
        assert!(parse_input_hooks(b"{}").is_err());
    }

    #[test]
    fn counters_reject_malformed_json() {
        assert!(parse_counters(b"{}").is_err());
        assert!(parse_counters(b"not json").is_err());
        let bad = br#"{"nftables":[{"rule":{"family":"inet","table":"geoblock","chain":"x","expr":[{"counter":{"packets":1}}]}}]}"#;
        assert!(parse_counters(bad).is_err());
        let foreign = br#"{"nftables":[{"rule":{"family":"ip","table":"filter","chain":"INPUT","expr":[{"counter":{"packets":1,"bytes":2}}]}}]}"#;
        assert!(parse_counters(foreign).unwrap().is_empty());
    }
}
