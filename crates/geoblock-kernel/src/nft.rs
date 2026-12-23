//! Contract: the only module that writes nftables, and the reader of the owned table.
//! Inputs: `Programs`; a `TableBatch` (`crate::netlink`, whose only constructor writes the name
//! of the owned table) for the full table; rendered `NftScript` values (only `geoblock-core` can
//! build them, and its constructor guarantees they name only `inet geoblock`) for the rescue
//! table and for checks; raw `nft` output.
//! Outputs: replace/apply/check results, the stateless owned listing and its fingerprint, rule
//! counters, the table list, the input-hook base chains with nft's numeric priorities, and the
//! markers and the default verdicts parsed from a listing (pure), whether a set of the
//! owned table holds an address, and the listing with handles that tells whether the table
//! stayed the same meanwhile.
//! Invariants: every write is a `TableBatch` (`replace`, no program involved) or an `NftScript`
//! through `nft -f -` (`apply`), one transaction each. `replace` first asks `nft` for its
//! version: without an `nft` that runs nothing is written, so a refusing one (`GEOBLOCK_NFT`, as
//! the tests set it) keeps the kernel as it is. It asks for nothing more: an `nft` that runs but
//! cannot list the owned table must not keep a host unfiltered. Listing reads use `-s -t` so packet traffic and set elements never change the
//! fingerprint; a missing owned table is `None`/`TableAbsent`, distinct from any other `nft` failure.
//! Must not: accept a script as a plain string, name another table in a write, run
//! `nft flush ruleset`.

use std::collections::BTreeMap;
use std::time::Duration;

use geoblock_core::action::Verdict;
use geoblock_core::canon::{Sha256Hex, sha256_hex};
use geoblock_core::compile::plan::SetName;
use geoblock_core::net::{Addr, Family};
use geoblock_core::script::{NftScript, OWNED_TABLE_FAMILY, OWNED_TABLE_NAME, ScriptKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::KernelError;
use crate::exec::{self, Output, STDOUT_CAP};
use crate::netlink::{TableBatch, commit};
use crate::programs::Programs;

/// Upper bound for `nft` to check, or to apply, the text of a full table.
pub const APPLY_TIMEOUT: Duration = Duration::from_secs(120);
/// Upper bound for applying the rescue table (a few rules, no sets), short so the boot path
/// still installs it in time after a full apply that failed late
/// (see the timing in the contract of `geoblock_ops::boot`).
pub const RESCUE_APPLY_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound for `nft --version`, which does not touch the kernel.
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(10);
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

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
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

/// Replaces the owned table by `batch` in one transaction, once `nft` told its version (see the
/// module contract).
///
/// # Errors
/// `ProgramMissing`, `ProgramFailed`, `Timeout`, `Io` or `OutputParse` when `nft` does not run,
/// and then nothing was sent; `Netlink` with the errno and the refused object,
/// and then the previous table is in place (`crate::netlink::commit` for a lost answer).
pub fn replace(programs: &Programs, batch: TableBatch) -> Result<(), KernelError> {
    let version = exec::run_checked(&programs.nft, &["--version"], None, VERSION_TIMEOUT)?;
    if !version.stdout.starts_with(b"nftables ") {
        return Err(KernelError::parse("nft --version", "this is not nft"));
    }
    commit(batch)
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

/// The listing of `list_owned` with the handles of the table and of everything in it, `None`
/// without a table. A table, chain, rule or set that is made again gets another handle, so two
/// equal listings are of one table that was not replaced, with the same content except for its
/// elements. An edit that was undone in between does not show.
///
/// # Errors
/// As `list_owned`.
pub fn list_owned_handles(programs: &Programs) -> Result<Option<String>, KernelError> {
    read_owned(programs, &["-a", "-s", "-t"])?
        .map(|output| Ok(stable_listing(&utf8(output.stdout, "nft listing")?)))
        .transpose()
}

/// Whether the element set `set` of the owned table holds `address` (`nft get element`).
/// `false` is certain only when the table was there all the time: nft has the same words for a
/// table that went away after it read its cache. A caller that relies on it compares
/// `list_owned_handles` from before and after.
///
/// # Errors
/// Any other `nft` failure, a table or set missing from the start included.
pub fn owned_set_holds(
    programs: &Programs,
    set: SetName,
    address: Addr,
) -> Result<bool, KernelError> {
    let element = format!("{{ {address} }}");
    let args = [
        "get",
        "element",
        OWNED_TABLE_FAMILY,
        OWNED_TABLE_NAME,
        set.as_str(),
        element.as_str(),
    ];
    let output = exec::run(&programs.nft, &args, None, READ_TIMEOUT)?;
    if output.success() {
        return Ok(true);
    }
    if reports_absent_element(&output.stderr) {
        return Ok(false);
    }
    Err(exec::failure(
        &programs.nft,
        output.status,
        &output.stderr,
        &output.stdout,
    ))
}

/// True when the kernel answered `nft get element` with ENOENT: no such element, or a table or
/// set that went away under nft. One that was missing before is found by nft itself, which words
/// it without the first half.
fn reports_absent_element(stderr: &[u8]) -> bool {
    String::from_utf8_lossy(stderr).contains("Could not process rule: No such file or directory")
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

/// Every nftables table, sorted by family then name (`nft -j list tables`: only JSON is
/// unambiguous for every name the kernel accepts).
///
/// # Errors
/// Any `nft` failure; `OutputParse` for unexpected JSON.
pub fn list_tables(programs: &Programs) -> Result<Vec<TableId>, KernelError> {
    let output = exec::run_checked(&programs.nft, &["-j", "list", "tables"], None, READ_TIMEOUT)?;
    parse_tables(&output.stdout)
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

fn listing_flags(elements: bool) -> &'static [&'static str] {
    if elements { &["-s"] } else { &["-s", "-t"] }
}

/// Lists one table (`nft -s [-t] list table <family> <name>`); used by the foreign view. The
/// name must be one `has_plain_name` accepts: nft reads its arguments as command text.
pub(crate) fn list_table(
    programs: &Programs,
    table: &TableId,
    elements: bool,
) -> Result<Vec<u8>, KernelError> {
    let mut args = listing_flags(elements).to_vec();
    args.extend(["list", "table", table.family.as_str(), table.name.as_str()]);
    exec::run_checked(&programs.nft, &args, None, READ_TIMEOUT).map(|output| output.stdout)
}

/// True when the name of `table` is made like an nft identifier, so that it stays one word of a
/// command. nft still refuses such a name when it is one of its keywords (`is_syntax_error`).
pub(crate) fn has_plain_name(table: &TableId) -> bool {
    let mut bytes = table.name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
}

/// True when nft could not read the command it was given.
pub(crate) fn is_syntax_error(error: &KernelError) -> bool {
    matches!(error, KernelError::ProgramFailed { stderr, .. } if stderr.contains("syntax error"))
}

/// Lists one table whose name nft cannot read, as its part of
/// `nft -s [-t] list ruleset <family>`; `None` when the listing does not hold it. Everything
/// else, the owned table among it, is dropped while it arrives.
pub(crate) fn list_table_of_ruleset(
    programs: &Programs,
    table: &TableId,
    elements: bool,
) -> Result<Option<Vec<u8>>, KernelError> {
    let mut args = listing_flags(elements).to_vec();
    args.extend(["list", "ruleset", table.family.as_str()]);
    let mut part = TablePart::new(table);
    let output = exec::stream(&programs.nft, &args, None, READ_TIMEOUT, |chunk| {
        part.push(chunk);
    })?;
    exec::checked(&programs.nft, output)?;
    if part.overflowed {
        return Err(KernelError::parse(
            format!("table {} {}", table.family, table.name),
            format!("larger than {STDOUT_CAP} bytes"),
        ));
    }
    Ok(part.found.then_some(part.text))
}

/// Picks the block of one table out of a ruleset listing that arrives in pieces: the lines from
/// `table <family> <name> {` to the next line that is only `}` (what is inside is indented).
struct TablePart {
    header: Vec<u8>,
    line: Vec<u8>,
    text: Vec<u8>,
    inside: bool,
    found: bool,
    overflowed: bool,
}

impl TablePart {
    fn new(table: &TableId) -> Self {
        Self {
            header: format!("table {} {} {{", table.family, table.name).into_bytes(),
            line: Vec::new(),
            text: Vec::new(),
            inside: false,
            found: false,
            overflowed: false,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        for piece in chunk.split_inclusive(|byte| *byte == b'\n') {
            self.line.extend_from_slice(piece);
            if piece.ends_with(b"\n") {
                self.end_line();
                self.line.clear();
            }
        }
    }

    fn end_line(&mut self) {
        if !self.inside {
            // After the brace nft may print a comment (`# progname nft`).
            let rest = self.line.strip_prefix(self.header.as_slice());
            if !rest.is_some_and(|rest| rest == b"\n" || rest.starts_with(b" # ")) {
                return;
            }
            self.inside = true;
            self.found = true;
        }
        let size = u64::try_from(self.text.len() + self.line.len()).unwrap_or(u64::MAX);
        if size > STDOUT_CAP {
            self.overflowed = true;
        } else {
            self.text.extend_from_slice(&self.line);
        }
        self.inside = self.line != b"}\n";
    }
}

#[derive(Deserialize)]
struct TableListing {
    nftables: Vec<TableItem>,
}

#[derive(Deserialize)]
struct TableItem {
    table: Option<TableId>,
}

/// The tables of `nft -j list tables` output, sorted (pure).
pub(crate) fn parse_tables(json: &[u8]) -> Result<Vec<TableId>, KernelError> {
    let listing: TableListing = serde_json::from_slice(json)
        .map_err(|error| KernelError::parse("nft -j list tables", error.to_string()))?;
    let mut tables: Vec<TableId> = listing
        .nftables
        .into_iter()
        .filter_map(|item| item.table)
        .collect();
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

/// The verdict of the default chain of `family` in a listing of the owned table (pure): that of
/// the rule carrying the family's policy marker. `None` without exactly one such rule.
#[must_use]
pub fn default_verdict(listing: &str, family: Family) -> Option<Verdict> {
    let mut found = listing.lines().filter_map(|line| {
        let (rule, comment) = line.split_once(" comment \"")?;
        let body = comment.strip_suffix('"')?.strip_prefix(MARKER_PREFIX)?;
        parse_policy_marker(body)
            .filter(|(_, marked)| *marked == family)
            .map(|_| rule)
    });
    let rule = found.next()?;
    if found.next().is_some() {
        return None;
    }
    match rule.split_whitespace().next_back()? {
        "accept" => Some(Verdict::Accept),
        "drop" => Some(Verdict::Drop),
        _ => None,
    }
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
    fn default_verdicts_are_those_of_the_marked_rules() {
        let text = listing(A, B, B);
        assert_eq!(default_verdict(&text, Family::V4), Some(Verdict::Accept));
        assert_eq!(default_verdict(&text, Family::V6), Some(Verdict::Drop));
        assert_eq!(
            default_verdict("table inet geoblock {\n}\n", Family::V4),
            None
        );
        let twice = format!("{text}{text}");
        assert_eq!(default_verdict(&twice, Family::V4), None);
        let limited = text.replace("counter accept", "limit rate 1/second");
        assert_eq!(default_verdict(&limited, Family::V4), None);
    }

    /// The words of nft 1.1: the kernel has no such element, or nft no such set.
    #[test]
    fn a_missing_element_is_told_from_a_missing_set() {
        assert!(reports_absent_element(
            b"Error: Could not process rule: No such file or directory\nget element inet geoblock src4 { 198.51.100.1 }\n"
        ));
        assert!(!reports_absent_element(
            b"Error: No such file or directory\nget element inet geoblock src4 { 198.51.100.1 }\n"
        ));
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

    fn table(family: &str, name: &str) -> TableId {
        TableId {
            family: family.into(),
            name: name.into(),
        }
    }

    #[test]
    fn tables_are_parsed_and_sorted() {
        let json = br#"{"nftables": [{"metainfo": {"version": "1.1.7", "json_schema_version": 1}}, {"table": {"family": "ip6", "name": "filter", "handle": 1}}, {"table": {"family": "inet", "name": "geoblock", "handle": 2}}, {"table": {"family": "ip", "name": "my \"table\"", "handle": 3}}]}"#;
        assert_eq!(
            parse_tables(json).unwrap(),
            [
                table("inet", "geoblock"),
                table("ip", "my \"table\""),
                table("ip6", "filter")
            ]
        );
        assert!(parse_tables(b"table ip filter\n").is_err());
        assert!(parse_tables(br#"{"nftables": [{"table": {"family": "ip"}}]}"#).is_err());
    }

    /// nft splits its arguments again: a name with a separator would be a command of its own.
    #[test]
    fn only_names_that_stay_one_word_are_given_to_nft() {
        for name in ["filter", "nm-shared-br0", "io.systemd.nat", "_x", "counter"] {
            assert!(has_plain_name(&table("ip", name)), "{name:?}");
        }
        for name in [
            "",
            "4in6",
            "my table",
            "x;flush ruleset",
            "x\nflush",
            "\"q\"",
            "a{",
            "\u{fc}",
        ] {
            assert!(!has_plain_name(&table("ip", name)), "{name:?}");
        }
    }

    #[test]
    fn a_table_is_picked_out_of_a_ruleset_however_it_is_cut() {
        let wanted = "table inet 4in6 { # progname nft\n\tset s {\n\t\ttype ipv4_addr\n\t}\n}\n";
        let ruleset = format!(
            "table inet 4in6x {{\n\tchain c {{\n\t}}\n}}\n{wanted}table inet geoblock {{\n}}\n"
        );
        for size in [1, 7, ruleset.len()] {
            let picked = |name| {
                let mut part = TablePart::new(&table("inet", name));
                for chunk in ruleset.as_bytes().chunks(size) {
                    part.push(chunk);
                }
                (part.found, String::from_utf8(part.text).unwrap())
            };
            assert_eq!(picked("4in6"), (true, wanted.to_owned()));
            assert_eq!(picked("4in"), (false, String::new()));
        }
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
