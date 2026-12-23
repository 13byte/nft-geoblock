//! Contract: a byte-stable view of every nftables table this tool does not own.
//! Inputs: `Programs`; `elements` selects whether set elements are listed (`-t` when false).
//! Outputs: `ForeignView`: every table except `inet geoblock`, sorted by family and name,
//! each with its stateless listing and SHA-256, plus a digest over all of them.
//! Strict and volatile parts: Docker, libvirt and the kernel's own NAT handling rewrite some
//! objects on their own (a container start), so `digest` covers only the strict part of each
//! table (`strict_sha256`): every table except `ip|ip6 nat|raw|mangle` and `libvirt_*` (whose
//! `strict_sha256` is null), and of `ip filter`/`ip6 filter` everything but the `FORWARD` and
//! `DOCKER*` chains (the split `scripts/netns-test.sh` uses for the host digests).
//! `full_digest` covers every table's whole listing (`sha256`), volatile parts included.
//! Invariants: listings are stateless (`-s`), so counters never change the view; the strict
//! part only removes whole chain blocks and keeps nft's one-blank-line item separation. Each
//! table is listed by its name; one whose name nft cannot read (a keyword, a leading digit, a
//! blank: other programs create such tables over netlink) is taken out of a listing of its
//! family, which gives the same text. A table that is gone by the time it is listed is left out;
//! any other failure to list one is an error.
//! Must not: write the kernel; list the owned table by name, or keep any of it from a listing of
//! the family; give nft a name that is not one word (nft reads its arguments as command text).

use geoblock_core::script::{OWNED_TABLE_FAMILY, OWNED_TABLE_NAME};
use serde::Serialize;

use geoblock_core::canon::{Sha256Hex, sha256_hex};

use crate::error::KernelError;
use crate::nft::{self, TableId};
use crate::programs::Programs;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForeignTable {
    pub family: String,
    pub name: String,
    /// SHA-256 of `text`.
    pub sha256: Sha256Hex,
    /// SHA-256 of the strict part of `text`; null for a table other software rewrites.
    pub strict_sha256: Option<Sha256Hex>,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ForeignView {
    pub tables: Vec<ForeignTable>,
    /// Over the strict parts (`strict_sha256`) of every table.
    pub digest: Sha256Hex,
    /// Over the whole listings (`sha256`) of every table.
    pub full_digest: Sha256Hex,
}

/// True for a table other software rewrites as a whole.
fn volatile_table(table: &TableId) -> bool {
    matches!(
        (table.family.as_str(), table.name.as_str()),
        ("ip" | "ip6", "nat" | "raw" | "mangle")
    ) || table.name.starts_with("libvirt_")
}

/// True for a chain of `ip filter`/`ip6 filter` other software rewrites.
fn volatile_chain(name: &str) -> bool {
    name == "FORWARD" || name.starts_with("DOCKER")
}

/// True for `ip filter` and `ip6 filter`, whose `FORWARD` and `DOCKER*` chains are volatile.
fn filter_table(table: &TableId) -> bool {
    matches!(
        (table.family.as_str(), table.name.as_str()),
        ("ip" | "ip6", "filter")
    )
}

/// Name of the chain a `\tchain NAME {` line opens.
fn chain_header(line: &str) -> Option<&str> {
    line.strip_prefix("\tchain ")?.strip_suffix(" {")
}

/// The strict part of an `ip filter`/`ip6 filter` listing: without its volatile chains (pure).
fn strict_filter(text: &str) -> String {
    filter_items(text, |item| {
        match item.first().and_then(|line| chain_header(line)) {
            Some(name) if volatile_chain(name) => None,
            _ => Some(item.to_vec()),
        }
    })
}

/// Rewrites the items (maximal runs of non-empty lines) of a `table ... { ... }` listing with
/// `keep` (pure); text of another shape is returned unchanged.
fn filter_items<'a>(text: &'a str, keep: impl Fn(&[&'a str]) -> Option<Vec<&'a str>>) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    // Expected: "table x y {", items, "}", "" (trailing newline).
    let (Some(header), Some(&"}"), Some(&"")) = (
        lines.first(),
        lines.len().checked_sub(2).and_then(|i| lines.get(i)),
        lines.last(),
    ) else {
        return text.to_owned();
    };
    if !header.starts_with("table ") || !header.ends_with(" {") {
        return text.to_owned();
    }
    let body = &lines[1..lines.len() - 2];
    // Group into items: maximal runs of non-empty lines.
    let mut items: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    for line in body {
        if line.is_empty() {
            if !current.is_empty() {
                items.push(std::mem::take(&mut current));
            }
        } else {
            current.push(line);
        }
    }
    if !current.is_empty() {
        items.push(current);
    }
    let kept: Vec<Vec<&str>> = items.iter().filter_map(|item| keep(item)).collect();
    let mut out = String::with_capacity(text.len());
    out.push_str(header);
    out.push('\n');
    for (index, item) in kept.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        for line in item {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("}\n");
    out
}

/// The listing of `table`; `None` when the table is gone.
fn listing(
    programs: &Programs,
    table: &TableId,
    elements: bool,
) -> Result<Option<Vec<u8>>, KernelError> {
    let by_name =
        nft::has_plain_name(table).then(|| nft::list_table(programs, table, elements).map(Some));
    let listed = match by_name {
        Some(listed) if !listed.as_ref().is_err_and(nft::is_syntax_error) => listed,
        _ => nft::list_table_of_ruleset(programs, table, elements),
    };
    if matches!(listed, Ok(Some(_))) {
        return listed;
    }
    if nft::list_tables(programs).is_ok_and(|tables| !tables.contains(table)) {
        return Ok(None);
    }
    listed?;
    Err(KernelError::parse(
        "nft list ruleset",
        format!("table {} {} is not in it", table.family, table.name),
    ))
}

/// Lists every foreign table.
///
/// # Errors
/// Any `nft` failure or non-UTF-8 output.
pub fn view(programs: &Programs, elements: bool) -> Result<ForeignView, KernelError> {
    let mut tables = Vec::new();
    let mut summary = String::new();
    let mut full = String::new();
    for table in nft::list_tables(programs)? {
        if table.family == OWNED_TABLE_FAMILY && table.name == OWNED_TABLE_NAME {
            continue;
        }
        let Some(raw) = listing(programs, &table, elements)? else {
            continue;
        };
        let text = String::from_utf8(raw)
            .map_err(|_| KernelError::parse("nft table listing", "not UTF-8"))?;
        // Without elements, a dynamic set's `# count N` annotation is element state too.
        let text = if elements {
            text
        } else {
            nft::stable_listing(&text)
        };
        let sha256 = sha256_hex(text.as_bytes());
        let strict_sha256 = if filter_table(&table) {
            Some(sha256_hex(strict_filter(&text).as_bytes()))
        } else if volatile_table(&table) {
            None
        } else {
            Some(sha256.clone())
        };
        let line = |digest: Option<&Sha256Hex>| {
            format!(
                "{} {} {}\n",
                table.family,
                table.name,
                digest.map_or("volatile", Sha256Hex::as_str)
            )
        };
        summary.push_str(&line(strict_sha256.as_ref()));
        full.push_str(&line(Some(&sha256)));
        tables.push(ForeignTable {
            family: table.family,
            name: table.name,
            sha256,
            strict_sha256,
            text,
        });
    }
    Ok(ForeignView {
        tables,
        digest: sha256_hex(summary.as_bytes()),
        full_digest: sha256_hex(full.as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_part_drops_only_forward_and_docker_chains() {
        let text = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n\n\tchain FORWARD {\n\t\tcounter jump DOCKER\n\t}\n\n\tchain DOCKER-USER {\n\t\treturn\n\t}\n\n\tchain OUTPUT_X {\n\t\taccept\n\t}\n}\n";
        let want = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n\n\tchain OUTPUT_X {\n\t\taccept\n\t}\n}\n";
        assert_eq!(strict_filter(text), want);
        let id = |family: &str, name: &str| TableId {
            family: family.into(),
            name: name.into(),
        };
        assert!(volatile_table(&id("ip", "nat")) && volatile_table(&id("ip6", "mangle")));
        assert!(volatile_table(&id("ip", "libvirt_network")));
        assert!(!volatile_table(&id("ip", "filter")) && !volatile_table(&id("inet", "sshguard")));
    }

    #[test]
    fn unexpected_shapes_are_returned_unchanged() {
        for text in ["", "garbage", "table ip filter {\n}", "chain x {\n}\n"] {
            assert_eq!(strict_filter(text), text);
        }
        let only_volatile = "table ip filter {\n\tchain FORWARD {\n\t\tdrop\n\t}\n}\n";
        assert_eq!(strict_filter(only_volatile), "table ip filter {\n}\n");
    }
}
