//! Contract: doctor sections built from stateless table listings: input-hook order and the
//! foreign tables.
//! Inputs: `Ctx`; the foreign view (`foreign::view(elements=false)`) and
//! the input-hook base chains (`nft::input_hooks`). Outputs: `HooksSection`,
//! `ForeignTablesSection`.
//! Invariants: every base chain with `hook input` in any table and family is listed with the
//! numeric priority nft reports; `filter_input_rules` lists the rule lines of
//! `ip filter`/`ip6 filter` chain `INPUT` (pure, tested).
//! Must not: write the kernel.

use geoblock_core::script::{OWNED_TABLE_FAMILY, OWNED_TABLE_NAME};
use geoblock_kernel::foreign::{self, ForeignView};
use geoblock_kernel::nft;

use super::sections::{ForeignTableEntry, ForeignTablesSection, HooksSection};
use crate::ctx::Ctx;

pub(super) fn foreign_tables(ctx: &Ctx) -> (ForeignTablesSection, Option<ForeignView>) {
    match foreign::view(&ctx.programs, false) {
        Ok(view) => (
            ForeignTablesSection {
                ok: true,
                error: None,
                digest: Some(view.digest.clone()),
                tables: view
                    .tables
                    .iter()
                    .map(|t| ForeignTableEntry {
                        family: t.family.clone(),
                        name: t.name.clone(),
                        sha256: t.sha256.clone(),
                    })
                    .collect(),
            },
            Some(view),
        ),
        Err(error) => (
            ForeignTablesSection {
                error: Some(error.to_string()),
                ..ForeignTablesSection::default()
            },
            None,
        ),
    }
}

/// Rule lines of chain `INPUT` in a listing.
pub(crate) fn input_rules(text: &str) -> Vec<String> {
    let mut inside = false;
    let mut rules = Vec::new();
    for line in text.lines() {
        if line == "\tchain INPUT {" {
            inside = true;
            continue;
        }
        if !inside {
            continue;
        }
        if line == "\t}" {
            break;
        }
        let body = line.trim();
        if !body.is_empty() && !body.starts_with("type ") {
            rules.push(body.to_owned());
        }
    }
    rules
}

pub(super) fn hooks(ctx: &Ctx, view: Option<&ForeignView>) -> HooksSection {
    let mut section = HooksSection::default();
    match nft::input_hooks(&ctx.programs) {
        Ok(mut hooks) => {
            section.ok = true;
            section.owned_priority = hooks
                .iter()
                .find(|hook| hook.family == OWNED_TABLE_FAMILY && hook.table == OWNED_TABLE_NAME)
                .map(|hook| hook.priority);
            hooks.sort_by(|a, b| {
                (a.priority, &a.family, &a.table, &a.chain)
                    .cmp(&(b.priority, &b.family, &b.table, &b.chain))
            });
            section.input_hooks = hooks;
        }
        Err(error) => section.error = Some(error.to_string()),
    }
    let Some(view) = view else {
        section.ok = false;
        section
            .error
            .get_or_insert_with(|| "the foreign tables could not be listed".to_owned());
        return section;
    };
    for table in &view.tables {
        let side = match (table.family.as_str(), table.name.as_str()) {
            ("ip", "filter") => &mut section.filter_input_rules.v4,
            ("ip6", "filter") => &mut section.filter_input_rules.v6,
            _ => continue,
        };
        let rules = input_rules(&table.text);
        if !rules.is_empty() {
            *side = Some(rules);
        }
    }
    section
}

#[cfg(test)]
mod tests {
    use super::input_rules;

    #[test]
    fn input_rules_are_the_rule_lines_of_chain_input() {
        let text = "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiifname \"eth9\" counter accept\n\t}\n\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\n\tchain DOCKER {\n\t}\n}\n";
        assert_eq!(
            input_rules(text),
            vec!["iifname \"eth9\" counter accept".to_owned()]
        );
        let owned = "table inet geoblock {\n\tchain input {\n\t\ttype filter hook input priority filter - 5; policy accept;\n\t\tct state established,related accept\n\t}\n}\n";
        assert!(input_rules(owned).is_empty());
    }
}
