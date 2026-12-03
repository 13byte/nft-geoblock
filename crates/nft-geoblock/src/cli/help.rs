//! Contract: English help text generated from `spec::COMMANDS`.
//! Inputs: a help topic (none, a group such as `admin`, or a command name).
//! Outputs: plain text ending with a newline.
//! Invariants: every documented command and flag appears in the help of its topic; output is
//! deterministic (spec order); the usage line of a command is `usage_line`.
//! Must not: print or read anything.

use core::fmt::Write as _;

use crate::cli::spec::{self, COMMANDS, CommandSpec, FlagSpec, GLOBAL_FLAGS};
use crate::exit::ExitStatus;

/// `nft-geoblock allow CC [--duration D] [--reason TEXT]`: arguments, required flags, then the
/// optional flags in brackets.
#[must_use]
pub fn usage_line(spec: &CommandSpec) -> String {
    let mut line = format!("nft-geoblock {}", spec.name);
    for arg in spec.args {
        line.push(' ');
        line.push_str(arg.name);
    }
    for flag in spec.flags.iter().filter(|flag| flag.required) {
        line.push(' ');
        line.push_str(&flag_text(flag));
    }
    for flag in spec.flags.iter().filter(|flag| !flag.required) {
        line.push_str(" [");
        line.push_str(&flag_text(flag));
        line.push(']');
        if flag.repeatable {
            line.push_str("...");
        }
    }
    line
}

/// `--duration D` or `--deep`.
#[must_use]
pub fn flag_text(flag: &FlagSpec) -> String {
    match flag.value {
        Some(value) => format!("{} {value}", flag.name),
        None => flag.name.to_owned(),
    }
}

fn table(out: &mut String, rows: &[(String, &str)]) {
    let width = rows.iter().map(|(left, _)| left.len()).max().unwrap_or(0);
    for (left, right) in rows {
        let _ = writeln!(out, "  {left:<width$}  {right}");
    }
}

fn top() -> String {
    let mut out = String::from(
        "nft-geoblock: country-based inbound filter on native nftables (one owned table, inet geoblock)\n\n\
         Usage: nft-geoblock [--json] COMMAND [ARGS] [FLAGS]\n\nCommands:\n",
    );
    let rows: Vec<(String, &str)> = COMMANDS
        .iter()
        .map(|spec| (spec.name.to_owned(), spec.summary))
        .collect();
    table(&mut out, &rows);
    out.push_str("\nGlobal flags (before or after the command):\n");
    let flags: Vec<(String, &str)> = GLOBAL_FLAGS
        .iter()
        .map(|flag| (flag_text(flag), flag.summary))
        .collect();
    table(&mut out, &flags);
    out.push_str("\nExit codes:\n");
    let codes: Vec<(String, &str)> = ExitStatus::ALL
        .iter()
        .map(|status| (status.code().to_string(), status.meaning()))
        .collect();
    table(&mut out, &codes);
    out.push_str(
        "\nRun `nft-geoblock help COMMAND` for one command, `nft-geoblock schema --json` for the \
         machine-readable surface.\n",
    );
    out
}

fn group(name: &str) -> String {
    let mut out = format!("Usage: nft-geoblock {name} SUBCOMMAND\n\nSubcommands:\n");
    let rows: Vec<(String, &str)> = spec::group_members(name)
        .map(|spec| (usage_line(spec), spec.summary))
        .collect();
    table(&mut out, &rows);
    out
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn command(spec: &CommandSpec) -> String {
    let mut out = format!("Usage: {}\n\n{}\n", usage_line(spec), spec.summary);
    if !spec.args.is_empty() {
        out.push_str("\nArguments:\n");
        let rows: Vec<(String, &str)> = spec
            .args
            .iter()
            .map(|arg| (arg.name.to_owned(), arg.summary))
            .collect();
        table(&mut out, &rows);
    }
    if !spec.flags.is_empty() {
        out.push_str("\nFlags:\n");
        let rows: Vec<(String, &str)> = spec
            .flags
            .iter()
            .map(|flag| (flag_text(flag), flag.summary))
            .collect();
        table(&mut out, &rows);
    }
    let codes: Vec<String> = spec.exit_codes.iter().map(u8::to_string).collect();
    let _ = writeln!(
        out,
        "\nWrites state: {}. Needs root: {}. Exit codes: {}.",
        yes_no(spec.writes),
        yes_no(spec.needs_root),
        codes.join(", ")
    );
    out
}

/// Help for a topic: `None` for nft-geoblock itself, a group name, or a command name.
#[must_use]
pub fn text(topic: Option<&str>) -> String {
    match topic {
        None => top(),
        Some(name) => match spec::find(name) {
            Some(spec) => command(spec),
            None => group(name),
        },
    }
}
