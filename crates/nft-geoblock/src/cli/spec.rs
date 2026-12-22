//! Contract: the static description of every `nft-geoblock` command: name, positional arguments,
//! flags, whether it writes state, whether it needs root, and which exit codes it can return.
//! Inputs: none (constant data). Outputs: `COMMANDS`, `HELP`, `GLOBAL_FLAGS`, lookup by name.
//! Invariants: the argument parser accepts exactly the flags listed here (it validates against
//! this table), `nft-geoblock schema`, `nft-geoblock help` and `docs/cli-schema.md` are generated from it, so
//! the documented surface cannot drift from the parsed one; names are unique; flags start with
//! `--`; command order is the documentation order.
//! Must not: contain parsing logic or behaviour (each command names its builder in `build`).

use crate::cli::args::Collected;
use crate::cli::build;
use crate::cli::command::Command;
use crate::error::CliError;

/// A positional argument.
#[derive(Debug)]
pub struct ArgSpec {
    pub name: &'static str,
    pub summary: &'static str,
}

/// A flag (`--name` or `--name VALUE`).
#[derive(Debug)]
pub struct FlagSpec {
    pub name: &'static str,
    /// Placeholder of the value, `None` for a switch.
    pub value: Option<&'static str>,
    pub repeatable: bool,
    /// The command fails with `missing_argument` without it.
    pub required: bool,
    pub summary: &'static str,
}

/// One command (a two-word command such as `admin probe-tcp` is named with a space).
#[derive(Debug)]
pub struct CommandSpec {
    pub name: &'static str,
    /// Builds the command from its flags and arguments, already checked against this spec.
    pub(crate) build: fn(&Collected) -> Result<Command, CliError>,
    pub summary: &'static str,
    /// Positional arguments; all are required.
    pub args: &'static [ArgSpec],
    pub flags: &'static [FlagSpec],
    pub writes: bool,
    pub needs_root: bool,
    pub exit_codes: &'static [u8],
}

const fn switch(name: &'static str, summary: &'static str) -> FlagSpec {
    FlagSpec {
        name,
        value: None,
        repeatable: false,
        required: false,
        summary,
    }
}

const fn valued(name: &'static str, value: &'static str, summary: &'static str) -> FlagSpec {
    FlagSpec {
        name,
        value: Some(value),
        repeatable: false,
        required: false,
        summary,
    }
}

const fn required(name: &'static str, value: &'static str, summary: &'static str) -> FlagSpec {
    FlagSpec {
        name,
        value: Some(value),
        repeatable: false,
        required: true,
        summary,
    }
}

const fn arg(name: &'static str, summary: &'static str) -> ArgSpec {
    ArgSpec { name, summary }
}

/// Flags every command accepts, before or after the command words.
pub const GLOBAL_FLAGS: &[FlagSpec] = &[
    switch(
        "--json",
        "print one geoblock.v1 JSON document on stdout (logs: the stored JSON objects, one per line)",
    ),
    switch("--help", "print help for the command and exit 0 (also -h)"),
];

// Every command can exit 2 (arguments) and 1 (stdout cannot be written). 6: a command that
// needs root, opens the database or reads the dataset; 4: a writer of state (writer lock;
// `admin install` writes the installation, not state, and takes no lock); 3: a health
// report or an apply whose table does not verify (`kernel_unhealthy`); 5: a stored policy
// change, or a published dataset, whose apply failed.
const PRINT: &[u8] = &[0, 1, 2];
const READ: &[u8] = &[0, 1, 2, 6];
const HEALTH: &[u8] = &[0, 1, 2, 3, 6];
const WRITE: &[u8] = &[0, 1, 2, 4, 6];
const WRITE_POLICY: &[u8] = &[0, 1, 2, 4, 5, 6];
const WRITE_APPLY: &[u8] = &[0, 1, 2, 3, 4, 6];
const UPDATE: &[u8] = &[0, 1, 2, 3, 4, 5, 6];

const DURATION: FlagSpec = valued(
    "--duration",
    "D",
    "temporary rule lasting D (Nm, Nh, Nd or Nw); permanent without it",
);
const REASON: FlagSpec = valued(
    "--reason",
    "TEXT",
    "free text stored with the temporary rule (needs --duration)",
);
const COUNTRY: ArgSpec = arg("CC", "ISO 3166 alpha-2 country code");
const ALLOW_LOCKOUT: FlagSpec = switch(
    "--allow-lockout",
    "skip the SSH pre-check: apply even when new connections from the source of a live SSH session of this host would be dropped",
);

const HELP_SPEC: CommandSpec = CommandSpec {
    name: "help",
    build: build::help,
    summary: "print help for nft-geoblock or for one command (nft-geoblock help COMMAND...)",
    args: &[],
    flags: &[],
    writes: false,
    needs_root: false,
    exit_codes: PRINT,
};

/// The spec of `help`, which every help form reports as its command.
pub const HELP: &CommandSpec = &HELP_SPEC;

/// Every command, in documentation order.
pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "status",
        build: build::status,
        summary: "policy counts, revision, dataset and shallow kernel state",
        args: &[],
        flags: &[],
        writes: false,
        needs_root: true,
        exit_codes: HEALTH,
    },
    CommandSpec {
        name: "doctor",
        build: build::doctor,
        summary: "one diagnostic document over database, dataset, kernel, hooks, units, logs",
        args: &[],
        flags: &[switch(
            "--deep",
            "also check the database, validate the whole active dataset, and dump the kernel sets \
             and compare them with the last verified apply (slow)",
        )],
        writes: false,
        needs_root: true,
        exit_codes: HEALTH,
    },
    CommandSpec {
        name: "list",
        build: build::list,
        summary: "countries with effective action, kind, expiry, range counts and names",
        args: &[],
        flags: &[
            valued(
                "--filter",
                "TEXT",
                "keep rows whose code or name contains TEXT (case-insensitive)",
            ),
            valued(
                "--action",
                "allow|block",
                "keep rows with this effective action",
            ),
            valued(
                "--kind",
                "default|permanent|override",
                "keep rows whose action comes from this kind of rule",
            ),
        ],
        writes: false,
        needs_root: false,
        exit_codes: READ,
    },
    CommandSpec {
        name: "allow",
        build: build::allow,
        summary: "allow a country, permanently or for a duration",
        args: &[COUNTRY],
        flags: &[DURATION, REASON, ALLOW_LOCKOUT],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_POLICY,
    },
    CommandSpec {
        name: "block",
        build: build::block,
        summary: "block a country, permanently or for a duration (protected countries refused)",
        args: &[COUNTRY],
        flags: &[DURATION, REASON, ALLOW_LOCKOUT],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_POLICY,
    },
    CommandSpec {
        name: "remove",
        build: build::remove,
        summary: "drop the permanent rule of a country and, unless kept, its overrides",
        args: &[COUNTRY],
        flags: &[
            switch("--keep-overrides", "keep temporary rules of the country"),
            ALLOW_LOCKOUT,
        ],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_POLICY,
    },
    CommandSpec {
        name: "allow-all",
        build: build::allow_all,
        summary: "allow every country and clear temporary rules",
        args: &[],
        flags: &[ALLOW_LOCKOUT],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_POLICY,
    },
    CommandSpec {
        name: "block-all",
        build: build::block_all,
        summary: "block every country except protected ones and --except, clear temporary rules",
        args: &[],
        flags: &[
            FlagSpec {
                name: "--except",
                value: Some("CC"),
                repeatable: true,
                required: false,
                summary: "keep this country allowed (repeatable)",
            },
            ALLOW_LOCKOUT,
        ],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_POLICY,
    },
    CommandSpec {
        name: "explain",
        build: build::explain,
        summary: "country, matched rule, verdict and log prefix for a source address (pure)",
        args: &[arg("IP", "IPv4 or IPv6 source address")],
        flags: &[],
        writes: false,
        needs_root: false,
        exit_codes: READ,
    },
    CommandSpec {
        name: "counters",
        build: build::counters,
        summary: "per-chain rule packet and byte counters of the owned table",
        args: &[],
        flags: &[switch(
            "--nonzero",
            "omit rules whose packet counter is zero",
        )],
        writes: false,
        needs_root: true,
        exit_codes: READ,
    },
    CommandSpec {
        name: "render",
        build: build::render,
        summary: "print the nft script for the current policy and dataset",
        args: &[],
        flags: &[switch(
            "--include-script",
            "with --json, include the script text in the document",
        )],
        writes: false,
        needs_root: false,
        exit_codes: READ,
    },
    CommandSpec {
        name: "check",
        build: build::check,
        summary: "validate the script with nft -c (changes nothing)",
        args: &[],
        flags: &[],
        writes: false,
        needs_root: true,
        exit_codes: HEALTH,
    },
    CommandSpec {
        name: "reconcile",
        build: build::reconcile,
        summary: "expire overrides, verify the kernel and apply what is needed",
        args: &[],
        flags: &[
            switch("--deep", "also run the deep (element dump) verification"),
            switch("--force-full", "apply the full table even when it verifies"),
            ALLOW_LOCKOUT,
        ],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_APPLY,
    },
    CommandSpec {
        name: "update",
        build: build::update,
        summary: "fetch, validate and publish a dataset, then reconcile",
        args: &[],
        flags: &[
            switch(
                "--no-apply",
                "publish the dataset only; do not change the kernel",
            ),
            valued(
                "--url",
                "URL",
                "download from URL (https) instead of the DB-IP file of the current month",
            ),
            ALLOW_LOCKOUT,
        ],
        writes: true,
        needs_root: true,
        exit_codes: UPDATE,
    },
    CommandSpec {
        name: "config",
        build: build::config,
        summary: "the effective configuration: every setting, its value and whether it comes \
                  from the built-in default, the configuration file or the environment",
        args: &[],
        flags: &[],
        writes: false,
        needs_root: false,
        exit_codes: PRINT,
    },
    CommandSpec {
        name: "logs",
        build: build::logs,
        summary: "packet log records, operation and update events, one line each (human view; \
                  --json: the stored JSON objects)",
        args: &[],
        flags: &[
            valued(
                "--stream",
                "drop|access|ops|update|all",
                "which log of GEOBLOCK_LOG_DIR (default /var/log/nft-geoblock, <state dir>/logs for any other state dir) to read: drop.jsonl, access.jsonl, ops.jsonl, update.jsonl (default all)",
            ),
            valued(
                "--lines",
                "N",
                "history lines per stream before following, continuing into <file>.1 (default 50, 0 = none)",
            ),
            switch(
                "--follow",
                "keep reading new lines (poll 500 ms; rotation and truncation aware)",
            ),
            valued(
                "--country",
                "CC",
                "packet records whose country (cc) is CC (any filter hides ops and update events)",
            ),
            valued(
                "--verdict",
                "accept|drop",
                "packet records with this verdict",
            ),
            valued(
                "--src",
                "PREFIX",
                "packet records whose source address, as it is stored (IPv6 in full: 2001:0db8:...), starts with PREFIX",
            ),
            switch(
                "--since-start",
                "read the current files from their beginning instead of --lines",
            ),
        ],
        writes: false,
        needs_root: false,
        exit_codes: PRINT,
    },
    CommandSpec {
        name: "logd",
        build: build::logd,
        summary: "the log daemon: receive the packets the table logs (nflog) and write \
                  access.jsonl and drop.jsonl; runs until it is stopped \
                  (nft-geoblock-logd.service)",
        args: &[],
        flags: &[],
        writes: false,
        needs_root: true,
        exit_codes: READ,
    },
    CommandSpec {
        name: "schema",
        build: build::schema,
        summary: "machine-readable commands, flags, error codes, exit codes, schema versions",
        args: &[],
        flags: &[switch(
            "--markdown",
            "print docs/cli-schema.md (the default without --json), also with --json",
        )],
        writes: false,
        needs_root: false,
        exit_codes: PRINT,
    },
    CommandSpec {
        name: "version",
        build: build::version,
        summary: "version, toolchain and table layout version",
        args: &[],
        flags: &[],
        writes: false,
        needs_root: false,
        exit_codes: PRINT,
    },
    HELP_SPEC,
    CommandSpec {
        name: "admin boot-restore",
        build: build::admin_boot_restore,
        summary: "boot path: restore the policy, or a rescue table that keeps SSH reachable",
        args: &[],
        flags: &[],
        writes: true,
        needs_root: true,
        exit_codes: WRITE_APPLY,
    },
    CommandSpec {
        name: "admin recover-publication",
        build: build::admin_recover_publication,
        summary: "finish or roll back an interrupted dataset publication (no kernel change)",
        args: &[],
        flags: &[],
        writes: true,
        needs_root: true,
        exit_codes: WRITE,
    },
    CommandSpec {
        name: "admin remove-legacy-logging",
        build: build::admin_remove_legacy_logging,
        summary: "upgrade from 3.0: remove the syslog-ng snippet and the logrotate file that \
                  release installed, and let syslog-ng reload",
        args: &[],
        flags: &[],
        writes: true,
        needs_root: true,
        exit_codes: WRITE,
    },
    CommandSpec {
        name: "admin migrate-db",
        build: build::admin_migrate_db,
        summary: "create the policy database, or migrate its schema in place, and store an \
                  allow rule for each protected country that is in the dataset and has no rule",
        args: &[],
        flags: &[
            valued(
                "--database",
                "PATH",
                "database file (default the configured one)",
            ),
            switch(
                "--drop-legacy",
                "drop the retired ledger tables of older versions; no backup is made (copy the \
                 database first)",
            ),
        ],
        writes: true,
        needs_root: true,
        exit_codes: WRITE,
    },
    CommandSpec {
        name: "admin install",
        build: build::admin_install,
        summary: "install this binary under /usr/local/nft-geoblock/releases/<sha256> and \
                  select it (the current link, /usr/local/bin/nft-geoblock), write the systemd \
                  units it carries and, when there is none, the configuration template, then \
                  systemctl daemon-reload; enables no unit and leaves the kernel alone",
        args: &[],
        flags: &[
            switch(
                "--dry-run",
                "report what would be done and change nothing (needs no root)",
            ),
            valued(
                "--root",
                "DIR",
                "install below DIR instead of / (the tree of an image or a package): needs no \
                 root, writes nothing outside DIR and does not ask systemd to reload",
            ),
        ],
        writes: false,
        needs_root: true,
        exit_codes: READ,
    },
    CommandSpec {
        name: "admin probe-tcp",
        build: build::admin_probe_tcp,
        summary: "connect to ADDR:PORT and read the banner (exit 0 either way)",
        args: &[],
        flags: &[
            required("--target", "ADDR:PORT", "address to connect to"),
            valued("--source", "ADDR", "local source address to bind"),
            valued(
                "--timeout-ms",
                "N",
                "connect and read timeout in milliseconds (default 3000)",
            ),
            valued(
                "--expect-prefix",
                "TEXT",
                "matched is true when the banner starts with TEXT",
            ),
        ],
        writes: false,
        needs_root: false,
        exit_codes: PRINT,
    },
    CommandSpec {
        name: "admin foreign-view",
        build: build::admin_foreign_view,
        summary: "byte-stable listing and digest of every table this tool does not own",
        args: &[],
        flags: &[switch(
            "--elements",
            "include set elements (slow on big sets)",
        )],
        writes: false,
        needs_root: true,
        exit_codes: READ,
    },
];

/// The spec of a command by its full name.
#[must_use]
pub fn find(name: &str) -> Option<&'static CommandSpec> {
    COMMANDS.iter().find(|spec| spec.name == name)
}

/// The first words that group subcommands (`admin`).
pub const GROUPS: &[&str] = &["admin"];

/// Subcommands of a group, in documentation order.
pub fn group_members(group: &str) -> impl Iterator<Item = &'static CommandSpec> + use<'_> {
    COMMANDS.iter().filter(move |spec| {
        spec.name
            .split_once(' ')
            .is_some_and(|(first, _)| first == group)
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{COMMANDS, GLOBAL_FLAGS, GROUPS, group_members};

    #[test]
    fn names_and_flags_are_unique_and_well_formed() {
        let names: BTreeSet<&str> = COMMANDS.iter().map(|c| c.name).collect();
        assert_eq!(names.len(), COMMANDS.len());
        for spec in COMMANDS {
            let mut flags: BTreeSet<&str> = GLOBAL_FLAGS.iter().map(|f| f.name).collect();
            for flag in spec.flags {
                assert!(flag.name.starts_with("--"), "{}", flag.name);
                assert!(flags.insert(flag.name), "{} {}", spec.name, flag.name);
            }
            assert!(spec.exit_codes.contains(&0) && spec.exit_codes.contains(&2));
            assert!(spec.exit_codes.is_sorted());
            if spec.writes {
                assert!(spec.exit_codes.contains(&4), "{}", spec.name);
            }
        }
        for group in GROUPS {
            assert!(group_members(group).count() > 0);
            assert!(!names.contains(group));
        }
    }
}
