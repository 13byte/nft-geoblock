//! Contract: the hand-written `lexopt` argument parser of `nft-geoblock`.
//! Inputs: the arguments after the program name. Outputs: `Invocation` (`GlobalOptions` and one
//! `Command`) or a `ParseFailure` carrying a usage error (or a validation error from a
//! `geoblock-core` type: country, duration, protected country).
//! Invariants: flags are validated against `spec::COMMANDS` (the documented surface);
//! `--json` and `--help`/`-h` are accepted before or after the command words;
//! a flag that takes no value refuses `--flag=value`; a non-repeatable flag given twice, a
//! missing or extra positional argument are usage errors; values are parsed here so a bad
//! value never reaches `geoblock-ops`.
//! Must not: read the environment, touch files, or call `geoblock-ops`.

use std::collections::BTreeMap;
use std::ffi::OsString;

use lexopt::Arg;

use crate::cli::command::{Command, GlobalOptions, Invocation};
use crate::cli::spec::{self, CommandSpec};
use crate::error::{CliError, UsageCode};

/// A failed parse: the error and how to report it.
#[derive(Debug)]
pub struct ParseFailure {
    /// `--json` appeared before any `--` terminator.
    pub json: bool,
    /// The command named so far, `nft-geoblock` when none was recognised.
    pub command: &'static str,
    pub error: CliError,
}

/// One argument with its borrow of the parser released.
enum Item {
    Flag(String),
    Value(OsString),
}

/// Parser state shared by the command-word and flag phases.
struct State {
    parser: lexopt::Parser,
    globals: GlobalOptions,
    help: bool,
}

fn usage(code: UsageCode, message: impl Into<String>) -> CliError {
    CliError::usage(code, message)
}

fn lexopt_error(error: lexopt::Error) -> CliError {
    match error {
        lexopt::Error::MissingValue { option } => usage(
            UsageCode::MissingArgument,
            format!("{} needs a value", option.as_deref().unwrap_or("option")),
        ),
        lexopt::Error::UnexpectedValue { option, value } => usage(
            UsageCode::UnexpectedArgument,
            format!(
                "{option} takes no value (got {:?})",
                value.to_string_lossy()
            ),
        ),
        lexopt::Error::NonUnicodeValue(value) => usage(
            UsageCode::InvalidValue,
            format!("argument is not valid UTF-8: {:?}", value.to_string_lossy()),
        ),
        other => usage(UsageCode::InvalidValue, other.to_string()),
    }
}

fn utf8(value: OsString) -> Result<String, CliError> {
    value.into_string().map_err(|raw| {
        usage(
            UsageCode::InvalidValue,
            format!("argument is not valid UTF-8: {:?}", raw.to_string_lossy()),
        )
    })
}

impl State {
    /// The next argument that is not a global flag.
    fn next(&mut self) -> Result<Option<Item>, CliError> {
        loop {
            let item = match self.parser.next().map_err(lexopt_error)? {
                None => return Ok(None),
                Some(Arg::Long("json")) => {
                    self.globals.json = true;
                    continue;
                }
                Some(Arg::Long("help") | Arg::Short('h')) => {
                    self.help = true;
                    continue;
                }
                Some(Arg::Long(name)) => Item::Flag(format!("--{name}")),
                Some(Arg::Short(letter)) => Item::Flag(format!("-{letter}")),
                Some(Arg::Value(value)) => Item::Value(value),
            };
            return Ok(Some(item));
        }
    }
}

/// Flags and positionals of one command, checked against its spec; positionals are keyed by
/// their spec name (`CC`, `IP`).
pub(crate) struct Collected {
    values: BTreeMap<&'static str, Vec<String>>,
}

impl Collected {
    pub(crate) fn switch(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    pub(crate) fn value(&self, name: &str) -> Option<&str> {
        self.values
            .get(name)
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    pub(crate) fn values(&self, name: &str) -> &[String] {
        self.values.get(name).map_or(&[], Vec::as_slice)
    }

    /// A positional or a required flag, which `collect` refuses the command without.
    pub(crate) fn required(&self, name: &str) -> &str {
        self.value(name).unwrap_or_default()
    }
}

fn collect(state: &mut State, spec: &'static CommandSpec) -> Result<Collected, CliError> {
    let mut flags: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut args = Vec::new();
    while let Some(item) = state.next()? {
        match item {
            Item::Value(value) => args.push(utf8(value)?),
            Item::Flag(name) => {
                let Some(flag) = spec.flags.iter().find(|flag| flag.name == name) else {
                    return Err(usage(
                        UsageCode::UnknownFlag,
                        format!("unknown flag {name} for nft-geoblock {}", spec.name),
                    ));
                };
                let value = match flag.value {
                    Some(_) => utf8(state.parser.value().map_err(lexopt_error)?)?,
                    None => String::new(),
                };
                let values = flags.entry(flag.name).or_default();
                if !flag.repeatable && !values.is_empty() {
                    return Err(usage(
                        UsageCode::UnexpectedArgument,
                        format!("{} given more than once", flag.name),
                    ));
                }
                values.push(value);
            }
        }
    }
    if state.help {
        return Ok(Collected { values: flags });
    }
    if let Some(missing) = spec.args.get(args.len()) {
        return Err(usage(
            UsageCode::MissingArgument,
            format!("nft-geoblock {} needs {}", spec.name, missing.name),
        ));
    }
    if let Some(flag) = spec
        .flags
        .iter()
        .find(|flag| flag.required && !flags.contains_key(flag.name))
    {
        return Err(usage(
            UsageCode::MissingArgument,
            format!(
                "nft-geoblock {} needs {} {}",
                spec.name,
                flag.name,
                flag.value.unwrap_or_default()
            ),
        ));
    }
    if let Some(extra) = args.get(spec.args.len()) {
        return Err(usage(
            UsageCode::UnexpectedArgument,
            format!(
                "unexpected argument {extra:?} for nft-geoblock {}",
                spec.name
            ),
        ));
    }
    for (arg, value) in spec.args.iter().zip(args) {
        flags.insert(arg.name, vec![value]);
    }
    Ok(Collected { values: flags })
}

/// Resolve command words (`help`'s topic words included) to a spec or a group name.
fn resolve(state: &mut State, first: &str) -> Result<&'static CommandSpec, CliError> {
    if let Some(spec) = spec::find(first) {
        return Ok(spec);
    }
    let Some(group) = spec::GROUPS.iter().find(|group| **group == first) else {
        return Err(usage(
            UsageCode::UnknownCommand,
            format!("unknown command {first:?}; run nft-geoblock help"),
        ));
    };
    let sub = match state.next()? {
        Some(Item::Value(value)) => utf8(value)?,
        Some(Item::Flag(name)) => {
            return Err(usage(
                UsageCode::UnknownFlag,
                format!("unknown flag {name} for nft-geoblock {group}"),
            ));
        }
        None => {
            return Err(usage(
                UsageCode::MissingArgument,
                format!("nft-geoblock {group} needs a subcommand; run nft-geoblock help {group}"),
            ));
        }
    };
    spec::find(&format!("{group} {sub}")).ok_or_else(|| {
        usage(
            UsageCode::UnknownCommand,
            format!(
                "unknown command {:?}; run nft-geoblock help {group}",
                format!("{group} {sub}")
            ),
        )
    })
}

/// `nft-geoblock help [WORDS...]`: the topic is a command, a group, or nothing.
fn help_topic(state: &mut State) -> Result<Option<&'static str>, CliError> {
    let mut words = Vec::new();
    while let Some(item) = state.next()? {
        match item {
            Item::Value(value) => words.push(utf8(value)?),
            Item::Flag(name) => {
                return Err(usage(
                    UsageCode::UnknownFlag,
                    format!("unknown flag {name} for nft-geoblock help"),
                ));
            }
        }
    }
    let joined = words.join(" ");
    if joined.is_empty() {
        return Ok(None);
    }
    if let Some(spec) = spec::find(&joined) {
        return Ok(Some(spec.name));
    }
    spec::GROUPS
        .iter()
        .find(|group| **group == joined)
        .map(|group| Some(*group))
        .ok_or_else(|| {
            usage(
                UsageCode::UnknownCommand,
                format!("unknown command {joined:?}"),
            )
        })
}

fn parse_inner(
    state: &mut State,
    command: &mut &'static str,
) -> Result<(&'static CommandSpec, Command), CliError> {
    let first = match state.next()? {
        None => return Ok((spec::HELP, Command::Help { topic: None })),
        Some(Item::Flag(name)) => {
            return Err(usage(
                UsageCode::UnknownFlag,
                format!("unknown flag {name}"),
            ));
        }
        Some(Item::Value(value)) => utf8(value)?,
    };
    if first == spec::HELP.name {
        *command = spec::HELP.name;
        let topic = help_topic(state)?;
        return Ok((spec::HELP, Command::Help { topic }));
    }
    let spec = match resolve(state, &first) {
        Ok(spec) => spec,
        Err(error) if state.help && spec::GROUPS.contains(&first.as_str()) => {
            // `nft-geoblock admin --help`: the group's help, whatever followed.
            let group = spec::GROUPS.iter().find(|group| **group == first);
            return group
                .map(|group| {
                    (
                        spec::HELP,
                        Command::Help {
                            topic: Some(*group),
                        },
                    )
                })
                .ok_or(error);
        }
        Err(error) => return Err(error),
    };
    *command = spec.name;
    let collected = collect(state, spec)?;
    if state.help {
        let topic = Some(spec.name);
        return Ok((spec::HELP, Command::Help { topic }));
    }
    Ok((spec, (spec.build)(&collected)?))
}

/// Parse the arguments after the program name.
pub fn parse(args: Vec<OsString>) -> Result<Invocation, ParseFailure> {
    let json = args
        .iter()
        .take_while(|arg| arg.as_os_str() != "--")
        .any(|arg| arg.as_os_str() == "--json");
    let mut state = State {
        parser: lexopt::Parser::from_args(args),
        globals: GlobalOptions::default(),
        help: false,
    };
    let mut command = "nft-geoblock";
    match parse_inner(&mut state, &mut command) {
        Ok((spec, parsed)) => Ok(Invocation {
            globals: state.globals,
            spec,
            command: parsed,
        }),
        Err(error) => Err(ParseFailure {
            json: json || state.globals.json,
            command,
            error,
        }),
    }
}
