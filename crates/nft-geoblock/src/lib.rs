//! Contract: library root of the `nft-geoblock` binary: `run` parses the arguments, executes one
//! command through `geoblock-ops`, prints its result and returns the documented exit code.
//! Inputs: the arguments after the program name, the process environment (only `GEOBLOCK_*`
//! variables are used, only through `Ctx::load`, which also reads the configuration file they
//! locate, and, when that fails at boot, `Ctx::for_boot_rescue`; only by commands that need
//! settings: see `cmd::execute`).
//! Outputs: stdout (one envelope line in JSON mode, text otherwise, one line per record for
//! `logs`), stderr (`error[<code>]: <message>` in text mode; the skipped-line count of `logs`),
//! the exit code.
//! Invariants: exactly one result document per invocation; a closed stdout (EPIPE) is not an
//! error; usage errors are reported as JSON when `--json` was given; no policy, kernel or
//! orchestration logic lives in this crate (it belongs to `geoblock-ops`).
//! Must not: mutate the process environment, call `process::exit`, panic.

#![forbid(unsafe_code)]

pub mod cli;
pub mod cmd;
pub mod error;
pub mod exit;
pub mod logs;
pub mod schema;

use std::ffi::OsString;
use std::io::{ErrorKind, Write};
use std::process::ExitCode;

use crate::cli::args::{self, ParseFailure};
use crate::cli::output;
use crate::cmd::{Body, Reply};
use crate::error::CliError;

fn write_out(bytes: &[u8]) -> Result<(), CliError> {
    let mut stdout = std::io::stdout().lock();
    let newline: &[u8] = if bytes.is_empty() || bytes.ends_with(b"\n") {
        b""
    } else {
        b"\n"
    };
    let result = stdout
        .write_all(bytes)
        .and_then(|()| stdout.write_all(newline))
        .and_then(|()| stdout.flush());
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(error) => Err(CliError::OutputFailed {
            message: error.to_string(),
        }),
    }
}

fn report_error(json: bool, command: &str, error: &CliError) -> ExitCode {
    if json {
        // A failure to print the failure leaves only the exit code to tell.
        let _ = write_out(output::failure(command, error).as_bytes());
    } else {
        let _ = writeln!(std::io::stderr().lock(), "{}", output::error_text(error));
    }
    error.exit().exit_code()
}

fn print(reply: &Reply) -> Result<(), CliError> {
    match &reply.body {
        Body::Text(text) => write_out(text.as_bytes()),
        Body::Script(script) => write_out(script.as_str().as_bytes()),
        Body::Empty => Ok(()),
    }
}

/// Run one invocation of `nft-geoblock`.
pub fn run(args: Vec<OsString>, env: Vec<(OsString, OsString)>) -> ExitCode {
    let invocation = match args::parse(args) {
        Ok(invocation) => invocation,
        Err(ParseFailure {
            json,
            command,
            error,
        }) => return report_error(json, command, &error),
    };
    let json = invocation.globals.json;
    let command = invocation.spec.name;
    let result = cmd::execute(&invocation, env, geoblock_state::clock::now());
    match result.and_then(|reply| print(&reply).map(|()| reply.exit)) {
        Ok(status) => status.exit_code(),
        Err(error) => report_error(json, command, &error),
    }
}
