//! Contract: the `geoblock.v1` JSON envelope and the text-mode error line.
//! Inputs: a command name and its serialisable data, or a `CliError`.
//! Outputs: exactly one line of compact JSON (no trailing newline added here):
//! `{"schema":"geoblock.v1","command":C,"ok":true,"data":D}` or
//! `{"schema":"geoblock.v1","command":C,"ok":false,"error":{"code","message","exit_code","detail"}}`;
//! text errors `error[<code>]: <message>`.
//! Invariants: keys appear in exactly that order (serialised through ordered structs, never a
//! map); data keeps the field order of its `Serialize` struct; a serialisation failure is
//! reported as an `ok:false` document with code `output_failed`, never a panic.
//! Must not: print.

use serde::Serialize;
use serde_json::Value;

use crate::error::CliError;

/// Value of the `schema` key.
pub const ENVELOPE_SCHEMA: &str = "geoblock.v1";

#[derive(Serialize)]
struct Success<'a, T: Serialize> {
    schema: &'static str,
    command: &'a str,
    ok: bool,
    data: &'a T,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: &'a str,
    exit_code: u8,
    detail: &'a Value,
}

#[derive(Serialize)]
struct Failure<'a> {
    schema: &'static str,
    command: &'a str,
    ok: bool,
    error: ErrorBody<'a>,
}

fn failure_line(command: &str, code: &str, message: &str, exit_code: u8, detail: &Value) -> String {
    let document = Failure {
        schema: ENVELOPE_SCHEMA,
        command,
        ok: false,
        error: ErrorBody {
            code,
            message,
            exit_code,
            detail,
        },
    };
    // Only strings, a small integer and an already-built `Value`: cannot fail.
    serde_json::to_string(&document).unwrap_or_default()
}

/// The `ok:true` document, or an `output_failed` document when `data` cannot be serialised.
#[must_use]
pub fn success<T: Serialize>(command: &str, data: &T) -> String {
    let document = Success {
        schema: ENVELOPE_SCHEMA,
        command,
        ok: true,
        data,
    };
    match serde_json::to_string(&document) {
        Ok(line) => line,
        Err(error) => failure(
            command,
            &CliError::OutputFailed {
                message: error.to_string(),
            },
        ),
    }
}

/// The `ok:false` document of `error`.
#[must_use]
pub fn failure(command: &str, error: &CliError) -> String {
    failure_line(
        command,
        error.code().as_str(),
        &error.to_string(),
        error.exit().code(),
        &error.detail(),
    )
}

/// The text-mode error line (without newline).
#[must_use]
pub fn error_text(error: &CliError) -> String {
    format!("error[{}]: {error}", error.code().as_str())
}
