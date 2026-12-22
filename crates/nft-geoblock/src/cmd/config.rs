//! Contract: `nft-geoblock config`: the effective configuration and the source of every value.
//! Inputs: the `Ctx` of the invocation (an invalid file or variable failed before it was built,
//! as for every command but `admin boot-restore`).
//! Outputs: the `ConfigReport` as data; text: the file line (`config file: PATH`, with
//! `(absent: built-in defaults)` when there is none), then an aligned table
//! `KEY VALUE SOURCE VARIABLE`, values as JSON.
//! Must not: open the database or touch the kernel.

use geoblock_ops::{ConfigReport, Ctx};
use geoblock_state::config::Source;

use crate::cli::text;
use crate::cmd::{Out, Reply};
use crate::exit::ExitStatus;

/// The text form.
#[must_use]
pub fn table(report: &ConfigReport) -> String {
    let absent = if report.file_present {
        ""
    } else {
        " (absent: built-in defaults)"
    };
    let rows: Vec<Vec<String>> = report
        .entries
        .iter()
        .map(|entry| {
            let source = match entry.source {
                Source::Default => "default",
                Source::File => "file",
                Source::Env => "env",
            };
            vec![
                entry.key.clone(),
                entry.value.to_string(),
                source.to_owned(),
                entry.env.clone(),
            ]
        })
        .collect();
    format!(
        "config file: {}{absent}\n{}",
        report.file.as_deref().unwrap_or("-"),
        text::table(&["KEY", "VALUE", "SOURCE", "VARIABLE"], &rows)
    )
}

/// Render a configuration report.
#[must_use]
pub fn reply(out: Out, report: &ConfigReport) -> Reply {
    out.data(report, ExitStatus::Success, table)
}

#[must_use]
pub fn run(ctx: &Ctx, out: Out) -> Reply {
    reply(out, &geoblock_ops::config_report(ctx))
}
