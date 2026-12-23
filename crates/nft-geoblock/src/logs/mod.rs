//! Contract: the `nft-geoblock logs` reader: options, record filters and the stream sources.
//! Inputs: `LogsOptions` from the parser, the four log paths from `Settings`.
//! Outputs: one line per stored JSON object, written by `line` (a human view, or the object as
//! stored with `--json`), history from `tail`, new lines from `follow`; files are opened by
//! `open` (no symlinks, regular files only).
//! Invariants: streams are always visited in the order drop, access, ops, update; every stream
//! is JSON Lines and its history continues into `<file>.1` (the first rotated generation: the log
//! daemon's of the packet logs, the self-rotation of the ops and update logs); kernel records are read as
//! `geoblock_core::logline::LogRecord`; filters only select kernel records.
//! Must not: write any file, read the database, or touch the kernel.

pub mod follow;
pub mod line;
pub mod open;
pub mod run;
pub mod tail;

#[cfg(test)]
mod testdir;

use std::path::PathBuf;

use geoblock_core::action::Verdict;
use geoblock_core::country::CountryCode;
use geoblock_core::logline::LogRecord;
use geoblock_state::Settings;

/// Default of `--lines`.
pub const DEFAULT_LINES: usize = 50;
/// Longest line emitted; the rest of a longer line is dropped.
pub const LINE_CAP: usize = 64 * 1024;

/// One log source.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Stream {
    Drop,
    Access,
    Ops,
    Update,
}

/// Value of `--stream`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StreamSelect {
    One(Stream),
    All,
}

impl StreamSelect {
    /// `drop|access|ops|update|all`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "drop" => Some(Self::One(Stream::Drop)),
            "access" => Some(Self::One(Stream::Access)),
            "ops" => Some(Self::One(Stream::Ops)),
            "update" => Some(Self::One(Stream::Update)),
            "all" => Some(Self::All),
            _ => None,
        }
    }

    /// The selected streams in output order.
    #[must_use]
    pub fn streams(self) -> Vec<Stream> {
        match self {
            Self::One(stream) => vec![stream],
            Self::All => vec![Stream::Drop, Stream::Access, Stream::Ops, Stream::Update],
        }
    }
}

/// Record filters; all given filters must match.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Filter {
    pub country: Option<CountryCode>,
    pub verdict: Option<Verdict>,
    pub src: Option<String>,
}

impl Filter {
    /// True when any filter is given.
    #[must_use]
    pub fn active(&self) -> bool {
        self.country.is_some() || self.verdict.is_some() || self.src.is_some()
    }

    /// True when `record` passes every given filter.
    #[must_use]
    pub fn matches(&self, record: &LogRecord) -> bool {
        self.country
            .is_none_or(|country| record.cc == country.as_str())
            && self.verdict.is_none_or(|verdict| record.verdict == verdict)
            && self.src.as_deref().is_none_or(|prefix| {
                record
                    .src
                    .as_deref()
                    .is_some_and(|src| src.starts_with(prefix))
            })
    }
}

/// Everything `nft-geoblock logs` was asked for (the output form is the global `--json`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogsOptions {
    pub streams: StreamSelect,
    pub lines: usize,
    pub follow: bool,
    pub since_start: bool,
    pub filter: Filter,
}

impl Default for LogsOptions {
    fn default() -> Self {
        Self {
            streams: StreamSelect::All,
            lines: DEFAULT_LINES,
            follow: false,
            since_start: false,
            filter: Filter::default(),
        }
    }
}

/// The files of one stream, oldest first; the last one is the live file.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Source {
    pub stream: Stream,
    /// Rotated predecessor (`<file>.1`): history, and a rotation that following missed.
    pub previous: PathBuf,
    pub path: PathBuf,
}

impl Source {
    /// The source of `stream` in `settings`.
    #[must_use]
    pub fn new(stream: Stream, settings: &Settings) -> Self {
        let path = match stream {
            Stream::Drop => &settings.drop_log_file,
            Stream::Access => &settings.access_log_file,
            Stream::Ops => &settings.ops_log_file,
            Stream::Update => &settings.update_log_file,
        };
        Self {
            stream,
            previous: path.with_added_extension("1"),
            path: path.clone(),
        }
    }
}
