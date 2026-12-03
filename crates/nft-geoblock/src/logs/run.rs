//! Contract: the `nft-geoblock logs` loop: history per selected stream, then optional following.
//! Inputs: the selected `Source`s (output order), `LogsOptions`, whether `--json` was given, an
//! output sink and a diagnostics sink.
//! Outputs: one line per shown record (`line::format`) written to the output, each followed by
//! `\n` and a flush; the number of malformed lines skipped, reported on the diagnostics sink after
//! the history and after each following round that skipped any.
//! Invariants: history is printed stream by stream in source order (no cross-stream time
//! ordering); `--since-start` replaces history with the live files read from offset 0;
//! following polls every stream in order every `POLL_INTERVAL` and never ends by itself; a
//! closed output (EPIPE) is a clean end (`Ok`); a malformed line never stops the loop.
//! Must not: write files, or retry a failed source silently.

use std::cell::Cell;
use std::io::{ErrorKind, Write};

use crate::error::CliError;
use crate::logs::follow::{POLL_INTERVAL, Stop, Tracker};
use crate::logs::line::Line;
use crate::logs::tail::history;
use crate::logs::{LogsOptions, Source, Stream, line};

fn write_line(out: &mut impl Write, text: &str) -> Result<(), Stop> {
    let result = out
        .write_all(text.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush());
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::BrokenPipe => Err(Stop::Closed),
        Err(error) => Err(Stop::Failed(CliError::OutputFailed {
            message: error.to_string(),
        })),
    }
}

/// Report and reset the count of skipped malformed lines (diagnostics only: a failed write is
/// ignored).
fn report_malformed(err: &mut impl Write, malformed: &Cell<u64>) {
    let count = malformed.replace(0);
    if count > 0 {
        let _ = writeln!(
            err,
            "nft-geoblock logs: skipped {count} malformed line(s) (not a JSON record of the stream)"
        );
    }
}

fn run_inner(
    sources: &[Source],
    options: &LogsOptions,
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), Stop> {
    let malformed = Cell::new(0_u64);
    let show =
        |stream: Stream, bytes: &[u8]| match line::format(stream, bytes, &options.filter, json) {
            Line::Show(text) => Some(text),
            Line::Hidden => None,
            Line::Malformed => {
                malformed.set(malformed.get().saturating_add(1));
                None
            }
        };
    let mut trackers = Vec::with_capacity(sources.len());
    for source in sources {
        let resume = if options.since_start {
            None
        } else {
            let (lines, resume) =
                history(source, options.lines, |bytes| show(source.stream, bytes))?;
            for text in &lines {
                write_line(out, text)?;
            }
            resume
        };
        trackers.push(Tracker::new(source.stream, source.path.clone(), resume));
    }
    report_malformed(err, &malformed);
    if !options.follow && !options.since_start {
        return Ok(());
    }
    loop {
        for tracker in &mut trackers {
            tracker.poll(&mut |stream, bytes| match show(stream, bytes) {
                Some(text) => write_line(out, &text),
                None => Ok(()),
            })?;
        }
        report_malformed(err, &malformed);
        if !options.follow {
            return Ok(());
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Print history and, with `--follow`, new lines until the output closes.
pub fn run(
    sources: &[Source],
    options: &LogsOptions,
    json: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), CliError> {
    match run_inner(sources, options, json, out, err) {
        Ok(()) | Err(Stop::Closed) => Ok(()),
        Err(Stop::Failed(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use geoblock_state::Settings;
    use serde_json::Value;

    use super::run;
    use crate::logs::testdir::TempDir;
    use crate::logs::{Filter, LogsOptions, Source, Stream, StreamSelect};

    const DROP: &str = r#"{"ts":"2026-12-03T00:42:05+09:00","verdict":"DROP","cc":"CN","src":"198.51.100.7","sport":4000,"dst":"192.0.2.1","dport":22,"proto":"TCP"}"#;
    const ACCEPT: &str = r#"{"ts":"2026-12-03T00:42:06+09:00","verdict":"ACCEPT","cc":"KR","src":"203.0.113.9","sport":5000,"dst":"192.0.2.1","dport":22,"proto":"TCP"}"#;

    fn event(command: &str, seq: u32) -> String {
        format!(
            "{{\"schema\":\"geoblock.op.v1\",\"ts\":\"2026-12-03T00:42:07+09:00\",\
             \"op_id\":\"0123456789abcdef\",\"seq\":{seq},\"command\":\"{command}\",\
             \"step\":\"s\",\"ok\":true,\"duration_ms\":0,\"detail\":{{}}}}\n"
        )
    }

    fn sources(dir: &Path, select: StreamSelect) -> Vec<Source> {
        let settings = Settings::for_var_dir(dir).unwrap();
        select
            .streams()
            .into_iter()
            .map(|stream| Source::new(stream, &settings))
            .collect()
    }

    fn lines(out: &[u8]) -> Vec<Value> {
        String::from_utf8(out.to_vec())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// A state directory whose logs hold two drop records, an accept record and a partial
    /// line, a rotated and a live ops log, and an update log.
    fn fixture() -> TempDir {
        let dir = TempDir::new("logs-run");
        let logs = dir.path().join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("drop.jsonl.1"), format!("{DROP}\n")).unwrap();
        std::fs::write(logs.join("drop.jsonl"), format!("{DROP}\n")).unwrap();
        std::fs::write(logs.join("access.jsonl"), format!("{ACCEPT}\npartial")).unwrap();
        std::fs::write(
            logs.join("ops.jsonl.1"),
            event("allow", 0) + &event("allow", 1),
        )
        .unwrap();
        std::fs::write(logs.join("ops.jsonl"), event("reconcile", 2)).unwrap();
        std::fs::write(logs.join("update.jsonl"), event("update", 0)).unwrap();
        dir
    }

    fn collect(dir: &Path, options: &LogsOptions, json: bool) -> (Vec<u8>, Vec<u8>) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        run(
            &sources(dir, options.streams),
            options,
            json,
            &mut out,
            &mut err,
        )
        .unwrap();
        (out, err)
    }

    #[test]
    fn history_is_per_stream_in_order_and_continues_into_the_rotated_file() {
        let dir = fixture();
        let options = LogsOptions {
            lines: 2,
            ..LogsOptions::default()
        };
        let (out, err) = collect(dir.path(), &options, true);
        assert!(err.is_empty());
        let got = lines(&out);
        let kinds: Vec<String> = got
            .iter()
            .map(|v| {
                v["cc"]
                    .as_str()
                    .or_else(|| v["command"].as_str())
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(kinds, ["CN", "CN", "KR", "allow", "reconcile", "update"]);
        assert_eq!(got[3]["seq"], 1);
    }

    #[test]
    fn since_start_reads_live_files_from_zero_and_filters_apply() {
        let dir = fixture();
        let options = LogsOptions {
            since_start: true,
            filter: Filter {
                verdict: Some(geoblock_core::action::Verdict::Accept),
                ..Filter::default()
            },
            ..LogsOptions::default()
        };
        let (out, _) = collect(dir.path(), &options, true);
        let got = lines(&out);
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["cc"], "KR");
        let ops_only = LogsOptions {
            since_start: true,
            streams: StreamSelect::One(Stream::Ops),
            ..LogsOptions::default()
        };
        let (out, _) = collect(dir.path(), &ops_only, true);
        assert_eq!(lines(&out).len(), 1, "only the live file");
    }

    #[test]
    fn malformed_lines_are_skipped_and_reported() {
        let dir = fixture();
        let drop = dir.path().join("logs/drop.jsonl");
        std::fs::write(
            &drop,
            format!("Dec  2 00:01:10 gw kernel: GEOBLOCK-DROP-US: IN=eth0\n{DROP}\n{{\"ts\":1}}\n"),
        )
        .unwrap();
        let options = LogsOptions {
            streams: StreamSelect::One(Stream::Drop),
            since_start: true,
            ..LogsOptions::default()
        };
        let (out, err) = collect(dir.path(), &options, false);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "2026-12-03 00:42:05  DROP    CN  198.51.100.7:4000 -> :22  TCP\n"
        );
        assert!(String::from_utf8(err).unwrap().contains(" 2 "));
    }

    #[test]
    fn zero_lines_prints_nothing_and_missing_files_are_empty() {
        let dir = fixture();
        let options = LogsOptions {
            lines: 0,
            ..LogsOptions::default()
        };
        let (out, _) = collect(dir.path(), &options, true);
        assert!(out.is_empty());
        let empty = TempDir::new("logs-empty");
        let (out, err) = collect(empty.path(), &LogsOptions::default(), true);
        assert!(out.is_empty() && err.is_empty());
    }
}
