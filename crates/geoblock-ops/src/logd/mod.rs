//! Contract: `logd`, the log daemon: receive the packets of the table's `log group N` rules
//! over nflog and write them to `access.jsonl` and `drop.jsonl`.
//! Inputs: `Ctx` (log directory, dataset paths, the nflog group, the rotation settings), a
//! `stop` predicate asked after every datagram, and about once a second when none arrives.
//! Outputs: the two packet logs (record schema: `geoblock_core::logline`; rotation:
//! `files`); events of command `logd` in the operation log: `listen` (group, socket buffer),
//! `index` whenever a country index is taken into use (its dataset SHA-256, where it came from,
//! interval counts; `ok:false` with the error when the active dataset gives none, once: the next
//! tries are silent until one succeeds), `lost`
//! (`ok:false`, at most every `LOST_REPORT_INTERVAL`, only when something was lost since the
//! last one: packets by sequence gap, overrun signals, failed writes, malformed datagrams; an
//! event that could not be written, as on the same full disk, is tried again until it is);
//! `LogdReport` when `stop` ends the run.
//! Invariants:
//! - once `stop` returns true nothing more is read: what was read is written, the losses not
//!   reported yet are reported, and a compression under way is left to the next start;
//! - one datagram is one write per stream, so a line is never interleaved or cut by this
//!   process; the time of a record is the wall clock at receipt;
//! - the country of a source comes from the index of the ACTIVE dataset: the pointer is read
//!   about once a second and a new bundle's index is loaded before the next datagram is
//!   recorded; until a dataset exists every source is `UNKNOWN`; when a new index cannot be
//!   loaded the previous one stays in use, and loading is tried again every `INDEX_RETRY` (a
//!   repaired bundle has the same name, so the pointer does not tell);
//! - a failed write loses those records and is counted, it never ends the daemon; only a
//!   failure of the listening socket does;
//! - nothing here changes the kernel's tables: with no listener bound the kernel skips the log
//!   rules, so a stopped daemon costs the host nothing and records nothing.
//!
//! Must not: take the writer lock, open the database, or write below the state directory.

mod files;
mod record;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use geoblock_core::canon::Sha256Hex;
use geoblock_core::ccindex::CountryIndex;
use geoblock_dataset::{DatasetError, IndexOrigin, load_active_index};
use geoblock_kernel::nflog::{Batching, InterfaceNames, Listener, Received};
use geoblock_state::oplog::Detail;
use geoblock_state::{OpLog, StateError, clock};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::error::OpsError;
use files::LogFile;
pub use record::Tally;
use record::{Batch, Recorder};

/// Operation-log command name of the daemon.
pub const LOGD_COMMAND: &str = "logd";
/// How the kernel batches packets for the daemon: the first 160 bytes of each packet (an IPv6
/// header, 100 bytes of extension headers and a TCP header), up to 64 packets or 100 ms per
/// batch, in the largest batch buffer the kernel accepts.
pub const BATCHING: Batching = Batching {
    copy_range: 160,
    buffer_bytes: 131_072,
    timeout_centiseconds: 10,
    queue_threshold: 64,
};
/// Socket receive buffer asked for (the kernel reports twice the value).
pub const RECEIVE_BUFFER: usize = 8 << 20;
/// Longest wait for a datagram, and so the housekeeping period when the logs are quiet.
const IDLE: Duration = Duration::from_secs(1);
/// Least time between two `lost` events.
pub const LOST_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// How long after a failed load of the active dataset's index it is tried again.
const INDEX_RETRY: Duration = Duration::from_secs(60);

/// What a run did, returned when `stop` ended it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct LogdReport {
    pub group: u16,
    pub receive_buffer: usize,
    pub tally: Tally,
}

/// The `detail` of the daemon's own events.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum LogdDetail<'a> {
    Failed {
        error: String,
        error_code: &'static str,
    },
    Listening {
        group: u16,
        receive_buffer: usize,
    },
    Index {
        dataset_sha256: &'a Sha256Hex,
        origin: IndexOrigin,
        v4_intervals: usize,
        v6_intervals: usize,
    },
    Lost {
        lost: u64,
        malformed: u64,
        overruns: u64,
        write_errors: u64,
    },
}

impl Detail for LogdDetail<'_> {}

fn failed(error: &OpsError) -> LogdDetail<'static> {
    LogdDetail::Failed {
        error: error.to_string(),
        error_code: error.code().as_str(),
    }
}

fn io_error(path: &std::path::Path, error: &std::io::Error) -> OpsError {
    OpsError::State(StateError::Io {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}

/// The country index in use and the pointer text it was loaded for.
#[derive(Default)]
struct ActiveIndex {
    index: Option<CountryIndex>,
    /// Target of `dataset-current` when the index was last (re)loaded or found unusable.
    pointer: Option<PathBuf>,
    /// When the index of `pointer` could last not be loaded; `None` once it is.
    failed_at: Option<Instant>,
}

impl ActiveIndex {
    /// Load the index of the active dataset when the pointer changed since the last call, or
    /// when it could not be loaded `INDEX_RETRY` ago.
    fn refresh(&mut self, ctx: &Ctx, oplog: &mut OpLog, first: bool) {
        let pointer = std::fs::read_link(&ctx.settings.dataset_current).ok();
        let changed = first || pointer != self.pointer;
        let retry = self.failed_at.is_some_and(|at| at.elapsed() >= INDEX_RETRY);
        if !changed && !retry {
            return;
        }
        self.pointer = pointer;
        self.failed_at = None;
        let started = Instant::now();
        match load_active_index(&ctx.settings) {
            Ok(loaded) => {
                let (v4_intervals, v6_intervals) = loaded.index.interval_counts();
                let detail = LogdDetail::Index {
                    dataset_sha256: loaded.index.dataset_sha256(),
                    origin: loaded.origin,
                    v4_intervals,
                    v6_intervals,
                };
                oplog.step("index", true, started.elapsed(), &detail);
                self.index = Some(loaded.index);
            }
            // Nothing published yet: not a failure, and nothing to look up in.
            Err(DatasetError::DatasetMissing) => {}
            Err(error) => {
                self.failed_at = Some(Instant::now());
                if changed {
                    let detail = failed(&OpsError::from(error));
                    oplog.step("index", false, started.elapsed(), &detail);
                }
            }
        }
    }
}

/// The losses of `now` that `reported` does not hold yet, as an event detail.
fn unreported(now: &Tally, reported: &Tally) -> Option<LogdDetail<'static>> {
    let lost = now.lost.saturating_sub(reported.lost);
    let malformed = now.malformed.saturating_sub(reported.malformed);
    let overruns = now.overruns.saturating_sub(reported.overruns);
    let write_errors = now.write_errors.saturating_sub(reported.write_errors);
    (lost + malformed + overruns + write_errors > 0).then_some(LogdDetail::Lost {
        lost,
        malformed,
        overruns,
        write_errors,
    })
}

struct Daemon<'a> {
    ctx: &'a Ctx,
    oplog: OpLog,
    access: LogFile,
    drop: LogFile,
    index: ActiveIndex,
    recorder: Recorder,
    reported: Tally,
    reported_at: Instant,
}

impl Daemon<'_> {
    fn write(&mut self, batch: &mut Batch) {
        for (file, bytes) in [
            (&mut self.access, &mut batch.access),
            (&mut self.drop, &mut batch.drop),
        ] {
            if !bytes.is_empty() && file.append(bytes).is_err() {
                self.recorder.tally.write_errors =
                    self.recorder.tally.write_errors.saturating_add(1);
            }
            bytes.clear();
        }
    }

    fn report_losses(&mut self, force: bool) {
        if !force && self.reported_at.elapsed() < LOST_REPORT_INTERVAL {
            return;
        }
        let now = self.recorder.tally;
        if let Some(detail) = unreported(&now, &self.reported) {
            let unwritten = self.oplog.write_errors();
            self.oplog
                .step("lost", false, self.reported_at.elapsed(), &detail);
            if self.oplog.write_errors() > unwritten {
                // The losses stay unreported and are tried again with the next call.
                return;
            }
        }
        self.reported = now;
        self.reported_at = Instant::now();
    }

    fn housekeeping(&mut self) {
        for file in [&mut self.access, &mut self.drop] {
            if file.check().is_err() {
                self.recorder.tally.write_errors =
                    self.recorder.tally.write_errors.saturating_add(1);
            }
        }
        self.index.refresh(self.ctx, &mut self.oplog, false);
        self.report_losses(false);
    }
}

/// Run the daemon until `stop` returns true (see the module contract).
///
/// # Errors
/// `State` (`Io`) when a packet log cannot be opened; `Kernel` (`Netlink`) when the group
/// cannot be bound (`EPERM`: no `CAP_NET_ADMIN`, or another listener holds the group) or the
/// socket fails later. The error is also the `end` event of the operation.
pub fn logd(ctx: &Ctx, stop: &dyn Fn() -> bool) -> Result<LogdReport, OpsError> {
    let group = ctx.settings.logging.group;
    let rotation = ctx.settings.log_rotation;
    let mut oplog = OpLog::start(&ctx.settings, LOGD_COMMAND);
    let opened = (|| {
        let access = LogFile::open(&ctx.settings.access_log_file, rotation)
            .map_err(|error| io_error(&ctx.settings.access_log_file, &error))?;
        let drop = LogFile::open(&ctx.settings.drop_log_file, rotation)
            .map_err(|error| io_error(&ctx.settings.drop_log_file, &error))?;
        let listener = Listener::open(group, &BATCHING, RECEIVE_BUFFER, IDLE)?;
        Ok::<_, OpsError>((access, drop, listener))
    })();
    let (access, drop, mut listener) = match opened {
        Ok(parts) => parts,
        Err(error) => {
            oplog.step("listen", false, Duration::ZERO, &failed(&error));
            oplog.finish(false, Some(error.code().as_str()));
            return Err(error);
        }
    };
    let receive_buffer = listener.receive_buffer();
    let listening = LogdDetail::Listening {
        group,
        receive_buffer,
    };
    oplog.step("listen", true, Duration::ZERO, &listening);
    let mut daemon = Daemon {
        ctx,
        oplog,
        access,
        drop,
        index: ActiveIndex::default(),
        recorder: Recorder::default(),
        reported: Tally::default(),
        reported_at: Instant::now(),
    };
    daemon.index.refresh(ctx, &mut daemon.oplog, true);

    let mut names = InterfaceNames::new();
    let mut batch = Batch::default();
    let mut second = clock::now();
    let mut ts = clock::local_rfc3339(second);
    let mut kept = Instant::now();
    let failure = loop {
        match listener.receive() {
            Ok(Received::Datagram(datagram)) => {
                let now = clock::now();
                if now != second {
                    second = now;
                    ts = clock::local_rfc3339(now);
                }
                daemon.recorder.record(
                    datagram,
                    &ts,
                    daemon.index.index.as_ref(),
                    &mut names,
                    &mut batch,
                );
                daemon.write(&mut batch);
            }
            Ok(Received::Overrun) => {
                daemon.recorder.tally.overruns = daemon.recorder.tally.overruns.saturating_add(1);
            }
            Ok(Received::Idle) => {}
            Err(error) => break Some(OpsError::from(error)),
        }
        if kept.elapsed() >= IDLE {
            kept = Instant::now();
            daemon.housekeeping();
        }
        if stop() {
            break None;
        }
    };
    // The end of the process ends a compression; the next start takes it up again.
    daemon.access.leave_compression();
    daemon.drop.leave_compression();
    daemon.report_losses(true);
    match failure {
        Some(error) => {
            daemon.oplog.finish(false, Some(error.code().as_str()));
            Err(error)
        }
        None => {
            daemon.oplog.finish(true, None);
            Ok(LogdReport {
                group,
                receive_buffer,
                tally: daemon.recorder.tally,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{Duration, Instant};

    use geoblock_core::canon::Sha256Hex;
    use geoblock_dataset::{RawCountry, SourceInfo, Validators, encode_dataset, publish};
    use geoblock_state::oplog::{OpEvent, read_tail};
    use geoblock_state::{OpLog, Store, WriterLock, clock};

    use super::{
        ActiveIndex, Daemon, INDEX_RETRY, LOGD_COMMAND, LogFile, LogdDetail, Recorder, Tally,
        unreported,
    };
    use crate::ctx::Ctx;

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A private state directory, its logs in `<dir>/logs`.
    fn state(name: &str) -> (Dir, Ctx) {
        let dir = std::env::temp_dir().join(format!("geoblock-logd-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let env = BTreeMap::from([
            ("GEOBLOCK_VAR_DIR".to_owned(), dir.display().to_string()),
            ("GEOBLOCK_KR_MIN_IPV4_THRESHOLD".to_owned(), "1".to_owned()),
        ]);
        (Dir(dir), Ctx::from_map(&env).unwrap())
    }

    fn events(ctx: &Ctx, step: &str) -> Vec<OpEvent> {
        read_tail(&ctx.settings, 100)
            .unwrap()
            .into_iter()
            .filter(|event| event.step == step)
            .collect()
    }

    /// The packet logs and the operation log share a disk: when it is full the `lost` event
    /// cannot be written either, and follows once there is room.
    #[test]
    fn a_loss_that_could_not_be_logged_is_reported_later() {
        let (_dir, ctx) = state("lost-later");
        let rotation = ctx.settings.log_rotation;
        let mut daemon = Daemon {
            ctx: &ctx,
            oplog: OpLog::start(&ctx.settings, LOGD_COMMAND),
            access: LogFile::open(&ctx.settings.access_log_file, rotation).unwrap(),
            drop: LogFile::open(&ctx.settings.drop_log_file, rotation).unwrap(),
            index: ActiveIndex::default(),
            recorder: Recorder::default(),
            reported: Tally::default(),
            reported_at: Instant::now(),
        };
        // Nothing can be appended to the operation log for a while.
        let ops = &ctx.settings.ops_log_file;
        std::fs::remove_file(ops).unwrap();
        std::fs::create_dir(ops).unwrap();
        daemon.recorder.tally.write_errors = 3;
        daemon.recorder.tally.lost = 40;
        daemon.report_losses(true);
        std::fs::remove_dir(ops).unwrap();
        daemon.report_losses(true);
        daemon.report_losses(true);
        let lost = events(&ctx, "lost");
        assert_eq!(lost.len(), 1, "reported once, when it could be: {lost:?}");
        assert_eq!(lost[0].detail["lost"], 40);
        assert_eq!(lost[0].detail["write_errors"], 3);
    }

    #[test]
    fn only_new_losses_are_reported() {
        let mut now = Tally {
            access: 10,
            drop: 20,
            foreign: 3,
            unparsed: 1,
            ..Tally::default()
        };
        // Records, foreign and unparsed packets are not losses.
        assert!(unreported(&now, &Tally::default()).is_none());
        now.lost = 7;
        now.overruns = 2;
        let detail = unreported(&now, &Tally::default()).unwrap();
        assert_eq!(
            serde_json::to_string(&detail).unwrap(),
            r#"{"lost":7,"malformed":0,"overruns":2,"write_errors":0}"#
        );
        let reported = now;
        assert!(unreported(&now, &reported).is_none());
        now.write_errors = 1;
        assert!(matches!(
            unreported(&now, &reported),
            Some(LogdDetail::Lost {
                lost: 0,
                write_errors: 1,
                ..
            })
        ));
    }

    fn publish_one(ctx: &Ctx) {
        Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
        let mut store = Store::open(&ctx.settings).unwrap();
        let lock = WriterLock::acquire(&ctx.settings, Some(Duration::ZERO)).unwrap();
        let encoded = encode_dataset(BTreeMap::from([(
            "KR".to_owned(),
            RawCountry {
                v4: vec!["192.0.2.0/24".to_owned()],
                v6: vec!["2001:db8::/32".to_owned()],
            },
        )]))
        .unwrap();
        let source = SourceInfo {
            source_url: "https://example.invalid/dataset".to_owned(),
            validators: Validators {
                etag: Some("\"x\"".to_owned()),
                ..Default::default()
            },
            raw_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            compressed_sha256: None,
            last_check: String::new(),
        };
        publish(
            &ctx.settings,
            &mut store,
            &lock,
            &encoded,
            &source,
            clock::now(),
        )
        .unwrap();
    }

    /// The daemon started while the active bundle was unreadable, and the bundle is restored
    /// under the same name: same SHA-256, so the same pointer.
    #[test]
    fn a_repaired_dataset_is_taken_into_use_without_filling_the_log() {
        let (_dir, ctx) = state("repaired");
        publish_one(&ctx);
        let bundle = std::fs::canonicalize(&ctx.settings.dataset_current).unwrap();
        let aside = bundle.with_extension("aside");
        std::fs::rename(&bundle, &aside).unwrap();

        let mut oplog = OpLog::start(&ctx.settings, LOGD_COMMAND);
        let mut active = ActiveIndex::default();
        active.refresh(&ctx, &mut oplog, true);
        // The time of a retry has come: moved back instead of waited for.
        let due = |active: &mut ActiveIndex| {
            active.failed_at = active.failed_at.unwrap().checked_sub(INDEX_RETRY);
            assert!(active.failed_at.is_some());
        };
        for _ in 0..3 {
            due(&mut active);
            active.refresh(&ctx, &mut oplog, false);
        }
        assert!(active.index.is_none());
        std::fs::rename(&aside, &bundle).unwrap();
        active.refresh(&ctx, &mut oplog, false);
        assert!(active.index.is_none(), "not before a retry is due");
        due(&mut active);
        active.refresh(&ctx, &mut oplog, false);
        assert!(active.index.is_some(), "every source would stay UNKNOWN");
        assert!(active.failed_at.is_none());
        let seen: Vec<bool> = events(&ctx, "index").iter().map(|event| event.ok).collect();
        assert_eq!(seen, [false, true], "one event per change");
    }
}
