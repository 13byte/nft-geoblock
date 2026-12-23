//! Contract: `update`: fetch, validate and encode a dataset without the writer lock, publish it
//! under the lock, then reconcile (phase 1) under the same lock when `apply`.
//! Inputs: `Ctx`, `OpLog`, `apply`, `allow_lockout` (passed to the reconcile: see its SSH
//! pre-check), an optional URL override, `now`.
//! Outputs: `UpdateReport`; every dataset step is mirrored into the oplog and the report.
//! Invariants: every lock acquisition waits `settings.update_lock_timeout`; the lock is taken
//! only for journal recovery, publication and reconcile (`geoblock_dataset::update` decides when); a
//! fetch/convert/publish failure with `apply` still reconciles when an active dataset exists
//! (keeps the firewall healthy, as the oracle's `_prepublication_update_failure`), then returns
//! the update error, except when the lock was busy or an install transaction is pending: that
//! error is returned at once, without a second lock wait; a reconcile failure after a publication is `saved_not_applied` naming the
//! published dataset, after an unchanged check it is returned as it is.
//! Must not: reconcile without `apply`, or hold the lock while downloading or converting.

use std::time::Duration;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{DatasetError, UpdateOutcome, active_dataset_sha};
use geoblock_state::{OpLog, StateError, Store, WriterLock};
use serde::Serialize;

use crate::ctx::Ctx;
use crate::desired::count;
use crate::error::OpsError;
use crate::reconcile::reconcile_locked;
use crate::report::{ReconcileOptions, ReconcileReport, StepReport};
use crate::steplog::StepDetail;

/// Whether `update` published a dataset.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Publication {
    Unchanged,
    Published,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct UpdateReport {
    pub outcome: Publication,
    pub dataset_sha256: Sha256Hex,
    pub prior: Option<Sha256Hex>,
    pub countries: Option<u64>,
    pub v4_ranges: Option<u64>,
    pub v6_ranges: Option<u64>,
    pub source_url: Option<String>,
    pub steps: Vec<StepReport>,
    pub reconcile: Option<ReconcileReport>,
}

/// Fetch and publish the monthly dataset, then reconcile (see the module contract).
pub fn update(
    ctx: &Ctx,
    oplog: &mut OpLog,
    apply: bool,
    allow_lockout: bool,
    url_override: Option<&str>,
    now: UtcSecond,
) -> Result<UpdateReport, OpsError> {
    let settings = &ctx.settings;
    let acquire = || WriterLock::acquire(settings, settings.update_lock_timeout);
    let mut store = Store::open(settings)?;
    let run = geoblock_dataset::update(settings, &mut store, now, url_override, acquire);
    let failed_at = run.steps.iter().find(|s| !s.ok).map(|s| s.name);
    for step in &run.steps {
        let detail = match (&run.result, Some(step.name) == failed_at) {
            (Err(error), true) => StepDetail::failed(error.code().as_str(), error),
            _ => StepDetail::Empty {},
        };
        oplog.step(
            step.name.as_str(),
            step.ok,
            Duration::from_millis(step.duration_ms),
            &detail,
        );
    }
    let steps: Vec<StepReport> = run
        .steps
        .iter()
        .map(|s| StepReport {
            name: s.name.as_str().to_owned(),
            ok: s.ok,
            duration_ms: s.duration_ms,
        })
        .collect();
    let options = ReconcileOptions {
        allow_lockout,
        ..ReconcileOptions::default()
    };
    let held = run.lock;
    let outcome = match run.result {
        Ok(outcome) => outcome,
        Err(error) => {
            let fenced = matches!(
                &error,
                DatasetError::State(
                    StateError::LockBusy { .. } | StateError::InstallTransactionPending { .. }
                )
            );
            if apply
                && !fenced
                && matches!(active_dataset_sha(settings), Ok(Some(_)))
                && let Ok(lock) = held.map_or_else(acquire, Ok)
            {
                // Keep the firewall on the previous, validated dataset; its own failure is
                // recorded in runtime state and the oplog, the update error is what we report.
                let _kept = reconcile_locked(ctx, &mut store, &lock, oplog, options, None, now);
            }
            return Err(error.into());
        }
    };
    if let UpdateOutcome::Published { warnings, .. } = &outcome
        && !warnings.is_empty()
    {
        oplog.step(
            "publish_warnings",
            true,
            Duration::ZERO,
            &StepDetail::PublishWarnings { warnings },
        );
    }
    let reconcile = if apply {
        let published = match &outcome {
            UpdateOutcome::Published { dataset_sha256, .. } => {
                Some((dataset_sha256.clone(), store.revision()?))
            }
            UpdateOutcome::Unchanged { .. } => None,
        };
        let lock = held.map_or_else(acquire, Ok)?;
        match (
            reconcile_locked(ctx, &mut store, &lock, oplog, options, None, now),
            published,
        ) {
            (Ok(phase1), _) => Some(phase1.report),
            (Err(error), None) => return Err(error),
            (Err(error), Some((dataset_sha256, revision))) => {
                return Err(OpsError::saved_not_applied(
                    revision,
                    Some(dataset_sha256),
                    &error,
                ));
            }
        }
    } else {
        None
    };
    Ok(match outcome {
        UpdateOutcome::Unchanged { dataset_sha256 } => UpdateReport {
            outcome: Publication::Unchanged,
            dataset_sha256,
            prior: None,
            countries: None,
            v4_ranges: None,
            v6_ranges: None,
            source_url: None,
            steps,
            reconcile,
        },
        UpdateOutcome::Published {
            dataset_sha256,
            prior,
            countries,
            v4_ranges,
            v6_ranges,
            source_url,
            warnings: _,
        } => UpdateReport {
            outcome: Publication::Published,
            dataset_sha256,
            prior,
            countries: Some(count(countries)),
            v4_ranges: Some(v4_ranges),
            v6_ranges: Some(v6_ranges),
            source_url: Some(source_url),
            steps,
            reconcile,
        },
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::time::UtcSecond;
    use geoblock_dataset::{RawCountry, SourceInfo, encode_dataset, publish};
    use geoblock_kernel::programs::PROGRAM_KEYS;
    use geoblock_kernel::sessions::SshSession;
    use geoblock_kernel::sessions::fixture::write_live;
    use geoblock_state::error::Code as StateCode;
    use geoblock_state::{OpLog, Store, WriterLock};

    use super::update;
    use crate::ctx::Ctx;
    use crate::error::{Code, ErrorClass};

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn crafted_mmdb() -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../geoblock-dataset/tests/vectors/mmdb.json");
        let vector: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let hex = vector["database_hex"].as_str().unwrap();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Serve `body` to every HEAD and GET on 127.0.0.1; returns the URL.
    fn serve(body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!(
            "http://{}/dbip-country-lite-2026-12.mmdb.gz",
            listener.local_addr().unwrap()
        );
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                let _ = reader.read_line(&mut first);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap_or(0) > 0 && line != "\r\n" {
                    line.clear();
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nETag: \"v1\"\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                if first.starts_with("GET ") {
                    let _ = stream.write_all(&body);
                }
            }
        });
        url
    }

    /// A context in `dir` whose external programs all fail (`/bin/false`).
    fn context(dir: &Path, extra: &[(&str, &str)]) -> Ctx {
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir).unwrap();
        let mut env: BTreeMap<String, String> = PROGRAM_KEYS
            .iter()
            .map(|(key, _)| ((*key).to_owned(), "/bin/false".to_owned()))
            .collect();
        env.insert(
            "GEOBLOCK_VAR_DIR".to_owned(),
            dir.to_string_lossy().into_owned(),
        );
        env.insert(
            "GEOBLOCK_LOG_DIR".to_owned(),
            dir.join("logs").to_string_lossy().into_owned(),
        );
        env.insert("GEOBLOCK_KR_MIN_IPV4_THRESHOLD".to_owned(), "1".to_owned());
        // No session of the machine running the test is ever seen.
        env.insert(
            "GEOBLOCK_PROC_DIR".to_owned(),
            dir.join("proc").to_string_lossy().into_owned(),
        );
        for (key, value) in extra {
            env.insert((*key).to_owned(), (*value).to_owned());
        }
        let ctx = Ctx::from_map(&env).unwrap();
        Store::create_or_migrate(&ctx.settings.db_path, false).unwrap();
        ctx
    }

    #[test]
    fn a_busy_lock_at_publication_is_returned_without_a_second_wait() {
        let dir =
            std::env::temp_dir().join(format!("geoblock-ops-update-busy-{}", std::process::id()));
        let ctx = context(&dir, &[("GEOBLOCK_UPDATE_LOCK_TIMEOUT", "2")]);
        let now = UtcSecond::parse_iso_z("2026-12-02T03:00:00Z").unwrap();
        let active = encode_dataset(BTreeMap::from([(
            "KR".to_owned(),
            RawCountry {
                v4: vec!["198.18.0.0/24".to_owned()],
                v6: vec!["2001:db8:1::/48".to_owned()],
            },
        )]))
        .unwrap();
        let source = SourceInfo {
            source_url: "fixture".to_owned(),
            validators: geoblock_dataset::Validators {
                etag: Some("\"v0\"".to_owned()),
                ..Default::default()
            },
            raw_sha256: Sha256Hex::parse(&"a".repeat(64)).unwrap(),
            compressed_sha256: None,
            last_check: String::new(),
        };
        {
            let mut store = Store::open(&ctx.settings).unwrap();
            let lock = WriterLock::acquire(&ctx.settings, Some(Duration::ZERO)).unwrap();
            publish(&ctx.settings, &mut store, &lock, &active, &source, now).unwrap();
        }
        let url = serve(gzip(&crafted_mmdb()));
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ctx.settings.lock_file)
            .unwrap();
        holder.lock().unwrap();
        let mut oplog = OpLog::start(&ctx.settings, "update");

        let started = Instant::now();
        let error = update(&ctx, &mut oplog, true, false, Some(&url), now).unwrap_err();
        let elapsed = started.elapsed();
        drop(holder);
        assert_eq!(error.code(), Code::State(StateCode::LockBusy), "{error}");
        assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(4),
            "one lock wait: {elapsed:?}"
        );
        drop(oplog);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_failed_reconcile_after_publication_is_saved_not_applied_with_the_dataset() {
        let dir = std::env::temp_dir().join(format!("geoblock-ops-update-{}", std::process::id()));
        let ctx = context(&dir, &[]);
        let url = serve(gzip(&crafted_mmdb()));
        let now = UtcSecond::parse_iso_z("2026-12-02T03:00:00Z").unwrap();
        let mut oplog = OpLog::start(&ctx.settings, "update");

        let error = update(&ctx, &mut oplog, true, false, Some(&url), now).unwrap_err();
        let published = geoblock_dataset::active_dataset_sha(&ctx.settings)
            .unwrap()
            .unwrap();
        assert_eq!(error.code(), Code::SavedNotApplied, "{error}");
        assert_eq!(error.code().class(), ErrorClass::SavedNotApplied);
        assert!(error.to_string().contains(published.as_str()), "{error}");
        assert!(!error.to_string().contains("policy saved"), "{error}");
        let revision = Store::open(&ctx.settings).unwrap().revision().unwrap();
        assert_eq!(error.detail()["revision"], revision);
        assert_eq!(error.detail()["dataset_sha256"], published.as_str());
        assert!(error.detail()["cause_code"].is_string());
        drop(oplog);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_dataset_published_before_a_lockout_refusal_is_not_called_unchanged() {
        let dir =
            std::env::temp_dir().join(format!("geoblock-ops-update-ssh-{}", std::process::id()));
        let ctx = context(&dir, &[]);
        // In US of the crafted database, which the first apply would drop.
        let session = SshSession {
            client: "198.51.100.5".parse().unwrap(),
            client_port: 50_000,
            server: "198.18.0.1".parse().unwrap(),
            server_port: 22,
        };
        write_live(&ctx.settings.proc_dir, &[session]).unwrap();
        let url = serve(gzip(&crafted_mmdb()));
        let now = UtcSecond::parse_iso_z("2026-12-02T03:00:00Z").unwrap();
        let mut oplog = OpLog::start(&ctx.settings, "update");

        let error = update(&ctx, &mut oplog, true, false, Some(&url), now).unwrap_err();
        let published = geoblock_dataset::active_dataset_sha(&ctx.settings)
            .unwrap()
            .unwrap();
        assert_eq!(error.code(), Code::SavedNotApplied, "{error}");
        assert_eq!(error.detail()["cause_code"], "ssh_lockout");
        let text = error.to_string();
        assert!(
            text.starts_with(&format!("dataset {published} published")),
            "{text}"
        );
        for needle in [
            "198.51.100.5 (US)",
            "nft-geoblock allow US",
            "--allow-lockout",
        ] {
            assert!(text.contains(needle), "{text}");
        }
        assert!(!text.contains("nothing was changed"), "{text}");
        drop(oplog);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
