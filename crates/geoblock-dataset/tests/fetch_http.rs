//! Contract: `update` and the fetch primitives against a canned HTTP server on 127.0.0.1
//! (oracle `check_remote_file_changed`, `download_dbip_database`, `smart_update(apply=False)`).
//! Inputs: the crafted MMDB vector, served gzip-compressed. Outputs: assertions on outcomes,
//! error codes, requests the server saw, when the writer lock is taken, and that no candidate
//! file survives (and stale ones are reaped).
//! Must not: contact any host other than the loopback listener, write outside `/tmp`.
#![allow(clippy::expect_used, clippy::panic)]

mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime};

use common::{Fixture, load_vector};
use flate2::Compression;
use flate2::write::GzEncoder;
use geoblock_core::time::UtcSecond;
use geoblock_dataset::{
    DatasetError, HttpMethod, SourceInfo, USER_AGENT, UpdateOutcome, UpdateRun, Validators,
    encode_dataset, load_active_bundle, publish, update,
};
use geoblock_state::WriterLock;

/// One canned response.
#[derive(Clone)]
struct Reply {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Send only this many body bytes, then close (simulates a cut connection).
    truncate_to: Option<usize>,
}

impl Reply {
    fn new(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> Self {
        Self {
            status,
            headers: headers
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            body,
            truncate_to: None,
        }
    }
}

#[derive(Default)]
struct Routes {
    head: Option<Reply>,
    get: Option<Reply>,
    seen: Vec<String>,
}

struct Server {
    url: String,
    routes: Arc<Mutex<Routes>>,
}

impl Server {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!(
            "http://{}/dbip-country-lite-2026-12.mmdb.gz",
            listener.local_addr().expect("addr")
        );
        let routes = Arc::new(Mutex::new(Routes::default()));
        let shared = Arc::clone(&routes);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                serve(stream, &shared);
            }
        });
        Self { url, routes }
    }

    fn set(&self, head: Reply, get: Reply) {
        let mut routes = self.routes.lock().expect("routes");
        routes.head = Some(head);
        routes.get = Some(get);
    }

    fn take_seen(&self) -> Vec<String> {
        std::mem::take(&mut self.routes.lock().expect("routes").seen)
    }
}

fn serve(stream: TcpStream, routes: &Mutex<Routes>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
    let mut request = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
            break;
        }
        request.push_str(&line);
    }
    let method = request.split(' ').next().unwrap_or("").to_owned();
    let reply = {
        let mut routes = routes.lock().expect("routes");
        routes.seen.push(request.clone());
        match method.as_str() {
            "HEAD" => routes.head.clone(),
            "GET" => routes.get.clone(),
            _ => None,
        }
    };
    let reply = reply.unwrap_or_else(|| Reply::new(405, &[], Vec::new()));
    let mut out = stream;
    let mut head = format!("HTTP/1.1 {} X\r\nConnection: close\r\n", reply.status);
    for (key, value) in &reply.headers {
        head.push_str(&format!("{key}: {value}\r\n"));
    }
    head.push_str("\r\n");
    let _ = out.write_all(head.as_bytes());
    if method == "GET" {
        let end = reply.truncate_to.unwrap_or(reply.body.len());
        let _ = out.write_all(&reply.body[..end]);
    }
    let _ = out.flush();
}

fn crafted_gz() -> Vec<u8> {
    let vector = load_vector("mmdb.json");
    let hex = vector["database_hex"].as_str().expect("hex");
    let raw: Vec<u8> = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
        .collect();
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&raw).expect("gzip");
    encoder.finish().expect("gzip")
}

fn now() -> UtcSecond {
    UtcSecond::parse_iso_z("2026-12-02T03:00:00Z").expect("now")
}

fn run(state: &mut Fixture, server: &Server) -> UpdateRun {
    run_url(state, &server.url.clone())
}

fn run_url(state: &mut Fixture, url: &str) -> UpdateRun {
    let settings = state.settings.clone();
    update(&settings, &mut state.store, now(), Some(url), || {
        WriterLock::acquire(&settings, Some(Duration::ZERO))
    })
}

fn step_names(run: &UpdateRun) -> Vec<(&'static str, bool)> {
    run.steps
        .iter()
        .map(|step| (step.name.as_str(), step.ok))
        .collect()
}

fn candidates_left(state: &Fixture) -> usize {
    std::fs::read_dir(&state.settings.candidates_dir).map_or(0, |entries| entries.count())
}

fn served(body: &[u8], etag: &str) -> (Reply, Reply) {
    let length = body.len().to_string();
    (
        Reply::new(
            200,
            &[("ETag", etag), ("Content-Length", &length)],
            Vec::new(),
        ),
        Reply::new(
            200,
            &[("ETag", etag), ("Content-Length", &length)],
            body.to_vec(),
        ),
    )
}

#[test]
fn publishes_then_unchanged_by_etag_then_changed() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-flow");
    let gz = crafted_gz();
    let (head, get) = served(&gz, "\"v1\"");
    server.set(head, get);

    let mut first = run(&mut state, &server);
    let published = first.result.as_ref().expect("published");
    let UpdateOutcome::Published {
        dataset_sha256,
        prior,
        countries,
        v4_ranges,
        v6_ranges,
        source_url,
        ..
    } = published
    else {
        panic!("expected Published, got {published:?}");
    };
    assert_eq!(
        (prior, *countries, *v4_ranges, *v6_ranges),
        (&None, 3, 4, 4)
    );
    assert_eq!(source_url, &server.url);
    assert_eq!(
        step_names(&first),
        vec![
            ("check", true),
            ("download", true),
            ("convert", true),
            ("encode", true),
            ("publish", true)
        ]
    );
    let seen = server.take_seen();
    assert_eq!(seen.len(), 2);
    for request in &seen {
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains(&format!("user-agent: {}", USER_AGENT.to_ascii_lowercase())),
            "{request}"
        );
        assert!(!lower.contains("accept-encoding"), "{request}");
    }
    let meta = std::fs::read_to_string(state.settings.dataset_current.join("dataset-meta.json"))
        .expect("meta");
    let meta: serde_json::Value = serde_json::from_str(&meta).expect("json");
    assert_eq!(meta["validators"]["etag"], "\"v1\"");
    assert_eq!(
        meta["last_check"],
        format!(
            "{{\"content-length\":\"{}\",\"etag\":\"\\\"v1\\\"\"}}",
            gz.len()
        )
    );
    assert_eq!(
        meta["compressed_sha256"],
        geoblock_core::canon::sha256_hex(&gz).as_str()
    );
    assert_eq!(candidates_left(&state), 0);
    assert!(
        first.lock.is_some(),
        "the publication lock is handed to the caller"
    );
    drop(first.lock.take());

    let second = run(&mut state, &server);
    assert!(
        second.lock.is_none(),
        "an unchanged run never takes the lock"
    );
    assert_eq!(step_names(&second), vec![("check", true)]);
    assert_eq!(
        second.result.expect("unchanged"),
        UpdateOutcome::Unchanged {
            dataset_sha256: dataset_sha256.clone()
        }
    );
    assert_eq!(server.take_seen().len(), 1, "unchanged must not download");

    let (head, get) = served(&gz, "\"v2\"");
    server.set(head, get);
    let third = run(&mut state, &server).result.expect("republished");
    let UpdateOutcome::Published {
        dataset_sha256: again,
        prior,
        ..
    } = third
    else {
        panic!("expected Published");
    };
    assert_eq!(
        (&again, prior.as_ref()),
        (dataset_sha256, Some(dataset_sha256))
    );
    let freshness = state
        .store
        .runtime_get::<serde_json::Value>("dataset_freshness")
        .expect("get")
        .expect("set");
    assert_eq!(freshness["validators"]["etag"], "\"v2\"");
}

#[test]
fn head_404_fails_before_any_download() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-404");
    server.set(
        Reply::new(404, &[], Vec::new()),
        Reply::new(404, &[], Vec::new()),
    );
    let result = run(&mut state, &server);
    let error = result.result.as_ref().expect_err("404");
    assert!(
        matches!(
            error,
            DatasetError::FetchHttpStatus {
                method: HttpMethod::Head,
                status: 404
            }
        ),
        "{error}"
    );
    assert_eq!(error.code(), geoblock_dataset::error::Code::FetchHttpStatus);
    assert_eq!(step_names(&result), vec![("check", false)]);
}

#[test]
fn download_without_validators_is_refused() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-novalidators");
    let gz = crafted_gz();
    server.set(
        Reply::new(200, &[("ETag", "\"v1\"")], Vec::new()),
        Reply::new(200, &[], gz),
    );
    let result = run(&mut state, &server);
    let error = result.result.as_ref().expect_err("no validators");
    assert_eq!(
        error.code(),
        geoblock_dataset::error::Code::FetchNoValidators
    );
    assert_eq!(
        step_names(&result),
        vec![("check", true), ("download", false)]
    );
    assert_eq!(candidates_left(&state), 0);
    assert!(std::fs::symlink_metadata(&state.settings.dataset_current).is_err());
}

#[test]
fn truncated_gzip_and_cut_body_fail_and_leave_no_candidate() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-truncated");
    let gz = crafted_gz();
    let half = gz[..gz.len() / 2].to_vec();
    let (head, get) = served(&half, "\"v1\"");
    server.set(head, get);
    let truncated = run(&mut state, &server);
    let error = truncated.result.as_ref().expect_err("truncated gzip");
    assert_eq!(
        error.code(),
        geoblock_dataset::error::Code::FetchFailed,
        "{error}"
    );
    assert!(error.to_string().contains("gunzip"), "{error}");
    assert_eq!(candidates_left(&state), 0);

    let (head, mut get) = served(&gz, "\"v1\"");
    get.truncate_to = Some(gz.len() / 3);
    server.set(head, get);
    let cut = run(&mut state, &server);
    let error = cut.result.as_ref().expect_err("cut body");
    assert_eq!(
        error.code(),
        geoblock_dataset::error::Code::FetchFailed,
        "{error}"
    );
    assert!(error.to_string().contains("download body"), "{error}");
    assert_eq!(candidates_left(&state), 0);
}

#[test]
fn unreachable_server_is_fetch_failed() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/x.mmdb.gz", listener.local_addr().expect("addr"));
    drop(listener);
    let mut state = Fixture::unlocked("fetch-refused");
    let result = run_url(&mut state, &url);
    assert_eq!(
        result.result.expect_err("refused").code(),
        geoblock_dataset::error::Code::FetchFailed
    );
}

#[test]
fn download_and_conversion_run_while_another_process_holds_the_lock() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-unlocked");
    let (head, get) = served(&crafted_gz(), "\"v1\"");
    server.set(head, get);
    let foreign = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&state.settings.lock_file)
        .expect("open lock");
    foreign.lock().expect("hold lock");
    let busy = run(&mut state, &server);
    assert_eq!(
        step_names(&busy),
        vec![
            ("check", true),
            ("download", true),
            ("convert", true),
            ("encode", true),
            ("publish", false)
        ]
    );
    let error = busy.result.as_ref().expect_err("busy");
    assert!(
        matches!(error, DatasetError::State(inner) if inner.code() == geoblock_state::error::Code::LockBusy),
        "{error}"
    );
    assert!(busy.lock.is_none());
    assert!(std::fs::symlink_metadata(&state.settings.dataset_current).is_err());
    assert_eq!(candidates_left(&state), 0);
    drop(foreign);
    assert!(run(&mut state, &server).result.is_ok());
}

#[test]
fn oversized_download_is_refused_by_its_content_length() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-oversized");
    let length = (geoblock_dataset::fetch::MAX_DOWNLOAD_BYTES + 1).to_string();
    server.set(
        Reply::new(200, &[("ETag", "\"big\"")], Vec::new()),
        Reply::new(
            200,
            &[("ETag", "\"big\""), ("Content-Length", &length)],
            Vec::new(),
        ),
    );
    let result = run(&mut state, &server);
    let error = result.result.as_ref().expect_err("too large");
    assert_eq!(
        error.code(),
        geoblock_dataset::error::Code::FetchTooLarge,
        "{error}"
    );
    assert_eq!(candidates_left(&state), 0);
}

#[test]
fn non_loopback_plain_http_is_refused_before_any_request() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-insecure");
    let result = run_url(
        &mut state,
        "http://192.0.2.1/dbip-country-lite-2026-12.mmdb.gz",
    );
    let error = result.result.as_ref().expect_err("refused");
    assert_eq!(
        error.code(),
        geoblock_dataset::error::Code::FetchUrlRefused,
        "{error}"
    );
    assert_eq!(step_names(&result), vec![("check", false)]);
    assert!(server.take_seen().is_empty());
}

#[test]
fn stale_candidates_are_reaped_before_a_download() {
    let server = Server::start();
    let mut state = Fixture::unlocked("fetch-reap");
    let dir = state.settings.candidates_dir.clone();
    std::fs::create_dir_all(&dir).expect("candidates");
    let old = SystemTime::now() - Duration::from_secs(7200);
    let make = |name: &str, modified: SystemTime| {
        let file = std::fs::File::create(dir.join(name)).expect("create");
        file.set_modified(modified).expect("mtime");
    };
    make("candidate-old_0001.mmdb", old);
    make("candidate-old_0001.mmdb.gz", old);
    make("candidate-new_0002.mmdb.gz", SystemTime::now());
    make("operator.mmdb", old);
    let (head, get) = served(&crafted_gz(), "\"v1\"");
    server.set(head, get);
    assert!(run(&mut state, &server).result.is_ok());
    let mut left: Vec<String> = std::fs::read_dir(&dir)
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf8")
        })
        .collect();
    left.sort();
    assert_eq!(left, ["candidate-new_0002.mmdb.gz", "operator.mmdb"]);
}

/// Damage the active bundle of `state`.
fn damage(state: &Fixture, kind: &str) {
    let bundle = std::fs::canonicalize(&state.settings.dataset_current).expect("bundle");
    match kind {
        "ranges" => std::fs::write(bundle.join("country-ranges.json"), b"{").expect("damage"),
        "metadata" => std::fs::write(bundle.join("dataset-meta.json"), b"{").expect("damage"),
        _ => std::fs::remove_dir_all(&bundle).expect("damage"),
    }
}

/// Publish a dataset other than the served one, with the entity tag `"v0"`.
fn publish_fixture(state: &mut Fixture) {
    let old = encode_dataset(common::raw(&[(
        "KR",
        &["203.0.113.0/24"],
        &["2001:db8:1::/48"],
    )]))
    .expect("encode");
    let source = SourceInfo {
        source_url: "fixture".to_owned(),
        validators: Validators {
            etag: Some("\"v0\"".to_owned()),
            ..Validators::default()
        },
        raw_sha256: old.sha256.clone(),
        compressed_sha256: None,
        last_check: String::new(),
    };
    let lock = WriterLock::acquire(&state.settings, Some(Duration::ZERO)).expect("lock");
    publish(
        &state.settings,
        &mut state.store,
        &lock,
        &old,
        &source,
        now(),
    )
    .expect("publish");
}

/// A damaged active bundle is what the check does not call unchanged, so the run downloads:
/// the same file again and a newer one both have to repair the host.
#[test]
fn an_update_replaces_a_damaged_active_bundle() {
    let mut failures = Vec::new();
    for kind in ["ranges", "metadata", "directory"] {
        for newer in [false, true] {
            let server = Server::start();
            let mut state = Fixture::unlocked("fetch-repair");
            let settings = state.settings.clone();
            if newer {
                publish_fixture(&mut state);
            } else {
                let (head, get) = served(&crafted_gz(), "\"v1\"");
                server.set(head, get);
                run(&mut state, &server).result.expect("first");
            }
            damage(&state, kind);
            let (head, get) = served(&crafted_gz(), "\"v1\"");
            server.set(head, get);
            let repair = run(&mut state, &server);
            if let Err(error) = &repair.result {
                failures.push(format!("{kind}, newer={newer}: {error}"));
            } else if let Err(error) = load_active_bundle(&settings) {
                failures.push(format!("{kind}, newer={newer}: still damaged: {error}"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
