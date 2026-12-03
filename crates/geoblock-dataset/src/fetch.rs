//! Contract: remote freshness check and download of the monthly DB-IP file (oracle
//! `get_current_month_url`, `check_remote_file_changed` (HTTP part), `_remote_status`,
//! `_check_info`, `download_dbip_database`).
//! Inputs: a URL chosen by the caller (`source_url(now)` or an override), the active validators,
//! `Settings::candidates_dir`. Outputs: HEAD validators, a `RemoteStatus`, a `Candidate` holding a
//! decompressed MMDB plus its provenance (validators, compressed and raw SHA-256).
//! Invariants: only `https://` URLs are fetched, and redirects must stay `https://`; plain
//! `http://` is accepted only for a loopback IP literal (local test servers) and then follows no
//! redirect; anything else is `fetch_url_refused` before any request; no proxy is used.
//! Requests carry `User-Agent: Mozilla/5.0 (Linux; nft-geoblock/3.0)` and no
//! `Accept-Encoding` (the body is never transparently decoded); HEAD has 30 s in all; GET has
//! 60 s per phase (resolve, connect, send, response headers, each read, like the oracle's socket
//! timeout) and 300 s in all; any final non-2xx status is `fetch_http_status`; a GET without any
//! of `ETag`, `Last-Modified`, `Content-Length` is `fetch_no_validators`; the download (by
//! `Content-Length` when present, and while reading) and its decompressed content are capped
//! (`fetch_too_large`); header values are decoded as Latin-1 like `http.client`; the gzip may
//! have several members (`gzip.open`); candidate files are 0600 and removed when the `Candidate`
//! (or a failed download) is dropped; a download first removes candidate files older than an hour
//! (left by a killed run).
//! Must not: read the environment, or keep candidate files after use.

use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::read::MultiGzDecoder;
use geoblock_core::canon::{Sha256Hex, canonical_json};
use geoblock_core::time::UtcSecond;
use geoblock_state::Settings;
use sha2::{Digest, Sha256};

use crate::error::{DatasetError, FetchedBytes, HttpMethod};
use crate::fsutil::{create_dir_all, create_exclusive, make_temp_file, remove_file_if_present};
use crate::meta::Validators;

/// `User-Agent` of every request.
pub const USER_AGENT: &str = "Mozilla/5.0 (Linux; nft-geoblock/3.0)";
/// HEAD timeout, per phase and in all (oracle `urlopen(..., timeout=30)`).
pub const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// GET timeout of each phase and each read (oracle `urlopen(..., timeout=60)`).
pub const GET_PHASE_TIMEOUT: Duration = Duration::from_secs(60);
/// GET timeout in all, body included.
pub const GET_TOTAL_TIMEOUT: Duration = Duration::from_secs(300);
/// Redirects followed over HTTPS (urllib's `HTTPRedirectHandler.max_redirections`).
const MAX_REDIRECTS: u32 = 10;
/// Largest accepted download; the real file is about 4 MB.
pub const MAX_DOWNLOAD_BYTES: u64 = 64 << 20;
/// Largest accepted decompressed MMDB; the real one is under 10 MB.
pub const MAX_DECOMPRESSED_BYTES: u64 = 256 << 20;
/// Candidate files older than this belong to no running download.
pub const STALE_CANDIDATE_AGE: Duration = Duration::from_secs(3600);

/// Outcome of comparing remote and active validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemoteStatus {
    /// The remote file differs, or the validators cannot be compared.
    Changed,
    /// The remote file is the one the active dataset came from.
    Unchanged,
}

/// `https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz` for the UTC month of `now`.
#[must_use]
pub(crate) fn source_url(now: UtcSecond) -> String {
    let iso = now.format_iso();
    let year_month = iso.get(..7).unwrap_or("0000-00");
    format!("https://download.db-ip.com/free/dbip-country-lite-{year_month}.mmdb.gz")
}

/// Oracle `_remote_status`: the etags when either side has one, else last-modified with
/// content-length.
#[must_use]
pub(crate) fn compare_validators(remote: &Validators, active: &Validators) -> RemoteStatus {
    let same = if remote.etag.is_some() || active.etag.is_some() {
        remote.etag.is_some() && remote.etag == active.etag
    } else {
        remote.last_modified.is_some()
            && remote.content_length.is_some()
            && (&remote.last_modified, &remote.content_length)
                == (&active.last_modified, &active.content_length)
    };
    if same {
        RemoteStatus::Unchanged
    } else {
        RemoteStatus::Changed
    }
}

/// Oracle `_check_info`: `json.dumps(dict(sorted(validators)), separators=(",", ":"))`.
pub(crate) fn check_info(validators: &Validators) -> Result<String, DatasetError> {
    let value = serde_json::to_value(validators)
        .map_err(|error| DatasetError::FetchFailed(format!("validators: {error}")))?;
    Ok(canonical_json(&value))
}

/// How a source URL may be fetched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Https,
    /// `http://` to a loopback IP literal.
    LoopbackHttp,
}

/// Admit `url`: `https://`, or `http://` to a loopback IP literal; anything else is refused.
fn transport(url: &str) -> Result<Transport, DatasetError> {
    use ureq::http::uri::Scheme;
    let refused = || DatasetError::FetchUrlRefused(url.to_owned());
    let uri: ureq::http::Uri = url.parse().map_err(|_| refused())?;
    let host = uri.host().ok_or_else(refused)?;
    match uri.scheme() {
        Some(scheme) if *scheme == Scheme::HTTPS => Ok(Transport::Https),
        Some(scheme) if *scheme == Scheme::HTTP => {
            let literal = host.trim_start_matches('[').trim_end_matches(']');
            match literal.parse::<IpAddr>() {
                Ok(address) if address.is_loopback() => Ok(Transport::LoopbackHttp),
                _ => Err(refused()),
            }
        }
        _ => Err(refused()),
    }
}

fn agent(transport: Transport, phase: Duration, total: Duration) -> ureq::Agent {
    let https = transport == Transport::Https;
    ureq::Agent::config_builder()
        .https_only(https)
        .max_redirects(if https { MAX_REDIRECTS } else { 0 })
        .proxy(None)
        .timeout_global(Some(total))
        .timeout_resolve(Some(phase))
        .timeout_connect(Some(phase))
        .timeout_send_request(Some(phase))
        .timeout_recv_response(Some(phase))
        .timeout_per_read(Some(phase))
        .http_status_as_error(false)
        .user_agent(USER_AGENT)
        .build()
        .into()
}

/// `http.client` decodes header bytes as Latin-1.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&byte| char::from(byte)).collect()
}

/// Oracle `_response_validators`: the non-empty validator headers.
fn response_validators(headers: &ureq::http::HeaderMap) -> Validators {
    let header = |name: &str| {
        headers
            .get(name)
            .map(|value| latin1(value.as_bytes()))
            .filter(|value| !value.is_empty())
    };
    Validators {
        etag: header("etag"),
        last_modified: header("last-modified"),
        content_length: header("content-length"),
    }
}

fn require_success(method: HttpMethod, status: u16) -> Result<(), DatasetError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(DatasetError::FetchHttpStatus { method, status })
    }
}

/// HEAD `url` and return its validators.
pub fn head_validators(url: &str) -> Result<Validators, DatasetError> {
    let response = agent(transport(url)?, HEAD_TIMEOUT, HEAD_TIMEOUT)
        .head(url)
        .call()
        .map_err(|error| DatasetError::FetchFailed(format!("remote HEAD failed: {error}")))?;
    require_success(HttpMethod::Head, response.status().as_u16())?;
    Ok(response_validators(response.headers()))
}

/// A downloaded and decompressed MMDB with its provenance. Its files are removed on drop.
#[derive(Debug)]
pub(crate) struct Candidate {
    files: CandidateFiles,
    /// Download URL.
    pub source_url: String,
    /// Validators of the GET response.
    pub validators: Validators,
    /// SHA-256 of the downloaded bytes.
    pub compressed_sha256: Sha256Hex,
    /// SHA-256 of the decompressed MMDB.
    pub raw_sha256: Sha256Hex,
}

impl Candidate {
    /// Path of the decompressed MMDB.
    #[must_use]
    pub fn mmdb_path(&self) -> &Path {
        &self.files.mmdb
    }
}

/// The reserved `candidate-XXXXXXXX.mmdb` and `.mmdb.gz` (oracle `_request_candidate_path`).
#[derive(Debug)]
struct CandidateFiles {
    mmdb: PathBuf,
    gz: PathBuf,
}

/// `candidate-[a-z0-9_]{8}.mmdb` or `.mmdb.gz` (names `CandidateFiles::reserve` creates).
fn is_candidate_name(name: &str) -> bool {
    let stem = name.strip_suffix(".gz").unwrap_or(name);
    stem.strip_prefix("candidate-")
        .and_then(|rest| rest.strip_suffix(".mmdb"))
        .is_some_and(|token| {
            token.len() == 8
                && token
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// Remove regular candidate files not modified for `STALE_CANDIDATE_AGE`.
fn reap_stale_candidates(directory: &Path) -> Result<(), DatasetError> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(DatasetError::io("cannot list", directory, error)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| DatasetError::io("cannot list", directory, error))?;
        if !entry.file_name().to_str().is_some_and(is_candidate_name) {
            continue;
        }
        let path = entry.path();
        let stale = std::fs::symlink_metadata(&path).is_ok_and(|meta| {
            meta.is_file()
                && meta
                    .modified()
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .is_some_and(|age| age > STALE_CANDIDATE_AGE)
        });
        if stale {
            remove_file_if_present(&path)?;
        }
    }
    Ok(())
}

impl CandidateFiles {
    fn reserve(directory: &Path) -> Result<Self, DatasetError> {
        create_dir_all(directory)?;
        reap_stale_candidates(directory)?;
        let mmdb = make_temp_file(directory, "candidate-", ".mmdb")?;
        let mut gz_name = mmdb.clone().into_os_string();
        gz_name.push(".gz");
        let gz = PathBuf::from(gz_name);
        if let Err(error) = create_exclusive(&gz) {
            let _ = std::fs::remove_file(&mmdb);
            return Err(DatasetError::io("cannot create", &gz, error));
        }
        Ok(Self { mmdb, gz })
    }
}

impl Drop for CandidateFiles {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.mmdb);
        let _ = std::fs::remove_file(&self.gz);
    }
}

/// Copy at most `limit` bytes of `reader` into `path` (truncated), returning the SHA-256 of the
/// bytes, or `None` as soon as `reader` holds more than `limit` bytes.
fn copy_hashed<R: Read>(reader: R, path: &Path, limit: u64) -> io::Result<Option<Sha256Hex>> {
    let mut reader = reader.take(limit.saturating_add(1));
    let mut copied: u64 = 0;
    let mut file = OpenOptions::new().write(true).truncate(true).open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 16];
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        copied = copied.saturating_add(u64::try_from(count).unwrap_or(u64::MAX));
        if copied > limit {
            return Ok(None);
        }
        let chunk = buffer.get(..count).unwrap_or_default();
        hasher.update(chunk);
        file.write_all(chunk)?;
    }
    file.sync_all()?;
    Ok(Some(Sha256Hex::from_digest(&hasher.finalize())))
}

/// Oracle `download_dbip_database`: GET, require validators, store the `.gz`, gunzip it.
pub(crate) fn download(settings: &Settings, url: &str) -> Result<Candidate, DatasetError> {
    let transport = transport(url)?;
    let files = CandidateFiles::reserve(&settings.candidates_dir)?;
    let response = agent(transport, GET_PHASE_TIMEOUT, GET_TOTAL_TIMEOUT)
        .get(url)
        .call()
        .map_err(|error| DatasetError::FetchFailed(format!("remote GET failed: {error}")))?;
    require_success(HttpMethod::Get, response.status().as_u16())?;
    let validators = response_validators(response.headers());
    if validators.is_empty() {
        return Err(DatasetError::FetchNoValidators);
    }
    let declared = response
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let download_too_large = || DatasetError::FetchTooLarge {
        what: FetchedBytes::Download,
        limit: MAX_DOWNLOAD_BYTES,
    };
    if declared.is_some_and(|length| length > MAX_DOWNLOAD_BYTES) {
        return Err(download_too_large());
    }
    let body = response.into_body().into_reader();
    let compressed_sha256 = copy_hashed(body, &files.gz, MAX_DOWNLOAD_BYTES)
        .map_err(|error| DatasetError::FetchFailed(format!("download body: {error}")))?
        .ok_or_else(download_too_large)?;
    let gz =
        File::open(&files.gz).map_err(|error| DatasetError::io("cannot open", &files.gz, error))?;
    let decoder = MultiGzDecoder::new(BufReader::new(gz));
    let raw_sha256 = copy_hashed(decoder, &files.mmdb, MAX_DECOMPRESSED_BYTES)
        .map_err(|error| DatasetError::FetchFailed(format!("gunzip: {error}")))?
        .ok_or(DatasetError::FetchTooLarge {
            what: FetchedBytes::Decompressed,
            limit: MAX_DECOMPRESSED_BYTES,
        })?;
    Ok(Candidate {
        files,
        source_url: url.to_owned(),
        validators,
        compressed_sha256,
        raw_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        RemoteStatus, Transport, check_info, compare_validators, copy_hashed, is_candidate_name,
        source_url, transport,
    };
    use crate::error::Code;
    use crate::meta::Validators;
    use geoblock_core::time::UtcSecond;

    #[test]
    fn only_https_or_loopback_http_is_admitted() {
        for url in [
            "https://download.db-ip.com/free/x.mmdb.gz",
            "HTTPS://example.invalid/x",
        ] {
            assert_eq!(transport(url).ok(), Some(Transport::Https), "{url}");
        }
        for url in [
            "http://127.0.0.1:8080/x.mmdb.gz",
            "http://127.1.2.3/x",
            "http://[::1]:80/x",
        ] {
            assert_eq!(transport(url).ok(), Some(Transport::LoopbackHttp), "{url}");
        }
        for url in [
            "http://192.0.2.1/x.mmdb.gz",
            "http://localhost/x",
            "http://[2001:db8::1]/x",
            "ftp://127.0.0.1/x",
            "file:///tmp/x.mmdb.gz",
            "/tmp/x.mmdb.gz",
            "",
        ] {
            let error = transport(url).expect_err(url);
            assert_eq!(error.code(), Code::FetchUrlRefused, "{url}");
        }
    }

    #[test]
    fn copies_are_capped_without_writing_past_the_limit() {
        let path = std::env::temp_dir().join(format!("geoblock-fetch-cap-{}", std::process::id()));
        std::fs::write(&path, b"").expect("create");
        let data = [7_u8; 11];
        assert!(copy_hashed(&data[..], &path, 10).expect("copy").is_none());
        assert!(std::fs::metadata(&path).expect("meta").len() <= 10);
        let digest = copy_hashed(&data[..], &path, 11)
            .expect("copy")
            .expect("within");
        assert_eq!(digest, geoblock_core::canon::sha256_hex(&data));
        std::fs::remove_file(&path).expect("remove");
    }

    #[test]
    fn candidate_names_are_the_reserved_ones() {
        assert!(is_candidate_name("candidate-abc_1234.mmdb"));
        assert!(is_candidate_name("candidate-abc_1234.mmdb.gz"));
        for name in [
            "candidate-ABCDEFGH.mmdb",
            "candidate-abc.mmdb",
            "dbip-country-lite.mmdb",
            "candidate-abc_1234.mmdb.gz.gz",
            "candidate-abc_1234.json",
        ] {
            assert!(!is_candidate_name(name), "{name}");
        }
    }

    fn map(entries: &[(&str, &str)]) -> Validators {
        let object: serde_json::Map<String, serde_json::Value> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).into()))
            .collect();
        serde_json::from_value(object.into()).expect("validators")
    }

    #[test]
    fn month_url_uses_utc() {
        // 2026-08-01T00:30:00Z (09:30 in Seoul, still July 31 in UTC-10).
        let now = UtcSecond::from_unix(1_785_544_200).expect("instant");
        assert_eq!(now.format_iso(), "2026-08-01T00:30:00Z");
        assert_eq!(
            source_url(now),
            "https://download.db-ip.com/free/dbip-country-lite-2026-08.mmdb.gz"
        );
    }

    #[test]
    fn validator_comparison_follows_the_oracle() {
        use RemoteStatus::{Changed, Unchanged};
        let cases = [
            (
                map(&[("etag", "\"a\"")]),
                map(&[("etag", "\"a\"")]),
                Unchanged,
            ),
            (
                map(&[("etag", "\"a\"")]),
                map(&[("etag", "\"b\"")]),
                Changed,
            ),
            (map(&[("etag", "\"a\"")]), map(&[]), Changed),
            (map(&[]), map(&[("etag", "\"a\"")]), Changed),
            // An etag on one side decides even when the other pair would match.
            (
                map(&[
                    ("etag", "\"a\""),
                    ("last-modified", "x"),
                    ("content-length", "1"),
                ]),
                map(&[("last-modified", "x"), ("content-length", "1")]),
                Changed,
            ),
            (
                map(&[("last-modified", "x"), ("content-length", "1")]),
                map(&[("last-modified", "x"), ("content-length", "1")]),
                Unchanged,
            ),
            (
                map(&[("last-modified", "x"), ("content-length", "1")]),
                map(&[("last-modified", "x"), ("content-length", "2")]),
                Changed,
            ),
            (
                map(&[("last-modified", "x")]),
                map(&[("last-modified", "x")]),
                Changed,
            ),
            (map(&[]), map(&[]), Changed),
        ];
        for (remote, active, expected) in cases {
            assert_eq!(
                compare_validators(&remote, &active),
                expected,
                "{remote:?} vs {active:?}"
            );
        }
    }

    #[test]
    fn check_info_is_compact_sorted_ascii_json() {
        let info = check_info(&map(&[
            ("last-modified", "Sun, 01 Nov 2026 07:41:36 GMT"),
            ("etag", "\"6ae6\u{e9}\""),
            ("content-length", "4205904"),
        ]))
        .expect("info");
        assert_eq!(
            info,
            "{\"content-length\":\"4205904\",\"etag\":\"\\\"6ae6\\u00e9\\\"\",\
             \"last-modified\":\"Sun, 01 Nov 2026 07:41:36 GMT\"}"
        );
    }
}
