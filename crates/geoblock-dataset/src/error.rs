//! Contract: the single error enum of `geoblock-dataset`.
//! Inputs: none (value type). Outputs: `DatasetError` values with an English `Display` message and
//! a `code()`: one `Code` per variant, whose `as_str` is lower snake case.
//! Invariants: `Code::ALL` lists every code; code texts never change once published because
//! `nft-geoblock schema` lists them.
//! Must not: wrap foreign error types other than `std::io::Error`, `CoreError` and `StateError`
//! (other libraries' errors are reduced to their message text).

use core::fmt;
use std::io;
use std::path::PathBuf;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::country::CountryCode;
use geoblock_core::error::CoreError;
use geoblock_state::StateError;
use serde::{Serialize, Serializer};

/// The request a fetch failure belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Head,
    Get,
}

impl HttpMethod {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Head => "HEAD",
            Self::Get => "GET",
        }
    }
}

/// Which bytes of a download exceeded their limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchedBytes {
    /// The compressed download.
    Download,
    /// The gunzipped database.
    Decompressed,
}

impl FetchedBytes {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Decompressed => "decompressed",
        }
    }
}

/// Every failure `geoblock-dataset` can report.
#[derive(Debug)]
pub enum DatasetError {
    /// No active dataset: the `dataset-current` pointer is absent.
    DatasetMissing,
    /// A bundle, dataset document or metadata file that does not validate.
    InvalidBundle(String),
    /// A dataset whose recomputed SHA-256 differs from the declared one.
    HashMismatch {
        /// Declared digest (envelope or directory name).
        declared: Sha256Hex,
        /// Digest recomputed over the canonical JSON of `countries`.
        computed: Sha256Hex,
    },
    /// Protected countries without at least one IPv4 and one IPv6 range.
    DatasetIncomplete(Vec<CountryCode>),
    /// A protected country has fewer IPv4 ranges than its `min_ipv4_ranges` limit
    /// (`GEOBLOCK_<CC>_MIN_IPV4_THRESHOLD`). The code keeps the name it got when `KR` was the
    /// only protected country.
    KrSanityThreshold {
        /// The protected country.
        country: CountryCode,
        /// Its observed IPv4 range count.
        observed: u64,
        /// Configured minimum.
        threshold: i64,
    },
    /// A protected country covers more IPv4 addresses than its `max_ipv4_addresses` limit
    /// (`GEOBLOCK_<CC>_MAX_IPV4_ADDRESSES`). The code keeps the name it got when `KR` was the
    /// only protected country.
    KrAddressCeiling {
        /// The protected country.
        country: CountryCode,
        /// Its distinct IPv4 addresses in the dataset.
        observed: u64,
        /// Configured maximum.
        ceiling: u64,
    },
    /// The publication journal is malformed or describes an unexpected state.
    JournalInvalid(String),
    /// Publication failed; `rolled_back` tells whether the prior state was proven restored.
    PublicationFailed {
        /// True when pointer, catalog and journal were proven back to the prior state.
        rolled_back: bool,
        /// What failed, followed by rollback diagnostics when `rolled_back` is false.
        detail: String,
    },
    /// The server answered with a non-2xx status.
    FetchHttpStatus {
        method: HttpMethod,
        /// Final HTTP status.
        status: u16,
    },
    /// Transport, decompression or local candidate failure while fetching.
    FetchFailed(String),
    /// The source URL is not `https://` (plain `http://` is allowed for loopback addresses only).
    FetchUrlRefused(String),
    /// The download or its decompressed content is larger than the fixed limit.
    FetchTooLarge {
        what: FetchedBytes,
        /// The limit in bytes.
        limit: u64,
    },
    /// The download response carried none of `ETag`, `Last-Modified`, `Content-Length`.
    FetchNoValidators,
    /// The MMDB file cannot be read or iterated like the oracle does.
    MmdbInvalid(String),
    /// The MMDB has more tree positions or networks with data than one conversion may walk.
    MmdbTooManyNetworks {
        /// The limit.
        limit: u64,
    },
    /// A file-system operation failed.
    Io {
        /// What was being done.
        context: String,
        /// The path involved.
        path: PathBuf,
        /// The underlying error.
        source: io::Error,
    },
    /// A domain value was rejected by `geoblock-core`.
    Core(CoreError),
    /// The policy store failed.
    State(StateError),
}

/// The stable machine-readable identity of a `DatasetError` (one per variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    DatasetMissing,
    InvalidBundle,
    HashMismatch,
    DatasetIncomplete,
    KrSanityThreshold,
    KrAddressCeiling,
    JournalInvalid,
    PublicationFailed,
    FetchHttpStatus,
    FetchFailed,
    FetchUrlRefused,
    FetchTooLarge,
    FetchNoValidators,
    MmdbInvalid,
    MmdbTooManyNetworks,
    Io,
    Core,
    State,
}

impl Code {
    /// Every code, in declaration order.
    pub const ALL: [Code; 18] = [
        Self::DatasetMissing,
        Self::InvalidBundle,
        Self::HashMismatch,
        Self::DatasetIncomplete,
        Self::KrSanityThreshold,
        Self::KrAddressCeiling,
        Self::JournalInvalid,
        Self::PublicationFailed,
        Self::FetchHttpStatus,
        Self::FetchFailed,
        Self::FetchUrlRefused,
        Self::FetchTooLarge,
        Self::FetchNoValidators,
        Self::MmdbInvalid,
        Self::MmdbTooManyNetworks,
        Self::Io,
        Self::Core,
        Self::State,
    ];

    /// Lower snake case text, listed by `nft-geoblock schema`; never changes once published.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DatasetMissing => "dataset_missing",
            Self::InvalidBundle => "dataset_bundle_invalid",
            Self::HashMismatch => "dataset_hash_mismatch",
            Self::DatasetIncomplete => "dataset_incomplete",
            Self::KrSanityThreshold => "dataset_kr_sanity",
            Self::KrAddressCeiling => "dataset_kr_ceiling",
            Self::JournalInvalid => "publication_journal_invalid",
            Self::PublicationFailed => "publication_failed",
            Self::FetchHttpStatus => "fetch_http_status",
            Self::FetchFailed => "fetch_failed",
            Self::FetchUrlRefused => "fetch_url_refused",
            Self::FetchTooLarge => "fetch_too_large",
            Self::FetchNoValidators => "fetch_no_validators",
            Self::MmdbInvalid => "mmdb_invalid",
            Self::MmdbTooManyNetworks => "mmdb_too_many_networks",
            Self::Io => "dataset_io",
            Self::Core => "dataset_value_invalid",
            Self::State => "dataset_state",
        }
    }
}

impl Serialize for Code {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl DatasetError {
    /// The machine-readable code of this variant.
    #[must_use]
    pub fn code(&self) -> Code {
        match self {
            Self::DatasetMissing => Code::DatasetMissing,
            Self::InvalidBundle(_) => Code::InvalidBundle,
            Self::HashMismatch { .. } => Code::HashMismatch,
            Self::DatasetIncomplete(_) => Code::DatasetIncomplete,
            Self::KrSanityThreshold { .. } => Code::KrSanityThreshold,
            Self::KrAddressCeiling { .. } => Code::KrAddressCeiling,
            Self::JournalInvalid(_) => Code::JournalInvalid,
            Self::PublicationFailed { .. } => Code::PublicationFailed,
            Self::FetchHttpStatus { .. } => Code::FetchHttpStatus,
            Self::FetchFailed(_) => Code::FetchFailed,
            Self::FetchUrlRefused(_) => Code::FetchUrlRefused,
            Self::FetchTooLarge { .. } => Code::FetchTooLarge,
            Self::FetchNoValidators => Code::FetchNoValidators,
            Self::MmdbInvalid(_) => Code::MmdbInvalid,
            Self::MmdbTooManyNetworks { .. } => Code::MmdbTooManyNetworks,
            Self::Io { .. } => Code::Io,
            Self::Core(_) => Code::Core,
            Self::State(_) => Code::State,
        }
    }

    pub(crate) fn io(context: &str, path: &std::path::Path, source: io::Error) -> Self {
        Self::Io {
            context: context.to_owned(),
            path: path.to_path_buf(),
            source,
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Self::InvalidBundle(message.into())
    }

    pub(crate) fn journal(message: impl Into<String>) -> Self {
        Self::JournalInvalid(message.into())
    }
}

impl fmt::Display for DatasetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DatasetMissing => {
                f.write_str("no active GeoIP dataset (dataset-current is absent)")
            }
            Self::InvalidBundle(message) => write!(f, "dataset bundle is invalid: {message}"),
            Self::HashMismatch { declared, computed } => write!(
                f,
                "GeoIP dataset checksum differs: declared {declared}, computed {computed}"
            ),
            Self::DatasetIncomplete(codes) => {
                f.write_str("dataset lacks dual-stack ranges for always-allowed countries: ")?;
                for (index, code) in codes.iter().enumerate() {
                    if index > 0 {
                        f.write_str(", ")?;
                    }
                    f.write_str(code.as_str())?;
                }
                Ok(())
            }
            Self::KrSanityThreshold {
                country,
                observed,
                threshold,
            } => write!(
                f,
                "MMDB sanity check failed: {country} has {observed} IPv4 ranges (expected >= \
                 {threshold})"
            ),
            Self::KrAddressCeiling {
                country,
                observed,
                ceiling,
            } => write!(
                f,
                "MMDB sanity check failed: {country} covers {observed} IPv4 addresses (expected \
                 <= {ceiling})"
            ),
            Self::JournalInvalid(message) => write!(f, "publication journal: {message}"),
            Self::PublicationFailed {
                rolled_back: true,
                detail,
            } => write!(f, "dataset publication rolled back: {detail}"),
            Self::PublicationFailed {
                rolled_back: false,
                detail,
            } => write!(
                f,
                "dataset publication failed and rollback was incomplete: {detail}"
            ),
            Self::FetchHttpStatus { method, status } => {
                write!(f, "remote {} returned HTTP {status}", method.as_str())
            }
            Self::FetchFailed(message) => write!(f, "dataset download failed: {message}"),
            Self::FetchUrlRefused(url) => write!(
                f,
                "refusing source URL {url:?}: only https:// (or http:// to a loopback address)"
            ),
            Self::FetchTooLarge { what, limit } => {
                write!(
                    f,
                    "dataset {} exceeds the limit of {limit} bytes",
                    what.as_str()
                )
            }
            Self::FetchNoValidators => f.write_str("download response omitted validators"),
            Self::MmdbInvalid(message) => write!(f, "MMDB parsing failed: {message}"),
            Self::MmdbTooManyNetworks { limit } => {
                write!(f, "MMDB parsing failed: more than {limit} networks")
            }
            Self::Io {
                context,
                path,
                source,
            } => write!(f, "{context} {}: {source}", path.display()),
            Self::Core(error) => write!(f, "{error}"),
            Self::State(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for DatasetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Core(error) => Some(error),
            Self::State(error) => Some(error),
            _ => None,
        }
    }
}

impl From<StateError> for DatasetError {
    fn from(error: StateError) -> Self {
        Self::State(error)
    }
}

impl From<CoreError> for DatasetError {
    fn from(error: CoreError) -> Self {
        Self::Core(error)
    }
}
