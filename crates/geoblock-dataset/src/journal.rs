//! Contract: the publication journal `dataset-publication.json` (oracle
//! `main._publication_journal_document`, `_write_publication_journal`,
//! `_clear_publication_journal` and `store._publication_journal`).
//! Inputs: `Settings::publication_journal`, a `Journal` value. Outputs: the exact oracle bytes
//! (canonical JSON + newline, mode 0600), or a validated `Journal`.
//! Invariants: the journal is written to `.<name>.<pid>`, fsynced, renamed over the journal and
//! the directory fsynced; reading refuses anything that is not a regular file with exactly the
//! eight oracle keys and their shapes (`prior_link`/`prior_bundle` both null or both set, sorted
//! unique `prior_catalog`).
//! Must not: follow a symlinked journal.

use std::fs;
use std::path::Path;

use geoblock_core::canon::{Sha256Hex, canonical_json};
use geoblock_core::country::CountryCode;
use geoblock_core::dataset::CatalogCounts;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::error::DatasetError;
use crate::fsutil::{
    create_dir_all, fsync_dir, hidden_sibling, parent_of, remove_file_if_present, rename,
    write_synced,
};

/// The journal document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Journal {
    pub(crate) prior_link: Option<String>,
    pub(crate) prior_bundle: Option<Sha256Hex>,
    pub(crate) prior_catalog: CatalogCounts,
    pub(crate) target_link: String,
    pub(crate) target_bundle: Sha256Hex,
    pub(crate) target_catalog_identity: Sha256Hex,
    pub(crate) target_created: bool,
}

/// The document as stored: exactly these eight keys.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalFile {
    schema: u64,
    #[serde(deserialize_with = "present")]
    prior_link: Option<String>,
    #[serde(deserialize_with = "present")]
    prior_bundle: Option<Sha256Hex>,
    prior_catalog: Vec<(CountryCode, u64, u64)>,
    target_link: String,
    target_bundle: Sha256Hex,
    target_catalog_identity: Sha256Hex,
    target_created: bool,
}

/// A nullable key that must be present (serde reads a missing `Option` as `None` otherwise).
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

impl Journal {
    /// The exact bytes the oracle writes.
    pub(crate) fn to_json_bytes(&self) -> Result<Vec<u8>, DatasetError> {
        let file = JournalFile {
            schema: 1,
            prior_link: self.prior_link.clone(),
            prior_bundle: self.prior_bundle.clone(),
            prior_catalog: self.prior_catalog.rows().collect(),
            target_link: self.target_link.clone(),
            target_bundle: self.target_bundle.clone(),
            target_catalog_identity: self.target_catalog_identity.clone(),
            target_created: self.target_created,
        };
        let value = serde_json::to_value(&file)
            .map_err(|error| DatasetError::journal(format!("publication journal: {error}")))?;
        let mut bytes = canonical_json(&value).into_bytes();
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// Validate a parsed document like `store._publication_journal`: the shapes, both prior
    /// keys null or both set, non-empty links, catalog codes strictly ascending.
    pub(crate) fn from_value(value: &Value) -> Result<Self, DatasetError> {
        let malformed = || DatasetError::journal("publication journal is malformed");
        let file = JournalFile::deserialize(value).map_err(|_| malformed())?;
        let ascending = file
            .prior_catalog
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0);
        if file.schema != 1
            || file.prior_link.is_none() != file.prior_bundle.is_none()
            || file.prior_link.as_deref() == Some("")
            || file.target_link.is_empty()
            || !ascending
        {
            return Err(malformed());
        }
        Ok(Self {
            prior_link: file.prior_link,
            prior_bundle: file.prior_bundle,
            prior_catalog: file.prior_catalog.into_iter().collect(),
            target_link: file.target_link,
            target_bundle: file.target_bundle,
            target_catalog_identity: file.target_catalog_identity,
            target_created: file.target_created,
        })
    }
}

/// Read and validate the journal; `None` when absent.
pub(crate) fn read(path: &Path) -> Result<Option<Journal>, DatasetError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(DatasetError::io("cannot stat", path, error)),
    };
    if !meta.file_type().is_file() {
        return Err(DatasetError::journal("publication journal is malformed"));
    }
    let bytes =
        fs::read(path).map_err(|_| DatasetError::journal("publication journal is malformed"))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|_| DatasetError::journal("publication journal is malformed"))?;
    Journal::from_value(&value).map(Some)
}

/// Oracle `_write_publication_journal`.
pub(crate) fn write(path: &Path, journal: &Journal) -> Result<(), DatasetError> {
    let parent = parent_of(path);
    create_dir_all(parent)?;
    let temporary = hidden_sibling(path, &format!(".{}", std::process::id()));
    remove_file_if_present(&temporary)?;
    write_synced(&temporary, &journal.to_json_bytes()?)?;
    rename(&temporary, path)?;
    fsync_dir(parent)
}

/// Oracle `_clear_publication_journal` (publisher: absent is fine) and the store variant
/// (`missing_ok == false`: the journal must exist).
pub(crate) fn clear(path: &Path, missing_ok: bool) -> Result<(), DatasetError> {
    if missing_ok {
        remove_file_if_present(path)?;
    } else {
        fs::remove_file(path).map_err(|error| DatasetError::io("cannot remove", path, error))?;
    }
    fsync_dir(parent_of(path))
}

#[cfg(test)]
mod tests {
    use super::Journal;
    use serde_json::{Value, json};

    fn base() -> Value {
        json!({
            "schema": 1,
            "prior_link": "datasets/".to_owned() + &"a".repeat(64),
            "prior_bundle": "a".repeat(64),
            "prior_catalog": [["KR", 1, 1], ["US", 2, 0]],
            "target_link": "datasets/".to_owned() + &"b".repeat(64),
            "target_bundle": "b".repeat(64),
            "target_catalog_identity": "c".repeat(64),
            "target_created": true,
        })
    }

    #[test]
    fn bytes_equal_the_oracle_journal_writer() {
        let vectors: Value =
            serde_json::from_str(include_str!("../tests/vectors/journals.json")).expect("json");
        let cases = vectors.as_array().expect("list");
        assert_eq!(cases.len(), 2);
        for case in cases {
            let journal = Journal::from_value(&case["document"]).expect("valid");
            let bytes = journal.to_json_bytes().expect("bytes");
            assert_eq!(
                String::from_utf8(bytes).expect("ascii"),
                case["bytes"],
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn round_trips_and_rejects_malformed_documents() {
        let journal = Journal::from_value(&base()).expect("valid");
        let bytes = journal.to_json_bytes().expect("bytes");
        let reparsed: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(Journal::from_value(&reparsed).expect("valid"), journal);
        assert!(bytes.starts_with(b"{\"prior_bundle\":\"aaaa"));
        assert!(bytes.ends_with(b"\"target_created\":true,\"target_link\":\"datasets/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"}\n"));

        let mutations: [(&str, Value); 10] = [
            ("schema", json!(true)),
            ("prior_link", json!(null)),
            ("prior_link", json!("")),
            ("prior_bundle", json!("x")),
            ("prior_catalog", json!([["US", 2, 0], ["KR", 1, 1]])),
            ("prior_catalog", json!([["KR", 1, 1], ["KR", 1, 1]])),
            ("prior_catalog", json!([["KR", false, 1]])),
            ("target_link", json!("")),
            ("target_bundle", json!("B".repeat(64))),
            ("target_created", json!(1)),
        ];
        for (key, value) in mutations {
            let mut document = base();
            document[key] = value.clone();
            assert!(Journal::from_value(&document).is_err(), "{key}={value}");
        }
        let mut extra = base();
        extra["unexpected"] = json!(1);
        assert!(Journal::from_value(&extra).is_err());
        assert!(Journal::from_value(&json!({})).is_err());
        let mut both_null = base();
        both_null["prior_link"] = json!(null);
        both_null["prior_bundle"] = json!(null);
        assert!(Journal::from_value(&both_null).is_ok());
    }
}
