//! Contract: `runtime_state` reads and writes (oracle `set_runtime_state`/`get_runtime_state`).
//! Inputs: keys, serializable values, `now`.
//! Outputs: stored rows `(key, json.dumps(value, ensure_ascii=False, sort_keys=True),
//! now as %Y-%m-%dT%H:%M:%SZ)`; decoded values with the oracle's raw-text fallback.
//! Invariants: a multi-key write is one `BEGIN IMMEDIATE` transaction (all or nothing).
//! Must not: interpret values beyond decoding them into the caller's type.

use geoblock_core::time::UtcSecond;
use rusqlite::{OptionalExtension, TransactionBehavior};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use super::Store;
use crate::error::StateError;
use crate::runtime::{decode_value, encode_value};

fn invalid(key: &str, error: &serde_json::Error) -> StateError {
    StateError::InvalidRuntimeValue {
        key: key.to_owned(),
        message: error.to_string(),
    }
}

const UPSERT: &str = "INSERT INTO runtime_state(key,value,updated_at) VALUES (?,?,?) \
     ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at";

impl Store {
    /// The decoded value of `key` as a `T`, if present; a stored value that is not a `T` is
    /// `InvalidRuntimeValue`.
    pub fn runtime_get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StateError> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT value FROM runtime_state WHERE key=?",
                [key],
                |row| row.get(0),
            )
            .optional()?;
        text.as_deref()
            .map(|text| {
                serde_json::from_value(decode_value(text)).map_err(|error| invalid(key, &error))
            })
            .transpose()
    }

    /// Store one value.
    pub fn runtime_set<T: Serialize + ?Sized>(
        &mut self,
        key: &str,
        value: &T,
        now: UtcSecond,
    ) -> Result<(), StateError> {
        let value = serde_json::to_value(value).map_err(|error| invalid(key, &error))?;
        self.runtime_set_many(&[(key, &value)], now)
    }

    /// Store several values in one transaction, all with the same `updated_at`.
    pub fn runtime_set_many(
        &mut self,
        entries: &[(&str, &Value)],
        now: UtcSecond,
    ) -> Result<(), StateError> {
        let updated_at = now.format_iso();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        {
            let mut upsert = tx.prepare(UPSERT)?;
            for (key, value) in entries {
                upsert.execute((key, encode_value(value), &updated_at))?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}
