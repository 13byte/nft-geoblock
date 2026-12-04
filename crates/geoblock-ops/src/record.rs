//! Contract: every `runtime_state` write of `geoblock-ops`.
//! Inputs: an open `Store`, an `NftProof`, observation texts, `now`.
//! Outputs: Python-compatible keys (`firewall_status`, `firewall_detail`,
//! `active_policy_hash`, `expired_overrides`, `last_error`) and the new `nft_proof`, each set
//! written in ONE `runtime_set_many` transaction.
//! Invariants: `firewall_status` uses the oracle's vocabulary (`healthy|unattached|drift|
//! unknown`; `rescue` is stored as `drift`); a deep mismatch drops the proof together with the
//! drift record; the oracle's own keys (`deep_proof`,
//! `active_chains`, `active_sets`) are never written; an unreadable or malformed proof reads
//! as `None` (the next run then applies in full).
//! Must not: touch the kernel.

use geoblock_core::canon::Sha256Hex;
use geoblock_core::time::UtcSecond;
use geoblock_kernel::verify::KernelState;
use geoblock_state::runtime::{
    ACTIVE_POLICY_HASH, EXPIRED_OVERRIDES, FIREWALL_DETAIL, FIREWALL_STATUS, LAST_ERROR, NFT_PROOF,
    NftProof,
};
use geoblock_state::{StateError, Store};
use serde_json::Value;

use crate::error::OpsError;

/// The stored proof, if present and well formed.
pub(crate) fn read_proof(store: &Store) -> Option<NftProof> {
    store.runtime_get(NFT_PROOF).ok().flatten()
}

/// `firewall_status` spelling of a kernel state.
pub(crate) fn python_status(state: KernelState) -> &'static str {
    match state {
        KernelState::Healthy => "healthy",
        KernelState::Drift | KernelState::Rescue => "drift",
        KernelState::Unattached => "unattached",
        KernelState::Unknown => "unknown",
    }
}

/// A verified kernel: healthy status, cleared error, and the proof when it changed.
pub(crate) fn success(
    store: &mut Store,
    proof: Option<&NftProof>,
    detail: &str,
    policy_hash: &Sha256Hex,
    expired: u64,
    now: UtcSecond,
) -> Result<(), OpsError> {
    let status = Value::from("healthy");
    let detail = Value::from(detail);
    let hash = Value::from(policy_hash.as_str());
    let expired = Value::from(expired);
    let proof_value = proof
        .map(serde_json::to_value)
        .transpose()
        .map_err(|error| StateError::InvalidRuntimeValue {
            key: NFT_PROOF.to_owned(),
            message: error.to_string(),
        })?;
    let mut entries: Vec<(&str, &Value)> = vec![
        (FIREWALL_STATUS, &status),
        (FIREWALL_DETAIL, &detail),
        (ACTIVE_POLICY_HASH, &hash),
        (EXPIRED_OVERRIDES, &expired),
        (LAST_ERROR, &Value::Null),
    ];
    if let Some(value) = &proof_value {
        entries.push((NFT_PROOF, value));
    }
    store.runtime_set_many(&entries, now)?;
    Ok(())
}

/// A failed or degraded run: observed status, its detail and the error text.
pub(crate) fn failure(
    store: &mut Store,
    status: &str,
    detail: &str,
    error: &str,
    now: UtcSecond,
) -> Result<(), OpsError> {
    let status = Value::from(status);
    let detail = Value::from(detail);
    let error = Value::from(error);
    store.runtime_set_many(
        &[
            (FIREWALL_STATUS, &status),
            (FIREWALL_DETAIL, &detail),
            (LAST_ERROR, &error),
        ],
        now,
    )?;
    Ok(())
}

/// A deep mismatch: drift, its detail as `last_error`, and the proof dropped in the same
/// transaction, so no later run can trust the quick or shallow tier for a table found to
/// differ (the next run applies in full).
pub(crate) fn drift_without_proof(
    store: &mut Store,
    detail: &str,
    now: UtcSecond,
) -> Result<(), OpsError> {
    let status = Value::from("drift");
    let detail = Value::from(detail);
    store.runtime_set_many(
        &[
            (NFT_PROOF, &Value::Null),
            (FIREWALL_STATUS, &status),
            (FIREWALL_DETAIL, &detail),
            (LAST_ERROR, &detail),
        ],
        now,
    )?;
    Ok(())
}

/// Store only the proof (deep stamp, genid refresh without other changes).
pub(crate) fn proof_only(
    store: &mut Store,
    proof: &NftProof,
    now: UtcSecond,
) -> Result<(), OpsError> {
    store.runtime_set(NFT_PROOF, proof, now)?;
    Ok(())
}

/// `last_error` as text, if one is recorded.
pub(crate) fn last_error(store: &Store) -> Option<String> {
    match store.runtime_get(LAST_ERROR).ok().flatten() {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use geoblock_core::canon::Sha256Hex;
    use geoblock_core::time::UtcSecond;
    use geoblock_state::Store;
    use geoblock_state::runtime::{FIREWALL_STATUS, NftProof};

    use super::{drift_without_proof, last_error, read_proof, success};

    fn sha(c: char) -> Sha256Hex {
        Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
    }

    #[test]
    fn a_deep_mismatch_record_drops_the_proof() {
        let dir = std::env::temp_dir().join(format!("geoblock-ops-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.db");
        Store::create_or_migrate(&path, false).unwrap();
        let mut store = Store::open_at(&path).unwrap();
        let now = UtcSecond::from_unix(1_800_000_000).unwrap();
        let proof = NftProof {
            at: 1.0,
            genid: 7,
            boot_id: "b".to_owned(),
            netns_inode: 99,
            dataset_sha256: sha('d'),
            policy_hash: sha('a'),
            fingerprint: sha('f'),
            elements: BTreeMap::new(),
            kernel_counts: BTreeMap::new(),
            deep_at: Some(1.0),
            layout: 1,
            overlap_free: true,
            accept_log_rate: Some("1/min".to_owned()),
            protected: None,
        };
        success(&mut store, Some(&proof), "ok", &sha('a'), 0, now).unwrap();
        assert_eq!(read_proof(&store), Some(proof));
        drift_without_proof(&mut store, "deep check: map elements differ: src4", now).unwrap();
        assert_eq!(read_proof(&store), None);
        assert_eq!(
            store.runtime_get(FIREWALL_STATUS).unwrap(),
            Some(serde_json::json!("drift"))
        );
        assert_eq!(
            last_error(&store).as_deref(),
            Some("deep check: map elements differ: src4")
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
