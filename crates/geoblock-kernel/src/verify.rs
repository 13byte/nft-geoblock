//! Contract: shallow and deep verification of the owned table against an expected state.
//! Inputs: `Programs`, the expected dataset/policy/layout, an optional recorded fingerprint and
//! optional recorded per-map element counts; for deep, the expected maps (name, family,
//! digest) chosen by the caller.
//! Outputs: `ShallowStatus` (never an error: an unreadable kernel is `Unknown`), `DeepStatus`.
//! Invariants: `Healthy` requires the table, a dataset marker and layout equal to expected,
//! both family policy markers equal to expected, no rescue marker, fingerprint equality when a
//! fingerprint is recorded, and, for every recorded count the kernel reports, an equal count
//! (a recorded map that is missing is drift). A rescue table is `Rescue` whatever else it
//! carries. Deep compares normalised (merged) maps, so equivalent kernel encodings compare
//! equal; an equal digest verifies a map even from an interrupted dump (a torn dump cannot
//! reproduce a SHA-256); an unequal digest from an interrupted dump is retried, at most
//! `DEEP_ATTEMPTS` dumps per map. A map whose elements are not a valid interval map
//! (`MapInvalid`: a catch-all element, a non-verdict value, inconsistent intervals) has no
//! digest and is a mismatch, like a missing map, retried like any mismatch when its dump was
//! interrupted; a reply that cannot be decoded at all (`OutputParse`: overrun, unexpected
//! message, truncated attributes) is an error, like any other failure to read the kernel.
//! Must not: write the kernel; take locks (the caller decides); treat a missing or invalid map
//! as healthy, or fail the whole deep check because one map holds invalid elements.

use std::collections::BTreeMap;
use std::time::Instant;

use geoblock_core::canon::Sha256Hex;
use geoblock_core::mapdigest::{self, MapDigest};
use geoblock_core::net::Family;
use geoblock_core::script::OWNED_TABLE_NAME;
use serde::Serialize;

use crate::error::KernelError;
use crate::netlink;
use crate::nft::{self, Markers};
use crate::programs::Programs;

/// Dumps per map at most, when dumps are interrupted and the digest differs.
pub const DEEP_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KernelState {
    Healthy,
    Drift,
    Unattached,
    Rescue,
    #[default]
    Unknown,
}

impl KernelState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Drift => "drift",
            Self::Unattached => "unattached",
            Self::Rescue => "rescue",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Expected {
    pub dataset_sha256: Sha256Hex,
    pub policy_hash: Sha256Hex,
    pub layout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShallowStatus {
    pub state: KernelState,
    pub detail: String,
    pub fingerprint: Option<Sha256Hex>,
    pub markers: Markers,
    /// Kernel-reported element counts of the recorded maps (only maps the kernel reports).
    pub counts: BTreeMap<String, u32>,
}

/// One map a deep check dumps and compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedMap {
    pub name: String,
    pub family: Family,
    pub digest: MapDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeepStatus {
    pub matches: bool,
    pub observed: BTreeMap<String, MapDigest>,
    pub mismatched: Vec<String>,
    pub interrupted_retries: u32,
    pub duration_ms: u64,
}

/// What the kernel says about one recorded map's element count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CountObservation {
    Count(u32),
    NotReported,
    Missing,
}

fn show(value: Option<&Sha256Hex>) -> &str {
    value.map_or("none", Sha256Hex::as_str)
}

/// Every way `markers` (and the fingerprint) differ from expectations; empty when equal.
pub(crate) fn differences(
    markers: &Markers,
    expected: &Expected,
    fingerprint: &Sha256Hex,
    recorded: Option<&Sha256Hex>,
) -> Vec<String> {
    let mut found = Vec::new();
    if markers.dataset_sha256.as_ref() != Some(&expected.dataset_sha256) {
        found.push(format!(
            "dataset marker {} != expected {}",
            show(markers.dataset_sha256.as_ref()),
            expected.dataset_sha256.as_str()
        ));
    }
    if markers.layout != Some(expected.layout) {
        let layout = markers
            .layout
            .map_or_else(|| "none".to_owned(), |layout| layout.to_string());
        found.push(format!(
            "layout marker {layout} != expected {}",
            expected.layout
        ));
    }
    for (family, marker) in [("4", &markers.policy_hash4), ("6", &markers.policy_hash6)] {
        if marker.as_ref() != Some(&expected.policy_hash) {
            found.push(format!(
                "policy marker family {family} {} != expected {}",
                show(marker.as_ref()),
                expected.policy_hash.as_str()
            ));
        }
    }
    if let Some(recorded) = recorded
        && recorded != fingerprint
    {
        found.push(format!(
            "fingerprint {} != recorded {}",
            fingerprint.as_str(),
            recorded.as_str()
        ));
    }
    found
}

/// Count drift details, by map name order (pure).
pub(crate) fn count_differences(
    recorded: &BTreeMap<String, u32>,
    observed: &BTreeMap<String, CountObservation>,
) -> Vec<String> {
    let mut found = Vec::new();
    for (name, want) in recorded {
        match observed.get(name) {
            Some(CountObservation::Missing) => found.push(format!("map {name} is missing")),
            Some(CountObservation::Count(count)) if count != want => {
                found.push(format!(
                    "map {name} holds {count} elements, recorded {want}"
                ));
            }
            _ => {}
        }
    }
    found
}

/// Classifies a listing result (pure part of `shallow`).
pub(crate) fn classify(
    listing: Result<Option<nft::OwnedListing>, KernelError>,
    expected: &Expected,
    recorded: Option<&Sha256Hex>,
) -> ShallowStatus {
    let empty = |state, detail| ShallowStatus {
        state,
        detail,
        fingerprint: None,
        markers: Markers::default(),
        counts: BTreeMap::new(),
    };
    let listing = match listing {
        Err(error) => return empty(KernelState::Unknown, error.to_string()),
        Ok(None) => {
            return empty(
                KernelState::Unattached,
                format!("table inet {OWNED_TABLE_NAME} is absent"),
            );
        }
        Ok(Some(listing)) => listing,
    };
    let markers = nft::markers(&listing.text);
    let (state, detail) = if markers.rescue {
        (KernelState::Rescue, "rescue table is active".to_owned())
    } else {
        let found = differences(&markers, expected, &listing.fingerprint, recorded);
        if found.is_empty() {
            (
                KernelState::Healthy,
                "table matches the expected dataset and policy".to_owned(),
            )
        } else {
            (KernelState::Drift, found.join("; "))
        }
    };
    ShallowStatus {
        state,
        detail,
        fingerprint: Some(listing.fingerprint),
        markers,
        counts: BTreeMap::new(),
    }
}

/// Folds observed counts into a classified status (pure part of `shallow`).
pub(crate) fn apply_counts(
    status: &mut ShallowStatus,
    recorded: &BTreeMap<String, u32>,
    observed: &BTreeMap<String, CountObservation>,
) {
    status.counts = observed
        .iter()
        .filter_map(|(name, observation)| match observation {
            CountObservation::Count(count) => Some((name.clone(), *count)),
            _ => None,
        })
        .collect();
    let found = count_differences(recorded, observed);
    if found.is_empty() {
        return;
    }
    let details = found.join("; ");
    if status.state == KernelState::Healthy {
        status.state = KernelState::Drift;
        status.detail = details;
    } else {
        status.detail = format!("{}; {details}", status.detail);
    }
}

fn observe_counts(names: &[&String]) -> Result<BTreeMap<String, CountObservation>, KernelError> {
    let mut observed = BTreeMap::new();
    for name in names {
        let observation = match netlink::set_count(OWNED_TABLE_NAME, name) {
            Ok(Some(count)) => CountObservation::Count(count),
            Ok(None) => CountObservation::NotReported,
            Err(KernelError::SetMissing { .. }) => CountObservation::Missing,
            Err(error) => return Err(error),
        };
        observed.insert((*name).clone(), observation);
    }
    Ok(observed)
}

/// Shallow verification: stateless listing, markers, optional fingerprint, optional per-map
/// element counts (`NFTA_SET_COUNT`, one netlink request per recorded map). Never fails.
#[must_use]
pub fn shallow(
    programs: &Programs,
    expected: &Expected,
    recorded_fingerprint: Option<&Sha256Hex>,
    recorded_counts: Option<&BTreeMap<String, u32>>,
) -> ShallowStatus {
    let mut status = classify(nft::list_owned(programs), expected, recorded_fingerprint);
    let Some(recorded) = recorded_counts else {
        return status;
    };
    if !matches!(status.state, KernelState::Healthy | KernelState::Drift) {
        return status;
    }
    let names: Vec<&String> = recorded.keys().collect();
    match observe_counts(&names) {
        Ok(observed) => apply_counts(&mut status, recorded, &observed),
        Err(error) => {
            status.state = KernelState::Unknown;
            status.detail = format!("element counts unreadable: {error}");
        }
    }
    status
}

/// One dump of a map: its normalised digest (`None` when the map is missing or its intervals
/// overlap) and whether the kernel flagged the dump as interrupted.
fn observe(map: &ExpectedMap) -> Result<(Option<MapDigest>, bool), KernelError> {
    let dumped = match map.family {
        Family::V4 => netlink::dump_verdict_map4(OWNED_TABLE_NAME, &map.name).map(|dump| {
            let digest = mapdigest::normalize4(dump.intervals)
                .ok()
                .map(|items| mapdigest::digest4(&items));
            (digest, dump.interrupted)
        }),
        Family::V6 => netlink::dump_verdict_map6(OWNED_TABLE_NAME, &map.name).map(|dump| {
            let digest = mapdigest::normalize6(dump.intervals)
                .ok()
                .map(|items| mapdigest::digest6(&items));
            (digest, dump.interrupted)
        }),
    };
    observation(dumped)
}

/// A missing map and a map whose elements are invalid (e.g. a catch-all element) both observe
/// no digest, so the map is a mismatch (an invalid map keeps its dump's interrupted flag); any
/// other failure, an undecodable reply included, means the kernel cannot be read (pure).
pub(crate) fn observation(
    dumped: Result<(Option<MapDigest>, bool), KernelError>,
) -> Result<(Option<MapDigest>, bool), KernelError> {
    match dumped {
        Ok(observation) => Ok(observation),
        Err(KernelError::SetMissing { .. }) => Ok((None, false)),
        Err(KernelError::MapInvalid { interrupted, .. }) => Ok((None, interrupted)),
        Err(error) => Err(error),
    }
}

/// What to do after one dump (pure).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    Verified,
    Retry,
    Mismatch,
}

pub(crate) fn decide(
    expected: &MapDigest,
    observed: Option<&MapDigest>,
    interrupted: bool,
    attempt: u32,
) -> Step {
    if observed == Some(expected) {
        Step::Verified
    } else if interrupted && attempt < DEEP_ATTEMPTS {
        Step::Retry
    } else {
        Step::Mismatch
    }
}

/// Deep verification: dumps exactly the given maps over netlink and compares digests.
/// A missing map, or one whose elements are not a valid interval map, is a mismatch, not an
/// error.
///
/// # Errors
/// `Netlink`, `OutputParse` (or `Io`) when the kernel cannot be read.
pub fn deep(expected: &[ExpectedMap]) -> Result<DeepStatus, KernelError> {
    let started = Instant::now();
    let mut observed = BTreeMap::new();
    let mut mismatched = Vec::new();
    let mut interrupted_retries = 0_u32;
    for map in expected {
        let mut attempt = 1;
        loop {
            let (digest, interrupted) = observe(map)?;
            match decide(&map.digest, digest.as_ref(), interrupted, attempt) {
                Step::Verified => {}
                Step::Retry => {
                    attempt += 1;
                    interrupted_retries = interrupted_retries.saturating_add(1);
                    continue;
                }
                Step::Mismatch => mismatched.push(map.name.clone()),
            }
            if let Some(digest) = digest {
                observed.insert(map.name.clone(), digest);
            }
            break;
        }
    }
    mismatched.sort();
    mismatched.dedup();
    Ok(DeepStatus {
        matches: mismatched.is_empty(),
        observed,
        mismatched,
        interrupted_retries,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Code;
    use crate::nft::OwnedListing;

    fn sha(fill: char) -> Sha256Hex {
        Sha256Hex::parse(&fill.to_string().repeat(64)).unwrap()
    }

    fn expected() -> Expected {
        Expected {
            dataset_sha256: sha('a'),
            policy_hash: sha('b'),
            layout: 1,
        }
    }

    fn listing(dataset: char, policy4: char, policy6: char, layout: u32) -> OwnedListing {
        let text = format!(
            "\t\tct state established,related accept comment \"nft-geoblock:dataset={} layout={layout}\"\n\t\tcounter accept comment \"nft-geoblock:policy={} family=4\"\n\t\tcounter drop comment \"nft-geoblock:policy={} family=6\"\n",
            sha(dataset).as_str(),
            sha(policy4).as_str(),
            sha(policy6).as_str()
        );
        OwnedListing {
            text,
            fingerprint: sha('f'),
        }
    }

    #[test]
    fn healthy_requires_every_marker() {
        let status = classify(Ok(Some(listing('a', 'b', 'b', 1))), &expected(), None);
        assert_eq!(status.state, KernelState::Healthy, "{}", status.detail);
        assert_eq!(status.fingerprint, Some(sha('f')));
        for (bad, field) in [
            (listing('c', 'b', 'b', 1), "dataset"),
            (listing('a', 'c', 'b', 1), "family 4"),
            (listing('a', 'b', 'c', 1), "family 6"),
            (listing('a', 'b', 'b', 2), "layout"),
        ] {
            let status = classify(Ok(Some(bad)), &expected(), None);
            assert_eq!(status.state, KernelState::Drift);
            assert!(status.detail.contains(field), "{}", status.detail);
        }
    }

    #[test]
    fn missing_markers_are_drift() {
        let empty = OwnedListing {
            text: "table inet geoblock {\n}\n".into(),
            fingerprint: sha('f'),
        };
        let status = classify(Ok(Some(empty)), &expected(), None);
        assert_eq!(status.state, KernelState::Drift);
        assert!(status.detail.contains("dataset marker none"));
    }

    #[test]
    fn recorded_fingerprint_must_match() {
        let ok = classify(
            Ok(Some(listing('a', 'b', 'b', 1))),
            &expected(),
            Some(&sha('f')),
        );
        assert_eq!(ok.state, KernelState::Healthy);
        let drift = classify(
            Ok(Some(listing('a', 'b', 'b', 1))),
            &expected(),
            Some(&sha('e')),
        );
        assert_eq!(drift.state, KernelState::Drift);
        assert!(drift.detail.contains("fingerprint"));
    }

    #[test]
    fn absent_unknown_and_rescue() {
        assert_eq!(
            classify(Ok(None), &expected(), None).state,
            KernelState::Unattached
        );
        let unknown = classify(
            Err(KernelError::ProgramMissing {
                program: "nft".into(),
            }),
            &expected(),
            None,
        );
        assert_eq!(unknown.state, KernelState::Unknown);
        assert!(unknown.detail.contains("nft"));
        let mut rescue = listing('a', 'b', 'b', 1);
        rescue
            .text
            .push_str("\t\tcounter drop comment \"nft-geoblock:rescue\"\n");
        assert_eq!(
            classify(Ok(Some(rescue)), &expected(), None).state,
            KernelState::Rescue
        );
    }

    #[test]
    fn counts_turn_healthy_into_drift_naming_the_map() {
        let recorded = BTreeMap::from([
            ("always4".to_owned(), 3),
            ("src4".to_owned(), 100),
            ("src6".to_owned(), 50),
            ("always6".to_owned(), 2),
        ]);
        let observed = BTreeMap::from([
            ("always4".to_owned(), CountObservation::Count(3)),
            ("src4".to_owned(), CountObservation::Count(99)),
            ("src6".to_owned(), CountObservation::Missing),
            ("always6".to_owned(), CountObservation::NotReported),
        ]);
        let mut status = classify(Ok(Some(listing('a', 'b', 'b', 1))), &expected(), None);
        apply_counts(&mut status, &recorded, &observed);
        assert_eq!(status.state, KernelState::Drift);
        assert_eq!(
            status.detail,
            "map src4 holds 99 elements, recorded 100; map src6 is missing"
        );
        assert_eq!(
            status.counts,
            BTreeMap::from([("always4".to_owned(), 3), ("src4".to_owned(), 99)])
        );

        let equal = BTreeMap::from([("src4".to_owned(), CountObservation::Count(100))]);
        let mut healthy = classify(Ok(Some(listing('a', 'b', 'b', 1))), &expected(), None);
        apply_counts(
            &mut healthy,
            &BTreeMap::from([("src4".to_owned(), 100)]),
            &equal,
        );
        assert_eq!(healthy.state, KernelState::Healthy);
    }

    #[test]
    fn deep_decisions() {
        let want = MapDigest {
            count: 1,
            sha256: sha('a'),
        };
        let other = MapDigest {
            count: 1,
            sha256: sha('b'),
        };
        // Equal digest verifies even from an interrupted dump.
        assert_eq!(decide(&want, Some(&want), true, 1), Step::Verified);
        assert_eq!(decide(&want, Some(&want), false, 3), Step::Verified);
        // Unequal and interrupted: retry until the attempt budget is spent.
        assert_eq!(decide(&want, Some(&other), true, 1), Step::Retry);
        assert_eq!(
            decide(&want, Some(&other), true, DEEP_ATTEMPTS - 1),
            Step::Retry
        );
        assert_eq!(
            decide(&want, Some(&other), true, DEEP_ATTEMPTS),
            Step::Mismatch
        );
        // Unequal and complete, or missing: mismatch at once.
        assert_eq!(decide(&want, Some(&other), false, 1), Step::Mismatch);
        assert_eq!(decide(&want, None, false, 1), Step::Mismatch);
        assert_eq!(decide(&want, None, true, 1), Step::Retry);
    }

    #[test]
    fn invalid_or_missing_map_is_a_mismatch_and_an_undecodable_reply_an_error() {
        let want = MapDigest {
            count: 1,
            sha256: sha('a'),
        };
        let invalid = |interrupted| {
            observation(Err(KernelError::MapInvalid {
                set: "src4".into(),
                detail: "catch-all element in an interval map".into(),
                interrupted,
            }))
            .unwrap()
        };
        let complete = invalid(false);
        assert_eq!(complete, (None, false));
        assert_eq!(
            decide(&want, complete.0.as_ref(), complete.1, 1),
            Step::Mismatch
        );
        let torn = invalid(true);
        assert_eq!(torn, (None, true));
        assert_eq!(decide(&want, torn.0.as_ref(), torn.1, 1), Step::Retry);
        let undecodable = observation(Err(KernelError::parse("netlink reply", "netlink overrun")));
        assert_eq!(undecodable.unwrap_err().code(), Code::OutputParse);
        let missing = observation(Err(KernelError::SetMissing {
            table: "geoblock".into(),
            set: "src4".into(),
        }));
        assert_eq!(missing.unwrap(), (None, false));
        let unreadable = observation(Err(KernelError::Netlink {
            errno: 105,
            context: "dump".into(),
        }));
        assert_eq!(unreadable.unwrap_err().code(), Code::Netlink);
    }
}
