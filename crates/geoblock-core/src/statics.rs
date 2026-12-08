//! Contract: the constant networks every policy accepts (the private networks), in the
//! oracle's order and spelling (`settings.py`), plus the multicast destinations the accept-log
//! rule excludes. The oracle also accepted Cloudflare's published ranges
//! (`settings.CLOUDFLARE_NETWORKS_V4/V6`); this tool does not: that was one deployment's
//! setting, and those sources follow the policy of their country like any other.
//! Inputs: none. Outputs: the literal text lists and their parsed ranges.
//! Invariants: the text equals `settings.PRIVATE_NETWORKS_V4/V6` byte for byte (it feeds the
//! policy hash); every entry is a strict CIDR network (tested), so parsing cannot drop an entry.
//! Must not: reorder or re-spell an entry; add a network that is not private; change a list
//! without a new `ccindex` magic (index files are keyed by the dataset only).

use crate::net::{Range4, Range6, parse_cidr4, parse_cidr6};

pub const PRIVATE_NETWORKS_V4: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

pub const PRIVATE_NETWORKS_V6: &[&str] = &["fc00::/7", "fe80::/10"];

/// IPv4 multicast destinations (excluded from accept logging).
pub const MULTICAST4: &str = "224.0.0.0/4";

/// IPv6 multicast destinations (excluded from accept logging).
pub const MULTICAST6: &str = "ff00::/8";

/// The private IPv4 ranges, in oracle order.
#[must_use]
pub fn static_ranges4() -> Vec<Range4> {
    PRIVATE_NETWORKS_V4
        .iter()
        .filter_map(|text| parse_cidr4(text).ok())
        .collect()
}

/// The private IPv6 ranges, in oracle order.
#[must_use]
pub fn static_ranges6() -> Vec<Range6> {
    PRIVATE_NETWORKS_V6
        .iter()
        .filter_map(|text| parse_cidr6(text).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{format_cidr4, format_cidr6};

    #[test]
    fn every_entry_parses_and_prints_back_identically() {
        let printed4: Vec<String> = static_ranges4()
            .into_iter()
            .filter_map(format_cidr4)
            .collect();
        assert_eq!(printed4, PRIVATE_NETWORKS_V4);
        let printed6: Vec<String> = static_ranges6()
            .into_iter()
            .filter_map(format_cidr6)
            .collect();
        assert_eq!(printed6, PRIVATE_NETWORKS_V6);
        assert_eq!(
            parse_cidr4(MULTICAST4)
                .ok()
                .and_then(format_cidr4)
                .as_deref(),
            Some(MULTICAST4)
        );
        assert_eq!(
            parse_cidr6(MULTICAST6)
                .ok()
                .and_then(format_cidr6)
                .as_deref(),
            Some(MULTICAST6)
        );
    }
}
