//! Contract: the constant networks every policy accepts (private and Cloudflare), in the
//! oracle's order and spelling (`settings.py`), plus the multicast destinations the accept-log
//! rule excludes.
//! Inputs: none. Outputs: the literal text lists and their parsed ranges.
//! Invariants: the text equals `settings.PRIVATE_NETWORKS_V4/V6` and
//! `settings.CLOUDFLARE_NETWORKS_V4/V6` byte for byte (it feeds the policy hash); every entry is
//! a strict CIDR network (tested), so parsing cannot drop an entry.
//! Must not: reorder or re-spell an entry.

use crate::net::{Range4, Range6, parse_cidr4, parse_cidr6};

pub const PRIVATE_NETWORKS_V4: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

pub const PRIVATE_NETWORKS_V6: &[&str] = &["fc00::/7", "fe80::/10"];

/// Official Cloudflare reverse-proxy ranges (cloudflare.com/ips-v4), oracle order.
pub const CLOUDFLARE_NETWORKS_V4: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
];

/// Official Cloudflare reverse-proxy ranges (cloudflare.com/ips-v6), oracle order.
pub const CLOUDFLARE_NETWORKS_V6: &[&str] = &[
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// IPv4 multicast destinations (excluded from accept logging).
pub const MULTICAST4: &str = "224.0.0.0/4";

/// IPv6 multicast destinations (excluded from accept logging).
pub const MULTICAST6: &str = "ff00::/8";

/// Private then Cloudflare IPv4 ranges, in oracle order.
#[must_use]
pub fn static_ranges4() -> Vec<Range4> {
    PRIVATE_NETWORKS_V4
        .iter()
        .chain(CLOUDFLARE_NETWORKS_V4)
        .filter_map(|text| parse_cidr4(text).ok())
        .collect()
}

/// Private then Cloudflare IPv6 ranges, in oracle order.
#[must_use]
pub fn static_ranges6() -> Vec<Range6> {
    PRIVATE_NETWORKS_V6
        .iter()
        .chain(CLOUDFLARE_NETWORKS_V6)
        .filter_map(|text| parse_cidr6(text).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{format_cidr4, format_cidr6};

    #[test]
    fn every_entry_parses_and_prints_back_identically() {
        let v4: Vec<&str> = PRIVATE_NETWORKS_V4
            .iter()
            .chain(CLOUDFLARE_NETWORKS_V4)
            .copied()
            .collect();
        let printed4: Vec<String> = static_ranges4()
            .into_iter()
            .filter_map(format_cidr4)
            .collect();
        assert_eq!(printed4, v4);
        let v6: Vec<&str> = PRIVATE_NETWORKS_V6
            .iter()
            .chain(CLOUDFLARE_NETWORKS_V6)
            .copied()
            .collect();
        let printed6: Vec<String> = static_ranges6()
            .into_iter()
            .filter_map(format_cidr6)
            .collect();
        assert_eq!(printed6, v6);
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
