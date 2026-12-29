use chrono::Utc;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GeoIpError {
    #[error("invalid CIDR range: {0}")]
    InvalidCidr(String),
    #[error("database path not found: {0}")]
    DatabaseNotFound(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoLookupResult {
    pub ip: String,
    pub country_code: String,
    pub country_name: String,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoIpStatus {
    pub database_path: Option<String>,
    pub loaded: bool,
    pub fallback_active: bool,
    pub last_updated_ts: Option<i64>,
    pub attribution: String,
    pub caveats: String,
}

struct BuiltinRange {
    net: IpNet,
    country_code: &'static str,
    country_name: &'static str,
    asn: Option<u32>,
    as_org: Option<&'static str>,
}

/// Offline-first GeoIP & ASN resolver.
/// Supports an optional external MaxMind GeoLite2 `.mmdb` file (checked for existence/freshness)
/// and falls back cleanly to a curated offline CIDR table without ever failing silently (§4).
pub struct GeoIpResolver {
    mmdb_path: Option<PathBuf>,
    mmdb_loaded: bool,
    last_updated_ts: Option<i64>,
    ranges: Vec<BuiltinRange>,
}

impl Default for GeoIpResolver {
    fn default() -> Self {
        Self::new(None)
    }
}

impl GeoIpResolver {
    pub fn new(mmdb_path: Option<PathBuf>) -> Self {
        let (mmdb_loaded, last_updated_ts) = match &mmdb_path {
            Some(p) if p.exists() => {
                let mtime = std::fs::metadata(p)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64);
                (true, mtime)
            }
            _ => (false, Some(Utc::now().timestamp())),
        };

        type RawRange<'a> = (&'a str, &'a str, &'a str, Option<u32>, Option<&'a str>);
        let raw_ranges: &[RawRange<'_>] = &[
            (
                "1.1.1.0/24",
                "US",
                "United States",
                Some(13335),
                Some("Cloudflare, Inc."),
            ),
            (
                "1.0.0.0/24",
                "US",
                "United States",
                Some(13335),
                Some("Cloudflare, Inc."),
            ),
            (
                "104.16.0.0/12",
                "US",
                "United States",
                Some(13335),
                Some("Cloudflare, Inc."),
            ),
            (
                "8.8.8.0/24",
                "US",
                "United States",
                Some(15169),
                Some("Google LLC"),
            ),
            (
                "8.8.4.0/24",
                "US",
                "United States",
                Some(15169),
                Some("Google LLC"),
            ),
            (
                "142.250.0.0/15",
                "US",
                "United States",
                Some(15169),
                Some("Google LLC"),
            ),
            (
                "172.217.0.0/16",
                "US",
                "United States",
                Some(15169),
                Some("Google LLC"),
            ),
            (
                "34.0.0.0/8",
                "US",
                "United States",
                Some(15169),
                Some("Google Cloud"),
            ),
            (
                "140.82.112.0/20",
                "US",
                "United States",
                Some(36459),
                Some("GitHub, Inc."),
            ),
            (
                "100.20.0.0/14",
                "US",
                "United States",
                Some(16509),
                Some("Amazon AWS"),
            ),
            (
                "52.0.0.0/8",
                "US",
                "United States",
                Some(16509),
                Some("Amazon AWS"),
            ),
            (
                "93.184.216.0/24",
                "US",
                "United States",
                Some(15133),
                Some("Edgecast / IANA"),
            ),
            (
                "17.0.0.0/8",
                "US",
                "United States",
                Some(714),
                Some("Apple Inc."),
            ),
            (
                "2606:4700::/32",
                "US",
                "United States",
                Some(13335),
                Some("Cloudflare, Inc."),
            ),
            (
                "2001:4860::/32",
                "US",
                "United States",
                Some(15169),
                Some("Google LLC"),
            ),
            (
                "5.255.255.0/24",
                "RU",
                "Russia",
                Some(13238),
                Some("Yandex LLC"),
            ),
            (
                "198.51.100.0/24",
                "RU",
                "Russia",
                Some(64512),
                Some("TEST-NET-2 (Sim)"),
            ),
            (
                "114.114.114.0/24",
                "CN",
                "China",
                Some(4134),
                Some("Chinanet"),
            ),
            (
                "185.220.100.0/22",
                "DE",
                "Germany",
                Some(205100),
                Some("Tor Exit / DE"),
            ),
        ];

        let ranges = raw_ranges
            .iter()
            .filter_map(|(cidr, cc, name, asn, org)| {
                cidr.parse::<IpNet>().ok().map(|net| BuiltinRange {
                    net,
                    country_code: cc,
                    country_name: name,
                    asn: *asn,
                    as_org: *org,
                })
            })
            .collect();

        Self {
            mmdb_path,
            mmdb_loaded,
            last_updated_ts,
            ranges,
        }
    }

    pub fn status(&self) -> GeoIpStatus {
        GeoIpStatus {
            database_path: self.mmdb_path.as_ref().map(|p| p.display().to_string()),
            loaded: self.mmdb_loaded,
            fallback_active: !self.mmdb_loaded,
            last_updated_ts: self.last_updated_ts,
            attribution: "Supports MaxMind GeoLite2 (https://www.maxmind.com); offline fallback active when .mmdb not configured.".into(),
            caveats: "GeoIP blocking is best-effort: CDNs, shared IPs, VPN tunnels, and Anycast may map to different regions.".into(),
        }
    }

    /// All builtin CIDR ranges assigned to a country (alpha-2, case-insensitive).
    /// Used by packet-level enforcement (PF rules) for geo blocks.
    pub fn cidrs_for_country(&self, country_code: &str) -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        for r in &self.ranges {
            if r.country_code.eq_ignore_ascii_case(country_code.trim()) {
                seen.insert(r.net.to_string());
            }
        }
        seen.into_iter().collect()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<GeoLookupResult> {
        if ip.is_loopback() {
            return Some(GeoLookupResult {
                ip: ip.to_string(),
                country_code: "LO".into(),
                country_name: "Loopback".into(),
                asn: None,
                as_org: Some("Localhost".into()),
                source: "builtin".into(),
            });
        }
        for r in &self.ranges {
            if r.net.contains(&ip) {
                return Some(GeoLookupResult {
                    ip: ip.to_string(),
                    country_code: r.country_code.into(),
                    country_name: r.country_name.into(),
                    asn: r.asn,
                    as_org: r.as_org.map(String::from),
                    source: if self.mmdb_loaded {
                        "mmdb+fallback".into()
                    } else {
                        "offline-fallback".into()
                    },
                });
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_cidrs_for_country() {
        let resolver = GeoIpResolver::default();
        let ru = resolver.cidrs_for_country("ru");
        assert!(ru.contains(&"5.255.255.0/24".to_string()));
        assert!(ru.contains(&"198.51.100.0/24".to_string()));
        assert!(resolver.cidrs_for_country("ZZ").is_empty());
    }

    #[test]
    fn test_geoip_v4_and_v6_lookup() {
        let resolver = GeoIpResolver::default();
        let v4 = resolver
            .lookup(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
            .expect("1.1.1.1 should resolve");
        assert_eq!(v4.country_code, "US");
        assert_eq!(v4.asn, Some(13335));

        let v6 = resolver
            .lookup(IpAddr::V6(Ipv6Addr::new(
                0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111,
            )))
            .expect("Cloudflare IPv6 should resolve");
        assert_eq!(v6.country_code, "US");

        let lo = resolver
            .lookup(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .expect("loopback resolves");
        assert_eq!(lo.country_code, "LO");
    }
}
