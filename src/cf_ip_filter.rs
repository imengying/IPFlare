use crate::pp::PP;
use crate::provider::IpType;
use reqwest::Client;
use std::net::IpAddr;
use std::time::{Duration, Instant};

const CF_IPV4_URL: &str = "https://www.cloudflare.com/ips-v4";
const CF_IPV6_URL: &str = "https://www.cloudflare.com/ips-v6";

/// A CIDR range parsed from "address/prefix" notation.
struct CidrRange {
    addr: IpAddr,
    prefix_len: u8,
}

impl CidrRange {
    fn parse(s: &str) -> Option<Self> {
        let (addr_str, prefix_str) = s.split_once('/')?;
        let addr: IpAddr = addr_str.parse().ok()?;
        let prefix_len: u8 = prefix_str.parse().ok()?;
        match addr {
            IpAddr::V4(_) if prefix_len > 32 => None,
            IpAddr::V6(_) if prefix_len > 128 => None,
            _ => Some(Self { addr, prefix_len }),
        }
    }

    fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let net_bits = u32::from(net);
                let ip_bits = u32::from(*ip);
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u32 << (32 - self.prefix_len);
                (net_bits & mask) == (ip_bits & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let net_bits = u128::from(net);
                let ip_bits = u128::from(*ip);
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = !0u128 << (128 - self.prefix_len);
                (net_bits & mask) == (ip_bits & mask)
            }
            _ => false,
        }
    }
}

pub struct CloudflareIpFilter {
    ranges: Vec<CidrRange>,
}

impl CloudflareIpFilter {
    /// Fetch Cloudflare IP ranges for one address family from `url`.
    async fn fetch_url(
        client: &Client,
        url: &str,
        ip_type: IpType,
        timeout: Duration,
        ppfmt: &PP,
    ) -> Option<Self> {
        let resp = match client.get(url).timeout(timeout).send().await {
            Ok(resp) => resp,
            Err(e) => {
                ppfmt.warningf(&format!(
                    "Failed to fetch Cloudflare {} IP ranges from {url}: {e}",
                    ip_type.describe()
                ));
                return None;
            }
        };

        if !resp.status().is_success() {
            ppfmt.warningf(&format!(
                "Failed to fetch Cloudflare {} IP ranges from {url}: HTTP {}",
                ip_type.describe(),
                resp.status()
            ));
            return None;
        }

        let body = match resp.text().await {
            Ok(body) => body,
            Err(e) => {
                ppfmt.warningf(&format!(
                    "Failed to read Cloudflare {} IP ranges from {url}: {e}",
                    ip_type.describe()
                ));
                return None;
            }
        };

        let mut ranges = Vec::new();
        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match CidrRange::parse(line) {
                Some(range) => ranges.push(range),
                None => {
                    ppfmt.warningf(&format!("Failed to parse Cloudflare IP range '{line}'"));
                }
            }
        }

        if ranges.is_empty() {
            ppfmt.warningf(&format!(
                "No Cloudflare {} IP ranges loaded from {url}",
                ip_type.describe()
            ));
            return None;
        }

        ppfmt.infof(&format!(
            "Loaded {} Cloudflare {} IP ranges for filtering",
            ranges.len(),
            ip_type.describe()
        ));

        Some(Self { ranges })
    }

    /// Parse ranges from raw text lines (for testing).
    #[cfg(test)]
    pub fn from_lines(lines: &str) -> Option<Self> {
        let ranges: Vec<CidrRange> = lines
            .lines()
            .filter_map(|l| {
                let l = l.trim();
                if l.is_empty() {
                    None
                } else {
                    CidrRange::parse(l)
                }
            })
            .collect();
        if ranges.is_empty() {
            None
        } else {
            Some(Self { ranges })
        }
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        self.ranges.iter().any(|net| net.contains(ip))
    }
}

const CF_RANGE_REFRESH: Duration = Duration::from_secs(24 * 60 * 60);

struct CachedFamilyFilter {
    ip_type: IpType,
    url: String,
    filter: Option<CloudflareIpFilter>,
    fetched_at: Option<Instant>,
}

impl CachedFamilyFilter {
    fn new(ip_type: IpType, url: impl Into<String>) -> Self {
        Self {
            ip_type,
            url: url.into(),
            filter: None,
            fetched_at: None,
        }
    }

    async fn refresh(&mut self, client: &Client, timeout: Duration, ppfmt: &PP) {
        let stale = match self.fetched_at {
            Some(t) => t.elapsed() >= CF_RANGE_REFRESH,
            None => true,
        };
        if !stale {
            return;
        }

        match CloudflareIpFilter::fetch_url(client, &self.url, self.ip_type, timeout, ppfmt).await {
            Some(new_filter) => {
                self.filter = Some(new_filter);
                self.fetched_at = Some(Instant::now());
            }
            None => {
                if self.filter.is_some() {
                    ppfmt.warningf(&format!(
                        "Failed to refresh Cloudflare {} IP ranges; using cached version",
                        self.ip_type.describe()
                    ));
                    // Keep using cached filter, but don't update fetched_at so we retry next cycle.
                }
            }
        }
    }
}

/// Per-family cached wrapper around [`CloudflareIpFilter`].
///
/// IPv4 and IPv6 ranges are fetched and cached independently so a transient
/// failure on one endpoint does not block updates for the other address family,
/// while still failing closed for the family whose ranges could not be loaded.
pub struct CachedCloudflareFilter {
    v4: CachedFamilyFilter,
    v6: CachedFamilyFilter,
}

impl CachedCloudflareFilter {
    pub fn new() -> Self {
        Self {
            v4: CachedFamilyFilter::new(IpType::V4, CF_IPV4_URL),
            v6: CachedFamilyFilter::new(IpType::V6, CF_IPV6_URL),
        }
    }

    #[cfg(test)]
    pub fn with_urls(v4_url: impl Into<String>, v6_url: impl Into<String>) -> Self {
        Self {
            v4: CachedFamilyFilter::new(IpType::V4, v4_url),
            v6: CachedFamilyFilter::new(IpType::V6, v6_url),
        }
    }

    /// Refresh cached ranges for the requested address families concurrently.
    pub async fn refresh_for(
        &mut self,
        need_v4: bool,
        need_v6: bool,
        client: &Client,
        timeout: Duration,
        ppfmt: &PP,
    ) {
        let v4_fut = async {
            if need_v4 {
                self.v4.refresh(client, timeout, ppfmt).await;
            }
        };
        let v6_fut = async {
            if need_v6 {
                self.v6.refresh(client, timeout, ppfmt).await;
            }
        };
        tokio::join!(v4_fut, v6_fut);
    }

    /// Return the currently cached filter for `ip_type`, if available.
    pub fn filter_for(&self, ip_type: IpType) -> Option<&CloudflareIpFilter> {
        match ip_type {
            IpType::V4 => self.v4.filter.as_ref(),
            IpType::V6 => self.v6.filter.as_ref(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const SAMPLE_RANGES: &str = "\
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
104.16.0.0/13
2400:cb00::/32
2606:4700::/32
";

    #[test]
    fn test_matches_only_cloudflare_addresses() {
        let filter = CloudflareIpFilter::from_lines(SAMPLE_RANGES).unwrap();

        assert!(filter.contains(&IpAddr::V4(Ipv4Addr::new(104, 16, 0, 1))));
        assert!(filter.contains(&IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))));

        assert!(!filter.contains(&IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));
        assert!(!filter.contains(&IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))));
    }

    #[test]
    fn test_empty_input() {
        assert!(CloudflareIpFilter::from_lines("").is_none());
        assert!(CloudflareIpFilter::from_lines("  \n  \n").is_none());
    }

    #[test]
    fn test_edge_of_range() {
        let filter = CloudflareIpFilter::from_lines("104.16.0.0/13").unwrap();
        assert!(filter.contains(&IpAddr::V4(Ipv4Addr::new(104, 16, 0, 0))));
        assert!(filter.contains(&IpAddr::V4(Ipv4Addr::new(104, 23, 255, 255))));
        assert!(!filter.contains(&IpAddr::V4(Ipv4Addr::new(104, 24, 0, 0))));
    }

    #[test]
    fn test_invalid_prefix_rejected() {
        assert!(CidrRange::parse("10.0.0.0/33").is_none());
        assert!(CidrRange::parse("::1/129").is_none());
        assert!(CidrRange::parse("not-an-ip/24").is_none());
    }

    #[test]
    fn test_v4_does_not_match_v6() {
        let filter = CloudflareIpFilter::from_lines("104.16.0.0/13").unwrap();
        let ip: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1));
        assert!(!filter.contains(&ip));
    }

    /// A failing IPv6 range endpoint must not block IPv4 range loading, and
    /// unrequested families must not trigger HTTP fetches at all.
    #[tokio::test]
    async fn test_cached_filter_isolates_v4_and_v6_fetches() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ips-v4"))
            .respond_with(ResponseTemplate::new(200).set_body_string("104.16.0.0/13\n"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ips-v6"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;

        let mut cache = CachedCloudflareFilter::with_urls(
            format!("{}/ips-v4", server.uri()),
            format!("{}/ips-v6", server.uri()),
        );
        let client = crate::test_client();
        let ppfmt = PP::new(true);

        cache
            .refresh_for(true, true, &client, Duration::from_secs(5), &ppfmt)
            .await;

        assert!(
            cache
                .filter_for(IpType::V4)
                .unwrap()
                .contains(&"104.16.0.1".parse().unwrap())
        );
        assert!(cache.filter_for(IpType::V6).is_none());
    }

    #[tokio::test]
    async fn test_cached_filter_skips_unrequested_family() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ips-v4"))
            .respond_with(ResponseTemplate::new(200).set_body_string("104.16.0.0/13\n"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/ips-v6"))
            .respond_with(ResponseTemplate::new(200).set_body_string("2606:4700::/32\n"))
            .expect(0)
            .mount(&server)
            .await;

        let mut cache = CachedCloudflareFilter::with_urls(
            format!("{}/ips-v4", server.uri()),
            format!("{}/ips-v6", server.uri()),
        );
        let client = crate::test_client();
        cache
            .refresh_for(true, false, &client, Duration::from_secs(5), &PP::new(true))
            .await;

        assert!(cache.filter_for(IpType::V4).is_some());
        assert!(cache.filter_for(IpType::V6).is_none());
    }

    const ALL_CF_RANGES: &str = "\
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
";

    fn v4_range_bounds(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> (Ipv4Addr, Ipv4Addr, Ipv4Addr) {
        let base = u32::from(Ipv4Addr::new(a, b, c, d));
        let size = 1u32 << (32 - prefix);
        let first = Ipv4Addr::from(base);
        let last = Ipv4Addr::from(base + size - 1);
        let outside = Ipv4Addr::from(base + size);
        (first, last, outside)
    }

    #[test]
    fn test_all_real_ipv4_ranges_match() {
        let ranges: &[(u8, u8, u8, u8, u8)] = &[
            (173, 245, 48, 0, 20),
            (103, 21, 244, 0, 22),
            (103, 22, 200, 0, 22),
            (103, 31, 4, 0, 22),
            (141, 101, 64, 0, 18),
            (108, 162, 192, 0, 18),
            (190, 93, 240, 0, 20),
            (188, 114, 96, 0, 20),
            (197, 234, 240, 0, 22),
            (198, 41, 128, 0, 17),
            (162, 158, 0, 0, 15),
            (104, 16, 0, 0, 13),
            (104, 24, 0, 0, 14),
            (172, 64, 0, 0, 13),
            (131, 0, 72, 0, 22),
        ];

        for &(a, b, c, d, prefix) in ranges {
            let cidr = format!("{a}.{b}.{c}.{d}/{prefix}");
            let filter = CloudflareIpFilter::from_lines(&cidr).unwrap();
            let (first, last, outside) = v4_range_bounds(a, b, c, d, prefix);
            assert!(
                filter.contains(&IpAddr::V4(first)),
                "First IP {first} should be in {cidr}"
            );
            assert!(
                filter.contains(&IpAddr::V4(last)),
                "Last IP {last} should be in {cidr}"
            );
            assert!(
                !filter.contains(&IpAddr::V4(outside)),
                "IP {outside} should NOT be in {cidr}"
            );
        }
    }

    #[test]
    fn test_all_real_ipv6_ranges_match() {
        let filter = CloudflareIpFilter::from_lines(ALL_CF_RANGES).unwrap();

        let ranges: &[(u16, u16, u8)] = &[
            (0x2400, 0xcb00, 32),
            (0x2606, 0x4700, 32),
            (0x2803, 0xf800, 32),
            (0x2405, 0xb500, 32),
            (0x2405, 0x8100, 32),
            (0x2a06, 0x98c0, 29),
            (0x2c0f, 0xf248, 32),
        ];

        for &(seg0, seg1, prefix) in ranges {
            let base = u128::from(Ipv6Addr::new(seg0, seg1, 0, 0, 0, 0, 0, 0));
            let size = 1u128 << (128 - prefix);

            let first = Ipv6Addr::from(base);
            let last = Ipv6Addr::from(base + size - 1);
            let outside = Ipv6Addr::from(base + size);

            assert!(
                filter.contains(&IpAddr::V6(first)),
                "First IP {first} should be in {seg0:x}:{seg1:x}::/{prefix}"
            );
            assert!(
                filter.contains(&IpAddr::V6(last)),
                "Last IP {last} should be in {seg0:x}:{seg1:x}::/{prefix}"
            );
            assert!(
                !filter.contains(&IpAddr::V6(outside)),
                "IP {outside} should NOT be in {seg0:x}:{seg1:x}::/{prefix}"
            );
        }
    }
}
