use crate::pp::{PP, truncate_for_log};
use reqwest::Client;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IpType {
    V4,
    V6,
}

impl IpType {
    pub fn describe(&self) -> &str {
        match self {
            IpType::V4 => "IPv4",
            IpType::V6 => "IPv6",
        }
    }

    pub fn record_type(&self) -> &str {
        match self {
            IpType::V4 => "A",
            IpType::V6 => "AAAA",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProviderType {
    CloudflareTrace,
    CloudflareDOH,
    Ipify,
    Local,
    LocalIface { interface: String },
    StableLocalIface { interface: String },
    CustomURL { url: String },
    Literal { ips: Vec<IpAddr> },
    None,
}

/// Reusable family-pinned HTTP clients for network-based IP providers.
///
/// Built once at startup instead of per cycle so TLS configuration and
/// connection pools are not recreated on every poll.
pub struct ProviderClients {
    v4: Option<Client>,
    v6: Option<Client>,
}

impl ProviderClients {
    pub fn for_providers(
        providers: &BTreeMap<IpType, ProviderType>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let build_for = |ip_type| -> Result<Option<Client>, String> {
            if providers
                .get(&ip_type)
                .is_some_and(ProviderType::is_network)
            {
                build_split_client(ip_type, timeout).map(Some)
            } else {
                Ok(None)
            }
        };
        Ok(Self {
            v4: build_for(IpType::V4)?,
            v6: build_for(IpType::V6)?,
        })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        crate::init_crypto();
        let timeout = Duration::from_secs(5);
        Self {
            v4: Some(build_split_client(IpType::V4, timeout).expect("Failed to build V4 client")),
            v6: Some(build_split_client(IpType::V6, timeout).expect("Failed to build V6 client")),
        }
    }

    pub fn get(&self, ip_type: IpType) -> Option<&Client> {
        match ip_type {
            IpType::V4 => self.v4.as_ref(),
            IpType::V6 => self.v6.as_ref(),
        }
    }
}

impl ProviderType {
    pub fn name(&self) -> &str {
        match self {
            ProviderType::CloudflareTrace => "cloudflare.trace",
            ProviderType::CloudflareDOH => "cloudflare.doh",
            ProviderType::Ipify => "ipify",
            ProviderType::Local => "local",
            ProviderType::LocalIface { .. } => "local.iface",
            ProviderType::StableLocalIface { .. } => "local.iface.stable",
            ProviderType::CustomURL { .. } => "url:",
            ProviderType::Literal { .. } => "literal:",
            ProviderType::None => "none",
        }
    }

    pub fn is_network(&self) -> bool {
        matches!(
            self,
            ProviderType::CloudflareTrace
                | ProviderType::CloudflareDOH
                | ProviderType::Ipify
                | ProviderType::CustomURL { .. }
        )
    }

    /// Parse a provider string like "cloudflare.trace", "url:https://...", "literal:1.2.3.4"
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty() || input == "none" {
            return Ok(ProviderType::None);
        }
        if input == "cloudflare.trace" {
            return Ok(ProviderType::CloudflareTrace);
        }
        if input == "cloudflare.doh" {
            return Ok(ProviderType::CloudflareDOH);
        }
        if input == "ipify" {
            return Ok(ProviderType::Ipify);
        }
        if input == "local" {
            return Ok(ProviderType::Local);
        }
        if let Some(iface) = input.strip_prefix("local.iface.stable:") {
            let iface = iface.trim();
            if iface.is_empty() {
                return Err("local.iface.stable requires an interface name".to_string());
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err("local.iface.stable is only supported on Linux".to_string());
            }
            #[cfg(target_os = "linux")]
            return Ok(ProviderType::StableLocalIface {
                interface: iface.to_string(),
            });
        }
        if let Some(iface) = input.strip_prefix("local.iface:") {
            let iface = iface.trim();
            if iface.is_empty() {
                return Err("local.iface requires an interface name".to_string());
            }
            return Ok(ProviderType::LocalIface {
                interface: iface.to_string(),
            });
        }
        if let Some(url) = input.strip_prefix("url:") {
            let url = url.trim();
            match reqwest::Url::parse(url) {
                Ok(parsed) => {
                    if parsed.scheme() != "http" && parsed.scheme() != "https" {
                        return Err(format!("Custom URL must use http or https: {url}"));
                    }
                    Ok(ProviderType::CustomURL {
                        url: url.to_string(),
                    })
                }
                Err(e) => Err(format!("Invalid custom URL '{url}': {e}")),
            }
        } else if let Some(ips_str) = input.strip_prefix("literal:") {
            let ips: Result<Vec<IpAddr>, _> = ips_str
                .split([',', ' '])
                .filter(|s| !s.is_empty())
                .map(|s| s.trim().parse::<IpAddr>())
                .collect();
            match ips {
                Ok(ips) if ips.is_empty() => {
                    Err("literal provider requires at least one IP address".to_string())
                }
                Ok(ips) => Ok(ProviderType::Literal { ips }),
                Err(e) => Err(format!("Invalid IP in literal provider: {e}")),
            }
        } else {
            Err(format!("Unknown provider: {input}"))
        }
    }

    /// Detect IPs using this provider, distinguishing a transient or system
    /// error from a definitive "this host has no address of this family".
    ///
    /// Network-based providers (trace, DoH, ipify, custom URL) return `Failed`
    /// on any error so callers preserve existing DNS records. Local sources
    /// distinguish OS/IO errors (`Failed`) from a clean enumeration that finds
    /// no global address (`NoIp`), so `delete_on_failure` only runs on a true
    /// absence.
    pub async fn detect(
        &self,
        ip_type: IpType,
        timeout: Duration,
        clients: &ProviderClients,
        ppfmt: &PP,
    ) -> DetectionOutcome {
        if self.is_network() {
            let Some(client) = clients.get(ip_type) else {
                ppfmt.warningf(&format!(
                    "Missing {}-only HTTP client for {}",
                    ip_type.describe(),
                    self.name()
                ));
                return DetectionOutcome::Failed;
            };
            return match self {
                ProviderType::CloudflareTrace => {
                    detect_cloudflare_trace(client, ip_type, timeout, ppfmt).await
                }
                ProviderType::CloudflareDOH => {
                    detect_cloudflare_doh(client, ip_type, timeout, ppfmt).await
                }
                ProviderType::Ipify => detect_ipify(client, ip_type, timeout, ppfmt).await,
                ProviderType::CustomURL { url } => {
                    detect_plain_text_ip(client, url, "custom URL", ip_type, timeout, ppfmt).await
                }
                _ => unreachable!(),
            };
        }

        match self {
            ProviderType::Local => detect_local(ip_type, ppfmt),
            ProviderType::LocalIface { interface } => detect_local_iface(interface, ip_type, ppfmt),
            ProviderType::StableLocalIface { interface } => {
                detect_stable_local_iface(interface, ip_type, ppfmt)
            }
            ProviderType::Literal { ips } => {
                let filtered = filter_ips_by_type(ips, ip_type);
                if filtered.is_empty() {
                    DetectionOutcome::NoIp
                } else {
                    DetectionOutcome::Ips(filtered)
                }
            }
            ProviderType::None => DetectionOutcome::NoIp,
            _ => unreachable!(),
        }
    }
}

/// Result of a provider detection attempt (see [`ProviderType::detect`]).
#[derive(Debug, PartialEq, Eq)]
pub enum DetectionOutcome {
    /// One or more addresses of the requested family were detected.
    Ips(Vec<IpAddr>),
    /// The provider ran and definitively reports no address of this family.
    NoIp,
    /// Detection errored (network failure, bad response, OS/IO error); the real
    /// IP is unknown and existing DNS records must be preserved.
    Failed,
}

// --- Cloudflare Trace ---

/// Primary trace URL uses cloudflare.com (the CDN endpoint, not the DNS
/// resolver).  The `build_split_client` forces the correct address family by
/// filtering DNS results, so a dual-stack hostname is safe.
/// Using literal DNS-resolver IPs (1.0.0.1 / [2606:4700:4700::1001]) caused
/// TLS SNI mismatches and returned Cloudflare proxy IPs for some users.
const CF_TRACE_PRIMARY: &str = "https://cloudflare.com/cdn-cgi/trace";
/// Fallback uses api.cloudflare.com, which works when cloudflare.com is
/// intercepted (e.g. Cloudflare WARP/Zero Trust).
const CF_TRACE_FALLBACK: &str = "https://api.cloudflare.com/cdn-cgi/trace";

fn parse_trace_ip(body: &str) -> Option<&str> {
    body.lines()
        .find_map(|line| line.strip_prefix("ip="))
        .map(str::trim)
}

async fn fetch_trace_ip(
    client: &Client,
    url: &str,
    label: &str,
    ip_type: IpType,
    timeout: Duration,
    ppfmt: &PP,
) -> Option<IpAddr> {
    let resp = match client.get(url).timeout(timeout).send().await {
        Ok(resp) => resp,
        Err(error) => {
            ppfmt.warningf(&format!(
                "{} trace ({label}) request failed: {error}",
                ip_type.describe()
            ));
            return None;
        }
    };
    if !resp.status().is_success() {
        ppfmt.warningf(&format!(
            "{} trace ({label}) returned HTTP {}",
            ip_type.describe(),
            resp.status()
        ));
        return None;
    }
    let body = match resp.text().await {
        Ok(body) => body,
        Err(error) => {
            ppfmt.warningf(&format!(
                "Failed to read {} trace ({label}) response: {error}",
                ip_type.describe()
            ));
            return None;
        }
    };
    let Some(ip_str) = parse_trace_ip(&body) else {
        ppfmt.warningf(&format!(
            "{} trace ({label}) response missing ip= field",
            ip_type.describe()
        ));
        return None;
    };
    match ip_str.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) => {
            ppfmt.warningf(&format!(
                "{} trace ({label}) returned invalid IP '{}'",
                ip_type.describe(),
                truncate_for_log(ip_str, 64)
            ));
            None
        }
    }
}

/// A DNS resolver that filters lookup results to a single address family.
/// This is the Rust equivalent of favonia/cloudflare-ddns's "split dialer"
/// pattern: by removing addresses of the wrong family *before* the HTTP
/// client sees them, we guarantee it can only establish connections over the
/// desired protocol — no happy-eyeballs race, no fallback to the wrong family.
struct FilteredResolver {
    ip_type: IpType,
}

impl Resolve for FilteredResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let ip_type = self.ip_type;
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?
                .filter(|addr| match ip_type {
                    IpType::V4 => addr.is_ipv4(),
                    IpType::V6 => addr.is_ipv6(),
                })
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(std::io::Error::new(
                    ErrorKind::AddrNotAvailable,
                    format!("no {} addresses found", ip_type.describe()),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Build an HTTP client that only connects via the given IP family.
/// Uses a DNS-level filter to strip addresses of the wrong family from
/// resolution results, ensuring the client never attempts a connection
/// over the wrong protocol.
///
/// Every network-based provider needs this: an echo endpoint reports whichever
/// family the connection actually used, so a dual-stack hostname on a shared
/// client can answer an IPv6 query with an IPv4 address.
fn build_split_client(ip_type: IpType, timeout: Duration) -> Result<Client, String> {
    let client_builder = Client::builder()
        .dns_resolver(FilteredResolver { ip_type })
        .timeout(timeout);
    #[cfg(test)]
    let client_builder = client_builder.no_proxy();
    client_builder.build().map_err(|error| {
        format!(
            "Failed to build {}-only HTTP client: {error}",
            ip_type.describe()
        )
    })
}

async fn detect_cloudflare_trace(
    client: &Client,
    ip_type: IpType,
    timeout: Duration,
    ppfmt: &PP,
) -> DetectionOutcome {
    if let Some(ip) =
        fetch_trace_ip(client, CF_TRACE_PRIMARY, "primary", ip_type, timeout, ppfmt).await
        && validate_detected_ip(&ip, ip_type, ppfmt)
    {
        return DetectionOutcome::Ips(vec![ip]);
    }
    ppfmt.warningf(&format!(
        "{} not detected via primary, trying fallback",
        ip_type.describe()
    ));

    if let Some(ip) = fetch_trace_ip(
        client,
        CF_TRACE_FALLBACK,
        "fallback",
        ip_type,
        timeout,
        ppfmt,
    )
    .await
        && validate_detected_ip(&ip, ip_type, ppfmt)
    {
        return DetectionOutcome::Ips(vec![ip]);
    }
    ppfmt.warningf(&format!(
        "{} not detected via fallback. Verify your ISP or DNS provider isn't blocking Cloudflare's IPs.",
        ip_type.describe()
    ));

    DetectionOutcome::Failed
}

// --- Cloudflare DNS over HTTPS ---

async fn detect_cloudflare_doh(
    client: &Client,
    ip_type: IpType,
    timeout: Duration,
    ppfmt: &PP,
) -> DetectionOutcome {
    let query = build_dns_query(b"\x06whoami\x0Acloudflare\x00", 16, 3); // TXT=16, CH=3

    let resp = match client
        .post("https://cloudflare-dns.com/dns-query")
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(query)
        .timeout(timeout)
        .send()
        .await
    {
        Ok(resp) => resp,
        Err(error) => {
            ppfmt.warningf(&format!(
                "{} not detected via Cloudflare DoH: {error}",
                ip_type.describe()
            ));
            return DetectionOutcome::Failed;
        }
    };

    if !resp.status().is_success() {
        ppfmt.warningf(&format!(
            "{} Cloudflare DoH returned HTTP {}",
            ip_type.describe(),
            resp.status()
        ));
        return DetectionOutcome::Failed;
    }

    let body = match resp.bytes().await {
        Ok(body) => body,
        Err(error) => {
            ppfmt.warningf(&format!(
                "Failed to read {} Cloudflare DoH response: {error}",
                ip_type.describe()
            ));
            return DetectionOutcome::Failed;
        }
    };

    let Some(ip_str) = parse_dns_txt_response(&body) else {
        ppfmt.warningf(&format!(
            "{} Cloudflare DoH returned invalid DNS TXT response",
            ip_type.describe()
        ));
        return DetectionOutcome::Failed;
    };

    match ip_str.parse::<IpAddr>() {
        Ok(ip) if validate_detected_ip(&ip, ip_type, ppfmt) => DetectionOutcome::Ips(vec![ip]),
        Ok(_) => DetectionOutcome::Failed,
        Err(_) => {
            ppfmt.warningf(&format!(
                "{} Cloudflare DoH returned invalid IP '{}'",
                ip_type.describe(),
                truncate_for_log(&ip_str, 64)
            ));
            DetectionOutcome::Failed
        }
    }
}

fn build_dns_query(name: &[u8], qtype: u16, qclass: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    // Header
    let id: u16 = rand::random();
    buf.extend_from_slice(&id.to_be_bytes()); // Transaction ID
    buf.extend_from_slice(&[0x01, 0x00]); // Flags: standard query, RD=1
    buf.extend_from_slice(&[0x00, 0x01]); // Questions: 1
    buf.extend_from_slice(&[0x00, 0x00]); // Answer RRs: 0
    buf.extend_from_slice(&[0x00, 0x00]); // Authority RRs: 0
    buf.extend_from_slice(&[0x00, 0x00]); // Additional RRs: 0
    // Question section
    buf.extend_from_slice(name);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&qclass.to_be_bytes());
    buf
}

fn parse_dns_txt_response(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    // Check QR bit (response)
    if data[2] & 0x80 == 0 {
        return None;
    }
    // Check RCODE
    if data[3] & 0x0F != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    let ancount = u16::from_be_bytes([data[6], data[7]]);
    if ancount == 0 {
        return None;
    }

    // Skip header (12 bytes) + question section
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(data, pos)?;
        if pos + 4 > data.len() {
            return None;
        }
        pos += 4; // Skip QTYPE + QCLASS
    }

    // Parse answer
    for _ in 0..ancount {
        if pos >= data.len() {
            break;
        }
        // Skip name
        pos = skip_dns_name(data, pos)?;
        if pos + 10 > data.len() {
            break;
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2; // TYPE
        pos += 2; // CLASS
        pos += 4; // TTL
        let rdlength = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        pos += 2;

        if pos + rdlength > data.len() {
            return None;
        }

        if rtype == 16 && rdlength > 1 {
            // TXT record: first byte is string length
            let txt_len = data[pos] as usize;
            if txt_len > 0 && txt_len < rdlength {
                let txt = String::from_utf8_lossy(&data[pos + 1..pos + 1 + txt_len]);
                // Strip surrounding quotes if present
                let txt = txt.trim_matches('"');
                return Some(txt.to_string());
            }
        }
        pos += rdlength;
    }
    None
}

fn skip_dns_name(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= data.len() {
            return None;
        }
        let len = data[pos] as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // Compression pointer is two bytes.
            if pos + 1 >= data.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 {
            // Reserved label type.
            return None;
        }
        pos += 1 + len;
    }
}

// --- Ipify ---

async fn detect_ipify(
    client: &Client,
    ip_type: IpType,
    timeout: Duration,
    ppfmt: &PP,
) -> DetectionOutcome {
    let url = match ip_type {
        IpType::V4 => "https://api4.ipify.org",
        IpType::V6 => "https://api6.ipify.org",
    };

    detect_plain_text_ip(client, url, "ipify", ip_type, timeout, ppfmt).await
}

// --- Local (auto) ---

fn is_definitive_no_route_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::AddrNotAvailable
    )
}

fn detect_local(ip_type: IpType, ppfmt: &PP) -> DetectionOutcome {
    let target = match ip_type {
        IpType::V4 => "1.1.1.1:443",
        IpType::V6 => "[2606:4700:4700::1111]:443",
    };

    let socket = match UdpSocket::bind(match ip_type {
        IpType::V4 => "0.0.0.0:0",
        IpType::V6 => "[::]:0",
    }) {
        Ok(socket) => socket,
        Err(e) => {
            ppfmt.warningf(&format!(
                "Failed to bind socket for {} detection: {e}",
                ip_type.describe()
            ));
            return DetectionOutcome::Failed;
        }
    };

    if let Err(e) = socket.connect(target) {
        if is_definitive_no_route_error(&e) {
            return DetectionOutcome::NoIp;
        }
        ppfmt.warningf(&format!(
            "Failed to detect local {} address: {e}",
            ip_type.describe()
        ));
        return DetectionOutcome::Failed;
    }

    match socket.local_addr() {
        Ok(addr) => {
            let ip = addr.ip();
            if matches_ip_type(&ip, ip_type) && is_global(&ip) {
                DetectionOutcome::Ips(vec![ip])
            } else {
                DetectionOutcome::NoIp
            }
        }
        Err(e) => {
            ppfmt.warningf(&format!(
                "Failed to get local {} address: {e}",
                ip_type.describe()
            ));
            DetectionOutcome::Failed
        }
    }
}

// --- Local Interface ---

fn detect_local_iface(interface: &str, ip_type: IpType, ppfmt: &PP) -> DetectionOutcome {
    match if_addrs::get_if_addrs() {
        Ok(addrs) => {
            let mut ips: Vec<IpAddr> = addrs
                .iter()
                .filter(|a| a.name == interface)
                .map(|a| a.ip())
                .filter(|ip| matches_ip_type(ip, ip_type) && is_global(ip))
                .collect();
            ips.sort_by_key(|ip| ip.to_string());
            ips.dedup();
            if ips.is_empty() {
                ppfmt.warningf(&format!(
                    "No global {} address found on interface {interface}",
                    ip_type.describe()
                ));
                DetectionOutcome::NoIp
            } else {
                DetectionOutcome::Ips(ips)
            }
        }
        Err(e) => {
            ppfmt.warningf(&format!("Failed to list network interfaces: {e}"));
            DetectionOutcome::Failed
        }
    }
}

// --- Stable Local Interface ---

const IF_INET6_PATH: &str = "/proc/net/if_inet6";
const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;
const IPV6_SCOPE_GLOBAL: u8 = 0x00;

#[derive(Debug)]
struct IfInet6Address {
    ip: Ipv6Addr,
    prefix_len: u8,
    scope: u8,
    flags: u32,
    interface: String,
}

fn detect_stable_local_iface(interface: &str, ip_type: IpType, ppfmt: &PP) -> DetectionOutcome {
    if ip_type == IpType::V4 {
        return detect_local_iface(interface, ip_type, ppfmt);
    }

    detect_stable_local_iface_from_path(Path::new(IF_INET6_PATH), interface, ppfmt)
}

fn detect_stable_local_iface_from_path(
    path: &Path,
    interface: &str,
    ppfmt: &PP,
) -> DetectionOutcome {
    let contents = match fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) => {
            ppfmt.warningf(&format!(
                "Failed to read {} for stable IPv6 detection: {e}",
                path.display()
            ));
            return DetectionOutcome::Failed;
        }
    };

    match stable_ipv6_addresses_from_if_inet6(&contents, interface)
        .into_iter()
        .next()
    {
        Some(ip) => DetectionOutcome::Ips(vec![IpAddr::V6(ip)]),
        None => {
            ppfmt.warningf(&format!(
                "No stable global IPv6 address found on interface {interface}"
            ));
            DetectionOutcome::NoIp
        }
    }
}

fn stable_ipv6_addresses_from_if_inet6(contents: &str, interface: &str) -> Vec<Ipv6Addr> {
    let mut entries: Vec<IfInet6Address> = contents
        .lines()
        .filter_map(parse_if_inet6_line)
        .filter(|addr| addr.interface == interface && is_stable_global_ipv6(addr))
        .collect();

    entries.sort_by(|a, b| {
        a.prefix_len
            .cmp(&b.prefix_len)
            .then_with(|| a.ip.to_string().cmp(&b.ip.to_string()))
    });

    let mut ips: Vec<Ipv6Addr> = entries.into_iter().map(|addr| addr.ip).collect();
    ips.dedup();
    ips
}

fn is_stable_global_ipv6(addr: &IfInet6Address) -> bool {
    addr.scope == IPV6_SCOPE_GLOBAL
        && is_global(&IpAddr::V6(addr.ip))
        && addr.flags & (IFA_F_TEMPORARY | IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE)
            == 0
}

fn parse_if_inet6_line(line: &str) -> Option<IfInet6Address> {
    let mut fields = line.split_whitespace();
    let addr_hex = fields.next()?;
    let _ifindex = fields.next()?;
    let prefix_hex = fields.next()?;
    let scope_hex = fields.next()?;
    let flags_hex = fields.next()?;
    let interface = fields.next()?.to_string();

    if addr_hex.len() != 32 {
        return None;
    }

    let mut octets = [0_u8; 16];
    for (index, octet) in octets.iter_mut().enumerate() {
        let start = index * 2;
        *octet = u8::from_str_radix(&addr_hex[start..start + 2], 16).ok()?;
    }

    Some(IfInet6Address {
        ip: Ipv6Addr::from(octets),
        prefix_len: u8::from_str_radix(prefix_hex, 16).ok()?,
        scope: u8::from_str_radix(scope_hex, 16).ok()?,
        flags: u32::from_str_radix(flags_hex, 16).ok()?,
        interface,
    })
}

// --- Plain text HTTP providers ---

async fn detect_plain_text_ip(
    client: &Client,
    url: &str,
    source: &str,
    ip_type: IpType,
    timeout: Duration,
    ppfmt: &PP,
) -> DetectionOutcome {
    let resp = match client.get(url).timeout(timeout).send().await {
        Ok(resp) => resp,
        Err(e) => {
            ppfmt.warningf(&format!(
                "{} not detected via {source}: {e}",
                ip_type.describe()
            ));
            return DetectionOutcome::Failed;
        }
    };

    if !resp.status().is_success() {
        ppfmt.warningf(&format!(
            "{} detection via {source} returned HTTP {}",
            ip_type.describe(),
            resp.status()
        ));
        return DetectionOutcome::Failed;
    }

    let body = match resp.text().await {
        Ok(body) => body,
        Err(e) => {
            ppfmt.warningf(&format!(
                "Failed to read {} response from {source}: {e}",
                ip_type.describe()
            ));
            return DetectionOutcome::Failed;
        }
    };

    let trimmed = body.trim();
    match trimmed.parse::<IpAddr>() {
        Ok(ip) if validate_detected_ip(&ip, ip_type, ppfmt) => DetectionOutcome::Ips(vec![ip]),
        Ok(_) => DetectionOutcome::Failed,
        Err(_) => {
            ppfmt.warningf(&format!(
                "{} detection via {source} returned invalid IP '{}'",
                ip_type.describe(),
                truncate_for_log(trimmed, 64)
            ));
            DetectionOutcome::Failed
        }
    }
}

// --- Helpers ---

fn matches_ip_type(ip: &IpAddr, ip_type: IpType) -> bool {
    match ip_type {
        IpType::V4 => ip.is_ipv4(),
        IpType::V6 => ip.is_ipv6(),
    }
}

/// Validate a detected IP: must match the requested address family and be a
/// global unicast address. Mirrors the checks in favonia/cloudflare-ddns's
/// NormalizeDetectedIPs — rejects loopback, link-local, multicast,
/// unspecified, and non-global addresses.
fn validate_detected_ip(ip: &IpAddr, ip_type: IpType, ppfmt: &PP) -> bool {
    if !matches_ip_type(ip, ip_type) {
        ppfmt.warningf(&format!(
            "Detected IP {} does not match expected type {}",
            ip,
            ip_type.describe()
        ));
        return false;
    }
    if !is_global(ip) {
        ppfmt.warningf(&format!(
            "Detected {} address {} is not a global unicast address",
            ip_type.describe(),
            ip
        ));
        return false;
    }
    true
}

fn filter_ips_by_type(ips: &[IpAddr], ip_type: IpType) -> Vec<IpAddr> {
    ips.iter()
        .copied()
        .filter(|ip| matches_ip_type(ip, ip_type))
        .collect()
}

/// `std::net::IpAddr::is_global` is still unstable on the toolchain this builds
/// with, so the check is hand-rolled.
fn is_global(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_global_v4(ip),
        IpAddr::V6(ip) => is_global_v6(ip),
    }
}

fn is_global_v4(ip: &Ipv4Addr) -> bool {
    let octets = ip.octets();
    !ip.is_loopback()
        && !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_documentation()
        && !ip.is_multicast() // 224.0.0.0/4
        // 100.64.0.0/10 shared address space (CGNAT)
        && !(octets[0] == 100 && (64..=127).contains(&octets[1]))
        // 192.0.0.0/24 IETF protocol assignments
        && !octets.starts_with(&[192, 0, 0])
        // 198.18.0.0/15 benchmarking
        && !(octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        // 240.0.0.0/4 reserved, which also covers 255.255.255.255 broadcast
        && octets[0] < 240
}

fn is_global_v6(ip: &Ipv6Addr) -> bool {
    let segments = ip.segments();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        // Not link-local (fe80::/10)
        && (segments[0] & 0xffc0) != 0xfe80
        // Not unique local (fc00::/7)
        && (segments[0] & 0xfe00) != 0xfc00
        // Not documentation (2001:db8::/32)
        && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        // Not an IPv4-mapped address (::ffff:0:0/96); never valid in a AAAA record
        && ip.to_ipv4_mapped().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    #[test]
    fn test_parse_trace_ip() {
        let body = "fl=1f1\nh=1.1.1.1\nip=203.0.113.42\nts=1234567890\nvisit_scheme=https\n";
        assert_eq!(parse_trace_ip(body), Some("203.0.113.42"));
    }

    #[test]
    fn test_parse_trace_ip_missing() {
        let body = "fl=1f1\nh=1.1.1.1\nts=1234567890\n";
        assert_eq!(parse_trace_ip(body), None);
    }

    #[test]
    fn test_provider_parse() {
        assert!(matches!(
            ProviderType::parse("cloudflare.trace").unwrap(),
            ProviderType::CloudflareTrace
        ));
        assert!(matches!(
            ProviderType::parse("cloudflare.doh").unwrap(),
            ProviderType::CloudflareDOH
        ));
        assert!(matches!(
            ProviderType::parse("ipify").unwrap(),
            ProviderType::Ipify
        ));
        assert!(matches!(
            ProviderType::parse("local").unwrap(),
            ProviderType::Local
        ));
        assert!(matches!(
            ProviderType::parse("none").unwrap(),
            ProviderType::None
        ));
    }

    #[test]
    fn test_provider_parse_literal() {
        match ProviderType::parse("literal:1.2.3.4,5.6.7.8").unwrap() {
            ProviderType::Literal { ips } => {
                assert_eq!(ips.len(), 2);
            }
            _ => panic!("Expected Literal provider"),
        }
    }

    #[test]
    fn test_provider_parse_rejects_empty_literal() {
        assert!(ProviderType::parse("literal:").is_err());
        assert!(ProviderType::parse("literal: , ").is_err());
    }

    #[test]
    fn test_provider_parse_local_iface() {
        match ProviderType::parse("local.iface:eth0").unwrap() {
            ProviderType::LocalIface { interface } => {
                assert_eq!(interface, "eth0");
            }
            _ => panic!("Expected LocalIface provider"),
        }
        assert!(ProviderType::parse("local.iface:").is_err());
        assert!(ProviderType::parse("local.iface:   ").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_provider_parse_stable_local_iface() {
        match ProviderType::parse("local.iface.stable:eth0").unwrap() {
            ProviderType::StableLocalIface { interface } => {
                assert_eq!(interface, "eth0");
            }
            _ => panic!("Expected StableLocalIface provider"),
        }
        assert!(ProviderType::parse("local.iface.stable:").is_err());
        assert!(ProviderType::parse("local.iface.stable:   ").is_err());
    }

    #[test]
    fn test_provider_parse_custom_url() {
        match ProviderType::parse("url:https://example.com/ip").unwrap() {
            ProviderType::CustomURL { url } => {
                assert_eq!(url, "https://example.com/ip");
            }
            _ => panic!("Expected CustomURL provider"),
        }
    }

    // ---- build_dns_query ----

    #[test]
    fn test_build_dns_query_header_structure() {
        let name = b"\x06whoami\x0Acloudflare\x00";
        let query = build_dns_query(name, 16, 3);

        assert!(query.len() >= 12);
        assert_eq!(query[2], 0x01);
        assert_eq!(query[3], 0x00);
        assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
        assert_eq!(u16::from_be_bytes([query[6], query[7]]), 0);
        assert_eq!(u16::from_be_bytes([query[8], query[9]]), 0);
        assert_eq!(u16::from_be_bytes([query[10], query[11]]), 0);

        let name_start = 12;
        let name_end = name_start + name.len();
        assert_eq!(&query[name_start..name_end], name);

        let qtype = u16::from_be_bytes([query[name_end], query[name_end + 1]]);
        let qclass = u16::from_be_bytes([query[name_end + 2], query[name_end + 3]]);
        assert_eq!(qtype, 16);
        assert_eq!(qclass, 3);
        assert_eq!(query.len(), 12 + name.len() + 4);
    }

    // ---- parse_dns_txt_response ----

    fn build_test_dns_response(txt: &str) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&[0x00, 0x01]);
        data.extend_from_slice(&[0x81, 0x00]);
        data.extend_from_slice(&[0x00, 0x01]);
        data.extend_from_slice(&[0x00, 0x01]);
        data.extend_from_slice(&[0x00, 0x00]);
        data.extend_from_slice(&[0x00, 0x00]);
        data.extend_from_slice(b"\x04test\x00");
        data.extend_from_slice(&[0x00, 0x10]);
        data.extend_from_slice(&[0x00, 0x01]);
        data.extend_from_slice(&[0xC0, 0x0C]);
        data.extend_from_slice(&[0x00, 0x10]);
        data.extend_from_slice(&[0x00, 0x01]);
        data.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]);
        let rdlength = (1 + txt.len()) as u16;
        data.extend_from_slice(&rdlength.to_be_bytes());
        data.push(txt.len() as u8);
        data.extend_from_slice(txt.as_bytes());
        data
    }

    #[test]
    fn test_parse_dns_txt_response_valid() {
        let data = build_test_dns_response("203.0.113.42");
        assert_eq!(
            parse_dns_txt_response(&data),
            Some("203.0.113.42".to_string())
        );
    }

    #[test]
    fn test_parse_dns_txt_response_strips_quotes() {
        let data = build_test_dns_response("\"1.2.3.4\"");
        assert_eq!(parse_dns_txt_response(&data), Some("1.2.3.4".to_string()));
    }

    #[test]
    fn test_parse_dns_txt_response_rejects_malformed_inputs() {
        assert_eq!(parse_dns_txt_response(&[]), None);
        assert_eq!(parse_dns_txt_response(&[0u8; 11]), None);

        let mut not_response = build_test_dns_response("1.2.3.4");
        not_response[2] = 0x01;
        assert_eq!(parse_dns_txt_response(&not_response), None);

        let mut nxdomain = build_test_dns_response("1.2.3.4");
        nxdomain[3] = 0x03;
        assert_eq!(parse_dns_txt_response(&nxdomain), None);

        let mut zero_answers = build_test_dns_response("1.2.3.4");
        zero_answers[6] = 0x00;
        zero_answers[7] = 0x00;
        assert_eq!(parse_dns_txt_response(&zero_answers), None);

        // txt_len claiming more bytes than rdlength must be rejected.
        let mut bad_txt_len = build_test_dns_response("1.2.3.4");
        let txt_len_index = bad_txt_len.len() - "1.2.3.4".len() - 1;
        bad_txt_len[txt_len_index] = 200;
        assert_eq!(parse_dns_txt_response(&bad_txt_len), None);
    }

    // ---- skip_dns_name ----

    #[test]
    fn test_skip_dns_name_cases() {
        let data = b"\x03www\x07example\x03com\x00";
        assert_eq!(skip_dns_name(data, 0), Some(data.len()));
        assert_eq!(skip_dns_name(&[0xC0, 0x0C], 0), Some(2));
        assert_eq!(skip_dns_name(&[0xC0], 0), None);
        assert_eq!(skip_dns_name(&[0x40, 0x00], 0), None);
        assert_eq!(skip_dns_name(&[], 0), None);
        assert_eq!(skip_dns_name(&[0x00], 0), Some(1));
    }

    // ---- trace URL constants ----

    #[test]
    fn test_trace_urls() {
        assert_eq!(CF_TRACE_PRIMARY, "https://cloudflare.com/cdn-cgi/trace");
        assert_eq!(
            CF_TRACE_FALLBACK,
            "https://api.cloudflare.com/cdn-cgi/trace"
        );
    }

    // ---- FilteredResolver + build_split_client (offline-safe) ----

    #[tokio::test]
    async fn test_filtered_resolver_v4_localhost() {
        let resolver = FilteredResolver {
            ip_type: IpType::V4,
        };
        let name: Name = "localhost".parse().unwrap();
        let addrs: Vec<SocketAddr> = resolver
            .resolve(name)
            .await
            .expect("DNS lookup failed")
            .collect();
        assert!(!addrs.is_empty(), "should resolve at least one address");
        for addr in &addrs {
            assert!(addr.is_ipv4(), "all addresses should be IPv4, got {addr}");
        }
    }

    #[tokio::test]
    async fn test_filtered_resolver_v6_localhost() {
        let resolver = FilteredResolver {
            ip_type: IpType::V6,
        };
        let name: Name = "localhost".parse().unwrap();
        if let Ok(addrs) = resolver.resolve(name).await {
            for addr in addrs {
                assert!(addr.is_ipv6(), "all addresses should be IPv6, got {addr}");
            }
        }
    }

    #[test]
    fn test_build_split_client() {
        crate::init_crypto();
        assert!(build_split_client(IpType::V4, Duration::from_secs(5)).is_ok());
        assert!(build_split_client(IpType::V6, Duration::from_secs(5)).is_ok());
    }

    /// The point of the split client: a dual-stack hostname must only be
    /// connected to over the requested family. wiremock listens on IPv4 only,
    /// and `localhost` resolves to both families, so the V4 client reaches it
    /// and the V6 client must not silently fall back to IPv4.
    ///
    /// Skipped when `localhost` has no IPv6 address, since there would be
    /// nothing for the resolver to filter out.
    #[tokio::test]
    async fn split_client_refuses_the_other_family() {
        crate::init_crypto();
        let localhost_has_v6 = tokio::net::lookup_host(("localhost", 0))
            .await
            .map(|mut addrs| addrs.any(|addr| addr.is_ipv6()))
            .unwrap_or(false);
        if !localhost_has_v6 {
            return;
        }

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/my-ip"))
            .respond_with(ResponseTemplate::new(200).set_body_string("93.184.216.34"))
            .mount(&server)
            .await;
        let port = server.address().port();
        let url = format!("http://localhost:{port}/my-ip");
        let timeout = Duration::from_secs(5);

        let v4 = build_split_client(IpType::V4, timeout).unwrap();
        let reached = v4.get(&url).timeout(timeout).send().await;
        assert!(
            reached.is_ok(),
            "V4-pinned client should reach the IPv4 listener"
        );

        let v6 = build_split_client(IpType::V6, timeout).unwrap();
        let blocked = v6.get(&url).timeout(timeout).send().await;
        assert!(
            blocked.is_err(),
            "V6-pinned client must not fall back to the IPv4 listener"
        );
    }

    // ---- detect_plain_text_ip & Custom URL providers with wiremock ----

    #[tokio::test]
    async fn test_detect_plain_text_v4_and_v6() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v4"))
            .respond_with(ResponseTemplate::new(200).set_body_string("93.184.216.34\n"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v6"))
            .respond_with(ResponseTemplate::new(200).set_body_string("2606:4700:4700::1111\n"))
            .mount(&server)
            .await;

        let ppfmt = PP::default_pp();
        let timeout = Duration::from_secs(5);
        let client = crate::test_client();

        assert_eq!(
            detect_plain_text_ip(
                &client,
                &format!("{}/v4", server.uri()),
                "ipify",
                IpType::V4,
                timeout,
                &ppfmt
            )
            .await,
            DetectionOutcome::Ips(vec!["93.184.216.34".parse().unwrap()])
        );
        assert_eq!(
            detect_plain_text_ip(
                &client,
                &format!("{}/v6", server.uri()),
                "ipify",
                IpType::V6,
                timeout,
                &ppfmt
            )
            .await,
            DetectionOutcome::Ips(vec!["2606:4700:4700::1111".parse().unwrap()])
        );
    }

    #[tokio::test]
    async fn test_detect_custom_url_success_and_failures() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/ok"))
            .respond_with(ResponseTemplate::new(200).set_body_string("93.184.216.34"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/private"))
            .respond_with(ResponseTemplate::new(200).set_body_string("10.0.0.1"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/http-error"))
            .respond_with(ResponseTemplate::new(503).set_body_string("93.184.216.34"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/garbage"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<html>oops</html>"))
            .mount(&server)
            .await;

        let ppfmt = PP::default_pp();
        let timeout = Duration::from_secs(5);
        let clients = ProviderClients::for_tests();

        let ok = ProviderType::CustomURL {
            url: format!("{}/ok", server.uri()),
        }
        .detect(IpType::V4, timeout, &clients, &ppfmt)
        .await;
        assert_eq!(
            ok,
            DetectionOutcome::Ips(vec!["93.184.216.34".parse().unwrap()])
        );

        let wrong_family = ProviderType::CustomURL {
            url: format!("{}/ok", server.uri()),
        }
        .detect(IpType::V6, timeout, &clients, &ppfmt)
        .await;
        assert_eq!(wrong_family, DetectionOutcome::Failed);

        for endpoint in ["/private", "/http-error", "/garbage"] {
            let outcome = ProviderType::CustomURL {
                url: format!("{}{endpoint}", server.uri()),
            }
            .detect(IpType::V4, timeout, &clients, &ppfmt)
            .await;
            assert_eq!(
                outcome,
                DetectionOutcome::Failed,
                "{endpoint} should fail detection"
            );
        }
    }

    // ---- validate_detected_ip ----

    #[test]
    fn test_validate_detected_ip_rejects_non_global_ranges() {
        let ppfmt = PP::default_pp();

        for address in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.0.1",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.250",
            "240.0.0.1",
            "255.255.255.255",
            "198.18.0.1",
            "198.19.255.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
        ] {
            assert!(
                !validate_detected_ip(&address.parse().unwrap(), IpType::V4, &ppfmt),
                "{address} should be rejected"
            );
        }

        for address in [
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd00::1",
            "ff02::1",
            "2001:db8::1",
            "::ffff:192.0.2.1",
        ] {
            assert!(
                !validate_detected_ip(&address.parse().unwrap(), IpType::V6, &ppfmt),
                "{address} should be rejected"
            );
        }
    }

    #[test]
    fn test_validate_detected_ip_accepts_global_addresses() {
        let ppfmt = PP::default_pp();

        for address in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "223.255.255.255",
            "198.17.255.255",
            "198.20.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "192.0.1.1",
        ] {
            assert!(
                validate_detected_ip(&address.parse().unwrap(), IpType::V4, &ppfmt),
                "{address} should be accepted"
            );
        }

        for address in ["2606:4700:4700::1111", "2001:db9::1"] {
            assert!(
                validate_detected_ip(&address.parse().unwrap(), IpType::V6, &ppfmt),
                "{address} should be accepted"
            );
        }
    }

    #[test]
    fn test_validate_detected_ip_rejects_wrong_family() {
        let ppfmt = PP::default_pp();
        assert!(!validate_detected_ip(
            &"93.184.216.34".parse().unwrap(),
            IpType::V6,
            &ppfmt
        ));
        assert!(!validate_detected_ip(
            &"2606:4700:4700::1111".parse().unwrap(),
            IpType::V4,
            &ppfmt
        ));
    }

    // ---- detect_local ----

    #[test]
    fn test_detect_local_returns_valid_outcome() {
        let ppfmt = PP::default_pp();
        if let DetectionOutcome::Ips(ips) = detect_local(IpType::V4, &ppfmt) {
            assert!(ips.iter().all(|ip| ip.is_ipv4()));
        }
        if let DetectionOutcome::Ips(ips) = detect_local(IpType::V6, &ppfmt) {
            assert!(ips.iter().all(|ip| ip.is_ipv6()));
        }
    }

    /// A missing or unreadable /proc/net/if_inet6 must return Failed rather
    /// than NoIp so delete_on_failure does not wipe existing records.
    #[test]
    fn test_stable_local_iface_missing_proc_file_returns_failed() {
        let outcome = detect_stable_local_iface_from_path(
            Path::new("/nonexistent/ipflare/if_inet6"),
            "eth0",
            &PP::new(true),
        );
        assert_eq!(outcome, DetectionOutcome::Failed);
    }

    // ---- filter_ips_by_type ----

    #[test]
    fn test_filter_ips_by_type_mixed() {
        let ips: Vec<IpAddr> = vec![
            "1.2.3.4".parse().unwrap(),
            "::1".parse().unwrap(),
            "5.6.7.8".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];

        let v4s = filter_ips_by_type(&ips, IpType::V4);
        assert_eq!(v4s.len(), 2);
        assert!(v4s.iter().all(|ip| ip.is_ipv4()));

        let v6s = filter_ips_by_type(&ips, IpType::V6);
        assert_eq!(v6s.len(), 2);
        assert!(v6s.iter().all(|ip| ip.is_ipv6()));
    }

    #[test]
    fn test_parse_if_inet6_line() {
        let addr =
            parse_if_inet6_line("20010db8000000011111222233334444 03 40 00 00   eth0").unwrap();

        assert_eq!(
            addr.ip,
            "2001:db8:0:1:1111:2222:3333:4444"
                .parse::<Ipv6Addr>()
                .unwrap()
        );
        assert_eq!(addr.prefix_len, 64);
        assert_eq!(addr.scope, IPV6_SCOPE_GLOBAL);
        assert_eq!(addr.flags, 0);
        assert_eq!(addr.interface, "eth0");
    }

    #[test]
    fn test_stable_ipv6_addresses_from_if_inet6_filters_privacy_addresses() {
        let contents = "\
26064700470000015555666677778888 03 40 00 01   eth0
26064700470000010000000000003486 03 80 00 00   eth0
26064700470000011111222233334444 03 40 00 00   eth0
26064700470000019999aaaabbbbcccc 03 40 00 21   eth0
fe80000000000000d399115858c872af 03 40 20 80   eth0
fdaa149d3b9900000000000000000001 0a 40 00 82 br-990e55930a86
";

        let ips = stable_ipv6_addresses_from_if_inet6(contents, "eth0");

        assert_eq!(
            ips,
            vec![
                "2606:4700:4700:1:1111:2222:3333:4444"
                    .parse::<Ipv6Addr>()
                    .unwrap(),
                "2606:4700:4700:1::3486".parse::<Ipv6Addr>().unwrap(),
            ]
        );
    }

    // ---- ProviderType::parse error cases ----

    #[test]
    fn test_provider_parse_errors() {
        assert!(
            ProviderType::parse("url:ftp://example.com")
                .unwrap_err()
                .contains("http or https")
        );
        assert!(
            ProviderType::parse("literal:not_an_ip")
                .unwrap_err()
                .contains("Invalid IP")
        );
        assert!(
            ProviderType::parse("totally_unknown")
                .unwrap_err()
                .contains("Unknown provider")
        );
    }

    #[tokio::test]
    async fn test_literal_and_none_outcomes() {
        let ppfmt = PP::default_pp();
        let timeout = Duration::from_secs(5);
        let clients = ProviderClients::for_tests();

        let literal = ProviderType::Literal {
            ips: vec!["1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap()],
        };
        assert_eq!(
            literal.detect(IpType::V4, timeout, &clients, &ppfmt).await,
            DetectionOutcome::Ips(vec!["1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap()])
        );
        assert_eq!(
            literal.detect(IpType::V6, timeout, &clients, &ppfmt).await,
            DetectionOutcome::NoIp
        );

        assert_eq!(
            ProviderType::None
                .detect(IpType::V4, timeout, &clients, &ppfmt)
                .await,
            DetectionOutcome::NoIp
        );
    }
}
