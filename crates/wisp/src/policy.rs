//! Where the guest may connect: the rules of the dev CLI's net.ts
//! (blockedAddress), enforced by the proxy for the page's guest. The page
//! applies them too, for its report, but only the proxy is trusted: a page
//! can be edited.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

#[cfg(feature = "public-dns")]
use hickory_resolver::TokioResolver;
#[cfg(feature = "public-dns")]
use hickory_resolver::config::{CLOUDFLARE, QUAD9, ResolveHosts, ResolverConfig, ResolverOpts};
#[cfg(feature = "public-dns")]
use hickory_resolver::net::runtime::TokioRuntimeProvider;
#[cfg(feature = "public-dns")]
use hickory_resolver::proto::rr::RData;

/// Why a connection is never made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Private,
    Reserved,
}

pub const SMTP_PORT: u16 = 25;

/// Why an address is never dialled, or None for a public IPv4 address: the
/// host's networks (loopback, RFC 1918, link-local with cloud metadata,
/// CGNAT with tailnets) are private; this-network, documentation,
/// benchmarking, multicast and the rest of the reserved space are reserved.
/// net.ts blockedAddress, rule for rule.
pub fn blocked(ip: Ipv4Addr) -> Option<Refusal> {
    let [a, b, c, _] = ip.octets();
    if a == 10 || a == 127 || (a == 172 && (16..32).contains(&b)) || (a == 192 && b == 168) {
        return Some(Refusal::Private);
    }
    if a == 169 && b == 254 {
        return Some(Refusal::Private);
    }
    if a == 100 && (64..128).contains(&b) {
        return Some(Refusal::Private);
    }
    if a == 0 || a >= 224 {
        return Some(Refusal::Reserved);
    }
    if a == 192 && b == 0 && (c == 0 || c == 2) {
        return Some(Refusal::Reserved);
    }
    if a == 192 && b == 88 && c == 99 {
        return Some(Refusal::Reserved);
    }
    if a == 198 && (b == 18 || b == 19) {
        return Some(Refusal::Reserved);
    }
    if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
        return Some(Refusal::Reserved);
    }
    None
}

/// An IPv4 network, a.b.c.d/len.
#[derive(Debug, Clone, Copy)]
pub struct Cidr {
    net: u32,
    mask: u32,
}

impl Cidr {
    pub fn parse(s: &str) -> Option<Cidr> {
        let (ip, len) = s.split_once('/').unwrap_or((s, "32"));
        let ip: Ipv4Addr = ip.trim().parse().ok()?;
        let len: u32 = len.trim().parse().ok().filter(|l| *l <= 32)?;
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        Some(Cidr { net: u32::from(ip) & mask, mask })
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask == self.net
    }
}

pub struct Policy {
    /// More networks that are never dialled: where the proxy runs (the home
    /// public address, its VPN's own range). Private, like the host's own
    /// addresses in net.ts.
    pub refuse: Vec<Cidr>,
}

impl Policy {
    /// Why this address is never dialled. Anything but IPv4 is reserved (net.ts: not a dotted quad).
    pub fn refused(&self, ip: IpAddr) -> Option<Refusal> {
        match ip {
            IpAddr::V6(_) => Some(Refusal::Reserved),
            IpAddr::V4(v4) => blocked(v4).or_else(|| self.refuse.iter().any(|c| c.contains(v4)).then_some(Refusal::Private)),
        }
    }
}

/// Names the proxy looks up: a public DNS name, with an alphabetic top-level
/// label (no numeric forms such as 2130706433 or 0x7f.1, which a resolver
/// may read as an address) and none of the local suffixes.
pub fn valid_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    let label_ok = |l: &&str| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !labels.iter().all(label_ok) {
        return false;
    }
    // Letters, or an IDN's xn-- form (which has digits).
    let tld = labels[labels.len() - 1];
    if !(tld.bytes().all(|b| b.is_ascii_alphabetic()) || (tld.starts_with("xn--") && tld.len() > 4)) {
        return false;
    }
    const LOCAL: [&str; 9] = ["local", "localhost", "internal", "lan", "home", "corp", "intranet", "arpa", "localdomain"];
    !(LOCAL.contains(&tld) || name.ends_with(".cluster.local") || name.ends_with(".svc"))
}

const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the proxy looks names up. Either way only public names are asked
/// (valid_name) and only answers the policy allows reach the guest
/// (Wisp::lookup), so a host's private names stay out of it.
pub enum Resolver {
    /// The host's resolver, asked as an absolute name so no search domain
    /// applies: the CLI's (it works wherever the machine browses), and the
    /// server's behind its VPN sidecar.
    System,
    /// Cloudflare and Quad9 over HTTPS, nothing of the host's (feature
    /// public-dns): for a server whose own resolver should not see lookups.
    #[cfg(feature = "public-dns")]
    Public(Box<TokioResolver>),
}

impl Resolver {
    #[cfg(feature = "public-dns")]
    pub fn public() -> Result<Resolver, String> {
        // IPv4 servers only: the guest's network is IPv4, and so may be the host's.
        let servers = [CLOUDFLARE, QUAD9].iter().flat_map(|g| g.https().collect::<Vec<_>>()).filter(|ns| ns.ip.is_ipv4()).collect();
        let mut opts = ResolverOpts::default();
        opts.use_hosts_file = ResolveHosts::Never;
        opts.ndots = 0;
        opts.timeout = RESOLVE_TIMEOUT;
        opts.attempts = 2;
        let r = TokioResolver::builder_with_config(ResolverConfig::from_name_servers(servers), TokioRuntimeProvider::default())
            .with_options(opts)
            .build()
            .map_err(|e| format!("the public resolver: {e}"))?;
        Ok(Resolver::Public(Box::new(r)))
    }

    /// A name's IPv4 addresses, deduplicated; [] for a name that is not a
    /// public DNS name (valid_name) or that does not resolve in time.
    pub async fn resolve(&self, name: &str) -> Vec<Ipv4Addr> {
        if !valid_name(name) {
            return vec![];
        }
        let fq = format!("{}.", name.strip_suffix('.').unwrap_or(name));
        let found: Vec<Ipv4Addr> = match self {
            Resolver::System => {
                let Ok(Ok(addrs)) = tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((fq.as_str(), 0))).await else {
                    return vec![];
                };
                addrs.filter_map(|a| match a.ip() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                }).collect()
            }
            #[cfg(feature = "public-dns")]
            Resolver::Public(r) => {
                let Ok(Ok(lookup)) = tokio::time::timeout(2 * RESOLVE_TIMEOUT, r.ipv4_lookup(fq.as_str())).await else {
                    return vec![];
                };
                lookup.answers().iter().filter_map(|rec| match &rec.data {
                    RData::A(a) => Some(a.0),
                    _ => None,
                }).collect()
            }
        };
        let mut out: Vec<Ipv4Addr> = vec![];
        for v4 in found {
            if !out.contains(&v4) {
                out.push(v4);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(s: &str) -> Option<Refusal> {
        blocked(s.parse().unwrap())
    }

    #[test]
    fn private_and_reserved_match_net_ts() {
        for ip in ["10.1.2.3", "127.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.255"] {
            assert_eq!(b(ip), Some(Refusal::Private), "{ip}");
        }
        for ip in ["0.0.0.0", "224.0.0.1", "255.255.255.255", "192.0.0.1", "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.19.255.1", "198.51.100.7", "203.0.113.7"] {
            assert_eq!(b(ip), Some(Refusal::Reserved), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "172.15.0.1", "172.32.0.1", "100.63.0.1", "100.128.0.1", "140.82.121.3", "198.20.0.1"] {
            assert_eq!(b(ip), None, "{ip}");
        }
    }

    #[test]
    fn extra_networks_and_ipv6() {
        let p = Policy { refuse: vec![Cidr::parse("81.2.3.4").unwrap(), Cidr::parse("5.6.0.0/16").unwrap()] };
        assert_eq!(p.refused("81.2.3.4".parse().unwrap()), Some(Refusal::Private));
        assert_eq!(p.refused("81.2.3.5".parse().unwrap()), None);
        assert_eq!(p.refused("5.6.7.8".parse().unwrap()), Some(Refusal::Private));
        assert_eq!(p.refused("::1".parse().unwrap()), Some(Refusal::Reserved));
        assert_eq!(p.refused("2606:4700::1111".parse().unwrap()), Some(Refusal::Reserved));
        assert!(Cidr::parse("1.2.3.4/33").is_none());
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("9.9.9.9".parse().unwrap()));
    }

    #[test]
    fn names() {
        for n in ["github.com", "get.docker.com.", "a-b.example.org", "_dmarc.example.com", "xn--bcher-kva.example", "example.xn--p1ai"] {
            assert!(valid_name(n), "{n}");
        }
        for n in ["localhost", "kubernetes.default.svc", "x.svc.cluster.local", "nas.lan", "printer.local", "1.2.3.4", "2130706433", "0x7f.1", "a..b", "-a.com", "router.home.arpa", "4.3.2.1.in-addr.arpa", "", "com", "a.xn--", "a.b-c"] {
            assert!(!valid_name(n), "{n}");
        }
    }
}
