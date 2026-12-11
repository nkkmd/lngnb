//! 選択的複製の同期元と接続先判定（仕様付録A10.1・A10.4）。

use crate::citation::parse_base_url_parts;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[cfg(target_os = "linux")]
pub(crate) mod blob;
#[cfg(target_os = "linux")]
pub mod info;
#[cfg(target_os = "linux")]
pub mod listing;
#[cfg(target_os = "linux")]
pub mod record;
#[cfg(target_os = "linux")]
pub mod transport;

/// 同期元一件のorigin・API基底パス・個別の接続許可。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEndpoint {
    host: String,
    port: u16,
    api_base_path: String,
    tls: bool,
    permitted: BTreeSet<IpAddr>,
}

impl SourceEndpoint {
    pub fn check(url: &str, internal: &[IpAddr], development: &[IpAddr]) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let (tls, default_port) = match scheme {
            "https" => (true, 443),
            "http" if internal.is_empty() && !development.is_empty() => (false, 80),
            _ => return None,
        };
        let (host, port, path) = parse_base_url_parts(rest)?;
        let literal = host.parse::<IpAddr>().ok();
        let host = literal.map_or_else(|| host.to_ascii_lowercase(), |ip| ip.to_string());
        let mut permitted = BTreeSet::new();
        for (addresses, required_class) in [
            (internal, AddressClass::Internal),
            (development, AddressClass::Loopback),
        ] {
            for address in addresses {
                if AddressClass::classify(*address) != required_class {
                    return None;
                }
                permitted.insert(address.to_canonical());
            }
        }
        let source = Self {
            host,
            port: port.unwrap_or(default_port),
            api_base_path: path.map_or_else(|| "/v1".to_owned(), |path| format!("/{path}/v1")),
            tls,
            permitted,
        };
        if let Some(ip) = literal {
            source.authorize(SocketAddr::new(ip, source.port))?;
        }
        Some(source)
    }

    /// TLS検証やHTTP Hostに用いる登録名。IPv6 literalの括弧は含まない。
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn api_base_path(&self) -> &str {
        &self.api_base_path
    }

    pub fn uses_tls(&self) -> bool {
        self.tls
    }

    fn authority(&self) -> String {
        let default_port = if self.tls { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }

    pub(crate) fn canonical_base_url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let path = self
            .api_base_path
            .strip_suffix("/v1")
            .expect("checked API path");
        format!("{scheme}://{}{path}", self.authority())
    }

    pub(crate) fn permitted_ips(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.permitted.iter().copied()
    }

    /// この登録元の名前解決結果一件を照合し、直接接続に渡せる数値宛先を返す。
    pub fn authorize(&self, candidate: SocketAddr) -> Option<SocketAddr> {
        if candidate.port() != self.port
            || matches!(candidate, SocketAddr::V6(address) if address.scope_id() != 0)
        {
            return None;
        }
        let ip = candidate.ip().to_canonical();
        if self
            .host
            .parse::<IpAddr>()
            .is_ok_and(|literal| literal.to_canonical() != ip)
        {
            return None;
        }
        let allowed = match AddressClass::classify(ip) {
            AddressClass::Denied => false,
            AddressClass::Internal => self.tls && self.permitted.contains(&ip),
            AddressClass::Loopback => self.permitted.contains(&ip),
            AddressClass::Public => self.tls,
        };
        allowed.then(|| SocketAddr::new(ip, self.port))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressClass {
    Denied,
    Internal,
    Loopback,
    Public,
}

impl AddressClass {
    /// 個別許可との照合に先立って使う分類。InternalとLoopbackは既定で接続不可。
    pub fn classify(address: IpAddr) -> Self {
        match address.to_canonical() {
            IpAddr::V4(address) => classify_v4(address),
            IpAddr::V6(address) => classify_v6(address),
        }
    }
}

const V4_INTERNAL: [([u8; 4], u8); 3] = [
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
];

const V4_DENIED: [([u8; 4], u8); 15] = [
    ([0, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([168, 63, 129, 16], 32),
    ([169, 254, 0, 0], 16),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 31, 196, 0], 24),
    ([192, 52, 193, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 175, 48, 0], 24),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([224, 0, 0, 0], 4),
    ([240, 0, 0, 0], 4),
];

fn in_v4(address: Ipv4Addr, network: [u8; 4], prefix: u8) -> bool {
    let shift = 32 - prefix;
    u32::from(address) >> shift == u32::from_be_bytes(network) >> shift
}

fn classify_v4(address: Ipv4Addr) -> AddressClass {
    if V4_DENIED
        .iter()
        .any(|&(network, prefix)| in_v4(address, network, prefix))
    {
        AddressClass::Denied
    } else if V4_INTERNAL
        .iter()
        .any(|&(network, prefix)| in_v4(address, network, prefix))
    {
        AddressClass::Internal
    } else if in_v4(address, [127, 0, 0, 0], 8) {
        AddressClass::Loopback
    } else {
        AddressClass::Public
    }
}

const V6_DENIED: [(Ipv6Addr, u8); 7] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x2620, 0x4f, 0x8000, 0, 0, 0, 0, 0), 48),
    (Ipv6Addr::new(0x3ffe, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
    (Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254), 128),
];

fn in_v6(address: Ipv6Addr, network: Ipv6Addr, prefix: u8) -> bool {
    let shift = 128 - prefix;
    u128::from(address) >> shift == u128::from(network) >> shift
}

fn classify_v6(address: Ipv6Addr) -> AddressClass {
    if V6_DENIED
        .iter()
        .any(|&(network, prefix)| in_v6(address, network, prefix))
    {
        AddressClass::Denied
    } else if in_v6(address, Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7) {
        AddressClass::Internal
    } else if address.is_loopback() {
        AddressClass::Loopback
    } else if in_v6(address, Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3) {
        AddressClass::Public
    } else {
        AddressClass::Denied
    }
}

#[cfg(test)]
mod tests {
    use super::AddressClass::{self, Denied, Internal, Loopback, Public};
    use super::SourceEndpoint;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn source_url_fixes_normalized_host_port_and_api_path() {
        let source =
            SourceEndpoint::check("https://XN--BCHER-KVA.example:8443/library/a._~-", &[], &[])
                .unwrap();
        assert_eq!(source.host(), "xn--bcher-kva.example");
        assert_eq!(source.port(), 8443);
        assert_eq!(source.api_base_path(), "/library/a._~-/v1");
        assert!(source.uses_tls());
        assert_eq!(
            SourceEndpoint::check("https://Relay.Example", &[], &[]),
            SourceEndpoint::check("https://relay.example:443", &[], &[])
        );
        assert_eq!(
            SourceEndpoint::check("https://[2001:4860:0:0::1]", &[], &[])
                .unwrap()
                .host(),
            "2001:4860::1"
        );
        for url in [
            "ftp://relay.example",
            "https://user@relay.example",
            "https://relay.example.",
            "https://bûcher.example",
            "https://relay%2eexample",
            "https://relay.example:0",
            "https://relay.example:65536",
            "https://relay.example?x=1",
            "https://relay.example/#x",
            "https://relay.example/",
            "https://relay.example/a//b",
            "https://relay.example/a/",
            "https://relay.example/./b",
            "https://relay.example/../b",
            "https://relay.example/%2e",
            "https://relay.example/a\\b",
            "https://0x7f000001",
            "https://0177.0.0.1",
            "https://127.1",
            "https://2130706433",
            "https://[fe80::1%25eth0]",
        ] {
            assert!(SourceEndpoint::check(url, &[], &[]).is_none(), "{url}");
        }
    }

    #[test]
    fn source_checks_individual_ips_and_ports_on_each_resolution() {
        let inside = "10.0.0.5".parse().unwrap();
        let ipv6 = "fd00::5".parse().unwrap();
        let source =
            SourceEndpoint::check("https://in.example:9443", &[inside, ipv6], &[]).unwrap();
        let other = SourceEndpoint::check("https://other.example:9443", &[], &[]).unwrap();
        for (candidate, expected) in [
            ("10.0.0.5:9443", Some("10.0.0.5:9443")),
            ("[::ffff:10.0.0.5]:9443", Some("10.0.0.5:9443")),
            ("[fd00::5]:9443", Some("[fd00::5]:9443")),
            ("[fd00::5%3]:9443", None),
            ("10.0.0.6:9443", None),
            ("10.0.0.5:443", None),
            ("[fd00:ec2::254]:9443", None),
            ("[::ffff:169.254.169.254]:9443", None),
            ("127.0.0.1:9443", None),
            ("8.8.8.8:9443", Some("8.8.8.8:9443")),
        ] {
            assert_eq!(
                source.authorize(candidate.parse().unwrap()),
                expected.map(|s| s.parse().unwrap()),
                "{candidate}"
            );
        }
        assert!(other.authorize("10.0.0.5:9443".parse().unwrap()).is_none());
        let literal = SourceEndpoint::check("https://[::ffff:10.0.0.5]", &[inside], &[]).unwrap();
        assert_eq!(
            literal.authorize("10.0.0.5:443".parse().unwrap()),
            Some("10.0.0.5:443".parse().unwrap())
        );
        assert!(literal.authorize("8.8.8.8:443".parse().unwrap()).is_none());
        assert!(SourceEndpoint::check("https://10.0.0.5", &[], &[]).is_none());
        for address in [
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "100.64.0.1",
            "127.0.0.1",
        ] {
            assert!(
                SourceEndpoint::check("https://in.example", &[address.parse().unwrap()], &[])
                    .is_none(),
                "{address}"
            );
        }
    }

    #[test]
    fn development_http_uses_only_explicit_loopback_ips() {
        let loopback = "127.0.0.1".parse().unwrap();
        let source = SourceEndpoint::check("http://dev.example", &[], &[loopback]).unwrap();
        assert!(!source.uses_tls());
        assert_eq!(source.port(), 80);
        assert_eq!(source.api_base_path(), "/v1");
        assert_eq!(
            source.authorize("[::ffff:127.0.0.1]:80".parse().unwrap()),
            Some("127.0.0.1:80".parse().unwrap())
        );
        for address in [
            "8.8.8.8:80",
            "10.0.0.5:80",
            "127.0.0.2:80",
            "127.0.0.1:443",
            "[::1]:80",
        ] {
            assert!(
                source.authorize(address.parse().unwrap()).is_none(),
                "{address}"
            );
        }
        assert!(SourceEndpoint::check("http://dev.example", &[], &[]).is_none());
        assert!(SourceEndpoint::check("http://8.8.8.8", &[], &[loopback]).is_none());
        assert!(
            SourceEndpoint::check(
                "http://dev.example",
                &["10.0.0.5".parse().unwrap()],
                &[loopback]
            )
            .is_none()
        );
        assert!(
            SourceEndpoint::check("https://dev.example", &[], &["8.8.8.8".parse().unwrap()])
                .is_none()
        );
    }

    #[test]
    fn ipv4_ranges_and_mapped_addresses_have_the_same_class() {
        for (first, last, expected) in [
            ("0.0.0.0", "0.255.255.255", Denied),
            ("10.0.0.0", "10.255.255.255", Internal),
            ("100.64.0.0", "100.127.255.255", Denied),
            ("127.0.0.0", "127.255.255.255", Loopback),
            ("168.63.129.16", "168.63.129.16", Denied),
            ("169.254.0.0", "169.254.255.255", Denied),
            ("172.16.0.0", "172.31.255.255", Internal),
            ("192.0.0.0", "192.0.0.255", Denied),
            ("192.0.2.0", "192.0.2.255", Denied),
            ("192.31.196.0", "192.31.196.255", Denied),
            ("192.52.193.0", "192.52.193.255", Denied),
            ("192.88.99.0", "192.88.99.255", Denied),
            ("192.168.0.0", "192.168.255.255", Internal),
            ("192.175.48.0", "192.175.48.255", Denied),
            ("198.18.0.0", "198.19.255.255", Denied),
            ("198.51.100.0", "198.51.100.255", Denied),
            ("203.0.113.0", "203.0.113.255", Denied),
            ("224.0.0.0", "239.255.255.255", Denied),
            ("240.0.0.0", "255.255.255.255", Denied),
        ] {
            let first = first.parse::<Ipv4Addr>().unwrap();
            let last = last.parse::<Ipv4Addr>().unwrap();
            for address in [first, last] {
                assert_eq!(
                    AddressClass::classify(address.into()),
                    expected,
                    "{address}"
                );
                assert_eq!(
                    AddressClass::classify(address.to_ipv6_mapped().into()),
                    expected,
                    "mapped {address}"
                );
            }
            for address in [
                u32::from(first).checked_sub(1),
                u32::from(last).checked_add(1),
            ]
            .into_iter()
            .flatten()
            .map(Ipv4Addr::from)
            {
                // マルチキャストと予約域は連続している。
                if !matches!(address.octets()[0], 239 | 240) {
                    assert_eq!(AddressClass::classify(address.into()), Public, "{address}");
                }
            }
        }
    }

    #[test]
    fn ipv6_ranges_keep_metadata_and_transition_addresses_denied() {
        for (address, expected) in [
            ("::", Denied),
            ("::1", Loopback),
            ("::8.8.8.8", Denied),
            ("64:ff9b::808:808", Denied),
            ("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("2000::", Public),
            ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Public),
            ("2001::", Denied),
            ("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("2001:200::", Public),
            ("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", Public),
            ("2001:db8::", Denied),
            ("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("2001:db9::", Public),
            ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Public),
            ("2002::", Denied),
            ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("2003::", Public),
            ("2620:4f:7fff:ffff:ffff:ffff:ffff:ffff", Public),
            ("2620:4f:8000::", Denied),
            ("2620:4f:8000:ffff:ffff:ffff:ffff:ffff", Denied),
            ("2620:4f:8001::", Public),
            ("3ffd:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Public),
            ("3ffe::", Denied),
            ("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("3fff::", Denied),
            ("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("3fff:1000::", Public),
            ("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Public),
            ("4000::", Denied),
            ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Denied),
            ("fc00::", Internal),
            ("fd00:ec2::253", Internal),
            ("fd00:ec2::254", Denied),
            ("fd00:ec2::255", Internal),
            ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Internal),
            ("fe00::", Denied),
            ("fe80::1", Denied),
            ("ff02::1", Denied),
        ] {
            assert_eq!(
                AddressClass::classify(address.parse::<IpAddr>().unwrap()),
                expected,
                "{address}"
            );
        }
    }
}
