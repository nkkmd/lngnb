//! 選択的複製の接続先判定（仕様付録A10.4、lngnb-egress-1）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
    use std::net::{IpAddr, Ipv4Addr};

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
