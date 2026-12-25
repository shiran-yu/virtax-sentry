//! Which names a policy covers, and which addresses a name may lead to. Pure functions.

use core::net::Ipv4Addr;

fn no_dot(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

/// Letters, digits, `-` and `_` in labels of 1 to 63; one dot at the end may stay.
pub fn is_name(name: &str) -> bool {
    let name = no_dot(name);
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A name, `*.` and a name, or `*`.
pub fn is_pattern(pattern: &str) -> bool {
    pattern == "*" || is_name(pattern.strip_prefix("*.").unwrap_or(pattern))
}

/// `*.example.com` covers every name below example.com, not example.com itself. Case does not count.
pub fn covers(pattern: &str, name: &str) -> bool {
    if !is_name(name) || !is_pattern(pattern) {
        return false;
    }
    let name = no_dot(name).as_bytes();
    if pattern == "*" {
        return true;
    }
    match pattern.strip_prefix('*') {
        // `.example.com`, behind at least one label.
        Some(below) => {
            let below = no_dot(below).as_bytes();
            name.len() > below.len() && name[name.len() - below.len()..].eq_ignore_ascii_case(below)
        }
        None => name.eq_ignore_ascii_case(no_dot(pattern).as_bytes()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cidr {
    pub net: Ipv4Addr,
    pub bits: u8,
}

impl Cidr {
    pub const fn new(net: Ipv4Addr, bits: u8) -> Self {
        Self { net, bits }
    }

    /// `10.0.0.0/8`, or an address for itself alone.
    pub fn parse(text: &str) -> Option<Self> {
        let (net, bits) = match text.split_once('/') {
            Some((net, bits)) => (net, bits.parse().ok()?),
            None => (text, 32),
        };
        let cidr = Self::new(net.parse().ok()?, bits);
        (bits <= 32 && u32::from(cidr.net) & !cidr.mask() == 0).then_some(cidr)
    }

    const fn mask(&self) -> u32 {
        match self.bits {
            0 => 0,
            bits => u32::MAX << (32 - bits),
        }
    }

    pub fn holds(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.net) & self.mask()
    }
}

const NOT_PUBLIC: [(Cidr, &str); 13] = {
    const fn net(a: u8, b: u8, bits: u8) -> Cidr {
        Cidr::new(Ipv4Addr::new(a, b, 0, 0), bits)
    }
    [
        (net(0, 0, 8), "this host"),
        (net(10, 0, 8), "private"),
        (net(100, 64, 10), "carrier-grade NAT"),
        (net(127, 0, 8), "loopback"),
        (net(169, 254, 16), "link-local"),
        (net(172, 16, 12), "private"),
        (net(192, 168, 16), "private"),
        (net(224, 0, 4), "multicast"),
        (net(240, 0, 4), "reserved"),
        (net(198, 18, 15), "benchmarking"),
        (Cidr::new(Ipv4Addr::new(192, 0, 2, 0), 24), "documentation"),
        (
            Cidr::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            "documentation",
        ),
        (
            Cidr::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            "documentation",
        ),
    ]
};

/// Addresses of the cluster itself, which no public name should lead to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own<'a> {
    pub gateway: Ipv4Addr,
    pub machines: Cidr,
    pub services: &'a [Ipv4Addr],
    pub node: &'a [Ipv4Addr],
}

/// Why a name may not lead to `ip`. `listed` are the ranges the policy opens. An address of the
/// cluster itself has to be listed alone, as /32, so that `10.0.0.0/8` does not open it by accident.
pub fn refuse_address(ip: Ipv4Addr, own: &Own, listed: &[Cidr]) -> Option<&'static str> {
    let why = if ip == own.gateway {
        "the gateway"
    } else if own.services.contains(&ip) {
        "a service of the cluster"
    } else if own.node.contains(&ip) {
        "the node itself"
    } else if own.machines.holds(ip) {
        "in the range of the machines"
    } else {
        let (_, why) = NOT_PUBLIC.iter().find(|(cidr, _)| cidr.holds(ip))?;
        return (!listed.iter().any(|cidr| cidr.holds(ip))).then_some(why);
    };
    (!listed.contains(&Cidr::new(ip, 32))).then_some(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pattern_covers_what_it_says_and_no_more() {
        for (pattern, name, want) in [
            ("api.example.com", "API.example.com.", true),
            ("api.example.com.", "api.example.com", true),
            ("api.example.com", "x.api.example.com", false),
            ("*.example.com", "a.b.Example.com", true),
            ("*.example.com", "example.com", false),
            ("*.example.com", "evilexample.com", false),
            ("*.example.com", ".example.com", false),
            ("*", "example.com", true),
            ("*", "", false),
            ("*", "a..b", false),
            ("*", "a\nb", false),
            ("*.", "example.com", false),
            ("", "example.com", false),
            ("a.*.com", "a.b.com", false),
            ("*.example.com.", "a.example.com", true),
        ] {
            assert_eq!(covers(pattern, name), want, "{pattern:?} {name:?}");
        }
        assert!(!is_pattern("**.example.com") && !is_pattern("*example.com") && is_pattern("*"));
    }

    #[test]
    fn only_public_or_listed_addresses_are_taken() {
        let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
        let own = Own {
            gateway: ip("10.64.0.1"),
            machines: Cidr::parse("10.64.0.0/16").unwrap(),
            services: &[ip("10.65.0.9")],
            node: &[ip("192.0.2.7")],
        };
        for refused in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.31.0.1",
            "192.168.1.1",
            "198.19.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "10.64.0.1",
            "10.64.7.7",
            "10.65.0.9",
            "192.0.2.7",
            "192.0.2.8",
            "198.51.100.4",
            "203.0.113.255",
        ] {
            assert!(
                refuse_address(ip(refused), &own, &[]).is_some(),
                "{refused}"
            );
        }
        for taken in [
            "1.1.1.1",
            "100.128.0.1",
            "172.32.0.1",
            "11.0.0.1",
            "192.0.3.8",
            "198.51.101.1",
        ] {
            assert_eq!(refuse_address(ip(taken), &own, &[]), None, "{taken}");
        }
        let ten = [Cidr::parse("10.0.0.0/8").unwrap()];
        assert_eq!(refuse_address(ip("10.1.2.3"), &own, &ten), None);
        for own_address in ["10.64.0.1", "10.64.7.7", "10.65.0.9"] {
            assert!(refuse_address(ip(own_address), &own, &ten).is_some());
            let alone = [Cidr::parse(own_address).unwrap()];
            assert_eq!(refuse_address(ip(own_address), &own, &alone), None);
        }
    }

    #[test]
    fn a_range_is_written_with_its_first_address() {
        assert!(Cidr::parse("0.0.0.0/0").unwrap().holds([9, 9, 9, 9].into()));
        for bad in [
            "10.0.0.1/8",
            "10.0.0.0/33",
            "10.0.0.0/",
            "x",
            "",
            "10.0.0.0/-1",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
    }
}
