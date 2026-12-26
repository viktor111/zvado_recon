//! What to look up: an IP address, or a name that leads to some.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use url::Host;

/// An address or a host name given to look up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Address(IpAddr),
    /// In lower case, with international names in their ASCII form.
    Name(String),
}

impl Target {
    /// Parses an IP address, a host name, either of those with a port, or a
    /// URL. The port and the rest of a URL do not matter here and are left
    /// out.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        let mut rest = input;
        let mut is_url = false;
        // Only a leading scheme is dropped; "://" may also appear in a query.
        if let Some((scheme, after)) = rest.split_once("://")
            && !scheme.contains(['/', '?', '#'])
        {
            rest = after;
            is_url = true;
        }
        if let Some(end) = rest.find(['/', '?', '#']) {
            // Taking the first address of a range for the whole of it would
            // look like an answer about the range.
            let host = rest[..end].trim_matches(['[', ']']);
            if !is_url && host.parse::<IpAddr>().is_ok() && is_prefix_length(&rest[end..]) {
                return Err("a range of addresses, and only single ones can be looked up".into());
            }
            rest = &rest[..end];
        }
        if let Some((_, host)) = rest.rsplit_once('@') {
            rest = host;
        }

        let host = if let Some(bracketed) = rest.strip_prefix('[') {
            let (host, after) = bracketed
                .split_once(']')
                .ok_or("missing closing ']' in IPv6 address")?;
            if !after.is_empty() {
                check_port(after.strip_prefix(':').ok_or("unexpected text after ']'")?)?;
            }
            return match host.parse::<Ipv6Addr>() {
                Ok(address) => Ok(Target::Address(address.into())),
                Err(_) => Err("invalid IPv6 address".into()),
            };
        } else if let Ok(address) = rest.parse::<IpAddr>() {
            // Covers bare IPv6 addresses, whose colons separate no port.
            return Ok(Target::Address(address));
        } else if let Some((host, port)) = rest.rsplit_once(':') {
            check_port(port)?;
            host
        } else {
            rest
        };

        // Written out in full, a name ends in a dot, of which there are
        // others than the one on the keyboard: `example.com。`
        let dots = ['.', '。', '．', '｡'];
        let host = host.strip_suffix(dots).unwrap_or(host);
        if host.is_empty() {
            return Err("empty host".into());
        }
        match Host::parse(host) {
            Ok(Host::Domain(name)) if name.split('.').any(str::is_empty) => {
                Err("invalid host name".into())
            }
            Ok(Host::Domain(name)) if name.len() <= 253 => Ok(Target::Name(name)),
            Ok(Host::Domain(_)) => Err("host name is longer than 253 characters".into()),
            // `10.1` and `0x7f000001` are addresses to a browser. Here they
            // are more likely a slip than meant.
            Ok(Host::Ipv4(_)) => match host.parse::<Ipv4Addr>() {
                Ok(address) => Ok(Target::Address(address.into())),
                Err(_) => Err("an IPv4 address is written as four numbers".into()),
            },
            Ok(Host::Ipv6(_)) | Err(_) => Err("invalid host name".into()),
        }
    }

    /// The addresses to look up, lowest first and IPv4 before IPv6, so that
    /// a name gives the same ones first on every run. Only addresses on the
    /// internet are given, as the sources know of no others.
    pub async fn addresses(&self, timeout: Duration) -> Result<Vec<IpAddr>, String> {
        let name = match self {
            Target::Address(address) => {
                let address = address.to_canonical();
                return match is_public(address) {
                    true => Ok(vec![address]),
                    false => Err("not an address on the public internet, \
                                  so no public source knows of it"
                        .into()),
                };
            }
            Target::Name(name) => name,
        };

        let found = tokio::time::timeout(timeout, tokio::net::lookup_host((name.as_str(), 0)))
            .await
            .map_err(|_| {
                let seconds = timeout.as_secs();
                format!("the name could not be resolved within {seconds} s")
            })?
            .map_err(|error| format!("the name could not be resolved: {error}"))?;
        public_only(found.map(|address| address.ip()).collect())
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Address(address) => write!(f, "{address}"),
            Target::Name(name) => write!(f, "{name}"),
        }
    }
}

/// What a name resolved to, sorted, without what is not on the internet.
fn public_only(found: Vec<IpAddr>) -> Result<Vec<IpAddr>, String> {
    if found.is_empty() {
        return Err("the name has no addresses".into());
    }
    let mut public: Vec<IpAddr> = found
        .iter()
        .map(IpAddr::to_canonical)
        .filter(|address| is_public(*address))
        .collect();
    if public.is_empty() {
        let address = found[0];
        return Err(format!(
            "the name resolves to {address}, which is not on the public internet, \
             so no public source knows of it"
        ));
    }
    public.sort_unstable();
    public.dedup();
    Ok(public)
}

/// Whether `text` is the `/24` of a range.
fn is_prefix_length(text: &str) -> bool {
    text.strip_prefix('/')
        .is_some_and(|length| !length.is_empty() && length.bytes().all(|b| b.is_ascii_digit()))
}

fn check_port(port: &str) -> Result<(), String> {
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err("invalid port".into()),
        Ok(_) => Ok(()),
    }
}

/// Whether `address` is one that any host on the internet may be at, as
/// opposed to this machine, its local network, or a range set aside for
/// other uses.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        // Hosts on the internet have their addresses from 2000::/3. In it,
        // protocol assignments and documentation are set aside.
        IpAddr::V6(v6) => match v6.segments() {
            [0x2001, second, ..] if second < 0x0200 || second == 0x0db8 => false,
            [0x3fff, second, ..] if second < 0x1000 => false,
            [first, ..] => (first & 0xe000) == 0x2000,
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_documentation()
        // "This network", and the reserved block that ends in broadcast.
        || a == 0
        || a >= 240
        // Shared address space of carrier-grade NAT.
        || (a == 100 && (64..128).contains(&b))
        // Protocol assignments and benchmarking.
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..20).contains(&b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(input: &str) -> String {
        Target::parse(input).unwrap().to_string()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn addresses_are_read_in_every_form() {
        for (input, expected) in [
            ("1.1.1.1", "1.1.1.1"),
            (" 1.1.1.1:443 ", "1.1.1.1"),
            ("https://1.1.1.1/dns-query", "1.1.1.1"),
            ("2606:4700:4700::1111", "2606:4700:4700::1111"),
            ("[2606:4700:4700::1111]", "2606:4700:4700::1111"),
            ("[2606:4700:4700::1111]:443", "2606:4700:4700::1111"),
            (
                "https://[2606:4700:4700::1111]:8443/x",
                "2606:4700:4700::1111",
            ),
        ] {
            let target = Target::parse(input).unwrap();
            assert!(matches!(target, Target::Address(_)), "{input}");
            assert_eq!(target.to_string(), expected, "{input}");
        }
    }

    #[test]
    fn names_are_reduced_to_the_host() {
        for (input, expected) in [
            ("Example.COM", "example.com"),
            ("example.com.", "example.com"),
            ("example.com:8443", "example.com"),
            ("https://user:pw@example.com:8443/a?b=c#d", "example.com"),
            ("example.com/?next=https://other.test/", "example.com"),
            ("münchen.de", "xn--mnchen-3ya.de"),
            ("例え。test。", "xn--r8jz45g.test"),
        ] {
            assert_eq!(parse(input), expected, "{input}");
        }
    }

    #[test]
    fn unusable_input_is_refused() {
        for input in [
            "",
            "  ",
            ":443",
            "example.com:",
            "example.com:0",
            "example.com:https",
            "[::1",
            "[::1]x",
            "[example.com]",
            ".",
            "example.com..",
            "example.com。.",
            "a..test",
            "a b.test",
            "a\x1b[2J.test",
            "10.1",
            "0x7f000001",
            "1.2.3.4.5",
            "999.1.1.1",
        ] {
            assert!(Target::parse(input).is_err(), "{input:?}");
        }
        assert!(Target::parse(&"a".repeat(254)).is_err());
    }

    #[test]
    fn a_range_is_not_taken_for_its_first_address() {
        for input in ["45.33.32.0/19", "2606:4700::/32"] {
            let error = Target::parse(input).unwrap_err();
            assert!(error.contains("range"), "{input}: {error}");
        }
        assert_eq!(parse("http://1.1.1.1/24"), "1.1.1.1");
        assert_eq!(parse("example.com/24"), "example.com");
    }

    #[test]
    fn only_addresses_on_the_internet_are_public() {
        for address in [
            "1.1.1.1",
            "45.33.32.156",
            "100.63.0.1",
            "2606:4700::1",
            "2a01:4f8::1",
        ] {
            assert!(is_public(ip(address)), "{address}");
        }
        for address in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip(address)), "{address}");
        }
    }

    #[test]
    fn resolved_addresses_are_sorted_and_the_private_ones_left_out() {
        let found = ["2606:4700::2", "9.9.9.9", "10.0.0.1", "1.1.1.1", "9.9.9.9"].map(ip);
        assert_eq!(
            public_only(found.to_vec()).unwrap(),
            ["1.1.1.1", "9.9.9.9", "2606:4700::2"].map(ip)
        );
        let error = public_only(vec![ip("192.168.1.10")]).unwrap_err();
        assert!(error.contains("192.168.1.10"), "{error}");
        assert!(public_only(Vec::new()).is_err());
    }

    #[tokio::test]
    async fn a_private_address_is_refused_before_anything_is_asked() {
        let target = Target::parse("192.168.1.10").unwrap();
        assert!(target.addresses(Duration::from_secs(1)).await.is_err());
        // An IPv4 address in IPv6 clothing is still that address.
        let target = Target::parse("::ffff:10.0.0.1").unwrap();
        assert!(target.addresses(Duration::from_secs(1)).await.is_err());
        let target = Target::parse("::ffff:1.1.1.1").unwrap();
        let found = target.addresses(Duration::from_secs(1)).await.unwrap();
        assert_eq!(found, [ip("1.1.1.1")]);
    }
}
