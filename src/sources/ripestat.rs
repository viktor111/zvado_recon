//! RIPEstat: which network an address belongs to.
//!
//! Commercial use needs the RIPE NCC's written permission.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::cache::Cache;
use crate::http::Api;

/// Networks change hands rarely.
const LIFETIME: Duration = Duration::from_secs(7 * 24 * 3600);

/// Blocks that are asked about at the same time. RIPEstat turns away more
/// than 8 requests at a time.
const AT_ONCE: usize = 4;

/// Networks that stand in front of other people's sites, by their number.
const CDNS: &[(u32, &str)] = &[
    (13335, "Cloudflare"),
    (209242, "Cloudflare"),
    (54113, "Fastly"),
    (16625, "Akamai"),
    (20940, "Akamai"),
    (19551, "Imperva"),
    (30148, "Sucuri"),
    (60068, "CDN77"),
    (200325, "bunny.net"),
];

/// The network that an address is reached through.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Network {
    /// The block of addresses, as `45.33.32.0/19`.
    pub prefix: String,
    /// Who announces the block. Usually one, and none for a block that is
    /// not in use.
    pub announced_by: Vec<Holder>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Holder {
    pub asn: u32,
    #[serde(rename = "holder")]
    pub name: String,
}

impl Network {
    /// The CDN that the network belongs to, if it is a known one.
    pub fn cdn(&self) -> Option<&'static str> {
        self.announced_by.iter().find_map(|holder| {
            CDNS.iter()
                .find(|(asn, _)| *asn == holder.asn)
                .map(|(_, name)| *name)
        })
    }
}

impl Holder {
    /// The name without the short code that comes before it in most:
    /// `Akamai Connected Cloud` for `AKAMAI-LINODE-AP - Akamai Connected
    /// Cloud`.
    pub fn display_name(&self) -> &str {
        match self.name.split_once(" - ") {
            Some((_, name)) if !name.trim().is_empty() => name.trim(),
            _ => self.name.trim(),
        }
    }
}

#[derive(Deserialize)]
struct Reply {
    data: Overview,
}

#[derive(Deserialize)]
struct Overview {
    resource: String,
    announced: bool,
    #[serde(default)]
    asns: Vec<Holder>,
}

pub struct RipeStat {
    api: Api,
    base: String,
    cache: Cache<Network>,
    permits: Semaphore,
}

impl RipeStat {
    pub fn new(api: Api, base: &str, cache_dir: Option<&Path>) -> Self {
        RipeStat {
            api,
            base: base.to_string(),
            cache: Cache::open(cache_dir, "ripestat", LIFETIME),
            permits: Semaphore::new(AT_ONCE),
        }
    }

    pub async fn network(&self, address: IpAddr) -> Result<Network, String> {
        let key = block(address);
        // Waited for before looking in the cache, so that of many addresses
        // in one block most find there what the first ones asked for.
        let _permit = self.permits.acquire().await.expect("never closed");
        if let Some(network) = self.cache.get(&key) {
            return Ok(network);
        }
        // RIPE asks programs to say who they are with `sourceapp`.
        let url = format!(
            "{}/prefix-overview/data.json?sourceapp=zrecon&resource={address}",
            self.base
        );
        let reply: Reply = self.api.get(&url).await?.ok_or("RIPEstat was not found")?;
        let network = Network {
            prefix: reply.data.resource,
            announced_by: match reply.data.announced {
                true => reply.data.asns,
                false => Vec::new(),
            },
        };
        self.cache.put(&key, network.clone());
        Ok(network)
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()
    }
}

/// The smallest block that networks announce to each other, which is
/// therefore all in one network: `45.33.32.0/24` for `45.33.32.156`.
fn block(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{}/24", Ipv4Addr::new(a, b, c, 0))
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("{}/48", Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(asn: u32, name: &str) -> Holder {
        Holder {
            asn,
            name: name.into(),
        }
    }

    #[test]
    fn neighbours_are_in_one_block() {
        for (address, expected) in [
            ("45.33.32.156", "45.33.32.0/24"),
            ("45.33.32.1", "45.33.32.0/24"),
            ("2600:3c01::f03c:91ff:fe18:bb2f", "2600:3c01::/48"),
        ] {
            assert_eq!(block(address.parse().unwrap()), expected);
        }
    }

    #[test]
    fn a_holder_is_shown_by_its_name() {
        for (name, shown) in [
            (
                "AKAMAI-LINODE-AP - Akamai Connected Cloud",
                "Akamai Connected Cloud",
            ),
            ("CDN77 Datacamp Limited", "CDN77 Datacamp Limited"),
            ("X - ", "X -"),
        ] {
            assert_eq!(holder(1, name).display_name(), shown);
        }
    }

    #[test]
    fn a_cdn_is_told_from_the_hosting_of_the_same_company() {
        let network = |asn| Network {
            prefix: "192.0.2.0/24".into(),
            announced_by: vec![holder(asn, "x")],
        };
        assert_eq!(network(13335).cdn(), Some("Cloudflare"));
        assert_eq!(network(20940).cdn(), Some("Akamai"));
        // Linode, which Akamai owns, rents out servers.
        assert_eq!(network(63949).cdn(), None);
    }
}
