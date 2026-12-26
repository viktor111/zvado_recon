//! Shodan InternetDB: what Shodan's scans saw at an address.
//!
//! Refreshed about once a week, and free for non-commercial use.

use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cache::Cache;
use crate::http::Api;

const LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// What was seen at one address.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Host {
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub hostnames: Vec<String>,
    /// The software that was recognised, as CPE names.
    #[serde(default)]
    pub cpes: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Mostly CVEs, but not only.
    #[serde(default)]
    pub vulns: Vec<String>,
}

pub struct InternetDb {
    api: Api,
    base: String,
    cache: Cache<Option<Host>>,
}

impl InternetDb {
    pub fn new(api: Api, base: &str, cache_dir: Option<&Path>) -> Self {
        InternetDb {
            api,
            base: base.to_string(),
            cache: Cache::open(cache_dir, "internetdb", LIFETIME),
        }
    }

    /// What is known of `address`, or `None` when nothing is.
    pub async fn host(&self, address: IpAddr) -> Result<Option<Host>, String> {
        let key = address.to_string();
        if let Some(host) = self.cache.get(&key) {
            return Ok(host);
        }
        let host: Option<Host> = self.api.get(&format!("{}/{key}", self.base)).await?;
        self.cache.put(&key, host.clone());
        Ok(host)
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()
    }
}

/// A CPE name as people would write it: `apache http server 2.4.7` for
/// `cpe:/a:apache:http_server:2.4.7`.
pub fn software(cpe: &str) -> Option<String> {
    let fields = cpe
        .strip_prefix("cpe:2.3:")
        .or_else(|| cpe.strip_prefix("cpe:/"))?;
    let mut fields = fields.split(':').skip(1).map(readable);
    let vendor = fields.next().filter(|vendor| !vendor.is_empty())?;
    let product = fields.next().filter(|product| !product.is_empty())?;
    let version = fields.next().unwrap_or_default();

    let mut name = match product.starts_with(&vendor) {
        true => product,
        false => format!("{vendor} {product}"),
    };
    if !version.is_empty() {
        name = format!("{name} {version}");
    }
    Some(name)
}

/// A field of a CPE name without its escapes. Empty when it says nothing.
fn readable(field: &str) -> String {
    if matches!(field, "*" | "-") {
        return String::new();
    }
    let field = field.replace('_', " ").replace('\\', "");
    // The older form writes punctuation as in URLs: `%2b` for a plus.
    let mut parts = field.split('%');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let code = part
            .get(..2)
            .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            .filter(u8::is_ascii_graphic);
        match code {
            Some(byte) => {
                out.push(char::from(byte));
                out.push_str(&part[2..]);
            }
            None => {
                out.push('%');
                out.push_str(part);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_is_named_as_people_would() {
        for (cpe, name) in [
            (
                "cpe:/a:apache:http_server:2.4.7",
                "apache http server 2.4.7",
            ),
            ("cpe:/a:openbsd:openssh:6.6.1p1", "openbsd openssh 6.6.1p1"),
            ("cpe:/a:ntp:ntp:3", "ntp 3"),
            ("cpe:/o:canonical:ubuntu_linux", "canonical ubuntu linux"),
            ("cpe:/a:cloudflare:cloudflare", "cloudflare"),
            ("cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*", "f5 nginx 1.18.0"),
            (
                "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
                "linux kernel",
            ),
            ("cpe:/a:gnu:libstdc%2b%2b:4.9", "gnu libstdc++ 4.9"),
            ("cpe:/a:x:odd%zz%1b%", "x odd%zz%1b%"),
        ] {
            assert_eq!(software(cpe).as_deref(), Some(name), "{cpe}");
        }
        for cpe in ["", "nginx", "cpe:/", "cpe:/a", "cpe:/a:apache", "cpe:/a::x"] {
            assert_eq!(software(cpe), None, "{cpe}");
        }
    }
}
