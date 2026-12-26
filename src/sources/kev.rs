//! CISA's catalog of Known Exploited Vulnerabilities (KEV): the CVEs that
//! are known to have been used in attacks.

use std::collections::HashMap;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::cache::Cache;
use crate::cve::CveId;
use crate::http::Api;

/// Short, because a CVE that was added is the most urgent news there is.
const LIFETIME: Duration = Duration::from_secs(6 * 3600);

/// The one key in the cache.
const CATALOG: &str = "catalog";

/// What the catalog says of a CVE.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    /// The day it was added, as `2021-12-10`.
    pub added: String,
    /// The day by which US agencies had to have dealt with it.
    pub due: Option<String>,
    /// Whether ransomware groups are known to use it.
    pub ransomware: bool,
    /// What CISA says to do.
    pub action: Option<String>,
}

pub type Catalog = HashMap<CveId, Entry>;

#[derive(Deserialize)]
struct File {
    count: usize,
    vulnerabilities: Vec<Item>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    #[serde(rename = "cveID")]
    cve_id: CveId,
    date_added: String,
    due_date: Option<String>,
    known_ransomware_campaign_use: Option<String>,
    required_action: Option<String>,
}

pub struct Kev {
    api: Api,
    copies: Vec<String>,
    cache: Cache<Catalog>,
}

impl Kev {
    pub fn new(api: Api, copies: &[String], cache_dir: Option<&Path>) -> Self {
        Kev {
            api,
            copies: copies.to_vec(),
            cache: Cache::open(cache_dir, "kev", LIFETIME),
        }
    }

    /// The whole catalog, from the first copy that can be read.
    pub async fn catalog(&self) -> Result<Catalog, String> {
        if let Some(catalog) = self.cache.get(CATALOG) {
            return Ok(catalog);
        }
        let mut first_error = None;
        for url in &self.copies {
            match self.read(url).await {
                Ok(catalog) => {
                    self.cache.put(CATALOG, catalog.clone());
                    return Ok(catalog);
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
        }
        Err(first_error.unwrap_or_else(|| "The KEV catalog has no address".into()))
    }

    async fn read(&self, url: &str) -> Result<Catalog, String> {
        let file: File = self
            .api
            .get(url)
            .await?
            .ok_or("The KEV catalog was not found")?;
        // A catalog with entries missing would pass them off as not
        // exploited, which is worse than having none.
        if file.vulnerabilities.is_empty() || file.vulnerabilities.len() != file.count {
            return Err("The KEV catalog came incomplete".into());
        }
        let entries = file.vulnerabilities.into_iter().map(|item| {
            let ransomware = item
                .known_ransomware_campaign_use
                .is_some_and(|usage| usage.eq_ignore_ascii_case("known"));
            let entry = Entry {
                added: item.date_added,
                due: item.due_date,
                ransomware,
                action: item.required_action,
            };
            (item.cve_id, entry)
        });
        Ok(entries.collect())
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()
    }
}
