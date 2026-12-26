//! Shodan CVEDB: what a CVE is about and how severe it is. It repeats EPSS
//! and KEV as well, which helps when those do not answer.
//!
//! Refreshed daily, and free for non-commercial use.

use std::path::Path;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::Answers;
use crate::cache::Cache;
use crate::cve::CveId;
use crate::http::Api;

const LIFETIME: Duration = Duration::from_secs(24 * 3600);

/// Most CVEs that are asked about in one run. CVEDB takes them one by one,
/// and is run for everyone at no charge.
pub const MOST: usize = 500;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Details {
    pub summary: Option<String>,
    /// From 0 to 10.
    pub cvss: Option<f64>,
    /// The version of CVSS that the score is by, such as `3`.
    pub cvss_version: Option<String>,
    pub epss: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub kev: Option<bool>,
    /// The day it was published, as `2021-12-10`.
    pub published: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    summary: Option<String>,
    cvss: Option<f64>,
    cvss_version: Option<Value>,
    epss: Option<f64>,
    ranking_epss: Option<f64>,
    kev: Option<bool>,
    published_time: Option<String>,
}

impl From<Item> for Details {
    fn from(item: Item) -> Self {
        let cvss_version = match item.cvss_version {
            Some(Value::Number(version)) => Some(version.to_string()),
            Some(Value::String(version)) => Some(version),
            _ => None,
        };
        let day = |time: String| time.get(..10).map(str::to_string);
        Details {
            summary: item.summary.filter(|summary| !summary.trim().is_empty()),
            cvss: item.cvss,
            cvss_version: cvss_version.map(|version| version.trim_end_matches(".0").to_string()),
            epss: item.epss,
            epss_percentile: item.ranking_epss,
            kev: item.kev,
            published: item.published_time.and_then(day),
        }
    }
}

pub struct CveDb {
    api: Api,
    base: String,
    cache: Cache<Option<Details>>,
}

impl CveDb {
    pub fn new(api: Api, base: &str, cache_dir: Option<&Path>) -> Self {
        CveDb {
            api,
            base: base.to_string(),
            cache: Cache::open(cache_dir, "cvedb", LIFETIME),
        }
    }

    /// The details of those of `ids` that it knows. Only the first [`MOST`]
    /// that are not in the cache are asked about.
    pub async fn details(&self, ids: &[CveId]) -> Answers<Details> {
        let mut answers = Answers::default();
        let mut missing = Vec::new();
        for id in ids {
            match self.cache.get(&id.to_string()) {
                Some(details) => answers.found.extend(details.map(|details| (*id, details))),
                None => missing.push(*id),
            }
        }
        if missing.len() > MOST {
            answers.unanswered = missing.len() - MOST;
            answers.error = Some(format!("CVEDB is asked about {MOST} new CVEs in a run"));
            missing.truncate(MOST);
        }

        let asked = join_all(missing.iter().map(|id| self.ask(*id))).await;
        for (id, details) in missing.iter().zip(asked) {
            match details {
                Ok(details) => answers.found.extend(details.map(|details| (*id, details))),
                Err(error) => {
                    answers.unanswered += 1;
                    answers.error.get_or_insert(error);
                }
            }
        }
        answers
    }

    async fn ask(&self, id: CveId) -> Result<Option<Details>, String> {
        let item: Option<Item> = self.api.get(&format!("{}/cve/{id}", self.base)).await?;
        let details = item.map(Details::from);
        self.cache.put(&id.to_string(), details.clone());
        Ok(details)
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()
    }
}
