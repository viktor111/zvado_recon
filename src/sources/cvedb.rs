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
use crate::cache::{Cache, DAILY};
use crate::cve::CveId;
use crate::http::{Api, is_silence};

/// Most CVEs that are asked about in one run. CVEDB takes them one by one,
/// and is run for everyone at no charge.
pub const MOST: usize = 500;

/// How long a question that got no answer is not asked again. CVEDB never
/// answers about some things that it does not know.
const SILENCE: Duration = Duration::from_secs(6 * 3600);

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
    cve_id: Option<String>,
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

#[derive(Deserialize)]
struct Listing {
    cves: Vec<Item>,
}

pub struct CveDb {
    api: Api,
    /// For questions about products. It leaves some of them unanswered, which
    /// must not count against the source as a whole.
    products: Api,
    base: String,
    cache: Cache<Option<Details>>,
    listings: Cache<Vec<CveId>>,
    silent: Cache<Silence>,
}

/// A question that got no answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Silence {
    error: String,
    /// How long an answer was waited for.
    waited: Duration,
}

impl CveDb {
    pub fn new(api: Api, products: Api, base: &str, cache_dir: Option<&Path>) -> Self {
        CveDb {
            api,
            products,
            base: base.to_string(),
            cache: Cache::open(cache_dir, "cvedb", DAILY),
            listings: Cache::open(cache_dir, "cvedb-products", DAILY),
            silent: Cache::open(cache_dir, "cvedb-silent", SILENCE),
        }
    }

    /// The CVEs that are listed for a version of `product`, which is a vendor
    /// and a name as in `apache:http_server`. None are listed for a version
    /// that it does not know either, so that says little.
    pub async fn of_product(&self, product: &str, version: &str) -> Result<Vec<CveId>, String> {
        let key = format!("{product}:{version}");
        if let Some(ids) = self.listings.get(&key) {
            return Ok(ids);
        }
        if let Some(error) = self.silence(&key) {
            return Err(error);
        }
        let url = format!("{}/cves?cpe23=cpe:2.3:a:{key}&limit=1000", self.base);
        let listing: Option<Listing> = self
            .products
            .get(&url)
            .await
            .inspect_err(|error| self.keep_silence(&key, error))?;
        let mut ids = Vec::new();
        for item in listing.map(|listing| listing.cves).unwrap_or_default() {
            let id = item.cve_id.as_deref().and_then(|id| id.parse().ok());
            if let Some(id) = id {
                ids.push(id);
                self.cache.put(&CveId::to_string(&id), Some(item.into()));
            }
        }
        self.listings.put(&key, ids.clone());
        Ok(ids)
    }

    /// The details of those of `ids` that it knows. Only the first [`MOST`]
    /// that are not in the cache are asked about.
    pub async fn details(&self, ids: &[CveId]) -> Answers<Details> {
        let mut answers = Answers::default();
        let mut missing = Vec::new();
        for id in ids {
            let key = id.to_string();
            if let Some(details) = self.cache.get(&key) {
                answers.found.extend(details.map(|details| (*id, details)));
            } else if let Some(error) = self.silence(&key) {
                answers.unanswered += 1;
                answers.error.get_or_insert(error);
            } else {
                missing.push(*id);
            }
        }
        if missing.len() > MOST {
            answers.unanswered += missing.len() - MOST;
            answers.error = Some(format!("CVEDB is asked about {MOST} new CVEs in a run"));
            missing.truncate(MOST);
        }

        let asked = join_all(missing.iter().map(|id| self.ask(*id))).await;
        // When it answers about none, it is out, and may be back in a minute.
        let is_up = asked.iter().any(Result::is_ok);
        for (id, details) in missing.iter().zip(asked) {
            match details {
                Ok(details) => answers.found.extend(details.map(|details| (*id, details))),
                Err(error) => {
                    if is_up {
                        self.keep_silence(&id.to_string(), &error);
                    }
                    answers.unanswered += 1;
                    answers.error.get_or_insert(error);
                }
            }
        }
        answers
    }

    fn keep_silence(&self, key: &str, error: &str) {
        if is_silence(error) {
            let silence = Silence {
                error: error.to_string(),
                waited: self.api.timeout(),
            };
            self.silent.put(key, silence);
        }
    }

    /// The error that a question ended in before, unless there is more time
    /// for an answer now.
    fn silence(&self, key: &str) -> Option<String> {
        let silence = self.silent.get(key)?;
        (self.api.timeout() <= silence.waited).then_some(silence.error)
    }

    async fn ask(&self, id: CveId) -> Result<Option<Details>, String> {
        let item: Option<Item> = self.api.get(&format!("{}/cve/{id}", self.base)).await?;
        let details = item.map(Details::from);
        self.cache.put(&id.to_string(), details.clone());
        Ok(details)
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()?;
        self.listings.save()?;
        self.silent.save()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::cve::cve;
    use crate::http::{Settings, client};
    use crate::testing::{Server, TempDir};

    fn patient(server: &Server, timeout: Duration, cache_dir: Option<&Path>) -> CveDb {
        let settings = Settings {
            timeout,
            retries: 1,
        };
        let api = || Api::new("CVEDB", client().unwrap(), settings, 4).impatient();
        CveDb::new(api(), api(), &server.url("/cvedb"), cache_dir)
    }

    fn cvedb(server: &Server) -> CveDb {
        patient(server, Duration::from_millis(300), None)
    }

    #[tokio::test]
    async fn a_question_it_is_silent_about_is_asked_again_with_more_time() {
        let server = Server::start().await;
        let dir = TempDir::new();
        server.answer("/cvedb/cves", 0, "");
        let short = Duration::from_millis(300);
        for (timeout, asked) in [(short, 1), (short, 1), (short * 2, 2), (short, 2)] {
            let cvedb = patient(&server, timeout, Some(dir.path()));
            assert!(cvedb.of_product("a:b", "1.0.0").await.is_err());
            cvedb.save().unwrap();
            assert_eq!(server.asked("/cvedb/cves"), asked);
        }
        server.replace("/cvedb/cves", 200, r#"{"cves":[]}"#);
        let cvedb = patient(&server, short * 60, Some(dir.path()));
        assert_eq!(cvedb.of_product("a:b", "1.0.0").await, Ok(Vec::new()));
    }

    #[tokio::test]
    async fn a_question_it_is_silent_about_is_asked_once() {
        let server = Server::start().await;
        server.cvedb("CVE-2020-0001", r#"{"cvss":9.8}"#);
        server.answer("/cvedb/cve/CVE-2020-0002", 0, "");
        let cvedb = cvedb(&server);
        for _ in 0..2 {
            let ids = [cve("CVE-2020-0001"), cve("CVE-2020-0002")];
            let answers = cvedb.details(&ids).await;
            assert_eq!((answers.found.len(), answers.unanswered), (1, 1));
            assert!(answers.error.unwrap().contains("did not answer"));
        }
        assert_eq!(server.asked("/cvedb/cve/CVE-2020-0002"), 1);
    }

    #[tokio::test]
    async fn the_cves_of_a_product_come_with_their_details() {
        let server = Server::start().await;
        let body = r#"{"cves":[{"cve_id":"CVE-2019-0211","cvss":7.8,"kev":true},{"cve_id":"?"}]}"#;
        server.answer("/cvedb/cves", 200, body);
        let cvedb = cvedb(&server);
        for _ in 0..2 {
            let ids = cvedb.of_product("apache:http_server", "2.4.29").await;
            assert_eq!(ids.unwrap(), [cve("CVE-2019-0211")]);
        }
        let details = cvedb.details(&[cve("CVE-2019-0211")]).await;
        assert_eq!(details.found[&cve("CVE-2019-0211")].cvss, Some(7.8));
        assert_eq!(server.asked_in_all(), 1);
    }

    #[tokio::test]
    async fn an_outage_is_not_remembered() {
        let server = Server::start().await;
        server.answer("/cvedb/cves", 403, "");
        server.answer(
            "/cvedb/cves",
            404,
            r#"{"detail":"No information available"}"#,
        );
        let cvedb = cvedb(&server);
        assert!(cvedb.of_product("a:b", "1.0.0").await.is_err());
        assert_eq!(cvedb.of_product("a:b", "1.0.0").await, Ok(Vec::new()));
    }
}
