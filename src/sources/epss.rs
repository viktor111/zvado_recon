//! EPSS, from FIRST: how likely a CVE is to be used in attacks within the
//! next 30 days. Scored anew every day.

use std::path::Path;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

use super::Answers;
use crate::cache::Cache;
use crate::cve::CveId;
use crate::http::Api;

const LIFETIME: Duration = Duration::from_secs(12 * 3600);

/// Most CVEs that are asked about in one request, which is also the most
/// that one answer holds.
const BATCH: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Score {
    /// The probability, from 0 to 1.
    pub epss: f64,
    /// The share of all CVEs that score no higher, from 0 to 1.
    pub percentile: f64,
}

#[derive(Deserialize)]
struct Page {
    data: Vec<Item>,
}

/// The numbers come as text.
#[derive(Deserialize)]
struct Item {
    cve: CveId,
    epss: String,
    percentile: String,
}

pub struct Epss {
    api: Api,
    base: String,
    cache: Cache<Option<Score>>,
}

impl Epss {
    pub fn new(api: Api, base: &str, cache_dir: Option<&Path>) -> Self {
        Epss {
            api,
            base: base.to_string(),
            cache: Cache::open(cache_dir, "epss", LIFETIME),
        }
    }

    /// The scores of those of `ids` that have one.
    pub async fn scores(&self, ids: &[CveId]) -> Answers<Score> {
        let mut answers = Answers::default();
        let mut missing = Vec::new();
        for id in ids {
            match self.cache.get(&id.to_string()) {
                Some(score) => answers.found.extend(score.map(|score| (*id, score))),
                None => missing.push(*id),
            }
        }

        let batches: Vec<&[CveId]> = missing.chunks(BATCH).collect();
        let pages = join_all(batches.iter().map(|batch| self.ask(batch))).await;
        for (batch, page) in batches.iter().zip(pages) {
            let page = match page {
                Ok(page) => page,
                Err(error) => {
                    answers.unanswered += batch.len();
                    answers.error.get_or_insert(error);
                    continue;
                }
            };
            for id in *batch {
                let score = page
                    .data
                    .iter()
                    .find(|item| item.cve == *id)
                    .and_then(score);
                self.cache.put(&id.to_string(), score);
                answers.found.extend(score.map(|score| (*id, score)));
            }
        }
        answers
    }

    async fn ask(&self, batch: &[CveId]) -> Result<Page, String> {
        let names: Vec<String> = batch.iter().map(CveId::to_string).collect();
        let url = format!("{}?limit={BATCH}&cve={}", self.base, names.join(","));
        self.api
            .get(&url)
            .await?
            .ok_or_else(|| "EPSS was not found".to_string())
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()
    }
}

fn score(item: &Item) -> Option<Score> {
    let share = |text: &str| {
        text.parse::<f64>()
            .ok()
            .filter(|share| (0.0..=1.0).contains(share))
    };
    Some(Score {
        epss: share(&item.epss)?,
        percentile: share(&item.percentile)?,
    })
}
