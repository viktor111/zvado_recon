//! OSV.dev: which versions of a package have known vulnerabilities, as its
//! registry, GitHub, RustSec, Bitnami and others report them.
//!
//! Free for any use, without a key.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cache::Cache;
use crate::http::Api;
use crate::version;

/// Advisories are added as they come in.
const LIFETIME: Duration = Duration::from_secs(6 * 3600);

/// Most packages that OSV takes in one question.
const BATCH: usize = 1000;

/// Up to this many packages are asked about one by one. With more, it is
/// asked first which of them have anything.
const FEW: usize = 8;

/// Most pages that are read about one package.
const MAX_PAGES: usize = 10;

/// Most advisories that are read about one package. Drupal, which has more
/// than most, has 136 on one version.
const MAX_ADVISORIES: usize = 5000;

/// Longest description that is kept, in characters.
const MAX_SUMMARY: usize = 400;

/// One version of a package.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Package {
    /// As OSV calls it, such as `npm`.
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
}

impl Package {
    pub fn new(ecosystem: &'static str, name: &str, version: &str) -> Package {
        Package {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
        }
    }

    fn key(&self) -> String {
        format!("{}/{}@{}", self.ecosystem, self.name, self.version)
    }

    fn question(&self) -> Value {
        json!({
            "package": {"ecosystem": self.ecosystem, "name": self.name},
            "version": self.version,
        })
    }
}

/// In the order from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Low,
    Moderate,
    High,
    Critical,
}

impl Severity {
    fn from_word(word: &str) -> Option<Severity> {
        match word.to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "moderate" | "medium" => Some(Severity::Moderate),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }

    /// As CVSS itself puts its scores into words.
    pub fn from_cvss(score: f64) -> Severity {
        match score {
            9.0.. => Severity::Critical,
            7.0.. => Severity::High,
            4.0.. => Severity::Moderate,
            _ => Severity::Low,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Moderate => "moderate",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// What one body says of a vulnerability in a package. Several may report the
/// same one, each under an ID of its own.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    pub severity: Option<Severity>,
    /// The day it was published, as `2021-12-10`.
    pub published: Option<String>,
    /// The first version after the one asked about that is not affected.
    pub fixed: Option<String>,
    /// All versions that are, as far as they are given from one to another
    /// and not one by one.
    pub affected: Vec<Span>,
    /// For what is no vulnerability by itself, what it is, such as
    /// `unmaintained`.
    pub informational: Option<String>,
}

/// Versions in a row that are affected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Span {
    /// `0` for the first there was.
    pub from: String,
    pub end: End,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum End {
    /// The first version that is not affected any more.
    Fixed(String),
    /// The last one that is.
    Last(String),
    Open,
}

impl Span {
    fn has(&self, version: &str) -> bool {
        let is_after = |other: &str| version::compare(version, other);
        (self.from == "0" || is_after(&self.from).is_ge())
            && match &self.end {
                End::Fixed(fixed) => is_after(fixed).is_lt(),
                End::Last(last) => is_after(last).is_le(),
                End::Open => true,
            }
    }
}

impl Advisory {
    /// Everything that the vulnerability is known as.
    pub fn names(&self) -> impl Iterator<Item = String> {
        std::iter::once(&self.id).chain(&self.aliases).cloned()
    }

    /// Whether it says that the package itself is made to do harm.
    pub fn is_malicious(&self) -> bool {
        self.names().any(|name| name.starts_with("MAL-"))
    }

    /// Whether `version` is among those affected, as far as they are given
    /// from one to another.
    pub fn affects(&self, version: &str) -> bool {
        self.affected.iter().any(|span| span.has(version))
    }

    /// The versions that are named as the first without it, one for each line
    /// of versions.
    pub fn fixes(&self) -> impl Iterator<Item = &str> {
        self.affected.iter().filter_map(|span| match &span.end {
            End::Fixed(fixed) => Some(fixed.as_str()),
            End::Last(_) | End::Open => None,
        })
    }

    /// Whether `version` is the one with the fix, but for the day that it was
    /// built. A server that runs Jetty `9.4.51.v20230217` says `9.4.51`,
    /// which OSV takes for an earlier one.
    fn is_fixed_in(&self, version: &str) -> bool {
        let is_same = |fixed: &str| fixed != version && version::compare(fixed, version).is_eq();
        !self.affects(version) && self.fixes().any(is_same)
    }
}

#[derive(Deserialize)]
struct BatchReply {
    #[serde(default)]
    results: Vec<Hits>,
}

#[derive(Deserialize)]
struct Hits {
    #[serde(default)]
    vulns: Vec<Value>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Reply {
    #[serde(default)]
    vulns: Vec<Record>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(default)]
    aliases: Vec<String>,
    summary: Option<String>,
    details: Option<String>,
    published: Option<String>,
    withdrawn: Option<String>,
    #[serde(default)]
    affected: Vec<Affected>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Deserialize)]
struct Affected {
    package: Option<Named>,
    #[serde(default)]
    ranges: Vec<Range>,
    #[serde(default)]
    database_specific: Value,
}

#[derive(Deserialize)]
struct Named {
    ecosystem: String,
    name: String,
}

#[derive(Deserialize)]
struct Range {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<BTreeMap<String, Value>>,
}

impl Range {
    fn spans(&self) -> Vec<Span> {
        // In the order in which they take effect at one and the same version.
        const KINDS: [&str; 3] = ["fixed", "introduced", "last_affected"];
        let mut events: Vec<(&str, usize)> = self
            .events
            .iter()
            .flatten()
            .filter_map(|(event, version)| {
                let kind = KINDS.iter().position(|kind| kind == event)?;
                Some((version.as_str()?, kind))
            })
            .collect();
        events.sort_by(|a, b| {
            let is_later = |version: &str| version != "0";
            let by_version = || version::compare(a.0, b.0);
            let by_start = is_later(a.0).cmp(&is_later(b.0));
            by_start.then_with(by_version).then(a.1.cmp(&b.1))
        });
        let mut spans = Vec::new();
        let mut from: Option<&str> = None;
        for (version, kind) in events {
            let end = match KINDS[kind] {
                "introduced" => {
                    from.get_or_insert(version);
                    continue;
                }
                "fixed" => End::Fixed(version.to_string()),
                _ => End::Last(version.to_string()),
            };
            spans.extend(from.take().map(|from| Span {
                from: from.to_string(),
                end,
            }));
        }
        spans.extend(from.map(|from| Span {
            from: from.to_string(),
            end: End::Open,
        }));
        spans
    }
}

impl Record {
    fn into_advisory(self, package: &Package) -> Advisory {
        let affected: Vec<&Affected> = self
            .affected
            .iter()
            .filter(|affected| {
                affected.package.as_ref().is_some_and(|named| {
                    named.ecosystem == package.ecosystem
                        && named.name.eq_ignore_ascii_case(&package.name)
                })
            })
            .collect();
        let spans = affected
            .iter()
            .flat_map(|affected| &affected.ranges)
            .filter(|range| range.kind != "GIT")
            .flat_map(Range::spans)
            .collect();
        let informational = affected
            .iter()
            .find_map(|affected| affected.database_specific["informational"].as_str());
        let has_text = |text: &String| !text.trim().is_empty();
        let summary = self.summary.filter(has_text);
        let summary = summary.or_else(|| self.details.filter(has_text));
        let mut advisory = Advisory {
            fixed: None,
            affected: spans,
            informational: informational.map(str::to_string),
            severity: self.database_specific["severity"]
                .as_str()
                .and_then(Severity::from_word),
            summary: summary.map(|summary| summary.chars().take(MAX_SUMMARY).collect()),
            published: self
                .published
                .and_then(|time| time.get(..10).map(str::to_string)),
            aliases: self.aliases,
            id: self.id,
        };
        // Of the versions that end a span, the closest is the end of the one
        // that this version is in.
        let fixed = advisory
            .fixes()
            .filter(|fixed| version::compare(fixed, &package.version).is_gt())
            .filter(|fixed| !advisory.affects(fixed))
            .min_by(|a, b| version::compare(a, b));
        advisory.fixed = fixed.map(str::to_string);
        advisory
    }
}

/// What was found out about some packages.
#[derive(Default)]
pub struct Checked {
    /// The advisories for each package that there was an answer about.
    pub found: HashMap<Package, Vec<Advisory>>,
    /// The first reason why there was none about another.
    pub error: Option<String>,
}

pub struct Osv {
    api: Api,
    base: String,
    cache: Cache<Vec<Advisory>>,
}

impl Osv {
    pub fn new(api: Api, base: &str, cache_dir: Option<&Path>) -> Self {
        Osv {
            api,
            base: base.to_string(),
            cache: Cache::open(cache_dir, "osv", LIFETIME),
        }
    }

    pub async fn look_up(&self, packages: &[Package]) -> Checked {
        let mut checked = Checked::default();
        let mut missing = Vec::new();
        for package in packages {
            match self.cache.get(&package.key()) {
                Some(advisories) => {
                    checked.found.insert(package.clone(), advisories);
                }
                None => missing.push(package),
            }
        }

        let mut to_ask = Vec::new();
        if missing.len() <= FEW {
            to_ask = missing;
        } else {
            let batches = missing.chunks(BATCH);
            for (batch, hits) in
                join_all(batches.map(async |batch| (batch, self.have_any(batch).await))).await
            {
                match hits {
                    Ok(hits) => {
                        for (package, has_any) in batch.iter().zip(hits) {
                            if has_any {
                                to_ask.push(*package);
                            } else {
                                self.cache.put(&package.key(), Vec::new());
                                checked.found.insert((*package).clone(), Vec::new());
                            }
                        }
                    }
                    Err(error) => {
                        checked.error.get_or_insert(error);
                    }
                }
            }
        }

        let asked = join_all(to_ask.iter().map(|package| self.advisories(package))).await;
        for (package, advisories) in to_ask.into_iter().zip(asked) {
            match advisories {
                Ok(advisories) => {
                    self.cache.put(&package.key(), advisories.clone());
                    checked.found.insert(package.clone(), advisories);
                }
                Err(error) => {
                    checked.error.get_or_insert(error);
                }
            }
        }
        checked
    }

    /// Whether there is anything about each of `packages`.
    async fn have_any(&self, packages: &[&Package]) -> Result<Vec<bool>, String> {
        let questions: Vec<Value> = packages.iter().map(|package| package.question()).collect();
        let url = format!("{}/v1/querybatch", self.base);
        let reply: Option<BatchReply> = self.api.post(&url, &json!({"queries": questions})).await?;
        let results = reply.map(|reply| reply.results).unwrap_or_default();
        // The answers are told apart by their order alone.
        if results.len() != packages.len() {
            return Err("OSV did not answer about every package".into());
        }
        Ok(results
            .iter()
            .map(|hits| !hits.vulns.is_empty() || hits.next_page_token.is_some())
            .collect())
    }

    async fn advisories(&self, package: &Package) -> Result<Vec<Advisory>, String> {
        let url = format!("{}/v1/query", self.base);
        let mut question = package.question();
        let mut advisories = Vec::new();
        for _ in 0..MAX_PAGES {
            let reply: Option<Reply> = self.api.post(&url, &question).await?;
            let Some(reply) = reply else {
                return Err("OSV answered 404 Not Found".into());
            };
            let current = reply
                .vulns
                .into_iter()
                .filter(|record| record.withdrawn.is_none());
            advisories.extend(current.map(|record| record.into_advisory(package)));
            if advisories.len() > MAX_ADVISORIES {
                break;
            }
            match reply.next_page_token.filter(|token| !token.is_empty()) {
                Some(token) => question["page_token"] = token.into(),
                None => {
                    if package.ecosystem == "Maven" {
                        advisories.retain(|advisory| !advisory.is_fixed_in(&package.version));
                    }
                    return Ok(advisories);
                }
            }
        }
        Err(format!("OSV has more on {} than is read", package.name))
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Server, sources};

    const RECORD: &str = r#"{
        "id": "GHSA-aaaa", "aliases": ["CVE-2020-0001"], "summary": " ", "details": "Long\ntext",
        "published": "2020-04-29T22:18:55Z", "database_specific": {"severity": "MODERATE"},
        "affected": [
            {"package": {"ecosystem": "npm", "name": "other"},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.1"}]}]},
            {"package": {"ecosystem": "npm", "name": "jQuery"},
             "ranges": [
                {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "9bcd1f"}]},
                {"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.8.0"}]},
                {"type": "SEMVER", "events": [{"introduced": "1.9.0"}, {"fixed": "1.12.0"}]},
                {"type": "SEMVER", "events": [{"introduced": "2.0.0"}, {"fixed": "2.2.0"}]}]}
        ]}"#;

    fn jquery() -> Package {
        Package::new("npm", "jquery", "1.9.0")
    }

    #[tokio::test]
    async fn the_fix_is_the_one_of_the_same_line() {
        let server = Server::start().await;
        server.answer("/osv/v1/query", 200, &format!(r#"{{"vulns":[{RECORD}]}}"#));
        let checked = sources(&server, None).osv.look_up(&[jquery()]).await;
        let advisory = &checked.found[&jquery()][0];
        assert_eq!(advisory.fixed.as_deref(), Some("1.12.0"));
        assert_eq!(advisory.severity, Some(Severity::Moderate));
        assert_eq!(advisory.summary.as_deref(), Some("Long\ntext"));
        assert_eq!(advisory.published.as_deref(), Some("2020-04-29"));
    }

    #[test]
    fn ranges_are_read_whatever_order_they_are_in() {
        let spans = |events: &str| -> Vec<String> {
            let json = format!(r#"{{"type":"SEMVER","events":[{events}]}}"#);
            let range: Range = serde_json::from_str(&json).unwrap();
            let shown = range.spans().into_iter().map(|span| match span.end {
                End::Fixed(fixed) => format!("{}..{fixed}", span.from),
                End::Last(last) => format!("{}..={last}", span.from),
                End::Open => format!("{}..", span.from),
            });
            shown.collect()
        };
        for (events, expected) in [
            (r#"{"introduced":"0"}"#, &["0.."][..]),
            (
                r#"{"introduced":"2.0.0"},{"fixed":"2.1.0"},{"fixed":"1.10.0"},{"introduced":"1.9.0"}"#,
                &["1.9.0..1.10.0", "2.0.0..2.1.0"],
            ),
            (
                r#"{"introduced":"4.4.2"},{"last_affected":"4.4.2"}"#,
                &["4.4.2..=4.4.2"],
            ),
            (r#"{"fixed":"1.0.0"},{"limit":"2.0.0"}"#, &[]),
        ] {
            assert_eq!(spans(events), expected, "{events}");
        }
    }

    #[tokio::test]
    async fn a_server_that_leaves_out_the_day_has_the_fix() {
        let server = Server::start().await;
        let record = |id: &str, fixed: &str| {
            format!(
                r#"{{"id":"{id}","affected":[{{"package":{{"ecosystem":"Maven","name":"a:b"}},"ranges":[
                    {{"type":"ECOSYSTEM","events":[{{"introduced":"9.0.0"}},{{"fixed":"{fixed}"}}]}},
                    {{"type":"ECOSYSTEM","events":[{{"introduced":"10.0.0"}},{{"fixed":"10.0.14"}}]}}]}}]}}"#
            )
        };
        let records = [
            record("A", "9.4.51.v20230217"),
            record("B", "9.4.52.v20230823"),
        ];
        let body = format!(r#"{{"vulns":[{}]}}"#, records.join(","));
        server.answer("/osv/v1/query", 200, &body);
        let jetty = Package::new("Maven", "a:b", "9.4.51");
        let checked = sources(&server, None)
            .osv
            .look_up(std::slice::from_ref(&jetty))
            .await;
        let found: Vec<(&str, Option<&str>)> = checked.found[&jetty]
            .iter()
            .map(|advisory| (advisory.id.as_str(), advisory.fixed.as_deref()))
            .collect();
        assert_eq!(found, [("B", Some("9.4.52.v20230823"))]);
    }

    #[tokio::test]
    async fn all_pages_are_read_and_what_was_withdrawn_is_left_out() {
        let server = Server::start().await;
        let first = r#"{"vulns":[{"id":"A"},{"id":"B","withdrawn":"2024-01-01T00:00:00Z"}],"next_page_token":"more"}"#;
        server.answer("/osv/v1/query", 200, first);
        server.answer_about(
            "/osv/v1/query",
            "page_token",
            200,
            r#"{"vulns":[{"id":"C"}]}"#,
        );
        let checked = sources(&server, None).osv.look_up(&[jquery()]).await;
        let ids: Vec<&str> = checked.found[&jquery()]
            .iter()
            .map(|advisory| advisory.id.as_str())
            .collect();
        assert_eq!(ids, ["A", "C"]);
    }

    #[tokio::test]
    async fn of_many_packages_only_those_with_something_are_asked_about() {
        let packages: Vec<Package> = (0..20)
            .map(|number| Package::new("npm", &format!("package-{number:02}"), "1.0.0"))
            .collect();
        let server = Server::start().await;
        let mut hits = vec!["{}"; 20];
        hits[7] = r#"{"vulns":[{"id":"A","modified":"x"}]}"#;
        hits[9] = r#"{"next_page_token":"more"}"#;
        let body = format!(r#"{{"results":[{}]}}"#, hits.join(","));
        server.answer("/osv/v1/querybatch", 200, &body);
        server.answer("/osv/v1/query", 200, "{}");
        server.answer_about(
            "/osv/v1/query",
            "package-07",
            200,
            r#"{"vulns":[{"id":"A"}]}"#,
        );
        let osv = sources(&server, None).osv;
        for _ in 0..2 {
            let checked = osv.look_up(&packages).await;
            assert_eq!(checked.found.len(), 20);
            assert_eq!(checked.found[&packages[7]][0].id, "A");
            assert!(checked.error.is_none());
        }
        assert_eq!(server.asked("/osv/v1/querybatch"), 1);
        assert_eq!(server.asked("/osv/v1/query"), 2);
    }

    #[tokio::test]
    async fn no_answer_is_not_the_same_as_nothing_known() {
        let packages: Vec<Package> = (0..20)
            .map(|number| Package::new("npm", &format!("package-{number}"), "1.0.0"))
            .collect();
        // One answer too few, and it is not known whose is missing.
        let short = format!(r#"{{"results":[{}]}}"#, vec!["{}"; 19].join(","));
        for (status, body) in [(403, ""), (200, short.as_str()), (200, "[]"), (404, "{}")] {
            let server = Server::start().await;
            server.answer("/osv/v1/querybatch", status, body);
            let checked = sources(&server, None).osv.look_up(&packages).await;
            assert!(
                checked.found.is_empty() && checked.error.is_some(),
                "{status}"
            );
            server.answer("/osv/v1/query", status, "[");
            let checked = sources(&server, None).osv.look_up(&packages[..1]).await;
            assert!(
                checked.found.is_empty() && checked.error.is_some(),
                "{status}"
            );
        }
    }
}
