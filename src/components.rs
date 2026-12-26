//! Looking up the software that something is made of: what is known of each
//! version, and which version is rid of it.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use futures_util::future::join_all;
use serde::Serialize;

use crate::Sources;
use crate::cve::CveId;
use crate::host::Status;
use crate::sources::kev::Entry;
use crate::sources::osv::{Advisory, Package, Severity};
use crate::version;
use crate::vuln::{FailOn, Tier, Vuln, count};

/// The last year whose CVEs are taken from CVEDB. The database that OSV has
/// on server software starts in 2020, and is more exact from then on.
const LAST_OLD_YEAR: u16 = 2020;

/// Says why what is listed for a server may not be there.
pub const UNPROVEN: &str = "This goes by version numbers. Distributions fix vulnerabilities without \
    changing the number, so one that is listed may be fixed already.";

/// Some software to look up.
#[derive(Debug, Clone, PartialEq)]
pub struct Wanted {
    pub name: String,
    pub version: String,
    /// Where it was found, if not at the target itself.
    pub at: Vec<String>,
    /// What it is called in OSV. Some comes in several packages.
    pub packages: Vec<Package>,
    /// Where to look for CVEs that OSV does not go back to.
    pub old: Option<Old>,
    /// Whether distributions ship it with fixes of their own.
    pub is_distributed: bool,
}

/// Software in CVEDB.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Old {
    /// The vendor and the name, as in `apache:http_server`.
    pub product: &'static str,
    /// The year of the first CVEs to believe. Some earlier ones are listed
    /// for every version there is.
    pub from: u16,
}

/// Why some software could not be looked up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Why {
    NoVersion,
    /// As `3` for what is `3.7.1`.
    NotExact,
    NotCovered,
    /// From a repository or a registry of someone's own.
    Elsewhere,
}

impl Why {
    pub fn label(self) -> &'static str {
        match self {
            Why::NoVersion => "no version",
            Why::NotExact => "version not exact",
            Why::NotCovered => "no source covers it",
            Why::Elsewhere => "not from the public registry",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Unchecked {
    pub why: Why,
    pub name: String,
    pub version: Option<String>,
}

/// Something made of software, or why it is not known what of.
#[derive(Debug, Default)]
pub struct Request {
    pub target: String,
    pub wanted: Vec<Wanted>,
    pub unchecked: Vec<Unchecked>,
    pub error: Option<String>,
}

/// A vulnerability in some software.
#[derive(Debug, Clone, Serialize)]
pub struct Flaw {
    /// The CVE, or the ID of an advisory if there is none.
    pub id: String,
    /// What else it is called.
    pub aliases: Vec<String>,
    pub status: Tier,
    /// Whether it is in the KEV catalog. `None` when no source could say.
    pub exploited: Option<bool>,
    /// Whether the package itself is made to do harm.
    pub malicious: bool,
    pub kev: Option<Entry>,
    pub epss: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub cvss: Option<f64>,
    pub severity: Option<Severity>,
    pub published: Option<String>,
    /// The closest later version without it.
    pub fixed: Option<String>,
    pub summary: Option<String>,
}

impl Flaw {
    /// Orders by urgency, the most urgent first. Among those that are neither
    /// exploited nor likely to be, severity counts before the EPSS score:
    /// many advisories have no CVE, and so no score.
    fn by_urgency(&self, other: &Flaw) -> Ordering {
        let score = |score: Option<f64>| score.unwrap_or(-1.0);
        let severity = |flaw: &Flaw| match flaw.status {
            Tier::Exploited | Tier::HighEpss => None,
            Tier::Known | Tier::Unknown => flaw.severity,
        };
        self.status
            .cmp(&other.status)
            .then_with(|| severity(other).cmp(&severity(self)))
            .then_with(|| score(other.epss).total_cmp(&score(self.epss)))
            .then_with(|| score(other.cvss).total_cmp(&score(self.cvss)))
            .then_with(|| other.id.cmp(&self.id))
    }
}

/// Something to know of a package that is no vulnerability, such as that
/// nobody maintains it.
#[derive(Debug, Clone, Serialize)]
pub struct Warning {
    pub id: String,
    /// What else it is called.
    pub aliases: Vec<String>,
    /// Such as `unmaintained`.
    pub kind: String,
    pub summary: Option<String>,
}

/// Software with something known against it.
#[derive(Debug, Clone, Serialize)]
pub struct Component {
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub at: Vec<String>,
    /// The version without any of the flaws that have a fix.
    pub fixed: Option<String>,
    /// The most urgent first.
    pub flaws: Vec<Flaw>,
    pub warnings: Vec<Warning>,
}

impl Component {
    fn status(&self) -> Option<Tier> {
        self.flaws.first().map(|flaw| flaw.status)
    }
}

/// What was found out about the software of one target.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub target: String,
    pub status: Status,
    /// Everything that was looked up, with its version.
    pub checked: Vec<String>,
    /// What there is something to say about, the most urgent first.
    pub components: Vec<Component>,
    pub unchecked: Vec<Unchecked>,
    pub notes: Vec<String>,
    pub error: Option<String>,
}

impl Report {
    pub fn flaws(&self) -> impl Iterator<Item = &Flaw> {
        self.components
            .iter()
            .flat_map(|component| &component.flaws)
    }

    pub fn in_tier(&self, tier: Tier) -> usize {
        self.flaws().filter(|flaw| flaw.status == tier).count()
    }

    /// Whether everything was looked up and showed nothing that `fail_on` is
    /// about. A warning is no failure.
    pub fn is_fine(&self, fail_on: FailOn) -> bool {
        self.error.is_none()
            && self
                .flaws()
                .all(|flaw| !fail_on.is_met(flaw.status, flaw.exploited))
    }
}

/// Looks up everything in `requests`. Returns the reports in the same order,
/// and notes on sources that did not answer.
pub async fn look_up(sources: &Sources, requests: Vec<Request>) -> (Vec<Report>, Vec<String>) {
    let all = || requests.iter().flat_map(|request| &request.wanted);
    let packages: BTreeSet<Package> = all().flat_map(|wanted| wanted.packages.clone()).collect();
    let packages: Vec<Package> = packages.into_iter().collect();
    let old: BTreeMap<(&str, &str), Old> = all()
        .filter_map(|wanted| {
            let old = wanted.old?;
            Some(((old.product, version::core(&wanted.version)), old))
        })
        .collect();
    let (checked, listed) = tokio::join!(
        sources.osv.look_up(&packages),
        join_all(old.iter().map(async |((product, version), old)| {
            let ids = sources.intel.cvedb.of_product(product, version).await;
            let ids = ids.map(|ids| {
                let is_wanted = |id: &CveId| (old.from..=LAST_OLD_YEAR).contains(&id.year());
                ids.into_iter().filter(is_wanted).collect::<Vec<_>>()
            });
            ((*product, version.to_string()), ids)
        }))
    );
    let listed: HashMap<(&str, String), Result<Vec<CveId>, String>> = listed.into_iter().collect();

    let mut ids: BTreeSet<CveId> = listed.values().flatten().flatten().copied().collect();
    for advisory in checked.found.values().flatten() {
        ids.extend(cves(&names(advisory)));
    }
    let ids: Vec<CveId> = ids.into_iter().collect();
    let described: HashSet<CveId> = checked
        .found
        .values()
        .flatten()
        .filter(|advisory| advisory.severity.is_some())
        .flat_map(|advisory| cves(&names(advisory)))
        .collect();
    let findings = sources.intel.look_up_except(&ids, &described).await;
    let vulns: HashMap<CveId, Vuln> = findings
        .vulns
        .into_iter()
        .map(|vuln| (vuln.id, vuln))
        .collect();

    let reports = requests
        .into_iter()
        .map(|request| {
            let mut report = Report {
                target: request.target,
                status: Status::Error,
                checked: Vec::new(),
                components: Vec::new(),
                unchecked: request.unchecked,
                notes: Vec::new(),
                error: request.error,
            };
            let mut unanswered = 0;
            let mut is_unproven = false;
            for wanted in request.wanted {
                let title = format!("{} {}", wanted.name, wanted.version);
                let answers: Option<Vec<&Vec<Advisory>>> = wanted
                    .packages
                    .iter()
                    .map(|package| checked.found.get(package))
                    .collect();
                let Some(answers) = answers else {
                    unanswered += 1;
                    continue;
                };
                let mut extra = &Vec::new();
                if let Some(old) = &wanted.old {
                    let key = (old.product, version::core(&wanted.version).to_string());
                    match &listed[&key] {
                        Ok(ids) => extra = ids,
                        Err(error) => report.notes.push(format!(
                            "{error}. For {title}, CVEs from before {LAST_OLD_YEAR} may be missing."
                        )),
                    }
                }
                let (flaws, warnings) = merge(answers.into_iter().flatten(), extra, &vulns);
                report.checked.push(title);
                if flaws.is_empty() && warnings.is_empty() {
                    continue;
                }
                is_unproven |= wanted.is_distributed && !flaws.is_empty();
                let fixed = flaws.iter().filter_map(|flaw| flaw.fixed.as_ref());
                report.components.push(Component {
                    fixed: fixed.max_by(|a, b| version::compare(a, b)).cloned(),
                    name: wanted.name,
                    version: wanted.version,
                    at: wanted.at,
                    flaws,
                    warnings,
                });
            }
            if let (true, Some(error)) = (unanswered > 0, &checked.error) {
                let left = count(unanswered, "package");
                report.error = Some(format!("{error}. Nothing is known of {left}."));
            }
            if is_unproven {
                report.notes.push(UNPROVEN.into());
            }
            finish(report)
        })
        .collect();
    (reports, findings.notes)
}

/// Puts the components in order, and says what it all comes to.
fn finish(mut report: Report) -> Report {
    let urgency = |component: &Component| {
        let tier = component.status().unwrap_or(Tier::Unknown);
        let in_tier = component.flaws.iter().filter(|flaw| flaw.status == tier);
        let worst = component
            .flaws
            .iter()
            .filter_map(|flaw| flaw.severity)
            .max();
        (tier, Reverse(in_tier.count()), Reverse(worst))
    };
    report.components.sort_by_key(urgency);
    let worst = report.components.first().and_then(Component::status);
    report.status = match worst {
        Some(Tier::Exploited) => Status::Exploited,
        Some(Tier::HighEpss) => Status::HighEpss,
        Some(Tier::Known | Tier::Unknown) => Status::Known,
        None if report.error.is_some() => Status::Error,
        None if report.checked.is_empty() => Status::NoData,
        None => Status::Clear,
    };
    report
}

/// Everything an advisory is known as.
fn names(advisory: &Advisory) -> BTreeSet<String> {
    let mut names: BTreeSet<String> = advisory.aliases.iter().cloned().collect();
    names.insert(advisory.id.clone());
    names
}

fn cves(names: &BTreeSet<String>) -> Vec<CveId> {
    names.iter().filter_map(|name| name.parse().ok()).collect()
}

/// Puts together what several bodies say of the same vulnerability, which
/// they show by naming each other's IDs.
fn merge<'a>(
    advisories: impl Iterator<Item = &'a Advisory>,
    extra: &[CveId],
    vulns: &HashMap<CveId, Vuln>,
) -> (Vec<Flaw>, Vec<Warning>) {
    let mut groups: Vec<(BTreeSet<String>, Vec<&Advisory>)> = Vec::new();
    for advisory in advisories {
        let mut group = (names(advisory), vec![advisory]);
        // It may be what ties together groups that had nothing in common.
        groups.retain_mut(|(names, advisories)| {
            let is_same = !names.is_disjoint(&group.0);
            if is_same {
                group.0.append(names);
                group.1.append(advisories);
            }
            !is_same
        });
        groups.push(group);
    }
    for id in extra {
        let name = id.to_string();
        if !groups.iter().any(|(names, _)| names.contains(&name)) {
            groups.push((BTreeSet::from([name]), Vec::new()));
        }
    }

    let mut flaws = Vec::new();
    let mut warnings = Vec::new();
    for (names, advisories) in groups {
        match advisories
            .iter()
            .find(|advisory| advisory.informational.is_some())
        {
            Some(advisory) => warnings.push(Warning {
                id: advisory.id.clone(),
                aliases: names
                    .into_iter()
                    .filter(|name| *name != advisory.id)
                    .collect(),
                kind: advisory.informational.clone().unwrap_or_default(),
                summary: advisory.summary.clone(),
            }),
            None => flaws.push(flaw(names, &advisories, vulns)),
        }
    }
    flaws.sort_by(Flaw::by_urgency);
    warnings.sort_by(|a, b| a.id.cmp(&b.id));
    (flaws, warnings)
}

fn flaw(
    mut names: BTreeSet<String>,
    advisories: &[&Advisory],
    vulns: &HashMap<CveId, Vuln>,
) -> Flaw {
    // An advisory can stand for several CVEs. The most urgent one counts.
    let vuln = cves(&names)
        .iter()
        .filter_map(|id| vulns.get(id))
        .min_by(|a, b| a.by_urgency(b));
    let is_malicious = names.iter().any(|name| name.starts_with("MAL-"));
    let id = match vuln {
        Some(vuln) => vuln.id.to_string(),
        None => {
            // GitHub's are the best known.
            let known = names.iter().find(|name| name.starts_with("GHSA-"));
            let own = advisories.first().map(|advisory| &advisory.id);
            known.or(own).cloned().unwrap_or_default()
        }
    };
    names.remove(&id);
    // Bitnami has one for each of its products, which are other products.
    names.retain(|name| !name.starts_with("BIT-"));

    let cvss = vuln.and_then(|vuln| vuln.cvss);
    let severity = advisories.iter().filter_map(|advisory| advisory.severity);
    let fixed = advisories
        .iter()
        .filter_map(|advisory| advisory.fixed.as_ref());
    let first = |text: fn(&Advisory) -> &Option<String>| {
        advisories
            .iter()
            .find_map(|advisory| text(advisory).clone())
    };
    Flaw {
        id,
        aliases: names.into_iter().collect(),
        status: match vuln.map(|vuln| vuln.status) {
            _ if is_malicious => Tier::Exploited,
            Some(Tier::Unknown) | None => Tier::Known,
            Some(status) => status,
        },
        // The catalog has nothing but CVEs.
        exploited: vuln.map_or(Some(is_malicious), |vuln| vuln.exploited),
        malicious: is_malicious,
        kev: vuln.and_then(|vuln| vuln.kev.clone()),
        epss: vuln.and_then(|vuln| vuln.epss),
        epss_percentile: vuln.and_then(|vuln| vuln.epss_percentile),
        severity: severity.max().max(cvss.map(Severity::from_cvss)),
        cvss,
        published: first(|advisory| &advisory.published)
            .or_else(|| vuln.and_then(|vuln| vuln.published.clone())),
        // Where they differ, the later version is sure to be rid of it.
        fixed: fixed.max_by(|a, b| version::compare(a, b)).cloned(),
        summary: first(|advisory| &advisory.summary)
            .or_else(|| vuln.and_then(|vuln| vuln.summary.clone())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Server, sources};

    fn wanted(name: &str, version: &str) -> Wanted {
        Wanted {
            name: name.into(),
            version: version.into(),
            at: Vec::new(),
            packages: vec![Package::new("npm", name, version)],
            old: None,
            is_distributed: false,
        }
    }

    fn request(wanted: Vec<Wanted>) -> Request {
        Request {
            target: "site.test".into(),
            wanted,
            ..Request::default()
        }
    }

    async fn one(server: &Server, wanted: Vec<Wanted>) -> (Report, Vec<String>) {
        let (mut reports, notes) = look_up(&sources(server, None), vec![request(wanted)]).await;
        (reports.remove(0), notes)
    }

    fn advisory(id: &str, aliases: &[&str]) -> Advisory {
        Advisory {
            id: id.into(),
            aliases: aliases.iter().map(ToString::to_string).collect(),
            ..Advisory::default()
        }
    }

    #[test]
    fn advisories_on_the_same_thing_become_one() {
        let advisories = [
            Advisory {
                fixed: Some("1.2.0".into()),
                ..advisory("RUSTSEC-1", &["CVE-2020-0001"])
            },
            advisory("GHSA-2", &[]),
            advisory("PYSEC-3", &["GHSA-3"]),
            // Ties the first one to the third.
            Advisory {
                severity: Some(Severity::High),
                fixed: Some("1.10.0".into()),
                ..advisory("GHSA-1", &["CVE-2020-0001", "PYSEC-3", "BIT-x-2020-0001"])
            },
        ];
        let (flaws, _) = merge(advisories.iter(), &[], &HashMap::new());
        assert_eq!(flaws.len(), 2);
        assert_eq!(flaws[0].id, "GHSA-1");
        assert_eq!(
            flaws[0].aliases,
            ["CVE-2020-0001", "GHSA-3", "PYSEC-3", "RUSTSEC-1"]
        );
        assert_eq!(flaws[0].fixed.as_deref(), Some("1.10.0"));
        assert_eq!(flaws[1].id, "GHSA-2");
    }

    #[tokio::test]
    async fn flaws_are_ranked_and_what_is_no_flaw_is_a_warning() {
        let server = Server::start().await;
        server.kev(&["CVE-2020-0001"]);
        server.epss(&[("CVE-2020-0002", "0.5"), ("CVE-2020-0003", "0.05")]);
        let ghsa = |id: &str, cve: &str, severity: &str| {
            format!(
                r#"{{"id":"GHSA-{id}","aliases":[{cve}],"database_specific":{{"severity":"{severity}"}}}}"#
            )
        };
        let records = [
            ghsa("a", "", "LOW"),
            ghsa("b", "", "CRITICAL"),
            ghsa("c", r#""CVE-2020-0003""#, "MODERATE"),
            ghsa("d", r#""CVE-2020-0002""#, "LOW"),
            ghsa("e", r#""CVE-2020-0001""#, "LOW"),
            r#"{"id":"RUSTSEC-9","affected":[{"package":{"ecosystem":"npm","name":"thing"},"database_specific":{"informational":"unmaintained"}}]}"#.into(),
        ];
        let body = format!(r#"{{"vulns":[{}]}}"#, records.join(","));
        server.answer("/osv/v1/query", 200, &body);
        let (report, notes) = one(&server, vec![wanted("thing", "1.0.0")]).await;
        assert!(notes.is_empty(), "{notes:?}");
        let component = &report.components[0];
        let ids: Vec<&str> = component
            .flaws
            .iter()
            .map(|flaw| flaw.id.as_str())
            .collect();
        assert_eq!(
            ids,
            [
                "CVE-2020-0001",
                "CVE-2020-0002",
                "GHSA-b",
                "CVE-2020-0003",
                "GHSA-a"
            ]
        );
        assert_eq!(component.warnings[0].kind, "unmaintained");
        assert_eq!(report.status, Status::Exploited);
        assert!(!report.is_fine(FailOn::Exploited));
    }

    #[tokio::test]
    async fn cvedb_is_asked_only_for_what_is_missing() {
        let server = Server::start().await;
        let records = r#"{"vulns":[
            {"id":"GHSA-a","aliases":["CVE-2020-0001"],"database_specific":{"severity":"LOW"}},
            {"id":"RUSTSEC-b","aliases":["CVE-2020-0002"]}]}"#;
        server.answer("/osv/v1/query", 200, records);
        server.kev(&["CVE-1999-0001"]);
        server.epss(&[]);
        for id in ["CVE-2020-0001", "CVE-2020-0002"] {
            server.cvedb(id, r#"{"cvss":9.8,"kev":true}"#);
        }
        let severities = |report: &Report| -> Vec<Option<Severity>> {
            report.flaws().map(|flaw| flaw.severity).collect()
        };
        let (report, _) = one(&server, vec![wanted("thing", "1.0.0")]).await;
        assert_eq!(server.asked("/cvedb/cve/CVE-2020-0001"), 0);
        assert_eq!(
            severities(&report),
            [Some(Severity::Critical), Some(Severity::Low)]
        );

        // Without the catalog, it has to say what is exploited.
        for path in ["/kev", "/kev-copy"] {
            server.replace(path, 403, "");
        }
        let (report, _) = one(&server, vec![wanted("thing", "1.0.0")]).await;
        assert_eq!(server.asked("/cvedb/cve/CVE-2020-0001"), 1);
        assert_eq!(report.in_tier(Tier::Exploited), 2);
    }

    #[tokio::test]
    async fn a_malicious_package_is_as_bad_as_it_gets() {
        let server = Server::start().await;
        server.answer("/osv/v1/query", 200, r#"{"vulns":[{"id":"MAL-2025-1"}]}"#);
        let (report, _) = one(&server, vec![wanted("thing", "1.0.0")]).await;
        assert_eq!(report.status, Status::Exploited);
        assert!(report.components[0].flaws[0].malicious);
        assert!(!report.is_fine(FailOn::Exploited));
    }

    #[tokio::test]
    async fn a_package_without_an_answer_is_an_error() {
        let server = Server::start().await;
        server.answer("/osv/v1/query", 403, "");
        server.answer_about("/osv/v1/query", "good", 200, "{}");
        let (report, _) = one(
            &server,
            vec![wanted("good", "1.0.0"), wanted("bad", "1.0.0")],
        )
        .await;
        assert_eq!(report.checked, ["good 1.0.0"]);
        assert!(
            report
                .error
                .as_ref()
                .unwrap()
                .contains("Nothing is known of 1 package")
        );
        assert_eq!(report.status, Status::Error);

        let (report, _) = one(&server, vec![wanted("good", "1.0.0")]).await;
        assert_eq!(report.status, Status::Clear);
        assert!(report.is_fine(FailOn::Exploited));
        assert_eq!(one(&server, Vec::new()).await.0.status, Status::NoData);
    }

    #[tokio::test]
    async fn cvedb_adds_what_osv_does_not_go_back_to() {
        let server = Server::start().await;
        server.answer(
            "/osv/v1/query",
            200,
            r#"{"vulns":[{"id":"BIT-a-1","aliases":["CVE-2020-0001"]}]}"#,
        );
        let listed = [
            "CVE-2013-0001",
            "CVE-2019-0211",
            "CVE-2020-0001",
            "CVE-2024-0001",
        ];
        let items: Vec<String> = listed
            .iter()
            .map(|id| format!(r#"{{"cve_id":"{id}","cvss":7.8}}"#))
            .collect();
        let body = format!(r#"{{"cves":[{}]}}"#, items.join(","));
        server.answer("/cvedb/cves", 200, &body);
        server.kev(&["CVE-2019-0211"]);
        server.epss(&[]);
        let old = Old {
            product: "a:b",
            from: 2014,
        };
        let wanted = Wanted {
            old: Some(old),
            is_distributed: true,
            ..wanted("thing", "1.0.0-4ubuntu2")
        };
        let (report, _) = one(&server, vec![wanted.clone()]).await;
        let ids: Vec<&str> = report.flaws().map(|flaw| flaw.id.as_str()).collect();
        assert_eq!(ids, ["CVE-2019-0211", "CVE-2020-0001"]);
        assert_eq!(report.notes, [UNPROVEN]);

        // Without it there is less, and the report says so.
        server.replace("/cvedb/cves", 403, "");
        let (report, _) = one(&server, vec![wanted]).await;
        assert_eq!(report.flaws().count(), 1);
        assert!(report.notes[0].contains("CVEs from before 2020 may be missing"));
    }

    #[tokio::test]
    async fn an_exploited_flaw_may_go_unknown_only_with_a_word() {
        let server = Server::start().await;
        server.answer(
            "/osv/v1/query",
            200,
            r#"{"vulns":[{"id":"CVE-2020-0001"}]}"#,
        );
        for path in ["/kev", "/kev-copy", "/cvedb/cve/CVE-2020-0001"] {
            server.answer(path, 403, "");
        }
        server.epss(&[]);
        let (report, notes) = one(&server, vec![wanted("thing", "1.0.0")]).await;
        assert_eq!(report.flaws().next().unwrap().exploited, None);
        assert!(!report.is_fine(FailOn::Exploited));
        assert!(
            notes
                .iter()
                .any(|note| note.contains("whether 1 CVE is exploited"))
        );
    }
}
