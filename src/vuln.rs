//! Putting together what is known of CVEs, and ranking them by what to deal
//! with first.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};

use crate::cve::CveId;
use crate::sources::cvedb::{CveDb, Details};
use crate::sources::epss::{Epss, Score};
use crate::sources::kev::{Entry, Kev};

/// EPSS score from which a CVE is singled out: one in ten is expected to be
/// used in attacks within 30 days. Few CVEs score this high.
pub const HIGH_EPSS: f64 = 0.1;

/// How urgent a CVE is. The order is from most to least.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tier {
    /// In the KEV catalog: it is being used in attacks, or was.
    Exploited,
    /// Its EPSS score is [`HIGH_EPSS`] or more.
    HighEpss,
    /// Neither of these.
    Known,
    /// No source knows it.
    Unknown,
}

impl Tier {
    pub const ALL: [Tier; 4] = [Tier::Exploited, Tier::HighEpss, Tier::Known, Tier::Unknown];

    pub fn label(self) -> &'static str {
        match self {
            Tier::Exploited => "exploited",
            Tier::HighEpss => "high EPSS",
            Tier::Known => "known",
            Tier::Unknown => "unknown",
        }
    }
}

/// What makes a run fail, apart from what could not be found out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// A vulnerability that is exploited
    Exploited,
    /// That, or one with an EPSS score of 10% or more
    HighEpss,
    /// Any vulnerability
    Any,
}

impl FailOn {
    /// `exploited` is `None` when no source could say, which may always be
    /// the worst.
    pub fn is_met(self, status: Tier, exploited: Option<bool>) -> bool {
        let from = match self {
            FailOn::Exploited => Tier::Exploited,
            FailOn::HighEpss => Tier::HighEpss,
            FailOn::Any => Tier::Unknown,
        };
        exploited.is_none() || status <= from
    }
}

/// Everything the sources say of one CVE.
#[derive(Debug, Clone, Serialize)]
pub struct Vuln {
    pub id: CveId,
    pub status: Tier,
    /// Whether it is in the KEV catalog. `None` when no source could say.
    pub exploited: Option<bool>,
    pub kev: Option<Entry>,
    pub epss: Option<f64>,
    pub epss_percentile: Option<f64>,
    pub cvss: Option<f64>,
    pub cvss_version: Option<String>,
    pub published: Option<String>,
    pub summary: Option<String>,
}

impl Vuln {
    /// `in_catalog` is `None` when the catalog could not be read, and
    /// otherwise says what it has on the CVE.
    fn new(
        id: CveId,
        in_catalog: Option<Option<Entry>>,
        score: Option<Score>,
        details: Option<Details>,
    ) -> Self {
        let known = score.is_some() || details.is_some();
        let details = details.unwrap_or_default();
        // One source may have a new entry before the other, so either is
        // enough to call a CVE exploited.
        let exploited = match &in_catalog {
            Some(entry) => Some(entry.is_some() || details.kev == Some(true)),
            None => details.kev,
        };
        let epss = score.map(|score| score.epss).or(details.epss);
        let status = if exploited == Some(true) {
            Tier::Exploited
        } else if epss.is_some_and(|epss| epss >= HIGH_EPSS) {
            Tier::HighEpss
        } else if known {
            Tier::Known
        } else {
            Tier::Unknown
        };
        Vuln {
            id,
            status,
            exploited,
            kev: in_catalog.flatten(),
            epss,
            epss_percentile: score
                .map(|score| score.percentile)
                .or(details.epss_percentile),
            cvss: details.cvss,
            cvss_version: details.cvss_version,
            published: details.published,
            summary: details.summary,
        }
    }

    /// Orders by urgency, the most urgent first: exploited, then by EPSS,
    /// then by CVSS. What has no score comes after what has one, and the
    /// newest comes first among equals.
    pub fn by_urgency(&self, other: &Vuln) -> Ordering {
        let score = |score: Option<f64>| score.unwrap_or(-1.0);
        let is_exploited = |vuln: &Vuln| vuln.status == Tier::Exploited;
        is_exploited(other)
            .cmp(&is_exploited(self))
            .then_with(|| score(other.epss).total_cmp(&score(self.epss)))
            .then_with(|| score(other.cvss).total_cmp(&score(self.cvss)))
            .then_with(|| other.id.cmp(&self.id))
    }
}

/// The sources that know of CVEs.
pub struct Intel {
    pub kev: Kev,
    pub epss: Epss,
    pub cvedb: CveDb,
}

/// What was found out about some CVEs.
#[derive(Default)]
pub struct Findings {
    /// The most urgent first.
    pub vulns: Vec<Vuln>,
    /// What the reader should know of sources that did not answer.
    pub notes: Vec<String>,
}

impl Intel {
    pub async fn look_up(&self, ids: &[CveId]) -> Findings {
        self.look_up_except(ids, &HashSet::new()).await
    }

    /// The same, without asking CVEDB about `described`: those whose severity
    /// is known from elsewhere. It is asked all the same when it has to stand
    /// in for another source.
    pub async fn look_up_except(&self, ids: &[CveId], described: &HashSet<CveId>) -> Findings {
        if ids.is_empty() {
            return Findings::default();
        }
        let (catalog, scores) = tokio::join!(self.kev.catalog(), self.epss.scores(ids));
        let assemble = |details: &HashMap<CveId, Details>| {
            let mut vulns: Vec<Vuln> = ids
                .iter()
                .map(|id| {
                    let in_catalog = catalog.as_ref().ok().map(|all| all.get(id).cloned());
                    let score = scores.found.get(id).copied();
                    Vuln::new(*id, in_catalog, score, details.get(id).cloned())
                })
                .collect();
            vulns.sort_by(Vuln::by_urgency);
            vulns
        };

        // CVEDB is asked last and in order of urgency, so that what matters
        // most has its details even if CVEDB does not get through them all.
        let order: Vec<CveId> = assemble(&HashMap::new())
            .iter()
            .map(|vuln| vuln.id)
            .filter(|id| catalog.is_err() || scores.error.is_some() || !described.contains(id))
            .collect();
        let details = self.cvedb.details(&order).await;
        let vulns = assemble(&details.found);

        let mut notes = Vec::new();
        if let Err(error) = &catalog {
            notes.push(format!(
                "{error}. CVEDB was asked which CVEs are exploited instead."
            ));
            let open = vulns.iter().filter(|v| v.exploited.is_none()).count();
            if open > 0 {
                let are = if open == 1 { "is" } else { "are" };
                notes.push(format!(
                    "No source could say whether {} {are} exploited.",
                    count(open, "CVE")
                ));
            }
        }
        if let Some(error) = &scores.error {
            notes.push(format!(
                "{error}. EPSS scores come from CVEDB where it has them."
            ));
        }
        if let Some(error) = &details.error {
            notes.push(format!(
                "{error}. There is no CVSS score or description for {}.",
                count(details.unanswered, "CVE")
            ));
        }
        Findings { vulns, notes }
    }
}

/// `1 CVE`, `2 CVEs`.
pub fn count(number: usize, noun: &str) -> String {
    let plural = if number == 1 { "" } else { "s" };
    format!("{number} {noun}{plural}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::cve;
    use crate::testing::{Server, sources};

    fn kev_entry() -> Entry {
        Entry {
            added: "2021-12-10".into(),
            due: None,
            ransomware: false,
            action: None,
        }
    }

    fn vuln(id: &str, exploited: bool, epss: Option<f64>, cvss: Option<f64>) -> Vuln {
        let score = epss.map(|epss| Score {
            epss,
            percentile: 0.5,
        });
        let details = Details {
            cvss,
            ..Details::default()
        };
        Vuln::new(
            cve(id),
            Some(exploited.then(kev_entry)),
            score,
            Some(details),
        )
    }

    #[test]
    fn the_order_is_kev_then_epss_then_cvss() {
        let mut vulns = [
            vuln("CVE-2020-0001", false, None, Some(9.8)),
            vuln("CVE-2020-0002", false, Some(0.02), Some(5.0)),
            vuln("CVE-2020-0003", false, Some(0.02), Some(9.0)),
            vuln("CVE-2020-0004", false, Some(0.9), Some(4.0)),
            vuln("CVE-2020-0005", true, Some(0.01), Some(3.0)),
            vuln("CVE-2020-0006", false, None, None),
            vuln("CVE-2020-0007", true, Some(0.5), None),
            vuln("CVE-2021-0008", false, None, None),
        ];
        vulns.sort_by(Vuln::by_urgency);
        let numbers: Vec<String> = vulns.iter().map(|v| v.id.to_string()).collect();
        let last: Vec<&str> = numbers.iter().map(|id| &id[12..]).collect();
        assert_eq!(last, ["7", "5", "4", "3", "2", "1", "8", "6"]);
    }

    #[test]
    fn the_tier_follows_from_kev_and_epss() {
        let tier = |exploited, epss| vuln("CVE-2020-0001", exploited, epss, None).status;
        assert_eq!(tier(true, None), Tier::Exploited);
        assert_eq!(tier(false, Some(0.1)), Tier::HighEpss);
        assert_eq!(tier(false, Some(0.0999)), Tier::Known);
        assert_eq!(tier(false, None), Tier::Known);
        let nothing = Vuln::new(cve("CVE-2020-0001"), Some(None), None, None);
        assert_eq!(nothing.status, Tier::Unknown);
        assert_eq!(nothing.exploited, Some(false));
    }

    #[test]
    fn either_source_is_enough_to_call_a_cve_exploited() {
        let says = |kev| {
            Some(Details {
                kev,
                ..Details::default()
            })
        };
        let exploited =
            |catalog, kev| Vuln::new(cve("CVE-2020-0001"), catalog, None, says(kev)).exploited;
        assert_eq!(exploited(Some(None), Some(true)), Some(true));
        assert_eq!(exploited(Some(Some(kev_entry())), Some(false)), Some(true));
        assert_eq!(exploited(Some(None), None), Some(false));
        // Without the catalog, what CVEDB does not say stays open.
        assert_eq!(exploited(None, Some(false)), Some(false));
        assert_eq!(exploited(None, None), None);
    }

    const LOG4J: &str = "CVE-2021-44228";
    const XZ: &str = "CVE-2024-3094";

    fn answer_all(server: &Server) {
        server.kev(&[LOG4J]);
        server.epss(&[(LOG4J, "0.99999"), (XZ, "0.90900")]);
        server.cvedb(LOG4J, r#"{"summary":"Log4j","cvss":10.0,"cvss_version":3.0,"epss":0.98,"kev":true,"published_time":"2021-12-10T10:15:09"}"#);
        server.cvedb(XZ, r#"{"summary":"xz","cvss":10.0,"cvss_version":"3.1","epss":0.8,"ranking_epss":0.97,"kev":false}"#);
    }

    #[tokio::test]
    async fn the_sources_are_put_together() {
        let server = Server::start().await;
        answer_all(&server);
        let found = sources(&server, None)
            .intel
            .look_up(&[cve(XZ), cve(LOG4J)])
            .await;
        assert!(found.notes.is_empty(), "{:?}", found.notes);

        let [log4j, xz] = &found.vulns[..] else {
            panic!("{:?}", found.vulns)
        };
        assert_eq!((log4j.id, log4j.status), (cve(LOG4J), Tier::Exploited));
        assert_eq!(log4j.kev.as_ref().unwrap().added, "2021-12-10");
        assert!(log4j.kev.as_ref().unwrap().ransomware);
        assert_eq!(log4j.epss, Some(0.99999));
        assert_eq!(log4j.cvss_version.as_deref(), Some("3"));
        assert_eq!(log4j.published.as_deref(), Some("2021-12-10"));
        assert_eq!((xz.id, xz.status), (cve(XZ), Tier::HighEpss));
        assert_eq!(xz.exploited, Some(false));
        assert_eq!(xz.cvss_version.as_deref(), Some("3.1"));
    }

    #[tokio::test]
    async fn cvedb_steps_in_for_the_other_two() {
        let server = Server::start().await;
        answer_all(&server);
        server.replace("/kev", 403, "");
        server.replace("/epss", 403, "");
        let found = sources(&server, None)
            .intel
            .look_up(&[cve(LOG4J), cve(XZ), cve("CVE-2020-9999")])
            .await;
        let of = |id: &str| found.vulns.iter().find(|v| v.id == cve(id)).unwrap();
        assert_eq!(of(LOG4J).status, Tier::Exploited);
        assert_eq!(of(LOG4J).epss, Some(0.98));
        assert_eq!(of(XZ).exploited, Some(false));
        assert_eq!(of(XZ).epss_percentile, Some(0.97));
        assert_eq!(of("CVE-2020-9999").exploited, None);
        assert_eq!(
            found.notes,
            [
                "KEV answered 403 Forbidden. CVEDB was asked which CVEs are exploited instead.",
                "No source could say whether 1 CVE is exploited.",
                "EPSS answered 403 Forbidden. EPSS scores come from CVEDB where it has them.",
            ]
        );
    }

    #[tokio::test]
    async fn without_cvedb_the_ranking_still_holds() {
        let server = Server::start().await;
        answer_all(&server);
        server.replace(&format!("/cvedb/cve/{LOG4J}"), 403, "");
        let found = sources(&server, None)
            .intel
            .look_up(&[cve(XZ), cve(LOG4J)])
            .await;
        assert_eq!(found.vulns[0].id, cve(LOG4J));
        assert_eq!(found.vulns[0].cvss, None);
        assert_eq!(found.vulns[1].cvss, Some(10.0));
        assert_eq!(
            found.notes,
            ["CVEDB answered 403 Forbidden. There is no CVSS score or description for 1 CVE."]
        );
    }

    #[tokio::test]
    async fn the_second_copy_of_the_catalog_is_used_when_the_first_is_cut_short() {
        let server = Server::start().await;
        answer_all(&server);
        server.replace("/kev", 200, r#"{"count":2,"vulnerabilities":[]}"#);
        server.kev_at("/kev-copy", &[LOG4J]);
        let found = sources(&server, None).intel.look_up(&[cve(LOG4J)]).await;
        assert!(found.notes.is_empty(), "{:?}", found.notes);
        assert_eq!(found.vulns[0].kev.as_ref().unwrap().added, "2021-12-10");
        assert_eq!(server.asked("/kev-copy"), 1);
    }

    #[tokio::test]
    async fn many_cves_are_asked_about_in_batches() {
        let server = Server::start().await;
        server.kev(&[LOG4J]);
        server.epss(&[(LOG4J, "0.99999")]);
        let mut ids: Vec<CveId> = (1..=250)
            .map(|n| cve(&format!("CVE-2020-{n:04}")))
            .collect();
        ids.push(cve(LOG4J));
        let found = sources(&server, None).intel.look_up(&ids).await;
        assert_eq!(server.asked("/epss"), 3);
        assert_eq!(found.vulns.len(), 251);
        assert_eq!(found.vulns[0].epss, Some(0.99999));
        assert_eq!(found.vulns[1].status, Tier::Unknown);
    }

    #[tokio::test]
    async fn cvedb_is_not_asked_about_more_than_its_share() {
        let server = Server::start().await;
        answer_all(&server);
        let mut ids: Vec<CveId> = (0..crate::sources::cvedb::MOST)
            .map(|n| cve(&format!("CVE-2020-{:04}", n + 1)))
            .collect();
        ids.push(cve(LOG4J));
        let found = sources(&server, None).intel.look_up(&ids).await;
        // The most urgent is given last here, and still has its details.
        assert_eq!(found.vulns[0].summary.as_deref(), Some("Log4j"));
        assert_eq!(found.notes.len(), 1, "{:?}", found.notes);
        assert!(found.notes[0].contains("for 1 CVE."), "{}", found.notes[0]);
    }

    #[tokio::test]
    async fn a_second_run_is_answered_from_the_cache() {
        let dir = crate::testing::TempDir::new();
        let server = Server::start().await;
        answer_all(&server);
        let ids = [cve(LOG4J), cve(XZ), cve("CVE-2020-9999")];
        for _ in 0..2 {
            let sources = sources(&server, Some(dir.path()));
            let found = sources.intel.look_up(&ids).await;
            assert_eq!(found.vulns[0].status, Tier::Exploited);
            assert_eq!(found.vulns[2].status, Tier::Unknown);
            assert!(sources.save().is_none());
        }
        for path in ["/kev", "/epss", "/cvedb/cve/CVE-2020-9999"] {
            assert_eq!(server.asked(path), 1, "{path}");
        }
    }
}
