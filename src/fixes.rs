//! Finding the version to go to: a later one that is rid of what is known
//! against the one in use, and has as little as possible against it itself.
//!
//! The advisories on a version say where each of them is fixed, but not
//! whether anything else is known of that later version. OSV is therefore
//! asked about it as well, before it is named.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::components::group;
use crate::sources::osv::{Advisory, Osv, Package};
use crate::version;

/// Most versions that are asked about for one package.
const MAX_TRIES: usize = 8;

/// Most versions that are weighed for one package, the closest first.
const MAX_CANDIDATES: usize = 500;

/// The search for the version to go to from another.
pub struct Search {
    packages: Vec<Package>,
    version: String,
    /// All advisories come across so far, each once.
    met: Vec<Advisory>,
    /// What there is on the versions that OSV was asked about.
    tried: BTreeMap<String, Vec<Advisory>>,
    /// Whether there was no answer about one of them.
    has_failed: bool,
}

/// A version to go to.
#[derive(Debug, PartialEq)]
pub struct Fix {
    pub version: String,
    /// What is known of it all the same, each by all of its names.
    pub known: Vec<BTreeSet<String>>,
}

impl Search {
    /// From `version`, which `advisories` are about. All of `packages` have
    /// the same one.
    pub fn new<'a>(
        packages: &[Package],
        version: &str,
        advisories: impl Iterator<Item = &'a Advisory>,
    ) -> Search {
        let mut search = Search {
            packages: packages.to_vec(),
            version: version.to_string(),
            met: Vec::new(),
            tried: BTreeMap::new(),
            has_failed: false,
        };
        search.meet(advisories);
        search
    }

    fn meet<'a>(&mut self, advisories: impl Iterator<Item = &'a Advisory>) {
        let mut ids: HashSet<String> = self.met.iter().map(|known| known.id.clone()).collect();
        self.met
            .extend(advisories.filter(|new| ids.insert(new.id.clone())).cloned());
    }

    /// The later versions that fix something, the closest first.
    fn candidates(&self) -> Vec<&str> {
        let fixes = self.met.iter().flat_map(Advisory::fixes);
        let later: BTreeSet<&str> = fixes
            .filter(|fix| version::compare(fix, &self.version).is_gt())
            .collect();
        let mut later: Vec<&str> = later.into_iter().collect();
        later.sort_by(|a, b| version::compare(a, b));
        later.truncate(MAX_CANDIDATES);
        later
    }

    /// The version that looks best from what is known so far.
    fn best(&self) -> Option<&str> {
        let met = flaws(&self.met);
        let candidates = self.candidates().into_iter();
        candidates.min_by(|a, b| self.weigh(a, &met).cmp(&self.weigh(b, &met)))
    }

    /// The smaller, the better. Among equals, the closest is found first.
    fn weigh(&self, candidate: &str, met: &[Vec<&Advisory>]) -> impl Ord + use<> {
        let known = match self.tried.get(candidate) {
            Some(advisories) => flaws(advisories).len(),
            None => {
                let affects = |flaw: &&Vec<&Advisory>| {
                    flaw.iter().any(|advisory| advisory.affects(candidate))
                };
                met.iter().filter(affects).count()
            }
        };
        let is_malicious = self
            .tried
            .get(candidate)
            .is_some_and(|advisories| advisories.iter().any(Advisory::is_malicious));
        // Someone who uses releases wants to go to one.
        let is_step_back =
            version::is_prerelease(candidate) && !version::is_prerelease(&self.version);
        (is_malicious, is_step_back, known)
    }

    /// The version to ask about next, if that could still change anything.
    fn next(&self) -> Option<String> {
        let best = self.best().filter(|_| !self.has_failed)?;
        (!self.tried.contains_key(best)).then(|| best.to_string())
    }

    /// `packages` in another version.
    fn at(&self, version: &str) -> impl Iterator<Item = Package> {
        let there = |package: &Package| Package::new(package.ecosystem, &package.name, version);
        self.packages.iter().map(there)
    }

    /// The version to go to. When OSV gave no answer, it is the one that
    /// looks best.
    pub fn fix(&self) -> Option<Fix> {
        let met = flaws(&self.met);
        let best = match self.has_failed {
            true => self.best()?,
            false => self.tried.keys().map(String::as_str).min_by(|a, b| {
                let order = self.weigh(a, &met).cmp(&self.weigh(b, &met));
                order.then_with(|| version::compare(a, b))
            })?,
        };
        let known = match self.tried.get(best) {
            Some(advisories) => flaws(advisories),
            None => met
                .into_iter()
                .filter(|flaw| flaw.iter().any(|advisory| advisory.affects(best)))
                .collect(),
        };
        Some(Fix {
            version: best.to_string(),
            known: known
                .iter()
                .map(|flaw| flaw.iter().flat_map(|advisory| advisory.names()).collect())
                .collect(),
        })
    }
}

/// `advisories` by what they are about, without those on no vulnerability.
fn flaws(advisories: &[Advisory]) -> Vec<Vec<&Advisory>> {
    group(advisories.iter())
        .into_iter()
        .map(|group| group.advisories)
        .filter(|group| {
            group
                .iter()
                .all(|advisory| advisory.informational.is_none())
        })
        .collect()
}

/// Goes on with all of `searches` until each has the version that is best.
/// Returns the error when OSV did not answer about one.
pub async fn settle(osv: &Osv, searches: &mut [Search]) -> Option<String> {
    let mut error = None;
    for _ in 0..MAX_TRIES {
        let next: Vec<(usize, String)> = searches
            .iter()
            .enumerate()
            .filter_map(|(index, search)| Some((index, search.next()?)))
            .collect();
        if next.is_empty() {
            break;
        }
        let packages: BTreeSet<Package> = next
            .iter()
            .flat_map(|(index, version)| searches[*index].at(version))
            .collect();
        let packages: Vec<Package> = packages.into_iter().collect();
        let checked = osv.look_up(&packages).await;
        for (index, version) in next {
            let search = &mut searches[index];
            let answers: Option<Vec<&Vec<Advisory>>> = search
                .at(&version)
                .map(|package| checked.found.get(&package))
                .collect();
            match answers {
                Some(answers) => {
                    let advisories: Vec<Advisory> =
                        answers.into_iter().flatten().cloned().collect();
                    search.meet(advisories.iter());
                    search.tried.insert(version, advisories);
                }
                None => search.has_failed = true,
            }
        }
        error = error.or(checked.error);
    }
    error
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::osv::{End, Span};
    use crate::testing::{Server, sources};

    /// An advisory on the versions from one to another, or to no end.
    fn advisory(id: &str, spans: &[(&str, &str)]) -> Advisory {
        Advisory {
            id: id.into(),
            affected: spans
                .iter()
                .map(|(from, fixed)| Span {
                    from: from.to_string(),
                    end: match *fixed {
                        "" => End::Open,
                        fixed => End::Fixed(fixed.into()),
                    },
                })
                .collect(),
            ..Advisory::default()
        }
    }

    /// The same as OSV writes it.
    fn record(advisory: &Advisory) -> String {
        let ranges: Vec<String> = advisory
            .affected
            .iter()
            .map(|span| {
                let end = match &span.end {
                    End::Fixed(fixed) => format!(r#",{{"fixed":"{fixed}"}}"#),
                    _ => String::new(),
                };
                format!(
                    r#"{{"type":"SEMVER","events":[{{"introduced":"{}"}}{end}]}}"#,
                    span.from
                )
            })
            .collect();
        format!(
            r#"{{"id":"{}","affected":[{{"package":{{"ecosystem":"npm","name":"x"}},"ranges":[{}]}}]}}"#,
            advisory.id,
            ranges.join(",")
        )
    }

    /// Where to go from `version` when `all` is what OSV knows. Says how
    /// many are known there as well, and how often OSV was asked.
    async fn go_from(version: &str, all: &[Advisory]) -> (Option<(String, usize)>, usize) {
        let server = Server::start().await;
        server.answer("/osv/v1/query", 200, "{}");
        let versions: BTreeSet<&str> = all.iter().flat_map(Advisory::fixes).collect();
        for fix in versions {
            let there = all.iter().filter(|advisory| advisory.affects(fix));
            let there: Vec<String> = there.map(record).collect();
            let body = format!(r#"{{"vulns":[{}]}}"#, there.join(","));
            let question = format!(r#""version":"{fix}""#);
            server.answer_about("/osv/v1/query", &question, 200, &body);
        }
        let package = Package::new("npm", "x", version);
        let known = all.iter().filter(|advisory| advisory.affects(version));
        let mut searches = [Search::new(&[package], version, known)];
        let error = settle(&sources(&server, None).osv, &mut searches).await;
        assert_eq!(error, None);
        let fix = searches[0].fix();
        let fix = fix.map(|fix| (fix.version, fix.known.len()));
        (fix, server.asked("/osv/v1/query"))
    }

    #[tokio::test]
    async fn the_version_to_go_to_has_nothing_against_it() {
        for (version, all, expected) in [
            // The highest fix is within the span of another flaw.
            (
                "6.4.0",
                vec![
                    advisory("A", &[("0", "7.1.2")]),
                    advisory("B", &[("6.4.0", "6.4.14"), ("7.1.0", "7.1.4")]),
                ],
                Some(("7.1.4", 0)),
            ),
            // What is wrong with it does not show in the version in use.
            (
                "1.0.0",
                vec![
                    advisory("A", &[("0", "1.2.0")]),
                    advisory("B", &[("1.1.0", "1.2.1")]),
                    advisory("C", &[("1.2.1", "1.2.2")]),
                ],
                Some(("1.2.2", 0)),
            ),
            // The closest one that will do.
            (
                "1.0.0",
                vec![
                    advisory("A", &[("0", "1.0.5"), ("2.0.0", "2.3.0")]),
                    advisory("B", &[("0", "1.0.7"), ("2.0.0", "2.1.0")]),
                ],
                Some(("1.0.7", 0)),
            ),
            // One without a fix is there wherever one goes.
            (
                "1.0.0",
                vec![
                    advisory("A", &[("0", "1.0.5")]),
                    advisory("B", &[("0", "")]),
                ],
                Some(("1.0.5", 1)),
            ),
            ("1.0.0", vec![advisory("A", &[("0", "")])], None),
        ] {
            let (fix, _) = go_from(version, &all).await;
            let fix = fix
                .as_ref()
                .map(|(version, known)| (version.as_str(), *known));
            assert_eq!(fix, expected);
        }
    }

    #[tokio::test]
    async fn a_release_comes_before_a_prerelease() {
        let all = [
            advisory("A", &[("0", "2.0.0-alpha.1")]),
            advisory("B", &[("0", "1.9.0")]),
            advisory("C", &[("0", "2.0.0-alpha.1"), ("2.0.0", "2.0.1")]),
        ];
        assert_eq!(go_from("1.0.0", &all).await.0, Some(("2.0.1".into(), 0)));
        let from = go_from("2.0.0-alpha.0", &all).await.0;
        assert_eq!(from, Some(("2.0.0-alpha.1".into(), 0)));
        // It is still better than nothing.
        let only = go_from("1.0.0", &all[..1]).await.0;
        assert_eq!(only, Some(("2.0.0-alpha.1".into(), 0)));
    }

    #[tokio::test]
    async fn a_search_without_an_end_is_given_up() {
        // Each version that fixes one thing breaks another.
        let all: Vec<Advisory> = (0..50)
            .map(|n| {
                advisory(
                    &format!("A{n}"),
                    &[(&format!("1.{n}.0"), &format!("1.{}.0", n + 1))],
                )
            })
            .collect();
        let (fix, asked) = go_from("1.0.0", &all).await;
        assert_eq!((fix, asked), (Some(("1.1.0".into(), 1)), MAX_TRIES));
    }

    #[tokio::test]
    async fn without_an_answer_the_best_guess_is_given_with_the_error() {
        let server = Server::start().await;
        server.answer("/osv/v1/query", 403, "");
        let package = Package::new("npm", "x", "1.0.0");
        let known = [
            advisory("A", &[("0", "1.2.0")]),
            advisory("B", &[("0", "1.1.0"), ("1.2.0", "1.2.1")]),
        ];
        let mut searches = [Search::new(&[package], "1.0.0", known.iter())];
        let error = settle(&sources(&server, None).osv, &mut searches).await;
        assert!(error.unwrap().contains("403"));
        let fix = searches[0].fix().unwrap();
        assert_eq!((fix.version.as_str(), fix.known.len()), ("1.2.1", 0));
        assert_eq!(server.asked("/osv/v1/query"), 1);
    }

    #[test]
    fn nothing_known_leads_nowhere() {
        let package = Package::new("npm", "x", "1.0.0");
        assert_eq!(Search::new(&[package], "1.0.0", [].iter()).fix(), None);
    }
}
