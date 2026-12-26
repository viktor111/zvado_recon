//! Looking up a domain: the names under it that certificates were issued
//! for, where those lead, and what is known of the addresses there.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use futures_util::future::join_all;
use serde::{Deserialize, Serialize};

use crate::Sources;
use crate::dns::Answer;
use crate::host::{self, MAX_ADDRESSES, Slot, Status};
use crate::sources::certlogs::Certificates;
use crate::target::{Target, is_public};
use crate::vuln::{FailOn, Tier, count};

/// Parts of names that tell of something not meant for the public, or not
/// looked after: what a person would look at first.
const TELLING: &[&str] = &[
    "admin",
    "backup",
    "bak",
    "beta",
    "ci",
    "confluence",
    "corp",
    "db",
    "debug",
    "demo",
    "dev",
    "develop",
    "development",
    "elastic",
    "git",
    "gitlab",
    "grafana",
    "internal",
    "intranet",
    "jenkins",
    "jira",
    "kibana",
    "legacy",
    "mongo",
    "mysql",
    "old",
    "phpmyadmin",
    "pma",
    "postgres",
    "preprod",
    "preview",
    "qa",
    "redis",
    "sandbox",
    "stage",
    "staging",
    "stg",
    "temp",
    "test",
    "testing",
    "tmp",
    "tst",
    "uat",
    "vpn",
];

/// A name that nobody has. An answer for it is one for every name.
const MADE_UP: &str = "zrecon-made-up-name";

/// What became of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum State {
    /// It leads to an address on the internet.
    Online,
    /// It leads to private addresses only.
    Private,
    /// It is an alias for a name that has no address. If that name can be
    /// had by anyone, so can this one.
    Dangling,
    /// It has no address any more.
    Gone,
    /// The DNS gave no answer about it.
    Unsure,
    /// It was left out, being past the limit.
    Skipped,
}

impl State {
    pub const ALL: [State; 6] = [
        State::Online,
        State::Private,
        State::Dangling,
        State::Gone,
        State::Unsure,
        State::Skipped,
    ];

    pub fn label(self) -> &'static str {
        match self {
            State::Online => "online",
            State::Private => "private",
            State::Dangling => "dangling",
            State::Gone => "gone",
            State::Unsure => "unsure",
            State::Skipped => "skipped",
        }
    }
}

/// A name at or under the domain.
#[derive(Debug, Clone, Serialize)]
pub struct Name {
    pub name: String,
    pub state: State,
    pub addresses: Vec<IpAddr>,
    /// What a dangling name is an alias for.
    pub alias: Option<String>,
    /// Whether the name tells of something not meant for the public.
    pub telling: bool,
    /// `None` for a name that no certificate was found for.
    pub certificates: Option<Certificates>,
}

/// What was found out about one domain.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub domain: String,
    /// Where the names are from.
    pub source: Option<String>,
    pub names: Vec<Name>,
    /// The addresses that the names lead to, the most urgent first.
    pub hosts: Vec<host::Report>,
    pub notes: Vec<String>,
    pub error: Option<String>,
}

impl Report {
    fn failed(domain: &str, error: String) -> Self {
        Report {
            domain: domain.to_string(),
            source: None,
            names: Vec::new(),
            hosts: Vec::new(),
            notes: Vec::new(),
            error: Some(error),
        }
    }

    /// Whether the lookup went through and showed nothing that `fail_on` is
    /// about.
    pub fn is_fine(&self, fail_on: FailOn) -> bool {
        self.error.is_none() && self.hosts.iter().all(|host| host.is_fine(fail_on))
    }

    pub fn in_state(&self, state: State) -> impl Iterator<Item = &Name> {
        self.names.iter().filter(move |name| name.state == state)
    }

    /// The most urgent status of any address.
    pub fn status(&self) -> Status {
        match &self.error {
            Some(_) => Status::Error,
            None => self
                .hosts
                .first()
                .map_or(Status::NoData, |host| host.status),
        }
    }
}

/// The domain that `input` stands for, or why it cannot be looked up.
pub fn parse(input: &str) -> Result<String, String> {
    let Target::Name(domain) = Target::parse(input)? else {
        return Err("an address, which `zrecon ip` looks up".into());
    };
    let domain = domain.strip_prefix("*.").unwrap_or(&domain).to_string();
    // Everything under `co.uk` or `github.io` belongs to other people, and
    // there is far too much of it.
    match psl::domain_str(&domain) {
        Some(_) => Ok(domain),
        None => Err("not a domain that someone can register, such as example.com".into()),
    }
}

/// Looks up `domain`, checking at most `limit` names, and those of
/// `remembered` in any case, whether or not a certificate log has them now.
/// At most as many addresses are looked up.
/// Returns the report and notes on sources that did not answer.
pub async fn look_up(
    sources: &Sources,
    domain: &str,
    limit: usize,
    remembered: &[String],
) -> (Report, Vec<String>) {
    let logged = match sources.certlogs.names(domain).await {
        Ok(logged) => logged,
        Err(error) => return (Report::failed(domain, error), Vec::new()),
    };

    let mut certificates = logged.names;
    let mut names: Vec<(String, Option<Certificates>)> =
        vec![(domain.to_string(), certificates.remove(domain))];
    // The domain itself comes first, then what has a certificate for longest.
    let mut under: Vec<(String, Certificates)> = certificates.into_iter().collect();
    under.sort_by(|a, b| b.1.until.cmp(&a.1.until).then_with(|| a.0.cmp(&b.0)));
    names.extend(under.into_iter().map(|(name, found)| (name, Some(found))));
    let remembered: BTreeSet<&str> = remembered.iter().map(String::as_str).collect();
    let logged_names: BTreeSet<&str> = names.iter().map(|(name, _)| name.as_str()).collect();
    let others: Vec<(String, Option<Certificates>)> = remembered
        .difference(&logged_names)
        .map(|name| (name.to_string(), None))
        .collect();
    names.extend(others);

    let made_up = format!("{MADE_UP}.{domain}");
    let (names, any_name) = tokio::join!(
        join_all(
            names
                .into_iter()
                .enumerate()
                .map(async |(index, (name, found))| {
                    let answer = match index < limit || remembered.contains(name.as_str()) {
                        true => Some(sources.dns.addresses(&name).await),
                        false => None,
                    };
                    name_of(name, found, answer, domain)
                })
        ),
        sources.dns.addresses(&made_up)
    );
    let mut notes = Vec::new();
    if let Some(reason) = &logged.incomplete {
        notes.push(format!("Some names may be missing: {reason}."));
    }
    if let Answer::Addresses(_) = any_name {
        notes.push(format!(
            "Made-up names under {domain} have an address too, so one that is \
             online need not be in use."
        ));
    }
    notes.extend(name_notes(&names));

    let (led, left_out) = led_to(&names, limit);
    if left_out > 0 {
        let were = if left_out == 1 {
            "address was"
        } else {
            "addresses were"
        };
        notes.push(format!(
            "{left_out} more {were} not looked up. At most {MAX_ADDRESSES} are for each name, and \
             {limit} in all (--limit)."
        ));
    }
    let (hosts, source_notes) = hosts(sources, led).await;
    let mut names: Vec<Name> = names.into_iter().map(|(name, _)| name).collect();
    names.sort_by(|a, b| a.state.cmp(&b.state).then_with(|| a.name.cmp(&b.name)));

    // With no answer about any name, nothing was found out.
    let error = names
        .iter()
        .all(|name| matches!(name.state, State::Unsure | State::Skipped))
        .then(|| "the DNS answered about none of the names".to_string());
    let report = Report {
        domain: domain.to_string(),
        source: Some(logged.source),
        names,
        hosts,
        notes,
        error,
    };
    (report, source_notes)
}

/// Puts together what is known of a name. The reason comes with it when the
/// DNS gave no answer.
fn name_of(
    name: String,
    certificates: Option<Certificates>,
    answer: Option<Answer>,
    domain: &str,
) -> (Name, Option<String>) {
    let mut reason = None;
    let (state, addresses, alias) = match answer {
        None => (State::Skipped, Vec::new(), None),
        Some(Answer::Addresses(addresses)) => {
            let state = match addresses.iter().any(|address| is_public(*address)) {
                true => State::Online,
                false => State::Private,
            };
            (state, addresses, None)
        }
        Some(Answer::Nothing { alias: Some(alias) }) => (State::Dangling, Vec::new(), Some(alias)),
        Some(Answer::Nothing { alias: None }) => (State::Gone, Vec::new(), None),
        Some(Answer::Failed(error)) => {
            reason = Some(error);
            (State::Unsure, Vec::new(), None)
        }
    };
    let name = Name {
        telling: is_telling(&name, domain),
        name,
        state,
        addresses,
        alias,
        certificates,
    };
    (name, reason)
}

/// Whether the part of `name` that comes before `domain` has a telling word.
fn is_telling(name: &str, domain: &str) -> bool {
    let own = name.strip_suffix(domain).unwrap_or_default();
    own.split(|c: char| !c.is_ascii_alphabetic())
        .any(|word| TELLING.contains(&word))
}

fn name_notes(names: &[(Name, Option<String>)]) -> Vec<String> {
    let mut notes = Vec::new();
    let reasons: Vec<&String> = names
        .iter()
        .filter_map(|(_, reason)| reason.as_ref())
        .collect();
    if let Some(first) = reasons.first() {
        notes.push(format!(
            "The DNS gave no answer about {}: {first}.",
            count(reasons.len(), "name")
        ));
    }
    let skipped = names
        .iter()
        .filter(|(name, _)| name.state == State::Skipped);
    let skipped = skipped.count();
    if skipped > 0 {
        notes.push(format!(
            "{} left out, the ones with the oldest certificates (--limit).",
            match skipped {
                1 => "1 name was".to_string(),
                more => format!("{more} names were"),
            }
        ));
    }
    notes
}

/// The addresses to look up, with the names that lead to each, and how many
/// more there are. How many a name has is up to whoever answers for it, and
/// each costs the sources a question, so there is a limit for each name and
/// one for all. Every name has its first address looked up before any has its
/// second.
fn led_to(
    names: &[(Name, Option<String>)],
    limit: usize,
) -> (BTreeMap<IpAddr, BTreeSet<&str>>, usize) {
    let public = |name: &'_ Name| -> Vec<IpAddr> {
        let addresses = name.addresses.iter().copied();
        addresses.filter(|address| is_public(*address)).collect()
    };
    let addresses: Vec<(&str, Vec<IpAddr>)> = names
        .iter()
        .map(|(name, _)| (name.name.as_str(), public(name)))
        .collect();
    let mut led: BTreeMap<IpAddr, BTreeSet<&str>> = BTreeMap::new();
    for turn in 0..MAX_ADDRESSES {
        for address in addresses.iter().filter_map(|(_, all)| all.get(turn)) {
            if led.len() < limit {
                led.entry(*address).or_default();
            }
        }
    }
    let mut left_out = BTreeSet::new();
    for (name, all) in addresses {
        for address in all {
            match led.get_mut(&address) {
                Some(names) => {
                    names.insert(name);
                }
                None => {
                    left_out.insert(address);
                }
            }
        }
    }
    (led, left_out.len())
}

/// Reports on each address that is led to, the most urgent first.
async fn hosts(
    sources: &Sources,
    led: BTreeMap<IpAddr, BTreeSet<&str>>,
) -> (Vec<host::Report>, Vec<String>) {
    let slots = led
        .iter()
        .map(|(address, names)| Slot {
            target: address.to_string(),
            address: Ok(*address),
            others: Vec::new(),
            names: names.iter().map(ToString::to_string).collect(),
        })
        .collect();
    let (mut hosts, notes) = host::report_on(sources, slots).await;
    hosts.sort_by_key(|host| {
        let exploited = host.in_tier(Tier::Exploited);
        (
            host.status,
            std::cmp::Reverse((exploited, host.vulns.len())),
        )
    });
    (hosts, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Server, name_server, sources_with_dns};

    #[test]
    fn a_domain_is_one_that_can_be_registered() {
        for (input, domain) in [
            ("Example.com", "example.com"),
            ("https://www.example.co.uk/a", "www.example.co.uk"),
            ("someone.github.io", "someone.github.io"),
        ] {
            assert_eq!(parse(input).as_deref(), Ok(domain));
        }
        for input in ["com", "co.uk", "github.io", "localhost", "1.1.1.1", "a b"] {
            assert!(parse(input).is_err(), "{input}");
        }
    }

    #[test]
    fn telling_names_are_found_by_their_words() {
        for name in [
            "staging-old.site.test",
            "jenkins.site.test",
            "db1.eu.site.test",
            "api.dev.site.test",
        ] {
            assert!(is_telling(name, "site.test"), "{name}");
        }
        // Neither parts of words nor the domain's own name count.
        for name in ["www.site.test", "device.site.test", "latest.site.test"] {
            assert!(!is_telling(name, "site.test"), "{name}");
        }
        assert!(!is_telling("www.test-site.com", "test-site.com"));
    }

    fn crtsh(names: &[&str]) -> String {
        let items: Vec<String> = names
            .iter()
            .enumerate()
            .map(|(index, name)| {
                format!(
                    r#"{{"name_value":"{name}","not_before":"2026-01-01T00:00:00","not_after":"2027-01-{:02}T00:00:00"}}"#,
                    28 - index
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    const NAMES: [&str; 7] = [
        "www.site.test",
        "staging-old.site.test",
        "intranet.site.test",
        "shop.site.test",
        "former.site.test",
        "broken.site.test",
        "both.site.test",
    ];

    async fn setup(names: &[&str]) -> (Server, Sources) {
        let server = Server::start().await;
        server.answer("/crtsh/json", 200, &crtsh(names));
        server.answer("/internetdb/1.1.1.1", 200, r#"{"ports":[443]}"#);
        server.answer(
            "/internetdb/9.9.9.9",
            200,
            r#"{"ports":[80],"vulns":["CVE-2021-44228"]}"#,
        );
        server.kev(&["CVE-2021-44228"]);
        server.epss(&[]);
        let dns = name_server(&[
            ("site.test", "A", "1.1.1.1"),
            ("www.site.test", "A", "1.1.1.1"),
            ("staging-old.site.test", "A", "9.9.9.9"),
            ("intranet.site.test", "A", "10.0.0.5"),
            ("shop.site.test", "CNAME", "shops.gone.test"),
            ("broken.site.test", "FAILS", ""),
            ("both.site.test", "A", "10.0.0.6"),
            ("both.site.test", "A", "1.1.1.1"),
        ])
        .await;
        let sources = sources_with_dns(&server, dns);
        (server, sources)
    }

    #[tokio::test]
    async fn names_are_followed_to_their_addresses() {
        let (server, sources) = setup(&NAMES).await;
        let (report, _) = look_up(&sources, "site.test", 100, &[]).await;
        assert_eq!(report.error, None);
        let states: Vec<(&str, State)> = report
            .names
            .iter()
            .map(|name| (name.name.as_str(), name.state))
            .collect();
        assert_eq!(
            states,
            [
                ("both.site.test", State::Online),
                ("site.test", State::Online),
                ("staging-old.site.test", State::Online),
                ("www.site.test", State::Online),
                ("intranet.site.test", State::Private),
                ("shop.site.test", State::Dangling),
                ("former.site.test", State::Gone),
                ("broken.site.test", State::Unsure),
            ]
        );
        assert_eq!(report.names[5].alias.as_deref(), Some("shops.gone.test"));

        // One report per address, the most urgent first.
        let hosts: Vec<(String, &[String])> = report
            .hosts
            .iter()
            .map(|host| (host.target.clone(), &host.names[..]))
            .collect();
        assert_eq!(hosts.len(), 2);
        assert_eq!(hosts[0].0, "9.9.9.9");
        assert_eq!(hosts[0].1, ["staging-old.site.test"]);
        assert_eq!(hosts[1].0, "1.1.1.1");
        assert_eq!(hosts[1].1, ["both.site.test", "site.test", "www.site.test"]);
        assert_eq!(report.status(), Status::Exploited);
        assert!(!report.is_fine(FailOn::Exploited));
        assert_eq!(server.asked("/internetdb/1.1.1.1"), 1);
        assert_eq!(server.asked("/internetdb/10.0.0.5"), 0);
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        assert!(report.notes[0].contains("no answer about 1 name"));
    }

    #[tokio::test]
    async fn the_limit_keeps_the_domain_and_the_newest() {
        let (_server, sources) = setup(&NAMES).await;
        let (report, _) = look_up(&sources, "site.test", 2, &[]).await;
        let skipped = report.in_state(State::Skipped).count();
        let checked: Vec<&str> = report
            .names
            .iter()
            .filter(|name| name.state != State::Skipped)
            .map(|name| name.name.as_str())
            .collect();
        assert_eq!(
            (skipped, &checked[..]),
            (6, &["site.test", "www.site.test"][..])
        );
        assert!(report.notes[0].starts_with("6 names were left out"));
        assert!(report.is_fine(FailOn::Exploited));
    }

    #[tokio::test]
    async fn a_domain_does_not_decide_how_much_is_asked() {
        let server = Server::start().await;
        let names = ["a.site.test", "b.site.test", "c.site.test"];
        server.answer("/crtsh/json", 200, &crtsh(&names));
        let addresses: Vec<(&str, String)> = (0..3)
            .flat_map(|name| (1..=20).map(move |n| (name, format!("9.9.{name}.{n}"))))
            .map(|(name, address)| (names[name], address))
            .collect();
        let records: Vec<(&str, &str, &str)> = addresses
            .iter()
            .map(|(name, address)| (*name, "A", address.as_str()))
            .collect();
        let sources = sources_with_dns(&server, name_server(&records).await);
        for (limit, looked_up) in [(100, 3 * MAX_ADDRESSES), (7, 7)] {
            let (report, _) = look_up(&sources, "site.test", limit, &[]).await;
            assert_eq!(report.hosts.len(), looked_up);
            let left_out = format!("{} more addresses were not looked up", 60 - looked_up);
            let note = report.notes.iter().find(|note| note.starts_with(&left_out));
            assert!(note.is_some(), "{:?}", report.notes);
            // Each name has its share.
            for name in names {
                let mut hosts = report.hosts.iter();
                assert!(hosts.any(|host| host.names == [name]), "{name}");
            }
        }
    }

    #[tokio::test]
    async fn a_domain_that_answers_to_every_name_is_pointed_out() {
        let server = Server::start().await;
        server.answer("/crtsh/json", 200, &crtsh(&["www.site.test"]));
        let made_up = format!("{MADE_UP}.site.test");
        let dns = name_server(&[(&made_up, "A", "1.1.1.1"), ("site.test", "A", "1.1.1.1")]).await;
        let (report, _) = look_up(&sources_with_dns(&server, dns), "site.test", 9, &[]).await;
        assert!(
            report.notes[0].starts_with("Made-up names"),
            "{:?}",
            report.notes
        );
    }

    #[tokio::test]
    async fn no_answers_at_all_are_a_failure() {
        let server = Server::start().await;
        server.answer("/crtsh/json", 200, &crtsh(&["www.site.test"]));
        let dns = name_server(&[("site.test", "FAILS", ""), ("www.site.test", "FAILS", "")]).await;
        let sources = sources_with_dns(&server, dns);
        assert!(
            !look_up(&sources, "site.test", 9, &[])
                .await
                .0
                .is_fine(FailOn::Exploited)
        );

        server.replace("/crtsh/json", 403, "");
        server.answer("/certspotter/v1/issuances", 403, "");
        let (report, _) = look_up(&sources, "other.test", 9, &[]).await;
        assert!(report.error.unwrap().starts_with("crt.sh answered 403"));
    }
}
