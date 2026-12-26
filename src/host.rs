//! Looking up addresses: what is known to be open there, whose network it
//! is, and which CVEs come with it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use futures_util::future::join_all;
use futures_util::stream::{self, StreamExt};
use serde::Serialize;

use crate::Sources;
use crate::cve::CveId;
use crate::sources::internetdb::{Host, software};
use crate::sources::ripestat::Network;
use crate::target::Target;
use crate::vuln::{FailOn, Tier, Vuln, count};

/// Names that are resolved at the same time.
const RESOLVED_AT_ONCE: usize = 32;

/// Most addresses of one name that are looked up.
pub const MAX_ADDRESSES: usize = 16;

/// Most items that a note names.
const MAX_NAMED: usize = 4;

/// Says why a CVE that is listed may not be there.
const UNPROVEN: &str = "InternetDB does not say how it knows of a CVE. One that is taken from a \
    version number may be fixed already, as distributions patch packages without changing it.";

/// What a report comes to. The order is from most to least urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// The lookup could not be completed.
    Error,
    /// At least one CVE is in the KEV catalog.
    Exploited,
    /// At least one CVE has a high EPSS score.
    HighEpss,
    /// There are CVEs, none of them singled out.
    Known,
    /// Nothing was found, but not everything could be looked up.
    Incomplete,
    /// InternetDB knows the address and lists no CVEs.
    Clear,
    /// InternetDB knows nothing of the address.
    NoData,
}

impl Status {
    pub const ALL: [Status; 7] = [
        Status::Error,
        Status::Exploited,
        Status::HighEpss,
        Status::Known,
        Status::Incomplete,
        Status::Clear,
        Status::NoData,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Status::Error => "failed",
            Status::Exploited => "exploited",
            Status::HighEpss => "high EPSS",
            Status::Known => "known CVEs",
            Status::Incomplete => "partly checked",
            Status::Clear => "no CVEs",
            Status::NoData => "no data",
        }
    }
}

/// What was found out about one address.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub target: String,
    pub address: Option<IpAddr>,
    /// Further addresses of the target that were not looked up here.
    pub other_addresses: Vec<IpAddr>,
    /// The names of the domain looked up that lead here, if one was.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    pub status: Status,
    pub network: Option<Network>,
    pub hostnames: Vec<String>,
    pub ports: Vec<u16>,
    pub tags: Vec<String>,
    pub cpes: Vec<String>,
    /// `cpes` in readable form.
    pub software: Vec<String>,
    /// The most urgent first.
    pub vulns: Vec<Vuln>,
    /// What the reader should know before acting on this.
    pub notes: Vec<String>,
    /// Why the lookup could not be completed, when it could not.
    pub error: Option<String>,
}

impl Report {
    pub fn failed(target: &str, error: String) -> Self {
        Report {
            target: target.to_string(),
            address: None,
            other_addresses: Vec::new(),
            names: Vec::new(),
            status: Status::Error,
            network: None,
            hostnames: Vec::new(),
            ports: Vec::new(),
            tags: Vec::new(),
            cpes: Vec::new(),
            software: Vec::new(),
            vulns: Vec::new(),
            notes: Vec::new(),
            error: Some(error),
        }
    }

    /// Whether the lookup went through and showed nothing that `fail_on` is
    /// about.
    pub fn is_fine(&self, fail_on: FailOn) -> bool {
        // What is listed need not be a CVE.
        let is_clear = matches!(self.status, Status::Clear | Status::NoData);
        self.error.is_none()
            && (fail_on != FailOn::Any || is_clear)
            && self
                .vulns
                .iter()
                .all(|vuln| !fail_on.is_met(vuln.status, vuln.exploited))
    }

    /// Whether the address belongs to a CDN and not to the target.
    pub fn is_cdn(&self) -> bool {
        let cdn = self.network.as_ref().and_then(Network::cdn);
        cdn.is_some() || self.tags.iter().any(|tag| tag == "cdn")
    }

    pub fn in_tier(&self, tier: Tier) -> usize {
        self.vulns.iter().filter(|vuln| vuln.status == tier).count()
    }
}

/// Something given to look up: a target, or text that is none and why.
pub struct Request {
    pub input: String,
    pub target: Result<Target, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Time allowed for resolving a name.
    pub timeout: Duration,
    /// Whether to look up all addresses of a name, and not only the first.
    pub all_addresses: bool,
}

/// An address to report on, or why there is none.
pub struct Slot {
    /// What the report is called.
    pub target: String,
    pub address: Result<IpAddr, String>,
    /// Further addresses of the target, for the report to mention.
    pub others: Vec<IpAddr>,
    /// Names that lead to the address, for the report to list.
    pub names: Vec<String>,
}

/// Looks up everything in `requests`. Returns the reports in the order asked
/// for, and notes on sources that did not answer.
pub async fn look_up(
    sources: &Sources,
    requests: Vec<Request>,
    options: Options,
) -> (Vec<Report>, Vec<String>) {
    let slots: Vec<Slot> = stream::iter(requests)
        .map(|request| slots(request, options))
        .buffered(RESOLVED_AT_ONCE)
        .collect::<Vec<_>>()
        .await
        .into_iter()
        .flatten()
        .collect();
    report_on(sources, slots).await
}

/// Reports on every one of `slots`, in their order. Returns notes on sources
/// that did not answer as well.
pub async fn report_on(sources: &Sources, slots: Vec<Slot>) -> (Vec<Report>, Vec<String>) {
    // Several targets can share an address, which is then asked about once.
    let addresses: BTreeSet<IpAddr> = slots
        .iter()
        .filter_map(|slot| slot.address.as_ref().ok().copied())
        .collect();
    let seen = join_all(addresses.iter().map(async |address| {
        let answers = tokio::join!(
            sources.internetdb.host(*address),
            sources.ripestat.network(*address)
        );
        (*address, answers)
    }))
    .await;

    let mut notes = Vec::new();
    let failed: Vec<&String> = seen
        .iter()
        .filter_map(|(_, (_, network))| network.as_ref().err())
        .collect();
    if let Some(error) = failed.first() {
        let addresses = match failed.len() {
            1 => "1 address".to_string(),
            many => format!("{many} addresses"),
        };
        notes.push(format!("{error}. The network is missing for {addresses}."));
    }

    let ids: BTreeSet<CveId> = seen
        .iter()
        .filter_map(|(_, (host, _))| host.as_ref().ok()?.as_ref())
        .flat_map(|host| host.vulns.iter().filter_map(|vuln| vuln.parse().ok()))
        .collect();
    let ids: Vec<CveId> = ids.into_iter().collect();
    let findings = sources.intel.look_up(&ids).await;
    notes.extend(findings.notes);
    let vulns: HashMap<CveId, Vuln> = findings
        .vulns
        .into_iter()
        .map(|vuln| (vuln.id, vuln))
        .collect();

    let seen: HashMap<IpAddr, _> = seen.into_iter().collect();
    let reports = slots
        .into_iter()
        .map(|slot| match slot.address {
            Err(error) => Report::failed(&slot.target, error),
            Ok(address) => {
                let (host, network) = &seen[&address];
                let mut report = match host {
                    Err(error) => Report::failed(&slot.target, error.clone()),
                    Ok(host) => report(&slot.target, host.as_ref(), &vulns),
                };
                report.address = Some(address);
                report.network = network.as_ref().ok().cloned();
                report.other_addresses = slot.others;
                report.names = slot.names;
                report.notes.splice(0..0, address_notes(&report));
                report
            }
        })
        .collect();
    (reports, notes)
}

/// The addresses to report on for `request`.
async fn slots(request: Request, options: Options) -> Vec<Slot> {
    let failed = |target: String, error| {
        vec![Slot {
            target,
            address: Err(error),
            others: Vec::new(),
            names: Vec::new(),
        }]
    };
    let target = match request.target {
        Ok(target) => target,
        Err(error) => return failed(request.input, format!("invalid target: {error}")),
    };
    let mut addresses = match target.addresses(options.timeout).await {
        Ok(addresses) => addresses,
        Err(error) => return failed(target.to_string(), error),
    };
    let looked_up = if options.all_addresses {
        MAX_ADDRESSES
    } else {
        1
    };
    let others = addresses.split_off(addresses.len().min(looked_up));
    addresses
        .into_iter()
        .map(|address| Slot {
            target: target.to_string(),
            address: Ok(address),
            others: others.clone(),
            names: Vec::new(),
        })
        .collect()
}

fn report(target: &str, host: Option<&Host>, vulns: &HashMap<CveId, Vuln>) -> Report {
    let mut report = Report {
        error: None,
        status: Status::NoData,
        ..Report::failed(target, String::new())
    };
    let Some(host) = host else {
        report.notes.push(
            "InternetDB has nothing on this address. It holds what Shodan's scans came \
             across, so this does not show that nothing is open."
                .into(),
        );
        return report;
    };

    report.ports = host.ports.clone();
    report.ports.sort_unstable();
    report.hostnames = host.hostnames.clone();
    report.tags = host.tags.clone();
    report.cpes = host.cpes.clone();
    let mut seen = HashSet::new();
    for cpe in &host.cpes {
        let name = software(cpe).unwrap_or_else(|| cpe.clone());
        if seen.insert(name.clone()) {
            report.software.push(name);
        }
    }

    let mut others = Vec::new();
    let mut ids = BTreeSet::new();
    for vuln in &host.vulns {
        match vuln.parse::<CveId>() {
            Ok(id) => {
                ids.insert(id);
            }
            Err(_) => others.push(vuln.as_str()),
        }
    }
    report.vulns = ids.iter().map(|id| vulns[id].clone()).collect();
    report.vulns.sort_by(Vuln::by_urgency);
    report.status = match report.vulns.first().map(|vuln| vuln.status) {
        Some(Tier::Exploited) => Status::Exploited,
        Some(Tier::HighEpss) => Status::HighEpss,
        Some(Tier::Known | Tier::Unknown) => Status::Known,
        None if !others.is_empty() => Status::Known,
        None => Status::Clear,
    };

    if !host.vulns.is_empty() {
        report.notes.push(UNPROVEN.into());
    }
    if !others.is_empty() {
        let named = name_some(&others);
        report.notes.push(format!(
            "InternetDB also lists {named}, which is not a CVE and is not ranked."
        ));
    }
    let unscored: Vec<String> = report
        .vulns
        .iter()
        .filter(|vuln| vuln.epss.is_none() && vuln.status != Tier::Exploited)
        .map(|vuln| vuln.id.to_string())
        .collect();
    if !unscored.is_empty() {
        let have = if unscored.len() == 1 { "has" } else { "have" };
        report.notes.push(format!(
            "{} {have} no EPSS score and come last for that alone: {}.",
            count(unscored.len(), "CVE"),
            name_some(&unscored)
        ));
    }
    report
}

/// What to know about the address before reading on.
fn address_notes(report: &Report) -> Vec<String> {
    let mut notes = Vec::new();
    if report.is_cdn() {
        let cdn = report.network.as_ref().and_then(Network::cdn);
        let owner = cdn.map_or("a CDN".to_string(), |name| format!("{name}, a CDN"));
        notes.push(format!(
            "The address belongs to {owner}. What is listed is the CDN's own, and not \
             that of the servers behind it."
        ));
    }
    if !report.other_addresses.is_empty() {
        let named = name_some(&report.other_addresses);
        notes.push(format!(
            "The name also leads to {named}, not looked up here (--all-addresses does)."
        ));
    }
    notes
}

/// The first few of `items`, and how many more there are.
pub fn name_some<T: ToString>(items: &[T]) -> String {
    let named: Vec<String> = items
        .iter()
        .take(MAX_NAMED)
        .map(ToString::to_string)
        .collect();
    match items.len().saturating_sub(MAX_NAMED) {
        0 => named.join(", "),
        more => format!("{} and {more} more", named.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Server, sources};

    const HOST: &str = r#"{"ip":"45.33.32.156","ports":[443,22],"hostnames":["scanme.test"],
        "cpes":["cpe:/a:apache:http_server:2.4.7","cpe:/a:apache:http_server:2.4.7"],"tags":["cloud"],
        "vulns":["CVE-2021-44228","MS17-010","CVE-2024-3094","CVE-2026-0001"]}"#;

    fn network(asn: u32, name: &str) -> String {
        format!(
            r#"{{"data":{{"resource":"45.33.32.0/19","announced":true,"asns":[{{"asn":{asn},"holder":"{name}"}}]}}}}"#
        )
    }

    async fn server() -> Server {
        let server = Server::start().await;
        server.answer("/internetdb/45.33.32.156", 200, HOST);
        server.answer(
            "/ripestat/prefix-overview/data.json",
            200,
            &network(63949, "LINODE - Linode"),
        );
        server.kev(&["CVE-2021-44228"]);
        server.epss(&[("CVE-2021-44228", "0.9"), ("CVE-2024-3094", "0.5")]);
        server.cvedb("CVE-2026-0001", r#"{"summary":"New","cvss":9.8}"#);
        server
    }

    fn requests(inputs: &[&str]) -> Vec<Request> {
        inputs
            .iter()
            .map(|input| Request {
                input: input.to_string(),
                target: Target::parse(input),
            })
            .collect()
    }

    async fn run(server: &Server, inputs: &[&str]) -> (Vec<Report>, Vec<String>) {
        let options = Options {
            timeout: Duration::from_secs(20),
            all_addresses: false,
        };
        look_up(&sources(server, None), requests(inputs), options).await
    }

    #[tokio::test]
    async fn an_address_is_reported_with_its_cves_ranked() {
        let server = server().await;
        let (reports, notes) = run(&server, &["45.33.32.156"]).await;
        assert!(notes.is_empty(), "{notes:?}");
        let report = &reports[0];
        assert_eq!(report.status, Status::Exploited);
        assert!(!report.is_fine(FailOn::Exploited));
        assert_eq!(report.ports, [22, 443]);
        assert_eq!(report.software, ["apache http server 2.4.7"]);
        assert_eq!(report.network.as_ref().unwrap().prefix, "45.33.32.0/19");
        let ids: Vec<String> = report.vulns.iter().map(|v| v.id.to_string()).collect();
        assert_eq!(ids, ["CVE-2021-44228", "CVE-2024-3094", "CVE-2026-0001"]);

        let notes = report.notes.join("\n");
        assert!(notes.contains("MS17-010"), "{notes}");
        assert!(notes.contains("1 CVE has no EPSS score"), "{notes}");
        assert!(!notes.contains("CDN"), "{notes}");
    }

    #[tokio::test]
    async fn an_address_that_nothing_is_known_of_is_no_failure() {
        let server = server().await;
        let (reports, _) = run(&server, &["9.9.9.9"]).await;
        assert_eq!(reports[0].status, Status::NoData);
        assert!(reports[0].is_fine(FailOn::Exploited));
        assert!(reports[0].notes[0].contains("does not show that nothing is open"));
    }

    #[tokio::test]
    async fn a_failure_is_not_passed_off_as_nothing_known() {
        let server = server().await;
        server.replace("/internetdb/45.33.32.156", 404, "<html>");
        let (reports, _) = run(&server, &["45.33.32.156"]).await;
        assert_eq!(reports[0].status, Status::Error);
        assert!(!reports[0].is_fine(FailOn::Exploited));
        assert_eq!(
            reports[0].error.as_deref(),
            Some("InternetDB answered 404 Not Found")
        );
        assert!(reports[0].network.is_some());
    }

    #[tokio::test]
    async fn what_cannot_be_looked_up_does_not_stop_the_rest() {
        let server = server().await;
        let (reports, _) = run(&server, &["bad host", "10.0.0.1", "45.33.32.156"]).await;
        let status: Vec<Status> = reports.iter().map(|report| report.status).collect();
        assert_eq!(status, [Status::Error, Status::Error, Status::Exploited]);
        assert_eq!(reports[0].target, "bad host");
        // Nothing of the private address was sent anywhere.
        assert_eq!(server.asked("/internetdb/10.0.0.1"), 0);
        assert_eq!(server.asked("/ripestat/prefix-overview/data.json"), 1);
    }

    #[tokio::test]
    async fn an_address_given_twice_is_asked_about_once() {
        let server = server().await;
        let (reports, _) = run(&server, &["45.33.32.156", "https://45.33.32.156/"]).await;
        assert_eq!(reports.len(), 2);
        assert_eq!(server.asked("/internetdb/45.33.32.156"), 1);
        assert_eq!(server.asked("/ripestat/prefix-overview/data.json"), 1);
    }

    #[tokio::test]
    async fn a_missing_network_is_a_note_and_not_a_failure() {
        let server = server().await;
        server.replace("/internetdb/45.33.32.156", 200, r#"{"ports":[80]}"#);
        server.replace("/ripestat/prefix-overview/data.json", 403, "");
        let (reports, notes) = run(&server, &["45.33.32.156"]).await;
        assert_eq!(reports[0].status, Status::Clear);
        assert!(reports[0].is_fine(FailOn::Exploited));
        assert_eq!(
            notes,
            ["RIPEstat answered 403 Forbidden. The network is missing for 1 address."]
        );
    }

    #[tokio::test]
    async fn a_cdn_is_pointed_out() {
        let server = server().await;
        server.replace(
            "/ripestat/prefix-overview/data.json",
            200,
            &network(13335, "CLOUDFLARENET - Cloudflare, Inc."),
        );
        let (reports, _) = run(&server, &["45.33.32.156"]).await;
        assert!(
            reports[0].notes[0].starts_with("The address belongs to Cloudflare, a CDN."),
            "{:?}",
            reports[0].notes
        );
    }

    #[tokio::test]
    async fn not_knowing_whether_a_cve_is_exploited_is_not_fine() {
        let server = server().await;
        server.replace(
            "/internetdb/45.33.32.156",
            200,
            r#"{"ports":[80],"vulns":["CVE-2026-0001"]}"#,
        );
        assert!(run(&server, &["45.33.32.156"]).await.0[0].is_fine(FailOn::Exploited));
        server.replace("/kev", 403, "");
        server.replace("/kev-copy", 403, "");
        assert!(!run(&server, &["45.33.32.156"]).await.0[0].is_fine(FailOn::Exploited));
    }

    #[test]
    fn a_long_list_is_cut_short_in_a_note() {
        assert_eq!(name_some(&["a", "b"]), "a, b");
        assert_eq!(
            name_some(&["a", "b", "c", "d", "e", "f"]),
            "a, b, c, d and 2 more"
        );
    }
}
