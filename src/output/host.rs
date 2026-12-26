//! Reports on addresses.

use super::{
    CELL_WIDTH, Card, MAX_LINES, Paint, Row, Style, cvss, dim, draw, listed, more, percent, plain,
    room, row, shown, span, status_paint, table, tier_paint, wrapped,
};
use crate::host::{Report, Status};
use crate::sources::ripestat::Network;
use crate::text::{clean, truncate, width};
use crate::vuln::{Tier, Vuln, count};

/// Host names listed on a card before the rest are summarised.
const MAX_HOSTNAMES: usize = 5;

/// One card per address.
pub fn host_cards(reports: &[Report], style: Style) -> String {
    let mut out = String::new();
    for report in reports {
        host_card(&mut out, report, style);
    }
    out.push_str(&host_summary(reports));
    out
}

/// Draws one card, and the empty line after it.
pub(super) fn host_card(out: &mut String, report: &Report, style: Style) {
    let card = Card {
        title: report.target.clone(),
        badge: host_badge(report),
        paint: status_paint(report.status),
        rows: host_rows(report, style),
    };
    draw(out, &card, style);
    out.push('\n');
}

pub(super) fn host_badge(report: &Report) -> String {
    let label = report.status.label();
    match report.status {
        Status::Exploited => format!("{} {label}", report.in_tier(Tier::Exploited)),
        Status::HighEpss => format!("{} {label}", report.in_tier(Tier::HighEpss)),
        Status::Known if !report.vulns.is_empty() => count(report.vulns.len(), "CVE"),
        _ => label.to_string(),
    }
}

fn host_rows(report: &Report, style: Style) -> Vec<Row> {
    let room = room(style);
    let mut rows = Vec::new();
    if let Some(address) = report.address {
        let address = address.to_string();
        // A card that is titled with the address need not repeat it.
        if address != report.target {
            rows.push(row("Address", vec![plain(&address)]));
        }
    }
    if !report.names.is_empty() {
        let mut names = report.names[..report.names.len().min(MAX_HOSTNAMES)].join(", ");
        if report.names.len() > MAX_HOSTNAMES {
            names.push_str(&format!(" + {} more", report.names.len() - MAX_HOSTNAMES));
        }
        rows.extend(wrapped("For", &names, room, MAX_LINES, Paint::Plain));
    }
    if let Some(network) = &report.network {
        rows.extend(wrapped(
            "Network",
            &network_line(network),
            room,
            2,
            Paint::Plain,
        ));
    }
    if let Some(error) = &report.error {
        rows.extend(wrapped("Error", error, room, MAX_LINES, Paint::Plain));
    }

    // The name that was asked for is in the title.
    let names: Vec<&String> = report
        .hostnames
        .iter()
        .filter(|name| {
            let is_shown = |shown: &String| name.eq_ignore_ascii_case(shown);
            !is_shown(&report.target) && !report.names.iter().any(is_shown)
        })
        .collect();
    let shown = match names.len() > MAX_HOSTNAMES + 1 {
        true => MAX_HOSTNAMES,
        false => names.len(),
    };
    for (index, name) in names[..shown].iter().enumerate() {
        rows.push(row(
            if index == 0 { "Names" } else { "" },
            vec![plain(name)],
        ));
    }
    if names.len() > shown {
        let more = names.len() - shown;
        rows.push(row(
            "",
            vec![dim(&format!("+ {more} more (listed by -o json)"))],
        ));
    }

    if !report.ports.is_empty() {
        let ports = ports(report);
        rows.extend(wrapped("Ports", &ports, room, MAX_LINES, Paint::Plain));
    }
    if !report.software.is_empty() {
        let software = report.software.join(", ");
        rows.extend(wrapped(
            "Software",
            &software,
            room,
            MAX_LINES,
            Paint::Plain,
        ));
    }
    if !report.tags.is_empty() {
        rows.extend(wrapped(
            "Tags",
            &report.tags.join(", "),
            room,
            2,
            Paint::Plain,
        ));
    }
    rows.extend(vuln_rows(&report.vulns, style));
    for note in &report.notes {
        rows.extend(wrapped("Note", note, room, usize::MAX, Paint::Dim));
    }
    rows
}

/// The CVEs of an address, under a label that says what to do about them.
fn vuln_rows(vulns: &[Vuln], style: Style) -> Vec<Row> {
    let shown = shown(vulns.len(), style);
    let id_width = vulns[..shown]
        .iter()
        .map(|vuln| vuln.id.to_string().len())
        .max()
        .unwrap_or(0);
    let mut rows = Vec::new();
    let mut previous = None;
    for vuln in &vulns[..shown] {
        let label = match vuln.status {
            tier if previous == Some(tier) => "",
            Tier::Exploited => "Fix now",
            Tier::HighEpss => "Next",
            Tier::Known => "Later",
            Tier::Unknown => "Unknown",
        };
        previous = Some(vuln.status);
        let id = format!("{:<id_width$}", vuln.id);
        let mut spans = vec![
            span(&id, tier_paint(vuln.status)),
            plain(&format!("  EPSS {:>5}", percent(vuln.epss))),
            plain(&format!("  CVSS {:>4}", cvss(vuln))),
        ];
        if vuln.exploited == Some(true) {
            let since = vuln.kev.as_ref().map(|kev| format!(" {}", kev.added));
            spans.push(plain(&format!("  KEV{}", since.unwrap_or_default())));
        }
        if vuln.kev.as_ref().is_some_and(|kev| kev.ransomware) {
            spans.push(span("  ransomware", Paint::Red));
        }
        rows.push(row(label, spans));
    }
    if vulns.len() > shown {
        let rest = more(&vulns[shown..]);
        rows.push(row("", vec![dim(&format!("+ {rest} (--all)"))]));
    }
    rows
}

fn ports(report: &Report) -> String {
    let ports: Vec<String> = report.ports.iter().map(u16::to_string).collect();
    ports.join(", ")
}

/// As many of `ports` as a table cell takes, and how many more there are. A
/// port is never cut in two, which would name another one.
fn some_ports(ports: &[u16]) -> String {
    let mut cell = String::new();
    for (index, port) in ports.iter().enumerate() {
        let before = if index == 0 { "" } else { ", " };
        let next = format!("{cell}{before}{port}");
        if width(&next) > CELL_WIDTH {
            return format!("{cell} +{}", ports.len() - index);
        }
        cell = next;
    }
    cell
}

fn network_line(network: &Network) -> String {
    if network.announced_by.is_empty() {
        return format!("{}, not in use on the internet now", network.prefix);
    }
    let holders: Vec<String> = network
        .announced_by
        .iter()
        .map(|holder| format!("{} (AS{})", holder.display_name(), holder.asn))
        .collect();
    format!("{}, {}", holders.join(" and "), network.prefix)
}

/// One row per address.
pub fn host_table(reports: &[Report], color: bool) -> String {
    let headers = [
        "TARGET", "STATUS", "ADDRESS", "CVES", "KEV", "TOP CVE", "PORTS", "NETWORK", "ERROR",
    ];
    let rows = reports
        .iter()
        .map(|report| {
            let short = |text: String| truncate(&clean(&text), CELL_WIDTH);
            let known = !matches!(report.status, Status::Error | Status::NoData);
            let number = |number: usize| match known {
                true => number.to_string(),
                false => String::new(),
            };
            let cells = vec![
                clean(&report.target),
                report.status.label().to_string(),
                report
                    .address
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
                number(report.vulns.len()),
                number(report.in_tier(Tier::Exploited)),
                report
                    .vulns
                    .first()
                    .map(|vuln| vuln.id.to_string())
                    .unwrap_or_default(),
                some_ports(&report.ports),
                short(
                    report
                        .network
                        .as_ref()
                        .map(network_line)
                        .unwrap_or_default(),
                ),
                clean(report.error.as_deref().unwrap_or_default()),
            ];
            (cells, status_paint(report.status))
        })
        .collect();
    format!(
        "{}\n{}",
        table(&headers, rows, color),
        host_summary(reports)
    )
}

fn host_summary(reports: &[Report]) -> String {
    let counts = Status::ALL.map(|status| {
        let number = reports.iter().filter(|r| r.status == status).count();
        (number, status.label())
    });
    let noun = match reports.len() {
        1 => "address",
        _ => "addresses",
    };
    format!("{} {noun} looked up{}\n", reports.len(), listed(&counts))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{PLAIN, vuln};
    use super::super::{json, vuln_cards};
    use super::*;
    use crate::sources::ripestat::Holder;

    fn report(vulns: Vec<Vuln>) -> Report {
        Report {
            address: Some("45.33.32.156".parse().unwrap()),
            status: Status::Exploited,
            network: Some(Network {
                prefix: "45.33.32.0/19".into(),
                announced_by: vec![Holder {
                    asn: 63949,
                    name: "AKAMAI-LINODE-AP - Akamai Connected Cloud".into(),
                }],
            }),
            hostnames: vec!["scanme.test".into(), "other.test".into()],
            ports: vec![22, 80],
            tags: vec!["cloud".into()],
            software: vec!["apache http server 2.4.7".into()],
            vulns,
            notes: vec!["Look twice.".into()],
            error: None,
            ..Report::failed("scanme.test", String::new())
        }
    }

    #[test]
    fn a_host_card_shows_what_was_found() {
        let vulns = vec![
            vuln("CVE-2021-40438", Tier::Exploited, Some(0.99999)),
            vuln("CVE-2024-38474", Tier::Exploited, Some(0.04449)),
            vuln("CVE-2021-44790", Tier::HighEpss, Some(0.9684)),
            vuln("CVE-2020-1234567", Tier::Known, Some(0.0001)),
            vuln("CVE-2020-0002", Tier::Known, None),
        ];
        let expected = "\
╭─ scanme.test ───────────────────────────────────────────────── 2 EXPLOITED ─╮
│ Address   45.33.32.156                                                       │
│ Network   Akamai Connected Cloud (AS63949), 45.33.32.0/19                    │
│ Names     other.test                                                         │
│ Ports     22, 80                                                             │
│ Software  apache http server 2.4.7                                           │
│ Tags      cloud                                                              │
│ Fix now   CVE-2021-40438    EPSS 99.9%  CVSS  9.8  KEV 2021-12-10  ransomwa… │
│           CVE-2024-38474    EPSS  4.4%  CVSS  9.8  KEV 2021-12-10  ransomwa… │
│ Next      CVE-2021-44790    EPSS 96.8%  CVSS  9.8                            │
│ Later     CVE-2020-1234567  EPSS <0.1%  CVSS  9.8                            │
│           CVE-2020-0002     EPSS   n/a  CVSS  9.8                            │
│ Note      Look twice.                                                        │
╰──────────────────────────────────────────────────────────────────────────────╯

1 address looked up: 1 exploited
";
        let drawn = host_cards(&[report(vulns)], PLAIN);
        // The first line is checked by its width with all the others below.
        assert_eq!(
            drawn.lines().skip(1).collect::<Vec<_>>(),
            expected.lines().skip(1).collect::<Vec<_>>()
        );
        assert!(drawn.starts_with("╭─ scanme.test ──"));
        assert!(drawn.lines().next().unwrap().ends_with("── 2 EXPLOITED ─╮"));
    }

    #[test]
    fn every_line_of_a_card_has_the_same_width() {
        let mut hostile = report(vec![vuln("CVE-2021-40438", Tier::Exploited, Some(0.5))]);
        hostile.target = "株式会社".repeat(30);
        hostile.hostnames = vec!["a\x1b[2J\nb".into(), "é".repeat(200)];
        hostile.software = vec!["x".repeat(500), "ソフト".repeat(60)];
        for columns in [0, 40, 41, 57, 80, 200] {
            let style = Style {
                width: columns,
                ..PLAIN
            };
            let drawn = host_cards(std::slice::from_ref(&hostile), style)
                + &vuln_cards(&hostile.vulns, style);
            assert!(!drawn.contains('\x1b'));
            for line in drawn
                .lines()
                .filter(|line| line.starts_with(['╭', '│', '╰']))
            {
                assert_eq!(width(line), columns.clamp(40, 80), "{line}");
            }
        }
    }

    #[test]
    fn a_long_list_of_cves_is_cut_and_says_what_it_hides() {
        let of = |tiers: &[(Tier, usize)]| -> Vec<Vuln> {
            tiers
                .iter()
                .flat_map(|(tier, number)| vec![vuln("CVE-2020-0001", *tier, None); *number])
                .collect()
        };
        let list = |vulns: &[Vuln], all| {
            let drawn = host_cards(&[report(vulns.to_vec())], Style { all, ..PLAIN });
            let rows = drawn.matches("CVE-2020-0001").count();
            let rest = drawn.lines().find_map(|line| {
                let (_, rest) = line.split_once("+ ")?;
                Some(rest.trim_end_matches(['│', ' ']).to_string())
            });
            (rows, rest)
        };

        let vulns = of(&[(Tier::Exploited, 12), (Tier::HighEpss, 3), (Tier::Known, 5)]);
        assert_eq!(
            list(&vulns, false),
            (10, Some("10 more: 2 exploited, 3 high EPSS (--all)".into()))
        );
        assert_eq!(list(&vulns, true), (20, None));
        let vulns = of(&[(Tier::Known, 11)]);
        assert_eq!(list(&vulns, false), (11, None));
        let vulns = of(&[(Tier::Known, 12)]);
        assert_eq!(list(&vulns, false), (10, Some("2 more (--all)".into())));
    }

    #[test]
    fn a_port_is_never_cut_in_two() {
        assert_eq!(some_ports(&[]), "");
        assert_eq!(some_ports(&[22, 80]), "22, 80");
        let ports: Vec<u16> = (0..20).map(|n| 50_000 + n).collect();
        assert_eq!(
            some_ports(&ports),
            "50000, 50001, 50002, 50003, 50004, 50005, 50006 +13"
        );
    }

    #[test]
    fn json_keeps_everything() {
        let json = json(&[report(vec![vuln(
            "CVE-2021-40438",
            Tier::Exploited,
            Some(0.5),
        )])]);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value[0]["status"], "exploited");
        assert_eq!(value[0]["vulns"][0]["id"], "CVE-2021-40438");
        assert_eq!(value[0]["vulns"][0]["kev"]["added"], "2021-12-10");
        assert_eq!(value[0]["network"]["announced_by"][0]["asn"], 63949);
    }

    #[test]
    fn colour_changes_nothing_but_the_colour() {
        let reports = [report(vec![vuln(
            "CVE-2021-40438",
            Tier::Exploited,
            Some(0.5),
        )])];
        let painted = host_cards(
            &reports,
            Style {
                color: true,
                ..PLAIN
            },
        );
        let mut stripped = String::new();
        let mut rest = painted.as_str();
        while let Some((before, after)) = rest.split_once("\x1b[") {
            stripped.push_str(before);
            rest = after.split_once('m').unwrap().1;
        }
        stripped.push_str(rest);
        assert_eq!(stripped, host_cards(&reports, PLAIN));
        assert_ne!(painted, stripped);
    }

    #[test]
    fn a_table_has_one_row_each_and_no_control_characters() {
        let mut hostile = report(vec![vuln("CVE-2021-40438", Tier::Exploited, Some(0.5))]);
        hostile.target = "a\nb\x1b[2J".into();
        let failed = Report::failed("x.test", "InternetDB\nanswered 500".into());
        let drawn = host_table(&[hostile, failed], false);
        assert_eq!(drawn.lines().count(), 5, "{drawn}");
        assert!(!drawn.contains('\x1b'));
    }
}
