//! Reports on domains.

use super::host::{host_badge, host_card};
use super::{
    CELL_WIDTH, Card, MAX_LINES, Paint, Row, Style, dim, draw, listed, plain, room, row, span,
    status_paint, table, wrapped,
};
use crate::domain::{Name, Report, State};
use crate::host::{self, Status};
use crate::text::{clean, pad, truncate};
use crate::vuln::{Tier, count};

/// Names or addresses of one kind that are listed before the rest are
/// summarised.
const MAX_LISTED: usize = 10;

/// Cards of single addresses that are drawn after the card of a domain.
const MAX_HOST_CARDS: usize = 3;

/// One card per domain, and one for each of its addresses that stands out.
pub fn domain_cards(reports: &[Report], style: Style) -> String {
    let mut out = String::new();
    for report in reports {
        let status = report.status();
        let card = Card {
            title: report.domain.clone(),
            badge: status.label().to_string(),
            paint: status_paint(status),
            rows: rows(report, style),
        };
        draw(&mut out, &card, style);
        out.push('\n');

        let stands_out = |host: &&host::Report| {
            let urgent = matches!(host.status, Status::Exploited | Status::HighEpss);
            urgent || (style.all && !host.vulns.is_empty())
        };
        let urgent: Vec<&host::Report> = report.hosts.iter().filter(stands_out).collect();
        let shown = limit(urgent.len(), MAX_HOST_CARDS, style);
        for host in &urgent[..shown] {
            host_card(&mut out, host, style);
        }
        if urgent.len() > shown {
            let more = urgent.len() - shown;
            let what = if more == 1 { "address" } else { "addresses" };
            out.push_str(&format!("+ {more} more {what} like these (--all)\n\n"));
        }
    }
    out.push_str(&summary(reports));
    out
}

/// How many of `total` items are shown when there is room for `most`. A list
/// is only cut if that hides more than the row the notice takes.
fn limit(total: usize, most: usize, style: Style) -> usize {
    match !style.all && total > most + 1 {
        true => most,
        false => total,
    }
}

fn rows(report: &Report, style: Style) -> Vec<Row> {
    let room = room(style);
    let mut rows = Vec::new();
    if let Some(error) = &report.error {
        rows.extend(wrapped("Error", error, room, MAX_LINES, Paint::Plain));
    }
    if let Some(source) = &report.source {
        // The domain itself is there in any case, and so are names that were
        // there the time before.
        let logged = report.names.iter();
        let logged = logged.filter(|name| name.certificates.is_some()).count();
        let others = report.names.len() - logged;
        let more = match others {
            0 => String::new(),
            1 if report
                .names
                .iter()
                .any(|name| name.certificates.is_none() && name.name == report.domain) =>
            {
                ", and the domain itself".to_string()
            }
            others => format!(", and {} without a certificate", count(others, "name")),
        };
        let found = match logged {
            0 => format!("none in the certificate logs ({source}){more}"),
            _ => format!(
                "{} from certificate logs ({source}){more}",
                count(logged, "name")
            ),
        };
        rows.extend(wrapped("Names", &found, room, 2, Paint::Plain));
        let states = states(report);
        rows.extend(wrapped("", &states, room, 2, Paint::Plain));
    }

    let telling = report.in_state(State::Online).filter(|name| name.telling);
    rows.extend(list("Look at", telling, style, Paint::Yellow, |_| {
        String::new()
    }));
    let dangling = report.in_state(State::Dangling);
    rows.extend(list("Dangling", dangling, style, Paint::Yellow, |name| {
        let alias = name.alias.as_deref().unwrap_or_default();
        format!(" → {alias}, which is gone")
    }));
    let private = report.in_state(State::Private);
    rows.extend(list("Private", private, style, Paint::Plain, |name| {
        let address = name.addresses.first().map(ToString::to_string);
        format!(" → {}", address.unwrap_or_default())
    }));
    rows.extend(address_rows(&report.hosts, style));
    for note in &report.notes {
        rows.extend(wrapped("Note", note, room, usize::MAX, Paint::Dim));
    }
    rows
}

fn states(report: &Report) -> String {
    let counts: Vec<String> = State::ALL
        .into_iter()
        .map(|state| (report.in_state(state).count(), state.label()))
        .filter(|(number, _)| *number > 0)
        .map(|(number, label)| format!("{number} {label}"))
        .collect();
    counts.join(", ")
}

/// A row for each of `names`, with what `about` says of it.
fn list<'a>(
    label: &'static str,
    names: impl Iterator<Item = &'a Name>,
    style: Style,
    paint: Paint,
    about: impl Fn(&Name) -> String,
) -> Vec<Row> {
    let names: Vec<&Name> = names.collect();
    let shown = limit(names.len(), MAX_LISTED, style);
    let mut rows: Vec<Row> = names[..shown]
        .iter()
        .enumerate()
        .map(|(index, name)| {
            let label = if index == 0 { label } else { "" };
            row(label, vec![span(&name.name, paint), dim(&about(name))])
        })
        .collect();
    if names.len() > shown {
        let more = names.len() - shown;
        rows.push(row("", vec![dim(&format!("+ {more} more (--all)"))]));
    }
    rows
}

/// A row for each address: what is known of it, and a name that leads there.
fn address_rows(hosts: &[host::Report], style: Style) -> Vec<Row> {
    let shown = limit(hosts.len(), MAX_LISTED, style);
    let hosts_shown = &hosts[..shown];
    let widest = |text: fn(&host::Report) -> String| {
        hosts_shown
            .iter()
            .map(|host| text(host).len())
            .max()
            .unwrap_or(0)
    };
    let badge = |host: &host::Report| host_badge(host).to_lowercase();
    let (address_width, badge_width) = (widest(|host| host.target.clone()), widest(badge));
    let mut rows: Vec<Row> = hosts_shown
        .iter()
        .enumerate()
        .map(|(index, host)| {
            let label = if index == 0 { "Addresses" } else { "" };
            let mut names = host.names.first().cloned().unwrap_or_default();
            if host.names.len() > 1 {
                names.push_str(&format!(" +{}", host.names.len() - 1));
            }
            row(
                label,
                vec![
                    plain(&pad(&host.target, address_width)),
                    span(
                        &format!("  {}", pad(&badge(host), badge_width)),
                        status_paint(host.status),
                    ),
                    dim(&format!("  {names}")),
                ],
            )
        })
        .collect();
    if hosts.len() > shown {
        let more = hosts.len() - shown;
        rows.push(row("", vec![dim(&format!("+ {more} more (--all)"))]));
    }
    rows
}

/// One row per name.
pub fn domain_table(reports: &[Report], color: bool) -> String {
    let headers = [
        "NAME",
        "STATE",
        "ADDRESS",
        "CVES",
        "KEV",
        "TOP CVE",
        "CERTIFICATE UNTIL",
        "ALIAS",
    ];
    let mut rows = Vec::new();
    for report in reports {
        if let Some(error) = &report.error {
            let mut cells = vec![clean(&report.domain), "failed".to_string()];
            cells.resize(headers.len() - 1, String::new());
            cells.push(clean(error));
            rows.push((cells, Paint::Red));
        }
        for name in &report.names {
            rows.push(name_cells(name, &report.hosts));
        }
    }
    format!("{}\n{}", table(&headers, rows, color), summary(reports))
}

fn name_cells(name: &Name, hosts: &[host::Report]) -> (Vec<String>, Paint) {
    // The most urgent address of the name, as the hosts are in that order.
    let host = hosts.iter().find(|host| host.names.contains(&name.name));
    let address = match host {
        Some(host) => Some(host.target.clone()),
        None => name.addresses.first().map(ToString::to_string),
    };
    let more = match name.addresses.len() {
        0 | 1 => String::new(),
        many => format!(" +{}", many - 1),
    };
    let known = host.filter(|host| !matches!(host.status, Status::Error | Status::NoData));
    let paint = match (name.state, host) {
        (State::Online, Some(host)) => status_paint(host.status),
        (State::Dangling, _) => Paint::Yellow,
        (State::Online | State::Private, _) => Paint::Plain,
        _ => Paint::Dim,
    };
    let cells = vec![
        clean(&name.name),
        name.state.label().to_string(),
        address.map(|address| address + &more).unwrap_or_default(),
        known
            .map(|host| host.vulns.len().to_string())
            .unwrap_or_default(),
        known
            .map(|host| host.in_tier(Tier::Exploited).to_string())
            .unwrap_or_default(),
        host.and_then(|host| host.vulns.first())
            .map(|vuln| vuln.id.to_string())
            .unwrap_or_default(),
        name.certificates
            .as_ref()
            .map(|found| clean(&found.until))
            .unwrap_or_default(),
        truncate(
            &clean(name.alias.as_deref().unwrap_or_default()),
            CELL_WIDTH,
        ),
    ];
    (cells, paint)
}

fn summary(reports: &[Report]) -> String {
    let counts = Status::ALL.map(|status| {
        let number = reports.iter().filter(|r| r.status() == status).count();
        (number, status.label())
    });
    format!(
        "{} looked up{}\n",
        count(reports.len(), "domain"),
        listed(&counts)
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::{PLAIN, vuln};
    use super::*;
    use crate::sources::certlogs::Certificates;
    use crate::text::width;

    fn name(name: &str, state: State, address: Option<&str>) -> Name {
        Name {
            name: name.into(),
            state,
            addresses: address.iter().map(|a| a.parse().unwrap()).collect(),
            alias: (state == State::Dangling).then(|| "shops.gone.test".into()),
            telling: name.starts_with("staging"),
            certificates: Some(Certificates {
                issued: "2026-01-01".into(),
                until: "2027-01-01".into(),
            }),
        }
    }

    fn host(address: &str, status: Status, names: &[&str]) -> host::Report {
        host::Report {
            address: address.parse().ok(),
            names: names.iter().map(ToString::to_string).collect(),
            status,
            vulns: match status {
                Status::Exploited => vec![vuln("CVE-2021-44228", Tier::Exploited, Some(0.9))],
                _ => Vec::new(),
            },
            error: None,
            ..host::Report::failed(address, String::new())
        }
    }

    fn report() -> Report {
        Report {
            domain: "site.test".into(),
            source: Some("crt.sh".into()),
            names: vec![
                name("staging-old.site.test", State::Online, Some("9.9.9.9")),
                name("www.site.test", State::Online, Some("1.1.1.1")),
                name("intranet.site.test", State::Private, Some("10.0.0.5")),
                name("shop.site.test", State::Dangling, None),
                name("former.site.test", State::Gone, None),
            ],
            hosts: vec![
                host("9.9.9.9", Status::Exploited, &["staging-old.site.test"]),
                host("1.1.1.1", Status::Clear, &["site.test", "www.site.test"]),
            ],
            notes: vec!["Look twice.".into()],
            error: None,
        }
    }

    #[test]
    fn a_domain_card_shows_where_the_names_lead() {
        let drawn = domain_cards(&[report()], PLAIN);
        let expected = "\
│ Names     5 names from certificate logs (crt.sh)                             │
│           2 online, 1 private, 1 dangling, 1 gone                            │
│ Look at   staging-old.site.test                                              │
│ Dangling  shop.site.test → shops.gone.test, which is gone                    │
│ Private   intranet.site.test → 10.0.0.5                                      │
│ Addresses 9.9.9.9  1 exploited  staging-old.site.test                        │
│           1.1.1.1  no cves      site.test +1                                 │
│ Note      Look twice.                                                        │
╰──────────────────────────────────────────────────────────────────────────────╯
";
        assert!(drawn.contains(expected), "{drawn}");
        // The address that stands out has a card of its own, and no other.
        assert!(drawn.contains("╭─ 9.9.9.9 ─"), "{drawn}");
        assert!(
            drawn.contains("│ For       staging-old.site.test "),
            "{drawn}"
        );
        assert!(!drawn.contains("╭─ 1.1.1.1 ─"), "{drawn}");
        assert!(
            drawn.ends_with("1 domain looked up: 1 exploited\n"),
            "{drawn}"
        );
    }

    #[test]
    fn long_lists_are_cut_and_every_line_keeps_its_width() {
        let mut long = report();
        for index in 0..30 {
            let label = "x".repeat(index * 9);
            let long_name = format!("staging{index}{label}.site.test");
            long.names.push(name(&long_name, State::Online, None));
            let address = format!("9.9.8.{index}");
            long.hosts
                .push(host(&address, Status::Exploited, &[&long_name]));
        }
        for (all, columns) in [(false, 80), (false, 40), (true, 57)] {
            let style = Style {
                width: columns,
                all,
                ..PLAIN
            };
            let drawn = domain_cards(std::slice::from_ref(&long), style);
            assert_eq!(drawn.contains("more (--all)"), !all);
            assert_eq!(
                drawn.contains("+ 28 more addresses like these"),
                !all,
                "{drawn}"
            );
            for line in drawn
                .lines()
                .filter(|line| line.starts_with(['╭', '│', '╰']))
            {
                assert_eq!(width(line), columns, "{line}");
            }
        }
    }

    #[test]
    fn a_table_has_one_row_for_each_name() {
        let failed = Report {
            source: None,
            names: Vec::new(),
            hosts: Vec::new(),
            notes: Vec::new(),
            domain: "else.test".into(),
            error: Some("crt.sh answered 502".into()),
        };
        let drawn = domain_table(&[report(), failed], false);
        let expected = "\
NAME                   STATE     ADDRESS   CVES  KEV  TOP CVE         CERTIFICATE UNTIL  ALIAS
staging-old.site.test  online    9.9.9.9   1     1    CVE-2021-44228  2027-01-01
www.site.test          online    1.1.1.1   0     0                    2027-01-01
intranet.site.test     private   10.0.0.5                             2027-01-01
shop.site.test         dangling                                       2027-01-01         shops.gone.test
former.site.test       gone                                           2027-01-01
else.test              failed                                                            crt.sh answered 502

2 domains looked up: 1 failed, 1 exploited
";
        assert_eq!(drawn, expected);
    }
}
