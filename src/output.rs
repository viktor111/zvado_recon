//! Rendering of reports as cards, a table, or JSON.
//!
//! Cards and tables are read in a terminal, and some of what they show was
//! chosen by strangers: the host names and software of the servers looked
//! at. All text is therefore passed through [`clean`] before it is laid out,
//! and laid out by the columns it occupies rather than by its length.

use serde::Serialize;

use crate::host::{Report, Status};
use crate::sources::ripestat::Network;
use crate::text::{clean, pad, truncate, width, wrap};
use crate::vuln::{Tier, Vuln, count};

const MIN_CARD_WIDTH: usize = 40;
const MAX_CARD_WIDTH: usize = 80;
/// Card rows start with a label padded to this width.
const LABEL_WIDTH: usize = 10;
/// CVEs shown before the rest are summarised.
const MAX_VULNS: usize = 10;
/// Host names listed on a card before the rest are summarised.
const MAX_HOSTNAMES: usize = 5;
/// Lines given to a description before it is cut short.
const MAX_LINES: usize = 6;
/// Widest a table cell of free text gets.
const CELL_WIDTH: usize = 48;

/// How to draw cards.
#[derive(Clone, Copy)]
pub struct Style {
    /// Columns there are for them.
    pub width: usize,
    pub color: bool,
    /// Whether to show all CVEs, however many there are.
    pub all: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Paint {
    Plain,
    Dim,
    Bold,
    Red,
    Yellow,
    Cyan,
    Green,
}

impl Paint {
    fn apply(self, text: &str, color: bool) -> String {
        let code = match self {
            _ if !color => return text.to_string(),
            Paint::Plain => return text.to_string(),
            Paint::Bold => 1,
            Paint::Dim => 2,
            Paint::Red => 31,
            Paint::Green => 32,
            Paint::Yellow => 33,
            Paint::Cyan => 36,
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

fn tier_paint(tier: Tier) -> Paint {
    match tier {
        Tier::Exploited => Paint::Red,
        Tier::HighEpss => Paint::Yellow,
        Tier::Known => Paint::Cyan,
        Tier::Unknown => Paint::Dim,
    }
}

fn status_paint(status: Status) -> Paint {
    match status {
        Status::Error | Status::Exploited => Paint::Red,
        Status::HighEpss => Paint::Yellow,
        Status::Known => Paint::Cyan,
        Status::Clear => Paint::Green,
        Status::NoData => Paint::Dim,
    }
}

/// A run of text in one style. Made only by [`span`], so its text is always
/// safe to print.
type Span = (String, Paint);

fn span(text: &str, paint: Paint) -> Span {
    (clean(text), paint)
}

fn plain(text: &str) -> Span {
    span(text, Paint::Plain)
}

fn dim(text: &str) -> Span {
    span(text, Paint::Dim)
}

/// One line inside a card.
struct Row {
    /// Shown in the label column; empty on continuation rows.
    label: &'static str,
    spans: Vec<Span>,
}

fn row(label: &'static str, spans: Vec<Span>) -> Row {
    Row { label, spans }
}

/// Rows holding `text` wrapped to `room` columns, the first labelled `label`.
/// What goes past `most` lines is cut off.
fn wrapped(label: &'static str, text: &str, room: usize, most: usize, paint: Paint) -> Vec<Row> {
    // Line breaks in the text are only spaces here.
    let text: Vec<&str> = text.split_whitespace().collect();
    let mut lines = wrap(&clean(&text.join(" ")), room);
    if lines.len() > most {
        lines.truncate(most);
        if let Some(last) = lines.last_mut() {
            *last = truncate(&format!("{last}……"), room.min(width(last) + 1));
        }
    }
    lines
        .iter()
        .enumerate()
        .map(|(line, text)| row(if line == 0 { label } else { "" }, vec![span(text, paint)]))
        .collect()
}

struct Card {
    title: String,
    badge: String,
    paint: Paint,
    rows: Vec<Row>,
}

/// Columns there are beside the labels of a card.
fn room(style: Style) -> usize {
    card_width(style) - 4 - LABEL_WIDTH
}

fn card_width(style: Style) -> usize {
    style.width.clamp(MIN_CARD_WIDTH, MAX_CARD_WIDTH)
}

fn draw(out: &mut String, card: &Card, style: Style) {
    let color = style.color;
    let card_width = card_width(style);
    let room = room(style);
    let frame_paint = |text: &str| card.paint.apply(text, color);

    // ╭─ title ──── BADGE ─╮ : eight columns of frame besides the three parts.
    let badge = card.badge.to_uppercase();
    let frame = 8 + width(&badge);
    let title = truncate(&clean(&card.title), card_width - frame - 1);
    let fill = "─".repeat(card_width - frame - width(&title));
    out.push_str(&format!(
        "{} {} {} {}\n",
        frame_paint("╭─"),
        Paint::Bold.apply(&title, color),
        frame_paint(&fill),
        frame_paint(&format!("{badge} ─╮")),
    ));
    for row in &card.rows {
        let label = Paint::Dim.apply(&pad(row.label, LABEL_WIDTH), color);
        let (text, used) = fit(&row.spans, room, color);
        out.push_str(&format!(
            "{} {label}{text}{} {}\n",
            frame_paint("│"),
            " ".repeat(room - used),
            frame_paint("│"),
        ));
    }
    out.push_str(&frame_paint(&format!("╰{}╯", "─".repeat(card_width - 2))));
    out.push('\n');
}

/// Paints `spans`, ending them in an ellipsis if they exceed `room` columns.
/// Returns the text and the number of columns it takes up.
fn fit(spans: &[Span], room: usize, color: bool) -> (String, usize) {
    let total: usize = spans.iter().map(|(text, _)| width(text)).sum();
    let mut out = String::new();
    let mut used = 0;
    for (text, paint) in spans {
        let span_width = width(text);
        if total > room && used + span_width >= room {
            // The ellipsis is appended first so that it is kept even when
            // this span happens to end exactly at the edge.
            let cut = truncate(&format!("{text}…"), room - used);
            out.push_str(&paint.apply(&cut, color));
            return (out, used + width(&cut));
        }
        out.push_str(&paint.apply(text, color));
        used += span_width;
    }
    (out, used)
}

/// One card per address.
pub fn host_cards(reports: &[Report], style: Style) -> String {
    let mut out = String::new();
    for report in reports {
        let card = Card {
            title: report.target.clone(),
            badge: host_badge(report),
            paint: status_paint(report.status),
            rows: host_rows(report, style),
        };
        draw(&mut out, &card, style);
        out.push('\n');
    }
    out.push_str(&host_summary(reports));
    out
}

fn host_badge(report: &Report) -> String {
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
        .filter(|name| !name.eq_ignore_ascii_case(&report.target))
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

/// How many of `total` CVEs are shown. The list is only cut if that hides
/// more than the one row that the notice takes.
fn shown(total: usize, style: Style) -> usize {
    match !style.all && total > MAX_VULNS + 1 {
        true => MAX_VULNS,
        false => total,
    }
}

/// `128 more`, and how many of `hidden` stand out.
fn more(hidden: &[Vuln]) -> String {
    let mut text = format!("{} more", hidden.len());
    for (tier, before) in [(Tier::Exploited, ": "), (Tier::HighEpss, ", ")] {
        let number = hidden.iter().filter(|vuln| vuln.status == tier).count();
        if number > 0 {
            let before = if text.contains(": ") { before } else { ": " };
            text.push_str(&format!("{before}{number} {}", tier.label()));
        }
    }
    text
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

/// A share as a percentage in at most five columns. Only what is certain is
/// called 100%, and only what is impossible 0%, and EPSS is neither.
fn percent(share: Option<f64>) -> String {
    match share {
        None => "n/a".into(),
        Some(share) if share < 0.001 => "<0.1%".into(),
        Some(share) => format!("{:.1}%", (share * 100.0).min(99.9)),
    }
}

fn cvss(vuln: &Vuln) -> String {
    vuln.cvss
        .map_or("n/a".into(), |score| format!("{score:.1}"))
}

/// The word that CVSS has for a score.
fn severity(score: f64) -> &'static str {
    match score {
        9.0.. => "critical",
        7.0.. => "high",
        4.0.. => "medium",
        0.1.. => "low",
        _ => "none",
    }
}

/// One card per CVE.
pub fn vuln_cards(vulns: &[Vuln], style: Style) -> String {
    let shown = shown(vulns.len(), style);
    let mut out = String::new();
    for vuln in &vulns[..shown] {
        let card = Card {
            title: vuln.id.to_string(),
            badge: vuln.status.label().to_string(),
            paint: tier_paint(vuln.status),
            rows: vuln_details(vuln, room(style)),
        };
        draw(&mut out, &card, style);
        out.push('\n');
    }
    if vulns.len() > shown {
        let rest = more(&vulns[shown..]);
        out.push_str(&format!(
            "+ {rest} (--all draws them, -o table lists them)\n\n"
        ));
    }
    out.push_str(&vuln_summary(vulns));
    out
}

fn vuln_details(vuln: &Vuln, room: usize) -> Vec<Row> {
    if vuln.status == Tier::Unknown && vuln.exploited == Some(false) {
        let text = "No source had anything on this ID. It may be new, withdrawn or mistyped.";
        return wrapped("", text, room, MAX_LINES, Paint::Plain);
    }
    let exploited = match (vuln.exploited, &vuln.kev) {
        (Some(true), Some(kev)) => {
            let ransomware = match kev.ransomware {
                true => ", used by ransomware groups",
                false => "",
            };
            format!("yes, in KEV since {}{ransomware}", kev.added)
        }
        (Some(true), None) => "yes, according to CVEDB".into(),
        (Some(false), _) => "not known to be".into(),
        (None, _) => "could not be found out".into(),
    };
    let paint = match vuln.exploited {
        Some(true) => Paint::Red,
        _ => Paint::Plain,
    };
    let mut rows = wrapped("Exploited", &exploited, room, 2, paint);

    let epss = match (vuln.epss, vuln.epss_percentile) {
        (Some(_), Some(rank)) => format!(
            "{} within 30 days, higher than {} of CVEs",
            percent(vuln.epss),
            percent(Some(rank))
        ),
        (Some(_), None) => format!("{} within 30 days", percent(vuln.epss)),
        (None, _) => "n/a".into(),
    };
    rows.extend(wrapped("EPSS", &epss, room, 2, Paint::Plain));
    let cvss = match (vuln.cvss, &vuln.cvss_version) {
        (Some(score), Some(version)) => {
            format!("{score:.1}, {} (version {version})", severity(score))
        }
        (Some(score), None) => format!("{score:.1}, {}", severity(score)),
        (None, _) => "n/a".into(),
    };
    rows.push(row("CVSS", vec![plain(&cvss)]));
    if let Some(published) = &vuln.published {
        rows.push(row("Published", vec![plain(published)]));
    }
    if let Some(summary) = &vuln.summary {
        rows.extend(wrapped("About", summary, room, MAX_LINES, Paint::Plain));
    }
    if let Some(action) = vuln.kev.as_ref().and_then(|kev| kev.action.as_ref()) {
        rows.extend(wrapped("CISA says", action, room, MAX_LINES, Paint::Plain));
    }
    rows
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

/// One row per CVE.
pub fn vuln_table(vulns: &[Vuln], color: bool) -> String {
    let headers = ["CVE", "STATUS", "EPSS", "CVSS", "KEV SINCE", "ABOUT"];
    let rows = vulns
        .iter()
        .map(|vuln| {
            let about = vuln.summary.as_deref().unwrap_or_default();
            let about = about.split_whitespace().collect::<Vec<_>>().join(" ");
            let cells = vec![
                vuln.id.to_string(),
                vuln.status.label().to_string(),
                format!("{:>5}", percent(vuln.epss)),
                format!("{:>4}", cvss(vuln)),
                match (vuln.exploited, &vuln.kev) {
                    (_, Some(kev)) => clean(&kev.added),
                    (Some(true), None) => "yes".into(),
                    (Some(false), None) => String::new(),
                    (None, None) => "?".into(),
                },
                truncate(&clean(&about), CELL_WIDTH),
            ];
            (cells, tier_paint(vuln.status))
        })
        .collect();
    format!("{}\n{}", table(&headers, rows, color), vuln_summary(vulns))
}

/// Lays out `rows` under `headers`, painting the second column, the status.
/// The cells have to be safe to print.
fn table(headers: &[&str], rows: Vec<(Vec<String>, Paint)>, color: bool) -> String {
    const STATUS_COLUMN: usize = 1;
    let mut widths: Vec<usize> = headers.iter().map(|header| width(header)).collect();
    for (cells, _) in &rows {
        for (column, cell) in widths.iter_mut().zip(cells) {
            *column = (*column).max(width(cell));
        }
    }
    let line = |cells: &[&str], paint: Paint| {
        let cells: Vec<String> = cells
            .iter()
            .zip(&widths)
            .enumerate()
            .map(|(index, (cell, &column))| {
                let padded = pad(cell, column);
                match index {
                    STATUS_COLUMN => paint.apply(&padded, color),
                    _ => padded,
                }
            })
            .collect();
        format!("{}\n", cells.join("  ").trim_end())
    };

    let mut out = line(headers, Paint::Plain);
    for (cells, paint) in &rows {
        let cells: Vec<&str> = cells.iter().map(String::as_str).collect();
        out.push_str(&line(&cells, *paint));
    }
    out
}

pub fn json<T: Serialize>(items: &[T]) -> String {
    let mut out = serde_json::to_string_pretty(items).expect("reports serialize to JSON");
    out.push('\n');
    out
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

fn vuln_summary(vulns: &[Vuln]) -> String {
    let counts = Tier::ALL.map(|tier| {
        let number = vulns.iter().filter(|vuln| vuln.status == tier).count();
        (number, tier.label())
    });
    format!(
        "{} looked up{}\n",
        count(vulns.len(), "CVE"),
        listed(&counts)
    )
}

/// `: 1 exploited, 2 known`, without what there is none of.
fn listed(counts: &[(usize, &str)]) -> String {
    let counts: Vec<String> = counts
        .iter()
        .filter(|(number, _)| *number > 0)
        .map(|(number, label)| format!("{number} {label}"))
        .collect();
    match counts.is_empty() {
        true => String::new(),
        false => format!(": {}", counts.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cve::cve;
    use crate::sources::kev::Entry;
    use crate::sources::ripestat::Holder;

    const PLAIN: Style = Style {
        width: 80,
        color: false,
        all: false,
    };

    fn vuln(id: &str, status: Tier, epss: Option<f64>) -> Vuln {
        Vuln {
            id: cve(id),
            status,
            exploited: Some(status == Tier::Exploited),
            kev: (status == Tier::Exploited).then(|| Entry {
                added: "2021-12-10".into(),
                due: None,
                ransomware: true,
                action: Some("Apply updates.".into()),
            }),
            epss,
            epss_percentile: epss,
            cvss: Some(9.8),
            cvss_version: Some("3.1".into()),
            published: Some("2021-12-10".into()),
            summary: Some("Something is wrong.\nVery wrong.".into()),
        }
    }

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
    fn a_cve_card_says_what_the_sources_do() {
        let drawn = vuln_cards(
            &[
                vuln("CVE-2021-44228", Tier::Exploited, Some(0.99999)),
                Vuln {
                    exploited: None,
                    cvss: None,
                    ..vuln("CVE-2020-0002", Tier::Known, None)
                },
            ],
            PLAIN,
        );
        for text in [
            "Exploited yes, in KEV since 2021-12-10, used by ransomware groups",
            "EPSS      99.9% within 30 days, higher than 99.9% of CVEs",
            "CVSS      9.8, critical (version 3.1)",
            "About     Something is wrong. Very wrong.",
            "CISA says Apply updates.",
            "Exploited could not be found out",
            "2 CVEs looked up: 1 exploited, 1 known",
        ] {
            assert!(drawn.contains(text), "{text:?} is not in\n{drawn}");
        }
    }

    #[test]
    fn numbers_are_never_rounded_to_certainty() {
        for (share, shown) in [
            (Some(1.0), "99.9%"),
            (Some(0.99999), "99.9%"),
            (Some(0.04449), "4.4%"),
            (Some(0.0009), "<0.1%"),
            (Some(0.0), "<0.1%"),
            (None, "n/a"),
        ] {
            assert_eq!(percent(share), shown);
        }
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
    fn severity_follows_cvss() {
        for (score, word) in [
            (10.0, "critical"),
            (9.0, "critical"),
            (8.9, "high"),
            (6.9, "medium"),
            (3.9, "low"),
            (0.0, "none"),
        ] {
            assert_eq!(severity(score), word, "{score}");
        }
    }

    #[test]
    fn a_table_has_one_row_each_and_no_control_characters() {
        let mut hostile = report(vec![vuln("CVE-2021-40438", Tier::Exploited, Some(0.5))]);
        hostile.target = "a\nb\x1b[2J".into();
        let failed = Report::failed("x.test", "InternetDB\nanswered 500".into());
        let drawn = host_table(&[hostile, failed], false);
        assert_eq!(drawn.lines().count(), 5, "{drawn}");
        assert!(!drawn.contains('\x1b'));

        let vulns = [
            vuln("CVE-2021-40438", Tier::Exploited, Some(0.5)),
            vuln("CVE-2020-0002", Tier::Known, None),
        ];
        let drawn = vuln_table(&vulns, false);
        assert_eq!(
            drawn,
            "\
CVE             STATUS     EPSS   CVSS  KEV SINCE   ABOUT
CVE-2021-40438  exploited  50.0%   9.8  2021-12-10  Something is wrong. Very wrong.
CVE-2020-0002   known        n/a   9.8              Something is wrong. Very wrong.

2 CVEs looked up: 1 exploited, 1 known
"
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
}
