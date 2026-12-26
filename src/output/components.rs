//! Reports on the software that something is made of.

use super::{
    CELL_WIDTH, Card, MAX_LINES, Paint, Row, Style, dim, draw, listed, percent, plain, room, row,
    span, status_paint, table, tier_paint, wrapped,
};
use crate::components::{Component, Flaw, Report, Unchecked};
use crate::host::Status;
use crate::text::{clean, truncate, width};
use crate::version::is_prerelease;
use crate::vuln::{Tier, count};

/// Flaws of one component that are listed before the rest are summarised.
const MAX_FLAWS: usize = 5;

/// Components that are listed before the rest are summarised.
const MAX_COMPONENTS: usize = 10;

/// Lines given to what was not looked up.
const MAX_UNCHECKED: usize = 3;

/// Most names of what was looked up that are listed and not only counted.
const MAX_CHECKED: usize = 12;

/// One card per target.
pub fn component_cards(reports: &[Report], style: Style) -> String {
    let mut out = String::new();
    for report in reports {
        let card = Card {
            title: report.target.clone(),
            badge: badge(report),
            paint: match report.status {
                Status::Clear if warnings(report) > 0 => Paint::Yellow,
                status => status_paint(status),
            },
            rows: rows(report, style),
        };
        draw(&mut out, &card, style);
        out.push('\n');
    }
    out.push_str(&summary(reports));
    out
}

fn label(status: Status) -> &'static str {
    match status {
        Status::Clear => "nothing known",
        Status::Incomplete => "partly checked",
        Status::NoData => "not checked",
        Status::Known => "vulnerable",
        other => other.label(),
    }
}

fn badge(report: &Report) -> String {
    let label = label(report.status);
    match report.status {
        Status::Exploited => format!("{} {label}", report.in_tier(Tier::Exploited)),
        Status::HighEpss => format!("{} {label}", report.in_tier(Tier::HighEpss)),
        Status::Known => format!("{} known", report.flaws().count()),
        Status::Clear if warnings(report) > 0 => count(warnings(report), "warning"),
        _ => label.to_string(),
    }
}

fn warnings(report: &Report) -> usize {
    let components = report.components.iter();
    components.map(|component| component.warnings.len()).sum()
}

fn rows(report: &Report, style: Style) -> Vec<Row> {
    let room = room(style);
    let mut rows = Vec::new();
    if let Some(error) = &report.error {
        rows.extend(wrapped("Error", error, room, MAX_LINES, Paint::Plain));
    }
    if !report.checked.is_empty() {
        let checked = match report.checked.len() {
            0..=MAX_CHECKED => report.checked.join(", "),
            many => count(many, "package"),
        };
        rows.extend(wrapped("Checked", &checked, room, MAX_LINES, Paint::Plain));
    }
    if !report.unchecked.is_empty() {
        let mut unchecked = unchecked(&report.unchecked);
        if report.unchecked.len() > 1 {
            unchecked = format!("{}: {unchecked}", report.unchecked.len());
        }
        let (most, paint) = match (style.all, report.needs_all) {
            (true, true) => (usize::MAX, Paint::Yellow),
            (true, false) => (usize::MAX, Paint::Dim),
            (false, true) => (MAX_UNCHECKED, Paint::Yellow),
            (false, false) => (MAX_UNCHECKED, Paint::Dim),
        };
        let lines = wrapped("Unchecked", &unchecked, room, usize::MAX, paint);
        let shown = shown(lines.len(), most, style);
        let is_cut = lines.len() > shown;
        rows.extend(lines.into_iter().take(shown));
        if is_cut {
            rows.push(row("", vec![dim("… (--all)")]));
        }
    }
    for missing in &report.missing {
        rows.extend(wrapped("Missing", missing, room, MAX_LINES, Paint::Yellow));
    }

    let shown = shown(report.components.len(), MAX_COMPONENTS, style);
    for component in &report.components[..shown] {
        rows.push(row("", Vec::new()));
        rows.extend(component_rows(component, style));
    }
    if report.components.len() > shown {
        let rest = &report.components[shown..];
        let flaws = rest.iter().map(|component| component.flaws.len()).sum();
        rows.push(row("", Vec::new()));
        rows.push(row(
            "",
            vec![dim(&format!(
                "+ {} with {} (--all)",
                count(rest.len(), "more package"),
                match flaws {
                    1 => "1 vulnerability".to_string(),
                    many => format!("{many} vulnerabilities"),
                }
            ))],
        ));
    }
    if !report.notes.is_empty() && !report.components.is_empty() {
        rows.push(row("", Vec::new()));
    }
    for note in &report.notes {
        rows.extend(wrapped("Note", note, room, usize::MAX, Paint::Dim));
    }
    rows
}

/// How many of `total` items are shown when there is room for `most`. A list
/// is only cut if that hides more than the row the notice takes.
fn shown(total: usize, most: usize, style: Style) -> usize {
    match !style.all && total > most + 1 {
        true => most,
        false => total,
    }
}

/// `PHP, React (no version), IIS 10.0 (no source covers it)`.
fn unchecked(items: &[Unchecked]) -> String {
    let mut groups: Vec<String> = Vec::new();
    for same in items.chunk_by(|a, b| a.why == b.why) {
        let names: Vec<String> = same
            .iter()
            .map(|item| match &item.version {
                Some(version) => format!("{} {version}", item.name),
                None => item.name.clone(),
            })
            .collect();
        groups.push(format!("{} ({})", names.join(", "), same[0].why.label()));
    }
    groups.join(", ")
}

fn component_rows(component: &Component, style: Style) -> Vec<Row> {
    let room = room(style);
    let title = format!("{} {}", component.name, component.version);
    let mut rows = Vec::new();
    let mut about = Vec::new();
    if !component.flaws.is_empty() {
        about.push(format!("{} known", component.flaws.len()));
    }
    if let Some(fixed) = &component.fixed {
        let mut fixes = match component.fixes() {
            all if all == component.flaws.len() => format!("fixed in {fixed}"),
            some => format!("{some} of them fixed in {fixed}"),
        };
        if is_prerelease(fixed) && !is_prerelease(&component.version) {
            fixes.push_str(" (a prerelease)");
        }
        about.push(fixes);
        match component.new_in_fixed() {
            0 => {}
            new => about.push(format!("which has {new} of its own")),
        }
    }
    let about = match about.is_empty() {
        true => String::new(),
        false => format!("  {}", about.join(", ")),
    };
    // What there is to say of the version to go to is not to be cut off.
    match width(&clean(&title)) + width(&clean(&about)) <= room {
        true => rows.push(row("", vec![span(&title, Paint::Bold), dim(&about)])),
        false => {
            rows.push(row("", vec![span(&title, Paint::Bold)]));
            rows.extend(wrapped("", about.trim(), room, MAX_LINES, Paint::Dim));
        }
    }
    if !component.at.is_empty() {
        let at = format!("at {}", component.at.join(", "));
        rows.extend(wrapped("", &at, room, 2, Paint::Dim));
    }

    let shown = shown(component.flaws.len(), MAX_FLAWS, style);
    let ids = component.flaws[..shown].iter().map(|flaw| flaw.id.len());
    let id_width = ids.max().unwrap_or(0);
    let mut previous = None;
    for flaw in &component.flaws[..shown] {
        let label = match flaw.status {
            tier if previous == Some(tier) => "",
            Tier::Exploited => "Fix now",
            Tier::HighEpss => "Next",
            Tier::Known | Tier::Unknown => "Later",
        };
        previous = Some(flaw.status);
        rows.push(row(label, flaw_spans(flaw, id_width)));
    }
    if component.flaws.len() > shown {
        let more = component.flaws.len() - shown;
        rows.push(row("", vec![dim(&format!("+ {more} more (--all)"))]));
    }
    for warning in &component.warnings {
        rows.push(row(
            "Warning",
            vec![
                span(&warning.kind, Paint::Yellow),
                plain(&format!("  {}", warning.id)),
                dim(&beginning(warning.summary.as_deref())),
            ],
        ));
    }
    rows
}

/// The start of a description, to be cut off where the row ends.
fn beginning(summary: Option<&str>) -> String {
    let words: Vec<&str> = summary.unwrap_or_default().split_whitespace().collect();
    match words.is_empty() {
        true => String::new(),
        false => format!("  {}", words.join(" ")),
    }
}

fn flaw_spans(flaw: &Flaw, id_width: usize) -> Vec<super::Span> {
    let id = format!("{:<id_width$}", clean(&flaw.id));
    let mut spans = vec![span(&id, tier_paint(flaw.status))];
    if flaw.malicious {
        spans.push(span("  the package is malicious", Paint::Red));
        return spans;
    }
    // With neither, the row has more room for the description.
    if flaw.epss.is_some() || flaw.severity.is_some() {
        let severity = flaw.severity.map_or("n/a", |severity| severity.label());
        spans.push(plain(&format!("  EPSS {:>5}", percent(flaw.epss))));
        spans.push(plain(&format!("  {severity:<8}")));
    }
    if flaw.exploited == Some(true) {
        let since = flaw.kev.as_ref().map(|kev| format!(" {}", kev.added));
        spans.push(plain(&format!("  KEV{}", since.unwrap_or_default())));
    }
    if flaw.kev.as_ref().is_some_and(|kev| kev.ransomware) {
        spans.push(span("  ransomware", Paint::Red));
    }
    spans.push(dim(&beginning(flaw.summary.as_deref())));
    spans
}

/// One row for each component with something known against it.
pub fn component_table(reports: &[Report], color: bool) -> String {
    let headers = [
        "TARGET",
        "STATUS",
        "COMPONENT",
        "VERSION",
        "KNOWN",
        "KEV",
        "TOP",
        "FIXED IN",
        "ERROR",
    ];
    let mut rows = Vec::new();
    for report in reports {
        let short = |text: &str| truncate(&clean(text), CELL_WIDTH);
        if report.error.is_some() || report.components.is_empty() {
            let mut cells = vec![clean(&report.target), label(report.status).to_string()];
            cells.resize(headers.len() - 1, String::new());
            cells.push(clean(report.error.as_deref().unwrap_or_default()));
            rows.push((cells, status_paint(report.status)));
        }
        for component in &report.components {
            let top = component.flaws.first();
            let exploited = |flaw: &&Flaw| flaw.status == Tier::Exploited;
            let warning = component.warnings.first();
            let (status, paint) = match (top, warning) {
                (Some(flaw), _) => (flaw.status.label(), tier_paint(flaw.status)),
                (None, Some(warning)) => (warning.kind.as_str(), Paint::Dim),
                (None, None) => ("", Paint::Plain),
            };
            let cells = vec![
                clean(&report.target),
                clean(status),
                short(&component.name),
                short(&component.version),
                component.flaws.len().to_string(),
                component.flaws.iter().filter(exploited).count().to_string(),
                clean(match (top, warning) {
                    (Some(flaw), _) => &flaw.id,
                    (None, Some(warning)) => &warning.id,
                    (None, None) => "",
                }),
                match (&component.fixed, component.known_in_fixed.len()) {
                    (None, _) => String::new(),
                    (Some(fixed), 0) => short(fixed),
                    (Some(fixed), known) => format!("{} (has {known})", short(fixed)),
                },
                String::new(),
            ];
            rows.push((cells, paint));
        }
    }
    format!("{}\n{}", table(&headers, rows, color), summary(reports))
}

/// `2 targets looked up: 1 exploited, 1 with nothing known`.
fn summary(reports: &[Report]) -> String {
    let counts: Vec<(usize, &str)> = Status::ALL
        .into_iter()
        .map(|status| {
            let number = reports.iter().filter(|r| r.status == status).count();
            let label = match status {
                Status::Clear => "with nothing known",
                other => label(other),
            };
            (number, label)
        })
        .collect();
    format!(
        "{} looked up{}\n",
        count(reports.len(), "target"),
        listed(&counts)
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::PLAIN;
    use super::*;
    use crate::components::{Warning, Why};
    use crate::sources::osv::Severity;

    fn flaw(id: &str, status: Tier, fixed: Option<&str>) -> Flaw {
        Flaw {
            id: id.into(),
            aliases: Vec::new(),
            status,
            exploited: Some(status == Tier::Exploited),
            malicious: false,
            kev: None,
            epss: None,
            epss_percentile: None,
            cvss: None,
            severity: Some(Severity::High),
            published: None,
            fixed: fixed.map(str::to_string),
            summary: None,
            is_followed: true,
        }
    }

    fn component(name: &str, flaws: Vec<Flaw>) -> Component {
        Component {
            name: name.into(),
            version: "1.0.0".into(),
            at: Vec::new(),
            fixed: flaws.iter().find_map(|flaw| flaw.fixed.clone()),
            known_in_fixed: Vec::new(),
            flaws,
            warnings: Vec::new(),
        }
    }

    fn report(status: Status, components: Vec<Component>) -> Report {
        Report {
            target: "site.test".into(),
            status,
            checked: vec!["lodash 1.0.0".into(), "ok 1.0.0".into()],
            components,
            unchecked: Vec::new(),
            needs_all: false,
            missing: Vec::new(),
            notes: Vec::new(),
            error: None,
        }
    }

    #[test]
    fn a_card_says_what_to_do_about_each_component() {
        let flaws = vec![
            Flaw {
                epss: Some(0.944),
                ..flaw("CVE-2021-0001", Tier::Exploited, Some("1.2.0"))
            },
            Flaw {
                summary: Some("Something that is far too long to be on one row".into()),
                ..flaw("GHSA-aaaa-bbbb-cccc", Tier::Known, None)
            },
        ];
        let mut report = report(
            Status::Exploited,
            vec![
                Component {
                    at: vec!["https://api.site.test/".into()],
                    ..component("lodash", flaws)
                },
                Component {
                    warnings: vec![Warning {
                        id: "RUSTSEC-2024-0375".into(),
                        aliases: Vec::new(),
                        kind: "unmaintained".into(),
                        summary: Some("`atty` is\nunmaintained".into()),
                    }],
                    ..component("atty", Vec::new())
                },
            ],
        );
        report.unchecked = [("PHP", None), ("React", None), ("IIS", Some("10.0"))]
            .map(|(name, version)| Unchecked {
                why: match version {
                    None => Why::NoVersion,
                    Some(_) => Why::NotCovered,
                },
                name: name.into(),
                version: version.map(str::to_string),
            })
            .to_vec();
        let expected = "\
╭─ site.test ──────────────────────────────────────────────────── 1 EXPLOITED ─╮
│ Checked   lodash 1.0.0, ok 1.0.0                                             │
│ Unchecked 3: PHP, React (no version), IIS 10.0 (no source covers it)         │
│                                                                              │
│           lodash 1.0.0  2 known, 1 of them fixed in 1.2.0                    │
│           at https://api.site.test/                                          │
│ Fix now   CVE-2021-0001        EPSS 94.4%  high      KEV                     │
│ Later     GHSA-aaaa-bbbb-cccc  EPSS   n/a  high      Something that is far … │
│                                                                              │
│           atty 1.0.0                                                         │
│ Warning   unmaintained  RUSTSEC-2024-0375  `atty` is unmaintained            │
╰──────────────────────────────────────────────────────────────────────────────╯

1 target looked up: 1 exploited
";
        assert_eq!(component_cards(&[report], PLAIN), expected);
    }

    #[test]
    fn a_version_to_go_to_is_shown_with_what_it_has_itself() {
        let known = |name: &str| Component {
            known_in_fixed: vec!["GHSA-1".into(), "GHSA-3".into()],
            ..component(
                name,
                vec![
                    flaw("GHSA-1", Tier::Known, None),
                    flaw("GHSA-2", Tier::Known, Some("2.0.0-rc.1")),
                ],
            )
        };
        let long = known("@some-organisation/some-package");
        let reports = [report(Status::Known, vec![known("lib"), long])];
        let cards = component_cards(&reports, PLAIN);
        let long = "\
│           @some-organisation/some-package 1.0.0                              │
│           2 known, 1 of them fixed in 2.0.0-rc.1 (a prerelease), which has 1 │
│           of its own                                                         │
";
        assert!(cards.contains(long), "{cards}");
        let table = component_table(&reports, false);
        assert!(table.contains("2.0.0-rc.1 (has 2)"), "{table}");
    }

    #[test]
    fn what_was_not_checked_stands_out_where_it_counts() {
        let mut report = report(Status::Incomplete, Vec::new());
        report.missing = vec!["CVEDB answered 500".into()];
        report.unchecked = (0..90)
            .map(|index| Unchecked {
                why: Why::OtherRegistry,
                name: format!("package-{index}"),
                version: None,
            })
            .collect();
        for (needs_all, paint) in [(true, "\u{1b}[33m"), (false, "\u{1b}[2m")] {
            report.needs_all = needs_all;
            let style = Style {
                color: true,
                ..PLAIN
            };
            let cards = component_cards(&[report.clone()], style);
            assert!(cards.contains(&format!("{paint}90: package-0,")), "{cards}");
        }
        let cards = component_cards(&[report.clone()], PLAIN);
        assert!(cards.contains(" PARTLY CHECKED "), "{cards}");
        assert!(cards.contains("│ Missing   CVEDB answered 500 "), "{cards}");
        assert!(cards.contains("… (--all)") && !cards.contains("package-89"));
        let all = component_cards(&[report], Style { all: true, ..PLAIN });
        assert!(all.contains("package-89 (from"), "{all}");
    }

    #[test]
    fn long_lists_are_cut_short_and_counted() {
        let flaws = |number: usize| {
            (0..number)
                .map(|index| flaw(&format!("GHSA-{index}"), Tier::Known, None))
                .collect()
        };
        let components = (0..20)
            .map(|index| component(&format!("package-{index}"), flaws(8)))
            .collect();
        let mut report = report(Status::Known, components);
        report.checked = vec!["x 1".into(); 300];
        let reports = [report];
        let cards = component_cards(&reports, PLAIN);
        for text in [
            " 160 KNOWN ",
            "300 packages",
            "+ 3 more (--all)",
            "+ 10 more packages with 80 vulnerabilities (--all)",
        ] {
            assert!(cards.contains(text), "{text}\n{cards}");
        }
        let all = component_cards(&reports, Style { all: true, ..PLAIN });
        assert!(all.contains("package-19 ") && !all.contains("--all"));
    }

    #[test]
    fn a_table_has_a_row_for_what_has_nothing_too() {
        let failed = Report {
            error: Some("OSV answered 500".into()),
            ..report(Status::Error, Vec::new())
        };
        let bad = vec![component("lodash", vec![flaw("GHSA-1", Tier::Known, None)])];
        let reports = [
            report(Status::Clear, Vec::new()),
            failed,
            report(Status::Known, bad),
        ];
        let table = component_table(&reports, false);
        for text in ["nothing known", "OSV answered 500", "known          lodash"] {
            assert!(table.contains(text), "{text}\n{table}");
        }
        assert!(
            table.ends_with("3 targets looked up: 1 failed, 1 vulnerable, 1 with nothing known\n")
        );
    }
}
