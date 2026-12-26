//! Reports on CVEs.

use super::{
    CELL_WIDTH, Card, MAX_LINES, Paint, Row, Style, cvss, draw, listed, more, percent, plain, room,
    row, shown, table, tier_paint, wrapped,
};
use crate::text::{clean, truncate};
use crate::vuln::{Tier, Vuln, count};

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

#[cfg(test)]
mod tests {
    use super::super::tests::{PLAIN, vuln};
    use super::*;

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
    fn a_table_has_one_row_for_each_cve() {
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
}
