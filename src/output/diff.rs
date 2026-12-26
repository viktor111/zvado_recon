//! What changed since the time before.

use super::{
    Card, MAX_LINES, Paint, Row, Style, dim, draw, listed, room, row, span, table, wrapped,
};
use crate::diff::{Change, Compared, How, Kind, elapsed};
use crate::text::{clean, pad, width};
use crate::vuln::{Tier, count};

/// Changes of one sort that are listed before the rest are summarised.
const MAX_CHANGES: usize = 10;

/// Widest that a column of names on a card gets.
const NAME_WIDTH: usize = 40;

/// One card for each target that changed. The others are only counted.
pub fn change_cards<R>(results: &[Compared<R>], now: u64, style: Style) -> String {
    let mut out = String::new();
    for result in results.iter().filter(|result| !result.is_fine()) {
        let card = Card {
            title: result.target.clone(),
            badge: match result.changes.len() {
                0 => "unsure".to_string(),
                changes => count(changes, "change"),
            },
            paint: paint(result),
            rows: rows(result, now, style),
        };
        draw(&mut out, &card, style);
        out.push('\n');
    }
    out.push_str(&summary(results));
    out
}

fn paint<R>(result: &Compared<R>) -> Paint {
    let is_bad = |change: &Change| change.is_urgent() && change.change != How::Gone;
    if !result.errors.is_empty() || result.changes.iter().any(is_bad) {
        Paint::Red
    } else if result.changes.iter().any(|c| c.change != How::Gone) {
        Paint::Yellow
    } else {
        Paint::Cyan
    }
}

fn rows<R>(result: &Compared<R>, now: u64, style: Style) -> Vec<Row> {
    let room = room(style);
    let mut rows = Vec::new();
    if let Some(since) = &result.since {
        let since = since.replace('T', " ").replace('Z', " UTC");
        let ago = elapsed(result.since_seconds, now);
        rows.push(row("Since", vec![dim(&format!("{since}, {ago} ago"))]));
    }
    for error in &result.errors {
        rows.extend(wrapped("Error", error, room, MAX_LINES, Paint::Plain));
    }
    for how in How::ALL {
        rows.extend(change_rows(how, result, style));
    }
    for note in &result.notes {
        rows.extend(wrapped("Note", note, room, usize::MAX, Paint::Dim));
    }
    rows
}

/// The changes of one sort.
fn change_rows<R>(how: How, result: &Compared<R>, style: Style) -> Vec<Row> {
    let changes: Vec<&Change> = result.changes.iter().filter(|c| c.change == how).collect();
    let shown = match !style.all && changes.len() > MAX_CHANGES + 1 {
        true => MAX_CHANGES,
        false => changes.len(),
    };
    let names: Vec<String> = changes[..shown].iter().map(|c| clean(&title(c))).collect();
    let column = names.iter().map(|name| width(name)).max().unwrap_or(0);
    let column = column.min(NAME_WIDTH);
    let label = match how {
        How::New => "New",
        How::Worse => "Worse",
        How::Changed => "Changed",
        How::Gone => "Gone",
    };
    let mut rows: Vec<Row> = changes[..shown]
        .iter()
        .zip(&names)
        .enumerate()
        .map(|(index, (change, name))| {
            let mut spans = vec![span(&pad(name, column), change_paint(change))];
            let about = about(change, &result.target);
            if !about.is_empty() {
                spans.push(dim(&format!("  {about}")));
            }
            row(if index == 0 { label } else { "" }, spans)
        })
        .collect();
    if changes.len() > shown {
        let hidden = &changes[shown..];
        let of = |kind| hidden.iter().filter(|c| c.kind == kind).count();
        let kinds: Vec<(usize, &str)> = [
            (Kind::Name, "names"),
            (Kind::Address, "addresses"),
            (Kind::Port, "ports"),
            (Kind::Vuln, "vulnerabilities"),
            (Kind::Software, "software"),
            (Kind::Unchecked, "not checked"),
        ]
        .map(|(kind, label)| (of(kind), label))
        .to_vec();
        let rest = format!("+ {} more{} (--all)", hidden.len(), listed(&kinds));
        rows.push(row("", vec![dim(&rest)]));
    }
    rows
}

fn title(change: &Change) -> String {
    match change.kind {
        Kind::Port => format!("port {}", change.what),
        Kind::Unchecked => format!("{} (not checked)", change.what),
        _ => change.what.clone(),
    }
}

/// What to know of a change besides its name. The address is left out when it
/// is what the card is about.
fn about(change: &Change, target: &str) -> String {
    let state = match (change.before, change.now) {
        (Some(before), Some(now)) => format!("{before} → {now}"),
        (Some(state), None) | (None, Some(state)) => state.to_string(),
        (None, None) => String::new(),
    };
    let at = change.at.as_ref().filter(|at| *at != target);
    let at = at.map(|at| format!("on {at}"));
    let parts = [Some(state), change.detail.clone(), at];
    let parts: Vec<String> = parts
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect();
    parts.join("  ")
}

fn change_paint(change: &Change) -> Paint {
    match change.tier {
        _ if change.change == How::Gone => Paint::Dim,
        Some(Tier::Exploited) => Paint::Red,
        _ if change.is_urgent() => Paint::Yellow,
        Some(_) => Paint::Cyan,
        None => Paint::Plain,
    }
}

/// One row per change.
pub fn change_table<R>(results: &[Compared<R>], color: bool) -> String {
    let headers = [
        "TARGET", "CHANGE", "KIND", "WHAT", "AT", "BEFORE", "NOW", "DETAIL",
    ];
    let mut rows = Vec::new();
    for result in results {
        for error in &result.errors {
            let mut cells = vec![clean(&result.target), "unsure".to_string()];
            cells.resize(headers.len() - 1, String::new());
            cells.push(clean(error));
            rows.push((cells, Paint::Red));
        }
        for change in &result.changes {
            let cells = vec![
                clean(&result.target),
                change.change.label().to_string(),
                change.kind.label().to_string(),
                clean(&change.what),
                clean(change.at.as_deref().unwrap_or_default()),
                change.before.unwrap_or_default().to_string(),
                change.now.unwrap_or_default().to_string(),
                clean(change.detail.as_deref().unwrap_or_default()),
            ];
            rows.push((cells, change_paint(change)));
        }
    }
    match rows.is_empty() {
        true => summary(results),
        false => format!("{}\n{}", table(&headers, rows, color), summary(results)),
    }
}

/// `3 targets compared: 1 changed, 2 unchanged`.
fn summary<R>(results: &[Compared<R>]) -> String {
    let changed = results.iter().filter(|r| !r.changes.is_empty()).count();
    let unchanged = results.iter().filter(|r| r.is_fine()).count();
    let counts = [
        (changed, "changed"),
        (results.len() - changed - unchanged, "unsure"),
        (unchanged, "unchanged"),
    ];
    format!(
        "{} compared{}\n",
        count(results.len(), "target"),
        listed(&counts)
    )
}

#[cfg(test)]
mod tests {
    use super::super::tests::PLAIN;
    use super::*;

    fn change(how: How, kind: Kind, what: &str) -> Change {
        Change {
            change: how,
            kind,
            what: what.into(),
            at: None,
            before: None,
            now: None,
            detail: None,
            tier: None,
        }
    }

    fn compared(changes: Vec<Change>) -> Compared<()> {
        Compared {
            target: "site.test".into(),
            since: Some("2026-12-25T09:12:33Z".into()),
            since_seconds: 1000,
            changes,
            errors: Vec::new(),
            notes: Vec::new(),
            kept_error: None,
            reports: Vec::new(),
            is_compared: true,
        }
    }

    #[test]
    fn a_card_lists_what_changed() {
        let changes = vec![
            Change {
                now: Some("exploited"),
                at: Some("192.0.2.7".into()),
                tier: Some(Tier::Exploited),
                ..change(How::New, Kind::Vuln, "CVE-2021-44228")
            },
            Change {
                at: Some("192.0.2.7".into()),
                ..change(How::New, Kind::Port, "8443")
            },
            Change {
                before: Some("online"),
                now: Some("dangling"),
                detail: Some("→ shops.test, which is gone".into()),
                ..change(How::Changed, Kind::Name, "shop.site.test")
            },
        ];
        let results = [compared(changes), compared(Vec::new())];
        let cards = change_cards(&results, 1000 + 7200, PLAIN);
        let expected = "\
╭─ site.test ────────────────────────────────────────────────────── 3 CHANGES ─╮
│ Since     2026-12-25 09:12:33 UTC, 2 hours ago                               │
│ New       CVE-2021-44228  exploited  on 192.0.2.7                            │
│           port 8443       on 192.0.2.7                                       │
│ Changed   shop.site.test  online → dangling  → shops.test, which is gone     │
╰──────────────────────────────────────────────────────────────────────────────╯

2 targets compared: 1 changed, 1 unchanged
";
        assert_eq!(cards, expected);
    }

    #[test]
    fn many_changes_are_summed_up() {
        let ports = (1..=30).map(|port| change(How::Gone, Kind::Port, &port.to_string()));
        let results = [compared(ports.collect())];
        let cards = change_cards(&results, 0, PLAIN);
        assert!(cards.contains("+ 20 more: 20 ports (--all)"), "{cards}");
        let all = Style { all: true, ..PLAIN };
        assert!(change_cards(&results, 0, all).contains("port 30 "));
    }

    #[test]
    fn what_could_not_be_found_out_is_shown_without_changes() {
        let result = Compared {
            errors: vec!["InternetDB answered 500".into()],
            ..compared(Vec::new())
        };
        let results = [result];
        let cards = change_cards(&results, 0, PLAIN);
        assert!(cards.contains(" UNSURE ─╮") && cards.contains("answered 500"));
        assert!(cards.ends_with("1 target compared: 1 unsure\n"));
        assert!(change_table(&results, false).contains("unsure"));
    }
}
