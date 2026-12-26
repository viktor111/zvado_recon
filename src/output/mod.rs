//! Rendering of reports as cards, a table, or JSON.
//!
//! Cards and tables are read in a terminal, and some of what they show was
//! chosen by strangers: the host names and software of the servers looked
//! at. All text is therefore passed through [`clean`] before it is laid out,
//! and laid out by the columns it occupies rather than by its length.

mod components;
mod diff;
mod domain;
mod host;
mod vuln;

use serde::Serialize;

use crate::host::Status;

use crate::text::{acts_on_a_terminal, clean, keep_end, pad, truncate, width, wrap};

use crate::vuln::{Tier, Vuln};

pub use components::{component_cards, component_table};
pub use diff::{change_cards, change_table};
pub use domain::{domain_cards, domain_table};
pub use host::{host_cards, host_table};
pub use vuln::{vuln_cards, vuln_table};

const MIN_CARD_WIDTH: usize = 40;

const MAX_CARD_WIDTH: usize = 80;

/// Card rows start with a label padded to this width.
const LABEL_WIDTH: usize = 10;

/// CVEs shown before the rest are summarised.
const MAX_VULNS: usize = 10;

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
        Status::Incomplete => Paint::Yellow,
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

/// `text` in at most `room` columns. A path loses its start, as it says most at
/// its end.
fn title(text: &str, room: usize) -> String {
    match text.contains('/') && !text.contains("://") {
        true => keep_end(text, room),
        false => truncate(text, room),
    }
}

fn draw(out: &mut String, card: &Card, style: Style) {
    let color = style.color;
    let card_width = card_width(style);
    let room = room(style);
    let frame_paint = |text: &str| card.paint.apply(text, color);

    // ╭─ title ──── BADGE ─╮ : eight columns of frame besides the three parts.
    let badge = card.badge.to_uppercase();
    let frame = 8 + width(&badge);
    let title = title(&clean(&card.title), card_width - frame - 1);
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
        let line = cells.join("  ");
        // What GitHub Actions takes for a command to itself, if two colons
        // start a line and two more follow.
        let line = match line.trim_start().strip_prefix("::") {
            Some(rest) if rest.contains("::") => format!(": :{rest}"),
            _ => line,
        };
        format!("{}\n", line.trim_end())
    };

    let mut out = line(headers, Paint::Plain);
    for (cells, paint) in &rows {
        let cells: Vec<&str> = cells.iter().map(String::as_str).collect();
        out.push_str(&line(&cells, *paint));
    }
    out
}

/// JSON allows most control characters to stand as they are. They are escaped
/// here, for whoever looks at it in a terminal.
pub fn json<T: Serialize>(items: &[T]) -> String {
    let json = serde_json::to_string_pretty(items).expect("reports serialize to JSON");
    let mut out = String::with_capacity(json.len() + 1);
    // Between the strings there is nothing of the kind but line ends.
    for c in json.chars() {
        match c {
            c if c != '\n' && acts_on_a_terminal(c) => {
                out.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            // As in `clean`.
            '[' if out.ends_with("##") => out.push_str("\\u005b"),
            c => out.push(c),
        }
    }
    out.push('\n');
    out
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

    pub const PLAIN: Style = Style {
        width: 80,
        color: false,
        all: false,
    };

    pub fn vuln(id: &str, status: Tier, epss: Option<f64>) -> Vuln {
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

    #[test]
    fn a_long_path_keeps_its_end() {
        assert_eq!(title("a/b/Cargo.lock", 14), "a/b/Cargo.lock");
        assert_eq!(title("/home/me/code/Cargo.lock", 16), "…code/Cargo.lock");
        assert_eq!(title("/日本/Cargo.lock", 14), "…本/Cargo.lock");
        assert_eq!(title("long.name.example.com", 10), "long.name…");
    }

    #[test]
    fn json_has_nothing_that_a_terminal_acts_on() {
        let text = "a\u{1b}[2J\u{9b}31m\u{202e}x\u{7f}\n##[error]é[ü##";
        let out = json(&[text]);
        let acting = |c: char| c != '\n' && acts_on_a_terminal(c);
        assert!(!out.contains(acting) && !out.contains("##["), "{out}");
        let back: Vec<String> = serde_json::from_str(&out).unwrap();
        assert_eq!(back, [text]);
    }

    #[test]
    fn no_line_of_a_table_is_a_command_to_github() {
        let row = |first: &str| (vec![first.to_string(), "x".into()], Paint::Plain);
        let rows = vec![row("::error title=x::bad"), row("::1"), row("a::b::c")];
        let table = table(&["TARGET", "STATUS"], rows, false);
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines[1].starts_with(": :error title=x::bad"), "{table}");
        assert!(lines[2].starts_with("::1 ") && lines[3].starts_with("a::b::c"));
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
}
