//! CVE identifiers: reading them, and finding them in other text.

use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Fewest digits in the number of a CVE. Smaller numbers are padded to it.
const MIN_DIGITS: usize = 4;

/// Most digits in the number of a CVE. The CVE program allows 19, which
/// always fits in a `u64`.
const MAX_DIGITS: usize = 19;

/// The name of a vulnerability, such as `CVE-2021-44228`. Ordered by year
/// and then by number, which is not the order of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CveId {
    year: u16,
    number: u64,
}

impl FromStr for CveId {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match CveId::at_start(text) {
            Some((id, length)) if length == text.len() => Ok(id),
            _ => Err("not a CVE ID, which looks like CVE-2021-44228".to_string()),
        }
    }
}

impl CveId {
    /// The year in the identifier, which is about when it was found.
    pub fn year(self) -> u16 {
        self.year
    }

    /// The identifier that `text` starts with, and how long it is there.
    fn at_start(text: &str) -> Option<(CveId, usize)> {
        let bytes = text.as_bytes();
        if !bytes.get(..4)?.eq_ignore_ascii_case(b"cve-") || bytes.get(8) != Some(&b'-') {
            return None;
        }
        let year = bytes.get(4..8)?;
        if !year.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let digits = bytes[9..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(MIN_DIGITS..=MAX_DIGITS).contains(&digits) {
            return None;
        }
        // Only ASCII was matched up to here, so these are character borders.
        let id = CveId {
            year: text[4..8].parse().ok()?,
            number: text[9..9 + digits].parse().ok()?,
        };
        Some((id, 9 + digits))
    }

    /// Every identifier written in `text`, each once, in the order they
    /// first appear. The text can be anything, such as a scanner's report.
    pub fn find_all(text: &str) -> Vec<CveId> {
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        let mut before: Option<char> = None;
        let mut skip_to = 0;
        for (index, c) in text.char_indices() {
            // Part of a longer word is not an identifier.
            let starts_word = !before.is_some_and(char::is_alphanumeric);
            before = Some(c);
            if index < skip_to || !starts_word || !matches!(c, 'c' | 'C') {
                continue;
            }
            if let Some((id, length)) = CveId::at_start(&text[index..]) {
                skip_to = index + length;
                if seen.insert(id) {
                    found.push(id);
                }
            }
        }
        found
    }
}

impl fmt::Display for CveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = format!("CVE-{:04}-{:04}", self.year, self.number);
        f.pad(&text)
    }
}

impl Serialize for CveId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CveId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// Shorthand for tests.
#[cfg(test)]
pub fn cve(text: &str) -> CveId {
    text.parse().expect("a CVE ID")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_read_and_written() {
        for text in [
            "CVE-2021-44228",
            "CVE-2014-0226",
            "CVE-1999-0001",
            "CVE-2026-1234567",
        ] {
            assert_eq!(cve(text).to_string(), text);
        }
        assert_eq!(cve("cve-2021-44228"), cve("CVE-2021-44228"));
    }

    #[test]
    fn what_is_not_an_identifier_is_refused() {
        for text in [
            "",
            "CVE",
            "CVE-2021",
            "CVE-2021-",
            "CVE-2021-123",
            "CVE-21-44228",
            "CVE-2021-44228x",
            " CVE-2021-44228",
            "CVE-2021-12345678901234567890",
            "GHSA-wcg3-cvx6-7396",
            "CVE-２０２１-44228",
            "株式会社",
        ] {
            assert!(text.parse::<CveId>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn order_is_by_year_and_number() {
        let mut ids = [
            cve("CVE-2021-10000"),
            cve("CVE-2021-9999"),
            cve("CVE-2019-20000"),
        ];
        ids.sort();
        let sorted: Vec<String> = ids.iter().map(CveId::to_string).collect();
        assert_eq!(
            sorted,
            ["CVE-2019-20000", "CVE-2021-9999", "CVE-2021-10000"]
        );
    }

    #[test]
    fn identifiers_are_found_in_any_text() {
        let text = "lib (cve-2021-44228), CVE-2024-3094;CVE-2021-44228\n\
                    {\"id\":\"CVE-2014-0226\"} BIT-CVE-2020-1234 https://x.test/CVE-2019-0217#a";
        let found: Vec<String> = CveId::find_all(text).iter().map(CveId::to_string).collect();
        assert_eq!(
            found,
            [
                "CVE-2021-44228",
                "CVE-2024-3094",
                "CVE-2014-0226",
                "CVE-2020-1234",
                "CVE-2019-0217"
            ]
        );
    }

    #[test]
    fn near_misses_in_text_are_left_alone() {
        for text in [
            "XCVE-2021-44228",
            "CVE-2021-1",
            "cve",
            "c",
            "CVE-é021-44228",
        ] {
            assert_eq!(CveId::find_all(text), [], "{text:?}");
        }
    }
}
