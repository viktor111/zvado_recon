//! Comparing version numbers, whatever scheme they follow.

use std::cmp::Ordering;

/// What comes after the numbers of a version makes it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    /// Something that leads to a release, such as `rc.1`.
    Before,
    Release,
    /// Something put out after it, such as `post1`.
    After,
}

/// Which of two versions is the later one. Numbers count as numbers, missing
/// ones as zero, and what follows a `-` or a letter comes before the release
/// it leads to, unless it is known to mean something else. That covers
/// semantic versions, and is close enough for the others.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (a_numbers, a_rest) = split(a);
    let (b_numbers, b_rest) = split(b);
    let length = a_numbers.len().max(b_numbers.len());
    let number = |numbers: &[u64], index: usize| numbers.get(index).copied().unwrap_or(0);
    (0..length)
        .map(|index| number(&a_numbers, index).cmp(&number(&b_numbers, index)))
        .find(|order| order.is_ne())
        .unwrap_or_else(|| match (stage(a_rest), stage(b_rest)) {
            (Stage::Release, Stage::Release) => Ordering::Equal,
            (a, b) => a.cmp(&b).then_with(|| compare_rest(a_rest, b_rest)),
        })
}

/// Whether a version only leads to a release, as `2.0.0-rc.1` does.
pub fn is_prerelease(version: &str) -> bool {
    stage(split(version).1) == Stage::Before
}

fn stage(rest: &str) -> Stage {
    let end = rest.find(|c: char| !c.is_ascii_alphabetic());
    let (word, after) = rest.split_at(end.unwrap_or(rest.len()));
    // Jetty ends its releases in the day they were built: `v20230217`.
    let is_day = after.len() == 8 && after.bytes().all(|b| b.is_ascii_digit());
    match word.to_ascii_lowercase().as_str() {
        "" if rest.is_empty() => Stage::Release,
        "v" if is_day => Stage::Release,
        "final" | "release" | "ga" | "jre" | "android" => Stage::Release,
        "post" | "sp" | "patch" => Stage::After,
        _ => Stage::Before,
    }
}

/// The numbers a version starts with, and what comes after them. What follows
/// a `+` only tells builds of the same version apart.
fn split(version: &str) -> (Vec<u64>, &str) {
    let version = version.trim().trim_start_matches(['v', 'V']);
    let version = version.split('+').next().unwrap_or_default();
    let end = version
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(version.len());
    let (numbers, rest) = version.split_at(end);
    let numbers = numbers
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse().unwrap_or(u64::MAX))
        .collect();
    (numbers, rest.trim_start_matches(['-', '.', '_']))
}

fn compare_rest(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.split(['.', '-']), b.split(['.', '-']));
    loop {
        let order = match (a.next(), b.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) => match (a.parse::<u64>(), b.parse::<u64>()) {
                (Ok(a), Ok(b)) => a.cmp(&b),
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => a.cmp(b),
            },
        };
        if order.is_ne() {
            return order;
        }
    }
}

/// The numbers that a version starts with, without what a distribution or a
/// build adds: `7.4.3` for `7.4.3-4ubuntu2.18`.
pub fn core(version: &str) -> &str {
    let end = version
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(version.len());
    version[..end].trim_end_matches('.')
}

/// How many numbers a version has: 3 for `1.18.0`.
pub fn precision(version: &str) -> usize {
    match core(version) {
        "" => 0,
        core => core.split('.').count(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_put_in_order() {
        // As semver.org has them, and then what others do.
        for order in [
            &[
                "1.0.0-alpha",
                "1.0.0-alpha.1",
                "1.0.0-alpha.beta",
                "1.0.0-beta",
                "1.0.0-beta.2",
                "1.0.0-beta.11",
                "1.0.0-rc.1",
                "1.0.0",
                "1.0.1",
                "1.10.0",
            ][..],
            &["0", "0.0.1", "0.6.18", "1.9", "1.18.0", "1.20.1"],
            &["20.0rc1", "20.0", "20.0.4"],
            &["2.1.1", "2.1.1.1", "2.1.2"],
            &["9.4.30.v20200611", "9.4.31"],
            &["1.0rc1", "1.0", "1.0.post1", "1.0.post2", "1.0.1"],
        ] {
            for pair in order.windows(2) {
                assert_eq!(compare(pair[0], pair[1]), Ordering::Less, "{pair:?}");
                assert_eq!(compare(pair[1], pair[0]), Ordering::Greater, "{pair:?}");
            }
        }
        for (a, b) in [
            ("1.0", "1.0.0"),
            ("v1.2.3", "1.2.3"),
            ("1.0.0+a", "1.0.0+b"),
            ("9.4.51", "9.4.51.v20230217"),
            ("5.3.0", "5.3.0.RELEASE"),
        ] {
            assert_eq!(compare(a, b), Ordering::Equal, "{a} {b}");
        }
    }

    #[test]
    fn a_prerelease_is_told_from_a_release() {
        for version in ["3.0.0-alpha.0", "2.0.0-rc.1", "20.0rc1", "1.0.0-canary.7"] {
            assert!(is_prerelease(version), "{version}");
        }
        for version in [
            "3.0.0",
            "9.4.51.v20230217",
            "31.1-jre",
            "1.0.post1",
            "1.0+b",
            "7",
        ] {
            assert!(!is_prerelease(version), "{version}");
        }
    }

    #[test]
    fn the_core_is_what_the_makers_call_it() {
        for (version, of, numbers) in [
            ("7.4.3-4ubuntu2.18", "7.4.3", 3),
            ("9.4.31.v20200723", "9.4.31", 3),
            ("1.19.9.1", "1.19.9.1", 4),
            ("9", "9", 1),
            ("", "", 0),
            ("x", "", 0),
        ] {
            assert_eq!((core(version), precision(version)), (of, numbers));
        }
    }
}
