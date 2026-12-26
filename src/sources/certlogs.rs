//! Certificate transparency logs: the names that certificates were issued
//! for, which every public certificate authority has to make known.
//!
//! They are read through crt.sh, which has expired certificates as well but
//! is often overloaded, and through SSLMate's Cert Spotter when that fails.
//! Without an account, Cert Spotter answers a few such requests per hour, for
//! personal use.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cache::{Cache, DAILY};
use crate::http::Api;

/// Most pages that are read from Cert Spotter for one domain. Each counts
/// against what it answers per hour.
const MAX_PAGES: usize = 4;

/// Longest name there can be.
const MAX_NAME: usize = 253;

/// The certificates that named a host, as far as they matter here. Days are
/// written as `2026-12-26`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificates {
    /// The day the newest one was issued.
    pub issued: String,
    /// The last day that any of them is valid.
    pub until: String,
}

/// The names found for a domain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Logged {
    /// Who was asked.
    pub source: String,
    /// The names at and under the domain. A wildcard is listed as the name
    /// it sits under.
    pub names: BTreeMap<String, Certificates>,
    /// Why there may be more, if so.
    pub incomplete: Option<String>,
}

#[derive(Deserialize)]
struct CrtShItem {
    /// One name per line.
    name_value: String,
    not_before: String,
    not_after: String,
}

#[derive(Deserialize)]
struct CertSpotterItem {
    id: String,
    dns_names: Vec<String>,
    not_before: String,
    not_after: String,
}

pub struct CertLogs {
    crtsh: Api,
    crtsh_base: String,
    certspotter: Api,
    certspotter_base: String,
    /// Answers that leave nothing to be desired.
    cache: Cache<Logged>,
    /// What Cert Spotter had where crt.sh failed. crt.sh is asked again at
    /// the next run, but not Cert Spotter, which would soon refuse.
    makeshift: Cache<Logged>,
}

impl CertLogs {
    pub fn new(crtsh: (Api, &str), certspotter: (Api, &str), cache_dir: Option<&Path>) -> Self {
        CertLogs {
            crtsh: crtsh.0,
            crtsh_base: crtsh.1.to_string(),
            certspotter: certspotter.0,
            certspotter_base: certspotter.1.to_string(),
            cache: Cache::open(cache_dir, "certlogs", DAILY),
            makeshift: Cache::open(cache_dir, "certspotter", DAILY),
        }
    }

    pub async fn names(&self, domain: &str) -> Result<Logged, String> {
        if let Some(logged) = self.cache.get(domain) {
            return Ok(logged);
        }
        let from_crtsh = self.ask_crtsh(domain).await;
        // When it has too much to do, crt.sh is known to find nothing rather
        // than to fail, so finding nothing is checked as well.
        let (empty, doubt) = match from_crtsh {
            Ok(logged) if !logged.names.is_empty() => {
                self.cache.put(domain, logged.clone());
                return Ok(logged);
            }
            Ok(empty) => (Some(empty), "crt.sh found nothing".to_string()),
            Err(error) => (None, error),
        };
        let second = match self.makeshift.get(domain) {
            Some(logged) => Ok(logged),
            None => self.ask_certspotter(domain).await,
        };
        match (second, empty) {
            (Ok(logged), Some(empty)) if logged.names.is_empty() && logged.incomplete.is_none() => {
                self.cache.put(domain, empty.clone());
                Ok(empty)
            }
            (Ok(logged), _) => {
                if logged.incomplete.is_none() {
                    self.makeshift.put(domain, logged.clone());
                }
                let reason = logged.incomplete.as_deref();
                let reason = reason.unwrap_or("Cert Spotter has no expired certificates");
                Ok(Logged {
                    incomplete: Some(format!("{doubt}, and {reason}")),
                    ..logged
                })
            }
            (Err(error), Some(empty)) => Ok(Logged {
                incomplete: Some(format!(
                    "{doubt}, which it also does when it has too much to do, and {error}"
                )),
                ..empty
            }),
            (Err(error), None) => Err(format!("{doubt}, and {error}")),
        }
    }

    async fn ask_crtsh(&self, domain: &str) -> Result<Logged, String> {
        let url = format!("{}/json?identity={domain}", self.crtsh_base);
        let items: Vec<CrtShItem> = self
            .crtsh
            .get(&url)
            .await?
            .ok_or("crt.sh answered 404 Not Found")?;
        let mut names = BTreeMap::new();
        for item in &items {
            for name in item.name_value.lines() {
                add(&mut names, domain, name, &item.not_before, &item.not_after);
            }
        }
        Ok(Logged {
            source: "crt.sh".into(),
            names,
            incomplete: None,
        })
    }

    async fn ask_certspotter(&self, domain: &str) -> Result<Logged, String> {
        let mut names = BTreeMap::new();
        let mut incomplete = None;
        let mut after = String::new();
        for page in 1.. {
            let url = format!(
                "{}/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names{after}",
                self.certspotter_base
            );
            let answer = match self.certspotter.page::<Vec<CertSpotterItem>>(&url).await {
                Ok(Some(answer)) => answer,
                Ok(None) => return Err("Cert Spotter answered 404 Not Found".into()),
                // What the pages before this one had is worth keeping.
                Err(error) if page > 1 => {
                    incomplete = Some(error);
                    break;
                }
                Err(error) => return Err(error),
            };
            for item in &answer.content {
                for name in &item.dns_names {
                    add(&mut names, domain, name, &item.not_before, &item.not_after);
                }
            }
            match answer.content.last() {
                Some(last) if answer.more => after = format!("&after={}", digits(&last.id)),
                _ => break,
            }
            if page == MAX_PAGES {
                incomplete = Some("Cert Spotter has more than is read".into());
                break;
            }
        }
        Ok(Logged {
            source: "Cert Spotter".into(),
            names,
            incomplete,
        })
    }

    pub fn save(&self) -> std::io::Result<()> {
        self.cache.save()?;
        self.makeshift.save()
    }
}

/// The digits that `id` consists of. It goes into an address, and nothing
/// else belongs there.
fn digits(id: &str) -> String {
    id.chars().filter(char::is_ascii_digit).collect()
}

/// Adds `name` to `names` if it is one at or under `domain`.
fn add(
    names: &mut BTreeMap<String, Certificates>,
    domain: &str,
    name: &str,
    not_before: &str,
    not_after: &str,
) {
    let Some(name) = host_name(name, domain) else {
        return;
    };
    let day = |time: &str| time.get(..10).unwrap_or_default().to_string();
    let (issued, until) = (day(not_before), day(not_after));
    let known = names.entry(name).or_default();
    known.issued = known.issued.clone().max(issued);
    known.until = known.until.clone().max(until);
}

/// `name` as a host name at or under `domain`. Certificates name other
/// things as well: hosts elsewhere, mail addresses, and plain text.
fn host_name(name: &str, domain: &str) -> Option<String> {
    let name = name.trim().to_ascii_lowercase();
    let name = name.strip_prefix("*.").unwrap_or(&name);
    let name = name.strip_suffix('.').unwrap_or(name);
    let is_label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    let is_under = name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'));
    (is_under && name.len() <= MAX_NAME && name.split('.').all(is_label)).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Server, TempDir, sources};

    const CRTSH: &str = r#"[
        {"name_value":"site.test\nwww.site.test","not_before":"2024-01-01T00:00:00","not_after":"2024-04-01T00:00:00"},
        {"name_value":"*.dev.site.test\nadmin@site.test","not_before":"2026-11-01T00:00:00","not_after":"2027-02-01T00:00:00"},
        {"name_value":"WWW.site.test\nother.test\nnotsite.test","not_before":"2023-01-01T00:00:00","not_after":"2027-01-01T00:00:00"}]"#;
    const SPOTTER: &str = r#"[{"id":"17","dns_names":["api.site.test","else.test"],"not_before":"2026-12-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z"}]"#;

    fn names(logged: &Logged) -> Vec<&str> {
        logged.names.keys().map(String::as_str).collect()
    }

    #[test]
    fn only_hosts_of_the_domain_are_taken() {
        for (name, host) in [
            ("site.test", Some("site.test")),
            ("*.Site.test", Some("site.test")),
            ("a.b.site.test.", Some("a.b.site.test")),
            ("_dmarc.site.test", Some("_dmarc.site.test")),
            ("notsite.test", None),
            ("site.test.evil.test", None),
            ("me@site.test", None),
            ("a b.site.test", None),
            (".site.test", None),
            ("a..site.test", None),
            ("x\x1b[2J.site.test", None),
            ("f*.site.test", None),
        ] {
            assert_eq!(host_name(name, "site.test").as_deref(), host, "{name:?}");
        }
        let long = format!("{}.site.test", vec!["a"; 130].join("."));
        assert_eq!(host_name(&long, "site.test"), None);
    }

    #[tokio::test]
    async fn names_are_read_from_crtsh() {
        let server = Server::start().await;
        server.answer("/crtsh/json", 200, CRTSH);
        let logged = sources(&server, None).certlogs.names("site.test").await;
        let logged = logged.unwrap();
        assert_eq!(logged.source, "crt.sh");
        assert_eq!(logged.incomplete, None);
        assert_eq!(
            names(&logged),
            ["dev.site.test", "site.test", "www.site.test"]
        );
        // The newest certificate is not always the one that lasts longest.
        let www = &logged.names["www.site.test"];
        assert_eq!(
            (www.issued.as_str(), www.until.as_str()),
            ("2024-01-01", "2027-01-01")
        );
        assert_eq!(server.asked("/certspotter/v1/issuances"), 0);
    }

    #[tokio::test]
    async fn cert_spotter_steps_in_when_crtsh_fails_or_finds_nothing() {
        for (status, body) in [(502, ""), (404, "<html>"), (200, "[]")] {
            let server = Server::start().await;
            server.answer("/crtsh/json", status, body);
            server.answer("/certspotter/v1/issuances", 200, SPOTTER);
            let logged = sources(&server, None).certlogs.names("site.test").await;
            let logged = logged.unwrap();
            assert_eq!(logged.source, "Cert Spotter");
            assert_eq!(names(&logged), ["api.site.test"]);
            let reason = logged.incomplete.unwrap();
            assert!(reason.ends_with("has no expired certificates"), "{reason}");
        }
    }

    #[tokio::test]
    async fn finding_nothing_counts_only_when_both_find_nothing() {
        let server = Server::start().await;
        let dir = TempDir::new();
        server.answer("/crtsh/json", 200, "[]");
        server.answer("/certspotter/v1/issuances", 403, "");
        let names = async || {
            let certlogs = sources(&server, Some(dir.path())).certlogs;
            let logged = certlogs.names("site.test").await.unwrap();
            certlogs.save().unwrap();
            assert!(logged.names.is_empty() && logged.source == "crt.sh");
            logged.incomplete
        };
        let reason = names().await.unwrap();
        assert!(reason.starts_with("crt.sh found nothing"), "{reason}");
        assert!(reason.ends_with("Cert Spotter answered 403 Forbidden"));

        server.replace("/certspotter/v1/issuances", 200, "[]");
        for _ in 0..2 {
            assert_eq!(names().await, None);
        }
        assert_eq!(server.asked("/crtsh/json"), 2);
    }

    #[tokio::test]
    async fn a_makeshift_answer_does_until_crtsh_is_back() {
        let server = Server::start().await;
        let dir = TempDir::new();
        server.answer("/crtsh/json", 403, "");
        server.answer("/certspotter/v1/issuances", 200, SPOTTER);
        let source = async || {
            let certlogs = sources(&server, Some(dir.path())).certlogs;
            let logged = certlogs.names("site.test").await.unwrap();
            certlogs.save().unwrap();
            (logged.source, logged.incomplete.is_some())
        };
        for _ in 0..2 {
            assert_eq!(source().await, ("Cert Spotter".into(), true));
        }
        assert_eq!(server.asked("/certspotter/v1/issuances"), 1);
        server.replace("/crtsh/json", 200, CRTSH);
        for _ in 0..2 {
            assert_eq!(source().await, ("crt.sh".into(), false));
        }
        assert_eq!(server.asked("/crtsh/json"), 3);
    }

    #[tokio::test]
    async fn when_both_fail_both_are_blamed() {
        let server = Server::start().await;
        server.answer("/crtsh/json", 403, "");
        server.answer("/certspotter/v1/issuances", 403, "");
        let error = sources(&server, None).certlogs.names("site.test").await;
        assert_eq!(
            error.unwrap_err(),
            "crt.sh answered 403 Forbidden, and Cert Spotter answered 403 Forbidden"
        );
    }

    #[tokio::test]
    async fn pages_are_followed_and_what_was_read_is_kept() {
        let server = Server::start().await;
        let path = "/certspotter/v1/issuances";
        let next = "link: <https://x.test>; rel=\"next\"\r\n";
        server.answer("/crtsh/json", 403, "");
        server.answer_with(path, 200, next, SPOTTER);
        server.answer_with(path, 200, next, &SPOTTER.replace("api.", "b."));
        server.answer(path, 403, "");
        let logged = sources(&server, None).certlogs.names("site.test").await;
        let logged = logged.unwrap();
        assert_eq!(names(&logged), ["api.site.test", "b.site.test"]);
        assert!(
            logged
                .incomplete
                .unwrap()
                .contains("Cert Spotter answered 403")
        );
        assert_eq!(server.asked(path), 3);

        // Without an end, reading stops by itself.
        let server = Server::start().await;
        server.answer("/crtsh/json", 403, "");
        server.answer_with(path, 200, next, SPOTTER);
        let logged = sources(&server, None).certlogs.names("site.test").await;
        assert!(
            logged
                .unwrap()
                .incomplete
                .unwrap()
                .contains("more than is read")
        );
        assert_eq!(server.asked(path), MAX_PAGES);
    }
}
