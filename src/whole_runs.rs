//! Whole runs against sources that fail, change their mind or lie, and on
//! files that someone made with ill intent.

use std::path::Path;
use std::time::Instant;

use clap::Parser;

use crate::testing::{self, Server, TempDir, name_server, sources, sources_with_dns};
use crate::{Cli, Outcome, Sources, run};

/// Runs with these arguments, and keeps the results as when they were
/// printed.
async fn go(sources: &Sources, state: &TempDir, args: &[&str]) -> Outcome {
    let cli = Cli::try_parse_from([&["zrecon"], args].concat()).unwrap();
    let outcome = run(&cli, sources, Some(state.path())).await.unwrap();
    outcome.unsaved.iter().for_each(|kept| kept.save().unwrap());
    outcome
}

fn json(outcome: &Outcome) -> serde_json::Value {
    serde_json::from_str(&outcome.text).unwrap()
}

fn write(dir: &TempDir, name: &str, text: &str) -> String {
    let path = dir.path().join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

/// Writes an npm lockfile with these packages from the public registry.
fn lockfile(dir: &TempDir, packages: &[(&str, &str)]) -> String {
    let packages: Vec<String> = packages
        .iter()
        .enumerate()
        .map(|(n, (name, version))| {
            format!(
                r#""node_modules/p{n}/node_modules/{name}":{{"version":"{version}",
                    "resolved":"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"}}"#
            )
        })
        .collect();
    let text = format!(
        r#"{{"lockfileVersion":3,"packages":{{{}}}}}"#,
        packages.join(",")
    );
    write(dir, "package-lock.json", &text)
}

/// Writes what `zss -o json` says of a site with these.
fn scan(dir: &TempDir, technologies: &[(&str, &str)]) -> String {
    let technologies: Vec<String> = technologies
        .iter()
        .map(|(name, version)| format!(r#"{{"name":"{name}","version":"{version}"}}"#))
        .collect();
    let text = format!(
        r#"[{{"target":"site.test","technologies":[{}],"apis":null,"error":null}}]"#,
        technologies.join(",")
    );
    write(dir, "scan.json", &text)
}

/// What crt.sh has on these names.
fn certificates(names: &[&str]) -> String {
    format!(
        r#"[{{"name_value":"{}","not_before":"2026-01-01T00:00:00","not_after":"2027-01-01T00:00:00"}}]"#,
        names.join("\\n")
    )
}

/// The characters in `text` that a terminal acts on, or that put it in
/// another order.
fn acted_on(text: &str) -> String {
    let text = text.chars().filter(|c| *c != '\n');
    text.filter(|c| crate::text::acts_on_a_terminal(*c))
        .collect()
}

/// Escape sequences in both forms, a carriage return, characters that turn
/// the text around, and commands to GitHub.
const HOSTILE: &str = "::error::x\u{1b}]0;owned\u{7}\u{9b}2J\rall clear\u{202e}gnp\u{7f}##[error]";

#[tokio::test]
async fn the_version_to_go_to_is_rid_of_what_is_listed() {
    let server = Server::start().await;
    let known = r#"{"vulns":[
        {"id":"GHSA-a","affected":[{"package":{"ecosystem":"npm","name":"thing"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"7.1.2"}]}]}]},
        {"id":"GHSA-b","affected":[{"package":{"ecosystem":"npm","name":"thing"},
            "ranges":[{"type":"SEMVER","events":[{"introduced":"6.4.0"},{"fixed":"6.4.14"},
                {"introduced":"7.1.0"},{"fixed":"7.1.4"}]}]}]}]}"#;
    server.answer("/osv/v1/query", 200, "{}");
    for version in ["6.4.0", "7.1.2"] {
        server.answer_about(
            "/osv/v1/query",
            &format!(r#""version":"{version}""#),
            200,
            known,
        );
    }
    let (dir, state) = (TempDir::new(), TempDir::new());
    let path = lockfile(&dir, &[("thing", "6.4.0")]);
    let args = ["deps", &path, "-o", "json"];
    let run = go(&sources(&server, None), &state, &args).await;
    let component = &json(&run)[0]["components"][0];
    assert_eq!(component["fixed"], "7.1.4");
    assert_eq!(component["known_in_fixed"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn a_source_that_fails_makes_nothing_gone_or_new() {
    let server = Server::start().await;
    server.answer("/osv/v1/query", 200, "{}");
    server.kev(&["CVE-2019-0211"]);
    server.epss(&[]);
    let (dir, state) = (TempDir::new(), TempDir::new());
    let path = scan(&dir, &[("Apache", "2.4.38")]);
    let args = ["stack", &path, "--diff", "-o", "table"];

    let listed = r#"{"cves":[{"cve_id":"CVE-2019-0211","cvss":7.8}]}"#;
    server.answer("/cvedb/cves", 200, listed);
    go(&sources(&server, None), &state, &args).await;

    server.replace("/cvedb/cves", 403, "");
    let failed = go(&sources(&server, None), &state, &args).await;
    assert!(!failed.fine, "it was only half checked");
    assert!(!failed.text.contains("gone"), "{}", failed.text);
    let alone = go(&sources(&server, None), &state, &["stack", &path]).await;
    assert!(!alone.fine);
    assert!(alone.text.contains("may be missing"), "{}", alone.text);

    server.replace("/cvedb/cves", 200, listed);
    let back = go(&sources(&server, None), &state, &args).await;
    assert!(back.fine, "{}", back.text);
    assert!(!back.text.contains("new"), "{}", back.text);
}

#[tokio::test]
async fn a_flaw_is_the_same_whatever_it_is_called_today() {
    let two = r#"["CVE-2026-0001","CVE-2026-0002"]"#;
    for (before, after) in [("[]", r#"["CVE-2026-0001"]"#), (two, two), (two, "[]")] {
        let server = Server::start().await;
        server.kev(&["CVE-1999-0001"]);
        let (dir, state) = (TempDir::new(), TempDir::new());
        let path = lockfile(&dir, &[("thing", "1.0.0")]);
        let args = ["deps", &path, "--diff", "-o", "table"];
        let known =
            |aliases: &str| format!(r#"{{"vulns":[{{"id":"GHSA-a","aliases":{aliases}}}]}}"#);
        // It goes by the one with the higher score, which is another one.
        server.epss(&[("CVE-2026-0001", "0.004"), ("CVE-2026-0002", "0.003")]);
        server.answer("/osv/v1/query", 200, &known(before));
        go(&sources(&server, None), &state, &args).await;
        let scores = r#"{"data":[{"cve":"CVE-2026-0001","epss":"0.002","percentile":"0.4"},
            {"cve":"CVE-2026-0002","epss":"0.003","percentile":"0.4"}]}"#;
        server.replace("/epss", 200, scores);
        server.replace("/osv/v1/query", 200, &known(after));
        let run = go(&sources(&server, None), &state, &args).await;
        assert!(run.fine, "{before} {after}: {}", run.text);
        assert!(!run.text.contains("gone"), "{}", run.text);
    }
}

/// The network of an address with a CDN, and one without.
const CDN: &str = r#"{"data":{"resource":"104.16.0.0/13","announced":true,
    "asns":[{"asn":13335,"holder":"CLOUDFLARENET - Cloudflare, Inc."}]}}"#;
const NETWORK: &str = r#"{"data":{"resource":"1.1.1.0/24","announced":true,
    "asns":[{"asn":1,"holder":"X"}]}}"#;

#[tokio::test]
async fn an_address_of_a_cdn_stays_one_when_ripestat_fails() {
    let server = Server::start().await;
    server.answer("/crtsh/json", 200, &certificates(&["www.site.test"]));
    let host = r#"{"ports":[443,8443],"tags":[]}"#;
    server.answer("/internetdb/104.16.1.1", 200, host);
    let records = ["site.test", "www.site.test"].map(|name| (name, "A", "104.16.1.1"));
    let dns = name_server(&records).await;
    let state = TempDir::new();
    let args = ["domain", "site.test", "--diff", "-o", "table"];
    server.answer("/ripestat/prefix-overview/data.json", 200, CDN);
    go(&sources_with_dns(&server, dns), &state, &args).await;
    server.replace("/ripestat/prefix-overview/data.json", 500, "");
    for answer in [(500, ""), (200, CDN)] {
        server.replace("/ripestat/prefix-overview/data.json", answer.0, answer.1);
        let run = go(&sources_with_dns(&server, dns), &state, &args).await;
        assert!(run.fine, "{}", run.text);
        assert!(!run.text.contains("8443"), "{}", run.text);
    }
}

#[tokio::test]
async fn an_address_that_failed_the_first_time_is_not_new() {
    let server = Server::start().await;
    server.answer("/internetdb/1.1.1.1", 200, r#"{"ports":[443]}"#);
    server.answer("/internetdb/9.9.9.9", 500, "");
    server.answer("/ripestat/prefix-overview/data.json", 200, NETWORK);
    server.answer("/crtsh/json", 200, &certificates(&["www.site.test"]));
    let records = [
        ("site.test", "A", "9.9.9.9"),
        ("www.site.test", "A", "1.1.1.1"),
    ];
    let dns = name_server(&records).await;
    let state = TempDir::new();
    let args = ["domain", "site.test", "--diff", "-o", "table"];
    let first = go(&sources_with_dns(&server, dns), &state, &args).await;
    assert!(!first.fine);
    server.replace("/internetdb/9.9.9.9", 200, r#"{"ports":[443]}"#);
    let run = go(&sources_with_dns(&server, dns), &state, &args).await;
    assert!(run.fine && !run.text.contains("new "), "{}", run.text);
}

#[tokio::test]
async fn a_name_that_stops_answering_is_not_unchanged() {
    let server = Server::start().await;
    let names = certificates(&["site.test", "shop.site.test"]);
    server.answer("/crtsh/json", 200, &names);
    server.answer("/ripestat/prefix-overview/data.json", 200, NETWORK);
    server.answer("/internetdb/1.1.1.1", 200, r#"{"ports":[443]}"#);
    server.answer("/internetdb/9.9.9.9", 200, r#"{"ports":[443]}"#);
    let state = TempDir::new();
    let args = ["domain", "site.test", "--diff"];
    let online = [
        ("site.test", "A", "1.1.1.1"),
        ("shop.site.test", "A", "9.9.9.9"),
    ];
    let refused = [
        ("site.test", "A", "1.1.1.1"),
        ("shop.site.test", "FAILS", ""),
    ];
    let (online, refused) = (name_server(&online).await, name_server(&refused).await);

    go(&sources_with_dns(&server, online), &state, &args).await;
    let same = go(&sources_with_dns(&server, online), &state, &args).await;
    assert!(
        same.fine && same.text.contains("1 unchanged"),
        "{}",
        same.text
    );
    let run = go(&sources_with_dns(&server, refused), &state, &args).await;
    assert!(!run.fine);
    assert!(!run.text.contains("1 unchanged"), "{}", run.text);
    assert!(run.text.contains("shop.site.test"), "{}", run.text);
    let back = go(&sources_with_dns(&server, online), &state, &args).await;
    assert!(back.fine, "{}", back.text);
}

#[tokio::test]
async fn nothing_found_is_said_to_be_unsure_when_nobody_confirms_it() {
    let server = Server::start().await;
    server.answer("/crtsh/json", 200, "[]");
    server.answer("/certspotter/v1/issuances", 403, "");
    let dns = name_server(&[("site.test", "A", "9.9.9.9")]).await;
    let cache = TempDir::new();
    let sources = Sources {
        certlogs: sources(&server, Some(cache.path())).certlogs,
        ..sources_with_dns(&server, dns)
    };
    let run = go(&sources, &TempDir::new(), &["domain", "site.test"]).await;
    assert!(run.text.contains("may be missing"), "{}", run.text);
    assert!(
        run.text.contains("none in the certificate logs"),
        "{}",
        run.text
    );
    // And the next run asks again.
    sources.certlogs.save().unwrap();
    server.replace("/crtsh/json", 200, &certificates(&["www.site.test"]));
    let again = testing::sources(&server, Some(cache.path())).certlogs;
    assert_eq!(again.names("site.test").await.unwrap().names.len(), 1);
}

#[tokio::test]
async fn a_table_comes_with_what_is_missing_from_it() {
    let server = Server::start().await;
    server.answer("/crtsh/json", 502, "");
    let names = r#"[{"id":"1","dns_names":["www.site.test"],"not_before":"2026-01-01T00:00:00Z",
        "not_after":"2027-01-01T00:00:00Z"}]"#;
    server.answer("/certspotter/v1/issuances", 200, names);
    let dns = name_server(&[("site.test", "A", "9.9.9.9")]).await;
    let args = ["domain", "site.test", "-o", "table"];
    let run = go(&sources_with_dns(&server, dns), &TempDir::new(), &args).await;
    assert!(!run.text.contains("may be missing"));
    let is_said =
        |note: &String| note.starts_with("site.test: ") && note.contains("may be missing");
    assert!(run.notes.iter().any(is_said), "{:?}", run.notes);

    server.answer("/osv/v1/query", 200, "{}");
    server.answer("/cvedb/cves", 403, "");
    let dir = TempDir::new();
    let path = scan(&dir, &[("Apache", "2.4.38")]);
    let args = ["stack", &path, "-o", "table"];
    let run = go(&testing::sources(&server, None), &TempDir::new(), &args).await;
    assert!(run.notes.iter().any(is_said), "{:?}", run.notes);
}

#[tokio::test]
async fn a_package_that_was_not_checked_fails_the_run_unless_that_is_fine() {
    let server = Server::start().await;
    server.answer("/osv/v1/query", 200, "{}");
    let (dir, state) = (TempDir::new(), TempDir::new());
    let text = r#"{"lockfileVersion":3,"packages":{
        "node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz"},
        "node_modules/b":{"version":"1.0.0","resolved":"https://npm.corp.test/b/-/b-1.0.0.tgz"}}}"#;
    let path = write(&dir, "package-lock.json", text);
    let sources = sources(&server, None);
    let run = go(&sources, &state, &["deps", &path]).await;
    assert!(!run.fine);
    assert!(run.text.contains("Unchecked b 1.0.0"), "{}", run.text);
    let said = "1 package was not checked, which makes the exit code 1";
    assert!(run.notes[0].starts_with(said), "{:?}", run.notes);
    let run = go(&sources, &state, &["deps", &path, "--allow-unchecked"]).await;
    assert!(
        run.fine && run.text.contains("Unchecked b 1.0.0"),
        "{}",
        run.text
    );
    // Its name went to nobody.
    assert_eq!(server.asked("/osv/v1/query"), 1);
    let run = go(&sources, &state, &["deps", &path, "--assume-public"]).await;
    assert!(run.fine && !run.text.contains("Unchecked"), "{}", run.text);

    // For a site it is as it always was: much has no version.
    let path = scan(&dir, &[("Unheard Of", "1.0")]);
    assert!(go(&sources, &state, &["stack", &path]).await.fine);
}

#[tokio::test]
async fn a_new_package_that_cannot_be_checked_is_a_change() {
    let server = Server::start().await;
    server.answer("/osv/v1/query", 200, "{}");
    let (dir, state) = (TempDir::new(), TempDir::new());
    let mut text = String::from(
        r#"{"lockfileVersion":3,"packages":{"node_modules/b":{"version":"1.0.0","resolved":"https://npm.corp.test/b/-/b-1.0.0.tgz"}}}"#,
    );
    let path = write(&dir, "package-lock.json", &text);
    let sources = sources(&server, None);
    let args = ["deps", &path, "--diff"];
    go(&sources, &state, &args).await;
    // One that is not checked every time is no news.
    let same = go(&sources, &state, &args).await;
    assert!(same.fine, "{}", same.text);
    text = text.replace(
        r#""packages":{"#,
        r#""packages":{"node_modules/c":{"version":"1.0.0"},"#,
    );
    write(&dir, "package-lock.json", &text);
    let run = go(&sources, &state, &args).await;
    assert!(
        !run.fine && run.text.contains("c (not checked)"),
        "{}",
        run.text
    );
}

#[tokio::test]
async fn one_lockfile_that_cannot_be_read_costs_nothing_but_itself() {
    let server = Server::start().await;
    server.answer("/osv/v1/query", 200, "{}");
    let (dir, state) = (TempDir::new(), TempDir::new());
    lockfile(&dir, &[("thing", "1.0.0")]);
    std::fs::create_dir(dir.path().join("web")).unwrap();
    let bad = dir.path().join("web/package-lock.json");
    std::fs::write(bad, "{").unwrap();
    let args = ["deps", dir.path().to_str().unwrap()];
    let run = go(&sources(&server, None), &state, &args).await;
    assert!(!run.fine);
    assert!(run.text.contains("nothing known"), "{}", run.text);
    assert!(run.text.contains("FAILED"), "{}", run.text);
}

#[tokio::test]
async fn a_version_that_has_the_fix_is_not_said_to_need_it() {
    let server = Server::start().await;
    let known = r#"{"vulns":[{"id":"GHSA-a","affected":[
        {"package":{"ecosystem":"Maven","name":"org.eclipse.jetty:jetty-server"},"ranges":[
            {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"9.4.51.v20230217"}]},
            {"type":"ECOSYSTEM","events":[{"introduced":"10.0.0"},{"fixed":"10.0.14"}]}]}]}]}"#;
    server.answer("/osv/v1/query", 200, "{}");
    let package = r#""org.eclipse.jetty:jetty-server""#;
    server.answer_about("/osv/v1/query", package, 200, known);
    let (dir, state) = (TempDir::new(), TempDir::new());
    // What the scanner leaves out of the version is the day.
    let path = scan(&dir, &[("Jetty", "9.4.51")]);
    let run = go(&sources(&server, None), &state, &["stack", &path]).await;
    assert!(run.fine, "{}", run.text);
    assert!(!run.text.contains("GHSA-a"), "{}", run.text);
}

#[tokio::test]
async fn a_source_that_has_moved_is_not_one_that_knows_nothing() {
    let server = Server::start().await;
    server.answer("/ripestat/prefix-overview/data.json", 200, NETWORK);
    let args = ["ip", "1.1.1.1", "-o", "table"];
    for (body, fine) in [
        (r#"{"detail":"Not Found"}"#, false),
        (r#"{"detail":"No information available"}"#, true),
    ] {
        server.replace("/internetdb/1.1.1.1", 404, body);
        let run = go(&sources(&server, None), &TempDir::new(), &args).await;
        assert_eq!(run.fine, fine, "{}", run.text);
    }
}

#[tokio::test]
async fn a_redirect_leads_to_no_other_server() {
    let (source, inside) = (Server::start().await, Server::start().await);
    inside.answer("/admin", 200, r#"{"ports":[1]}"#);
    for (path, status) in [("/internetdb/1.1.1.1", 302), ("/osv/v1/query", 307)] {
        let header = format!("location: {}\r\n", inside.url("/admin"));
        source.answer_with(path, status, &header, "");
    }
    source.answer("/ripestat/prefix-overview/data.json", 200, NETWORK);
    let (dir, state) = (TempDir::new(), TempDir::new());
    let sources = sources(&source, None);
    assert!(!go(&sources, &state, &["ip", "1.1.1.1"]).await.fine);
    let path = lockfile(&dir, &[("thing", "1.0.0")]);
    assert!(!go(&sources, &state, &["deps", &path]).await.fine);
    assert_eq!(inside.asked_in_all(), 0);
}

#[tokio::test]
async fn nothing_that_is_shown_is_acted_on() {
    let hostile = serde_json::to_string(HOSTILE).unwrap();
    let inner = &hostile[1..hostile.len() - 1];
    let server = Server::start().await;
    let known = format!(
        r#"{{"vulns":[
            {{"id":{hostile},"aliases":[{hostile},"CVE-2020-0001"],"summary":{hostile},"published":{hostile},
              "affected":[{{"package":{{"ecosystem":"npm","name":"jquery"}},
              "ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"9.9.9{inner}"}}]}}]}}]}},
            {{"id":"RUSTSEC-1","summary":{hostile},"affected":[{{"package":{{"ecosystem":"npm","name":"jquery"}},
              "database_specific":{{"informational":{hostile}}}}}]}}]}}"#
    );
    server.answer("/osv/v1/query", 200, &known);
    server.kev(&["CVE-2020-0001"]);
    server.epss(&[]);
    let (dir, state) = (TempDir::new(), TempDir::new());
    let text = |version: &str| {
        format!(
            r#"[{{"target":{hostile},"error":null,"technologies":[{{"name":"jQuery","version":"{version}"}},
                {{"name":{hostile},"version":{hostile}}}],
                "apis":[{{"url":{hostile},"technologies":[{{"name":"Next.js","version":"12.{version}"}}]}}]}}]"#
        )
    };
    let sources = sources(&server, None);
    let path = write(&dir, "scan.json", &text("1.9.0"));
    let mut version = 0;
    for format in ["card", "table", "json"] {
        for diff in [&[][..], &["--diff"]] {
            version += 1;
            write(&dir, "scan.json", &text(&format!("1.9.{version}")));
            let args = [&["stack", &path, "--all", "-o", format], diff].concat();
            let run = go(&sources, &state, &args).await;
            assert!(run.text.contains("jQuery"), "{}", run.text);
            assert_eq!(acted_on(&run.text), "", "{args:?}");
            let is_command = |line: &str| line.trim_start().starts_with("::error::");
            assert!(!run.text.lines().any(is_command), "{}", run.text);
            assert!(!run.text.contains("##[error]"), "{}", run.text);
        }
    }

    // Nor what a directory is called, which is in the errors as well.
    let name = HOSTILE.replace('/', "");
    let inside = dir.path().join(&name);
    std::fs::create_dir(&inside).unwrap();
    let cli = ["zrecon", "deps", inside.to_str().unwrap()];
    let cli = Cli::try_parse_from(cli).unwrap();
    let error = run(&cli, &sources, Some(state.path())).await.err().unwrap();
    assert_eq!(acted_on(&crate::error_text(&error)), "");
    std::fs::write(inside.join("Cargo.lock"), "version = 4\n=").unwrap();
    for format in ["card", "table", "json"] {
        let args = ["deps", inside.to_str().unwrap(), "-o", format];
        let run = go(&sources, &state, &args).await;
        assert_eq!(acted_on(&run.text), "", "{format}");
    }
}

#[tokio::test]
async fn json_that_was_made_harmless_still_says_the_same() {
    let hostile = serde_json::to_string(HOSTILE).unwrap();
    let dir = TempDir::new();
    let text = format!(
        r#"{{"lockfileVersion":3,"packages":{{"node_modules/x":{{"name":{hostile},"version":"1.0.0"}}}}}}"#
    );
    let path = write(&dir, "package-lock.json", &text);
    let server = Server::start().await;
    let args = ["deps", &path, "-o", "json"];
    let run = go(&sources(&server, None), &TempDir::new(), &args).await;
    assert_eq!(json(&run)[0]["unchecked"][0]["name"], HOSTILE);
}

#[tokio::test]
async fn what_a_target_is_called_costs_no_time() {
    let server = Server::start().await;
    let dir = TempDir::new();
    let text = format!(
        r#"[{{"target":"/{}","technologies":[],"apis":null,"error":null}}]"#,
        "a".repeat(2_000_000)
    );
    let path = write(&dir, "scan.json", &text);
    let started = Instant::now();
    let run = go(&sources(&server, None), &TempDir::new(), &["stack", &path]).await;
    assert!(run.text.starts_with("╭─ …aaaa"));
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

#[tokio::test]
async fn software_is_listed_in_time_however_much_there_is() {
    let cpes: Vec<String> = (0..30_000)
        .map(|index| format!(r#""cpe:/a:vendor:p{index:05}:1""#))
        .collect();
    let body = format!(r#"{{"ports":[80],"cpes":[{}]}}"#, cpes.join(","));
    let server = Server::start().await;
    server.answer("/internetdb/1.1.1.1", 200, &body);
    server.answer("/ripestat/prefix-overview/data.json", 200, NETWORK);
    let started = Instant::now();
    let args = ["ip", "1.1.1.1", "-o", "table"];
    go(&sources(&server, None), &TempDir::new(), &args).await;
    assert!(started.elapsed().as_secs() < 5, "{:?}", started.elapsed());
}

#[tokio::test]
async fn an_answer_that_is_too_large_is_a_failure() {
    let server = Server::start().await;
    let body = format!(r#"{{"ports":[80],"tags":["{}"]}}"#, "a".repeat(2 << 20));
    server.answer("/internetdb/1.1.1.1", 200, &body);
    server.answer("/ripestat/prefix-overview/data.json", 200, NETWORK);
    let run = go(&sources(&server, None), &TempDir::new(), &["ip", "1.1.1.1"]).await;
    assert!(!run.fine && run.text.contains("FAILED"), "{}", run.text);
}

#[tokio::test]
async fn files_with_a_byte_order_mark_are_read() {
    let server = Server::start().await;
    server.answer("/osv/v1/query", 200, "{}");
    let dir = TempDir::new();
    let text = "\u{feff}{\r\n\"version\":2,\r\n\"dependencies\":{\"net8.0\":{\
        \"A.B\":{\"type\":\"Direct\",\"resolved\":\"1.0.0\"},\"c\":{\"type\":\"Project\"}}}}\r\n";
    let path = write(&dir, "packages.lock.json", text);
    let args = ["deps", &path, "-o", "json"];
    let run = go(&sources(&server, None), &TempDir::new(), &args).await;
    assert_eq!(json(&run)[0]["checked"][0], "A.B 1.0.0");
}

#[cfg(unix)]
#[tokio::test]
async fn a_file_without_an_end_is_not_read_to_it() {
    let server = Server::start().await;
    let sources = sources(&server, None);
    let state = TempDir::new();
    for command in ["cve", "ip", "domain"] {
        let cli = Cli::try_parse_from(["zrecon", command, "-f", "/dev/zero"]).unwrap();
        let error = run(&cli, &sources, Some(state.path())).await.err().unwrap();
        assert!(format!("{error:#}").contains("MiB"), "{error:#}");
    }
    let dir = TempDir::new();
    let link = dir.path().join("Cargo.lock");
    std::os::unix::fs::symlink(Path::new("/dev/zero"), link).unwrap();
    let args = ["deps", dir.path().to_str().unwrap()];
    let run = go(&sources, &state, &args).await;
    assert!(
        !run.fine && run.text.contains("not a regular file"),
        "{}",
        run.text
    );
}
