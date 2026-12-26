//! Reading what `zss` found a site to be built with, and what each of those
//! is called where vulnerabilities are listed.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;

use crate::components::{Old, Request, Unchecked, Wanted, Why};
use crate::sources::osv::Package;
use crate::text::truncate;
use crate::version;

/// Longest address of an API that is shown, in columns.
const MAX_URL: usize = 2000;

/// A technology that `zss` can tell the version of.
struct Known {
    name: &'static str,
    packages: &'static [(&'static str, &'static str)],
    /// How many numbers its versions have. With fewer, it is not known which
    /// version it is, and OSV would take `3` for `3.0.0`.
    numbers: usize,
    /// What it is in CVEDB, and the first version from 2020 or later. All
    /// CVEs of that one are in OSV, and CVEDB leaves questions about versions
    /// that it does not know unanswered.
    old: Option<(Old, &'static str)>,
    is_distributed: bool,
}

/// A package of a registry.
const fn package(name: &'static str, packages: &'static [(&'static str, &'static str)]) -> Known {
    Known {
        name,
        packages,
        numbers: 3,
        old: None,
        is_distributed: false,
    }
}

/// Server software, which OSV has from Bitnami.
const fn server(
    name: &'static str,
    packages: &'static [(&'static str, &'static str)],
    product: &'static str,
    since_2020: &'static str,
) -> Known {
    let old = Old { product, from: 0 };
    Known {
        name,
        packages,
        numbers: 3,
        old: Some((old, since_2020)),
        is_distributed: true,
    }
}

const KNOWN: &[Known] = &[
    server("nginx", &[("Bitnami", "nginx")], "f5:nginx", "1.17.7"),
    server(
        "Apache",
        &[("Bitnami", "apache")],
        "apache:http_server",
        "2.4.42",
    ),
    server(
        "Tomcat",
        &[("Bitnami", "tomcat")],
        "apache:tomcat",
        "9.0.31",
    ),
    server("PHP", &[("Bitnami", "php")], "php:php", "7.4.2"),
    server("Python", &[("Bitnami", "python")], "python:python", "3.8.2"),
    server("Ruby", &[("Bitnami", "ruby")], "ruby-lang:ruby", "2.7.1"),
    Known {
        numbers: 2,
        is_distributed: false,
        old: Some((
            Old {
                product: "wordpress:wordpress",
                // Most of what is older is about plugins.
                from: 2014,
            },
            "5.4",
        )),
        ..package("WordPress", &[("Bitnami", "wordpress")])
    },
    Known {
        is_distributed: true,
        ..package("OpenResty", &[("Bitnami", "openresty")])
    },
    Known {
        is_distributed: true,
        ..package(
            "Jetty",
            &[
                ("Maven", "org.eclipse.jetty:jetty-server"),
                ("Maven", "org.eclipse.jetty:jetty-http"),
                ("Maven", "org.eclipse.jetty.http2:http2-server"),
                ("Maven", "org.eclipse.jetty.http2:http2-common"),
                // What they are called since version 12.
                ("Maven", "org.eclipse.jetty.http2:jetty-http2-server"),
                ("Maven", "org.eclipse.jetty.http2:jetty-http2-common"),
            ],
        )
    },
    package("Kong", &[("Bitnami", "kong")]),
    Known {
        numbers: 2,
        ..package("Gunicorn", &[("PyPI", "gunicorn")])
    },
    Known {
        numbers: 2,
        ..package("Tornado", &[("PyPI", "tornado")])
    },
    package("aiohttp", &[("PyPI", "aiohttp")]),
    package("Drupal", &[("Packagist", "drupal/core")]),
    package("Ghost", &[("npm", "ghost")]),
    package("React", &[("npm", "react"), ("npm", "react-dom")]),
    package(
        "Angular",
        &[
            ("npm", "@angular/core"),
            ("npm", "@angular/common"),
            ("npm", "@angular/compiler"),
        ],
    ),
    package("AngularJS", &[("npm", "angular")]),
    package("Vue.js", &[("npm", "vue")]),
    package("Svelte", &[("npm", "svelte")]),
    package("Next.js", &[("npm", "next")]),
    package("Nuxt", &[("npm", "nuxt")]),
    package("jQuery", &[("npm", "jquery")]),
    package("htmx", &[("npm", "htmx.org")]),
    package("Alpine.js", &[("npm", "alpinejs")]),
    package("Gatsby", &[("npm", "gatsby")]),
    package("Astro", &[("npm", "astro")]),
    package("Docusaurus", &[("npm", "@docusaurus/core")]),
    package("VitePress", &[("npm", "vitepress")]),
    package("Eleventy", &[("npm", "@11ty/eleventy")]),
    package("Hugo", &[("Go", "github.com/gohugoio/hugo")]),
    package("Jekyll", &[("RubyGems", "jekyll")]),
    Known {
        numbers: 2,
        ..package("MkDocs", &[("PyPI", "mkdocs")])
    },
    package("Zensical", &[("PyPI", "zensical")]),
];

/// What is read of a site that `zss` scanned.
#[derive(Deserialize)]
struct Scan {
    target: String,
    technologies: Vec<Technology>,
    apis: Option<Vec<Api>>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct Technology {
    name: String,
    version: Option<String>,
}

/// Another host that the site's code talks to.
#[derive(Deserialize)]
struct Api {
    url: String,
    #[serde(default)]
    technologies: Vec<Technology>,
}

/// The sites in the JSON that `zss` writes.
pub fn read(json: &str) -> Result<Vec<Request>, String> {
    if json.trim().is_empty() {
        return Err("there is nothing in it".into());
    }
    let scans: Vec<Scan> = serde_json::from_str(json)
        .map_err(|error| format!("it is not what `zss SITE -o json` writes ({error})"))?;
    Ok(scans.into_iter().map(request).collect())
}

fn request(scan: Scan) -> Request {
    // The same software on the site and on its API is looked at once.
    let mut found: BTreeMap<(String, Option<String>), Vec<Arc<str>>> = BTreeMap::new();
    for technology in scan.technologies {
        // What is on the site itself needs no place.
        found.insert((technology.name, technology.version), Vec::new());
    }
    for api in scan.apis.unwrap_or_default() {
        // One for all that is there, as there can be thousands.
        let url: Arc<str> = truncate(&api.url, MAX_URL).into();
        for technology in api.technologies {
            let key = (technology.name, technology.version);
            match found.get_mut(&key) {
                Some(places) if places.is_empty() => {}
                Some(places) => places.push(url.clone()),
                None => {
                    found.insert(key, vec![url.clone()]);
                }
            }
        }
    }

    let mut request = Request {
        target: scan.target,
        error: scan
            .error
            .map(|error| format!("zss could not look at the site: {error}")),
        ..Request::default()
    };
    for ((name, version), at) in found {
        match wanted(&name, version.as_deref(), at) {
            Ok(wanted) => request.wanted.push(wanted),
            Err(why) => request.unchecked.push(Unchecked { why, name, version }),
        }
    }
    request.unchecked.sort();
    request
}

fn wanted(name: &str, version: Option<&str>, at: Vec<Arc<str>>) -> Result<Wanted, Why> {
    let version = version.ok_or(Why::NoVersion)?;
    let known = KNOWN
        .iter()
        .find(|known| known.name == name)
        .ok_or(Why::NotCovered)?;
    if version::precision(version) < known.numbers {
        return Err(Why::NotExact);
    }
    // For a server, what comes after the numbers is from whoever built it.
    let looked_up = match known.is_distributed {
        true => version::core(version),
        false => version,
    };
    let old = known.old.filter(|(_, since_2020)| {
        // Older ones only, for which OSV does not have everything.
        version::compare(looked_up, since_2020).is_lt()
    });
    Ok(Wanted {
        name: name.to_string(),
        version: version.to_string(),
        at,
        packages: known
            .packages
            .iter()
            .map(|(ecosystem, name)| Package::new(ecosystem, name, looked_up))
            .collect(),
        old: old.map(|(old, _)| old),
        is_distributed: known.is_distributed,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_technology_is_known_once() {
        let names: HashSet<&str> = KNOWN.iter().map(|known| known.name).collect();
        assert_eq!(names.len(), KNOWN.len());
    }

    #[test]
    fn versions_are_looked_up_where_they_are_listed() {
        let packages = |name: &str, version: &str| {
            let wanted = wanted(name, Some(version), Vec::new()).unwrap();
            let versions: Vec<String> = wanted
                .packages
                .iter()
                .map(|package| format!("{} {}", package.name, package.version))
                .collect();
            (versions.join(", "), wanted.old.map(|old| old.product))
        };
        for (name, version, looked_up, old) in [
            ("PHP", "7.2.10-0ubuntu0.18", "php 7.2.10", Some("php:php")),
            ("PHP", "8.4.1", "php 8.4.1", None),
            ("nginx", "1.17.6", "nginx 1.17.6", Some("f5:nginx")),
            ("nginx", "1.18.0", "nginx 1.18.0", None),
            ("OpenResty", "1.19.9.1", "openresty 1.19.9.1", None),
            (
                "React",
                "19.0.0-rc.1",
                "react 19.0.0-rc.1, react-dom 19.0.0-rc.1",
                None,
            ),
            ("WordPress", "6.4", "wordpress 6.4", None),
            (
                "WordPress",
                "4.7",
                "wordpress 4.7",
                Some("wordpress:wordpress"),
            ),
        ] {
            assert_eq!(packages(name, version), (looked_up.to_string(), old));
        }
    }

    #[test]
    fn what_cannot_be_looked_up_is_said() {
        for (name, version, why) in [
            ("PHP", None, Why::NoVersion),
            ("jQuery", Some("3"), Why::NotExact),
            ("jQuery", Some("1.9"), Why::NotExact),
            ("IIS", Some("10.0"), Why::NotCovered),
            ("ASP.NET", Some("4.0.30319"), Why::NotCovered),
        ] {
            assert_eq!(wanted(name, version, Vec::new()), Err(why), "{name}");
        }
    }

    #[test]
    fn a_scan_is_read_with_its_apis() {
        let scan = r#"[{"target":"site.test","status":200,
            "technologies":[{"name":"nginx","version":"1.18.0","confidence":99},{"name":"React","version":null}],
            "apis":[{"url":"https://api.site.test/","technologies":[
                {"name":"nginx","version":"1.18.0"},{"name":"PHP","version":"8.1.0"}]}],"error":null},
            {"target":"down.test","technologies":[],"apis":null,"error":"timed out"}]"#;
        let requests = read(scan).unwrap();
        let found: Vec<(&str, &[Arc<str>])> = requests[0]
            .wanted
            .iter()
            .map(|wanted| (wanted.name.as_str(), &wanted.at[..]))
            .collect();
        let api = [Arc::from("https://api.site.test/")];
        assert_eq!(found, [("PHP", &api[..]), ("nginx", &[])]);
        assert_eq!(requests[0].unchecked[0].name, "React");
        assert!(requests[1].error.as_ref().unwrap().ends_with("timed out"));
    }

    #[test]
    fn anything_else_is_refused() {
        for (json, reason) in [
            (" ", "nothing in it"),
            ("[", "zss SITE -o json"),
            (r#"[{"target":"1.1.1.1","ports":[]}]"#, "technologies"),
        ] {
            assert!(read(json).unwrap_err().contains(reason), "{json}");
        }
        assert!(read("[]").unwrap().is_empty());
    }
}
