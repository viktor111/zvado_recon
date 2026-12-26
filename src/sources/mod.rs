//! The public sources that are asked, one module for each.

pub mod certlogs;
pub mod cvedb;
pub mod epss;
pub mod internetdb;
pub mod kev;
pub mod osv;
pub mod ripestat;

use std::collections::HashMap;

use crate::cve::CveId;

/// Where the sources are. Tests put a server of their own in their place.
#[derive(Debug, Clone)]
pub struct Endpoints {
    pub internetdb: String,
    pub cvedb: String,
    pub epss: String,
    /// Copies of the KEV catalog, in the order they are tried.
    pub kev: Vec<String>,
    pub ripestat: String,
    pub crtsh: String,
    pub certspotter: String,
    pub osv: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Endpoints {
            internetdb: "https://internetdb.shodan.io".into(),
            cvedb: "https://cvedb.shodan.io".into(),
            epss: "https://api.first.org/data/v1/epss".into(),
            // CISA's own site turns many cloud and CI machines away. The
            // first address is the copy that CISA keeps on GitHub.
            kev: vec![
                "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json".into(),
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json".into(),
            ],
            ripestat: "https://stat.ripe.net/data".into(),
            crtsh: "https://crt.sh".into(),
            certspotter: "https://api.certspotter.com".into(),
            osv: "https://api.osv.dev".into(),
        }
    }
}

/// What a source said of the CVEs it was asked about.
pub struct Answers<T> {
    /// The CVEs that the source knows.
    pub found: HashMap<CveId, T>,
    /// How many CVEs it gave no answer about, as opposed to not knowing them.
    pub unanswered: usize,
    /// The first reason for that.
    pub error: Option<String>,
}

impl<T> Default for Answers<T> {
    fn default() -> Self {
        Answers {
            found: HashMap::new(),
            unanswered: 0,
            error: None,
        }
    }
}
