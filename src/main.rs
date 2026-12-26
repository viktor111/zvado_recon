//! Looks up what public sources know of IP addresses, domains and CVEs, and
//! ranks the vulnerabilities by what to deal with first.

mod cache;
mod cve;
mod dns;
mod domain;
mod host;
mod http;
mod output;
mod sources;
mod target;
#[cfg(test)]
mod testing;
mod text;
mod vuln;

use std::collections::HashSet;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::cve::CveId;
use crate::dns::Dns;
use crate::host::Request;
use crate::http::{Api, Settings};
use crate::output::Style;
use crate::sources::Endpoints;
use crate::sources::certlogs::CertLogs;
use crate::sources::cvedb::CveDb;
use crate::sources::epss::Epss;
use crate::sources::internetdb::InternetDb;
use crate::sources::kev::Kev;
use crate::sources::ripestat::RipeStat;
use crate::target::Target;
use crate::vuln::{Intel, Vuln};

/// Card width when the terminal's cannot be determined.
const DEFAULT_WIDTH: usize = 80;

/// Longest piece of a rejected target quoted in an error message.
const MAX_QUOTED_TARGET: usize = 80;

/// Longest that crt.sh is waited for at least. It is slow, and asked once
/// for each domain.
const CRTSH_TIMEOUT: Duration = Duration::from_secs(45);

/// Look up what public sources know of an IP address, a domain or a CVE, and
/// rank the vulnerabilities by what to fix first.
///
/// Nothing is sent to the addresses themselves. The sources are asked about
/// them: Shodan InternetDB and CVEDB, EPSS, the CISA KEV catalog, RIPEstat and
/// the certificate logs.
///
/// Exits with 0 when no CVE is known to be exploited, 1 when one is or when
/// that could not be found out, and 2 on a usage error.
#[derive(Parser)]
#[command(name = "zrecon", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    #[command(flatten)]
    common: Common,
}

#[derive(Subcommand)]
enum Command {
    /// Rank CVEs: is it exploited, how likely is that, how severe is it
    Cve {
        /// CVEs to look up, such as CVE-2021-44228
        #[arg(value_name = "CVE", required_unless_present = "file")]
        ids: Vec<CveId>,

        /// Look up every CVE named in a file, whatever else is in it ('-' for stdin)
        #[arg(short, long, value_name = "PATH")]
        file: Option<PathBuf>,
    },
    /// Show what is known of an IP address: ports, software, network and CVEs
    Ip {
        /// Addresses to look up, or host names or URLs that lead to them
        #[arg(value_name = "TARGET", required_unless_present = "file")]
        targets: Vec<String>,

        /// Read more targets from a file, one per line ('-' for stdin; '#' starts a comment)
        #[arg(short, long, value_name = "PATH")]
        file: Option<PathBuf>,

        /// Look up all addresses of a name, and not only the first
        #[arg(long)]
        all_addresses: bool,
    },
    /// Find the names under a domain in certificate logs, and look up where they lead
    Domain {
        /// Domains to look up, such as example.com
        #[arg(value_name = "DOMAIN", required_unless_present = "file")]
        domains: Vec<String>,

        /// Read more domains from a file, one per line ('-' for stdin; '#' starts a comment)
        #[arg(short, long, value_name = "PATH")]
        file: Option<PathBuf>,

        /// Most names to check for each domain, those with the newest certificates first
        #[arg(long, default_value_t = 500, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=10_000))]
        limit: u32,
    },
}

#[derive(Args)]
struct Common {
    /// Show everything on the cards, and not only the most urgent
    #[arg(short, long, global = true)]
    all: bool,

    /// Output format
    #[arg(short, long, global = true, value_enum, default_value_t = Format::Card)]
    output: Format,

    /// Seconds allowed for each request (at least 45 for crt.sh, which is slow)
    #[arg(short, long, global = true, default_value_t = 10, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,

    /// Extra attempts for a request that fails
    #[arg(short, long, global = true, default_value_t = 1, value_name = "N", value_parser = clap::value_parser!(u32).range(..=10))]
    retries: u32,

    /// Ask the sources anew, and keep nothing of what they say
    #[arg(long, global = true)]
    no_cache: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    /// Each address or CVE drawn as a card
    Card,
    /// One row per address or CVE
    Table,
    /// Machine-readable array
    Json,
}

/// Everything that can be asked.
struct Sources {
    dns: Dns,
    certlogs: CertLogs,
    internetdb: InternetDb,
    ripestat: RipeStat,
    intel: Intel,
}

impl Sources {
    fn new(
        endpoints: &Endpoints,
        settings: Settings,
        cache_dir: Option<&Path>,
    ) -> reqwest::Result<Sources> {
        let client = http::client()?;
        let api = |name, at_once| Api::new(name, client.clone(), settings, at_once);
        let patient = Settings {
            timeout: settings.timeout.max(CRTSH_TIMEOUT),
            ..settings
        };
        let crtsh = Api::new("crt.sh", client.clone(), patient, 1);
        Ok(Sources {
            dns: Dns::system(),
            certlogs: CertLogs::new(
                (crtsh, &endpoints.crtsh),
                (api("Cert Spotter", 1), &endpoints.certspotter),
                cache_dir,
            ),
            internetdb: InternetDb::new(api("InternetDB", 8), &endpoints.internetdb, cache_dir),
            ripestat: RipeStat::new(api("RIPEstat", 4), &endpoints.ripestat, cache_dir),
            intel: Intel {
                kev: Kev::new(api("KEV", 1), &endpoints.kev, cache_dir),
                epss: Epss::new(api("EPSS", 2), &endpoints.epss, cache_dir),
                cvedb: CveDb::new(api("CVEDB", 8), &endpoints.cvedb, cache_dir),
            },
        })
    }

    /// Writes what was learnt to the cache. Returns a note if that failed.
    fn save(&self) -> Option<String> {
        let saved = [
            self.certlogs.save(),
            self.internetdb.save(),
            self.ripestat.save(),
            self.intel.kev.save(),
            self.intel.epss.save(),
            self.intel.cvedb.save(),
        ];
        let error = saved.into_iter().find_map(Result::err)?;
        Some(format!(
            "The cache could not be written to {error} (--no-cache does without)"
        ))
    }
}

/// A line that says what is being waited for, for as long as this is kept.
/// Shown only to someone who sits at a terminal.
struct StatusLine {
    shown: bool,
}

impl StatusLine {
    fn show(text: &str) -> StatusLine {
        let shown = io::stderr().is_terminal();
        if shown {
            eprint!("{}", text::clean(text));
        }
        StatusLine { shown }
    }
}

impl Drop for StatusLine {
    fn drop(&mut self) {
        if self.shown {
            eprint!("\r\x1b[K");
        }
    }
}

/// What a run comes to.
struct Outcome {
    /// Goes to stdout.
    text: String,
    /// Go to stderr.
    notes: Vec<String>,
    /// Whether nothing is known to be exploited, and nothing in doubt.
    fine: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: cannot start: {error}");
            return ExitCode::from(2);
        }
    };
    let cache_dir = match cli.common.no_cache {
        true => None,
        false => cache::default_dir(),
    };
    let outcome = runtime
        .block_on(run(&cli, &Endpoints::default(), cache_dir.as_deref()))
        .and_then(print);
    // A DNS lookup abandoned at its timeout keeps a thread busy until the
    // system resolver gives up. The results are out; do not wait for it.
    runtime.shutdown_background();

    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

/// Prints the results, and then the notes, which would be out of sight above
/// a long run of cards. Returns whether all is fine.
fn print(outcome: Outcome) -> Result<bool> {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(outcome.text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => {}
        // The reader has gone away (e.g. `| head`), which is its business.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
        Err(error) => return Err(error).context("cannot write the results"),
    }
    for note in &outcome.notes {
        eprintln!("note: {}", text::clean(note));
    }
    Ok(outcome.fine)
}

async fn run(cli: &Cli, endpoints: &Endpoints, cache_dir: Option<&Path>) -> Result<Outcome> {
    let settings = Settings {
        timeout: Duration::from_secs(cli.common.timeout),
        retries: cli.common.retries,
    };
    let sources =
        Sources::new(endpoints, settings, cache_dir).context("cannot set up HTTP requests")?;
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let style = Style {
        width: terminal_size::terminal_size()
            .map_or(DEFAULT_WIDTH, |(width, _)| usize::from(width.0)),
        color,
        all: cli.common.all,
    };

    let mut outcome = match &cli.command {
        Command::Cve { ids, file } => {
            let (ids, note) = cve_ids(ids, file.as_deref())?;
            let found = sources.intel.look_up(&ids).await;
            Outcome {
                text: match cli.common.output {
                    Format::Card => output::vuln_cards(&found.vulns, style),
                    Format::Table => output::vuln_table(&found.vulns, color),
                    Format::Json => output::json(&found.vulns),
                },
                notes: note.into_iter().chain(found.notes).collect(),
                fine: found.vulns.iter().all(is_harmless),
            }
        }
        Command::Ip {
            targets,
            file,
            all_addresses,
        } => {
            let options = host::Options {
                timeout: settings.timeout,
                all_addresses: *all_addresses,
            };
            let requests = requests(targets, file.as_deref())?;
            let (reports, notes) = host::look_up(&sources, requests, options).await;
            Outcome {
                text: match cli.common.output {
                    Format::Card => output::host_cards(&reports, style),
                    Format::Table => output::host_table(&reports, color),
                    Format::Json => output::json(&reports),
                },
                notes,
                fine: reports.iter().all(host::Report::is_fine),
            }
        }
        Command::Domain {
            domains,
            file,
            limit,
        } => {
            let limit = usize::try_from(*limit).unwrap_or(usize::MAX);
            let mut reports = Vec::new();
            let mut notes = Vec::new();
            // One after the other, so that each finds in the cache what the
            // ones before it had in common with it.
            for domain in self::domains(domains, file.as_deref())? {
                let status = StatusLine::show(&format!("looking up {domain} ..."));
                let (report, more) = domain::look_up(&sources, &domain, limit).await;
                drop(status);
                reports.push(report);
                notes.extend(more);
            }
            Outcome {
                text: match cli.common.output {
                    Format::Card => output::domain_cards(&reports, style),
                    Format::Table => output::domain_table(&reports, color),
                    Format::Json => output::json(&reports),
                },
                notes,
                fine: reports.iter().all(domain::Report::is_fine),
            }
        }
    };
    outcome.notes.extend(sources.save());
    Ok(outcome)
}

fn is_harmless(vuln: &Vuln) -> bool {
    vuln.exploited == Some(false)
}

/// The CVEs asked for, each once, and a note if a file named none. That is no
/// error: it is what the report of a scanner that found nothing looks like.
fn cve_ids(given: &[CveId], file: Option<&Path>) -> Result<(Vec<CveId>, Option<String>)> {
    let mut ids = given.to_vec();
    let mut note = None;
    if let Some(path) = file {
        let found = CveId::find_all(&read_text(path)?);
        if found.is_empty() {
            note = Some(format!("No CVE is named in {}.", name_of(path)));
        }
        ids.extend(found);
    }
    let mut seen = HashSet::new();
    ids.retain(|id| seen.insert(*id));
    Ok((ids, note))
}

/// What to look up, in the order asked for. An unusable target given on the
/// command line is a usage error. One in a file becomes an error report
/// instead, so that a single bad line cannot cancel a whole run.
fn requests(given: &[String], file: Option<&Path>) -> Result<Vec<Request>> {
    let request = |input: &str| Request {
        input: input.to_string(),
        target: Target::parse(input),
    };
    let mut requests = Vec::new();
    for input in given {
        let request = request(input);
        if let Err(reason) = &request.target {
            let quoted = text::truncate(input, MAX_QUOTED_TARGET);
            bail!("invalid target {quoted:?}: {reason}");
        }
        requests.push(request);
    }
    if let Some(path) = file {
        requests.extend(lines(path)?.iter().map(|line| request(line)));
        if requests.is_empty() {
            bail!("no targets in {}", name_of(path));
        }
    }
    Ok(requests)
}

/// The domains to look up, each once. There are never many, so a bad one is
/// a usage error wherever it is given.
fn domains(given: &[String], file: Option<&Path>) -> Result<Vec<String>> {
    let mut inputs = given.to_vec();
    if let Some(path) = file {
        inputs.extend(lines(path)?);
        if inputs.is_empty() {
            bail!("no domains in {}", name_of(path));
        }
    }
    let mut domains = Vec::new();
    for input in inputs {
        let domain = domain::parse(&input).map_err(|reason| {
            let quoted = text::truncate(&input, MAX_QUOTED_TARGET);
            anyhow::anyhow!("invalid domain {quoted:?}: {reason}")
        })?;
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    Ok(domains)
}

/// The lines of a file that say something. `#` starts a comment.
fn lines(path: &Path) -> Result<Vec<String>> {
    let lines = read_text(path)?
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    Ok(lines)
}

/// The text in a file, or on stdin for `-`.
fn read_text(path: &Path) -> Result<String> {
    let mut content = Vec::new();
    if path == Path::new("-") {
        io::stdin().read_to_end(&mut content)
    } else {
        std::fs::File::open(path).and_then(|mut file| file.read_to_end(&mut content))
    }
    .with_context(|| format!("cannot read {}", name_of(path)))?;
    Ok(decode(&content))
}

/// Reads bytes as text. Windows tools start files with a byte order mark, and
/// PowerShell writes UTF-16, in which no CVE would be found if it were taken
/// for UTF-8.
fn decode(content: &[u8]) -> String {
    let utf16 = |bytes: &[u8], unit: fn([u8; 2]) -> u16| {
        let (pairs, _) = bytes.as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| unit(*pair)).collect();
        String::from_utf16_lossy(&units)
    };
    match content {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(content).into_owned(),
    }
}

fn name_of(path: &Path) -> String {
    match path == Path::new("-") {
        true => "stdin".into(),
        false => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    use super::*;
    use crate::testing::{Server, TempDir, endpoints};

    fn parse(args: &[&str]) -> Result<Cli, ErrorKind> {
        Cli::try_parse_from([&["zrecon"], args].concat()).map_err(|error| error.kind())
    }

    #[test]
    fn command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn options_go_before_or_after_the_command() {
        for args in [
            ["--all", "ip", "1.1.1.1"],
            ["ip", "--all", "1.1.1.1"],
            ["ip", "1.1.1.1", "--all"],
        ] {
            assert!(parse(&args).unwrap().common.all, "{args:?}");
        }
    }

    #[test]
    fn unusable_command_lines_are_refused() {
        for (args, kind) in [
            (&["cve"][..], ErrorKind::MissingRequiredArgument),
            (&["ip"], ErrorKind::MissingRequiredArgument),
            (&["cve", "log4shell"], ErrorKind::ValueValidation),
            (&["ip", "1.1.1.1", "-t", "0"], ErrorKind::ValueValidation),
        ] {
            assert_eq!(parse(args).err(), Some(kind), "{args:?}");
        }
        assert!(parse(&["cve", "-f", "-"]).is_ok());
    }

    #[test]
    fn a_bad_target_is_an_error_on_the_command_line_and_a_report_in_a_file() {
        assert!(requests(&["bad host".into()], None).is_err());

        let dir = TempDir::new();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "\u{feff}1.1.1.1 # dns\r\n\n# none\nbad host\n").unwrap();
        let found = requests(&["9.9.9.9".into()], Some(&path)).unwrap();
        let found: Vec<(&str, bool)> = found
            .iter()
            .map(|request| (request.input.as_str(), request.target.is_ok()))
            .collect();
        assert_eq!(
            found,
            [("9.9.9.9", true), ("1.1.1.1", true), ("bad host", false)]
        );

        std::fs::write(&path, "# nothing\n").unwrap();
        assert!(requests(&[], Some(&path)).is_err());
    }

    #[test]
    fn cves_are_taken_from_whatever_a_file_holds() {
        let dir = TempDir::new();
        let path = dir.path().join("report");
        let text = "é [HIGH] CVE-2024-3094 in xz\nCVE-2021-44228\n";
        let utf16: Vec<u8> = "\u{feff}"
            .encode_utf16()
            .chain(text.encode_utf16())
            .flat_map(u16::to_le_bytes)
            .collect();
        for content in [
            text.as_bytes(),
            &utf16,
            b"\xff\x00CVE-2024-3094 CVE-2021-44228",
        ] {
            std::fs::write(&path, content).unwrap();
            let given = ["CVE-2021-44228".parse().unwrap()];
            let (ids, note) = cve_ids(&given, Some(&path)).unwrap();
            let ids: Vec<String> = ids.iter().map(CveId::to_string).collect();
            assert_eq!(ids, ["CVE-2021-44228", "CVE-2024-3094"]);
            assert_eq!(note, None);
        }

        std::fs::write(&path, "all good").unwrap();
        let (ids, note) = cve_ids(&[], Some(&path)).unwrap();
        assert!(ids.is_empty() && note.is_some());
        assert!(cve_ids(&[], Some(&dir.path().join("missing"))).is_err());
    }

    #[test]
    fn domains_are_taken_once_and_have_to_be_some() {
        let given = ["Site.test".to_string(), "https://site.test/".to_string()];
        assert_eq!(domains(&given, None).unwrap(), ["site.test"]);
        assert!(domains(&["co.uk".into()], None).is_err());
    }

    async fn outcome(server: &Server, args: &[&str]) -> Outcome {
        run(&parse(args).unwrap(), &endpoints(server), None)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn an_exploited_cve_makes_a_run_not_fine() {
        let server = Server::start().await;
        server.kev(&["CVE-2021-44228"]);
        server.epss(&[]);
        let run = outcome(&server, &["cve", "CVE-2020-0001", "-o", "json"]).await;
        assert!(run.fine && run.notes.is_empty(), "{:?}", run.notes);
        let run = outcome(&server, &["cve", "CVE-2020-0001", "CVE-2021-44228"]).await;
        assert!(!run.fine);
        assert!(run.text.starts_with("╭─ CVE-2021-44228 "), "{}", run.text);
    }

    #[tokio::test]
    async fn a_file_without_cves_asks_nothing_and_is_fine() {
        let dir = TempDir::new();
        let path = dir.path().join("report");
        std::fs::write(&path, "all good").unwrap();
        let server = Server::start().await;
        let path = path.to_str().unwrap();
        let run = outcome(&server, &["cve", "-f", path]).await;
        assert!(run.fine);
        assert_eq!(run.text, "0 CVEs looked up\n");
        assert_eq!(run.notes.len(), 1);
        let run = outcome(&server, &["cve", "-f", path, "-o", "json"]).await;
        assert_eq!(run.text, "[]\n");
        assert_eq!(server.asked_in_all(), 0);
    }
}
