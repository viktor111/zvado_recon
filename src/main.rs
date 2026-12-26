//! Looks up what public sources know of IP addresses, domains, software and
//! CVEs, and ranks the vulnerabilities by what to deal with first.

mod cache;
mod components;
mod cve;
mod deps;
mod diff;
mod dns;
mod domain;
mod files;
mod fixes;
mod host;
mod http;
mod output;
mod sources;
mod stack;
mod target;
#[cfg(test)]
mod testing;
mod text;
mod version;
mod vuln;
#[cfg(test)]
mod whole_runs;

use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;

use crate::cve::CveId;
use crate::diff::{Store, Subject, Unsaved};
use crate::dns::Dns;
use crate::host::Request;
use crate::http::{Api, MIB, Settings};
use crate::output::Style;
use crate::sources::Endpoints;
use crate::sources::certlogs::CertLogs;
use crate::sources::cvedb::CveDb;
use crate::sources::epss::Epss;
use crate::sources::internetdb::InternetDb;
use crate::sources::kev::Kev;
use crate::sources::osv::Osv;
use crate::sources::ripestat::RipeStat;
use crate::target::Target;
use crate::vuln::{FailOn, Intel, Vuln};

/// Card width when the terminal's cannot be determined.
const DEFAULT_WIDTH: usize = 80;

/// Longest piece of a rejected target quoted in an error message.
const MAX_QUOTED_TARGET: usize = 80;

/// Largest file that is read, in bytes.
const MAX_INPUT: u64 = 64 * 1024 * 1024;

/// Longest that crt.sh is waited for at least. It is slow, and asked once
/// for each domain.
const CRTSH_TIMEOUT: Duration = Duration::from_secs(45);

/// Look up what public sources know of an IP address, a domain, the software of
/// a site or a project, or a CVE, and rank the vulnerabilities by what to fix
/// first.
///
/// Nothing is sent to the addresses themselves. The sources are asked about
/// them: Shodan InternetDB and CVEDB, EPSS, the CISA KEV catalog, RIPEstat,
/// OSV.dev and the certificate logs.
///
/// Exits with 0 when nothing was found that --fail-on is about, 1 when
/// something was or when that could not be found out, and 2 on a usage error.
/// With --diff, what was looked up before counts as fine when nothing changed.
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
    /// Look up the software that zss found a site to be built with
    Stack {
        /// File with the JSON that `zss SITE -o json` writes ('-' for stdin)
        #[arg(value_name = "PATH")]
        file: PathBuf,
    },
    /// Look up the packages that a project is locked to: Cargo, npm and NuGet
    Deps {
        /// Lockfiles, or directories to search for them
        #[arg(value_name = "PATH", default_value = ".")]
        paths: Vec<PathBuf>,

        /// Do not fail for packages that were not looked up, such as private ones
        #[arg(long)]
        allow_unchecked: bool,

        /// Look up packages from other registries as if they were from the
        /// public one, which tells OSV their names
        #[arg(long)]
        assume_public: bool,
    },
}

#[derive(Args)]
struct Common {
    /// Show everything on the cards, and not only the most urgent
    #[arg(short, long, global = true)]
    all: bool,

    /// Show only what changed since the last run with this option
    #[arg(short, long, global = true)]
    diff: bool,

    /// What makes the exit code 1 [default: any for deps, exploited for the others]
    #[arg(
        long,
        global = true,
        value_enum,
        value_name = "WHAT",
        conflicts_with = "diff"
    )]
    fail_on: Option<FailOn>,

    /// Output format
    #[arg(short, long, global = true, value_enum, default_value_t = Format::Card)]
    output: Format,

    /// Seconds allowed for each request (at least 45 for crt.sh, which is slow)
    #[arg(short, long, global = true, default_value_t = 10, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=3600))]
    timeout: u64,

    /// Extra attempts for a request that fails
    #[arg(short, long, global = true, default_value_t = 1, value_name = "N", value_parser = clap::value_parser!(u32).range(..=10))]
    retries: u32,

    /// Ask the sources anew, and do not cache what they say
    #[arg(long, global = true)]
    no_cache: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    /// Each target or CVE drawn as a card
    Card,
    /// One row per target, name, component or CVE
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
    osv: Osv,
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
        // Large domains have hundreds of thousands of certificates.
        let crtsh = Api::new("crt.sh", client.clone(), patient, 1).up_to(32 * MIB);
        Ok(Sources {
            dns: Dns::system(),
            certlogs: CertLogs::new(
                (crtsh, &endpoints.crtsh),
                (
                    api("Cert Spotter", 1).up_to(8 * MIB),
                    &endpoints.certspotter,
                ),
                cache_dir,
            ),
            internetdb: InternetDb::new(api("InternetDB", 8), &endpoints.internetdb, cache_dir),
            ripestat: RipeStat::new(api("RIPEstat", 4), &endpoints.ripestat, cache_dir),
            osv: Osv::new(api("OSV", 8).up_to(16 * MIB), &endpoints.osv, cache_dir),
            intel: Intel {
                kev: Kev::new(api("KEV", 1).up_to(16 * MIB), &endpoints.kev, cache_dir),
                epss: Epss::new(api("EPSS", 2), &endpoints.epss, cache_dir),
                cvedb: CveDb::new(
                    api("CVEDB", 8).impatient(),
                    api("CVEDB", 4).impatient().up_to(16 * MIB),
                    &endpoints.cvedb,
                    cache_dir,
                ),
            },
        })
    }

    /// Writes what was learnt to the cache. Returns a note if that failed.
    fn save(&self) -> Option<String> {
        let saved = [
            self.certlogs.save(),
            self.internetdb.save(),
            self.ripestat.save(),
            self.osv.save(),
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
#[derive(Default)]
struct Outcome {
    /// Goes to stdout.
    text: String,
    /// Go to stderr.
    notes: Vec<String>,
    /// Whether nothing is known to be exploited, and nothing in doubt.
    fine: bool,
    /// What the next run with `--diff` compares with.
    unsaved: Vec<Unsaved>,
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
        false => files::cache_dir(),
    };
    let outcome = runtime
        .block_on(async {
            let sources = Sources::new(
                &Endpoints::default(),
                settings(&cli.common),
                cache_dir.as_deref(),
            )
            .context("cannot set up HTTP requests")?;
            run(&cli, &sources, files::state_dir().as_deref()).await
        })
        .and_then(print);
    // A DNS lookup abandoned at its timeout keeps a thread busy until the
    // system resolver gives up. The results are out; do not wait for it.
    runtime.shutdown_background();

    match outcome {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(error) => {
            eprintln!("{}", error_text(&error));
            ExitCode::from(2)
        }
    }
}

/// What to say of an error. It can name files that a stranger named.
fn error_text(error: &anyhow::Error) -> String {
    let lines: Vec<String> = format!("error: {error:#}")
        .lines()
        .map(text::clean)
        .collect();
    lines.join("\n")
}

fn settings(common: &Common) -> Settings {
    Settings {
        timeout: Duration::from_secs(common.timeout),
        retries: common.retries,
    }
}

/// Prints the results, and then the notes, which would be out of sight above
/// a long run of cards. Returns whether all is fine.
fn print(outcome: Outcome) -> Result<bool> {
    let mut stdout = io::stdout().lock();
    let is_out = match stdout
        .write_all(outcome.text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => true,
        // The reader has gone away (e.g. `| head`), which is its business.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => false,
        Err(error) => return Err(error).context("cannot write the results"),
    };
    for note in &outcome.notes {
        eprintln!("note: {}", text::clean(note));
    }
    // Only now, as changes that nobody got to see have to be shown again.
    if is_out {
        outcome
            .unsaved
            .iter()
            .try_for_each(Unsaved::save)
            .context("cannot keep the results to compare with next time")?;
    }
    Ok(outcome.fine)
}

/// How the results are wanted.
#[derive(Clone, Copy)]
struct How {
    format: Format,
    style: Style,
    fail_on: Option<FailOn>,
}

/// How the reports of one command are shown.
struct Show<R> {
    cards: fn(&[R], Style) -> String,
    table: fn(&[R], bool) -> String,
    is_fine: fn(&R, FailOn) -> bool,
    /// What a card says besides the results, for which a table has no room.
    asides: fn(&R) -> Vec<String>,
    /// What makes a run fail unless told otherwise.
    fail_on: FailOn,
}

impl<R: Serialize> Show<R> {
    fn all(&self, reports: &[R], format: Format, style: Style) -> String {
        match format {
            Format::Card => (self.cards)(reports, style),
            Format::Table => (self.table)(reports, style.color),
            Format::Json => output::json(reports),
        }
    }

    fn are_fine(&self, reports: &[R], how: How) -> bool {
        let fail_on = how.fail_on.unwrap_or(self.fail_on);
        reports.iter().all(|report| (self.is_fine)(report, fail_on))
    }

    fn plain(&self, reports: &[R], mut notes: Vec<String>, how: How) -> Outcome {
        if let Format::Table = how.format {
            notes.splice(0..0, reports.iter().flat_map(self.asides));
        }
        Outcome {
            text: self.all(reports, how.format, how.style),
            notes,
            fine: self.are_fine(reports, how),
            unsaved: Vec::new(),
        }
    }

    /// Shows what changed. What there is nothing to compare with, being new
    /// or not found out, is shown as it is.
    fn changes(
        &self,
        store: &Store,
        subjects: Vec<(Subject<R>, diff::Before)>,
        mut notes: Vec<String>,
        how: How,
    ) -> Outcome {
        let How { format, style, .. } = how;
        let now = files::now();
        let mut unsaved = Vec::new();
        let mut compared = Vec::new();
        let mut first = 0;
        for (subject, before) in subjects {
            let (result, keep) = store.compare(subject, before, now);
            first += usize::from(result.since.is_none() && keep.is_some());
            unsaved.extend(keep);
            compared.push(result);
        }
        if first > 0 {
            notes.push(format!(
                "There was nothing to compare with yet for {}. From the next run with \
                 --diff on, only changes are shown.",
                vuln::count(first, "target")
            ));
        }
        let fine = compared.iter().all(|result| match result.is_compared {
            true => result.is_fine(),
            false => self.are_fine(&result.reports, how),
        });

        let mut text = String::new();
        if let Format::Json = format {
            text = output::json(&compared);
        } else {
            let (compared, others): (Vec<_>, Vec<_>) =
                compared.into_iter().partition(|result| result.is_compared);
            for result in &others {
                notes.extend(result.kept_error.iter().cloned());
            }
            if let Format::Table = format {
                for result in &compared {
                    let named = |note| format!("{}: {note}", result.target);
                    notes.extend(result.notes.iter().map(named));
                }
                let others = others.iter().flat_map(|other| &other.reports);
                notes.extend(others.flat_map(self.asides));
            }
            let others: Vec<R> = others.into_iter().flat_map(|other| other.reports).collect();
            if !others.is_empty() {
                text = self.all(&others, format, style);
            }
            if !compared.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str(&match format {
                    Format::Table => output::change_table(&compared, style.color),
                    _ => output::change_cards(&compared, now, style),
                });
            }
        }
        Outcome {
            text,
            notes,
            fine,
            unsaved,
        }
    }
}

const VULNS: Show<Vuln> = Show {
    cards: |vulns, style| output::vuln_cards(vulns, style),
    table: |vulns, color| output::vuln_table(vulns, color),
    is_fine: |vuln, fail_on| !fail_on.is_met(vuln.status, vuln.exploited),
    asides: |_| Vec::new(),
    fail_on: FailOn::Exploited,
};

const HOSTS: Show<host::Report> = Show {
    cards: |reports, style| output::host_cards(reports, style),
    table: |reports, color| output::host_table(reports, color),
    is_fine: host::Report::is_fine,
    asides: |_| Vec::new(),
    fail_on: FailOn::Exploited,
};

const DOMAINS: Show<domain::Report> = Show {
    cards: |reports, style| output::domain_cards(reports, style),
    table: |reports, color| output::domain_table(reports, color),
    is_fine: domain::Report::is_fine,
    asides: |report| named(&report.domain, &report.notes),
    fail_on: FailOn::Exploited,
};

const COMPONENTS: Show<components::Report> = Show {
    cards: |reports, style| output::component_cards(reports, style),
    table: |reports, color| output::component_table(reports, color),
    is_fine: components::Report::is_fine,
    asides: |report| named(&report.target, &report.missing),
    fail_on: FailOn::Exploited,
};

/// `notes` with what each is about.
fn named(target: &str, notes: &[String]) -> Vec<String> {
    let named = |note| format!("{target}: {note}");
    notes.iter().map(named).collect()
}

/// As a check in CI, which has to hear of everything.
const DEPS: Show<components::Report> = Show {
    fail_on: FailOn::Any,
    ..COMPONENTS
};

async fn run(cli: &Cli, sources: &Sources, state_dir: Option<&Path>) -> Result<Outcome> {
    let store = |command| -> Result<Option<Store>> {
        if !cli.common.diff {
            return Ok(None);
        }
        let dir = state_dir.context("--diff has nowhere to keep results: no home directory")?;
        Ok(Some(Store::new(dir, command)))
    };
    let color = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let style = Style {
        width: terminal_size::terminal_size()
            .map_or(DEFAULT_WIDTH, |(width, _)| usize::from(width.0)),
        color,
        all: cli.common.all,
    };
    let how = How {
        format: cli.common.output,
        style,
        fail_on: cli.common.fail_on,
    };

    let mut outcome = match &cli.command {
        Command::Cve { ids, file } => {
            let (ids, note) = cve_ids(ids, file.as_deref())?;
            let store = store("cve")?;
            let found = sources.intel.look_up(&ids).await;
            let notes = note.into_iter().chain(found.notes).collect();
            match store {
                Some(store) if !found.vulns.is_empty() => {
                    let subject = diff::vuln_subject(found.vulns);
                    let before = store.read(&subject.target);
                    VULNS.changes(&store, vec![(subject, before)], notes, how)
                }
                _ => VULNS.plain(&found.vulns, notes, how),
            }
        }
        Command::Ip {
            targets,
            file,
            all_addresses,
        } => {
            let options = host::Options {
                timeout: settings(&cli.common).timeout,
                all_addresses: *all_addresses,
            };
            let requests = requests(targets, file.as_deref())?;
            let store = store("ip")?;
            let (reports, notes) = host::look_up(sources, requests, options).await;
            match store {
                Some(store) => {
                    let subjects = diff::host_subjects(reports)
                        .into_iter()
                        .map(|subject| {
                            let before = store.read(&subject.target);
                            (subject, before)
                        })
                        .collect();
                    HOSTS.changes(&store, subjects, notes, how)
                }
                None => HOSTS.plain(&reports, notes, how),
            }
        }
        Command::Domain {
            domains,
            file,
            limit,
        } => {
            let limit = usize::try_from(*limit).unwrap_or(usize::MAX);
            let domains = self::domains(domains, file.as_deref())?;
            let store = store("domain")?;
            let mut found = Vec::new();
            let mut notes = Vec::new();
            // One after the other, so that each finds in the cache what the
            // ones before it had in common with it.
            for domain in domains {
                let status = StatusLine::show(&format!("looking up {domain} ..."));
                let before = store.as_ref().map(|store| store.read(&domain));
                let remembered = before.as_ref().map(diff::Before::names);
                let remembered = remembered.unwrap_or_default();
                let (report, more) = domain::look_up(sources, &domain, limit, &remembered).await;
                drop(status);
                found.push((report, before));
                notes.extend(more);
            }
            match store {
                Some(store) => {
                    let subjects = found
                        .into_iter()
                        .filter_map(|(report, before)| {
                            Some((diff::domain_subject(report), before?))
                        })
                        .collect();
                    DOMAINS.changes(&store, subjects, notes, how)
                }
                None => {
                    let reports: Vec<_> = found.into_iter().map(|(report, _)| report).collect();
                    DOMAINS.plain(&reports, notes, how)
                }
            }
        }
        Command::Stack { file } => {
            let requests = stack::read(&read_text(file)?)
                .map_err(|reason| anyhow::anyhow!("cannot use {}: {reason}", name_of(file)))?;
            let store = store("stack")?;
            let (reports, notes) = components::look_up(sources, requests).await;
            match store {
                Some(store) => {
                    let subjects = reports
                        .into_iter()
                        .map(|report| {
                            let before = store.read(&report.target);
                            let key = report.target.clone();
                            (diff::component_subject(report, key, true), before)
                        })
                        .collect();
                    COMPONENTS.changes(&store, subjects, notes, how)
                }
                None => COMPONENTS.plain(&reports, notes, how),
            }
        }
        Command::Deps {
            paths,
            allow_unchecked,
            assume_public,
        } => {
            let options = deps::Options {
                allow_unchecked: *allow_unchecked,
                assume_public: *assume_public,
            };
            let found = deps::find(paths).map_err(anyhow::Error::msg)?;
            let store = store("deps")?;
            let requests = deps::read_all(&found.lockfiles, options);
            let (reports, more) = components::look_up(sources, requests).await;
            let mut notes: Vec<String> = found.notes().into_iter().chain(more).collect();
            let unchecked = |report: &components::Report| match report.needs_all {
                true => report.unchecked.clone(),
                false => Vec::new(),
            };
            match store {
                Some(store) => {
                    let mut first = Vec::new();
                    let subjects = found.lockfiles.iter().zip(reports).map(|(path, report)| {
                        let key = deps::key(path);
                        let before = store.read(&key);
                        // The others fail for what is new only.
                        if before.is_none() {
                            first.extend(unchecked(&report));
                        }
                        (diff::component_subject(report, key, false), before)
                    });
                    let subjects = subjects.collect();
                    notes.extend(deps::unchecked_note(first.iter()));
                    DEPS.changes(&store, subjects, notes, how)
                }
                None => {
                    let unchecked: Vec<_> = reports.iter().flat_map(unchecked).collect();
                    notes.extend(deps::unchecked_note(unchecked.iter()));
                    DEPS.plain(&reports, notes, how)
                }
            }
        }
    };
    outcome.notes.extend(sources.save());
    Ok(outcome)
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
    let content = match path == Path::new("-") {
        true => files::read_all(io::stdin(), MAX_INPUT),
        false => std::fs::File::open(path).and_then(|file| files::read_all(file, MAX_INPUT)),
    };
    let content = content.with_context(|| format!("cannot read {}", name_of(path)))?;
    Ok(files::decode(&content))
}

fn name_of(path: &Path) -> String {
    match path == Path::new("-") {
        true => "stdin".into(),
        false => text::clean(&path.display().to_string()),
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;
    use clap::error::ErrorKind;

    use super::*;
    use crate::testing::{Server, TempDir, sources};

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
        run(&parse(args).unwrap(), &sources(server, None), None)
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

    /// Runs with `--diff`, and keeps the results as when they were printed.
    async fn changes(server: &Server, state: &TempDir, args: &[&str]) -> Outcome {
        let cli = parse(&[args, &["--diff"]].concat()).unwrap();
        let sources = sources(server, None);
        let outcome = run(&cli, &sources, Some(state.path())).await.unwrap();
        outcome.unsaved.iter().for_each(|kept| kept.save().unwrap());
        outcome
    }

    #[tokio::test]
    async fn only_changes_are_shown_after_the_first_run() {
        let state = TempDir::new();
        let server = Server::start().await;
        server.answer("/internetdb/1.1.1.1", 200, r#"{"ports":[53,80]}"#);
        server.kev(&["CVE-2021-44228"]);
        server.epss(&[]);

        let first = changes(&server, &state, &["ip", "1.1.1.1"]).await;
        assert!(first.fine);
        assert!(first.text.starts_with("╭─ 1.1.1.1 "), "{}", first.text);
        assert!(first.notes.last().unwrap().contains("nothing to compare"));

        let same = changes(&server, &state, &["ip", "1.1.1.1"]).await;
        assert!(same.fine);
        assert_eq!(same.text, "1 target compared: 1 unchanged\n");

        // A failure is no change, and does not make the next run forget.
        server.replace("/internetdb/1.1.1.1", 500, "");
        let failed = changes(&server, &state, &["ip", "1.1.1.1"]).await;
        assert!(!failed.fine && failed.text.contains("FAILED"));

        let body = r#"{"ports":[53,8443],"vulns":["CVE-2021-44228"]}"#;
        server.replace("/internetdb/1.1.1.1", 200, body);
        let run = changes(&server, &state, &["ip", "1.1.1.1", "-o", "table"]).await;
        assert!(!run.fine);
        for change in [
            "new     port  8443",
            "new     vuln  CVE-2021",
            "gone    port  80",
        ] {
            assert!(run.text.contains(change), "{}", run.text);
        }
        assert!(changes(&server, &state, &["ip", "1.1.1.1"]).await.fine);
    }

    #[tokio::test]
    async fn json_has_the_same_form_with_and_without_changes() {
        let state = TempDir::new();
        let server = Server::start().await;
        server.kev(&[]);
        server.kev(&["CVE-2021-44228"]);
        server.epss(&[]);
        let args = ["cve", "CVE-2021-44228", "-o", "json"];
        for (since, changed) in [(false, 0), (true, 1), (true, 0)] {
            let run = changes(&server, &state, &args).await;
            let json: serde_json::Value = serde_json::from_str(&run.text).unwrap();
            assert_eq!(json[0]["since"].is_string(), since, "{}", run.text);
            assert_eq!(json[0]["changes"].as_array().unwrap().len(), changed);
            assert_eq!(json[0]["reports"][0]["id"], "CVE-2021-44228");
        }
    }

    #[tokio::test]
    async fn what_makes_a_run_fail_can_be_chosen() {
        let server = Server::start().await;
        server.kev(&["CVE-2021-0001"]);
        server.epss(&[("CVE-2021-0002", "0.5"), ("CVE-2021-0003", "0.01")]);
        for (id, exploited, high_epss, any) in [
            ("CVE-2021-0001", false, false, false),
            ("CVE-2021-0002", true, false, false),
            ("CVE-2021-0003", true, true, false),
        ] {
            assert_eq!(outcome(&server, &["cve", id]).await.fine, exploited);
            for (what, fine) in [
                ("exploited", exploited),
                ("high-epss", high_epss),
                ("any", any),
            ] {
                let run = outcome(&server, &["cve", id, "--fail-on", what]).await;
                assert_eq!(run.fine, fine, "{id} {what}");
            }
        }
        let both = ["cve", "CVE-2021-0001", "--diff", "--fail-on", "any"];
        assert_eq!(parse(&both).err(), Some(ErrorKind::ArgumentConflict));
    }

    #[tokio::test]
    async fn any_known_flaw_in_a_dependency_fails_the_run() {
        let dir = TempDir::new();
        let state = TempDir::new();
        let lockfile = |version: &str| {
            let text = format!(
                r#"{{"lockfileVersion":3,"packages":{{"node_modules/lodash":{{"version":"{version}",
                    "resolved":"https://registry.npmjs.org/lodash/-/lodash-{version}.tgz"}}}}}}"#
            );
            std::fs::write(dir.path().join("package-lock.json"), text).unwrap();
        };
        let server = Server::start().await;
        server.answer("/osv/v1/query", 200, "{}");
        let known = r#"{"vulns":[{"id":"GHSA-1","database_specific":{"severity":"LOW"}}]}"#;
        server.answer_about("/osv/v1/query", "4.17.20", 200, known);
        let path = dir.path().to_str().unwrap();

        lockfile("4.17.20");
        assert!(!outcome(&server, &["deps", path]).await.fine);
        assert!(
            outcome(&server, &["deps", path, "--fail-on", "exploited"])
                .await
                .fine
        );
        assert!(!changes(&server, &state, &["deps", path]).await.fine);
        // However the path is written, it is the same project.
        let other = format!("{path}/./package-lock.json");
        let run = changes(&server, &state, &["deps", &other]).await;
        assert!(run.fine, "{}", run.text);
        lockfile("4.17.21");
        assert!(outcome(&server, &["deps", path]).await.fine);
        let run = changes(&server, &state, &["deps", path]).await;
        assert!(run.text.contains("GHSA-1 in lodash"), "{}", run.text);

        std::fs::write(dir.path().join("package-lock.json"), "{").unwrap();
        assert!(!outcome(&server, &["deps", path]).await.fine);
    }

    #[tokio::test]
    async fn results_need_a_place_to_be_kept() {
        let server = Server::start().await;
        let cli = parse(&["ip", "1.1.1.1", "--diff"]).unwrap();
        assert!(run(&cli, &sources(&server, None), None).await.is_err());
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
