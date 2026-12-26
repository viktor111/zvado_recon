//! Comparing a lookup with the one before it, to show only what changed.
//!
//! What a lookup saw is kept in a file for each target, apart from the cache.
//! Something counts as gone only when its address was looked up again and it
//! was not there. A source that fails therefore never looks like a change.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::components;
use crate::domain::{self, State};
use crate::files;
use crate::host::{self, name_some};
use crate::target::is_public;
use crate::vuln::{Tier, Vuln, count};

/// How the files are laid out. Raised when a change would make an older file
/// mean something else.
const FORMAT: u32 = 1;

const DAY: u64 = 24 * 3600;

/// How long an address is remembered that the target does not lead to any
/// more. Names of large sites lead to other addresses by the minute, and
/// each would be new again when it returns.
const REMEMBERED: u64 = 30 * DAY;

/// Longest readable part in the name of a file.
const MAX_FILE_NAME: usize = 60;

/// What a lookup saw, as far as it is compared.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Look {
    /// Where the names are from.
    #[serde(default)]
    pub source: Option<String>,
    /// The names under a domain.
    #[serde(default)]
    pub names: BTreeMap<String, State>,
    /// What there is at each address. What has none is under an empty one.
    pub places: BTreeMap<String, Place>,
    /// What to say of a name or an address when it is new.
    #[serde(skip)]
    pub about: BTreeMap<String, String>,
    /// Whether this is only a part of what is kept, so that nothing can be
    /// said to be gone.
    #[serde(skip)]
    pub partial: bool,
    /// Addresses there that were left out of this look.
    #[serde(skip)]
    pub others: BTreeSet<String>,
    /// Addresses there that nothing could be found out about.
    #[serde(skip)]
    pub failed: BTreeSet<String>,
    /// Those of `places` that may belong to a CDN, and then do not count.
    #[serde(skip)]
    pub doubtful: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Place {
    /// When it was last looked up, in seconds since 1970.
    #[serde(default)]
    seen: u64,
    #[serde(default)]
    pub ports: BTreeSet<u16>,
    #[serde(default)]
    pub software: BTreeSet<String>,
    #[serde(default)]
    pub vulns: BTreeMap<String, Tier>,
    /// What else each of `vulns` is known as. An advisory can get a CVE after
    /// a while, and then goes by that.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    aliases: BTreeMap<String, BTreeSet<String>>,
    /// The packages that were not looked up. `None` when that was not kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unchecked: Option<BTreeSet<String>>,
    /// Whether it was there without anything being found out about it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unseen: bool,
}

impl Place {
    /// All names of one of its vulnerabilities.
    fn names<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a str> {
        let aliases = self.aliases.get(id).into_iter().flatten();
        std::iter::once(id).chain(aliases.map(String::as_str))
    }

    /// What each vulnerability is listed as, by all of its names.
    fn by_name(&self) -> HashMap<&str, &str> {
        let ids = self.vulns.keys().map(String::as_str);
        ids.flat_map(|id| self.names(id).map(move |name| (name, id)))
            .collect()
    }

    /// How urgent the vulnerability that `there` lists as `id` is here, if it
    /// is known here by any of its names. `by_name` is of this place.
    fn tier_of(&self, by_name: &HashMap<&str, &str>, there: &Place, id: &str) -> Option<Tier> {
        let same = there.names(id).filter_map(|name| by_name.get(name));
        same.filter_map(|same| self.vulns.get(*same)).min().copied()
    }

    /// `3 ports, 4 CVEs`.
    fn describe(&self) -> String {
        format!(
            "{}, {}",
            count(self.ports.len(), "port"),
            count(self.vulns.len(), "CVE")
        )
    }
}

/// Something looked up, to be compared with the time before.
pub struct Subject<R> {
    pub target: String,
    /// What it is kept under, which is the same however it was asked for.
    pub key: String,
    /// `None` when nothing could be found out.
    pub look: Option<Look>,
    /// What could not be found out.
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    /// What an ordinary run shows of it.
    pub reports: Vec<R>,
}

/// Something looked up, with what changed.
#[derive(Debug, Serialize)]
pub struct Compared<R> {
    pub target: String,
    /// When the lookup was that this is compared with. `None` for the first.
    pub since: Option<String>,
    /// The same, in seconds since 1970.
    #[serde(skip)]
    pub since_seconds: u64,
    pub changes: Vec<Change>,
    pub errors: Vec<String>,
    pub notes: Vec<String>,
    /// The one of `notes` that says why there was nothing to compare with,
    /// when there should have been. It is not about what was looked up.
    #[serde(skip)]
    pub kept_error: Option<String>,
    pub reports: Vec<R>,
    /// Whether there was something to compare, on both sides.
    #[serde(skip)]
    pub is_compared: bool,
}

impl<R> Compared<R> {
    pub fn is_fine(&self) -> bool {
        self.changes.is_empty() && self.errors.is_empty()
    }
}

/// In the order in which changes are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum How {
    New,
    /// A CVE that has become more urgent.
    Worse,
    Changed,
    Gone,
}

impl How {
    pub const ALL: [How; 4] = [How::New, How::Worse, How::Changed, How::Gone];

    pub fn label(self) -> &'static str {
        match self {
            How::New => "new",
            How::Worse => "worse",
            How::Changed => "changed",
            How::Gone => "gone",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Name,
    Address,
    Port,
    /// Before what is known against it, which a new version explains.
    Software,
    /// A package that is not looked up.
    Unchecked,
    Vuln,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Name => "name",
            Kind::Address => "address",
            Kind::Port => "port",
            Kind::Vuln => "vuln",
            Kind::Software => "software",
            Kind::Unchecked => "unchecked",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub change: How,
    pub kind: Kind,
    pub what: String,
    /// The address it is at, for what is at one.
    pub at: Option<String>,
    pub before: Option<&'static str>,
    pub now: Option<&'static str>,
    pub detail: Option<String>,
    /// How urgent a CVE is now, or was when it is gone.
    #[serde(skip)]
    pub tier: Option<Tier>,
}

impl Change {
    fn new(change: How, kind: Kind, what: impl ToString) -> Change {
        Change {
            change,
            kind,
            what: what.to_string(),
            at: None,
            before: None,
            now: None,
            detail: None,
            tier: None,
        }
    }

    fn at(self, place: &str) -> Change {
        Change {
            at: Some(place.to_string()).filter(|place| !place.is_empty()),
            ..self
        }
    }

    /// Whether this is one to look at before the others.
    pub fn is_urgent(&self) -> bool {
        self.tier.is_some_and(|tier| tier <= Tier::HighEpss)
            || self.now == Some(State::Dangling.label())
    }
}

/// What is kept of one target.
#[derive(Debug, Serialize, Deserialize)]
struct Kept {
    format: u32,
    /// As the name of the file does not always tell.
    target: String,
    /// When the target was last looked up, in seconds since 1970.
    at: u64,
    look: Look,
}

/// Where the lookups of one command are kept.
pub struct Store {
    dir: PathBuf,
}

/// Something to write once the results are out. Changes that nobody got to
/// see have to be shown again.
pub struct Unsaved {
    path: PathBuf,
    kept: Kept,
}

impl Unsaved {
    pub fn save(&self) -> io::Result<()> {
        files::write(&self.path, &serde_json::to_vec(&self.kept)?)
    }
}

/// The lookup before this one, if there is one that can be read.
pub struct Before {
    kept: Option<Kept>,
    /// Why there is none, when there should be.
    error: Option<String>,
}

impl Before {
    pub fn is_none(&self) -> bool {
        self.kept.is_none()
    }

    /// The names that led somewhere.
    pub fn names(&self) -> Vec<String> {
        let names = self.kept.iter().flat_map(|kept| &kept.look.names);
        names
            .filter(|(_, state)| led_somewhere(**state))
            .map(|(name, _)| name.clone())
            .collect()
    }
}

impl Store {
    pub fn new(state_dir: &Path, command: &str) -> Store {
        Store {
            dir: state_dir.join(command),
        }
    }

    pub fn read(&self, target: &str) -> Before {
        let path = self.path(target);
        let failed = |reason: String| Before {
            kept: None,
            error: Some(format!(
                "What was kept of {target} cannot be read, so there is nothing to compare \
                 with: {}: {reason}.",
                path.display()
            )),
        };
        let content = match files::read(&path) {
            Ok(content) => content,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Before {
                    kept: None,
                    error: None,
                };
            }
            Err(error) => return failed(error.to_string()),
        };
        match serde_json::from_slice::<Kept>(&content) {
            Ok(kept) if kept.format != FORMAT => failed("it is from another version".into()),
            Ok(kept) if kept.target != target => failed("it is about another target".into()),
            Ok(kept) => Before {
                kept: Some(kept),
                error: None,
            },
            Err(error) => failed(error.to_string()),
        }
    }

    /// A readable name, with a number that keeps apart what looks the same in
    /// it.
    fn path(&self, target: &str) -> PathBuf {
        let readable: String = target
            .chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' => c,
                _ => '_',
            })
            .collect();
        // The end tells more: paths start alike.
        let start = readable.len().saturating_sub(MAX_FILE_NAME);
        self.dir
            .join(format!("{}-{:016x}.json", &readable[start..], hash(target)))
    }

    /// Compares what was looked up with `before`. The second result is what
    /// to keep for the next time.
    pub fn compare<R>(
        &self,
        subject: Subject<R>,
        before: Before,
        now: u64,
    ) -> (Compared<R>, Option<Unsaved>) {
        let mut compared = Compared {
            since: before.kept.as_ref().map(|kept| date(kept.at)),
            since_seconds: before.kept.as_ref().map_or(0, |kept| kept.at),
            changes: Vec::new(),
            errors: subject.errors,
            notes: subject.notes,
            kept_error: before.error.clone(),
            reports: subject.reports,
            is_compared: before.kept.is_some() && subject.look.is_some(),
            target: subject.target,
        };
        compared.notes.extend(before.error);
        let Some(mut look) = subject.look else {
            return (compared, None);
        };
        for place in look.places.values_mut() {
            place.seen = now;
        }
        let look = match before.kept {
            None => first(look, now),
            Some(kept) => {
                compared.errors.extend(silent_names(&kept.look, &look));
                compared.notes.extend(leave_doubtful(&kept.look, &mut look));
                compared.notes.extend(look_notes(&kept.look, &look));
                compared.changes = changes(&kept.look, &look);
                merge(kept.look, look, now)
            }
        };
        let path = self.path(&subject.key);
        let kept = Kept {
            format: FORMAT,
            target: subject.key,
            at: now,
            look,
        };
        (compared, Some(Unsaved { path, kept }))
    }
}

/// FNV-1a. The one in the standard library may differ between versions.
fn hash(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// What to keep of the first look: that something was there as well, even if
/// it was not looked at. It is no news when it is.
fn first(mut look: Look, now: u64) -> Look {
    let unseen = look.others.iter().chain(&look.failed);
    add_unseen(&mut look.places, unseen, now);
    look
}

fn add_unseen<'a>(
    places: &mut BTreeMap<String, Place>,
    unseen: impl Iterator<Item = &'a String>,
    now: u64,
) {
    for address in unseen {
        places.entry(address.clone()).or_insert_with(|| Place {
            seen: now,
            unseen: true,
            ..Place::default()
        });
    }
}

/// Whether a name in this state is one to follow, whatever the logs say.
fn led_somewhere(state: State) -> bool {
    matches!(state, State::Online | State::Private | State::Dangling)
}

/// Says so if there is no answer any more about names that led somewhere.
/// Whoever answers for them could otherwise keep a change to themselves.
fn silent_names(before: &Look, now: &Look) -> Option<String> {
    let names: Vec<&String> = now
        .names
        .iter()
        .filter(|(_, state)| **state == State::Unsure)
        .filter(|(name, _)| before.names.get(*name).copied().is_some_and(led_somewhere))
        .map(|(name, _)| name)
        .collect();
    let named = name_some(&names);
    (!names.is_empty())
        .then(|| format!("the DNS gave no answer about {named}, which led somewhere before"))
}

/// Takes the addresses out of `now` that are new and may belong to a CDN.
/// They are looked at again when it is known whether they do.
fn leave_doubtful(before: &Look, now: &mut Look) -> Option<String> {
    let new: Vec<&String> = now
        .doubtful
        .iter()
        .filter(|address| !before.places.contains_key(*address))
        .collect();
    for address in &new {
        now.places.remove(*address);
    }
    let (is, was) = match new.len() {
        0 => return None,
        1 => ("is", "it was"),
        _ => ("are", "they were"),
    };
    Some(format!(
        "{} {is} new, but {was} not compared: there is no telling whether a CDN is behind it.",
        name_some(&new)
    ))
}

/// The names about which something was found out.
fn known(names: &BTreeMap<String, State>) -> BTreeMap<String, State> {
    let is_known = |state: &State| !matches!(state, State::Unsure | State::Skipped);
    names
        .iter()
        .filter(|(_, state)| is_known(state))
        .map(|(name, state)| (name.clone(), *state))
        .collect()
}

/// What changed from `before` to `now`, the most urgent first within each
/// sort of change.
fn changes(before: &Look, now: &Look) -> Vec<Change> {
    let mut changes = name_changes(before, now);
    for (place, there) in &now.places {
        match before.places.get(place) {
            // It is known to have been there, and what is there is not new
            // either. What matters is still named, as nobody has seen it.
            Some(earlier) if earlier.unseen => {
                let new = place_changes(place, &Place::default(), there);
                changes.extend(new.into_iter().filter(Change::is_urgent));
            }
            Some(earlier) => {
                changes.extend(place_changes(place, earlier, there));
                if !now.partial {
                    changes.extend(gone(place, earlier, there));
                }
            }
            None if place.is_empty() => {
                changes.extend(place_changes(place, &Place::default(), there));
            }
            // All that is there is new, and only what matters is named.
            None => {
                let about = now.about.get(place).map(|about| format!("{about}, "));
                changes.push(Change {
                    detail: Some(about.unwrap_or_default() + &there.describe()),
                    ..Change::new(How::New, Kind::Address, place)
                });
                let new = place_changes(place, &Place::default(), there);
                changes.extend(new.into_iter().filter(Change::is_urgent));
            }
        }
    }
    changes.sort_by_key(|change| {
        (
            change.change,
            !change.is_urgent(),
            change.kind,
            change.tier,
            change.at.clone(),
        )
    });
    changes
}

fn name_changes(before: &Look, now: &Look) -> Vec<Change> {
    let mut changes = Vec::new();
    for (name, state) in known(&now.names) {
        let earlier = before.names.get(&name).copied();
        let how = match (earlier, state) {
            (Some(earlier), state) if earlier == state => continue,
            // Logs are full of names that are long gone.
            (None, State::Gone) => continue,
            // The first look came across it, without finding out more.
            (Some(State::Unsure | State::Skipped), State::Dangling) => How::New,
            (Some(State::Unsure | State::Skipped), _) => continue,
            (None | Some(State::Gone), _) => How::New,
            (Some(_), State::Gone) => How::Gone,
            (Some(_), _) => How::Changed,
        };
        changes.push(Change {
            before: earlier.map(State::label),
            now: Some(state.label()),
            detail: now.about.get(&name).cloned(),
            ..Change::new(how, Kind::Name, &name)
        });
    }
    changes
}

/// What is new or worse at a place.
fn place_changes(place: &str, before: &Place, now: &Place) -> Vec<Change> {
    let mut changes = Vec::new();
    for port in now.ports.difference(&before.ports) {
        changes.push(Change::new(How::New, Kind::Port, port).at(place));
    }
    for software in now.software.difference(&before.software) {
        changes.push(Change::new(How::New, Kind::Software, software).at(place));
    }
    if let (Some(earlier), Some(unchecked)) = (&before.unchecked, &now.unchecked) {
        for name in unchecked.difference(earlier) {
            changes.push(Change::new(How::New, Kind::Unchecked, name).at(place));
        }
    }
    let by_name = before.by_name();
    for (id, tier) in &now.vulns {
        let earlier = before.tier_of(&by_name, now, id);
        let how = match earlier {
            None => How::New,
            Some(earlier) if *tier < earlier && *tier <= Tier::HighEpss => How::Worse,
            Some(_) => continue,
        };
        changes.push(Change {
            before: earlier.map(Tier::label),
            now: Some(tier.label()),
            tier: Some(*tier),
            ..Change::new(how, Kind::Vuln, id).at(place)
        });
    }
    changes
}

/// What was at a place and is not any more.
fn gone(place: &str, before: &Place, now: &Place) -> Vec<Change> {
    let mut changes = Vec::new();
    for port in before.ports.difference(&now.ports) {
        changes.push(Change::new(How::Gone, Kind::Port, port).at(place));
    }
    for software in before.software.difference(&now.software) {
        changes.push(Change::new(How::Gone, Kind::Software, software).at(place));
    }
    let by_name = now.by_name();
    for (id, tier) in &before.vulns {
        if now.tier_of(&by_name, before, id).is_none() {
            changes.push(Change {
                before: Some(tier.label()),
                tier: Some(*tier),
                ..Change::new(How::Gone, Kind::Vuln, id).at(place)
            });
        }
    }
    changes
}

fn look_notes(before: &Look, now: &Look) -> Vec<String> {
    let mut notes = Vec::new();
    if let (Some(earlier), Some(source)) = (&before.source, &now.source)
        && earlier != source
    {
        notes.push(format!(
            "The names are from {source} this time and were from {earlier} the time \
             before, so one that is new here may have been there all along."
        ));
    }
    let no_address = now
        .names
        .iter()
        .filter(|(name, state)| **state == State::Gone && !before.names.contains_key(*name))
        .count();
    if no_address > 0 {
        let (are, have) = match no_address {
            1 => ("name in the logs is", "has"),
            _ => ("names in the logs are", "have"),
        };
        notes.push(format!(
            "{no_address} more {are} new but {have} no address."
        ));
    }
    notes
}

/// What to keep: what was seen now, and for what was not looked at now, what
/// was seen before.
fn merge(before: Look, now: Look, at: u64) -> Look {
    let mut names = known(&now.names);
    for (name, state) in before.names {
        // One that is gone and in no log any more is done with.
        if state != State::Gone || now.names.contains_key(&name) {
            names.entry(name).or_insert(state);
        }
    }
    let mut places = now.places;
    for (place, mut earlier) in before.places {
        match places.get_mut(&place) {
            Some(there) => {
                // A score that moves around the limit, or a source that is
                // out, must not make the same CVE news again.
                let by_name = earlier.by_name();
                let worst: Vec<Tier> = there
                    .vulns
                    .iter()
                    .map(|(id, tier)| {
                        let earlier = earlier.tier_of(&by_name, there, id);
                        earlier.map_or(*tier, |earlier| earlier.min(*tier))
                    })
                    .collect();
                for (tier, worst) in there.vulns.values_mut().zip(worst) {
                    *tier = worst;
                }
                if there.unchecked.is_none() {
                    there.unchecked = earlier.unchecked.take();
                }
                if now.partial {
                    let by_name = there.by_name();
                    let missing: Vec<(String, Tier)> = earlier
                        .vulns
                        .iter()
                        .filter(|(id, _)| there.tier_of(&by_name, &earlier, id).is_none())
                        .map(|(id, tier)| (id.clone(), *tier))
                        .collect();
                    for (id, tier) in missing {
                        let aliases = earlier.aliases.remove_entry(&id);
                        there.aliases.extend(aliases);
                        there.vulns.insert(id, tier);
                    }
                    there.software.append(&mut earlier.software);
                }
            }
            None if at.saturating_sub(earlier.seen) < REMEMBERED => {
                places.insert(place, earlier);
            }
            None => {}
        }
    }
    add_unseen(&mut places, now.others.iter(), at);
    Look {
        source: now.source.or(before.source),
        names,
        places,
        ..Look::default()
    }
}

/// What was seen at one address.
fn place(report: &host::Report) -> Place {
    Place {
        seen: 0,
        ports: report.ports.iter().copied().collect(),
        software: report.software.iter().cloned().collect(),
        vulns: tiers(&report.vulns),
        ..Place::default()
    }
}

fn tiers(vulns: &[Vuln]) -> BTreeMap<String, Tier> {
    vulns
        .iter()
        .map(|vuln| (vuln.id.to_string(), vuln.status))
        .collect()
}

/// Says so if there are CVEs that may be exploited without anyone being able
/// to tell.
fn doubt(vulns: usize) -> Option<String> {
    match vulns {
        0 => None,
        1 => Some("no source could say whether 1 CVE is exploited".into()),
        many => Some(format!(
            "no source could say whether {many} CVEs are exploited"
        )),
    }
}

fn unsure<'a>(vulns: impl Iterator<Item = &'a Vuln>) -> usize {
    vulns.filter(|vuln| vuln.exploited.is_none()).count()
}

/// Puts the reports on the addresses of one target together.
pub fn host_subjects(reports: Vec<host::Report>) -> Vec<Subject<host::Report>> {
    let mut subjects: Vec<Subject<host::Report>> = Vec::new();
    for report in reports {
        match subjects
            .iter_mut()
            .find(|subject| subject.target == report.target)
        {
            Some(subject) => subject.reports.push(report),
            None => subjects.push(Subject {
                target: report.target.clone(),
                key: report.target.clone(),
                look: None,
                errors: Vec::new(),
                notes: Vec::new(),
                reports: vec![report],
            }),
        }
    }
    for subject in &mut subjects {
        let (mut look, errors) = hosts(&subject.reports, |_| true);
        let others = subject.reports.iter().flat_map(|r| &r.other_addresses);
        look.others = others.map(ToString::to_string).collect();
        subject.look = Some(look).filter(|look| !look.places.is_empty());
        subject.errors = errors;
    }
    subjects
}

pub fn domain_subject(report: domain::Report) -> Subject<domain::Report> {
    if let Some(error) = &report.error {
        return Subject {
            target: report.domain.clone(),
            key: report.domain.clone(),
            look: None,
            errors: vec![error.clone()],
            notes: Vec::new(),
            reports: vec![report],
        };
    }
    // What is at the address of a CDN is not the domain's own, and the
    // address is another one tomorrow.
    let (mut look, errors) = hosts(&report.hosts, |host| !host.is_cdn());
    look.source = report.source.clone();
    // Without its network, one may be a CDN's without anyone knowing.
    look.doubtful = report
        .hosts
        .iter()
        .filter(|host| host.network.is_none())
        .filter_map(|host| host.address.map(|address| address.to_string()))
        .collect();
    let looked_up: BTreeSet<&str> = report.hosts.iter().map(|h| h.target.as_str()).collect();
    let led_to = report.names.iter().flat_map(|name| &name.addresses);
    look.others = led_to
        .filter(|address| is_public(**address))
        .map(ToString::to_string)
        .filter(|address| !looked_up.contains(address.as_str()))
        .collect();
    for name in &report.names {
        look.names.insert(name.name.clone(), name.state);
        let leads_to = match (&name.alias, &name.addresses[..]) {
            (Some(alias), _) => Some(format!("→ {alias}, which is gone")),
            (None, [first, ..]) => Some(format!("→ {first}")),
            (None, []) => None,
        };
        if let Some(leads_to) = leads_to {
            look.about.insert(name.name.clone(), leads_to);
        }
    }
    Subject {
        target: report.domain.clone(),
        key: report.domain.clone(),
        look: Some(look),
        errors,
        notes: report.notes.clone(),
        reports: vec![report],
    }
}

/// What was seen at the addresses that `counts` holds for, and what could not
/// be found out.
fn hosts(reports: &[host::Report], counts: impl Fn(&host::Report) -> bool) -> (Look, Vec<String>) {
    let mut look = Look::default();
    let mut failed = Vec::new();
    for report in reports {
        match (&report.error, report.address) {
            (Some(error), address) => {
                look.failed
                    .extend(address.map(|address| address.to_string()));
                failed.push((report, error));
            }
            (None, Some(address)) if counts(report) => {
                let address = address.to_string();
                if let Some(name) = report.names.first() {
                    let more = match report.names.len() {
                        1 => String::new(),
                        many => format!(" +{}", many - 1),
                    };
                    look.about.insert(address.clone(), format!("{name}{more}"));
                }
                look.places.insert(address, place(report));
            }
            (None, _) => {}
        }
    }
    let mut errors = Vec::new();
    if let [(report, error), others @ ..] = &failed[..] {
        let address = report.address.map(|address| format!("{address}: "));
        let more = match others.len() {
            0 => String::new(),
            1 => " (and 1 more address)".to_string(),
            many => format!(" (and {many} more addresses)"),
        };
        errors.push(format!("{}{error}{more}", address.unwrap_or_default()));
    }
    let vulns = reports.iter().flat_map(|report| &report.vulns);
    errors.extend(doubt(unsure(vulns)));
    (look, errors)
}

/// `is_listed` says whether the software itself counts, or only what is known
/// against it.
pub fn component_subject(
    report: components::Report,
    key: String,
    is_listed: bool,
) -> Subject<components::Report> {
    let mut place = Place::default();
    if is_listed {
        place.software.extend(report.checked.iter().cloned());
    }
    for component in &report.components {
        for flaw in &component.flaws {
            let what = |id: &str| format!("{id} in {}", component.name);
            let aliases = flaw.aliases.iter().map(|alias| what(alias)).collect();
            if !flaw.aliases.is_empty() {
                place.aliases.insert(what(&flaw.id), aliases);
            }
            place.vulns.insert(what(&flaw.id), flaw.status);
        }
    }
    // Without their versions, or each update of a package that is never
    // looked up would be news.
    let unchecked = report.unchecked.iter().map(|item| item.name.clone());
    place.unchecked = report.needs_all.then(|| unchecked.collect());
    let look = Look {
        places: BTreeMap::from([(String::new(), place)]),
        // What a source left open is not gone.
        partial: !report.missing.is_empty(),
        ..Look::default()
    };
    let unsure = report.flaws().filter(|flaw| flaw.exploited.is_none());
    let unsure = doubt(unsure.count());
    Subject {
        target: report.target.clone(),
        key,
        // Of a part that was not looked up, nothing can be said to be gone.
        look: report.error.is_none().then_some(look),
        errors: [&report.error.iter().cloned().collect(), &report.missing]
            .into_iter()
            .flatten()
            .cloned()
            .chain(unsure)
            .collect(),
        // This one holds for everything that was shown before as well.
        notes: report
            .notes
            .iter()
            .filter(|note| *note != components::UNPROVEN)
            .cloned()
            .collect(),
        reports: vec![report],
    }
}

/// All CVEs that are followed go under one name, whichever were asked for.
pub fn vuln_subject(vulns: Vec<Vuln>) -> Subject<Vuln> {
    let place = Place {
        vulns: tiers(&vulns),
        ..Place::default()
    };
    Subject {
        target: "CVEs".into(),
        key: "CVEs".into(),
        look: Some(Look {
            places: BTreeMap::from([(String::new(), place)]),
            partial: true,
            ..Look::default()
        }),
        errors: doubt(unsure(vulns.iter())).into_iter().collect(),
        notes: Vec::new(),
        reports: vulns,
    }
}

/// As `2026-12-25T09:12:33Z`.
fn date(seconds: u64) -> String {
    // Howard Hinnant's `civil_from_days`, for dates after 1970: the year
    // starts in March, so that the leap day comes last.
    let days = seconds / DAY + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (seconds % DAY / 3600, seconds % 3600 / 60, seconds % 60);
    format!("{year}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `3 hours`, as the time from `then` to `now`.
pub fn elapsed(then: u64, now: u64) -> String {
    let seconds = now.saturating_sub(then);
    let amount = |amount: u64, unit| count(usize::try_from(amount).unwrap_or(usize::MAX), unit);
    match seconds {
        0..60 => "less than a minute".into(),
        60..3600 => amount(seconds / 60, "minute"),
        3600..DAY => amount(seconds / 3600, "hour"),
        _ => amount(seconds / DAY, "day"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{Server, TempDir, name_server, sources_with_dns};

    const NOW: u64 = 1_800_000_000;

    fn there(ports: &[u16], vulns: &[(&str, Tier)]) -> Place {
        Place {
            ports: ports.iter().copied().collect(),
            vulns: vulns
                .iter()
                .map(|(id, tier)| (id.to_string(), *tier))
                .collect(),
            ..Place::default()
        }
    }

    fn look(names: &[(&str, State)], places: &[(&str, Place)]) -> Look {
        Look {
            names: names
                .iter()
                .map(|(name, state)| (name.to_string(), *state))
                .collect(),
            places: places
                .iter()
                .map(|(address, place)| (address.to_string(), place.clone()))
                .collect(),
            ..Look::default()
        }
    }

    /// One look after the other, a day apart. Says what changed at each,
    /// after the first.
    fn follow(looks: Vec<Look>) -> Vec<Vec<String>> {
        let dir = TempDir::new();
        let store = Store::new(dir.path(), "test");
        let mut all = Vec::new();
        for (days, look) in (0..).zip(looks) {
            let subject = Subject {
                target: "site.test".to_string(),
                key: "site.test".to_string(),
                look: Some(look),
                errors: Vec::new(),
                notes: Vec::new(),
                reports: vec![()],
            };
            let before = store.read("site.test");
            let (compared, unsaved) = store.compare(subject, before, NOW + days * DAY);
            unsaved.unwrap().save().unwrap();
            assert_eq!(compared.is_compared, days > 0);
            let changes = compared.changes.iter().map(|change| {
                let at = change.at.as_ref().map(|at| format!(" on {at}"));
                let state = match (change.before, change.now) {
                    (Some(before), Some(now)) => format!(": {before} to {now}"),
                    _ => String::new(),
                };
                let how = change.change.label();
                format!("{how} {}{}{state}", change.what, at.unwrap_or_default())
            });
            all.push(changes.collect());
        }
        all.remove(0);
        all
    }

    #[test]
    fn a_cve_is_news_when_it_is_new_or_more_urgent() {
        let at = |vulns: &[(&str, Tier)]| look(&[], &[("1.1.1.1", there(&[], vulns))]);
        let changes = follow(vec![
            at(&[("CVE-1", Tier::Known), ("CVE-2", Tier::Unknown)]),
            at(&[("CVE-1", Tier::HighEpss), ("CVE-2", Tier::Known)]),
            // Below the limit and above it again is not news.
            at(&[("CVE-1", Tier::Known), ("CVE-2", Tier::Known)]),
            at(&[("CVE-1", Tier::HighEpss), ("CVE-2", Tier::Known)]),
            at(&[("CVE-1", Tier::Exploited), ("CVE-3", Tier::Known)]),
        ]);
        assert_eq!(changes[0], ["worse CVE-1 on 1.1.1.1: known to high EPSS"]);
        assert!(changes[1].is_empty() && changes[2].is_empty());
        assert_eq!(
            changes[3],
            [
                "new CVE-3 on 1.1.1.1",
                "worse CVE-1 on 1.1.1.1: high EPSS to exploited",
                "gone CVE-2 on 1.1.1.1",
            ]
        );
    }

    #[test]
    fn an_address_that_comes_and_goes_is_new_only_once() {
        let vulns = [("CVE-1", Tier::Exploited), ("CVE-2", Tier::Known)];
        let first = || look(&[], &[("1.1.1.1", there(&[80], &[]))]);
        let second = |ports: &[u16]| look(&[], &[("2.2.2.2", there(ports, &vulns))]);
        let changes = follow(vec![
            first(),
            second(&[80, 443]),
            first(),
            second(&[80]),
            first(),
        ]);
        // Of what is at a new address, only what is urgent has its own line.
        assert_eq!(changes[0], ["new CVE-1 on 2.2.2.2", "new 2.2.2.2"]);
        assert!(changes[1].is_empty());
        assert_eq!(changes[2], ["gone 443 on 2.2.2.2"]);
        assert!(changes[3].is_empty());
    }

    #[test]
    fn an_address_is_forgotten_after_a_while() {
        let mut looks: Vec<Look> = Vec::new();
        looks.push(look(&[], &[("2.2.2.2", there(&[80], &[]))]));
        looks.extend((0..30).map(|_| look(&[], &[("1.1.1.1", there(&[80], &[]))])));
        looks.push(look(&[], &[("2.2.2.2", there(&[80], &[]))]));
        let changes = follow(looks);
        assert_eq!(changes.last().unwrap()[..], ["new 2.2.2.2"]);
    }

    #[test]
    fn names_are_followed_through_their_states() {
        let changes = follow(vec![
            look(&[("a", State::Online), ("b", State::Online)], &[]),
            // No answer says nothing, and one that never led anywhere is
            // no news.
            look(
                &[
                    ("a", State::Unsure),
                    ("b", State::Dangling),
                    ("c", State::Gone),
                ],
                &[],
            ),
            look(
                &[
                    ("a", State::Gone),
                    ("c", State::Online),
                    ("d", State::Unsure),
                ],
                &[],
            ),
            look(&[("a", State::Skipped), ("d", State::Private)], &[]),
        ]);
        assert_eq!(changes[0], ["changed b: online to dangling"]);
        assert_eq!(
            changes[1],
            ["new c: gone to online", "gone a: online to gone"]
        );
        assert_eq!(changes[2], ["new d"]);
    }

    #[test]
    fn what_was_left_out_the_first_time_is_no_news() {
        let vulns = [("CVE-1", Tier::Exploited), ("CVE-2", Tier::Known)];
        // As without `--all-addresses`, and then with it.
        let one = || Look {
            others: BTreeSet::from(["2.2.2.2".to_string()]),
            ..look(&[], &[("1.1.1.1", there(&[80], &[]))])
        };
        let all = |vulns: &[(&str, Tier)]| {
            let first = ("1.1.1.1", there(&[80], &[]));
            look(&[], &[first, ("2.2.2.2", there(&[80], vulns))])
        };
        let changes = follow(vec![one(), all(&[]), one(), all(&[]), all(&vulns)]);
        assert!(changes[..3].iter().all(Vec::is_empty), "{changes:?}");
        assert_eq!(changes[3].len(), 2);
        // What matters is named, though it may have been there all along.
        let changes = follow(vec![one(), all(&vulns), all(&vulns)]);
        assert_eq!(changes[0], ["new CVE-1 on 2.2.2.2"]);
        assert!(changes[1].is_empty());
    }

    #[test]
    fn a_partial_look_makes_nothing_gone() {
        let followed = |vulns: &[(&str, Tier)]| Look {
            partial: true,
            ..look(&[], &[("", there(&[], vulns))])
        };
        let changes = follow(vec![
            followed(&[("CVE-1", Tier::Known)]),
            followed(&[("CVE-2", Tier::Known)]),
            followed(&[("CVE-1", Tier::Exploited), ("CVE-2", Tier::Known)]),
        ]);
        assert_eq!(changes[0], ["new CVE-2"]);
        assert_eq!(changes[1], ["worse CVE-1: known to exploited"]);
    }

    #[test]
    fn what_cannot_be_read_back_is_said_and_replaced() {
        let dir = TempDir::new();
        let store = Store::new(dir.path(), "ip");
        assert!(store.read("1.1.1.1").error.is_none());
        std::fs::create_dir(dir.path().join("ip")).unwrap();
        for content in ["", "{}", "[1]", "{\"format\":1"] {
            std::fs::write(store.path("1.1.1.1"), content).unwrap();
            let before = store.read("1.1.1.1");
            assert!(before.kept.is_none(), "{content}");
            assert!(before.error.unwrap().contains("nothing to compare"));
        }
    }

    #[test]
    fn targets_have_files_of_their_own() {
        let store = Store::new(Path::new("/state"), "ip");
        let long = "a/".repeat(500);
        let paths = ["a_b", "a/b", "a:b", "../../etc/passwd", "é", &long].map(|t| store.path(t));
        let distinct: BTreeSet<&PathBuf> = paths.iter().collect();
        assert_eq!(distinct.len(), paths.len());
        for path in &paths {
            assert_eq!(path.parent().unwrap(), Path::new("/state/ip"));
            assert!(path.file_name().unwrap().len() < 100);
        }
    }

    #[test]
    fn dates_and_times_are_right() {
        for (seconds, expected) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(date(seconds), expected);
        }
        assert_eq!(elapsed(100, 159), "less than a minute");
        assert_eq!(elapsed(0, 3600), "1 hour");
        assert_eq!(elapsed(0, 3 * DAY + 5), "3 days");
        assert_eq!(elapsed(5, 0), "less than a minute");
    }

    /// Log entries for `names`, as crt.sh gives them.
    fn crtsh(names: &[&str]) -> String {
        let items: Vec<String> = names
            .iter()
            .map(|name| {
                format!(
                    r#"{{"name_value":"{name}","not_before":"2026-01-01T00:00:00","not_after":"2027-01-01T00:00:00"}}"#
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    #[tokio::test]
    async fn a_name_that_leaves_the_logs_is_still_checked() {
        let dir = TempDir::new();
        let store = Store::new(dir.path(), "domain");
        let server = Server::start().await;
        server.answer("/internetdb/1.1.1.1", 200, r#"{"ports":[443]}"#);
        let logs = [&["www.site.test", "old.site.test"][..], &["www.site.test"]];
        let old = ("old.site.test", "A", "1.1.1.1");
        let www = ("www.site.test", "A", "1.1.1.1");
        let mut results = Vec::new();
        for (logged, records) in [
            (logs[0], &[www, old][..]),
            (logs[1], &[www, old]),
            (logs[1], &[www]),
        ] {
            server.replace("/crtsh/json", 200, &crtsh(logged));
            let sources = sources_with_dns(&server, name_server(records).await);
            let before = store.read("site.test");
            let (report, _) = domain::look_up(&sources, "site.test", 9, &before.names()).await;
            let (compared, unsaved) = store.compare(domain_subject(report), before, NOW);
            unsaved.unwrap().save().unwrap();
            assert!(compared.errors.is_empty(), "{:?}", compared.errors);
            results.push(compared.changes);
        }
        assert_eq!(results[1], []);
        assert_eq!(results[2].len(), 1);
        assert_eq!(results[2][0].what, "old.site.test");
        assert_eq!(results[2][0].change, How::Gone);
    }

    #[tokio::test]
    async fn the_addresses_of_a_cdn_do_not_count_for_a_domain() {
        let server = Server::start().await;
        server.answer("/crtsh/json", 200, &crtsh(&["www.site.test"]));
        server.answer(
            "/internetdb/1.1.1.1",
            200,
            r#"{"ports":[443],"tags":["cdn"]}"#,
        );
        server.answer("/internetdb/9.9.9.9", 200, r#"{"ports":[443]}"#);
        let dns = name_server(&[
            ("site.test", "A", "9.9.9.9"),
            ("www.site.test", "A", "1.1.1.1"),
        ])
        .await;
        let sources = sources_with_dns(&server, dns);
        let (report, _) = domain::look_up(&sources, "site.test", 9, &[]).await;
        let look = domain_subject(report).look.unwrap();
        assert_eq!(look.places.keys().collect::<Vec<_>>(), ["9.9.9.9"]);
        assert_eq!(look.names.len(), 2);
    }
}
