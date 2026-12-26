//! Reading lockfiles: which versions of which packages a project is built
//! with.
//!
//! The project may be a stranger's. Whatever is in its files, they must not
//! use up this machine, and nothing in them may be passed over in silence.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use url::Url;

use crate::components::{Request, Unchecked, Wanted, Why};
use crate::files;
use crate::host::name_some;
use crate::sources::osv::Package;
use crate::text::clean;

/// The lockfiles that are read.
const READ: &str = "Cargo.lock, package-lock.json, npm-shrinkwrap.json or packages.lock.json";

/// Lockfiles that are not read, so that they are not passed over in silence.
const NOT_READ: &[&str] = &[
    "bun.lock",
    "bun.lockb",
    "composer.lock",
    "Gemfile.lock",
    "go.sum",
    "Pipfile.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "uv.lock",
    "yarn.lock",
];

/// Directories with other people's projects, or with nothing to find.
const PASSED_OVER: &[&str] = &["node_modules", "target", "vendor"];

/// How deep directories are searched.
const MAX_DEPTH: usize = 12;

/// Largest lockfile that is read, in bytes. Those of large projects have one
/// or two MiB.
const MAX_LOCKFILE: u64 = 16 * 1024 * 1024;

/// Most that is read of all lockfiles together.
const MAX_IN_ALL: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Cargo,
    Npm,
    NuGet,
}

impl Kind {
    fn of(path: &Path) -> Option<Kind> {
        match path.file_name()?.to_str()? {
            "Cargo.lock" => Some(Kind::Cargo),
            "package-lock.json" | "npm-shrinkwrap.json" => Some(Kind::Npm),
            // One for each project, when a directory has several.
            name if name.starts_with("packages.") && name.ends_with(".lock.json") => {
                Some(Kind::NuGet)
            }
            _ => None,
        }
    }
}

/// The lockfiles found, and what to say of the search.
#[derive(Debug, Default)]
pub struct Found {
    pub lockfiles: Vec<PathBuf>,
    /// Lockfiles of a kind that is not read.
    unread: Vec<PathBuf>,
    /// Projects without a lockfile.
    unlocked: Vec<PathBuf>,
    /// Directories that could not be searched, and why.
    unsearched: Vec<String>,
}

impl Found {
    /// What the reader should know was passed over.
    pub fn notes(&self) -> Vec<String> {
        let paths = |paths: &[PathBuf]| -> Vec<String> {
            paths
                .iter()
                .map(|path| clean(&path.display().to_string()))
                .collect()
        };
        [
            (
                "These lockfiles are of a kind that is not read",
                paths(&self.unread),
            ),
            (
                "These projects have no lockfile (`dotnet restore --use-lock-file` writes one)",
                paths(&self.unlocked),
            ),
            (
                "These directories were not searched",
                self.unsearched.clone(),
            ),
        ]
        .into_iter()
        .filter(|(_, items)| !items.is_empty())
        .map(|(what, items)| format!("{what}: {}.", name_some(&items)))
        .collect()
    }
}

/// The lockfiles at `paths`, each of which is one or a directory to search.
pub fn find(paths: &[PathBuf]) -> Result<Found, String> {
    let mut found = Found::default();
    for path in paths {
        let is_dir = fs::metadata(path)
            .map_err(|error| format!("cannot read {}: {error}", shown(path)))?
            .is_dir();
        if is_dir {
            let mut there = Found::default();
            search(path, MAX_DEPTH, &mut there);
            if there.lockfiles.is_empty() {
                let mut error = format!("there is no {READ} in {}", shown(path));
                for note in there.notes() {
                    error.push_str(&format!("\n{note}"));
                }
                return Err(error);
            }
            found.lockfiles.append(&mut there.lockfiles);
            found.unread.append(&mut there.unread);
            found.unlocked.append(&mut there.unlocked);
            found.unsearched.append(&mut there.unsearched);
        } else if Kind::of(path).is_some() {
            found.lockfiles.push(path.clone());
        } else {
            return Err(format!(
                "{} is not a lockfile that can be read, such as {READ}",
                shown(path)
            ));
        }
    }
    let mut seen = BTreeSet::new();
    found.lockfiles.retain(|path| seen.insert(key(path)));
    Ok(found)
}

/// A path as it can go into a message, which is not cleaned as a whole when
/// it has several lines.
fn shown(path: &Path) -> String {
    clean(&path.display().to_string())
}

/// The same for every way to write the path of a file.
pub fn key(path: &Path) -> String {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    path.display().to_string()
}

fn search(dir: &Path, depth: usize, found: &mut Found) {
    let entries = fs::read_dir(dir).and_then(|entries| entries.collect::<Result<Vec<_>, _>>());
    let mut entries = match entries {
        Ok(entries) => entries,
        Err(error) => {
            let reason = format!("{} ({error})", shown(dir));
            found.unsearched.push(reason);
            return;
        }
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    let is_nuget = |entry: &fs::DirEntry| Kind::of(&entry.path()) == Some(Kind::NuGet);
    let has_nuget_lockfile = entries.iter().any(is_nuget);
    for entry in entries {
        let (path, name) = (entry.path(), entry.file_name());
        let name = name.to_string_lossy();
        // A link is neither, so that the search cannot go round in circles.
        let kind = entry.file_type();
        if kind.as_ref().is_ok_and(fs::FileType::is_dir) {
            if !name.starts_with('.') && !PASSED_OVER.contains(&&*name) && depth > 0 {
                search(&path, depth - 1, found);
            }
        } else if Kind::of(&path).is_some() {
            found.lockfiles.push(path);
        } else if NOT_READ.contains(&&*name) {
            found.unread.push(path);
        } else if name.ends_with(".csproj") && !has_nuget_lockfile {
            found.unlocked.push(path);
        }
    }
}

/// Where a package is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    /// The registry that everyone uses. The names of all others are nobody's
    /// business, and may mean something else there.
    Public,
    /// Another registry, which may be a copy of that one.
    OtherRegistry,
    /// The lockfile does not say.
    Unstated,
    /// A repository, a file, or an address of its own.
    Elsewhere,
}

/// A package that a lockfile names.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Locked {
    name: String,
    version: Option<String>,
    origin: Origin,
}

/// What to do about packages that are not known to be from the public
/// registry.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Whether the run is fine without them.
    pub allow_unchecked: bool,
    /// Whether to look them up there all the same, if they are from another
    /// registry or it is not said from where.
    pub assume_public: bool,
}

/// What each of the lockfiles at `paths` says to look up. One that cannot be
/// read is an error of its own.
pub fn read_all(paths: &[PathBuf], options: Options) -> Vec<Request> {
    let mut left = MAX_IN_ALL;
    let read_one = |path: &PathBuf| {
        let content = content(path).and_then(|content| {
            left = left
                .checked_sub(content.len())
                .ok_or_else(|| io::Error::other("all lockfiles together have more than is read"))?;
            Ok(content)
        });
        match content {
            Ok(content) => read(path, &files::decode(&content), options),
            Err(error) => failed(path, format!("cannot read the file: {error}")),
        }
    };
    paths.iter().map(read_one).collect()
}

fn content(path: &Path) -> io::Result<Vec<u8>> {
    // By its name, a lockfile can lead to anything: a device that never ends,
    // or a pipe that nobody writes to.
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("it is not a regular file"));
    }
    files::read_all(fs::File::open(path)?, MAX_LOCKFILE)
}

fn target(path: &Path) -> String {
    let shown = path.strip_prefix(".").unwrap_or(path);
    shown.display().to_string()
}

fn failed(path: &Path, error: String) -> Request {
    Request {
        target: target(path),
        error: Some(error),
        ..Request::default()
    }
}

/// What the lockfile at `path`, with `text` in it, says to look up.
fn read(path: &Path, text: &str, options: Options) -> Request {
    let (ecosystem, locked) = match Kind::of(path) {
        Some(Kind::Cargo) => ("crates.io", cargo(text)),
        Some(Kind::Npm) => ("npm", npm(text)),
        Some(Kind::NuGet) => ("NuGet", nuget(text)),
        None => ("", Err("not a lockfile that is known here".to_string())),
    };
    let locked: BTreeSet<Locked> = match locked {
        Ok(locked) => locked.into_iter().collect(),
        Err(error) => return failed(path, format!("cannot make sense of the file: {error}")),
    };
    let mut request = Request {
        target: target(path),
        needs_all: !options.allow_unchecked,
        ..Request::default()
    };
    for Locked {
        name,
        version,
        origin,
    } in locked
    {
        let why = match origin {
            Origin::Elsewhere => Some(Why::Elsewhere),
            Origin::OtherRegistry if !options.assume_public => Some(Why::OtherRegistry),
            Origin::Unstated if !options.assume_public => Some(Why::Unstated),
            _ => None,
        };
        match (why, version) {
            (None, Some(version)) => request.wanted.push(Wanted {
                packages: vec![Package::new(ecosystem, &name, &version)],
                name,
                version,
                at: Vec::new(),
                old: None,
                is_distributed: false,
            }),
            (why, version) => request.unchecked.push(Unchecked {
                why: why.unwrap_or(Why::NoVersion),
                name,
                version,
            }),
        }
    }
    request.unchecked.sort();
    request
}

/// Says why `unchecked` makes the run fail, and what there is to do about it.
pub fn unchecked_note<'a>(unchecked: impl Iterator<Item = &'a Unchecked>) -> Option<String> {
    let (mut all, mut can_be) = (0, 0);
    for item in unchecked {
        all += 1;
        can_be += usize::from(matches!(item.why, Why::OtherRegistry | Why::Unstated));
    }
    let mut note = match all {
        0 => return None,
        1 => "1 package was not checked".to_string(),
        many => format!("{many} packages were not checked"),
    };
    note.push_str(", which makes the exit code 1 (--allow-unchecked accepts that).");
    if can_be > 0 {
        let which = match (can_be, all) {
            (1, 1) => "it".to_string(),
            (can_be, all) if can_be == all => "them".to_string(),
            (can_be, _) => format!("{can_be} of them"),
        };
        note.push_str(&format!(
            " --assume-public looks {which} up as if from the public registry, which tells \
             OSV the names."
        ));
    }
    Some(note)
}

#[derive(Deserialize)]
struct CargoLock {
    #[serde(default)]
    package: Vec<CargoPackage>,
}

#[derive(Deserialize)]
struct CargoPackage {
    name: String,
    version: String,
    source: Option<String>,
}

fn cargo(text: &str) -> Result<Vec<Locked>, String> {
    let lock: CargoLock = toml::from_str(text).map_err(|error| error.message().to_string())?;
    let packages = lock.package.into_iter();
    Ok(packages
        .filter_map(|package| {
            // One without a source is a part of the project itself.
            let source = package.source?;
            let is_registry = source.starts_with("registry+") || source.starts_with("sparse+");
            Some(Locked {
                name: package.name,
                version: Some(package.version),
                origin: match source.as_str() {
                    "registry+https://github.com/rust-lang/crates.io-index"
                    | "sparse+https://index.crates.io/" => Origin::Public,
                    _ if is_registry => Origin::OtherRegistry,
                    _ => Origin::Elsewhere,
                },
            })
        })
        .collect())
}

fn json<T: DeserializeOwned>(text: &str) -> Result<T, String> {
    serde_json::from_str(text).map_err(|error| error.to_string())
}

#[derive(Deserialize)]
struct NpmLock {
    /// By where they are installed. Since version 2 of the format.
    packages: Option<BTreeMap<String, NpmPackage>>,
    /// By name, with those of their own within. Until version 2.
    dependencies: Option<BTreeMap<String, NpmDependency>>,
    /// Not there in files from before npm 5.
    #[serde(rename = "lockfileVersion")]
    version: Option<Value>,
}

#[derive(Deserialize)]
struct NpmPackage {
    /// Given when it is not the one it is installed as.
    name: Option<String>,
    version: Option<String>,
    /// An address, or `false`.
    resolved: Option<Value>,
    #[serde(default)]
    link: bool,
    #[serde(default, rename = "inBundle")]
    in_bundle: bool,
}

#[derive(Deserialize)]
struct NpmDependency {
    version: Option<String>,
    resolved: Option<Value>,
    #[serde(default)]
    bundled: bool,
    dependencies: Option<BTreeMap<String, NpmDependency>>,
}

/// A package as either format has it.
struct NpmEntry {
    /// The directory it is installed in.
    place: String,
    name: String,
    version: Option<String>,
    address: Option<String>,
    /// Whether it comes within the package above it.
    in_bundle: bool,
}

fn npm(text: &str) -> Result<Vec<Locked>, String> {
    let lock: NpmLock = json(text)?;
    let mut entries = Vec::new();
    match (lock.packages, lock.dependencies) {
        (Some(packages), _) => entries.extend(npm_packages(packages)),
        (None, Some(dependencies)) => npm_dependencies(dependencies, "", &mut entries),
        (None, None) if lock.version.is_none() => {
            return Err("it has neither packages nor a version of its format".into());
        }
        (None, None) => {}
    }

    let mut origins = NpmOrigins::default();
    let mut locked = Vec::new();
    // Those with an address first, as they tell of those without.
    let (with, without): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|entry| entry.address.is_some());
    for entry in with {
        let address = npm_address(&entry.address.unwrap_or_default());
        origins.add(entry.place, &entry.name, address.origin);
        let stated = Locked {
            name: entry.name,
            version: entry.version,
            origin: address.origin,
        };
        // npm installs what is at the address, whatever else the lockfile
        // says that it is.
        let there = address.package.map(|(name, version)| Locked {
            name,
            version: Some(version),
            origin: address.origin,
        });
        match there {
            Some(there) if there == stated || stated.version.is_none() => locked.push(there),
            there => {
                locked.extend(there);
                locked.push(stated);
            }
        }
    }
    for entry in without {
        locked.push(Locked {
            origin: origins.of(&entry),
            name: entry.name,
            version: entry.version,
        });
    }
    Ok(locked)
}

fn npm_packages(packages: BTreeMap<String, NpmPackage>) -> impl Iterator<Item = NpmEntry> {
    packages.into_iter().filter_map(|(place, package)| {
        // The project itself and its parts are not under one.
        let (_, installed_as) = place.rsplit_once("node_modules/")?;
        let name = package.name.unwrap_or_else(|| installed_as.to_string());
        (!package.link).then_some(NpmEntry {
            name,
            version: package.version,
            address: text_in(package.resolved),
            in_bundle: package.in_bundle,
            place,
        })
    })
}

fn npm_dependencies(
    dependencies: BTreeMap<String, NpmDependency>,
    above: &str,
    entries: &mut Vec<NpmEntry>,
) {
    for (installed_as, dependency) in dependencies {
        let place = format!("{above}node_modules/{installed_as}");
        let within = dependency.dependencies.unwrap_or_default();
        npm_dependencies(within, &format!("{place}/"), entries);

        let stated = dependency.version;
        // `npm:real-name@1.2.3` for one that is installed as another.
        let alias = stated.as_deref().and_then(|stated| {
            let (name, version) = stated.strip_prefix("npm:")?.rsplit_once('@')?;
            Some((name.to_string(), version.to_string()))
        });
        let is_version = |stated: &String| stated.starts_with(|c: char| c.is_ascii_digit());
        let resolved = text_in(dependency.resolved);
        let (name, version, address) = match (alias, stated) {
            (Some((name, version)), _) => (name, Some(version), resolved),
            (None, Some(stated)) if !is_version(&stated) => {
                // A directory that is a part of the project, as a link is.
                if is_directory(&stated) {
                    continue;
                }
                // It is the address of an archive or a repository.
                (installed_as, None, Some(stated))
            }
            (None, stated) => (installed_as, stated, resolved),
        };
        entries.push(NpmEntry {
            place,
            name,
            version,
            address,
            in_bundle: dependency.bundled,
        });
    }
}

fn text_in(value: Option<Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) => Some(text),
        _ => None,
    }
}

fn is_directory(address: &str) -> bool {
    let archives = [".tgz", ".tar.gz", ".tar"];
    let is_archive = archives.iter().any(|end| address.ends_with(end));
    address.starts_with("file:") && !is_archive
}

/// What there is at an address that npm installs from.
struct NpmAddress {
    origin: Origin,
    /// The name and the version, for one of the public registry.
    package: Option<(String, String)>,
}

fn npm_address(address: &str) -> NpmAddress {
    const HOSTS: [&str; 2] = ["registry.npmjs.org", "registry.yarnpkg.com"];
    let of = |origin| NpmAddress {
        origin,
        package: None,
    };
    // Read as npm does, for which there are many ways to write the same one.
    let url = match Url::parse(address) {
        Ok(url) if matches!(url.scheme(), "https" | "http") => url,
        _ => return of(Origin::Elsewhere),
    };
    let host = url.host_str().unwrap_or_default();
    if HOSTS.contains(&host.trim_end_matches('.')) && url.port().is_none() {
        // Without a package that it is known to lead to, it could be any.
        return match npm_archive(url.path()) {
            Some(package) => NpmAddress {
                origin: Origin::Public,
                package: Some(package),
            },
            None => of(Origin::Elsewhere),
        };
    }
    // How registries call the archive of a package.
    match url.path().contains("/-/") {
        true => of(Origin::OtherRegistry),
        false => of(Origin::Elsewhere),
    }
}

/// The name and version in `/@scope/name/-/name-1.2.3.tgz`.
fn npm_archive(path: &str) -> Option<(String, String)> {
    let path = unescape(path)?;
    let (name, file) = path.strip_prefix('/')?.split_once("/-/")?;
    let base = match name.split_once('/') {
        Some((scope, base)) if scope.len() > 1 && scope.starts_with('@') => base,
        Some(_) => return None,
        None => name,
    };
    let version = file.strip_prefix(base)?.strip_prefix('-')?;
    let version = version.strip_suffix(".tgz")?;
    let is_plain = |text: &str| {
        let is_plain = |c: char| c.is_ascii_graphic() && !matches!(c, '/' | '\\' | '%' | '?' | '#');
        !text.is_empty() && text.chars().all(is_plain)
    };
    let is_version = version.starts_with(|c: char| c.is_ascii_digit()) && is_plain(version);
    (is_version && is_plain(base)).then(|| (name.to_string(), version.to_string()))
}

/// `text` with the characters that are written as `%2f` in an address.
fn unescape(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut parts = text.split('%');
    bytes.extend_from_slice(parts.next()?.as_bytes());
    for part in parts {
        bytes.push(u8::from_str_radix(part.get(..2)?, 16).ok()?);
        bytes.extend_from_slice(&part.as_bytes()[2..]);
    }
    String::from_utf8(bytes).ok()
}

/// What the packages with an address say of those without. npm can be told to
/// leave all addresses out, and has been known to lose some.
#[derive(Default)]
struct NpmOrigins {
    by_place: HashMap<String, Origin>,
    /// The scopes that have packages in the public registry.
    scopes: HashSet<String>,
    has_public: bool,
    has_other: bool,
}

impl NpmOrigins {
    fn add(&mut self, place: String, name: &str, origin: Origin) {
        self.by_place.insert(place, origin);
        match origin {
            Origin::Public => {
                self.has_public = true;
                self.scopes.extend(scope(name).map(str::to_string));
            }
            Origin::OtherRegistry => self.has_other = true,
            Origin::Unstated | Origin::Elsewhere => {}
        }
    }

    fn of(&self, entry: &NpmEntry) -> Origin {
        // What comes within a package is from where that is from.
        if entry.in_bundle {
            let mut place = entry.place.as_str();
            while let Some((above, _)) = place.rsplit_once("/node_modules/") {
                if let Some(origin) = self.by_place.get(above) {
                    return *origin;
                }
                place = above;
            }
        }
        // A scope belongs to someone, who uses one registry for it. Names
        // without one are private only where there is a registry for them.
        let is_public = match scope(&entry.name) {
            Some(scope) => self.scopes.contains(scope),
            None => self.has_public && !self.has_other,
        };
        match is_public {
            true => Origin::Public,
            false => Origin::Unstated,
        }
    }
}

/// `@scope` for `@scope/name`.
fn scope(name: &str) -> Option<&str> {
    let (scope, _) = name.split_once('/')?;
    scope.starts_with('@').then_some(scope)
}

#[derive(Deserialize)]
struct NuGetLock {
    /// By what the project is built for, and then by name.
    dependencies: BTreeMap<String, BTreeMap<String, NuGetPackage>>,
}

#[derive(Deserialize)]
struct NuGetPackage {
    #[serde(rename = "type")]
    kind: String,
    resolved: Option<String>,
}

fn nuget(text: &str) -> Result<Vec<Locked>, String> {
    let lock: NuGetLock = json(text)?;
    let packages = lock.dependencies.into_values().flatten();
    Ok(packages
        .filter(|(_, package)| !package.kind.eq_ignore_ascii_case("project"))
        .map(|(name, package)| Locked {
            name,
            version: package.resolved,
            // The file does not say where a package is from.
            origin: Origin::Public,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    /// The packages to look up, and after them the ones not to.
    fn packages(file: &str, text: &str) -> (Vec<String>, Vec<String>) {
        let request = read(Path::new(file), text, Options::default());
        assert_eq!(request.error, None);
        let wanted = request.wanted.iter().map(|wanted| {
            let package = &wanted.packages[0];
            format!("{} {} {}", package.ecosystem, package.name, package.version)
        });
        let unchecked = request
            .unchecked
            .iter()
            .map(|item| format!("{} ({})", item.name, item.why.label()));
        (wanted.collect(), unchecked.collect())
    }

    #[test]
    fn cargo_lockfiles_are_read() {
        let text = r#"
version = 4
[[package]]
name = "mine"
version = "0.1.0"
dependencies = ["serde"]
[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"
[[package]]
name = "sparse"
version = "2.0.0"
source = "sparse+https://index.crates.io/"
[[package]]
name = "forked"
version = "1.0.0"
source = "git+https://github.com/someone/forked#0123"
[[package]]
name = "internal"
version = "1.0.0"
source = "registry+https://crates.corp.test/index"
"#;
        let (wanted, unchecked) = packages("a/Cargo.lock", text);
        assert_eq!(
            wanted,
            ["crates.io serde 1.0.200", "crates.io sparse 2.0.0"]
        );
        assert_eq!(
            unchecked,
            [
                "internal (from another registry)",
                "forked (not from a registry)"
            ]
        );
    }

    #[test]
    fn npm_lockfiles_are_read_by_where_things_are_installed() {
        let text = r#"{"name":"mine","lockfileVersion":3,"packages":{
            "":{"name":"mine","version":"1.0.0"},
            "packages/part":{"version":"1.0.0"},
            "node_modules/part":{"resolved":"packages/part","link":true},
            "node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
            "node_modules/a/node_modules/@scope/b":{"version":"2.0.0","dev":true,"resolved":"https://registry.npmjs.org/@scope/b/-/b-2.0.0.tgz"},
            "node_modules/other-name":{"name":"real","version":"3.0.0","resolved":"https://registry.yarnpkg.com/real/-/real-3.0.0.tgz"},
            "node_modules/private":{"version":"1.0.0","resolved":"https://npm.corp.test/private-1.0.0.tgz"},
            "node_modules/near":{"version":"1.0.0","resolved":"https://registry.npmjs.org.evil.test/near.tgz"},
            "node_modules/repo":{"version":"1.0.0","resolved":"git+ssh://git@github.com/a/repo.git#01"},
            "node_modules/lodash2/node_modules/lodash":{"version":"4.17.20"}}}"#;
        for name in ["package-lock.json", "npm-shrinkwrap.json"] {
            let (wanted, unchecked) = packages(name, text);
            assert_eq!(
                wanted,
                ["npm @scope/b 2.0.0", "npm lodash 4.17.20", "npm real 3.0.0"]
            );
            assert_eq!(
                unchecked,
                [
                    "near (not from a registry)",
                    "private (not from a registry)",
                    "repo (not from a registry)"
                ]
            );
        }
    }

    /// An npm lockfile with these packages, each as its directory under
    /// `node_modules` and what is said of it.
    fn npm_lock(packages: &[(&str, &str)]) -> String {
        let packages: Vec<String> = packages
            .iter()
            .map(|(place, about)| format!(r#""node_modules/{place}":{{{about}}}"#))
            .collect();
        format!(
            r#"{{"lockfileVersion":3,"packages":{{{}}}}}"#,
            packages.join(",")
        )
    }

    #[test]
    fn the_public_registry_is_known_however_it_is_written() {
        for address in [
            "https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
            "https://registry.npmjs.org:443/lodash/-/lodash-4.17.4.tgz",
            "http://registry.npmjs.org:80/lodash/-/lodash-4.17.4.tgz",
            "HTTPS://Registry.NPMJS.org./lodash/-/lodash-4.17.4.tgz",
            "https://me:pw@registry.npmjs.org/lodash/-/lodash-4.17.4.tgz",
            "https:\\\\registry.npmjs.org/x/../%6codash/-/lodash-4.17.4.tgz?a#b",
            "https://registry.yarnpkg.com/lodash/-/lodash-4.17.4.tgz",
        ] {
            let about = format!(r#""version":"4.17.4","resolved":"{address}""#);
            let text = npm_lock(&[("lodash", &about)]);
            let (wanted, unchecked) = packages("package-lock.json", &text);
            assert_eq!(wanted, ["npm lodash 4.17.4"], "{address}");
            assert!(unchecked.is_empty(), "{address}");
        }
        for (address, why) in [
            (
                "https://npm.corp.test/lodash/-/lodash-4.17.4.tgz",
                "from another registry",
            ),
            (
                "https://registry.npmjs.org:8443/lodash/-/lodash-4.17.4.tgz",
                "from another registry",
            ),
            (
                "https://registry.npmjs.org.evil.test/lodash.tgz",
                "not from a registry",
            ),
            // It cannot be told what this would be.
            (
                "https://registry.npmjs.org/lodash/-/other-4.17.4.tgz",
                "not from a registry",
            ),
            (
                "https://registry.npmjs.org/a/b/-/b-4.17.4.tgz",
                "not from a registry",
            ),
            ("https://registry.npmjs.org/", "not from a registry"),
            (
                "git+ssh://git@github.com/a/lodash.git#01",
                "not from a registry",
            ),
            ("file:lodash.tgz", "not from a registry"),
            ("", "not from a registry"),
        ] {
            let about = format!(r#""version":"4.17.4","resolved":"{address}""#);
            let text = npm_lock(&[("lodash", &about)]);
            let (wanted, unchecked) = packages("package-lock.json", &text);
            assert!(wanted.is_empty(), "{address}");
            assert_eq!(unchecked, [format!("lodash ({why})")], "{address}");
        }
    }

    #[test]
    fn what_is_at_an_address_counts_and_not_only_what_is_said_of_it() {
        let address = r#""resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.4.tgz""#;
        for (about, expected) in [
            (
                format!(r#""version":"4.17.21",{address}"#),
                &["npm lodash 4.17.21", "npm lodash 4.17.4"][..],
            ),
            (
                format!(r#""name":"fine","version":"1.0.0",{address}"#),
                &["npm fine 1.0.0", "npm lodash 4.17.4"],
            ),
            (address.to_string(), &["npm lodash 4.17.4"]),
        ] {
            let (wanted, unchecked) =
                packages("package-lock.json", &npm_lock(&[("lodash", &about)]));
            assert_eq!(wanted, expected);
            assert!(unchecked.is_empty());
        }
        // Nor is one left out that nothing is said of.
        let (_, unchecked) = packages(
            "package-lock.json",
            &npm_lock(&[("x", r#""optional":true"#)]),
        );
        assert_eq!(unchecked, ["x (the lockfile does not say from where)"]);
    }

    #[test]
    fn names_that_may_be_private_are_not_looked_up() {
        let public = |name: &str| {
            let base = name.rsplit('/').next().unwrap();
            format!(
                r#""version":"1.0.0","resolved":"https://registry.npmjs.org/{name}/-/{base}-1.0.0.tgz""#
            )
        };
        let private =
            r#""version":"1.0.0","resolved":"https://npm.corp.test/@acme/a/-/a-1.0.0.tgz""#;
        let (none, bundled) = (
            r#""version":"1.0.0""#,
            r#""version":"1.0.0","inBundle":true"#,
        );
        let unstated = |name: &str| format!("{name} (the lockfile does not say from where)");
        for (packages, wanted, unchecked) in [
            // With nothing to go by, any of them could be.
            (
                vec![("a", none), ("@acme/b", none)],
                vec![],
                vec![unstated("@acme/b"), unstated("a")],
            ),
            (
                vec![
                    ("@babel/core", public("@babel/core").as_str()),
                    ("@babel/types", none),
                    ("@acme/b", none),
                    ("c", none),
                ],
                vec!["@babel/core", "@babel/types", "c"],
                vec![unstated("@acme/b")],
            ),
            (
                vec![
                    ("x", public("x").as_str()),
                    ("@acme/a", private),
                    ("c", none),
                ],
                vec!["x"],
                vec!["@acme/a (from another registry)".to_string(), unstated("c")],
            ),
            // One that comes within another is as public as that is.
            (
                vec![
                    ("x", public("x").as_str()),
                    ("x/node_modules/@acme/b", bundled),
                    ("x/node_modules/@acme/b/node_modules/@acme/c", bundled),
                    ("@acme/a", private),
                    ("@acme/a/node_modules/d", bundled),
                ],
                vec!["@acme/b", "@acme/c", "x"],
                vec![
                    "@acme/a (from another registry)".to_string(),
                    "d (from another registry)".to_string(),
                ],
            ),
        ] {
            let found = super::tests::packages("package-lock.json", &npm_lock(&packages));
            let wanted: Vec<String> = wanted
                .iter()
                .map(|name| format!("npm {name} 1.0.0"))
                .collect();
            assert_eq!(found, (wanted, unchecked));
        }
        let options = Options {
            assume_public: true,
            allow_unchecked: true,
        };
        let text = npm_lock(&[("@acme/a", private), ("c", none), ("d", "")]);
        let request = read(Path::new("package-lock.json"), &text, options);
        assert_eq!((request.wanted.len(), request.unchecked.len()), (2, 1));
        assert!(!request.needs_all);
    }

    #[test]
    fn what_was_not_checked_is_said_with_what_to_do() {
        let item = |why| Unchecked {
            why,
            name: "x".into(),
            version: None,
        };
        let note = |whys: &[Why]| {
            let items: Vec<Unchecked> = whys.iter().map(|why| item(*why)).collect();
            unchecked_note(items.iter())
        };
        assert_eq!(note(&[]), None);
        let one = note(&[Why::Unstated]).unwrap();
        assert!(one.starts_with("1 package was not checked, which makes the exit code 1"));
        assert!(one.contains("looks it up as if"), "{one}");
        let some = note(&[Why::Elsewhere, Why::OtherRegistry, Why::NoVersion]).unwrap();
        assert!(some.contains("looks 1 of them up as if"), "{some}");
        assert!(!note(&[Why::Elsewhere]).unwrap().contains("--assume-public"));
    }

    #[test]
    fn old_npm_lockfiles_are_read_all_the_way_down() {
        let text = r#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                 "dependencies":{"b":{"version":"2.0.0","bundled":true}}},
            "c":{"version":"npm:@scope/real@3.0.0","resolved":"https://registry.npmjs.org/@scope/real/-/real-3.0.0.tgz"},
            "d":{"version":"git+https://github.com/x/d.git#01"},
            "e":{"version":"file:../e"},
            "f":{"version":"file:f.tgz"},
            "g":{"version":"https://registry.npmjs.org/real/-/real-4.0.0.tgz"},
            "h":{"version":"5.0.0","resolved":false}}}"#;
        let (wanted, unchecked) = packages("package-lock.json", text);
        assert_eq!(
            wanted,
            [
                "npm @scope/real 3.0.0",
                "npm a 1.0.0",
                "npm b 2.0.0",
                "npm h 5.0.0",
                "npm real 4.0.0"
            ]
        );
        // `e` is a directory, and so a part of the project.
        assert_eq!(
            unchecked,
            ["d (not from a registry)", "f (not from a registry)"]
        );
    }

    #[test]
    fn a_shrinkwrap_from_before_npm_5_is_read() {
        let text = r#"{"name":"mine","version":"1.0.0","dependencies":{
            "ajv":{"version":"4.1.7","from":"ajv@4.1.7","resolved":"https://registry.npmjs.org/ajv/-/ajv-4.1.7.tgz"}}}"#;
        let (wanted, unchecked) = packages("npm-shrinkwrap.json", text);
        assert_eq!(
            (&wanted[..], unchecked.len()),
            (&["npm ajv 4.1.7".to_string()][..], 0)
        );
    }

    #[test]
    fn nuget_lockfiles_are_read_for_every_framework() {
        let text = r#"{"version":1,"dependencies":{
            "net8.0":{
                "Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1","contentHash":"x"},
                "mine.core":{"type":"Project","dependencies":{"Serilog":"[3.0.0, )"}}},
            "net8.0/linux-x64":{"Serilog":{"type":"Transitive","resolved":"3.0.0"}},
            "netstandard2.0":{"Newtonsoft.Json":{"type":"CentralTransitive","resolved":"12.0.1"},"Odd":{"type":"Direct"}}}}"#;
        for name in ["packages.lock.json", "packages.Mine.Api.lock.json"] {
            let (wanted, unchecked) = packages(name, text);
            assert_eq!(
                wanted,
                ["NuGet Newtonsoft.Json 12.0.1", "NuGet Serilog 3.0.0"]
            );
            assert_eq!(unchecked, ["Odd (no version)"]);
        }
    }

    #[test]
    fn a_file_that_makes_no_sense_is_an_error() {
        for (name, text) in [
            ("Cargo.lock", "[[package]]\nname = 1"),
            ("Cargo.lock", "<<<<<<< HEAD"),
            ("package-lock.json", ""),
            ("package-lock.json", r#"{"name":"mine"}"#),
            ("packages.lock.json", r#"{"version":1}"#),
        ] {
            let request = read(Path::new(name), text, Options::default());
            assert!(
                request.error.is_some() && request.wanted.is_empty(),
                "{text}"
            );
        }
        // A project without any is fine.
        let request = read(Path::new("Cargo.lock"), "version = 4", Options::default());
        assert!(request.error.is_none());
    }

    #[test]
    fn one_that_cannot_be_read_does_not_stop_the_others() {
        let dir = TempDir::new();
        let at = |name: &str| dir.path().join(name).join("Cargo.lock");
        for name in ["empty", "large", "link", "missing", "device"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        fs::write(at("empty"), "version = 4").unwrap();
        let large = fs::File::create(at("large")).unwrap();
        large.set_len(MAX_LOCKFILE + 1).unwrap();
        let mut expected = vec![("empty", None), ("large", Some("more than the 16 MiB"))];
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(at("empty"), at("link")).unwrap();
            symlink(dir.path().join("nothing"), at("missing")).unwrap();
            symlink("/dev/zero", at("device")).unwrap();
            expected.extend([
                ("link", None),
                ("missing", Some("No such file")),
                ("device", Some("not a regular file")),
            ]);
        }
        expected.sort();
        let found = find(&[dir.path().into()]).unwrap();
        let requests = read_all(&found.lockfiles, Options::default());
        // The link leads to one that is there already.
        expected.retain(|(name, _)| *name != "link");
        assert_eq!(requests.len(), expected.len());
        for (request, (name, error)) in requests.iter().zip(expected) {
            let found = request.error.as_deref();
            assert!(
                error.map_or(found.is_none(), |error| found.unwrap().contains(error)),
                "{name}: {found:?}"
            );
        }
    }

    #[test]
    fn a_directory_with_many_projects_is_searched_at_once() {
        let dir = TempDir::new();
        for number in 0..3000 {
            fs::write(dir.path().join(format!("{number}.csproj")), "").unwrap();
        }
        let started = std::time::Instant::now();
        assert!(find(&[dir.path().into()]).is_err());
        assert!(started.elapsed().as_secs() < 4, "{:?}", started.elapsed());
    }

    #[test]
    fn directories_are_searched_and_what_is_passed_over_is_said() {
        let dir = TempDir::new();
        let root = dir.path();
        for file in [
            "Cargo.lock",
            "web/package-lock.json",
            "web/node_modules/x/package-lock.json",
            "web/yarn.lock",
            "target/Cargo.lock",
            ".git/Cargo.lock",
            "api/Api.csproj",
            "lib/Lib.csproj",
            "lib/packages.lock.json",
        ] {
            let path = root.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "").unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(root, root.join("web/again")).unwrap();

        // Twice, and once more by itself, is still once.
        let paths = [root.into(), root.join("web/.."), root.join("Cargo.lock")];
        let found = find(&paths).unwrap();
        let names: Vec<_> = found
            .lockfiles
            .iter()
            .map(|path| path.strip_prefix(root).unwrap().to_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "Cargo.lock",
                "lib/packages.lock.json",
                "web/package-lock.json"
            ]
        );
        let notes = find(&[root.into()]).unwrap().notes();
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("yarn.lock") && notes[1].contains("Api.csproj"));
        assert!(!notes[1].contains("Lib.csproj"));
    }

    #[test]
    fn nothing_to_read_is_an_error_that_says_why() {
        let dir = TempDir::new();
        fs::write(dir.path().join("yarn.lock"), "").unwrap();
        let error = find(&[dir.path().into()]).unwrap_err();
        assert!(error.contains("no Cargo.lock") && error.contains("yarn.lock"));
        let error = find(&[dir.path().join("yarn.lock")]).unwrap_err();
        assert!(error.contains("is not a lockfile that can be read"));
        assert!(find(&[dir.path().join("missing")]).is_err());
    }
}
