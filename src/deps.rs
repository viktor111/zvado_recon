//! Reading lockfiles: which versions of which packages a project is built
//! with.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::components::{Request, Unchecked, Wanted, Why};
use crate::host::name_some;
use crate::sources::osv::Package;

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
                .map(|path| path.display().to_string())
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
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?
            .is_dir();
        if is_dir {
            let mut there = Found::default();
            search(path, MAX_DEPTH, &mut there);
            if there.lockfiles.is_empty() {
                let mut error = format!("there is no {READ} in {}", path.display());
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
                path.display()
            ));
        }
    }
    let mut seen = BTreeSet::new();
    found.lockfiles.retain(|path| seen.insert(key(path)));
    Ok(found)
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
            let reason = format!("{} ({error})", dir.display());
            found.unsearched.push(reason);
            return;
        }
    };
    entries.sort_by_key(fs::DirEntry::file_name);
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
        } else if name.ends_with(".csproj") && !has_nuget_lockfile(dir) {
            found.unlocked.push(path);
        }
    }
}

fn has_nuget_lockfile(dir: &Path) -> bool {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .into_iter()
        .any(|entry| Kind::of(&entry.path()) == Some(Kind::NuGet))
}

/// A package that a lockfile names.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Locked {
    name: String,
    version: String,
    /// Whether it is from the registry that everyone uses. The names of
    /// others are nobody's business, and mean something else there.
    is_public: bool,
}

/// What the lockfile at `path`, with `text` in it, says to look up.
pub fn read(path: &Path, text: &str) -> Request {
    let shown = path.strip_prefix(".").unwrap_or(path);
    let target = shown.display().to_string();
    let (ecosystem, locked) = match Kind::of(path) {
        Some(Kind::Cargo) => ("crates.io", cargo(text)),
        Some(Kind::Npm) => ("npm", npm(text)),
        Some(Kind::NuGet) => ("NuGet", nuget(text)),
        None => ("", Err("not a lockfile that is known here".to_string())),
    };
    let locked: BTreeSet<Locked> = match locked {
        Ok(locked) => locked.into_iter().collect(),
        Err(error) => {
            return Request {
                target,
                error: Some(format!("cannot make sense of the file: {error}")),
                ..Request::default()
            };
        }
    };
    let mut request = Request {
        target,
        ..Request::default()
    };
    for package in locked {
        if package.is_public {
            request.wanted.push(Wanted {
                packages: vec![Package::new(ecosystem, &package.name, &package.version)],
                name: package.name,
                version: package.version,
                at: Vec::new(),
                old: None,
                is_distributed: false,
            });
        } else {
            request.unchecked.push(Unchecked {
                why: Why::Elsewhere,
                name: package.name,
                version: Some(package.version),
            });
        }
    }
    request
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
            Some(Locked {
                is_public: source == "registry+https://github.com/rust-lang/crates.io-index"
                    || source == "sparse+https://index.crates.io/",
                name: package.name,
                version: package.version,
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
    #[serde(rename = "lockfileVersion")]
    _version: u32,
}

#[derive(Deserialize)]
struct NpmPackage {
    /// Given when it is not the one it is installed as.
    name: Option<String>,
    version: Option<String>,
    resolved: Option<String>,
    #[serde(default)]
    link: bool,
}

#[derive(Deserialize)]
struct NpmDependency {
    version: String,
    resolved: Option<String>,
    dependencies: Option<BTreeMap<String, NpmDependency>>,
}

fn npm(text: &str) -> Result<Vec<Locked>, String> {
    let lock: NpmLock = json(text)?;
    let mut locked = Vec::new();
    match lock.packages {
        Some(packages) => {
            for (path, package) in packages {
                // The project itself and its parts are not under one.
                let Some((_, installed_as)) = path.rsplit_once("node_modules/") else {
                    continue;
                };
                let (false, Some(version)) = (package.link, package.version) else {
                    continue;
                };
                locked.push(Locked {
                    name: package.name.unwrap_or_else(|| installed_as.to_string()),
                    is_public: is_npm(package.resolved.as_deref()),
                    version,
                });
            }
        }
        None => npm_dependencies(lock.dependencies.unwrap_or_default(), &mut locked),
    }
    Ok(locked)
}

fn npm_dependencies(dependencies: BTreeMap<String, NpmDependency>, locked: &mut Vec<Locked>) {
    for (name, dependency) in dependencies {
        // `npm:real-name@1.2.3` for one that is installed as another.
        let alias = dependency.version.strip_prefix("npm:");
        let (name, version) = match alias.and_then(|alias| alias.rsplit_once('@')) {
            Some((name, version)) => (name.to_string(), version.to_string()),
            None => (name, dependency.version),
        };
        // Otherwise it is the address of an archive or a repository.
        let is_version = version.starts_with(|c: char| c.is_ascii_digit());
        locked.push(Locked {
            is_public: is_version && is_npm(dependency.resolved.as_deref()),
            name,
            version,
        });
        npm_dependencies(dependency.dependencies.unwrap_or_default(), locked);
    }
}

/// Whether a package is from the npm registry. One that comes within another
/// has no address of its own, and npm can be told to leave them all out.
fn is_npm(resolved: Option<&str>) -> bool {
    let hosts = ["registry.npmjs.org", "registry.yarnpkg.com"];
    resolved.is_none_or(|resolved| {
        let address = resolved.strip_prefix("https://");
        let address = address.or_else(|| resolved.strip_prefix("http://"));
        address
            .and_then(|address| address.split('/').next())
            .is_some_and(|host| hosts.contains(&host))
    })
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
        .filter_map(|(name, package)| {
            Some(Locked {
                name,
                version: package.resolved?,
                // The file does not say where a package is from.
                is_public: true,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    /// The packages to look up, and after them the ones not to.
    fn packages(file: &str, text: &str) -> (Vec<String>, Vec<String>) {
        let request = read(Path::new(file), text);
        assert_eq!(request.error, None);
        let wanted = request.wanted.iter().map(|wanted| {
            let package = &wanted.packages[0];
            format!("{} {} {}", package.ecosystem, package.name, package.version)
        });
        let unchecked = request.unchecked.iter().map(|item| item.name.clone());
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
        assert_eq!(unchecked, ["forked", "internal"]);
    }

    #[test]
    fn npm_lockfiles_are_read_by_where_things_are_installed() {
        let text = r#"{"name":"mine","lockfileVersion":3,"packages":{
            "":{"name":"mine","version":"1.0.0"},
            "packages/part":{"version":"1.0.0"},
            "node_modules/part":{"resolved":"packages/part","link":true},
            "node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"},
            "node_modules/a/node_modules/@scope/b":{"version":"2.0.0","dev":true},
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
            assert_eq!(unchecked, ["near", "private", "repo"]);
        }
    }

    #[test]
    fn old_npm_lockfiles_are_read_all_the_way_down() {
        let text = r#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                 "dependencies":{"b":{"version":"2.0.0","bundled":true}}},
            "c":{"version":"npm:@scope/real@3.0.0"},
            "d":{"version":"git+https://github.com/x/d.git#01"},
            "e":{"version":"file:../e"}}}"#;
        let (wanted, unchecked) = packages("package-lock.json", text);
        assert_eq!(
            wanted,
            ["npm @scope/real 3.0.0", "npm a 1.0.0", "npm b 2.0.0"]
        );
        assert_eq!(unchecked, ["d", "e"]);
    }

    #[test]
    fn nuget_lockfiles_are_read_for_every_framework() {
        let text = r#"{"version":1,"dependencies":{
            "net8.0":{
                "Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1","contentHash":"x"},
                "mine.core":{"type":"Project","dependencies":{"Serilog":"[3.0.0, )"}}},
            "net8.0/linux-x64":{"Serilog":{"type":"Transitive","resolved":"3.0.0"}},
            "netstandard2.0":{"Newtonsoft.Json":{"type":"CentralTransitive","resolved":"12.0.1"}}}}"#;
        for name in ["packages.lock.json", "packages.Mine.Api.lock.json"] {
            let (wanted, unchecked) = packages(name, text);
            assert_eq!(
                wanted,
                ["NuGet Newtonsoft.Json 12.0.1", "NuGet Serilog 3.0.0"]
            );
            assert!(unchecked.is_empty());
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
            let request = read(Path::new(name), text);
            assert!(
                request.error.is_some() && request.wanted.is_empty(),
                "{text}"
            );
        }
        // A project without any is fine.
        assert!(read(Path::new("Cargo.lock"), "version = 4").error.is_none());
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
