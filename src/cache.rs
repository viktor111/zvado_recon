//! Keeping what the sources said, so that asking again soon costs them
//! nothing and takes no time.
//!
//! Each source has one JSON file. The cache is a convenience: a file that
//! cannot be read counts as empty, and is written anew.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// How the files are laid out. Raised when a change would make an older file
/// mean something else, which is then ignored.
const FORMAT: u32 = 1;

/// Largest file that is read back, in bytes.
const MAX_FILE: u64 = 64 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct File<T> {
    format: u32,
    entries: HashMap<String, Entry<T>>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Entry<T> {
    /// When the source said it, in seconds since 1970.
    at: u64,
    value: T,
}

/// What one source said, by what it was asked about.
pub struct Cache<T> {
    /// `None` keeps everything in memory only.
    path: Option<PathBuf>,
    lifetime: Duration,
    entries: Mutex<HashMap<String, Entry<T>>>,
    changed: AtomicBool,
}

impl<T: Clone + Serialize + DeserializeOwned> Cache<T> {
    /// The cache kept as `name` in `dir`, whose entries are good for
    /// `lifetime`. Without a `dir`, nothing is read or written.
    pub fn open(dir: Option<&Path>, name: &str, lifetime: Duration) -> Self {
        let path = dir.map(|dir| dir.join(format!("{name}.json")));
        let entries = path.as_deref().map(read).unwrap_or_default();
        Cache {
            path,
            lifetime,
            entries: Mutex::new(entries),
            changed: AtomicBool::new(false),
        }
    }

    pub fn get(&self, key: &str) -> Option<T> {
        let entries = self.entries.lock().expect("no panic while locked");
        let entry = entries.get(key)?;
        self.is_fresh(entry, now()).then(|| entry.value.clone())
    }

    pub fn put(&self, key: &str, value: T) {
        let entry = Entry { at: now(), value };
        let mut entries = self.entries.lock().expect("no panic while locked");
        entries.insert(key.to_string(), entry);
        self.changed.store(true, Ordering::Relaxed);
    }

    /// Writes the cache to its file if anything was added, leaving out what
    /// has expired.
    pub fn save(&self) -> io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if !self.changed.load(Ordering::Relaxed) {
            return Ok(());
        }
        // Another run may have added to the file since it was read.
        let mut entries = read(path);
        entries.extend(self.entries.lock().expect("no panic while locked").clone());
        let now = now();
        entries.retain(|_, entry| self.is_fresh(entry, now));
        let json = serde_json::to_vec(&File {
            format: FORMAT,
            entries,
        })?;
        // The error by itself does not say what it is about.
        write(path, &json)
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
    }

    /// An entry from the future was written while the clock was wrong, and
    /// would otherwise stay for as long as that is off.
    fn is_fresh(&self, entry: &Entry<T>, now: u64) -> bool {
        now.checked_sub(entry.at)
            .is_some_and(|age| age < self.lifetime.as_secs())
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn read<T: DeserializeOwned>(path: &Path) -> HashMap<String, Entry<T>> {
    let read = || -> io::Result<File<T>> {
        let mut json = Vec::new();
        fs::File::open(path)?
            .take(MAX_FILE)
            .read_to_end(&mut json)?;
        Ok(serde_json::from_slice(&json)?)
    };
    match read() {
        Ok(file) if file.format == FORMAT => file.entries,
        _ => HashMap::new(),
    }
}

/// Writes the file under another name first, so that a run that is cut short
/// leaves the earlier file and never half of one.
fn write(path: &Path, json: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        // The files say what was looked up, which is the owner's business.
        let mut made = fs::DirBuilder::new();
        made.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut made, 0o700);
        made.create(dir)?;
    }
    let unfinished = path.with_extension(format!("{}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(&unfinished)
        .and_then(|mut file| file.write_all(json))
        .and_then(|()| fs::rename(&unfinished, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(&unfinished);
        })
}

/// Where the cache is kept unless told otherwise, as each system has it.
pub fn default_dir() -> Option<PathBuf> {
    let from_env = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
    };
    let base = if cfg!(windows) {
        from_env("LOCALAPPDATA")
    } else if cfg!(target_os = "macos") {
        from_env("HOME").map(|home| home.join("Library/Caches"))
    } else {
        from_env("XDG_CACHE_HOME").or_else(|| from_env("HOME").map(|home| home.join(".cache")))
    };
    base.map(|base| base.join("zrecon"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    const DAY: Duration = Duration::from_secs(86_400);

    fn open(dir: &TempDir) -> Cache<String> {
        Cache::open(Some(dir.path()), "test", DAY)
    }

    #[test]
    fn what_is_saved_is_there_for_the_next_run() {
        let dir = TempDir::new();
        let cache = open(&dir);
        assert_eq!(cache.get("a"), None);
        cache.put("a", "one".into());
        assert_eq!(cache.get("a").as_deref(), Some("one"));
        cache.save().unwrap();

        assert_eq!(open(&dir).get("a").as_deref(), Some("one"));
        let files: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(files.len(), 1, "no unfinished file is left");
    }

    #[test]
    fn two_runs_at_once_keep_what_both_learnt() {
        let dir = TempDir::new();
        let (first, second) = (open(&dir), open(&dir));
        first.put("a", "one".into());
        second.put("b", "two".into());
        first.save().unwrap();
        second.save().unwrap();

        let cache = open(&dir);
        assert_eq!(cache.get("a").as_deref(), Some("one"));
        assert_eq!(cache.get("b").as_deref(), Some("two"));
    }

    #[test]
    fn entries_expire_and_are_dropped_from_the_file() {
        let dir = TempDir::new();
        let cache = open(&dir);
        cache.put("new", "x".into());
        let entry = |at| Entry {
            at,
            value: "x".to_string(),
        };
        {
            let mut entries = cache.entries.lock().unwrap();
            entries.insert("old".into(), entry(now() - DAY.as_secs()));
            entries.insert("almost".into(), entry(now() - DAY.as_secs() + 60));
            entries.insert("future".into(), entry(now() + 3600));
        }
        assert_eq!(cache.get("old"), None);
        assert_eq!(cache.get("future"), None);
        assert!(cache.get("almost").is_some());
        cache.save().unwrap();

        let mut kept: Vec<String> = read::<String>(&dir.path().join("test.json"))
            .into_keys()
            .collect();
        kept.sort();
        assert_eq!(kept, ["almost", "new"]);
    }

    #[test]
    fn a_broken_or_foreign_file_counts_as_empty() {
        for content in [
            "",
            "{",
            "[]",
            r#"{"format":999,"entries":{"a":{"at":1,"value":"x"}}}"#,
            r#"{"format":1,"entries":{"a":{"at":1,"value":7}}}"#,
        ] {
            let dir = TempDir::new();
            fs::write(dir.path().join("test.json"), content).unwrap();
            let cache = open(&dir);
            assert_eq!(cache.get("a"), None, "{content}");
            cache.put("b", "two".into());
            cache.save().unwrap();
            assert_eq!(open(&dir).get("b").as_deref(), Some("two"), "{content}");
        }
    }

    #[test]
    fn without_a_directory_nothing_is_written() {
        let cache: Cache<String> = Cache::open(None, "test", DAY);
        cache.put("a", "one".into());
        assert_eq!(cache.get("a").as_deref(), Some("one"));
        cache.save().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn only_the_owner_can_read_the_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let inner = dir.path().join("made");
        let cache: Cache<String> = Cache::open(Some(&inner), "test", DAY);
        cache.put("a", "one".into());
        cache.save().unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&inner), 0o700);
        assert_eq!(mode(&inner.join("test.json")), 0o600);
    }
}
