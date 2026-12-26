//! The files that `zrecon` keeps for itself: where they are, and reading and
//! writing them.

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Largest file that is read back, in bytes.
const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Seconds since 1970.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    fs::File::open(path)?
        .take(MAX_FILE)
        .read_to_end(&mut content)?;
    Ok(content)
}

/// Writes the file under another name first, so that a run that is cut short
/// leaves the earlier file and never half of one. An error names the file.
pub fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    write_whole(path, content)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}

fn write_whole(path: &Path, content: &[u8]) -> io::Result<()> {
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
        .and_then(|mut file| file.write_all(content))
        .and_then(|()| fs::rename(&unfinished, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(&unfinished);
        })
}

/// Where the cache is kept, as each system has it.
pub fn cache_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        from_env("LOCALAPPDATA").map(|base| base.join("zrecon"))
    } else if cfg!(target_os = "macos") {
        from_env("HOME").map(|home| home.join("Library/Caches/zrecon"))
    } else {
        from_env("XDG_CACHE_HOME")
            .or_else(|| from_env("HOME").map(|home| home.join(".cache")))
            .map(|base| base.join("zrecon"))
    }
}

/// Where what `--diff` compares with is kept. It cannot be had again, so it
/// is not among the files of the cache, which anyone may clear.
pub fn state_dir() -> Option<PathBuf> {
    if cfg!(windows) {
        from_env("LOCALAPPDATA").map(|base| base.join("zrecon").join("state"))
    } else if cfg!(target_os = "macos") {
        from_env("HOME").map(|home| home.join("Library/Application Support/zrecon"))
    } else {
        from_env("XDG_STATE_HOME")
            .or_else(|| from_env("HOME").map(|home| home.join(".local/state")))
            .map(|base| base.join("zrecon"))
    }
}

fn from_env(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}
