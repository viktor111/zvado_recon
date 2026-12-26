//! The files that `zrecon` keeps for itself: where they are, and reading and
//! writing them.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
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
    read_all(fs::File::open(path)?, MAX_FILE)
}

/// Everything there is to read, which is an error when that is more than
/// `most` bytes. Some files, such as `/dev/zero`, never end.
pub fn read_all(from: impl Read, most: u64) -> io::Result<Vec<u8>> {
    let mut content = Vec::new();
    // One more, to tell the end from the limit.
    from.take(most + 1).read_to_end(&mut content)?;
    match u64::try_from(content.len()).is_ok_and(|length| length <= most) {
        true => Ok(content),
        false => Err(io::Error::other(format!(
            "it has more than the {} MiB that are read",
            most / (1024 * 1024)
        ))),
    }
}

/// Reads bytes as text. Windows tools start files with a byte order mark, and
/// PowerShell writes UTF-16, in which no CVE would be found if it were taken
/// for UTF-8.
pub fn decode(content: &[u8]) -> String {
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
    // A name that cannot be foreseen, and a file that is not there yet. Where
    // others can write to the directory, one of them could have put a link in
    // its place, to something that would be overwritten.
    let number = RandomState::new().build_hasher().finish();
    let unfinished = path.with_extension(format!("{number:016x}.tmp"));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&unfinished)?;
    file.write_all(content)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn reading_stops_where_there_is_too_much() {
        assert_eq!(read_all(&b"abc"[..], 3).unwrap(), b"abc");
        assert_eq!(read_all(&b""[..], 0).unwrap(), b"");
        let error = read_all(io::repeat(0), 2 * 1024 * 1024).unwrap_err();
        assert!(error.to_string().contains("more than the 2 MiB"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_in_the_place_of_a_file_is_replaced_and_not_followed() {
        let dir = TempDir::new();
        let (path, other) = (dir.path().join("kept.json"), dir.path().join("other"));
        fs::write(&other, "mine").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        // What the unfinished file was called before.
        let guessed = path.with_extension(format!("{}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&other, &guessed).unwrap();
        write(&path, b"new").unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"mine");
        assert!(fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(read(&path).unwrap(), b"new");
    }
}
