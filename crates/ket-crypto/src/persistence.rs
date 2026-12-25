//! Persistence primitives shared by the audit log, release keys and workspace.

use serde::de::DeserializeOwned;
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
pub fn sync_directory(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("Sync directory {}: {e}", dir.display()))
}

#[cfg(not(unix))]
pub const fn sync_directory(_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// Also make a newly created shard or workspace directory durable in its parent.
pub fn ensure_directory(dir: &Path) -> Result<(), String> {
    if dir.is_dir() {
        return Ok(());
    }
    let parent = parent_dir(dir);
    if parent != dir {
        ensure_directory(parent)?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    sync_directory(parent)
}

/// Publish a complete file without removing the old version, even on Windows.
/// Callers serializing a read/modify/write sequence must also hold the workspace lock.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = parent_dir(path);
    ensure_directory(dir)?;
    let err = |e: io::Error| format!("Atomic write {}: {e}", path.display());
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(err)?;
    tmp.write_all(bytes).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    let sibling = tmp.into_temp_path().keep().map_err(|e| err(e.error))?;
    if let Err(e) = fs::rename(&sibling, path) {
        let _ = fs::remove_file(&sibling);
        return Err(err(e));
    }
    sync_directory(dir)
}

/// The file is never unlinked. All processes must lock the same inode, including
/// after a timeout or a crash. Closing the handle releases the OS lock.
#[derive(Debug)]
pub struct WorkspaceLock {
    _file: File,
}

impl WorkspaceLock {
    pub fn acquire(dir: &Path) -> Result<Self, String> {
        Self::acquire_for(dir, Duration::from_secs(30))
    }

    fn acquire_for(dir: &Path, timeout: Duration) -> Result<Self, String> {
        ensure_directory(dir)?;
        let path = dir.join("lock");
        let err = |e| format!("Cannot lock {}: {e}", path.display());
        let file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(err)?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::Error(e)) => return Err(err(e)),
                Err(TryLockError::WouldBlock) if start.elapsed() >= timeout => {
                    return Err(format!(
                        "Workspace busy: timed out after {timeout:?} waiting for {}",
                        path.display()
                    ));
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }
}

/// Only an unterminated, syntactically incomplete JSON value is a torn write.
///
/// Never skip a bad complete line, invalid schema or malformed JSON. Decode bytes
/// directly so a cut inside a multibyte character can also be recovered.
pub fn read_json_lines<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let mut data = match fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let mut records = Vec::new();
    let mut valid = 0;
    for (i, line) in data.split_inclusive(|b| *b == b'\n').enumerate() {
        if !line.iter().all(u8::is_ascii_whitespace) {
            match crate::schema::current(line).and_then(|_| serde_json::from_slice(line)) {
                Ok(entry) => records.push(entry),
                Err(e) if e.is_eof() && !line.ends_with(b"\n") => break,
                Err(e) => return Err(format!("Corrupt {} line {}: {e}", path.display(), i + 1)),
            }
        }
        valid += line.len();
    }
    if valid < data.len() {
        write_atomic(path, &data[..valid])?;
    } else if !data.is_empty() && !data.ends_with(b"\n") {
        data.push(b'\n');
        write_atomic(path, &data)?;
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn busy_lock_times_out_and_can_be_reacquired() {
        let dir = tempfile::tempdir().unwrap();
        let lock = WorkspaceLock::acquire(dir.path()).unwrap();
        let err = WorkspaceLock::acquire_for(dir.path(), Duration::ZERO).unwrap_err();
        assert!(err.contains("busy") && err.contains("lock") && err.contains("timed out"));
        drop(lock);
        WorkspaceLock::acquire(dir.path()).unwrap();
    }
}
