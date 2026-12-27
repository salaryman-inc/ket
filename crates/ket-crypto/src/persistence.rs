//! Persistence primitives shared by the audit log, release keys and workspace.

use serde::de::DeserializeOwned;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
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
    publish(path, bytes, false, true)
}

/// Restrict access on the empty temporary file before any secret bytes are written.
pub fn write_private(path: &Path, bytes: &[u8], replace: bool) -> Result<(), String> {
    publish(path, bytes, true, replace)
}

fn publish(path: &Path, bytes: &[u8], private: bool, replace: bool) -> Result<(), String> {
    let dir = parent_dir(path);
    ensure_directory(dir)?;
    let err = |e: io::Error| format!("Atomic write {}: {e}", path.display());
    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(err)?;
    if private {
        restrict_access(&tmp)?;
    }
    tmp.write_all(bytes).map_err(err)?;
    tmp.as_file().sync_all().map_err(err)?;
    if !replace {
        tmp.persist_noclobber(path).map_err(|e| err(e.error))?;
        return sync_directory(dir);
    }
    let sibling = tmp.into_temp_path().keep().map_err(|e| err(e.error))?;
    if let Err(e) = fs::rename(&sibling, path) {
        let _ = fs::remove_file(&sibling);
        return Err(err(e));
    }
    sync_directory(dir)
}

#[cfg(unix)]
fn restrict_access(tmp: &tempfile::NamedTempFile) -> Result<(), String> {
    restrict_file_access(tmp.as_file(), tmp.path())
}

#[cfg(unix)]
fn restrict_file_access(file: &File, _path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
fn windows_current_user_sid() -> Result<&'static str, String> {
    use std::process::Command;
    use std::sync::OnceLock;
    static SID: OnceLock<String> = OnceLock::new();
    if let Some(cached) = SID.get() {
        return Ok(cached.as_str());
    }
    let system =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("Missing SystemRoot")?)
            .join("System32");
    let owner = Command::new(system.join("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .map_err(|e| e.to_string())?;
    let csv = String::from_utf8_lossy(&owner.stdout);
    let sid = csv
        .trim()
        .rsplit(',')
        .next()
        .unwrap_or_default()
        .trim_matches('"');
    if !owner.status.success() || !sid.starts_with("S-1-") {
        return Err("Cannot identify the current Windows account".into());
    }
    let _ = SID.set(sid.to_owned());
    Ok(SID.get().map_or("", String::as_str))
}

#[cfg(windows)]
fn restrict_access(tmp: &tempfile::NamedTempFile) -> Result<(), String> {
    restrict_file_access(tmp.as_file(), tmp.path())
}

#[cfg(windows)]
fn restrict_file_access(_file: &File, path: &Path) -> Result<(), String> {
    use std::process::Command;
    let system =
        std::path::PathBuf::from(std::env::var_os("SystemRoot").ok_or("Missing SystemRoot")?)
            .join("System32");
    let sid = windows_current_user_sid()?;
    let result = Command::new(system.join("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
        .output()
        .map_err(|e| e.to_string())?;
    if !result.status.success() {
        return Err(format!(
            "Cannot secure key ACL: {}",
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn restrict_access(_: &tempfile::NamedTempFile) -> Result<(), String> {
    Err("Private key storage is unsupported on this platform".into())
}

#[cfg(not(any(unix, windows)))]
fn restrict_file_access(_: &File, _: &Path) -> Result<(), String> {
    Err("Private key storage is unsupported on this platform".into())
}

/// The file is never unlinked. All processes must lock the same inode, including
/// after a timeout or a crash. Closing the handle releases the OS lock.
#[derive(Debug)]
pub struct WorkspaceLock {
    file: File,
}

impl WorkspaceLock {
    pub fn acquire(dir: &Path) -> Result<Self, String> {
        Self::acquire_for(dir, Duration::from_secs(30))
    }

    fn acquire_for(dir: &Path, timeout: Duration) -> Result<Self, String> {
        ensure_directory(dir)?;
        let path = dir.join("lock");
        Self::lock_file(&path, timeout, false)
    }

    /// A stable sibling lock survives atomic replacement and works across workspaces.
    pub(super) fn release_key(path: &Path) -> Result<Self, String> {
        ensure_directory(parent_dir(path))?;
        let mut name = path.as_os_str().to_owned();
        name.push(".lock");
        let lock = Self::lock_file(Path::new(&name), Duration::from_secs(30), true)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if !meta.is_file() => return Err("Expected a regular LMS state file".into()),
            Ok(meta) => {
                #[cfg(unix)]
                if std::os::unix::fs::MetadataExt::nlink(&meta) != 1 {
                    return Err("LMS state must not have hard links".into());
                }
                #[cfg(not(unix))]
                let _ = meta;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.to_string()),
        }
        Ok(lock)
    }

    /// The stable lock inode doubles as an append-only write-ahead reservation
    /// journal. Its synced counter survives a lost directory rename on systems
    /// where the parent directory cannot be flushed. A torn record fails closed.
    pub(super) fn reserved_through(&mut self, root: &str) -> Result<u64, String> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        let mut journal = String::new();
        self.file
            .read_to_string(&mut journal)
            .map_err(|e| e.to_string())?;
        let mut next = 0u64;
        for line in journal.split_inclusive('\n') {
            let (key, count) = line
                .strip_suffix('\n')
                .and_then(|s| s.split_once(' '))
                .ok_or("Incomplete LMS reservation journal. Rotate the release key")?;
            let count = count.parse::<u64>().map_err(|e| e.to_string())?;
            if key == root {
                next = next.max(count);
            }
        }
        Ok(next)
    }

    pub(super) fn record_reservation(&mut self, root: &str, next: u64) -> Result<(), String> {
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("Cannot seek LMS reservation journal: {e}"))?;
        writeln!(self.file, "{root} {next}")
            .and_then(|()| self.file.sync_all())
            .map_err(|e| format!("Cannot commit LMS reservation: {e}"))
    }

    fn lock_file(path: &Path, timeout: Duration, private: bool) -> Result<Self, String> {
        let err = |e| format!("Cannot lock {}: {e}", path.display());
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path).map_err(err)?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => {
                    if private {
                        restrict_file_access(&file, path)?;
                    }
                    return Ok(Self { file });
                }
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

/// Parse newline-delimited JSON records from a byte slice, tolerating only an
/// unterminated EOF-truncated trailing record.
///
/// Returns `(records, valid_byte_len, needs_trailing_newline)`.
pub fn parse_json_lines_slice<T: DeserializeOwned>(
    path: &Path,
    data: &[u8],
    line_offset: usize,
) -> Result<(Vec<T>, usize, bool), String> {
    let mut records = Vec::new();
    let mut valid = 0;
    for (i, line) in data.split_inclusive(|b| *b == b'\n').enumerate() {
        if !line.iter().all(u8::is_ascii_whitespace) {
            match crate::schema::current(line).and_then(|_| serde_json::from_slice(line)) {
                Ok(entry) => records.push(entry),
                Err(e) if e.is_eof() && !line.ends_with(b"\n") => break,
                Err(e) => {
                    return Err(format!(
                        "Corrupt {} line {}: {e}",
                        path.display(),
                        line_offset + i + 1
                    ))
                }
            }
        }
        valid += line.len();
    }
    let needs_newline = valid == data.len() && !data.is_empty() && !data.ends_with(b"\n");
    Ok((records, valid, needs_newline))
}

/// Only an unterminated, syntactically incomplete JSON value is a torn write.
///
/// Never skip a bad complete line, invalid schema or malformed JSON. Decode bytes
/// directly so a cut inside a multibyte character can also be recovered.
pub fn read_json_lines<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    read_json_lines_with_bytes(path).map(|(records, _)| records)
}

/// Read newline-delimited JSON records and also return the post-recovery file bytes
/// (`None` when the file does not exist).
pub fn read_json_lines_with_bytes<T: DeserializeOwned>(
    path: &Path,
) -> Result<(Vec<T>, Option<Vec<u8>>), String> {
    let mut data = match fs::read(path) {
        Ok(data) => data,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let (records, valid, needs_newline) = parse_json_lines_slice(path, &data, 0)?;
    if valid < data.len() {
        data.truncate(valid);
        write_atomic(path, &data)?;
    } else if needs_newline {
        data.push(b'\n');
        write_atomic(path, &data)?;
    }
    Ok((records, Some(data)))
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
