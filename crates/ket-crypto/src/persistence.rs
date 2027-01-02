//! Persistence primitives shared by the audit log, release keys and workspace.

use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const STAGING_DIR_PREFIX: &str = ".staging-objects-";
const CHUNK_STAGING_DIR_PREFIX: &str = ".staging-chunks-";
const PARALLEL_BATCH_THRESHOLD: usize = 16;
const MAX_BATCH_WORKERS: usize = 4;
#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_SYNC_CHUNK_SIZE: usize = 32;

type BatchItem<'a> = (usize, &'a Path, &'a [u8]);
type DirBatch<'a> = (&'a Path, Vec<BatchItem<'a>>);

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

#[cfg(target_os = "macos")]
fn fsync_file(file: &File) -> io::Result<()> {
    nix::unistd::fsync(file).map_err(io::Error::from)
}

#[cfg(target_os = "macos")]
fn sync_directory_data(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|f| fsync_file(&f))
        .map_err(|e| format!("Sync directory {}: {e}", dir.display()))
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

fn ensure_directories_batched(root_dir: &Path, dirs: &BTreeSet<&Path>) -> Result<(), String> {
    ensure_directory(root_dir)?;
    let mut parents_to_sync: BTreeSet<PathBuf> = BTreeSet::new();
    for &dir in dirs {
        if dir.is_dir() {
            continue;
        }
        let mut cur = dir;
        while !cur.is_dir() {
            let parent = parent_dir(cur);
            if parent == cur {
                break;
            }
            parents_to_sync.insert(parent.to_path_buf());
            cur = parent;
        }
        fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    }
    if parents_to_sync.is_empty() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    {
        if parents_to_sync.len() == 1 {
            if let Some(only) = parents_to_sync.iter().next() {
                sync_directory(only)?;
            }
        } else {
            let mut synced_root_volume = false;
            for parent in &parents_to_sync {
                sync_directory_data(parent)?;
                if parent.starts_with(root_dir) {
                    synced_root_volume = true;
                } else {
                    sync_directory(parent)?;
                }
            }
            if synced_root_volume {
                sync_directory(root_dir)?;
            }
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for parent in &parents_to_sync {
            sync_directory(parent)?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = parents_to_sync;
        Ok(())
    }
}

fn create_staged_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn sync_pending_files(pending: &[(File, &Path)]) -> Result<(), String> {
    for (file, target) in pending {
        file.sync_all()
            .map_err(|e| format!("Atomic write {}: {e}", target.display()))?;
    }
    Ok(())
}

fn stage_group_files(staging_dir: &Path, groups: &[DirBatch<'_>]) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        for (_, items) in groups {
            for &(idx, target, bytes) in items {
                let err = |e: io::Error| format!("Atomic write {}: {e}", target.display());
                let staged = staging_dir.join(format!("{idx:08x}"));
                let mut file = create_staged_file(&staged).map_err(err)?;
                file.write_all(bytes).map_err(err)?;
                fsync_file(&file).map_err(err)?;
            }
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut pending: Vec<(File, &Path)> = Vec::with_capacity(UNIX_SYNC_CHUNK_SIZE);
        for (_, items) in groups {
            for &(idx, target, bytes) in items {
                let err = |e: io::Error| format!("Atomic write {}: {e}", target.display());
                let staged = staging_dir.join(format!("{idx:08x}"));
                let mut file = create_staged_file(&staged).map_err(err)?;
                file.write_all(bytes).map_err(err)?;
                pending.push((file, target));
                if pending.len() >= UNIX_SYNC_CHUNK_SIZE {
                    sync_pending_files(&pending)?;
                    pending.clear();
                }
            }
        }
        sync_pending_files(&pending)
    }
    #[cfg(not(unix))]
    {
        for (_, items) in groups {
            for &(idx, target, bytes) in items {
                let err = |e: io::Error| format!("Atomic write {}: {e}", target.display());
                let staged = staging_dir.join(format!("{idx:08x}"));
                let mut file = create_staged_file(&staged).map_err(err)?;
                file.write_all(bytes).map_err(err)?;
                file.sync_all().map_err(err)?;
            }
        }
        Ok(())
    }
}

fn publish_group_files(staging_dir: &Path, groups: &[DirBatch<'_>]) -> Result<(), String> {
    for (dir, items) in groups {
        let mut renamed_any = false;
        for &(idx, target, bytes) in items {
            let staged = staging_dir.join(format!("{idx:08x}"));
            match fs::rename(&staged, target) {
                Ok(()) => renamed_any = true,
                Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
                    let _ = fs::remove_file(&staged);
                    write_atomic(target, bytes)?;
                }
                Err(e) => return Err(format!("Atomic write {}: {e}", target.display())),
            }
        }
        if renamed_any {
            #[cfg(target_os = "macos")]
            sync_directory_data(dir)?;
            #[cfg(all(unix, not(target_os = "macos")))]
            sync_directory(dir)?;
            #[cfg(not(unix))]
            let _ = dir;
        }
    }
    Ok(())
}

/// Remove abandoned batch staging directories left by a crashed writer.
/// Callers must hold [`WorkspaceLock`] so active writers are never disturbed.
pub fn sweep_stale_staging_dirs(staging_parent: &Path) {
    let Ok(entries) = fs::read_dir(staging_parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_staging = entry
            .file_name()
            .to_str()
            .is_some_and(|name| {
                name.starts_with(STAGING_DIR_PREFIX) || name.starts_with(CHUNK_STAGING_DIR_PREFIX)
            });
        if is_staging
            && fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir() && !meta.is_symlink())
        {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Atomically and durably publish a batch of non-private files under `root_dir`.
///
/// Preserves the per-file atomicity, permissions (`0o600` on Unix), and crash ordering
/// guarantees of [`write_atomic`]:
/// 1. Missing target directories are created and their parent directories are synced once.
/// 2. Every file is written and flushed to durable storage in a private temporary directory
///    under `staging_parent` before any final path is renamed into place.
/// 3. All staged files are atomically renamed into place (falling back to [`write_atomic`]
///    only on cross-device rename).
/// 4. Every modified target directory is synced before returning.
pub fn write_atomic_batch(
    root_dir: &Path,
    staging_parent: &Path,
    entries: &[(&Path, &[u8])],
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    if entries.len() == 1 {
        return write_atomic(entries[0].0, entries[0].1);
    }

    let mut dedup_indices: HashMap<&Path, usize> = HashMap::with_capacity(entries.len());
    for (idx, &(path, _)) in entries.iter().enumerate() {
        dedup_indices.insert(path, idx);
    }
    let mut by_dir: BTreeMap<&Path, Vec<BatchItem<'_>>> = BTreeMap::new();
    let mut target_dirs: BTreeSet<&Path> = BTreeSet::new();
    for (idx, &(path, bytes)) in entries.iter().enumerate() {
        if dedup_indices.get(path).copied() != Some(idx) {
            continue;
        }
        let dir = parent_dir(path);
        target_dirs.insert(dir);
        by_dir.entry(dir).or_default().push((idx, path, bytes));
    }
    let unique_count: usize = by_dir.values().map(Vec::len).sum();
    if unique_count == 1 {
        if let Some(&(_, path, bytes)) = by_dir.values().next().and_then(|items| items.first()) {
            return write_atomic(path, bytes);
        }
    }

    ensure_directories_batched(root_dir, &target_dirs)?;
    ensure_directory(staging_parent)?;
    let staging_dir = tempfile::Builder::new()
        .prefix(STAGING_DIR_PREFIX)
        .tempdir_in(staging_parent)
        .map_err(|e| format!("Create staging directory in {}: {e}", staging_parent.display()))?;
    let staging_path = staging_dir.path();

    let groups: Vec<DirBatch<'_>> = by_dir.into_iter().collect();
    let worker_count = if unique_count >= PARALLEL_BATCH_THRESHOLD {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(MAX_BATCH_WORKERS)
            .min(groups.len())
    } else {
        1
    };

    let mut buckets: Vec<Vec<DirBatch<'_>>> = (0..worker_count).map(|_| Vec::new()).collect();
    for (idx, group) in groups.into_iter().enumerate() {
        buckets[idx % worker_count].push(group);
    }

    if worker_count == 1 {
        stage_group_files(staging_path, &buckets[0])?;
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = buckets
                .iter()
                .map(|bucket| scope.spawn(move || stage_group_files(staging_path, bucket)))
                .collect();
            let mut first_err = None;
            for handle in handles {
                let res = handle
                    .join()
                    .unwrap_or_else(|_| Err("Batch staging worker panicked".into()));
                if let Err(e) = res {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            first_err.map_or(Ok(()), Err)
        })?;
    }

    #[cfg(target_os = "macos")]
    sync_directory(staging_path)?;

    if worker_count == 1 {
        publish_group_files(staging_path, &buckets[0])?;
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = buckets
                .iter()
                .map(|bucket| scope.spawn(move || publish_group_files(staging_path, bucket)))
                .collect();
            let mut first_err = None;
            for handle in handles {
                let res = handle
                    .join()
                    .unwrap_or_else(|_| Err("Batch publish worker panicked".into()));
                if let Err(e) = res {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
            first_err.map_or(Ok(()), Err)
        })?;
    }

    #[cfg(target_os = "macos")]
    sync_directory(root_dir)?;

    staging_dir.close().map_err(|e| {
        format!(
            "Cleanup staging directory in {}: {e}",
            staging_parent.display()
        )
    })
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
        Self::acquire_with_timeout(dir, Duration::from_secs(30))
    }

    /// Acquire the workspace lock at `<dir>/lock` with an explicit timeout.
    pub fn acquire_with_timeout(dir: &Path, timeout: Duration) -> Result<Self, String> {
        Self::acquire_file(&dir.join("lock"), timeout)
    }

    /// Acquire an exclusive advisory lock on a specific lock file path (never unlinked),
    /// refusing symlinks on the lock file itself.
    pub fn acquire_file(path: &Path, timeout: Duration) -> Result<Self, String> {
        Self::prepare_lock_path(path)?;
        Self::lock_file(path, timeout, false)
    }

    /// Attempt to acquire the workspace lock without blocking.
    ///
    /// Returns `Ok(None)` when another process currently holds `.ket/lock`.
    pub fn try_acquire(dir: &Path) -> Result<Option<Self>, String> {
        let path = dir.join("lock");
        Self::prepare_lock_path(&path)?;
        let err = |e| format!("Cannot lock {}: {e}", path.display());
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(err)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { file })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => Err(err(e)),
        }
    }

    fn prepare_lock_path(path: &Path) -> Result<(), String> {
        ensure_directory(parent_dir(path))?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_symlink() => {
                Err(format!("Refusing to lock symlink {}", path.display()))
            }
            Ok(_) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Inspect lock {}: {e}", path.display())),
        }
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
        let mut contended: u32 = 0;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    if private {
                        restrict_file_access(&file, path)?;
                    }
                    if ket_core::startup_profile_enabled() {
                        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("lock");
                        ket_core::startup_profile_span(
                            "workspace.lock_wait",
                            start,
                            &format!("contended={contended} file={name}"),
                        );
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
                Err(TryLockError::WouldBlock) => {
                    contended = contended.saturating_add(1);
                    std::thread::sleep(Duration::from_millis(10));
                }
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
        assert!(WorkspaceLock::try_acquire(dir.path()).unwrap().is_none());
        let err = WorkspaceLock::acquire_with_timeout(dir.path(), Duration::ZERO).unwrap_err();
        assert!(err.contains("busy") && err.contains("lock") && err.contains("timed out"));
        drop(lock);
        let lock = WorkspaceLock::try_acquire(dir.path()).unwrap().unwrap();
        assert!(WorkspaceLock::acquire_file(&dir.path().join("lock"), Duration::ZERO).is_err());
        drop(lock);
        WorkspaceLock::acquire(dir.path()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn blocking_and_nonblocking_workspace_locks_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::os::unix::fs::symlink(&target, dir.path().join("lock")).unwrap();
        assert!(WorkspaceLock::try_acquire(dir.path())
            .unwrap_err()
            .contains("symlink"));
        assert!(WorkspaceLock::acquire(dir.path())
            .unwrap_err()
            .contains("symlink"));
        assert!(!target.exists());
    }

    #[test]
    fn write_atomic_batch_publishes_deduplicates_replaces_and_preserves_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("objects");
        let staging_parent = dir.path();
        write_atomic_batch(&root, staging_parent, &[]).unwrap();

        let existing_path = root.join("00").join("existing.json");
        write_atomic(&existing_path, b"old-content").unwrap();
        let old_handle = File::open(&existing_path).unwrap();

        let mut owned: Vec<(PathBuf, Vec<u8>)> = Vec::new();
        for idx in 0..64usize {
            let shard = format!("{:02x}", idx % 32);
            let path = root.join(shard).join(format!("obj-{idx:04}.json"));
            owned.push((path, format!("payload-{idx}").into_bytes()));
        }
        owned.push((existing_path.clone(), b"first-replacement".to_vec()));
        owned.push((existing_path.clone(), b"final-replacement".to_vec()));

        let refs: Vec<(&Path, &[u8])> = owned
            .iter()
            .map(|(path, bytes)| (path.as_path(), bytes.as_slice()))
            .collect();
        write_atomic_batch(&root, staging_parent, &refs).unwrap();

        assert_eq!(old_handle.metadata().unwrap().len(), 11);
        assert_eq!(fs::read(&existing_path).unwrap(), b"final-replacement");
        for idx in 0..64usize {
            let shard = format!("{:02x}", idx % 32);
            let path = root.join(shard).join(format!("obj-{idx:04}.json"));
            assert_eq!(fs::read(&path).unwrap(), format!("payload-{idx}").as_bytes());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "unexpected mode {mode:o} for {}", path.display());
            }
        }
        for entry in fs::read_dir(staging_parent).unwrap().flatten() {
            let name = entry.file_name();
            assert!(
                !name.to_string_lossy().starts_with(STAGING_DIR_PREFIX),
                "stray staging directory left behind: {}",
                name.to_string_lossy()
            );
        }
    }

    #[test]
    fn write_atomic_batch_cleans_up_staging_on_failure_and_sweeps_stale_staging_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("objects");
        let blocked = root.join("aa").join("blocked.json");
        fs::create_dir_all(&blocked).unwrap();

        let ok_target = root.join("bb").join("valid.json");
        let entries = [
            (ok_target.as_path(), b"ok".as_slice()),
            (blocked.as_path(), b"cannot-replace-dir".as_slice()),
        ];
        assert!(write_atomic_batch(&root, dir.path(), &entries).is_err());
        assert!(blocked.is_dir());
        for entry in fs::read_dir(dir.path()).unwrap().flatten() {
            assert!(
                !entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(STAGING_DIR_PREFIX),
                "failed batch must not leave staging directory behind"
            );
        }

        let stale = dir.path().join(format!("{STAGING_DIR_PREFIX}crashed"));
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join("partial"), b"incomplete").unwrap();
        let unrelated = dir.path().join("keep-dir");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("file"), b"keep").unwrap();

        #[cfg(unix)]
        let symlink_path = {
            let link = dir.path().join(format!("{STAGING_DIR_PREFIX}link"));
            std::os::unix::fs::symlink(&unrelated, &link).unwrap();
            link
        };

        sweep_stale_staging_dirs(dir.path());
        assert!(!stale.exists());
        assert!(unrelated.join("file").is_file());
        #[cfg(unix)]
        assert!(fs::symlink_metadata(&symlink_path).is_ok());
    }
}
