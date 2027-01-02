//! Immutable `SHA-512` content-addressed chunk and manifest store under `.ket/objects/chunks/`.
//!
//! Supports bounded-memory streaming ingestion and reconstruction for binaries larger than 32 MiB
//! without buffering entire files in RAM, while enforcing mandatory fail-closed `SHA-512`
//! verification on every chunk, manifest, delta chain, and round-trip write.

use crate::chunk_pack::{
    build_and_write_chunk_pack, decode_sha512_hex, ChunkPackCatalog, ChunkPackEntryKind,
    CHUNK_PACK_THRESHOLD,
};
use crate::storage_codec::{
    build_chunk_tree, fastcdc_next_cut, infer_media_type, sha512_hex, validate_sha512_hex,
    ChunkLeaf, ChunkManifest, ChunkResolver, StorageCodecRegistry, StorageRecipe,
    CHUNK_MANIFEST_VERSION, CODEC_ID_FASTCDC, CODEC_ID_RAW, DEFAULT_MAX_DELTA_CHAIN_DEPTH,
    FASTCDC_AVG_SIZE, FASTCDC_MAX_SIZE, FASTCDC_MIN_SIZE,
};
use ket_core::BlobRef;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

/// File size threshold above which `ingest_file_streaming` uses bounded-memory streaming `FastCDC`
/// instead of reading the full file into RAM.
pub const STREAMING_INGEST_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
const CHUNK_STAGING_DIR_PREFIX: &str = ".staging-chunks-";
const CHUNK_BATCH_MAX_BYTES: usize = 64 * 1024 * 1024;
const CHUNK_BATCH_MAX_FILES: usize = 4096;
const CHUNK_BATCH_PARALLEL_THRESHOLD: usize = 16;
const CHUNK_BATCH_MAX_WORKERS: usize = 4;
#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_CHUNK_SYNC_SIZE: usize = 32;

type StagedChunkItem<'a> = (usize, &'a Path, &'a [u8]);
type ChunkDirGroup<'a> = (&'a Path, Vec<StagedChunkItem<'a>>);

#[cfg(unix)]
fn sync_directory(dir: &Path) -> Result<(), String> {
    File::open(dir)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("Sync directory {}: {e}", dir.display()))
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

fn ensure_directory(dir: &Path) -> Result<(), String> {
    if dir.is_dir() {
        return Ok(());
    }
    #[cfg(unix)]
    let parent = dir.parent().filter(|p| !p.as_os_str().is_empty() && *p != dir);
    #[cfg(unix)]
    if let Some(parent) = parent {
        ensure_directory(parent)?;
    }
    fs::create_dir_all(dir).map_err(|e| format!("Create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    if let Some(parent) = parent {
        sync_directory(parent)?;
    }
    Ok(())
}

fn ensure_shard_dirs_batched(root_dir: &Path, dirs: &BTreeSet<&Path>) -> Result<(), String> {
    ensure_directory(root_dir)?;
    let mut parents_to_sync: BTreeSet<PathBuf> = BTreeSet::new();
    for &dir in dirs {
        if dir.is_dir() {
            continue;
        }
        let mut cur = dir;
        while !cur.is_dir() {
            let Some(parent) = cur.parent().filter(|p| !p.as_os_str().is_empty() && *p != cur)
            else {
                break;
            };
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
            let mut synced_under_root = false;
            for parent in &parents_to_sync {
                sync_directory_data(parent)?;
                if parent.starts_with(root_dir) {
                    synced_under_root = true;
                } else {
                    sync_directory(parent)?;
                }
            }
            if synced_under_root {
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

fn create_staged_chunk_file(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn stage_chunk_groups(staging_dir: &Path, groups: &[ChunkDirGroup<'_>]) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        for (_, items) in groups {
            for &(idx, target, bytes) in items {
                let err = |e: io::Error| format!("Atomic write {}: {e}", target.display());
                let staged = staging_dir.join(format!("{idx:08x}"));
                let mut file = create_staged_chunk_file(&staged).map_err(err)?;
                file.write_all(bytes).map_err(err)?;
                fsync_file(&file).map_err(err)?;
            }
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut pending: Vec<(File, &Path)> = Vec::with_capacity(UNIX_CHUNK_SYNC_SIZE);
        for (_, items) in groups {
            for &(idx, target, bytes) in items {
                let err = |e: io::Error| format!("Atomic write {}: {e}", target.display());
                let staged = staging_dir.join(format!("{idx:08x}"));
                let mut file = create_staged_chunk_file(&staged).map_err(err)?;
                file.write_all(bytes).map_err(err)?;
                pending.push((file, target));
                if pending.len() >= UNIX_CHUNK_SYNC_SIZE {
                    for (f, t) in &pending {
                        f.sync_all()
                            .map_err(|e| format!("Atomic write {}: {e}", t.display()))?;
                    }
                    pending.clear();
                }
            }
        }
        for (f, t) in &pending {
            f.sync_all()
                .map_err(|e| format!("Atomic write {}: {e}", t.display()))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        for (_, items) in groups {
            for &(idx, target, bytes) in items {
                let err = |e: io::Error| format!("Atomic write {}: {e}", target.display());
                let staged = staging_dir.join(format!("{idx:08x}"));
                let mut file = create_staged_chunk_file(&staged).map_err(err)?;
                file.write_all(bytes).map_err(err)?;
                file.sync_all().map_err(err)?;
            }
        }
        Ok(())
    }
}

fn publish_chunk_groups(staging_dir: &Path, groups: &[ChunkDirGroup<'_>]) -> Result<(), String> {
    for (dir, items) in groups {
        let mut renamed_any = false;
        for &(idx, target, bytes) in items {
            let staged = staging_dir.join(format!("{idx:08x}"));
            match fs::rename(&staged, target) {
                Ok(()) => renamed_any = true,
                Err(e) if e.kind() == io::ErrorKind::CrossesDevices => {
                    let _ = fs::remove_file(&staged);
                    write_file_atomic(target, bytes)?;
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

fn sweep_stale_chunk_staging_dirs(staging_parent: &Path) {
    let Ok(entries) = fs::read_dir(staging_parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let is_staging = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(CHUNK_STAGING_DIR_PREFIX));
        if is_staging
            && fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir() && !meta.is_symlink())
        {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

fn write_chunk_phase_batch(
    root_dir: &Path,
    staging_parent: &Path,
    entries: &[(&Path, &[u8])],
) -> Result<(), String> {
    if entries.is_empty() {
        return Ok(());
    }
    if entries.len() == 1 {
        return write_file_atomic(entries[0].0, entries[0].1);
    }

    let mut by_dir: BTreeMap<&Path, Vec<StagedChunkItem<'_>>> = BTreeMap::new();
    let mut target_dirs: BTreeSet<&Path> = BTreeSet::new();
    for (idx, &(path, bytes)) in entries.iter().enumerate() {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        target_dirs.insert(dir);
        by_dir.entry(dir).or_default().push((idx, path, bytes));
    }

    ensure_shard_dirs_batched(root_dir, &target_dirs)?;
    ensure_directory(staging_parent)?;
    let staging_dir = tempfile::Builder::new()
        .prefix(CHUNK_STAGING_DIR_PREFIX)
        .tempdir_in(staging_parent)
        .map_err(|e| format!("Create chunk staging directory in {}: {e}", staging_parent.display()))?;
    let staging_path = staging_dir.path();

    let groups: Vec<ChunkDirGroup<'_>> = by_dir.into_iter().collect();
    let worker_count = if entries.len() >= CHUNK_BATCH_PARALLEL_THRESHOLD {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(CHUNK_BATCH_MAX_WORKERS)
            .min(groups.len())
    } else {
        1
    };

    let mut buckets: Vec<Vec<ChunkDirGroup<'_>>> = (0..worker_count).map(|_| Vec::new()).collect();
    for (idx, group) in groups.into_iter().enumerate() {
        buckets[idx % worker_count].push(group);
    }

    let run_buckets = |f: fn(&Path, &[ChunkDirGroup<'_>]) -> Result<(), String>| -> Result<(), String> {
        if worker_count == 1 {
            f(staging_path, &buckets[0])
        } else {
            std::thread::scope(|scope| {
                let handles: Vec<_> = buckets
                    .iter()
                    .map(|bucket| scope.spawn(move || f(staging_path, bucket)))
                    .collect();
                let mut first_err = None;
                for handle in handles {
                    let res = handle
                        .join()
                        .unwrap_or_else(|_| Err("Chunk batch worker panicked".into()));
                    if let Err(e) = res {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                    }
                }
                first_err.map_or(Ok(()), Err)
            })
        }
    };

    run_buckets(stage_chunk_groups)?;
    #[cfg(target_os = "macos")]
    sync_directory(staging_path)?;
    run_buckets(publish_chunk_groups)?;
    #[cfg(target_os = "macos")]
    sync_directory(root_dir)?;

    staging_dir.close().map_err(|e| {
        format!(
            "Cleanup chunk staging directory in {}: {e}",
            staging_parent.display()
        )
    })
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Missing parent directory for {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".ket-chunk-tmp-")
        .tempfile_in(parent)
        .map_err(|e| format!("{}: {e}", parent.display()))?;
    tmp.write_all(bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    tmp.persist(path)
        .map_err(|e| format!("{}: {}", path.display(), e.error))?;
    Ok(())
}

#[derive(Debug)]
struct ChunkWriteBatchState {
    pending_chunks: HashMap<String, (PathBuf, Vec<u8>)>,
    pending_manifests: HashMap<String, (PathBuf, Vec<u8>)>,
    buffered_bytes: usize,
    max_batch_bytes: usize,
    swept_stale: bool,
}

impl Default for ChunkWriteBatchState {
    fn default() -> Self {
        Self::with_max_bytes(CHUNK_BATCH_MAX_BYTES)
    }
}

impl ChunkWriteBatchState {
    fn with_max_bytes(max_batch_bytes: usize) -> Self {
        Self {
            pending_chunks: HashMap::new(),
            pending_manifests: HashMap::new(),
            buffered_bytes: 0,
            max_batch_bytes: max_batch_bytes.max(64 * 1024),
            swept_stale: false,
        }
    }

    fn total_files(&self) -> usize {
        self.pending_chunks.len() + self.pending_manifests.len()
    }

    fn should_flush(&self) -> bool {
        self.buffered_bytes >= self.max_batch_bytes || self.total_files() >= CHUNK_BATCH_MAX_FILES
    }
}

/// Content-addressed chunk and manifest store rooted at `.ket/objects/chunks/`.
#[derive(Debug, Clone)]
pub struct ChunkStore {
    backing: Option<Box<Self>>,
    chunks_dir: PathBuf,
    manifests_dir: PathBuf,
    packs_dir: PathBuf,
    batch: Option<Arc<Mutex<ChunkWriteBatchState>>>,
    pack_catalog: Arc<RwLock<ChunkPackCatalog>>,
}

impl ChunkStore {
    /// Open the chunk store handle under `<store_root>/.ket/objects/chunks/`.
    ///
    /// Directories under `.ket/objects/chunks/` are created lazily on first chunk or manifest write.
    pub fn open(store_root: impl AsRef<Path>) -> Result<Self, String> {
        let chunks_dir = store_root.as_ref().join(".ket").join("objects").join("chunks");
        let manifests_dir = chunks_dir.join("manifests");
        let packs_dir = chunks_dir.join("packs");
        Ok(Self {
            backing: None,
            chunks_dir,
            manifests_dir,
            packs_dir,
            batch: None,
            pack_catalog: Arc::new(RwLock::new(ChunkPackCatalog::default())),
        })
    }

    /// Open an existing chunk store read-only without creating directories.
    pub fn open_readonly(store_root: impl AsRef<Path>) -> Self {
        let chunks_dir = store_root.as_ref().join(".ket").join("objects").join("chunks");
        let manifests_dir = chunks_dir.join("manifests");
        let packs_dir = chunks_dir.join("packs");
        Self {
            backing: None,
            chunks_dir,
            manifests_dir,
            packs_dir,
            batch: None,
            pack_catalog: Arc::new(RwLock::new(ChunkPackCatalog::default())),
        }
    }

    /// Construct a handle directly from a `chunks` directory path (e.g., filesystem remotes).
    pub fn from_chunks_dir(chunks_dir: impl AsRef<Path>) -> Self {
        let chunks_dir = chunks_dir.as_ref().to_path_buf();
        let manifests_dir = chunks_dir.join("manifests");
        let packs_dir = chunks_dir.join("packs");
        Self {
            backing: None,
            chunks_dir,
            manifests_dir,
            packs_dir,
            batch: None,
            pack_catalog: Arc::new(RwLock::new(ChunkPackCatalog::default())),
        }
    }

    /// Return a handle sharing this store's paths with a bounded-memory durable write batch.
    ///
    /// Callers must call [`Self::flush_batch`] before treating ingested assets as durable.
    pub fn with_write_batch(&self) -> Self {
        self.with_write_batch_budget(CHUNK_BATCH_MAX_BYTES)
    }

    /// Return a handle sharing this store's paths with an explicitly byte-bounded durable write batch.
    pub fn with_write_batch_budget(&self, max_batch_bytes: usize) -> Self {
        Self {
            backing: self.backing.clone(),
            chunks_dir: self.chunks_dir.clone(),
            manifests_dir: self.manifests_dir.clone(),
            packs_dir: self.packs_dir.clone(),
            batch: Some(Arc::new(Mutex::new(ChunkWriteBatchState::with_max_bytes(
                max_batch_bytes,
            )))),
            pack_catalog: Arc::clone(&self.pack_catalog),
        }
    }

    fn staging_parent(&self) -> &Path {
        if self.chunks_dir.file_name().is_some_and(|n| n == "chunks") {
            if let Some(objects_dir) = self.chunks_dir.parent() {
                if objects_dir.file_name().is_some_and(|n| n == "objects") {
                    if let Some(ket_dir) = objects_dir.parent() {
                        return ket_dir;
                    }
                }
            }
        }
        self.chunks_dir.parent().unwrap_or(&self.chunks_dir)
    }

    /// Return the workspace/store root when this chunk store lives under `<root>/.ket/objects/chunks`.
    pub fn store_root(&self) -> Option<&Path> {
        let ket_dir = self.staging_parent();
        if ket_dir.file_name().is_some_and(|n| n == ".ket") {
            ket_dir.parent()
        } else {
            None
        }
    }

    /// Durably flush all buffered chunks (first) and manifests (second) to disk.
    pub fn flush_batch(&self) -> Result<(), String> {
        let Some(ref batch_lock) = self.batch else {
            return Ok(());
        };
        let mut guard = batch_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let need_sweep = !guard.swept_stale;
        guard.swept_stale = true;
        if guard.pending_chunks.is_empty() && guard.pending_manifests.is_empty() {
            return Ok(());
        }
        let staging_parent = self.staging_parent();
        if need_sweep {
            sweep_stale_chunk_staging_dirs(staging_parent);
        }
        if guard.pending_chunks.len() + guard.pending_manifests.len() >= CHUNK_PACK_THRESHOLD {
            let chunk_pairs: Vec<(String, Vec<u8>)> = guard
                .pending_chunks
                .iter()
                .map(|(h, (_, b))| (h.clone(), b.clone()))
                .collect();
            let manifest_pairs: Vec<(String, Vec<u8>)> = guard
                .pending_manifests
                .iter()
                .map(|(h, (_, b))| (h.clone(), b.clone()))
                .collect();
            build_and_write_chunk_pack(&self.packs_dir, &chunk_pairs, &manifest_pairs)?;
            if let Ok(mut catalog) = self.pack_catalog.write() {
                let _ = catalog.refresh(&self.packs_dir);
            }
            guard.pending_chunks.clear();
            guard.pending_manifests.clear();
            guard.buffered_bytes = 0;
            return Ok(());
        }
        if !guard.pending_chunks.is_empty() {
            let refs: Vec<(&Path, &[u8])> = guard
                .pending_chunks
                .values()
                .map(|(p, b)| (p.as_path(), b.as_slice()))
                .collect();
            write_chunk_phase_batch(&self.chunks_dir, staging_parent, &refs)?;
        }
        if !guard.pending_manifests.is_empty() {
            let refs: Vec<(&Path, &[u8])> = guard
                .pending_manifests
                .values()
                .map(|(p, b)| (p.as_path(), b.as_slice()))
                .collect();
            write_chunk_phase_batch(&self.manifests_dir, staging_parent, &refs)?;
        }
        guard.pending_chunks.clear();
        guard.pending_manifests.clear();
        guard.buffered_bytes = 0;
        Ok(())
    }

    /// Stage preview writes separately while resolving parents from the durable store.
    pub fn preview(&self, scratch: &Path) -> Self {
        let mut overlay = Self::from_chunks_dir(scratch);
        overlay.backing = Some(Box::new(self.clone()));
        overlay
    }

    /// Root directory of this chunk store (`.ket/objects/chunks`).
    pub fn chunks_dir(&self) -> &Path {
        &self.chunks_dir
    }

    /// Manifests directory of this chunk store (`.ket/objects/chunks/manifests`).
    pub fn manifests_dir(&self) -> &Path {
        &self.manifests_dir
    }

    /// Chunk packfiles directory of this chunk store (`.ket/objects/chunks/packs`).
    pub fn packs_dir(&self) -> &Path {
        &self.packs_dir
    }

    fn has_packed_entry(&self, kind: ChunkPackEntryKind, sha512: &str) -> bool {
        let Ok(hash_bytes) = decode_sha512_hex(sha512) else {
            return false;
        };
        self.pack_catalog
            .write()
            .ok()
            .and_then(|mut cat| cat.contains_entry(&self.packs_dir, kind, &hash_bytes).ok())
            .unwrap_or(false)
    }

    /// On-disk path for chunk `sha512`.
    pub fn chunk_path(&self, sha512: &str) -> Result<PathBuf, String> {
        validate_sha512_hex(sha512)?;
        Ok(self
            .chunks_dir
            .join(&sha512[..2])
            .join(format!("{sha512}.chunk")))
    }

    /// On-disk path for manifest `manifest_sha512`.
    pub fn manifest_path(&self, manifest_sha512: &str) -> Result<PathBuf, String> {
        validate_sha512_hex(manifest_sha512)?;
        Ok(self
            .manifests_dir
            .join(&manifest_sha512[..2])
            .join(format!("{manifest_sha512}.json")))
    }

    /// Returns `true` when chunk `sha512` is present on disk, in a chunk pack, or staged in the active write batch.
    pub fn has_chunk_file(&self, sha512: &str) -> bool {
        if let Some(ref batch_lock) = self.batch {
            if batch_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_chunks
                .contains_key(sha512)
            {
                return true;
            }
        }
        if self.chunk_path(sha512).is_ok_and(|p| p.is_file()) {
            return true;
        }
        self.has_packed_entry(ChunkPackEntryKind::Chunk, sha512)
    }

    /// Returns `true` when manifest `manifest_sha512` is present on disk, in a chunk pack, or staged in the active write batch.
    pub fn has_manifest_file(&self, manifest_sha512: &str) -> bool {
        if let Some(ref batch_lock) = self.batch {
            if batch_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_manifests
                .contains_key(manifest_sha512)
            {
                return true;
            }
        }
        if self.manifest_path(manifest_sha512).is_ok_and(|p| p.is_file()) {
            return true;
        }
        self.has_packed_entry(ChunkPackEntryKind::Manifest, manifest_sha512)
    }

    /// Store raw chunk `bytes` under `sha512` after verifying exact `SHA-512` match.
    /// Returns `Ok(true)` if newly written, `Ok(false)` if already present and valid.
    pub fn put_chunk(&self, sha512: &str, bytes: &[u8]) -> Result<bool, String> {
        validate_sha512_hex(sha512)?;
        let actual = sha512_hex(bytes);
        if actual != sha512 {
            return Err(format!(
                "Chunk SHA-512 mismatch: expected {sha512}, computed {actual}"
            ));
        }
        let path = self.chunk_path(sha512)?;
        if let Some(ref batch_lock) = self.batch {
            let already_on_disk =
                path.is_file() || self.has_packed_entry(ChunkPackEntryKind::Chunk, sha512);
            let should_flush = {
                let mut guard = batch_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.pending_chunks.contains_key(sha512) || already_on_disk {
                    return Ok(false);
                }
                guard.buffered_bytes = guard.buffered_bytes.saturating_add(bytes.len());
                guard
                    .pending_chunks
                    .insert(sha512.to_string(), (path, bytes.to_vec()));
                guard.should_flush()
            };
            if should_flush {
                self.flush_batch()?;
            }
            return Ok(true);
        }
        if path.is_file() || self.has_packed_entry(ChunkPackEntryKind::Chunk, sha512) {
            return Ok(false);
        }
        write_file_atomic(&path, bytes)?;
        Ok(true)
    }

    /// Read and `SHA-512`-verify chunk bytes from disk or chunk pack.
    pub fn get_chunk_verified(&self, sha512: &str) -> Result<Vec<u8>, String> {
        if let Some(ref batch_lock) = self.batch {
            if let Some((_, bytes)) = batch_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_chunks
                .get(sha512)
            {
                let actual = sha512_hex(bytes);
                if actual != sha512 {
                    return Err(format!(
                        "Corrupt staged chunk {sha512}: computed {actual}"
                    ));
                }
                return Ok(bytes.clone());
            }
        }
        let path = self.chunk_path(sha512)?;
        if path.is_file() {
            let bytes = fs::read(&path)
                .map_err(|e| format!("Missing chunk {sha512} at {}: {e}", path.display()))?;
            let actual = sha512_hex(&bytes);
            if actual != sha512 {
                return Err(format!(
                    "Corrupt chunk {sha512} at {}: computed {actual}",
                    path.display()
                ));
            }
            return Ok(bytes);
        }
        let hash_bytes = decode_sha512_hex(sha512)?;
        let packed = {
            let mut catalog = self
                .pack_catalog
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            catalog.lookup_entry_bytes(&self.packs_dir, ChunkPackEntryKind::Chunk, &hash_bytes)?
        };
        if let Some(bytes) = packed {
            return Ok(bytes);
        }
        if let Some(parent) = self.backing.as_ref() {
            return parent.get_chunk_verified(sha512);
        }
        Err(format!(
            "Missing chunk {sha512} at {} (and not found in chunk packs)",
            path.display()
        ))
    }

    /// Persist a validated [`ChunkManifest`], returning `(manifest_sha512, was_new)`.
    pub fn put_manifest(&self, manifest: &ChunkManifest) -> Result<(String, bool), String> {
        manifest.validate_structure()?;
        let (raw, hash) = manifest.encode_canonical()?;
        let created = self.put_manifest_raw(&hash, &raw)?;
        Ok((hash, created))
    }

    /// Persist raw manifest JSON bytes under `manifest_sha512` after verifying digest and structure.
    pub fn put_manifest_raw(&self, manifest_sha512: &str, raw: &[u8]) -> Result<bool, String> {
        validate_sha512_hex(manifest_sha512)?;
        let actual = sha512_hex(raw);
        if actual != manifest_sha512 {
            return Err(format!(
                "Manifest SHA-512 mismatch: expected {manifest_sha512}, computed {actual}"
            ));
        }
        let manifest: ChunkManifest = serde_json::from_slice(raw)
            .map_err(|e| format!("Invalid ChunkManifest JSON {manifest_sha512}: {e}"))?;
        manifest.validate_structure()?;
        let path = self.manifest_path(manifest_sha512)?;
        if let Some(ref batch_lock) = self.batch {
            let already_on_disk = path.is_file()
                || self.has_packed_entry(ChunkPackEntryKind::Manifest, manifest_sha512);
            let should_flush = {
                let mut guard = batch_lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if guard.pending_manifests.contains_key(manifest_sha512) || already_on_disk {
                    return Ok(false);
                }
                guard.buffered_bytes = guard.buffered_bytes.saturating_add(raw.len());
                guard
                    .pending_manifests
                    .insert(manifest_sha512.to_string(), (path, raw.to_vec()));
                guard.should_flush()
            };
            if should_flush {
                self.flush_batch()?;
            }
            return Ok(true);
        }
        if path.is_file()
            || self.has_packed_entry(ChunkPackEntryKind::Manifest, manifest_sha512)
        {
            return Ok(false);
        }
        write_file_atomic(&path, raw)?;
        Ok(true)
    }

    /// Read raw manifest JSON bytes after verifying its `SHA-512` digest.
    pub fn get_manifest_raw(&self, manifest_sha512: &str) -> Result<Vec<u8>, String> {
        if let Some(ref batch_lock) = self.batch {
            if let Some((_, raw)) = batch_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .pending_manifests
                .get(manifest_sha512)
            {
                let actual = sha512_hex(raw);
                if actual != manifest_sha512 {
                    return Err(format!(
                        "Corrupt staged chunk manifest {manifest_sha512}: computed {actual}"
                    ));
                }
                return Ok(raw.clone());
            }
        }
        let path = self.manifest_path(manifest_sha512)?;
        if path.is_file() {
            let raw = fs::read(&path).map_err(|e| {
                format!(
                    "Missing chunk manifest {manifest_sha512} at {}: {e}",
                    path.display()
                )
            })?;
            let actual = sha512_hex(&raw);
            if actual != manifest_sha512 {
                return Err(format!(
                    "Corrupt chunk manifest {manifest_sha512} at {}: computed {actual}",
                    path.display()
                ));
            }
            return Ok(raw);
        }
        let hash_bytes = decode_sha512_hex(manifest_sha512)?;
        let packed = {
            let mut catalog = self
                .pack_catalog
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            catalog.lookup_entry_bytes(
                &self.packs_dir,
                ChunkPackEntryKind::Manifest,
                &hash_bytes,
            )?
        };
        if let Some(raw) = packed {
            return Ok(raw);
        }
        if let Some(parent) = self.backing.as_ref() {
            return parent.get_manifest_raw(manifest_sha512);
        }
        Err(format!(
            "Missing chunk manifest {manifest_sha512} at {} (and not found in chunk packs)",
            path.display()
        ))
    }

    /// Read and validate a [`ChunkManifest`] from disk.
    pub fn get_manifest_verified(&self, manifest_sha512: &str) -> Result<ChunkManifest, String> {
        let raw = self.get_manifest_raw(manifest_sha512)?;
        let manifest: ChunkManifest = serde_json::from_slice(&raw)
            .map_err(|e| format!("Corrupt chunk manifest JSON {manifest_sha512}: {e}"))?;
        manifest.validate_structure()?;
        Ok(manifest)
    }

    /// Ingest an in-memory binary payload through `registry`'s 4-tier fail-closed pipeline
    /// (custom codec -> `FastCDC` -> causal-parent Zstd delta -> raw), persisting chunks and
    /// manifest atomically and returning the pointer-only [`BlobRef`].
    pub fn ingest_bytes(
        &self,
        bytes: &[u8],
        media_type: &str,
        relative_path: Option<&str>,
        parent_blob_ref: Option<&BlobRef>,
        registry: &StorageCodecRegistry,
    ) -> Result<BlobRef, String> {
        let (blob_ref, manifest, chunks) =
            registry.encode_blob(bytes, media_type, relative_path, parent_blob_ref, Some(self))?;
        for (hash, payload) in &chunks {
            self.put_chunk(hash, payload)?;
        }
        let (manifest_hash, _) = self.put_manifest(&manifest)?;
        manifest.verify_matches_blob_ref(&manifest_hash, &blob_ref)?;
        Ok(blob_ref)
    }

    /// Stream-ingest a file from disk into the chunk store.
    ///
    /// Files at or below [`STREAMING_INGEST_THRESHOLD_BYTES`] (or matching a custom codec)
    /// execute the full 4-tier pipeline (including causal-parent Zstd deltas); larger files
    /// stream directly through a bounded ~2 MiB rolling `FastCDC` buffer so >32 MiB binaries
    /// never buffer whole-file bytes in RAM, while still verifying bit-exact `SHA-512`
    /// round-trip by streaming stored chunks back from disk before publishing the manifest.
    pub fn ingest_file_streaming(
        &self,
        path: &Path,
        relative_path: &str,
        parent_blob_ref: Option<&BlobRef>,
        registry: &StorageCodecRegistry,
    ) -> Result<BlobRef, String> {
        let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let file_len = meta.len();
        let mut header_buf = [0u8; 64];
        let header_read = {
            let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
            f.read(&mut header_buf)
                .map_err(|e| format!("{}: {e}", path.display()))?
        };
        let media_type = infer_media_type(relative_path, &header_buf[..header_read]);

        if file_len <= STREAMING_INGEST_THRESHOLD_BYTES
            || registry.has_matching_custom_codec(&media_type, Some(relative_path))
        {
            let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
            return self.ingest_bytes(
                &bytes,
                &media_type,
                Some(relative_path),
                parent_blob_ref,
                registry,
            );
        }

        let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut reader = BufReader::with_capacity(256 * 1024, file);
        let mut rolling = Vec::with_capacity(FASTCDC_MAX_SIZE * 2);
        let mut scratch = vec![0u8; 256 * 1024];
        let mut full_hasher = Sha512::new();
        let mut total_read = 0u64;
        let mut leaves = Vec::new();
        let mut eof = false;

        while !eof || !rolling.is_empty() {
            while !eof && rolling.len() < FASTCDC_MAX_SIZE {
                let n = reader
                    .read(&mut scratch)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                if n == 0 {
                    eof = true;
                    break;
                }
                full_hasher.update(&scratch[..n]);
                total_read += n as u64;
                rolling.extend_from_slice(&scratch[..n]);
            }
            if rolling.is_empty() {
                break;
            }
            let cut = if eof && rolling.len() <= FASTCDC_MIN_SIZE {
                rolling.len()
            } else {
                fastcdc_next_cut(&rolling, FASTCDC_MIN_SIZE, FASTCDC_AVG_SIZE, FASTCDC_MAX_SIZE)
            };
            let chunk_bytes = &rolling[..cut];
            let chunk_sha512 = sha512_hex(chunk_bytes);
            self.put_chunk(&chunk_sha512, chunk_bytes)?;
            leaves.push(ChunkLeaf {
                sha512: chunk_sha512,
                byte_len: cut as u64,
            });
            rolling.drain(..cut);
        }

        let original_sha512 = hex::encode(full_hasher.finalize());
        let tree = build_chunk_tree(leaves.clone());
        let (codec_id, recipe) = if leaves.len() == 1 && total_read <= FASTCDC_MIN_SIZE as u64 {
            (
                CODEC_ID_RAW.to_string(),
                StorageRecipe::Raw {
                    chunk_sha512: leaves[0].sha512.clone(),
                    byte_len: total_read,
                },
            )
        } else {
            (
                CODEC_ID_FASTCDC.to_string(),
                StorageRecipe::FastCdc {
                    chunks: leaves,
                    min_size: FASTCDC_MIN_SIZE,
                    avg_size: FASTCDC_AVG_SIZE,
                    max_size: FASTCDC_MAX_SIZE,
                },
            )
        };
        let manifest = ChunkManifest {
            version: CHUNK_MANIFEST_VERSION,
            sha512: original_sha512.clone(),
            byte_len: total_read,
            media_type,
            codec_id,
            tree,
            recipe,
        };
        manifest.validate_structure()?;
        self.flush_batch()?;

        let mut verify_hasher = Sha512::new();
        let mut verify_len = 0u64;
        for leaf in &manifest.tree.leaves {
            let stored = self.get_chunk_verified(&leaf.sha512)?;
            if stored.len() as u64 != leaf.byte_len {
                return Err(format!(
                    "Streaming round-trip chunk {} length mismatch",
                    leaf.sha512
                ));
            }
            verify_hasher.update(&stored);
            verify_len += stored.len() as u64;
        }
        let roundtrip_sha512 = hex::encode(verify_hasher.finalize());
        if roundtrip_sha512 != original_sha512 || verify_len != total_read {
            return Err(format!(
                "Fail-closed streaming round-trip SHA-512 mismatch: expected {original_sha512}, got {roundtrip_sha512}"
            ));
        }

        let (manifest_sha512, _) = self.put_manifest(&manifest)?;
        Ok(manifest.to_blob_ref(manifest_sha512))
    }

    /// Reconstruct full bytes of `blob_ref` into memory with fail-closed `SHA-512` verification.
    pub fn reconstruct_blob_with_registry(
        &self,
        blob_ref: &BlobRef,
        registry: &StorageCodecRegistry,
    ) -> Result<Vec<u8>, String> {
        blob_ref.validate()?;
        let manifest_hash = blob_ref
            .chunk_manifest
            .as_deref()
            .ok_or_else(|| format!("BlobRef {} missing chunk_manifest", blob_ref.sha512))?;
        let manifest = self.get_manifest_verified(manifest_hash)?;
        manifest.verify_matches_blob_ref(manifest_hash, blob_ref)?;
        registry.reconstruct_from_manifest(&manifest, self)
    }

    /// Stream reconstructed bytes of `blob_ref` into `writer` while verifying chunk and whole-blob `SHA-512`.
    ///
    /// For `FastCdc` and `Raw` recipes, streams one chunk (`<= 1 MiB`) at a time without buffering
    /// the entire file in RAM.
    pub fn stream_blob_to_writer(
        &self,
        blob_ref: &BlobRef,
        writer: &mut impl Write,
        registry: &StorageCodecRegistry,
    ) -> Result<u64, String> {
        blob_ref.validate()?;
        let manifest_hash = blob_ref
            .chunk_manifest
            .as_deref()
            .ok_or_else(|| format!("BlobRef {} missing chunk_manifest", blob_ref.sha512))?;
        let manifest = self.get_manifest_verified(manifest_hash)?;
        manifest.verify_matches_blob_ref(manifest_hash, blob_ref)?;

        match &manifest.recipe {
            StorageRecipe::FastCdc { chunks, .. } => {
                let mut full_hasher = Sha512::new();
                let mut total = 0u64;
                for leaf in chunks {
                    let chunk = self.get_chunk_verified(&leaf.sha512)?;
                    if chunk.len() as u64 != leaf.byte_len {
                        return Err(format!(
                            "Chunk {} byte length mismatch: expected {}, got {}",
                            leaf.sha512,
                            leaf.byte_len,
                            chunk.len()
                        ));
                    }
                    full_hasher.update(&chunk);
                    writer.write_all(&chunk).map_err(|e| e.to_string())?;
                    total += chunk.len() as u64;
                }
                let actual = hex::encode(full_hasher.finalize());
                if actual != blob_ref.sha512 || total != blob_ref.byte_len {
                    return Err(format!(
                        "Streamed blob {} failed SHA-512 verification (got {actual})",
                        blob_ref.sha512
                    ));
                }
                Ok(total)
            }
            StorageRecipe::Raw {
                chunk_sha512,
                byte_len,
            } => {
                let chunk = self.get_chunk_verified(chunk_sha512)?;
                if chunk.len() as u64 != *byte_len || sha512_hex(&chunk) != blob_ref.sha512 {
                    return Err(format!(
                        "Raw blob {} failed SHA-512 verification",
                        blob_ref.sha512
                    ));
                }
                writer.write_all(&chunk).map_err(|e| e.to_string())?;
                Ok(*byte_len)
            }
            StorageRecipe::ZstdCausalDelta { .. } | StorageRecipe::Custom { .. } => {
                let bytes = registry.reconstruct_from_manifest(&manifest, self)?;
                writer.write_all(&bytes).map_err(|e| e.to_string())?;
                Ok(bytes.len() as u64)
            }
        }
    }

    /// Open a bounded-memory streaming [`Read`]er over `blob_ref`, verifying every chunk and the
    /// full-blob `SHA-512` digest and byte length before yielding EOF.
    pub fn open_blob_reader<'a>(
        &'a self,
        blob_ref: &BlobRef,
        registry: &StorageCodecRegistry,
    ) -> Result<ChunkBlobReader<'a>, String> {
        blob_ref.validate()?;
        let manifest_hash = blob_ref
            .chunk_manifest
            .as_deref()
            .ok_or_else(|| format!("BlobRef {} missing chunk_manifest", blob_ref.sha512))?;
        let manifest = self.get_manifest_verified(manifest_hash)?;
        manifest.verify_matches_blob_ref(manifest_hash, blob_ref)?;

        let state = match manifest.recipe {
            StorageRecipe::FastCdc { chunks, .. } => ChunkBlobReaderState::FastCdc {
                store: self,
                chunks,
                next_idx: 0,
                current: Vec::new(),
                offset: 0,
                hasher: Box::new(Sha512::new()),
                total_read: 0,
                verified_eof: false,
            },
            StorageRecipe::Raw {
                chunk_sha512,
                byte_len,
            } => {
                let chunk = self.get_chunk_verified(&chunk_sha512)?;
                if chunk.len() as u64 != byte_len || sha512_hex(&chunk) != blob_ref.sha512 {
                    return Err(format!(
                        "Raw blob {} failed SHA-512 verification",
                        blob_ref.sha512
                    ));
                }
                ChunkBlobReaderState::Buffered {
                    bytes: chunk,
                    offset: 0,
                }
            }
            StorageRecipe::ZstdCausalDelta { .. } | StorageRecipe::Custom { .. } => {
                let bytes = registry.reconstruct_from_manifest(&manifest, self)?;
                if bytes.len() as u64 != blob_ref.byte_len || sha512_hex(&bytes) != blob_ref.sha512
                {
                    return Err(format!(
                        "Reconstructed blob {} failed SHA-512 verification",
                        blob_ref.sha512
                    ));
                }
                ChunkBlobReaderState::Buffered { bytes, offset: 0 }
            }
        };

        Ok(ChunkBlobReader {
            expected_sha512: blob_ref.sha512.clone(),
            expected_len: blob_ref.byte_len,
            state,
        })
    }

    /// Stream `blob_ref` into a temp file beside `dest`, verify exact `SHA-512`, and atomically rename.
    pub fn write_blob_to_file(
        &self,
        blob_ref: &BlobRef,
        dest: &Path,
        registry: &StorageCodecRegistry,
    ) -> Result<u64, String> {
        let parent = dest
            .parent()
            .ok_or_else(|| format!("Missing parent directory for {}", dest.display()))?;
        fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        let tmp = tempfile::Builder::new()
            .prefix(".ket-blob-out-")
            .tempfile_in(parent)
            .map_err(|e| format!("{}: {e}", parent.display()))?;
        let written = {
            let mut writer = BufWriter::with_capacity(256 * 1024, tmp.as_file());
            let n = self.stream_blob_to_writer(blob_ref, &mut writer, registry)?;
            writer
                .flush()
                .map_err(|e| format!("{}: {e}", dest.display()))?;
            n
        };
        tmp.persist(dest)
            .map_err(|e| format!("{}: {}", dest.display(), e.error))?;
        Ok(written)
    }

    /// Compute the exact `SHA-256` hex digest and byte length of `blob_ref` by streaming chunks
    /// from the store without buffering the entire binary in RAM, while enforcing fail-closed
    /// `SHA-512` verification.
    pub fn compute_blob_sha256_streaming(
        &self,
        blob_ref: &BlobRef,
        registry: &StorageCodecRegistry,
    ) -> Result<(String, u64), String> {
        struct Sha256Sink(Sha256);
        impl Write for Sha256Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.update(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let mut sink = Sha256Sink(Sha256::new());
        let streamed_len = self.stream_blob_to_writer(blob_ref, &mut sink, registry)?;
        if streamed_len != blob_ref.byte_len {
            return Err(format!(
                "Streamed blob {} length mismatch: expected {}, got {streamed_len}",
                blob_ref.sha512, blob_ref.byte_len
            ));
        }
        Ok((hex::encode(sink.0.finalize()), streamed_len))
    }

    /// Collect all manifests (ordered parent-before-child) and unique chunk `SHA-512`s required
    /// to reconstruct `blob_ref` across any causal-parent Zstd delta chain.
    pub fn collect_closure_for_blob_ref(
        &self,
        blob_ref: &BlobRef,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        blob_ref.validate()?;
        let manifest_hash = blob_ref
            .chunk_manifest
            .as_deref()
            .ok_or_else(|| format!("BlobRef {} missing chunk_manifest", blob_ref.sha512))?;
        self.collect_closure_for_manifest(manifest_hash)
    }

    /// Collect all manifests (ordered parent-before-child) and unique chunk `SHA-512`s required
    /// to reconstruct `manifest_sha512`.
    pub fn collect_closure_for_manifest(
        &self,
        manifest_sha512: &str,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let mut visited_manifests = BTreeSet::new();
        let mut manifests_postorder = Vec::new();
        let mut chunk_set = BTreeSet::new();
        let mut chunks_out = Vec::new();

        let mut stack = vec![manifest_sha512.to_string()];
        let mut ordered = Vec::new();
        while let Some(cur) = stack.pop() {
            if !visited_manifests.insert(cur.clone()) {
                return Err(format!("Cycle detected in chunk manifest delta chain at {cur}"));
            }
            let mf = self.get_manifest_verified(&cur)?;
            for ch in mf.referenced_chunks() {
                if chunk_set.insert(ch.clone()) {
                    chunks_out.push(ch);
                }
            }
            ordered.push(cur);
            if let Some(parent_mf) = mf.recipe.parent_manifest() {
                stack.push(parent_mf.to_string());
            }
        }
        ordered.reverse();
        manifests_postorder.extend(ordered);
        Ok((manifests_postorder, chunks_out))
    }

    /// Exhaustively verify a manifest, its chunk tree, every referenced chunk's `SHA-512`,
    /// its causal-parent delta keyframe chain (depth, acyclicity, keyframe termination),
    /// and full bit-exact reconstruction (`ket fsck`).
    pub fn verify_manifest_and_chain(
        &self,
        manifest_sha512: &str,
        registry: &StorageCodecRegistry,
    ) -> Result<ChunkManifest, String> {
        let manifest = self.get_manifest_verified(manifest_sha512)?;
        let mut seen = BTreeSet::new();
        let mut cur_hash = manifest_sha512.to_string();
        let mut cur_mf = manifest.clone();
        let mut prev_depth: Option<u32> = None;
        let max_depth = registry
            .zstd_delta
            .max_chain_depth
            .max(DEFAULT_MAX_DELTA_CHAIN_DEPTH * 4);

        loop {
            if !seen.insert(cur_hash.clone()) {
                return Err(format!(
                    "Cycle detected in causal delta chain at manifest {cur_hash}"
                ));
            }
            let depth = cur_mf.recipe.delta_chain_depth();
            if depth > max_depth {
                return Err(format!(
                    "Delta chain depth {depth} exceeds maximum {max_depth} at manifest {cur_hash}"
                ));
            }
            if let Some(child_depth) = prev_depth {
                if child_depth != depth + 1 {
                    return Err(format!(
                        "Inconsistent delta chain depth: child depth {child_depth}, parent depth {depth} at {cur_hash}"
                    ));
                }
            }
            for ch in cur_mf.referenced_chunks() {
                self.get_chunk_verified(&ch)?;
            }
            match &cur_mf.recipe {
                StorageRecipe::ZstdCausalDelta {
                    parent_sha512,
                    parent_manifest,
                    ..
                } => {
                    let parent_mf = self.get_manifest_verified(parent_manifest)?;
                    if parent_mf.sha512 != *parent_sha512 {
                        return Err(format!(
                            "Delta manifest {cur_hash} references parent sha512 {parent_sha512}, but manifest {parent_manifest} has {}",
                            parent_mf.sha512
                        ));
                    }
                    prev_depth = Some(depth);
                    cur_hash.clone_from(parent_manifest);
                    cur_mf = parent_mf;
                }
                StorageRecipe::Raw { .. }
                | StorageRecipe::FastCdc { .. }
                | StorageRecipe::Custom { .. } => {
                    break;
                }
            }
        }

        let blob_ref = manifest.to_blob_ref(manifest_sha512.to_string());
        let mut sink = std::io::sink();
        self.stream_blob_to_writer(&blob_ref, &mut sink, registry)?;
        Ok(manifest)
    }
}

impl ChunkResolver for ChunkStore {
    fn get_chunk(&self, sha512: &str) -> Result<Vec<u8>, String> {
        self.get_chunk_verified(sha512)
    }

    fn get_manifest(&self, manifest_sha512: &str) -> Result<ChunkManifest, String> {
        self.get_manifest_verified(manifest_sha512)
    }

    fn has_chunk(&self, sha512: &str) -> bool {
        self.has_chunk_file(sha512)
    }

    fn reconstruct_blob(&self, blob_ref: &BlobRef) -> Result<Vec<u8>, String> {
        self.reconstruct_blob_with_registry(blob_ref, &StorageCodecRegistry::default())
    }
}

enum ChunkBlobReaderState<'a> {
    FastCdc {
        store: &'a ChunkStore,
        chunks: Vec<ChunkLeaf>,
        next_idx: usize,
        current: Vec<u8>,
        offset: usize,
        hasher: Box<Sha512>,
        total_read: u64,
        verified_eof: bool,
    },
    Buffered {
        bytes: Vec<u8>,
        offset: usize,
    },
}

/// Bounded-memory streaming [`Read`] adapter over a verified [`BlobRef`] in [`ChunkStore`].
///
/// For `FastCdc` recipes, loads and verifies one chunk at a time and checks the full-blob
/// `SHA-512` digest and byte length before reporting EOF.
pub struct ChunkBlobReader<'a> {
    expected_sha512: String,
    expected_len: u64,
    state: ChunkBlobReaderState<'a>,
}

impl std::fmt::Debug for ChunkBlobReader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkBlobReader")
            .field("expected_sha512", &self.expected_sha512)
            .field("expected_len", &self.expected_len)
            .finish_non_exhaustive()
    }
}

impl Read for ChunkBlobReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &mut self.state {
            ChunkBlobReaderState::Buffered { bytes, offset } => {
                if *offset >= bytes.len() {
                    return Ok(0);
                }
                let avail = &bytes[*offset..];
                let n = avail.len().min(buf.len());
                buf[..n].copy_from_slice(&avail[..n]);
                *offset += n;
                Ok(n)
            }
            ChunkBlobReaderState::FastCdc {
                store,
                chunks,
                next_idx,
                current,
                offset,
                hasher,
                total_read,
                verified_eof,
            } => loop {
                if *offset < current.len() {
                    let avail = &current[*offset..];
                    let n = avail.len().min(buf.len());
                    buf[..n].copy_from_slice(&avail[..n]);
                    *offset += n;
                    return Ok(n);
                }
                if *next_idx >= chunks.len() {
                    if !*verified_eof {
                        let actual = hex::encode((**hasher).clone().finalize());
                        if actual != self.expected_sha512 || *total_read != self.expected_len {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "Streamed blob {} failed SHA-512 verification (got {actual}, len {total_read}/{})",
                                    self.expected_sha512, self.expected_len
                                ),
                            ));
                        }
                        *verified_eof = true;
                    }
                    return Ok(0);
                }
                let leaf = &chunks[*next_idx];
                let chunk = store
                    .get_chunk_verified(&leaf.sha512)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if chunk.len() as u64 != leaf.byte_len {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "Chunk {} byte length mismatch: expected {}, got {}",
                            leaf.sha512,
                            leaf.byte_len,
                            chunk.len()
                        ),
                    ));
                }
                hasher.update(&chunk);
                *total_read = total_read.saturating_add(chunk.len() as u64);
                *current = chunk;
                *offset = 0;
                *next_idx += 1;
            },
        }
    }
}
