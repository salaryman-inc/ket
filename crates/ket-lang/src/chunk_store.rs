//! Immutable `SHA-512` content-addressed chunk and manifest store under `.ket/objects/chunks/`.
//!
//! Supports bounded-memory streaming ingestion and reconstruction for binaries larger than 32 MiB
//! without buffering entire files in RAM, while enforcing mandatory fail-closed `SHA-512`
//! verification on every chunk, manifest, delta chain, and round-trip write.

use crate::storage_codec::{
    build_chunk_tree, fastcdc_next_cut, infer_media_type, sha512_hex, validate_sha512_hex,
    ChunkLeaf, ChunkManifest, ChunkResolver, StorageCodecRegistry, StorageRecipe,
    CHUNK_MANIFEST_VERSION, CODEC_ID_FASTCDC, CODEC_ID_RAW, DEFAULT_MAX_DELTA_CHAIN_DEPTH,
    FASTCDC_AVG_SIZE, FASTCDC_MAX_SIZE, FASTCDC_MIN_SIZE,
};
use ket_core::BlobRef;
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// File size threshold above which `ingest_file_streaming` uses bounded-memory streaming `FastCDC`
/// instead of reading the full file into RAM.
pub const STREAMING_INGEST_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;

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

/// Content-addressed chunk and manifest store rooted at `.ket/objects/chunks/`.
#[derive(Debug, Clone)]
pub struct ChunkStore {
    backing: Option<Box<Self>>,
    chunks_dir: PathBuf,
    manifests_dir: PathBuf,
}

impl ChunkStore {
    /// Open the chunk store handle under `<store_root>/.ket/objects/chunks/`.
    ///
    /// Directories under `.ket/objects/chunks/` are created lazily on first chunk or manifest write.
    pub fn open(store_root: impl AsRef<Path>) -> Result<Self, String> {
        let chunks_dir = store_root.as_ref().join(".ket").join("objects").join("chunks");
        let manifests_dir = chunks_dir.join("manifests");
        Ok(Self {
            backing: None,
            chunks_dir,
            manifests_dir,
        })
    }

    /// Open an existing chunk store read-only without creating directories.
    pub fn open_readonly(store_root: impl AsRef<Path>) -> Self {
        let chunks_dir = store_root.as_ref().join(".ket").join("objects").join("chunks");
        let manifests_dir = chunks_dir.join("manifests");
        Self {
            backing: None,
            chunks_dir,
            manifests_dir,
        }
    }

    /// Construct a handle directly from a `chunks` directory path (e.g., filesystem remotes).
    pub fn from_chunks_dir(chunks_dir: impl AsRef<Path>) -> Self {
        let chunks_dir = chunks_dir.as_ref().to_path_buf();
        let manifests_dir = chunks_dir.join("manifests");
        Self {
            backing: None,
            chunks_dir,
            manifests_dir,
        }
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

    /// Returns `true` when chunk `sha512` is present on disk.
    pub fn has_chunk_file(&self, sha512: &str) -> bool {
        self.chunk_path(sha512).is_ok_and(|p| p.is_file())
    }

    /// Returns `true` when manifest `manifest_sha512` is present on disk.
    pub fn has_manifest_file(&self, manifest_sha512: &str) -> bool {
        self.manifest_path(manifest_sha512).is_ok_and(|p| p.is_file())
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
        if path.is_file() {
            return Ok(false);
        }
        write_file_atomic(&path, bytes)?;
        Ok(true)
    }

    /// Read and `SHA-512`-verify chunk bytes from disk.
    pub fn get_chunk_verified(&self, sha512: &str) -> Result<Vec<u8>, String> {
        let path = self.chunk_path(sha512)?;
        if let Some(parent) = self.backing.as_ref().filter(|_| !path.exists()) {
            return parent.get_chunk_verified(sha512);
        }
        let bytes = fs::read(&path)
            .map_err(|e| format!("Missing chunk {sha512} at {}: {e}", path.display()))?;
        let actual = sha512_hex(&bytes);
        if actual != sha512 {
            return Err(format!(
                "Corrupt chunk {sha512} at {}: computed {actual}",
                path.display()
            ));
        }
        Ok(bytes)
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
        if path.is_file() {
            return Ok(false);
        }
        write_file_atomic(&path, raw)?;
        Ok(true)
    }

    /// Read raw manifest JSON bytes after verifying its `SHA-512` digest.
    pub fn get_manifest_raw(&self, manifest_sha512: &str) -> Result<Vec<u8>, String> {
        let path = self.manifest_path(manifest_sha512)?;
        if let Some(parent) = self.backing.as_ref().filter(|_| !path.exists()) {
            return parent.get_manifest_raw(manifest_sha512);
        }
        let raw = fs::read(&path)
            .map_err(|e| format!("Missing chunk manifest {manifest_sha512} at {}: {e}", path.display()))?;
        let actual = sha512_hex(&raw);
        if actual != manifest_sha512 {
            return Err(format!(
                "Corrupt chunk manifest {manifest_sha512} at {}: computed {actual}",
                path.display()
            ));
        }
        Ok(raw)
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
