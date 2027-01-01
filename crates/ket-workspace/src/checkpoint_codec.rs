//! Compact, parallel-zstd-blocked binary encoding (`KETCP1`) for large base
//! [`FrontierCheckpoint`] manifests stored under `.ket/checkpoints/<label>.json`.
//!
//! Preserves an uncompressed canonical JSON metadata shell at the start of the file so cold
//! reopen (`load_checkpoint_meta`) reads metadata in `O(1)` without decompressing headers,
//! stores repeated module/language names in per-block string tables compressed with zstd,
//! keeps raw 48-byte `SHA-384` `contract_hash` and 48-byte `SHA-384` `blob_hash` digests
//! uncompressed to avoid wasting CPU on high-entropy cryptographic bytes, and protects the
//! entire file with a trailing `SHA-384` digest and fail-closed `schemaVersion` header.

use crate::object_store::{FrontierCheckpoint, NodeHeader};
use ket_core::{NodeId, NodeKind, SemanticNode};
use ket_crypto::{fast_sha384, schema};
use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

const COMPACT_CP_MAGIC: &[u8; 8] = b"KETCP1\0\0";
const COMPACT_CP_FOOTER_MAGIC: &[u8; 8] = b"KCP1END\0";
const COMPACT_CP_SCHEMA_VERSION: u32 = 1;
const FLAG_ZSTD: u32 = 1;
const HEADER_LEN: usize = 32;
const BLOCK_META_LEN: usize = 12;
const CONTRACT_HASH_LEN: usize = 48;
const BLOB_HASH_LEN: usize = 48;
const HASH_PAIR_LEN: usize = CONTRACT_HASH_LEN + BLOB_HASH_LEN;
const FOOTER_LEN: usize = 48 + 8;
const TARGET_ENTRIES_PER_BLOCK: usize = 8192;
const MAX_META_JSON_BYTES: usize = 4 * 1024 * 1024;
const MAX_UNCOMPRESSED_BLOCK_META_BYTES: usize = 64 * 1024 * 1024;
const MAX_COMPACT_WORKERS: usize = 16;
const ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Clone, Copy)]
struct CompactBlockMeta {
    meta_compressed_len: u32,
    meta_uncompressed_len: u32,
    entry_count: u32,
}

#[derive(Debug)]
struct EncodedCompactBlock {
    meta_compressed: Vec<u8>,
    meta_uncompressed_len: u32,
    hashes_raw: Vec<u8>,
    entry_count: u32,
}

#[derive(Debug, Clone, Copy)]
struct CompactHeader {
    flags: u32,
    meta_json_len: usize,
    header_count: usize,
    block_count: usize,
}

pub(crate) fn is_compact_checkpoint_bytes(bytes: &[u8]) -> bool {
    bytes.len() >= COMPACT_CP_MAGIC.len() && &bytes[..COMPACT_CP_MAGIC.len()] == COMPACT_CP_MAGIC
}

const fn node_kind_to_tag(kind: &NodeKind) -> u8 {
    match kind {
        NodeKind::Function => 0,
        NodeKind::Type => 1,
        NodeKind::Const => 2,
        NodeKind::Class => 3,
        NodeKind::Statement => 4,
        NodeKind::Asset => 5,
        NodeKind::DbTable => 6,
        NodeKind::DbColumn => 7,
        NodeKind::DbMigration => 8,
        NodeKind::HttpRoute => 9,
        NodeKind::TauriCommand => 10,
        NodeKind::GraphQlType => 11,
        NodeKind::GraphQlOperation => 12,
        NodeKind::EnvVar => 13,
        NodeKind::PackageDep => 14,
        NodeKind::Secret => 15,
        NodeKind::ResourceDocument => 16,
        NodeKind::ResourceEntry => 17,
        NodeKind::ResourceSchema => 18,
        NodeKind::Heading => 19,
        NodeKind::Section => 20,
        NodeKind::CodeBlock => 21,
    }
}

fn node_kind_from_tag(tag: u8) -> Result<NodeKind, String> {
    match tag {
        0 => Ok(NodeKind::Function),
        1 => Ok(NodeKind::Type),
        2 => Ok(NodeKind::Const),
        3 => Ok(NodeKind::Class),
        4 => Ok(NodeKind::Statement),
        5 => Ok(NodeKind::Asset),
        6 => Ok(NodeKind::DbTable),
        7 => Ok(NodeKind::DbColumn),
        8 => Ok(NodeKind::DbMigration),
        9 => Ok(NodeKind::HttpRoute),
        10 => Ok(NodeKind::TauriCommand),
        11 => Ok(NodeKind::GraphQlType),
        12 => Ok(NodeKind::GraphQlOperation),
        13 => Ok(NodeKind::EnvVar),
        14 => Ok(NodeKind::PackageDep),
        15 => Ok(NodeKind::Secret),
        16 => Ok(NodeKind::ResourceDocument),
        17 => Ok(NodeKind::ResourceEntry),
        18 => Ok(NodeKind::ResourceSchema),
        19 => Ok(NodeKind::Heading),
        20 => Ok(NodeKind::Section),
        21 => Ok(NodeKind::CodeBlock),
        other => Err(format!("Unsupported compact checkpoint NodeKind tag {other}")),
    }
}

fn is_canonical_lower_hex(s: &str, expected_chars: usize) -> bool {
    s.len() == expected_chars
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn decode_hex_exact<const N: usize>(s: &str) -> Option<[u8; N]> {
    if !is_canonical_lower_hex(s, N * 2) {
        return None;
    }
    let decoded = hex::decode(s).ok()?;
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Some(out)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, String> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or_else(|| "Truncated compact checkpoint manifest".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_compact_header(path: &Path, header: &[u8; HEADER_LEN]) -> Result<CompactHeader, String> {
    if &header[0..8] != COMPACT_CP_MAGIC {
        return Err(format!(
            "Corrupt compact checkpoint {}: invalid magic",
            path.display()
        ));
    }
    let version = read_u32_le(header, 8)?;
    if version == 0 || version > COMPACT_CP_SCHEMA_VERSION {
        return Err(format!(
            "{}: Unsupported compact checkpoint schemaVersion {version}. Upgrade ket.",
            path.display()
        ));
    }
    let flags = read_u32_le(header, 12)?;
    if (flags & !FLAG_ZSTD) != 0 {
        return Err(format!(
            "{}: Unsupported compact checkpoint flags {flags}. Upgrade ket.",
            path.display()
        ));
    }
    let meta_json_len = read_u32_le(header, 16)? as usize;
    if meta_json_len == 0 || meta_json_len > MAX_META_JSON_BYTES {
        return Err(format!(
            "Corrupt compact checkpoint {}: invalid metadata length {meta_json_len}",
            path.display()
        ));
    }
    let header_count = read_u32_le(header, 20)? as usize;
    let block_count = read_u32_le(header, 24)? as usize;
    let reserved = read_u32_le(header, 28)?;
    if reserved != 0 {
        return Err(format!(
            "{}: Unsupported compact checkpoint reserved field {reserved}. Upgrade ket.",
            path.display()
        ));
    }
    Ok(CompactHeader {
        flags,
        meta_json_len,
        header_count,
        block_count,
    })
}

fn parse_block_table(
    path: &Path,
    hdr: CompactHeader,
    table_bytes: &[u8],
    file_len: u64,
) -> Result<Vec<CompactBlockMeta>, String> {
    let mut blocks = Vec::with_capacity(hdr.block_count);
    let mut total_entries = 0usize;
    let mut payload_bytes = 0u64;
    let mut pos = 0usize;
    for _ in 0..hdr.block_count {
        let meta_compressed_len = read_u32_le(table_bytes, pos)?;
        let meta_uncompressed_len = read_u32_le(table_bytes, pos + 4)?;
        let entry_count = read_u32_le(table_bytes, pos + 8)?;
        pos += BLOCK_META_LEN;
        if meta_uncompressed_len as usize > MAX_UNCOMPRESSED_BLOCK_META_BYTES {
            return Err(format!(
                "Corrupt compact checkpoint {}: block metadata exceeds maximum size",
                path.display()
            ));
        }
        total_entries = total_entries
            .checked_add(entry_count as usize)
            .ok_or_else(|| format!("Corrupt compact checkpoint {}: entry overflow", path.display()))?;
        let hash_bytes = u64::from(entry_count)
            .checked_mul(HASH_PAIR_LEN as u64)
            .ok_or_else(|| format!("Corrupt compact checkpoint {}: hash size overflow", path.display()))?;
        payload_bytes = payload_bytes
            .checked_add(u64::from(meta_compressed_len))
            .and_then(|v| v.checked_add(hash_bytes))
            .ok_or_else(|| format!("Corrupt compact checkpoint {}: payload overflow", path.display()))?;
        blocks.push(CompactBlockMeta {
            meta_compressed_len,
            meta_uncompressed_len,
            entry_count,
        });
    }
    if total_entries != hdr.header_count {
        return Err(format!(
            "Corrupt compact checkpoint {}: header count mismatch ({total_entries} != {})",
            path.display(),
            hdr.header_count
        ));
    }
    let table_len = (hdr.block_count as u64)
        .checked_mul(BLOCK_META_LEN as u64)
        .ok_or_else(|| format!("Corrupt compact checkpoint {}: table overflow", path.display()))?;
    let expected_len = (HEADER_LEN as u64)
        .checked_add(hdr.meta_json_len as u64)
        .and_then(|v| v.checked_add(table_len))
        .and_then(|v| v.checked_add(payload_bytes))
        .and_then(|v| v.checked_add(FOOTER_LEN as u64))
        .ok_or_else(|| format!("Corrupt compact checkpoint {}: file size overflow", path.display()))?;
    if expected_len != file_len {
        return Err(format!(
            "Corrupt compact checkpoint {}: layout size mismatch (expected {expected_len}, actual {file_len})",
            path.display()
        ));
    }
    Ok(blocks)
}

/// Validate a compact checkpoint manifest's `schemaVersion` and embedded metadata shell
/// `schemaVersion`, failing closed on future versions.
pub(crate) fn check_compact_checkpoint_schema(path: &Path, raw: &[u8]) -> Result<(), String> {
    if raw.len() < HEADER_LEN + FOOTER_LEN {
        return Err(format!("Truncated compact checkpoint {}", path.display()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);
    let hdr = parse_compact_header(path, &header)?;
    let meta_end = HEADER_LEN + hdr.meta_json_len;
    let meta_slice = raw
        .get(HEADER_LEN..meta_end)
        .ok_or_else(|| format!("Truncated compact checkpoint {}", path.display()))?;
    schema::current(meta_slice).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

fn push_len_prefixed(dst: &mut Vec<u8>, s: &str) -> Result<(), String> {
    let len = u32::try_from(s.len())
        .map_err(|_| "Compact checkpoint string exceeds u32 length".to_string())?;
    dst.extend_from_slice(&len.to_le_bytes());
    dst.extend_from_slice(s.as_bytes());
    Ok(())
}

fn read_len_prefixed_str<'a>(src: &'a [u8], pos: &mut usize) -> Result<&'a str, String> {
    let len = read_u32_le(src, *pos)? as usize;
    *pos += 4;
    let slice = src
        .get(*pos..*pos + len)
        .ok_or_else(|| "Truncated string in compact checkpoint block".to_string())?;
    *pos += len;
    std::str::from_utf8(slice)
        .map_err(|e| format!("Invalid UTF-8 in compact checkpoint block: {e}"))
}

/// Borrowed node metadata and precomputed binary hashes for zero-copy `KETCP1` encoding.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CompactHeaderInput<'a> {
    pub(crate) node: &'a SemanticNode,
    pub(crate) contract_sha384: [u8; 48],
    pub(crate) blob_sha384: [u8; 48],
}

/// Owned compact node header metadata with raw `SHA-384` digests for body-free streaming encoding.
#[derive(Debug, Clone)]
pub(crate) struct CompactHeaderOwned {
    pub(crate) id: String,
    pub(crate) module: ket_core::SharedStr,
    pub(crate) name: String,
    pub(crate) kind: NodeKind,
    pub(crate) language: ket_core::SharedStr,
    pub(crate) contract_sha384: [u8; 48],
    pub(crate) blob_sha384: [u8; 48],
}

fn encode_compact_block_from_owned(
    slice: &[CompactHeaderOwned],
) -> Result<EncodedCompactBlock, String> {
    let mut modules: Vec<&str> = Vec::new();
    let mut module_map: HashMap<&str, u32> = HashMap::new();
    let mut langs: Vec<&str> = Vec::new();
    let mut lang_map: HashMap<&str, u32> = HashMap::new();

    let mut hashes_raw = Vec::with_capacity(slice.len() * HASH_PAIR_LEN);
    let mut entry_meta: Vec<(&str, &str, u32, u32, u8)> = Vec::with_capacity(slice.len());

    for item in slice {
        hashes_raw.extend_from_slice(&item.contract_sha384);
        hashes_raw.extend_from_slice(&item.blob_sha384);

        let mod_idx = if let Some(&idx) = module_map.get(item.module.as_str()) {
            idx
        } else {
            let idx = u32::try_from(modules.len())
                .map_err(|_| "Compact checkpoint module table overflow".to_string())?;
            modules.push(item.module.as_str());
            module_map.insert(item.module.as_str(), idx);
            idx
        };
        let lang_idx = if let Some(&idx) = lang_map.get(item.language.as_str()) {
            idx
        } else {
            let idx = u32::try_from(langs.len())
                .map_err(|_| "Compact checkpoint language table overflow".to_string())?;
            langs.push(item.language.as_str());
            lang_map.insert(item.language.as_str(), idx);
            idx
        };
        entry_meta.push((
            item.id.as_str(),
            item.name.as_str(),
            mod_idx,
            lang_idx,
            node_kind_to_tag(&item.kind),
        ));
    }

    let mut meta_raw = Vec::with_capacity(slice.len() * 64 + 1024);
    meta_raw.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    for m in &modules {
        push_len_prefixed(&mut meta_raw, m)?;
    }
    meta_raw.extend_from_slice(&(langs.len() as u32).to_le_bytes());
    for l in &langs {
        push_len_prefixed(&mut meta_raw, l)?;
    }
    meta_raw.extend_from_slice(&(entry_meta.len() as u32).to_le_bytes());
    for (id, name, mod_idx, lang_idx, kind_tag) in entry_meta {
        push_len_prefixed(&mut meta_raw, id)?;
        push_len_prefixed(&mut meta_raw, name)?;
        meta_raw.extend_from_slice(&mod_idx.to_le_bytes());
        meta_raw.extend_from_slice(&lang_idx.to_le_bytes());
        meta_raw.push(kind_tag);
    }

    if meta_raw.len() > MAX_UNCOMPRESSED_BLOCK_META_BYTES {
        return Err("Compact checkpoint metadata block exceeds maximum size".into());
    }
    let meta_uncompressed_len = u32::try_from(meta_raw.len())
        .map_err(|_| "Compact checkpoint block length overflow".to_string())?;
    let meta_compressed = ket_lang::zstd_compress_block(&meta_raw, ZSTD_LEVEL)
        .map_err(|e| format!("Compact checkpoint zstd compress: {e}"))?;
    let entry_count = u32::try_from(slice.len())
        .map_err(|_| "Compact checkpoint entry count overflow".to_string())?;

    Ok(EncodedCompactBlock {
        meta_compressed,
        meta_uncompressed_len,
        hashes_raw,
        entry_count,
    })
}

/// Encode a large full base [`FrontierCheckpoint`] directly from sorted owned compact headers
/// without requiring live [`SemanticNode`] bodies in memory.
pub(crate) fn encode_compact_checkpoint_from_owned(
    checkpoint_shell: &FrontierCheckpoint,
    sorted_headers: &[CompactHeaderOwned],
) -> Result<Option<Vec<u8>>, String> {
    if checkpoint_shell.base_checkpoint.is_some() || sorted_headers.is_empty() {
        return Ok(None);
    }
    let empty_cp = FrontierCheckpoint {
        frontier_id: checkpoint_shell.frontier_id.clone(),
        frontier_index: checkpoint_shell.frontier_index,
        merkle_root_hex: checkpoint_shell.merkle_root_hex.clone(),
        log_entry_count: checkpoint_shell.log_entry_count,
        history_hash: checkpoint_shell.history_hash.clone(),
        prefix_cache_sha512: checkpoint_shell.prefix_cache_sha512.clone(),
        base_checkpoint: None,
        delta_packs: Vec::new(),
        removed_node_ids: Vec::new(),
        node_headers: BTreeMap::new(),
    };
    let meta_json = schema::encode(&empty_cp)?;
    if meta_json.len() > MAX_META_JSON_BYTES {
        return Ok(None);
    }
    let slices: Vec<&[CompactHeaderOwned]> = sorted_headers
        .chunks(TARGET_ENTRIES_PER_BLOCK)
        .collect();
    let mut blocks = Vec::with_capacity(slices.len());
    for slice in slices {
        blocks.push(encode_compact_block_from_owned(slice)?);
    }
    Ok(Some(assemble_compact_checkpoint_bytes(
        &meta_json,
        sorted_headers.len(),
        &blocks,
    )))
}

fn encode_compact_block_from_inputs(
    slice: &[CompactHeaderInput<'_>],
) -> Result<EncodedCompactBlock, String> {
    let mut modules: Vec<&str> = Vec::new();
    let mut module_map: HashMap<&str, u32> = HashMap::new();
    let mut langs: Vec<&str> = Vec::new();
    let mut lang_map: HashMap<&str, u32> = HashMap::new();

    let mut hashes_raw = Vec::with_capacity(slice.len() * HASH_PAIR_LEN);
    let mut entry_meta: Vec<(&str, &str, u32, u32, u8)> = Vec::with_capacity(slice.len());

    for item in slice {
        let node = item.node;
        hashes_raw.extend_from_slice(&item.contract_sha384);
        hashes_raw.extend_from_slice(&item.blob_sha384);

        let mod_idx = if let Some(&idx) = module_map.get(node.module.as_str()) {
            idx
        } else {
            let idx = u32::try_from(modules.len())
                .map_err(|_| "Compact checkpoint module table overflow".to_string())?;
            modules.push(node.module.as_str());
            module_map.insert(node.module.as_str(), idx);
            idx
        };
        let lang_idx = if let Some(&idx) = lang_map.get(node.language.as_str()) {
            idx
        } else {
            let idx = u32::try_from(langs.len())
                .map_err(|_| "Compact checkpoint language table overflow".to_string())?;
            langs.push(node.language.as_str());
            lang_map.insert(node.language.as_str(), idx);
            idx
        };
        entry_meta.push((
            node.id.as_str(),
            node.name.as_str(),
            mod_idx,
            lang_idx,
            node_kind_to_tag(&node.kind),
        ));
    }

    let mut meta_raw = Vec::with_capacity(slice.len() * 64 + 1024);
    meta_raw.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    for m in &modules {
        push_len_prefixed(&mut meta_raw, m)?;
    }
    meta_raw.extend_from_slice(&(langs.len() as u32).to_le_bytes());
    for l in &langs {
        push_len_prefixed(&mut meta_raw, l)?;
    }
    meta_raw.extend_from_slice(&(entry_meta.len() as u32).to_le_bytes());
    for (id, name, mod_idx, lang_idx, kind_tag) in entry_meta {
        push_len_prefixed(&mut meta_raw, id)?;
        push_len_prefixed(&mut meta_raw, name)?;
        meta_raw.extend_from_slice(&mod_idx.to_le_bytes());
        meta_raw.extend_from_slice(&lang_idx.to_le_bytes());
        meta_raw.push(kind_tag);
    }

    if meta_raw.len() > MAX_UNCOMPRESSED_BLOCK_META_BYTES {
        return Err("Compact checkpoint metadata block exceeds maximum size".into());
    }
    let meta_uncompressed_len = u32::try_from(meta_raw.len())
        .map_err(|_| "Compact checkpoint block length overflow".to_string())?;
    let meta_compressed = ket_lang::zstd_compress_block(&meta_raw, ZSTD_LEVEL)
        .map_err(|e| format!("Compact checkpoint zstd compress: {e}"))?;
    let entry_count = u32::try_from(slice.len())
        .map_err(|_| "Compact checkpoint entry count overflow".to_string())?;

    Ok(EncodedCompactBlock {
        meta_compressed,
        meta_uncompressed_len,
        hashes_raw,
        entry_count,
    })
}

fn assemble_compact_checkpoint_bytes(
    meta_json: &str,
    header_count: usize,
    blocks: &[EncodedCompactBlock],
) -> Vec<u8> {
    let block_count = blocks.len();
    let payload_size: usize = blocks
        .iter()
        .map(|b| b.meta_compressed.len() + b.hashes_raw.len())
        .sum();
    let total_size =
        HEADER_LEN + meta_json.len() + block_count * BLOCK_META_LEN + payload_size + FOOTER_LEN;

    let mut buf = Vec::with_capacity(total_size);
    buf.extend_from_slice(COMPACT_CP_MAGIC);
    buf.extend_from_slice(&COMPACT_CP_SCHEMA_VERSION.to_le_bytes());
    buf.extend_from_slice(&FLAG_ZSTD.to_le_bytes());
    buf.extend_from_slice(&(meta_json.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(header_count as u32).to_le_bytes());
    buf.extend_from_slice(&(block_count as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(meta_json.as_bytes());

    for block in blocks {
        buf.extend_from_slice(&(block.meta_compressed.len() as u32).to_le_bytes());
        buf.extend_from_slice(&block.meta_uncompressed_len.to_le_bytes());
        buf.extend_from_slice(&block.entry_count.to_le_bytes());
    }
    for block in blocks {
        buf.extend_from_slice(&block.meta_compressed);
        buf.extend_from_slice(&block.hashes_raw);
    }

    let digest = fast_sha384(&buf);
    buf.extend_from_slice(&digest);
    buf.extend_from_slice(COMPACT_CP_FOOTER_MAGIC);
    buf
}

fn encode_compact_block(slice: &[NodeHeader]) -> Result<Option<EncodedCompactBlock>, String> {
    let mut modules: Vec<&str> = Vec::new();
    let mut module_map: HashMap<&str, u32> = HashMap::new();
    let mut langs: Vec<&str> = Vec::new();
    let mut lang_map: HashMap<&str, u32> = HashMap::new();

    let mut hashes_raw = Vec::with_capacity(slice.len() * HASH_PAIR_LEN);
    let mut entry_meta: Vec<(&str, &str, u32, u32, u8)> = Vec::with_capacity(slice.len());

    for header in slice {
        let Some(contract_bytes) = decode_hex_exact::<CONTRACT_HASH_LEN>(&header.contract_hash)
        else {
            return Ok(None);
        };
        let Some(blob_bytes) = decode_hex_exact::<BLOB_HASH_LEN>(&header.blob_hash) else {
            return Ok(None);
        };
        hashes_raw.extend_from_slice(&contract_bytes);
        hashes_raw.extend_from_slice(&blob_bytes);

        let mod_idx = if let Some(&idx) = module_map.get(header.module.as_str()) {
            idx
        } else {
            let idx = u32::try_from(modules.len())
                .map_err(|_| "Compact checkpoint module table overflow".to_string())?;
            modules.push(header.module.as_str());
            module_map.insert(header.module.as_str(), idx);
            idx
        };
        let lang_idx = if let Some(&idx) = lang_map.get(header.language.as_str()) {
            idx
        } else {
            let idx = u32::try_from(langs.len())
                .map_err(|_| "Compact checkpoint language table overflow".to_string())?;
            langs.push(header.language.as_str());
            lang_map.insert(header.language.as_str(), idx);
            idx
        };
        entry_meta.push((
            header.id.as_str(),
            header.name.as_str(),
            mod_idx,
            lang_idx,
            node_kind_to_tag(&header.kind),
        ));
    }

    let mut meta_raw = Vec::with_capacity(slice.len() * 64 + 1024);
    meta_raw.extend_from_slice(&(modules.len() as u32).to_le_bytes());
    for m in &modules {
        push_len_prefixed(&mut meta_raw, m)?;
    }
    meta_raw.extend_from_slice(&(langs.len() as u32).to_le_bytes());
    for l in &langs {
        push_len_prefixed(&mut meta_raw, l)?;
    }
    meta_raw.extend_from_slice(&(entry_meta.len() as u32).to_le_bytes());
    for (id, name, mod_idx, lang_idx, kind_tag) in entry_meta {
        push_len_prefixed(&mut meta_raw, id)?;
        push_len_prefixed(&mut meta_raw, name)?;
        meta_raw.extend_from_slice(&mod_idx.to_le_bytes());
        meta_raw.extend_from_slice(&lang_idx.to_le_bytes());
        meta_raw.push(kind_tag);
    }

    if meta_raw.len() > MAX_UNCOMPRESSED_BLOCK_META_BYTES {
        return Err("Compact checkpoint metadata block exceeds maximum size".into());
    }
    let meta_uncompressed_len = u32::try_from(meta_raw.len())
        .map_err(|_| "Compact checkpoint block length overflow".to_string())?;
    let meta_compressed = ket_lang::zstd_compress_block(&meta_raw, ZSTD_LEVEL)
        .map_err(|e| format!("Compact checkpoint zstd compress: {e}"))?;
    let entry_count = u32::try_from(slice.len())
        .map_err(|_| "Compact checkpoint entry count overflow".to_string())?;

    Ok(Some(EncodedCompactBlock {
        meta_compressed,
        meta_uncompressed_len,
        hashes_raw,
        entry_count,
    }))
}

fn decode_compact_block(
    flags: u32,
    meta: CompactBlockMeta,
    meta_slice: &[u8],
    hashes_slice: &[u8],
) -> Result<Vec<NodeHeader>, String> {
    let expected_uncompressed = meta.meta_uncompressed_len as usize;
    let meta_raw = if (flags & FLAG_ZSTD) != 0 {
        let decompressed = ket_lang::zstd_decompress_block(meta_slice, expected_uncompressed)
            .map_err(|e| format!("Corrupt zstd compact checkpoint block: {e}"))?;
        if decompressed.len() != expected_uncompressed {
            return Err("Compact checkpoint block decompressed length mismatch".into());
        }
        decompressed
    } else {
        if meta_slice.len() != expected_uncompressed {
            return Err("Compact checkpoint raw block length mismatch".into());
        }
        meta_slice.to_vec()
    };

    let mut pos = 0usize;
    let mod_count = read_u32_le(&meta_raw, pos)? as usize;
    pos += 4;
    let mut modules = Vec::with_capacity(mod_count);
    for _ in 0..mod_count {
        modules.push(read_len_prefixed_str(&meta_raw, &mut pos)?);
    }

    let lang_count = read_u32_le(&meta_raw, pos)? as usize;
    pos += 4;
    let mut langs = Vec::with_capacity(lang_count);
    for _ in 0..lang_count {
        langs.push(read_len_prefixed_str(&meta_raw, &mut pos)?);
    }

    let entry_count = read_u32_le(&meta_raw, pos)? as usize;
    pos += 4;
    if entry_count != meta.entry_count as usize {
        return Err("Compact checkpoint block entry count mismatch".into());
    }
    if hashes_slice.len() != entry_count * HASH_PAIR_LEN {
        return Err("Compact checkpoint block hash slice length mismatch".into());
    }

    let mut out = Vec::with_capacity(entry_count);
    for idx in 0..entry_count {
        let id = read_len_prefixed_str(&meta_raw, &mut pos)?;
        let name = read_len_prefixed_str(&meta_raw, &mut pos)?;
        let mod_idx = read_u32_le(&meta_raw, pos)? as usize;
        let lang_idx = read_u32_le(&meta_raw, pos + 4)? as usize;
        let kind_tag = *meta_raw
            .get(pos + 8)
            .ok_or_else(|| "Truncated NodeKind tag in compact checkpoint block".to_string())?;
        pos += 9;

        let module = *modules
            .get(mod_idx)
            .ok_or_else(|| "Out-of-range module index in compact checkpoint block".to_string())?;
        let language = *langs
            .get(lang_idx)
            .ok_or_else(|| "Out-of-range language index in compact checkpoint block".to_string())?;
        let kind = node_kind_from_tag(kind_tag)?;

        let hash_off = idx * HASH_PAIR_LEN;
        let contract_hash = hex::encode(&hashes_slice[hash_off..hash_off + CONTRACT_HASH_LEN]);
        let blob_hash = hex::encode(
            &hashes_slice[hash_off + CONTRACT_HASH_LEN..hash_off + HASH_PAIR_LEN],
        );

        out.push(NodeHeader {
            id: id.to_owned(),
            module: module.to_owned(),
            name: name.to_owned(),
            kind,
            language: language.to_owned(),
            contract_hash,
            blob_hash,
        });
    }
    if pos != meta_raw.len() {
        return Err("Trailing bytes in compact checkpoint metadata block".into());
    }
    Ok(out)
}

/// Encode a large full base [`FrontierCheckpoint`] into the compact `KETCP1` binary format.
///
/// Returns `Ok(None)` if any header digest is not canonical lowercase hex so callers can fall
/// back cleanly to canonical JSON encoding.
pub(crate) fn encode_compact_checkpoint(
    checkpoint_shell: &FrontierCheckpoint,
    sorted_headers: &[NodeHeader],
) -> Result<Option<Vec<u8>>, String> {
    if checkpoint_shell.base_checkpoint.is_some() || sorted_headers.is_empty() {
        return Ok(None);
    }
    let empty_cp = FrontierCheckpoint {
        frontier_id: checkpoint_shell.frontier_id.clone(),
        frontier_index: checkpoint_shell.frontier_index,
        merkle_root_hex: checkpoint_shell.merkle_root_hex.clone(),
        log_entry_count: checkpoint_shell.log_entry_count,
        history_hash: checkpoint_shell.history_hash.clone(),
        prefix_cache_sha512: checkpoint_shell.prefix_cache_sha512.clone(),
        base_checkpoint: None,
        delta_packs: Vec::new(),
        removed_node_ids: Vec::new(),
        node_headers: BTreeMap::new(),
    };
    let meta_json = schema::encode(&empty_cp)?;
    if meta_json.len() > MAX_META_JSON_BYTES {
        return Ok(None);
    }

    let slices: Vec<&[NodeHeader]> = sorted_headers.chunks(TARGET_ENTRIES_PER_BLOCK).collect();
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_COMPACT_WORKERS)
        .min(slices.len());

    let encoded_blocks: Option<Vec<EncodedCompactBlock>> = if workers <= 1 {
        let mut out = Vec::with_capacity(slices.len());
        for slice in &slices {
            let Some(block) = encode_compact_block(slice)? else {
                return Ok(None);
            };
            out.push(block);
        }
        Some(out)
    } else {
        let chunk_size = slices.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = slices
                .chunks(chunk_size)
                .map(|worker_slices| {
                    scope.spawn(move || {
                        let mut part = Vec::with_capacity(worker_slices.len());
                        for slice in worker_slices {
                            let Some(block) = encode_compact_block(slice)? else {
                                return Ok::<Option<Vec<EncodedCompactBlock>>, String>(None);
                            };
                            part.push(block);
                        }
                        Ok(Some(part))
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(slices.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| "Compact checkpoint encoder thread panicked".to_string())??;
                let Some(part) = part else {
                    return Ok::<Option<Vec<EncodedCompactBlock>>, String>(None);
                };
                all.extend(part);
            }
            Ok(Some(all))
        })?
    };

    let Some(blocks) = encoded_blocks else {
        return Ok(None);
    };

    Ok(Some(assemble_compact_checkpoint_bytes(
        &meta_json,
        sorted_headers.len(),
        &blocks,
    )))
}

/// Encode a large full base [`FrontierCheckpoint`] directly from borrowed [`SemanticNode`]s
/// and raw `SHA-384` digests without materializing intermediate [`NodeHeader`] strings.
pub(crate) fn encode_compact_checkpoint_from_nodes(
    checkpoint_shell: &FrontierCheckpoint,
    sorted_entries: &[CompactHeaderInput<'_>],
) -> Result<Option<Vec<u8>>, String> {
    if checkpoint_shell.base_checkpoint.is_some() || sorted_entries.is_empty() {
        return Ok(None);
    }
    let empty_cp = FrontierCheckpoint {
        frontier_id: checkpoint_shell.frontier_id.clone(),
        frontier_index: checkpoint_shell.frontier_index,
        merkle_root_hex: checkpoint_shell.merkle_root_hex.clone(),
        log_entry_count: checkpoint_shell.log_entry_count,
        history_hash: checkpoint_shell.history_hash.clone(),
        prefix_cache_sha512: checkpoint_shell.prefix_cache_sha512.clone(),
        base_checkpoint: None,
        delta_packs: Vec::new(),
        removed_node_ids: Vec::new(),
        node_headers: BTreeMap::new(),
    };
    let meta_json = schema::encode(&empty_cp)?;
    if meta_json.len() > MAX_META_JSON_BYTES {
        return Ok(None);
    }

    let slices: Vec<&[CompactHeaderInput<'_>]> =
        sorted_entries.chunks(TARGET_ENTRIES_PER_BLOCK).collect();
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_COMPACT_WORKERS)
        .min(slices.len());

    let blocks: Vec<EncodedCompactBlock> = if workers <= 1 {
        let mut out = Vec::with_capacity(slices.len());
        for slice in &slices {
            out.push(encode_compact_block_from_inputs(slice)?);
        }
        out
    } else {
        let chunk_size = slices.len().div_ceil(workers);
        std::thread::scope(|scope| {
            let handles: Vec<_> = slices
                .chunks(chunk_size)
                .map(|worker_slices| {
                    scope.spawn(move || {
                        let mut part = Vec::with_capacity(worker_slices.len());
                        for slice in worker_slices {
                            part.push(encode_compact_block_from_inputs(slice)?);
                        }
                        Ok::<Vec<EncodedCompactBlock>, String>(part)
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(slices.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| "Compact checkpoint encoder thread panicked".to_string())??;
                all.extend(part);
            }
            Ok::<Vec<EncodedCompactBlock>, String>(all)
        })?
    };

    Ok(Some(assemble_compact_checkpoint_bytes(
        &meta_json,
        sorted_entries.len(),
        &blocks,
    )))
}

/// Fast `O(1)` metadata-only reader for `KETCP1` checkpoint manifests.
///
/// Returns `Ok(None)` when `path` does not begin with the `KETCP1` magic (e.g., legacy JSON),
/// and fails closed on unsupported versions, invalid flags, truncation, or layout corruption.
pub(crate) fn read_compact_checkpoint_meta_fast(
    path: &Path,
) -> Result<Option<FrontierCheckpoint>, String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if file_len < COMPACT_CP_MAGIC.len() as u64 {
        return Ok(None);
    }
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if &magic != COMPACT_CP_MAGIC {
        return Ok(None);
    }
    if file_len < (HEADER_LEN + FOOTER_LEN) as u64 {
        return Err(format!("Truncated compact checkpoint {}", path.display()));
    }

    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(&magic);
    file.read_exact(&mut header[8..])
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let hdr = parse_compact_header(path, &header)?;

    let mut meta_json = vec![0u8; hdr.meta_json_len];
    file.read_exact(&mut meta_json)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    let table_len = hdr
        .block_count
        .checked_mul(BLOCK_META_LEN)
        .ok_or_else(|| format!("Corrupt compact checkpoint {}: table overflow", path.display()))?;
    let mut table_bytes = vec![0u8; table_len];
    file.read_exact(&mut table_bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let _blocks = parse_block_table(path, hdr, &table_bytes, file_len)?;

    let mut footer = [0u8; FOOTER_LEN];
    file.seek(SeekFrom::Start(file_len - FOOTER_LEN as u64))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.read_exact(&mut footer)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if &footer[48..56] != COMPACT_CP_FOOTER_MAGIC {
        return Err(format!(
            "Corrupt compact checkpoint {}: invalid footer magic",
            path.display()
        ));
    }

    let cp: FrontierCheckpoint =
        schema::decode(&meta_json).map_err(|e| format!("{}: {e}", path.display()))?;
    if cp.base_checkpoint.is_some() || !cp.node_headers.is_empty() {
        return Err(format!(
            "Corrupt compact checkpoint {}: unexpected delta or inline headers",
            path.display()
        ));
    }
    Ok(Some(cp))
}

/// Full integrity-verified parallel decode of a `KETCP1` checkpoint manifest.
pub(crate) fn decode_compact_checkpoint(
    path: &Path,
    raw: &[u8],
) -> Result<FrontierCheckpoint, String> {
    if raw.len() < HEADER_LEN + FOOTER_LEN {
        return Err(format!("Truncated compact checkpoint {}", path.display()));
    }
    let mut header = [0u8; HEADER_LEN];
    header.copy_from_slice(&raw[..HEADER_LEN]);
    let hdr = parse_compact_header(path, &header)?;

    let meta_end = HEADER_LEN + hdr.meta_json_len;
    let table_len = hdr
        .block_count
        .checked_mul(BLOCK_META_LEN)
        .ok_or_else(|| format!("Corrupt compact checkpoint {}: table overflow", path.display()))?;
    let table_end = meta_end
        .checked_add(table_len)
        .ok_or_else(|| format!("Corrupt compact checkpoint {}: offset overflow", path.display()))?;
    if table_end + FOOTER_LEN > raw.len() {
        return Err(format!("Truncated compact checkpoint {}", path.display()));
    }

    let meta_json = &raw[HEADER_LEN..meta_end];
    let table_bytes = &raw[meta_end..table_end];
    let blocks = parse_block_table(path, hdr, table_bytes, raw.len() as u64)?;

    let footer = &raw[raw.len() - FOOTER_LEN..];
    if &footer[48..56] != COMPACT_CP_FOOTER_MAGIC {
        return Err(format!(
            "Corrupt compact checkpoint {}: invalid footer magic",
            path.display()
        ));
    }
    let mut expected_sha384 = [0u8; 48];
    expected_sha384.copy_from_slice(&footer[..48]);

    let mut block_slices: Vec<(CompactBlockMeta, &[u8], &[u8])> = Vec::with_capacity(blocks.len());
    let mut cursor = table_end;
    for meta in &blocks {
        let m_end = cursor + meta.meta_compressed_len as usize;
        let h_end = m_end + (meta.entry_count as usize) * HASH_PAIR_LEN;
        block_slices.push((*meta, &raw[cursor..m_end], &raw[m_end..h_end]));
        cursor = h_end;
    }

    let hashed_prefix = &raw[..raw.len() - FOOTER_LEN];
    let flags = hdr.flags;
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(MAX_COMPACT_WORKERS)
        .min(block_slices.len().max(1));

    let (hash_ok, decoded_parts) = std::thread::scope(|scope| {
        let hash_handle = scope.spawn(move || fast_sha384(hashed_prefix) == expected_sha384);
        let parts = if workers <= 1 {
            block_slices
                .iter()
                .map(|&(meta, ms, hs)| decode_compact_block(flags, meta, ms, hs))
                .collect::<Result<Vec<_>, _>>()
        } else {
            let chunk_size = block_slices.len().div_ceil(workers);
            let handles: Vec<_> = block_slices
                .chunks(chunk_size)
                .map(|chunk| {
                    scope.spawn(move || {
                        let mut part = Vec::new();
                        for &(meta, ms, hs) in chunk {
                            part.extend(decode_compact_block(flags, meta, ms, hs)?);
                        }
                        Ok::<_, String>(part)
                    })
                })
                .collect();
            let mut all = Vec::with_capacity(handles.len());
            for handle in handles {
                all.push(
                    handle
                        .join()
                        .map_err(|_| "Compact checkpoint decoder thread panicked".to_string())??,
                );
            }
            Ok(all)
        };
        let ok = hash_handle
            .join()
            .map_err(|_| "Compact checkpoint hash thread panicked".to_string())?;
        Ok::<_, String>((ok, parts))
    })?;

    if !hash_ok {
        return Err(format!(
            "SHA-384 mismatch for compact checkpoint {}",
            path.display()
        ));
    }
    let decoded_parts = decoded_parts?;

    let mut cp: FrontierCheckpoint =
        schema::decode(meta_json).map_err(|e| format!("{}: {e}", path.display()))?;
    if cp.base_checkpoint.is_some() || !cp.node_headers.is_empty() {
        return Err(format!(
            "Corrupt compact checkpoint {}: unexpected delta or inline headers",
            path.display()
        ));
    }
    let mut headers: BTreeMap<NodeId, NodeHeader> = BTreeMap::new();
    for part in decoded_parts {
        for header in part {
            if headers.insert(header.id.clone(), header).is_some() {
                return Err(format!(
                    "Corrupt compact checkpoint {}: duplicate node header id",
                    path.display()
                ));
            }
        }
    }
    if headers.len() != hdr.header_count {
        return Err(format!(
            "Corrupt compact checkpoint {}: decoded header count mismatch",
            path.display()
        ));
    }
    cp.node_headers = headers;
    Ok(cp)
}

/// If `path` is a `KETCP1` compact checkpoint manifest, fully verify and decode it;
/// returns `Ok(None)` for legacy JSON manifests.
pub(crate) fn try_read_compact_checkpoint_full(
    path: &Path,
) -> Result<Option<FrontierCheckpoint>, String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut magic = [0u8; 8];
    match file.read_exact(&mut magic) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    }
    if &magic != COMPACT_CP_MAGIC {
        return Ok(None);
    }
    let raw = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    decode_compact_checkpoint(path, &raw).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{hash_contract_bytes, Contract, SemanticNode, SharedExternalImports, SharedStr};

    #[test]
    fn direct_node_compact_checkpoint_matches_header_encoder_bit_for_bit() {
        let mut nodes = Vec::new();
        let mut inputs_storage = Vec::new();
        for i in 0..128usize {
            let module = format!("pkg__mod_{}", i / 8);
            let node = SemanticNode {
                id: format!("ts_fn_{module}_{i:04}"),
                module: SharedStr::new(&module),
                kind: if i % 3 == 0 {
                    NodeKind::Type
                } else {
                    NodeKind::Function
                },
                name: format!("sym_{i:04}"),
                language: SharedStr::new(if i % 2 == 0 { "ts" } else { "rs" }),
                file_path: Some(SharedStr::from(format!("src/{module}.ts"))),
                directive: None,
                order_rank: Some(i as i64),
                leading_trivia: None,
                previous_names: Vec::new(),
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("export function sym_{i:04}(): void"),
                    behavior_tags: vec!["pure".to_owned()],
                    signature_spans: Vec::new(),
                },
                body: format!("export function sym_{i:04}(): void {{}}"),
                edges: Vec::new(),
                external_imports: SharedExternalImports::default(),
                symbol_spans: Vec::new(),
                span_indexed: false,
                assumptions: Vec::new(),
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            };
            let contract_sha384 = hash_contract_bytes(&node.contract);
            let blob_sha384 = fast_sha384(node.body.as_bytes());
            nodes.push(node);
            inputs_storage.push((contract_sha384, blob_sha384));
        }

        let mut pairs: Vec<(usize, &str)> = nodes
            .iter()
            .enumerate()
            .map(|(idx, n)| (idx, n.id.as_str()))
            .collect();
        pairs.sort_unstable_by(|a, b| a.1.cmp(b.1));

        let sorted_inputs: Vec<CompactHeaderInput<'_>> = pairs
            .iter()
            .map(|&(idx, _)| CompactHeaderInput {
                node: &nodes[idx],
                contract_sha384: inputs_storage[idx].0,
                blob_sha384: inputs_storage[idx].1,
            })
            .collect();
        let sorted_headers: Vec<NodeHeader> = sorted_inputs
            .iter()
            .map(|item| NodeHeader {
                id: item.node.id.clone(),
                module: item.node.module.to_string(),
                name: item.node.name.clone(),
                kind: item.node.kind.clone(),
                language: item.node.language.to_string(),
                contract_hash: hex::encode(item.contract_sha384),
                blob_hash: hex::encode(item.blob_sha384),
            })
            .collect();

        let shell = FrontierCheckpoint {
            frontier_id: "F0".to_owned(),
            frontier_index: 0,
            merkle_root_hex: "ab".repeat(64),
            log_entry_count: 1,
            node_headers: BTreeMap::new(),
            history_hash: None,
            prefix_cache_sha512: None,
            base_checkpoint: None,
            delta_packs: Vec::new(),
            removed_node_ids: Vec::new(),
        };

        let bytes_via_headers = encode_compact_checkpoint(&shell, &sorted_headers)
            .unwrap()
            .unwrap();
        let bytes_direct = encode_compact_checkpoint_from_nodes(&shell, &sorted_inputs)
            .unwrap()
            .unwrap();
        assert_eq!(bytes_direct, bytes_via_headers);

        let decoded = decode_compact_checkpoint(Path::new("F0.json"), &bytes_direct).unwrap();
        assert_eq!(decoded.node_headers.len(), sorted_headers.len());
        for h in &sorted_headers {
            assert_eq!(decoded.node_headers.get(&h.id), Some(h));
        }
    }
}
