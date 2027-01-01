//! Derived, rebuildable bidirectional index (`changeSetId <-> patchId`) and `#388` storage
//! accounting for signed change sets (`#390`).
//!
//! Stored under `.ket/history/change-sets.idx` (`StoreEntryClass::DerivedRebuildable`).
//! Never authoritative: any deletion, staleness, or SHA-512 checksum mismatch triggers a
//! deterministic rebuild from `.ket/log.klog` + `.ket/log.jsonl`. Never duplicates Merkle
//! inclusion proof paths on disk.

use crate::log_pack::{open_optional_audit_log_pack, read_combined_audit_log_entries_readonly, SealedAuditLog};
use crate::log_pack_v2::ChangeSetArchiveAccounting;
use crate::write_atomic;
use ket_core::{ActorId, FrontierId, PatchId};
use ket_crypto::change_set::{jcs_encode, mixed_log_tip_hash, AuditLogEntry};
use ket_crypto::schema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Relative path under `.ket/` for the rebuildable bidirectional change-set index.
pub const CHANGE_SET_INDEX_REL_PATH: &str = "history/change-sets.idx";

/// Current format version for `.ket/history/change-sets.idx`.
pub const CHANGE_SET_INDEX_VERSION: u32 = 1;

/// Location and summary metadata for one committed `ket-change-set-v1` envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSetLocation {
    pub change_set_id: String,
    pub log_index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_block: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_offset_in_block: Option<u32>,
    pub member_count: u32,
    pub member_patch_ids: Vec<PatchId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstoned_indices: Vec<u32>,
    pub author: ActorId,
    pub base_frontier: FrontierId,
    pub target_track: String,
    pub members_root_sha512: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
}

/// Reverse membership lookup record mapping `patchId -> (changeSetId, memberIndex, logIndex)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchMembershipLocation {
    pub patch_id: PatchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_set_id: Option<String>,
    pub log_index: usize,
    pub member_index: u32,
    pub member_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_block: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_offset_in_block: Option<u32>,
}

/// Bidirectional index over committed change sets and addressable member patches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSetIndex {
    pub version: u32,
    pub log_entry_count: usize,
    pub log_tip_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_log_sha512: Option<String>,
    #[serde(default)]
    pub by_change_set_id: BTreeMap<String, ChangeSetLocation>,
    #[serde(default)]
    pub by_patch_id: BTreeMap<PatchId, PatchMembershipLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangeSetIndexDiskEnvelope {
    index: ChangeSetIndex,
    sha512: String,
}

/// End-to-end storage byte accounting for `#388` / `#390` across active JSONL, sealed `KETL2`
/// archive, derived bidirectional index, and on-demand Merkle proofs (never stored on disk).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSetStorageAccounting {
    pub log_jsonl_bytes: u64,
    pub log_klog_bytes: u64,
    pub derived_index_bytes: u64,
    pub stored_merkle_proof_bytes: u64,
    pub on_demand_proof_json_bytes_total: u64,
    pub on_demand_proof_compact_bytes_total: u64,
    pub v1_entry_count: usize,
    pub v2_entry_count: usize,
    pub total_member_patches: usize,
    pub tombstoned_member_count: usize,
    pub pre_compact_envelope_jcs_bytes_total: u64,
    pub pre_compact_member_jcs_bytes_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ketl2_archive: Option<ChangeSetArchiveAccounting>,
}

/// Return `.ket/history/change-sets.idx` for `store_root`.
pub fn change_set_index_path(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join(CHANGE_SET_INDEX_REL_PATH)
}

fn compute_index_sha512(index: &ChangeSetIndex) -> Result<String, String> {
    let encoded = serde_json::to_vec(index).map_err(|e| format!("Serialize change-set index: {e}"))?;
    Ok(hex::encode(Sha512::digest(encoded)))
}

impl ChangeSetIndex {
    /// Rebuild a verified bidirectional index deterministically from authoritative audit entries.
    pub fn rebuild_from_entries(
        entries: &[AuditLogEntry],
        sealed: Option<&SealedAuditLog>,
    ) -> Self {
        let sealed_sha = sealed.map(|s| s.file_sha512_hex().to_string());
        let mut by_change_set_id = BTreeMap::new();
        let mut by_patch_id = BTreeMap::new();

        for entry in entries {
            let log_index = entry.index();
            let (sealed_block, entry_offset_in_block) = sealed
                .and_then(|s| s.block_location_for_log_index(log_index))
                .map_or((None, None), |(b, o)| (Some(b), Some(o)));

            match entry {
                AuditLogEntry::V1(v1) => {
                    by_patch_id.insert(
                        v1.patch.id.clone(),
                        PatchMembershipLocation {
                            patch_id: v1.patch.id.clone(),
                            change_set_id: None,
                            log_index,
                            member_index: 0,
                            member_count: 1,
                            sealed_block,
                            entry_offset_in_block,
                        },
                    );
                }
                AuditLogEntry::V2(v2) => {
                    let cs_id = v2.envelope.change_set_id.clone();
                    let member_count = v2.envelope.header.member_count;
                    let member_patch_ids: Vec<PatchId> =
                        v2.members.iter().map(|m| m.patch_id.clone()).collect();
                    for (idx, member) in v2.members.iter().enumerate() {
                        by_patch_id.insert(
                            member.patch_id.clone(),
                            PatchMembershipLocation {
                                patch_id: member.patch_id.clone(),
                                change_set_id: Some(cs_id.clone()),
                                log_index,
                                member_index: idx as u32,
                                member_count,
                                sealed_block,
                                entry_offset_in_block,
                            },
                        );
                    }
                    by_change_set_id.insert(
                        cs_id.clone(),
                        ChangeSetLocation {
                            change_set_id: cs_id,
                            log_index,
                            sealed_block,
                            entry_offset_in_block,
                            member_count,
                            member_patch_ids,
                            tombstoned_indices: Vec::new(),
                            author: v2.envelope.header.author.clone(),
                            base_frontier: v2.envelope.header.base_frontier.clone(),
                            target_track: v2
                                .envelope
                                .header
                                .authorization_context
                                .target_track
                                .clone(),
                            members_root_sha512: v2.envelope.header.members_root_sha512.clone(),
                            operation_id: v2
                                .envelope
                                .header
                                .metadata
                                .get(ket_core::OPERATION_ID_METADATA_KEY)
                                .cloned(),
                        },
                    );
                }
                AuditLogEntry::V2Shredded(shredded) => {
                    let cs_id = shredded.envelope.change_set_id.clone();
                    let member_count = shredded.envelope.header.member_count;
                    let member_patch_ids: Vec<PatchId> = shredded
                        .retained_members
                        .iter()
                        .map(|(_, m)| m.patch_id.clone())
                        .collect();
                    let tombstoned_indices: Vec<u32> =
                        shredded.tombstones.iter().map(|t| t.index).collect();
                    for (slot, member) in &shredded.retained_members {
                        by_patch_id.insert(
                            member.patch_id.clone(),
                            PatchMembershipLocation {
                                patch_id: member.patch_id.clone(),
                                change_set_id: Some(cs_id.clone()),
                                log_index,
                                member_index: *slot,
                                member_count,
                                sealed_block,
                                entry_offset_in_block,
                            },
                        );
                    }
                    by_change_set_id.insert(
                        cs_id.clone(),
                        ChangeSetLocation {
                            change_set_id: cs_id,
                            log_index,
                            sealed_block,
                            entry_offset_in_block,
                            member_count,
                            member_patch_ids,
                            tombstoned_indices,
                            author: shredded.envelope.header.author.clone(),
                            base_frontier: shredded.envelope.header.base_frontier.clone(),
                            target_track: shredded
                                .envelope
                                .header
                                .authorization_context
                                .target_track
                                .clone(),
                            members_root_sha512: shredded
                                .envelope
                                .header
                                .members_root_sha512
                                .clone(),
                            operation_id: shredded
                                .envelope
                                .header
                                .metadata
                                .get(ket_core::OPERATION_ID_METADATA_KEY)
                                .cloned(),
                        },
                    );
                }
            }
        }

        Self {
            version: CHANGE_SET_INDEX_VERSION,
            log_entry_count: entries.len(),
            log_tip_hash: mixed_log_tip_hash(entries),
            sealed_log_sha512: sealed_sha,
            by_change_set_id,
            by_patch_id,
        }
    }

    /// Persist this derived index atomically to `.ket/history/change-sets.idx`.
    pub fn save(&self, store_root: &Path) -> Result<(), String> {
        let path = change_set_index_path(store_root);
        let sha512 = compute_index_sha512(self)?;
        let envelope = ChangeSetIndexDiskEnvelope {
            index: self.clone(),
            sha512,
        };
        let encoded = schema::encode(&envelope)?;
        write_atomic(&path, encoded.as_bytes())
    }

    /// Load and verify `.ket/history/change-sets.idx`, returning `Ok(None)` when missing,
    /// corrupt, or stale relative to `(expected_count, expected_tip, expected_sealed_sha)`.
    pub fn load_verified(
        store_root: &Path,
        expected_count: usize,
        expected_tip: &str,
        expected_sealed_sha: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let path = change_set_index_path(store_root);
        let raw = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Read {}: {e}", path.display())),
        };
        let Ok(envelope) = schema::decode::<ChangeSetIndexDiskEnvelope>(&raw) else {
            return Ok(None);
        };
        if envelope.index.version != CHANGE_SET_INDEX_VERSION {
            return Ok(None);
        }
        let Ok(actual_sha) = compute_index_sha512(&envelope.index) else {
            return Ok(None);
        };
        if actual_sha != envelope.sha512 {
            return Ok(None);
        }
        if envelope.index.log_entry_count != expected_count
            || envelope.index.log_tip_hash != expected_tip
            || envelope.index.sealed_log_sha512.as_deref() != expected_sealed_sha
        {
            return Ok(None);
        }
        Ok(Some(envelope.index))
    }

    /// Look up a change set by `changeSetId`.
    pub fn lookup_change_set(&self, change_set_id: &str) -> Option<&ChangeSetLocation> {
        self.by_change_set_id.get(change_set_id)
    }

    /// Look up a patch's containing change set and slot index by `patchId`.
    pub fn lookup_patch(&self, patch_id: &str) -> Option<&PatchMembershipLocation> {
        self.by_patch_id.get(patch_id)
    }

    /// Look up a previously committed change set by `(author, ket.operationId)`.
    pub fn find_by_operation_id(
        &self,
        author: &str,
        operation_id: &str,
    ) -> Option<&ChangeSetLocation> {
        self.by_change_set_id.values().find(|loc| {
            loc.author == author && loc.operation_id.as_deref() == Some(operation_id)
        })
    }
}

/// Inspect `.ket/history/change-sets.idx` for `ket fsck`, optionally rebuilding it when
/// `repair == true` and authoritative v2 entries exist.
///
/// Returns `(valid_count, corrupt_count, repaired_count)`.
pub(crate) fn inspect_and_repair_change_set_index(
    store_root: &Path,
    repair: bool,
) -> Result<(usize, usize, usize), String> {
    let path = change_set_index_path(store_root);
    let ket_dir = store_root.join(".ket");
    let sealed = open_optional_audit_log_pack(&ket_dir)?;
    let entries = read_combined_audit_log_entries_readonly(&ket_dir)?;
    let has_v2 = entries.iter().any(AuditLogEntry::is_v2);
    let expected_count = entries.len();
    let expected_tip = mixed_log_tip_hash(&entries);
    let expected_sealed_sha = sealed.as_ref().map(SealedAuditLog::file_sha512_hex);

    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_symlink() => {
            Err(format!("Refusing symlink {}", path.display()))
        }
        Ok(meta) if meta.is_file() => {
            let valid = ChangeSetIndex::load_verified(
                store_root,
                expected_count,
                &expected_tip,
                expected_sealed_sha,
            )?
            .is_some();
            if valid {
                Ok((1, 0, 0))
            } else if repair {
                if has_v2 {
                    let rebuilt = ChangeSetIndex::rebuild_from_entries(&entries, sealed.as_ref());
                    rebuilt.save(store_root)?;
                } else {
                    let _ = fs::remove_file(&path);
                }
                Ok((0, 1, 1))
            } else {
                Ok((0, 1, 0))
            }
        }
        Ok(_) => Ok((0, 0, 0)),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if repair && has_v2 {
                let rebuilt = ChangeSetIndex::rebuild_from_entries(&entries, sealed.as_ref());
                rebuilt.save(store_root)?;
                Ok((0, 0, 1))
            } else {
                Ok((0, 0, 0))
            }
        }
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Measure exact `#388`/`#390` storage accounting across `.ket/log.jsonl`, `.ket/log.klog`,
/// `.ket/history/change-sets.idx`, and on-demand RFC 9162 inclusion proofs (asserting zero
/// proof duplication on disk).
pub fn compute_change_set_storage_accounting(
    store_root: &Path,
) -> Result<ChangeSetStorageAccounting, String> {
    let ket_dir = store_root.join(".ket");
    let log_jsonl_bytes = fs::metadata(ket_dir.join("log.jsonl")).map_or(0, |m| m.len());
    let log_klog_bytes =
        fs::metadata(crate::log_pack::log_pack_path(&ket_dir)).map_or(0, |m| m.len());
    let derived_index_bytes = fs::metadata(change_set_index_path(store_root)).map_or(0, |m| m.len());

    let sealed = open_optional_audit_log_pack(&ket_dir)?;
    let ketl2_archive = sealed.as_ref().and_then(|s| match s {
        SealedAuditLog::Ketl1(_) => None,
        SealedAuditLog::Ketl2(v2) => Some(v2.accounting.clone()),
    });
    let entries = read_combined_audit_log_entries_readonly(&ket_dir)?;

    let mut v1_entry_count = 0usize;
    let mut v2_entry_count = 0usize;
    let mut total_member_patches = 0usize;
    let mut tombstoned_member_count = 0usize;
    let mut pre_compact_envelope_jcs_bytes_total = 0u64;
    let mut pre_compact_member_jcs_bytes_total = 0u64;
    let mut on_demand_proof_json_bytes_total = 0u64;
    let mut on_demand_proof_compact_bytes_total = 0u64;

    for entry in &entries {
        match entry {
            AuditLogEntry::V1(_) => {
                v1_entry_count += 1;
            }
            AuditLogEntry::V2(v2) => {
                v2_entry_count += 1;
                total_member_patches += v2.members.len();
                let env_bytes = jcs_encode(&v2.envelope).map_err(|e| e.to_string())?;
                pre_compact_envelope_jcs_bytes_total += env_bytes.len() as u64;
                for (idx, member) in v2.members.iter().enumerate() {
                    let mbytes = jcs_encode(member).map_err(|e| e.to_string())?;
                    pre_compact_member_jcs_bytes_total += mbytes.len() as u64;
                    let proof = entry
                        .generate_inclusion_proof(idx as u32)
                        .map_err(|e| e.to_string())?;
                    let pbytes = jcs_encode(&proof).map_err(|e| e.to_string())?;
                    on_demand_proof_json_bytes_total += pbytes.len() as u64;
                    on_demand_proof_compact_bytes_total += 8 + (proof.siblings.len() as u64) * 65;
                }
            }
            AuditLogEntry::V2Shredded(shredded) => {
                v2_entry_count += 1;
                total_member_patches += shredded.envelope.header.member_count as usize;
                tombstoned_member_count += shredded.tombstones.len();
                let env_bytes = jcs_encode(&shredded.envelope).map_err(|e| e.to_string())?;
                pre_compact_envelope_jcs_bytes_total += env_bytes.len() as u64;
                for (slot, member) in &shredded.retained_members {
                    let mbytes = jcs_encode(member).map_err(|e| e.to_string())?;
                    pre_compact_member_jcs_bytes_total += mbytes.len() as u64;
                    let proof = entry
                        .generate_inclusion_proof(*slot)
                        .map_err(|e| e.to_string())?;
                    let pbytes = jcs_encode(&proof).map_err(|e| e.to_string())?;
                    on_demand_proof_json_bytes_total += pbytes.len() as u64;
                    on_demand_proof_compact_bytes_total += 8 + (proof.siblings.len() as u64) * 65;
                }
            }
        }
    }

    Ok(ChangeSetStorageAccounting {
        log_jsonl_bytes,
        log_klog_bytes,
        derived_index_bytes,
        stored_merkle_proof_bytes: 0,
        on_demand_proof_json_bytes_total,
        on_demand_proof_compact_bytes_total,
        v1_entry_count,
        v2_entry_count,
        total_member_patches,
        tombstoned_member_count,
        pre_compact_envelope_jcs_bytes_total,
        pre_compact_member_jcs_bytes_total,
        ketl2_archive,
    })
}
