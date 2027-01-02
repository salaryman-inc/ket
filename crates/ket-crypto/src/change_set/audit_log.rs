//! Mixed v1 (`ket-patch-v1:`) and v2 (`ket-change-set-v1`) audit log records, parsing,
//! cryptographic integrity verification, and on-demand Merkle proof reconstruction (`#390`).

use super::canonical::{jcs_encode, parse_canonical_struct, validate_lower_hex};
use super::merkle::{
    generate_inclusion_proof, generate_inclusion_proof_with_tombstones,
    reconstruct_root_with_tombstones, verify_inclusion_proof,
};
use super::sign::log_entry_v2_hash;
use super::types::{
    ChangeSetEnvelope, ExcisedLeafTombstone, FormatActivationRecord, LogEntryV2, LogEntryV2Body,
    MemberInclusionProof, MemberPatchPayload, RepositoryBinding, RetainedMember, SignedChangeSet,
};
use super::verify::{
    verify_atomic_change_set_crypto, verify_downgrade_guard, verify_envelope_crypto,
    verify_format_activation_record,
};
use super::{ChangeSetError, ChangeSetErrorCode, PROTOCOL_VERSION};
use crate::{
    schema, ActorKeyPair, KeyRegistry, LogEntry, LogIntegrityReport, LogTipAttestation,
    PatchLogStore, ShortLivedCert,
};
use ket_core::{ActorId, CausalPatch, PatchId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;

/// Disk schema version for `ket-change-set-v1` audit log records (`LogEntryV2`).
pub const AUDIT_LOG_SCHEMA_VERSION_V2: u32 = 2;

/// Post-crypto-shredding v2 audit log record persisted inside sealed `KETL2` archives.
///
/// Retains the original unmodified [`ChangeSetEnvelope`], surviving member payloads, and
/// 64-byte leaf-hash [`ExcisedLeafTombstone`]s replacing shredded confidential siblings so
/// offline verification and on-demand Merkle proofs remain intact with zero decryption keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ShreddedLogEntryV2 {
    pub schema_version: u32,
    pub index: usize,
    pub prev_hash: String,
    pub entry_hash: String,
    pub envelope: ChangeSetEnvelope,
    pub retained_members: Vec<(u32, MemberPatchPayload)>,
    pub tombstones: Vec<ExcisedLeafTombstone>,
}

/// Unified audit log entry supporting zero-rewrite v1 coexistence and v2 signed change sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditLogEntry {
    /// Legacy v1 per-patch signed entry (`ket-log-entry-v1:`, `schemaVersion: 1` or absent).
    V1(LogEntry),
    /// Full v2 signed change-set entry (`ket-log-entry-v2:`, `schemaVersion: 2`).
    V2(LogEntryV2),
    /// Compacted v2 entry in `KETL2` after crypto-shredding one or more confidential siblings.
    V2Shredded(ShreddedLogEntryV2),
}

impl AuditLogEntry {
    /// Build a chained `AuditLogEntry::V2` from a verified [`SignedChangeSet`].
    pub fn from_signed_change_set(
        index: usize,
        prev_hash: String,
        signed: SignedChangeSet,
    ) -> Result<Self, ChangeSetError> {
        let body = LogEntryV2Body {
            envelope: signed.envelope,
            index,
            members: signed.members,
        };
        let entry_hash = log_entry_v2_hash(&prev_hash, &body)?;
        Ok(Self::V2(LogEntryV2 {
            schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
            index,
            prev_hash,
            entry_hash,
            envelope: body.envelope,
            members: body.members,
        }))
    }

    /// Return the zero-based sequential audit log index.
    pub const fn index(&self) -> usize {
        match self {
            Self::V1(e) => e.index,
            Self::V2(e) => e.index,
            Self::V2Shredded(e) => e.index,
        }
    }

    /// Return the chained previous entry hash (`prevHash`).
    pub fn prev_hash(&self) -> &str {
        match self {
            Self::V1(e) => &e.prev_hash,
            Self::V2(e) => &e.prev_hash,
            Self::V2Shredded(e) => &e.prev_hash,
        }
    }

    /// Return this entry's cryptographic chain hash (`entryHash`).
    pub fn entry_hash(&self) -> &str {
        match self {
            Self::V1(e) => &e.entry_hash,
            Self::V2(e) => &e.entry_hash,
            Self::V2Shredded(e) => &e.entry_hash,
        }
    }

    /// Return `1` for legacy per-patch entries and `2` for `ket-change-set-v1` entries.
    pub const fn protocol_version(&self) -> u32 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) | Self::V2Shredded(_) => 2,
        }
    }

    /// Return `true` when this entry carries a `ket-change-set-v1` envelope.
    pub const fn is_v2(&self) -> bool {
        matches!(self, Self::V2(_) | Self::V2Shredded(_))
    }

    /// Return `true` when this entry has one or more crypto-shredded tombstone slots.
    pub const fn is_shredded(&self) -> bool {
        matches!(self, Self::V2Shredded(_))
    }

    /// Return the immutable `changeSetId` when this entry is v2.
    pub const fn change_set_id(&self) -> Option<&str> {
        match self {
            Self::V1(_) => None,
            Self::V2(e) => Some(e.envelope.change_set_id.as_str()),
            Self::V2Shredded(e) => Some(e.envelope.change_set_id.as_str()),
        }
    }

    /// Return the immutable [`ChangeSetEnvelope`] when this entry is v2.
    pub const fn envelope(&self) -> Option<&ChangeSetEnvelope> {
        match self {
            Self::V1(_) => None,
            Self::V2(e) => Some(&e.envelope),
            Self::V2Shredded(e) => Some(&e.envelope),
        }
    }

    /// Return the total declared member count (`1` for v1, `header.memberCount` for v2).
    pub const fn member_count(&self) -> usize {
        match self {
            Self::V1(_) => 1,
            Self::V2(e) => e.envelope.header.member_count as usize,
            Self::V2Shredded(e) => e.envelope.header.member_count as usize,
        }
    }

    /// Return all retained [`CausalPatch`] instances in canonical member order.
    pub fn causal_patches(&self) -> Vec<CausalPatch> {
        match self {
            Self::V1(e) => vec![e.patch.clone()],
            Self::V2(e) => e.members.iter().map(MemberPatchPayload::to_causal_patch).collect(),
            Self::V2Shredded(e) => e
                .retained_members
                .iter()
                .map(|(_, member)| member.to_causal_patch())
                .collect(),
        }
    }

    /// Return all retained member patch IDs in canonical order.
    pub fn patch_ids(&self) -> Vec<PatchId> {
        match self {
            Self::V1(e) => vec![e.patch.id.clone()],
            Self::V2(e) => e.members.iter().map(|m| m.patch_id.clone()).collect(),
            Self::V2Shredded(e) => e
                .retained_members
                .iter()
                .map(|(_, m)| m.patch_id.clone())
                .collect(),
        }
    }

    /// Look up a retained v2 member by `patch_id`, returning `(member_index, payload)`.
    pub fn find_member(&self, patch_id: &str) -> Option<(u32, &MemberPatchPayload)> {
        match self {
            Self::V1(_) => None,
            Self::V2(e) => e
                .members
                .iter()
                .enumerate()
                .find(|(_, m)| m.patch_id == patch_id)
                .and_then(|(idx, m)| u32::try_from(idx).ok().map(|i| (i, m))),
            Self::V2Shredded(e) => e
                .retained_members
                .iter()
                .find(|(_, m)| m.patch_id == patch_id)
                .map(|(idx, m)| (*idx, m)),
        }
    }

    /// Look up a retained v2 member by zero-based `member_index`.
    pub fn member_at(&self, member_index: u32) -> Option<&MemberPatchPayload> {
        match self {
            Self::V1(_) => None,
            Self::V2(e) => e.members.get(member_index as usize),
            Self::V2Shredded(e) => e
                .retained_members
                .iter()
                .find(|(idx, _)| *idx == member_index)
                .map(|(_, m)| m),
        }
    }

    /// Return any crypto-shredded tombstones carried by this entry.
    pub fn tombstones(&self) -> &[ExcisedLeafTombstone] {
        match self {
            Self::V1(_) | Self::V2(_) => &[],
            Self::V2Shredded(e) => &e.tombstones,
        }
    }

    /// Generate an `O(log N)` RFC 9162 [`MemberInclusionProof`] on demand without storing
    /// duplicated proof paths on disk.
    pub fn generate_inclusion_proof(
        &self,
        member_index: u32,
    ) -> Result<MemberInclusionProof, ChangeSetError> {
        match self {
            Self::V1(_) => Err(ChangeSetError::new(
                ChangeSetErrorCode::InvalidMerkleProof,
                "Legacy v1 log entries do not carry change-set Merkle inclusion proofs",
            )),
            Self::V2(e) => generate_inclusion_proof(&e.members, member_index as usize),
            Self::V2Shredded(e) => {
                let retained: Vec<RetainedMember> = e
                    .retained_members
                    .iter()
                    .map(|(idx, member)| RetainedMember {
                        inclusion_proof: MemberInclusionProof {
                            index: *idx,
                            patch_digest_sha512: String::new(),
                            patch_id: member.patch_id.clone(),
                            siblings: Vec::new(),
                        },
                        index: *idx,
                        member: member.clone(),
                    })
                    .collect();
                generate_inclusion_proof_with_tombstones(
                    e.envelope.header.member_count,
                    &retained,
                    &e.tombstones,
                    member_index,
                )
            }
        }
    }

    /// Serialize this entry as one JSONL line for `.ket/log.jsonl`.
    ///
    /// Legacy v1 entries use `schema::encode` (`schemaVersion: 1`) while v2 entries emit
    /// strict `JCS-Ket-v1` canonical bytes (`schemaVersion: 2`).
    pub fn encode_jsonl_line(&self) -> Result<String, String> {
        match self {
            Self::V1(e) => schema::encode(e),
            Self::V2(e) => {
                if e.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                    return Err(format!(
                        "Cannot encode LogEntryV2 with invalid schemaVersion {}",
                        e.schema_version
                    ));
                }
                let bytes = jcs_encode(e).map_err(|err| err.to_string())?;
                String::from_utf8(bytes).map_err(|err| err.to_string())
            }
            Self::V2Shredded(_) => Err(
                "Crypto-shredded v2 entries are sealed exclusively in KETL2 archives".into(),
            ),
        }
    }
}

#[derive(Deserialize)]
struct AuditSchemaProbe {
    #[serde(rename = "schemaVersion", default)]
    schema_version: Option<serde_json::Value>,
}

/// Inspect the `schemaVersion` header of a single audit log JSON line without accepting
/// duplicate keys, floats, nulls, strings, or unsupported versions.
pub fn inspect_audit_log_schema_version(bytes: &[u8]) -> Result<u32, serde_json::Error> {
    let probe: AuditSchemaProbe = serde_json::from_slice(bytes)?;
    match probe.schema_version {
        None => Ok(schema::VERSION),
        Some(v) => match v.as_u64() {
            Some(1) => Ok(1),
            Some(2) => Ok(2),
            _ => Err(serde::de::Error::custom(format!(
                "Unsupported schemaVersion {v}. Upgrade ket before opening this store (supported: 1, 2)."
            ))),
        },
    }
}

/// Parse one `.ket/log.jsonl` line into either a legacy v1 [`LogEntry`] or a canonical v2
/// [`LogEntryV2`], failing closed on unsupported schema versions or non-canonical v2 bytes.
pub fn parse_audit_log_line(bytes: &[u8]) -> Result<AuditLogEntry, String> {
    let trimmed = trim_ascii_whitespace(bytes);
    let version = inspect_audit_log_schema_version(trimmed).map_err(|e| e.to_string())?;
    match version {
        1 => {
            let entry: LogEntry = schema::decode(trimmed)?;
            Ok(AuditLogEntry::V1(entry))
        }
        2 => {
            let text = std::str::from_utf8(trimmed)
                .map_err(|e| format!("Invalid UTF-8 in v2 audit log entry: {e}"))?;
            let entry: LogEntryV2 =
                parse_canonical_struct(text).map_err(|e| e.to_string())?;
            if entry.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                return Err(format!(
                    "Unsupported schemaVersion {}. Upgrade ket before opening this store (supported: 1, 2).",
                    entry.schema_version
                ));
            }
            Ok(AuditLogEntry::V2(entry))
        }
        other => Err(format!(
            "Unsupported schemaVersion {other}. Upgrade ket before opening this store (supported: 1, 2)."
        )),
    }
}

/// Encode a mixed v1/v2 [`AuditLogEntry`] for content-addressed remote object storage.
///
/// Legacy v1 entries use `serde_json::to_vec` (preserving historical SHA-384 addresses),
/// while v2 (`LogEntryV2` and `ShreddedLogEntryV2`) use canonical `JCS-Ket-v1` bytes.
pub fn encode_audit_log_object(entry: &AuditLogEntry) -> Result<Vec<u8>, String> {
    match entry {
        AuditLogEntry::V1(e) => serde_json::to_vec(e).map_err(|err| err.to_string()),
        AuditLogEntry::V2(e) => {
            if e.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                return Err(format!(
                    "UNSUPPORTED_PROTOCOL_VERSION: invalid LogEntryV2 schemaVersion {}",
                    e.schema_version
                ));
            }
            jcs_encode(e).map_err(|err| err.to_string())
        }
        AuditLogEntry::V2Shredded(e) => {
            if e.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                return Err(format!(
                    "UNSUPPORTED_PROTOCOL_VERSION: invalid ShreddedLogEntryV2 schemaVersion {}",
                    e.schema_version
                ));
            }
            jcs_encode(e).map_err(|err| err.to_string())
        }
    }
}

/// Parse a content-addressed remote audit log object into [`AuditLogEntry`] (`V1`, `V2`, or
/// `V2Shredded`), failing closed on unknown `schemaVersion` or non-canonical v2 encoding.
pub fn parse_audit_log_object(bytes: &[u8]) -> Result<AuditLogEntry, String> {
    let trimmed = trim_ascii_whitespace(bytes);
    let version = inspect_audit_log_schema_version(trimmed).map_err(|e| {
        format!("UNSUPPORTED_PROTOCOL_VERSION: {e}")
    })?;
    match version {
        1 => {
            let entry: LogEntry = serde_json::from_slice(trimmed)
                .map_err(|e| format!("Invalid v1 audit log object: {e}"))?;
            Ok(AuditLogEntry::V1(entry))
        }
        2 => {
            let text = std::str::from_utf8(trimmed)
                .map_err(|e| format!("Invalid UTF-8 in v2 audit log object: {e}"))?;
            let value = super::canonical::parse_canonical_json(text).map_err(|e| e.to_string())?;
            let obj = value.as_object().ok_or_else(|| {
                "NON_CANONICAL_ENCODING: v2 audit log object must be a JSON object".to_string()
            })?;
            if obj.contains_key("tombstones") || obj.contains_key("retainedMembers") {
                let entry: ShreddedLogEntryV2 =
                    parse_canonical_struct(text).map_err(|e| e.to_string())?;
                if entry.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                    return Err(format!(
                        "UNSUPPORTED_PROTOCOL_VERSION: unsupported schemaVersion {}",
                        entry.schema_version
                    ));
                }
                Ok(AuditLogEntry::V2Shredded(entry))
            } else {
                let entry: LogEntryV2 =
                    parse_canonical_struct(text).map_err(|e| e.to_string())?;
                if entry.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                    return Err(format!(
                        "UNSUPPORTED_PROTOCOL_VERSION: unsupported schemaVersion {}",
                        entry.schema_version
                    ));
                }
                Ok(AuditLogEntry::V2(entry))
            }
        }
        other => Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: unsupported schemaVersion {other}"
        )),
    }
}

const fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Parse mixed v1/v2 JSONL bytes starting at `start_index`.
///
/// Tolerates a torn trailing line without `\n` identically to `parse_json_lines_slice` while
/// failing closed on any mid-file corruption or unsupported `schemaVersion`.
pub fn parse_audit_log_jsonl_slice(
    path: &Path,
    bytes: &[u8],
    start_index: usize,
) -> Result<(Vec<AuditLogEntry>, usize, bool), String> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    let mut valid_len = 0usize;
    let mut had_torn_tail = false;

    for (line_idx, raw_line) in bytes.split_inclusive(|b| *b == b'\n').enumerate() {
        let ends_newline = raw_line.ends_with(b"\n");
        let line_no = start_index + line_idx + 1;
        if raw_line.iter().all(u8::is_ascii_whitespace) {
            offset += raw_line.len();
            valid_len = offset;
            continue;
        }
        let trimmed = trim_ascii_whitespace(raw_line);
        match inspect_audit_log_schema_version(trimmed) {
            Ok(_) => match parse_audit_log_line(trimmed) {
                Ok(entry) => {
                    entries.push(entry);
                    offset += raw_line.len();
                    valid_len = offset;
                }
                Err(err) => {
                    return Err(format!(
                        "Corrupt JSONL at {} line {line_no}: {err}",
                        path.display()
                    ));
                }
            },
            Err(err) if err.is_eof() && !ends_newline => {
                had_torn_tail = true;
                break;
            }
            Err(err) => {
                return Err(format!(
                    "Corrupt JSONL at {} line {line_no}: {err}",
                    path.display()
                ));
            }
        }
    }

    Ok((entries, valid_len, had_torn_tail))
}

/// Read mixed v1/v2 entries from `.ket/log.jsonl` under lock, truncating any crash-torn
/// trailing line safely back to the last complete line boundary.
pub fn read_audit_log_jsonl_locked(path: &Path) -> Result<Vec<AuditLogEntry>, String> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("Read {}: {e}", path.display())),
    };
    let (entries, valid_len, had_torn_tail) = parse_audit_log_jsonl_slice(path, &bytes, 0)?;
    if had_torn_tail {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("Truncate torn tail {}: {e}", path.display()))?;
        file.set_len(valid_len as u64)
            .map_err(|e| format!("Truncate torn tail {}: {e}", path.display()))?;
        file.sync_all()
            .map_err(|e| format!("Sync truncated {}: {e}", path.display()))?;
    }
    Ok(entries)
}

/// Compute the audit log tip hash for a slice of mixed v1/v2 [`AuditLogEntry`] records.
pub fn mixed_log_tip_hash(entries: &[AuditLogEntry]) -> String {
    entries
        .last()
        .map_or_else(PatchLogStore::genesis_hash, |e| e.entry_hash().to_string())
}

/// Sign a [`LogTipAttestation`] over a mixed v1/v2 audit log.
pub fn sign_mixed_log_tip(
    entries: &[AuditLogEntry],
    signer: &ActorKeyPair,
) -> Result<LogTipAttestation, String> {
    let tip_hash = mixed_log_tip_hash(entries);
    let entry_count = entries.len();
    let payload = format!("ket-log-tip-v1:{entry_count}:{tip_hash}");
    let signature = signer.sign_bytes(payload.as_bytes())?;
    Ok(LogTipAttestation {
        entry_count,
        tip_hash,
        signer_id: signer.actor_id.clone(),
        signature,
    })
}

/// Verify a [`LogTipAttestation`] against a mixed v1/v2 audit log.
pub fn verify_mixed_log_tip(
    entries: &[AuditLogEntry],
    signer_pub: &ActorKeyPair,
    att: &LogTipAttestation,
) -> bool {
    if att.entry_count != entries.len() || att.tip_hash != mixed_log_tip_hash(entries) {
        return false;
    }
    let payload = format!("ket-log-tip-v1:{}:{}", att.entry_count, att.tip_hash);
    signer_pub.verify_bytes(payload.as_bytes(), &att.signature)
}

fn resolve_certs_for_envelope<'a>(
    envelope: &ChangeSetEnvelope,
    issued_certs: Option<&'a BTreeMap<String, ShortLivedCert>>,
) -> (Option<&'a ShortLivedCert>, BTreeMap<ActorId, ShortLivedCert>) {
    let Some(certs) = issued_certs else {
        return (None, BTreeMap::new());
    };
    let author_cert = envelope
        .header
        .authorization_context
        .cert_id
        .as_deref()
        .and_then(|cid| certs.get(cid));
    let mut cosigner_certs = BTreeMap::new();
    for cosig in &envelope.cosignatures {
        if let Some(cid) = cosig.payload.cosigner_cert_id.as_deref() {
            if let Some(cert) = certs.get(cid) {
                cosigner_certs.insert(cosig.payload.cosigner_id.clone(), cert.clone());
            }
        }
    }
    (author_cert, cosigner_certs)
}

/// Verify full cryptographic, hash-chain, uniqueness, and monotonic downgrade integrity of a
/// mixed v1/v2 audit log (including post-crypto-shredding tombstoned entries in `KETL2`).
pub fn verify_mixed_audit_log_integrity(
    entries: &[AuditLogEntry],
    expected_repository: Option<&RepositoryBinding>,
    keys: Option<&KeyRegistry>,
    issued_certs: Option<&BTreeMap<String, ShortLivedCert>>,
    format_activation: Option<&FormatActivationRecord>,
) -> LogIntegrityReport {
    let mut errors = Vec::new();

    if let Some(act) = format_activation {
        match (expected_repository, keys) {
            (Some(repo), Some(reg)) => {
                if let Err(err) = verify_format_activation_record(act, repo, reg, None) {
                    errors.push(format!("FormatActivationRecord invalid: {err}"));
                }
            }
            (None, _) => {
                errors.push(
                    "FormatActivationRecord verification requires repository binding".into(),
                );
            }
            (Some(_), None) => {}
        }
        let act_idx = act.payload.activation_log_index as usize;
        if act_idx > entries.len() {
            errors.push(format!(
                "FormatActivationRecord activationLogIndex {act_idx} exceeds audit log length {}",
                entries.len()
            ));
        } else {
            let expected_prev = if act_idx == 0 {
                PatchLogStore::genesis_hash()
            } else {
                entries[act_idx - 1].entry_hash().to_string()
            };
            if act.payload.prev_tip_hash_sha512 != expected_prev {
                errors.push(format!(
                    "FormatActivationRecord prevTipHashSha512 disagrees with audit log tip at index {act_idx}"
                ));
            }
        }
    }

    let mut expected_prev = PatchLogStore::genesis_hash();
    let mut seen_patch_ids = BTreeSet::new();
    let mut seen_change_set_ids = BTreeSet::new();

    for (i, entry) in entries.iter().enumerate() {
        if entry.index() != i {
            errors.push(format!(
                "Entry {i} has mismatched index {}",
                entry.index()
            ));
        }
        if entry.prev_hash() != expected_prev {
            errors.push(format!("Entry {i} prev_hash chain broken"));
        }
        if let Some(act) = format_activation {
            if let Err(err) = verify_downgrade_guard(
                act.payload.activation_log_index,
                act.payload.min_write_protocol_version,
                i as u64,
                entry.protocol_version(),
            ) {
                errors.push(format!("Entry {i} downgrade rejected: {err}"));
            }
        }

        match entry {
            AuditLogEntry::V1(v1) => {
                let rep = PatchLogStore::verify_suffix_integrity(
                    i,
                    &expected_prev,
                    std::slice::from_ref(v1),
                    keys,
                );
                if !rep.ok {
                    errors.extend(rep.errors);
                }
                if !seen_patch_ids.insert(v1.patch.id.clone()) {
                    errors.push(format!(
                        "Entry {i} duplicate patchId '{}' across audit log",
                        v1.patch.id
                    ));
                }
            }
            AuditLogEntry::V2(v2) => {
                if v2.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                    errors.push(format!(
                        "Entry {i} invalid v2 schemaVersion {}",
                        v2.schema_version
                    ));
                }
                let body = LogEntryV2Body {
                    envelope: v2.envelope.clone(),
                    index: v2.index,
                    members: v2.members.clone(),
                };
                match log_entry_v2_hash(&v2.prev_hash, &body) {
                    Ok(computed) => {
                        if computed != v2.entry_hash {
                            errors.push(format!(
                                "Entry {i} SHA-512 ket-log-entry-v2 entry_hash tampered"
                            ));
                        }
                    }
                    Err(err) => {
                        errors.push(format!(
                            "Entry {i} canonical v2 log hash failed: {err}"
                        ));
                    }
                }
                if !seen_change_set_ids.insert(v2.envelope.change_set_id.clone()) {
                    errors.push(format!(
                        "Entry {i} duplicate changeSetId '{}' across audit log",
                        v2.envelope.change_set_id
                    ));
                }
                for member in &v2.members {
                    if !seen_patch_ids.insert(member.patch_id.clone()) {
                        errors.push(format!(
                            "Entry {i} duplicate member patchId '{}' across audit log",
                            member.patch_id
                        ));
                    }
                }
                if let Some(reg) = keys {
                    if let Some(repo) = expected_repository {
                        let signed = SignedChangeSet {
                            envelope: v2.envelope.clone(),
                            members: v2.members.clone(),
                        };
                        let (author_cert, cosigner_certs) =
                            resolve_certs_for_envelope(&v2.envelope, issued_certs);
                        if let Err(err) = verify_atomic_change_set_crypto(
                            &signed,
                            repo,
                            reg,
                            author_cert,
                            &cosigner_certs,
                            false,
                            None,
                        ) {
                            errors.push(format!(
                                "Entry {i} change-set {} crypto verification failed: {err}",
                                v2.envelope.change_set_id
                            ));
                        }
                    } else {
                        errors.push(format!(
                            "Entry {i} change-set {} requires repository binding for verification",
                            v2.envelope.change_set_id
                        ));
                    }
                }
            }
            AuditLogEntry::V2Shredded(shredded) => {
                if shredded.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                    errors.push(format!(
                        "Entry {i} invalid shredded v2 schemaVersion {}",
                        shredded.schema_version
                    ));
                }
                if let Err(err) = validate_lower_hex(
                    &shredded.entry_hash,
                    128,
                    ChangeSetErrorCode::NonCanonicalEncoding,
                    "entryHash",
                ) {
                    errors.push(format!("Entry {i} invalid entry_hash: {err}"));
                }
                if !seen_change_set_ids.insert(shredded.envelope.change_set_id.clone()) {
                    errors.push(format!(
                        "Entry {i} duplicate changeSetId '{}' across audit log",
                        shredded.envelope.change_set_id
                    ));
                }
                if shredded.tombstones.is_empty() {
                    errors.push(format!(
                        "Entry {i} shredded change-set {} has no tombstones",
                        shredded.envelope.change_set_id
                    ));
                }
                for (_, member) in &shredded.retained_members {
                    if !seen_patch_ids.insert(member.patch_id.clone()) {
                        errors.push(format!(
                            "Entry {i} duplicate retained member patchId '{}' across audit log",
                            member.patch_id
                        ));
                    }
                }
                let retained_res = build_verified_retained_members(shredded);
                match retained_res {
                    Ok(retained) => {
                        if let Err(err) = reconstruct_root_with_tombstones(
                            shredded.envelope.header.member_count,
                            &retained,
                            &shredded.tombstones,
                        )
                        .and_then(|root| {
                            if root == shredded.envelope.header.members_root_sha512 {
                                Ok(())
                            } else {
                                Err(ChangeSetError::new(
                                    ChangeSetErrorCode::MembersRootMismatch,
                                    "Reconstructed tombstone Merkle root disagrees with envelope",
                                ))
                            }
                        }) {
                            errors.push(format!(
                                "Entry {i} shredded change-set {} Merkle root failed: {err}",
                                shredded.envelope.change_set_id
                            ));
                        }
                        if let Some(reg) = keys {
                            if let Some(repo) = expected_repository {
                                let (author_cert, cosigner_certs) =
                                    resolve_certs_for_envelope(&shredded.envelope, issued_certs);
                                if let Err(err) = verify_envelope_crypto(
                                    &shredded.envelope,
                                    repo,
                                    reg,
                                    author_cert,
                                    &cosigner_certs,
                                    false,
                                    None,
                                ) {
                                    errors.push(format!(
                                        "Entry {i} shredded change-set {} envelope verification failed: {err}",
                                        shredded.envelope.change_set_id
                                    ));
                                } else {
                                    let header = &shredded.envelope.header;
                                    for item in &retained {
                                        if item.member.protocol_version != PROTOCOL_VERSION
                                            || item.member.author != header.author
                                            || item.member.principal != header.principal
                                            || item.member.base_frontier != header.base_frontier
                                        {
                                            errors.push(format!(
                                                "Entry {i} shredded change-set {} retained member {} metadata mismatch",
                                                shredded.envelope.change_set_id, item.index
                                            ));
                                        } else if let Err(err) = item.member.validate_structure() {
                                            errors.push(format!(
                                                "Entry {i} shredded change-set {} retained member {} invalid: {err}",
                                                shredded.envelope.change_set_id, item.index
                                            ));
                                        } else if let Err(err) = verify_inclusion_proof(
                                            &item.member,
                                            &item.inclusion_proof,
                                            header.member_count,
                                            &header.members_root_sha512,
                                        ) {
                                            errors.push(format!(
                                                "Entry {i} shredded change-set {} retained member {} proof failed: {err}",
                                                shredded.envelope.change_set_id, item.index
                                            ));
                                        }
                                    }
                                }
                            } else {
                                errors.push(format!(
                                    "Entry {i} shredded change-set {} requires repository binding",
                                    shredded.envelope.change_set_id
                                ));
                            }
                        }
                    }
                    Err(err) => {
                        errors.push(format!(
                            "Entry {i} shredded change-set {} invalid member/tombstone partition: {err}",
                            shredded.envelope.change_set_id
                        ));
                    }
                }
            }
        }
        expected_prev = entry.entry_hash().to_string();
    }

    LogIntegrityReport {
        ok: errors.is_empty(),
        checked_entries: entries.len(),
        tip_hash: mixed_log_tip_hash(entries),
        errors,
    }
}

fn build_verified_retained_members(
    shredded: &ShreddedLogEntryV2,
) -> Result<Vec<RetainedMember>, ChangeSetError> {
    let member_count = shredded.envelope.header.member_count;
    let total = shredded.retained_members.len() + shredded.tombstones.len();
    if total != member_count as usize {
        return Err(ChangeSetError::new(
            ChangeSetErrorCode::InvalidMerkleProof,
            format!(
                "Retained members ({}) + tombstones ({}) != header.memberCount ({member_count})",
                shredded.retained_members.len(),
                shredded.tombstones.len()
            ),
        ));
    }
    let placeholder_retained: Vec<RetainedMember> = shredded
        .retained_members
        .iter()
        .map(|(idx, member)| RetainedMember {
            inclusion_proof: MemberInclusionProof {
                index: *idx,
                patch_digest_sha512: String::new(),
                patch_id: member.patch_id.clone(),
                siblings: Vec::new(),
            },
            index: *idx,
            member: member.clone(),
        })
        .collect();
    let mut out = Vec::with_capacity(shredded.retained_members.len());
    for (idx, member) in &shredded.retained_members {
        let proof = generate_inclusion_proof_with_tombstones(
            member_count,
            &placeholder_retained,
            &shredded.tombstones,
            *idx,
        )?;
        out.push(RetainedMember {
            inclusion_proof: proof,
            index: *idx,
            member: member.clone(),
        });
    }
    Ok(out)
}
