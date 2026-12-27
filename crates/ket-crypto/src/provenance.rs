//! SLSA v1.0 in-toto provenance and audit bundle generation & offline verification.
//!
//! Derives verifiable provenance from Ket's `SHA-512` hash-chained audit log and links
//! standards-compliant RFC 8554 / NIST SP 800-208 LMS/HSS release attestations.

use crate::{
    verify_lms_release_against_pinned_roots, KeyRegistry, LmsReleaseAttestation, LogEntry,
    LogTipAttestation, PatchLogStore, ReleaseTrustRoot,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// in-toto Statement v1 type URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
/// SLSA Provenance v1.0 predicate type URI.
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
/// Ket Frontier provenance buildType URI.
pub const KET_FRONTIER_BUILD_TYPE_V1: &str = "https://ket.dev/provenance/frontier/v1";

/// Subject entry inside a SLSA v1.0 statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// Summary of a single verified entry in the `SHA-512` audit chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditChainRecord {
    pub index: usize,
    pub patch_id: String,
    pub author: String,
    pub intent: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub signed: bool,
    pub co_signed: bool,
}

/// Verified `SHA-512` audit trail embedded inside a Ket provenance bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KetAuditProvenance {
    pub genesis_hash_sha512: String,
    pub tip_hash_sha512: String,
    pub entry_count: usize,
    pub log_integrity_verified: bool,
    pub entries: Vec<AuditChainRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_attestation: Option<LogTipAttestation>,
}

/// SLSA v1.0 `buildDefinition` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildDefinition {
    pub build_type: String,
    pub external_parameters: BTreeMap<String, String>,
    pub internal_parameters: BTreeMap<String, String>,
    pub resolved_dependencies: Vec<SlsaSubject>,
}

/// SLSA v1.0 `builder` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuilder {
    pub id: String,
    pub version: BTreeMap<String, String>,
}

/// SLSA v1.0 `metadata` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaBuildMetadata {
    pub invocation_id: String,
    pub generated_at_unix: u64,
}

/// SLSA v1.0 `runDetails` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaRunDetails {
    pub builder: SlsaBuilder,
    pub metadata: SlsaBuildMetadata,
}

/// SLSA v1.0 `predicate` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaPredicate {
    pub build_definition: SlsaBuildDefinition,
    pub run_details: SlsaRunDetails,
}

/// Exportable SLSA v1.0 / audit provenance bundle combining the `SHA-512` audit chain
/// and linked RFC 8554 / NIST SP 800-208 LMS/HSS release attestations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlsaProvenanceBundle {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub predicate_type: String,
    pub subject: Vec<SlsaSubject>,
    pub predicate: SlsaPredicate,
    pub ket_audit: KetAuditProvenance,
    #[serde(default)]
    pub release_attestations: Vec<LmsReleaseAttestation>,
}

/// Parameters for building a [`SlsaProvenanceBundle`].
#[derive(Debug, Clone)]
pub struct ProvenanceBuildInput<'a> {
    pub builder_id: &'a str,
    pub repo_uri: &'a str,
    pub frontier_id: &'a str,
    pub frontier_index: usize,
    pub merkle_root_hex: &'a str,
    pub node_count: usize,
    pub generated_at_unix: u64,
    pub entries: &'a [LogEntry],
    pub registry: Option<&'a KeyRegistry>,
    pub tip_attestation: Option<LogTipAttestation>,
    pub release_attestations: Vec<LmsReleaseAttestation>,
}

/// Result of offline verification of a [`SlsaProvenanceBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProvenanceVerificationReport {
    pub ok: bool,
    pub audit_chain_valid: bool,
    pub checked_audit_entries: usize,
    pub verified_release_attestations: usize,
    pub errors: Vec<String>,
}

/// Construct a SLSA v1.0 / audit provenance bundle from verified Frontier state,
/// audit log entries, and optional RFC 8554 LMS/HSS release attestations.
pub fn build_slsa_provenance_bundle(input: ProvenanceBuildInput<'_>) -> SlsaProvenanceBundle {
    let temp_log = PatchLogStore::from_entries(std::path::PathBuf::new(), input.entries.to_vec());
    let integrity = temp_log.verify_integrity(input.registry);
    let genesis_hash = PatchLogStore::genesis_hash();
    let tip_hash = temp_log.tip_hash();

    let mut subject_digests = BTreeMap::new();
    subject_digests.insert("sha256".to_string(), input.merkle_root_hex.to_string());
    subject_digests.insert("sha512".to_string(), tip_hash.clone());

    let mut subjects = vec![SlsaSubject {
        name: format!("{}@{}", input.repo_uri, input.frontier_id),
        digest: subject_digests,
    }];

    for att in &input.release_attestations {
        let mut rel_digest = BTreeMap::new();
        rel_digest.insert("graph_sha512".to_string(), att.manifest.graph_sha512.clone());
        rel_digest.insert("sha512".to_string(), att.manifest.log_tip_sha512.clone());
        subjects.push(SlsaSubject {
            name: format!("{}#release:{}", input.repo_uri, att.manifest.release_tag),
            digest: rel_digest,
        });
    }

    let mut external_parameters = BTreeMap::new();
    external_parameters.insert("repository".to_string(), input.repo_uri.to_string());
    external_parameters.insert("frontierId".to_string(), input.frontier_id.to_string());
    external_parameters.insert(
        "frontierIndex".to_string(),
        input.frontier_index.to_string(),
    );

    let mut internal_parameters = BTreeMap::new();
    internal_parameters.insert("nodeCount".to_string(), input.node_count.to_string());
    internal_parameters.insert(
        "auditEntryCount".to_string(),
        input.entries.len().to_string(),
    );

    let resolved_dependencies: Vec<SlsaSubject> = input
        .entries
        .iter()
        .map(|entry| {
            let mut digest = BTreeMap::new();
            digest.insert("sha512".to_string(), entry.entry_hash.clone());
            SlsaSubject {
                name: format!("ket:patch/{}", entry.patch.id),
                digest,
            }
        })
        .collect();

    let audit_records: Vec<AuditChainRecord> = input
        .entries
        .iter()
        .map(|entry| AuditChainRecord {
            index: entry.index,
            patch_id: entry.patch.id.clone(),
            author: entry.patch.author.clone(),
            intent: entry.patch.intent.clone(),
            prev_hash: entry.prev_hash.clone(),
            entry_hash: entry.entry_hash.clone(),
            signed: entry.patch.signature.is_some(),
            co_signed: entry.patch.co_signed,
        })
        .collect();

    let mut version = BTreeMap::new();
    version.insert("ket".to_string(), env!("CARGO_PKG_VERSION").to_string());

    SlsaProvenanceBundle {
        statement_type: IN_TOTO_STATEMENT_V1.to_string(),
        predicate_type: SLSA_PROVENANCE_V1.to_string(),
        subject: subjects,
        predicate: SlsaPredicate {
            build_definition: SlsaBuildDefinition {
                build_type: KET_FRONTIER_BUILD_TYPE_V1.to_string(),
                external_parameters,
                internal_parameters,
                resolved_dependencies,
            },
            run_details: SlsaRunDetails {
                builder: SlsaBuilder {
                    id: input.builder_id.to_string(),
                    version,
                },
                metadata: SlsaBuildMetadata {
                    invocation_id: format!(
                        "{}-{}-{}",
                        input.frontier_id,
                        &tip_hash[..16.min(tip_hash.len())],
                        input.generated_at_unix
                    ),
                    generated_at_unix: input.generated_at_unix,
                },
            },
        },
        ket_audit: KetAuditProvenance {
            genesis_hash_sha512: genesis_hash,
            tip_hash_sha512: tip_hash,
            entry_count: input.entries.len(),
            log_integrity_verified: integrity.ok,
            entries: audit_records,
            tip_attestation: input.tip_attestation,
        },
        release_attestations: input.release_attestations,
    }
}

/// Verify a [`SlsaProvenanceBundle`] completely offline.
///
/// Checks SLSA v1.0 schema, audit hash-chain continuity, optional `LogTipAttestation`
/// ML-DSA-87 signature, and every linked RFC 8554 LMS/HSS release attestation against
/// `release_trust_roots`.
pub fn verify_slsa_provenance_bundle(
    bundle: &SlsaProvenanceBundle,
    key_registry: Option<&KeyRegistry>,
    release_trust_roots: &[ReleaseTrustRoot],
) -> ProvenanceVerificationReport {
    let mut errors = Vec::new();
    if bundle.statement_type != IN_TOTO_STATEMENT_V1 {
        errors.push(format!(
            "Unsupported statement type '{}'",
            bundle.statement_type
        ));
    }
    if bundle.predicate_type != SLSA_PROVENANCE_V1 {
        errors.push(format!(
            "Unsupported predicate type '{}'",
            bundle.predicate_type
        ));
    }
    if bundle.subject.is_empty() {
        errors.push("SLSA provenance bundle must contain at least one subject".to_string());
    }

    let mut audit_chain_valid = true;
    let genesis = PatchLogStore::genesis_hash();
    if bundle.ket_audit.genesis_hash_sha512 != genesis {
        audit_chain_valid = false;
        errors.push("Audit genesis hash mismatch".to_string());
    }
    if bundle.ket_audit.entries.len() != bundle.ket_audit.entry_count {
        audit_chain_valid = false;
        errors.push("Audit entry count does not match entries length".to_string());
    }

    let mut expected_prev = genesis;
    let mut known_hashes = std::collections::BTreeSet::new();
    known_hashes.insert(expected_prev.clone());
    for (idx, rec) in bundle.ket_audit.entries.iter().enumerate() {
        if rec.index != idx {
            audit_chain_valid = false;
            errors.push(format!(
                "Audit record {idx} has mismatched index {}",
                rec.index
            ));
        }
        if rec.prev_hash != expected_prev {
            audit_chain_valid = false;
            errors.push(format!("Audit record {idx} prev_hash chain broken"));
        }
        if rec.entry_hash.len() != 128 || !rec.entry_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            audit_chain_valid = false;
            errors.push(format!("Audit record {idx} entry_hash is not valid SHA-512 hex"));
        }
        known_hashes.insert(rec.entry_hash.clone());
        expected_prev.clone_from(&rec.entry_hash);
    }
    if expected_prev != bundle.ket_audit.tip_hash_sha512 {
        audit_chain_valid = false;
        errors.push("Audit tip_hash_sha512 does not match final chain entry".to_string());
    }
    if let Some(primary) = bundle.subject.first() {
        if primary.digest.get("sha512").map(String::as_str)
            != Some(bundle.ket_audit.tip_hash_sha512.as_str())
        {
            audit_chain_valid = false;
            errors.push("Primary SLSA subject sha512 digest does not match audit tip hash".to_string());
        }
    }

    if let Some(ref att) = bundle.ket_audit.tip_attestation {
        if att.entry_count != bundle.ket_audit.entry_count
            || att.tip_hash != bundle.ket_audit.tip_hash_sha512
        {
            errors.push("LogTipAttestation does not match bundle audit tip".to_string());
        } else if let Some(reg) = key_registry {
            let payload = format!("ket-log-tip-v1:{}:{}", att.entry_count, att.tip_hash);
            let valid = reg
                .get(&att.signer_id)
                .is_some_and(|kp| kp.verify_bytes(payload.as_bytes(), &att.signature));
            if !valid {
                errors.push(format!(
                    "LogTipAttestation ML-DSA-87 signature invalid for '{}'",
                    att.signer_id
                ));
            }
        }
    }

    let mut verified_releases = 0usize;
    for att in &bundle.release_attestations {
        if !known_hashes.contains(&att.manifest.log_tip_sha512) {
            errors.push(format!(
                "Release attestation '{}' references audit tip '{}' absent from bundle audit chain",
                att.manifest.release_tag, att.manifest.log_tip_sha512
            ));
            continue;
        }
        if release_trust_roots.is_empty() {
            errors.push(format!(
                "Release attestation '{}' cannot be verified without pinned release trust roots",
                att.manifest.release_tag
            ));
            continue;
        }
        match verify_lms_release_against_pinned_roots(release_trust_roots, att) {
            Ok(_) => verified_releases += 1,
            Err(err) => errors.push(format!(
                "Release attestation '{}' failed RFC 8554 LMS/HSS verification: {err}",
                att.manifest.release_tag
            )),
        }
    }

    ProvenanceVerificationReport {
        ok: errors.is_empty(),
        audit_chain_valid,
        checked_audit_entries: bundle.ket_audit.entries.len(),
        verified_release_attestations: verified_releases,
        errors,
    }
}
