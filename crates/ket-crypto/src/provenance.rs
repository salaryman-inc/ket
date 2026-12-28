//! SLSA v1.0 in-toto provenance and audit bundle generation & offline verification.
//!
//! Derives verifiable provenance from Ket's `SHA-512` hash-chained audit log and links
//! standards-compliant RFC 8554 / NIST SP 800-208 LMS/HSS release attestations.

use crate::verification::{Subject, VerificationAttestation};
use crate::{
    verify_lms_release_against_pinned_roots, ActorKeyPair, KeyRegistry, LmsReleaseAttestation,
    LogEntry, LogTipAttestation, PatchLogStore, ReleaseTrustRoot,
};
use ket_core::{ActorId, VerificationTier};

fn unattested() -> String {
    "unattested".into()
}
impl SlsaProvenanceBundle {
    pub fn verification_subject(&self) -> Result<Subject, String> {
        let params = &self.predicate.build_definition.external_parameters;
        Ok(Subject {
            repository: params
                .get("repository")
                .ok_or("Missing repository")?
                .clone(),
            frontier_id: params.get("frontierId").ok_or("Missing Frontier")?.clone(),
            merkle_root_hex: self
                .subject
                .first()
                .and_then(|s| s.digest.get("merkle_sha512"))
                .ok_or("Missing Merkle root")?
                .clone(),
            authors: self
                .ket_audit
                .log_entries
                .iter()
                .map(|e| e.patch.author.clone())
                .collect(),
            state_sha512: self.ket_audit.tip_hash_sha512.clone(),
        })
    }
}
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};

/// in-toto Statement v1 type URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
/// SLSA Provenance v1.0 predicate type URI.
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";
/// Ket Frontier provenance buildType URI.
pub const KET_FRONTIER_BUILD_TYPE_V1: &str = "https://ket.dev/provenance/frontier/v1";
/// Domain separator prefix for ML-DSA-87 signatures over canonical SLSA statements.
pub const KET_SLSA_STATEMENT_V1_DOMAIN: &str = "ket-slsa-statement-v1";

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "ket_core::deserialize_metadata"
    )]
    pub metadata: BTreeMap<String, String>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub signed: bool,
    pub co_signed: bool,
}

/// Detached ML-DSA-87 signature binding the canonical in-toto Statement digest
/// (`_type`, `predicateType`, `subject`, `predicate`, `ketAudit`, and `releaseAttestations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatementSignature {
    pub algorithm: String,
    pub signer_id: ActorId,
    pub statement_sha512: String,
    pub signature: String,
}

/// Verified `SHA-512` audit trail embedded inside a Ket provenance bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KetAuditProvenance {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_lifecycle: Vec<crate::envelope::custody::KeyEvent>,
    pub genesis_hash_sha512: String,
    pub tip_hash_sha512: String,
    pub entry_count: usize,
    pub log_integrity_verified: bool,
    pub entries: Vec<AuditChainRecord>,
    /// Full signed `LogEntry` records enabling offline `SHA-512(prev_hash | patch_json)`
    /// hash-chain recomputation and per-entry ML-DSA-87 signature verification.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_entries: Vec<LogEntry>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_signature: Option<StatementSignature>,
    #[serde(default = "unattested")]
    pub verification_tier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_attestation: Option<VerificationAttestation>,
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
    pub audit_signatures_verified: bool,
    pub statement_signature_verified: bool,
    pub tip_attestation_verified: bool,
    pub checked_audit_entries: usize,
    pub verified_release_attestations: usize,
    pub verification_tier: String,
    pub errors: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalSlsaStatement<'a> {
    #[serde(rename = "_type")]
    statement_type: &'a str,
    predicate_type: &'a str,
    subject: &'a [SlsaSubject],
    predicate: &'a SlsaPredicate,
    ket_audit: &'a KetAuditProvenance,
    release_attestations: &'a [LmsReleaseAttestation],
    #[serde(skip_serializing_if = "Option::is_none")]
    verification: Option<(&'a str, &'a VerificationAttestation)>,
}

/// Serialize the canonical in-toto Statement bytes covered by [`StatementSignature`].
pub fn canonical_slsa_statement_payload(bundle: &SlsaProvenanceBundle) -> Result<Vec<u8>, String> {
    let canonical = CanonicalSlsaStatement {
        statement_type: &bundle.statement_type,
        predicate_type: &bundle.predicate_type,
        subject: &bundle.subject,
        predicate: &bundle.predicate,
        ket_audit: &bundle.ket_audit,
        release_attestations: &bundle.release_attestations,
        verification: bundle
            .verification_attestation
            .as_ref()
            .map(|a| (bundle.verification_tier.as_str(), a)),
    };
    serde_json::to_vec(&canonical)
        .map_err(|e| format!("Failed to serialize canonical SLSA statement: {e}"))
}

/// Compute the lowercase hex `SHA-512` digest of the canonical in-toto Statement payload.
pub fn slsa_statement_digest_sha512(bundle: &SlsaProvenanceBundle) -> Result<String, String> {
    let payload = canonical_slsa_statement_payload(bundle)?;
    Ok(hex::encode(Sha512::digest(&payload)))
}

/// Sign the canonical in-toto Statement digest of `bundle` with `signer`'s ML-DSA-87 keypair
/// and attach the resulting [`StatementSignature`].
pub fn sign_slsa_provenance_bundle(
    bundle: &mut SlsaProvenanceBundle,
    signer: &ActorKeyPair,
) -> Result<StatementSignature, String> {
    if signer.algorithm != "ML-DSA-87" {
        return Err(format!(
            "Unsupported provenance statement signing algorithm '{}'",
            signer.algorithm
        ));
    }
    let statement_sha512 = slsa_statement_digest_sha512(bundle)?;
    let signing_input = format!("{KET_SLSA_STATEMENT_V1_DOMAIN}:{statement_sha512}");
    let signature = signer.sign_bytes(signing_input.as_bytes())?;
    let att = StatementSignature {
        algorithm: signer.algorithm.clone(),
        signer_id: signer.actor_id.clone(),
        statement_sha512,
        signature,
    };
    bundle.statement_signature = Some(att.clone());
    Ok(att)
}

/// Construct an unsigned SLSA v1.0 / audit provenance bundle from verified Frontier state,
/// full audit log entries, and optional RFC 8554 LMS/HSS release attestations.
pub fn build_slsa_provenance_bundle(input: ProvenanceBuildInput<'_>) -> SlsaProvenanceBundle {
    let temp_log = PatchLogStore::from_entries(std::path::PathBuf::new(), input.entries.to_vec());
    let integrity = temp_log.verify_integrity(input.registry);
    let genesis_hash = PatchLogStore::genesis_hash();
    let tip_hash = temp_log.tip_hash();

    let mut subject_digests = BTreeMap::new();
    subject_digests.insert(
        "merkle_sha512".to_string(),
        input.merkle_root_hex.to_string(),
    );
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
            goal_id: entry.patch.goal_id.clone(),
            session_id: entry.patch.session_id().map(str::to_owned),
            metadata: entry.patch.metadata.clone(),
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
            key_lifecycle: vec![],
            genesis_hash_sha512: genesis_hash,
            tip_hash_sha512: tip_hash,
            entry_count: input.entries.len(),
            log_integrity_verified: integrity.ok,
            entries: audit_records,
            log_entries: input.entries.to_vec(),
            tip_attestation: input.tip_attestation,
        },
        release_attestations: input.release_attestations,
        statement_signature: None,
        verification_tier: unattested(),
        verification_attestation: None,
    }
}

/// Construct a SLSA v1.0 / audit provenance bundle and sign its canonical statement digest
/// with `signer`'s ML-DSA-87 keypair.
pub fn build_signed_slsa_provenance_bundle(
    input: ProvenanceBuildInput<'_>,
    signer: &ActorKeyPair,
) -> Result<SlsaProvenanceBundle, String> {
    let mut bundle = build_slsa_provenance_bundle(input);
    sign_slsa_provenance_bundle(&mut bundle, signer)?;
    Ok(bundle)
}

fn is_valid_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verify a [`SlsaProvenanceBundle`] completely offline, failing closed unless at least one
/// cryptographic trust anchor is verified.
///
/// Checks:
/// - SLSA v1.0 statement & predicate schema and subject/dependency invariants
/// - `ketAudit.logIntegrityVerified == true`
/// - Full `LogEntry` `SHA-512(prev_hash | patch_json)` hash-chain recomputation and consistency
///   with summary `AuditChainRecord`s, plus per-entry ML-DSA-87 signature & co-signature checks
///   when `key_registry` is provided
/// - Optional `LogTipAttestation` ML-DSA-87 signature consistency
/// - Canonical in-toto Statement ML-DSA-87 [`StatementSignature`] (binding `subject`, `predicate`,
///   `ketAudit`, and `releaseAttestations`)
/// - Every linked RFC 8554 / SP 800-208 LMS/HSS release attestation against `release_trust_roots`
/// - Fail-closed requirement that either `statement_signature` verified against a non-empty
///   trusted `key_registry` or at least one LMS/HSS release attestation verified against pinned
///   `release_trust_roots`
pub fn verify_slsa_provenance_bundle(
    bundle: &SlsaProvenanceBundle,
    key_registry: Option<&KeyRegistry>,
    release_trust_roots: &[ReleaseTrustRoot],
) -> ProvenanceVerificationReport {
    verify_with_runners(bundle, key_registry, release_trust_roots, &BTreeSet::new())
}

pub fn verify_with_runners(
    bundle: &SlsaProvenanceBundle,
    key_registry: Option<&KeyRegistry>,
    release_trust_roots: &[ReleaseTrustRoot],
    runners: &BTreeSet<String>,
) -> ProvenanceVerificationReport {
    let mut errors = Vec::new();
    if !bundle.ket_audit.key_lifecycle.is_empty() {
        if let Err(err) = key_registry
            .ok_or_else(|| "Missing lifecycle trust registry".to_string())
            .and_then(|keys| {
                crate::envelope::custody::KeyEvent::verify_chain(
                    &bundle.ket_audit.key_lifecycle,
                    keys,
                )
            })
        {
            errors.push(err);
        }
    }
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
    if !bundle.ket_audit.log_integrity_verified {
        audit_chain_valid = false;
        errors.push("Audit log_integrity_verified is false".to_string());
    }

    let genesis = PatchLogStore::genesis_hash();
    if bundle.ket_audit.genesis_hash_sha512 != genesis {
        audit_chain_valid = false;
        errors.push("Audit genesis hash mismatch".to_string());
    }
    if bundle.ket_audit.entries.len() != bundle.ket_audit.entry_count {
        audit_chain_valid = false;
        errors.push("Audit entry count does not match entries length".to_string());
    }
    if bundle.ket_audit.log_entries.len() != bundle.ket_audit.entry_count {
        audit_chain_valid = false;
        errors.push(
            "Audit entry count does not match full log_entries length; cannot verify SHA-512 hash chain or ML-DSA-87 patch signatures"
                .to_string(),
        );
    }

    let mut expected_prev = genesis;
    let mut known_hashes = BTreeSet::new();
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
        if !is_valid_hex(&rec.entry_hash, 128) {
            audit_chain_valid = false;
            errors.push(format!(
                "Audit record {idx} entry_hash is not valid SHA-512 hex"
            ));
        }
        known_hashes.insert(rec.entry_hash.clone());
        expected_prev.clone_from(&rec.entry_hash);
    }
    if expected_prev != bundle.ket_audit.tip_hash_sha512 {
        audit_chain_valid = false;
        errors.push("Audit tip_hash_sha512 does not match final chain entry".to_string());
    }

    let mut log_entries_integrity_ok = false;
    if bundle.ket_audit.log_entries.len() == bundle.ket_audit.entry_count {
        if bundle.ket_audit.entries.len() == bundle.ket_audit.log_entries.len() {
            for (idx, (rec, entry)) in bundle
                .ket_audit
                .entries
                .iter()
                .zip(bundle.ket_audit.log_entries.iter())
                .enumerate()
            {
                let legacy_summary =
                    rec.goal_id.is_none() && rec.session_id.is_none() && rec.metadata.is_empty();
                if rec.index != entry.index
                    || rec.patch_id != entry.patch.id
                    || rec.author != entry.patch.author
                    || rec.intent != entry.patch.intent
                    || rec.metadata != entry.patch.metadata
                    || (!legacy_summary
                        && (rec.goal_id != entry.patch.goal_id
                            || rec.session_id.as_deref() != entry.patch.session_id()))
                    || rec.prev_hash != entry.prev_hash
                    || rec.entry_hash != entry.entry_hash
                    || rec.signed != entry.patch.signature.is_some()
                    || rec.co_signed != entry.patch.co_signed
                {
                    audit_chain_valid = false;
                    errors.push(format!(
                        "Audit summary record {idx} does not match canonical LogEntry {idx}"
                    ));
                }
            }
        }
        let temp_log = PatchLogStore::from_entries(
            std::path::PathBuf::new(),
            bundle.ket_audit.log_entries.clone(),
        );
        let integrity = temp_log.verify_integrity(key_registry);
        if integrity.ok {
            log_entries_integrity_ok = true;
        } else {
            audit_chain_valid = false;
            errors.extend(integrity.errors);
        }
        if integrity.tip_hash != bundle.ket_audit.tip_hash_sha512 {
            audit_chain_valid = false;
            errors.push("Full log_entries tip hash does not match audit tip_hash_sha512".to_string());
        }
    }

    if let Some(primary) = bundle.subject.first() {
        if primary.digest.get("sha512").map(String::as_str)
            != Some(bundle.ket_audit.tip_hash_sha512.as_str())
        {
            audit_chain_valid = false;
            errors.push(
                "Primary SLSA subject sha512 digest does not match audit tip hash".to_string(),
            );
        }
        if !primary
            .digest
            .get("merkle_sha512")
            .is_some_and(|hex| is_valid_hex(hex, 128))
        {
            errors.push(
                "Primary SLSA subject merkle_sha512 digest must be a valid 128-char hex SHA-512 Frontier Merkle root"
                    .to_string(),
            );
        }
    }

    let resolved_deps = &bundle.predicate.build_definition.resolved_dependencies;
    if resolved_deps.len() == bundle.ket_audit.entry_count {
        for (idx, (dep, rec)) in resolved_deps
            .iter()
            .zip(bundle.ket_audit.entries.iter())
            .enumerate()
        {
            if dep.name != format!("ket:patch/{}", rec.patch_id)
                || dep.digest.get("sha512").map(String::as_str) != Some(rec.entry_hash.as_str())
            {
                errors.push(format!(
                    "SLSA predicate resolvedDependencies[{idx}] does not match audit record {idx}"
                ));
            }
        }
    } else {
        errors.push(
            "SLSA predicate resolvedDependencies count does not match audit entry count"
                .to_string(),
        );
    }

    if bundle
        .predicate
        .build_definition
        .internal_parameters
        .get("auditEntryCount")
        .map(String::as_str)
        != Some(bundle.ket_audit.entry_count.to_string().as_str())
    {
        errors.push(
            "SLSA predicate internalParameters.auditEntryCount does not match audit entry count"
                .to_string(),
        );
    }

    let mut tip_attestation_verified = false;
    if let Some(ref att) = bundle.ket_audit.tip_attestation {
        if att.entry_count != bundle.ket_audit.entry_count
            || att.tip_hash != bundle.ket_audit.tip_hash_sha512
        {
            errors.push("LogTipAttestation does not match bundle audit tip".to_string());
        } else if let Some(reg) = key_registry {
            let payload = format!("ket-log-tip-v1:{}:{}", att.entry_count, att.tip_hash);
            match reg.get(&att.signer_id) {
                Some(kp) if kp.verify_bytes(payload.as_bytes(), &att.signature) => {
                    tip_attestation_verified = true;
                }
                Some(_) => {
                    errors.push(format!(
                        "LogTipAttestation ML-DSA-87 signature invalid for '{}'",
                        att.signer_id
                    ));
                }
                None => {
                    errors.push(format!(
                        "LogTipAttestation signer '{}' is not in trusted key registry",
                        att.signer_id
                    ));
                }
            }
        }
    }

    let mut statement_signature_verified = false;
    if let Some(ref sig) = bundle.statement_signature {
        if sig.algorithm == "ML-DSA-87" {
            match slsa_statement_digest_sha512(bundle) {
                Err(err) => errors.push(err),
                Ok(expected_digest) => {
                    if sig.statement_sha512 != expected_digest {
                        errors.push(
                            "Statement signature SHA-512 digest does not match canonical SLSA statement"
                                .to_string(),
                        );
                    } else if let Some(reg) = key_registry {
                        let signing_input =
                            format!("{KET_SLSA_STATEMENT_V1_DOMAIN}:{expected_digest}");
                        match reg.get(&sig.signer_id) {
                            Some(kp)
                                if kp.verify_bytes(signing_input.as_bytes(), &sig.signature) =>
                            {
                                statement_signature_verified = true;
                            }
                            Some(_) => {
                                errors.push(format!(
                                    "Statement ML-DSA-87 signature invalid for '{}'",
                                    sig.signer_id
                                ));
                            }
                            None => {
                                errors.push(format!(
                                    "Statement signer '{}' is not in trusted key registry",
                                    sig.signer_id
                                ));
                            }
                        }
                    }
                }
            }
        } else {
            errors.push(format!(
                "Unsupported statement signature algorithm '{}'",
                sig.algorithm
            ));
        }
    }

    let mut verified_releases = 0usize;
    let mut matched_release_subjects = BTreeSet::new();
    for att in &bundle.release_attestations {
        if !known_hashes.contains(&att.manifest.log_tip_sha512) {
            errors.push(format!(
                "Release attestation '{}' references audit tip '{}' absent from bundle audit chain",
                att.manifest.release_tag, att.manifest.log_tip_sha512
            ));
            continue;
        }
        let tag_suffix = format!("#release:{}", att.manifest.release_tag);
        let matched_subject_idx = bundle
            .subject
            .iter()
            .enumerate()
            .skip(1)
            .find(|(idx, subj)| {
                !matched_release_subjects.contains(idx)
                    && subj.name.ends_with(&tag_suffix)
                    && subj.digest.get("graph_sha512").map(String::as_str)
                        == Some(att.manifest.graph_sha512.as_str())
                    && subj.digest.get("sha512").map(String::as_str)
                        == Some(att.manifest.log_tip_sha512.as_str())
            })
            .map(|(idx, _)| idx);
        if let Some(idx) = matched_subject_idx {
            matched_release_subjects.insert(idx);
        } else {
            errors.push(format!(
                "Release attestation '{}' does not match any SLSA release subject digest",
                att.manifest.release_tag
            ));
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

    if !statement_signature_verified
        && bundle.subject.len() != 1 + bundle.release_attestations.len()
    {
        errors.push(
            "Bundle contains unauthenticated extra subjects without a verified statement signature"
                .to_string(),
        );
    }

    let trust_anchor_verified = statement_signature_verified || verified_releases > 0;
    if !trust_anchor_verified {
        errors.push(
            "No cryptographic trust anchor verified: require a verified ML-DSA-87 statement signature against a non-empty trusted key registry or a verified RFC 8554 LMS/HSS release attestation against pinned release trust roots"
                .to_string(),
        );
    }

    let audit_signatures_verified = key_registry.is_some_and(|r| !r.keys.is_empty())
        && !bundle.ket_audit.log_entries.is_empty()
        && log_entries_integrity_ok
        && audit_chain_valid;

    let mut tier = unattested();
    if let Some(a) = &bundle.verification_attestation {
        let checked = bundle.verification_subject().and_then(|s| {
            a.verify(
                &s,
                key_registry.ok_or("Missing verifier keys")?,
                runners.contains(&a.statement.verifier),
                &[],
            )
        });
        match checked {
            Ok(t)
                if t != VerificationTier::None
                    && statement_signature_verified
                    && (audit_signatures_verified || bundle.ket_audit.entry_count == 0)
                    && a.statement.verification_result.success() =>
            {
                tier = t.as_str().into();
            }
            _ => errors.push("Invalid or untrusted verification attestation".into()),
        }
    }
    if bundle.verification_tier != tier {
        errors.push("Verification tier mismatch".into());
    }
    ProvenanceVerificationReport {
        verification_tier: tier,
        ok: errors.is_empty(),
        audit_chain_valid,
        audit_signatures_verified,
        statement_signature_verified,
        tip_attestation_verified,
        checked_audit_entries: bundle.ket_audit.entries.len(),
        verified_release_attestations: verified_releases,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        sign_patch, HssParams, LmsReleaseKeyPair, ReleaseManifest,
    };
    use ket_core::{ActorType, CausalPatch, GraphOp, Principal};

    fn signed_patch(id: &str, kp: &ActorKeyPair, body: &str) -> CausalPatch {
        let mut patch = CausalPatch {
            metadata: BTreeMap::from([("run".into(), id.into())]),
            id: id.to_string(),
            author: kp.actor_id.clone(),
            intent: format!("intent-{id}"),
            goal_id: Some("release".into()),
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: "fn_price".to_string(),
                new_body: body.to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: Some(Principal {
                actor_id: kp.actor_id.clone(),
                actor_type: ActorType::Human,
                delegated_by: kp.actor_id.clone(),
                session_id: Some("builder".into()),
            }),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        sign_patch(&mut patch, kp).unwrap();
        patch
    }

    fn make_signed_fixture() -> (KeyRegistry, ActorKeyPair, PatchLogStore, SlsaProvenanceBundle) {
        let mut reg = KeyRegistry::default();
        let kp = reg.generate_for("alice").unwrap();
        let mut log = PatchLogStore::from_entries(std::path::PathBuf::new(), Vec::new());
        log.stage(signed_patch("p1", &kp, "return 1;")).unwrap();
        log.stage(signed_patch("p2", &kp, "return 2;")).unwrap();
        let tip_att = log.sign_tip(&kp).unwrap();
        let entries = log.entries.try_as_slice().unwrap();
        let merkle = "a".repeat(128);
        let bundle = build_signed_slsa_provenance_bundle(
            ProvenanceBuildInput {
                builder_id: "https://ket.dev/test-builder/v1",
                repo_uri: "ket://acme/app",
                frontier_id: "F2",
                frontier_index: 2,
                merkle_root_hex: &merkle,
                node_count: 5,
                generated_at_unix: 1_700_000_000,
                entries,
                registry: Some(&reg),
                tip_attestation: Some(tip_att),
                release_attestations: vec![],
            },
            &kp,
        )
        .unwrap();
        (reg, kp, log, bundle)
    }

    #[test]
    fn valid_statement_signed_bundle_passes_offline_verification() {
        let (reg, _kp, _log, bundle) = make_signed_fixture();
        let report = verify_slsa_provenance_bundle(&bundle, Some(&reg), &[]);
        assert!(report.ok, "unexpected errors: {:?}", report.errors);
        assert!(report.audit_chain_valid);
        assert!(report.audit_signatures_verified);
        assert!(report.statement_signature_verified);
        assert!(report.tip_attestation_verified);
        assert_eq!(report.checked_audit_entries, 2);
        assert_eq!(report.verified_release_attestations, 0);
        let mut forged = bundle;
        let summary = &mut forged.ket_audit.entries[0];
        assert_eq!(summary.goal_id.as_deref(), Some("release"));
        assert_eq!(summary.session_id.as_deref(), Some("builder"));
        assert_eq!(summary.metadata["run"], "p1");
        summary.metadata.clear();
        assert!(!verify_slsa_provenance_bundle(&forged, Some(&reg), &[]).audit_chain_valid);
    }

    #[test]
    fn unsigned_empty_trust_anchor_and_missing_registry_fail_closed() {
        let (reg, _kp, log, signed_bundle) = make_signed_fixture();
        let entries = log.entries.try_as_slice().unwrap();
        let merkle = "a".repeat(128);

        let unsigned = build_slsa_provenance_bundle(ProvenanceBuildInput {
            builder_id: "https://ket.dev/test-builder/v1",
            repo_uri: "ket://acme/app",
            frontier_id: "F2",
            frontier_index: 2,
            merkle_root_hex: &merkle,
            node_count: 5,
            generated_at_unix: 1_700_000_000,
            entries,
            registry: Some(&reg),
            tip_attestation: None,
            release_attestations: vec![],
        });
        let r_unsigned = verify_slsa_provenance_bundle(&unsigned, Some(&reg), &[]);
        assert!(!r_unsigned.ok);
        assert!(!r_unsigned.statement_signature_verified);

        let mut tip_only = signed_bundle.clone();
        tip_only.statement_signature = None;
        let r_tip_only = verify_slsa_provenance_bundle(&tip_only, Some(&reg), &[]);
        assert!(!r_tip_only.ok);
        assert!(r_tip_only.tip_attestation_verified);
        assert!(!r_tip_only.statement_signature_verified);

        let r_none = verify_slsa_provenance_bundle(&signed_bundle, None, &[]);
        assert!(!r_none.ok);
        assert!(!r_none.statement_signature_verified);

        let empty_reg = KeyRegistry::default();
        let r_empty = verify_slsa_provenance_bundle(&signed_bundle, Some(&empty_reg), &[]);
        assert!(!r_empty.ok);
        assert!(!r_empty.statement_signature_verified);
    }

    #[test]
    fn log_integrity_verified_false_fails_closed() {
        let (reg, kp, _log, mut bundle) = make_signed_fixture();
        bundle.ket_audit.log_integrity_verified = false;
        sign_slsa_provenance_bundle(&mut bundle, &kp).unwrap();
        let report = verify_slsa_provenance_bundle(&bundle, Some(&reg), &[]);
        assert!(!report.ok);
        assert!(!report.audit_chain_valid);
        assert!(report
            .errors
            .iter()
            .any(|e| e.contains("log_integrity_verified")));
    }

    #[test]
    fn tampering_subject_extra_subjects_predicate_or_audit_breaks_statement_signature() {
        let (reg, _kp, _log, bundle) = make_signed_fixture();

        let mut tampered_merkle = bundle.clone();
        tampered_merkle.subject[0]
            .digest
            .insert("merkle_sha512".to_string(), "b".repeat(128));
        let r1 = verify_slsa_provenance_bundle(&tampered_merkle, Some(&reg), &[]);
        assert!(!r1.ok);
        assert!(!r1.statement_signature_verified);

        let mut tampered_extra_subject = bundle.clone();
        let mut extra_digest = BTreeMap::new();
        extra_digest.insert("sha256".to_string(), "c".repeat(64));
        tampered_extra_subject.subject.push(SlsaSubject {
            name: "ket://evil/backdoor@F9".to_string(),
            digest: extra_digest,
        });
        let r2 = verify_slsa_provenance_bundle(&tampered_extra_subject, Some(&reg), &[]);
        assert!(!r2.ok);
        assert!(!r2.statement_signature_verified);

        let mut tampered_predicate = bundle.clone();
        tampered_predicate
            .predicate
            .build_definition
            .external_parameters
            .insert("repository".to_string(), "ket://evil/spoofed".to_string());
        let r3 = verify_slsa_provenance_bundle(&tampered_predicate, Some(&reg), &[]);
        assert!(!r3.ok);
        assert!(!r3.statement_signature_verified);

        let mut tampered_audit = bundle;
        tampered_audit.ket_audit.entries[0].intent = "forged-intent".to_string();
        let r4 = verify_slsa_provenance_bundle(&tampered_audit, Some(&reg), &[]);
        assert!(!r4.ok);
        assert!(!r4.statement_signature_verified);
        assert!(!r4.audit_chain_valid);
    }

    #[test]
    fn offline_log_entry_hash_chain_and_ml_dsa_verification_rejects_tampered_entries() {
        let (reg, kp, _log, bundle) = make_signed_fixture();

        let mut bad_hash = bundle.clone();
        bad_hash.ket_audit.log_entries[0].patch.intent = "tampered".to_string();
        bad_hash.ket_audit.entries[0].intent = "tampered".to_string();
        sign_slsa_provenance_bundle(&mut bad_hash, &kp).unwrap();
        let r1 = verify_slsa_provenance_bundle(&bad_hash, Some(&reg), &[]);
        assert!(!r1.ok);
        assert!(!r1.audit_chain_valid);

        let mut reg_with_builder = reg.clone();
        let builder_kp = reg_with_builder.generate_for("builder-ca").unwrap();
        let mut forged_log = PatchLogStore::from_entries(std::path::PathBuf::new(), Vec::new());
        let mut bad_patch = signed_patch("p1", &kp, "return 1;");
        bad_patch.intent = "forged-after-signing".to_string();
        forged_log.stage(bad_patch).unwrap();
        let forged_entries = forged_log.entries.try_as_slice().unwrap();
        let tip_att = forged_log.sign_tip(&builder_kp).unwrap();
        let mut forged_bundle = build_slsa_provenance_bundle(ProvenanceBuildInput {
            builder_id: "https://ket.dev/builder",
            repo_uri: "ket://acme/app",
            frontier_id: "F1",
            frontier_index: 1,
            merkle_root_hex: &"a".repeat(128),
            node_count: 1,
            generated_at_unix: 1_700_000_001,
            entries: forged_entries,
            registry: None,
            tip_attestation: Some(tip_att),
            release_attestations: vec![],
        });
        forged_bundle.ket_audit.log_integrity_verified = true;
        sign_slsa_provenance_bundle(&mut forged_bundle, &builder_kp).unwrap();
        let r2 = verify_slsa_provenance_bundle(&forged_bundle, Some(&reg_with_builder), &[]);
        assert!(!r2.ok);
        assert!(!r2.audit_chain_valid);
        assert!(!r2.audit_signatures_verified);

        let mut stripped = bundle;
        stripped.ket_audit.log_entries.clear();
        sign_slsa_provenance_bundle(&mut stripped, &kp).unwrap();
        let r3 = verify_slsa_provenance_bundle(&stripped, Some(&reg), &[]);
        assert!(!r3.ok);
        assert!(!r3.audit_chain_valid);
    }

    #[test]
    fn valid_lms_hss_release_attested_bundle_passes_without_ml_dsa_registry() {
        let (reg, _kp, log, _) = make_signed_fixture();
        let entries = log.entries.try_as_slice().unwrap();
        let tip_hash = log.tip_hash();
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("lms-root.json");
        let mut lms_kp = LmsReleaseKeyPair::create_persisted(
            &key_path,
            "acme-release-root",
            HssParams::compact_l2(),
            false,
        )
        .unwrap();
        let manifest = ReleaseManifest {
            release_tag: "v1.0.0".to_string(),
            frontier_id: "F2".to_string(),
            graph_sha512: "d".repeat(128),
            log_tip_sha512: tip_hash,
            issued_at_unix: 1_700_000_000,
            sha512_sums_sha512: None,
        };
        let release_att = lms_kp.sign_release_persisted(&key_path, manifest).unwrap();
        let trust_root =
            ReleaseTrustRoot::active_from_public(&lms_kp.public, 1_700_000_000, None).unwrap();

        let bundle = build_slsa_provenance_bundle(ProvenanceBuildInput {
            builder_id: "https://ket.dev/release-builder/v1",
            repo_uri: "ket://acme/app",
            frontier_id: "F2",
            frontier_index: 2,
            merkle_root_hex: &"a".repeat(128),
            node_count: 5,
            generated_at_unix: 1_700_000_000,
            entries,
            registry: Some(&reg),
            tip_attestation: None,
            release_attestations: vec![release_att],
        });

        let report = verify_slsa_provenance_bundle(&bundle, None, std::slice::from_ref(&trust_root));
        assert!(report.ok, "unexpected errors: {:?}", report.errors);
        assert!(report.audit_chain_valid);
        assert_eq!(report.verified_release_attestations, 1);

        let report_no_roots = verify_slsa_provenance_bundle(&bundle, None, &[]);
        assert!(!report_no_roots.ok);

        let mut tampered_subj = bundle.clone();
        tampered_subj.subject[1]
            .digest
            .insert("graph_sha512".to_string(), "e".repeat(128));
        let report_bad_subj =
            verify_slsa_provenance_bundle(&tampered_subj, None, std::slice::from_ref(&trust_root));
        assert!(!report_bad_subj.ok);

        let mut extra_subj = bundle;
        extra_subj.subject.push(SlsaSubject {
            name: "ket://evil/extra@F9".to_string(),
            digest: BTreeMap::from([("sha256".to_string(), "f".repeat(64))]),
        });
        let report_extra = verify_slsa_provenance_bundle(&extra_subj, None, &[trust_root]);
        assert!(!report_extra.ok);
    }
}
