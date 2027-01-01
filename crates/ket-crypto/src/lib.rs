use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer, Verifier};
use ket_core::{
    visit_graph_op_refs, visit_template_refs, ActorId, Assumption, CausalPatch, Edge, EdgeKind,
    GraphOp, LandingAuthorization, NodeId, PatchId, QueryKind, SemanticGraph,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Read};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

pub mod change_set;
pub mod crl;
pub mod envelope;
pub mod lms;
pub mod persistence;
pub mod policy;
pub mod provenance;
pub mod schema;
pub mod verification;
pub use crl::{
    canonical_crl_payload, prune_expired_crl_entries, sign_crl, verify_cert_chain_with_crl,
    verify_crl_offline, verify_crl_offline_at, verify_crl_signature, verify_signed_cert_with_crl,
    CrlEntry, SignedCrl,
};
pub use envelope::{
    canonical_envelope_signing_payload, canonical_kem_binding_payload, canonical_secret_aad_bytes,
    compute_envelope_sha512, decrypt_body_only_node, decrypt_opaque_node, decrypt_secret_value,
    derive_object_key, encrypt_body_only_node, encrypt_opaque_node, encrypt_secret_value,
    verify_confidential_node_envelope, verify_secret_envelope, verify_secret_node_envelopes,
    ActorEncryptionKeyPair, KeyringManifest, ScopeDek, ScopeKeyring, ScopeKeyringEpoch,
    SecretEncryptParams, ShreddedScopeRecord, WrappedDekEntry, DEK_LEN, ML_KEM_1024_ALGORITHM,
};
pub use lms::{
    canonical_release_manifest_bytes, canonical_release_root_recovery_bytes,
    canonical_rotation_payload_bytes, generate_release_key_id, verify_hss_signature,
    verify_lms_release_against_pinned_roots, verify_lms_release_against_trust_root,
    verify_lms_release_attestation, verify_lms_signature, verify_release_rotation_attestation,
    HssLevelParam, HssParams, LmotsAlgorithm, LmsAlgorithm, LmsHashAlgorithm,
    LmsReleaseAttestation, LmsReleaseKeyPair, LmsReleasePublicKey, LmsTree, ParsedHssPublicKey,
    ParsedLmsPublicKey, ReleaseManifest, ReleaseRootRecoveryAuthorization,
    ReleaseRootRecoveryPayload, ReleaseRotationAttestation, ReleaseRotationPayload,
    ReleaseTrustRoot, ReleaseTrustRootStatus, DEFAULT_LOW_LEAF_PERCENT, DEFAULT_LOW_LEAF_THRESHOLD,
    D_INTR, D_LEAF, D_MESG, D_PBLC,
};
pub use policy::{OrgCapabilityPolicy, OrgTrackPolicyRule, RepoCapabilityOverride};
pub use provenance::{
    build_signed_slsa_provenance_bundle, build_slsa_provenance_bundle,
    canonical_slsa_statement_payload, sign_slsa_provenance_bundle, slsa_statement_digest_sha512,
    verify_slsa_provenance_bundle, AuditChainRecord, KetAuditProvenance, ProvenanceBuildInput,
    ProvenanceVerificationReport, SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder,
    SlsaPredicate, SlsaProvenanceBundle, SlsaRunDetails, SlsaSubject, StatementSignature,
    IN_TOTO_STATEMENT_V1, KET_FRONTIER_BUILD_TYPE_V1, KET_SLSA_STATEMENT_V1_DOMAIN,
    SLSA_PROVENANCE_V1,
};
use persistence::{parse_json_lines_slice, read_json_lines, write_atomic, WorkspaceLock};

const KET_ML_DSA_CTX: &[u8] = b"ket-cnsa-2.0";

/// Compute a FIPS 180-4 SHA-256 digest using `ring`'s hardware-accelerated implementation.
pub fn fast_sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Incremental hardware-accelerated FIPS 180-4 SHA-256 hasher backed by `ring`.
pub struct FastSha256 {
    ctx: ring::digest::Context,
}

impl std::fmt::Debug for FastSha256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastSha256").finish_non_exhaustive()
    }
}

impl Default for FastSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl FastSha256 {
    /// Start a new incremental SHA-256 digest.
    pub fn new() -> Self {
        Self {
            ctx: ring::digest::Context::new(&ring::digest::SHA256),
        }
    }

    /// Feed a slice of bytes into the running digest.
    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    /// Finalize and return the 32-byte SHA-256 digest.
    pub fn finalize(self) -> [u8; 32] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Compute a FIPS 180-4 SHA-384 digest using `ring`'s hardware-accelerated implementation.
pub fn fast_sha384(data: &[u8]) -> [u8; 48] {
    let digest = ring::digest::digest(&ring::digest::SHA384, data);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

/// Incremental hardware-accelerated FIPS 180-4 SHA-384 hasher backed by `ring`.
pub struct FastSha384 {
    ctx: ring::digest::Context,
}

impl std::fmt::Debug for FastSha384 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastSha384").finish_non_exhaustive()
    }
}

impl Default for FastSha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl FastSha384 {
    /// Start a new incremental SHA-384 digest.
    pub fn new() -> Self {
        Self {
            ctx: ring::digest::Context::new(&ring::digest::SHA384),
        }
    }

    /// Feed a slice of bytes into the running digest.
    pub fn update(&mut self, data: &[u8]) {
        self.ctx.update(data);
    }

    /// Finalize and return the 48-byte SHA-384 digest.
    pub fn finalize(self) -> [u8; 48] {
        let digest = self.ctx.finish();
        let mut out = [0u8; 48];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

/// Compute a FIPS 180-4 SHA-512 digest using `ring`'s hardware-accelerated implementation.
pub fn fast_sha512(data: &[u8]) -> [u8; 64] {
    let digest = ring::digest::digest(&ring::digest::SHA512, data);
    let mut out = [0u8; 64];
    out.copy_from_slice(digest.as_ref());
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorKeyPair {
    pub actor_id: ActorId,
    pub algorithm: String,
    pub public_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_b64: Option<String>,
}

impl ActorKeyPair {
    pub fn generate(actor_id: impl Into<String>) -> Result<Self, String> {
        let (pk, sk) = ml_dsa_87::try_keygen().map_err(|e| format!("ML-DSA-87 keygen failed: {e}"))?;
        Ok(Self {
            actor_id: actor_id.into(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: B64.encode(pk.into_bytes()),
            private_key_b64: Some(B64.encode(sk.into_bytes())),
        })
    }

    /// Random serials keep revocation unambiguous even after a wall-clock reset.
    pub fn new_cert_id(&self) -> Result<String, String> {
        let mut nonce = [0; 16];
        rand_core::RngCore::try_fill_bytes(&mut rand_core::OsRng, &mut nonce)
            .map_err(|e| e.to_string())?;
        Ok(format!("{}-{}", self.actor_id, hex::encode(nonce)))
    }

    pub fn validate_public(&self) -> Result<(), String> {
        if self.actor_id.trim().is_empty() || self.algorithm != "ML-DSA-87" {
            return Err("Expected an actor ID and ML-DSA-87 key".into());
        }
        let bytes = B64.decode(&self.public_key_b64).map_err(|e| e.to_string())?;
        let bytes = bytes.try_into().map_err(|_| "Invalid ML-DSA-87 public key length")?;
        ml_dsa_87::PublicKey::try_from_bytes(bytes).map_err(String::from)?;
        Ok(())
    }

    pub fn public_only(&self) -> Self {
        Self {
            actor_id: self.actor_id.clone(),
            algorithm: self.algorithm.clone(),
            public_key_b64: self.public_key_b64.clone(),
            private_key_b64: None,
        }
    }

    pub fn sign_bytes(&self, payload: &[u8]) -> Result<String, String> {
        let _sign_guard = ket_core::startup_profile_guard("crypto.sign", || {
            format!("actor={} bytes={}", self.actor_id, payload.len())
        });
        let sk_b64 = self
            .private_key_b64
            .as_deref()
            .ok_or_else(|| format!("No private key available for actor {}", self.actor_id))?;
        let sk_bytes = B64
            .decode(sk_b64)
            .map_err(|e| format!("Invalid private key base64: {e}"))?;
        let sk_arr: [u8; ml_dsa_87::SK_LEN] = sk_bytes
            .try_into()
            .map_err(|_| "Invalid ML-DSA-87 secret key length".to_string())?;
        let sk = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| format!("Invalid ML-DSA-87 private key: {e}"))?;
        let sig = sk
            .try_sign(payload, KET_ML_DSA_CTX)
            .map_err(|e| format!("ML-DSA-87 sign failed: {e}"))?;
        Ok(B64.encode(sig))
    }

    pub fn verify_bytes(&self, payload: &[u8], sig_b64: &str) -> bool {
        let Ok(pk_bytes) = B64.decode(&self.public_key_b64) else {
            return false;
        };
        let Ok(pk_arr): Result<[u8; ml_dsa_87::PK_LEN], _> = pk_bytes.try_into() else {
            return false;
        };
        let Ok(pk) = ml_dsa_87::PublicKey::try_from_bytes(pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = B64.decode(sig_b64) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; ml_dsa_87::SIG_LEN], _> = sig_bytes.try_into() else {
            return false;
        };
        pk.verify(payload, &sig_arr, KET_ML_DSA_CTX)
    }
}

/// Serialize `value` as canonical JSON prefixed with a non-empty domain-separation tag.
///
/// Fails closed with `Err` if the domain tag is empty or JSON serialization fails,
/// never silently substituting empty bytes.
pub fn canonical_domain_payload<T: Serialize>(
    domain_tag: &[u8],
    value: &T,
) -> Result<Vec<u8>, String> {
    if domain_tag.is_empty() {
        return Err("Canonical serialization requires a non-empty domain-separation tag".into());
    }
    let body = serde_json::to_vec(value)
        .map_err(|e| format!("Canonical serialization failed: {e}"))?;
    let mut out = Vec::with_capacity(domain_tag.len() + body.len());
    out.extend_from_slice(domain_tag);
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn patch_digest_sha512(patch: &CausalPatch) -> Result<String, String> {
    ket_core::validate_metadata(&patch.metadata)?;
    let mut unsigned = patch.clone();
    unsigned.signature = None;
    unsigned.authorization = None;
    let bytes = canonical_domain_payload(b"ket-patch-digest-v1:", &unsigned)?;
    Ok(hex::encode(Sha512::digest(bytes)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LegacyLandingAuthorizationRef<'a> {
    version: u32,
    patch_digest_sha512: &'a str,
    workspace_id: &'a str,
    #[serde(rename = "targetEnv")]
    target_track: &'a str,
    solve_mode: &'a str,
    #[serde(
        rename = "humanCosignerId",
        skip_serializing_if = "Option::is_none"
    )]
    cosigner_id: Option<&'a str>,
    #[serde(
        rename = "humanCosignature",
        skip_serializing_if = "Option::is_none"
    )]
    cosignature: Option<&'a str>,
}

impl<'a> LegacyLandingAuthorizationRef<'a> {
    fn from_auth(auth: &'a LandingAuthorization, strip_cosigner: bool) -> Self {
        Self {
            version: auth.version,
            patch_digest_sha512: &auth.patch_digest_sha512,
            workspace_id: &auth.workspace_id,
            target_track: &auth.target_track,
            solve_mode: &auth.solve_mode,
            cosigner_id: if strip_cosigner {
                None
            } else {
                auth.cosigner_id.as_deref()
            },
            cosignature: if strip_cosigner {
                None
            } else {
                auth.cosignature.as_deref()
            },
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LegacyCausalPatchRef<'a> {
    id: &'a str,
    author: &'a str,
    intent: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    goal_id: Option<&'a str>,
    base_frontier: &'a str,
    parents: &'a [PatchId],
    assumes: &'a [Assumption],
    mutates: &'a [GraphOp],
    witnesses: &'a [ket_core::Witness],
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<&'a ket_core::Principal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<&'a str>,
    read_deps: &'a [NodeId],
    removed_witnesses: &'a [String],
    #[serde(rename = "humanCoSigned")]
    co_signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization: Option<LegacyLandingAuthorizationRef<'a>>,
}

impl<'a> LegacyCausalPatchRef<'a> {
    fn from_patch(patch: &'a CausalPatch, strip_signature: bool) -> Self {
        Self {
            id: &patch.id,
            author: &patch.author,
            intent: &patch.intent,
            goal_id: patch.goal_id.as_deref(),
            base_frontier: &patch.base_frontier,
            parents: &patch.parents,
            assumes: &patch.assumes,
            mutates: &patch.mutates,
            witnesses: &patch.witnesses,
            principal: patch.principal.as_ref(),
            signature: if strip_signature {
                None
            } else {
                patch.signature.as_deref()
            },
            read_deps: &patch.read_deps,
            removed_witnesses: &patch.removed_witnesses,
            co_signed: patch.co_signed,
            authorization: patch
                .authorization
                .as_ref()
                .map(|auth| LegacyLandingAuthorizationRef::from_auth(auth, strip_signature)),
        }
    }
}

pub fn canonical_landing_approval_payload(
    auth: &LandingAuthorization,
    cosigner_id: &str,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": auth.version,
        "patchDigestSha512": auth.patch_digest_sha512,
        "workspaceId": auth.workspace_id,
        "targetTrack": auth.target_track,
        "solveMode": auth.solve_mode,
        "humanCosignerId": cosigner_id,
    });
    canonical_domain_payload(b"ket-landing-approval-v1:", &body)
}

fn legacy_landing_approval_payload_target_env(
    auth: &LandingAuthorization,
    cosigner_id: &str,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": auth.version,
        "patchDigestSha512": auth.patch_digest_sha512,
        "workspaceId": auth.workspace_id,
        "targetEnv": auth.target_track,
        "solveMode": auth.solve_mode,
        "humanCosignerId": cosigner_id,
    });
    canonical_domain_payload(b"ket-landing-approval-v1:", &body)
}

/// Canonical ML-DSA-87 signing payload for state-mutating daemon RPC actions,
/// binding action, workspace, frontier, target parameters, actor, nonce, and timestamp.
pub fn canonical_rpc_action_payload(
    action: &str,
    workspace_id: &str,
    frontier: &str,
    actor_id: &str,
    target: &serde_json::Value,
    nonce: &str,
    timestamp: u64,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": 1,
        "action": action,
        "workspaceId": workspace_id,
        "frontier": frontier,
        "actorId": actor_id,
        "target": target,
        "nonce": nonce,
        "timestamp": timestamp,
    });
    canonical_domain_payload(b"ket-rpc-action-v1:", &body)
}

/// Canonical ML-DSA-87 signing payload for proposal approvals.
///
/// Cryptographically binds workspace/tenant, proposal slug, target track, base frontier,
/// ordered patch set digest, approver identity, optional certificate ID, replay-protection nonce,
/// and Unix timestamp.
#[allow(clippy::too_many_arguments)]
pub fn canonical_proposal_approval_payload(
    workspace_id: &str,
    slug: &str,
    target_track: &str,
    base_frontier: &str,
    patch_ids_digest: &str,
    approver_id: &str,
    cert_id: Option<&str>,
    nonce: &str,
    timestamp: u64,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": 2,
        "workspaceId": workspace_id,
        "slug": slug,
        "targetTrack": target_track,
        "baseFrontier": base_frontier,
        "patchIdsDigest": patch_ids_digest,
        "approverId": approver_id,
        "certId": cert_id,
        "nonce": nonce,
        "timestamp": timestamp,
    });
    canonical_domain_payload(b"ket-proposal-approve-v2:", &body)
}

/// Return `true` when `ket_read` arguments select grouped context mode (`symbols`,
/// `nodeIds`, `cursor`, or dependency expansion `depth > 0`).
pub fn is_grouped_read_args(args: &serde_json::Value) -> bool {
    args.get("symbols").is_some_and(|v| !v.is_null())
        || args.get("nodeIds").is_some_and(|v| !v.is_null())
        || args.get("cursor").is_some_and(|v| !v.is_null())
        || args
            .get("depth")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|d| d > 0)
}

/// Derive the canonical target string bound inside an authenticated `ket_read` signature.
///
/// Legacy single-symbol, node, file, and module reads keep their exact target format;
/// grouped context reads hash the normalized query fields with SHA-512.
pub fn canonical_read_target(args: &serde_json::Value) -> Result<String, String> {
    if is_grouped_read_args(args) {
        let mut canonical = BTreeMap::new();
        for key in [
            "nodeId",
            "symbol",
            "symbols",
            "nodeIds",
            "depth",
            "direction",
            "codeMode",
            "limit",
            "maxBytes",
            "cursor",
            "pinSnapshot",
            "includeContext",
            "raw",
        ] {
            if let Some(value) = args.get(key) {
                if !value.is_null() {
                    canonical.insert(key, value);
                }
            }
        }
        let encoded = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
        let digest = Sha512::digest(&encoded);
        return Ok(format!("group:{}", &hex::encode(digest)[..64]));
    }
    if let Some(id) = args["nodeId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(id.to_string());
    }
    if let Some(sym) = args["symbol"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(sym.to_string());
    }
    if let Some(file) = args["file"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(format!("file:{file}"));
    }
    if let Some(module) = args["module"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(format!("module:{module}"));
    }
    Err("ket_read requires nodeId, symbol, symbols, nodeIds, file, module, or cursor".to_string())
}

/// Compute a deterministic SHA-256 hex digest of a [`ShortLivedCert`] for compact `certRef` lookups.
pub fn cert_digest_sha256(cert: &ShortLivedCert) -> String {
    let payload = serde_json::to_vec(cert).unwrap_or_default();
    hex::encode(sha2::Sha256::digest(&payload))
}

/// Canonical ML-DSA-87 signing payload for authenticated `ket_read` tracking.
pub fn canonical_read_payload(
    actor_id: &str,
    target: &str,
    timestamp: u64,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": 1,
        "actorId": actor_id,
        "target": target,
        "timestamp": timestamp,
    });
    canonical_domain_payload(b"ket-read-v1:", &body)
}

pub fn sign_landing_approval(
    auth: &mut LandingAuthorization,
    cosigner_kp: &ActorKeyPair,
) -> Result<String, String> {
    let payload = canonical_landing_approval_payload(auth, &cosigner_kp.actor_id)?;
    let sig = cosigner_kp.sign_bytes(&payload)?;
    auth.cosigner_id = Some(cosigner_kp.actor_id.clone());
    auth.cosignature = Some(sig.clone());
    Ok(sig)
}

pub fn verify_landing_approval(auth: &LandingAuthorization, cosigner_kp: &ActorKeyPair) -> bool {
    if auth.version != 1
        || auth.workspace_id.is_empty()
        || auth.target_track.is_empty()
        || !matches!(auth.solve_mode.as_str(), "immediate" | "queue")
    {
        return false;
    }
    if auth.cosigner_id.as_deref() != Some(cosigner_kp.actor_id.as_str()) {
        return false;
    }
    let Some(sig) = auth.cosignature.as_deref() else {
        return false;
    };
    let Ok(payload) = canonical_landing_approval_payload(auth, &cosigner_kp.actor_id) else {
        return false;
    };
    if cosigner_kp.verify_bytes(&payload, sig) {
        return true;
    }
    legacy_landing_approval_payload_target_env(auth, &cosigner_kp.actor_id)
        .is_ok_and(|legacy| cosigner_kp.verify_bytes(&legacy, sig))
}

pub fn canonical_patch_payload(patch: &CausalPatch) -> Result<Vec<u8>, String> {
    ket_core::validate_metadata(&patch.metadata)?;
    let mut unsigned = patch.clone();
    unsigned.signature = None;
    if let Some(ref mut auth) = unsigned.authorization {
        auth.cosigner_id = None;
        auth.cosignature = None;
    }
    canonical_domain_payload(b"ket-patch-v1:", &unsigned)
}

fn legacy_patch_payload_target_env(patch: &CausalPatch) -> Result<Vec<u8>, String> {
    let legacy = LegacyCausalPatchRef::from_patch(patch, true);
    canonical_domain_payload(b"ket-patch-v1:", &legacy)
}

pub fn sign_patch(patch: &mut CausalPatch, kp: &ActorKeyPair) -> Result<String, String> {
    let payload = canonical_patch_payload(patch)?;
    let sig = kp.sign_bytes(&payload)?;
    patch.signature = Some(sig.clone());
    Ok(sig)
}

pub fn verify_patch_signature(patch: &CausalPatch, kp: &ActorKeyPair) -> bool {
    let Some(sig) = patch.signature.as_deref() else {
        return false;
    };
    if patch
        .principal
        .as_ref()
        .is_some_and(|p| p.actor_id != patch.author)
    {
        return false;
    }
    if kp.actor_id != patch.author {
        return false;
    }
    if patch.co_signed {
        let Some(ref auth) = patch.authorization else {
            return false;
        };
        let valid_cosigner_fields = auth
            .cosigner_id
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty() && id != patch.author)
            && auth
                .cosignature
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
        if !valid_cosigner_fields {
            return false;
        }
    }
    if let Some(ref auth) = patch.authorization {
        let Ok(expected_digest) = patch_digest_sha512(patch) else {
            return false;
        };
        if auth.version != 1
            || auth.workspace_id.is_empty()
            || auth.target_track.is_empty()
            || !matches!(auth.solve_mode.as_str(), "immediate" | "queue")
            || auth.patch_digest_sha512 != expected_digest
        {
            return false;
        }
    }
    let Ok(payload) = canonical_patch_payload(patch) else {
        return false;
    };
    if kp.verify_bytes(&payload, sig) {
        return true;
    }
    patch.metadata.is_empty()
        && patch.authorization.is_some()
        && legacy_patch_payload_target_env(patch).is_ok_and(|legacy| kp.verify_bytes(&legacy, sig))
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct KeyRegistry {
    pub keys: BTreeMap<ActorId, ActorKeyPair>,
}

impl KeyRegistry {
    pub fn generate_for(&mut self, actor_id: &str) -> Result<ActorKeyPair, String> {
        let kp = ActorKeyPair::generate(actor_id)?;
        self.keys.insert(actor_id.to_string(), kp.clone());
        Ok(kp)
    }

    /// Zero-trust registration: server stores ONLY the public ML-DSA-87 key!
    pub fn register_public_key(&mut self, actor_id: &str, public_key_b64: &str) {
        self.keys.insert(
            actor_id.to_string(),
            ActorKeyPair {
                actor_id: actor_id.to_string(),
                algorithm: "ML-DSA-87".to_string(),
                public_key_b64: public_key_b64.to_string(),
                private_key_b64: None,
            },
        );
    }

    pub fn has_private_key(&self, actor_id: &str) -> bool {
        self.keys
            .get(actor_id)
            .and_then(|k| k.private_key_b64.as_ref())
            .is_some()
    }

    pub fn get(&self, actor_id: &str) -> Option<&ActorKeyPair> {
        self.keys.get(actor_id)
    }
}

fn default_star_patterns() -> Vec<String> {
    vec!["*".to_string()]
}

fn is_default_star_patterns(patterns: &[String]) -> bool {
    patterns.len() == 1 && patterns[0] == "*"
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityPolicy {
    pub allowed_nodes: Vec<NodeId>,
    /// Module patterns readable by this principal (default `["*"]` for backward compatibility).
    #[serde(default = "default_star_patterns")]
    pub allowed_read_modules: Vec<String>,
    /// Confidentiality / secret scope patterns readable by this principal (default `[]`).
    #[serde(default)]
    pub allowed_secret_scopes: Vec<String>,
    pub allow_new_network_effect: bool,
    pub allow_new_db_effect: bool,
    #[serde(default)]
    pub protected_witnesses: Vec<String>,
    /// Direct permission to modify or remove protected witnesses without an independent co-signer.
    #[serde(default)]
    pub allow_protected_witness_edits: bool,
    /// Permission to co-sign another actor's effect escalations (`EffectNet` / `EffectDb`) within scope.
    #[serde(default)]
    pub can_approve_effects: bool,
    /// Permission to co-sign another actor's edits to protected witnesses within scope.
    #[serde(default)]
    pub can_approve_protected_witnesses: bool,
    /// Permission to approve proposals (`ket_proposal_approve`) authored by another actor.
    #[serde(default)]
    pub can_approve_proposals: bool,
    /// Tracks this principal can co-sign direct landings into or approve integrations for (e.g. `["staging", "prod"]` or `["*"]`).
    #[serde(default)]
    pub can_approve_tracks: Vec<String>,
    /// Permission to issue attenuated short-lived certificates to other actors.
    #[serde(default)]
    pub can_issue_certs: bool,
    /// Permission to land local filesystem lens edits (`ket land`) with this actor's key.
    #[serde(default)]
    pub can_land_lens: bool,
    /// Permission to run remote sync push, Git import, and legacy recovery operations.
    #[serde(default)]
    pub can_sync_remote: bool,
    /// Permission to excise a compromised actor (`ket_excise_actor`).
    #[serde(default)]
    pub can_excise_actors: bool,
    /// Permission to manage actors and capability policies.
    #[serde(default)]
    pub can_manage_policy: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub can_attest_verification: bool,
    /// Permission to create/configure confidentiality scopes and grant/revoke scope principals.
    #[serde(default)]
    pub can_manage_scopes: bool,
    /// Permission to rotate scope Data Encryption Keys (`DEK_vN -> DEK_v{N+1}`).
    #[serde(default)]
    pub can_rotate_deks: bool,
    /// May release a private lens into public history.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub can_declassify: bool,
}

impl Default for CapabilityPolicy {
    fn default() -> Self {
        Self {
            allowed_nodes: vec!["*".to_string()],
            allowed_read_modules: default_star_patterns(),
            allowed_secret_scopes: vec![],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            allow_protected_witness_edits: false,
            can_approve_effects: false,
            can_approve_protected_witnesses: false,
            can_approve_proposals: false,
            can_approve_tracks: vec![],
            can_issue_certs: false,
            can_land_lens: true,
            can_sync_remote: false,
            can_excise_actors: false,
            can_manage_policy: false,
            can_attest_verification: false,
            can_manage_scopes: false,
            can_rotate_deks: false,
            can_declassify: false,
        }
    }
}

impl CapabilityPolicy {
    /// Full bootstrap operator policy (used for the initial workspace operator created by `ket init`).
    pub fn operator_full() -> Self {
        Self {
            allowed_nodes: vec!["*".to_string()],
            allowed_read_modules: default_star_patterns(),
            allowed_secret_scopes: default_star_patterns(),
            allow_new_network_effect: true,
            allow_new_db_effect: true,
            protected_witnesses: vec![],
            allow_protected_witness_edits: true,
            can_approve_effects: true,
            can_approve_protected_witnesses: true,
            can_approve_proposals: true,
            can_approve_tracks: vec!["*".to_string()],
            can_issue_certs: true,
            can_land_lens: true,
            can_sync_remote: true,
            can_excise_actors: true,
            can_manage_policy: true,
            can_attest_verification: false,
            can_manage_scopes: true,
            can_rotate_deks: true,
            can_declassify: true,
        }
    }

    /// Default policy for an enrolled operator/approver whose own effect gates start closed.
    pub fn operator_enrolled() -> Self {
        Self {
            allowed_nodes: vec!["*".to_string()],
            allowed_read_modules: default_star_patterns(),
            allowed_secret_scopes: default_star_patterns(),
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            allow_protected_witness_edits: false,
            can_approve_effects: true,
            can_approve_protected_witnesses: true,
            can_approve_proposals: true,
            can_approve_tracks: vec!["*".to_string()],
            can_issue_certs: true,
            can_land_lens: true,
            can_sync_remote: true,
            can_excise_actors: true,
            can_manage_policy: true,
            can_attest_verification: false,
            can_manage_scopes: true,
            can_rotate_deks: true,
            can_declassify: false,
        }
    }

    /// Grant full delegation/approval capabilities to a legacy operator policy without overriding its existing effect/node gates.
    pub fn grant_operator_capabilities(&mut self) {
        self.can_approve_effects = true;
        self.can_approve_protected_witnesses = true;
        self.can_approve_proposals = true;
        if self.can_approve_tracks.is_empty() {
            self.can_approve_tracks = vec!["*".to_string()];
        }
        if self.allowed_secret_scopes.is_empty() {
            self.allowed_secret_scopes = default_star_patterns();
        }
        self.can_issue_certs = true;
        self.can_land_lens = true;
        self.can_sync_remote = true;
        self.can_excise_actors = true;
        self.can_manage_policy = true;
        self.can_manage_scopes = true;
        self.can_rotate_deks = true;
    }

    pub fn has_any_approval_capability(&self, target_track: &str) -> bool {
        self.can_approve_effects
            || self.can_approve_protected_witnesses
            || self.can_approve_proposals
            || allows_pattern(&self.can_approve_tracks, target_track)
    }

    /// Returns `true` if this policy grants read access to `module` (handling both `/` and `__` separators).
    pub fn allows_read_module(&self, module: &str) -> bool {
        if allows_pattern(&self.allowed_read_modules, module) {
            return true;
        }
        if module.contains("__") {
            let slash = module.replace("__", "/");
            if allows_pattern(&self.allowed_read_modules, &slash) {
                return true;
            }
        }
        if module.contains('/') {
            let dunder = module.replace('/', "__");
            if allows_pattern(&self.allowed_read_modules, &dunder) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if this policy grants read/decryption access to confidentiality or secret `scope_id`.
    pub fn allows_secret_scope(&self, scope_id: &str) -> bool {
        allows_pattern(&self.allowed_secret_scopes, scope_id)
    }

    /// Returns `true` iff every capability in `self` is monotonically attenuated from `parent`.
    pub fn attenuates_from(&self, parent: &Self) -> bool {
        patterns_attenuate(&parent.allowed_nodes, &self.allowed_nodes)
            && patterns_attenuate(&parent.allowed_read_modules, &self.allowed_read_modules)
            && patterns_attenuate(&parent.allowed_secret_scopes, &self.allowed_secret_scopes)
            && (!self.allow_new_network_effect || parent.allow_new_network_effect)
            && (!self.allow_new_db_effect || parent.allow_new_db_effect)
            && parent
                .protected_witnesses
                .iter()
                .all(|w| self.protected_witnesses.contains(w))
            && (!self.allow_protected_witness_edits || parent.allow_protected_witness_edits)
            && (!self.can_approve_effects || parent.can_approve_effects)
            && (!self.can_approve_protected_witnesses || parent.can_approve_protected_witnesses)
            && (!self.can_approve_proposals || parent.can_approve_proposals)
            && patterns_attenuate(&parent.can_approve_tracks, &self.can_approve_tracks)
            && (!self.can_issue_certs || parent.can_issue_certs)
            && (!self.can_land_lens || parent.can_land_lens)
            && (!self.can_sync_remote || parent.can_sync_remote)
            && (!self.can_excise_actors || parent.can_excise_actors)
            && (!self.can_attest_verification || parent.can_attest_verification)
            && (!self.can_manage_policy || parent.can_manage_policy)
            && (!self.can_manage_scopes || parent.can_manage_scopes)
            && (!self.can_declassify || parent.can_declassify)
            && (!self.can_rotate_deks || parent.can_rotate_deks)
    }
}

fn split_single_segment_glob(pattern: &str) -> Option<(&str, &str)> {
    if pattern == "*" || pattern.contains('/') {
        return None;
    }
    let (prefix, suffix) = pattern.split_once('*')?;
    if suffix.contains('*') {
        return None;
    }
    Some((prefix, suffix))
}

fn pattern_covers(pattern: &str, value: &str) -> bool {
    if pattern == "*" || pattern == value {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        if let Some(rest) = value.strip_prefix(prefix).and_then(|s| s.strip_prefix('/')) {
            return !rest.is_empty();
        }
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        if let Some(rest) = value.strip_prefix(prefix).and_then(|s| s.strip_prefix('/')) {
            return !rest.is_empty() && rest != "**" && !rest.contains('/');
        }
    }
    if let Some((prefix, suffix)) = split_single_segment_glob(pattern) {
        if value.contains('/') {
            return false;
        }
        if let Some((val_prefix, val_suffix)) = split_single_segment_glob(value) {
            return val_prefix.starts_with(prefix) && val_suffix.ends_with(suffix);
        }
        if !value.contains('*') {
            return value.starts_with(prefix)
                && value.ends_with(suffix)
                && value.len() >= prefix.len() + suffix.len();
        }
    }
    false
}

pub fn allows_pattern(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| pattern_covers(p, value))
}

pub fn patterns_attenuate(issuer_patterns: &[String], child_patterns: &[String]) -> bool {
    if issuer_patterns.iter().any(|p| p == "*") {
        return true;
    }
    child_patterns
        .iter()
        .all(|child| child != "*" && issuer_patterns.iter().any(|issuer| pattern_covers(issuer, child)))
}

/// Strictly monotonic pattern-list intersection preserving wildcard specificity.
///
/// Always satisfies `patterns_attenuate(a, &out) && patterns_attenuate(b, &out)`.
pub fn intersect_patterns(a: &[String], b: &[String]) -> Vec<String> {
    if a.iter().any(|p| p == "*") {
        return b.to_vec();
    }
    if b.iter().any(|p| p == "*") {
        return a.to_vec();
    }
    let mut out = Vec::new();
    for p in a {
        if b.iter().any(|q| pattern_covers(q, p)) && !out.contains(p) {
            out.push(p.clone());
        }
    }
    for q in b {
        if a.iter().any(|p| pattern_covers(p, q)) && !out.contains(q) {
            out.push(q.clone());
        }
    }
    out
}

/// Strictly monotonic intersection of two [`CapabilityPolicy`] values.
///
/// The returned policy always attenuates from both `a` and `b` (`out.attenuates_from(a)` and
/// `out.attenuates_from(b)`).
pub fn intersect_capability_policies(a: &CapabilityPolicy, b: &CapabilityPolicy) -> CapabilityPolicy {
    let mut protected: std::collections::BTreeSet<String> =
        a.protected_witnesses.iter().cloned().collect();
    protected.extend(b.protected_witnesses.iter().cloned());
    CapabilityPolicy {
        allowed_nodes: intersect_patterns(&a.allowed_nodes, &b.allowed_nodes),
        allowed_read_modules: intersect_patterns(&a.allowed_read_modules, &b.allowed_read_modules),
        allowed_secret_scopes: intersect_patterns(
            &a.allowed_secret_scopes,
            &b.allowed_secret_scopes,
        ),
        allow_new_network_effect: a.allow_new_network_effect && b.allow_new_network_effect,
        allow_new_db_effect: a.allow_new_db_effect && b.allow_new_db_effect,
        protected_witnesses: protected.into_iter().collect(),
        allow_protected_witness_edits: a.allow_protected_witness_edits
            && b.allow_protected_witness_edits,
        can_approve_effects: a.can_approve_effects && b.can_approve_effects,
        can_approve_protected_witnesses: a.can_approve_protected_witnesses
            && b.can_approve_protected_witnesses,
        can_approve_proposals: a.can_approve_proposals && b.can_approve_proposals,
        can_approve_tracks: intersect_patterns(&a.can_approve_tracks, &b.can_approve_tracks),
        can_issue_certs: a.can_issue_certs && b.can_issue_certs,
        can_land_lens: a.can_land_lens && b.can_land_lens,
        can_sync_remote: a.can_sync_remote && b.can_sync_remote,
        can_excise_actors: a.can_excise_actors && b.can_excise_actors,
        can_attest_verification: a.can_attest_verification && b.can_attest_verification,
        can_manage_policy: a.can_manage_policy && b.can_manage_policy,
        can_manage_scopes: a.can_manage_scopes && b.can_manage_scopes,
        can_declassify: a.can_declassify && b.can_declassify,
        can_rotate_deks: a.can_rotate_deks && b.can_rotate_deks,
    }
}

/// Authorize a scope-management operation (create/grant/revoke scope) with optional
/// separation-of-duties co-signer (`cosigner_id != actor_id`).
pub fn authorize_scope_management(
    actor_id: &str,
    actor_policy: &CapabilityPolicy,
    cosigner: Option<(&str, &CapabilityPolicy)>,
) -> Result<(), String> {
    if actor_policy.can_manage_scopes {
        return Ok(());
    }
    if let Some((cosigner_id, cosigner_policy)) = cosigner {
        if cosigner_id == actor_id {
            return Err("Actor cannot self-cosign scope management".to_string());
        }
        if cosigner_policy.can_manage_scopes {
            return Ok(());
        }
        return Err(format!(
            "Co-signer '{cosigner_id}' lacks scope management capability (canManageScopes)"
        ));
    }
    Err(format!(
        "Actor '{actor_id}' lacks scope management capability (canManageScopes) or independent co-signer"
    ))
}

/// Authorize a scope DEK rotation operation with optional separation-of-duties co-signer
/// (`cosigner_id != actor_id`).
pub fn authorize_dek_rotation(
    actor_id: &str,
    actor_policy: &CapabilityPolicy,
    cosigner: Option<(&str, &CapabilityPolicy)>,
) -> Result<(), String> {
    if actor_policy.can_rotate_deks {
        return Ok(());
    }
    if let Some((cosigner_id, cosigner_policy)) = cosigner {
        if cosigner_id == actor_id {
            return Err("Actor cannot self-cosign DEK rotation".to_string());
        }
        if cosigner_policy.can_rotate_deks {
            return Ok(());
        }
        return Err(format!(
            "Co-signer '{cosigner_id}' lacks DEK rotation capability (canRotateDeks)"
        ));
    }
    Err(format!(
        "Actor '{actor_id}' lacks DEK rotation capability (canRotateDeks) or independent co-signer"
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthDecision {
    Allowed,
    DeniedOutOfScope {
        #[serde(rename = "nodeId")]
        node_id: NodeId,
    },
    DeniedEscalation {
        reason: String,
    },
    DeniedProtectedWitness {
        #[serde(rename = "witnessId")]
        witness_id: String,
    },
}

impl AuthDecision {
    pub fn as_oracle_str(&self) -> String {
        match self {
            Self::Allowed => "allowed".to_string(),
            Self::DeniedOutOfScope { node_id } => format!("denied_out_of_scope:{node_id}"),
            Self::DeniedEscalation { reason } => format!("denied_escalation:{reason}"),
            Self::DeniedProtectedWitness { witness_id } => {
                format!("denied_protected_witness:{witness_id}")
            }
        }
    }
}

fn normalize_pattern_str(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    slash.strip_prefix("./").unwrap_or(&slash).to_string()
}

fn glob_match_bytes(pat: &[u8], text: &[u8], star_crosses_slash: bool) -> bool {
    let plen = pat.len();
    let tlen = text.len();
    let mut dp = vec![vec![false; tlen + 1]; plen + 1];
    dp[plen][tlen] = true;

    for pi in (0..plen).rev() {
        let is_double_star = pi + 1 < plen && pat[pi] == b'*' && pat[pi + 1] == b'*';
        if is_double_star {
            let after = if pi + 2 < plen && pat[pi + 2] == b'/' {
                pi + 3
            } else {
                pi + 2
            };
            dp[pi][tlen] = dp[after][tlen];
            for ti in (0..tlen).rev() {
                dp[pi][ti] = dp[after][ti] || dp[pi][ti + 1];
            }
        } else if pat[pi] == b'*' {
            dp[pi][tlen] = dp[pi + 1][tlen];
            for ti in (0..tlen).rev() {
                dp[pi][ti] =
                    dp[pi + 1][ti] || ((star_crosses_slash || text[ti] != b'/') && dp[pi][ti + 1]);
            }
        } else {
            for ti in (0..tlen).rev() {
                if (pat[pi] == b'?' && text[ti] != b'/') || pat[pi] == text[ti] {
                    dp[pi][ti] = dp[pi + 1][ti + 1];
                }
            }
        }
    }
    dp[0][0]
}

/// Returns `true` if `candidate` matches any protected witness ID, spec file path, or glob pattern.
pub fn matches_protected_witness(patterns: &[String], candidate: &str) -> bool {
    let cand_norm = normalize_pattern_str(candidate);
    let cand_suite_stripped = cand_norm.strip_prefix("suite:").unwrap_or(&cand_norm);
    let cand_base = cand_suite_stripped
        .rsplit('/')
        .next()
        .unwrap_or(cand_suite_stripped);

    for raw_pat in patterns {
        let pat_norm = normalize_pattern_str(raw_pat);
        if pat_norm.is_empty() {
            continue;
        }
        if pat_norm == "*" || pat_norm == "**" {
            return true;
        }
        let pat_has_slash = pat_norm.contains('/');
        if glob_match_bytes(pat_norm.as_bytes(), cand_norm.as_bytes(), false)
            || glob_match_bytes(pat_norm.as_bytes(), cand_suite_stripped.as_bytes(), false)
        {
            return true;
        }
        if !pat_has_slash && glob_match_bytes(pat_norm.as_bytes(), cand_base.as_bytes(), true) {
            return true;
        }
    }
    false
}

/// Return the first protected witness ID or spec file touched by `patch`, if any.
pub fn first_protected_witness_violation(
    patterns: &[String],
    patch: &CausalPatch,
    touched_targets: &[String],
) -> Option<String> {
    if patterns.is_empty() {
        return None;
    }
    for w in &patch.removed_witnesses {
        if matches_protected_witness(patterns, w) {
            return Some(w.clone());
        }
    }
    for w in &patch.witnesses {
        if matches_protected_witness(patterns, &w.id) {
            return Some(w.id.clone());
        }
    }
    for target in touched_targets {
        if matches_protected_witness(patterns, target) {
            return Some(target.clone());
        }
    }
    for op in &patch.mutates {
        if let GraphOp::AddNode { node } = op {
            if let Some(ref fp) = node.file_path {
                if matches_protected_witness(patterns, fp) {
                    return Some(fp.as_str().to_owned());
                }
            }
            if matches_protected_witness(patterns, &node.name) {
                return Some(node.name.clone());
            }
        }
    }
    None
}

fn node_allowed(policy: &CapabilityPolicy, node_id: &str) -> bool {
    policy
        .allowed_nodes
        .iter()
        .any(|pat| pat == "*" || pat == node_id)
}

/// Filesystem effects have no unilateral grant in the current policy schema.
fn requires_filesystem_approval(patch: &CausalPatch) -> bool {
    patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectFs))
}

pub fn authorize_patch(policy: &CapabilityPolicy, patch: &CausalPatch) -> AuthDecision {
    authorize_patch_with_context(policy, patch, &[], &[])
}

/// Authorize a patch against `policy`, additionally enforcing `extra_protected_patterns`
/// (such as configured model-checking/property spec files) against `touched_targets`.
pub fn authorize_patch_with_context(
    policy: &CapabilityPolicy,
    patch: &CausalPatch,
    extra_protected_patterns: &[String],
    touched_targets: &[String],
) -> AuthDecision {
    if patch.metadata.contains_key("declassification") && !policy.can_declassify {
        return AuthDecision::DeniedEscalation {
            reason: "canDeclassify required".into(),
        };
    }
    for op in &patch.mutates {
        let target = op.target_node_id();
        if !node_allowed(policy, target) {
            return AuthDecision::DeniedOutOfScope {
                node_id: target.to_string(),
            };
        }
    }

    let has_net = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectNet));
    if !policy.allow_new_network_effect && !patch.co_signed && has_net {
        return AuthDecision::DeniedEscalation {
            reason: "new_network_effect_requires_cosign".to_string(),
        };
    }

    let has_db = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectDb));
    if !policy.allow_new_db_effect && !patch.co_signed && has_db {
        return AuthDecision::DeniedEscalation {
            reason: "new_db_effect_requires_cosign".to_string(),
        };
    }

    if !patch.co_signed && requires_filesystem_approval(patch) {
        return AuthDecision::DeniedEscalation {
            reason: "new_fs_effect_requires_cosign".to_string(),
        };
    }

    if !policy.allow_protected_witness_edits && !patch.co_signed {
        let mut combined_patterns = policy.protected_witnesses.clone();
        combined_patterns.extend(extra_protected_patterns.iter().cloned());
        if let Some(witness_id) =
            first_protected_witness_violation(&combined_patterns, patch, touched_targets)
        {
            return AuthDecision::DeniedProtectedWitness { witness_id };
        }
    }

    AuthDecision::Allowed
}

/// Verify that an independent co-signing principal holds the specific capabilities required
/// to authorize a patch's escalated effects, protected witness edits, target track, or approval gate.
pub fn authorize_cosigner(
    author_policy: &CapabilityPolicy,
    author_requires_approval: bool,
    cosigner_id: &str,
    cosigner_policy: &CapabilityPolicy,
    patch: &CausalPatch,
    target_track: &str,
    track_requires_approval: bool,
) -> Result<(), String> {
    authorize_cosigner_with_context(
        author_policy,
        author_requires_approval,
        cosigner_id,
        cosigner_policy,
        patch,
        target_track,
        track_requires_approval,
        &[],
        &[],
    )
}

/// Context-aware co-signer authorization verifying separation of duties (`cosigner_id != author`)
/// and matching capabilities across escalated effects, protected witnesses, and model/property specs.
#[allow(clippy::too_many_arguments)]
pub fn authorize_cosigner_with_context(
    author_policy: &CapabilityPolicy,
    author_requires_approval: bool,
    cosigner_id: &str,
    cosigner_policy: &CapabilityPolicy,
    patch: &CausalPatch,
    target_track: &str,
    track_requires_approval: bool,
    extra_protected_patterns: &[String],
    touched_targets: &[String],
) -> Result<(), String> {
    if cosigner_id == patch.author {
        return Err("Actor cannot self-cosign its own patch".to_string());
    }
    for op in &patch.mutates {
        let target = op.target_node_id();
        if !node_allowed(cosigner_policy, target) {
            return Err(format!(
                "Co-signer {cosigner_id} is not authorized for node {target}"
            ));
        }
    }

    let has_net = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectNet));
    let has_db = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectDb));
    let needs_effect_approval = (!author_policy.allow_new_network_effect && has_net)
        || (!author_policy.allow_new_db_effect && has_db)
        || requires_filesystem_approval(patch);
    if needs_effect_approval && !cosigner_policy.can_approve_effects {
        return Err(format!(
            "Co-signer {cosigner_id} lacks effect approval capability (canApproveEffects)"
        ));
    }

    let mut combined_patterns = author_policy.protected_witnesses.clone();
    combined_patterns.extend(extra_protected_patterns.iter().cloned());
    let touches_protected = !author_policy.allow_protected_witness_edits
        && first_protected_witness_violation(&combined_patterns, patch, touched_targets).is_some();
    if touches_protected && !cosigner_policy.can_approve_protected_witnesses {
        return Err(format!(
            "Co-signer {cosigner_id} lacks protected witness approval capability (canApproveProtectedWitnesses)"
        ));
    }

    if track_requires_approval && !allows_pattern(&cosigner_policy.can_approve_tracks, target_track)
    {
        return Err(format!(
            "Co-signer {cosigner_id} is not authorized to approve landings into {target_track}"
        ));
    }

    if author_requires_approval
        && !needs_effect_approval
        && !touches_protected
        && !track_requires_approval
        && !cosigner_policy.has_any_approval_capability(target_track)
    {
        return Err(format!(
            "Co-signer {cosigner_id} lacks approval capabilities"
        ));
    }

    if !needs_effect_approval
        && !touches_protected
        && !track_requires_approval
        && !author_requires_approval
        && !cosigner_policy.has_any_approval_capability(target_track)
    {
        return Err(format!(
            "Co-signer {cosigner_id} lacks approval capabilities"
        ));
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcisionPartition {
    pub malicious: Vec<PatchId>,
    pub tainted: Vec<PatchId>,
    pub clean: Vec<PatchId>,
}

fn patch_actor(p: &CausalPatch) -> &str {
    p.principal
        .as_ref()
        .map_or(p.author.as_str(), |pr| pr.actor_id.as_str())
}

fn push_unique_idx<'a>(map: &mut HashMap<&'a str, Vec<usize>>, key: &'a str, idx: usize) {
    let entry = map.entry(key).or_default();
    if entry.last() != Some(&idx) {
        entry.push(idx);
    }
}

fn record_assumption_consumers<'a>(
    assumption: &'a Assumption,
    idx: usize,
    node_consumers: &mut HashMap<&'a str, Vec<usize>>,
    module_consumers: &mut HashMap<&'a str, Vec<usize>>,
    impl_target_consumers: &mut HashMap<&'a str, Vec<usize>>,
    caller_target_consumers: &mut HashMap<&'a str, Vec<usize>>,
) {
    match assumption {
        Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
            push_unique_idx(node_consumers, node_id.as_str(), idx);
        }
        Assumption::Query {
            query,
            target,
            expected_node_ids,
        } => {
            for nid in expected_node_ids {
                push_unique_idx(node_consumers, nid.as_str(), idx);
            }
            match query {
                QueryKind::ModuleNodes => {
                    push_unique_idx(module_consumers, target.as_str(), idx);
                }
                QueryKind::Implementors => {
                    push_unique_idx(node_consumers, target.as_str(), idx);
                    push_unique_idx(impl_target_consumers, target.as_str(), idx);
                }
                QueryKind::Callers => {
                    push_unique_idx(node_consumers, target.as_str(), idx);
                    push_unique_idx(caller_target_consumers, target.as_str(), idx);
                }
            }
        }
    }
}

fn record_edge_query_targets<'a>(
    edges: &'a [Edge],
    impl_targets: &mut Vec<&'a str>,
    caller_targets: &mut Vec<&'a str>,
) {
    for edge in edges {
        match edge.kind {
            EdgeKind::Implements => impl_targets.push(edge.to.as_str()),
            EdgeKind::Calls => caller_targets.push(edge.to.as_str()),
            _ => {}
        }
    }
}

fn propagate_ordered_consumers<'a>(
    keys: &[&'a str],
    writer_idx: usize,
    consumers: &mut HashMap<&'a str, Vec<usize>>,
    is_tainted: &mut [bool],
    queue: &mut VecDeque<usize>,
) {
    for &key in keys {
        if let Some(list) = consumers.get_mut(key) {
            while let Some(&consumer_idx) = list.last() {
                if consumer_idx > writer_idx {
                    list.pop();
                    if !is_tainted[consumer_idx] {
                        is_tainted[consumer_idx] = true;
                        queue.push_back(consumer_idx);
                    }
                } else {
                    break;
                }
            }
        }
    }
}

#[derive(Default)]
struct PatchWrites<'a> {
    nodes: Vec<&'a str>,
    modules: Vec<&'a str>,
    impl_targets: Vec<&'a str>,
    caller_targets: Vec<&'a str>,
}

fn partition_patch_refs<'a>(
    base: Option<&'a SemanticGraph>,
    patches: &[&'a CausalPatch],
    seed: impl Fn(&CausalPatch) -> bool,
) -> ExcisionPartition {
    let n = patches.len();
    let mut is_tainted = vec![false; n];
    let mut queue: VecDeque<usize> = VecDeque::new();

    for (i, p) in patches.iter().enumerate() {
        if seed(p) {
            is_tainted[i] = true;
            queue.push_back(i);
        }
    }

    if queue.is_empty() {
        return ExcisionPartition {
            malicious: Vec::new(),
            tainted: Vec::new(),
            clean: patches.iter().map(|p| p.id.clone()).collect(),
        };
    }

    let mut patch_id_consumers: HashMap<&'a str, Vec<usize>> = HashMap::new();
    let mut node_consumers: HashMap<&'a str, Vec<usize>> = HashMap::new();
    let mut module_consumers: HashMap<&'a str, Vec<usize>> = HashMap::new();
    let mut impl_target_consumers: HashMap<&'a str, Vec<usize>> = HashMap::new();
    let mut caller_target_consumers: HashMap<&'a str, Vec<usize>> = HashMap::new();

    let mut current_module: HashMap<&'a str, Option<&'a str>> = HashMap::new();
    let mut current_edges: HashMap<&'a str, Option<&'a [Edge]>> = HashMap::new();
    let mut writes: Vec<PatchWrites<'a>> = Vec::with_capacity(n);

    for (idx, p) in patches.iter().enumerate() {
        for pid in &p.parents {
            push_unique_idx(&mut patch_id_consumers, pid.as_str(), idx);
        }
        for rd in &p.read_deps {
            push_unique_idx(&mut node_consumers, rd.as_str(), idx);
        }
        for assumption in &p.assumes {
            record_assumption_consumers(
                assumption,
                idx,
                &mut node_consumers,
                &mut module_consumers,
                &mut impl_target_consumers,
                &mut caller_target_consumers,
            );
        }
        for witness in &p.witnesses {
            for nid in &witness.target_nodes {
                push_unique_idx(&mut node_consumers, nid.as_str(), idx);
            }
            visit_template_refs(&witness.code, |ref_id| {
                push_unique_idx(&mut node_consumers, ref_id, idx);
            });
        }

        let mut pw = PatchWrites::default();
        for op in &p.mutates {
            let tid = op.target_node_id();
            pw.nodes.push(tid);
            push_unique_idx(&mut node_consumers, tid, idx);
            visit_graph_op_refs(op, |ref_id| {
                push_unique_idx(&mut node_consumers, ref_id, idx);
            });

            let prev_mod = match current_module.get(tid) {
                Some(&m) => m,
                None => base
                    .and_then(|g| g.get_node(tid))
                    .map(|node| node.module.as_str()),
            };
            let prev_edges = match current_edges.get(tid) {
                Some(&e) => e,
                None => base
                    .and_then(|g| g.get_node(tid))
                    .map(|node| node.edges.as_slice()),
            };

            match op {
                GraphOp::AddNode { node } => {
                    for assumption in &node.assumptions {
                        record_assumption_consumers(
                            assumption,
                            idx,
                            &mut node_consumers,
                            &mut module_consumers,
                            &mut impl_target_consumers,
                            &mut caller_target_consumers,
                        );
                    }
                    pw.modules.push(node.module.as_str());
                    record_edge_query_targets(
                        &node.edges,
                        &mut pw.impl_targets,
                        &mut pw.caller_targets,
                    );
                    current_module.insert(node.id.as_str(), Some(node.module.as_str()));
                    current_edges.insert(node.id.as_str(), Some(node.edges.as_slice()));
                }
                GraphOp::MoveNode {
                    node_id,
                    target_module,
                    ..
                } => {
                    if let Some(m) = prev_mod {
                        pw.modules.push(m);
                    }
                    pw.modules.push(target_module.as_str());
                    current_module.insert(node_id.as_str(), Some(target_module.as_str()));
                }
                GraphOp::RemoveNode { node_id } => {
                    if let Some(m) = prev_mod {
                        pw.modules.push(m);
                    }
                    if let Some(edges) = prev_edges {
                        record_edge_query_targets(
                            edges,
                            &mut pw.impl_targets,
                            &mut pw.caller_targets,
                        );
                    }
                    current_module.insert(node_id.as_str(), None);
                    current_edges.insert(node_id.as_str(), None);
                }
                GraphOp::MutateBody {
                    node_id, new_edges, ..
                }
                | GraphOp::ChangeContract {
                    node_id, new_edges, ..
                } => {
                    if let Some(m) = prev_mod {
                        pw.modules.push(m);
                    }
                    if let Some(edges) = prev_edges {
                        record_edge_query_targets(
                            edges,
                            &mut pw.impl_targets,
                            &mut pw.caller_targets,
                        );
                    }
                    record_edge_query_targets(
                        new_edges,
                        &mut pw.impl_targets,
                        &mut pw.caller_targets,
                    );
                    current_edges.insert(node_id.as_str(), Some(new_edges.as_slice()));
                }
                GraphOp::ResolveSuperposition {
                    node_id,
                    unified_edges,
                    supersedes,
                    ..
                } => {
                    for sid in supersedes {
                        push_unique_idx(&mut patch_id_consumers, sid.as_str(), idx);
                    }
                    if let Some(m) = prev_mod {
                        pw.modules.push(m);
                    }
                    if let Some(edges) = prev_edges {
                        record_edge_query_targets(
                            edges,
                            &mut pw.impl_targets,
                            &mut pw.caller_targets,
                        );
                    }
                    record_edge_query_targets(
                        unified_edges,
                        &mut pw.impl_targets,
                        &mut pw.caller_targets,
                    );
                    current_edges.insert(node_id.as_str(), Some(unified_edges.as_slice()));
                }
                GraphOp::RenameSymbol { .. } | GraphOp::SetProjection { .. } => {
                    if let Some(m) = prev_mod {
                        pw.modules.push(m);
                    }
                }
            }
        }
        writes.push(pw);
    }

    while let Some(i) = queue.pop_front() {
        if let Some(dependents) = patch_id_consumers.remove(patches[i].id.as_str()) {
            for consumer_idx in dependents {
                if !is_tainted[consumer_idx] {
                    is_tainted[consumer_idx] = true;
                    queue.push_back(consumer_idx);
                }
            }
        }
        let pw = &writes[i];
        propagate_ordered_consumers(
            &pw.nodes,
            i,
            &mut node_consumers,
            &mut is_tainted,
            &mut queue,
        );
        propagate_ordered_consumers(
            &pw.modules,
            i,
            &mut module_consumers,
            &mut is_tainted,
            &mut queue,
        );
        propagate_ordered_consumers(
            &pw.impl_targets,
            i,
            &mut impl_target_consumers,
            &mut is_tainted,
            &mut queue,
        );
        propagate_ordered_consumers(
            &pw.caller_targets,
            i,
            &mut caller_target_consumers,
            &mut is_tainted,
            &mut queue,
        );
    }

    let mut malicious = Vec::new();
    let mut tainted = Vec::new();
    let mut clean = Vec::new();

    for (i, p) in patches.iter().enumerate() {
        if seed(p) {
            malicious.push(p.id.clone());
        } else if is_tainted[i] {
            tainted.push(p.id.clone());
        } else {
            clean.push(p.id.clone());
        }
    }

    ExcisionPartition {
        malicious,
        tainted,
        clean,
    }
}

/// Partition `log` into `malicious`, causally `tainted`, and `clean` patches for `bad_actor`.
pub fn partition_for_excision(log: &[CausalPatch], bad_actor: &str) -> ExcisionPartition {
    partition_for_excision_with_base(None, log, bad_actor)
}

/// Partition `log` for `bad_actor`, optionally using `base` (the genesis graph before `log[0]`)
/// to resolve modules and prior edges of genesis nodes deleted, moved, or mutated in `log`.
pub fn partition_for_excision_with_base(
    base: Option<&SemanticGraph>,
    log: &[CausalPatch],
    bad_actor: &str,
) -> ExcisionPartition {
    let refs: Vec<&CausalPatch> = log.iter().collect();
    partition_patch_refs(base, &refs, |p| patch_actor(p) == bad_actor)
}

/// Partition committed `LogEntry` slices for `bad_actor` without cloning every `CausalPatch`.
pub fn partition_entries_for_excision(
    base: Option<&SemanticGraph>,
    entries: &[LogEntry],
    bad_actor: &str,
) -> ExcisionPartition {
    let refs: Vec<&CausalPatch> = entries.iter().map(|e| &e.patch).collect();
    partition_patch_refs(base, &refs, |p| patch_actor(p) == bad_actor)
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertScope {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned_goal_id: Option<String>,
    pub allowed_modules: Vec<String>,
    /// Module patterns readable by the certificate subject (default `["*"]` for backward compatibility).
    #[serde(default = "default_star_patterns", skip_serializing_if = "is_default_star_patterns")]
    pub allowed_read_modules: Vec<String>,
    /// Confidentiality / secret scope patterns readable by the certificate subject (default `[]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_secret_scopes: Vec<String>,
    pub allowed_tracks: Vec<String>,
    pub allow_network_effects: bool,
    pub allow_db_effects: bool,
    /// Wire name retained as `requireHumanApproval` so previously signed certificates preserve identical canonical payloads.
    #[serde(default, rename = "requireHumanApproval", alias = "requireApproval")]
    pub require_approval: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_protected_witness_edits: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_approve_effects: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_approve_protected_witnesses: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_approve_proposals: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub can_approve_tracks: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_issue_certs: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_land_lens: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_sync_remote: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_excise_actors: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_manage_scopes: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_rotate_deks: bool,
    /// Optional `<org>/<repo>` tenant scope list for multi-tenant `ket-server` certificates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_repos: Vec<String>,
}

impl CertScope {
    pub fn check_goal(&self, patch: &CausalPatch) -> Result<(), String> {
        if self.pinned_goal_id.is_some() && self.pinned_goal_id != patch.goal_id {
            return Err("Patch outside pinned Goal".into());
        }
        Ok(())
    }
}

pub fn partition_selected(
    base: &SemanticGraph,
    patches: &[&CausalPatch],
    ids: &BTreeSet<String>,
) -> ExcisionPartition {
    partition_patch_refs(Some(base), patches, |p| ids.contains(&p.id))
}

pub fn excision_goals(entries: &[LogEntry], actor: &str) -> BTreeSet<String> {
    entries
        .iter()
        .filter(|e| patch_actor(&e.patch) == actor)
        .filter_map(|e| e.patch.goal_id.clone())
        .collect()
}

pub fn partition_goal_entries(
    base: &SemanticGraph,
    entries: &[LogEntry],
    actor: &str,
    goal: Option<&str>,
    whole: bool,
) -> ExcisionPartition {
    let goals = if whole {
        excision_goals(entries, actor)
    } else {
        BTreeSet::new()
    };
    let patches: Vec<_> = entries.iter().map(|e| &e.patch).collect();
    partition_patch_refs(Some(base), &patches, |p| {
        goal.map_or_else(
            || patch_actor(p) == actor || p.goal_id.as_ref().is_some_and(|g| goals.contains(g)),
            |g| p.goal_id.as_deref() == Some(g),
        )
    })
}

/// Partition an ordered causal patch sequence strictly along causal `Depends` edges.
///
/// Used for mixed v1/v2 actor/goal excision; shared change-set membership and member slot
/// index order never propagate taint.
pub fn partition_goal_patches(
    base: &SemanticGraph,
    patches: &[CausalPatch],
    actor: &str,
    goal: Option<&str>,
    whole: bool,
) -> ExcisionPartition {
    let goals: BTreeSet<String> = if whole {
        patches
            .iter()
            .filter(|p| patch_actor(p) == actor)
            .filter_map(|p| p.goal_id.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    let refs: Vec<&CausalPatch> = patches.iter().collect();
    partition_patch_refs(Some(base), &refs, |p| {
        goal.map_or_else(
            || patch_actor(p) == actor || p.goal_id.as_ref().is_some_and(|g| goals.contains(g)),
            |g| p.goal_id.as_deref() == Some(g),
        )
    })
}

impl Default for CertScope {
    fn default() -> Self {
        Self {
            pinned_goal_id: None,
            allowed_modules: vec!["*".to_string()],
            allowed_read_modules: default_star_patterns(),
            allowed_secret_scopes: vec![],
            allowed_tracks: vec!["*".to_string()],
            allow_network_effects: false,
            allow_db_effects: false,
            require_approval: false,
            allow_protected_witness_edits: false,
            can_approve_effects: false,
            can_approve_protected_witnesses: false,
            can_approve_proposals: false,
            can_approve_tracks: vec![],
            can_issue_certs: false,
            can_land_lens: false,
            can_sync_remote: false,
            can_excise_actors: false,
            can_manage_scopes: false,
            can_rotate_deks: false,
            allowed_repos: vec![],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShortLivedCert {
    pub cert_id: String,
    pub actor_id: ActorId,
    pub issuer_id: String,
    pub not_before: u64,
    pub not_after: u64,
    pub subject_public_key_b64: String,
    #[serde(default)]
    pub allowed_nodes: Vec<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<CertScope>,
    /// Optional parent certificate ID when issued by a cert-authenticated delegated issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_cert_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_signature: Option<String>,
}

/// Enforce strict attenuation when an issuer mints a short-lived certificate:
/// the child certificate can never exceed its issuer's policy, parent certificate scope, or TTL.
pub fn verify_cert_attenuation(
    issuer_policy: &CapabilityPolicy,
    issuer_requires_approval: bool,
    issuer_cert: Option<&ShortLivedCert>,
    child_cert: &ShortLivedCert,
) -> Result<(), String> {
    if !issuer_policy.can_issue_certs {
        return Err(format!(
            "Issuer {} lacks certificate issuance capability (canIssueCerts)",
            child_cert.issuer_id
        ));
    }
    if !patterns_attenuate(&issuer_policy.allowed_nodes, &child_cert.allowed_nodes) {
        return Err("Child certificate allowedNodes exceeds issuer authority".to_string());
    }
    if let Some(child_scope) = &child_cert.scope {
        if !patterns_attenuate(
            &issuer_policy.allowed_read_modules,
            &child_scope.allowed_read_modules,
        ) {
            return Err(
                "Child certificate allowedReadModules exceeds issuer policy".to_string(),
            );
        }
        if !patterns_attenuate(
            &issuer_policy.allowed_secret_scopes,
            &child_scope.allowed_secret_scopes,
        ) {
            return Err(
                "Child certificate allowedSecretScopes exceeds issuer policy".to_string(),
            );
        }
        if child_scope.allow_network_effects && !issuer_policy.allow_new_network_effect {
            return Err("Child certificate cannot grant allowNetworkEffects beyond issuer policy".to_string());
        }
        if child_scope.allow_db_effects && !issuer_policy.allow_new_db_effect {
            return Err("Child certificate cannot grant allowDbEffects beyond issuer policy".to_string());
        }
        if child_scope.allow_protected_witness_edits && !issuer_policy.allow_protected_witness_edits {
            return Err("Child certificate cannot grant allowProtectedWitnessEdits beyond issuer policy".to_string());
        }
        if child_scope.can_approve_effects && !issuer_policy.can_approve_effects {
            return Err("Child certificate cannot grant canApproveEffects beyond issuer policy".to_string());
        }
        if child_scope.can_approve_protected_witnesses && !issuer_policy.can_approve_protected_witnesses {
            return Err("Child certificate cannot grant canApproveProtectedWitnesses beyond issuer policy".to_string());
        }
        if child_scope.can_approve_proposals && !issuer_policy.can_approve_proposals {
            return Err("Child certificate cannot grant canApproveProposals beyond issuer policy".to_string());
        }
        if !patterns_attenuate(
            &issuer_policy.can_approve_tracks,
            &child_scope.can_approve_tracks,
        ) {
            return Err("Child certificate canApproveTracks exceeds issuer policy".to_string());
        }
        if child_scope.can_issue_certs && !issuer_policy.can_issue_certs {
            return Err("Child certificate cannot grant canIssueCerts beyond issuer policy".to_string());
        }
        if child_scope.can_land_lens && !issuer_policy.can_land_lens {
            return Err("Child certificate cannot grant canLandLens beyond issuer policy".to_string());
        }
        if child_scope.can_sync_remote && !issuer_policy.can_sync_remote {
            return Err("Child certificate cannot grant canSyncRemote beyond issuer policy".to_string());
        }
        if child_scope.can_excise_actors && !issuer_policy.can_excise_actors {
            return Err("Child certificate cannot grant canExciseActors beyond issuer policy".to_string());
        }
        if child_scope.can_manage_scopes && !issuer_policy.can_manage_scopes {
            return Err("Child certificate cannot grant canManageScopes beyond issuer policy".to_string());
        }
        if child_scope.can_rotate_deks && !issuer_policy.can_rotate_deks {
            return Err("Child certificate cannot grant canRotateDeks beyond issuer policy".to_string());
        }
    }
    if issuer_requires_approval
        && !child_cert
            .scope
            .as_ref()
            .is_some_and(|child_scope| child_scope.require_approval)
    {
        return Err("Approval-gated issuer cannot mint an ungated child certificate".to_string());
    }

    if let Some(parent) = issuer_cert {
        if child_cert.not_before < parent.not_before || child_cert.not_after > parent.not_after {
            return Err("Child certificate validity window exceeds issuer certificate TTL".to_string());
        }
        if !patterns_attenuate(&parent.allowed_nodes, &child_cert.allowed_nodes) {
            return Err("Child certificate allowedNodes exceeds issuer certificate scope".to_string());
        }
        let Some(parent_scope) = &parent.scope else {
            return Err("Issuer certificate lacks explicit scope for sub-delegation".to_string());
        };
        if !parent_scope.can_issue_certs {
            return Err("Issuer certificate does not permit sub-delegation (canIssueCerts)".to_string());
        }
        let Some(child_scope) = &child_cert.scope else {
            return Err("Delegated child certificate must declare an explicit scope".to_string());
        };
        if parent_scope.pinned_goal_id.is_some()
            && parent_scope.pinned_goal_id != child_scope.pinned_goal_id
        {
            return Err("Cannot change pinned Goal".into());
        }
        if !patterns_attenuate(&parent_scope.allowed_modules, &child_scope.allowed_modules) {
            return Err("Child certificate allowedModules exceeds issuer certificate scope".to_string());
        }
        if !patterns_attenuate(
            &parent_scope.allowed_read_modules,
            &child_scope.allowed_read_modules,
        ) {
            return Err(
                "Child certificate allowedReadModules exceeds issuer certificate scope".to_string(),
            );
        }
        if !patterns_attenuate(
            &parent_scope.allowed_secret_scopes,
            &child_scope.allowed_secret_scopes,
        ) {
            return Err(
                "Child certificate allowedSecretScopes exceeds issuer certificate scope".to_string(),
            );
        }
        if !patterns_attenuate(&parent_scope.allowed_tracks, &child_scope.allowed_tracks) {
            return Err(
                "Child certificate allowedTracks exceeds issuer certificate scope".to_string(),
            );
        }
        if child_scope.allow_network_effects && !parent_scope.allow_network_effects {
            return Err("Child certificate cannot grant allowNetworkEffects beyond issuer cert".to_string());
        }
        if child_scope.allow_db_effects && !parent_scope.allow_db_effects {
            return Err("Child certificate cannot grant allowDbEffects beyond issuer cert".to_string());
        }
        if child_scope.allow_protected_witness_edits && !parent_scope.allow_protected_witness_edits {
            return Err("Child certificate cannot grant allowProtectedWitnessEdits beyond issuer cert".to_string());
        }
        if child_scope.can_approve_effects && !parent_scope.can_approve_effects {
            return Err("Child certificate cannot grant canApproveEffects beyond issuer cert".to_string());
        }
        if child_scope.can_approve_protected_witnesses && !parent_scope.can_approve_protected_witnesses {
            return Err("Child certificate cannot grant canApproveProtectedWitnesses beyond issuer cert".to_string());
        }
        if child_scope.can_approve_proposals && !parent_scope.can_approve_proposals {
            return Err("Child certificate cannot grant canApproveProposals beyond issuer cert".to_string());
        }
        if !patterns_attenuate(
            &parent_scope.can_approve_tracks,
            &child_scope.can_approve_tracks,
        ) {
            return Err("Child certificate canApproveTracks exceeds issuer cert".to_string());
        }
        if child_scope.can_issue_certs && !parent_scope.can_issue_certs {
            return Err("Child certificate cannot grant canIssueCerts beyond issuer cert".to_string());
        }
        if child_scope.can_land_lens && !parent_scope.can_land_lens {
            return Err("Child certificate cannot grant canLandLens beyond issuer cert".to_string());
        }
        if child_scope.can_sync_remote && !parent_scope.can_sync_remote {
            return Err("Child certificate cannot grant canSyncRemote beyond issuer cert".to_string());
        }
        if child_scope.can_excise_actors && !parent_scope.can_excise_actors {
            return Err("Child certificate cannot grant canExciseActors beyond issuer cert".to_string());
        }
        if child_scope.can_manage_scopes && !parent_scope.can_manage_scopes {
            return Err("Child certificate cannot grant canManageScopes beyond issuer cert".to_string());
        }
        if child_scope.can_rotate_deks && !parent_scope.can_rotate_deks {
            return Err("Child certificate cannot grant canRotateDeks beyond issuer cert".to_string());
        }
        if parent_scope.require_approval && !child_scope.require_approval {
            return Err("Approval-gated issuer cert cannot mint an ungated child cert".to_string());
        }
        if !parent_scope.allowed_repos.is_empty()
            && (child_scope.allowed_repos.is_empty()
                || !patterns_attenuate(&parent_scope.allowed_repos, &child_scope.allowed_repos))
        {
            return Err("Child certificate allowedRepos exceeds issuer cert tenant scope".to_string());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertDecision {
    Valid,
    DeniedUntrustedIssuer {
        #[serde(rename = "issuerId")]
        issuer_id: String,
    },
    DeniedInvalidSignature,
    DeniedRevoked {
        #[serde(rename = "certId")]
        cert_id: String,
    },
    DeniedNotYetValid {
        now: u64,
        #[serde(rename = "notBefore")]
        not_before: u64,
    },
    DeniedExpired {
        now: u64,
        #[serde(rename = "notAfter")]
        not_after: u64,
    },
    DeniedStaleCrl {
        #[serde(rename = "issuerId")]
        issuer_id: String,
        now: u64,
        #[serde(rename = "nextUpdate")]
        next_update: u64,
    },
}

impl CertDecision {
    pub fn as_oracle_str(&self) -> String {
        match self {
            Self::Valid => "valid".to_string(),
            Self::DeniedUntrustedIssuer { issuer_id } => {
                format!("denied_untrusted_issuer:{issuer_id}")
            }
            Self::DeniedInvalidSignature => "denied_invalid_signature".to_string(),
            Self::DeniedRevoked { cert_id } => format!("denied_revoked:{cert_id}"),
            Self::DeniedNotYetValid { .. } => "denied_not_yet_valid".to_string(),
            Self::DeniedExpired { .. } => "denied_expired".to_string(),
            Self::DeniedStaleCrl { issuer_id, .. } => format!("denied_stale_crl:{issuer_id}"),
        }
    }
}

/// Canonical proof-of-possession signing payload binding an HTTP request to a [`ShortLivedCert`].
pub fn canonical_cert_pop_payload(
    method: &str,
    path_and_query: &str,
    body_sha384: &str,
    cert_id: &str,
    timestamp: u64,
    nonce: &str,
) -> Result<Vec<u8>, String> {
    let obj = serde_json::json!({
        "method": method.to_ascii_uppercase(),
        "path": path_and_query,
        "bodySha384": body_sha384,
        "certId": cert_id,
        "timestamp": timestamp,
        "nonce": nonce,
    });
    canonical_domain_payload(b"ket-http-pop-v1:", &obj)
}

/// Produce an ML-DSA-87 proof-of-possession signature for an HTTP request authenticated with `cert`.
pub fn sign_cert_pop_request(
    subject_key: &ActorKeyPair,
    cert: &ShortLivedCert,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp: u64,
    nonce: &str,
) -> Result<String, String> {
    if subject_key.public_key_b64 != cert.subject_public_key_b64 {
        return Err(
            "Signing key public key does not match X-Ket-Cert subjectPublicKeyB64".into(),
        );
    }
    let body_sha384 = hex::encode(Sha384::digest(body));
    let payload = canonical_cert_pop_payload(
        method,
        path_and_query,
        &body_sha384,
        &cert.cert_id,
        timestamp,
        nonce,
    )?;
    subject_key.sign_bytes(&payload)
}

/// Verify an ML-DSA-87 proof-of-possession signature over an HTTP request against `cert`'s subject public key.
pub fn verify_cert_pop_request(
    cert: &ShortLivedCert,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    timestamp: u64,
    nonce: &str,
    signature_b64: &str,
) -> bool {
    let subject_pub = ActorKeyPair {
        actor_id: cert.actor_id.clone(),
        algorithm: "ML-DSA-87".to_string(),
        public_key_b64: cert.subject_public_key_b64.clone(),
        private_key_b64: None,
    };
    if subject_pub.validate_public().is_err() {
        return false;
    }
    let body_sha384 = hex::encode(Sha384::digest(body));
    let Ok(payload) = canonical_cert_pop_payload(
        method,
        path_and_query,
        &body_sha384,
        &cert.cert_id,
        timestamp,
        nonce,
    ) else {
        return false;
    };
    subject_pub.verify_bytes(&payload, signature_b64)
}

pub fn canonical_cert_payload(cert: &ShortLivedCert) -> Result<Vec<u8>, String> {
    let mut unsigned = cert.clone();
    unsigned.issuer_signature = None;
    canonical_domain_payload(b"ket-cert-v1:", &unsigned)
}

pub fn issue_signed_cert(
    ca_keys: &ActorKeyPair,
    cert_id: impl Into<String>,
    actor_id: impl Into<String>,
    subject_public_key_b64: impl Into<String>,
    not_before: u64,
    not_after: u64,
    allowed_nodes: Vec<NodeId>,
) -> Result<ShortLivedCert, String> {
    let cert = ShortLivedCert {
        cert_id: cert_id.into(),
        actor_id: actor_id.into(),
        issuer_id: ca_keys.actor_id.clone(),
        not_before,
        not_after,
        subject_public_key_b64: subject_public_key_b64.into(),
        allowed_nodes,
        scope: None,
        issuer_cert_id: None,
        issuer_signature: None,
    };
    sign_cert(ca_keys, cert)
}

pub fn sign_cert(ca_keys: &ActorKeyPair, mut cert: ShortLivedCert) -> Result<ShortLivedCert, String> {
    if cert.issuer_id != ca_keys.actor_id {
        return Err("Certificate issuer mismatch".into());
    }
    let payload = canonical_cert_payload(&cert)?;
    let sig = ca_keys.sign_bytes(&payload)?;
    if !ca_keys.verify_bytes(&payload, &sig) {
        return Err("Certificate issuer private key does not match public key".into());
    }
    cert.issuer_signature = Some(sig);
    Ok(cert)
}

pub fn verify_cert_gate(
    trusted_issuers: &[String],
    revoked_cert_ids: &[String],
    now: u64,
    cert: &ShortLivedCert,
) -> CertDecision {
    if !trusted_issuers.iter().any(|i| i == &cert.issuer_id) {
        return CertDecision::DeniedUntrustedIssuer {
            issuer_id: cert.issuer_id.clone(),
        };
    }
    if revoked_cert_ids.iter().any(|r| r == &cert.cert_id) {
        return CertDecision::DeniedRevoked {
            cert_id: cert.cert_id.clone(),
        };
    }
    if now < cert.not_before {
        return CertDecision::DeniedNotYetValid {
            now,
            not_before: cert.not_before,
        };
    }
    if now > cert.not_after {
        return CertDecision::DeniedExpired {
            now,
            not_after: cert.not_after,
        };
    }
    CertDecision::Valid
}

/// Full offline cryptographic certificate verification: checks CA ML-DSA-87 signature + TTL + CRL!
pub fn verify_signed_cert_offline(
    trusted_cas: &BTreeMap<String, ActorKeyPair>,
    revoked_cert_ids: &[String],
    now: u64,
    cert: &ShortLivedCert,
) -> CertDecision {
    let trusted_ids: Vec<String> = trusted_cas.keys().cloned().collect();
    let gate = verify_cert_gate(&trusted_ids, revoked_cert_ids, now, cert);
    if gate != CertDecision::Valid {
        return gate;
    }
    let Some(ca) = trusted_cas.get(&cert.issuer_id) else {
        return CertDecision::DeniedUntrustedIssuer {
            issuer_id: cert.issuer_id.clone(),
        };
    };
    let Some(sig) = cert.issuer_signature.as_deref() else {
        return CertDecision::DeniedInvalidSignature;
    };
    let Ok(payload) = canonical_cert_payload(cert) else {
        return CertDecision::DeniedInvalidSignature;
    };
    if !ca.verify_bytes(&payload, sig) {
        return CertDecision::DeniedInvalidSignature;
    }
    CertDecision::Valid
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub index: usize,
    pub prev_hash: String,
    pub entry_hash: String,
    pub patch: CausalPatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogTipAttestation {
    pub entry_count: usize,
    pub tip_hash: String,
    pub signer_id: ActorId,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogIntegrityReport {
    pub ok: bool,
    pub checked_entries: usize,
    pub tip_hash: String,
    pub errors: Vec<String>,
}

/// Lazy loader for entries sealed in a content-verified compact log archive (e.g. `.ket/log.klog`).
pub type SealedLogLoader = Arc<dyn Fn() -> Result<Vec<LogEntry>, String> + Send + Sync>;

#[derive(Clone)]
struct SealedLogPrefix {
    entry_count: usize,
    tip_hash: String,
    loader: SealedLogLoader,
}

impl std::fmt::Debug for SealedLogPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedLogPrefix")
            .field("entry_count", &self.entry_count)
            .field("tip_hash", &self.tip_hash)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct VerifiedLogPrefix {
    path: PathBuf,
    byte_len: usize,
    raw_sha512: String,
    start_index: usize,
    entry_count: usize,
    tip_hash: String,
}

impl Clone for VerifiedLogPrefix {
    fn clone(&self) -> Self {
        Self {
            path: self.path.clone(),
            byte_len: self.byte_len,
            raw_sha512: self.raw_sha512.clone(),
            start_index: self.start_index,
            entry_count: self.entry_count,
            tip_hash: self.tip_hash.clone(),
        }
    }
}

impl VerifiedLogPrefix {
    fn read_verified_bytes(&self) -> Result<Vec<u8>, String> {
        let file = File::open(&self.path)
            .map_err(|e| format!("Read verified log prefix {}: {e}", self.path.display()))?;
        let mut buf = Vec::with_capacity(self.byte_len);
        file.take(self.byte_len as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("Read verified log prefix {}: {e}", self.path.display()))?;
        if buf.len() != self.byte_len {
            return Err(format!(
                "Verified log prefix truncated at {} (expected {} bytes, got {})",
                self.path.display(),
                self.byte_len,
                buf.len()
            ));
        }
        if hex::encode(Sha512::digest(&buf)) != self.raw_sha512 {
            return Err(format!(
                "Verified log prefix SHA-512 mismatch at {}",
                self.path.display()
            ));
        }
        Ok(buf)
    }

    fn load_entries(&self) -> Result<Vec<LogEntry>, String> {
        let buf = self.read_verified_bytes()?;
        let (entries, valid, _) =
            parse_json_lines_slice::<LogEntry>(&self.path, &buf, self.start_index)?;
        if valid != buf.len() || entries.len() != self.entry_count {
            return Err(format!(
                "Verified log prefix entry count mismatch at {} (expected {}, got {})",
                self.path.display(),
                self.entry_count,
                entries.len()
            ));
        }
        let actual_tip = entries
            .last()
            .map_or_else(PatchLogStore::genesis_hash, |e| e.entry_hash.clone());
        if actual_tip != self.tip_hash {
            return Err(format!(
                "Verified log prefix tip hash mismatch at {}",
                self.path.display()
            ));
        }
        Ok(entries)
    }
}

/// Ordered audit log entries with optional sealed-archive and verified-prefix lazy materialization.
///
/// Supports `O(1)` length queries and suffix access without parsing historical
/// prefix entries until a full-slice consumer inspects earlier records.
#[derive(Debug, Default)]
pub struct LogEntries {
    sealed: Option<SealedLogPrefix>,
    prefix: Option<VerifiedLogPrefix>,
    loaded: Vec<LogEntry>,
    materialized: OnceLock<Vec<LogEntry>>,
}

impl Clone for LogEntries {
    fn clone(&self) -> Self {
        let materialized = OnceLock::new();
        if let Some(entries) = self.materialized.get() {
            let _ = materialized.set(entries.clone());
        }
        Self {
            sealed: self.sealed.clone(),
            prefix: self.prefix.clone(),
            loaded: self.loaded.clone(),
            materialized,
        }
    }
}

impl LogEntries {
    pub fn len(&self) -> usize {
        self.sealed_len() + self.jsonl_prefix_len() + self.loaded.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn sealed_len(&self) -> usize {
        self.sealed.as_ref().map_or(0, |s| s.entry_count)
    }

    pub fn jsonl_prefix_len(&self) -> usize {
        self.prefix.as_ref().map_or(0, |p| p.entry_count)
    }

    pub fn prefix_len(&self) -> usize {
        self.sealed_len() + self.jsonl_prefix_len()
    }

    pub fn suffix(&self) -> &[LogEntry] {
        &self.loaded
    }

    pub fn push(&mut self, entry: LogEntry) {
        if let Some(mut all) = self.materialized.take() {
            all.push(entry.clone());
            let _ = self.materialized.set(all);
        }
        self.loaded.push(entry);
    }

    pub fn try_as_slice(&self) -> Result<&[LogEntry], String> {
        if self.sealed.is_none() && self.prefix.is_none() {
            return Ok(&self.loaded);
        }
        if let Some(all) = self.materialized.get() {
            return Ok(all.as_slice());
        }
        let mut all = Vec::with_capacity(self.len());
        if let Some(sealed) = &self.sealed {
            let sealed_entries = (sealed.loader)()?;
            if sealed_entries.len() != sealed.entry_count {
                return Err(format!(
                    "Sealed audit log entry count mismatch (expected {}, got {})",
                    sealed.entry_count,
                    sealed_entries.len()
                ));
            }
            all.extend(sealed_entries);
        }
        if let Some(prefix) = &self.prefix {
            all.extend(prefix.load_entries()?);
        }
        all.extend(self.loaded.iter().cloned());
        Ok(self.materialized.get_or_init(|| all).as_slice())
    }
}

impl From<Vec<LogEntry>> for LogEntries {
    fn from(loaded: Vec<LogEntry>) -> Self {
        Self {
            sealed: None,
            prefix: None,
            loaded,
            materialized: OnceLock::new(),
        }
    }
}

impl Deref for LogEntries {
    type Target = [LogEntry];

    fn deref(&self) -> &Self::Target {
        self.try_as_slice()
            .expect("verified audit log prefix must remain intact on disk")
    }
}

impl<'a> IntoIterator for &'a LogEntries {
    type Item = &'a LogEntry;
    type IntoIter = std::slice::Iter<'a, LogEntry>;

    fn into_iter(self) -> Self::IntoIter {
        self.deref().iter()
    }
}

#[derive(Debug)]
pub struct PatchLogStore {
    pub path: PathBuf,
    pub entries: LogEntries,
}

impl PatchLogStore {
    pub fn from_entries(path: PathBuf, entries: Vec<LogEntry>) -> Self {
        Self {
            path,
            entries: LogEntries::from(entries),
        }
    }

    pub fn genesis_hash() -> String {
        "0".repeat(128)
    }

    pub fn compute_entry_hash(prev_hash: &str, patch: &CausalPatch) -> Result<String, String> {
        ket_core::validate_metadata(&patch.metadata)?;
        let patch_bytes = serde_json::to_vec(patch)
            .map_err(|e| format!("Canonical log entry serialization failed: {e}"))?;
        let mut h = Sha512::new();
        h.update(b"ket-log-entry-v1:");
        h.update(prev_hash.as_bytes());
        h.update(b"|");
        h.update(&patch_bytes);
        Ok(hex::encode(h.finalize()))
    }

    fn compute_legacy_entry_hash_target_env(
        prev_hash: &str,
        patch: &CausalPatch,
    ) -> Result<String, String> {
        let legacy = LegacyCausalPatchRef::from_patch(patch, false);
        let patch_bytes = serde_json::to_vec(&legacy)
            .map_err(|e| format!("Canonical log entry serialization failed: {e}"))?;
        let mut h = Sha512::new();
        h.update(b"ket-log-entry-v1:");
        h.update(prev_hash.as_bytes());
        h.update(b"|");
        h.update(&patch_bytes);
        Ok(hex::encode(h.finalize()))
    }

    pub fn from_sealed_and_tail(
        path: PathBuf,
        sealed_entry_count: usize,
        sealed_tip_hash: String,
        sealed_loader: SealedLogLoader,
        tail_entries: Vec<LogEntry>,
    ) -> Self {
        let sealed = (sealed_entry_count > 0).then_some(SealedLogPrefix {
            entry_count: sealed_entry_count,
            tip_hash: sealed_tip_hash,
            loader: sealed_loader,
        });
        Self {
            path,
            entries: LogEntries {
                sealed,
                prefix: None,
                loaded: tail_entries,
                materialized: OnceLock::new(),
            },
        }
    }

    pub fn sealed_len(&self) -> usize {
        self.entries.sealed_len()
    }

    pub fn verify_entry_hash_matches(
        prev_hash: &str,
        patch: &CausalPatch,
        expected_entry_hash: &str,
    ) -> Result<bool, String> {
        if Self::compute_entry_hash(prev_hash, patch)? == expected_entry_hash {
            return Ok(true);
        }
        if patch.metadata.is_empty()
            && patch.authorization.is_some()
            && Self::compute_legacy_entry_hash_target_env(prev_hash, patch)? == expected_entry_hash
        {
            return Ok(true);
        }
        Ok(false)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let lock = WorkspaceLock::acquire(persistence::parent_dir(&path))?;
        Self::open_locked(path, &lock)
    }

    pub fn open_locked(path: PathBuf, _lock: &WorkspaceLock) -> Result<Self, String> {
        let entries = read_json_lines(&path)?;
        Ok(Self::from_entries(path, entries))
    }

    /// Open `log.jsonl` using a cryptographically verified historical byte prefix.
    ///
    /// Streams the prefix in fixed chunks to verify its exact `SHA-512` digest, parses
    /// and hash-chain-verifies (and ML-DSA-87 signature-verifies when `registry` is supplied)
    /// only the uncheckpointed suffix, and returns `Ok(None)` on any prefix mismatch or
    /// truncation so the caller can fall back to full parsing.
    /// Returns `Err` immediately on suffix corruption, invalid signatures, or future schema versions.
    #[allow(clippy::too_many_arguments)]
    pub fn open_with_verified_prefix_locked(
        path: PathBuf,
        prefix_byte_len: usize,
        expected_prefix_sha512: &str,
        prefix_entry_count: usize,
        prefix_tip_hash: &str,
        registry: Option<&KeyRegistry>,
        lock: &WorkspaceLock,
    ) -> Result<Option<(Self, [u8; 64], usize)>, String> {
        Ok(Self::open_with_verified_prefix_state_locked(
            path,
            prefix_byte_len,
            expected_prefix_sha512,
            prefix_entry_count,
            prefix_tip_hash,
            registry,
            lock,
        )?
        .map(|(store, _hasher, digest, total_bytes)| (store, digest, total_bytes)))
    }

    /// Variant of [`Self::open_with_verified_prefix_locked`] that also returns the running
    /// `Sha512` state covering the full verified file bytes so callers can append suffixes
    /// in `O(1)` without re-hashing the prefix.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn open_with_verified_prefix_state_locked(
        path: PathBuf,
        prefix_byte_len: usize,
        expected_prefix_sha512: &str,
        prefix_entry_count: usize,
        prefix_tip_hash: &str,
        registry: Option<&KeyRegistry>,
        lock: &WorkspaceLock,
    ) -> Result<Option<(Self, Sha512, [u8; 64], usize)>, String> {
        Ok(Self::open_with_verified_prefix_and_capture_locked(
            path,
            None,
            prefix_byte_len,
            expected_prefix_sha512,
            prefix_entry_count,
            prefix_tip_hash,
            None,
            registry,
            lock,
        )?
        .map(|(store, hasher, digest, total_bytes, _)| (store, hasher, digest, total_bytes)))
    }

    /// Open `log.jsonl` (optionally chained after a verified sealed archive prefix) using a
    /// verified historical byte prefix while selectively capturing requested entry indices
    /// during the single sequential `SHA-512` streaming pass.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub fn open_with_verified_prefix_and_capture_locked(
        path: PathBuf,
        sealed_prefix: Option<(usize, String, SealedLogLoader)>,
        prefix_byte_len: usize,
        expected_prefix_sha512: &str,
        total_prefix_entry_count: usize,
        prefix_tip_hash: &str,
        capture_indices: Option<&BTreeSet<usize>>,
        registry: Option<&KeyRegistry>,
        _lock: &WorkspaceLock,
    ) -> Result<Option<(Self, Sha512, [u8; 64], usize, BTreeMap<usize, LogEntry>)>, String> {
        let sealed_count = sealed_prefix.as_ref().map_or(0, |(c, _, _)| *c);
        if total_prefix_entry_count == 0 || total_prefix_entry_count < sealed_count {
            return Ok(None);
        }
        let jsonl_prefix_entries = total_prefix_entry_count - sealed_count;
        if jsonl_prefix_entries > 0 && prefix_byte_len == 0 {
            return Ok(None);
        }
        if jsonl_prefix_entries == 0 && prefix_byte_len != 0 {
            return Ok(None);
        }

        let mut captured = BTreeMap::new();
        let mut hasher = Sha512::new();
        let mut suffix_bytes = Vec::new();
        let mut file_opt = match File::open(&path) {
            Ok(file) => Some(file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("Read {}: {e}", path.display())),
        };

        if prefix_byte_len > 0 {
            let Some(ref mut file) = file_opt else {
                return Ok(None);
            };
            let file_len = file
                .metadata()
                .map_err(|e| format!("Stat {}: {e}", path.display()))?
                .len();
            if file_len < prefix_byte_len as u64 {
                return Ok(None);
            }
            let mut remaining = prefix_byte_len;
            let mut buf = vec![0u8; 64 * 1024];
            let mut last_byte = 0u8;
            let mut current_line_idx = sealed_count;
            let mut current_line_buf: Vec<u8> = Vec::new();
            let mut capturing_current = capture_indices
                .is_some_and(|wanted| wanted.contains(&current_line_idx));
            while remaining > 0 {
                let to_read = remaining.min(buf.len());
                let n = file
                    .read(&mut buf[..to_read])
                    .map_err(|e| format!("Read {}: {e}", path.display()))?;
                if n == 0 {
                    return Ok(None);
                }
                let slice = &buf[..n];
                hasher.update(slice);
                if let Some(wanted) = capture_indices {
                    if !wanted.is_empty() {
                        let mut pos = 0usize;
                        while pos < slice.len() {
                            if let Some(nl_rel) = slice[pos..].iter().position(|&b| b == b'\n') {
                                let nl = pos + nl_rel;
                                if capturing_current {
                                    current_line_buf.extend_from_slice(&slice[pos..=nl]);
                                    if !current_line_buf.iter().all(u8::is_ascii_whitespace) {
                                        let entry: LogEntry =
                                            crate::schema::decode(&current_line_buf).map_err(
                                                |e| {
                                                    format!(
                                                        "Corrupt {} line {}: {e}",
                                                        path.display(),
                                                        current_line_idx + 1
                                                    )
                                                },
                                            )?;
                                        captured.insert(current_line_idx, entry);
                                    }
                                    current_line_buf.clear();
                                }
                                current_line_idx += 1;
                                capturing_current = wanted.contains(&current_line_idx);
                                pos = nl + 1;
                            } else {
                                if capturing_current {
                                    current_line_buf.extend_from_slice(&slice[pos..]);
                                }
                                break;
                            }
                        }
                    }
                }
                last_byte = buf[n - 1];
                remaining -= n;
            }
            if last_byte != b'\n' {
                return Ok(None);
            }
            let actual_prefix_sha512 = hex::encode(hasher.clone().finalize());
            if actual_prefix_sha512 != expected_prefix_sha512 {
                return Ok(None);
            }
            suffix_bytes = Vec::with_capacity((file_len as usize).saturating_sub(prefix_byte_len));
            file.read_to_end(&mut suffix_bytes)
                .map_err(|e| format!("Read {}: {e}", path.display()))?;
        } else {
            let empty_sha512 = hex::encode(Sha512::digest([]));
            if !expected_prefix_sha512.is_empty() && expected_prefix_sha512 != empty_sha512 {
                return Ok(None);
            }
            if let Some(ref mut file) = file_opt {
                file.read_to_end(&mut suffix_bytes)
                    .map_err(|e| format!("Read {}: {e}", path.display()))?;
            }
        }
        drop(file_opt);

        let actual_prefix_sha512 = hex::encode(hasher.clone().finalize());
        let (suffix_entries, valid, needs_newline) = parse_json_lines_slice::<LogEntry>(
            &path,
            &suffix_bytes,
            total_prefix_entry_count,
        )?;
        if prefix_byte_len == 0
            && sealed_count > 0
            && suffix_entries.len() >= sealed_count
            && suffix_entries.first().is_some_and(|e| e.index == 0)
            && suffix_entries[sealed_count - 1].entry_hash == prefix_tip_hash
        {
            return Ok(None);
        }
        if valid < suffix_bytes.len() || needs_newline {
            let mut repaired = if prefix_byte_len > 0 {
                let prefix = VerifiedLogPrefix {
                    path: path.clone(),
                    byte_len: prefix_byte_len,
                    raw_sha512: actual_prefix_sha512.clone(),
                    start_index: sealed_count,
                    entry_count: jsonl_prefix_entries,
                    tip_hash: prefix_tip_hash.to_string(),
                };
                prefix.read_verified_bytes()?
            } else {
                Vec::new()
            };
            repaired.extend_from_slice(&suffix_bytes[..valid]);
            if needs_newline {
                repaired.push(b'\n');
            }
            write_atomic(&path, &repaired)?;
            suffix_bytes.truncate(valid);
            if needs_newline {
                suffix_bytes.push(b'\n');
            }
        }

        let mut expected_prev = prefix_tip_hash.to_string();
        let mut errors = Vec::new();
        for (offset, entry) in suffix_entries.iter().enumerate() {
            let expected_index = total_prefix_entry_count + offset;
            if entry.index != expected_index {
                errors.push(format!(
                    "Entry {expected_index} has mismatched index {}",
                    entry.index
                ));
            }
            if entry.prev_hash != expected_prev {
                errors.push(format!("Entry {expected_index} prev_hash chain broken"));
            }
            match Self::verify_entry_hash_matches(&entry.prev_hash, &entry.patch, &entry.entry_hash) {
                Ok(true) => {}
                Ok(false) => {
                    errors.push(format!("Entry {expected_index} SHA-512 entry_hash tampered"));
                }
                Err(err) => {
                    errors.push(format!(
                        "Entry {expected_index} canonical serialization failed: {err}"
                    ));
                }
            }
            Self::verify_entry_invariants(expected_index, entry, registry, &mut errors);
            expected_prev.clone_from(&entry.entry_hash);
        }
        if !errors.is_empty() {
            return Err(format!(
                "Audit verification failed (corrupt log.jsonl): {}",
                errors.join(", ")
            ));
        }

        hasher.update(&suffix_bytes);
        let full_digest: [u8; 64] = hasher.clone().finalize().into();
        let total_bytes = prefix_byte_len + suffix_bytes.len();

        let sealed = sealed_prefix.and_then(|(count, tip, loader)| {
            (count > 0).then_some(SealedLogPrefix {
                entry_count: count,
                tip_hash: tip,
                loader,
            })
        });
        let jsonl_prefix = (jsonl_prefix_entries > 0).then(|| VerifiedLogPrefix {
            path: path.clone(),
            byte_len: prefix_byte_len,
            raw_sha512: actual_prefix_sha512,
            start_index: sealed_count,
            entry_count: jsonl_prefix_entries,
            tip_hash: prefix_tip_hash.to_string(),
        });

        let store = Self {
            path,
            entries: LogEntries {
                sealed,
                prefix: jsonl_prefix,
                loaded: suffix_entries,
                materialized: OnceLock::new(),
            },
        };
        Ok(Some((store, hasher, full_digest, total_bytes, captured)))
    }

    pub fn tip_hash(&self) -> String {
        if let Some(last) = self.entries.loaded.last() {
            return last.entry_hash.clone();
        }
        if let Some(prefix) = &self.entries.prefix {
            return prefix.tip_hash.clone();
        }
        if let Some(sealed) = &self.entries.sealed {
            return sealed.tip_hash.clone();
        }
        Self::genesis_hash()
    }

    /// Return the `entry_hash` at `count` entries (`genesis_hash` for `0`) without
    /// materializing a verified prefix when `count` aligns with sealed/prefix boundaries or suffix.
    pub fn entry_hash_at(&self, count: usize) -> Result<Option<String>, String> {
        if count == 0 {
            return Ok(Some(Self::genesis_hash()));
        }
        if count > self.entries.len() {
            return Ok(None);
        }
        let sealed_len = self.entries.sealed_len();
        let prefix_len = self.entries.prefix_len();
        if count == sealed_len {
            if let Some(sealed) = &self.entries.sealed {
                return Ok(Some(sealed.tip_hash.clone()));
            }
        }
        if count == prefix_len {
            if let Some(prefix) = &self.entries.prefix {
                return Ok(Some(prefix.tip_hash.clone()));
            }
        }
        if count > prefix_len {
            return Ok(self
                .entries
                .loaded
                .get(count - prefix_len - 1)
                .map(|e| e.entry_hash.clone()));
        }
        Ok(self
            .entries
            .try_as_slice()?
            .get(count - 1)
            .map(|e| e.entry_hash.clone()))
    }

    /// Return entries starting at `start` without materializing a verified prefix when
    /// `start >= prefix_len`.
    pub fn entries_from(&self, start: usize) -> Result<&[LogEntry], String> {
        let prefix_len = self.entries.prefix_len();
        if start >= prefix_len {
            let rel = start - prefix_len;
            return Ok(self.entries.loaded.get(rel..).unwrap_or(&[]));
        }
        let all = self.entries.try_as_slice()?;
        Ok(all.get(start..).unwrap_or(&[]))
    }

    /// Encode only the unsealed JSONL tail (`log.jsonl`), excluding entries already sealed in
    /// `.ket/log.klog`.
    pub fn encode_tail(&self) -> Result<String, String> {
        let mut lines = if let Some(prefix) = &self.entries.prefix {
            let raw = prefix.read_verified_bytes()?;
            String::from_utf8(raw).map_err(|e| format!("Invalid UTF-8 in log prefix: {e}"))?
        } else {
            String::new()
        };
        for entry in &self.entries.loaded {
            lines.push_str(&schema::encode(entry)?);
            lines.push('\n');
        }
        Ok(lines)
    }

    pub fn append(&mut self, patch: CausalPatch) -> Result<LogEntry, String> {
        let lock = WorkspaceLock::acquire(persistence::parent_dir(&self.path))?;
        let mut current = Self::open_locked(self.path.clone(), &lock)?;
        let report = current.verify_integrity(None);
        if !report.ok {
            return Err(report.errors.join(", "));
        }
        let entry = current.stage(patch)?;
        write_atomic(&self.path, current.encode()?.as_bytes())?;
        *self = current;
        Ok(entry)
    }

    /// Build a batch in memory for atomic publication with workspace metadata.
    pub fn stage(&mut self, patch: CausalPatch) -> Result<LogEntry, String> {
        let prev_hash = self.tip_hash();
        let entry_hash = Self::compute_entry_hash(&prev_hash, &patch)?;
        let entry = LogEntry {
            index: self.entries.len(),
            prev_hash,
            entry_hash,
            patch,
        };
        self.entries.push(entry.clone());
        Ok(entry)
    }

    pub fn encode(&self) -> Result<String, String> {
        if self.entries.sealed.is_none() {
            return self.encode_tail();
        }
        let mut lines = String::new();
        for entry in self.entries.try_as_slice()? {
            lines.push_str(&schema::encode(entry)?);
            lines.push('\n');
        }
        Ok(lines)
    }

    pub fn sign_tip(&self, signer: &ActorKeyPair) -> Result<LogTipAttestation, String> {
        let tip_hash = self.tip_hash();
        let entry_count = self.entries.len();
        let payload = format!("ket-log-tip-v1:{entry_count}:{tip_hash}");
        let signature = signer.sign_bytes(payload.as_bytes())?;
        Ok(LogTipAttestation {
            entry_count,
            tip_hash,
            signer_id: signer.actor_id.clone(),
            signature,
        })
    }

    pub fn verify_tip(&self, signer_pub: &ActorKeyPair, att: &LogTipAttestation) -> bool {
        if att.entry_count != self.entries.len() || att.tip_hash != self.tip_hash() {
            return false;
        }
        let payload = format!("ket-log-tip-v1:{}:{}", att.entry_count, att.tip_hash);
        signer_pub.verify_bytes(payload.as_bytes(), &att.signature)
    }

    fn verify_entry_invariants(
        i: usize,
        entry: &LogEntry,
        registry: Option<&KeyRegistry>,
        errors: &mut Vec<String>,
    ) {
        if entry
            .patch
            .principal
            .as_ref()
            .is_some_and(|p| p.actor_id != entry.patch.author)
        {
            errors.push(format!(
                "Entry {i} principal.actor_id disagrees with patch.author"
            ));
        }
        if entry.patch.co_signed && entry.patch.authorization.is_none() {
            errors.push(format!(
                "Entry {i} sets co_signed without a LandingAuthorization envelope"
            ));
        }
        let Some(reg) = registry else {
            return;
        };
        let actor = entry.patch.author.as_str();
        if entry.patch.signature.is_none() {
            errors.push(format!(
                "Entry {i} missing required ML-DSA-87 signature for {actor}"
            ));
        } else if let Some(kp) = reg.get(actor) {
            if verify_patch_signature(&entry.patch, kp) {
                let needs_cosign = entry.patch.co_signed
                    || entry.patch.authorization.as_ref().is_some_and(|auth| {
                        auth.cosigner_id.is_some() || auth.cosignature.is_some()
                    });
                if needs_cosign {
                    let valid_cosign = entry.patch.authorization.as_ref().is_some_and(|auth| {
                        auth.cosigner_id
                            .as_deref()
                            .filter(|id| *id != actor)
                            .and_then(|id| reg.get(id))
                            .is_some_and(|cosigner| verify_landing_approval(auth, cosigner))
                    });
                    if !valid_cosign {
                        errors.push(format!(
                            "Entry {i} landing authorization co-signature invalid"
                        ));
                    }
                }
            } else {
                errors.push(format!(
                    "Entry {i} ML-DSA-87 signature invalid for {actor}"
                ));
            }
        } else {
            errors.push(format!(
                "Entry {i} signed by unregistered actor {actor}"
            ));
        }
    }

    pub fn verify_integrity(&self, registry: Option<&KeyRegistry>) -> LogIntegrityReport {
        let entries = match self.entries.try_as_slice() {
            Ok(entries) => entries,
            Err(err) => {
                return LogIntegrityReport {
                    ok: false,
                    checked_entries: 0,
                    tip_hash: self.tip_hash(),
                    errors: vec![err],
                };
            }
        };
        Self::verify_suffix_integrity(0, &Self::genesis_hash(), entries, registry)
    }

    /// Verify a contiguous suffix of log entries starting at `start_index` chained off
    /// `expected_prev_hash` in `O(entries.len())` time without re-verifying earlier history.
    pub fn verify_suffix_integrity(
        start_index: usize,
        expected_prev_hash: &str,
        entries: &[LogEntry],
        registry: Option<&KeyRegistry>,
    ) -> LogIntegrityReport {
        let mut errors = Vec::new();
        let mut expected_prev = expected_prev_hash.to_string();
        for (offset, entry) in entries.iter().enumerate() {
            let i = start_index + offset;
            if entry.index != i {
                errors.push(format!("Entry {i} has mismatched index {}", entry.index));
            }
            if entry.prev_hash != expected_prev {
                errors.push(format!("Entry {i} prev_hash chain broken"));
            }
            match Self::verify_entry_hash_matches(&entry.prev_hash, &entry.patch, &entry.entry_hash) {
                Ok(true) => {}
                Ok(false) => {
                    errors.push(format!("Entry {i} SHA-512 entry_hash tampered"));
                }
                Err(err) => {
                    errors.push(format!("Entry {i} canonical serialization failed: {err}"));
                }
            }
            Self::verify_entry_invariants(i, entry, registry, &mut errors);
            expected_prev.clone_from(&entry.entry_hash);
        }
        let tip_hash = entries
            .last()
            .map_or_else(|| expected_prev_hash.to_string(), |e| e.entry_hash.clone());
        LogIntegrityReport {
            ok: errors.is_empty(),
            checked_entries: entries.len(),
            tip_hash,
            errors,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use super::*;
    use ket_core::{ActorType, Edge, GraphOp, Principal};
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    fn sample_patch(id: &str, actor: &str, target: &str) -> CausalPatch {
        CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: id.to_string(),
            author: actor.to_string(),
            intent: id.to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![GraphOp::MutateBody {
                node_id: target.to_string(),
                new_body: "body".to_string(),
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal: Some(Principal {
                actor_id: actor.to_string(),
                actor_type: ActorType::Agent,
                delegated_by: "alice".to_string(),
                session_id: None,
            }),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        }
    }

    #[test]
    fn signed_metadata_is_bounded_and_legacy_bytes_are_stable() {
        let key = ActorKeyPair::generate("alice").unwrap();
        let mut patch = sample_patch("p1", "alice", "tax");
        let old = serde_json::to_vec(&LegacyCausalPatchRef::from_patch(&patch, false)).unwrap();
        assert_eq!(serde_json::to_vec(&patch).unwrap(), old);
        assert_eq!(serde_json::from_slice::<CausalPatch>(&old).unwrap(), patch);
        let digest = patch_digest_sha512(&patch).unwrap();
        sign_patch(&mut patch, &key).unwrap();
        patch.metadata.insert("run".into(), "計".repeat(256));
        assert!(!verify_patch_signature(&patch, &key.public_only()));
        assert_ne!(patch_digest_sha512(&patch).unwrap(), digest);
        sign_patch(&mut patch, &key).unwrap();
        assert!(verify_patch_signature(&patch, &key.public_only()));
        patch.metadata.insert("run".into(), "different".into());
        assert!(!verify_patch_signature(&patch, &key.public_only()));
        patch.metadata.clear();
        assert!(!verify_patch_signature(&patch, &key.public_only()));

        for (k, v) in [
            (String::new(), "ok".into()),
            ("a".repeat(65), "ok".into()),
            ("非".into(), "ok".into()),
            ("bad key".into(), "ok".into()),
            ("a".into(), "bad\nvalue".into()),
            ("a".into(), "x".repeat(257)),
        ] {
            patch.metadata = BTreeMap::from([(k, v)]);
            assert!(sign_patch(&mut patch, &key).is_err());
            assert!(patch_digest_sha512(&patch).is_err());
            assert!(
                serde_json::from_value::<CausalPatch>(serde_json::to_value(&patch).unwrap())
                    .is_err()
            );
        }
        patch.metadata = (0..16).map(|i| (format!("{i:064}"), "x".into())).collect();
        sign_patch(&mut patch, &key).unwrap();
        patch.metadata.insert("17".into(), "extra".into());
        assert!(sign_patch(&mut patch, &key).is_err());
        assert!(serde_json::from_str::<ket_core::PatchCorrelation>(
            r#"{"metadata":{"k":"a","k":"b"}}"#
        )
        .is_err());
    }

    #[test]
    fn enforces_real_ml_dsa_87_signatures_and_sha512_hash_chained_log() {
        let mut reg = KeyRegistry::default();
        let kp = reg.generate_for("agent-pricing").unwrap();
        let mut patch = sample_patch("p1", "agent-pricing", "fn_tax");
        sign_patch(&mut patch, &kp).unwrap();
        assert!(verify_patch_signature(&patch, &kp.public_only()));

        let mut tampered = patch.clone();
        tampered.intent = "evil tamper".to_string();
        assert!(!verify_patch_signature(&tampered, &kp.public_only()));

        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join(".ket/log.jsonl");
        let mut store = PatchLogStore::open(&log_path).unwrap();
        store.append(patch).unwrap();
        let rep = store.verify_integrity(Some(&reg));
        assert!(rep.ok);
        assert_eq!(rep.checked_entries, 1);

        let bad_text = fs::read_to_string(&log_path)
            .unwrap()
            .replace("\"body\"", "\"evil_body\"");
        fs::write(&log_path, bad_text).unwrap();
        let reopened = PatchLogStore::open(&log_path).unwrap();
        assert!(!reopened.verify_integrity(Some(&reg)).ok);
    }

    #[test]
    fn verifies_short_lived_ml_dsa_87_certs_and_lms_sp800_208_releases_offline() {
        let ca = ActorKeyPair::generate("kethub-ca").unwrap();
        let agent = ActorKeyPair::generate("agent-ci").unwrap();
        let cert = issue_signed_cert(
            &ca,
            "cert-001",
            "agent-ci",
            agent.public_key_b64,
            1000,
            2000,
            vec!["fn_tax".to_string()],
        )
        .unwrap();

        let mut trusted = BTreeMap::new();
        trusted.insert(ca.actor_id.clone(), ca.public_only());

        assert_eq!(
            verify_signed_cert_offline(&trusted, &[], 1500, &cert),
            CertDecision::Valid
        );
        assert_eq!(
            verify_signed_cert_offline(&trusted, &[], 999, &cert),
            CertDecision::DeniedNotYetValid {
                now: 999,
                not_before: 1000
            }
        );
        assert_eq!(
            verify_signed_cert_offline(&trusted, &[], 2001, &cert),
            CertDecision::DeniedExpired {
                now: 2001,
                not_after: 2000
            }
        );
        assert_eq!(
            verify_signed_cert_offline(&trusted, &["cert-001".to_string()], 1500, &cert),
            CertDecision::DeniedRevoked {
                cert_id: "cert-001".to_string()
            }
        );

        let mut forged = cert;
        forged.not_after = 999_999;
        assert_eq!(
            verify_signed_cert_offline(&trusted, &[], 1500, &forged),
            CertDecision::DeniedInvalidSignature
        );

        let mut lms = LmsReleaseKeyPair::generate("ket-prod-release-key-1").unwrap();
        let pub_key = lms.public.clone();
        let manifest = ReleaseManifest {
            release_tag: "v0.2.0".to_string(),
            frontier_id: "prod@F7".to_string(),
            graph_sha512: "a".repeat(128),
            log_tip_sha512: "b".repeat(128),
            issued_at_unix: 1_766_650_000,
            sha512_sums_sha512: None,
        };
        let att1 = lms.sign_release(manifest.clone()).unwrap();
        assert_eq!(att1.leaf_index, 0);
        assert!(verify_lms_release_attestation(&pub_key, &att1));

        let mut tampered_att = att1;
        tampered_att.manifest.frontier_id = "prod@F999".to_string();
        assert!(!verify_lms_release_attestation(&pub_key, &tampered_att));

        let att2 = lms.sign_release(manifest).unwrap();
        assert_eq!(att2.leaf_index, 1);
        assert!(verify_lms_release_attestation(&pub_key, &att2));
    }

    fn lean_oracle_path() -> Option<PathBuf> {
        let oracle = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../spec/.lake/build/bin/spec-oracle{}",
            std::env::consts::EXE_SUFFIX
        ));
        if oracle.exists() {
            Some(oracle)
        } else if std::env::var_os("KET_REQUIRE_LEAN_ORACLE")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            panic!(
                "Compiled Lean 4 oracle missing at {} (KET_REQUIRE_LEAN_ORACLE is set; run `cd spec && lake build`)",
                oracle.display()
            );
        } else {
            eprintln!(
                "Skipping Lean 4 security oracle check: {} not built (run `cd spec && lake build`, or set KET_REQUIRE_LEAN_ORACLE=1)",
                oracle.display()
            );
            None
        }
    }

    #[test]
    fn matches_lean4_security_oracle_on_auth_excision_and_cert_gate() {
        struct CosignerOracleCase<'a> {
            a_allowed: &'a [&'a str],
            a_net: bool,
            a_db: bool,
            a_prot: &'a [&'a str],
            a_allow_prot: bool,
            a_req_app: bool,
            c_allowed: &'a [&'a str],
            c_eff: bool,
            c_wit: bool,
            c_prev: bool,
            c_envs: &'a [&'a str],
            author_id: &'a str,
            cosigner_id: &'a str,
            target: &'a str,
            h_net: bool,
            h_db: bool,
            rem_w: &'a [&'a str],
            target_env: &'a str,
            env_req: bool,
            extra_prot: &'a [&'a str],
            touched: &'a [&'a str],
        }

        let Some(oracle) = lean_oracle_path() else {
            return;
        };

        let mut lines = Vec::new();
        let mut rust_ans = Vec::new();

        let cases = [
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", false, false, vec![], false),
            (vec!["*"], false, false, vec!["w1"], "fn_any_node", false, false, vec![], false),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_b", false, false, vec![], false),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", true, false, vec![], false),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", true, false, vec![], true),
            (vec!["fn_a"], false, false, vec![], "fn_a", false, true, vec![], false),
            (vec!["fn_a"], false, false, vec![], "fn_a", false, true, vec![], true),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", false, false, vec!["w1"], false),
            (
                vec!["*"],
                false,
                false,
                vec!["specs/**/*.qnt", "*.tla", "pinned:*"],
                "fn_a",
                false,
                false,
                vec!["pinned:p_1_alice"],
                false,
            ),
            (
                vec!["*"],
                false,
                false,
                vec!["specs/**/*.qnt", "*.tla", "pinned:*"],
                "fn_a",
                false,
                false,
                vec!["suite:specs/sub/order.qnt"],
                false,
            ),
            (
                vec!["*"],
                false,
                false,
                vec!["specs/**/*.qnt", "*.tla"],
                "fn_a",
                false,
                false,
                vec!["models/Order.tla"],
                false,
            ),
            (
                vec!["*"],
                false,
                false,
                vec!["specs/**/*.qnt", "*.tla"],
                "fn_a",
                false,
                false,
                vec!["src/pricing.py"],
                false,
            ),
        ];
        for (allowed, a_net, a_db, prot, target, h_net, h_db, rem_w, cosign) in cases {
            lines.push(format!(
                "authorize|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                allowed.join(","),
                a_net,
                a_db,
                prot.join(","),
                target,
                h_net,
                h_db,
                rem_w.join(","),
                cosign
            ));
            let pol = CapabilityPolicy {
                allowed_nodes: allowed.into_iter().map(String::from).collect(),
                allow_new_network_effect: a_net,
                allow_new_db_effect: a_db,
                protected_witnesses: prot.into_iter().map(String::from).collect(),
                ..CapabilityPolicy::default()
            };
            let mut p = sample_patch("p_fuzz", "agent", target);
            let mut edges = Vec::new();
            if h_net {
                edges.push(Edge {
                    to: "ext_net".into(),
                    kind: EdgeKind::EffectNet,
                });
            }
            if h_db {
                edges.push(Edge {
                    to: "ext_db".into(),
                    kind: EdgeKind::EffectDb,
                });
            }
            p.mutates = vec![GraphOp::MutateBody {
                node_id: target.to_string(),
                new_body: "body".to_string(),
                new_edges: edges.clone(),
                new_symbol_spans: None,
                new_blob_ref: None,
            }];
            p.removed_witnesses = rem_w.into_iter().map(String::from).collect();
            p.co_signed = cosign;
            rust_ans.push(authorize_patch(&pol, &p).as_oracle_str());
            lines.push(
                lines
                    .last()
                    .unwrap()
                    .replacen("authorize|", "authorize-resolution|", 1),
            );
            p.mutates = vec![GraphOp::ResolveSuperposition {
                node_id: target.to_string(),
                unified_contract: ket_core::Contract {
                    signature: "sig".to_string(),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                unified_body: "body".to_string(),
                unified_edges: edges,
                supersedes: vec!["a".to_string(), "b".to_string()],
                unified_symbol_spans: None,
                unified_blob_ref: None,
            }];
            rust_ans.push(authorize_patch(&pol, &p).as_oracle_str());
        }

        let context_auth_cases = [
            (vec!["*"], vec!["specs/**/*.qnt"], vec!["specs/order.qnt"], false),
            (vec!["*"], vec!["specs/**/*.qnt"], vec!["src/order.ts"], false),
            (vec!["*"], vec!["specs/**/*.qnt"], vec!["specs/order.qnt"], true),
        ];
        for (allowed, extra_prot, touched, cosign) in context_auth_cases {
            lines.push(format!(
                "authorize|{}|false|false||fn_a|false|false||{}|{}|{}",
                allowed.join(","),
                cosign,
                extra_prot.join(","),
                touched.join(",")
            ));
            let pol = CapabilityPolicy {
                allowed_nodes: allowed.into_iter().map(String::from).collect(),
                ..CapabilityPolicy::default()
            };
            let mut p = sample_patch("p_ctx", "agent", "fn_a");
            p.co_signed = cosign;
            let extra: Vec<String> = extra_prot.into_iter().map(String::from).collect();
            let touched_vec: Vec<String> = touched.into_iter().map(String::from).collect();
            rust_ans.push(
                authorize_patch_with_context(&pol, &p, &extra, &touched_vec).as_oracle_str(),
            );
        }

        let cosigner_cases = [
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &["specs/**/*.qnt"], a_allow_prot: false, a_req_app: false,
                c_allowed: &["*"], c_eff: false, c_wit: true, c_prev: false, c_envs: &[],
                author_id: "coder", cosigner_id: "coder", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "dev", env_req: false, extra_prot: &[], touched: &["specs/order.qnt"],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &["specs/**/*.qnt"], a_allow_prot: false, a_req_app: false,
                c_allowed: &["*"], c_eff: true, c_wit: false, c_prev: false, c_envs: &[],
                author_id: "coder", cosigner_id: "sec-bot", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "dev", env_req: false, extra_prot: &[], touched: &["specs/order.qnt"],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &["specs/**/*.qnt"], a_allow_prot: false, a_req_app: false,
                c_allowed: &["*"], c_eff: false, c_wit: true, c_prev: false, c_envs: &[],
                author_id: "coder", cosigner_id: "verifier-bot", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "dev", env_req: false, extra_prot: &[], touched: &["specs/order.qnt"],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &[], a_allow_prot: false, a_req_app: false,
                c_allowed: &["*"], c_eff: true, c_wit: false, c_prev: false, c_envs: &["dev"],
                author_id: "coder", cosigner_id: "rel-bot", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "prod", env_req: true, extra_prot: &[], touched: &[],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &[], a_allow_prot: false, a_req_app: false,
                c_allowed: &["*"], c_eff: false, c_wit: false, c_prev: false, c_envs: &["prod"],
                author_id: "coder", cosigner_id: "rel-bot", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "prod", env_req: true, extra_prot: &[], touched: &[],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &[], a_allow_prot: false, a_req_app: false,
                c_allowed: &["*"], c_eff: false, c_wit: false, c_prev: false, c_envs: &["*"],
                author_id: "coder", cosigner_id: "rel-bot", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "prod", env_req: true, extra_prot: &[], touched: &[],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &[], a_allow_prot: false, a_req_app: true,
                c_allowed: &["*"], c_eff: false, c_wit: false, c_prev: false, c_envs: &[],
                author_id: "coder", cosigner_id: "no-caps", target: "fn_a", h_net: false, h_db: false, rem_w: &[], target_env: "dev", env_req: false, extra_prot: &[], touched: &[],
            },
            CosignerOracleCase {
                a_allowed: &["*"], a_net: false, a_db: false, a_prot: &[], a_allow_prot: false, a_req_app: false,
                c_allowed: &["fn_other"], c_eff: true, c_wit: true, c_prev: true, c_envs: &["*"],
                author_id: "coder", cosigner_id: "narrow-scope", target: "fn_a", h_net: true, h_db: false, rem_w: &[], target_env: "dev", env_req: false, extra_prot: &[], touched: &[],
            },
        ];
        for case in cosigner_cases {
            let CosignerOracleCase {
                a_allowed,
                a_net,
                a_db,
                a_prot,
                a_allow_prot,
                a_req_app,
                c_allowed,
                c_eff,
                c_wit,
                c_prev,
                c_envs,
                author_id,
                cosigner_id,
                target,
                h_net,
                h_db,
                rem_w,
                target_env,
                env_req,
                extra_prot,
                touched,
            } = case;
            lines.push(format!(
                "authorize-cosigner|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                a_allowed.join(","),
                a_net,
                a_db,
                a_prot.join(","),
                a_allow_prot,
                a_req_app,
                c_allowed.join(","),
                c_eff,
                c_wit,
                c_prev,
                c_envs.join(","),
                author_id,
                cosigner_id,
                target,
                h_net,
                h_db,
                rem_w.join(","),
                target_env,
                env_req,
                extra_prot.join(","),
                touched.join(",")
            ));
            let author_pol = CapabilityPolicy {
                allowed_nodes: a_allowed.iter().copied().map(String::from).collect(),
                allow_new_network_effect: a_net,
                allow_new_db_effect: a_db,
                protected_witnesses: a_prot.iter().copied().map(String::from).collect(),
                allow_protected_witness_edits: a_allow_prot,
                ..CapabilityPolicy::default()
            };
            let cosigner_pol = CapabilityPolicy {
                allowed_nodes: c_allowed.iter().copied().map(String::from).collect(),
                can_approve_effects: c_eff,
                can_approve_protected_witnesses: c_wit,
                can_approve_proposals: c_prev,
                can_approve_tracks: c_envs.iter().copied().map(String::from).collect(),
                ..CapabilityPolicy::default()
            };
            let mut p = sample_patch("p_cosign", author_id, target);
            let mut edges = Vec::new();
            if h_net {
                edges.push(Edge {
                    to: "ext_net".into(),
                    kind: EdgeKind::EffectNet,
                });
            }
            if h_db {
                edges.push(Edge {
                    to: "ext_db".into(),
                    kind: EdgeKind::EffectDb,
                });
            }
            p.mutates = vec![GraphOp::MutateBody {
                node_id: target.to_string(),
                new_body: "body".to_string(),
                new_edges: edges,
                new_symbol_spans: None,
                new_blob_ref: None,
            }];
            p.removed_witnesses = rem_w.iter().copied().map(String::from).collect();
            let extra: Vec<String> = extra_prot.iter().copied().map(String::from).collect();
            let touched_vec: Vec<String> = touched.iter().copied().map(String::from).collect();
            let ok = authorize_cosigner_with_context(
                &author_pol,
                a_req_app,
                cosigner_id,
                &cosigner_pol,
                &p,
                target_env,
                env_req,
                &extra,
                &touched_vec,
            )
            .is_ok();
            rust_ans.push(ok.to_string());
        }

        let mut p0_prior_clean = sample_patch("p0", "alice", "fn_a");
        p0_prior_clean.read_deps = vec!["fn_a".to_string()];
        let p1_malicious = sample_patch("p1", "mallory", "fn_a");
        let mut p2_edge_tainted = sample_patch("p2", "bob", "fn_edge");
        p2_edge_tainted.mutates = vec![GraphOp::MutateBody {
            node_id: "fn_edge".to_string(),
            new_body: "body".to_string(),
            new_edges: vec![Edge {
                to: "fn_a".into(),
                kind: EdgeKind::Calls,
            }],
            new_symbol_spans: None,
            new_blob_ref: None,
        }];
        let mut p3_assume_tainted = sample_patch("p3", "carol", "fn_assume");
        p3_assume_tainted.assumes = vec![ket_core::Assumption::Contract {
            node_id: "fn_edge".to_string(),
            expected_contract_hash: "h".to_string(),
            expected_summary: "s".to_string(),
        }];
        let mut p4_sup_tainted = sample_patch("p4", "synth", "fn_sup");
        p4_sup_tainted.mutates = vec![GraphOp::ResolveSuperposition {
            node_id: "fn_sup".to_string(),
            unified_contract: ket_core::Contract {
                signature: String::new(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            unified_body: String::new(),
            unified_edges: vec![],
            supersedes: vec!["p1".to_string()],
            unified_symbol_spans: None,
            unified_blob_ref: None,
        }];
        let p5_unrelated_clean = sample_patch("p5", "dave", "fn_clean");
        let excise_log = vec![
            p0_prior_clean,
            p1_malicious,
            p2_edge_tainted,
            p3_assume_tainted,
            p4_sup_tainted,
            p5_unrelated_clean,
        ];
        let excise_part = partition_for_excision(&excise_log, "mallory");
        lines.push(
            "excise|mallory|p0:alice:::fn_a:fn_a::;p1:mallory::::fn_a::;p2:bob::::fn_edge:fn_a:;p3:carol::::fn_assume::fn_edge;p4:synth::p1::fn_sup::;p5:dave::::fn_clean::"
                .to_string(),
        );
        rust_ans.push(format!(
            "{}|{}|{}",
            excise_part.malicious.join(","),
            excise_part.tainted.join(","),
            excise_part.clean.join(",")
        ));
        assert_eq!(excise_part.malicious, vec!["p1"]);
        assert_eq!(excise_part.tainted, vec!["p2", "p3", "p4"]);
        assert_eq!(excise_part.clean, vec!["p0", "p5"]);

        let cert_cases = [
            ("ca1", "", 1500u64, "c1", "ag", "ca1", 1000u64, 2000u64),
            ("ca1", "", 1500, "c1", "ag", "evil-ca", 1000, 2000),
            ("ca1", "c1", 1500, "c1", "ag", "ca1", 1000, 2000),
            ("ca1", "", 500, "c1", "ag", "ca1", 1000, 2000),
            ("ca1", "", 2500, "c1", "ag", "ca1", 1000, 2000),
        ];
        for (issuers, revoked, now, cid, aid, iss, nb, na) in cert_cases {
            lines.push(format!(
                "cert-check|{issuers}|{revoked}|{now}|{cid}|{aid}|{iss}|{nb}|{na}"
            ));
            let trusted: Vec<String> = if issuers.is_empty() {
                vec![]
            } else {
                issuers.split(',').map(String::from).collect()
            };
            let rev: Vec<String> = if revoked.is_empty() {
                vec![]
            } else {
                revoked.split(',').map(String::from).collect()
            };
            let cert = ShortLivedCert {
                cert_id: cid.to_string(),
                actor_id: aid.to_string(),
                issuer_id: iss.to_string(),
                not_before: nb,
                not_after: na,
                subject_public_key_b64: String::new(),
                allowed_nodes: vec![],
                scope: None,
                issuer_cert_id: None,
                issuer_signature: None,
            };
            rust_ans.push(verify_cert_gate(&trusted, &rev, now, &cert).as_oracle_str());
        }

        let mut child = Command::new(&oracle)
            .arg("batch-oracle")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(lines.join("\n").as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success());

        let lean_lines: Vec<String> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lean_lines, rust_ans);
    }

    #[test]
    fn excision_taints_subsequent_edits_on_compromised_nodes_while_keeping_prior_and_unrelated_clean() {
        let p0_prior_clean = sample_patch("p0", "alice", "fn_a");
        let p1_bad = sample_patch("p1", "compromised", "fn_a");
        let p2_downstream_tainted = sample_patch("p2", "bob", "fn_a");
        let p3_unrelated_clean = sample_patch("p3", "carol", "fn_b");

        let part = partition_for_excision(
            &[p0_prior_clean, p1_bad, p2_downstream_tainted, p3_unrelated_clean],
            "compromised",
        );
        assert_eq!(part.malicious, vec!["p1"]);
        assert_eq!(part.tainted, vec!["p2"]);
        assert_eq!(part.clean, vec!["p0", "p3"]);
    }

    fn make_node(id: &str, module: &str, name: &str) -> ket_core::SemanticNode {
        ket_core::SemanticNode {
            id: id.to_string(),
            module: module.into(),
            kind: ket_core::NodeKind::Function,
            name: name.to_string(),
            language: "ts".into(),
            file_path: Some(format!("{module}.ts").into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: ket_core::Contract {
                signature: format!("export function {name}(): void"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: format!("export function {name}() {{}}"),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn span_ref(node_id: &str) -> ket_core::SymbolSpanRef {
        ket_core::SymbolSpanRef {
            start: 0,
            end: 1,
            target: ket_core::SymbolRefTarget::Node {
                node_id: node_id.into(),
            },
            kind: ket_core::SymbolSpanKind::TypeReference,
            binding_mode: ket_core::SpanBindingMode::Direct,
        }
    }

    #[test]
    fn excision_taints_module_nodes_and_query_assumptions_without_false_positives() {
        let mut p0_prior_query = sample_patch("p0_prior", "alice", "fn_prior");
        p0_prior_query.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "payments".to_string(),
            expected_node_ids: vec![],
        }];

        let mut p1_add_evil = sample_patch("p1_add_evil", "mallory", "fn_evil");
        p1_add_evil.mutates = vec![GraphOp::AddNode {
            node: make_node("fn_evil", "payments", "evil"),
        }];

        let mut p2_mod_query_empty_expected = sample_patch("p2_mod_empty", "bob", "fn_bob");
        p2_mod_query_empty_expected.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "payments".to_string(),
            expected_node_ids: vec![],
        }];

        let mut p3_mod_query_unrelated = sample_patch("p3_unrelated_mod", "carol", "fn_carol");
        p3_mod_query_unrelated.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "billing".to_string(),
            expected_node_ids: vec!["fn_billing_ok".to_string()],
        }];

        let mut p4_same_mod_no_query = sample_patch("p4_same_mod_clean", "dave", "fn_pay_clean");
        p4_same_mod_no_query.mutates = vec![GraphOp::AddNode {
            node: make_node("fn_pay_clean", "payments", "payClean"),
        }];

        let mut p5_move_from_ledger = sample_patch("p5_move", "mallory", "fn_ledger");
        p5_move_from_ledger.mutates = vec![GraphOp::MoveNode {
            node_id: "fn_ledger".to_string(),
            target_module: "archive".to_string(),
            target_file_path: None,
        }];

        let mut p6_assumes_old_mod = sample_patch("p6_old_mod", "eve", "fn_eve");
        p6_assumes_old_mod.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "ledger".to_string(),
            expected_node_ids: vec![],
        }];

        let mut p7_assumes_new_mod = sample_patch("p7_new_mod", "frank", "fn_frank");
        p7_assumes_new_mod.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "archive".to_string(),
            expected_node_ids: vec![],
        }];

        let mut base = SemanticGraph::new(vec![]);
        base.apply_op(&GraphOp::AddNode {
            node: make_node("fn_ledger", "ledger", "ledger"),
        })
        .unwrap();
        let mut genesis_removed = make_node("fn_gen_del", "vault", "genDel");
        genesis_removed.edges = vec![
            Edge {
                to: "fn_callee".into(),
                kind: EdgeKind::Calls,
            },
            Edge {
                to: "iface_store".into(),
                kind: EdgeKind::Implements,
            },
        ];
        base.apply_op(&GraphOp::AddNode {
            node: genesis_removed,
        })
        .unwrap();

        let mut p8_del_genesis = sample_patch("p8_del_gen", "mallory", "fn_gen_del");
        p8_del_genesis.mutates = vec![GraphOp::RemoveNode {
            node_id: "fn_gen_del".to_string(),
        }];

        let mut p9_vault_query = sample_patch("p9_vault_query", "grace", "fn_grace");
        p9_vault_query.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "vault".to_string(),
            expected_node_ids: vec![],
        }];

        let mut p10_callers_query = sample_patch("p10_callers_query", "heidi", "fn_heidi");
        p10_callers_query.assumes = vec![Assumption::Query {
            query: QueryKind::Callers,
            target: "fn_callee".to_string(),
            expected_node_ids: vec![],
        }];

        let mut p11_impls_query = sample_patch("p11_impls_query", "ivan", "fn_ivan");
        p11_impls_query.assumes = vec![Assumption::Query {
            query: QueryKind::Implementors,
            target: "iface_store".to_string(),
            expected_node_ids: vec![],
        }];

        let mut p12_expected_ids_only = sample_patch("p12_expected_ids", "judy", "fn_judy");
        p12_expected_ids_only.assumes = vec![Assumption::Query {
            query: QueryKind::ModuleNodes,
            target: "unrelated_mod_name".to_string(),
            expected_node_ids: vec!["fn_evil".to_string()],
        }];

        let log = vec![
            p0_prior_query,
            p1_add_evil,
            p2_mod_query_empty_expected,
            p3_mod_query_unrelated,
            p4_same_mod_no_query,
            p5_move_from_ledger,
            p6_assumes_old_mod,
            p7_assumes_new_mod,
            p8_del_genesis,
            p9_vault_query,
            p10_callers_query,
            p11_impls_query,
            p12_expected_ids_only,
        ];

        let part = partition_for_excision_with_base(Some(&base), &log, "mallory");
        assert_eq!(part.malicious, vec!["p1_add_evil", "p5_move", "p8_del_gen"]);
        assert_eq!(
            part.tainted,
            vec![
                "p2_mod_empty",
                "p6_old_mod",
                "p7_new_mod",
                "p9_vault_query",
                "p10_callers_query",
                "p11_impls_query",
                "p12_expected_ids",
            ]
        );
        assert_eq!(
            part.clean,
            vec!["p0_prior", "p3_unrelated_mod", "p4_same_mod_clean"]
        );
    }

    #[test]
    fn excision_taints_symbol_spans_signature_spans_and_template_refs_without_edges() {
        let mut p1_bad = sample_patch("p1_bad", "mallory", "type_evil");
        p1_bad.mutates = vec![GraphOp::AddNode {
            node: make_node("type_evil", "types", "EvilType"),
        }];

        let mut p2_symbol_span = sample_patch("p2_symbol_span", "bob", "fn_span_user");
        p2_symbol_span.mutates = vec![GraphOp::MutateBody {
            node_id: "fn_span_user".to_string(),
            new_body: "export function spanUser(x: EvilType) { return x; }".to_string(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![span_ref("type_evil")]),
            new_blob_ref: None,
        }];

        let mut p3_sig_span = sample_patch("p3_sig_span", "carol", "fn_sig_user");
        p3_sig_span.mutates = vec![GraphOp::ChangeContract {
            node_id: "fn_sig_user".to_string(),
            new_contract: ket_core::Contract {
                signature: "export function sigUser(x: EvilType): void".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![span_ref("type_evil")],
            },
            new_body: "export function sigUser(x: any) {}".to_string(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }];

        let mut p4_template_body = sample_patch("p4_tpl_body", "dave", "fn_tpl_body");
        p4_template_body.mutates = vec![GraphOp::MutateBody {
            node_id: "fn_tpl_body".to_string(),
            new_body: "return @{fn_span_user}(1);".to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }];

        let mut p5_template_sig = sample_patch("p5_tpl_sig", "eve", "fn_tpl_sig");
        p5_template_sig.mutates = vec![GraphOp::ChangeContract {
            node_id: "fn_tpl_sig".to_string(),
            new_contract: ket_core::Contract {
                signature: "export function tplSig(x: @{fn_sig_user}): void".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            new_body: "export function tplSig(x: any) {}".to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }];

        let mut p6_add_node_spans = sample_patch("p6_add_spans", "frank", "fn_add_spans");
        let mut add_node = make_node("fn_add_spans", "app", "addSpans");
        add_node.span_indexed = true;
        add_node.contract.signature_spans = vec![span_ref("fn_tpl_body")];
        p6_add_node_spans.mutates = vec![GraphOp::AddNode { node: add_node }];

        let mut p7_resolve_sup_spans = sample_patch("p7_sup_spans", "grace", "fn_sup_spans");
        p7_resolve_sup_spans.mutates = vec![GraphOp::ResolveSuperposition {
            node_id: "fn_sup_spans".to_string(),
            unified_contract: ket_core::Contract {
                signature: "export function sup(): void".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            unified_body: "return addSpans();".to_string(),
            unified_edges: vec![],
            supersedes: vec![],
            unified_symbol_spans: Some(vec![span_ref("fn_add_spans")]),
            unified_blob_ref: None,
        }];

        let mut p8_literal_at_brace_clean = sample_patch("p8_literal_clean", "heidi", "fn_lit");
        p8_literal_at_brace_clean.mutates = vec![GraphOp::MutateBody {
            node_id: "fn_lit".to_string(),
            new_body: "export const MSG = \"@{type_evil}\";".to_string(),
            new_edges: vec![],
            new_symbol_spans: Some(vec![]),
            new_blob_ref: None,
        }];

        let p9_unrelated = sample_patch("p9_unrelated", "ivan", "fn_unrelated");

        let log = vec![
            p1_bad,
            p2_symbol_span,
            p3_sig_span,
            p4_template_body,
            p5_template_sig,
            p6_add_node_spans,
            p7_resolve_sup_spans,
            p8_literal_at_brace_clean,
            p9_unrelated,
        ];

        let part = partition_for_excision(&log, "mallory");
        assert_eq!(part.malicious, vec!["p1_bad"]);
        assert_eq!(
            part.tainted,
            vec![
                "p2_symbol_span",
                "p3_sig_span",
                "p4_tpl_body",
                "p5_tpl_sig",
                "p6_add_spans",
                "p7_sup_spans",
            ]
        );
        assert_eq!(part.clean, vec!["p8_literal_clean", "p9_unrelated"]);
    }

    #[test]
    fn excision_scales_linearly_on_large_log() {
        let total = 6_000usize;
        let mut log = Vec::with_capacity(total);
        for i in 0..total {
            let pid = format!("p{i}");
            if i == 100 {
                let mut p = sample_patch(&pid, "mallory", "fn_chain_0");
                p.mutates = vec![GraphOp::AddNode {
                    node: make_node("fn_chain_0", "mod_bad", "chain0"),
                }];
                log.push(p);
            } else if i > 100 && i <= 1100 {
                let step = i - 100;
                let prev = format!("fn_chain_{}", step - 1);
                let cur = format!("fn_chain_{step}");
                let mut p = sample_patch(&pid, "bob", &cur);
                p.mutates = vec![GraphOp::MutateBody {
                    node_id: cur,
                    new_body: "return prev();".to_string(),
                    new_edges: vec![],
                    new_symbol_spans: Some(vec![span_ref(&prev)]),
                    new_blob_ref: None,
                }];
                log.push(p);
            } else if i == 1101 {
                let mut p = sample_patch(&pid, "carol", "fn_mod_dep");
                p.assumes = vec![Assumption::Query {
                    query: QueryKind::ModuleNodes,
                    target: "mod_bad".to_string(),
                    expected_node_ids: vec![],
                }];
                log.push(p);
            } else {
                let node_id = format!("fn_clean_{i}");
                let mut p = sample_patch(&pid, "alice", &node_id);
                p.mutates = vec![GraphOp::AddNode {
                    node: make_node(&node_id, &format!("mod_clean_{}", i % 64), &node_id),
                }];
                log.push(p);
            }
        }

        let start = std::time::Instant::now();
        let part = partition_for_excision(&log, "mallory");
        let elapsed = start.elapsed();

        assert_eq!(part.malicious.len(), 1);
        assert_eq!(part.tainted.len(), 1001);
        assert_eq!(part.clean.len(), total - 1002);
        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "partition_for_excision on {total} patches took {elapsed:?}, expected near-linear latency"
        );
    }

    #[test]
    fn audit_log_rejects_unsigned_and_unknown_actor_forgeries_and_verifies_signed_tip() {
        let mut reg = KeyRegistry::default();
        let kp = reg.generate_for("alice").unwrap();
        let dir = tempfile::tempdir().unwrap();

        let unsigned_path = dir.path().join("unsigned.jsonl");
        let mut unsigned_log = PatchLogStore::open(&unsigned_path).unwrap();
        unsigned_log
            .append(sample_patch("p_forged", "alice", "fn_a"))
            .unwrap();
        let rep_unsigned = unsigned_log.verify_integrity(Some(&reg));
        assert!(!rep_unsigned.ok);
        assert!(rep_unsigned
            .errors
            .iter()
            .any(|e| e.contains("missing required ML-DSA-87 signature")));

        let unknown_kp = ActorKeyPair::generate("ghost").unwrap();
        let mut unknown_patch = sample_patch("p_ghost", "ghost", "fn_a");
        sign_patch(&mut unknown_patch, &unknown_kp).unwrap();
        let ghost_log_file = dir.path().join("unknown.jsonl");
        let mut unknown_log = PatchLogStore::open(&ghost_log_file).unwrap();
        unknown_log.append(unknown_patch).unwrap();
        let rep_unknown = unknown_log.verify_integrity(Some(&reg));
        assert!(!rep_unknown.ok);
        assert!(rep_unknown
            .errors
            .iter()
            .any(|e| e.contains("unregistered actor")));

        let signed_path = dir.path().join("signed.jsonl");
        let mut signed_log = PatchLogStore::open(&signed_path).unwrap();
        let mut p = sample_patch("p_ok", "alice", "fn_a");
        sign_patch(&mut p, &kp).unwrap();
        signed_log.append(p).unwrap();
        assert!(signed_log.verify_integrity(Some(&reg)).ok);

        let tip_att = signed_log.sign_tip(&kp).unwrap();
        assert!(signed_log.verify_tip(&kp.public_only(), &tip_att));
        fs::write(&signed_path, "").unwrap();
        let truncated = PatchLogStore::open(&signed_path).unwrap();
        assert!(!truncated.verify_tip(&kp.public_only(), &tip_att));

        let lms_state = dir.path().join("lms-key.json");
        let mut lms1 = LmsReleaseKeyPair::load_or_create(&lms_state, "prod-key").unwrap();
        let root1 = lms1.public.root_hex.clone();
        let manifest = ReleaseManifest {
            release_tag: "v1.0.0".to_string(),
            frontier_id: "prod@F1".to_string(),
            graph_sha512: "a".repeat(128),
            log_tip_sha512: "b".repeat(128),
            issued_at_unix: 1_766_650_000,
            sha512_sums_sha512: None,
        };
        let a0 = lms1
            .sign_release_persisted(&lms_state, manifest.clone())
            .unwrap();
        assert_eq!(a0.leaf_index, 0);

        let mut lms2 = LmsReleaseKeyPair::load_or_create(&lms_state, "prod-key").unwrap();
        assert_eq!(lms2.public.root_hex, root1);
        assert_eq!(lms2.next_leaf_index, 1);
        let a1 = lms2.sign_release_persisted(&lms_state, manifest.clone()).unwrap();
        assert!(lms1.persist_atomic(&lms_state).is_err());
        let a2 = lms1.sign_release_persisted(&lms_state, manifest.clone()).unwrap();
        assert_eq!(a2.leaf_index, 2);
        fs::write(&lms_state, serde_json::to_vec(&lms2).unwrap()).unwrap();
        let a3 = lms2.sign_release_persisted(&lms_state, manifest).unwrap();
        assert_eq!(a3.leaf_index, 3);
        assert_eq!(a1.leaf_index, 1);
        assert!(verify_lms_release_attestation(&lms1.public, &a0));
        assert!(verify_lms_release_attestation(&lms1.public, &a1));
    }

    #[test]
    fn lms_wal_reconciles_on_load_persist_checks_cache_and_secures_lock_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("wal-key.json");
        let lock_path = dir.path().join("wal-key.json.lock");
        let mut kp = LmsReleaseKeyPair::create_persisted(
            &state_path,
            "wal-test",
            HssParams::compact_l2(),
            false,
        )
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on LMS lock journal, got {mode:o}");
        }
        #[cfg(windows)]
        {
            assert!(lock_path.exists());
            let icacls = Command::new("icacls.exe")
                .arg(&lock_path)
                .output()
                .unwrap();
            assert!(icacls.status.success());
            let acl_text = String::from_utf8_lossy(&icacls.stdout);
            assert!(
                !acl_text.contains("BUILTIN\\Users") && !acl_text.contains("Everyone"),
                "expected restricted user-only ACL on .lock file, got: {acl_text}"
            );
        }

        let manifest = ReleaseManifest {
            release_tag: "v1.0.0".to_string(),
            frontier_id: "prod@F1".to_string(),
            graph_sha512: "a".repeat(128),
            log_tip_sha512: "b".repeat(128),
            issued_at_unix: 1_766_650_000,
            sha512_sums_sha512: None,
        };
        let a0 = kp.sign_release_persisted(&state_path, manifest.clone()).unwrap();
        assert_eq!(a0.leaf_index, 0);
        let stale_copy = kp.clone();

        let mut wal_file = fs::OpenOptions::new().append(true).open(&lock_path).unwrap();
        writeln!(wal_file, "{} 5", kp.public.hss_public_key_hex).unwrap();
        wal_file.sync_all().unwrap();
        drop(wal_file);

        let loaded = LmsReleaseKeyPair::load(&state_path).unwrap();
        assert_eq!(loaded.used_leaves(), 5);
        assert_eq!(loaded.next_leaf_index, 5);

        let loaded_or_created = LmsReleaseKeyPair::load_or_create_with_params(
            &state_path,
            "wal-test",
            HssParams::compact_l2(),
        )
        .unwrap();
        assert_eq!(loaded_or_created.next_leaf_index, 5);

        let rollback_err = stale_copy.persist_atomic(&state_path).unwrap_err();
        assert!(rollback_err.contains("roll back"), "{rollback_err}");

        let mut next_kp = loaded;
        let a5 = next_kp
            .sign_release_persisted(&state_path, manifest.clone())
            .unwrap();
        assert_eq!(a5.leaf_index, 5);
        assert!(verify_lms_release_attestation(&next_kp.public, &a5));

        let mut tampered_state: serde_json::Value =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        let orig_b64 = tampered_state["cachedLevels"][0]["treeNodesB64"]
            .as_str()
            .unwrap()
            .to_string();
        let mut raw_nodes = B64.decode(&orig_b64).unwrap();
        raw_nodes[0] ^= 0xff;
        tampered_state["cachedLevels"][0]["treeNodesB64"] =
            serde_json::Value::String(B64.encode(&raw_nodes));
        let bad_cache_path = dir.path().join("bad-cache.json");
        fs::write(
            &bad_cache_path,
            serde_json::to_vec(&tampered_state).unwrap(),
        )
        .unwrap();
        let cache_err = LmsReleaseKeyPair::load(&bad_cache_path).unwrap_err();
        assert!(
            cache_err.contains("Merkle tree root does not match"),
            "{cache_err}"
        );

        let fault_path = dir.path().join("fault-key.json");
        LmsReleaseKeyPair::create_persisted(
            &fault_path,
            "fault-test",
            HssParams::compact_l2(),
            false,
        )
        .unwrap();
        let mut fault_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&fault_path).unwrap()).unwrap();
        let seed_hex = fault_json["masterSeedHex"].as_str().unwrap().to_string();
        let flipped_seed = format!(
            "{}{}",
            if seed_hex.starts_with("00") { "ff" } else { "00" },
            &seed_hex[2..]
        );
        fault_json["masterSeedHex"] = serde_json::Value::String(flipped_seed);
        fault_json["cachedLevels"] = serde_json::Value::Array(Vec::new());
        fs::write(&fault_path, serde_json::to_vec(&fault_json).unwrap()).unwrap();
        let mut fault_kp = LmsReleaseKeyPair::load(&fault_path).unwrap();
        let self_verify_err = fault_kp
            .sign_release_persisted(&fault_path, manifest)
            .unwrap_err();
        assert!(
            self_verify_err.contains("failed self-verification"),
            "{self_verify_err}"
        );
        let reloaded_after_fault = LmsReleaseKeyPair::load(&fault_path).unwrap();
        assert_eq!(
            reloaded_after_fault.used_leaves(),
            1,
            "failed self-verification must keep the reserved leaf burned"
        );
    }

    #[test]
    fn protected_witness_patterns_match_globs_spec_files_and_witness_ids() {
        let patterns = vec![
            "specs/**/*.qnt".to_string(),
            "*.tla".to_string(),
            "pinned:*".to_string(),
            "w_order_inv".to_string(),
        ];
        assert!(matches_protected_witness(&patterns, "specs/order.qnt"));
        assert!(matches_protected_witness(&patterns, "specs/sub/ledger.qnt"));
        assert!(matches_protected_witness(&patterns, "models/Order.tla"));
        assert!(matches_protected_witness(&patterns, "Order.tla"));
        assert!(matches_protected_witness(&patterns, "pinned:p_1_alice"));
        assert!(matches_protected_witness(&patterns, "w_order_inv"));
        assert!(matches_protected_witness(&patterns, "suite:specs/order.qnt"));
        assert!(!matches_protected_witness(&patterns, "src/pricing.py"));
        assert!(!matches_protected_witness(&patterns, "specs/readme.md"));

        let coder_policy = CapabilityPolicy {
            protected_witnesses: patterns,
            ..CapabilityPolicy::default()
        };
        let mut edit_spec = CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_spec".to_string(),
            author: "coder".to_string(),
            intent: "weaken model".to_string(),
            goal_id: None,
            base_frontier: "F0".to_string(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![],
            witnesses: vec![],
            principal: None,
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
        };
        let touched = vec!["specs/order.qnt".to_string()];
        assert!(matches!(
            authorize_patch_with_context(&coder_policy, &edit_spec, &[], &touched),
            AuthDecision::DeniedProtectedWitness { ref witness_id } if witness_id == "specs/order.qnt"
        ));

        let non_verifier = CapabilityPolicy {
            can_approve_effects: true,
            ..CapabilityPolicy::default()
        };
        assert!(authorize_cosigner_with_context(
            &coder_policy,
            false,
            "sec-bot",
            &non_verifier,
            &edit_spec,
            "dev",
            false,
            &[],
            &touched
        )
        .is_err());

        let verifier = CapabilityPolicy {
            can_approve_protected_witnesses: true,
            ..CapabilityPolicy::default()
        };
        assert!(authorize_cosigner_with_context(
            &coder_policy,
            false,
            "coder",
            &verifier,
            &edit_spec,
            "dev",
            false,
            &[],
            &touched
        )
        .is_err());
        assert!(authorize_cosigner_with_context(
            &coder_policy,
            false,
            "verifier-bot",
            &verifier,
            &edit_spec,
            "dev",
            false,
            &[],
            &touched
        )
        .is_ok());

        edit_spec.co_signed = true;
        assert_eq!(
            authorize_patch_with_context(&coder_policy, &edit_spec, &[], &touched),
            AuthDecision::Allowed
        );
    }

    #[test]
    fn rejects_author_principal_mismatch_and_cosigned_without_authorization_envelope() {
        let mut reg = KeyRegistry::default();
        let alice = reg.generate_for("alice").unwrap();
        let bob = reg.generate_for("bob").unwrap();
        let reviewer = reg.generate_for("reviewer").unwrap();

        let mut split = sample_patch("p_split", "alice", "fn_a");
        split.principal.as_mut().unwrap().actor_id = "bob".to_string();
        sign_patch(&mut split, &bob).unwrap();
        assert!(
            !verify_patch_signature(&split, &bob.public_only()),
            "verify_patch_signature must reject principal.actor_id != patch.author even when signed by principal"
        );
        assert!(
            !verify_patch_signature(&split, &alice.public_only()),
            "verify_patch_signature must reject principal.actor_id != patch.author"
        );

        let mut split_signed_by_author = sample_patch("p_split2", "alice", "fn_a");
        split_signed_by_author.principal.as_mut().unwrap().actor_id = "bob".to_string();
        sign_patch(&mut split_signed_by_author, &alice).unwrap();
        assert!(
            !verify_patch_signature(&split_signed_by_author, &alice.public_only()),
            "verify_patch_signature must reject mismatched principal even when signed by patch.author"
        );

        let dir = tempfile::tempdir().unwrap();
        let split_log_path = dir.path().join("split.jsonl");
        let mut split_log = PatchLogStore::open(&split_log_path).unwrap();
        split_log.stage(split).unwrap();
        assert!(
            !split_log.verify_integrity(None).ok,
            "verify_integrity(None) must reject principal.actor_id != patch.author"
        );
        assert!(
            !split_log.verify_integrity(Some(&reg)).ok,
            "verify_integrity(Some) must reject principal.actor_id != patch.author"
        );

        let mut forged_cosign = sample_patch("p_cosign_no_env", "alice", "fn_a");
        forged_cosign.co_signed = true;
        forged_cosign.authorization = None;
        sign_patch(&mut forged_cosign, &alice).unwrap();
        assert!(
            !verify_patch_signature(&forged_cosign, &alice.public_only()),
            "verify_patch_signature must reject co_signed=true without LandingAuthorization"
        );

        let cosign_log_path = dir.path().join("cosign.jsonl");
        let mut cosign_log = PatchLogStore::open(&cosign_log_path).unwrap();
        cosign_log.stage(forged_cosign).unwrap();
        assert!(
            !cosign_log.verify_integrity(None).ok,
            "verify_integrity(None) must reject co_signed=true without LandingAuthorization"
        );
        assert!(
            !cosign_log.verify_integrity(Some(&reg)).ok,
            "verify_integrity(Some) must reject co_signed=true without LandingAuthorization"
        );

        let mut valid_cosigned = sample_patch("p_cosign_ok", "alice", "fn_a");
        valid_cosigned.co_signed = true;
        let mut auth = LandingAuthorization {
            version: 1,
            patch_digest_sha512: patch_digest_sha512(&valid_cosigned).unwrap(),
            workspace_id: "ket-ws-v1:test".to_string(),
            target_track: "prod".to_string(),
            solve_mode: "immediate".to_string(),
            cosigner_id: None,
            cosignature: None,
        };
        sign_landing_approval(&mut auth, &reviewer).unwrap();
        valid_cosigned.authorization = Some(auth);
        sign_patch(&mut valid_cosigned, &alice).unwrap();
        assert!(verify_patch_signature(&valid_cosigned, &alice.public_only()));

        let ok_log_path = dir.path().join("ok.jsonl");
        let mut ok_log = PatchLogStore::open(&ok_log_path).unwrap();
        let e0 = ok_log.append(valid_cosigned).unwrap();
        assert!(ok_log.verify_integrity(Some(&reg)).ok);

        let prefix_bytes = fs::read(&ok_log_path).unwrap();
        let prefix_sha = hex::encode(Sha512::digest(&prefix_bytes));

        let mut unsigned_suffix = sample_patch("p_unsigned_suffix", "alice", "fn_a");
        unsigned_suffix.signature = None;
        let forged_entry = LogEntry {
            index: 1,
            prev_hash: e0.entry_hash.clone(),
            entry_hash: PatchLogStore::compute_entry_hash(&e0.entry_hash, &unsigned_suffix)
                .unwrap(),
            patch: unsigned_suffix,
        };
        let mut combined = prefix_bytes;
        combined.extend_from_slice(schema::encode(&forged_entry).unwrap().as_bytes());
        combined.push(b'\n');
        fs::write(&ok_log_path, &combined).unwrap();

        let lock = WorkspaceLock::acquire(dir.path()).unwrap();
        let err = PatchLogStore::open_with_verified_prefix_locked(
            ok_log_path,
            combined.len() - (schema::encode(&forged_entry).unwrap().len() + 1),
            &prefix_sha,
            1,
            &e0.entry_hash,
            Some(&reg),
            &lock,
        )
        .unwrap_err();
        assert!(
            err.contains("missing required ML-DSA-87 signature"),
            "verified-prefix fast path must verify suffix signatures: {err}"
        );
    }

    #[test]
    fn canonical_serialization_fails_closed_and_enforces_distinct_domain_tags() {
        struct FailingSerializer;
        impl Serialize for FailingSerializer {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("injected serialization failure"))
            }
        }

        let err = canonical_domain_payload(b"ket-test-v1:", &FailingSerializer).unwrap_err();
        assert!(err.contains("injected serialization failure"), "{err}");

        let mut non_string_key_map = BTreeMap::new();
        non_string_key_map.insert((1u32, 2u32), "bad");
        let map_err = canonical_domain_payload(b"ket-test-v1:", &non_string_key_map).unwrap_err();
        assert!(map_err.contains("Canonical serialization failed"), "{map_err}");

        let empty_tag_err = canonical_domain_payload(b"", &serde_json::json!({"a": 1})).unwrap_err();
        assert!(empty_tag_err.contains("domain-separation tag"), "{empty_tag_err}");

        let kp = ActorKeyPair::generate("alice").unwrap();
        let patch = sample_patch("p_dom", "alice", "fn_a");
        let digest = patch_digest_sha512(&patch).unwrap();
        assert_eq!(digest.len(), 128);

        let auth = LandingAuthorization {
            version: 1,
            patch_digest_sha512: digest,
            workspace_id: "ws-1".to_string(),
            target_track: "prod".to_string(),
            solve_mode: "immediate".to_string(),
            cosigner_id: None,
            cosignature: None,
        };
        let cert = ShortLivedCert {
            cert_id: "c-1".to_string(),
            actor_id: "alice".to_string(),
            issuer_id: "ca".to_string(),
            not_before: 10,
            not_after: 20,
            subject_public_key_b64: kp.public_key_b64,
            allowed_nodes: vec!["*".to_string()],
            scope: None,
            issuer_cert_id: None,
            issuer_signature: None,
        };
        let crl = SignedCrl {
            version: 1,
            issuer_id: "ca".to_string(),
            sequence: 1,
            issued_at: 10,
            next_update: 20,
            entries: vec![],
            issuer_signature: None,
        };

        let tagged_payloads: Vec<(&[u8], Vec<u8>)> = vec![
            (b"ket-patch-v1:", canonical_patch_payload(&patch).unwrap()),
            (b"ket-cert-v1:", canonical_cert_payload(&cert).unwrap()),
            (b"ket-crl-v1:", canonical_crl_payload(&crl).unwrap()),
            (
                b"ket-landing-approval-v1:",
                canonical_landing_approval_payload(&auth, "bob").unwrap(),
            ),
            (
                b"ket-rpc-action-v1:",
                canonical_rpc_action_payload(
                    "ket_solve",
                    "ws-1",
                    "F0",
                    "alice",
                    &serde_json::json!({}),
                    "n1",
                    100,
                )
                .unwrap(),
            ),
            (
                b"ket-proposal-approve-v2:",
                canonical_proposal_approval_payload(
                    "ws-1", "slug", "prod", "F0", "digest", "bob", None, "n2", 100,
                )
                .unwrap(),
            ),
            (
                b"ket-read-v1:",
                canonical_read_payload("alice", "fn_a", 100).unwrap(),
            ),
            (
                b"ket-http-pop-v1:",
                canonical_cert_pop_payload("GET", "/v1", "sha", "c-1", 100, "n3").unwrap(),
            ),
        ];

        let mut seen_tags: BTreeSet<&[u8]> = BTreeSet::new();
        for (tag, payload) in tagged_payloads {
            assert!(seen_tags.insert(tag), "duplicate domain tag {tag:?}");
            assert!(
                payload.starts_with(tag) && payload.len() > tag.len(),
                "payload must start with domain tag and contain non-empty JSON body"
            );
        }
    }

    #[test]
    fn org_capability_policy_enforces_glob_track_ceilings() {
        assert!(allows_pattern(&["*-prod".to_string()], "eu-prod"));
        assert!(allows_pattern(&["*-prod".to_string()], "us-prod"));
        assert!(!allows_pattern(&["*-prod".to_string()], "staging"));
        assert!(allows_pattern(&["prod*".to_string()], "prod"));
        assert!(allows_pattern(&["prod*".to_string()], "prod-eu"));
        assert!(patterns_attenuate(
            &["*-prod".to_string()],
            &["eu-prod".to_string(), "us-*-prod".to_string()]
        ));
        assert!(!patterns_attenuate(
            &["*-prod".to_string()],
            &["prod*".to_string()]
        ));

        let mut org = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
        org.track_policies.push(OrgTrackPolicyRule {
            track_pattern: "*-prod".to_string(),
            require_approval: true,
            min_verification_tier: ket_core::VerificationTier::RunnerAttested,
            require_protected: true,
            required_integrate_from: vec!["canary".to_string(), "qa".to_string()],
            forbid_disabled_secret_scope: true,
        });

        let weak_cfg: ket_core::TracksConfig = serde_json::from_value(serde_json::json!({
            "defaultLanding": "dev",
            "defaultProposalBase": "eu-prod",
            "definitions": {
                "dev": { "requireApproval": false },
                "canary": { "integrateFrom": ["dev"], "requireApproval": false },
                "eu-prod": {
                    "integrateFrom": ["canary"],
                    "requireApproval": false,
                    "minVerificationTier": "runner_attested",
                    "protected": true
                }
            }
        }))
        .unwrap();
        let err = org
            .validate_tracks_config("payments", &weak_cfg, &["*".to_string()])
            .unwrap_err();
        assert!(err.contains("requireApproval=true"), "{err}");

        let weak_tier_cfg: ket_core::TracksConfig = serde_json::from_value(serde_json::json!({
            "defaultLanding": "dev",
            "defaultProposalBase": "eu-prod",
            "definitions": {
                "dev": { "requireApproval": false },
                "canary": { "integrateFrom": ["dev"], "requireApproval": false },
                "eu-prod": {
                    "integrateFrom": ["canary"],
                    "requireApproval": true,
                    "minVerificationTier": "self_attested",
                    "protected": true
                }
            }
        }))
        .unwrap();
        let err = org
            .validate_tracks_config("payments", &weak_tier_cfg, &["*".to_string()])
            .unwrap_err();
        assert!(err.contains("minVerificationTier"), "{err}");

        let valid_cfg: ket_core::TracksConfig = serde_json::from_value(serde_json::json!({
            "defaultLanding": "dev",
            "defaultProposalBase": "eu-prod",
            "definitions": {
                "dev": { "requireApproval": false },
                "canary": { "integrateFrom": ["dev"], "requireApproval": false },
                "eu-prod": {
                    "integrateFrom": ["canary"],
                    "requireApproval": true,
                    "minVerificationTier": "runner_attested",
                    "secretScope": "secrets/eu-prod",
                    "protected": true
                }
            }
        }))
        .unwrap();
        org.validate_tracks_config("payments", &valid_cfg, &["*".to_string()])
            .unwrap();
    }
}
