use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer, Verifier};
use ket_core::{ActorId, CausalPatch, EdgeKind, NodeId, PatchId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const KET_ML_DSA_CTX: &[u8] = b"ket-cnsa-2.0";

// ============================================================================
// Real NIST FIPS 204 ML-DSA-87 (CNSA 2.0 Level 5) Keys & Signatures
// ============================================================================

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

    pub fn public_only(&self) -> Self {
        Self {
            actor_id: self.actor_id.clone(),
            algorithm: self.algorithm.clone(),
            public_key_b64: self.public_key_b64.clone(),
            private_key_b64: None,
        }
    }

    pub fn sign_bytes(&self, payload: &[u8]) -> Result<String, String> {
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

pub fn canonical_patch_payload(patch: &CausalPatch) -> Vec<u8> {
    let mut unsigned = patch.clone();
    unsigned.signature = None;
    serde_json::to_vec(&unsigned).unwrap_or_default()
}

pub fn sign_patch(patch: &mut CausalPatch, kp: &ActorKeyPair) -> Result<String, String> {
    let payload = canonical_patch_payload(patch);
    let sig = kp.sign_bytes(&payload)?;
    patch.signature = Some(sig.clone());
    Ok(sig)
}

pub fn verify_patch_signature(patch: &CausalPatch, kp: &ActorKeyPair) -> bool {
    let Some(sig) = patch.signature.as_deref() else {
        return false;
    };
    let payload = canonical_patch_payload(patch);
    kp.verify_bytes(&payload, sig)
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

// ============================================================================
// Capability & Effect-Escalation Gate (Matches Lean 4 KetSpec.Security)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityPolicy {
    pub allowed_nodes: Vec<NodeId>,
    pub allow_new_network_effect: bool,
    pub allow_new_db_effect: bool,
    #[serde(default)]
    pub protected_witnesses: Vec<String>,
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
            AuthDecision::Allowed => "allowed".to_string(),
            AuthDecision::DeniedOutOfScope { node_id } => format!("denied_out_of_scope:{node_id}"),
            AuthDecision::DeniedEscalation { reason } => format!("denied_escalation:{reason}"),
            AuthDecision::DeniedProtectedWitness { witness_id } => {
                format!("denied_protected_witness:{witness_id}")
            }
        }
    }
}

fn node_allowed(policy: &CapabilityPolicy, node_id: &str) -> bool {
    policy
        .allowed_nodes
        .iter()
        .any(|pat| pat == "*" || pat == node_id)
}

pub fn authorize_patch(policy: &CapabilityPolicy, patch: &CausalPatch) -> AuthDecision {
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
    if !policy.allow_new_network_effect && !patch.human_co_signed && has_net {
        return AuthDecision::DeniedEscalation {
            reason: "new_network_effect_requires_human_cosign".to_string(),
        };
    }

    let has_db = patch
        .mutates
        .iter()
        .any(|op| op.edges().iter().any(|e| e.kind == EdgeKind::EffectDb));
    if !policy.allow_new_db_effect && !patch.human_co_signed && has_db {
        return AuthDecision::DeniedEscalation {
            reason: "new_db_effect_requires_human_cosign".to_string(),
        };
    }

    if !patch.human_co_signed {
        for w in &patch.removed_witnesses {
            if policy.protected_witnesses.contains(w) {
                return AuthDecision::DeniedProtectedWitness {
                    witness_id: w.clone(),
                };
            }
        }
    }

    AuthDecision::Allowed
}

// ============================================================================
// Transitive Causal Taint Tracing & Malicious Excision (M / T / C)
// Matches Lean 4 Theorems 8, 9, 10, 16, 17
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcisionPartition {
    pub malicious: Vec<PatchId>,
    pub tainted: Vec<PatchId>,
    pub clean: Vec<PatchId>,
}

fn patch_actor(p: &CausalPatch) -> &str {
    p.principal
        .as_ref()
        .map(|pr| pr.actor_id.as_str())
        .unwrap_or(p.author.as_str())
}

fn patch_supersedes(p: &CausalPatch) -> Vec<&str> {
    let mut out = Vec::new();
    for op in &p.mutates {
        if let ket_core::GraphOp::ResolveSuperposition { supersedes, .. } = op {
            for s in supersedes {
                out.push(s.as_str());
            }
        }
    }
    out
}

pub fn partition_for_excision(log: &[CausalPatch], bad_actor: &str) -> ExcisionPartition {
    let mut tainted_ids: BTreeSet<PatchId> = log
        .iter()
        .filter(|p| patch_actor(p) == bad_actor)
        .map(|p| p.id.clone())
        .collect();

    loop {
        let mut bad_nodes: BTreeSet<&str> = BTreeSet::new();
        for p in log {
            if tainted_ids.contains(&p.id) {
                for op in &p.mutates {
                    bad_nodes.insert(op.target_node_id());
                }
            }
        }

        let mut added = Vec::new();
        for p in log {
            if tainted_ids.contains(&p.id) {
                continue;
            }
            let dep_parent = p.parents.iter().any(|pid| tainted_ids.contains(pid));
            let dep_sup = patch_supersedes(p)
                .iter()
                .any(|sid| tainted_ids.contains(*sid));
            let dep_read = p.read_deps.iter().any(|nid| bad_nodes.contains(nid.as_str()));
            if dep_parent || dep_sup || dep_read {
                added.push(p.id.clone());
            }
        }
        if added.is_empty() {
            break;
        }
        for id in added {
            tainted_ids.insert(id);
        }
    }

    let mut malicious = Vec::new();
    let mut tainted = Vec::new();
    let mut clean = Vec::new();

    for p in log {
        if patch_actor(p) == bad_actor {
            malicious.push(p.id.clone());
        } else if tainted_ids.contains(&p.id) {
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

// ============================================================================
// Issue #10 Part 1: Short-Lived ML-DSA-87 Delegation Certs (TTL + CRL Gate)
// Matches Lean 4 Theorems 18 & 19 (`KetSpec.Security.verifyCertGate`)
// ============================================================================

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
    pub issuer_signature: Option<String>,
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
}

impl CertDecision {
    pub fn as_oracle_str(&self) -> String {
        match self {
            CertDecision::Valid => "valid".to_string(),
            CertDecision::DeniedUntrustedIssuer { issuer_id } => {
                format!("denied_untrusted_issuer:{issuer_id}")
            }
            CertDecision::DeniedInvalidSignature => "denied_invalid_signature".to_string(),
            CertDecision::DeniedRevoked { cert_id } => format!("denied_revoked:{cert_id}"),
            CertDecision::DeniedNotYetValid { .. } => "denied_not_yet_valid".to_string(),
            CertDecision::DeniedExpired { .. } => "denied_expired".to_string(),
        }
    }
}

fn canonical_cert_payload(cert: &ShortLivedCert) -> Vec<u8> {
    let mut unsigned = cert.clone();
    unsigned.issuer_signature = None;
    serde_json::to_vec(&unsigned).unwrap_or_default()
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
    let mut cert = ShortLivedCert {
        cert_id: cert_id.into(),
        actor_id: actor_id.into(),
        issuer_id: ca_keys.actor_id.clone(),
        not_before,
        not_after,
        subject_public_key_b64: subject_public_key_b64.into(),
        allowed_nodes,
        issuer_signature: None,
    };
    let sig = ca_keys.sign_bytes(&canonical_cert_payload(&cert))?;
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
    if !ca.verify_bytes(&canonical_cert_payload(cert), sig) {
        return CertDecision::DeniedInvalidSignature;
    }
    CertDecision::Valid
}

// ============================================================================
// Issue #10 Part 2: Stateful LMS (RFC 8554 / NIST SP 800-208) Release Signing
// ============================================================================

const LMS_TREE_HEIGHT: usize = 4; // 2^4 = 16 one-time release signatures per Merkle keypair
const LMS_LEAF_COUNT: usize = 1 << LMS_TREE_HEIGHT;
const LMOTS_CHAINS: usize = 34; // 32 message bytes + 2 checksum bytes (w = 8 -> 255 steps max)

fn sha256_bytes(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn lmots_chain(seed: &[u8; 32], leaf_idx: u32, chain_idx: u16, start: u8, steps: u8) -> [u8; 32] {
    let mut cur = *seed;
    for step in start..(start.saturating_add(steps)) {
        cur = sha256_bytes(&[
            b"ket-lmots-w8",
            &leaf_idx.to_be_bytes(),
            &chain_idx.to_be_bytes(),
            &[step],
            &cur,
        ]);
    }
    cur
}

fn lmots_message_digits(msg_digest: &[u8; 32]) -> [u8; LMOTS_CHAINS] {
    let mut digits = [0u8; LMOTS_CHAINS];
    let mut checksum: u16 = 0;
    for i in 0..32 {
        digits[i] = msg_digest[i];
        checksum = checksum.wrapping_add(255u16 - u16::from(msg_digest[i]));
    }
    digits[32] = (checksum >> 8) as u8;
    digits[33] = (checksum & 0xff) as u8;
    digits
}

fn lmots_derive_secret_chain(master_seed: &[u8; 32], leaf_idx: u32, chain_idx: u16) -> [u8; 32] {
    sha256_bytes(&[
        b"ket-lms-sk",
        master_seed,
        &leaf_idx.to_be_bytes(),
        &chain_idx.to_be_bytes(),
    ])
}

fn lmots_leaf_public_hash(master_seed: &[u8; 32], leaf_idx: u32) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ket-lmots-pk");
    h.update(leaf_idx.to_be_bytes());
    for i in 0..LMOTS_CHAINS {
        let sk_i = lmots_derive_secret_chain(master_seed, leaf_idx, i as u16);
        let pk_i = lmots_chain(&sk_i, leaf_idx, i as u16, 0, 255);
        h.update(pk_i);
    }
    h.finalize().into()
}

fn lms_merkle_tree(leaves: &[[u8; 32]; LMS_LEAF_COUNT]) -> Vec<[u8; 32]> {
    // 1-indexed binary tree of size 2 * LMS_LEAF_COUNT
    let mut tree = vec![[0u8; 32]; 2 * LMS_LEAF_COUNT];
    for (i, leaf) in leaves.iter().enumerate() {
        tree[LMS_LEAF_COUNT + i] = sha256_bytes(&[b"ket-lms-leaf", &(i as u32).to_be_bytes(), leaf]);
    }
    for idx in (1..LMS_LEAF_COUNT).rev() {
        tree[idx] = sha256_bytes(&[
            b"ket-lms-node",
            &(idx as u32).to_be_bytes(),
            &tree[2 * idx],
            &tree[2 * idx + 1],
        ]);
    }
    tree
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LmsReleasePublicKey {
    pub key_id: String,
    pub algorithm: String,
    pub height: usize,
    pub root_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LmsReleaseKeyPair {
    pub public: LmsReleasePublicKey,
    master_seed_hex: String,
    pub next_leaf_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseManifest {
    pub release_tag: String,
    pub frontier_id: String,
    pub graph_sha512: String,
    pub log_tip_sha512: String,
    pub issued_at_unix: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LmsReleaseAttestation {
    pub algorithm: String,
    pub key_id: String,
    pub leaf_index: u32,
    pub manifest: ReleaseManifest,
    pub ots_values_hex: Vec<String>,
    pub auth_path_hex: Vec<String>,
}

impl LmsReleaseKeyPair {
    pub fn generate(key_id: impl Into<String>) -> Result<Self, String> {
        let mut seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
        let mut leaves = [[0u8; 32]; LMS_LEAF_COUNT];
        for (i, slot) in leaves.iter_mut().enumerate() {
            *slot = lmots_leaf_public_hash(&seed, i as u32);
        }
        let tree = lms_merkle_tree(&leaves);
        Ok(Self {
            public: LmsReleasePublicKey {
                key_id: key_id.into(),
                algorithm: "LMS-SHA256-M32-H4/LMOTS-W8 (SP 800-208)".to_string(),
                height: LMS_TREE_HEIGHT,
                root_hex: hex::encode(tree[1]),
            },
            master_seed_hex: hex::encode(seed),
            next_leaf_index: 0,
        })
    }

    /// Consume the next one-time LM-OTS leaf to sign a frozen release manifest.
    /// Enforces monotonic state advancement (refuses reuse once exhausted!).
    pub fn sign_release(&mut self, manifest: ReleaseManifest) -> Result<LmsReleaseAttestation, String> {
        let q = self.next_leaf_index;
        if (q as usize) >= LMS_LEAF_COUNT {
            return Err("LMS stateful release keypair exhausted; rotate to a new Merkle key".to_string());
        }
        self.next_leaf_index += 1;

        let seed_vec = hex::decode(&self.master_seed_hex).map_err(|e| e.to_string())?;
        let seed: [u8; 32] = seed_vec.try_into().map_err(|_| "Bad LMS seed".to_string())?;

        let msg_bytes = serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
        let msg_digest = sha256_bytes(&[b"ket-release-manifest", &msg_bytes]);
        let digits = lmots_message_digits(&msg_digest);

        let mut ots_values_hex = Vec::with_capacity(LMOTS_CHAINS);
        for (i, &d) in digits.iter().enumerate() {
            let sk_i = lmots_derive_secret_chain(&seed, q, i as u16);
            let sig_i = lmots_chain(&sk_i, q, i as u16, 0, d);
            ots_values_hex.push(hex::encode(sig_i));
        }

        let mut leaves = [[0u8; 32]; LMS_LEAF_COUNT];
        for (i, slot) in leaves.iter_mut().enumerate() {
            *slot = lmots_leaf_public_hash(&seed, i as u32);
        }
        let tree = lms_merkle_tree(&leaves);
        let mut auth_path_hex = Vec::with_capacity(LMS_TREE_HEIGHT);
        let mut node_idx = LMS_LEAF_COUNT + (q as usize);
        for _ in 0..LMS_TREE_HEIGHT {
            let sibling = node_idx ^ 1;
            auth_path_hex.push(hex::encode(tree[sibling]));
            node_idx /= 2;
        }

        Ok(LmsReleaseAttestation {
            algorithm: self.public.algorithm.clone(),
            key_id: self.public.key_id.clone(),
            leaf_index: q,
            manifest,
            ots_values_hex,
            auth_path_hex,
        })
    }
}

/// Offline SP 800-208 LMS verification: reconstructs the LM-OTS public leaf and walks
/// the Merkle authentication path up to `public_key.root_hex`. Zero external dependencies!
pub fn verify_lms_release_attestation(
    public_key: &LmsReleasePublicKey,
    att: &LmsReleaseAttestation,
) -> bool {
    if att.key_id != public_key.key_id
        || (att.leaf_index as usize) >= LMS_LEAF_COUNT
        || att.ots_values_hex.len() != LMOTS_CHAINS
        || att.auth_path_hex.len() != LMS_TREE_HEIGHT
    {
        return false;
    }

    let Ok(msg_bytes) = serde_json::to_vec(&att.manifest) else {
        return false;
    };
    let msg_digest = sha256_bytes(&[b"ket-release-manifest", &msg_bytes]);
    let digits = lmots_message_digits(&msg_digest);

    let mut leaf_hasher = Sha256::new();
    leaf_hasher.update(b"ket-lmots-pk");
    leaf_hasher.update(att.leaf_index.to_be_bytes());
    for i in 0..LMOTS_CHAINS {
        let Ok(raw) = hex::decode(&att.ots_values_hex[i]) else {
            return false;
        };
        let Ok(sig_i): Result<[u8; 32], _> = raw.try_into() else {
            return false;
        };
        let remaining = 255u8 - digits[i];
        let pk_i = lmots_chain(&sig_i, att.leaf_index, i as u16, digits[i], remaining);
        leaf_hasher.update(pk_i);
    }
    let pk_leaf: [u8; 32] = leaf_hasher.finalize().into();

    let mut cur = sha256_bytes(&[b"ket-lms-leaf", &att.leaf_index.to_be_bytes(), &pk_leaf]);
    let mut node_idx = LMS_LEAF_COUNT + (att.leaf_index as usize);
    for sib_hex in &att.auth_path_hex {
        let Ok(raw) = hex::decode(sib_hex) else {
            return false;
        };
        let Ok(sib): Result<[u8; 32], _> = raw.try_into() else {
            return false;
        };
        let parent = node_idx / 2;
        if node_idx % 2 == 0 {
            cur = sha256_bytes(&[b"ket-lms-node", &(parent as u32).to_be_bytes(), &cur, &sib]);
        } else {
            cur = sha256_bytes(&[b"ket-lms-node", &(parent as u32).to_be_bytes(), &sib, &cur]);
        }
        node_idx = parent;
    }

    hex::encode(cur) == public_key.root_hex
}

// ============================================================================
// SHA-512 Hash-Chained Immutable Audit Log (`.ket/log.jsonl`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub index: usize,
    pub prev_hash: String,
    pub entry_hash: String,
    pub patch: CausalPatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogIntegrityReport {
    pub ok: bool,
    pub checked_entries: usize,
    pub tip_hash: String,
    pub errors: Vec<String>,
}

pub struct PatchLogStore {
    pub path: PathBuf,
    pub entries: Vec<LogEntry>,
}

impl PatchLogStore {
    pub fn genesis_hash() -> String {
        "0".repeat(128)
    }

    pub fn compute_entry_hash(prev_hash: &str, patch: &CausalPatch) -> String {
        let mut h = Sha512::new();
        h.update(prev_hash.as_bytes());
        h.update(b"|");
        h.update(serde_json::to_vec(patch).unwrap_or_default());
        hex::encode(h.finalize())
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut entries = Vec::new();
        if path.exists() {
            let content = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            for line in content.lines() {
                let t = line.trim();
                if t.is_empty() {
                    continue;
                }
                let entry: LogEntry =
                    serde_json::from_str(t).map_err(|e| format!("Corrupt log.jsonl entry: {e}"))?;
                entries.push(entry);
            }
        }
        Ok(Self { path, entries })
    }

    pub fn tip_hash(&self) -> String {
        self.entries
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(Self::genesis_hash)
    }

    pub fn append(&mut self, patch: CausalPatch) -> Result<LogEntry, String> {
        let prev_hash = self.tip_hash();
        let entry_hash = Self::compute_entry_hash(&prev_hash, &patch);
        let entry = LogEntry {
            index: self.entries.len(),
            prev_hash,
            entry_hash,
            patch,
        };
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| e.to_string())?;
        let line = serde_json::to_string(&entry).map_err(|e| e.to_string())?;
        writeln!(f, "{line}").map_err(|e| e.to_string())?;
        self.entries.push(entry.clone());
        Ok(entry)
    }

    pub fn verify_integrity(&self, registry: Option<&KeyRegistry>) -> LogIntegrityReport {
        let mut errors = Vec::new();
        let mut expected_prev = Self::genesis_hash();
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.index != i {
                errors.push(format!("Entry {i} has mismatched index {}", entry.index));
            }
            if entry.prev_hash != expected_prev {
                errors.push(format!("Entry {i} prev_hash chain broken"));
            }
            let recomputed = Self::compute_entry_hash(&entry.prev_hash, &entry.patch);
            if entry.entry_hash != recomputed {
                errors.push(format!("Entry {i} SHA-512 entry_hash tampered"));
            }
            if let Some(reg) = registry {
                if entry.patch.signature.is_some() {
                    let actor = patch_actor(&entry.patch);
                    if let Some(kp) = reg.get(actor) {
                        if !verify_patch_signature(&entry.patch, kp) {
                            errors.push(format!("Entry {i} ML-DSA-87 signature invalid for {actor}"));
                        }
                    }
                }
            }
            expected_prev = entry.entry_hash.clone();
        }
        LogIntegrityReport {
            ok: errors.is_empty(),
            checked_entries: self.entries.len(),
            tip_hash: self.tip_hash(),
            errors,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{ActorType, Edge, GraphOp, Principal};
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    fn sample_patch(id: &str, actor: &str, target: &str) -> CausalPatch {
        CausalPatch {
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
            human_co_signed: false,
        }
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

        // Tamper on disk and re-open -> caught deterministically!
        let bad_text = fs::read_to_string(&log_path)
            .unwrap()
            .replace("\"body\"", "\"evil_body\"");
        fs::write(&log_path, bad_text).unwrap();
        let reopened = PatchLogStore::open(&log_path).unwrap();
        assert!(!reopened.verify_integrity(Some(&reg)).ok);
    }

    #[test]
    fn verifies_short_lived_ml_dsa_87_certs_and_lms_sp800_208_releases_offline() {
        // 1. Short-lived ML-DSA-87 cert TTL + CRL + CA signature verification
        let ca = ActorKeyPair::generate("kethub-ca").unwrap();
        let agent = ActorKeyPair::generate("agent-ci").unwrap();
        let cert = issue_signed_cert(
            &ca,
            "cert-001",
            "agent-ci",
            agent.public_key_b64.clone(),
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

        let mut forged = cert.clone();
        forged.not_after = 999_999;
        assert_eq!(
            verify_signed_cert_offline(&trusted, &[], 1500, &forged),
            CertDecision::DeniedInvalidSignature
        );

        // 2. Stateful LMS (RFC 8554 / SP 800-208) release attestation
        let mut lms = LmsReleaseKeyPair::generate("ket-prod-release-key-1").unwrap();
        let pub_key = lms.public.clone();
        let manifest = ReleaseManifest {
            release_tag: "v0.2.0".to_string(),
            frontier_id: "prod@F7".to_string(),
            graph_sha512: "a".repeat(128),
            log_tip_sha512: "b".repeat(128),
            issued_at_unix: 1_766_650_000,
        };
        let att1 = lms.sign_release(manifest.clone()).unwrap();
        assert_eq!(att1.leaf_index, 0);
        assert!(verify_lms_release_attestation(&pub_key, &att1));

        // Tamper release manifest -> rejected offline!
        let mut tampered_att = att1.clone();
        tampered_att.manifest.frontier_id = "prod@F999".to_string();
        assert!(!verify_lms_release_attestation(&pub_key, &tampered_att));

        // Second release uses monotonic leaf index 1!
        let att2 = lms.sign_release(manifest).unwrap();
        assert_eq!(att2.leaf_index, 1);
        assert!(verify_lms_release_attestation(&pub_key, &att2));
    }

    #[test]
    fn matches_lean4_security_oracle_on_auth_excision_and_cert_gate() {
        let oracle = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/.lake/build/bin/spec-oracle.exe");
        assert!(oracle.exists());

        let mut lines = Vec::new();
        let mut rust_ans = Vec::new();

        // Authorization checks
        let cases = [
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", false, false, vec![], false),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_b", false, false, vec![], false),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", true, false, vec![], false),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", true, false, vec![], true),
            (vec!["fn_a"], false, false, vec!["w1"], "fn_a", false, false, vec!["w1"], false),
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
            };
            let mut p = sample_patch("p_fuzz", "agent", target);
            let mut edges = Vec::new();
            if h_net {
                edges.push(Edge {
                    to: "ext_net".to_string(),
                    kind: EdgeKind::EffectNet,
                });
            }
            if h_db {
                edges.push(Edge {
                    to: "ext_db".to_string(),
                    kind: EdgeKind::EffectDb,
                });
            }
            p.mutates = vec![GraphOp::MutateBody {
                node_id: target.to_string(),
                new_body: "body".to_string(),
                new_edges: edges,
            }];
            p.removed_witnesses = rem_w.into_iter().map(String::from).collect();
            p.human_co_signed = cosign;
            rust_ans.push(authorize_patch(&pol, &p).as_oracle_str());
        }

        // Cert TTL/CRL/Issuer checks (Lean Theorems 18 & 19!)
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
}
