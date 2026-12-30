//! Post-quantum CNSA 2.0 envelope encryption (`ML-KEM-1024` + `HKDF-SHA-512` + `AES-256-GCM`).
//!
//! Pairs principals' `ML-DSA-87` signing identities with cryptographically bound `ML-KEM-1024`
//! encryption keypairs, manages named confidentiality scopes with versioned 256-bit DEKs inside
//! a signed [`KeyringManifest`], and encrypts per-object secret envelopes with strict AAD binding.

pub mod custody;
use crate::{canonical_domain_payload, ActorKeyPair, KeyRegistry};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use custody::{ExternalWrap, KeyEvent, RecoveryGroup};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use ket_core::{
    hash_contract, opaque_scope_aad_contract_hash, validate_scope_id, ActorId, BodyOnlyPlaintext,
    ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, NodeId, NodeKind,
    OpaqueNodePlaintext, PatchId, SecretEnvelopeAad, SemanticNode, OPAQUE_SCOPE_LANGUAGE,
    OPAQUE_SCOPE_MODULE, SECRET_ENVELOPE_ALGORITHM,
};
use rand_core::{OsRng, RngCore};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::hkdf::{KeyType, Salt, HKDF_SHA512};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::fmt;

/// Algorithm identifier for FIPS 203 ML-KEM-1024 key encapsulation.
pub const ML_KEM_1024_ALGORITHM: &str = "ML-KEM-1024";

/// Byte length of scope Data Encryption Keys (256-bit AES-GCM keys).
pub const DEK_LEN: usize = 32;

struct Aes256KeyType;

impl KeyType for Aes256KeyType {
    fn len(&self) -> usize {
        DEK_LEN
    }
}

/// In-memory 256-bit Data Encryption Key for a confidentiality scope epoch.
///
/// Redacts key bytes in `Debug` output and overwrites key memory on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct ScopeDek {
    bytes: [u8; DEK_LEN],
}

impl fmt::Debug for ScopeDek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScopeDek([REDACTED])")
    }
}

impl Drop for ScopeDek {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.bytes);
    }
}

impl ScopeDek {
    /// Generate a cryptographically random 256-bit scope DEK using `OsRng`.
    pub fn generate() -> Result<Self, String> {
        let mut bytes = [0u8; DEK_LEN];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|e| format!("Failed to generate scope DEK: {e}"))?;
        Ok(Self { bytes })
    }

    /// Wrap an existing 32-byte key slice as a [`ScopeDek`].
    pub const fn from_bytes(bytes: [u8; DEK_LEN]) -> Self {
        Self { bytes }
    }

    /// Borrow the raw 32-byte DEK material for key derivation or wrapping.
    pub const fn as_bytes(&self) -> &[u8; DEK_LEN] {
        &self.bytes
    }
}

/// Principal `ML-KEM-1024` encryption keypair cryptographically bound by the actor's
/// `ML-DSA-87` signing identity to prevent key substitution attacks.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActorEncryptionKeyPair {
    pub actor_id: ActorId,
    pub algorithm: String,
    pub encapsulation_key_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decapsulation_key_b64: Option<String>,
    pub signer_public_key_b64: String,
    pub binding_signature: String,
}

impl fmt::Debug for ActorEncryptionKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActorEncryptionKeyPair")
            .field("actor_id", &self.actor_id)
            .field("algorithm", &self.algorithm)
            .field("encapsulation_key_b64", &self.encapsulation_key_b64)
            .field(
                "decapsulation_key_b64",
                &self.decapsulation_key_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("signer_public_key_b64", &self.signer_public_key_b64)
            .field("binding_signature", &self.binding_signature)
            .finish()
    }
}

/// Canonical domain-separated payload binding an actor's `ML-KEM-1024` encapsulation key
/// to its `ML-DSA-87` public signing key.
pub fn canonical_kem_binding_payload(
    actor_id: &str,
    algorithm: &str,
    encapsulation_key_b64: &str,
    signer_public_key_b64: &str,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": 1,
        "actorId": actor_id,
        "algorithm": algorithm,
        "encapsulationKeyB64": encapsulation_key_b64,
        "signerPublicKeyB64": signer_public_key_b64,
    });
    canonical_domain_payload(b"ket-ml-kem-1024-binding-v1:", &body)
}

impl ActorEncryptionKeyPair {
    /// Generate a fresh `ML-KEM-1024` keypair and cryptographically bind its public
    /// encapsulation key using `signing_kp`'s `ML-DSA-87` private key.
    pub fn generate_bound(signing_kp: &ActorKeyPair) -> Result<Self, String> {
        signing_kp.validate_public()?;
        if signing_kp.private_key_b64.is_none() {
            return Err(format!(
                "Cannot bind ML-KEM-1024 key without ML-DSA-87 private key for '{}'",
                signing_kp.actor_id
            ));
        }
        let (ek, dk) = ml_kem_1024::KG::try_keygen()
            .map_err(|e| format!("ML-KEM-1024 keygen failed: {e}"))?;
        let encapsulation_key_b64 = B64.encode(ek.into_bytes());
        let decapsulation_key_b64 = Some(B64.encode(dk.into_bytes()));
        let payload = canonical_kem_binding_payload(
            &signing_kp.actor_id,
            ML_KEM_1024_ALGORITHM,
            &encapsulation_key_b64,
            &signing_kp.public_key_b64,
        )?;
        let binding_signature = signing_kp.sign_bytes(&payload)?;
        Ok(Self {
            actor_id: signing_kp.actor_id.clone(),
            algorithm: ML_KEM_1024_ALGORITHM.to_string(),
            encapsulation_key_b64,
            decapsulation_key_b64,
            signer_public_key_b64: signing_kp.public_key_b64.clone(),
            binding_signature,
        })
    }

    /// Return a public-only copy safe for sharing and embedding in [`KeyringManifest`].
    pub fn public_only(&self) -> Self {
        Self {
            actor_id: self.actor_id.clone(),
            algorithm: self.algorithm.clone(),
            encapsulation_key_b64: self.encapsulation_key_b64.clone(),
            decapsulation_key_b64: None,
            signer_public_key_b64: self.signer_public_key_b64.clone(),
            binding_signature: self.binding_signature.clone(),
        }
    }

    /// Decode and validate the FIPS 203 `ML-KEM-1024` public encapsulation key.
    pub fn parse_encaps_key(&self) -> Result<ml_kem_1024::EncapsKey, String> {
        if self.algorithm != ML_KEM_1024_ALGORITHM {
            return Err(format!(
                "Unsupported encryption key algorithm '{}' (expected {ML_KEM_1024_ALGORITHM})",
                self.algorithm
            ));
        }
        let raw = B64
            .decode(&self.encapsulation_key_b64)
            .map_err(|e| format!("Invalid ML-KEM-1024 encapsulation key base64: {e}"))?;
        let arr: [u8; ml_kem_1024::EK_LEN] = raw
            .try_into()
            .map_err(|_| "Invalid ML-KEM-1024 encapsulation key length".to_string())?;
        ml_kem_1024::EncapsKey::try_from_bytes(arr)
            .map_err(|e| format!("Invalid ML-KEM-1024 encapsulation key: {e}"))
    }

    /// Decode and validate the FIPS 203 `ML-KEM-1024` private decapsulation key.
    pub fn parse_decaps_key(&self) -> Result<ml_kem_1024::DecapsKey, String> {
        let dk_b64 = self.decapsulation_key_b64.as_deref().ok_or_else(|| {
            format!(
                "No ML-KEM-1024 decapsulation key available for actor '{}'",
                self.actor_id
            )
        })?;
        let raw = B64
            .decode(dk_b64)
            .map_err(|e| format!("Invalid ML-KEM-1024 decapsulation key base64: {e}"))?;
        let arr: [u8; ml_kem_1024::DK_LEN] = raw
            .try_into()
            .map_err(|_| "Invalid ML-KEM-1024 decapsulation key length".to_string())?;
        ml_kem_1024::DecapsKey::try_from_bytes(arr)
            .map_err(|e| format!("Invalid ML-KEM-1024 decapsulation key: {e}"))
    }

    /// Compute the canonical `SHA-512` fingerprint of this actor's `ML-KEM-1024` encapsulation key.
    pub fn encapsulation_key_sha512(&self) -> Result<String, String> {
        let raw = B64
            .decode(&self.encapsulation_key_b64)
            .map_err(|e| format!("Invalid ML-KEM-1024 encapsulation key base64: {e}"))?;
        if raw.len() != ml_kem_1024::EK_LEN {
            return Err("Invalid ML-KEM-1024 encapsulation key length".into());
        }
        Ok(hex::encode(Sha512::digest(&raw)))
    }

    /// Verify that this `ML-KEM-1024` public key is validly formed and cryptographically bound
    /// to `signer_kp`'s `ML-DSA-87` identity (preventing key substitution).
    pub fn verify_binding(&self, signer_kp: &ActorKeyPair) -> Result<(), String> {
        signer_kp.validate_public()?;
        if self.actor_id.trim().is_empty() || self.actor_id != signer_kp.actor_id {
            return Err(format!(
                "ML-KEM-1024 key actor '{}' does not match ML-DSA-87 signer '{}'",
                self.actor_id, signer_kp.actor_id
            ));
        }
        if self.signer_public_key_b64 != signer_kp.public_key_b64 {
            return Err(format!(
                "ML-KEM-1024 key signerPublicKeyB64 mismatch for actor '{}'",
                self.actor_id
            ));
        }
        let _ = self.parse_encaps_key()?;
        let payload = canonical_kem_binding_payload(
            &self.actor_id,
            &self.algorithm,
            &self.encapsulation_key_b64,
            &self.signer_public_key_b64,
        )?;
        if !signer_kp.verify_bytes(&payload, &self.binding_signature) {
            return Err(format!(
                "Invalid ML-DSA-87 binding signature for ML-KEM-1024 key of '{}'",
                self.actor_id
            ));
        }
        Ok(())
    }
}

/// Scope DEK wrapped to a single authorized principal using `ML-KEM-1024` + `HKDF-SHA-512` + `AES-256-GCM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WrappedDekEntry {
    pub actor_id: ActorId,
    pub recipient_ek_sha512: String,
    pub kem_ciphertext_b64: String,
    pub nonce_b64: String,
    pub wrapped_dek_b64: String,
}

/// Versioned DEK epoch (`DEK_v1`, `DEK_v2`, ...) inside a confidentiality scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeKeyringEpoch {
    pub epoch: u64,
    pub created_at_unix: u64,
    pub created_by: ActorId,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub external: BTreeMap<String, ExternalWrap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery: Option<RecoveryGroup>,
    pub wrapped_deks: BTreeMap<ActorId, WrappedDekEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_actors: Vec<ActorId>,
}

/// Named confidentiality scope (e.g. `secrets/dev`, `secrets/staging`, `secrets/prod`)
/// backed by versioned 256-bit DEKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeKeyring {
    pub scope_id: String,
    pub current_epoch: u64,
    pub epochs: BTreeMap<u64, ScopeKeyringEpoch>,
}

/// Cryptographic erasure tombstone proving that all wrapped DEK entries for a retired
/// or excised confidentiality scope have been permanently destroyed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShreddedScopeRecord {
    pub scope_id: String,
    pub last_epoch: u64,
    #[serde(default)]
    pub destroyed_epochs: Vec<u64>,
    pub shredded_at_unix: u64,
    pub shredded_by: ActorId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Signed repository keyring manifest mapping principals' verified `ML-KEM-1024` public keys
/// and named confidentiality scopes to epoch-versioned wrapped DEKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyringManifest {
    pub version: u32,
    pub workspace_id: String,
    #[serde(default)]
    pub encryption_keys: BTreeMap<ActorId, ActorEncryptionKeyPair>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub previous_keys: BTreeMap<String, ActorEncryptionKeyPair>,
    #[serde(default)]
    pub scopes: BTreeMap<String, ScopeKeyring>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shredded_scopes: BTreeMap<String, ShreddedScopeRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle: Vec<KeyEvent>,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_id: Option<ActorId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

fn feed_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn hkdf_sha512_aes256_key(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; DEK_LEN], String> {
    let salt_obj = Salt::new(HKDF_SHA512, salt);
    let prk = salt_obj.extract(ikm);
    let info_slices = [info];
    let okm = prk
        .expand(&info_slices, Aes256KeyType)
        .map_err(|_| "HKDF-SHA-512 expand failed".to_string())?;
    let mut key = [0u8; DEK_LEN];
    okm.fill(&mut key)
        .map_err(|_| "HKDF-SHA-512 fill failed".to_string())?;
    Ok(key)
}

fn dek_wrap_aad(
    workspace_id: &str,
    scope_id: &str,
    epoch: u64,
    actor_id: &str,
    recipient_ek_sha512: &str,
) -> Result<Vec<u8>, String> {
    let body = serde_json::json!({
        "version": 1,
        "workspaceId": workspace_id,
        "scopeId": scope_id,
        "dekEpoch": epoch,
        "actorId": actor_id,
        "recipientEkSha512": recipient_ek_sha512,
    });
    canonical_domain_payload(b"ket-dek-wrap-aad-v1:", &body)
}

fn dek_wrap_info(
    workspace_id: &str,
    scope_id: &str,
    epoch: u64,
    actor_id: &str,
    recipient_ek_sha512: &str,
) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(b"ket-dek-wrap-key-v1:");
    feed_len_prefixed(&mut info, workspace_id.as_bytes());
    feed_len_prefixed(&mut info, scope_id.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    feed_len_prefixed(&mut info, actor_id.as_bytes());
    feed_len_prefixed(&mut info, recipient_ek_sha512.as_bytes());
    info
}

fn wrap_dek_for_recipient(
    workspace_id: &str,
    scope_id: &str,
    epoch: u64,
    dek: &ScopeDek,
    recipient: &ActorEncryptionKeyPair,
) -> Result<WrappedDekEntry, String> {
    let ek = recipient.parse_encaps_key()?;
    let ek_sha512 = recipient.encapsulation_key_sha512()?;
    let (ss, ct) = ek
        .try_encaps()
        .map_err(|e| format!("ML-KEM-1024 encapsulate failed: {e}"))?;
    let ss_bytes = ss.into_bytes();
    let info = dek_wrap_info(workspace_id, scope_id, epoch, &recipient.actor_id, &ek_sha512);
    let kek_bytes = hkdf_sha512_aes256_key(&ss_bytes, b"ket-ml-kem-1024-dek-salt-v1:", &info)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &kek_bytes)
        .map_err(|_| "AES-256-GCM key initialization failed".to_string())?;
    let sealing_key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| format!("Failed to generate DEK wrap nonce: {e}"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let aad_bytes = dek_wrap_aad(workspace_id, scope_id, epoch, &recipient.actor_id, &ek_sha512)?;
    let mut in_out = dek.as_bytes().to_vec();
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut in_out)
        .map_err(|_| "AES-256-GCM DEK wrapping failed".to_string())?;
    Ok(WrappedDekEntry {
        actor_id: recipient.actor_id.clone(),
        recipient_ek_sha512: ek_sha512,
        kem_ciphertext_b64: B64.encode(ct.into_bytes()),
        nonce_b64: B64.encode(nonce_bytes),
        wrapped_dek_b64: B64.encode(in_out),
    })
}

fn unwrap_dek_for_recipient(
    workspace_id: &str,
    scope_id: &str,
    epoch: u64,
    entry: &WrappedDekEntry,
    recipient: &ActorEncryptionKeyPair,
) -> Result<ScopeDek, String> {
    if entry.actor_id != recipient.actor_id {
        return Err(format!(
            "Wrapped DEK recipient '{}' does not match caller '{}'",
            entry.actor_id, recipient.actor_id
        ));
    }
    let expected_ek_sha512 = recipient.encapsulation_key_sha512()?;
    if entry.recipient_ek_sha512 != expected_ek_sha512 {
        return Err(format!(
            "Wrapped DEK key fingerprint mismatch for actor '{}'",
            recipient.actor_id
        ));
    }
    let dk = recipient.parse_decaps_key()?;
    let ct_raw = B64
        .decode(&entry.kem_ciphertext_b64)
        .map_err(|e| format!("Invalid ML-KEM-1024 ciphertext base64: {e}"))?;
    let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct_raw
        .try_into()
        .map_err(|_| "Invalid ML-KEM-1024 ciphertext length".to_string())?;
    let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| format!("Invalid ML-KEM-1024 ciphertext: {e}"))?;
    let ss = dk
        .try_decaps(&ct)
        .map_err(|e| format!("ML-KEM-1024 decapsulation failed: {e}"))?;
    let ss_bytes = ss.into_bytes();
    let info = dek_wrap_info(
        workspace_id,
        scope_id,
        epoch,
        &recipient.actor_id,
        &expected_ek_sha512,
    );
    let kek_bytes = hkdf_sha512_aes256_key(&ss_bytes, b"ket-ml-kem-1024-dek-salt-v1:", &info)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &kek_bytes)
        .map_err(|_| "AES-256-GCM key initialization failed".to_string())?;
    let opening_key = LessSafeKey::new(unbound);
    let nonce_raw = B64
        .decode(&entry.nonce_b64)
        .map_err(|e| format!("Invalid DEK wrap nonce base64: {e}"))?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_raw
        .try_into()
        .map_err(|_| "Invalid DEK wrap nonce length".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let aad_bytes = dek_wrap_aad(
        workspace_id,
        scope_id,
        epoch,
        &recipient.actor_id,
        &expected_ek_sha512,
    )?;
    let mut in_out = B64
        .decode(&entry.wrapped_dek_b64)
        .map_err(|e| format!("Invalid wrapped DEK base64: {e}"))?;
    let plaintext = opening_key
        .open_in_place(nonce, Aad::from(&aad_bytes), &mut in_out)
        .map_err(|_| "Failed to authenticate or decrypt wrapped scope DEK".to_string())?;
    let dek_arr: [u8; DEK_LEN] = plaintext
        .try_into()
        .map_err(|_| "Unwrapped DEK has invalid length".to_string())?;
    Ok(ScopeDek::from_bytes(dek_arr))
}

impl KeyringManifest {
    /// Create a new unsigned keyring manifest bound to `workspace_id`.
    pub fn new(workspace_id: impl Into<String>, now_unix: u64) -> Self {
        Self {
            version: 1,
            workspace_id: workspace_id.into(),
            encryption_keys: BTreeMap::new(),
            previous_keys: BTreeMap::new(),
            scopes: BTreeMap::new(),
            shredded_scopes: BTreeMap::new(),
            lifecycle: vec![],
            updated_at_unix: now_unix,
            signer_id: None,
            signature: None,
        }
    }

    /// Canonical domain-separated bytes signed by the manifest's `ML-DSA-87` signature.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, String> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        canonical_domain_payload(b"ket-keyring-manifest-v1:", &unsigned)
    }

    /// Sign this keyring manifest with `signer`'s `ML-DSA-87` private key.
    pub fn sign(&mut self, signer: &ActorKeyPair) -> Result<String, String> {
        self.signer_id = Some(signer.actor_id.clone());
        let payload = self.canonical_payload()?;
        let sig = signer.sign_bytes(&payload)?;
        self.signature = Some(sig.clone());
        Ok(sig)
    }

    /// Verify the manifest's `ML-DSA-87` signature, every registered `ML-KEM-1024` binding
    /// signature, and scope epoch structural invariants using ONLY public keys.
    pub fn verify(&self, registry: &KeyRegistry) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "Unsupported keyring manifest version {}",
                self.version
            ));
        }
        if self.workspace_id.trim().is_empty() {
            return Err("Keyring manifest has empty workspaceId".into());
        }
        let signer_id = self
            .signer_id
            .as_deref()
            .ok_or_else(|| "Keyring manifest missing signerId".to_string())?;
        let signature = self
            .signature
            .as_deref()
            .ok_or_else(|| "Keyring manifest missing ML-DSA-87 signature".to_string())?;
        let signer_kp = registry
            .get(signer_id)
            .ok_or_else(|| format!("Unknown keyring manifest signer '{signer_id}'"))?;
        let payload = self.canonical_payload()?;
        if !signer_kp.verify_bytes(&payload, signature) {
            return Err(format!(
                "Invalid ML-DSA-87 signature on keyring manifest for signer '{signer_id}'"
            ));
        }
        KeyEvent::verify_chain(&self.lifecycle, registry)?;
        if self
            .lifecycle
            .first()
            .is_some_and(|e| e.workspace_id != self.workspace_id)
        {
            return Err("Wrong lifecycle workspace".into());
        }
        for (fingerprint, key) in &self.previous_keys {
            if key.decapsulation_key_b64.is_some() || &key.encapsulation_key_sha512()? != fingerprint {
                return Err("Invalid historic encryption key".into());
            }
            key.verify_binding(registry.get(&key.actor_id).ok_or("Unknown historic actor")?)?;
        }
        for (actor_id, enc_kp) in &self.encryption_keys {
            if enc_kp.decapsulation_key_b64.is_some() {
                return Err(format!(
                    "Keyring manifest must never store private decapsulation key for '{actor_id}'"
                ));
            }
            if &enc_kp.actor_id != actor_id {
                return Err(format!(
                    "Keyring manifest actor key mismatch: map key '{actor_id}' vs '{}'",
                    enc_kp.actor_id
                ));
            }
            let actor_signer = registry.get(actor_id).ok_or_else(|| {
                format!("Encryption key actor '{actor_id}' is not in trusted key registry")
            })?;
            enc_kp.verify_binding(actor_signer)?;
        }
        for (scope_id, scope) in &self.scopes {
            validate_scope_id(scope_id)?;
            if &scope.scope_id != scope_id {
                return Err(format!(
                    "Keyring scope key mismatch: '{scope_id}' vs '{}'",
                    scope.scope_id
                ));
            }
            if scope.current_epoch == 0 || !scope.epochs.contains_key(&scope.current_epoch) {
                return Err(format!(
                    "Keyring scope '{scope_id}' has invalid current_epoch {}",
                    scope.current_epoch
                ));
            }
            for (ep_num, ep) in &scope.epochs {
                self.verify_recipients(scope_id, ep, ep.epoch == scope.current_epoch)?;
                if ep.epoch != *ep_num || ep.epoch > scope.current_epoch {
                    return Err(format!(
                        "Keyring scope '{scope_id}' epoch key {ep_num} disagrees with entry {}",
                        ep.epoch
                    ));
                }
            }
        }
        for (scope_id, record) in &self.shredded_scopes {
            validate_scope_id(scope_id)?;
            if &record.scope_id != scope_id {
                return Err(format!(
                    "Shredded scope key mismatch: '{scope_id}' vs '{}'",
                    record.scope_id
                ));
            }
            if self.scopes.contains_key(scope_id) {
                return Err(format!(
                    "Crypto-shredded scope '{scope_id}' must not retain live wrapped DEKs"
                ));
            }
        }
        Ok(())
    }

    /// Verify and register an actor's public `ML-KEM-1024` encryption key bound by `signer_kp`.
    pub fn register_encryption_key(
        &mut self,
        enc_key: &ActorEncryptionKeyPair,
        signer_kp: &ActorKeyPair,
    ) -> Result<(), String> {
        enc_key.verify_binding(signer_kp)?;
        if let Some(old) = self.encryption_keys.get(&enc_key.actor_id) {
            if old.encapsulation_key_b64 != enc_key.encapsulation_key_b64 {
                self.previous_keys.insert(old.encapsulation_key_sha512()?, old.public_only());
            }
        }
        self.encryption_keys
            .insert(enc_key.actor_id.clone(), enc_key.public_only());
        Ok(())
    }

    /// Current epoch number for `scope_id`, if initialized.
    pub fn current_epoch(&self, scope_id: &str) -> Option<u64> {
        self.scopes.get(scope_id).map(|s| s.current_epoch)
    }

    /// Return the sorted list of actors authorized in the current epoch of `scope_id`.
    pub fn authorized_actors(&self, scope_id: &str) -> Vec<ActorId> {
        self.scopes
            .get(scope_id)
            .and_then(|s| s.epochs.get(&s.current_epoch))
            .map_or_default(|ep| ep.wrapped_deks.keys().cloned().collect())
    }

    /// Return `true` if `actor_id` has a wrapped DEK in the current epoch of `scope_id`.
    pub fn is_actor_authorized(&self, scope_id: &str, actor_id: &str) -> bool {
        self.scopes
            .get(scope_id)
            .and_then(|s| s.epochs.get(&s.current_epoch))
            .is_some_and(|ep| ep.wrapped_deks.contains_key(actor_id))
    }

    /// Return `true` if `scope_id` has been crypto-shredded and all wrapped DEK entries destroyed.
    pub fn is_scope_shredded(&self, scope_id: &str) -> bool {
        self.shredded_scopes.contains_key(scope_id)
    }

    /// Create a confidentiality scope at epoch 1 or rotate an existing scope to `epoch + 1`,
    /// wrapping a fresh 256-bit DEK exclusively to `authorized_actors` after verifying every
    /// recipient's `ML-KEM-1024` binding against `registry`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_or_rotate_scope(
        &mut self,
        scope_id: &str,
        authorized_actors: &[ActorId],
        revoked_actors: Vec<ActorId>,
        created_by: &str,
        now_unix: u64,
        registry: &KeyRegistry,
    ) -> Result<(u64, ScopeDek), String> {
        validate_scope_id(scope_id)?;
        if self.shredded_scopes.contains_key(scope_id) {
            return Err(format!(
                "Cannot create or rotate crypto-shredded scope '{scope_id}'"
            ));
        }
        if authorized_actors.is_empty() {
            return Err(format!(
                "Cannot create or rotate scope '{scope_id}' with zero authorized actors"
            ));
        }
        let next_epoch = self
            .current_epoch(scope_id)
            .unwrap_or_default()
            .checked_add(1)
            .ok_or("Epoch overflow")?;
        let recovery = if next_epoch > 1 {
            let old = self.active_epoch(scope_id)?;
            if !old.external.is_empty() {
                return Err("External recipients require provider-aware rotation".into());
            }
            old.recovery.as_ref().map(|g| {
                (
                    g.threshold,
                    g.shares
                        .keys()
                        .filter(|id| !revoked_actors.contains(id))
                        .cloned()
                        .collect::<Vec<_>>(),
                )
            })
        } else {
            None
        };
        let dek = ScopeDek::generate()?;
        let mut wrapped_deks = BTreeMap::new();
        for actor_id in authorized_actors {
            let enc_kp = self.encryption_keys.get(actor_id).ok_or_else(|| {
                format!(
                    "Actor '{actor_id}' has no registered ML-KEM-1024 encryption key in keyring"
                )
            })?;
            let signer_kp = registry
                .get(actor_id)
                .ok_or_else(|| format!("Actor '{actor_id}' is not in trusted key registry"))?;
            enc_kp.verify_binding(signer_kp)?;
            let wrapped =
                wrap_dek_for_recipient(&self.workspace_id, scope_id, next_epoch, &dek, enc_kp)?;
            wrapped_deks.insert(actor_id.clone(), wrapped);
        }
        let epoch_record = ScopeKeyringEpoch {
            epoch: next_epoch,
            created_at_unix: now_unix,
            created_by: created_by.to_string(),
            external: BTreeMap::new(),
            recovery: None,
            wrapped_deks,
            revoked_actors,
        };
        let scope = self
            .scopes
            .entry(scope_id.to_string())
            .or_insert_with(|| ScopeKeyring {
                scope_id: scope_id.to_string(),
                current_epoch: next_epoch,
                epochs: BTreeMap::new(),
            });
        let previous = scope.current_epoch;
        scope.current_epoch = next_epoch;
        scope.epochs.insert(next_epoch, epoch_record);
        if let Some((threshold, members)) = recovery {
            if let Err(err) = self.configure_recovery(scope_id, threshold, &members, &dek) {
                let scope = self.scopes.get_mut(scope_id).ok_or("Missing scope")?;
                scope.epochs.remove(&next_epoch);
                scope.current_epoch = previous;
                return Err(err);
            }
        }
        self.updated_at_unix = now_unix;
        Ok((next_epoch, dek))
    }

    /// Grant `actor_id` access to `scope_id`'s current epoch by wrapping `current_dek` to the
    /// actor's verified `ML-KEM-1024` public key.
    pub fn grant_actor_to_scope(
        &mut self,
        scope_id: &str,
        actor_id: &str,
        current_dek: &ScopeDek,
        registry: &KeyRegistry,
        now_unix: u64,
    ) -> Result<u64, String> {
        validate_scope_id(scope_id)?;
        let enc_kp = self
            .encryption_keys
            .get(actor_id)
            .ok_or_else(|| {
                format!("Actor '{actor_id}' has no registered ML-KEM-1024 encryption key")
            })?
            .clone();
        let signer_kp = registry
            .get(actor_id)
            .ok_or_else(|| format!("Actor '{actor_id}' is not in trusted key registry"))?;
        enc_kp.verify_binding(signer_kp)?;
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or_else(|| format!("Unknown confidentiality scope '{scope_id}'"))?;
        let epoch = scope.current_epoch;
        let wrapped =
            wrap_dek_for_recipient(&self.workspace_id, scope_id, epoch, current_dek, &enc_kp)?;
        let ep = scope
            .epochs
            .get_mut(&epoch)
            .ok_or_else(|| format!("Missing epoch {epoch} for scope '{scope_id}'"))?;
        ep.revoked_actors.retain(|id| id != actor_id);
        ep.wrapped_deks.insert(actor_id.to_string(), wrapped);
        self.updated_at_unix = now_unix;
        Ok(epoch)
    }

    /// Revoke `actor_id` from `scope_id`, rotating the scope DEK to `DEK_v{n+1}` wrapped ONLY to
    /// remaining authorized principals.
    pub fn revoke_actor_from_scope(
        &mut self,
        scope_id: &str,
        actor_id: &str,
        revoked_by: &str,
        now_unix: u64,
        registry: &KeyRegistry,
    ) -> Result<(u64, ScopeDek), String> {
        validate_scope_id(scope_id)?;
        let current_actors = self.authorized_actors(scope_id);
        if !current_actors.iter().any(|a| a == actor_id) {
            return Err(format!(
                "Actor '{actor_id}' is not currently authorized for scope '{scope_id}'"
            ));
        }
        let remaining: Vec<ActorId> = current_actors
            .into_iter()
            .filter(|a| a != actor_id)
            .collect();
        if remaining.is_empty() {
            return Err(format!(
                "Cannot revoke the last remaining principal '{actor_id}' from scope '{scope_id}'"
            ));
        }
        self.create_or_rotate_scope(
            scope_id,
            &remaining,
            vec![actor_id.to_string()],
            revoked_by,
            now_unix,
            registry,
        )
    }

    /// Immediately crypto-shred `scope_id` by destroying all wrapped DEK entries across every
    /// epoch in this keyring manifest so all ciphertexts under `scope_id` become cryptographically
    /// unrecoverable immediately, and record a signed tombstone in `shredded_scopes`.
    pub fn shred_scope(
        &mut self,
        scope_id: &str,
        shredded_by: &str,
        reason: Option<String>,
        now_unix: u64,
    ) -> Result<ShreddedScopeRecord, String> {
        validate_scope_id(scope_id)?;
        if shredded_by.trim().is_empty() {
            return Err("shredded_by actor must not be empty".into());
        }
        if let Some(existing) = self.shredded_scopes.get(scope_id) {
            return Ok(existing.clone());
        }
        let scope = self
            .scopes
            .remove(scope_id)
            .ok_or_else(|| format!("Unknown confidentiality scope '{scope_id}'"))?;
        let destroyed_epochs: Vec<u64> = scope.epochs.keys().copied().collect();
        let record = ShreddedScopeRecord {
            scope_id: scope_id.to_string(),
            last_epoch: scope.current_epoch,
            destroyed_epochs,
            shredded_at_unix: now_unix,
            shredded_by: shredded_by.to_string(),
            reason,
        };
        self.shredded_scopes
            .insert(scope_id.to_string(), record.clone());
        self.updated_at_unix = now_unix;
        Ok(record)
    }

    /// Destroy all wrapped DEK entries for a single superseded epoch (`epoch < current_epoch`)
    /// inside `scope_id` so retired epoch ciphertexts become cryptographically unrecoverable.
    pub fn shred_scope_epoch(
        &mut self,
        scope_id: &str,
        epoch: u64,
        now_unix: u64,
    ) -> Result<bool, String> {
        validate_scope_id(scope_id)?;
        let scope = self
            .scopes
            .get_mut(scope_id)
            .ok_or_else(|| format!("Unknown confidentiality scope '{scope_id}'"))?;
        if epoch == scope.current_epoch {
            return Err(format!(
                "Cannot shred active epoch {epoch} of scope '{scope_id}'; rotate or shred the entire scope"
            ));
        }
        let removed = scope.epochs.remove(&epoch).is_some();
        if removed {
            self.updated_at_unix = now_unix;
        }
        Ok(removed)
    }

    /// Unwrap the 256-bit DEK for `(scope_id, epoch)` using `recipient_kp`'s `ML-KEM-1024` private key.
    pub fn unwrap_dek(
        &self,
        scope_id: &str,
        epoch: u64,
        recipient_kp: &ActorEncryptionKeyPair,
    ) -> Result<ScopeDek, String> {
        if self.shredded_scopes.contains_key(scope_id) {
            return Err(format!(
                "Confidentiality scope '{scope_id}' has been crypto-shredded; DEK destroyed"
            ));
        }
        let scope = self
            .scopes
            .get(scope_id)
            .ok_or_else(|| format!("Unknown confidentiality scope '{scope_id}'"))?;
        let ep = scope
            .epochs
            .get(&epoch)
            .ok_or_else(|| format!("Unknown epoch {epoch} for scope '{scope_id}'"))?;
        let entry = ep.wrapped_deks.get(&recipient_kp.actor_id).ok_or_else(|| {
            format!(
                "Actor '{}' is not authorized to decrypt scope '{scope_id}' at epoch {epoch}",
                recipient_kp.actor_id
            )
        })?;
        unwrap_dek_for_recipient(&self.workspace_id, scope_id, epoch, entry, recipient_kp)
    }
}

/// Parameters for encrypting a single secret value into an [`EncryptedEnvValue`] envelope.
#[derive(Debug, Clone)]
pub struct SecretEncryptParams {
    pub workspace_id: String,
    pub node_id: NodeId,
    pub patch_id: PatchId,
    pub scope_id: String,
    pub dek_epoch: u64,
    pub contract_hash: String,
    pub author: ActorId,
    pub updated_at_unix: u64,
}

impl SecretEncryptParams {
    /// Extract the strict AAD tuple for this encryption operation.
    pub fn aad(&self) -> SecretEnvelopeAad {
        SecretEnvelopeAad {
            workspace_id: self.workspace_id.clone(),
            node_id: self.node_id.clone(),
            scope_id: self.scope_id.clone(),
            dek_epoch: self.dek_epoch,
            contract_hash: self.contract_hash.clone(),
            author: self.author.clone(),
        }
    }
}

/// Derive a unique per-object 256-bit `AES-256-GCM` key via
/// `HKDF-SHA-512(DEK_vN, node_id || patch_id || scope_id)`.
pub fn derive_object_key(
    dek: &ScopeDek,
    node_id: &str,
    patch_id: &str,
    scope_id: &str,
) -> Result<[u8; DEK_LEN], String> {
    let mut info = Vec::new();
    info.extend_from_slice(b"ket-secret-obj-v1:");
    feed_len_prefixed(&mut info, node_id.as_bytes());
    feed_len_prefixed(&mut info, patch_id.as_bytes());
    feed_len_prefixed(&mut info, scope_id.as_bytes());
    hkdf_sha512_aes256_key(dek.as_bytes(), b"ket-secret-hkdf-sha512-v1:", &info)
}

/// Canonical domain-separated AAD bytes bound into `AES-256-GCM` authentication.
pub fn canonical_secret_aad_bytes(aad: &SecretEnvelopeAad) -> Result<Vec<u8>, String> {
    canonical_domain_payload(b"ket-secret-aad-v1:", aad)
}

/// Compute the deterministic `SHA-512` digest over an [`EncryptedEnvValue`] envelope
/// (covering ciphertext, nonce, and all AAD/metadata fields, excluding `envelope_sha512` and `signature`).
pub fn compute_envelope_sha512(envelope: &EncryptedEnvValue) -> Result<String, String> {
    let body = serde_json::json!({
        "version": envelope.version,
        "algorithm": &envelope.algorithm,
        "workspaceId": &envelope.workspace_id,
        "nodeId": &envelope.node_id,
        "patchId": &envelope.patch_id,
        "scopeId": &envelope.scope_id,
        "dekEpoch": envelope.dek_epoch,
        "contractHash": &envelope.contract_hash,
        "author": &envelope.author,
        "nonceB64": &envelope.nonce_b64,
        "ciphertextB64": &envelope.ciphertext_b64,
        "updatedAtUnix": envelope.updated_at_unix,
    });
    let payload = canonical_domain_payload(b"ket-secret-envelope-digest-v1:", &body)?;
    Ok(hex::encode(Sha512::digest(&payload)))
}

/// Canonical domain-separated payload covered by the author's `ML-DSA-87` signature over the
/// ciphertext envelope + public contract hash.
pub fn canonical_envelope_signing_payload(envelope: &EncryptedEnvValue) -> Result<Vec<u8>, String> {
    let mut unsigned = envelope.clone();
    unsigned.signature = None;
    canonical_domain_payload(b"ket-secret-envelope-sig-v1:", &unsigned)
}

/// Encrypt `plaintext` into a signed per-object `AES-256-GCM` secret envelope.
///
/// Derives a unique key via `HKDF-SHA-512(DEK_vN, node_id || patch_id || scope_id)`,
/// authenticates strict AAD `(workspace_id, node_id, scope_id, dek_epoch, contract_hash, author)`,
/// computes `envelope_sha512`, and signs the envelope with `author_kp` (`ML-DSA-87`).
pub fn encrypt_secret_value(
    dek: &ScopeDek,
    params: &SecretEncryptParams,
    plaintext: &[u8],
    author_kp: &ActorKeyPair,
) -> Result<EncryptedEnvValue, String> {
    validate_scope_id(&params.scope_id)?;
    if params.author != author_kp.actor_id {
        return Err(format!(
            "Secret envelope author '{}' does not match signing key '{}'",
            params.author, author_kp.actor_id
        ));
    }
    if params.dek_epoch == 0 {
        return Err("Secret envelope dek_epoch must be >= 1".into());
    }
    let obj_key = derive_object_key(dek, &params.node_id, &params.patch_id, &params.scope_id)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &obj_key)
        .map_err(|_| "AES-256-GCM key initialization failed".to_string())?;
    let sealing_key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng
        .try_fill_bytes(&mut nonce_bytes)
        .map_err(|e| format!("Failed to generate AES-256-GCM nonce: {e}"))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let aad_bytes = canonical_secret_aad_bytes(&params.aad())?;
    let mut in_out = plaintext.to_vec();
    sealing_key
        .seal_in_place_append_tag(nonce, Aad::from(&aad_bytes), &mut in_out)
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    let mut envelope = EncryptedEnvValue {
        version: 1,
        algorithm: SECRET_ENVELOPE_ALGORITHM.to_string(),
        workspace_id: params.workspace_id.clone(),
        node_id: params.node_id.clone(),
        patch_id: params.patch_id.clone(),
        scope_id: params.scope_id.clone(),
        dek_epoch: params.dek_epoch,
        contract_hash: params.contract_hash.clone(),
        author: params.author.clone(),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(in_out),
        envelope_sha512: String::new(),
        signature: None,
        updated_at_unix: params.updated_at_unix,
    };
    envelope.envelope_sha512 = compute_envelope_sha512(&envelope)?;
    let sig_payload = canonical_envelope_signing_payload(&envelope)?;
    envelope.signature = Some(author_kp.sign_bytes(&sig_payload)?);
    Ok(envelope)
}

/// Zero-key cryptographic verification of a secret ciphertext envelope for `ket-server` and `ket fsck`.
///
/// Verifies envelope schema, nonce/ciphertext encoding, strict AAD match, `SHA-512` envelope digest,
/// and the author's `ML-DSA-87` signature without holding any decryption keys.
pub fn verify_secret_envelope(
    envelope: &EncryptedEnvValue,
    expected_aad: &SecretEnvelopeAad,
    author_pk: &ActorKeyPair,
) -> Result<(), String> {
    if envelope.version != 1 {
        return Err(format!(
            "Unsupported secret envelope version {}",
            envelope.version
        ));
    }
    if envelope.algorithm != SECRET_ENVELOPE_ALGORITHM {
        return Err(format!(
            "Unsupported secret envelope algorithm '{}'",
            envelope.algorithm
        ));
    }
    if envelope.dek_epoch == 0 {
        return Err("Secret envelope dek_epoch must be >= 1".into());
    }
    if envelope.aad() != *expected_aad {
        return Err(format!(
            "Secret envelope AAD mismatch for node '{}' (possible ciphertext swap or tampering)",
            expected_aad.node_id
        ));
    }
    if author_pk.actor_id != envelope.author {
        return Err(format!(
            "Secret envelope author '{}' does not match public key '{}'",
            envelope.author, author_pk.actor_id
        ));
    }
    let nonce_raw = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| format!("Invalid secret envelope nonce base64: {e}"))?;
    if nonce_raw.len() != NONCE_LEN {
        return Err("Invalid secret envelope AES-256-GCM nonce length".into());
    }
    let ct_raw = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| format!("Invalid secret envelope ciphertext base64: {e}"))?;
    if ct_raw.len() < AES_256_GCM.tag_len() {
        return Err("Secret envelope ciphertext shorter than AES-256-GCM authentication tag".into());
    }
    let expected_digest = compute_envelope_sha512(envelope)?;
    if envelope.envelope_sha512 != expected_digest {
        return Err(format!(
            "Secret envelope SHA-512 digest mismatch for node '{}'",
            envelope.node_id
        ));
    }
    let sig = envelope
        .signature
        .as_deref()
        .ok_or_else(|| format!("Secret envelope for '{}' missing ML-DSA-87 signature", envelope.node_id))?;
    let sig_payload = canonical_envelope_signing_payload(envelope)?;
    if !author_pk.verify_bytes(&sig_payload, sig) {
        return Err(format!(
            "Invalid ML-DSA-87 signature on secret envelope for node '{}'",
            envelope.node_id
        ));
    }
    Ok(())
}

/// Zero-key verification of all encrypted envelopes on a `NodeKind::Secret` [`SemanticNode`].
pub fn verify_secret_node_envelopes(
    node: &SemanticNode,
    expected_workspace_id: Option<&str>,
    registry: &KeyRegistry,
) -> Result<(), String> {
    if !node.kind.is_secret() {
        return Ok(());
    }
    let meta = node
        .secret_metadata
        .as_ref()
        .ok_or_else(|| format!("Secret node '{}' missing secretMetadata", node.id))?;
    meta.validate_schema()?;
    let expected_contract_hash = hash_contract(&node.contract);
    for (env_name, envelope) in &meta.encrypted_values {
        if let Some(ws_id) = expected_workspace_id {
            if envelope.workspace_id != ws_id {
                return Err(format!(
                    "Secret '{}' env '{}' workspaceId mismatch (expected '{ws_id}', got '{}')",
                    node.id, env_name, envelope.workspace_id
                ));
            }
        }
        let author_pk = registry.get(&envelope.author).ok_or_else(|| {
            format!(
                "Secret '{}' env '{}' signed by unknown actor '{}'",
                node.id, env_name, envelope.author
            )
        })?;
        let expected_aad = SecretEnvelopeAad {
            workspace_id: expected_workspace_id
                .map_or_else(|| envelope.workspace_id.clone(), String::from),
            node_id: node.id.clone(),
            scope_id: envelope.scope_id.clone(),
            dek_epoch: envelope.dek_epoch,
            contract_hash: expected_contract_hash.clone(),
            author: envelope.author.clone(),
        };
        verify_secret_envelope(envelope, &expected_aad, author_pk)?;
    }
    Ok(())
}

/// Decrypt an [`EncryptedEnvValue`] envelope using `dek` and `expected_aad`, failing closed on
/// tampered AAD, swapped ciphertexts, corrupted tags, or invalid `ML-DSA-87` signatures.
pub fn decrypt_secret_value(
    dek: &ScopeDek,
    envelope: &EncryptedEnvValue,
    expected_aad: &SecretEnvelopeAad,
    author_pk: Option<&ActorKeyPair>,
) -> Result<Vec<u8>, String> {
    if envelope.version != 1 || envelope.algorithm != SECRET_ENVELOPE_ALGORITHM {
        return Err("Unsupported secret envelope version or algorithm".into());
    }
    if envelope.aad() != *expected_aad {
        return Err(format!(
            "Secret envelope AAD mismatch for node '{}' (refusing swapped or tampered ciphertext)",
            expected_aad.node_id
        ));
    }
    let expected_digest = compute_envelope_sha512(envelope)?;
    if envelope.envelope_sha512 != expected_digest {
        return Err(format!(
            "Secret envelope SHA-512 digest mismatch for node '{}'",
            envelope.node_id
        ));
    }
    if let Some(pk) = author_pk {
        verify_secret_envelope(envelope, expected_aad, pk)?;
    }
    let obj_key = derive_object_key(
        dek,
        &expected_aad.node_id,
        &envelope.patch_id,
        &expected_aad.scope_id,
    )?;
    let unbound = UnboundKey::new(&AES_256_GCM, &obj_key)
        .map_err(|_| "AES-256-GCM key initialization failed".to_string())?;
    let opening_key = LessSafeKey::new(unbound);
    let nonce_raw = B64
        .decode(&envelope.nonce_b64)
        .map_err(|e| format!("Invalid secret envelope nonce base64: {e}"))?;
    let nonce_arr: [u8; NONCE_LEN] = nonce_raw
        .try_into()
        .map_err(|_| "Invalid secret envelope nonce length".to_string())?;
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let aad_bytes = canonical_secret_aad_bytes(expected_aad)?;
    let mut in_out = B64
        .decode(&envelope.ciphertext_b64)
        .map_err(|e| format!("Invalid secret envelope ciphertext base64: {e}"))?;
    let plaintext = opening_key
        .open_in_place(nonce, Aad::from(&aad_bytes), &mut in_out)
        .map_err(|_| {
            format!(
                "AES-256-GCM authentication failed for node '{}' (tampered ciphertext, AAD, or wrong DEK)",
                expected_aad.node_id
            )
        })?;
    Ok(plaintext.to_vec())
}

/// Encrypt a [`SemanticNode`]'s implementation body in `BodyOnly` mode under `dek`.
///
/// Keeps its public contract, name, module, and file path visible for contract-stub lens
/// projection and caller type-checking.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_body_only_node(
    node: &SemanticNode,
    dek: &ScopeDek,
    workspace_id: &str,
    patch_id: &str,
    scope_id: &str,
    dek_epoch: u64,
    author_kp: &ActorKeyPair,
    updated_at_unix: u64,
) -> Result<SemanticNode, String> {
    validate_scope_id(scope_id)?;
    let plaintext = BodyOnlyPlaintext {
        body: node.body.clone(),
        symbol_spans: node.symbol_spans.clone(),
        span_indexed: node.span_indexed,
        leading_trivia: node.leading_trivia.clone(),
        edges: node.edges.clone(),
        source_layout: node.source_layout.as_deref().cloned(),
    };
    let plain_bytes = serde_json::to_vec(&plaintext)
        .map_err(|e| format!("Serialize BodyOnlyPlaintext: {e}"))?;
    let params = SecretEncryptParams {
        workspace_id: workspace_id.to_string(),
        node_id: node.id.clone(),
        patch_id: patch_id.to_string(),
        scope_id: scope_id.to_string(),
        dek_epoch,
        contract_hash: hash_contract(&node.contract),
        author: author_kp.actor_id.clone(),
        updated_at_unix,
    };
    let envelope = encrypt_secret_value(dek, &params, &plain_bytes, author_kp)?;
    let conf = ConfidentialityEnvelope {
        mode: ConfidentialityMode::BodyOnly,
        scope_id: scope_id.to_string(),
        envelope,
    };
    let canonical_body = conf.canonical_body_json()?;
    let contract_edges: Vec<ket_core::Edge> = node
        .edges
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                ket_core::EdgeKind::UsesType | ket_core::EdgeKind::Implements
            )
        })
        .cloned()
        .collect();
    Ok(SemanticNode {
        id: node.id.clone(),
        module: node.module.clone(),
        kind: node.kind.clone(),
        name: node.name.clone(),
        language: node.language.clone(),
        file_path: node.file_path.clone(),
        directive: node.directive.clone(),
        order_rank: node.order_rank,
        leading_trivia: None,
        previous_names: node.previous_names.clone(),
        exported: node.exported,
        is_default_export: node.is_default_export,
        contract: node.contract.clone(),
        body: canonical_body,
        edges: contract_edges,
        external_imports: node.external_imports.clone(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: node.assumptions.clone(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: Some(Box::new(conf)),
        source_layout: None,
    })
}

/// Decrypt a `ConfidentialityMode::BodyOnly` [`SemanticNode`] in memory using `dek`,
/// restoring its full source body, symbol spans, trivia, and edges.
pub fn decrypt_body_only_node(
    node: &SemanticNode,
    dek: &ScopeDek,
    expected_workspace_id: &str,
    author_pk: Option<&ActorKeyPair>,
) -> Result<SemanticNode, String> {
    let conf = node
        .confidentiality
        .as_ref()
        .filter(|c| c.mode == ConfidentialityMode::BodyOnly)
        .ok_or_else(|| format!("Node '{}' is not encrypted in BodyOnly mode", node.id))?;
    let expected_aad = SecretEnvelopeAad {
        workspace_id: expected_workspace_id.to_string(),
        node_id: node.id.clone(),
        scope_id: conf.scope_id.clone(),
        dek_epoch: conf.envelope.dek_epoch,
        contract_hash: hash_contract(&node.contract),
        author: conf.envelope.author.clone(),
    };
    let plain_bytes = decrypt_secret_value(dek, &conf.envelope, &expected_aad, author_pk)?;
    let payload: BodyOnlyPlaintext = serde_json::from_slice(&plain_bytes)
        .map_err(|e| format!("Invalid decrypted BodyOnlyPlaintext for '{}': {e}", node.id))?;
    let mut restored = node.clone();
    restored.body = payload.body;
    restored.symbol_spans = payload.symbol_spans;
    restored.span_indexed = payload.span_indexed;
    restored.leading_trivia = payload.leading_trivia;
    restored.edges = payload.edges;
    restored.confidentiality = None;
    restored.source_layout = payload.source_layout.map(Box::new);
    Ok(restored)
}

/// Encrypt a [`SemanticNode`] completely in `OpaqueScope` mode under `dek`.
///
/// Encrypts name, module, file path, contract, edges, and body so unauthorized peers observe
/// only ciphertext digests while offline integrity verification still passes with zero keys.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_opaque_node(
    node: &SemanticNode,
    opaque_node_id: Option<NodeId>,
    dek: &ScopeDek,
    workspace_id: &str,
    patch_id: &str,
    scope_id: &str,
    dek_epoch: u64,
    author_kp: &ActorKeyPair,
    updated_at_unix: u64,
) -> Result<SemanticNode, String> {
    validate_scope_id(scope_id)?;
    let plaintext = OpaqueNodePlaintext::from_node(node);
    let plain_bytes = serde_json::to_vec(&plaintext)
        .map_err(|e| format!("Serialize OpaqueNodePlaintext: {e}"))?;
    let assigned_id = opaque_node_id.unwrap_or_else(|| {
        let mut h = Sha512::new();
        h.update(b"ket-opaque-node-id-v1:");
        h.update(scope_id.as_bytes());
        h.update(b":");
        h.update(node.id.as_bytes());
        let digest = hex::encode(h.finalize());
        format!("opaque_{}", &digest[..24])
    });
    let params = SecretEncryptParams {
        workspace_id: workspace_id.to_string(),
        node_id: assigned_id.clone(),
        patch_id: patch_id.to_string(),
        scope_id: scope_id.to_string(),
        dek_epoch,
        contract_hash: opaque_scope_aad_contract_hash(scope_id),
        author: author_kp.actor_id.clone(),
        updated_at_unix,
    };
    let envelope = encrypt_secret_value(dek, &params, &plain_bytes, author_kp)?;
    let digest_prefix: String = envelope.envelope_sha512.chars().take(16).collect();
    let envelope_sha512 = envelope.envelope_sha512.clone();
    let conf = ConfidentialityEnvelope {
        mode: ConfidentialityMode::OpaqueScope,
        scope_id: scope_id.to_string(),
        envelope,
    };
    let canonical_body = conf.canonical_body_json()?;
    Ok(SemanticNode {
        id: assigned_id,
        module: OPAQUE_SCOPE_MODULE.into(),
        kind: NodeKind::Statement,
        name: format!("opaque_{digest_prefix}"),
        language: OPAQUE_SCOPE_LANGUAGE.into(),
        file_path: None,
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract {
            signature: format!("opaque::sha512:{envelope_sha512}"),
            behavior_tags: vec!["opaque_scope".to_string()],
            signature_spans: vec![],
        },
        body: canonical_body,
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::empty(),
        symbol_spans: vec![],
        span_indexed: true,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: Some(Box::new(conf)),
        source_layout: None,
    })
}

/// Decrypt a `ConfidentialityMode::OpaqueScope` [`SemanticNode`] in memory using `dek`,
/// restoring its real symbol name, module, file path, contract, edges, and body.
pub fn decrypt_opaque_node(
    node: &SemanticNode,
    dek: &ScopeDek,
    expected_workspace_id: &str,
    author_pk: Option<&ActorKeyPair>,
) -> Result<SemanticNode, String> {
    let conf = node
        .confidentiality
        .as_ref()
        .filter(|c| c.mode == ConfidentialityMode::OpaqueScope)
        .ok_or_else(|| format!("Node '{}' is not encrypted in OpaqueScope mode", node.id))?;
    let expected_aad = SecretEnvelopeAad {
        workspace_id: expected_workspace_id.to_string(),
        node_id: node.id.clone(),
        scope_id: conf.scope_id.clone(),
        dek_epoch: conf.envelope.dek_epoch,
        contract_hash: opaque_scope_aad_contract_hash(&conf.scope_id),
        author: conf.envelope.author.clone(),
    };
    let plain_bytes = decrypt_secret_value(dek, &conf.envelope, &expected_aad, author_pk)?;
    let payload: OpaqueNodePlaintext = serde_json::from_slice(&plain_bytes)
        .map_err(|e| format!("Invalid decrypted OpaqueNodePlaintext for '{}': {e}", node.id))?;
    Ok(payload.into_semantic_node())
}

/// Zero-key cryptographic verification of a `BodyOnly` or `OpaqueScope` confidentiality envelope
/// for offline `ket fsck` and zero-key `ket-server` sync validation.
pub fn verify_confidential_node_envelope(
    node: &SemanticNode,
    expected_workspace_id: Option<&str>,
    registry: &KeyRegistry,
) -> Result<(), String> {
    let Some(ref conf) = node.confidentiality else {
        return Ok(());
    };
    if conf.mode == ConfidentialityMode::Public {
        return Ok(());
    }
    validate_scope_id(&conf.scope_id)?;
    if conf.envelope.scope_id != conf.scope_id {
        return Err(format!(
            "Confidential node '{}' scope mismatch: '{}' vs '{}'",
            node.id, conf.scope_id, conf.envelope.scope_id
        ));
    }
    if let Some(ws_id) = expected_workspace_id {
        if conf.envelope.workspace_id != ws_id {
            return Err(format!(
                "Confidential node '{}' workspaceId mismatch (expected '{ws_id}', got '{}')",
                node.id, conf.envelope.workspace_id
            ));
        }
    }
    let author_pk = registry.get(&conf.envelope.author).ok_or_else(|| {
        format!(
            "Confidential node '{}' envelope signed by unknown actor '{}'",
            node.id, conf.envelope.author
        )
    })?;
    let expected_contract_hash = match conf.mode {
        ConfidentialityMode::BodyOnly => hash_contract(&node.contract),
        ConfidentialityMode::OpaqueScope => {
            if node.module != OPAQUE_SCOPE_MODULE || node.file_path.is_some() {
                return Err(format!(
                    "OpaqueScope node '{}' must not expose cleartext module or file_path",
                    node.id
                ));
            }
            opaque_scope_aad_contract_hash(&conf.scope_id)
        }
        ConfidentialityMode::Public => unreachable!(),
    };
    let expected_aad = SecretEnvelopeAad {
        workspace_id: expected_workspace_id
            .map_or_else(|| conf.envelope.workspace_id.clone(), String::from),
        node_id: node.id.clone(),
        scope_id: conf.scope_id.clone(),
        dek_epoch: conf.envelope.dek_epoch,
        contract_hash: expected_contract_hash,
        author: conf.envelope.author.clone(),
    };
    verify_secret_envelope(&conf.envelope, &expected_aad, author_pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_1024_binding_prevents_key_substitution() {
        let alice_sign = ActorKeyPair::generate("alice").unwrap();
        let bob_sign = ActorKeyPair::generate("bob").unwrap();
        let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_sign).unwrap();
        let bob_enc = ActorEncryptionKeyPair::generate_bound(&bob_sign).unwrap();

        assert!(alice_enc.verify_binding(&alice_sign.public_only()).is_ok());
        assert!(alice_enc.verify_binding(&bob_sign.public_only()).is_err());

        let mut substituted = alice_enc.clone();
        substituted.encapsulation_key_b64 = bob_enc.encapsulation_key_b64;
        assert!(substituted.verify_binding(&alice_sign.public_only()).is_err());

        let mut renamed = alice_enc;
        renamed.actor_id = "bob".to_string();
        assert!(renamed.verify_binding(&bob_sign.public_only()).is_err());
    }

    #[test]
    fn envelope_encryption_roundtrip_and_fail_closed_on_aad_tamper_and_swap() {
        let mut reg = KeyRegistry::default();
        let alice_sign = reg.generate_for("alice").unwrap();
        let bob_sign = reg.generate_for("bob").unwrap();
        let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_sign).unwrap();
        let bob_enc = ActorEncryptionKeyPair::generate_bound(&bob_sign).unwrap();

        let mut manifest = KeyringManifest::new("ket-ws-v1:test", 1_700_000_000);
        manifest
            .register_encryption_key(&alice_enc.public_only(), &alice_sign.public_only())
            .unwrap();
        manifest
            .register_encryption_key(&bob_enc.public_only(), &bob_sign.public_only())
            .unwrap();
        let (epoch1, dek1) = manifest
            .create_or_rotate_scope(
                "secrets/prod",
                &["alice".to_string(), "bob".to_string()],
                vec![],
                "alice",
                1_700_000_000,
                &reg,
            )
            .unwrap();
        assert_eq!(epoch1, 1);
        manifest.sign(&alice_sign).unwrap();

        let pub_reg = {
            let mut r = KeyRegistry::default();
            r.register_public_key("alice", &alice_sign.public_key_b64);
            r.register_public_key("bob", &bob_sign.public_key_b64);
            r
        };
        assert!(manifest.verify(&pub_reg).is_ok());

        let bob_unwrapped = manifest.unwrap_dek("secrets/prod", 1, &bob_enc).unwrap();
        assert_eq!(bob_unwrapped.as_bytes(), dek1.as_bytes());

        let params = SecretEncryptParams {
            workspace_id: "ket-ws-v1:test".to_string(),
            node_id: "secret_STRIPE_KEY".to_string(),
            patch_id: "p_1_alice".to_string(),
            scope_id: "secrets/prod".to_string(),
            dek_epoch: 1,
            contract_hash: "contract_hash_abc".to_string(),
            author: "alice".to_string(),
            updated_at_unix: 1_700_000_010,
        };
        let env = encrypt_secret_value(&dek1, &params, b"super-secret-value", &alice_sign).unwrap();
        let aad = params.aad();

        assert!(verify_secret_envelope(&env, &aad, &alice_sign.public_only()).is_ok());
        let plain =
            decrypt_secret_value(&bob_unwrapped, &env, &aad, Some(&alice_sign.public_only()))
                .unwrap();
        assert_eq!(plain, b"super-secret-value");

        let mut swapped_node_aad = aad.clone();
        swapped_node_aad.node_id = "secret_OTHER_KEY".to_string();
        assert!(decrypt_secret_value(&bob_unwrapped, &env, &swapped_node_aad, None).is_err());

        let mut tampered_ws_aad = aad.clone();
        tampered_ws_aad.workspace_id = "ket-ws-v1:other".to_string();
        assert!(decrypt_secret_value(&bob_unwrapped, &env, &tampered_ws_aad, None).is_err());

        let mut tampered_contract_aad = aad.clone();
        tampered_contract_aad.contract_hash = "contract_hash_forged".to_string();
        assert!(decrypt_secret_value(&bob_unwrapped, &env, &tampered_contract_aad, None).is_err());

        let mut tampered_ct = env;
        let mut ct_bytes = B64.decode(&tampered_ct.ciphertext_b64).unwrap();
        ct_bytes[0] ^= 0x01;
        tampered_ct.ciphertext_b64 = B64.encode(ct_bytes);
        assert!(verify_secret_envelope(&tampered_ct, &aad, &alice_sign.public_only()).is_err());
        assert!(decrypt_secret_value(&bob_unwrapped, &tampered_ct, &aad, None).is_err());

        let (epoch2, dek2) = manifest
            .revoke_actor_from_scope("secrets/prod", "bob", "alice", 1_700_000_100, &reg)
            .unwrap();
        assert_eq!(epoch2, 2);
        assert_ne!(dek1.as_bytes(), dek2.as_bytes());
        assert!(manifest.unwrap_dek("secrets/prod", 2, &alice_enc).is_ok());
        assert!(manifest.unwrap_dek("secrets/prod", 2, &bob_enc).is_err());
    }
}
