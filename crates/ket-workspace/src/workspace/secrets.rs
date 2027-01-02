//! Post-quantum `ML-KEM-1024` secret management, signed keyring persistence,
//! zero-disk in-memory decryption, honest scope revocation, and zero-key auditing.

use super::{identity, unix_now_secs, KetWorkspaceServer};
use crate::write_atomic;
use ket_core::{
    hash_contract, secret_node_id, validate_env_key_name, validate_scope_id, ActorId,
    ConfidentialityMode, GraphOp, NodeId, NodeKind, PatchId, SecretEnvelopeAad, SecretMetadata,
    SecretValueKind, SemanticGraph, SemanticNode,
};
use ket_crypto::envelope::custody::{
    DekProvider, ExternalRecipient, KeyAction, KeyEvent, RecoveryApproval,
};
use ket_crypto::persistence::write_private;
use ket_crypto::{
    authorize_dek_rotation, authorize_scope_management, decrypt_body_only_node,
    decrypt_opaque_node, decrypt_secret_value, encrypt_body_only_node, encrypt_opaque_node,
    encrypt_secret_value, schema, verify_secret_node_envelopes, ActorEncryptionKeyPair,
    ActorKeyPair, CapabilityPolicy, KeyringManifest, SecretEncryptParams, ShreddedScopeRecord,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const ENCRYPTION_KEY_FILE: &str = "encryption-key.json";
const KEYRING_FILE: &str = "keyring.json";

/// Input request for setting or rotating an encrypted environment secret.
#[derive(Debug, Clone)]
pub struct SetSecretRequest {
    pub scope_id: String,
    pub key_name: String,
    pub env_name: String,
    pub value_kind: SecretValueKind,
    pub required_envs: Vec<String>,
    pub rotation_ttl_secs: Option<u64>,
    pub default_value: Option<String>,
    pub client_exposed: bool,
    pub description: Option<String>,
    pub plaintext_value: Vec<u8>,
}

/// Summary returned after encrypting and landing a `NodeKind::Secret` update.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetSecretReport {
    pub node_id: NodeId,
    pub key_name: String,
    pub scope_id: String,
    pub env_name: String,
    pub dek_epoch: u64,
    pub patch_id: PatchId,
    pub frontier: String,
    pub envelope_sha512: String,
}

/// Summary returned after granting an actor access to a confidentiality scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantScopeReport {
    pub scope_id: String,
    pub actor_id: ActorId,
    pub dek_epoch: u64,
    pub authorized_actors: Vec<ActorId>,
}

/// Summary returned after revoking an actor from a confidentiality scope and rotating its DEK.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeScopeReport {
    pub scope_id: String,
    pub revoked_actor: ActorId,
    pub previous_epoch: u64,
    pub new_epoch: u64,
    pub remaining_actors: Vec<ActorId>,
    pub needs_rotation: Vec<SecretNeedsRotationEntry>,
}

/// Summary returned after immediately crypto-shredding a confidentiality scope's DEK(s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShredScopeReport {
    pub shredded: ShreddedScopeRecord,
    pub affected_secret_nodes: Vec<NodeId>,
}

/// Audit summary for a single named confidentiality scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScopeAuditEntry {
    pub scope_id: String,
    pub current_epoch: u64,
    pub authorized_actors: Vec<ActorId>,
    pub revoked_actors: Vec<ActorId>,
}

/// Record indicating that a previously exposed or expired secret value must be rotated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretNeedsRotationEntry {
    pub node_id: NodeId,
    pub key_name: String,
    pub env_name: String,
    pub scope_id: String,
    pub secret_dek_epoch: u64,
    pub current_scope_epoch: u64,
    pub status: String,
    pub reason: String,
}

/// Audit summary for a single `NodeKind::Secret` node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretKeyAuditEntry {
    pub node_id: NodeId,
    pub key_name: String,
    pub value_kind: SecretValueKind,
    pub scope_id: String,
    pub required_envs: Vec<String>,
    pub configured_envs: Vec<String>,
    pub missing_required_envs: Vec<String>,
    pub client_exposed: bool,
    pub needs_rotation: bool,
}

/// Summary returned after encrypting a module or node in `BodyOnly` or `OpaqueScope` mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SetConfidentialityReport {
    pub scope_id: String,
    pub mode: ConfidentialityMode,
    pub dek_epoch: u64,
    pub encrypted_node_ids: Vec<NodeId>,
    pub patch_id: PatchId,
    pub frontier: String,
}

/// In-memory graph view produced by [`KetWorkspaceServer::decrypt_graph_for_actor`].
#[derive(Debug, Clone)]
pub struct DecryptedGraphView {
    pub graph: SemanticGraph,
    pub decrypted_confidential: bool,
    pub decrypted_node_ids: BTreeSet<NodeId>,
    pub stubbed_modules: BTreeSet<String>,
    pub hidden_opaque_count: usize,
}

/// Zero-key cryptographic and rotation audit report for workspace secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretAuditReport {
    #[serde(default)]
    pub lifecycle: Vec<KeyEvent>,
    pub ok: bool,
    pub keyring_present: bool,
    pub keyring_verified: bool,
    pub scopes: Vec<ScopeAuditEntry>,
    pub secrets: Vec<SecretKeyAuditEntry>,
    pub needs_rotation: Vec<SecretNeedsRotationEntry>,
    pub errors: Vec<String>,
}

impl KetWorkspaceServer {
    /// Path to `.ket/keyring.json` storing the signed public ML-KEM-1024 keyring manifest.
    pub fn keyring_path(&self) -> PathBuf {
        self.store_root.join(".ket").join(KEYRING_FILE)
    }

    /// Resolve the default outside-workspace path for this checkout's private `ML-KEM-1024` keypair.
    pub fn default_encryption_key_path(&self, create_dir: bool) -> Result<PathBuf, String> {
        if let Some(home) = self.key_home_override.as_deref() {
            return Ok(
                identity::key_dir(&self.store_root, self.key_id.as_deref(), Some(home), create_dir)?
                    .join(ENCRYPTION_KEY_FILE),
            );
        }
        if let Some(path) = env::var_os("KET_ENCRYPTION_KEY") {
            return Ok(PathBuf::from(path));
        }
        Ok(
            identity::key_dir(&self.store_root, self.key_id.as_deref(), None, create_dir)?
                .join(ENCRYPTION_KEY_FILE),
        )
    }

    /// Load and cryptographically verify a local `ML-KEM-1024` private keypair from `path`.
    pub fn encryption_key_at(&self, path: &Path) -> Result<ActorEncryptionKeyPair, String> {
        if self.hosted_mode {
            return Err("Caller encryption keys are not available in hosted workspace mode".into());
        }
        let raw = fs::read(path).map_err(|e| {
            format!(
                "Cannot read ML-KEM-1024 encryption key at {}: {e}",
                path.display()
            )
        })?;
        let enc_kp: ActorEncryptionKeyPair = schema::decode(&raw)?;
        if enc_kp.decapsulation_key_b64.is_none() {
            return Err(format!(
                "Key file {} does not contain a private ML-KEM-1024 decapsulation key",
                path.display()
            ));
        }
        let signer_pk = self.keys.get(&enc_kp.actor_id).ok_or_else(|| {
            format!(
                "Encryption key actor '{}' is not an enrolled principal",
                enc_kp.actor_id
            )
        })?;
        enc_kp.verify_binding(signer_pk)?;
        let _ = enc_kp.parse_decaps_key()?;
        Ok(enc_kp)
    }

    /// Load this checkout's local private `ML-KEM-1024` encryption keypair.
    pub fn local_encryption_key(&self) -> Result<ActorEncryptionKeyPair, String> {
        if self.hosted_mode {
            return Err("Caller encryption keys are not available in hosted workspace mode".into());
        }
        let path = self.default_encryption_key_path(false)?;
        self.encryption_key_at(&path)
    }

    /// Ensure the local operator has a bound `ML-KEM-1024` encryption keypair stored outside the
    /// workspace (`0o600`), generating and binding one with `signer` if absent.
    pub fn ensure_local_encryption_key(
        &self,
        signer: &ActorKeyPair,
    ) -> Result<(PathBuf, ActorEncryptionKeyPair), String> {
        if self.hosted_mode {
            return Err("Caller encryption keys are not available in hosted workspace mode".into());
        }
        let path = self.default_encryption_key_path(true)?;
        if path.try_exists().map_err(|e| e.to_string())? {
            let existing = self.encryption_key_at(&path)?;
            if existing.actor_id == signer.actor_id {
                return Ok((path, existing));
            }
            return Err(format!(
                "Local encryption key at {} belongs to '{}', not '{}'",
                path.display(),
                existing.actor_id,
                signer.actor_id
            ));
        }
        let generated = ActorEncryptionKeyPair::generate_bound(signer)?;
        write_private(&path, schema::encode(&generated)?.as_bytes(), false)?;
        Ok((path, generated))
    }

    /// Load and verify `.ket/keyring.json` using ONLY public keys from `self.keys`.
    pub fn load_verified_keyring(&self) -> Result<Option<KeyringManifest>, String> {
        let path = self.keyring_path();
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(None);
        }
        let manifest: KeyringManifest = schema::read(&path)?;
        manifest.verify(&self.keys)?;
        if manifest.workspace_id != self.workspace_id() {
            return Err(format!(
                "Keyring manifest workspaceId '{}' does not match workspace '{}'",
                manifest.workspace_id,
                self.workspace_id()
            ));
        }
        Ok(Some(manifest))
    }

    fn save_signed_keyring(
        &self,
        manifest: &mut KeyringManifest,
        signer: &ActorKeyPair,
    ) -> Result<(), String> {
        manifest.updated_at_unix = unix_now_secs();
        manifest.sign(signer)?;
        manifest.verify(&self.keys)?;
        let path = self.keyring_path();
        write_atomic(&path, schema::encode(manifest)?.as_bytes())
    }

    fn resolve_secret_signer(
        &self,
        explicit: Option<&ActorKeyPair>,
    ) -> Result<ActorKeyPair, String> {
        if let Some(kp) = explicit {
            if kp.private_key_b64.is_none() {
                return Err("Provided signing key does not contain a private key".into());
            }
            let registered = self
                .keys
                .get(&kp.actor_id)
                .ok_or_else(|| format!("Unknown actor '{}'", kp.actor_id))?;
            if registered.public_key_b64 != kp.public_key_b64 {
                return Err(format!(
                    "Signing key public key mismatch for actor '{}'",
                    kp.actor_id
                ));
            }
            return Ok(kp.clone());
        }
        self.local_signer()
    }

    /// Register a principal's `ML-DSA-87`-bound public `ML-KEM-1024` key in `.ket/keyring.json`.
    pub fn register_actor_encryption_key(
        &mut self,
        pub_enc_key: &ActorEncryptionKeyPair,
        signer: Option<&ActorKeyPair>,
    ) -> Result<(), String> {
        let signer_kp = self.resolve_secret_signer(signer)?;
        let _lock = self.lock_current()?;
        let actor_signer = self
            .keys
            .get(&pub_enc_key.actor_id)
            .ok_or_else(|| format!("Unknown actor '{}'", pub_enc_key.actor_id))?
            .clone();
        let mut manifest = self
            .load_verified_keyring()?
            .unwrap_or_else(|| KeyringManifest::new(self.workspace_id(), unix_now_secs()));
        manifest.register_encryption_key(pub_enc_key, &actor_signer)?;
        self.save_signed_keyring(&mut manifest, &signer_kp)
    }

    /// Encrypt a secret value under `req.scope_id` using `ML-KEM-1024` + `HKDF-SHA-512` +
    /// `AES-256-GCM` and land the signed `NodeKind::Secret` patch into the semantic frontier.
    pub fn set_secret(
        &mut self,
        req: SetSecretRequest,
        signer: Option<&ActorKeyPair>,
        enc_kp: Option<&ActorEncryptionKeyPair>,
    ) -> Result<SetSecretReport, String> {
        validate_scope_id(&req.scope_id)?;
        validate_env_key_name(&req.key_name)?;
        let plaintext_str = std::str::from_utf8(&req.plaintext_value)
            .map_err(|_| "Secret value must be valid UTF-8".to_string())?;
        req.value_kind.validate_value(plaintext_str)?;

        let signer_kp = self.resolve_secret_signer(signer)?;
        if self.access.revoked_actors.contains_key(&signer_kp.actor_id) {
            return Err(format!("Actor '{}' is revoked", signer_kp.actor_id));
        }

        let caller_enc_kp = match enc_kp {
            Some(kp) => {
                kp.verify_binding(&signer_kp.public_only())?;
                let _ = kp.parse_decaps_key()?;
                kp.clone()
            }
            None => self.ensure_local_encryption_key(&signer_kp)?.1,
        };

        let _lock = self.lock_current()?;
        let now = unix_now_secs();
        let workspace_id = self.workspace_id();
        let mut manifest = self
            .load_verified_keyring()?
            .unwrap_or_else(|| KeyringManifest::new(workspace_id.clone(), now));
        let mut manifest_dirty = if manifest.encryption_keys.contains_key(&signer_kp.actor_id) {
            false
        } else {
            manifest.register_encryption_key(
                &caller_enc_kp.public_only(),
                &signer_kp.public_only(),
            )?;
            true
        };

        let (dek_epoch, dek) = if let Some(epoch) = manifest.current_epoch(&req.scope_id) {
            let dek = manifest.unwrap_dek(&req.scope_id, epoch, &caller_enc_kp)?;
            (epoch, dek)
        } else {
            let (epoch, dek) = manifest.create_or_rotate_scope(
                &req.scope_id,
                std::slice::from_ref(&signer_kp.actor_id),
                vec![],
                &signer_kp.actor_id,
                now,
                &self.keys,
            )?;
            manifest.record_event(
                &req.scope_id,
                epoch,
                KeyAction::Create,
                vec![signer_kp.actor_id.clone()],
                &signer_kp,
                now,
            )?;
            manifest_dirty = true;
            (epoch, dek)
        };
        if manifest_dirty {
            self.save_signed_keyring(&mut manifest, &signer_kp)?;
        }

        let node_id = secret_node_id(&req.key_name);
        let existing_node = self.repo.graph.get_node(&node_id).cloned();
        let mut meta = if let Some(ref existing) = existing_node {
            let mut m = existing
                .secret_metadata
                .as_deref()
                .cloned()
                .ok_or_else(|| format!("Node '{node_id}' exists without secretMetadata"))?;
            m.value_kind = req.value_kind;
            if m.encrypted_values.is_empty() {
                m.scope_id.clone_from(&req.scope_id);
            }
            if !req.required_envs.is_empty() {
                m.required_envs.clone_from(&req.required_envs);
            }
            if req.rotation_ttl_secs.is_some() {
                m.rotation_ttl_secs = req.rotation_ttl_secs;
            }
            if req.default_value.is_some() {
                m.default_value.clone_from(&req.default_value);
            }
            m.client_exposed = req.client_exposed;
            if req.description.is_some() {
                m.description.clone_from(&req.description);
            }
            m
        } else {
            SecretMetadata {
                key_name: req.key_name.clone(),
                value_kind: req.value_kind,
                scope_id: req.scope_id.clone(),
                required_envs: req.required_envs.clone(),
                rotation_ttl_secs: req.rotation_ttl_secs,
                default_value: req.default_value.clone(),
                client_exposed: req.client_exposed,
                description: req.description.clone(),
                encrypted_values: BTreeMap::new(),
            }
        };
        meta.validate_schema()?;

        let public_contract = meta.public_contract();
        let contract_hash = hash_contract(&public_contract);
        let next_patch_id = format!("p_{}_{}", self.patch_counter + 1, signer_kp.actor_id);

        if let Some(ref existing) = existing_node {
            if existing.contract != public_contract {
                let old_contract_hash = hash_contract(&existing.contract);
                let mut reencrypted = BTreeMap::new();
                for (other_env, other_val) in &meta.encrypted_values {
                    if other_env == &req.env_name {
                        continue;
                    }
                    let other_dek = manifest.unwrap_dek(
                        &other_val.scope_id,
                        other_val.dek_epoch,
                        &caller_enc_kp,
                    )?;
                    let other_author_pk = self.keys.get(&other_val.author);
                    let old_aad = SecretEnvelopeAad {
                        workspace_id: workspace_id.clone(),
                        node_id: node_id.clone(),
                        scope_id: other_val.scope_id.clone(),
                        dek_epoch: other_val.dek_epoch,
                        contract_hash: old_contract_hash.clone(),
                        author: other_val.author.clone(),
                    };
                    let plain = decrypt_secret_value(&other_dek, other_val, &old_aad, other_author_pk)?;
                    let current_other_epoch = manifest
                        .current_epoch(&other_val.scope_id)
                        .unwrap_or(other_val.dek_epoch);
                    let current_other_dek = manifest.unwrap_dek(
                        &other_val.scope_id,
                        current_other_epoch,
                        &caller_enc_kp,
                    )?;
                    let rebound = encrypt_secret_value(
                        &current_other_dek,
                        &SecretEncryptParams {
                            workspace_id: workspace_id.clone(),
                            node_id: node_id.clone(),
                            patch_id: next_patch_id.clone(),
                            scope_id: other_val.scope_id.clone(),
                            dek_epoch: current_other_epoch,
                            contract_hash: contract_hash.clone(),
                            author: signer_kp.actor_id.clone(),
                            updated_at_unix: now,
                        },
                        &plain,
                        &signer_kp,
                    )?;
                    reencrypted.insert(other_env.clone(), rebound);
                }
                meta.encrypted_values = reencrypted;
            }
        }

        let params = SecretEncryptParams {
            workspace_id,
            node_id: node_id.clone(),
            patch_id: next_patch_id,
            scope_id: req.scope_id.clone(),
            dek_epoch,
            contract_hash,
            author: signer_kp.actor_id.clone(),
            updated_at_unix: now,
        };
        let envelope = encrypt_secret_value(&dek, &params, &req.plaintext_value, &signer_kp)?;
        let is_sensitive_value = meta.value_kind == SecretValueKind::Secret
            || (!meta.client_exposed && meta.default_value.as_deref() != Some(plaintext_str));
        if is_sensitive_value {
            self.register_redaction_secret(&req.plaintext_value);
        }
        let envelope_sha512 = envelope.envelope_sha512.clone();
        meta.encrypted_values
            .insert(req.env_name.clone(), envelope);

        let op = if let Some(ref existing) = existing_node {
            let new_body = meta.canonical_body()?;
            if existing.contract == public_contract {
                GraphOp::MutateBody {
                    node_id: node_id.clone(),
                    new_body,
                    new_edges: existing.edges.clone(),
                    new_symbol_spans: Some(vec![]),
                    new_blob_ref: None,
                }
            } else {
                GraphOp::ChangeContract {
                    node_id: node_id.clone(),
                    new_contract: public_contract,
                    new_body,
                    new_edges: existing.edges.clone(),
                    new_symbol_spans: Some(vec![]),
                    new_blob_ref: None,
                }
            }
        } else {
            let secret_node = meta.to_semantic_node(Some(node_id.clone()))?;
            GraphOp::AddNode { node: secret_node }
        };

        let base_frontier = self.repo.frontier_id();
        self.disk_revision.set(None);
        let landed_id = self
            .land_ops_locked(
                &signer_kp.actor_id,
                &format!(
                    "Set encrypted secret {} ({} / {})",
                    req.key_name, req.scope_id, req.env_name
                ),
                base_frontier,
                vec![],
                vec![op],
                Some(&signer_kp),
            )?
            .landed_patch_id()
            .map(str::to_owned)
            .ok_or_else(|| "Secret patch did not advance the Frontier".to_string())?;
        self.persist_metadata()?;
        self.persist_checkpoint()?;

        Ok(SetSecretReport {
            node_id,
            key_name: req.key_name,
            scope_id: req.scope_id,
            env_name: req.env_name,
            dek_epoch,
            patch_id: landed_id,
            frontier: self.repo.frontier_id(),
            envelope_sha512,
        })
    }

    /// Grant `target_actor` access to `scope_id` by wrapping the current epoch DEK to their
    /// `ML-DSA-87`-verified `ML-KEM-1024` public key in `.ket/keyring.json`.
    pub fn grant_secret_scope(
        &mut self,
        scope_id: &str,
        target_actor: &str,
        target_pub_enc_key: Option<ActorEncryptionKeyPair>,
        signer: Option<&ActorKeyPair>,
        enc_kp: Option<&ActorEncryptionKeyPair>,
    ) -> Result<GrantScopeReport, String> {
        self.grant_secret_scope_with_cosigner(
            scope_id,
            target_actor,
            target_pub_enc_key,
            signer,
            enc_kp,
            None,
        )
    }

    /// Grant `target_actor` access to `scope_id`, checking `canManageScopes` (or independent
    /// separation-of-duties co-signer holding `canManageScopes`).
    pub fn grant_secret_scope_with_cosigner(
        &mut self,
        scope_id: &str,
        target_actor: &str,
        target_pub_enc_key: Option<ActorEncryptionKeyPair>,
        signer: Option<&ActorKeyPair>,
        enc_kp: Option<&ActorEncryptionKeyPair>,
        cosigner: Option<&ActorKeyPair>,
    ) -> Result<GrantScopeReport, String> {
        validate_scope_id(scope_id)?;
        let signer_kp = self.resolve_secret_signer(signer)?;
        if self.access.revoked_actors.contains_key(target_actor) {
            return Err(format!("Cannot grant secret scope to revoked actor '{target_actor}'"));
        }
        self.authorize_scope_op(&signer_kp.actor_id, cosigner, false)?;
        let caller_enc_kp = match enc_kp {
            Some(kp) => {
                kp.verify_binding(&signer_kp.public_only())?;
                let _ = kp.parse_decaps_key()?;
                kp.clone()
            }
            None => self.local_encryption_key()?,
        };
        let _lock = self.lock_current()?;
        let now = unix_now_secs();
        let mut manifest = self
            .load_verified_keyring()?
            .ok_or_else(|| "No keyring manifest found; set a secret or create a scope first".to_string())?;
        if let Some(pub_key) = target_pub_enc_key {
            if pub_key.actor_id != target_actor {
                return Err(format!(
                    "Provided encryption key belongs to '{}', not '{target_actor}'",
                    pub_key.actor_id
                ));
            }
            let target_signer = self
                .keys
                .get(target_actor)
                .ok_or_else(|| format!("Unknown target actor '{target_actor}'"))?
                .clone();
            manifest.register_encryption_key(&pub_key, &target_signer)?;
        }
        let current_epoch = manifest
            .current_epoch(scope_id)
            .ok_or_else(|| format!("Unknown confidentiality scope '{scope_id}'"))?;
        let current_dek = manifest.unwrap_dek(scope_id, current_epoch, &caller_enc_kp)?;
        let epoch =
            manifest.grant_actor_to_scope(scope_id, target_actor, &current_dek, &self.keys, now)?;
        manifest.record_event(
            scope_id,
            epoch,
            KeyAction::Grant,
            vec![target_actor.into()],
            &signer_kp,
            now,
        )?;
        self.save_signed_keyring(&mut manifest, &signer_kp)?;
        if let Some(pol) = self.policies.get_mut(target_actor) {
            if !pol.allows_secret_scope(scope_id) {
                pol.allowed_secret_scopes.push(scope_id.to_string());
                self.persist_metadata()?;
            }
        }
        Ok(GrantScopeReport {
            scope_id: scope_id.to_string(),
            actor_id: target_actor.to_string(),
            dek_epoch: epoch,
            authorized_actors: manifest.authorized_actors(scope_id),
        })
    }

    /// Revoke `target_actor` from `scope_id`, rotating the scope DEK to `DEK_v{n+1}` wrapped only
    /// to remaining authorized principals and flagging previously exposed secrets as `NeedsRotation`.
    pub fn revoke_secret_scope(
        &mut self,
        scope_id: &str,
        target_actor: &str,
        signer: Option<&ActorKeyPair>,
    ) -> Result<RevokeScopeReport, String> {
        self.revoke_secret_scope_with_cosigner(scope_id, target_actor, signer, None)
    }

    /// Revoke `target_actor` from `scope_id` and rotate its DEK, checking `canRotateDeks`
    /// (or an independent separation-of-duties co-signer holding `canRotateDeks`).
    pub fn revoke_secret_scope_with_cosigner(
        &mut self,
        scope_id: &str,
        target_actor: &str,
        signer: Option<&ActorKeyPair>,
        cosigner: Option<&ActorKeyPair>,
    ) -> Result<RevokeScopeReport, String> {
        self.revoke_secret_scope_with_provider(scope_id, target_actor, signer, cosigner, None)
    }

    pub fn revoke_secret_scope_with_provider(
        &mut self,
        scope_id: &str,
        target_actor: &str,
        signer: Option<&ActorKeyPair>,
        cosigner: Option<&ActorKeyPair>,
        provider: Option<&dyn DekProvider>,
    ) -> Result<RevokeScopeReport, String> {
        validate_scope_id(scope_id)?;
        let signer_kp = self.resolve_secret_signer(signer)?;
        let authorized_via_policy = self
            .authorize_scope_op(&signer_kp.actor_id, cosigner, true)
            .is_ok();
        let can_revoke = authorized_via_policy
            || self
                .policies
                .get(&signer_kp.actor_id)
                .is_some_and(|p| p.can_manage_policy)
            || self
                .load_verified_keyring()?
                .is_some_and(|m| m.is_actor_authorized(scope_id, &signer_kp.actor_id));
        if !can_revoke {
            return Err(format!(
                "Actor '{}' lacks authorization to revoke principals from scope '{scope_id}'",
                signer_kp.actor_id
            ));
        }

        let _lock = self.lock_current()?;
        let now = unix_now_secs();
        let mut manifest = self
            .load_verified_keyring()?
            .ok_or_else(|| "No keyring manifest found".to_string())?;
        let previous_epoch = manifest
            .current_epoch(scope_id)
            .ok_or_else(|| format!("Unknown confidentiality scope '{scope_id}'"))?;
        let active = manifest.active_epoch(scope_id)?;
        if (!active.external.is_empty() || active.recovery.is_some()) && !authorized_via_policy {
            return Err("Enterprise custody rotation requires canRotateDeks".into());
        }
        let new_epoch = manifest.rotate_custody(
            scope_id,
            Some(target_actor),
            None,
            &self.keys,
            &self.inactive_recipients(active),
            now,
            provider,
            &signer_kp,
        )?;
        self.save_signed_keyring(&mut manifest, &signer_kp)?;
        if let Some(pol) = self.policies.get_mut(target_actor) {
            let before = pol.allowed_secret_scopes.len();
            pol.allowed_secret_scopes.retain(|s| s != scope_id);
            if pol.allowed_secret_scopes.len() != before {
                self.persist_metadata()?;
            }
        }
        let audit = self.audit_secrets_with_manifest(Some(&manifest), now);
        let needs_rotation: Vec<SecretNeedsRotationEntry> = audit
            .needs_rotation
            .into_iter()
            .filter(|entry| entry.scope_id == scope_id)
            .collect();
        Ok(RevokeScopeReport {
            scope_id: scope_id.to_string(),
            revoked_actor: target_actor.to_string(),
            previous_epoch,
            new_epoch,
            remaining_actors: manifest.authorized_actors(scope_id),
            needs_rotation,
        })
    }

    fn authorize_scope_op(
        &self,
        actor_id: &str,
        cosigner: Option<&ActorKeyPair>,
        is_dek_rotation: bool,
    ) -> Result<(), String> {
        let actor_policy = self
            .effective_actor_policy(actor_id)
            .ok_or_else(|| format!("Actor '{actor_id}' has no active capability policy"))?;
        let cosigner_pair = if let Some(cs_kp) = cosigner {
            let reg = self
                .keys
                .get(&cs_kp.actor_id)
                .ok_or_else(|| format!("Unknown co-signer '{}'", cs_kp.actor_id))?;
            if reg.public_key_b64 != cs_kp.public_key_b64 || cs_kp.private_key_b64.is_none() {
                return Err(format!(
                    "Invalid co-signer signing key for '{}'",
                    cs_kp.actor_id
                ));
            }
            let cs_pol = self
                .effective_actor_policy(&cs_kp.actor_id)
                .ok_or_else(|| format!("Co-signer '{}' has no active policy", cs_kp.actor_id))?;
            Some((cs_kp.actor_id.clone(), cs_pol))
        } else {
            None
        };
        let cs_ref = cosigner_pair
            .as_ref()
            .map(|(id, pol)| (id.as_str(), pol));
        if is_dek_rotation {
            authorize_dek_rotation(actor_id, &actor_policy, cs_ref)
        } else {
            authorize_scope_management(actor_id, &actor_policy, cs_ref)
        }
    }

    /// Encrypt every code node in `module` under `scope_id` in `BodyOnly` or `OpaqueScope` mode
    /// and land the signed patch into the semantic frontier.
    pub fn set_module_confidentiality(
        &mut self,
        scope_id: &str,
        module: &str,
        mode: ConfidentialityMode,
        signer: Option<&ActorKeyPair>,
        enc_kp: Option<&ActorEncryptionKeyPair>,
        cosigner: Option<&ActorKeyPair>,
    ) -> Result<SetConfidentialityReport, String> {
        validate_scope_id(scope_id)?;
        if mode == ConfidentialityMode::Public {
            return Err("set_module_confidentiality requires BodyOnly or OpaqueScope mode".into());
        }
        let signer_kp = self.resolve_secret_signer(signer)?;
        if self.access.revoked_actors.contains_key(&signer_kp.actor_id) {
            return Err(format!("Actor '{}' is revoked", signer_kp.actor_id));
        }
        self.authorize_scope_op(&signer_kp.actor_id, cosigner, false)?;
        let caller_enc_kp = match enc_kp {
            Some(kp) => {
                kp.verify_binding(&signer_kp.public_only())?;
                let _ = kp.parse_decaps_key()?;
                kp.clone()
            }
            None => self.ensure_local_encryption_key(&signer_kp)?.1,
        };

        let _lock = self.lock_current()?;
        let now = unix_now_secs();
        let workspace_id = self.workspace_id();
        let mut manifest = self
            .load_verified_keyring()?
            .unwrap_or_else(|| KeyringManifest::new(workspace_id.clone(), now));
        let mut manifest_dirty = if manifest.encryption_keys.contains_key(&signer_kp.actor_id) {
            false
        } else {
            manifest.register_encryption_key(
                &caller_enc_kp.public_only(),
                &signer_kp.public_only(),
            )?;
            true
        };
        let (dek_epoch, dek) = if let Some(epoch) = manifest.current_epoch(scope_id) {
            let dek = manifest.unwrap_dek(scope_id, epoch, &caller_enc_kp)?;
            (epoch, dek)
        } else {
            let (epoch, dek) = manifest.create_or_rotate_scope(
                scope_id,
                std::slice::from_ref(&signer_kp.actor_id),
                vec![],
                &signer_kp.actor_id,
                now,
                &self.keys,
            )?;
            manifest.record_event(
                scope_id,
                epoch,
                KeyAction::Create,
                vec![signer_kp.actor_id.clone()],
                &signer_kp,
                now,
            )?;
            manifest_dirty = true;
            (epoch, dek)
        };
        if manifest_dirty {
            self.save_signed_keyring(&mut manifest, &signer_kp)?;
        }

        let target_nodes: Vec<SemanticNode> = self
            .repo
            .graph
            .get_nodes_by_module(module)
            .into_iter()
            .filter(|n| {
                n.kind != NodeKind::Asset
                    && !n.kind.is_polyglot_resource()
                    && !n.kind.is_secret()
                    && !n.is_opaque_scope()
            })
            .cloned()
            .collect();
        if target_nodes.is_empty() {
            return Err(format!("No code nodes found in module '{module}'"));
        }

        let next_patch_id = format!("p_{}_{}", self.patch_counter + 1, signer_kp.actor_id);
        let mut ops = Vec::new();
        let mut encrypted_node_ids = Vec::new();
        for node in &target_nodes {
            match mode {
                ConfidentialityMode::BodyOnly => {
                    let encrypted = encrypt_body_only_node(
                        node,
                        &dek,
                        &workspace_id,
                        &next_patch_id,
                        scope_id,
                        dek_epoch,
                        &signer_kp,
                        now,
                    )?;
                    encrypted_node_ids.push(encrypted.id.clone());
                    ops.push(GraphOp::MutateBody {
                        node_id: encrypted.id,
                        new_body: encrypted.body,
                        new_edges: encrypted.edges,
                        new_symbol_spans: Some(vec![]),
                        new_blob_ref: None,
                    });
                }
                ConfidentialityMode::OpaqueScope => {
                    let opaque = encrypt_opaque_node(
                        node,
                        None,
                        &dek,
                        &workspace_id,
                        &next_patch_id,
                        scope_id,
                        dek_epoch,
                        &signer_kp,
                        now,
                    )?;
                    encrypted_node_ids.push(opaque.id.clone());
                    self.register_opaque_node_redaction(
                        &opaque.id,
                        Some(&node.module),
                        Some(&node.name),
                        node.file_path.as_deref(),
                    );
                    self.register_opaque_node_redaction(&node.id, None, None, None);
                    ops.push(GraphOp::RemoveNode {
                        node_id: node.id.clone(),
                    });
                    ops.push(GraphOp::AddNode { node: opaque });
                }
                ConfidentialityMode::Public => unreachable!(),
            }
        }

        let base_frontier = self.repo.frontier_id();
        self.disk_revision.set(None);
        let landed_id = self
            .land_ops_locked(
                &signer_kp.actor_id,
                &format!(
                    "Encrypt module {module} under {scope_id} ({})",
                    mode.as_str()
                ),
                base_frontier,
                vec![],
                ops,
                Some(&signer_kp),
            )?
            .landed_patch_id()
            .map(str::to_owned)
            .ok_or_else(|| "Confidentiality patch did not advance the Frontier".to_string())?;
        self.persist_metadata()?;
        self.persist_checkpoint()?;

        Ok(SetConfidentialityReport {
            scope_id: scope_id.to_string(),
            mode,
            dek_epoch,
            encrypted_node_ids,
            patch_id: landed_id,
            frontier: self.repo.frontier_id(),
        })
    }

    /// Directly add a new `BodyOnly` or `OpaqueScope` confidential node so plaintext body
    /// (and in `OpaqueScope` mode, plaintext name, path, and contract) never enter `log.jsonl`.
    pub fn add_confidential_node(
        &mut self,
        scope_id: &str,
        node: &SemanticNode,
        mode: ConfidentialityMode,
        signer: Option<&ActorKeyPair>,
        enc_kp: Option<&ActorEncryptionKeyPair>,
    ) -> Result<SetConfidentialityReport, String> {
        validate_scope_id(scope_id)?;
        if mode == ConfidentialityMode::Public {
            return Err("add_confidential_node requires BodyOnly or OpaqueScope mode".into());
        }
        let signer_kp = self.resolve_secret_signer(signer)?;
        if self.access.revoked_actors.contains_key(&signer_kp.actor_id) {
            return Err(format!("Actor '{}' is revoked", signer_kp.actor_id));
        }
        self.authorize_scope_op(&signer_kp.actor_id, None, false)?;
        let caller_enc_kp = match enc_kp {
            Some(kp) => {
                kp.verify_binding(&signer_kp.public_only())?;
                let _ = kp.parse_decaps_key()?;
                kp.clone()
            }
            None => self.ensure_local_encryption_key(&signer_kp)?.1,
        };

        let _lock = self.lock_current()?;
        let now = unix_now_secs();
        let workspace_id = self.workspace_id();
        let mut manifest = self
            .load_verified_keyring()?
            .unwrap_or_else(|| KeyringManifest::new(workspace_id.clone(), now));
        let mut manifest_dirty = if manifest.encryption_keys.contains_key(&signer_kp.actor_id) {
            false
        } else {
            manifest.register_encryption_key(
                &caller_enc_kp.public_only(),
                &signer_kp.public_only(),
            )?;
            true
        };
        let (dek_epoch, dek) = if let Some(epoch) = manifest.current_epoch(scope_id) {
            let dek = manifest.unwrap_dek(scope_id, epoch, &caller_enc_kp)?;
            (epoch, dek)
        } else {
            let (epoch, dek) = manifest.create_or_rotate_scope(
                scope_id,
                std::slice::from_ref(&signer_kp.actor_id),
                vec![],
                &signer_kp.actor_id,
                now,
                &self.keys,
            )?;
            manifest.record_event(
                scope_id,
                epoch,
                KeyAction::Create,
                vec![signer_kp.actor_id.clone()],
                &signer_kp,
                now,
            )?;
            manifest_dirty = true;
            (epoch, dek)
        };
        if manifest_dirty {
            self.save_signed_keyring(&mut manifest, &signer_kp)?;
        }

        let next_patch_id = format!("p_{}_{}", self.patch_counter + 1, signer_kp.actor_id);
        let encrypted = match mode {
            ConfidentialityMode::BodyOnly => encrypt_body_only_node(
                node,
                &dek,
                &workspace_id,
                &next_patch_id,
                scope_id,
                dek_epoch,
                &signer_kp,
                now,
            )?,
            ConfidentialityMode::OpaqueScope => {
                let opaque = encrypt_opaque_node(
                    node,
                    None,
                    &dek,
                    &workspace_id,
                    &next_patch_id,
                    scope_id,
                    dek_epoch,
                    &signer_kp,
                    now,
                )?;
                self.register_opaque_node_redaction(
                    &opaque.id,
                    Some(&node.module),
                    Some(&node.name),
                    node.file_path.as_deref(),
                );
                self.register_opaque_node_redaction(&node.id, None, None, None);
                opaque
            }
            ConfidentialityMode::Public => unreachable!(),
        };
        let enc_id = encrypted.id.clone();
        let base_frontier = self.repo.frontier_id();
        self.disk_revision.set(None);
        let landed_id = self
            .land_ops_locked(
                &signer_kp.actor_id,
                &format!("Add confidential node under {scope_id} ({})", mode.as_str()),
                base_frontier,
                vec![],
                vec![GraphOp::AddNode { node: encrypted }],
                Some(&signer_kp),
            )?
            .landed_patch_id()
            .map(str::to_owned)
            .ok_or_else(|| "Confidential node patch did not advance the Frontier".to_string())?;
        self.persist_metadata()?;
        self.persist_checkpoint()?;

        Ok(SetConfidentialityReport {
            scope_id: scope_id.to_string(),
            mode,
            dek_epoch,
            encrypted_node_ids: vec![enc_id],
            patch_id: landed_id,
            frontier: self.repo.frontier_id(),
        })
    }

    /// Build a caller-scoped in-memory [`SemanticGraph`] view enforcing `policy.allowed_read_modules`
    /// and `policy.allowed_secret_scopes`, transparently decrypting `BodyOnly` and `OpaqueScope`
    /// nodes when `enc_kp` is supplied and authorized.
    pub fn decrypt_graph_for_actor(
        &self,
        policy: &CapabilityPolicy,
        enc_kp: Option<&ActorEncryptionKeyPair>,
    ) -> Result<DecryptedGraphView, String> {
        let manifest = if enc_kp.is_some() {
            self.load_verified_keyring()?
        } else {
            None
        };
        let workspace_id = self.workspace_id();
        let mut dek_cache: BTreeMap<(String, u64), ket_crypto::ScopeDek> = BTreeMap::new();
        let mut out_nodes = Vec::with_capacity(self.repo.graph.nodes.len());
        let mut decrypted_confidential = false;
        let mut decrypted_node_ids = BTreeSet::new();
        let mut stubbed_modules = BTreeSet::new();
        let mut hidden_opaque_count = 0usize;

        if let Some(kp) = enc_kp {
            let signer_pk = self.keys.get(&kp.actor_id).ok_or_else(|| {
                format!("Actor '{}' is not an enrolled workspace principal", kp.actor_id)
            })?;
            if self.access.revoked_actors.contains_key(&kp.actor_id) {
                return Err(format!("Actor '{}' is revoked", kp.actor_id));
            }
            kp.verify_binding(signer_pk)?;
        }

        for node in self.repo.graph.nodes.values() {
            if let Some(ref conf) = node.confidentiality {
                match conf.mode {
                    ConfidentialityMode::OpaqueScope => {
                        let can_decrypt = enc_kp.is_some()
                            && policy.allows_secret_scope(&conf.scope_id)
                            && manifest.as_ref().is_some_and(|m| {
                                enc_kp.is_some_and(|kp| {
                                    m.is_actor_authorized(&conf.scope_id, &kp.actor_id)
                                })
                            });
                        if can_decrypt {
                            let kp = enc_kp.unwrap();
                            let m = manifest.as_ref().unwrap();
                            let key = (conf.scope_id.clone(), conf.envelope.dek_epoch);
                            let dek = if let Some(cached) = dek_cache.get(&key) {
                                cached.clone()
                            } else {
                                let unwrapped =
                                    m.unwrap_dek(&conf.scope_id, conf.envelope.dek_epoch, kp)?;
                                dek_cache.insert(key, unwrapped.clone());
                                unwrapped
                            };
                            let author_pk = self.keys.get(&conf.envelope.author);
                            let plain =
                                decrypt_opaque_node(node, &dek, &workspace_id, author_pk)?;
                            self.register_opaque_node_redaction(
                                &node.id,
                                Some(&plain.module),
                                Some(&plain.name),
                                plain.file_path.as_deref(),
                            );
                            if policy.allows_read_module(&plain.module) {
                                decrypted_node_ids.insert(plain.id.clone());
                                out_nodes.push(plain);
                                decrypted_confidential = true;
                            } else {
                                hidden_opaque_count += 1;
                            }
                        } else {
                            hidden_opaque_count += 1;
                        }
                    }
                    ConfidentialityMode::BodyOnly => {
                        let can_decrypt = enc_kp.is_some()
                            && policy.allows_read_module(&node.module)
                            && policy.allows_secret_scope(&conf.scope_id)
                            && manifest.as_ref().is_some_and(|m| {
                                enc_kp.is_some_and(|kp| {
                                    m.is_actor_authorized(&conf.scope_id, &kp.actor_id)
                                })
                            });
                        if can_decrypt {
                            let kp = enc_kp.unwrap();
                            let m = manifest.as_ref().unwrap();
                            let key = (conf.scope_id.clone(), conf.envelope.dek_epoch);
                            let dek = if let Some(cached) = dek_cache.get(&key) {
                                cached.clone()
                            } else {
                                let unwrapped =
                                    m.unwrap_dek(&conf.scope_id, conf.envelope.dek_epoch, kp)?;
                                dek_cache.insert(key, unwrapped.clone());
                                unwrapped
                            };
                            let author_pk = self.keys.get(&conf.envelope.author);
                            let plain =
                                decrypt_body_only_node(node, &dek, &workspace_id, author_pk)?;
                            decrypted_node_ids.insert(plain.id.clone());
                            out_nodes.push(plain);
                            decrypted_confidential = true;
                        } else {
                            stubbed_modules.insert(node.module.clone());
                            out_nodes.push(node.clone());
                        }
                    }
                    ConfidentialityMode::Public => {
                        out_nodes.push(node.clone());
                    }
                }
            } else if node.kind == NodeKind::Asset
                || node.kind.is_polyglot_resource()
                || node.kind.is_secret()
                || policy.allows_read_module(&node.module)
            {
                out_nodes.push(node.clone());
            } else {
                stubbed_modules.insert(node.module.clone());
                let mut stub_node = node.clone();
                stub_node.body = String::new();
                stub_node.symbol_spans.clear();
                stub_node.leading_trivia = None;
                stub_node.source_layout = None;
                stub_node.confidentiality = Some(Box::new(ket_core::ConfidentialityEnvelope {
                    mode: ConfidentialityMode::BodyOnly,
                    scope_id: format!("restricted/{}", node.module),
                    envelope: ket_core::EncryptedEnvValue {
                        version: 1,
                        algorithm: ket_core::SECRET_ENVELOPE_ALGORITHM.to_string(),
                        workspace_id: workspace_id.clone(),
                        node_id: node.id.clone(),
                        patch_id: "redacted".to_string(),
                        scope_id: format!("restricted/{}", node.module),
                        dek_epoch: 1,
                        contract_hash: hash_contract(&node.contract),
                        author: "redacted".to_string(),
                        nonce_b64: String::new(),
                        ciphertext_b64: String::new(),
                        envelope_sha512: String::new(),
                        signature: None,
                        updated_at_unix: 0,
                    },
                }));
                out_nodes.push(stub_node);
            }
        }

        let mut graph = SemanticGraph::new(out_nodes);
        if let Some(root) = self.repo.graph.project_root() {
            graph = graph.with_project_root(root);
        }
        let store_root = self
            .repo
            .graph
            .store_root()
            .unwrap_or(self.store_root.as_path());
        graph = graph.with_store_root(store_root);
        Ok(DecryptedGraphView {
            graph,
            decrypted_confidential,
            decrypted_node_ids,
            stubbed_modules: stubbed_modules.into_iter().map(|m| m.to_string()).collect(),
            hidden_opaque_count,
        })
    }

    /// Decrypt only secrets explicitly permitted by BOTH `policy.allowed_secret_scopes` and
    /// the signed keyring manifest, strictly in memory with zero disk writes.
    pub fn decrypt_env_secrets_for_policy(
        &self,
        env_name: &str,
        policy: &CapabilityPolicy,
        enc_kp: &ActorEncryptionKeyPair,
    ) -> Result<BTreeMap<String, String>, String> {
        let caller_signer = self.keys.get(&enc_kp.actor_id).ok_or_else(|| {
            format!(
                "Caller '{}' is not an enrolled workspace principal",
                enc_kp.actor_id
            )
        })?;
        if self.access.revoked_actors.contains_key(&enc_kp.actor_id) {
            return Err(format!("Actor '{}' is revoked", enc_kp.actor_id));
        }
        enc_kp.verify_binding(caller_signer)?;

        let manifest = self.load_verified_keyring()?;
        let workspace_id = self.workspace_id();
        let mut decrypted = BTreeMap::new();
        let mut dek_cache: BTreeMap<(String, u64), ket_crypto::ScopeDek> = BTreeMap::new();

        let mut secret_nodes: Vec<_> = self
            .repo
            .graph
            .nodes
            .values()
            .filter(|n| n.kind.is_secret())
            .collect();
        secret_nodes.sort_by(|a, b| a.name.cmp(&b.name));

        for node in secret_nodes {
            let meta = node
                .secret_metadata
                .as_ref()
                .ok_or_else(|| format!("Secret node '{}' missing secretMetadata", node.id))?;
            if let Some(envelope) = meta.encrypted_values.get(env_name) {
                if !policy.allows_secret_scope(&envelope.scope_id) {
                    continue;
                }
                let m = manifest.as_ref().ok_or_else(|| {
                    format!(
                        "Missing signed .ket/keyring.json required to decrypt '{}' ({env_name})",
                        meta.key_name
                    )
                })?;
                if !m.is_actor_authorized(&envelope.scope_id, &enc_kp.actor_id) {
                    return Err(format!(
                        "Actor '{}' is not currently authorized for scope '{}' (cannot decrypt '{}')",
                        enc_kp.actor_id, envelope.scope_id, meta.key_name
                    ));
                }
                let cache_key = (envelope.scope_id.clone(), envelope.dek_epoch);
                let dek = if let Some(cached) = dek_cache.get(&cache_key) {
                    cached.clone()
                } else {
                    let unwrapped =
                        m.unwrap_dek(&envelope.scope_id, envelope.dek_epoch, enc_kp)?;
                    dek_cache.insert(cache_key, unwrapped.clone());
                    unwrapped
                };
                let author_pk = self.keys.get(&envelope.author).ok_or_else(|| {
                    format!(
                        "Secret '{}' env '{env_name}' signed by unknown actor '{}'",
                        meta.key_name, envelope.author
                    )
                })?;
                let expected_aad = SecretEnvelopeAad {
                    workspace_id: workspace_id.clone(),
                    node_id: node.id.clone(),
                    scope_id: envelope.scope_id.clone(),
                    dek_epoch: envelope.dek_epoch,
                    contract_hash: hash_contract(&node.contract),
                    author: envelope.author.clone(),
                };
                let plain_bytes =
                    decrypt_secret_value(&dek, envelope, &expected_aad, Some(author_pk))?;
                let plain_str = String::from_utf8(plain_bytes).map_err(|_| {
                    format!("Decrypted secret '{}' is not valid UTF-8", meta.key_name)
                })?;
                if meta.value_kind == SecretValueKind::Secret
                    || (!meta.client_exposed && meta.default_value.as_deref() != Some(plain_str.as_str()))
                {
                    self.register_redaction_secret(plain_str.as_bytes());
                }
                decrypted.insert(meta.key_name.clone(), plain_str);
            } else if meta.value_kind != SecretValueKind::Secret {
                if let Some(ref def) = meta.default_value {
                    decrypted.insert(meta.key_name.clone(), def.clone());
                }
            }
        }
        Ok(decrypted)
    }

    /// Immediately crypto-shred `scope_id` by destroying all wrapped DEK entries across every
    /// epoch in `.ket/keyring.json` so all ciphertexts under `scope_id` become cryptographically
    /// unrecoverable immediately, prior to asynchronous physical chunk purge during GC sweep.
    pub fn shred_secret_scope(
        &mut self,
        scope_id: &str,
        reason: Option<String>,
        signer: Option<&ActorKeyPair>,
    ) -> Result<ShredScopeReport, String> {
        validate_scope_id(scope_id)?;
        let signer_kp = self.resolve_secret_signer(signer)?;
        let can_shred = self.policies.get(&signer_kp.actor_id).is_some_and(|p| {
            p.can_manage_policy || p.can_excise_actors || p.can_rotate_deks
        }) || self
            .load_verified_keyring()?
            .is_some_and(|m| m.is_actor_authorized(scope_id, &signer_kp.actor_id));
        if !can_shred {
            return Err(format!(
                "Actor '{}' lacks authorization to crypto-shred scope '{scope_id}'",
                signer_kp.actor_id
            ));
        }

        let _lock = self.lock_current()?;
        let now = unix_now_secs();
        let mut manifest = self
            .load_verified_keyring()?
            .ok_or_else(|| "No keyring manifest found".to_string())?;
        let shredded = manifest.shred_scope(scope_id, &signer_kp.actor_id, reason, now)?;
        manifest.record_event(
            scope_id,
            shredded.last_epoch,
            KeyAction::Shred,
            vec![],
            &signer_kp,
            now,
        )?;
        self.save_signed_keyring(&mut manifest, &signer_kp)?;

        let affected_secret_nodes: Vec<NodeId> = self
            .repo
            .graph
            .nodes
            .values()
            .filter(|n| {
                n.secret_metadata.as_ref().is_some_and(|meta| {
                    meta.scope_id == scope_id
                        || meta
                            .encrypted_values
                            .values()
                            .any(|env| env.scope_id == scope_id)
                }) || n
                    .confidentiality
                    .as_ref()
                    .is_some_and(|conf| conf.scope_id == scope_id)
            })
            .map(|n| n.id.clone())
            .collect();

        Ok(ShredScopeReport {
            shredded,
            affected_secret_nodes,
        })
    }

    /// Perform a zero-key cryptographic and rotation audit of the keyring and all `NodeKind::Secret` nodes.
    pub fn audit_secrets(&self) -> Result<SecretAuditReport, String> {
        let now = unix_now_secs();
        let path = self.keyring_path();
        if !path.try_exists().map_err(|e| e.to_string())? {
            return Ok(self.audit_secrets_with_manifest(None, now));
        }
        match self.load_verified_keyring() {
            Ok(manifest) => Ok(self.audit_secrets_with_manifest(manifest.as_ref(), now)),
            Err(err) => {
                let mut report = self.audit_secrets_with_manifest(None, now);
                report.keyring_present = true;
                report.keyring_verified = false;
                report.ok = false;
                report.errors.insert(0, err);
                Ok(report)
            }
        }
    }

    fn audit_secrets_with_manifest(
        &self,
        manifest: Option<&KeyringManifest>,
        now_unix: u64,
    ) -> SecretAuditReport {
        let mut errors = Vec::new();
        let mut scopes = Vec::new();
        let mut secrets = Vec::new();
        let mut needs_rotation = Vec::new();

        if let Some(m) = manifest {
            for (scope_id, scope) in &m.scopes {
                let mut revoked = BTreeSet::new();
                for ep in scope.epochs.values() {
                    for actor in &ep.revoked_actors {
                        revoked.insert(actor.clone());
                    }
                }
                let authorized = m.authorized_actors(scope_id);
                for auth in &authorized {
                    revoked.remove(auth);
                }
                scopes.push(ScopeAuditEntry {
                    scope_id: scope_id.clone(),
                    current_epoch: scope.current_epoch,
                    authorized_actors: authorized,
                    revoked_actors: revoked.into_iter().collect(),
                });
            }
        }

        let workspace_id = self.workspace_id();
        let mut secret_nodes: Vec<_> = self
            .repo
            .graph
            .secret_node_ids()
            .into_iter()
            .filter_map(|id| self.repo.graph.get_node_arc(&id))
            .filter(|n| n.kind.is_secret())
            .collect();
        secret_nodes.sort_by(|a, b| a.name.cmp(&b.name));

        for node in &secret_nodes {
            if let Err(err) = verify_secret_node_envelopes(node, Some(&workspace_id), &self.keys) {
                errors.push(err);
            }
            let Some(ref meta) = node.secret_metadata else {
                errors.push(format!("Secret node '{}' missing secretMetadata", node.id));
                continue;
            };
            let configured_envs: Vec<String> = meta.encrypted_values.keys().cloned().collect();
            let missing_required_envs: Vec<String> = meta
                .required_envs
                .iter()
                .filter(|env| {
                    let has_default =
                        meta.value_kind != SecretValueKind::Secret && meta.default_value.is_some();
                    !meta.encrypted_values.contains_key(*env) && !has_default
                })
                .cloned()
                .collect();

            let mut key_needs_rotation = false;
            for (env_name, envelope) in &meta.encrypted_values {
                let current_scope_epoch = manifest
                    .and_then(|m| m.current_epoch(&envelope.scope_id))
                    .unwrap_or(envelope.dek_epoch);
                if envelope.dek_epoch < current_scope_epoch {
                    key_needs_rotation = true;
                    needs_rotation.push(SecretNeedsRotationEntry {
                        node_id: node.id.clone(),
                        key_name: meta.key_name.clone(),
                        env_name: env_name.clone(),
                        scope_id: envelope.scope_id.clone(),
                        secret_dek_epoch: envelope.dek_epoch,
                        current_scope_epoch,
                        status: "NeedsRotation".to_string(),
                        reason: format!(
                            "Encrypted under DEK_v{} prior to scope rotation to DEK_v{} (principal revoked)",
                            envelope.dek_epoch, current_scope_epoch
                        ),
                    });
                } else if let Some(ttl) = meta.rotation_ttl_secs {
                    if now_unix.saturating_sub(envelope.updated_at_unix) > ttl {
                        key_needs_rotation = true;
                        needs_rotation.push(SecretNeedsRotationEntry {
                            node_id: node.id.clone(),
                            key_name: meta.key_name.clone(),
                            env_name: env_name.clone(),
                            scope_id: envelope.scope_id.clone(),
                            secret_dek_epoch: envelope.dek_epoch,
                            current_scope_epoch,
                            status: "NeedsRotation".to_string(),
                            reason: format!(
                                "Rotation TTL ({ttl}s) exceeded for {} in {env_name}",
                                meta.key_name
                            ),
                        });
                    }
                }
            }

            secrets.push(SecretKeyAuditEntry {
                node_id: node.id.clone(),
                key_name: meta.key_name.clone(),
                value_kind: meta.value_kind,
                scope_id: meta.scope_id.clone(),
                required_envs: meta.required_envs.clone(),
                configured_envs,
                missing_required_envs,
                client_exposed: meta.client_exposed,
                needs_rotation: key_needs_rotation,
            });
        }

        SecretAuditReport {
            lifecycle: manifest.map_or_else(Vec::new, |m| m.lifecycle.clone()),
            ok: errors.is_empty(),
            keyring_present: manifest.is_some(),
            keyring_verified: manifest.is_some() && errors.is_empty(),
            scopes,
            secrets,
            needs_rotation,
            errors,
        }
    }

    /// Optionally initialize a track's configured `secretScope` in `.ket/keyring.json`.
    ///
    /// When `explicit_init` is `false`, only initializes if a local signing key and registered
    /// encryption key are already present; when `explicit_init` is `true`, creates or loads
    /// the local encryption key and fails closed if the signing key is unavailable.
    pub(super) fn maybe_init_track_secret_scope(
        &mut self,
        scope_id: &str,
        actor_id: &str,
        explicit_init: bool,
    ) -> Result<bool, String> {
        validate_scope_id(scope_id)?;
        let existing_manifest = self.load_verified_keyring()?;
        if existing_manifest
            .as_ref()
            .is_some_and(|m| m.scopes.contains_key(scope_id))
        {
            return Ok(false);
        }
        let Ok(signer_kp) = self.local_signer() else {
            if explicit_init {
                return Err(format!(
                    "Cannot initialize secretScope '{scope_id}': local signing key for '{actor_id}' is unavailable"
                ));
            }
            return Ok(false);
        };
        if signer_kp.actor_id != actor_id {
            if explicit_init {
                return Err(format!(
                    "Cannot initialize secretScope '{scope_id}': local signing key belongs to '{}', not '{actor_id}'",
                    signer_kp.actor_id
                ));
            }
            return Ok(false);
        }
        let now = unix_now_secs();
        let workspace_id = self.workspace_id();
        let mut manifest =
            existing_manifest.unwrap_or_else(|| KeyringManifest::new(workspace_id, now));
        if !manifest.encryption_keys.contains_key(actor_id) {
            if !explicit_init {
                return Ok(false);
            }
            let (_, enc_kp) = self.ensure_local_encryption_key(&signer_kp)?;
            manifest.register_encryption_key(&enc_kp.public_only(), &signer_kp.public_only())?;
        }
        let (epoch, _) = manifest.create_or_rotate_scope(
            scope_id,
            std::slice::from_ref(&signer_kp.actor_id),
            vec![],
            &signer_kp.actor_id,
            now,
            &self.keys,
        )?;
        manifest.record_event(
            scope_id,
            epoch,
            KeyAction::Create,
            vec![actor_id.into()],
            &signer_kp,
            now,
        )?;
        self.save_signed_keyring(&mut manifest, &signer_kp)?;
        if let Some(pol) = self.policies.get_mut(actor_id) {
            if !pol.allows_secret_scope(scope_id) {
                pol.allowed_secret_scopes.push(scope_id.to_string());
            }
        }
        Ok(true)
    }

    /// Decrypt all authorized secrets for `track_name` strictly in memory with ZERO disk writes.
    ///
    /// Fails closed if the keyring manifest is missing/unverified, the caller is unauthorized
    /// for a secret's scope/epoch, a required secret is missing for `track_name`, or any AAD/tag/
    /// signature verification check fails.
    pub fn decrypt_track_secrets_in_memory(
        &self,
        track_name: &str,
        enc_kp: &ActorEncryptionKeyPair,
    ) -> Result<BTreeMap<String, String>, String> {
        let caller_signer = self.keys.get(&enc_kp.actor_id).ok_or_else(|| {
            format!(
                "Caller '{}' is not an enrolled workspace principal",
                enc_kp.actor_id
            )
        })?;
        if self.access.revoked_actors.contains_key(&enc_kp.actor_id) {
            return Err(format!("Actor '{}' is revoked", enc_kp.actor_id));
        }
        enc_kp.verify_binding(caller_signer)?;

        let manifest = self.load_verified_keyring()?;
        self.decrypt_track_values(track_name, &enc_kp.actor_id, |scope, epoch| {
            let m = manifest.as_ref().ok_or("Missing signed .ket/keyring.json")?;
            if !m.is_actor_authorized(scope, &enc_kp.actor_id) {
                return Err(format!("Actor '{}' is not currently authorized for scope '{scope}'", enc_kp.actor_id));
            }
            m.unwrap_dek(scope, epoch, enc_kp)
        })
    }

    pub fn decrypt_track_with_provider(
        &mut self,
        track: &str,
        id: &str,
        provider: &dyn DekProvider,
        signer: &ActorKeyPair,
    ) -> Result<BTreeMap<String, String>, String> {
        let _lock = self.lock_current()?;
        self.resolve_secret_signer(Some(signer))?;
        if self.effective_actor_policy(&signer.actor_id).is_none() {
            return Err("Inactive workload".into());
        }
        let mut m = self.load_verified_keyring()?.ok_or("Missing keyring")?;
        self.decrypt_track_values(track, &signer.actor_id, |scope, epoch| {
            if m.current_epoch(scope) != Some(epoch) {
                return Err("External workload requires current epoch values".into());
            }
            let dek = m.unwrap_external(scope, id, provider)?;
            m.record_event(scope, epoch, KeyAction::ExternalUnwrap, vec![id.into()], signer, unix_now_secs())?;
            self.save_signed_keyring(&mut m, signer)?;
            Ok(dek)
        })
    }

    fn decrypt_track_values(
        &self,
        track_name: &str,
        actor: &str,
        mut unwrap: impl FnMut(&str, u64) -> Result<ket_crypto::ScopeDek, String>,
    ) -> Result<BTreeMap<String, String>, String> {
        let track_state = self.tracks.tracks.get(track_name);
        let track_secret_scope_disabled = track_state.is_some_and(|t| t.secret_scope.is_disabled());
        let track_configured_scope =
            track_state.and_then(ket_core::TrackState::resolved_secret_scope);

        let workspace_id = self.workspace_id();
        let mut decrypted = BTreeMap::new();
        let mut dek_cache: BTreeMap<(String, u64), ket_crypto::ScopeDek> = BTreeMap::new();

        let mut secret_nodes: Vec<_> = self
            .repo
            .graph
            .nodes
            .values()
            .filter(|n| n.kind.is_secret())
            .collect();
        secret_nodes.sort_by(|a, b| a.name.cmp(&b.name));

        for node in secret_nodes {
            let meta = node
                .secret_metadata
                .as_ref()
                .ok_or_else(|| format!("Secret node '{}' missing secretMetadata", node.id))?;
            let matched_envelope = if track_secret_scope_disabled {
                None
            } else {
                meta.encrypted_values.get(track_name).or_else(|| {
                    track_configured_scope.as_deref().and_then(|scope| {
                        meta.encrypted_values
                            .values()
                            .find(|env| env.scope_id == scope)
                    })
                })
            };
            if let Some(envelope) = matched_envelope {
                if let Some(actor_pol) = self.effective_actor_policy(actor) {
                    if !actor_pol.allows_secret_scope(&envelope.scope_id) {
                        return Err(format!(
                            "Actor '{}' lacks allowedSecretScopes policy capability for scope '{}' (cannot decrypt '{}')",
                            actor, envelope.scope_id, meta.key_name
                        ));
                    }
                }
                let cache_key = (envelope.scope_id.clone(), envelope.dek_epoch);
                let dek = if let Some(cached) = dek_cache.get(&cache_key) {
                    cached.clone()
                } else {
                    let unwrapped = unwrap(&envelope.scope_id, envelope.dek_epoch)?;
                    dek_cache.insert(cache_key, unwrapped.clone());
                    unwrapped
                };
                let author_pk = self.keys.get(&envelope.author).ok_or_else(|| {
                    format!(
                        "Secret '{}' track '{track_name}' signed by unknown actor '{}'",
                        meta.key_name, envelope.author
                    )
                })?;
                let expected_aad = SecretEnvelopeAad {
                    workspace_id: workspace_id.clone(),
                    node_id: node.id.clone(),
                    scope_id: envelope.scope_id.clone(),
                    dek_epoch: envelope.dek_epoch,
                    contract_hash: hash_contract(&node.contract),
                    author: envelope.author.clone(),
                };
                let plain_bytes =
                    decrypt_secret_value(&dek, envelope, &expected_aad, Some(author_pk))?;
                let plain_str = String::from_utf8(plain_bytes).map_err(|_| {
                    format!("Decrypted secret '{}' is not valid UTF-8", meta.key_name)
                })?;
                if meta.value_kind == SecretValueKind::Secret
                    || (!meta.client_exposed && meta.default_value.as_deref() != Some(plain_str.as_str()))
                {
                    self.register_redaction_secret(plain_str.as_bytes());
                }
                decrypted.insert(meta.key_name.clone(), plain_str);
            } else if meta.value_kind != SecretValueKind::Secret {
                if let Some(ref def) = meta.default_value {
                    decrypted.insert(meta.key_name.clone(), def.clone());
                } else if !track_secret_scope_disabled
                    && meta.required_envs.iter().any(|e| e == track_name)
                {
                    return Err(format!(
                        "Required key '{}' has no value or default configured for track '{track_name}'",
                        meta.key_name
                    ));
                }
            } else if !track_secret_scope_disabled
                && meta.required_envs.iter().any(|e| e == track_name)
            {
                let expected_scope = track_configured_scope
                    .as_deref()
                    .unwrap_or(&meta.scope_id);
                return Err(format!(
                    "Required secret '{}' (scope '{expected_scope}') has no encrypted value for track '{track_name}'",
                    meta.key_name
                ));
            }
        }

        Ok(decrypted)
    }
}

impl KetWorkspaceServer {
    fn custody_manifest(
        &self,
        scope: &str,
        signer: &ActorKeyPair,
    ) -> Result<KeyringManifest, String> {
        let actor = &signer.actor_id;
        self.resolve_secret_signer(Some(signer))?;
        if self.access.revoked_actors.contains_key(actor)
            || !self
                .effective_actor_policy(actor)
                .is_some_and(|p| p.allows_secret_scope(scope))
        {
            return Err("Scope access denied".into());
        }
        let manifest = self.load_verified_keyring()?.ok_or("Missing keyring")?;
        manifest.active_epoch(scope)?;
        Ok(manifest)
    }

    fn inactive_recipients(&self, epoch: &ket_crypto::ScopeKeyringEpoch) -> BTreeSet<String> {
        epoch.wrapped_deks.keys()
            .chain(epoch.recovery.iter().flat_map(|group| group.shares.keys()))
            .filter(|id| self.effective_actor_policy(id).is_none())
            .cloned()
            .collect()
    }

    fn check_custodians(&self, ids: &[String]) -> Result<(), String> {
        if ids.iter().any(|id| {
            self.access.revoked_actors.contains_key(id) || self.effective_actor_policy(id).is_none()
        }) {
            return Err("Inactive custodian".into());
        }
        Ok(())
    }

    pub fn configure_scope_recovery(
        &mut self,
        scope: &str,
        threshold: u8,
        members: &[String],
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
    ) -> Result<(), String> {
        let _lock = self.lock_current()?;
        let mut m = self.custody_manifest(scope, signer)?;
        self.authorize_scope_op(&signer.actor_id, None, false)?;
        self.check_custodians(members)?;
        key.verify_binding(signer)?;
        let epoch = m.active_epoch(scope)?.epoch;
        let dek = m.unwrap_dek(scope, epoch, key)?;
        m.configure_recovery(scope, threshold, members, &dek)?;
        m.record_event(
            scope,
            epoch,
            KeyAction::ConfigureRecovery,
            members.to_vec(),
            signer,
            unix_now_secs(),
        )?;
        self.save_signed_keyring(&mut m, signer)
    }

    pub fn approve_scope_recovery(
        &self,
        scope: &str,
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
        target: &ActorEncryptionKeyPair,
    ) -> Result<RecoveryApproval, String> {
        self.resolve_secret_signer(Some(signer))?;
        self.check_custodians(std::slice::from_ref(&signer.actor_id))?;
        self.authorize_scope_op(&target.actor_id, None, true)?;
        if self.access.revoked_actors.contains_key(&target.actor_id)
            || !self
                .effective_actor_policy(&target.actor_id)
                .is_some_and(|p| p.allows_secret_scope(scope))
        {
            return Err("Recovery target denied".into());
        }
        self.load_verified_keyring()?
            .ok_or("Missing keyring")?
            .approve_recovery(scope, signer, key, target, &self.keys)
    }

    pub fn recover_secret_scope(
        &mut self,
        scope: &str,
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
        approvals: &[RecoveryApproval],
        provider: Option<&dyn DekProvider>,
    ) -> Result<u64, String> {
        let _lock = self.lock_current()?;
        let mut m = self.custody_manifest(scope, signer)?;
        self.authorize_scope_op(&signer.actor_id, None, true)?;
        self.check_custodians(
            &approvals
                .iter()
                .map(|a| a.custodian.clone())
                .collect::<Vec<_>>(),
        )?;
        let epoch = m.recover_and_rotate(
            scope,
            key,
            approvals,
            &self.keys,
            &self.inactive_recipients(m.active_epoch(scope)?),
            unix_now_secs(),
            provider,
            signer,
        )?;
        self.save_signed_keyring(&mut m, signer)?;
        Ok(epoch)
    }

    pub fn grant_external_recipient(
        &mut self,
        scope: &str,
        recipient: ExternalRecipient,
        provider: &dyn DekProvider,
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
    ) -> Result<(), String> {
        let _lock = self.lock_current()?;
        let mut m = self.custody_manifest(scope, signer)?;
        self.authorize_scope_op(&signer.actor_id, None, false)?;
        key.verify_binding(signer)?;
        let epoch = m.active_epoch(scope)?.epoch;
        let dek = m.unwrap_dek(scope, epoch, key)?;
        let id = recipient.key_id.clone();
        m.add_external(scope, recipient, &dek, provider)?;
        m.record_event(
            scope,
            epoch,
            KeyAction::ExternalGrant,
            vec![id],
            signer,
            unix_now_secs(),
        )?;
        self.save_signed_keyring(&mut m, signer)
    }

    pub fn revoke_external_recipient(
        &mut self,
        scope: &str,
        id: &str,
        provider: Option<&dyn DekProvider>,
        signer: &ActorKeyPair,
    ) -> Result<u64, String> {
        let _lock = self.lock_current()?;
        let mut m = self.custody_manifest(scope, signer)?;
        self.authorize_scope_op(&signer.actor_id, None, false)?;
        self.authorize_scope_op(&signer.actor_id, None, true)?;
        let epoch = m.rotate_custody(
            scope,
            None,
            Some(id),
            &self.keys,
            &self.inactive_recipients(m.active_epoch(scope)?),
            unix_now_secs(),
            provider,
            signer,
        )?;
        self.save_signed_keyring(&mut m, signer)?;
        Ok(epoch)
    }

    /// Release a DEK to a policy-authorized workload only after durable audit.
    pub fn unwrap_external_recipient(
        &mut self,
        scope: &str,
        id: &str,
        provider: &dyn DekProvider,
        signer: &ActorKeyPair,
    ) -> Result<ket_crypto::ScopeDek, String> {
        let _lock = self.lock_current()?;
        let mut m = self.custody_manifest(scope, signer)?;
        let epoch = m.active_epoch(scope)?.epoch;
        let dek = m.unwrap_external(scope, id, provider)?;
        m.record_event(
            scope,
            epoch,
            KeyAction::ExternalUnwrap,
            vec![id.into()],
            signer,
            unix_now_secs(),
        )?;
        self.save_signed_keyring(&mut m, signer)?;
        Ok(dek)
    }
}
