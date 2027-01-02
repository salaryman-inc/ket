//! Opaque hosted proposals. Only the local client sees the name, bases and change set.
use super::{generate_action_nonce, unix_now_secs, KetWorkspaceServer, PreparedCheck};
use ket_core::{EncryptedEnvValue, PatchCorrelation};
use ket_crypto::{
    decrypt_secret_value, encrypt_secret_value, patch_digest_sha512, sign_landing_approval,
    sign_patch, verify_secret_envelope, ActorEncryptionKeyPair, ActorKeyPair, KeyRegistry,
    KeyringManifest, SecretEncryptParams,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;

fn bytes(value: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

fn digest(value: &impl Serialize) -> Result<String, String> {
    Ok(hex::encode(Sha512::digest(bytes(value)?)))
}

/// Signed, single-purpose KEM and signing key grants. The manifest signature commits
/// to the tenant, random scope and expiration table through its workspace ID.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LensCertificate {
    pub scope: String,
    pub expires: BTreeMap<String, u64>,
    pub ring: KeyringManifest,
}

impl LensCertificate {
    fn domain(
        tenant: &str,
        scope: &str,
        expires: &BTreeMap<String, u64>,
    ) -> Result<String, String> {
        Ok(format!(
            "ket-private-v1:{}",
            digest(&(tenant, scope, expires))?
        ))
    }

    pub fn permits(&self, actor: &str, now: u64) -> bool {
        self.ring.is_actor_authorized(&self.scope, actor)
            && self.expires.get(actor).is_none_or(|until| now < *until)
    }

    pub fn verify(&self, tenant: &str, keys: &KeyRegistry) -> Result<(), String> {
        let id = self
            .scope
            .strip_prefix("lenses/")
            .ok_or("Invalid private scope")?;
        if id.len() != 32
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || self.ring.workspace_id != Self::domain(tenant, &self.scope, &self.expires)?
            || self.ring.scopes.len() != 1
            || !self.ring.previous_keys.is_empty()
            || !self.ring.lifecycle.is_empty()
            || !self.ring.shredded_scopes.is_empty()
        {
            return Err("Invalid lens certificate".into());
        }
        self.ring.verify(keys)?;
        let owner = self.ring.signer_id.as_deref().ok_or("Missing issuer")?;
        let scope = self.ring.scopes.get(&self.scope).ok_or("Missing scope")?;
        let epoch = scope.epochs.get(&1).ok_or("Missing epoch")?;
        if epoch.created_at_unix != self.ring.updated_at_unix
            || scope.epochs.len() != 1
            || scope.current_epoch != 1
            || epoch.created_by != owner
            || !epoch.external.is_empty()
            || epoch.recovery.is_some()
            || !epoch
                .wrapped_deks
                .keys()
                .eq(self.ring.encryption_keys.keys())
            || !self.permits(owner, 0)
            || self.expires.contains_key(owner)
            || self.expires.iter().any(|(a, t)| {
                !epoch.wrapped_deks.contains_key(a)
                    || *t <= epoch.created_at_unix
                    || t.saturating_sub(epoch.created_at_unix) > 86400
            })
        {
            return Err("Invalid lens grants".into());
        }
        Ok(())
    }
}

/// The public service stores an append-only chain. Its only public audit link
/// after release is the digest of the terminal encrypted envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateLens {
    pub certificate: LensCertificate,
    pub revisions: Vec<EncryptedEnvValue>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PrivateDraft {
    pub name: String,
    pub intent: String,
    pub changes: Vec<Value>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    draft: PrivateDraft,
    frontier: String,
    bases: BTreeMap<String, String>,
}

impl PrivateLens {
    pub fn tip(&self) -> Result<&str, String> {
        self.revisions
            .last()
            .map(|r| r.envelope_sha512.as_str())
            .ok_or_else(|| "Empty lens".into())
    }

    fn params(&self, index: usize, actor: &str, now: u64) -> Result<SecretEncryptParams, String> {
        let parent = if index == 0 {
            digest(&self.certificate)?
        } else {
            self.revisions[index - 1].envelope_sha512.clone()
        };
        Ok(SecretEncryptParams {
            workspace_id: self.certificate.ring.workspace_id.clone(),
            node_id: "opaque-checkpoint".into(),
            patch_id: format!("revision-{index}"),
            scope_id: self.certificate.scope.clone(),
            dek_epoch: 1,
            contract_hash: parent,
            author: actor.into(),
            updated_at_unix: now,
        })
    }

    pub fn verify(&self, tenant: &str, keys: &KeyRegistry) -> Result<(), String> {
        self.certificate.verify(tenant, keys)?;
        self.tip()?;
        for (i, r) in self.revisions.iter().enumerate() {
            if r.updated_at_unix < self.certificate.ring.updated_at_unix
                || !self.certificate.permits(&r.author, r.updated_at_unix)
                || (i == 0 && self.certificate.ring.signer_id.as_ref() != Some(&r.author))
            {
                return Err("Unauthorized private revision".into());
            }
            verify_secret_envelope(
                r,
                &self.params(i, &r.author, r.updated_at_unix)?.aad(),
                keys.get(&r.author).ok_or("Unknown author")?,
            )?;
        }
        Ok(())
    }

    fn snapshot(
        &self,
        index: usize,
        key: &ActorEncryptionKeyPair,
        keys: &KeyRegistry,
    ) -> Result<Snapshot, String> {
        if !self.certificate.permits(&key.actor_id, unix_now_secs()) {
            return Err("No active lens grant".into());
        }
        let dek = self
            .certificate
            .ring
            .unwrap_dek(&self.certificate.scope, 1, key)?;
        let r = &self.revisions[index];
        let plain = decrypt_secret_value(
            &dek,
            r,
            &self.params(index, &r.author, r.updated_at_unix)?.aad(),
            keys.get(&r.author),
        )?;
        serde_json::from_slice(&plain).map_err(|e| e.to_string())
    }

    pub fn open(
        &self,
        tenant: &str,
        key: &ActorEncryptionKeyPair,
        keys: &KeyRegistry,
    ) -> Result<PrivateDraft, String> {
        self.verify(tenant, keys)?;
        Ok(self.snapshot(self.revisions.len() - 1, key, keys)?.draft)
    }
}

impl KetWorkspaceServer {
    /// Issue an isolated, signed grant set without touching the public workspace keyring.
    pub fn create_private_lens(
        &mut self,
        tenant: &str,
        signer: &ActorKeyPair,
        recipients: &[ActorEncryptionKeyPair],
        agents: &BTreeMap<String, u64>,
        draft: PrivateDraft,
    ) -> Result<PrivateLens, String> {
        let now = unix_now_secs();
        let policy = self
            .policies
            .get(&signer.actor_id)
            .ok_or("Unknown issuer")?;
        if !policy.can_manage_scopes || (!agents.is_empty() && !policy.can_issue_certs) {
            return Err("Cannot issue private lens grants".into());
        }
        let scope = format!("lenses/{}", generate_action_nonce()?);
        let expires = agents
            .iter()
            .map(|(a, t)| (a.clone(), now.saturating_add(*t)))
            .collect();
        let mut ring =
            KeyringManifest::new(LensCertificate::domain(tenant, &scope, &expires)?, now);
        for key in recipients {
            if !self.human_actors.contains(&key.actor_id) && !agents.contains_key(&key.actor_id) {
                return Err("Agent and CI recipients require an expiring grant".into());
            }
            if agents.contains_key(&key.actor_id)
                && self.load_verified_keyring()?.is_some_and(|m| {
                    m.encryption_keys
                        .values()
                        .any(|k| k.encapsulation_key_b64 == key.encapsulation_key_b64)
                })
            {
                return Err("Agent requires a fresh, lens-only encryption key".into());
            }
            if ring.encryption_keys.contains_key(&key.actor_id) {
                return Err("Duplicate recipient".into());
            }
            ring.register_encryption_key(
                key,
                self.keys.get(&key.actor_id).ok_or("Unknown recipient")?,
            )?;
        }
        let actors: Vec<_> = ring.encryption_keys.keys().cloned().collect();
        let (_, dek) = ring.create_or_rotate_scope(
            &scope,
            &actors,
            vec![],
            &signer.actor_id,
            now,
            &self.keys,
        )?;
        ring.sign(signer)?;
        let mut lens = PrivateLens {
            certificate: LensCertificate {
                scope,
                expires,
                ring,
            },
            revisions: vec![],
        };
        lens.certificate.verify(tenant, &self.keys)?;
        let state = self.checked_snapshot(&lens.certificate, signer, draft, None)?;
        lens.revisions.push(encrypt_secret_value(
            &dek,
            &lens.params(0, &signer.actor_id, now)?,
            &bytes(&state)?,
            signer,
        )?);
        Ok(lens)
    }

    fn checked_snapshot(
        &mut self,
        grants: &LensCertificate,
        signer: &ActorKeyPair,
        draft: PrivateDraft,
        prior: Option<&Snapshot>,
    ) -> Result<Snapshot, String> {
        let args = json!({"actorId":signer.actor_id,"changes":draft.changes});
        let specs = ket_lang::surgical::parse_change_specs(&args, "ket_check")?;
        let policy = self.policies.get(&signer.actor_id).ok_or("Unknown actor")?;
        super::edit::precheck_change_specs_policy(
            &self.repo.graph,
            &specs,
            policy,
            &signer.actor_id,
        )?;
        let compiled = ket_lang::surgical::compile_change_specs(
            &self.registry,
            &self.repo.graph,
            &specs,
            None,
        )?;
        if compiled
            .ops
            .iter()
            .all(|op| matches!(op, ket_core::GraphOp::RemoveNode { .. }))
        {
            return Err("Expected a nonempty private edit".into());
        }
        for actor in grants.ring.encryption_keys.keys() {
            let recipient = self
                .effective_actor_policy(actor)
                .ok_or("Inactive private recipient")?;
            super::edit::precheck_change_specs_policy(&self.repo.graph, &specs, &recipient, actor)?;
            super::edit::postcheck_ops_policy(
                &self.repo.graph,
                &self.repo.graph,
                &compiled.ops,
                &recipient,
                actor,
            )?;
        }
        let mut bases = BTreeMap::new();
        for op in &compiled.ops {
            let id = op.target_node_id();
            let node = self.repo.graph.get_node(id);
            if node.is_some_and(|n| n.kind.is_secret() || n.confidentiality_scope().is_some()) {
                return Err("Restricted nodes cannot be published by a private lens".into());
            }
            bases.insert(id.to_string(), digest(&node)?);
        }
        if let Some(old) = prior {
            for (id, base) in &old.bases {
                if digest(&self.repo.graph.get_node(id))? != *base {
                    return Err(format!(
                        "Concurrent public edit to {id} requires resolution"
                    ));
                }
            }
        }
        let result = match self.prepare_check_locked(&args)? {
            PreparedCheck::Immediate(v) => v,
            PreparedCheck::NeedsVerification(job) => job.execute(),
        };
        if result["ok"] != true
            || ["structuralConflicts", "causalConflicts", "superpositions"]
                .iter()
                .any(|k| result[k].as_array().is_some_and(|a| !a.is_empty()))
        {
            return Err(format!("ket_check failed: {}", result["summary"]));
        }
        Ok(Snapshot {
            draft,
            frontier: self.repo.frontier_id(),
            bases,
        })
    }

    /// Materialize a new, unregistered projection. Never unwrap unrelated scope DEKs.
    pub fn checkout_private_lens(
        &self,
        tenant: &str,
        lens: &PrivateLens,
        key: &ActorEncryptionKeyPair,
        dir: &std::path::Path,
    ) -> Result<(), String> {
        lens.verify(tenant, &self.keys)?;
        let state = lens.snapshot(lens.revisions.len() - 1, key, &self.keys)?;
        if state.frontier != self.repo.frontier_id() {
            return Err("Rebase before checkout".into());
        }
        let policy = self
            .effective_actor_policy(&key.actor_id)
            .ok_or("Inactive recipient")?;
        let args = json!({"changes":state.draft.changes});
        let specs = ket_lang::surgical::parse_change_specs(&args, "ket_check")?;
        super::edit::precheck_change_specs_policy(
            &self.repo.graph,
            &specs,
            &policy,
            &key.actor_id,
        )?;
        let compiled = ket_lang::surgical::compile_change_specs(
            &self.registry,
            &self.repo.graph,
            &specs,
            None,
        )?;
        super::edit::postcheck_ops_policy(
            &self.repo.graph,
            &self.repo.graph,
            &compiled.ops,
            &policy,
            &key.actor_id,
        )?;
        let patch = self.lens_patch(
            &key.actor_id,
            "Private projection",
            PatchCorrelation::default(),
            state.frontier.clone(),
            compiled.assumes,
            compiled.ops,
            vec![],
        )?;
        self.validate_patch_paths(&patch)?;
        let filtered = self.decrypt_graph_for_actor(&policy, None)?.graph;
        let applied = ket_core::apply_patch_set(&filtered, &[patch]);
        if !applied.structural_conflicts.is_empty()
            || !applied.causal_conflicts.is_empty()
            || !applied.superpositions.is_empty()
        {
            return Err("Cannot project private changes cleanly".into());
        }
        let graph = applied.graph.with_store_root(&self.store_root);
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(dir)
        };
        #[cfg(not(unix))]
        let created = std::fs::create_dir(dir);
        created.map_err(|e| e.to_string())?;
        let destination = dir.canonicalize().map_err(|e| e.to_string())?;
        for root in [&self.source_dir, &self.store_root] {
            if destination.starts_with(root.canonicalize().map_err(|e| e.to_string())?) {
                return Err("Private checkout must be outside the public workspace".into());
            }
        }
        let mut opts = super::lens::LensMaterializeOptions::private_lens();
        opts.redaction = Some(self.redaction_snapshot());
        let (mut manifest, _) = super::lens::open_agent_lens_with_options(
            &self.registry,
            &graph,
            dir,
            &state.frontier,
            &super::lens::LensMaterializationMode::Eager,
            &opts,
        )?;
        manifest
            .metadata
            .insert("privateRevision".into(), lens.tip()?.into());
        manifest.save(dir)
    }

    fn ensure_unreleased(&self, lens: &PrivateLens) -> Result<(), String> {
        let tip = lens.tip()?;
        let entries = self.audit_entries()?;
        let released = entries.iter().any(|entry| {
            entry.causal_patches().iter().any(|patch| {
                patch
                    .metadata
                    .get("declassification")
                    .is_some_and(|id| id == tip)
                    && patch
                        .metadata
                        .get("released")
                        .is_some_and(|value| value == "true")
            })
        });
        if released {
            return Err("Private proposal already integrated".into());
        }
        Ok(())
    }

    /// Recompile the cumulative change set against the current public Frontier.
    pub fn rebase_private_lens(
        &mut self,
        tenant: &str,
        lens: &mut PrivateLens,
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
        edit: Option<PrivateDraft>,
    ) -> Result<(), String> {
        lens.verify(tenant, &self.keys)?;
        self.ensure_unreleased(lens)?;
        if key.actor_id != signer.actor_id {
            return Err("Mismatched lens identity".into());
        }
        let index = lens.revisions.len();
        let old = lens.snapshot(index - 1, key, &self.keys)?;
        let rebase_only = edit.is_none();
        let next = self.checked_snapshot(
            &lens.certificate,
            signer,
            edit.unwrap_or_else(|| old.draft.clone()),
            Some(&old),
        )?;
        if rebase_only && old.bases != next.bases {
            return Err("Rebase would change additional public targets".into());
        }
        let dek = lens
            .certificate
            .ring
            .unwrap_dek(&lens.certificate.scope, 1, key)?;
        lens.revisions.push(encrypt_secret_value(
            &dek,
            &lens.params(index, &signer.actor_id, unix_now_secs())?,
            &bytes(&next)?,
            signer,
        )?);
        Ok(())
    }

    /// Release the final state in one signed patch, or explicitly release each
    /// independent final edit. Intermediate checkpoints stay encrypted in both modes.
    pub fn declassify_private_lens(
        &mut self,
        tenant: &str,
        lens: &PrivateLens,
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
        cosigner: Option<&ActorKeyPair>,
        squash: bool,
    ) -> Result<Vec<String>, String> {
        lens.verify(tenant, &self.keys)?;
        self.ensure_unreleased(lens)?;
        if signer.actor_id != key.actor_id
            || lens.certificate.expires.contains_key(&signer.actor_id)
            || !self
                .policies
                .get(&signer.actor_id)
                .is_some_and(|p| p.can_declassify)
        {
            return Err("canDeclassify required".into());
        }
        let latest = lens.snapshot(lens.revisions.len() - 1, key, &self.keys)?;
        if latest.frontier != self.repo.frontier_id() {
            return Err("Rebase required before release".into());
        }
        if self.access.require_approval.contains(&signer.actor_id) && cosigner.is_none() {
            return Err("Independent approval required".into());
        }
        if cosigner.is_some_and(|reviewer| reviewer.public_key_b64 == signer.public_key_b64) {
            return Err("Independent approval requires a distinct key".into());
        }
        for (id, base) in &latest.bases {
            if digest(&self.repo.graph.get_node(id))? != *base {
                return Err("Public base changed before release".into());
            }
        }
        let changes = latest.draft.changes;
        let batches = if squash {
            vec![changes]
        } else {
            changes.into_iter().map(|v| vec![v]).collect()
        };
        if self.change_set_publication_active() {
            let frontier = latest.frontier;
            let default_track = self.default_landing_track();
            let mut member_patches = Vec::with_capacity(batches.len());
            for (i, batch) in batches.iter().enumerate() {
                if self.repo.frontier_id() != frontier {
                    return Err("Concurrent public edit".into());
                }
                let args = json!({"changes":batch});
                let specs = ket_lang::surgical::parse_change_specs(&args, "ket_check")?;
                let policy = self.policies.get(&signer.actor_id).ok_or("Unknown signer")?;
                super::edit::precheck_change_specs_policy(
                    &self.repo.graph,
                    &specs,
                    policy,
                    &signer.actor_id,
                )?;
                let compiled = ket_lang::surgical::compile_change_specs(
                    &self.registry,
                    &self.repo.graph,
                    &specs,
                    None,
                )?;
                super::edit::postcheck_ops_policy(
                    &self.repo.graph,
                    &self.repo.graph,
                    &compiled.ops,
                    policy,
                    &signer.actor_id,
                )?;
                if compiled.ops.is_empty()
                    || compiled.ops.iter().any(|op| {
                        let target = op.target_node_id();
                        !latest.bases.contains_key(target)
                            || self.repo.graph.get_node(target).is_some_and(|n| {
                                n.kind.is_secret() || n.confidentiality_scope().is_some()
                            })
                    })
                {
                    return Err("Unexpected release targets".into());
                }
                let mut correlation = PatchCorrelation::default();
                correlation
                    .metadata
                    .insert("declassification".into(), lens.tip()?.into());
                if i + 1 == batches.len() {
                    correlation
                        .metadata
                        .insert("released".into(), "true".into());
                }
                let mut patch = self.lens_patch(
                    &signer.actor_id,
                    "Declassify verified private changes",
                    correlation,
                    frontier.clone(),
                    compiled.assumes,
                    compiled.ops,
                    vec![],
                )?;
                patch.id = format!("p_{}_{}", self.patch_counter + 1 + i, signer.actor_id);
                if cosigner.is_some() {
                    patch.co_signed = true;
                }
                member_patches.push(patch);
            }
            let mut header_meta = BTreeMap::new();
            header_meta.insert("declassification".into(), lens.tip()?.into());
            header_meta.insert("released".into(), "true".into());
            let candidate = self
                .build_change_set_candidate(
                    &signer.actor_id,
                    "Declassify verified private changes",
                    None,
                    header_meta,
                    &frontier,
                    &default_track,
                    "immediate",
                    None,
                    &member_patches,
                    cosigner.is_some(),
                )
                .map_err(|e| e.to_string())?;
            let intended: Vec<ket_crypto::change_set::IntendedMemberOperation> = member_patches
                .iter()
                .map(ket_crypto::change_set::IntendedMemberOperation::from_causal_patch)
                .collect();
            let repo_binding = self.repository_binding().map_err(|e| e.to_string())?;
            let (mut signed_cs, binding) = candidate
                .review_and_sign_with_key(
                    signer,
                    None,
                    &repo_binding,
                    &default_track,
                    &intended,
                    unix_now_secs(),
                )
                .map_err(|e| e.to_string())?;
            if let Some(reviewer) = cosigner {
                let cosig = ket_crypto::change_set::cosign_change_set(
                    reviewer,
                    &signed_cs.envelope,
                    None,
                    &["actor_approval", "effects", "protected_witnesses", "track_landing"],
                )
                .map_err(|e| e.to_string())?;
                signed_cs.envelope.cosignatures.push(cosig);
            }
            let empty_cosig_certs = BTreeMap::new();
            let mut pub_opts = super::change_set::ChangeSetPublicationOptions::new(&empty_cosig_certs);
            pub_opts.verify.expected_target_track = Some(&default_track);
            pub_opts.verify.expected_base_frontier = Some(&frontier);
            pub_opts.verify.expected_candidate_binding = Some(&binding);
            pub_opts.require_can_land_lens = false;
            let outcome = self
                .land_signed_change_set_for_publication(&signed_cs, &pub_opts)
                .map_err(|e| e.to_string())?;
            return match outcome {
                super::change_set::ChangeSetPublicationOutcome::Landed { report, .. } => {
                    Ok(report.member_patch_ids)
                }
                _ => Err("Release did not pass landing verification".into()),
            };
        }
        let mut ids = Vec::new();
        let mut frontier = latest.frontier;
        for (i, batch) in batches.iter().enumerate() {
            let id = self.mutate(false, |ws| {
                if ws.repo.frontier_id() != frontier {
                    return Err("Concurrent public edit".into());
                }
                let args = json!({"changes":batch});
                let specs = ket_lang::surgical::parse_change_specs(&args, "ket_check")?;
                let policy = ws.policies.get(&signer.actor_id).ok_or("Unknown signer")?;
                super::edit::precheck_change_specs_policy(
                    &ws.repo.graph,
                    &specs,
                    policy,
                    &signer.actor_id,
                )?;
                let compiled = ket_lang::surgical::compile_change_specs(
                    &ws.registry,
                    &ws.repo.graph,
                    &specs,
                    None,
                )?;
                super::edit::postcheck_ops_policy(
                    &ws.repo.graph,
                    &ws.repo.graph,
                    &compiled.ops,
                    policy,
                    &signer.actor_id,
                )?;
                if compiled.ops.is_empty()
                    || compiled.ops.iter().any(|op| {
                        let target = op.target_node_id();
                        !latest.bases.contains_key(target)
                            || ws.repo.graph.get_node(target).is_some_and(|n| {
                                n.kind.is_secret() || n.confidentiality_scope().is_some()
                            })
                    })
                {
                    return Err("Unexpected release targets".into());
                }
                let mut correlation = PatchCorrelation::default();
                correlation
                    .metadata
                    .insert("declassification".into(), lens.tip()?.into());
                if i + 1 == batches.len() {
                    correlation
                        .metadata
                        .insert("released".into(), "true".into());
                }
                let mut patch = ws.lens_patch(
                    &signer.actor_id,
                    "Declassify verified private changes",
                    correlation,
                    frontier.clone(),
                    compiled.assumes,
                    compiled.ops,
                    vec![],
                )?;
                if let Some(reviewer) = cosigner {
                    patch.co_signed = true;
                    let digest = patch_digest_sha512(&patch)?;
                    let auth = patch
                        .authorization
                        .as_mut()
                        .ok_or("Missing landing authorization")?;
                    auth.patch_digest_sha512 = digest;
                    sign_landing_approval(auth, reviewer)?;
                }
                sign_patch(&mut patch, signer)?;
                let result = ws.submit_lens_patch(patch, None)?;
                result
                    .landed_patch_id()
                    .map(str::to_owned)
                    .ok_or_else(|| "Release did not pass landing verification".into())
            })?;
            ids.push(id);
            frontier = self.repo.frontier_id();
        }
        Ok(ids)
    }
}
