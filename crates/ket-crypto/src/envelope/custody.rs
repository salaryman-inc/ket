//! Offline-verifiable external recipients, recovery approvals and lifecycle receipts.
use super::{
    canonical_domain_payload, ml_kem_1024, unwrap_dek_for_recipient, validate_scope_id,
    wrap_dek_for_recipient, ActorEncryptionKeyPair, ActorKeyPair, BTreeMap, Deserialize, Digest,
    Engine, KeyRegistry, KeyringManifest, OsRng, ScopeDek, ScopeKeyringEpoch, Serialize, Sha512,
    WrappedDekEntry, AES_256_GCM, B64, DEK_LEN, NONCE_LEN,
};
use std::collections::BTreeSet;
use vsss_rs::Gf256;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DekRecipientKind {
    AwsKms,
    GcpKms,
    AzureKeyVault,
    VaultTransit,
    Pkcs11,
    Fido2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalRecipient {
    pub kind: DekRecipientKind,
    pub key_id: String,
}

/// Implementations must pin acceptable key IDs locally and authenticate the exact AAD.
/// Credentials and provider selection belong to the caller, never the manifest.
pub trait DekProvider {
    fn wrap(
        &self,
        recipient: &ExternalRecipient,
        aad: &[u8],
        key: &ScopeDek,
    ) -> Result<Vec<u8>, String>;
    fn unwrap(
        &self,
        recipient: &ExternalRecipient,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<ScopeDek, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalWrap {
    pub recipient: ExternalRecipient,
    pub context_sha512: String,
    pub ciphertext_b64: String,
    pub commitment: String,
}

fn digest(data: &[u8]) -> String {
    hex::encode(Sha512::digest(data))
}
fn valid_digest(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn commitment(context: &[u8], dek: &ScopeDek) -> String {
    hex::encode(
        Sha512::new()
            .chain_update(b"ket-dek-check-v1:")
            .chain_update(context)
            .chain_update(dek.as_bytes())
            .finalize(),
    )
}

impl ExternalRecipient {
    fn aad(&self, workspace: &str, scope: &str, epoch: u64) -> Result<Vec<u8>, String> {
        if self.key_id.trim().is_empty()
            || self.key_id.len() > 2048
            || self.key_id.contains(char::is_control)
        {
            return Err("Invalid external key reference".into());
        }
        canonical_domain_payload(b"ket-external-wrap-v1:", &(workspace, scope, epoch, self))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustodianShare {
    pub index: u8,
    pub wrapped: WrappedDekEntry,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryGroup {
    pub context_sha512: String,
    pub threshold: u8,
    pub shares: BTreeMap<String, CustodianShare>,
    pub commitment: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryApproval {
    pub custodian: String,
    pub sealed_share: WrappedDekEntry,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyAction {
    Create,
    Grant,
    Revoke,
    Rotate,
    ConfigureRecovery,
    Recover,
    ExternalGrant,
    ExternalRevoke,
    ExternalUnwrap,
    Shred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEvent {
    pub workspace_id: String,
    pub scope_id: String,
    pub epoch: u64,
    pub action: KeyAction,
    pub subjects: Vec<String>,
    pub signer: String,
    pub timestamp: u64,
    pub previous: String,
    pub signature: String,
}

impl KeyEvent {
    fn payload(&self) -> Result<Vec<u8>, String> {
        let mut body = self.clone();
        body.signature.clear();
        canonical_domain_payload(b"ket-key-event-v1:", &body)
    }
    fn link(&self) -> String {
        digest(self.signature.as_bytes())
    }
    pub fn verify_chain(events: &[Self], registry: &KeyRegistry) -> Result<(), String> {
        let mut previous = String::new();
        for event in events {
            validate_scope_id(&event.scope_id)?;
            if event.previous != previous
                || event.workspace_id.is_empty()
                || event.workspace_id != events[0].workspace_id
                || event.epoch == 0
                || !registry
                    .get(&event.signer)
                    .ok_or("Unknown key event signer")?
                    .verify_bytes(&event.payload()?, &event.signature)
            {
                return Err("Invalid signed key lifecycle event".into());
            }
            previous = event.link();
        }
        Ok(())
    }
}

fn check_wrap(
    actor: &str,
    wrap: &WrappedDekEntry,
    manifest: &KeyringManifest,
    current: bool,
) -> Result<(), String> {
    let key = manifest
        .encryption_keys
        .get(actor)
        .ok_or("Unknown key recipient")?;
    let historic = manifest
        .previous_keys
        .get(&wrap.recipient_ek_sha512)
        .is_some_and(|k| k.actor_id == actor);
    if actor != wrap.actor_id
        || !valid_digest(&wrap.recipient_ek_sha512)
        || (current && !historic && wrap.recipient_ek_sha512 != key.encapsulation_key_sha512()?)
        || B64
            .decode(&wrap.kem_ciphertext_b64)
            .map_or(true, |v| v.len() != ml_kem_1024::CT_LEN)
        || B64
            .decode(&wrap.nonce_b64)
            .map_or(true, |v| v.len() != NONCE_LEN)
        || B64
            .decode(&wrap.wrapped_dek_b64)
            .map_or(true, |v| v.len() != DEK_LEN + AES_256_GCM.tag_len())
    {
        return Err("Inconsistent wrapped key recipient".into());
    }
    Ok(())
}

impl KeyringManifest {
    pub fn record_event(
        &mut self,
        scope: &str,
        epoch: u64,
        action: KeyAction,
        subjects: Vec<String>,
        signer: &ActorKeyPair,
        now: u64,
    ) -> Result<(), String> {
        let mut event = KeyEvent {
            workspace_id: self.workspace_id.clone(),
            scope_id: scope.into(),
            epoch,
            action,
            subjects,
            signer: signer.actor_id.clone(),
            timestamp: now,
            previous: self
                .lifecycle
                .last()
                .map_or_else(String::new, KeyEvent::link),
            signature: String::new(),
        };
        event.signature = signer.sign_bytes(&event.payload()?)?;
        self.lifecycle.push(event);
        Ok(())
    }

    pub fn active_epoch(&self, scope: &str) -> Result<&ScopeKeyringEpoch, String> {
        self.scopes
            .get(scope)
            .filter(|s| s.scope_id == scope && s.current_epoch > 0)
            .and_then(|s| {
                s.epochs
                    .get(&s.current_epoch)
                    .filter(|e| e.epoch == s.current_epoch)
            })
            .ok_or_else(|| "Missing active scope".into())
    }

    fn active_mut(&mut self, scope: &str) -> Result<&mut ScopeKeyringEpoch, String> {
        self.scopes
            .get_mut(scope)
            .and_then(|s| s.epochs.get_mut(&s.current_epoch))
            .ok_or_else(|| "Missing active scope".into())
    }

    pub(super) fn verify_recipients(
        &self,
        scope: &str,
        ep: &ScopeKeyringEpoch,
        current: bool,
    ) -> Result<(), String> {
        if ep.epoch == 0
            || ep.wrapped_deks.is_empty()
            || ep
                .revoked_actors
                .iter()
                .any(|a| ep.wrapped_deks.contains_key(a))
        {
            return Err("Invalid epoch recipients".into());
        }
        for (id, wrap) in &ep.wrapped_deks {
            check_wrap(id, wrap, self, current)?;
        }
        for (id, wrap) in &ep.external {
            let aad = wrap.recipient.aad(&self.workspace_id, scope, ep.epoch)?;
            if id != &wrap.recipient.key_id
                || digest(&aad) != wrap.context_sha512
                || !valid_digest(&wrap.commitment)
                || B64
                    .decode(&wrap.ciphertext_b64)
                    .map_or(true, |v| v.is_empty())
            {
                return Err("Invalid external recipient context or ciphertext".into());
            }
        }
        if let Some(group) = &ep.recovery {
            self.check_members(group.threshold, group.shares.keys())?;
            let mut members: Vec<_> = group.shares.keys().collect();
            members.sort_by_key(|id| group.shares[*id].index);
            let context = canonical_domain_payload(
                b"ket-recovery-v1:",
                &(
                    &self.workspace_id,
                    scope,
                    ep.epoch,
                    group.threshold,
                    members,
                ),
            )?;
            if group.context_sha512 != digest(&context) {
                return Err("Invalid recovery group context".into());
            }
            let mut indices = BTreeSet::new();
            let mut fingerprints = BTreeSet::new();
            if !valid_digest(&group.commitment) {
                return Err("Invalid recovery commitment".into());
            }
            for (id, share) in &group.shares {
                if share.index == 0
                    || usize::from(share.index) > group.shares.len()
                    || !indices.insert(share.index)
                    || !fingerprints.insert(&share.wrapped.recipient_ek_sha512)
                {
                    return Err("Invalid recovery share index".into());
                }
                check_wrap(id, &share.wrapped, self, true)?;
            }
        }
        Ok(())
    }

    fn check_members<'a>(
        &self,
        threshold: u8,
        members: impl Iterator<Item = &'a String>,
    ) -> Result<(), String> {
        let mut keys = BTreeSet::new();
        let mut signers = BTreeSet::new();
        for id in members {
            let key = self
                .encryption_keys
                .get(id)
                .ok_or("Unregistered custodian")?;
            if !keys.insert(key.encapsulation_key_sha512()?)
                || !signers.insert(&key.signer_public_key_b64)
            {
                return Err("Duplicate custodian identity".into());
            }
        }
        if threshold < 2 || usize::from(threshold) > keys.len() || keys.len() > 255 {
            return Err("Invalid recovery threshold".into());
        }
        Ok(())
    }

    pub fn add_external(
        &mut self,
        scope: &str,
        recipient: ExternalRecipient,
        dek: &ScopeDek,
        provider: &dyn DekProvider,
    ) -> Result<(), String> {
        let ep = self.active_epoch(scope)?;
        if ep.external.contains_key(&recipient.key_id) {
            return Err("Duplicate external recipient".into());
        }
        let aad = recipient.aad(&self.workspace_id, scope, ep.epoch)?;
        let ciphertext = provider
            .wrap(&recipient, &aad, dek)
            .map_err(|_| "External wrap failed")?;
        if ciphertext.is_empty() || ciphertext == dek.as_bytes() {
            return Err("Invalid provider output".into());
        }
        self.active_mut(scope)?.external.insert(
            recipient.key_id.clone(),
            ExternalWrap {
                recipient,
                context_sha512: digest(&aad),
                ciphertext_b64: B64.encode(ciphertext),
                commitment: commitment(&aad, dek),
            },
        );
        Ok(())
    }

    pub fn unwrap_external(
        &self,
        scope: &str,
        id: &str,
        provider: &dyn DekProvider,
    ) -> Result<ScopeDek, String> {
        let ep = self.active_epoch(scope)?;
        let wrap = ep.external.get(id).ok_or("Unknown external recipient")?;
        let aad = wrap.recipient.aad(&self.workspace_id, scope, ep.epoch)?;
        if id != wrap.recipient.key_id || digest(&aad) != wrap.context_sha512 {
            return Err("External context mismatch".into());
        }
        let dek = provider
            .unwrap(
                &wrap.recipient,
                &aad,
                &B64.decode(&wrap.ciphertext_b64)
                    .map_err(|_| "Invalid external ciphertext")?,
            )
            .map_err(|_| "External unwrap failed")?;
        if commitment(&aad, &dek) != wrap.commitment {
            return Err("External DEK mismatch".into());
        }
        Ok(dek)
    }

    pub fn configure_recovery(
        &mut self,
        scope: &str,
        threshold: u8,
        members: &[String],
        dek: &ScopeDek,
    ) -> Result<(), String> {
        self.check_members(threshold, members.iter())?;
        let epoch = self.active_epoch(scope)?.epoch;
        let parts = Zeroizing::new(
            Gf256::split_array(threshold.into(), members.len(), dek.as_bytes(), OsRng)
                .map_err(|_| "Shamir split failed")?,
        );
        let mut shares = BTreeMap::new();
        let context = canonical_domain_payload(
            b"ket-recovery-v1:",
            &(&self.workspace_id, scope, epoch, threshold, members),
        )?;
        let check = commitment(&context, dek);
        for (id, part) in members.iter().zip(parts.iter()) {
            let value =
                ScopeDek::from_bytes(part[1..].try_into().map_err(|_| "Invalid share length")?);
            let wrapped = wrap_dek_for_recipient(
                &format!("ket-share:{check}:{}", part[0]),
                scope,
                epoch,
                &value,
                &self.encryption_keys[id],
            )?;
            shares.insert(
                id.clone(),
                CustodianShare {
                    index: part[0],
                    wrapped,
                },
            );
        }
        self.active_mut(scope)?.recovery = Some(RecoveryGroup {
            context_sha512: digest(&context),
            threshold,
            shares,
            commitment: check,
        });
        Ok(())
    }

    fn approval_context(
        &self,
        scope: &str,
        id: &str,
        target: &ActorEncryptionKeyPair,
    ) -> Result<String, String> {
        if !self.is_actor_authorized(scope, &target.actor_id) {
            return Err("Recovery target is not authorized".into());
        }
        Ok(digest(&canonical_domain_payload(
            b"ket-approval-context-v1:",
            &(
                &self.workspace_id,
                scope,
                self.active_epoch(scope)?,
                id,
                target.public_only(),
            ),
        )?))
    }

    pub fn approve_recovery(
        &self,
        scope: &str,
        signer: &ActorKeyPair,
        key: &ActorEncryptionKeyPair,
        target: &ActorEncryptionKeyPair,
        registry: &KeyRegistry,
    ) -> Result<RecoveryApproval, String> {
        self.verify(registry)?;
        target.verify_binding(
            registry
                .get(&target.actor_id)
                .ok_or("Unknown recovery target")?,
        )?;
        key.verify_binding(signer)?;
        let ep = self.active_epoch(scope)?;
        let group = ep.recovery.as_ref().ok_or("Recovery not configured")?;
        let custodian = signer.actor_id.clone();
        let share = group.shares.get(&custodian).ok_or("Not a custodian")?;
        let value = unwrap_dek_for_recipient(
            &format!("ket-share:{}:{}", group.commitment, share.index),
            scope,
            ep.epoch,
            &share.wrapped,
            key,
        )?;
        let context = self.approval_context(scope, &custodian, target)?;
        let sealed_share = wrap_dek_for_recipient(&context, scope, ep.epoch, &value, target)?;
        let signature = signer.sign_bytes(&canonical_domain_payload(
            b"ket-recovery-approval-v1:",
            &(&context, &sealed_share),
        )?)?;
        Ok(RecoveryApproval {
            custodian,
            sealed_share,
            signature,
        })
    }

    fn reconstruct(
        &self,
        scope: &str,
        target: &ActorEncryptionKeyPair,
        approvals: &[RecoveryApproval],
        registry: &KeyRegistry,
    ) -> Result<ScopeDek, String> {
        let ep = self.active_epoch(scope)?;
        let group = ep.recovery.as_ref().ok_or("Recovery not configured")?;
        if approvals.len() < usize::from(group.threshold) || approvals.len() > group.shares.len() {
            return Err("Invalid number of recovery approvals".into());
        }
        let mut seen = BTreeSet::new();
        let mut parts = Zeroizing::new(Vec::new());
        for approval in approvals {
            let id = &approval.custodian;
            let share = group.shares.get(id).ok_or("Unauthorized custodian")?;
            let context = self.approval_context(scope, id, target)?;
            let payload = canonical_domain_payload(
                b"ket-recovery-approval-v1:",
                &(&context, &approval.sealed_share),
            )?;
            if !seen.insert(id)
                || !registry
                    .get(id)
                    .ok_or("Unknown custodian")?
                    .verify_bytes(&payload, &approval.signature)
            {
                return Err("Duplicate or invalid recovery approval".into());
            }
            let value = unwrap_dek_for_recipient(
                &context,
                scope,
                ep.epoch,
                &approval.sealed_share,
                target,
            )?;
            let mut part = Vec::with_capacity(33);
            part.push(share.index);
            part.extend_from_slice(value.as_bytes());
            parts.push(part);
        }
        let raw =
            Zeroizing::new(Gf256::combine_array(&*parts).map_err(|_| "Shamir recovery failed")?);
        let dek = ScopeDek::from_bytes(
            raw.as_slice()
                .try_into()
                .map_err(|_| "Invalid recovered DEK")?,
        );
        let mut members: Vec<_> = group.shares.keys().collect();
        members.sort_by_key(|id| group.shares[*id].index);
        let context = canonical_domain_payload(
            b"ket-recovery-v1:",
            &(
                &self.workspace_id,
                scope,
                ep.epoch,
                group.threshold,
                members,
            ),
        )?;
        if commitment(&context, &dek) != group.commitment {
            return Err("Recovery commitment mismatch".into());
        }
        Ok(dek)
    }
}

impl KeyringManifest {
    /// Stage recovery and rotation on a copy. Only the replacement wrap and new epoch survive.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_and_rotate(
        &mut self,
        scope: &str,
        target: &ActorEncryptionKeyPair,
        approvals: &[RecoveryApproval],
        registry: &KeyRegistry,
        inactive: &BTreeSet<String>,
        now: u64,
        provider: Option<&dyn DekProvider>,
        signer: &ActorKeyPair,
    ) -> Result<u64, String> {
        self.verify(registry)?;
        target.verify_binding(signer)?;
        let old = self.reconstruct(scope, target, approvals, registry)?;
        let mut staged = self.clone();
        staged.register_encryption_key(target, signer)?;
        staged.grant_actor_to_scope(scope, &target.actor_id, &old, registry, now)?;
        let epoch =
            staged.rotate_custody(scope, None, None, registry, inactive, now, provider, signer)?;
        staged.record_event(
            scope,
            epoch,
            KeyAction::Recover,
            approvals.iter().map(|a| a.custodian.clone()).collect(),
            signer,
            now,
        )?;
        *self = staged;
        Ok(epoch)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn rotate_custody(
        &mut self,
        scope: &str,
        revoke_actor: Option<&str>,
        revoke_external: Option<&str>,
        registry: &KeyRegistry,
        inactive: &BTreeSet<String>,
        now: u64,
        provider: Option<&dyn DekProvider>,
        signer: &ActorKeyPair,
    ) -> Result<u64, String> {
        let mut staged = self.clone();
        let ep = staged.active_mut(scope)?;
        if let Some(id) = revoke_external {
            ep.external.remove(id).ok_or("Unknown external recipient")?;
        }
        let external = std::mem::take(&mut ep.external);
        let recovery = ep.recovery.take();
        let old_epoch = ep.epoch;
        if revoke_actor.is_some_and(|id| !ep.wrapped_deks.contains_key(id)) {
            return Err("Actor is not currently authorized for this scope".into());
        }
        let (revoked, remaining): (Vec<_>, Vec<_>) = staged
            .authorized_actors(scope)
            .into_iter()
            .partition(|id| inactive.contains(id) || Some(id.as_str()) == revoke_actor);
        if remaining.is_empty() {
            return Err("Cannot revoke the last remaining principal".into());
        }
        let (epoch, dek) = staged.create_or_rotate_scope(
            scope,
            &remaining,
            revoked.clone(),
            &signer.actor_id,
            now,
            registry,
        )?;
        if let Some(group) = recovery {
            let members: Vec<_> = group
                .shares
                .keys()
                .filter(|id| !inactive.contains(*id) && !revoked.contains(id))
                .cloned()
                .collect();
            staged.configure_recovery(scope, group.threshold, &members, &dek)?;
            staged
                .scopes
                .get_mut(scope)
                .and_then(|s| s.epochs.get_mut(&old_epoch))
                .ok_or("Missing old epoch")?
                .recovery = Some(group);
        }
        for wrap in external.into_values() {
            staged.add_external(
                scope,
                wrap.recipient,
                &dek,
                provider.ok_or("Rotation requires an external provider")?,
            )?;
        }
        if let Some(id) = revoke_external {
            staged.record_event(
                scope,
                epoch,
                KeyAction::ExternalRevoke,
                vec![id.into()],
                signer,
                now,
            )?;
        }
        if !revoked.is_empty() {
            staged.record_event(scope, epoch, KeyAction::Revoke, revoked, signer, now)?;
        }
        staged.record_event(
            scope,
            epoch,
            KeyAction::Rotate,
            staged.authorized_actors(scope),
            signer,
            now,
        )?;
        *self = staged;
        Ok(epoch)
    }
}
