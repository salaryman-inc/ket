//! `KetKeep` (`ket-server`) independent v2 change-set acceptance (`ket-sync-v2:`) and
//! authenticated restricted-visibility partial change-set sync (`/sync/partial`, `#395`).

use super::{
    authorize_hosted_synced_patch, effective_sync_actor_policy, map_storage_error,
    modules_covered, touched_targets_in_graph, unix_now, TenantCaller, TenantError, TenantManager,
};
use crate::outbox::{PendingRepoEvent, RepoEventScope};
use crate::storage::{AuditIndexEntry, RepoRecord, SyncCommit};
use ket_core::{
    event_types, CausalPatch, ConfidentialityEnvelope, ConfidentialityMode, GraphOp, KetRepo,
    SemanticGraph, TrackManager, TracksConfig,
};
use ket_crypto::change_set::{
    parse_audit_log_object, verify_format_activation_record, verify_mixed_audit_log_integrity,
    AuditLogEntry, FormatActivationRecord, RepositoryBinding,
};
use ket_crypto::{
    allows_pattern, authorize_cosigner_with_context, authorize_patch_with_context,
    verify_confidential_node_envelope, verify_secret_node_envelopes, AuthDecision,
    CapabilityPolicy, KeyRegistry, OrgCapabilityPolicy, ShortLivedCert, SignedCrl,
};
use ket_workspace::object_store::FrontierCheckpoint;
use ket_workspace::remote::change_set::{
    build_partial_sync_entries, compute_proof_metrics, filter_excision_records_for_partial,
    filter_graph_for_policy, PartialChangeSetSyncRequest, PartialChangeSetSyncResponse,
    PartialSyncDisclosurePolicy, PartialSyncEntry, PARTIAL_SYNC_PROTOCOL_VERSION,
};
use ket_workspace::remote::{
    verify_excision_sync_records_mixed, SyncPushRequest, SyncPushResponse,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::Ordering;

fn intersect_disclosure_policy(
    server: &PartialSyncDisclosurePolicy,
    requested: Option<&PartialSyncDisclosurePolicy>,
) -> PartialSyncDisclosurePolicy {
    match requested {
        None => server.clone(),
        Some(req) => PartialSyncDisclosurePolicy {
            allow_partial_header_disclosure: server.allow_partial_header_disclosure
                && req.allow_partial_header_disclosure,
            forbid_restricted_names_in_header: server.forbid_restricted_names_in_header
                || req.forbid_restricted_names_in_header,
            allow_partial_excision_metadata: server.allow_partial_excision_metadata
                && req.allow_partial_excision_metadata,
        },
    }
}

fn collect_audit_entry_actors(entry: &AuditLogEntry) -> Vec<&str> {
    let mut actors = Vec::new();
    match entry {
        AuditLogEntry::V1(v1) => {
            actors.push(v1.patch.author.as_str());
            if let Some(ref p) = v1.patch.principal {
                if p.actor_id != v1.patch.author {
                    actors.push(p.actor_id.as_str());
                }
                if !p.delegated_by.is_empty() && p.delegated_by != v1.patch.author {
                    actors.push(p.delegated_by.as_str());
                }
            }
            if let Some(cid) = v1
                .patch
                .authorization
                .as_ref()
                .and_then(|a| a.cosigner_id.as_deref())
            {
                actors.push(cid);
            }
        }
        AuditLogEntry::V2(v2) => {
            let h = &v2.envelope.header;
            actors.push(h.author.as_str());
            if let Some(ref p) = h.principal {
                if p.actor_id != h.author {
                    actors.push(p.actor_id.as_str());
                }
                if !p.delegated_by.is_empty() && p.delegated_by != h.author {
                    actors.push(p.delegated_by.as_str());
                }
            }
            for c in &v2.envelope.cosignatures {
                actors.push(c.payload.cosigner_id.as_str());
            }
        }
        AuditLogEntry::V2Shredded(shredded) => {
            let h = &shredded.envelope.header;
            actors.push(h.author.as_str());
            if let Some(ref p) = h.principal {
                if p.actor_id != h.author {
                    actors.push(p.actor_id.as_str());
                }
                if !p.delegated_by.is_empty() && p.delegated_by != h.author {
                    actors.push(p.delegated_by.as_str());
                }
            }
            for c in &shredded.envelope.cosignatures {
                actors.push(c.payload.cosigner_id.as_str());
            }
        }
    }
    actors
}

#[allow(clippy::too_many_arguments)]
fn authorize_hosted_synced_v2_entry(
    repo: &RepoRecord,
    org_policy: &OrgCapabilityPolicy,
    pushed_tracks: Option<&TracksConfig>,
    repo_policy: &CapabilityPolicy,
    repo_require_approval: bool,
    allowed_tracks: &[String],
    allowed_modules: &[String],
    keys: &KeyRegistry,
    verified_certs: &BTreeMap<String, ShortLivedCert>,
    graph: &SemanticGraph,
    entry: &AuditLogEntry,
    excised: &BTreeSet<String>,
) -> Result<(), String> {
    let Some(envelope) = entry.envelope() else {
        return Ok(());
    };
    let header = &envelope.header;
    let target_track = header.authorization_context.target_track.as_str();
    if !allows_pattern(allowed_tracks, target_track) {
        return Err(format!(
            "Change set '{}' targets track '{target_track}' outside org/repo allowedTracks",
            envelope.change_set_id
        ));
    }

    let author_cert = verified_certs.get(&header.author);
    let author_policy = effective_sync_actor_policy(
        repo_policy,
        repo.enrolled_policies.get(&header.author),
        author_cert,
    );
    let chain: BTreeMap<String, ShortLivedCert> = verified_certs
        .values()
        .map(|c| (c.cert_id.clone(), c.clone()))
        .collect();
    let author_requires_approval =
        repo.restrictions
            .stepped(&header.author, author_cert, &chain, unix_now())
            || repo_require_approval
            || author_cert
                .and_then(|c| c.scope.as_ref())
                .is_some_and(|s| s.require_approval);
    let track_requires_approval = pushed_tracks
        .and_then(|cfg| cfg.definitions.get(target_track))
        .map_or_else(
            || {
                repo.track_state
                    .tracks
                    .get(target_track)
                    .is_some_and(|t| t.require_approval)
            },
            |def| def.require_approval,
        )
        || org_policy
            .effective_track_policy(target_track)
            .require_approval;

    let patches = entry.causal_patches();
    let mut needs_cosign = header.application_constraints.requires_independent_cosign
        || author_requires_approval
        || track_requires_approval;

    for patch in &patches {
        if excised.contains(&patch.id) {
            continue;
        }
        if repo.restrictions.held.contains_key(&patch.id) {
            return Err("Patch held".into());
        }
        if patch.co_signed {
            needs_cosign = true;
        }
        if !modules_covered(graph, allowed_modules, patch) {
            return Err(format!(
                "Change-set patch '{}' mutates module outside org/repo allowedModules",
                patch.id
            ));
        }
        if let Some(scope) = author_cert.and_then(|c| c.scope.as_ref()) {
            scope.check_goal(patch)?;
            if !allows_pattern(&scope.allowed_tracks, target_track) {
                return Err(format!(
                    "Change-set patch '{}' targets track '{target_track}' outside author certificate scope",
                    patch.id
                ));
            }
            if !modules_covered(graph, &scope.allowed_modules, patch) {
                return Err(format!(
                    "Change-set patch '{}' mutates module outside author certificate scope",
                    patch.id
                ));
            }
        }
        let touched = touched_targets_in_graph(graph, patch);
        let decision = authorize_patch_with_context(&author_policy, patch, &[], &touched);
        if decision != AuthDecision::Allowed {
            return Err(format!(
                "Capability policy rejected synced change-set patch '{}': {decision:?}",
                patch.id
            ));
        }
    }

    if needs_cosign {
        if envelope.cosignatures.is_empty() {
            return Err(format!(
                "Change set '{}' requires independent co-signer approval",
                envelope.change_set_id
            ));
        }
        let mut any_valid_cosigner = false;
        for cosig in &envelope.cosignatures {
            let cid = &cosig.payload.cosigner_id;
            if cid == &header.author {
                return Err(format!(
                    "SELF_COSIGN_FORBIDDEN: change set '{}' co-signer equals author",
                    envelope.change_set_id
                ));
            }
            if let (Some(ak), Some(ck)) = (keys.get(&header.author), keys.get(cid)) {
                if ak.public_key_b64 == ck.public_key_b64 {
                    return Err(format!(
                        "COSIGNER_KEY_ALIAS_FORBIDDEN: change set '{}' co-signer shares author public key",
                        envelope.change_set_id
                    ));
                }
            }
            let cosigner_cert = verified_certs.get(cid);
            let cosigner_policy = effective_sync_actor_policy(
                repo_policy,
                repo.enrolled_policies.get(cid),
                cosigner_cert,
            );
            let mut covers_all = true;
            for patch in &patches {
                if excised.contains(&patch.id) {
                    continue;
                }
                if let Some(scope) = cosigner_cert.and_then(|c| c.scope.as_ref()) {
                    if !modules_covered(graph, &scope.allowed_modules, patch)
                        || !allows_pattern(&scope.allowed_tracks, target_track)
                    {
                        covers_all = false;
                        break;
                    }
                }
                let touched = touched_targets_in_graph(graph, patch);
                if authorize_cosigner_with_context(
                    &author_policy,
                    author_requires_approval,
                    cid,
                    &cosigner_policy,
                    patch,
                    target_track,
                    track_requires_approval,
                    &[],
                    &touched,
                )
                .is_err()
                {
                    covers_all = false;
                    break;
                }
            }
            if covers_all {
                any_valid_cosigner = true;
                break;
            }
        }
        if !any_valid_cosigner {
            return Err(format!(
                "Change set '{}' co-signer policy denied across members",
                envelope.change_set_id
            ));
        }
    }
    Ok(())
}

impl TenantManager {
    /// Update the repository's [`PartialSyncDisclosurePolicy`] (admin or policy manager only).
    pub fn set_partial_sync_policy(
        &self,
        caller: &TenantCaller,
        policy: PartialSyncDisclosurePolicy,
    ) -> Result<PartialSyncDisclosurePolicy, TenantError> {
        if !caller.is_admin && !caller.can_manage_policy {
            return Err(TenantError::Forbidden(
                "Only repository administrators or policy managers can update partial sync policy"
                    .into(),
            ));
        }
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' not found")))?;
        repo.partial_sync_policy = policy.clone();
        self.metadata
            .upsert_repo(repo)
            .map_err(map_storage_error)?;
        Ok(policy)
    }

    /// Check whether a v2 audit object is completely readable by `policy` (so raw object fetch
    /// `/sync/objects/{hash}` denies restricted readers whenever any sibling is restricted).
    pub(crate) fn v2_audit_entry_fully_permitted_for_policy(
        &self,
        ns: &str,
        repo: &RepoRecord,
        entry: &AuditLogEntry,
        policy: &CapabilityPolicy,
    ) -> bool {
        let Ok(latest_graph) = self.load_repo_latest_graph(ns, repo) else {
            return false;
        };
        let mut redaction = self.telemetry.redaction_snapshot();
        redaction.register_graph_opaque_nodes(&latest_graph);
        let strict_no_partial = PartialSyncDisclosurePolicy {
            allow_partial_header_disclosure: false,
            forbid_restricted_names_in_header: true,
            allow_partial_excision_metadata: false,
        };
        let excised = &repo.track_state.excised_patch_ids;
        match build_partial_sync_entries(
            std::slice::from_ref(entry),
            &latest_graph,
            |_| None,
            policy,
            &strict_no_partial,
            &redaction,
            excised,
            &[],
        ) {
            Ok((entries, status, _, _)) => {
                status.complete_history
                    && matches!(entries.as_slice(), [PartialSyncEntry::V2Full { .. }])
            }
            Err(_) => false,
        }
    }

    /// Serve an authenticated partial change-set sync response (`POST /v1/repos/{org}/{repo}/sync/partial`).
    ///
    /// Rechecks caller authentication and live visibility policy on every request, enforces
    /// `PartialSyncDisclosurePolicy` + header privacy hygiene (failing closed rather than
    /// stripping or forging `ChangeSetHeader`), hides restricted siblings behind 64-byte
    /// SHA-512 Merkle sibling hashes, and returns deterministic `#388` proof metrics.
    pub fn get_partial_change_set_sync(
        &self,
        caller: &TenantCaller,
        req: &PartialChangeSetSyncRequest,
    ) -> Result<PartialChangeSetSyncResponse, TenantError> {
        if req.protocol_version != PARTIAL_SYNC_PROTOCOL_VERSION {
            return Err(TenantError::BadRequest(format!(
                "UNSUPPORTED_PROTOCOL_VERSION: unsupported partial sync protocolVersion {}",
                req.protocol_version
            )));
        }
        let (repo, event_window) = self
            .metadata
            .get_repo_with_event_window(&caller.org, &caller.repo)?
            .ok_or_else(|| {
                TenantError::NotFound(format!("repo '{}/{}' not found", caller.org, caller.repo))
            })?;
        let policy = self.effective_read_policy(caller)?;
        let ns = format!("{}/{}", caller.org, caller.repo);
        let head = repo
            .head
            .clone()
            .ok_or_else(|| TenantError::NotFound(format!("repo '{ns}' has no published head")))?;
        let inventory = repo.inventory.clone().ok_or_else(|| {
            TenantError::NotFound(format!("repo '{ns}' has no published inventory"))
        })?;

        let genesis_cp: FrontierCheckpoint =
            self.load_verified_json_object(&ns, &inventory.genesis)?;
        let latest_cp: FrontierCheckpoint =
            self.load_verified_json_object(&ns, &inventory.latest)?;
        let genesis_graph = self.hydrate_checkpoint_graph(&ns, &genesis_cp)?;
        let latest_graph = self.hydrate_checkpoint_graph(&ns, &latest_cp)?;
        let repository = RepositoryBinding::from_genesis_root(genesis_cp.merkle_root_hex)
            .map_err(|e| TenantError::Internal(e.to_string()))?;

        let mut source_entries = Vec::with_capacity(inventory.audit.len());
        for hash in &inventory.audit {
            let key = format!("{hash}.json");
            let bytes = self.objects.get_object(&ns, &key)?.ok_or_else(|| {
                TenantError::Internal(format!("missing audit object {hash}.json"))
            })?;
            let entry = parse_audit_log_object(&bytes).map_err(TenantError::Internal)?;
            source_entries.push(entry);
        }

        let excised: BTreeSet<String> = inventory
            .excision_records
            .iter()
            .flat_map(|r| r.excised_patch_ids.iter().cloned())
            .collect();

        // Reconstruct historical frontier graphs F0..Fn so member read scopes derive strictly
        // from authenticated historical targets rather than trusting labels.
        let mut frontier_graphs: BTreeMap<String, SemanticGraph> = BTreeMap::new();
        frontier_graphs.insert("F0".into(), genesis_graph.clone());
        let mut replay_graph = genesis_graph;
        let mut patch_stream = source_entries
            .iter()
            .flat_map(AuditLogEntry::causal_patches)
            .filter(|p| !excised.contains(&p.id));
        for idx in 1..=latest_cp.frontier_index {
            let fid = format!("F{idx}");
            if let Some(tips) = inventory.frontier_tips.get(&fid) {
                let mut batch = Vec::with_capacity(tips.len());
                for pid in tips {
                    if let Some(p) = patch_stream.next().filter(|p| p.id == *pid) {
                        batch.push(p);
                    }
                }
                if let Ok((next_g, _)) =
                    ket_lang::replay_frontier_batch_on_graph(&self.registry, &replay_graph, &batch)
                {
                    frontier_graphs.insert(fid, next_g.clone());
                    replay_graph = next_g;
                }
            }
        }

        let effective_disclosure =
            intersect_disclosure_policy(&repo.partial_sync_policy, req.disclosure_policy.as_ref());
        let mut redaction = self.telemetry.redaction_snapshot();
        redaction.register_graph_opaque_nodes(&latest_graph);

        let (entries, mut history_status, visible_patch_ids, restricted_patch_ids) =
            build_partial_sync_entries(
                &source_entries,
                &latest_graph,
                |fid| frontier_graphs.get(fid).cloned(),
                &policy,
                &effective_disclosure,
                &redaction,
                &excised,
                &req.change_set_ids,
            )
            .map_err(|msg| {
                let sanitized_log = redaction.redact_text(&msg);
                self.record_security_denial(
                    "read_access_denied",
                    &caller.actor_id,
                    &sanitized_log,
                    Some(ns.clone()),
                );
                // Return a uniform sanitized error so denied HTTP 403 responses never echo
                // restricted identifiers, node/patch IDs, or header-field oracle details.
                TenantError::Forbidden(
                    "UNAUTHORIZED_PARTIAL_READ: partial change-set sync denied by visibility or disclosure policy"
                        .into(),
                )
            })?;

        let (authorized_nodes, contract_stubs, omitted_nodes, stub_count) =
            filter_graph_for_policy(&latest_graph, &policy).map_err(TenantError::Internal)?;
        history_status.omitted_restricted_nodes = omitted_nodes;
        history_status.contract_stub_nodes = stub_count;
        if omitted_nodes > 0 || stub_count > 0 {
            history_status.complete_history = false;
        }

        let excision_records = filter_excision_records_for_partial(
            &inventory.excision_records,
            &visible_patch_ids,
            &restricted_patch_ids,
            &effective_disclosure,
        )
        .map_err(|msg| {
            let sanitized_log = redaction.redact_text(&msg);
            self.record_security_denial(
                "read_access_denied",
                &caller.actor_id,
                &sanitized_log,
                Some(ns.clone()),
            );
            TenantError::Forbidden(
                "UNAUTHORIZED_PARTIAL_READ: partial change-set sync denied by visibility or disclosure policy"
                    .into(),
            )
        })?;

        let proof_metrics =
            compute_proof_metrics(&source_entries, &entries).map_err(TenantError::Internal)?;

        // Include only public keys and certs required to verify the returned head, activation,
        // visible entries, and visible excision records (avoiding leaking unrelated actors).
        let mut needed_actors: BTreeSet<String> = BTreeSet::new();
        needed_actors.insert(head.signer.clone());
        let effective_activation = repo
            .format_activation
            .or(inventory.format_activation);
        if let Some(ref act) = effective_activation {
            needed_actors.insert(act.payload.authorized_by.clone());
        }
        for e in &entries {
            match e {
                PartialSyncEntry::V1 { entry } => {
                    needed_actors.insert(entry.patch.author.clone());
                }
                PartialSyncEntry::V2Full { envelope, .. }
                | PartialSyncEntry::V2Partial { envelope, .. } => {
                    needed_actors.insert(envelope.header.author.clone());
                    for c in &envelope.cosignatures {
                        needed_actors.insert(c.payload.cosigner_id.clone());
                    }
                }
            }
        }
        for rec in &excision_records {
            needed_actors.insert(rec.signer_id.clone());
        }
        let public_keys: BTreeMap<String, String> = inventory
            .public_keys
            .iter()
            .filter(|(actor, _)| needed_actors.contains(*actor))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let certs: Vec<ShortLivedCert> = inventory
            .certs
            .into_iter()
            .filter(|c| needed_actors.contains(&c.actor_id))
            .collect();

        Ok(PartialChangeSetSyncResponse {
            protocol_version: PARTIAL_SYNC_PROTOCOL_VERSION,
            repository,
            head,
            sync_protocol_version: inventory.version,
            frontier: latest_cp.frontier_id,
            history_status,
            format_activation: effective_activation,
            crl: Some(self.ca.checked_crl()?),
            public_keys,
            certs,
            entries,
            authorized_nodes,
            contract_stubs,
            excision_epoch: inventory.excision_epoch,
            excision_records,
            proof_metrics,
            event_seq: Some(event_window.latest_seq),
        })
    }

    /// Independently verify and commit a mixed v1/v2 `ket-change-set-v1` push on `KetKeep`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_mixed_v2_sync_push(
        &self,
        caller: &TenantCaller,
        ns: &str,
        org_policy: &OrgCapabilityPolicy,
        mut repo: RepoRecord,
        expected_version: u64,
        expected_head_manifest: Option<String>,
        repo_policy: &CapabilityPolicy,
        repo_require_approval: bool,
        allowed_tracks: &[String],
        allowed_modules: &[String],
        default_landing: &str,
        crl: &SignedCrl,
        trusted_keys: &KeyRegistry,
        historical_keys: &KeyRegistry,
        verified_certs: &BTreeMap<String, ShortLivedCert>,
        all_certs_by_id: &BTreeMap<String, ShortLivedCert>,
        req: SyncPushRequest,
        inv_bytes: &[u8],
        prev_audit_len: usize,
        latest_cp: FrontierCheckpoint,
    ) -> Result<SyncPushResponse, TenantError> {
        let genesis_cp: FrontierCheckpoint =
            self.load_verified_json_object(ns, &req.inventory.genesis)?;
        if genesis_cp.frontier_id != "F0" || genesis_cp.log_entry_count != 0 {
            return Err(TenantError::BadRequest(
                "inconsistent genesis checkpoint metadata".into(),
            ));
        }

        let existing_audit_rows = self
            .metadata
            .list_audit_entries(&caller.org, &caller.repo)?;
        let recorded_at_by_index: BTreeMap<usize, u64> = existing_audit_rows
            .into_iter()
            .map(|row| (row.index, row.recorded_at))
            .collect();

        let mut all_entries = Vec::with_capacity(req.inventory.audit.len());
        let mut seen_patch_ids: HashSet<String> = HashSet::new();
        let mut seen_cs_ids: HashSet<String> = HashSet::new();
        let commit_now = unix_now();

        for (idx, hash) in req.inventory.audit.iter().enumerate() {
            let key = format!("{hash}.json");
            let bytes = self
                .objects
                .get_object(ns, &key)?
                .ok_or_else(|| TenantError::BadRequest(format!("missing audit object {hash}")))?;
            if super::sha384_hex(&bytes) != *hash {
                return Err(TenantError::BadRequest(format!(
                    "corrupt audit object {hash}"
                )));
            }
            let entry = parse_audit_log_object(&bytes).map_err(|msg| {
                self.record_security_denial(
                    "invalid_signature",
                    &req.head.signer,
                    &msg,
                    Some(ns.to_string()),
                );
                TenantError::BadRequest(msg)
            })?;

            if let Some(cs_id) = entry.change_set_id() {
                if !seen_cs_ids.insert(cs_id.to_string()) {
                    return Err(TenantError::BadRequest(format!(
                        "DUPLICATE_CHANGE_SET_ID: '{cs_id}'"
                    )));
                }
            }

            let is_historical = idx < prev_audit_len;
            let actors = collect_audit_entry_actors(&entry);
            for crl_entry in &crl.entries {
                let Some(revoked) = crl_entry.actor_id.as_deref() else {
                    continue;
                };
                if !actors.contains(&revoked) {
                    continue;
                }
                let entry_patches = entry.patch_ids();
                let all_covered_by_excision = !entry_patches.is_empty()
                    && entry_patches.iter().all(|pid| {
                        req.inventory
                            .excision_records
                            .iter()
                            .any(|r| r.excised_patch_ids.contains(pid))
                    });
                if is_historical {
                    let recorded_at = recorded_at_by_index
                        .get(&idx)
                        .copied()
                        .unwrap_or(repo.created_at);
                    if crl_entry.excise_history && !all_covered_by_excision {
                        let msg = format!(
                            "Historical entry {idx} involving excised actor '{revoked}' requires excision"
                        );
                        self.record_security_denial(
                            "revoked_crl",
                            revoked,
                            &msg,
                            Some(ns.to_string()),
                        );
                        return Err(TenantError::Unauthorized(msg));
                    }
                    if recorded_at > crl_entry.revoked_at {
                        let msg = format!(
                            "Entry {idx} involving '{revoked}' was recorded after revocation"
                        );
                        self.record_security_denial(
                            "revoked_crl",
                            revoked,
                            &msg,
                            Some(ns.to_string()),
                        );
                        return Err(TenantError::Unauthorized(msg));
                    }
                } else if commit_now >= crl_entry.revoked_at && !all_covered_by_excision {
                    let msg = format!(
                        "New entry {idx} involves revoked actor '{revoked}'"
                    );
                    self.record_security_denial(
                        "revoked_crl",
                        revoked,
                        &msg,
                        Some(ns.to_string()),
                    );
                    return Err(TenantError::Unauthorized(msg));
                }
            }

            if !is_historical {
                for patch in entry.causal_patches() {
                    for op in &patch.mutates {
                        ket_core::validate_graph_op_paths(op, None)
                            .map_err(TenantError::BadRequest)?;
                        if let Some(br) = op.blob_ref() {
                            self.verify_blob_ref_in_objects(ns, br)?;
                        }
                    }
                }
            }

            for pid in entry.patch_ids() {
                if !seen_patch_ids.insert(pid.clone()) {
                    return Err(TenantError::BadRequest(format!(
                        "DUPLICATE_PATCH_ID: '{pid}'"
                    )));
                }
            }
            all_entries.push(entry);
        }

        let expected_repo = RepositoryBinding::from_genesis_root(genesis_cp.merkle_root_hex.clone())
            .map_err(|e| TenantError::BadRequest(e.to_string()))?;

        if let Some(ref act) = req.inventory.format_activation {
            verify_format_activation_record(act, &expected_repo, historical_keys, None).map_err(
                |e| {
                    let msg = e.to_string();
                    self.record_security_denial(
                        "invalid_signature",
                        &act.payload.authorized_by,
                        &msg,
                        Some(ns.to_string()),
                    );
                    TenantError::Forbidden(msg)
                },
            )?;
            let is_new_activation = repo.format_activation.as_ref() != Some(act);
            if is_new_activation {
                let signer = &act.payload.authorized_by;
                if crl
                    .entries
                    .iter()
                    .any(|e| e.actor_id.as_deref() == Some(signer.as_str()))
                {
                    let msg = format!("FormatActivationRecord signer '{signer}' is revoked");
                    self.record_security_denial(
                        "revoked_crl",
                        signer,
                        &msg,
                        Some(ns.to_string()),
                    );
                    return Err(TenantError::Unauthorized(msg));
                }
                let act_policy = effective_sync_actor_policy(
                    repo_policy,
                    repo.enrolled_policies.get(signer),
                    verified_certs.get(signer),
                );
                if !act_policy.can_manage_policy {
                    let msg = format!(
                        "FormatActivationRecord signer '{signer}' lacks canManagePolicy"
                    );
                    self.record_security_denial(
                        "capability_escalation",
                        signer,
                        &msg,
                        Some(ns.to_string()),
                    );
                    return Err(TenantError::Forbidden(msg));
                }
            }
        }

        let integrity = verify_mixed_audit_log_integrity(
            &all_entries,
            Some(&expected_repo),
            Some(historical_keys),
            Some(all_certs_by_id),
            req.inventory.format_activation.as_ref(),
        );
        if !integrity.ok {
            let msg = format!(
                "mixed audit log integrity failed: {}",
                integrity.errors.join("; ")
            );
            self.record_security_denial(
                "invalid_signature",
                &req.head.signer,
                &msg,
                Some(ns.to_string()),
            );
            return Err(if msg.contains("PROTOCOL_DOWNGRADE_FORBIDDEN") {
                TenantError::Forbidden(msg)
            } else {
                TenantError::Unauthorized(msg)
            });
        }

        let genesis_graph = self.hydrate_checkpoint_graph(ns, &genesis_cp)?;
        let latest_graph = self.hydrate_checkpoint_graph(ns, &latest_cp)?;

        let verified_excised = verify_excision_sync_records_mixed(
            &genesis_graph,
            &all_entries,
            req.inventory.excision_epoch,
            &req.inventory.excision_records,
            trusted_keys,
            |signer_id| {
                let revoked = crl
                    .entries
                    .iter()
                    .any(|e| e.actor_id.as_deref() == Some(signer_id));
                if revoked {
                    return false;
                }
                if self.ca.has_issued_cert_for_actor(signer_id)
                    && !verified_certs.contains_key(signer_id)
                {
                    return false;
                }
                effective_sync_actor_policy(
                    repo_policy,
                    repo.enrolled_policies.get(signer_id),
                    verified_certs.get(signer_id),
                )
                .can_excise_actors
            },
        )
        .map_err(|msg| {
            self.record_security_denial(
                "capability_escalation",
                &req.head.signer,
                &msg,
                Some(ns.to_string()),
            );
            TenantError::Forbidden(msg)
        })?;

        let mut replay_repo = KetRepo::new(genesis_graph.clone(), vec![]);
        let mut patch_stream: Vec<(usize, CausalPatch)> = Vec::new();
        for (entry_idx, entry) in all_entries.iter().enumerate() {
            for patch in entry.causal_patches() {
                if !verified_excised.contains(&patch.id) {
                    patch_stream.push((entry_idx, patch));
                }
            }
        }
        let mut iter = patch_stream.into_iter();
        let mut authorized_v2_entries = BTreeSet::new();
        for index in 1..=latest_cp.frontier_index {
            let fid = format!("F{index}");
            let tips = req
                .inventory
                .frontier_tips
                .get(&fid)
                .filter(|t| !t.is_empty())
                .ok_or_else(|| {
                    TenantError::BadRequest(format!("missing frontier tips for {fid}"))
                })?;
            let mut batch = Vec::with_capacity(tips.len());
            for pid in tips {
                let (entry_idx, patch) = iter
                    .next()
                    .filter(|(_, p)| p.id == *pid)
                    .ok_or_else(|| TenantError::BadRequest(format!("inconsistent frontier {fid}")))?;
                if entry_idx >= prev_audit_len {
                    if let Err(violations) =
                        ket_core::validate_patch_info_flow(&replay_repo.graph, &patch, None)
                    {
                        let err = ket_core::format_info_flow_violations(&violations);
                        self.record_security_denial(
                            "information_flow_violation",
                            &patch.author,
                            &err,
                            Some(ns.to_string()),
                        );
                        return Err(TenantError::Forbidden(err));
                    }
                    match &all_entries[entry_idx] {
                        AuditLogEntry::V1(_) => {
                            if let Err(err) = authorize_hosted_synced_patch(
                                &repo,
                                org_policy,
                                req.inventory.tracks.as_ref(),
                                default_landing,
                                repo_policy,
                                repo_require_approval,
                                allowed_tracks,
                                allowed_modules,
                                verified_certs,
                                &replay_repo.graph,
                                &patch,
                            ) {
                                self.record_security_denial(
                                    "capability_escalation",
                                    &patch.author,
                                    &err,
                                    Some(ns.to_string()),
                                );
                                return Err(TenantError::Forbidden(err));
                            }
                        }
                        AuditLogEntry::V2(_) | AuditLogEntry::V2Shredded(_) => {
                            if authorized_v2_entries.insert(entry_idx) {
                                if let Err(err) = authorize_hosted_synced_v2_entry(
                                    &repo,
                                    org_policy,
                                    req.inventory.tracks.as_ref(),
                                    repo_policy,
                                    repo_require_approval,
                                    allowed_tracks,
                                    allowed_modules,
                                    trusted_keys,
                                    verified_certs,
                                    &replay_repo.graph,
                                    &all_entries[entry_idx],
                                    &verified_excised,
                                ) {
                                    self.record_security_denial(
                                        "capability_escalation",
                                        &patch.author,
                                        &err,
                                        Some(ns.to_string()),
                                    );
                                    return Err(TenantError::Forbidden(err));
                                }
                            }
                        }
                    }
                }
                batch.push(patch);
            }
            ket_lang::replay_frontier_batch_on_repo(&self.registry, &mut replay_repo, &batch)
                .map_err(TenantError::BadRequest)?;
        }
        if iter.next().is_some()
            || replay_repo.graph.merkle_root_hex() != latest_graph.merkle_root_hex()
        {
            return Err(TenantError::BadRequest(
                "signed mixed audit history does not reproduce pushed checkpoint Merkle root".into(),
            ));
        }

        let expected_ws_id = expected_repo.workspace_id;
        for node in latest_graph.nodes.values() {
            if node.kind.is_secret() {
                verify_secret_node_envelopes(node, Some(&expected_ws_id), historical_keys)
                    .map_err(TenantError::BadRequest)?;
            }
            if node.is_confidential() {
                verify_confidential_node_envelope(node, Some(&expected_ws_id), historical_keys)
                    .map_err(TenantError::BadRequest)?;
            }
        }

        self.objects
            .put_object(ns, &format!("{}.json", req.head.manifest), inv_bytes)?;

        let new_entries: Vec<AuditLogEntry> =
            all_entries.iter().skip(prev_audit_len).cloned().collect();
        let new_entries_count = new_entries.len();

        let mut track_mgr = TrackManager::new(genesis_graph);
        track_mgr.restore_persisted_state(std::mem::take(&mut repo.track_state));
        if let Some(ref pushed_tracks) = req.inventory.tracks {
            if !pushed_tracks.definitions.is_empty() {
                track_mgr
                    .apply_config(pushed_tracks)
                    .map_err(TenantError::BadRequest)?;
            }
        }
        let active_default_landing = track_mgr.default_landing(None);
        if req.inventory.track_heads.is_empty() {
            for entry in &new_entries {
                let entry_track = entry
                    .envelope()
                    .map(|env| env.header.authorization_context.target_track.as_str());
                for patch in entry.causal_patches() {
                    if verified_excised.contains(&patch.id) {
                        track_mgr.record_patch(patch);
                    } else {
                        let target_track = entry_track
                            .or_else(|| patch.authorization.as_ref().map(|a| a.target_track.as_str()))
                            .filter(|name| track_mgr.tracks.contains_key(*name))
                            .unwrap_or(active_default_landing.as_str())
                            .to_string();
                        track_mgr
                            .land_in_track(&target_track, patch)
                            .map_err(TenantError::BadRequest)?;
                    }
                }
            }
        } else {
            for entry in &new_entries {
                for patch in entry.causal_patches() {
                    track_mgr.record_patch(patch);
                }
            }
            for (track_name, head_ids) in &req.inventory.track_heads {
                if !track_mgr.tracks.contains_key(track_name) {
                    return Err(TenantError::BadRequest(format!(
                        "Synced track_heads references unknown track '{track_name}'"
                    )));
                }
                for pid in head_ids {
                    if !seen_patch_ids.contains(pid) || verified_excised.contains(pid) {
                        return Err(TenantError::BadRequest(format!(
                            "Synced track_heads for '{track_name}' references unknown or excised patch '{pid}'"
                        )));
                    }
                }
                let _ = track_mgr
                    .materialize_graph(head_ids)
                    .map_err(TenantError::BadRequest)?;
                if let Some(track_state) = track_mgr.tracks.get_mut(track_name) {
                    if track_state.patch_ids != *head_ids {
                        track_state.patch_ids.clone_from(head_ids);
                        track_state.frontier_index = head_ids.len();
                    }
                }
            }
            if !track_mgr.proposals.is_empty() {
                track_mgr.refresh_all_proposals();
            }
        }
        if !verified_excised.is_empty() {
            track_mgr.excise_patches(&verified_excised);
        }
        repo.track_state = track_mgr.into_persisted_state();
        repo.invalidate_changed_submissions();

        let new_index_rows: Vec<AuditIndexEntry> = new_entries
            .iter()
            .map(|entry| {
                let (patch_id, author) = match entry {
                    AuditLogEntry::V1(v1) => (v1.patch.id.clone(), v1.patch.author.clone()),
                    AuditLogEntry::V2(v2) => (
                        v2.envelope.change_set_id.clone(),
                        v2.envelope.header.author.clone(),
                    ),
                    AuditLogEntry::V2Shredded(s) => (
                        s.envelope.change_set_id.clone(),
                        s.envelope.header.author.clone(),
                    ),
                };
                AuditIndexEntry {
                    org: caller.org.clone(),
                    repo: caller.repo.clone(),
                    index: entry.index(),
                    patch_id,
                    author,
                    entry_hash: entry.entry_hash().to_string(),
                    recorded_at: commit_now,
                }
            })
            .collect();

        let new_tip_hash = ket_crypto::change_set::mixed_log_tip_hash(&all_entries);
        let frontier = latest_cp.frontier_id.clone();
        let total_entries = req.inventory.audit.len();
        let excision_advanced =
            req.inventory.excision_epoch > repo.inventory.as_ref().map_or(0, |i| i.excision_epoch);
        let effective_activation: Option<FormatActivationRecord> = req
            .inventory
            .format_activation
            .clone()
            .or_else(|| repo.format_activation.clone());

        repo.head = Some(req.head);
        repo.inventory = Some(req.inventory);
        repo.format_activation = effective_activation;
        repo.latest_frontier = Some(frontier.clone());
        repo.latest_merkle_root = Some(latest_cp.merkle_root_hex);
        repo.audit_tip_hash = Some(new_tip_hash.clone());
        repo.audit_entry_count = total_entries;
        repo.tip_state = None;

        let mut touched_modules = BTreeSet::new();
        let mut touched_secret_scopes = BTreeSet::new();
        let mut opaque_scopes = BTreeSet::new();
        for entry in &new_entries {
            for patch in entry.causal_patches() {
                for op in &patch.mutates {
                    let target_id = op.target_node_id();
                    if let GraphOp::AddNode { node } = op {
                        if node.is_opaque_scope() {
                            if let Some(scope) = node.confidentiality_scope() {
                                opaque_scopes.insert(scope.to_string());
                            }
                        } else if node.kind.is_secret() {
                            if let Some(ref meta) = node.secret_metadata {
                                touched_secret_scopes.insert(meta.scope_id.clone());
                            }
                        } else {
                            touched_modules.insert(node.module.to_string());
                        }
                    } else if let Some(node) = replay_repo.graph.get_node(target_id) {
                        if node.is_opaque_scope() {
                            if let Some(scope) = node.confidentiality_scope() {
                                opaque_scopes.insert(scope.to_string());
                            }
                        } else if node.kind.is_secret() {
                            if let Some(ref meta) = node.secret_metadata {
                                touched_secret_scopes.insert(meta.scope_id.clone());
                            }
                        } else {
                            touched_modules.insert(node.module.to_string());
                        }
                    }
                    match op {
                        GraphOp::MutateBody { new_body, .. }
                        | GraphOp::ChangeContract { new_body, .. }
                        | GraphOp::ResolveSuperposition {
                            unified_body: new_body,
                            ..
                        } => {
                            if let Some(conf) =
                                ConfidentialityEnvelope::try_parse_from_body(new_body.as_str())
                            {
                                if conf.mode == ConfidentialityMode::OpaqueScope {
                                    opaque_scopes.insert(conf.scope_id);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        let mut staged_events = Vec::new();
        if excision_advanced {
            staged_events.push(PendingRepoEvent::public(
                ns.to_string(),
                event_types::FINALITY_EXCISED,
                Some(caller.actor_id.clone()),
                None,
                json!({"frontier": frontier}),
            ));
        }
        staged_events.push(PendingRepoEvent::scoped(
            ns.to_string(),
            event_types::FRONTIER_ADVANCED,
            Some(caller.actor_id.clone()),
            None,
            json!({
                "frontier": frontier,
                "newEntries": new_entries_count,
                "auditTipHash": new_tip_hash,
                "protocolVersion": 2,
            }),
            RepoEventScope {
                touched_modules,
                touched_secret_scopes,
                opaque_scopes,
            },
        ));

        let (_, committed_events) = self
            .metadata
            .commit_sync_atomic_with_events(
                SyncCommit {
                    expected_version,
                    expected_head_manifest,
                    updated_repo: repo,
                    new_audit_entries: new_index_rows,
                },
                staged_events,
                self.outbox_retention(),
            )
            .map_err(map_storage_error)?;

        for node in replay_repo.graph.nodes.values() {
            if ket_core::node_confidentiality_level(node).is_restricted_target() {
                self.telemetry.register_opaque_identifier(&node.id);
                if let Some(ref fp) = node.file_path {
                    self.telemetry.register_opaque_identifier(fp);
                }
            }
        }
        self.full_replay_push_count.fetch_add(1, Ordering::Relaxed);
        self.outbox_counters
            .committed
            .fetch_add(committed_events.len() as u64, Ordering::Relaxed);
        if let Err(e) = self.repo_event_hub(ns).relay_pending(false) {
            tracing::error!(%e, tenant = %ns, "outbox relay failed after v2 sync push");
        }

        Ok(SyncPushResponse {
            ok: true,
            frontier,
            new_entries: new_entries_count,
            unchanged: false,
        })
    }
}
