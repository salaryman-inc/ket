//! Durable repository-scoped dispatch. Only the outbound worker evaluates code.
use super::{
    allows_pattern, json, map_storage_error, unix_now, BTreeMap, CapabilityPolicy, CausalPatch,
    Deserialize, KeyRegistry, LogEntry, PatchLogStore, RepoRecord, SemanticGraph, Serialize,
    SyncPushRequest, SyncVerificationMode, TenantCaller, TenantError, TenantManager, TrackManager,
    Value,
};
use ket_core::{TrackState, VerificationTier};
use ket_crypto::verification::{digest, Subject, VerificationAttestation};
use ket_workspace::verifier::Job;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Queue {
    workers: BTreeMap<String, u64>,
    #[serde(default)]
    local: BTreeMap<String, VerificationAttestation>,
    jobs: BTreeMap<String, Entry>,
    tests: ket_lang::suites::TestPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    job: Job,
    parent: Option<String>,
    proposal: Option<String>,
    #[serde(default)]
    target: Option<TrackState>,
    worker: String,
    expires: u64,
    created: u64,
    proof: Option<VerificationAttestation>,
}

fn denied() -> TenantError {
    TenantError::Forbidden("Independent enrolled verifier and matching evidence required".into())
}
fn stale() -> TenantError {
    TenantError::Conflict("Stale verification lease, revision or evaluated state".into())
}

fn registry(repo: &RepoRecord) -> KeyRegistry {
    let mut keys = KeyRegistry::default();
    if let Some(inv) = &repo.inventory {
        for (id, pk) in &inv.public_keys {
            keys.register_public_key(id, pk);
        }
    }
    for (id, pk) in &repo.enrolled_keys {
        keys.register_public_key(id, pk);
    }
    keys
}

impl Queue {
    pub(super) fn forget_submission(&mut self, slug: &str) {
        self.jobs.retain(|_, e| e.proposal.as_deref() != Some(slug));
    }
}

/// These keys establish independence only. Never enroll them for upstream operations.
fn proposal_keys(repo: &RepoRecord, slug: &str) -> KeyRegistry {
    let mut keys = registry(repo);
    for (id, key) in repo.intake.integrated_keys.iter().chain(
        repo.intake
            .items
            .get(slug)
            .into_iter()
            .flat_map(|item| &item.keys),
    ) {
        if keys.get(id).is_none() {
            keys.register_public_key(id, key);
        }
    }
    keys
}

fn witnesses<'a>(patches: impl Iterator<Item = &'a CausalPatch>) -> Vec<ket_core::Witness> {
    let mut active = BTreeMap::new();
    for p in patches {
        for w in &p.removed_witnesses {
            active.remove(w);
        }
        for w in &p.witnesses {
            active.insert(w.id.clone(), w.clone());
        }
    }
    active.into_values().collect()
}

impl TenantManager {
    fn enrolled(&self, repo: &RepoRecord, actor: &str) -> Result<bool, TenantError> {
        if !repo.enrolled_keys.contains_key(actor)
            || !repo
                .enrolled_policies
                .get(actor)
                .is_some_and(|p| p.can_attest_verification)
        {
            return Ok(false);
        }
        let org = self.metadata.get_org(&repo.org)?.ok_or_else(denied)?;
        let (policy, _) = org
            .policy
            .merge_repo_override(&repo.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        Ok(policy.can_attest_verification
            && !self
                .ca
                .checked_crl()?
                .entries
                .iter()
                .any(|e| e.actor_id.as_deref() == Some(actor)))
    }

    fn tier(
        &self,
        repo: &RepoRecord,
        e: &Entry,
        a: &VerificationAttestation,
        keys: &KeyRegistry,
    ) -> Result<VerificationTier, TenantError> {
        let scoped;
        let keys = if let Some(slug) = &e.proposal {
            scoped = proposal_keys(repo, slug);
            &scoped
        } else {
            keys
        };
        let s = &a.statement;
        let builders = repo
            .track_state
            .tracks
            .get(&e.job.track)
            .map_or(&[][..], |t| t.allowed_builder_ids.as_slice());
        let tier = a
            .verify(
                &e.job.subject,
                keys,
                self.enrolled(repo, &s.verifier)?,
                builders,
            )
            .map_err(TenantError::Forbidden)?;
        if tier != VerificationTier::RunnerAttested
            || s.verifier != e.worker
            || s.lease != e.job.lease
            || e.job.tests != repo.verifier.tests
        {
            return Err(denied());
        }
        if s.verification_result.success()
            && (e
                .job
                .witnesses
                .iter()
                .any(|w| !s.verification_result.witness_ids.contains(&w.id))
                || (e.job.tests.has_background_probes()
                    && s.verification_result.loop2 != Some(true)))
        {
            return Err(denied());
        }
        Ok(tier)
    }

    fn current(&self, repo: &RepoRecord, e: &Entry) -> bool {
        if let Some(slug) = &e.proposal {
            return self
                .proposal_job(repo, slug)
                .is_ok_and(|j| j.subject == e.job.subject);
        }
        e.parent == repo.head.as_ref().map(|h| h.manifest.clone())
    }

    fn enqueue(
        &self,
        mut repo: RepoRecord,
        job: Job,
        proposal: Option<String>,
    ) -> Result<Value, TenantError> {
        let response = self.queue_job(&mut repo, job, proposal)?;
        if response["status"] == "pending" {
            self.metadata
                .compare_and_swap_repo(repo.version, repo)
                .map_err(map_storage_error)?;
        }
        Ok(response)
    }

    pub(super) fn queue_job(
        &self,
        repo: &mut RepoRecord,
        job: Job,
        proposal: Option<String>,
    ) -> Result<Value, TenantError> {
        job.validate().map_err(TenantError::Forbidden)?;
        let parent = repo.head.as_ref().map(|h| h.manifest.clone());
        let id = digest(&(
            &job,
            parent.as_ref().filter(|_| proposal.is_none()),
            &proposal,
        ))
        .map_err(TenantError::Internal)?;
        let target = proposal
            .as_ref()
            .and_then(|_| repo.track_state.tracks.get(&job.track).cloned());
        if let Some(slug) = &proposal {
            if let Some((previous, proof)) = self.proposal_evidence(repo, slug, &job) {
                return Ok(
                    json!({"status":"passed","id":previous,"evaluatedFrontier":proof.statement.subject.frontier_id,"result":proof.statement.verification_result}),
                );
            }
        }
        let now = unix_now();
        let mut live = false;
        for (actor, until) in &repo.verifier.workers {
            if *until > now && self.enrolled(repo, actor)? && !job.subject.authors.contains(actor) {
                live = true;
                break;
            }
        }
        if let Some(e) = repo.verifier.jobs.get(&id) {
            if let Some(a) = &e.proof {
                if self.tier(repo, e, a, &registry(repo)).is_ok()
                    && (!a.statement.verification_result.infrastructure_unavailable
                        || now < e.created + 60)
                {
                    let r = &a.statement.verification_result;
                    return Ok(
                        json!({"id":id,"status":if r.success(){"passed"}else if r.infrastructure_unavailable{"infrastructure_unavailable"}else{"checks_failed"},"result":r}),
                    );
                }
            } else if now < e.created + 3600 {
                return Ok(
                    json!({"id":id,"status":if live || e.expires>now{"pending"}else{"infrastructure_unavailable"}}),
                );
            }
        }
        if !live {
            return Ok(json!({"status":"infrastructure_unavailable","retryable":true}));
        }
        repo.verifier.jobs.retain(|_, e| e.created + 86400 > now);
        if repo.verifier.jobs.len() >= 32
            || serde_json::to_vec(&job)
                .map_err(|e| TenantError::Internal(e.to_string()))?
                .len()
                > 16 * 1024 * 1024
        {
            return Err(TenantError::QuotaExceeded(
                "Verification queue full or input too large".into(),
            ));
        }
        repo.verifier.jobs.insert(
            id.clone(),
            Entry {
                job,
                parent,
                proposal,
                target,
                worker: String::new(),
                expires: 0,
                created: now,
                proof: None,
            },
        );
        Ok(json!({"id":id,"status":"pending"}))
    }

    pub fn verifier_rpc(
        &self,
        caller: &TenantCaller,
        action: &str,
        args: &Value,
    ) -> Result<Value, TenantError> {
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(denied)?;
        let actor = &caller.actor_id;
        let now = unix_now();
        if action == "configure"
            && (caller.is_admin
                || (caller.can_manage_policy
                    && caller.can_write
                    && self.effective_read_policy(caller)?.can_manage_policy))
        {
            repo.verifier.tests = serde_json::from_value(args["tests"].clone())
                .map_err(|e| TenantError::BadRequest(e.to_string()))?;
            repo.verifier.jobs.clear();
            repo.verifier.local.clear();
            let staged = vec![crate::outbox::PendingRepoEvent::public(
                ns,
                ket_core::event_types::ATTESTATION_POLICY_UPDATED,
                Some(actor.clone()),
                None,
                json!({"action": "verifier_configured"}),
            )];
            let (_, committed_events) = self
                .metadata
                .compare_and_swap_repo_with_events(
                    repo.version,
                    repo,
                    staged,
                    self.outbox_retention(),
                )
                .map_err(map_storage_error)?;
            self.notify_committed_events(&committed_events);
            return Ok(json!({"ok":true}));
        }
        if action == "self" && caller.can_write {
            let a: VerificationAttestation = serde_json::from_value(args["proof"].clone())
                .map_err(|e| TenantError::BadRequest(e.to_string()))?;
            if &a.statement.verifier != actor
                || !self.valid_local(&repo, &a, &a.statement.subject, &[])
            {
                return Err(denied());
            }
            let frontier_id = a.statement.subject.frontier_id.clone();
            let merkle_root_hex = a.statement.subject.merkle_root_hex.clone();
            repo.verifier.local.insert(actor.clone(), a);
            let staged = vec![crate::outbox::PendingRepoEvent::public(
                ns,
                ket_core::event_types::ATTESTATION_RECORDED,
                Some(actor.clone()),
                None,
                json!({
                    "kind": "self_attested",
                    "frontierId": frontier_id,
                    "verifier": actor,
                    "merkleRootHex": merkle_root_hex,
                }),
            )];
            let (_, committed_events) = self
                .metadata
                .compare_and_swap_repo_with_events(
                    repo.version,
                    repo,
                    staged,
                    self.outbox_retention(),
                )
                .map_err(map_storage_error)?;
            self.notify_committed_events(&committed_events);
            return Ok(json!({"ok":true}));
        }
        if caller.cert.is_some() || !self.enrolled(&repo, actor)? {
            return Err(denied());
        }
        let policy = self.effective_read_policy(caller)?;
        if !allows_pattern(&policy.allowed_read_modules, "*") {
            return Err(denied());
        }
        let mut response = json!({"ok":true,"protocol":"ket.verifier/v1"});
        let mut event = None;
        let mut integrated = None;
        let mut is_external_intake = false;
        let mut intake_wake_slugs = Vec::new();
        match action {
            "register" | "heartbeat" => {
                if action == "heartbeat" && !repo.verifier.workers.contains_key(actor) {
                    return Err(denied());
                }
                repo.verifier.workers.insert(actor.clone(), now + 60);
            }
            "claim" => {
                if repo.verifier.workers.get(actor).is_none_or(|t| *t <= now) {
                    return Err(denied());
                }
                let selected = repo
                    .verifier
                    .jobs
                    .iter()
                    .find(|(_, e)| {
                        let keys = e
                            .proposal
                            .as_ref()
                            .map_or_else(|| registry(&repo), |s| proposal_keys(&repo, s));
                        e.proof.is_none()
                            && e.expires <= now
                            && e.created + 3600 > now
                            && self.current(&repo, e)
                            && !e.job.subject.authors.iter().any(|id| {
                                id == actor
                                    || keys.get(id).is_some_and(|k| {
                                        k.public_key_b64 == repo.enrolled_keys[actor]
                                    })
                            })
                    })
                    .map(|(id, _)| id.clone());
                let Some(id) = selected else {
                    return Ok(json!({"job":null}));
                };
                let e = repo.verifier.jobs.get_mut(&id).unwrap();
                e.expires = now + 600;
                e.worker.clone_from(actor);
                e.job.lease = digest(&(&id, actor, repo.version, e.expires))
                    .map_err(TenantError::Internal)?;
                response = json!({"id":id,"job":e.job});
            }
            "submit" => {
                let id = args["id"].as_str().ok_or_else(stale)?;
                let a: VerificationAttestation = serde_json::from_value(args["proof"].clone())
                    .map_err(|e| TenantError::BadRequest(e.to_string()))?;
                let e = repo.verifier.jobs.get(id).ok_or_else(stale)?;
                if e.proof.is_some()
                    || e.worker != *actor
                    || e.expires <= now
                    || !self.current(&repo, e)
                {
                    return Err(stale());
                }
                self.tier(&repo, e, &a, &registry(&repo))?;
                let r = &a.statement.verification_result;
                let status = if r.success() {
                    "passed"
                } else if r.infrastructure_unavailable {
                    "infrastructure_unavailable"
                } else {
                    "checks_failed"
                };
                event = Some((
                    a.clone(),
                    json!({"id":id,"slug":e.proposal,"revision":e.proposal.as_ref().and_then(|slug|repo.track_state.proposals.get(slug)).map(|p|p.revision.unwrap_or(1)),"targetTrack":e.job.track,"subject":e.job.subject,"status":status,"retryable":r.infrastructure_unavailable,"verificationResult":r}),
                ));
                let slug = e.proposal.clone();
                repo.verifier.jobs.get_mut(id).unwrap().proof = Some(a);
                if let Some(slug) = slug {
                    let external = repo.intake.items.contains_key(&slug);
                    if external {
                        is_external_intake = true;
                        intake_wake_slugs.push(slug.clone());
                    }
                    repo.intake.feedback(&slug, status);
                    let (did_integrate, invalidated) =
                        self.finish_verified_proposal(&mut repo, &slug)?;
                    if did_integrate {
                        integrated = Some(slug);
                        intake_wake_slugs.extend(invalidated);
                    }
                }
            }
            _ => return Err(TenantError::BadRequest("Unknown verifier action".into())),
        }
        let mut staged_events = Vec::new();
        if let Some((a, data)) = event {
            let ctx = ket_workspace::security::Context {
                frontier_id: Some(a.statement.subject.frontier_id),
                ..Default::default()
            };
            for v in a.statement.verification_result.violations {
                use ket_workspace::security::{signal, Kind};
                let (kind, code) = match v {
                    ket_core::SandboxViolationKind::CanaryLeak => {
                        (Kind::CanaryLeak, "synthetic_token")
                    }
                    _ => (Kind::SandboxViolation, "runner_isolation"),
                };
                let (name, payload) = signal(kind, &ctx, code);
                staged_events.push(crate::outbox::PendingRepoEvent::public(
                    ns.clone(),
                    name,
                    Some(actor.clone()),
                    None,
                    payload,
                ));
            }
            if !is_external_intake {
                staged_events.push(crate::outbox::PendingRepoEvent::public(
                    ns.clone(),
                    "proposal.verification",
                    Some(actor.clone()),
                    None,
                    data,
                ));
            }
        }
        if let Some(slug) = integrated {
            if !is_external_intake {
                staged_events.push(crate::outbox::PendingRepoEvent::public(
                    ns.clone(),
                    ket_core::event_types::PROPOSAL_INTEGRATED,
                    None,
                    None,
                    json!({"slug": slug}),
                ));
            }
        }
        let (_, committed_events) = self
            .metadata
            .compare_and_swap_repo_with_events_and_intake_wakes(
                repo.version,
                repo,
                staged_events,
                self.outbox_retention(),
                intake_wake_slugs.clone(),
            )
            .map_err(map_storage_error)?;
        self.notify_committed_events(&committed_events);
        self.notify_intake_slugs(&ns, &intake_wake_slugs);
        Ok(response)
    }

    pub(super) fn proposal_job(&self, repo: &RepoRecord, slug: &str) -> Result<Job, TenantError> {
        let ns = format!("{}/{}", repo.org, repo.repo);
        let p = repo.track_state.proposals.get(slug).ok_or_else(stale)?;
        let track = &repo.track_state.tracks[&p.base_track];
        if p.patch_ids.iter().any(|id| {
            repo.restrictions.held.contains_key(id)
                || repo.track_state.excised_patch_ids.contains(id)
        }) {
            return Err(denied());
        }
        if !p.clean || p.base_frontier != track.frontier_label() {
            return Err(stale());
        }
        let mut mgr = TrackManager::new(self.load_repo_genesis_graph(&ns, repo)?);
        mgr.restore_persisted_state(repo.track_state.clone());
        if let Some(item) = repo.intake.items.get(slug) {
            if !item.current(repo) {
                return Err(stale());
            }
            for patch in &item.patches {
                mgr.record_patch(patch.clone());
            }
        }
        mgr.tracks.get_mut(&p.base_track).unwrap().require_approval = false;
        let (base, ids) = mgr
            .proposal_integration_plan(slug, &p.base_track)
            .map_err(TenantError::Conflict)?;
        let graph = mgr.materialize_graph(&ids).map_err(TenantError::Conflict)?;
        let patches = ids.iter().map(|id| &mgr.patch_catalog[id]);
        let ws = witnesses(patches.clone());
        let subject = Subject {
            repository: format!("ket://{ns}"),
            frontier_id: p.base_frontier.clone(),
            merkle_root_hex: graph.merkle_root_hex(),
            authors: patches
                .map(|p| p.author.clone())
                .chain(p.all_authors())
                .collect(),
            state_sha512: digest(&(
                slug,
                p.revision,
                p.patch_ids_digest(),
                track.definition(),
                &base,
                &ws,
                &repo.verifier.tests,
            ))
            .map_err(TenantError::Internal)?,
        };
        Ok(Job {
            subject,
            track: p.base_track.clone(),
            base: mgr
                .materialize_graph(&base)
                .map_err(TenantError::Conflict)?,
            graph,
            witnesses: ws,
            tests: repo.verifier.tests.clone(),
            lease: String::new(),
        })
    }
    /// Completed evidence can survive an append-only advance only when the exact
    /// verification inputs are identical. In-flight results never use this path.
    fn proposal_evidence<'a>(
        &self,
        repo: &'a RepoRecord,
        slug: &str,
        job: &Job,
    ) -> Option<(&'a str, &'a VerificationAttestation)> {
        let current = repo.track_state.tracks.get(&job.track)?;
        let p = repo.track_state.proposals.get(slug)?;
        let keys = registry(repo);
        repo.verifier.jobs.iter().find_map(|(id, e)| {
            let proof = e.proof.as_ref()?;
            let old = e.target.as_ref()?;
            if e.proposal.as_deref() != Some(slug)
                || !proof.statement.verification_result.success()
                || !current.patch_ids.starts_with(&old.patch_ids)
                || current.definition() != old.definition()
                || e.job.track != job.track
                || e.job.base != job.base
                || e.job.graph != job.graph
                || e.job.tests != job.tests
                || e.job.witnesses != job.witnesses
                || e.job.subject.authors != job.subject.authors
                || e.job.subject.state_sha512
                    != digest(&(
                        slug,
                        p.revision,
                        p.patch_ids_digest(),
                        old.definition(),
                        &old.patch_ids,
                        &job.witnesses,
                        &job.tests,
                    ))
                    .ok()?
                || self.tier(repo, e, proof, &keys).is_err()
            {
                return None;
            }
            Some((id.as_str(), proof))
        })
    }

    pub(super) fn frontier_job(&self, repo: &RepoRecord) -> Result<Job, TenantError> {
        let ns = format!("{}/{}", repo.org, repo.repo);
        let graph = self.load_repo_latest_graph(&ns, repo)?;
        let entries = self.load_repo_audit_entries(&ns, repo)?;
        let subject = Subject {
            repository: format!("ket://{ns}"),
            frontier_id: repo.latest_frontier.clone().unwrap_or_else(|| "F0".into()),
            merkle_root_hex: graph.merkle_root_hex(),
            authors: entries.iter().map(|e| e.patch.author.clone()).collect(),
            state_sha512: repo
                .audit_tip_hash
                .clone()
                .unwrap_or_else(PatchLogStore::genesis_hash),
        };
        Ok(Job {
            subject,
            track: repo.track_state.default_landing.clone().unwrap_or_default(),
            base: self.load_repo_genesis_graph(&ns, repo)?,
            graph,
            witnesses: witnesses(entries.iter().map(|e| &e.patch)),
            tests: repo.verifier.tests.clone(),
            lease: String::new(),
        })
    }

    pub(super) fn delegate(
        &self,
        caller: &TenantCaller,
        name: &str,
        args: &Value,
        policy: &CapabilityPolicy,
    ) -> Result<Value, TenantError> {
        if !caller.can_write || !allows_pattern(&policy.allowed_read_modules, "*") {
            return Err(denied());
        }
        if let Some(push) = args.get("push") {
            let req = serde_json::from_value(push.clone())
                .map_err(|e| TenantError::BadRequest(e.to_string()))?;
            let mut out = Value::Null;
            let result = self.checked_push(
                caller,
                req,
                SyncVerificationMode::Auto,
                Some((name == "ket_land", &mut out)),
            )?;
            return if out.is_null() {
                Ok(json!({"status":"landed","frontier":result.frontier}))
            } else {
                Ok(out)
            };
        }
        if name != "ket_check" {
            return Err(TenantError::BadRequest("Signed push required".into()));
        }
        let ns = format!("{}/{}", caller.org, caller.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(denied)?;
        let slug = args["slug"].as_str();
        let job = if let Some(s) = slug {
            let p = repo.track_state.proposals.get(s).ok_or_else(stale)?;
            if !caller.is_admin
                && (!policy.can_approve_proposals
                    || !allows_pattern(&policy.can_approve_tracks, &p.base_track)
                    || p.all_authors().contains(&caller.actor_id))
            {
                return Err(denied());
            }
            self.proposal_job(&repo, s)?
        } else {
            self.frontier_job(&repo)?
        };
        self.enqueue(repo, job, slug.map(str::to_owned))
    }

    fn valid_local(
        &self,
        repo: &RepoRecord,
        a: &VerificationAttestation,
        subject: &Subject,
        builders: &[String],
    ) -> bool {
        let actor = &a.statement.verifier;
        repo.enrolled_keys.contains_key(actor)
            && subject.repository == format!("ket://{}/{}", repo.org, repo.repo)
            && a.statement.verification_result.success()
            && self.ca.checked_crl().is_ok_and(|crl| {
                !crl.entries
                    .iter()
                    .any(|e| e.actor_id.as_ref() == Some(actor))
            })
            && a.verify(subject, &registry(repo), false, builders)
                == Ok(VerificationTier::SelfAttested)
    }

    pub(super) fn local_evidence(
        &self,
        repo: &RepoRecord,
        subject: &Subject,
        builders: &[String],
    ) -> Option<VerificationAttestation> {
        repo.verifier
            .local
            .values()
            .find(|a| self.valid_local(repo, a, subject, builders))
            .cloned()
    }

    pub(super) fn evidence(
        &self,
        repo: &RepoRecord,
        subject: &Subject,
        track: Option<&TrackState>,
    ) -> Option<VerificationAttestation> {
        let keys = registry(repo);
        repo.verifier.jobs.values().find_map(|e| {
            let a = e.proof.as_ref()?;
            if &e.job.subject != subject
                || !a.statement.verification_result.success()
                || self.tier(repo, e, a, &keys).is_err()
            {
                return None;
            }
            if let Some(t) = track {
                if !t.allowed_builder_ids.is_empty()
                    && !allows_pattern(&t.allowed_builder_ids, &a.statement.builder_id)
                {
                    return None;
                }
            }
            Some(a.clone())
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_gate(
        &self,
        repo: &RepoRecord,
        mgr: &TrackManager,
        req: &SyncPushRequest,
        tip: &SemanticGraph,
        frontier: &str,
        hash: &str,
        mut remote: Option<(bool, &mut Value)>,
        previous: &BTreeMap<String, TrackState>,
    ) -> Result<bool, TenantError> {
        let ns = format!("{}/{}", repo.org, repo.repo);
        let mut required = vec![];
        for (name, t) in &mgr.tracks {
            if (!t.min_verification_tier.is_none() || !t.allowed_builder_ids.is_empty())
                && previous
                    .get(name)
                    .is_none_or(|old| old.patch_ids != t.patch_ids)
                && (!t.patch_ids.is_empty()
                    || previous.get(name).is_some_and(|t| !t.patch_ids.is_empty()))
            {
                required.push(t);
            }
        }
        let empty = ket_workspace::releases::Releases::new();
        for (kind, label, _) in ket_workspace::releases::additions(
            repo.inventory.as_ref().map_or(&empty, |i| &i.releases),
            &req.inventory.releases,
        ) {
            if kind.contains("withdraw") {
                continue;
            }
            let snapshot = &req.inventory.releases[label].snapshot;
            if let Some(name) = &snapshot.track {
                let track = mgr.tracks.get(name).ok_or_else(denied)?;
                if !track.min_verification_tier.is_none() || !track.allowed_builder_ids.is_empty() {
                    if snapshot.batches.iter().flatten().ne(track.patch_ids.iter()) {
                        return Err(stale());
                    }
                    required.push(track);
                }
            } else if mgr
                .tracks
                .values()
                .any(|t| !t.min_verification_tier.is_none() || !t.allowed_builder_ids.is_empty())
            {
                return Err(TenantError::Forbidden(
                    "Use an explicit verified Track for this release".into(),
                ));
            }
        }
        if required.is_empty() && remote.is_none() {
            return Ok(false);
        }
        let mut entries = Vec::new();
        for id in &req.inventory.audit {
            entries.push(self.load_verified_json_object::<LogEntry>(&ns, id)?);
        }
        let subject = Subject {
            repository: format!("ket://{ns}"),
            frontier_id: frontier.into(),
            merkle_root_hex: tip.merkle_root_hex(),
            authors: entries.iter().map(|e| e.patch.author.clone()).collect(),
            state_sha512: hash.into(),
        };
        let base = self.load_repo_latest_graph(&ns, repo)?;
        let mut jobs = vec![];
        if remote.is_some() {
            jobs.push(Job {
                subject: subject.clone(),
                track: mgr.default_landing.clone().unwrap_or_default(),
                graph: tip.clone(),
                base,
                witnesses: witnesses(entries.iter().map(|e| &e.patch)),
                tests: repo.verifier.tests.clone(),
                lease: String::new(),
            });
        }
        for t in required {
            let graph = mgr
                .materialize_graph(&t.patch_ids)
                .map_err(TenantError::Conflict)?;
            if t.min_verification_tier == VerificationTier::SelfAttested
                && graph.merkle_root_hex() == subject.merkle_root_hex
                && t.patch_ids
                    .iter()
                    .all(|id| !mgr.patch_catalog[id].metadata.contains_key("ket.bundle"))
                && repo.verifier.tests == ket_lang::suites::TestPolicy::default()
                && self
                    .local_evidence(repo, &subject, &t.allowed_builder_ids)
                    .is_some()
            {
                continue;
            }
            let old = previous.get(&t.name);
            let base = mgr
                .materialize_graph(old.map_or(&[][..], |t| t.patch_ids.as_slice()))
                .map_err(TenantError::Conflict)?;
            let mut s = subject.clone();
            s.state_sha512 = digest(&(t, old, &req.head.manifest, &repo.verifier.tests))
                .map_err(TenantError::Internal)?;
            s.merkle_root_hex = graph.merkle_root_hex();
            let patches = t.patch_ids.iter().map(|id| &mgr.patch_catalog[id]);
            let job = Job {
                subject: s,
                track: t.name.clone(),
                graph,
                base,
                witnesses: witnesses(patches),
                tests: repo.verifier.tests.clone(),
                lease: String::new(),
            };
            jobs.push(job);
        }
        for job in jobs {
            let parent = repo.head.as_ref().map(|h| h.manifest.clone());
            let id = digest(&(&job, &parent, None::<String>)).map_err(TenantError::Internal)?;
            let valid = repo.verifier.jobs.get(&id).is_some_and(|e| {
                e.proof.as_ref().is_some_and(|a| {
                    a.statement.verification_result.success()
                        && self.tier(repo, e, a, &registry(repo)).is_ok()
                        && mgr.tracks.get(&job.track).is_none_or(|t| {
                            t.allowed_builder_ids.is_empty()
                                || allows_pattern(&t.allowed_builder_ids, &a.statement.builder_id)
                        })
                })
            });
            if !valid {
                let Some((_, out)) = remote.as_mut() else {
                    return Err(denied());
                };
                let original = self
                    .metadata
                    .get_repo(&repo.org, &repo.repo)?
                    .ok_or_else(stale)?;
                if original.version != repo.version {
                    return Err(stale());
                }
                **out = self.enqueue(original, job, None)?;
                return Ok(true);
            }
        }
        if let Some((false, out)) = remote {
            *out = json!({"status":"passed"});
            return Ok(true);
        }
        Ok(false)
    }
}

impl TenantManager {
    /// Recheck current permissions and the reviewed revision in the same CAS as the final gate.
    pub(super) fn finish_verified_proposal(
        &self,
        repo: &mut RepoRecord,
        slug: &str,
    ) -> Result<(bool, Vec<String>), TenantError> {
        let Some(p) = repo.track_state.proposals.get(slug) else {
            return Ok((false, Vec::new()));
        };
        let track = &repo.track_state.tracks[&p.base_track];
        if p.approvals.is_empty()
            || repo.verifier.jobs.is_empty()
            || (track.min_verification_tier.is_none() && !repo.intake.items.contains_key(slug))
        {
            return Ok((false, Vec::new()));
        }
        let Ok(job) = self.proposal_job(repo, slug) else {
            return Ok((false, Vec::new()));
        };
        if let Some(item) = repo.intake.items.get(slug) {
            if !item.admission_authorized(self, repo, &job.base)? {
                return Ok((false, Vec::new()));
            }
        }
        if self.proposal_evidence(repo, slug, &job).is_none() {
            return Ok((false, Vec::new()));
        }
        let ns = format!("{}/{}", repo.org, repo.repo);
        let genesis = self.load_repo_genesis_graph(&ns, repo)?;
        let Some(inv) = &repo.inventory else {
            return Ok((false, Vec::new()));
        };
        let mixed_entries = self.load_repo_mixed_audit_entries(&ns, repo)?;
        let owned_patches: Vec<CausalPatch> = mixed_entries
            .iter()
            .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
            .filter(|p| !repo.track_state.excised_patch_ids.contains(&p.id))
            .collect();
        let patches = owned_patches.iter().collect::<Vec<_>>();
        if inv
            .guard_selection(&p.patch_ids, &p.base_track, &patches, &genesis)
            .is_err()
        {
            return Ok((false, Vec::new()));
        }
        let org = self.metadata.get_org(&repo.org)?.ok_or_else(denied)?;
        let (policy, _) = org
            .policy
            .merge_repo_override(&repo.repo, &repo.repo_override)
            .map_err(TenantError::Forbidden)?;
        let crl = self.ca.checked_crl()?;
        let keys = proposal_keys(repo, slug);
        let workspace = super::hosted_workspace_id(&repo.org, &repo.repo);
        let genesis_root_hex = genesis.merkle_root_hex();
        let (v3_selection_opt, _) = super::build_hosted_proposal_selection(
            &p.patch_ids,
            &mixed_entries,
            &repo.track_state.patch_catalog,
        );
        let expected_v3_digest = v3_selection_opt
            .as_ref()
            .and_then(|s| ket_crypto::change_set::proposal_selection_digest(s).ok());
        let mut approved_by: Option<(String, String)> = None;
        for r in &p.approvals {
            let who = &r.approver_id;
            let Some(key) = keys.get(who) else { continue };
            let eff =
                super::effective_sync_actor_policy(&policy, repo.enrolled_policies.get(who), None);
            if r.target_track != track.name {
                continue;
            }
            if r.cert_id.is_some()
                || !repo.enrolled_keys.contains_key(who)
                || crl.entries.iter().any(|e| e.actor_id.as_ref() == Some(who))
                || (repo.intake.items.contains_key(slug)
                    && !super::policy_is_unrestricted_for_reads(&eff))
                || !eff.can_approve_proposals
                || !allows_pattern(&eff.can_approve_tracks, &p.base_track)
                || p.all_authors().iter().any(|id| {
                    keys.get(id)
                        .is_none_or(|k| k.public_key_b64 == key.public_key_b64)
                })
                || r.base_frontier != p.base_frontier
                || r.patch_ids_digest != p.patch_ids_digest()
                || r.revision.is_some_and(|rev| rev != p.revision.unwrap_or(1))
            {
                continue;
            }
            let sig_ok = if r.is_v3() {
                let Some(ref sel_digest) = r.selection_digest_sha512 else {
                    continue;
                };
                if expected_v3_digest.as_deref() != Some(sel_digest.as_str()) {
                    continue;
                }
                let payload = ket_crypto::change_set::ProposalApprovalV3Payload {
                    approver_cert_digest_sha256: r.approver_cert_digest_sha256.clone(),
                    approver_cert_id: None,
                    approver_id: who.clone(),
                    base_frontier: p.base_frontier.clone(),
                    genesis_merkle_root_sha512: r
                        .genesis_merkle_root_sha512
                        .clone()
                        .unwrap_or_else(|| genesis_root_hex.clone()),
                    nonce: r.nonce.clone(),
                    protocol_version: ket_crypto::change_set::PROPOSAL_APPROVAL_V3_VERSION,
                    revision: r.revision.unwrap_or_else(|| p.revision.unwrap_or(1)),
                    selection_digest_sha512: sel_digest.clone(),
                    slug: slug.to_string(),
                    target_track: p.base_track.clone(),
                    timestamp: r.timestamp,
                    workspace_id: r.workspace_id.clone(),
                };
                ket_crypto::change_set::proposal_approval_v3_signing_payload(&payload)
                    .is_ok_and(|bytes| key.verify_bytes(&bytes, &r.signature))
            } else {
                let bytes = ket_crypto::canonical_proposal_approval_payload(
                    &workspace,
                    slug,
                    &p.base_track,
                    &p.base_frontier,
                    &r.patch_ids_digest,
                    who,
                    None,
                    &r.nonce,
                    r.timestamp,
                )
                .map_err(TenantError::Internal)?;
                key.verify_bytes(&bytes, &r.signature)
            };
            if !sig_ok {
                continue;
            }
            approved_by = Some((p.base_track.clone(), who.clone()));
            break;
        }
        let Some((base_track, who)) = approved_by else {
            return Ok((false, Vec::new()));
        };
        let excised = std::mem::take(&mut repo.track_state.excised_patch_ids);
        let mut mgr = TrackManager::new(genesis);
        mgr.restore_persisted_state(std::mem::take(&mut repo.track_state));
        if let Some(item) = repo.intake.items.get(slug) {
            for patch in &item.patches {
                mgr.record_patch(patch.clone());
            }
        }
        mgr.integrate_proposal(slug, &base_track, &who)
            .map_err(TenantError::Conflict)?;
        repo.track_state = mgr.into_persisted_state();
        repo.track_state.excised_patch_ids = excised;
        repo.intake.feedback(slug, "integrated");
        let invalidated = repo.invalidate_changed_submissions();
        Ok((true, invalidated))
    }
}
