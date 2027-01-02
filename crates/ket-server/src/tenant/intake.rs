//! Repository-scoped quarantine. A review handle is never a grant to push.
use super::{
    allows_pattern, event_types, json, map_storage_error, policy_is_unrestricted_for_reads,
    unix_now, ApproveProposalRequest, BTreeMap, BTreeSet, CapabilityPolicy, CausalPatch,
    Deserialize, KetEvent, RepoRecord, Serialize, TenantCaller, TenantError, TenantManager,
    TrackManager, Value, VecDeque,
};
use base64::Engine;
use ket_crypto::verification::digest;
use ket_workspace::{workspace::ReviewedOffer, ProposalReviewContext};

const DAY: u64 = 86400;
const MAX_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(crate) struct Intake {
    grants: BTreeMap<String, BTreeSet<String>>,
    pub(crate) items: BTreeMap<String, Item>,
    attempts: VecDeque<(u64, String)>,
    pub(super) integrated_keys: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Item {
    tenant: String,
    owner: String,
    request_hash: String,
    target: String,
    revision: u64,
    id: String,
    data: String,
    expires: u64,
    state: String,
    target_hash: String,
    admitted_by: String,
    pub(super) patches: Vec<CausalPatch>,
    pub(super) keys: BTreeMap<String, String>,
    events: VecDeque<KetEvent>,
}

fn denied() -> TenantError {
    TenantError::Forbidden("Proposal intake unavailable".into())
}
fn stale() -> TenantError {
    TenantError::Conflict("Closed, replaced or stale submission".into())
}
fn quota() -> TenantError {
    TenantError::QuotaExceeded("Proposal intake limit reached".into())
}
fn invalid() -> TenantError {
    TenantError::BadRequest("Invalid or incomplete public Proposal".into())
}

pub(super) fn reviewer(c: &TenantCaller, p: &CapabilityPolicy, target: &str) -> bool {
    c.can_write
        && policy_is_unrestricted_for_reads(p)
        && p.can_approve_proposals
        && allows_pattern(&p.can_approve_tracks, target)
        && c.cert.as_ref().is_none_or(|cert| {
            cert.scope
                .as_ref()
                .is_some_and(|s| allows_pattern(&s.allowed_tracks, target))
        })
}

#[derive(Debug, Clone)]
pub(crate) struct IntakeEventsBatch {
    pub(crate) status: String,
    pub(crate) cursor: Option<u64>,
    pub(crate) events: Vec<KetEvent>,
}

impl Item {
    fn effective_state(&self, repo: &RepoRecord) -> &str {
        if self.state == "admitted" && !self.current(repo) {
            "target_changed"
        } else {
            &self.state
        }
    }

    fn is_reset(&self, after: u64) -> bool {
        self.events
            .front()
            .is_some_and(|e| after.saturating_add(1) < e.seq)
            || self.events.back().is_some_and(|e| after > e.seq)
    }

    fn event(&mut self, slug: &str, status: &str) {
        let seq = self.events.back().map_or(1, |e| e.seq + 1);
        let kind = match status {
            "approved" => event_types::PROPOSAL_APPROVED,
            "integrated" => event_types::PROPOSAL_INTEGRATED,
            "submitted" if seq == 1 => event_types::PROPOSAL_CREATED,
            _ => event_types::PROPOSAL_UPDATED,
        };
        self.events.push_back(KetEvent::new(
            seq,
            kind,
            &self.tenant,
            json!({"slug":slug,"revision":self.revision,"target":self.target,"status":status}),
        ));
        if self.events.len() > 64 {
            self.events.pop_front();
        }
    }

    fn events_batch(&self, after: u64, repo: &RepoRecord) -> IntakeEventsBatch {
        IntakeEventsBatch {
            status: self.effective_state(repo).to_owned(),
            cursor: self.events.back().map(|e| e.seq),
            events: self
                .events
                .iter()
                .filter(|e| e.seq > after)
                .cloned()
                .collect(),
        }
    }

    fn status(&self, slug: &str, after: u64, repo: &RepoRecord) -> Value {
        json!({"ok":true,"slug":slug,"target":self.target,"revision":self.revision,"status":self.effective_state(repo),
            "cursor":self.events.back().map(|e|e.seq),"reset":self.is_reset(after),
            "events":self.events.iter().filter(|e|e.seq>after).collect::<Vec<_>>()})
    }

    pub(super) fn current(&self, repo: &RepoRecord) -> bool {
        self.state == "admitted"
            && self.expires > unix_now()
            && repo
                .track_state
                .tracks
                .get(&self.target)
                .is_some_and(|t| digest(t).is_ok_and(|h| h == self.target_hash))
            && self
                .patches
                .iter()
                .all(|p| !repo.track_state.patch_catalog.contains_key(&p.id))
    }

    pub(super) fn admission_authorized(
        &self,
        manager: &TenantManager,
        repo: &RepoRecord,
        base: &ket_core::SemanticGraph,
    ) -> Result<bool, TenantError> {
        let org = manager.metadata.get_org(&repo.org)?.ok_or_else(denied)?;
        let (tracks, modules) = org
            .policy
            .effective_scope_bounds(&repo.repo, &repo.repo_override)
            .map_err(|_| denied())?;
        let (policy, _) = org
            .policy
            .merge_repo_override(&repo.repo, &repo.repo_override)
            .map_err(|_| denied())?;
        let actor = &self.admitted_by;
        let effective =
            super::effective_sync_actor_policy(&policy, repo.enrolled_policies.get(actor), None);
        Ok(repo.enrolled_keys.contains_key(actor)
            && effective.can_land_lens
            && effective.can_approve_proposals
            && policy_is_unrestricted_for_reads(&effective)
            && allows_pattern(&effective.can_approve_tracks, &self.target)
            && allows_pattern(&tracks, &self.target)
            && !manager
                .ca
                .checked_crl()?
                .entries
                .iter()
                .any(|e| e.actor_id.as_ref() == Some(actor))
            && self.patches.iter().all(|patch| {
                let touched = super::touched_targets_in_graph(base, patch);
                super::modules_covered(base, &modules, patch)
                    && super::authorize_patch_with_context(&effective, patch, &[], &touched)
                        == super::AuthDecision::Allowed
            }))
    }

    pub(super) fn authorize_review(
        &self,
        c: &TenantCaller,
        r: &ApproveProposalRequest,
        repo: &RepoRecord,
        p: &CapabilityPolicy,
    ) -> Result<(), TenantError> {
        if !self.current(repo)
            || !reviewer(c, p, &self.target)
            || c.actor_id == self.owner
            || r.approver_id != c.actor_id
            || r.approver_cert.is_some()
            || c.cert.is_some()
            || r.target_track.as_ref().is_some_and(|t| t != &self.target)
            || repo
                .enrolled_keys
                .get(&c.actor_id)
                .is_none_or(|key| self.keys.values().any(|k| k == key))
        {
            return Err(denied());
        }
        Ok(())
    }
}

impl Intake {
    pub(super) fn feedback(&mut self, slug: &str, status: &str) {
        if let Some(item) = self.items.get_mut(slug) {
            item.event(slug, status);
            if status == "integrated" {
                item.state = status.into();
                for p in &item.patches {
                    self.integrated_keys
                        .insert(p.author.clone(), item.keys[&p.author].clone());
                }
                item.patches.clear();
                item.data.clear();
                item.keys.clear();
            }
        }
    }
    fn granted(&self, c: &TenantCaller, target: &str) -> bool {
        self.grants
            .get(&c.actor_id)
            .is_some_and(|tracks| tracks.contains(target))
            && c.cert.as_ref().is_none_or(|cert| {
                cert.scope
                    .as_ref()
                    .is_some_and(|s| allows_pattern(&s.allowed_tracks, target))
            })
    }
}

fn discard(repo: &mut RepoRecord, slug: &str) {
    repo.track_state.proposals.remove(slug);
    repo.verifier.forget_submission(slug);
}

impl RepoRecord {
    pub(super) fn invalidate_changed_submissions(&mut self) -> Vec<String> {
        let stale = self
            .intake
            .items
            .iter()
            .filter(|(_, item)| item.state == "admitted" && !item.current(self))
            .map(|(slug, _)| slug.clone())
            .collect::<Vec<_>>();
        for slug in &stale {
            discard(self, slug);
            let item = self.intake.items.get_mut(slug).unwrap();
            item.state = "target_changed".into();
            item.event(slug, "target_changed");
            item.patches.clear();
            item.keys.clear();
        }
        stale
    }

    pub(crate) fn expire_submissions(&mut self, now: u64) -> Vec<String> {
        let repo = self;
        let expired = repo
            .intake
            .items
            .iter()
            .filter(|(_, i)| i.expires <= now)
            .map(|(s, _)| s.clone())
            .collect::<Vec<_>>();
        for slug in &expired {
            discard(repo, slug);
            repo.intake.items.remove(slug);
        }
        expired
    }
}

impl TenantManager {
    fn review_external(
        &self,
        repo: &RepoRecord,
        data: &str,
        target: &str,
        p: &CapabilityPolicy,
    ) -> Result<ReviewedOffer, TenantError> {
        let ns = format!("{}/{}", repo.org, repo.repo);
        let genesis_graph = self.load_repo_genesis_graph(&ns, repo)?;
        let latest_graph = self.load_repo_latest_graph(&ns, repo)?;
        let ctx = ProposalReviewContext::from_persisted_state(
            genesis_graph,
            latest_graph,
            repo.track_state.clone(),
            repo.track_state.excised_patch_ids.clone(),
        );
        let offer = ctx
            .review_offer(data.as_bytes(), target, &[], p)
            .map_err(|_| invalid())?;
        if offer.patches.iter().any(|patch| {
            patch
                .principal
                .as_ref()
                .is_some_and(|p| p.actor_id != patch.author)
                || !patch.removed_witnesses.is_empty()
                || repo.track_state.patch_catalog.contains_key(&patch.id)
                || repo.track_state.excised_patch_ids.contains(&patch.id)
                || repo.restrictions.held.contains_key(&patch.id)
        }) || offer.keys.iter().any(|(actor, key)| {
            repo.enrolled_keys
                .get(actor)
                .into_iter()
                .chain(
                    repo.inventory
                        .as_ref()
                        .and_then(|i| i.public_keys.get(actor)),
                )
                .chain(repo.intake.integrated_keys.get(actor))
                .any(|k| k != key)
        }) {
            return Err(invalid());
        }
        Ok(offer)
    }

    fn stage_external(
        &self,
        repo: &mut RepoRecord,
        c: &TenantCaller,
        data: &str,
        target: &str,
        request_hash: String,
        p: &CapabilityPolicy,
    ) -> Result<(Value, bool), TenantError> {
        let now = unix_now();
        let offer = self.review_external(repo, data, target, p)?;
        if offer.view["source"] != c.actor_id && !repo.enrolled_keys.contains_key(&c.actor_id) {
            return Err(denied());
        }
        let slug = offer.view["slug"].as_str().ok_or_else(invalid)?;
        let revision = offer.view["sourceRevision"].as_u64().ok_or_else(invalid)?;
        let id = offer.view["bundle"].as_str().ok_or_else(invalid)?;
        let mut events = VecDeque::new();
        if let Some(old) = repo.intake.items.get(slug) {
            if old.owner != c.actor_id || old.target != target {
                return Err(denied());
            }
            if old.id == id {
                return Ok((old.status(slug, 0, repo), false));
            }
            if revision <= old.revision || matches!(old.state.as_str(), "rejected" | "integrated") {
                return Err(stale());
            }
            events.clone_from(&old.events);
            discard(repo, slug);
        } else if repo.track_state.proposals.contains_key(slug) {
            return Err(stale());
        }
        let mut item = Item {
            tenant: repo.namespace(),
            request_hash,
            owner: c.actor_id.clone(),
            target: target.into(),
            revision,
            id: id.into(),
            data: data.into(),
            expires: now + 7 * DAY,
            state: "submitted".into(),
            target_hash: String::new(),
            admitted_by: String::new(),
            patches: vec![],
            keys: BTreeMap::new(),
            events,
        };
        item.event(slug, "submitted");

        let result = item.status(slug, 0, repo);
        repo.intake.items.insert(slug.into(), item);
        Ok((result, true))
    }

    fn admit_external(
        &self,
        repo: &mut RepoRecord,
        slug: &str,
        c: &TenantCaller,
        hash: String,
        offer: ReviewedOffer,
    ) -> Result<(), TenantError> {
        let item = &repo.intake.items[slug];
        let target = &item.target;
        let mut mgr = TrackManager::new(self.load_repo_genesis_graph(&repo.namespace(), repo)?);
        mgr.restore_persisted_state(repo.track_state.clone());
        if target == &mgr.default_landing(None) {
            return Err(denied());
        }
        let mut authors = BTreeSet::from([
            item.owner.clone(),
            offer.view["source"]
                .as_str()
                .ok_or_else(invalid)?
                .to_owned(),
        ]);
        let mut ids = vec![];
        let mut witnesses = repo
            .track_state
            .patch_catalog
            .values()
            .flat_map(|p| p.witnesses.iter().map(|w| w.id.clone()))
            .collect::<BTreeSet<_>>();
        for patch in &offer.patches {
            if patch
                .witnesses
                .iter()
                .any(|w| !witnesses.insert(w.id.clone()))
            {
                return Err(invalid());
            }
            authors.insert(patch.author.clone());
            if let Some(principal) = &patch.principal {
                authors.insert(principal.actor_id.clone());
            }
            ids.push(patch.id.clone());
            mgr.record_patch(patch.clone());
        }
        if authors.contains(&c.actor_id)
            || repo
                .enrolled_keys
                .get(&c.actor_id)
                .is_some_and(|key| offer.keys.values().any(|k| k == key))
        {
            return Err(denied());
        }
        if !item.current(repo) {
            mgr.proposals.remove(slug);
            let mut prop = mgr
                .submit_proposal(slug, authors.into_iter().collect(), target, ids, None)
                .map_err(|_| stale())?;
            prop.revision = Some(item.revision);
            prop.admission_digest = Some(
                digest(&(&item.request_hash, &item.owner, &hash, repo.version))
                    .map_err(TenantError::Internal)?,
            );
            repo.track_state.proposals.insert(slug.into(), prop);
            let item = repo.intake.items.get_mut(slug).unwrap();
            item.admitted_by.clone_from(&c.actor_id);
            item.target_hash = hash;
            item.state = "admitted".into();
            item.keys = offer.keys;
            item.patches = offer.patches;
            for (patch, origin) in item
                .patches
                .iter_mut()
                .zip(offer.view["authors"].as_array().ok_or_else(invalid)?)
            {
                patch.metadata = BTreeMap::from([
                    ("ket.bundle".into(), item.id.clone()),
                    ("ket.submitter".into(), item.owner.clone()),
                    (
                        "ket.authorKey".into(),
                        origin["key"].as_str().ok_or_else(invalid)?.to_owned(),
                    ),
                    ("ket.sourceRevision".into(), item.revision.to_string()),
                ]);
            }
            item.event(slug, "admitted");
        }
        let job = self.proposal_job(repo, slug)?;
        if c.cert.is_some()
            || !repo.intake.items[slug].admission_authorized(self, repo, &job.base)?
        {
            return Err(denied());
        }
        let queued = self.queue_job(repo, job, Some(slug.into()))?;
        repo.intake
            .feedback(slug, queued["status"].as_str().unwrap_or("pending"));
        Ok(())
    }

    /// Verify that `caller` under live `policy` is still authorized to read intake events
    /// for `slug` without acquiring the repository write lock.
    pub(crate) fn authorize_intake_read(
        &self,
        caller: &TenantCaller,
        policy: &CapabilityPolicy,
        slug: &str,
    ) -> Result<(), TenantError> {
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(denied)?;
        let item = repo.intake.items.get(slug).ok_or_else(denied)?;
        if item.expires <= unix_now() {
            return Err(denied());
        }
        let review = reviewer(caller, policy, &item.target) && item.owner != caller.actor_id;
        if !review && (item.owner != caller.actor_id || !repo.intake.granted(caller, &item.target))
        {
            return Err(denied());
        }
        Ok(())
    }

    /// Read committed intake events after `after` for a live SSE subscriber without acquiring
    /// the repository write lock, rechecking live authorization and expiry.
    pub(crate) fn intake_events_snapshot(
        &self,
        caller: &TenantCaller,
        slug: &str,
        after: u64,
    ) -> Result<IntakeEventsBatch, TenantError> {
        let policy = self.effective_read_policy(caller)?;
        self.intake_events_snapshot_with_policy(caller, &policy, slug, after)
    }

    pub(crate) fn intake_events_snapshot_with_policy(
        &self,
        caller: &TenantCaller,
        policy: &CapabilityPolicy,
        slug: &str,
        after: u64,
    ) -> Result<IntakeEventsBatch, TenantError> {
        self.intake_stream_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(denied)?;
        let item = repo.intake.items.get(slug).ok_or_else(denied)?;
        if item.expires <= unix_now() {
            return Err(denied());
        }
        let review = reviewer(caller, policy, &item.target) && item.owner != caller.actor_id;
        if !review && (item.owner != caller.actor_id || !repo.intake.granted(caller, &item.target))
        {
            return Err(denied());
        }
        Ok(item.events_batch(after, &repo))
    }

    /// The HTTP and MCP transports share authentication, limits, and compare-and-swap.
    pub fn intake_rpc(
        &self,
        c: &TenantCaller,
        action: &str,
        a: &Value,
    ) -> Result<Value, TenantError> {
        let ns = format!("{}/{}", c.org, c.repo);
        let lock = self.write_lock(&ns)?;
        let _guard = lock.enter();
        let load = || self.metadata.get_repo(&c.org, &c.repo)?.ok_or_else(denied);
        let mut repo = load()?;
        let p = self.effective_read_policy(c)?;
        let now = unix_now();
        let expired = repo.expire_submissions(now);
        if !expired.is_empty() {
            self.metadata
                .compare_and_swap_repo_with_events_and_intake_wakes(
                    repo.version,
                    repo,
                    Vec::new(),
                    self.outbox_retention(),
                    expired.clone(),
                )
                .map_err(map_storage_error)?;
            self.notify_intake_slugs(&ns, &expired);
            repo = load()?;
        }
        let slug = a["slug"].as_str().unwrap_or_default();
        let mut staged_events = Vec::new();
        let mut wake_slug: Option<String> = None;
        let response = match action {
            "configure" if c.can_write && c.can_manage_policy && p.can_manage_policy => {
                let grants: BTreeMap<String, BTreeSet<String>> =
                    serde_json::from_value(a["grants"].clone()).map_err(|_| invalid())?;
                if grants.len() > 256
                    || grants.iter().any(|(actor, targets)| {
                        actor.is_empty()
                            || actor.chars().any(char::is_control)
                            || actor.len() > 128
                            || targets
                                .iter()
                                .any(|t| !repo.track_state.tracks.contains_key(t))
                    })
                {
                    return Err(invalid());
                }
                let grant_count = grants.len();
                repo.intake.grants = grants;
                staged_events.push(crate::outbox::PendingRepoEvent::public(
                    ns.clone(),
                    ket_core::event_types::SECURITY_ACCESS_CHANGED,
                    Some(c.actor_id.clone()),
                    None,
                    json!({
                        "action": "intake_grants_updated",
                        "grantCount": grant_count,
                    }),
                ));
                json!({"ok":true})
            }
            "submit" => {
                let target = a["target"].as_str().ok_or_else(invalid)?;
                if a["repository"] != ns
                    || !repo.intake.granted(c, target)
                    || repo.inventory.is_none()
                {
                    return Err(denied());
                }
                let data = a["bundle"].as_str().ok_or_else(invalid)?;
                if data.len() > 8 * 1024 * 1024 {
                    return Err(quota());
                }
                let request_hash = digest(&(&ns, target, data)).map_err(TenantError::Internal)?;
                if let Some((slug, item)) =
                    repo.intake.items.iter().find(|(_, item)| {
                        item.owner == c.actor_id && item.request_hash == request_hash
                    })
                {
                    return Ok(item.status(slug, 0, &repo));
                }
                let attempts = &mut repo.intake.attempts;
                attempts.retain(|(when, _)| *when + 60 > now);
                if attempts.len() >= 60
                    || attempts
                        .iter()
                        .filter(|(_, actor)| actor == &c.actor_id)
                        .count()
                        >= 10
                {
                    return Err(quota());
                }
                attempts.push_back((now, c.actor_id.clone()));
                self.metadata
                    .compare_and_swap_repo(repo.version, repo)
                    .map_err(map_storage_error)?;
                repo = load()?;
                if !repo.intake.granted(c, target) {
                    return Err(denied());
                }
                let (result, changed) =
                    self.stage_external(&mut repo, c, data, target, request_hash, &p)?;
                if changed {
                    wake_slug = result["slug"].as_str().map(str::to_owned);
                }
                result
            }
            "list" if c.can_write && policy_is_unrestricted_for_reads(&p) => {
                let items=repo.intake.items.iter().filter(|(_,i)|reviewer(c,&p,&i.target))
                    .map(|(s,i)|json!({"slug":s,"revision":i.revision,"submitter":i.owner,"target":i.target,"status":i.state})).collect::<Vec<_>>();
                return Ok(json!(items));
            }
            "status" | "events" | "inspect" | "reject" | "admit" | "request_changes" => {
                let item = repo.intake.items.get(slug).ok_or_else(denied)?;
                let review = reviewer(c, &p, &item.target) && item.owner != c.actor_id;
                if matches!(action, "status" | "events") {
                    if !review
                        && (item.owner != c.actor_id || !repo.intake.granted(c, &item.target))
                    {
                        return Err(denied());
                    }
                    return Ok(item.status(slug, a["after"].as_u64().unwrap_or(0), &repo));
                }
                if !review {
                    return Err(denied());
                }
                if matches!(item.state.as_str(), "rejected" | "integrated") {
                    return Err(stale());
                }
                if action != "inspect" && a["revision"] != item.revision {
                    return Err(stale());
                }
                if matches!(action, "reject" | "request_changes") {
                    discard(&mut repo, slug);
                    let item = repo.intake.items.get_mut(slug).unwrap();
                    let next = if action == "reject" {
                        "rejected"
                    } else {
                        "changes_requested"
                    };
                    item.state = next.into();
                    if action == "reject" {
                        item.data.clear();
                    }
                    item.patches.clear();
                    item.keys.clear();
                    item.event(slug, next);
                } else {
                    let offer = self.review_external(&repo, &item.data, &item.target, &p)?;
                    let target = &item.target;
                    let track = repo.track_state.tracks.get(target).ok_or_else(stale)?;
                    let hash = digest(track).map_err(TenantError::Internal)?;
                    if action == "inspect" {
                        let mut result =
                            json!({"submitter":item.owner,"review":offer.view,"targetHash":hash});
                        if let Some(prop) = repo
                            .track_state
                            .proposals
                            .get(slug)
                            .filter(|_| item.current(&repo))
                        {
                            let nonce = ket_workspace::workspace::generate_action_nonce()
                                .map_err(TenantError::Internal)?;
                            let bytes = super::canonical_proposal_approval_payload(
                                &super::hosted_workspace_id(&c.org, &c.repo),
                                slug,
                                target,
                                &prop.base_frontier,
                                &prop.patch_ids_digest(),
                                &c.actor_id,
                                None,
                                &nonce,
                                now,
                            )
                            .map_err(TenantError::Internal)?;
                            result["approval"] = json!({"nonce":nonce,"timestamp":now,"targetTrack":target,"approverId":c.actor_id});
                            result["canonicalPayloadB64"] =
                                json!(base64::engine::general_purpose::STANDARD.encode(bytes));
                        }
                        return Ok(result);
                    }
                    if a["targetHash"] != hash
                        || a["bundle"] != item.id
                        || offer.view["conflicts"] != 0
                        || item.state == "changes_requested"
                        || !p.can_land_lens
                    {
                        return Err(stale());
                    }
                    self.admit_external(&mut repo, slug, c, hash, offer)?;
                }
                wake_slug = Some(slug.to_owned());
                repo.intake.items[slug].status(slug, 0, &repo)
            }
            _ => return Err(denied()),
        };
        if repo.intake.items.len() > 64
            || serde_json::to_vec(&repo.intake)
                .map_err(|_| invalid())?
                .len()
                > MAX_BYTES
        {
            return Err(quota());
        }
        let intake_wake_slugs: Vec<String> = wake_slug.into_iter().collect();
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
}
