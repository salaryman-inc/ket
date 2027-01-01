use super::History;
use crate::workspace::{
    allows_pattern, json, BTreeMap, CausalPatch, Deserialize, Digest, KetWorkspaceServer, Proposal,
    ProposalApprovalRecord, Serialize, Sha512, TrackState, Value,
};

const MAX_PROTECTION_MS: u64 = 300_000;
const BLOCKED: &str = "Conflicts with approved work on this Track. Refresh and retry.";

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(super) struct Decision {
    pub(super) submitted_ms: u64,
    proposer_cert: Option<String>,
    bases: BTreeMap<String, TrackState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    integration_contexts: BTreeMap<String, String>,
    inputs: String,
    custom: Option<String>,
    running: bool,
    worker_pid: u32,
    started_ms: u64,
    order: Option<u64>,
    approval_sequence: Option<u64>,
    protected_ms: Option<u64>,
    stalled: bool,
    pub(super) reason: Option<String>,
    reviewed_ms: Option<u64>,
    checked_ms: Option<u64>,
    integrated_ms: Option<u64>,
    last_gate_ms: Option<u64>,
}

impl Decision {
    pub(super) fn invalidate_review(&mut self) {
        self.bases.clear();
        self.integration_contexts.clear();
        self.reviewed_ms = None;
        self.approval_sequence = None;
    }

    pub(super) fn has_stale_context(&self, current_digest: Option<&str>) -> bool {
        let Some(current) = current_digest else {
            return false;
        };
        self.integration_contexts
            .values()
            .any(|stored| stored != current)
    }

    pub(super) fn context_matches(&self, nonce: &str, current_digest: Option<&str>) -> bool {
        match (self.integration_contexts.get(nonce), current_digest) {
            (Some(stored), Some(current)) => stored == current,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }
    pub(super) const fn legacy(&self) -> bool {
        self.submitted_ms == 0
    }

    pub(super) fn timings(&self) -> Value {
        json!({"submittedAtMs": self.submitted_ms, "reviewedAtMs": self.reviewed_ms,
            "verifiedAtMs":self.checked_ms,"protectedAtMs":self.protected_ms,
            "lastGatePassedAtMs":self.last_gate_ms,"integratedAtMs":self.integrated_ms,
            "integrationDelayMs":self.integrated_ms.zip(self.last_gate_ms).map(|(end,start)|end.saturating_sub(start))})
    }

    fn active(&self) -> bool {
        self.order.is_some()
            && self
                .protected_ms
                .is_some_and(|start| now_ms().saturating_sub(start) < MAX_PROTECTION_MS)
    }

    fn expire(&mut self) {
        if self.order.is_some() && !self.active() {
            self.release();
            self.stalled = true;
        }
    }

    pub(super) const fn release(&mut self) {
        self.order = None;
        self.protected_ms = None;
    }

    pub(super) fn approval(
        &mut self,
        record: &ProposalApprovalRecord,
        track: &TrackState,
        sequence: u64,
        integration_context_digest: Option<String>,
    ) {
        if record.target_track == track.name && record.base_frontier == track.frontier_label() {
            self.bases.insert(record.nonce.clone(), track.clone());
            if let Some(digest) = integration_context_digest
                .or_else(|| record.integration_context_digest_sha512.clone())
            {
                self.integration_contexts
                    .insert(record.nonce.clone(), digest);
            }
            self.approval_sequence.get_or_insert(sequence);
            self.reviewed_ms.get_or_insert_with(now_ms);
        }
    }
}

impl KetWorkspaceServer {
    pub(in crate::workspace) fn request_integration(
        &mut self,
        p: &Proposal,
        eff: &super::access::EffectivePolicy,
    ) {
        let cert = eff.cert.as_ref().map(|c| {
            self.access
                .issued_certs
                .entry(c.cert_id.clone())
                .or_insert_with(|| c.clone());
            c.cert_id.clone()
        });
        self.proposal_journal.get_mut(&p.slug).unwrap().decision = Decision {
            submitted_ms: now_ms(),
            proposer_cert: cert,
            custom: self
                .custom_verifier
                .as_ref()
                .map(|_| self.custom_verifier_fingerprint.clone()),
            ..Decision::default()
        };
    }

    pub(in crate::workspace) fn reviewed_base(
        &self,
        p: &Proposal,
        rec: &ProposalApprovalRecord,
    ) -> Option<&TrackState> {
        self.proposal_journal
            .get(&p.slug)?
            .decision
            .bases
            .get(&rec.nonce)
            .filter(|base| self.tracks.review_applies(p, base, rec))
    }

    pub(in crate::workspace) fn eligible_review(&self, p: &Proposal) -> Option<ProposalApprovalRecord> {
        let (_, mut records) = self.revision_evidence(&p.slug)?;
        let current_ctx = self.integration_context_digest(p, &p.base_track).ok();
        let decision = &self.proposal_journal.get(&p.slug)?.decision;
        records
            .find(|r| {
                self.reviewed_base(p, r).is_some()
                    && decision.context_matches(&r.nonce, current_ctx.as_deref())
                    && r.integration_context_digest_sha512
                        .as_deref()
                        .is_none_or(|stored| current_ctx.as_deref() == Some(stored))
                    && self.verify_stored_proposal_approval(p, &p.base_track, r)
            })
            .cloned()
    }

    pub(super) fn admitted(&self, p: &Proposal) -> bool {
        p.patch_ids.iter().all(|id| self.has_active_committed_patch(id))
    }

    fn proposal_gate(&self, p: &Proposal, h: &History) -> Result<(), &'static str> {
        let r = h.current();
        let track = self.tracks.tracks.get(&p.base_track).ok_or("destination")?;
        if h.decision.submitted_ms == 0 || !self.admitted(p) {
            return Err("admission");
        }
        if self.guard_goals(&r.patch_ids, &p.base_track, None).is_err() {
            return Err("goal");
        }
        let constraints = self.evaluate_proposal_constraints(p, &p.base_track);
        if !constraints.violations.is_empty() {
            return Err("constraints");
        }
        if self.check_integration_revision(p, &p.base_track).is_err()
            || !p.clean
            || p.base_frontier != track.frontier_label()
            || self.tracks.check_proposal_integrate_from(p, track).is_err()
        {
            return Err("compatibility");
        }

        let cert = match &h.decision.proposer_cert {
            Some(id) => json!(self.access.issued_certs.get(id).ok_or("authority")?),
            None => Value::Null,
        };
        let (_, eff) = self
            .resolve_actor_authority(&h.proposer, &cert)
            .map_err(|_| "authority")?;
        if !self.may_read_submission(r, &eff)
            || (!r.patch_ids.is_empty()
                && self.derive_verified_patch_authors(&r.patch_ids).as_ref() != Ok(&r.authors))
            || p.patch_ids.iter().any(|id| {
                let patch = &self.tracks.patch_catalog[id];
                self.effective_actor_policy(&patch.author)
                    .is_none_or(|policy| {
                        self.authorize_local(&policy, patch)
                            != crate::workspace::AuthDecision::Allowed
                    })
            })
        {
            return Err("authority");
        }
        if !track.require_approval
            && self.eligible_review(p).is_none()
            && !allows_pattern(&eff.policy.can_approve_tracks, &p.base_track)
        {
            return Err("integration_authority");
        }
        if !track.min_verification_tier.is_none() || !track.allowed_builder_ids.is_empty() {
            let mut ids = track.patch_ids.clone();
            for id in &p.patch_ids {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
            self.attestation_gate(&p.base_track, &ids, Some(&p.slug), None)
                .map_err(|_| "attestation")?;
        }
        Ok(())
    }

    pub(in crate::workspace) fn check_manual_gates(&self, p: &Proposal) -> Result<(), String> {
        let h = self
            .proposal_journal
            .get(&p.slug)
            .ok_or("Missing submission")?;
        if h.decision.custom.as_ref()
            != self
                .custom_verifier
                .as_ref()
                .map(|_| &self.custom_verifier_fingerprint)
        {
            return Err("Required verifier unavailable".into());
        }
        match self.proposal_gate(p, h) {
            Ok(()) | Err("integration_authority") => Ok(()),
            Err(reason) => Err(format!("Proposal blocked by {reason}")),
        }
    }

    fn decision_inputs(&self, p: &Proposal) -> Result<String, String> {
        let track = &self.tracks.tracks[&p.base_track];
        let witnesses: Vec<_> = self.repo.registered_witnesses.iter().collect();
        let secrets: Vec<_> = self
            .repo
            .graph
            .nodes
            .values()
            .filter(|node| node.kind.is_secret())
            .collect();
        let bytes = serde_json::to_vec(&(
            track,
            secrets,
            &self.tests,
            &self.policies,
            &self.deps.config,
            &self.external_plugins,
            witnesses,
            self.unsafe_unsandboxed_witnesses,
            self.patch_digests(&track.patch_ids),
            self.patch_digests(&p.patch_ids),
            self.custom_verifier
                .as_ref()
                .map(|_| &self.custom_verifier_fingerprint),
        ))
        .map_err(|e| e.to_string())?;
        Ok(hex::encode(Sha512::digest(bytes)))
    }

    pub(super) fn begin_check(&mut self, p: &Proposal) -> Result<(), String> {
        let inputs = self.decision_inputs(p)?;
        let h = self.proposal_journal.get_mut(&p.slug).unwrap();
        if h.decision.custom.is_some() && self.custom_verifier.is_none() {
            return Err("Required verifier unavailable".into());
        }
        h.attempt += 1;
        h.verification = "pending".into();
        h.decision.inputs = inputs;
        h.decision.running = true;
        h.decision.worker_pid = std::process::id();
        h.decision.started_ms = now_ms();
        h.decision.checked_ms = None;
        h.decision.custom = self
            .custom_verifier
            .as_ref()
            .map(|_| self.custom_verifier_fingerprint.clone());
        Ok(())
    }

    pub(super) fn checked(&mut self, p: &Proposal, passed: bool) -> Result<(), String> {
        let inputs = self.decision_inputs(p)?;
        let d = &mut self.proposal_journal.get_mut(&p.slug).unwrap().decision;
        if d.running && inputs != d.inputs {
            return Err("Stale verification inputs".into());
        }
        d.inputs = inputs;
        d.running = false;
        d.checked_ms = passed.then(now_ms);
        if passed {
            d.stalled = false;
        }
        Ok(())
    }

    fn combined_compatible(&self, track: &str, incoming: &[String], protected: &[String]) -> bool {
        if protected.is_empty() {
            return true;
        }
        let base = &self.tracks.tracks[track].patch_ids;
        let mut ids = base.clone();
        for id in incoming.iter().chain(protected) {
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        }
        if !self.tracks.compatible_extension(incoming, protected) {
            return false;
        }
        let Some(changes) = ids[base.len()..]
            .iter()
            .map(|id| self.tracks.patch_catalog.get(id).cloned())
            .collect::<Option<Vec<_>>>()
        else {
            return false;
        };
        let Ok(graph) = self.tracks.materialize_graph(base) else {
            return false;
        };
        let result = ket_core::apply_patch_set(&graph, &changes);
        result.superpositions.is_empty()
            && result.causal_conflicts.is_empty()
            && result
                .graph
                .collect_stale_assumption_conflicts(&ids)
                .is_empty()
            && result.structural_conflicts.is_empty()
            && self
                .verify_track_transition_for_track(base, &ids, Some(track))
                .is_ok_and(|(v, unavailable)| v.ok && !unavailable)
    }

    pub(crate) fn protect_transition(
        &self,
        track: &str,
        incoming: &[String],
        exclude: Option<&str>,
    ) -> Result<(), String> {
        let mut protected = Vec::new();
        for (slug, p) in &self.tracks.proposals {
            if p.base_track != track || Some(slug.as_str()) == exclude {
                continue;
            }
            let Some(h) = self.proposal_journal.get(slug) else {
                continue;
            };
            if h.decision.active()
                && self.proposal_gate(p, h).is_ok()
                && self.eligible_review(p).is_some()
            {
                if h.decision.custom.as_ref()
                    != self
                        .custom_verifier
                        .as_ref()
                        .map(|_| &self.custom_verifier_fingerprint)
                {
                    return Err(BLOCKED.into());
                }
                protected.push((h.decision.order, &p.patch_ids));
            }
        }
        protected.sort_by_key(|(order, _)| *order);
        let ids: Vec<_> = protected
            .into_iter()
            .flat_map(|(_, ids)| ids.iter().cloned())
            .collect();
        if self.combined_compatible(track, incoming, &ids) {
            Ok(())
        } else {
            Err(BLOCKED.into())
        }
    }

    pub(in crate::workspace) fn protect_landings(
        &mut self,
        batch: &[(&str, &CausalPatch)],
    ) -> Result<(), String> {
        if !self.proposal_journal.values().any(|h| h.decision.active()) {
            return Ok(());
        }
        let mut by_track = BTreeMap::<_, Vec<_>>::new();
        let mut prior = Vec::new();
        for (track, patch) in batch {
            prior.push((
                patch.id.clone(),
                self.tracks
                    .patch_catalog
                    .insert(patch.id.clone(), (*patch).clone()),
            ));
            by_track.entry(*track).or_default().push(patch.id.clone());
        }
        let result = by_track
            .into_iter()
            .try_for_each(|(track, ids)| self.protect_transition(track, &ids, None));
        for (id, old) in prior.into_iter().rev() {
            if let Some(patch) = old {
                self.tracks.patch_catalog.insert(id, patch);
            } else {
                self.tracks.patch_catalog.remove(&id);
            }
        }
        result
    }
}

impl KetWorkspaceServer {
    pub(in crate::workspace) fn reconcile(
        &mut self,
        restart: bool,
    ) -> Result<Option<(Proposal, u64)>, String> {
        self.refresh_goals();
        loop {
            self.record_proposal_refreshes();
            let mut candidates: Vec<_> = self
                .tracks
                .proposals
                .values()
                .filter_map(|p| {
                    let h = self.proposal_journal.get(&p.slug)?;
                    (h.decision.submitted_ms != 0).then(|| {
                        (
                            h.decision.order.unwrap_or(u64::MAX),
                            h.decision.approval_sequence.unwrap_or(u64::MAX),
                            p.slug.clone(),
                        )
                    })
                })
                .collect();
            candidates.sort();
            let mut job = None;
            let mut integrated = false;
            for (_, _, slug) in candidates {
                let p = self.tracks.proposals[&slug].clone();
                let h = &self.proposal_journal[&slug];
                let gate = self.proposal_gate(&p, h).err();
                let review = self.eligible_review(&p);
                let Some(track) = self.tracks.tracks.get(&p.base_track) else {
                    return Err("Open Proposal has no destination Track".into());
                };
                let constraints = self.evaluate_proposal_constraints(&p, &p.base_track);
                let requires = track.require_approval || constraints.is_subset_of_change_set;
                let available = h.decision.custom.as_ref()
                    == self
                        .custom_verifier
                        .as_ref()
                        .map(|_| &self.custom_verifier_fingerprint);
                let inputs = self.decision_inputs(&p)?;
                let h = self.proposal_journal.get_mut(&slug).unwrap();
                let d = &mut h.decision;
                if review.is_none() {
                    d.release();
                    d.bases.clear();
                    d.reviewed_ms = None;
                    d.approval_sequence = None;
                }
                d.expire();
                if available && d.inputs != inputs && h.verification != "invalidated" {
                    h.verification = "pending".into();
                    d.running = false;
                    d.checked_ms = None;
                }
                if restart
                    && available
                    && d.running
                    && (now_ms().saturating_sub(d.started_ms) >= MAX_PROTECTION_MS
                        || !crate::remote::is_local_pid_alive(d.worker_pid))
                {
                    d.running = false;
                }
                d.reason = gate.map(str::to_owned);
                if gate.is_some_and(|g| g != "integration_authority" && g != "attestation") {
                    d.release();
                    continue;
                }
                if !available {
                    d.reason = Some("runner".into());
                    if review.is_none() {
                        d.release();
                    }
                }
                if available && h.verification == "pending" && !d.running && job.is_none() {
                    job = Some(p.clone());
                }
                if gate.is_some()
                    || (requires && review.is_none())
                    || h.verification == "checks_failed"
                {
                    d.release();
                    continue;
                }
                let passed = available
                    && h.verification == "passed"
                    && d.checked_ms.is_some()
                    && d.inputs == inputs;
                if d.stalled && !passed {
                    d.reason = Some("stalled".into());
                    continue;
                }
                if !d.active()
                    && (review.is_some() || passed)
                    && self
                        .protect_transition(&p.base_track, &p.patch_ids, Some(&slug))
                        .is_err()
                {
                    self.proposal_journal
                        .get_mut(&slug)
                        .unwrap()
                        .decision
                        .reason = Some("protected".into());
                    continue;
                }
                if !passed {
                    if review.is_some() && !self.proposal_journal[&slug].decision.active() {
                        let next = self
                            .proposal_journal
                            .values()
                            .filter_map(|v| v.decision.order)
                            .max()
                            .unwrap_or_default()
                            + 1;
                        let d = &mut self.proposal_journal.get_mut(&slug).unwrap().decision;
                        d.order = Some(next);
                        d.protected_ms = Some(now_ms());
                    }
                    continue;
                }
                let binding = review
                    .as_ref()
                    .and_then(|rec| self.reviewed_base(&p, rec).cloned().map(|base| (base, rec)));
                let by = review.as_ref().map_or_else(
                    || self.proposal_journal[&slug].proposer.clone(),
                    |r| r.approver_id.clone(),
                );
                let ready = now_ms();
                if self
                    .tracks
                    .integrate_reviewed_proposal(
                        &slug,
                        &p.base_track,
                        &by,
                        binding.as_ref().map(|(b, r)| (b, *r)),
                    )
                    .is_err()
                {
                    let d = &mut self.proposal_journal.get_mut(&slug).unwrap().decision;
                    d.release();
                    d.reason = Some("compatibility".into());
                    continue;
                }
                let d = &mut self.proposal_journal.get_mut(&slug).unwrap().decision;
                d.last_gate_ms = if requires {
                    d.checked_ms.max(d.reviewed_ms)
                } else {
                    d.checked_ms
                }
                .or(Some(ready));
                d.integrated_ms = Some(now_ms());
                self.record_integration(&p.base_track, &p.patch_ids);
                self.finish_proposal(&slug, "integrated", &by, "");
                integrated = true;
                break;
            }
            if !integrated {
                if let Some(p) = job {
                    self.begin_check(&p)?;
                    let attempt = self.proposal_journal[&p.slug].attempt;
                    return Ok(Some((p, attempt)));
                }
                return Ok(None);
            }
        }
    }

    pub(in crate::workspace) fn resume_decisions(
        &mut self,
        lock: ket_crypto::persistence::WorkspaceLock,
    ) -> Result<(), String> {
        if self.tracks.proposals.is_empty() {
            return Ok(());
        }
        let before = serde_json::to_vec(&self.proposal_journal).map_err(|e| e.to_string())?;
        let job = self.reconcile(true)?;
        if before != serde_json::to_vec(&self.proposal_journal).map_err(|e| e.to_string())? {
            self.disk_revision.set(None);
            self.persist_metadata()?;
        }
        drop(lock);
        self.run_decisions(job)
    }

    fn is_current_attempt(&self, p: &Proposal, attempt: u64) -> Result<bool, String> {
        Ok(self.proposal_journal.get(&p.slug).is_some_and(|h| {
            h.attempt == attempt
                && h.decision.running
                && h.outcome == "open"
                && !h.changes_requested
                && h.current().revision == p.revision.unwrap_or(1)
        }) && self.tracks.proposals.get(&p.slug).is_some_and(|live| {
            live.base_frontier == p.base_frontier && live.patch_ids == p.patch_ids
        }) && self.decision_inputs(p)? == self.proposal_journal[&p.slug].decision.inputs)
    }

    pub(in crate::workspace) fn run_decisions(
        &mut self,
        mut job: Option<(Proposal, u64)>,
    ) -> Result<(), String> {
        while let Some((p, attempt)) = job {
            if !self.is_current_attempt(&p, attempt)? {
                return Ok(());
            }
            let result = self.evaluate_proposal_with_scope(&p.slug);
            let _lock = self.lock_current()?;
            if self.is_current_attempt(&p, attempt)? {
                if let Ok((verification, unavailable, scope)) = result {
                    self.record_verification_with_scope(
                        &p,
                        &verification,
                        unavailable,
                        Some(&scope),
                    )?;
                } else {
                    let h = self.proposal_journal.get_mut(&p.slug).unwrap();
                    h.decision.running = false;
                    h.verification = "checks_failed".into();
                    self.conflict_feedback(&p);
                }
            }
            self.disk_revision.set(None);
            job = self.reconcile(false)?;
            self.persist_metadata()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{now_ms, Decision, MAX_PROTECTION_MS};

    #[test]
    fn expired_priority_cannot_be_renewed_by_an_unrelated_write() {
        let mut d = Decision {
            order: Some(1),
            protected_ms: Some(now_ms().saturating_sub(MAX_PROTECTION_MS)),
            ..Decision::default()
        };
        d.expire();
        assert!(d.stalled && !d.active());
        assert_eq!(d.order, None);
        let bytes = serde_json::to_vec(&d).unwrap();
        let mut restarted: Decision = serde_json::from_slice(&bytes).unwrap();
        restarted.expire();
        assert!(restarted.stalled && !restarted.active());
    }
}
