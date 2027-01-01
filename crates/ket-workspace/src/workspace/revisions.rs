mod decision;
use super::{
    access, allows_pattern, classify_node_read_access, diagnostics, json, unix_now_secs, BTreeMap,
    BTreeSet, Deserialize, GraphOp, KetWorkspaceServer, NodeReadAccess, Proposal,
    ProposalApprovalRecord, Serialize, Value, VerificationResult,
};
use ket_core::events::KetEvent;

pub type SubmissionWorker = Box<dyn FnOnce() -> Result<Vec<ket_core::ProposalEvent>, String> + Send>;
pub(crate) type ProposalJournal = BTreeMap<String, History>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct History {
    #[serde(default, skip_serializing_if = "decision::Decision::legacy")]
    decision: decision::Decision,
    pub(super) proposer: String,
    outcome: String,
    revisions: Vec<Submission>,
    events: Vec<KetEvent>,
    approvals: Vec<(u64, ProposalApprovalRecord)>,
    frontier: String,
    verification: String,
    attempt: u64,
    changes_requested: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Submission {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    origin: Option<Value>,
    pub(super) revision: u64,
    pub(super) patch_ids: Vec<String>,
    pub(super) patch_digests: BTreeMap<String, String>,
    pub(super) authors: BTreeSet<String>,
    pub(super) base_track: String,
    pub(super) base_frontier: String,
    pub(super) goal_id: Option<String>,
    pub(super) submitted_at: u64,
}

impl History {
    pub(super) fn check_source(&self, view: &Value) -> Result<(), String> {
        let origin = self
            .revisions
            .iter()
            .rev()
            .find_map(|r| r.origin.as_ref())
            .ok_or("Local Proposal slug collision")?;
        if origin["sourceKey"] != view["sourceKey"]
            || origin["sourceProposal"] != view["sourceProposal"]
            || origin["sourceRevision"].as_u64() > view["sourceRevision"].as_u64()
        {
            return Err("Stale or unrelated contributor revision".into());
        }
        Ok(())
    }

    pub(super) fn has_external_author(&self, ids: &[String], hash: &str) -> bool {
        self.revisions.iter().any(|r| {
            r.origin.as_ref().is_some_and(|o| {
                r.patch_ids.iter().any(|id| ids.contains(id))
                    && (o["sourceKey"] == hash
                        || o["authors"]
                            .as_array()
                            .is_some_and(|authors| authors.iter().any(|a| a["key"] == hash)))
            })
        })
    }

    pub(super) fn record_origin(&mut self, value: Value) {
        self.revisions.last_mut().unwrap().origin = Some(value);
    }
    pub(super) fn invalidate_goal(&mut self) {
        self.decision.release();
        self.decision.invalidate_review();
        self.changes_requested = true;
    }
    pub(super) fn current(&self) -> &Submission {
        self.revisions.last().expect("submitted proposal")
    }
    pub(super) fn outcome_str(&self) -> &str {
        &self.outcome
    }
    pub(super) fn verification_str(&self) -> &str {
        &self.verification
    }
    pub(super) fn frontier_str(&self) -> &str {
        &self.frontier
    }
    pub(super) const fn is_changes_requested(&self) -> bool {
        self.changes_requested
    }
    pub(super) fn first_revision_patch_ids(&self) -> Vec<&str> {
        self.revisions
            .first()
            .map_or_default(|r| r.patch_ids.iter().map(String::as_str).collect())
    }
    pub(super) fn has_stale_integration_context(&self, current_digest: Option<&str>) -> bool {
        self.decision.has_stale_context(current_digest)
    }
    pub(super) fn invalidate_gates_for_reevaluation(&mut self, frontier: &str) {
        self.decision.release();
        self.decision.invalidate_review();
        frontier.clone_into(&mut self.frontier);
        if self.verification == "passed" {
            self.verification = "invalidated".into();
        }
    }
    pub(super) fn remove_approvals_for_actors(&mut self, actors: &BTreeSet<String>) -> bool {
        let before = self.approvals.len();
        self.approvals
            .retain(|(_, rec)| !actors.contains(&rec.approver_id));
        if self.approvals.len() == before {
            false
        } else {
            self.decision.release();
            self.decision.invalidate_review();
            true
        }
    }
}

impl KetWorkspaceServer {
    /// Immutable inputs and signed review evidence for a decision. Each signature
    /// must still be checked against current policy and its original Frontier.
    pub(super) fn revision_evidence(
        &self,
        slug: &str,
    ) -> Option<(&Submission, impl Iterator<Item = &ProposalApprovalRecord>)> {
        let history = self.proposal_journal.get(slug)?;
        let current = history.current();
        Some((
            current,
            history
                .approvals
                .iter()
                .filter_map(move |(number, record)| {
                    (*number == current.revision).then_some(record)
                }),
        ))
    }

    fn patch_digests(&self, ids: &[String]) -> BTreeMap<String, String> {
        ids.iter()
            .filter_map(|id| {
                if let Ok(Some((loc, entry))) = self.lookup_patch_membership(id) {
                    if let Some(member) = entry.member_at(loc.member_index) {
                        if let Ok(digest) = ket_crypto::change_set::member_patch_digest_hex(member) {
                            return Some((id.clone(), digest));
                        }
                    }
                }
                let patch = self.tracks.patch_catalog.get(id)?;
                Some((id.clone(), ket_crypto::patch_digest_sha512(patch).ok()?))
            })
            .collect()
    }

    fn selection_matches(&self, revision: &Submission) -> bool {
        revision.patch_ids.len() == revision.patch_digests.len()
            && revision.patch_digests == self.patch_digests(&revision.patch_ids)
    }

    pub(super) fn may_review_revision(&self, p: &Proposal, eff: &access::EffectivePolicy) -> bool {
        if let Some((current, _)) = self.revision_evidence(&p.slug) {
            return self.may_read_submission(current, eff);
        }
        if eff.policy.allowed_read_modules.is_empty()
            || eff
                .cert
                .as_ref()
                .and_then(|c| c.scope.as_ref())
                .is_some_and(|s| !allows_pattern(&s.allowed_tracks, &p.base_track))
            || p.patch_ids.is_empty()
        {
            return false;
        }
        p.patch_ids.iter().all(|id| {
            self.tracks.patch_catalog.get(id).is_some_and(|patch| {
                super::proposal_change_sets::patch_visible_for_policy(self, patch, Some(&eff.policy))
            })
        })
    }

    pub(super) fn submission_patches(
        &self,
        args: &Value,
    ) -> Result<(Vec<String>, Option<String>), String> {
        let goal = args["goalId"].as_str().map(str::to_owned);
        if goal
            .as_ref()
            .is_some_and(|g| g.trim().is_empty() || g.len() > 256)
        {
            return Err("Invalid goalId".into());
        }
        let mut ids: Vec<String> = if args["patchIds"].is_null() {
            vec![]
        } else {
            serde_json::from_value(args["patchIds"].clone()).map_err(|_| "Invalid patchIds")?
        };
        if !args["changeSetIds"].is_null() {
            let cs_ids: Vec<String> = serde_json::from_value(args["changeSetIds"].clone())
                .map_err(|_| "Invalid changeSetIds")?;
            let expanded = self.expand_change_set_ids_to_patch_ids(&cs_ids)?;
            for pid in expanded {
                if !ids.contains(&pid) {
                    ids.push(pid);
                }
            }
        }
        if let Some(g) = &goal {
            if ids.is_empty() {
                ids = self.committed_patches_for_goal(g);
            }
            if ids.is_empty()
                || ids.iter().any(|id| {
                    self.tracks
                        .patch_catalog
                        .get(id)
                        .and_then(|p| p.goal_id.as_ref())
                        != Some(g)
                })
            {
                return Err("Select landed patches belonging to the Goal".into());
            }
        }
        if ids.iter().any(|id| self.restrictions.held.contains_key(id)) {
            return Err("Quarantined patch".into());
        }
        if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
            return Err("Duplicate proposal patch".into());
        }
        Ok((ids, goal))
    }

    pub fn proposal_feedback_count(&self) -> usize {
        self.proposal_journal.values().map(|h| h.events.len()).sum()
    }

    /// Snapshot per-proposal feedback events for change-feed diffing without locking history internals.
    pub fn proposal_journal_snapshot(&self) -> BTreeMap<String, Vec<KetEvent>> {
        self.proposal_journal
            .iter()
            .map(|(slug, history)| (slug.clone(), history.events.clone()))
            .collect()
    }

    pub(super) fn capture_legacy_proposals(&mut self) {
        let legacy: Vec<_> = self
            .tracks
            .proposals
            .values()
            .filter(|p| !self.proposal_journal.contains_key(&p.slug))
            .cloned()
            .collect();
        for p in legacy {
            self.submit_revision(&p, &p.author, None);
            for record in &p.approvals {
                self.record_approval(&p.slug, record.clone());
            }
        }
    }

    pub(super) fn submit_revision(
        &mut self,
        p: &Proposal,
        proposer: &str,
        goal_id: Option<String>,
    ) {
        let patch_digests = self.patch_digests(&p.patch_ids);
        let h = self
            .proposal_journal
            .entry(p.slug.clone())
            .or_insert_with(|| History {
                decision: decision::Decision::default(),
                proposer: proposer.into(),
                outcome: "open".into(),
                revisions: vec![],
                events: vec![],
                approvals: vec![],
                frontier: String::new(),
                verification: String::new(),
                attempt: 0,
                changes_requested: false,
            });
        let revision = p.revision.unwrap_or(1);
        h.revisions.push(Submission {
            origin: None,
            revision,
            patch_ids: p.patch_ids.clone(),
            patch_digests,
            authors: p.all_authors(),
            base_track: p.base_track.clone(),
            base_frontier: p.base_frontier.clone(),
            goal_id,
            submitted_at: unix_now_secs(),
        });
        h.frontier.clone_from(&p.base_frontier);
        h.verification = "pending".into();
        h.changes_requested = false;
        self.feedback(
            &p.slug,
            if revision == 1 { "created" } else { "revised" },
            json!({"actorId":proposer}),
        );
        if !p.clean {
            self.conflict_feedback(p);
        }
    }

    fn feedback(&mut self, slug: &str, kind: &str, mut data: Value) {
        let tenant = self.workspace_id();
        let redaction = self.redaction_snapshot();
        let (review_status, change_set_ids, local_settled, local_tentative, local_excised) = {
            let h = self.proposal_journal.get(slug).expect("submitted proposal");
            let current = h.current();
            let live_prop = self.tracks.proposals.get(slug);
            let track = self.tracks.tracks.get(&current.base_track);
            let review_status = if kind == "integrated"
                || kind == "rejected"
                || kind == "withdrawn"
                || live_prop.is_none()
            {
                h.outcome.as_str()
            } else if kind == "approved" {
                "approved"
            } else if h.changes_requested || kind == "changes_requested" {
                "changes_requested"
            } else if live_prop.is_some_and(|p| self.eligible_review(p).is_some()) {
                "approved"
            } else if track.is_some_and(|t| t.require_approval)
                || live_prop.is_some_and(|p| {
                    self.evaluate_proposal_constraints(p, &p.base_track)
                        .is_subset_of_change_set
                })
            {
                "pending_review"
            } else {
                "approval_optional"
            };
            let mut cs_ids = BTreeSet::new();
            let mut settled = 0usize;
            let mut tentative = 0usize;
            let mut excised = 0usize;
            for pid in &current.patch_ids {
                if let Ok(Some((loc, _))) = self.lookup_patch_membership(pid) {
                    if let Some(cs_id) = loc.change_set_id {
                        cs_ids.insert(cs_id);
                    }
                }
                match self.finality.records.get(pid).map(|r| &r.state) {
                    Some(ket_core::FinalityState::Settled) => settled += 1,
                    Some(ket_core::FinalityState::Tentative) => tentative += 1,
                    Some(ket_core::FinalityState::Excised) => excised += 1,
                    Some(ket_core::FinalityState::RolledBack) | None => {}
                }
            }
            (
                review_status.to_owned(),
                cs_ids.into_iter().collect::<Vec<_>>(),
                settled,
                tentative,
                excised,
            )
        };
        let h = self
            .proposal_journal
            .get_mut(slug)
            .expect("submitted proposal");
        let r = h.current();
        data["slug"] = json!(slug);
        data["revision"] = json!(r.revision);
        data["targetTrack"] = json!(r.base_track);
        data["targetFrontier"] = json!(h.frontier);
        data["goalId"] = json!(r.goal_id);
        data["recordedAtMs"] = json!(decision::now_ms());
        data["reviewStatus"] = json!(review_status);
        if !change_set_ids.is_empty() {
            data["changeSetIds"] = json!(change_set_ids);
        }
        data["finalitySeparation"] = json!({
            "localSettledCount": local_settled,
            "localTentativeCount": local_tentative,
            "localExcisedCount": local_excised,
            "legacyTentativePresent": local_tentative > 0,
            "hostedReviewStatus": review_status,
            "hostedVerificationStatus": h.verification,
        });
        redaction.redact_json_value(&mut data);
        for key in [
            "expected",
            "actual",
            "summary",
            "instructions",
            "check",
            "actorId",
            "slug",
            "targetTrack",
            "targetFrontier",
            "reviewedTrack",
            "reviewedFrontier",
            "goalId",
        ] {
            if let Some(text) = data[key].as_str() {
                data[key] = json!(text.chars().take(2048).collect::<String>());
            }
        }
        for key in ["locations", "affectedSymbols"] {
            if let Some(values) = data[key].as_array_mut() {
                for value in values {
                    if let Some(text) = value.as_str() {
                        *value = json!(text.chars().take(256).collect::<String>());
                    }
                }
            }
        }
        let mut event = KetEvent::new(
            h.events.len() as u64 + 1,
            format!("proposal.{kind}"),
            tenant,
            data,
        );
        event.goal_id = event.payload["goalId"].as_str().map(String::from);
        event.actor_id = event.payload["actorId"].as_str().map(String::from);
        h.events.push(event);
    }

    fn conflict_feedback(&mut self, p: &Proposal) {
        self.feedback(&p.slug,"conflict",json!({"gate":"compatibility","conflicts":p.conflict_count,"retryGuidance":"Resolve conflicts and revise the proposal"}));
    }

    pub(super) fn record_proposal_refreshes(&mut self) {
        let changed: Vec<_> = self
            .tracks
            .proposals
            .values()
            .filter(|p| {
                self.proposal_journal.get(&p.slug).is_some_and(|h| {
                    h.frontier != p.base_frontier
                        || (h.current().patch_ids != p.patch_ids && h.verification != "invalidated")
                })
            })
            .cloned()
            .collect();
        for p in changed {
            let h = self.proposal_journal.get_mut(&p.slug).unwrap();
            h.frontier.clone_from(&p.base_frontier);
            h.verification = if h.current().patch_ids == p.patch_ids {
                "pending"
            } else {
                "invalidated"
            }
            .into();
            self.feedback(
                &p.slug,
                "refreshed",
                json!({"gate":"compatibility","clean":p.clean}),
            );
            if !p.clean {
                self.conflict_feedback(&p);
            }
        }
        for incomplete in self.tracks.incomplete_proposals() {
            let needs_emit = if let Some(h) = self.proposal_journal.get_mut(&incomplete.slug) {
                if h.verification == "passed" {
                    h.verification = "pending".into();
                }
                let already_reported = h.events.last().is_some_and(|ev| {
                    ev.event_type == "proposal.refresh_incomplete"
                        && ev.payload["targetBaseFrontier"]
                            == json!(incomplete.target_base_frontier)
                });
                !already_reported
            } else {
                false
            };
            if needs_emit {
                self.feedback(
                    &incomplete.slug,
                    "refresh_incomplete",
                    json!({
                        "gate": "compatibility",
                        "refreshComplete": false,
                        "currentBaseFrontier": incomplete.current_base_frontier,
                        "targetBaseFrontier": incomplete.target_base_frontier,
                        "reason": incomplete.reason,
                        "retryGuidance": "Resolve the Track materialization or budget issue and refresh again"
                    }),
                );
            }
        }
    }

    pub(super) fn record_gate_reevaluation_feedback(
        &mut self,
        slug: &str,
        trigger: &str,
        reasons: &[String],
    ) {
        self.feedback(
            slug,
            "gate_reevaluated",
            json!({
                "gate": "review",
                "trigger": trigger,
                "reasons": reasons,
                "approvalInvalidated": true,
                "retryGuidance": "Re-verify and collect fresh independent approval against the updated revision and integration context"
            }),
        );
    }

    pub(super) fn record_approval(&mut self, slug: &str, record: ProposalApprovalRecord) {
        self.feedback(
            slug,
            "approved",
            json!({
                "gate": "review",
                "actorId": record.approver_id,
                "reviewedTrack": record.target_track,
                "reviewedFrontier": record.base_frontier,
                "approvalVersion": record.approval_version.unwrap_or(2),
                "selectionDigestSha512": record.selection_digest_sha512,
                "integrationContextDigestSha512": record.integration_context_digest_sha512,
            }),
        );
        let sequence = self
            .proposal_journal
            .values()
            .map(|h| h.approvals.len() as u64)
            .sum::<u64>()
            + 1;
        let ctx_digest = self
            .tracks
            .proposals
            .get(slug)
            .and_then(|p| self.integration_context_digest(p, &record.target_track).ok())
            .or_else(|| record.integration_context_digest_sha512.clone());
        let h = self.proposal_journal.get_mut(slug).unwrap();
        h.decision.approval(
            &record,
            &self.tracks.tracks[&h.current().base_track],
            sequence,
            ctx_digest,
        );
        h.approvals.push((h.current().revision, record));
    }

    pub(super) fn finish_proposal(
        &mut self,
        slug: &str,
        outcome: &str,
        actor: &str,
        instructions: &str,
    ) {
        let h = self.proposal_journal.get_mut(slug).unwrap();
        h.outcome = outcome.into();
        h.decision.release();
        let timings = h.decision.timings();
        self.tracks.proposals.remove(slug);
        self.feedback(
            slug,
            outcome,
            json!({"actorId":actor,"instructions":instructions,"timings":timings}),
        );
    }

    pub(super) fn check_expected_revision(&self, p: &Proposal, args: &Value) -> Result<(), String> {
        self.guard_goals(&p.patch_ids, &p.base_track, None)?;
        if self
            .proposal_journal
            .get(&p.slug)
            .is_some_and(|h| h.changes_requested || h.current().patch_ids != p.patch_ids)
        {
            return Err("Revise the proposal before approving".into());
        }
        if (p.revision.is_some() || !args["expectedRevision"].is_null())
            && args["expectedRevision"].as_u64() != Some(p.revision.unwrap_or(1))
        {
            return Err("Stale proposal revision. Inspect before retrying".into());
        }
        Ok(())
    }

    pub(super) fn check_integration_revision(
        &self,
        p: &Proposal,
        target: &str,
    ) -> Result<(), String> {
        self.guard_goals(&p.patch_ids, target, None)?;
        if let Some(h) = self.proposal_journal.get(&p.slug) {
            if h.changes_requested
                || h.current().revision != p.revision.unwrap_or(1)
                || h.current().authors != p.all_authors()
                || h.current().patch_ids != p.patch_ids
                || !self.selection_matches(h.current())
                || h.current().base_track != target
                || h.outcome != "open"
            {
                return Err("Proposal requires a new revision before integration".into());
            }
        }
        Ok(())
    }

    pub(super) fn record_verification_with_scope(
        &mut self,
        checked: &Proposal,
        result: &VerificationResult,
        infrastructure: bool,
        scope: Option<&super::proposal_change_sets::VerificationScopeAssessment>,
    ) -> Result<(), String> {
        let slug = checked.slug.as_str();
        let p = self.tracks.proposals.get(slug).ok_or("Proposal closed")?;
        self.check_integration_revision(p, &p.base_track)?;
        let h = self
            .proposal_journal
            .get_mut(slug)
            .ok_or("Unknown proposal")?;
        if h.current().revision != p.revision.unwrap_or(1) || h.frontier != p.base_frontier {
            return Err("Stale verification".into());
        }
        if checked.revision != p.revision
            || checked.base_frontier != p.base_frontier
            || checked.base_track != p.base_track
            || checked.patch_ids != p.patch_ids
        {
            return Err("Stale proposal verification".into());
        }
        if result.ok && !infrastructure {
            let mut ids = self.tracks.tracks[&checked.base_track].patch_ids.clone();
            for id in &checked.patch_ids {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
            let _ = self.attestation_gate(&checked.base_track, &ids, Some(slug), Some(result));
        }
        self.checked(checked, result.ok && !infrastructure)?;
        let p = &self.tracks.proposals[slug];
        let h = self.proposal_journal.get_mut(slug).unwrap();
        h.attempt += 1;
        let status = if result.ok && !infrastructure {
            "passed"
        } else if infrastructure {
            "infrastructure_unavailable"
        } else {
            "checks_failed"
        };
        h.verification = status.into();
        let failed = result.witness_results.iter().find(|w| !w.passed);
        let counterexample = result
            .witness_results
            .iter()
            .find_map(|w| (!w.passed).then_some(w.counterexample.as_ref()).flatten())
            .cloned();
        let behavioral_probe_failed = result.witness_results.iter().any(|w| {
            !w.passed
                && (w.counterexample.is_some()
                    || w.witness_id.starts_with("probe:")
                    || w.witness_id.starts_with("behavioral_probe:"))
        });
        let summary = diagnostics::format_verification_summary(
            result.ok,
            Some(result),
            &[],
            &[],
            &[],
            diagnostics::SummaryOptions::default(),
        );
        let mut symbols = BTreeSet::new();
        for id in &p.patch_ids {
            if let Some(patch) = self.tracks.patch_catalog.get(id) {
                symbols.extend(ket_lang::collect_touched_node_ids(std::slice::from_ref(
                    patch,
                )));
            }
        }
        let locations: Vec<_> = symbols
            .iter()
            .filter_map(|id| self.repo.graph.get_node(id)?.file_path.as_deref())
            .take(16)
            .collect();
        let checks: Vec<_> = result.witness_results.iter().take(32).map(|w|{
            json!({"id":w.witness_id.chars().take(128).collect::<String>(), "passed":w.passed})
        }).collect();
        let check = if infrastructure {
            "runner"
        } else {
            failed.map_or("typecheck", |w| w.witness_id.as_str())
        };
        let mut data = json!({"gate":"verification","status":status,"retryable":infrastructure,
            "retryGuidance":if infrastructure{"Restore the runner and verify this revision again"}else if result.ok{""}else{"Correct the failure and revise the proposal"},
            "check":check,"summary":summary,"checks":checks,"checkCount":result.witness_results.len(),
            "behavioralProbeFailed":behavioral_probe_failed,
            "locations":locations,"affectedSymbols":symbols.iter().take(16).collect::<Vec<_>>(),
            "expected":failed.map(|w|&w.description),"actual":failed.and_then(|w|w.error.as_deref()).or_else(||result.type_errors.first().map(String::as_str)),
            "cacheHits":result.timings.cache_hits,
            "durationMs":result.timings.total_ms.round() as u64,
            "durationUs":(result.timings.total_ms * 1_000.0).round() as u64});
        if let Some(ce) = counterexample {
            data["counterexample"] = json!(ce);
        }
        if let Some(assessment) = scope {
            data["verificationScope"] = assessment.to_json(result.witness_results.len());
        }
        self.feedback(slug, "verification", data);
        Ok(())
    }

    pub(super) fn may_read_submission(
        &self,
        r: &Submission,
        eff: &access::EffectivePolicy,
    ) -> bool {
        if !self.selection_matches(r)
            || eff.policy.allowed_read_modules.is_empty()
            || eff
                .cert
                .as_ref()
                .and_then(|c| c.scope.as_ref())
                .is_some_and(|s| !allows_pattern(&s.allowed_tracks, &r.base_track))
        {
            return false;
        }
        r.patch_ids.iter().all(|id| {
            self.tracks.patch_catalog.get(id).is_some_and(|patch| {
                eff.covers_patch_modules(self, patch)
                    && patch.mutates.iter().all(|op| match op {
                        GraphOp::AddNode { node } => {
                            classify_node_read_access(node, Some(&eff.policy))
                                == NodeReadAccess::Full
                        }
                        GraphOp::MoveNode { target_module, .. } => {
                            eff.policy.allows_read_module(target_module)
                        }
                        _ => true,
                    })
                    && ket_lang::collect_touched_node_ids(std::slice::from_ref(patch))
                        .iter()
                        .chain(&patch.read_deps)
                        .all(|node| {
                            self.repo
                                .graph
                                .get_node(node)
                                .or_else(|| self.genesis_graph.get_node(node))
                                .is_some_and(|n| {
                                    classify_node_read_access(n, Some(&eff.policy))
                                        == NodeReadAccess::Full
                                })
                        })
            })
        })
    }

    fn inspect_history(
        &self,
        slug: &str,
        after: u64,
        policy: Option<&super::CapabilityPolicy>,
    ) -> Value {
        let h = &self.proposal_journal[slug];
        let current = h.current();
        let mut gates = vec![];
        let incomplete_refresh = self
            .tracks
            .incomplete_proposals()
            .into_iter()
            .find(|item| item.slug == slug);
        let refresh_complete = incomplete_refresh.is_none();
        let state = if let Some(p) = self.tracks.proposals.get(slug) {
            let track = self.tracks.tracks.get(&p.base_track);
            let constraints = self.evaluate_proposal_constraints(p, &p.base_track);
            if !constraints.violations.is_empty() {
                gates.push("constraints");
            }
            if !p.clean
                || p.patch_ids != current.patch_ids
                || !refresh_complete
                || track.is_none_or(|t| self.tracks.check_proposal_integrate_from(p, t).is_err())
            {
                gates.push("compatibility");
            }
            if h.changes_requested
                || ((track.is_some_and(|t| t.require_approval)
                    || constraints.is_subset_of_change_set)
                    && self.eligible_review(p).is_none())
            {
                gates.push("review");
            }
            if h.verification != "passed" {
                gates.push("verification");
            }
            if let Some(gate) = h.decision.reason.as_deref() {
                if !gates.contains(&gate) {
                    gates.push(gate);
                }
            }
            if h.changes_requested {
                "changes_requested"
            } else if gates.contains(&"compatibility")
                || gates.contains(&"constraints")
                || h.decision.reason.is_some()
            {
                "blocked"
            } else if matches!(
                h.verification.as_str(),
                "checks_failed" | "infrastructure_unavailable"
            ) {
                &h.verification
            } else if gates.is_empty() {
                "ready"
            } else {
                "pending"
            }
        } else {
            h.outcome.as_str()
        };
        let offset = usize::try_from(after)
            .unwrap_or(usize::MAX)
            .min(h.events.len());
        let events: Vec<_> = h.events[offset..].iter().take(64).collect();
        let cursor = events.last().map_or(offset as u64, |e| e.seq);
        let review_levels = self.build_proposal_review_levels(slug, policy);
        let latest_verification_event = h
            .events
            .iter()
            .rev()
            .find(|ev| ev.event_type == "proposal.verification");
        let mut value = json!({
            "ok":true, "slug":slug, "outcome":h.outcome, "state":state,
            "stateKind": ket_core::RefreshStateKind::Confirmed,
            "refreshComplete": refresh_complete,
            "currentRevision":current.revision, "targetFrontier":h.frontier,
            "timings":h.decision.timings(),"outstandingGates":gates, "verification":h.verification, "revisions":h.revisions,
            "reviewLevels": review_levels,
            "finality": review_levels["proposal"]["finality"],
            "events":events, "cursor":cursor, "hasMore":cursor<h.events.len() as u64
        });
        if let Some(ver_ev) = latest_verification_event {
            if !ver_ev.payload["verificationScope"].is_null() {
                value["verificationScope"] = ver_ev.payload["verificationScope"].clone();
            }
            if !ver_ev.payload["counterexample"].is_null() {
                value["counterexample"] = ver_ev.payload["counterexample"].clone();
            }
        }
        if let Some(incomplete) = incomplete_refresh {
            value["incompleteRefresh"] = json!(incomplete);
        }
        self.redaction_snapshot().redact_json_value(&mut value);
        value
    }

    pub(super) fn verify_revision(&mut self, args: &Value) -> Result<Value, String> {
        let start = self.mutate(false, |ws| ws.proposal_action("ket_proposal_verify", args))?;
        if start["ok"] != true {
            return Ok(start);
        }
        let slug = args["slug"].as_str().ok_or("slug required")?;
        let actor = args["actorId"].as_str().ok_or("actorId required")?;
        let checked = self
            .tracks
            .proposals
            .get(slug)
            .ok_or("Stale proposal verification")?
            .clone();
        let track = self.tracks.tracks[&checked.base_track].clone();
        let tests = self.tests.clone();
        let policies = self.policies.clone();
        let (result, unavailable, scope) = self.evaluate_proposal_with_scope(slug)?;
        let mut caller_policy: Option<ket_crypto::CapabilityPolicy> = None;
        let view = self.mutate(false, |ws| {
            let (_, eff) = match ws.actor_credentials(actor, args) {
                Ok(pair) => pair,
                Err(e) => return Ok(e),
            };
            caller_policy = Some(eff.policy.clone());
            let h = ws.proposal_journal.get(slug).ok_or("Unknown proposal")?;
            if start["attempt"] != h.attempt
                || ws.tracks.tracks.get(&checked.base_track) != Some(&track)
                || ws.tests != tests
                || ws.policies != policies
                || !h.revisions.iter().all(|r| ws.may_read_submission(r, &eff))
            {
                return Err("Stale proposal verification".into());
            }
            ws.record_verification_with_scope(&checked, &result, unavailable, Some(&scope))?;
            let after = args["after"].as_u64().unwrap_or_else(|| {
                ws.proposal_journal[slug].events.len().saturating_sub(64) as u64
            });
            Ok(ws.inspect_history(slug, after, Some(&eff.policy)))
        })?;
        if view["ok"] == true
            && view["outcome"] == "open"
            && self.proposal_journal[slug].outcome == "integrated"
        {
            return Ok(self.inspect_history(
                slug,
                args["after"].as_u64().unwrap_or(0),
                caller_policy.as_ref(),
            ));
        }
        Ok(view)
    }

    pub fn submission_worker(
        &mut self,
        name: &str,
        args: &Value,
    ) -> Result<(Value, SubmissionWorker), String> {
        super::check_tool_profile(self.profile, name)?;
        let (response, job) =
            self.commit_with_decisions(false, |ws| ws.call_tool_locked(name, args))?;
        let source = self.source_dir.clone();
        let store = self.store_root.clone();
        let home = self.key_home_override.clone();
        let hosted_mode = self.hosted_mode;
        let profile = self.profile;
        let custom = self.custom_verifier.clone();
        let fingerprint = self.custom_verifier_fingerprint.clone();
        let redaction = self.redaction.clone();
        Ok((
            response,
            Box::new(move || {
                if job.is_none() {
                    return Ok(vec![]);
                }
                let lock = super::WorkspaceLock::acquire(&store.join(".ket"))?;
                super::Transaction::recover_with_key_home(&store, home.as_deref())?;
                let mut worker = Self::load_locked(
                    source,
                    store,
                    profile,
                    home.as_deref(),
                    &lock,
                    true,
                    super::WorkspaceLoadReason::Initial,
                )?;
                drop(lock);
                worker.key_home_override = home;
                if hosted_mode {
                    worker.enter_hosted_mode();
                }
                worker.custom_verifier = custom;
                worker.custom_verifier_fingerprint = fingerprint;
                worker.redaction = redaction;
                worker.run_decisions(job)?;
                Ok(worker.tracks.emitted_events)
            }),
        ))
    }

    pub fn proposal_worker(
        &self,
        args: Value,
    ) -> impl FnOnce() -> Result<Value, String> + Send + 'static {
        let source = self.source_dir.clone();
        let store = self.store_root.clone();
        let home = self.key_home_override.clone();
        let hosted_mode = self.hosted_mode;
        let profile = self.profile;
        let custom = self.custom_verifier.clone();
        let fingerprint = self.custom_verifier_fingerprint.clone();
        let redaction = self.redaction.clone();
        move || {
            let mut worker = if hosted_mode {
                Self::open_hosted(source, Some(store), profile)?
            } else {
                Self::new_with_key_home(source, Some(store), profile, home)?
            };
            worker.custom_verifier = custom;
            worker.custom_verifier_fingerprint = fingerprint;
            worker.redaction = redaction;
            worker.call_tool("ket_proposal_verify", &args)
        }
    }

    pub(super) fn proposal_action(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let slug = args["slug"].as_str().ok_or("slug required")?;
        let actor = args["actorId"].as_str().ok_or("actorId required")?;
        let (key, eff) = match self.actor_credentials(actor, args) {
            Ok(pair) => pair,
            Err(e) => return Ok(e),
        };
        let mut target = json!({"slug":slug});
        for field in [
            "expectedRevision",
            "after",
            "instructions",
            "decision",
            "goalId",
            "baseTrack",
            "patchIds",
            "changeSetIds",
            "diffRevision",
        ] {
            if !args[field].is_null() {
                target[field] = args[field].clone();
            }
        }
        let selection = if name == "ket_proposal_revise" {
            let selection = self.submission_patches(args)?;
            target["patchIds"] = json!(selection.0);
            Some(selection)
        } else {
            None
        };
        match self.prepare_or_verify_rpc_action(
            name,
            actor,
            &key,
            &target,
            args,
            args["signature"].as_str(),
        ) {
            Ok(Some(prep)) => return Ok(prep),
            Err(rejection) => return Ok(rejection),
            Ok(None) => {}
        }
        let h = self.proposal_journal.get(slug).ok_or("Unknown proposal")?;
        if !h
            .revisions
            .iter()
            .all(|r| self.may_read_submission(r, &eff))
        {
            return Ok(self.reject(actor, "Proposal read access denied"));
        }
        let after = args["after"].as_u64().unwrap_or_else(|| {
            if name == "ket_proposal_inspect" {
                0
            } else {
                h.events.len().saturating_sub(62) as u64
            }
        });
        if name == "ket_proposal_inspect" {
            let mut view = self.inspect_history(slug, after, Some(&eff.policy));
            if let Some(number) = args["diffRevision"].as_u64() {
                let r = h
                    .revisions
                    .iter()
                    .find(|r| r.revision == number)
                    .ok_or("Unknown revision")?;
                let mut diff = json!(r
                    .patch_ids
                    .iter()
                    .map(|id| &self.tracks.patch_catalog[id].mutates)
                    .collect::<Vec<_>>());
                self.redaction_snapshot().redact_json_value(&mut diff);
                view["diff"] = diff;
            }
            return Ok(view);
        }
        let p = self
            .tracks
            .proposals
            .get(slug)
            .cloned()
            .ok_or("Proposal closed")?;
        let number = h.current().revision;
        if args["expectedRevision"].as_u64() != Some(number) {
            return Err("Stale proposal revision. Inspect before retrying".into());
        }
        let owner = actor == h.proposer;
        let reviewer = eff.policy.can_approve_proposals
            && allows_pattern(&eff.policy.can_approve_tracks, &p.base_track)
            && !p.all_authors().contains(actor)
            && !owner;
        let instructions = args["instructions"].as_str().unwrap_or_default();
        if instructions.len() > 2048 {
            return Err("Instructions exceed 2048 bytes".into());
        }
        match name {
            "ket_proposal_withdraw" if owner => {
                self.finish_proposal(slug, "withdrawn", actor, instructions);
            }
            "ket_proposal_review" if reviewer => match args["decision"].as_str() {
                Some("reject") => self.finish_proposal(slug, "rejected", actor, instructions),
                Some("request_changes") if !instructions.trim().is_empty() => {
                    self.proposal_journal
                        .get_mut(slug)
                        .unwrap()
                        .changes_requested = true;
                    self.tracks
                        .proposals
                        .get_mut(slug)
                        .unwrap()
                        .clear_approvals();
                    self.feedback(slug,"changes_requested",json!({"gate":"review","actorId":actor,"instructions":instructions,"retryGuidance":"Address instructions and revise"}));
                }
                _ => return Err("Expected reject or request_changes with instructions".into()),
            },
            "ket_proposal_revise" if owner => {
                let (ids, goal) = selection.unwrap();
                let track = args["baseTrack"].as_str().unwrap_or(&p.base_track);
                self.guard_goals(&ids, track, None)?;
                if ids.is_empty() || ids.iter().any(|id| !self.has_active_committed_patch(id)) {
                    return Err("Select accepted, landed patches for the revision".into());
                }
                let authors = self.derive_verified_patch_authors(&ids)?;
                let candidate = Submission {
                    origin: None,
                    revision: number + 1,
                    patch_ids: ids.clone(),
                    patch_digests: self.patch_digests(&ids),
                    authors: authors.clone(),
                    base_track: track.into(),
                    base_frontier: String::new(),
                    goal_id: goal.clone(),
                    submitted_at: 0,
                };
                if !self.may_read_submission(&candidate, &eff) {
                    return Ok(self.reject(actor, "Proposal revision out of scope"));
                }
                let revised = self.tracks.submit_proposal(
                    slug,
                    authors.into_iter().collect(),
                    track,
                    ids,
                    Some(number),
                )?;
                self.submit_revision(&revised, actor, goal);
                self.request_integration(&revised, &eff);
            }
            "ket_proposal_verify"
                if owner
                    || reviewer
                    || allows_pattern(&eff.policy.can_approve_tracks, &p.base_track) =>
            {
                self.check_integration_revision(&p, &p.base_track)?;
                if !self.admitted(&p) {
                    return Err("Required upstream admission is missing".into());
                }
                if !p.clean {
                    return Err("Resolve proposal conflicts first".into());
                }
                self.derive_verified_patch_authors(&p.patch_ids)?;
                self.begin_check(&p)?;
                return Ok(json!({"ok":true,"attempt":self.proposal_journal[slug].attempt}));
            }
            _ => return Ok(self.reject(actor, "Proposal action not authorized")),
        }
        Ok(self.inspect_history(slug, after, Some(&eff.policy)))
    }
}
