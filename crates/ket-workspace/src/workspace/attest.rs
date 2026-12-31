//! Recompute the complete candidate before accepting detached evidence.
use super::{KetWorkspaceServer, SemanticGraph, VerificationResult};
use crate::verifier::Job;
use ket_core::VerificationTier;
use ket_crypto::verification::{digest, Checks, Statement, Subject, VerificationAttestation};
use std::collections::BTreeMap;

impl KetWorkspaceServer {
    fn self_attest(
        &self,
        subject: Subject,
        graph: &SemanticGraph,
        result: &VerificationResult,
    ) -> Result<VerificationAttestation, String> {
        let key = self.local_signer()?;
        if !subject.authors.contains(&key.actor_id) {
            return Err("Only an author may self-attest".into());
        }
        let sandbox_mode = if result
            .sandbox
            .as_ref()
            .is_some_and(|s| s.enforced && s.network_isolated && !s.unsafe_unsandboxed)
        {
            "os_network_denied"
        } else {
            "local"
        };
        Statement {
            subject,
            verifier: key.actor_id.clone(),
            builder_id: format!("ket-local://{}", key.actor_id),
            env_fingerprint: crate::verifier::environment(graph, env!("CARGO_PKG_VERSION"))?,
            sandbox_mode: sandbox_mode.into(),
            verification_result: Checks::from_result(result, false),
            lease: String::new(),
        }
        .sign(&key)
    }

    /// A release with no explicit Track must satisfy every applicable minimum.
    pub fn check_frontier_release(&self) -> Result<(), String> {
        for track in self
            .tracks
            .tracks
            .values()
            .filter(|t| !t.min_verification_tier.is_none() || !t.allowed_builder_ids.is_empty())
        {
            let ids = self
                .log
                .entries
                .try_as_slice()?
                .iter()
                .filter(|e| !self.excised_patch_ids.contains(&e.patch.id))
                .map(|e| e.patch.id.clone())
                .collect::<Vec<_>>();
            let (v, unavailable) = self.verify_selected_graph(
                &self.genesis_graph,
                &self.repo.graph,
                &ids,
                Some(&track.name),
            )?;
            if unavailable
                || !v.ok
                || self.tracks.materialize_graph(&ids)?.merkle_root_hex()
                    != self.repo.graph.merkle_root_hex()
            {
                return Err("Unverified release Frontier".into());
            }
            self.attestation_gate(&track.name, &ids, None, Some(&v))?;
        }
        Ok(())
    }

    pub fn attest_provenance(
        &self,
        bundle: &mut ket_crypto::SlsaProvenanceBundle,
    ) -> Result<(), String> {
        let subject = bundle.verification_subject()?;
        if subject.merkle_root_hex != self.repo.graph.merkle_root_hex()
            || subject.state_sha512 != self.log.tip_hash()
        {
            return Err("Stale Frontier".into());
        }
        let ids = self
            .log
            .entries
            .try_as_slice()?
            .iter()
            .filter(|e| !self.excised_patch_ids.contains(&e.patch.id))
            .map(|e| e.patch.id.clone())
            .collect::<Vec<_>>();
        let (result, unavailable) =
            self.verify_selected_graph(&self.genesis_graph, &self.repo.graph, &ids, None)?;
        if unavailable || !Checks::from_result(&result, false).success() {
            return Err("Frontier verification failed".into());
        }
        bundle.verification_attestation =
            Some(self.self_attest(subject, &self.repo.graph, &result)?);
        bundle.verification_tier = "self_attested".into();
        ket_crypto::sign_slsa_provenance_bundle(bundle, &self.local_signer()?)?;
        Ok(())
    }

    /// Evaluate external/hosted attestation requirements for `name`, returning both the
    /// gate decision and a classified [`ket_core::EvidenceDecision`].
    ///
    /// Never treats a local verification cache hit as hosted (`RunnerAttested`) attestation,
    /// and rejects revoked or un-enrolled verifiers fail-closed.
    pub fn evaluate_external_attestation(
        &self,
        name: &str,
        ids: &[String],
        slug: Option<&str>,
        result: Option<&VerificationResult>,
    ) -> (Result<(), String>, ket_core::EvidenceDecision) {
        let check_id = format!("attestation:{name}");
        let make_decision = |outcome: ket_core::EvidenceOutcome,
                             reason: ket_core::EvidenceReason,
                             detail: Option<String>| ket_core::EvidenceDecision {
            check_id: check_id.clone(),
            class: ket_core::CheckDeterminismClass::ExternallyAttested,
            outcome,
            reason,
            actual_executed: false,
            detail,
        };
        let Some(track) = self.tracks.tracks.get(name) else {
            return (
                Err("Unknown Track".into()),
                make_decision(
                    ket_core::EvidenceOutcome::ExternalRequired,
                    ket_core::EvidenceReason::UnknownInput,
                    Some("unknown track".into()),
                ),
            );
        };
        if track.min_verification_tier.is_none() && track.allowed_builder_ids.is_empty() {
            return (
                Ok(()),
                make_decision(
                    ket_core::EvidenceOutcome::ExternalVerified,
                    ket_core::EvidenceReason::ExternalAttestationValid,
                    Some("no external attestation required for track".into()),
                ),
            );
        }
        let gate_res = self.attestation_gate_inner(name, track, ids, slug, result);
        match gate_res {
            Ok(()) => (
                Ok(()),
                make_decision(
                    ket_core::EvidenceOutcome::ExternalVerified,
                    ket_core::EvidenceReason::ExternalAttestationValid,
                    None,
                ),
            ),
            Err((err, reason)) => (
                Err(err),
                make_decision(ket_core::EvidenceOutcome::ExternalRequired, reason, None),
            ),
        }
    }

    pub(super) fn attestation_gate(
        &self,
        name: &str,
        ids: &[String],
        slug: Option<&str>,
        result: Option<&VerificationResult>,
    ) -> Result<(), String> {
        self.evaluate_external_attestation(name, ids, slug, result).0
    }

    fn attestation_gate_inner(
        &self,
        name: &str,
        track: &ket_core::TrackState,
        ids: &[String],
        slug: Option<&str>,
        result: Option<&VerificationResult>,
    ) -> Result<(), (String, ket_core::EvidenceReason)> {
        let graph = self
            .tracks
            .materialize_graph_with(ids, |g, p| {
                self.registry
                    .relink_incremental(
                        g,
                        &ket_lang::collect_touched_node_ids(std::slice::from_ref(p)),
                    )
                    .map(|_| ())
            })
            .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?;
        let mut witnesses = self
            .repo
            .registered_witnesses
            .iter()
            .map(|w| (w.id.clone(), w.clone()))
            .collect::<BTreeMap<_, _>>();
        let mut authors = std::collections::BTreeSet::new();
        for id in ids {
            let p = &self.tracks.patch_catalog[id];
            authors.insert(p.author.clone());
            for w in &p.removed_witnesses {
                witnesses.remove(w);
            }
            for w in &p.witnesses {
                witnesses.insert(w.id.clone(), w.clone());
            }
        }
        let revision = slug
            .and_then(|s| self.tracks.proposals.get(s))
            .map(|p| (&p.slug, p.revision, &p.patch_ids));
        let subject = Subject {
            repository: format!("ket://local/{}", self.workspace_id()),
            frontier_id: track.frontier_label(),
            merkle_root_hex: graph.merkle_root_hex(),
            authors,
            state_sha512: digest(&(
                track,
                revision,
                ids,
                &self.tests,
                &self.policies,
                &self.deps.config,
                &self.external_plugins,
                &witnesses,
                self.custom_verifier_fingerprint.clone(),
            ))
            .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?,
        };
        let mut job = Job {
            subject,
            track: name.into(),
            graph,
            base: self
                .tracks
                .materialize_graph(&track.patch_ids)
                .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?,
            tests: self.tests.clone(),
            witnesses: witnesses.into_values().collect(),
            lease: String::new(),
        };
        let dir = self.store_root.join(".ket/verification");
        let id = job
            .id()
            .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?;
        let path = dir.join(format!("{id}.proof"));
        let validate = |a: &VerificationAttestation| -> Result<(), String> {
            let key = self
                .keys
                .get(&a.statement.verifier)
                .ok_or("Unknown verifier")?;
            if self.external_author(ids, key) {
                return Err("External contributor cannot attest upstream".into());
            }
            let effective_policy = self
                .effective_actor_policy(&key.actor_id)
                .ok_or("Verifier actor is revoked or lacks active policy")?;
            let enrolled = effective_policy.can_attest_verification;
            let tier = a.verify(
                &job.subject,
                &self.keys,
                enrolled,
                &track.allowed_builder_ids,
            )?;
            if tier < track.min_verification_tier
                || !a.statement.verification_result.success()
                || (tier == VerificationTier::RunnerAttested && a.statement.lease != digest(&job)?)
            {
                return Err("Insufficient verification evidence".into());
            }
            Ok(())
        };
        let saw_invalid_proof = if let Ok(bytes) = std::fs::read(&path) {
            if let Ok(a) = serde_json::from_slice(&bytes) {
                if validate(&a).is_ok() {
                    return Ok(());
                }
            }
            true
        } else {
            false
        };
        if let Some(r) = result {
            std::fs::create_dir_all(&dir)
                .map_err(|e| (e.to_string(), ket_core::EvidenceReason::UnknownInput))?;
            if track.min_verification_tier != VerificationTier::RunnerAttested {
                if let Ok(a) = self.self_attest(job.subject.clone(), &job.graph, r) {
                    if validate(&a).is_ok() {
                        return crate::write_atomic(
                            &path,
                            &serde_json::to_vec(&a)
                                .map_err(|e| (e.to_string(), ket_core::EvidenceReason::UnknownInput))?,
                        )
                        .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput));
                    }
                }
            }
            job.validate()
                .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?;
            job.lease = digest(&job)
                .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?;
            crate::write_atomic(
                &dir.join(format!("{id}.job")),
                &serde_json::to_vec(&job)
                    .map_err(|e| (e.to_string(), ket_core::EvidenceReason::UnknownInput))?,
            )
            .map_err(|e| (e, ket_core::EvidenceReason::UnknownInput))?;
        }
        let reason = if saw_invalid_proof {
            ket_core::EvidenceReason::ExternalAttestationRevokedOrUntrusted
        } else {
            ket_core::EvidenceReason::LocalCacheNotHostedAttestation
        };
        Err(("Missing verification attestation for this Track".into(), reason))
    }
}
