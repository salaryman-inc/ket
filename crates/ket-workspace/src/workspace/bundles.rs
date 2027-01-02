use super::{
    access, apply_patch_set, bytes_digest, classify_node_read_access, external_selection, goals,
    json, patch_digest_sha512, sign_patch, verify_patch_signature, ActorKeyPair, BTreeMap,
    BTreeSet, CausalPatch, Deserialize, GoalRegistry, GraphOp, KetWorkspaceServer,
    LensPatchOutcome, NodeReadAccess, Path, PathBuf, Serialize, Value,
};
use ket_core::{
    diff::{diff_filtered, public_node, DiffQuery},
    PatchCorrelation,
};
use ket_crypto::change_set::{ChangeSetEnvelope, MemberInclusionProof, RepositoryBinding};
use ket_crypto::KeyRegistry;
use std::io::{Read, Write};

const LIMIT: usize = 8 * 1024 * 1024;
const MAX_PATCHES: usize = 128;
const MAX_OBJECTS: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Offer {
    version: u32,
    genesis: String,
    source: String,
    slug: String,
    revision: u64,
    base_track: String,
    base: Vec<(String, String)>,
    patch_ids: Vec<String>,
    patches: Vec<CausalPatch>,
    public_keys: BTreeMap<String, String>,
    goals: GoalRegistry,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    change_set_envelopes: Vec<ChangeSetEnvelope>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    inclusion_proofs: BTreeMap<String, MemberInclusionProof>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    patch_change_sets: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    offer: Offer,
    signature: String,
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec(value).map_err(|e| e.to_string())
}

fn digest(value: &impl Serialize) -> Result<String, String> {
    Ok(hex::encode(bytes_digest(&encode(value)?).1))
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut data = vec![];
    file.take(LIMIT as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() > LIMIT {
        return Err("Proposal bundle exceeds 8 MiB".into());
    }
    Ok(data)
}

fn publish(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or_else(|| Path::new(".")))
        .map_err(|e| e.to_string())?;
    tmp.write_all(bytes).map_err(|e| e.to_string())?;
    tmp.persist_noclobber(path).map_err(|e| e.to_string())?;
    Ok(())
}

impl Offer {
    fn payload(&self) -> Result<Vec<u8>, String> {
        let mut bytes = b"ket-proposal-bundle-v1:".to_vec();
        bytes.extend(encode(self)?);
        Ok(bytes)
    }

    fn keys(&self) -> Result<KeyRegistry, String> {
        let mut registry = KeyRegistry::default();
        for (id, key) in &self.public_keys {
            let public = ActorKeyPair {
                actor_id: id.clone(),
                algorithm: "ML-DSA-87".into(),
                public_key_b64: key.clone(),
                private_key_b64: None,
            };
            public.validate_public()?;
            registry.keys.insert(id.clone(), public);
        }
        Ok(registry)
    }

    fn check_limits(&self) -> Result<(), String> {
        if (self.version != 1 && self.version != 2)
            || (self.version == 1
                && (!self.change_set_envelopes.is_empty()
                    || !self.inclusion_proofs.is_empty()
                    || !self.patch_change_sets.is_empty()))
            || self.revision == 0
            || self.slug.trim().is_empty()
            || self.patches.is_empty()
            || self.patches.len() > MAX_PATCHES
            || self.patch_ids.len() != self.patches.len()
            || self.change_set_envelopes.len() > MAX_PATCHES
            || self.goals.len() > MAX_PATCHES
            || self.public_keys.len() > MAX_PATCHES * 3 + 1
            || self.base.len()
                + self
                    .patches
                    .iter()
                    .map(|p| {
                        p.mutates.len()
                            + p.assumes.len()
                            + p.parents.len()
                            + p.read_deps.len()
                            + p.witnesses.len()
                            + p.removed_witnesses.len()
                            + p.mutates.iter().map(|op| op.edges().len()).sum::<usize>()
                    })
                    .sum::<usize>()
                > MAX_OBJECTS
        {
            return Err("Unsupported Proposal bundle or excessive object count".into());
        }
        Ok(())
    }
}

/// Validated public inputs, with foreign landing authority removed.
#[derive(Debug)]
pub struct ReviewedOffer {
    pub view: Value,
    pub patches: Vec<CausalPatch>,
    pub keys: BTreeMap<String, String>,
}

/// Borrowed read-only context used by both local and hosted adapters to validate
/// external Proposal bundles without touching disk, acquiring locks, holding signing
/// keys, or starting background workers.
pub(crate) struct ProposalReviewView<'a> {
    pub(crate) genesis_graph: &'a ket_core::SemanticGraph,
    pub(crate) latest_graph: &'a ket_core::SemanticGraph,
    pub(crate) tracks: &'a ket_core::TrackManager,
    pub(crate) excised_patch_ids: &'a BTreeSet<String>,
    pub(crate) redaction: ket_core::RedactionRegistry,
    pub(crate) test_suites: usize,
    pub(crate) has_integration_probes: bool,
    pub(crate) witness_count: usize,
}

impl ProposalReviewView<'_> {
    fn workspace_id(&self) -> String {
        format!("ket-ws-v1:{}", self.genesis_graph.merkle_root_hex())
    }

    fn public_change(
        &self,
        p: &CausalPatch,
        eff: &access::EffectivePolicy,
    ) -> Result<(), String> {
        let visible = |node: &ket_core::SemanticNode| {
            public_node(node)
                && classify_node_read_access(node, Some(&eff.policy)) == NodeReadAccess::Full
        };
        let mut referenced = ket_lang::collect_touched_node_ids(std::slice::from_ref(p));
        for op in &p.mutates {
            ket_core::visit_graph_op_refs(op, |id| {
                referenced.insert(id.to_owned());
            });
        }
        for witness in &p.witnesses {
            referenced.extend(witness.target_nodes.iter().cloned());
            ket_core::visit_template_refs(&witness.code, |id| {
                referenced.insert(id.to_owned());
            });
        }
        if !eff.covers_patch_modules_on_graph(self.latest_graph, p)
            || p.mutates.iter().any(|op| {
                op.blob_ref().is_some()
                    || match op {
                        GraphOp::AddNode { node } => !visible(node),
                        GraphOp::MoveNode { target_module, .. } => {
                            !eff.policy.allows_read_module(target_module)
                        }
                        GraphOp::ResolveSuperposition { .. } => true,
                        _ => false,
                    }
            })
            || referenced.iter().chain(&p.read_deps).any(|id| {
                [
                    self.latest_graph.get_node(id),
                    self.genesis_graph.get_node(id),
                ]
                .into_iter()
                .flatten()
                .any(|n| !visible(n))
            })
        {
            return Err("Restricted or non-portable Proposal content".into());
        }
        super::validate_patch_paths_on_graph(self.latest_graph, p)
    }

    pub(crate) fn validate_offer(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        eff: &access::EffectivePolicy,
    ) -> Result<Review, String> {
        if data.len() > LIMIT {
            return Err("Oversized Proposal bundle".into());
        }
        let bundle: Bundle = serde_json::from_slice(data).map_err(|_| "Invalid Proposal bundle")?;
        let o = &bundle.offer;
        o.check_limits()?;
        if encode(&bundle)? != data || o.genesis != self.genesis_graph.merkle_root_hex() {
            return Err("Noncanonical bundle or unrelated genesis".into());
        }
        if eff.policy.allowed_read_modules.is_empty() {
            return Err("Bundle read access denied".into());
        }
        let keys = o.keys()?;
        let source = keys.get(&o.source).ok_or("Missing source key")?;
        if !source.verify_bytes(&o.payload()?, &bundle.signature) {
            return Err("Invalid bundle signature".into());
        }
        let mut scanned = json!(o);
        self.redaction.redact_json_value(&mut scanned);
        let text = scanned.to_string();
        if scanned != json!(o) || ket_core::redact_secret_patterns(&text) != text {
            return Err("Sensitive Proposal content".into());
        }
        let track = self
            .tracks
            .tracks
            .get(target)
            .ok_or("Unknown destination Track")?;
        let mut included = vec![];
        for (index, (id, hash)) in o.base.iter().enumerate() {
            if track.patch_ids.get(index) != Some(id)
                || self.excised_patch_ids.contains(id)
                || digest(
                    self.tracks
                        .patch_catalog
                        .get(id)
                        .ok_or("Missing shared base")?,
                )? != *hash
            {
                return Err("No matching shared base".into());
            }
            included.push(id.clone());
        }
        let mut envelopes_by_id: BTreeMap<&str, &ChangeSetEnvelope> = BTreeMap::new();
        for env in &o.change_set_envelopes {
            if envelopes_by_id.insert(env.change_set_id.as_str(), env).is_some() {
                return Err("Duplicate change-set envelope in Proposal bundle".into());
            }
        }
        let expected_repo =
            RepositoryBinding::from_genesis_root(self.genesis_graph.merkle_root_hex())
                .map_err(|e| e.to_string())?;
        let mut catalog = BTreeMap::new();
        for (id, p) in o.patch_ids.iter().zip(&o.patches) {
            if id != &p.id
                || id.is_empty()
                || included.contains(id)
                || catalog.contains_key(id)
                || p.parents
                    .iter()
                    .any(|parent| !included.contains(parent) && !catalog.contains_key(parent))
            {
                return Err("Invalid signed patch or missing causal dependency".into());
            }
            if let Some(cs_id) = o.patch_change_sets.get(id) {
                let env = envelopes_by_id
                    .get(cs_id.as_str())
                    .ok_or("Missing change-set envelope for member patch")?;
                let proof = o
                    .inclusion_proofs
                    .get(id)
                    .ok_or("Missing Merkle inclusion proof for member patch")?;
                KetWorkspaceServer::verify_external_change_set_member(
                    p,
                    env,
                    proof,
                    &expected_repo,
                    &keys,
                )?;
            } else {
                if !keys
                    .get(&p.author)
                    .is_some_and(|k| verify_patch_signature(p, k))
                {
                    return Err("Invalid signed patch or missing causal dependency".into());
                }
                let auth = p
                    .authorization
                    .as_ref()
                    .ok_or("Missing signed workspace binding")?;
                if auth.workspace_id != self.workspace_id()
                    || auth.patch_digest_sha512 != patch_digest_sha512(p)?
                    || p.co_signed
                        && !auth
                            .cosigner_id
                            .as_ref()
                            .and_then(|c| keys.get(c))
                            .is_some_and(|k| ket_crypto::verify_landing_approval(auth, k))
                {
                    return Err("Invalid source landing evidence".into());
                }
            }
            self.public_change(p, eff)?;
            catalog.insert(id.clone(), p.clone());
        }
        goals::validate_registry(
            &o.goals,
            &catalog,
            &BTreeSet::new(),
            &keys,
            &o.genesis,
            &BTreeMap::new(),
            None,
        )?;
        let base = self.tracks.materialize_graph(&included)?;
        let mut available: BTreeSet<_> = base.nodes.values().map(|n| n.id.clone()).collect();
        for patch in &o.patches {
            if patch.read_deps.iter().any(|id| !available.contains(id)) {
                return Err("Missing read dependency".into());
            }
            for op in &patch.mutates {
                match op {
                    GraphOp::AddNode { node } => {
                        available.insert(node.id.clone());
                    }
                    GraphOp::RemoveNode { node_id } if available.remove(node_id) => {}
                    _ if !available.contains(op.target_node_id()) => {
                        return Err("Missing node dependency".into())
                    }
                    _ => {}
                }
            }
        }
        let patches = o.patches.iter().collect::<Vec<_>>();
        let ids = if selection.is_empty() {
            &o.patch_ids
        } else {
            selection
        };
        let selected = external_selection(&o.goals, ids, &included, &patches, &base)?;
        if !selected.iter().map(|p| &p.id).eq(ids) {
            return Err("Select in signed order".into());
        }
        let head = self.tracks.materialize_graph(&track.patch_ids)?;
        let result = apply_patch_set(&head, &selected);
        let changed = base.diff_node_ids(&head);
        let overlaps: BTreeSet<_> = selected
            .iter()
            .flat_map(|p| &p.mutates)
            .map(GraphOp::target_node_id)
            .filter(|id| changed.contains(*id))
            .collect();
        let conflicts = result.structural_conflicts.len()
            + result.causal_conflicts.len()
            + result.superpositions.len()
            + overlaps.len();
        let slug = format!(
            "external-{}",
            &digest(&(&source.public_key_b64, &o.slug))?[..32]
        );
        let id = digest(&(target, o))?;
        let authors: Vec<_> = selected
            .iter()
            .map(|p| {
                let key = fingerprint(&o.public_keys[&p.author]);
                let cs_id = o.patch_change_sets.get(&p.id);
                json!({"patch":p.id,"author":p.author,"principal":p.principal,
                "key":key,"goal":catalog[&p.id].goal_id,"changeSetId":cs_id})
            })
            .collect();
        let hidden = [&head, &result.graph]
            .into_iter()
            .flat_map(|g| g.nodes.values())
            .filter(|n| classify_node_read_access(n, Some(&eff.policy)) != NodeReadAccess::Full)
            .map(|n| n.id.clone())
            .collect();
        let diff = diff_filtered(
            &head,
            &result.graph,
            &selected,
            &DiffQuery::default(),
            hidden,
            &|n| {
                if n.blob_ref.is_none() {
                    Ok(n.body.clone())
                } else {
                    Err("unavailable")
                }
            },
        );
        if diff.restricted_content_omitted {
            return Err("Restricted Proposal content".into());
        }
        let mut view = json!({
            "ok": true,
            "bundle": id,
            "slug": slug,
            "source": o.source,
            "sourceKey": fingerprint(&source.public_key_b64),
            "sourceProposal": o.slug,
            "sourceRevision": o.revision,
            "sourceTrack": o.base_track,
            "sharedBase": o.base,
            "target": target,
            "targetFrontier": track.frontier_label(),
            "authors": authors,
            "selection": ids,
            "diff": diff,
            "submittedWitnesses": selected.iter().flat_map(|p| &p.witnesses).collect::<Vec<_>>(),
            "conflicts": conflicts,
            "overlaps": overlaps,
            "requiredChecks": {
                "approval": track.require_approval,
                "tier": track.min_verification_tier.as_str(),
                "integrateFrom": track.integrate_from,
                "suites": self.test_suites,
                "integrationProbes": self.has_integration_probes,
                "witnesses": self.witness_count,
                "isolatedVerification": true
            }
        });
        self.redaction.redact_json_value(&mut view);
        Ok(Review {
            keys: bundle.offer.public_keys,
            view,
            selected,
            slug,
            id,
            conflicts,
        })
    }

    pub(crate) fn review_offer(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        policy: &super::CapabilityPolicy,
    ) -> Result<ReviewedOffer, String> {
        let eff = access::EffectivePolicy {
            policy: policy.clone(),
            cert: None,
        };
        let review = self.validate_offer(data, target, selection, &eff)?;
        Ok(ReviewedOffer {
            view: review.view,
            patches: review.selected,
            keys: review.keys,
        })
    }
}

pub(crate) struct Review {
    keys: BTreeMap<String, String>,
    view: Value,
    selected: Vec<CausalPatch>,
    slug: String,
    id: String,
    conflicts: usize,
}

impl KetWorkspaceServer {
    fn bundle_authority(&self) -> Result<(ActorKeyPair, access::EffectivePolicy), String> {
        let signer = self.local_signer()?;
        let (key, eff) = self
            .resolve_actor_authority(&signer.actor_id, &Value::Null)
            .map_err(|_| "Local principal lacks bundle authority")?;
        if key.public_key_b64 != signer.public_key_b64 || eff.policy.allowed_read_modules.is_empty()
        {
            return Err("Bundle read access denied".into());
        }
        Ok((signer, eff))
    }

    /// Export only signed public changes and digest references to the shared prefix.
    pub fn export_proposal(&self, slug: &str, out: &Path) -> Result<Value, String> {
        let (data, receipt) = self.signed_proposal(slug)?;
        publish(out, &data)?;
        Ok(receipt)
    }

    /// Return exactly the bytes exported for offline admission and the local receipt.
    pub fn signed_proposal(&self, slug: &str) -> Result<(Vec<u8>, Value), String> {
        let (signer, eff) = self.bundle_authority()?;
        let revision = self
            .proposal_journal
            .get(slug)
            .ok_or("Unknown Proposal")?
            .current();
        if !self.may_read_submission(revision, &eff) {
            return Err("Proposal export denied".into());
        }
        let mut actors = BTreeSet::from([signer.actor_id.clone()]);
        let mut goals = GoalRegistry::new();
        let mut patches = vec![];
        let mut change_set_envelopes: Vec<ChangeSetEnvelope> = vec![];
        let mut seen_cs_ids: BTreeSet<String> = BTreeSet::new();
        let mut inclusion_proofs: BTreeMap<String, MemberInclusionProof> = BTreeMap::new();
        let mut patch_change_sets: BTreeMap<String, String> = BTreeMap::new();
        for id in &revision.patch_ids {
            let p = &self.tracks.patch_catalog[id];
            if !self.has_active_committed_patch(id) {
                return Err("Only admitted patches can be exported".into());
            }
            actors.insert(p.author.clone());
            if let Ok(Some((_, entry))) = self.lookup_patch_membership(id) {
                if let Some(env) = entry.envelope() {
                    let (_, _, proof) = self.generate_member_inclusion_proof(id)?;
                    patch_change_sets.insert(id.clone(), env.change_set_id.clone());
                    inclusion_proofs.insert(id.clone(), proof);
                    for cosig in &env.cosignatures {
                        actors.insert(cosig.payload.cosigner_id.clone());
                    }
                    if seen_cs_ids.insert(env.change_set_id.clone()) {
                        change_set_envelopes.push(env.clone());
                    }
                }
            }
            if let Some(c) = p
                .authorization
                .as_ref()
                .and_then(|a| a.cosigner_id.as_ref())
            {
                actors.insert(c.clone());
            }
            if let Some(g) = &p.goal_id {
                let proof = self.goals.get(g).ok_or("Missing Goal")?.portable();
                actors.insert(proof.completion_actor().ok_or("Incomplete Goal")?.into());
                goals.insert(g.clone(), proof);
            }
            patches.push(p.clone());
        }
        let public_keys = actors
            .into_iter()
            .map(|id| {
                let key = self.keys.get(&id).ok_or("Missing audit key")?;
                Ok((id, key.public_key_b64.clone()))
            })
            .collect::<Result<_, String>>()?;
        let mut base = vec![];
        for id in &self
            .tracks
            .tracks
            .get(&revision.base_track)
            .ok_or("Missing Track")?
            .patch_ids
        {
            if revision.patch_ids.contains(id) {
                break;
            }
            let patch = self.tracks.patch_catalog.get(id).ok_or("Missing base")?;
            self.public_change(patch, &eff)?;
            base.push((id.clone(), digest(patch)?));
        }
        let offer_version = if change_set_envelopes.is_empty() { 1 } else { 2 };
        let offer = Offer {
            version: offer_version,
            genesis: self.genesis_graph.merkle_root_hex(),
            source: signer.actor_id.clone(),
            slug: slug.into(),
            revision: revision.revision,
            base_track: revision.base_track.clone(),
            base,
            patch_ids: revision.patch_ids.clone(),
            patches,
            public_keys,
            goals,
            change_set_envelopes,
            inclusion_proofs,
            patch_change_sets,
        };
        let signature = signer.sign_bytes(&offer.payload()?)?;
        let data = encode(&Bundle { offer, signature })?;
        let review = self.review_bytes(&data, &revision.base_track, &[])?;
        Ok((
            data,
            json!({"ok":true,"bundle":review.id,"revision":revision.revision}),
        ))
    }

    fn review_view(&self, target: &str) -> ProposalReviewView<'_> {
        ProposalReviewView {
            genesis_graph: &self.genesis_graph,
            latest_graph: &self.repo.graph,
            tracks: &self.tracks,
            excised_patch_ids: &self.excised_patch_ids,
            redaction: self.redaction_snapshot(),
            test_suites: self.tests.configured_runner_count(),
            has_integration_probes: self.tests.has_integration_probes(target),
            witness_count: self.repo.registered_witnesses.len(),
        }
    }

    fn public_change(&self, p: &CausalPatch, eff: &access::EffectivePolicy) -> Result<(), String> {
        self.review_view("").public_change(p, eff)
    }

    fn review_bytes(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
    ) -> Result<Review, String> {
        let (_, eff) = self.bundle_authority()?;
        self.validate_offer(data, target, selection, &eff)
    }

    /// Transport callers supply their authenticated and attenuated read policy.
    /// No private key, durable write or verifier is needed for this operation.
    pub fn review_bundle_for_policy(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        policy: &super::CapabilityPolicy,
    ) -> Result<Value, String> {
        let eff = access::EffectivePolicy {
            policy: policy.clone(),
            cert: None,
        };
        Ok(self.validate_offer(data, target, selection, &eff)?.view)
    }

    /// Reuse offline admission without importing foreign keys into upstream trust.
    pub fn hosted_offer(
        &self,
        data: &[u8],
        target: &str,
        policy: &super::CapabilityPolicy,
    ) -> Result<ReviewedOffer, String> {
        self.review_view(target).review_offer(data, target, &[], policy)
    }

    fn validate_offer(
        &self,
        data: &[u8],
        target: &str,
        selection: &[String],
        eff: &access::EffectivePolicy,
    ) -> Result<Review, String> {
        self.review_view(target)
            .validate_offer(data, target, selection, eff)
    }

    /// Validate and review untrusted bytes without registering objects or scheduling checks.
    pub fn review_bundle(
        &self,
        data: &[u8],
        target: &str,
        ids: &[String],
    ) -> Result<Value, String> {
        Ok(self.review_bytes(data, target, ids)?.view)
    }

    fn stage_path(&self, id: &str) -> Result<PathBuf, String> {
        if id.len() != 128 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Invalid bundle id".into());
        }
        Ok(self.store_root.join(".ket").join("offers").join(id))
    }

    pub fn import_proposal(&self, path: &Path, target: &str) -> Result<Value, String> {
        let data = read(path)?;
        let r = self.review_bytes(&data, target, &[])?;
        let file = self.stage_path(&r.id)?;
        std::fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
        if !file.exists() && publish(&file, &data).is_err() && !file.exists() {
            return Err("Cannot stage Proposal".into());
        }
        self.staged(&r.id, target, &[]).map(|review| review.view)
    }

    fn staged(&self, id: &str, target: &str, ids: &[String]) -> Result<Review, String> {
        let path = self.stage_path(id)?;
        if path.with_extension("rejected").exists() {
            return Err("Rejected bundle".into());
        }
        let r = self.review_bytes(&read(&path)?, target, ids)?;
        if r.id != id {
            return Err("Wrong destination or staged bundle".into());
        }
        Ok(r)
    }

    pub fn review_staged(&self, id: &str, target: &str, ids: &[String]) -> Result<Value, String> {
        Ok(self.staged(id, target, ids)?.view)
    }

    pub fn reject_bundle(&mut self, id: &str, target: &str) -> Result<(), String> {
        let _lock = self.lock_current()?;
        self.staged(id, target, &[])?;
        let (actor, eff) = self.bundle_authority()?;
        if !eff.policy.can_approve_proposals
            || !super::allows_pattern(&eff.policy.can_approve_tracks, target)
        {
            return Err("Missing review authority".into());
        }
        publish(
            &self.stage_path(id)?.with_extension("rejected"),
            actor.actor_id.as_bytes(),
        )
    }

    fn admit_selection(
        &mut self,
        r: &Review,
        target: &str,
        signer: &ActorKeyPair,
        provenance: &Value,
    ) -> Result<String, String> {
        if self.custom_verifier.is_some()
            || !self.external_plugins.is_empty()
            || !ket_lang::sandbox::probe_sandbox_capabilities().full_isolation()
        {
            return Err("Isolated upstream verification unavailable".into());
        }
        self.tests.require_trust()?;
        let metadata = BTreeMap::from([
            ("ket.bundle".into(), r.id.clone()),
            ("ket.provenance".into(), digest(provenance)?),
            ("ket.destination".into(), target.into()),
        ]);
        let mut patch = self.lens_patch(
            &signer.actor_id,
            "Admit signed external Proposal",
            PatchCorrelation {
                metadata,
                ..PatchCorrelation::default()
            },
            self.repo.frontier_id(),
            r.selected.iter().flat_map(|p| p.assumes.clone()).collect(),
            r.selected.iter().flat_map(|p| p.mutates.clone()).collect(),
            r.selected
                .iter()
                .flat_map(|p| p.read_deps.clone())
                .collect(),
        )?;
        for p in &r.selected {
            if !p.removed_witnesses.is_empty() {
                return Err("External changes cannot remove upstream witnesses".into());
            }
            for w in &p.witnesses {
                let mut witness = w.clone();
                witness.id = format!("bundle-{}-{}", patch.id, patch.witnesses.len());
                if self
                    .repo
                    .registered_witnesses
                    .iter()
                    .any(|existing| existing.id == witness.id)
                {
                    return Err("Upstream witness collision".into());
                }
                patch.witnesses.push(witness);
            }
        }
        let hash = patch_digest_sha512(&patch)?;
        patch.authorization.as_mut().unwrap().patch_digest_sha512 = hash;
        sign_patch(&mut patch, signer)?;
        match self.submit_lens_patch(patch, None)? {
            LensPatchOutcome::Landed { patch_id, .. } => Ok(patch_id),
            _ => Err("Upstream admission verification failed".into()),
        }
    }

    /// Admit one atomic local patch. The signed correlation commits to the original
    /// proofs, destination and ordered selection, without accepting foreign authority.
    pub fn admit_bundle(
        &mut self,
        id: &str,
        target: &str,
        ids: &[String],
        expected: Option<u64>,
    ) -> Result<Value, String> {
        self.mutate(false, |ws| {
            let r = ws.staged(id, target, ids)?;
            let (signer, eff) = ws.bundle_authority()?;
            if r.conflicts != 0
                || target == ws.default_landing_track()
                || !ws.repo.pending_patches.is_empty()
                || ws.require_explicit_goals
                || !eff.policy.can_land_lens
            {
                return Err(
                    "Cannot admit this selection under current landing policy or pending work"
                        .into(),
                );
            }
            let number = ws
                .proposal_journal
                .get(&r.slug)
                .map(|h| h.current().revision);
            if number != expected
                || number.is_some()
                    && (!ws.tracks.proposals.contains_key(&r.slug)
                        || ws.proposal_journal[&r.slug].proposer != signer.actor_id)
            {
                return Err("Closed Proposal, different owner or stale revision".into());
            }
            if let Some(history) = ws.proposal_journal.get(&r.slug) {
                history.check_source(&r.view)?;
            }
            let provenance = json!({
                "bundle": id,
                "authors": r.view["authors"],
                "sourceKey": r.view["sourceKey"],
                "source": r.view["source"],
                "sourceProposal": r.view["sourceProposal"],
                "sourceRevision": r.view["sourceRevision"],
                "target": target,
                "selection": r.view["selection"],
                "admittedBy": signer.actor_id,
            });
            let patch_id = ws.admit_selection(&r, target, &signer, &provenance)?;
            let selection = vec![patch_id];
            ws.guard_goals(&selection, target, None)?;
            let prop = ws.tracks.submit_proposal(
                &r.slug,
                vec![signer.actor_id.clone()],
                target,
                selection,
                expected,
            )?;
            ws.submit_revision(&prop, &signer.actor_id, None);
            ws.proposal_journal
                .get_mut(&r.slug)
                .unwrap()
                .record_origin(provenance);
            ws.request_integration(&prop, &eff);
            Ok(json!({
                "ok": true,
                "slug": r.slug,
                "bundle": id,
                "currentRevision": prop.revision.unwrap_or(1),
                "patchIds": prop.patch_ids,
            }))
        })
    }
}

pub(super) fn external(patches: &[CausalPatch]) -> bool {
    patches
        .iter()
        .any(|p| p.metadata.contains_key("ket.bundle"))
}

fn fingerprint(key: &str) -> String {
    hex::encode(bytes_digest(key.as_bytes()).1)
}

impl KetWorkspaceServer {
    pub(super) fn external_author(&self, ids: &[String], key: &ActorKeyPair) -> bool {
        if !ids.iter().any(|id| {
            self.tracks
                .patch_catalog
                .get(id)
                .is_some_and(|p| p.metadata.contains_key("ket.bundle"))
        }) {
            return false;
        }
        let hash = fingerprint(&key.public_key_b64);
        self.proposal_journal
            .values()
            .any(|h| h.has_external_author(ids, &hash))
    }
}
