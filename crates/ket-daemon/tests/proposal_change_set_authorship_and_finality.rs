//! End-to-end integration tests for `#394`:
//! Preserving change-set authorship, multi-level provenance, revision/context-bound approvals,
//! gate reevaluation, atomic application constraints, fine-grained vs. conservative verification,
//! failing behavioral probes, scoped visibility, and distinct local vs. hosted finality states.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    ActorType, Assumption, CausalPatch, FinalityState, GraphOp, Principal, QueryKind, Witness,
};
use ket_crypto::change_set::{
    sign_format_activation, ApplicationConstraints, ChangeSetWriteGate, FormatActivationPayload,
    IntendedMemberOperation, PersistentInvariant, PersistentInvariantKind,
    PreparedChangeSetCandidate, MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{
    sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::workspace::{ChangeSetPublicationOptions, ChangeSetPublicationOutcome};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use ket_lang::{BehavioralProbeConfig, ProbeRunnerKind};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_PATCH_SEQ: AtomicUsize = AtomicUsize::new(1);

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1_767_225_600, |d| d.as_secs())
}

fn write_three_module_ts_repo(src: &Path) {
    fs::create_dir_all(src).unwrap();
    fs::write(
        src.join("mod_a.ts"),
        "export function alpha(x: number): number { return x + 1; }\n",
    )
    .unwrap();
    fs::write(
        src.join("mod_b.ts"),
        "export function beta(x: number): number { return x + 2; }\n",
    )
    .unwrap();
    fs::write(
        src.join("mod_secret.ts"),
        "export function vault(x: number): number { return x + 99; }\n",
    )
    .unwrap();
}

struct ProposalFixture {
    _dir: tempfile::TempDir,
    _src: PathBuf,
    store: PathBuf,
    operator: ActorKeyPair,
}

impl ProposalFixture {
    fn new(activate_v2: bool) -> (Self, KetWorkspaceServer) {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let store = dir.path().join("store");
        write_three_module_ts_repo(&src);

        let mut ws = KetWorkspaceServer::new(&src, Some(store.clone()), McpProfile::Full).unwrap();
        attach_fast_ts_verifier(&mut ws);
        let operator = ActorKeyPair::generate("operator").unwrap();
        ws.keys
            .register_public_key("operator", &operator.public_key_b64);
        ws.policies
            .insert("operator".to_owned(), CapabilityPolicy::operator_full());
        ws.human_actors.insert("operator".to_owned());
        ws.trusted_cas
            .insert("operator".to_owned(), operator.public_only());
        ws.persist_all().unwrap();

        if activate_v2 {
            activate_v2_format(&mut ws, &operator);
        }

        (
            Self {
                _dir: dir,
                _src: src,
                store,
                operator,
            },
            ws,
        )
    }

    fn enroll_actor(
        &self,
        ws: &mut KetWorkspaceServer,
        actor_id: &str,
        policy: CapabilityPolicy,
        allowed_tracks: &[&str],
    ) -> (ActorKeyPair, ShortLivedCert) {
        let key = ActorKeyPair::generate(actor_id).unwrap();
        let now = now_unix();
        let cert = sign_cert(
            &self.operator,
            ShortLivedCert {
                cert_id: format!("cert-{actor_id}-1"),
                actor_id: actor_id.to_owned(),
                issuer_id: self.operator.actor_id.clone(),
                not_before: now.saturating_sub(60),
                not_after: now + 3600,
                subject_public_key_b64: key.public_key_b64.clone(),
                allowed_nodes: policy.allowed_nodes.clone(),
                scope: Some(CertScope {
                    allowed_repos: vec![ws.workspace_id()],
                    allowed_modules: vec!["*".to_owned()],
                    allowed_read_modules: policy.allowed_read_modules.clone(),
                    allowed_tracks: allowed_tracks.iter().map(|s| (*s).to_owned()).collect(),
                    can_land_lens: policy.can_land_lens,
                    can_approve_proposals: policy.can_approve_proposals,
                    can_approve_tracks: policy.can_approve_tracks.clone(),
                    can_excise_actors: policy.can_excise_actors,
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap();
        ws.keys.register_public_key(actor_id, &key.public_key_b64);
        ws.policies.insert(actor_id.to_owned(), policy);
        ws.access
            .issued_certs
            .insert(cert.cert_id.clone(), cert.clone());
        ws.access
            .active_certs
            .insert(actor_id.to_owned(), cert.cert_id.clone());
        ws.persist_all().unwrap();
        (key, cert)
    }
}

fn attach_fast_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
}

fn activate_v2_format(ws: &mut KetWorkspaceServer, operator: &ActorKeyPair) {
    let activation = sign_format_activation(
        operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: operator.actor_id.clone(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: now_unix(),
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        Some(now_unix()),
    )
    .unwrap();
}

fn signed_tool(
    ws: &mut KetWorkspaceServer,
    tool: &str,
    mut args: Value,
    signer: &ActorKeyPair,
) -> Result<Value, String> {
    if let Some(cert_id) = ws.access.active_certs.get(&signer.actor_id).cloned() {
        if let Some(cert) = ws.access.issued_certs.get(&cert_id).cloned() {
            if args["cert"].is_null() && args["approverCert"].is_null() && args["requesterCert"].is_null() {
                match tool {
                    "ket_proposal_approve" => args["approverCert"] = json!(cert),
                    "ket_excise_actor" => args["requesterCert"] = json!(cert),
                    _ => args["cert"] = json!(cert),
                }
            }
        }
    }
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool(tool, &args)?;
    if prep["ok"] != true {
        return Ok(prep);
    }
    args["prepareOnly"] = json!(false);
    if !prep["unsignedPatch"].is_null() {
        let mut patch: CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).map_err(|e| e.to_string())?;
        let sig = sign_patch(&mut patch, signer)?;
        args["clientSignature"] = json!(sig);
    } else if let Some(b64) = prep["canonicalPayloadB64"].as_str() {
        let payload = B64.decode(b64).map_err(|e| e.to_string())?;
        let sig = signer.sign_bytes(&payload)?;
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        match tool {
            "ket_proposal_approve" => args["approverSignature"] = json!(sig),
            "ket_excise_actor" => args["requesterSignature"] = json!(sig),
            _ => args["signature"] = json!(sig),
        }
    }
    ws.call_tool(tool, &args)
}

type MemberSpec = (
    String,
    String,
    Vec<String>,
    Vec<Assumption>,
    BTreeMap<String, String>,
);

#[allow(clippy::too_many_arguments)]
fn land_v2_change_set(
    ws: &mut KetWorkspaceServer,
    actor_key: &ActorKeyPair,
    actor_cert: &ShortLivedCert,
    target_track: &str,
    intent: &str,
    goal_id: Option<&str>,
    member_specs: Vec<MemberSpec>,
    persistent_invariants: Vec<PersistentInvariant>,
) -> (String, Vec<String>) {
    let base_frontier = ws.repo.frontier_id();
    let mut member_patches = Vec::with_capacity(member_specs.len());
    for (idx, (symbol, new_body, parents, assumes, metadata)) in
        member_specs.into_iter().enumerate()
    {
        let node = ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.name == symbol)
            .unwrap_or_else(|| panic!("missing symbol {symbol}"))
            .clone();
        let seq = TEST_PATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = format!("p_{}_{}_{}", seq, actor_key.actor_id, idx);
        let principal = Some(Principal {
            actor_id: actor_key.actor_id.clone(),
            actor_type: ActorType::Agent,
            delegated_by: actor_cert.issuer_id.clone(),
            session_id: None,
        });
        member_patches.push(CausalPatch {
            id: pid,
            author: actor_key.actor_id.clone(),
            intent: format!("{intent} ({symbol})"),
            goal_id: goal_id.map(str::to_owned),
            base_frontier: base_frontier.clone(),
            parents,
            assumes,
            mutates: vec![GraphOp::MutateBody {
                node_id: node.id.clone(),
                new_body,
                new_edges: node.edges.clone(),
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: vec![],
            principal,
            signature: None,
            read_deps: vec![node.id],
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
            metadata,
        });
    }

    let mut candidate = ws
        .build_change_set_candidate(
            &actor_key.actor_id,
            intent,
            goal_id.map(str::to_owned),
            BTreeMap::new(),
            &base_frontier,
            target_track,
            "immediate",
            Some(actor_cert),
            &member_patches,
            false,
        )
        .unwrap();
    if !persistent_invariants.is_empty() {
        let mut constraints = ApplicationConstraints::atomic_default(false);
        constraints.persistent_invariants = persistent_invariants;
        candidate = PreparedChangeSetCandidate::build(
            candidate.repository.clone(),
            actor_key.actor_id.clone(),
            candidate.members[0].principal.clone(),
            candidate.base_frontier.clone(),
            candidate.parents.clone(),
            candidate.intent.clone(),
            candidate.goal_id.clone(),
            candidate.metadata.clone(),
            candidate.authorization_context.clone(),
            constraints,
            candidate.members.clone(),
        )
        .unwrap();
    }

    let intended: Vec<IntendedMemberOperation> = member_patches
        .iter()
        .map(IntendedMemberOperation::from_causal_patch)
        .collect();
    let repo_binding = ws.repository_binding().unwrap();
    let (signed, binding) = candidate
        .review_and_sign_with_key(
            actor_key,
            Some(actor_cert),
            &repo_binding,
            target_track,
            &intended,
            now_unix(),
        )
        .unwrap();

    let empty_cosigners = BTreeMap::new();
    let mut opts = ChangeSetPublicationOptions::new(&empty_cosigners);
    opts.verify.expected_target_track = Some(target_track);
    opts.verify.author_cert = Some(actor_cert);
    opts.verify.expected_candidate_binding = Some(&binding);
    opts.verify.now_unix = Some(now_unix());

    let outcome = ws
        .land_signed_change_set_for_publication_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &signed,
            &opts,
        )
        .unwrap();
    match outcome {
        ChangeSetPublicationOutcome::Landed { report, .. } => {
            (report.change_set_id, report.member_patch_ids)
        }
        other => panic!("expected Landed change set, got {other:?}"),
    }
}

#[test]
fn concurrent_multi_actor_change_sets_under_shared_goal_preserve_authorship_v3_approval_and_fsck() {
    let (_default_fx, default_ws) = ProposalFixture::new(false);
    assert!(!default_ws.change_set_write_gate().is_enabled());
    assert!(!default_ws.change_set_publication_active());

    let (fx, mut ws) = ProposalFixture::new(true);
    let (alice_key, alice_cert) = fx.enroll_actor(
        &mut ws,
        "agent-alice",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );
    let (bob_key, bob_cert) = fx.enroll_actor(
        &mut ws,
        "agent-bob",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );
    let (reviewer_key, reviewer_cert) = fx.enroll_actor(
        &mut ws,
        "reviewer-carol",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );
    let alias_key = ActorKeyPair {
        actor_id: "alias-alice".to_owned(),
        algorithm: alice_key.algorithm.clone(),
        public_key_b64: alice_key.public_key_b64.clone(),
        private_key_b64: alice_key.private_key_b64.clone(),
    };
    ws.keys
        .register_public_key("alias-alice", &alias_key.public_key_b64);
    ws.policies.insert(
        "alias-alice".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let goal_id = "shared-goal-checkout";
    let (cs_alice, pids_alice) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Alice updates alpha",
        Some(goal_id),
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 10; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let (cs_bob, pids_bob) = land_v2_change_set(
        &mut ws,
        &bob_key,
        &bob_cert,
        "dev",
        "Bob updates beta",
        Some(goal_id),
        vec![(
            "beta".into(),
            "export function beta(x: number): number { return x + 20; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    assert_ne!(cs_alice, cs_bob);

    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "shared-checkout",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "goalId": goal_id,
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");
    let prop_authors = created["proposal"]["authors"].as_array().unwrap();
    assert!(prop_authors.iter().any(|a| a == "agent-alice"));
    assert!(prop_authors.iter().any(|a| a == "agent-bob"));

    let inspected = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "shared-checkout",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(inspected["ok"], true, "{inspected}");
    let levels = &inspected["reviewLevels"];
    assert_eq!(levels["changeSets"].as_array().unwrap().len(), 2);
    assert_eq!(levels["patches"].as_array().unwrap().len(), 2);
    assert_eq!(levels["changeSets"][0]["changeSetId"], cs_alice);
    assert_eq!(levels["changeSets"][0]["actor"], "agent-alice");
    assert_eq!(levels["changeSets"][0]["envelopePreserved"], true);
    assert_eq!(levels["changeSets"][1]["changeSetId"], cs_bob);
    assert_eq!(levels["changeSets"][1]["actor"], "agent-bob");
    assert_eq!(levels["changeSets"][1]["envelopePreserved"], true);
    assert_eq!(levels["proposal"]["finality"]["local"]["verifiedLocalOutcome"], "settled");
    assert_eq!(levels["proposal"]["finality"]["local"]["settledCount"], 2);
    assert_eq!(levels["proposal"]["finality"]["hostedGates"]["reviewStatus"], "pending_review");
    assert_eq!(levels["proposal"]["finality"]["excisions"]["excisedPatchIds"], json!([]));

    let status = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["changeSetSummaries"].as_array().unwrap().len(), 2);
    assert_eq!(status["patchSummaries"].as_array().unwrap().len(), 2);
    assert_eq!(status["proposalSummaries"].as_array().unwrap().len(), 1);
    assert_eq!(status["finalitySeparation"]["local"]["settledCount"], 2);
    assert_eq!(status["finalitySeparation"]["hostedGates"]["pendingReview"], 1);

    let self_approve = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "shared-checkout",
            "approverId": "agent-bob",
            "expectedRevision": 1,
        }),
        &bob_key,
    )
    .unwrap();
    assert_eq!(self_approve["ok"], false, "author self-approval must fail");

    let alias_approve = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "shared-checkout",
            "approverId": "alias-alice",
            "expectedRevision": 1,
        }),
        &alias_key,
    )
    .unwrap();
    assert_eq!(alias_approve["ok"], false, "key-alias self-approval must fail");
    assert!(
        alias_approve["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("COSIGNER_KEY_ALIAS_FORBIDDEN"),
        "{alias_approve}"
    );

    let prep_v3 = ws
        .call_tool(
            "ket_proposal_approve",
            &json!({
                "slug": "shared-checkout",
                "approverId": "reviewer-carol",
                "approverCert": reviewer_cert,
                "expectedRevision": 1,
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(prep_v3["ok"], true, "{prep_v3}");
    assert_eq!(prep_v3["approvalVersion"], 3);
    assert!(prep_v3["selectionDigestSha512"].as_str().is_some());
    assert!(prep_v3["integrationContextDigestSha512"].as_str().is_some());

    let approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "shared-checkout",
            "approverId": "reviewer-carol",
            "expectedRevision": 1,
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(approved["ok"], true, "{approved}");

    let post_inspect = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "shared-checkout",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(post_inspect["outcome"], "integrated", "{post_inspect}");
    assert!(ws.tracks.tracks["prod"].patch_ids.contains(&pids_alice[0]));
    assert!(ws.tracks.tracks["prod"].patch_ids.contains(&pids_bob[0]));

    let fsck_summary = fsck(&fx.store, false, None).unwrap();
    assert!(!fsck_summary.is_empty(), "{fsck_summary}");
}

#[test]
fn dependent_handoff_correction_and_resolution_history_stay_independently_signed() {
    let (fx, mut ws) = ProposalFixture::new(true);
    let full_land = CapabilityPolicy {
        allowed_nodes: vec!["*".into()],
        allowed_read_modules: vec!["*".into()],
        can_land_lens: true,
        ..CapabilityPolicy::default()
    };
    let (alice_key, alice_cert) =
        fx.enroll_actor(&mut ws, "agent-alice", full_land.clone(), &["dev", "prod"]);
    let (bob_key, bob_cert) =
        fx.enroll_actor(&mut ws, "agent-bob", full_land.clone(), &["dev", "prod"]);
    let (carol_key, carol_cert) =
        fx.enroll_actor(&mut ws, "agent-carol", full_land, &["dev", "prod"]);
    let (reviewer_key, _) = fx.enroll_actor(
        &mut ws,
        "reviewer-dave",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );

    let goal_id = "goal-handoff";
    let (cs_a, pids_a) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Alice core API",
        Some(goal_id),
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x * 2; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let (cs_b, pids_b) = land_v2_change_set(
        &mut ws,
        &bob_key,
        &bob_cert,
        "dev",
        "Bob dependent caller",
        Some(goal_id),
        vec![(
            "beta".into(),
            "export function beta(x: number): number { return x * 3; }".into(),
            vec![pids_a[0].clone()],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );

    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "handoff-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "changeSetIds": [cs_a, cs_b],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");

    let req_changes = signed_tool(
        &mut ws,
        "ket_proposal_review",
        json!({
            "slug": "handoff-prop",
            "actorId": "reviewer-dave",
            "expectedRevision": 1,
            "decision": "request_changes",
            "instructions": "Adjust beta multiplier to 4",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(req_changes["ok"], true, "{req_changes}");
    assert_eq!(req_changes["state"], "changes_requested");

    let (cs_fix, pids_fix) = land_v2_change_set(
        &mut ws,
        &carol_key,
        &carol_cert,
        "dev",
        "Carol correction fix",
        Some(goal_id),
        vec![(
            "beta".into(),
            "export function beta(x: number): number { return x * 4; }".into(),
            vec![pids_b[0].clone()],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );

    let revised = signed_tool(
        &mut ws,
        "ket_proposal_revise",
        json!({
            "slug": "handoff-prop",
            "actorId": "agent-alice",
            "expectedRevision": 1,
            "patchIds": [pids_a[0], pids_b[0], pids_fix[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(revised["ok"], true, "{revised}");
    assert_eq!(revised["currentRevision"], 2);

    let handoffs = revised["reviewLevels"]["proposal"]["dependencies"]["handoffEdges"]
        .as_array()
        .unwrap();
    assert!(
        handoffs
            .iter()
            .any(|e| e["fromActor"] == "agent-alice" && e["toActor"] == "agent-bob"),
        "{handoffs:?}"
    );
    assert!(
        handoffs
            .iter()
            .any(|e| e["fromActor"] == "agent-bob" && e["toActor"] == "agent-carol"),
        "{handoffs:?}"
    );

    let corrections = revised["reviewLevels"]["proposal"]["correctionHistory"]
        .as_array()
        .unwrap();
    assert_eq!(corrections.len(), 1, "{corrections:?}");
    assert_eq!(corrections[0]["actor"], "agent-carol");
    assert_eq!(corrections[0]["changeSetId"], cs_fix);
    assert_eq!(corrections[0]["independentlySigned"], true);
    assert_eq!(corrections[0]["signatureVerified"], true);

    let stale_rev_err = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "handoff-prop",
            "approverId": "reviewer-dave",
            "expectedRevision": 1,
        }),
        &reviewer_key,
    )
    .unwrap_err();
    assert!(stale_rev_err.contains("Stale proposal revision"), "{stale_rev_err}");

    let approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "handoff-prop",
            "approverId": "reviewer-dave",
            "expectedRevision": 2,
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(approved["ok"], true, "{approved}");
    let post_handoff = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "handoff-prop",
            "actorId": "reviewer-dave",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert!(
        ws.tracks.tracks["prod"].patch_ids.contains(&pids_fix[0]),
        "expected handoff-prop integrated: {post_handoff}"
    );
}

#[test]
fn scoped_visibility_hides_restricted_proposals_and_change_set_siblings() {
    let (fx, mut ws) = ProposalFixture::new(true);
    let (alice_key, alice_cert) = fx.enroll_actor(
        &mut ws,
        "agent-alice",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );
    let (restricted_key, restricted_cert) = fx.enroll_actor(
        &mut ws,
        "agent-restricted",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["mod_a".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );

    let (cs_mixed, pids_mixed) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Mixed change set",
        None,
        vec![
            (
                "alpha".into(),
                "export function alpha(x: number): number { return x + 7; }".into(),
                vec![],
                vec![],
                BTreeMap::new(),
            ),
            (
                "vault".into(),
                "export function vault(x: number): number { return x + 777; }".into(),
                vec![],
                vec![],
                BTreeMap::new(),
            ),
        ],
        vec![],
    );

    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "secret-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "changeSetIds": [cs_mixed],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");

    let denied_inspect = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "secret-prop",
            "actorId": "agent-restricted",
        }),
        &restricted_key,
    )
    .unwrap();
    assert_eq!(denied_inspect["ok"], false, "{denied_inspect}");

    let restricted_status = ws
        .call_tool(
            "ket_status",
            &json!({ "actorId": "agent-restricted", "cert": restricted_cert }),
        )
        .unwrap();
    assert_eq!(restricted_status["ok"], true, "{restricted_status}");
    assert_eq!(restricted_status["filtered"], true);
    assert_eq!(
        restricted_status["proposalSummaries"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "restricted proposal must be hidden from status"
    );
    let cs_summaries = restricted_status["changeSetSummaries"].as_array().unwrap();
    assert_eq!(cs_summaries.len(), 1);
    assert_eq!(cs_summaries[0]["memberIds"], json!([pids_mixed[0]]));
    assert!(
        cs_summaries[0].get("totalMemberCount").is_none(),
        "totalMemberCount must not leak hidden sibling count"
    );
    let restricted_text = restricted_status.to_string();
    assert!(!restricted_text.contains(&pids_mixed[1]));
    assert!(!restricted_text.contains("secret-prop"));

    let restricted_tracks = ws
        .call_tool(
            "ket_tracks",
            &json!({ "actorId": "agent-restricted", "cert": restricted_cert }),
        )
        .unwrap();
    assert_eq!(restricted_tracks["filtered"], true);
    assert_eq!(restricted_tracks["proposals"].as_array().unwrap().len(), 0);
}

#[test]
fn gate_reevaluation_invalidates_stale_approvals_on_policy_revert_excision_and_incompatible_refresh()
{
    let (fx, mut ws) = ProposalFixture::new(true);
    let full_land = CapabilityPolicy {
        allowed_nodes: vec!["*".into()],
        allowed_read_modules: vec!["*".into()],
        can_land_lens: true,
        can_approve_tracks: vec!["*".into()],
        ..CapabilityPolicy::default()
    };
    let (alice_key, alice_cert) =
        fx.enroll_actor(&mut ws, "agent-alice", full_land.clone(), &["dev", "prod"]);
    let (bob_key, bob_cert) =
        fx.enroll_actor(&mut ws, "agent-bob", full_land, &["dev", "prod"]);
    let (reviewer_key, _) = fx.enroll_actor(
        &mut ws,
        "reviewer-carol",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            can_excise_actors: true,
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );

    ws.tracks
        .tracks
        .get_mut("prod")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();

    let (cs_a, pids_a) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Alice alpha change",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 11; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let (_cs_b, pids_b) = land_v2_change_set(
        &mut ws,
        &bob_key,
        &bob_cert,
        "dev",
        "Bob beta change",
        None,
        vec![(
            "beta".into(),
            "export function beta(x: number): number { return x + 22; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );

    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "reeval-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "patchIds": [pids_a[0], pids_b[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");
    let _ = cs_a;

    let approved1 = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "reeval-prop",
            "approverId": "reviewer-carol",
            "expectedRevision": 1,
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(approved1["ok"], true, "{approved1}");
    assert_eq!(ws.tracks.proposals["reeval-prop"].approvals.len(), 1);

    let updated_track = signed_tool(
        &mut ws,
        "ket_track_update",
        json!({
            "name": "prod",
            "actorId": "operator",
            "secretScope": "secrets/prod-v2",
        }),
        &fx.operator,
    )
    .unwrap();
    assert_eq!(updated_track["ok"], true, "{updated_track}");
    assert!(
        ws.tracks.proposals["reeval-prop"].approvals.is_empty(),
        "track integration context change must invalidate stale approval"
    );

    let approved2 = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "reeval-prop",
            "approverId": "reviewer-carol",
            "expectedRevision": 1,
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(approved2["ok"], true, "{approved2}");

    let mut revert_meta = BTreeMap::new();
    revert_meta.insert("ket.revertOf".to_owned(), pids_a[0].clone());
    let _ = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        &format!("Revert {}: undo alpha", pids_a[0]),
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 1; }".into(),
            vec![pids_a[0].clone()],
            vec![],
            revert_meta,
        )],
        vec![],
    );
    assert!(
        ws.tracks.proposals["reeval-prop"].approvals.is_empty(),
        "revert targeting a proposal patch must invalidate stale approval"
    );

    let after_revert = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "reeval-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(after_revert["state"], "blocked", "{after_revert}");
    assert!(
        !after_revert["reviewLevels"]["proposal"]["conflicts"]["constraintViolations"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{after_revert}"
    );

    let excised = signed_tool(
        &mut ws,
        "ket_excise_actor",
        json!({
            "actorId": "agent-bob",
            "requesterId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(excised["ok"], true, "{excised}");

    let after_excise = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "reeval-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(
        after_excise["reviewLevels"]["proposal"]["finality"]["excisions"]["excisedPatchIds"],
        json!([pids_b[0]])
    );
    assert_eq!(
        after_excise["reviewLevels"]["proposal"]["finality"]["excisions"]
            ["survivingSubsetRequiresReapproval"],
        true
    );
}

#[test]
fn atomic_constraints_persistent_invariants_and_strict_subset_authorization_are_enforced() {
    let (fx, mut ws) = ProposalFixture::new(true);
    let (alice_key, alice_cert) = fx.enroll_actor(
        &mut ws,
        "agent-alice",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            can_approve_tracks: vec!["staging".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "staging", "prod"],
    );
    let (reviewer_key, _) = fx.enroll_actor(
        &mut ws,
        "reviewer-carol",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["staging".into(), "prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "staging", "prod"],
    );

    let alpha_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "alpha")
        .unwrap()
        .id
        .clone();
    let beta_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "beta")
        .unwrap()
        .id
        .clone();

    let (_cs_inv, pids_inv) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Co-dependent API migration",
        None,
        vec![
            (
                "alpha".into(),
                "export function alpha(x: number): number { return x + 100; }".into(),
                vec![],
                vec![],
                BTreeMap::new(),
            ),
            (
                "beta".into(),
                "export function beta(x: number): number { return x + 200; }".into(),
                vec![],
                vec![],
                BTreeMap::new(),
            ),
        ],
        vec![PersistentInvariant {
            description: Some("alpha and beta must migrate together".into()),
            id: "inv-api-migration".into(),
            kind: PersistentInvariantKind::ApiMigration,
            target_nodes: vec![alpha_id, beta_id],
        }],
    );

    let partial_inv = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "bad-partial-inv",
            "actorId": "agent-alice",
            "baseTrack": "staging",
            "patchIds": [pids_inv[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(partial_inv["ok"], true, "{partial_inv}");

    let bad_integrate = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "bad-partial-inv",
            "toTrack": "staging",
            "integratedBy": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(bad_integrate["ok"], false, "{bad_integrate}");
    assert!(
        bad_integrate["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("inv-api-migration"),
        "{bad_integrate}"
    );

    let (_cs_indep, pids_indep) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Independent siblings",
        None,
        vec![
            (
                "alpha".into(),
                "export function alpha(x: number): number { return x + 101; }".into(),
                vec![pids_inv[0].clone()],
                vec![],
                BTreeMap::new(),
            ),
            (
                "beta".into(),
                "export function beta(x: number): number { return x + 201; }".into(),
                vec![pids_inv[1].clone()],
                vec![],
                BTreeMap::new(),
            ),
        ],
        vec![],
    );

    let subset_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "subset-staging",
            "actorId": "agent-alice",
            "baseTrack": "staging",
            "patchIds": [pids_inv[0], pids_inv[1], pids_indep[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(subset_prop["ok"], true, "{subset_prop}");

    let inspected = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "subset-staging",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(inspected["outcome"], "open", "strict subset must not auto-integrate without approval");
    assert_eq!(
        inspected["reviewLevels"]["proposal"]["subsetAuthorizationRequired"],
        true
    );

    let unapproved_integrate = signed_tool(
        &mut ws,
        "ket_integrate",
        json!({
            "proposalSlug": "subset-staging",
            "toTrack": "staging",
            "integratedBy": "agent-alice",
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(
        unapproved_integrate["ok"], false,
        "strict subset must require independent v3 approval even on approval-free track"
    );

    let approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "subset-staging",
            "approverId": "reviewer-carol",
            "targetTrack": "staging",
            "expectedRevision": 1,
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(approved["ok"], true, "{approved}");
    let post_subset = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "subset-staging",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert!(
        ws.tracks.tracks["staging"].patch_ids.contains(&pids_indep[0]),
        "expected subset-staging integrated: {post_subset}"
    );
    assert!(!ws.tracks.tracks["staging"].patch_ids.contains(&pids_indep[1]));
}

#[test]
fn failing_behavioral_probe_blocks_hosted_track_gate_while_keeping_local_finality_settled() {
    let (fx, mut ws) = ProposalFixture::new(true);
    let (alice_key, alice_cert) = fx.enroll_actor(
        &mut ws,
        "agent-alice",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );
    let (reviewer_key, _) = fx.enroll_actor(
        &mut ws,
        "reviewer-carol",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );

    let alpha_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "alpha")
        .unwrap()
        .id
        .clone();
    let beta_id = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "beta")
        .unwrap()
        .id
        .clone();
    ws.repo.registered_witnesses.register(Witness {
        id: "w_alpha".into(),
        description: "alpha sanity".into(),
        target_nodes: vec![alpha_id.clone()],
        code: "console.log('ok');".into(),
    });
    ws.repo.registered_witnesses.register(Witness {
        id: "w_beta".into(),
        description: "beta sanity".into(),
        target_nodes: vec![beta_id],
        code: "console.log('ok');".into(),
    });

    ws.unsafe_unsandboxed_witnesses = true;
    std::env::set_var("KET_TRUST_PROJECT_RUNNERS", "1");
    ws.tests.behavioral_probes.push(BehavioralProbeConfig {
        id: "prod-invariant-probe".into(),
        kind: ProbeRunnerKind::Json,
        command: vec![
            "python3".into(),
            "-c".into(),
            r#"import json, sys; print(json.dumps({"passed": False, "counterexample": {"tool": "custom-json", "property": "no_negative_balance", "failingInput": "x=-1", "steps": ["init", "withdraw(-1)"]}})); sys.exit(1)"#.into(),
        ],
        timeout_ms: Some(15_000),
        run_as_background_probe: false,
        require_on_integrate_tracks: vec!["prod".into()],
        allow_cache: false,
        ..BehavioralProbeConfig::default()
    });
    ws.persist_all().unwrap();

    let (_cs_local, pids_local) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Local verified change on dev",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 42; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    assert_eq!(
        ws.finality.records.get(&pids_local[0]).map(|r| &r.state),
        Some(&FinalityState::Settled)
    );

    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "probe-fail-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "patchIds": [pids_local[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");

    let inspected = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "probe-fail-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(inspected["outcome"], "open", "{inspected}");
    assert_eq!(inspected["verification"], "checks_failed", "{inspected}");
    assert_eq!(
        inspected["counterexample"]["propertyName"],
        "no_negative_balance",
        "{inspected}"
    );
    assert_eq!(
        inspected["verificationScope"]["mode"],
        "fine_grained_affected",
        "{inspected}"
    );
    assert_eq!(
        inspected["finality"]["local"]["verifiedLocalOutcome"],
        "settled"
    );
    assert_eq!(
        inspected["finality"]["hostedGates"]["verificationStatus"],
        "checks_failed"
    );
    assert!(
        !ws.tracks.tracks["prod"].patch_ids.contains(&pids_local[0]),
        "failing prod behavioral probe must not advance prod frontier"
    );

    let (_cs_uncertain, pids_uncertain) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Uncertain query assumption change",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 43; }".into(),
            vec![pids_local[0].clone()],
            vec![Assumption::Query {
                query: QueryKind::ModuleNodes,
                target: "mod_a".into(),
                expected_node_ids: vec![alpha_id],
            }],
            BTreeMap::new(),
        )],
        vec![],
    );
    let created_uncertain = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "uncertain-fallback-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "patchIds": [pids_local[0], pids_uncertain[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created_uncertain["ok"], true, "{created_uncertain}");
    let inspected_uncertain = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "uncertain-fallback-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(
        inspected_uncertain["verificationScope"]["mode"],
        "conservative_fallback",
        "{inspected_uncertain}"
    );
    assert_eq!(
        inspected_uncertain["verificationScope"]["conservativeFallback"],
        true
    );
}

#[test]
fn client_events_preserve_pending_review_and_legacy_finality_states() {
    let (fx, mut ws) = ProposalFixture::new(true);
    let (alice_key, alice_cert) = fx.enroll_actor(
        &mut ws,
        "agent-alice",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_land_lens: true,
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );
    let (reviewer_key, _) = fx.enroll_actor(
        &mut ws,
        "reviewer-carol",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );

    let (_cs, pids) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Legacy finality event test",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 5; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );

    let mut legacy_prev = ws.finality.clone();
    legacy_prev.mark_tentative(&pids[0]);
    let events = ket_daemon::workspace::finality_events(&legacy_prev, &ws.finality);
    assert!(
        events
            .iter()
            .any(|(kind, _)| *kind == ket_core::event_types::FINALITY_SETTLED),
        "legacy tentative -> settled transition must emit finality.settled"
    );
    let mut rolled = ws.finality.clone();
    rolled.roll_back(&pids[0], "legacy probe failed", None);
    let rb_events = ket_daemon::workspace::finality_events(&legacy_prev, &rolled);
    assert!(
        rb_events
            .iter()
            .any(|(kind, _)| *kind == ket_core::event_types::FINALITY_ROLLED_BACK),
        "legacy tentative -> rolled_back transition must emit finality.rolled_back"
    );

    ws.finality.mark_tentative(&pids[0]);
    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "pending-review-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "patchIds": [pids[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");

    let inspected = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "pending-review-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(
        inspected["finality"]["local"]["legacyTentativePresent"],
        true
    );
    assert_eq!(
        inspected["finality"]["hostedGates"]["reviewStatus"],
        "pending_review"
    );
    let evs = inspected["events"].as_array().unwrap();
    assert!(
        evs.iter()
            .any(|e| e["payload"]["reviewStatus"] == "pending_review"
                && e["payload"]["finalitySeparation"]["legacyTentativePresent"] == true),
        "{evs:?}"
    );

    let status = ws.call_tool("ket_status", &json!({})).unwrap();
    assert_eq!(status["finalitySeparation"]["local"]["legacyTentativePresent"], true);
    assert_eq!(status["finalitySeparation"]["hostedGates"]["pendingReview"], 1);
}

#[test]
fn automated_refresh_conflict_resolution_and_offline_v2_bundle_preserve_authorship_and_invalidate_stale_approvals() {
    let (fx, mut ws) = ProposalFixture::new(true);
    let full_land = CapabilityPolicy {
        allowed_nodes: vec!["*".into()],
        allowed_read_modules: vec!["*".into()],
        can_land_lens: true,
        can_approve_tracks: vec!["prod".into()],
        ..CapabilityPolicy::default()
    };
    let (alice_key, alice_cert) =
        fx.enroll_actor(&mut ws, "agent-alice", full_land.clone(), &["dev", "prod"]);
    let (bob_key, bob_cert) =
        fx.enroll_actor(&mut ws, "agent-bob", full_land.clone(), &["dev", "prod"]);
    let (resolver_key, resolver_cert) =
        fx.enroll_actor(&mut ws, "agent-resolver", full_land, &["dev", "prod"]);
    let (reviewer_key, _) = fx.enroll_actor(
        &mut ws,
        "reviewer-carol",
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allowed_read_modules: vec!["*".into()],
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".into()],
            ..CapabilityPolicy::default()
        },
        &["dev", "prod"],
    );

    ws.tracks
        .tracks
        .get_mut("prod")
        .unwrap()
        .min_verification_tier = ket_core::VerificationTier::RunnerAttested;
    ws.tracks_config = Some(ws.tracks.to_config());
    ws.persist_all().unwrap();

    let (cs_alice, pids_alice) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Alice alpha feature",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 50; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let created = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "refresh-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "changeSetIds": [cs_alice],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(created["ok"], true, "{created}");

    let approved = signed_tool(
        &mut ws,
        "ket_proposal_approve",
        json!({
            "slug": "refresh-prop",
            "approverId": "reviewer-carol",
            "expectedRevision": 1,
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(approved["ok"], true, "{approved}");
    assert_eq!(ws.tracks.proposals["refresh-prop"].approvals.len(), 1);

    let (_cs_unrelated, pids_unrelated) = land_v2_change_set(
        &mut ws,
        &bob_key,
        &bob_cert,
        "dev",
        "Bob unrelated beta hotfix",
        None,
        vec![(
            "beta".into(),
            "export function beta(x: number): number { return x + 99; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let mut hotfix_patch = ws.tracks.patch_catalog[&pids_unrelated[0]].clone();
    hotfix_patch.co_signed = true;
    ws.tracks.land_in_track("prod", hotfix_patch).unwrap();
    assert_eq!(ws.tracks.proposals["refresh-prop"].rebase_count, 1);
    assert!(ws.tracks.proposals["refresh-prop"].clean);

    let inspected_compat = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "refresh-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(
        inspected_compat["finality"]["hostedGates"]["approved"], true,
        "compatible unrelated advance on prod preserves eligible review until context or dependency changes: {inspected_compat}"
    );

    let (_cs_conflict, pids_conflict) = land_v2_change_set(
        &mut ws,
        &bob_key,
        &bob_cert,
        "dev",
        "Bob conflicting alpha hotfix on prod",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 500; }".into(),
            vec![pids_alice[0].clone()],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let mut conflict_patch = ws.tracks.patch_catalog[&pids_conflict[0]].clone();
    conflict_patch.parents.clear();
    conflict_patch.co_signed = true;
    ws.tracks.patch_catalog.insert(conflict_patch.id.clone(), conflict_patch.clone());
    ws.tracks.land_in_track("prod", conflict_patch).unwrap();
    assert_eq!(ws.tracks.proposals["refresh-prop"].rebase_count, 2);

    let inspected_incompat = signed_tool(
        &mut ws,
        "ket_proposal_inspect",
        json!({
            "slug": "refresh-prop",
            "actorId": "reviewer-carol",
        }),
        &reviewer_key,
    )
    .unwrap();
    assert_eq!(
        inspected_incompat["finality"]["hostedGates"]["approved"], false,
        "non-commuting advance on prod must invalidate stale approval: {inspected_incompat}"
    );
    assert_eq!(
        inspected_incompat["finality"]["hostedGates"]["reviewStatus"],
        "pending_review"
    );

    let alpha_node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "alpha")
        .unwrap()
        .clone();
    let stale_pid = format!("p_{}_stale", TEST_PATCH_SEQ.fetch_add(1, Ordering::Relaxed));
    let stale_patch = CausalPatch {
        id: stale_pid,
        author: bob_key.actor_id.clone(),
        intent: "Stale concurrent edit on alpha".into(),
        goal_id: None,
        base_frontier: "F0".into(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: alpha_node.id.clone(),
            new_body: "export function alpha(x: number): number { return x + 525; }".into(),
            new_edges: alpha_node.edges.clone(),
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: bob_key.actor_id.clone(),
            actor_type: ActorType::Agent,
            delegated_by: bob_cert.issuer_id.clone(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![alpha_node.id.clone()],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    let stale_cand = ws
        .build_change_set_candidate(
            &bob_key.actor_id,
            "Stale concurrent edit on alpha",
            None,
            BTreeMap::new(),
            "F0",
            "dev",
            "immediate",
            Some(&bob_cert),
            std::slice::from_ref(&stale_patch),
            false,
        )
        .unwrap();
    let stale_intended = vec![IntendedMemberOperation::from_causal_patch(&stale_patch)];
    let repo_binding = ws.repository_binding().unwrap();
    let (stale_signed, stale_binding) = stale_cand
        .review_and_sign_with_key(
            &bob_key,
            Some(&bob_cert),
            &repo_binding,
            "dev",
            &stale_intended,
            now_unix(),
        )
        .unwrap();
    let empty_cosigners = BTreeMap::new();
    let mut stale_opts = ChangeSetPublicationOptions::new(&empty_cosigners);
    stale_opts.verify.expected_target_track = Some("dev");
    stale_opts.verify.author_cert = Some(&bob_cert);
    stale_opts.verify.expected_candidate_binding = Some(&stale_binding);
    stale_opts.verify.now_unix = Some(now_unix());
    let sup_outcome = ws
        .land_signed_change_set_for_publication_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &stale_signed,
            &stale_opts,
        )
        .unwrap();
    let supersedes = match sup_outcome {
        ChangeSetPublicationOutcome::Superposition { superpositions, .. } => {
            assert!(!superpositions.is_empty());
            superpositions[0]
                .variants
                .iter()
                .map(|v| v.patch_id.clone())
                .collect::<Vec<_>>()
        }
        other => panic!("expected Superposition on stale concurrent edit, got {other:?}"),
    };

    let base_frontier = ws.repo.frontier_id();
    let res_pid = format!("p_{}_res", TEST_PATCH_SEQ.fetch_add(1, Ordering::Relaxed));
    let mut res_parents = supersedes.clone();
    if !res_parents.contains(&pids_alice[0]) {
        res_parents.push(pids_alice[0].clone());
    }
    let res_patch = CausalPatch {
        id: res_pid.clone(),
        author: resolver_key.actor_id.clone(),
        intent: "Resolve superposition on alpha".into(),
        goal_id: None,
        base_frontier: base_frontier.clone(),
        parents: res_parents,
        assumes: vec![],
        mutates: vec![GraphOp::ResolveSuperposition {
            node_id: alpha_node.id.clone(),
            supersedes,
            unified_contract: alpha_node.contract.clone(),
            unified_body: "export function alpha(x: number): number { return x + 550; }".into(),
            unified_edges: alpha_node.edges.clone(),
            unified_symbol_spans: None,
            unified_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: resolver_key.actor_id.clone(),
            actor_type: ActorType::Agent,
            delegated_by: resolver_cert.issuer_id.clone(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![alpha_node.id],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    let res_cand = ws
        .build_change_set_candidate(
            &resolver_key.actor_id,
            "Resolve superposition on alpha",
            None,
            BTreeMap::new(),
            &base_frontier,
            "dev",
            "immediate",
            Some(&resolver_cert),
            std::slice::from_ref(&res_patch),
            false,
        )
        .unwrap();
    let res_intended = vec![IntendedMemberOperation::from_causal_patch(&res_patch)];
    let repo_binding = ws.repository_binding().unwrap();
    let (res_signed, res_binding) = res_cand
        .review_and_sign_with_key(
            &resolver_key,
            Some(&resolver_cert),
            &repo_binding,
            "dev",
            &res_intended,
            now_unix(),
        )
        .unwrap();
    let empty_cosigners = BTreeMap::new();
    let mut opts = ChangeSetPublicationOptions::new(&empty_cosigners);
    opts.verify.expected_target_track = Some("dev");
    opts.verify.author_cert = Some(&resolver_cert);
    opts.verify.expected_candidate_binding = Some(&res_binding);
    opts.verify.now_unix = Some(now_unix());
    let outcome = ws
        .land_signed_change_set_for_publication_with_gate(
            ChangeSetWriteGate::with_writes_enabled(true),
            &res_signed,
            &opts,
        )
        .unwrap();
    let res_cs_id = match outcome {
        ChangeSetPublicationOutcome::Landed { report, .. } => report.change_set_id,
        other => panic!("expected Landed resolution change set, got {other:?}"),
    };

    let revised_res = signed_tool(
        &mut ws,
        "ket_proposal_revise",
        json!({
            "slug": "refresh-prop",
            "actorId": "agent-alice",
            "expectedRevision": 1,
            "patchIds": [pids_alice[0], res_pid],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(revised_res["ok"], true, "{revised_res}");
    let resolutions = revised_res["reviewLevels"]["proposal"]["resolutionHistory"]
        .as_array()
        .unwrap();
    assert_eq!(resolutions.len(), 1, "{resolutions:?}");
    assert_eq!(resolutions[0]["actor"], "agent-resolver");
    assert_eq!(resolutions[0]["changeSetId"], res_cs_id);
    assert_eq!(resolutions[0]["independentlySigned"], true);
    assert_eq!(resolutions[0]["signatureVerified"], true);

    let (cs_export_a, pids_export_a) = land_v2_change_set(
        &mut ws,
        &alice_key,
        &alice_cert,
        "dev",
        "Exportable alpha change",
        None,
        vec![(
            "alpha".into(),
            "export function alpha(x: number): number { return x + 600; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let (cs_export_b, pids_export_b) = land_v2_change_set(
        &mut ws,
        &bob_key,
        &bob_cert,
        "dev",
        "Exportable beta change",
        None,
        vec![(
            "beta".into(),
            "export function beta(x: number): number { return x + 601; }".into(),
            vec![],
            vec![],
            BTreeMap::new(),
        )],
        vec![],
    );
    let export_prop = signed_tool(
        &mut ws,
        "ket_proposal_create",
        json!({
            "slug": "export-v2-prop",
            "actorId": "agent-alice",
            "baseTrack": "prod",
            "patchIds": [pids_export_a[0], pids_export_b[0]],
        }),
        &alice_key,
    )
    .unwrap();
    assert_eq!(export_prop["ok"], true, "{export_prop}");

    let key_home = tempfile::tempdir().unwrap();
    let operator_key_path = key_home.path().join("operator.json");
    fs::write(
        &operator_key_path,
        serde_json::to_vec(&fx.operator).unwrap(),
    )
    .unwrap();
    std::env::set_var("KET_SIGNING_KEY", &operator_key_path);
    let signed_res = ws.signed_proposal("export-v2-prop");
    std::env::remove_var("KET_SIGNING_KEY");
    let (bundle_bytes, receipt) = signed_res.unwrap();
    assert_eq!(receipt["ok"], true);
    let reviewed = ws
        .review_bundle_for_policy(
            &bundle_bytes,
            "prod",
            &[],
            &CapabilityPolicy::operator_full(),
        )
        .unwrap();
    assert_eq!(reviewed["ok"], true, "{reviewed}");
    let bundle_authors = reviewed["authors"].as_array().unwrap();
    assert_eq!(bundle_authors.len(), 2, "{bundle_authors:?}");
    assert_eq!(bundle_authors[0]["changeSetId"], cs_export_a);
    assert_eq!(bundle_authors[1]["changeSetId"], cs_export_b);
}
