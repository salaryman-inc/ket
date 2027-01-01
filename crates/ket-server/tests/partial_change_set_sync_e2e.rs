//! End-to-end HTTP integration tests for `KetKeep` (`ket-server`) partial change-set sync
//! and independent v2 acceptance (`salaryman-inc/ket#395`):
//! - Independent server verification of mixed v1/v2 `ket-sync-v2:` pushes, rejecting forged
//!   signatures, cross-author members, capability smuggling, self-cosigning, unsupported protocol
//!   versions, and monotonic `FormatActivationRecord` downgrades.
//! - Authenticated restricted-visibility partial sync over `POST /v1/repos/{org}/{repo}/sync/partial`
//!   with both `X-Ket-Cert` `PoP` and bearer tokens, direct `/sync/objects/{hash}` denial on restricted
//!   v2 entries, zero leakage of restricted sibling names/patchIds/payloads/secrets, header privacy
//!   hygiene & disclosure policy rejection, stale/expired/revoked credential rejection, duplicate
//!   delivery idempotency, signed excision & revert preservation, and full-vs-partial parity!

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    ActorType, ConfidentialityMode, Contract, GraphOp, NodeKind, Principal, SecretValueKind,
    SemanticNode,
};
use ket_crypto::change_set::{
    cosign_change_set, encode_audit_log_object, member_patch_digest_hex, sign_change_set,
    sign_format_activation, verify_mixed_audit_log_integrity, ApplicationConstraints,
    AuthorizationContext, ChangeSetBuildParams, ChangeSetReplayGuard, ChangeSetWriteGate,
    FormatActivationPayload, MemberPatchPayload, ReplayPolicy, SignedChangeSet,
    MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{
    sign_cert, sign_cert_pop_request, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy,
    CertScope, OrgCapabilityPolicy, ShortLivedCert,
};
use ket_daemon::remote::change_set::{
    compare_full_and_partial_authorized_state, pull_partial_url, PartialChangeSetSyncRequest,
    PartialSyncDisclosurePolicy,
};
use ket_daemon::remote::{
    self, ExcisionSyncRecord, RemoteAuth, SyncHead, SyncInventory, SyncPushRequest,
};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile, SetSecretRequest};
use ket_workspace::WorkspaceChangeSetPublishOptions;
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_idle_connections(0)
        .build()
        .into()
}

fn apply_pop_headers<B>(
    mut req: ureq::RequestBuilder<B>,
    cert: &ShortLivedCert,
    key: &ActorKeyPair,
    method: &str,
    path_and_query: &str,
    body: &[u8],
    nonce: &str,
) -> ureq::RequestBuilder<B> {
    let ts = unix_now();
    let sig = sign_cert_pop_request(key, cert, method, path_and_query, body, ts, nonce).unwrap();
    let cert_b64 = B64.encode(serde_json::to_vec(cert).unwrap());
    req = req
        .header("X-Ket-Cert", &cert_b64)
        .header("X-Ket-Cert-Timestamp", &ts.to_string())
        .header("X-Ket-Cert-Nonce", nonce)
        .header("X-Ket-Cert-Signature", &sig);
    req
}

fn start_server_with_repo(
    admin_token: &str,
    org: &str,
    repo: &str,
) -> (tempfile::TempDir, KetServerHandle, ActorKeyPair, String) {
    let srv_dir = tempdir().unwrap();
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
    let ca_kp = cfg.ca_keys.clone();
    let server = KetServerHandle::start(cfg).unwrap();
    let base_url = server.addr.clone();
    let agent = http_agent();

    let org_policy = OrgCapabilityPolicy::new(org, CapabilityPolicy::operator_full());
    let create_org = agent
        .post(format!("{base_url}/v1/orgs"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "orgId": org,
            "displayName": "Acme Corp",
            "policy": org_policy,
        }))
        .unwrap();
    assert_eq!(create_org.status().as_u16(), 201);

    let create_repo = agent
        .post(format!("{base_url}/v1/orgs/{org}/repos"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({ "repo": repo }))
        .unwrap();
    assert_eq!(create_repo.status().as_u16(), 201);

    (srv_dir, server, ca_kp, base_url)
}

fn enroll_actor(
    agent: &ureq::Agent,
    base_url: &str,
    admin_token: &str,
    org: &str,
    repo: &str,
    kp: &ActorKeyPair,
    policy: &CapabilityPolicy,
) {
    let resp = agent
        .post(format!("{base_url}/v1/repos/{org}/{repo}/actors"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": kp.actor_id,
            "publicKeyB64": kp.public_key_b64,
            "policy": policy,
        }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
}

#[allow(clippy::too_many_arguments)]
fn issue_token(
    agent: &ureq::Agent,
    base_url: &str,
    admin_token: &str,
    org: &str,
    repo: &str,
    actor_id: &str,
    can_write: bool,
    can_manage_policy: bool,
) -> String {
    let mut resp = agent
        .post(format!("{base_url}/v1/repos/{org}/{repo}/tokens"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "actorId": actor_id,
            "canWrite": can_write,
            "canManagePolicy": can_manage_policy,
        }))
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let body: Value = resp.body_mut().read_json().unwrap();
    body["token"].as_str().unwrap().to_string()
}

fn find_node(ws: &KetWorkspaceServer, module: &str, name: &str) -> String {
    ws.repo
        .graph
        .nodes
        .values()
        .find(|n| n.module == module && n.name == name)
        .unwrap_or_else(|| panic!("missing node {module}::{name}"))
        .id
        .clone()
}

fn activate_v2(ws: &mut KetWorkspaceServer, operator: &ActorKeyPair) {
    let activation = sign_format_activation(
        operator,
        FormatActivationPayload {
            activation_log_index: ws.audit_entry_count() as u64,
            authorized_by: operator.actor_id.clone(),
            min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
            prev_tip_hash_sha512: ws.audit_tip_hash(),
            protocol_version: PROTOCOL_VERSION,
            repository_workspace_id: ws.workspace_id(),
            timestamp: unix_now(),
        },
    )
    .unwrap();
    ws.activate_change_set_format_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        activation,
        None,
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn make_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
    node_id: &str,
    new_body: &str,
    co_signed: bool,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: vec![],
        author: author.into(),
        base_frontier: base_frontier.into(),
        co_signed,
        goal_id: None,
        intent: format!("member {patch_id}"),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.into(),
            new_body: new_body.into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents,
        patch_id: patch_id.into(),
        principal: Some(Principal {
            actor_id: author.into(),
            actor_type: ActorType::Human,
            delegated_by: "ket-operator".into(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![],
        removed_witnesses: vec![],
        witnesses: vec![],
    }
}

fn build_signed_cs_with_parents(
    ws: &KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    metadata: BTreeMap<String, String>,
    parents: Vec<String>,
    members: Vec<MemberPatchPayload>,
    cosigner: Option<&ActorKeyPair>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let any_cosign = members.iter().any(|m| m.co_signed) || cosigner.is_some();
    let params = ChangeSetBuildParams {
        application_constraints: ApplicationConstraints::atomic_default(any_cosign),
        author: author.actor_id.clone(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: ws.default_landing_track(),
        },
        base_frontier,
        goal_id: None,
        intent: intent.into(),
        metadata,
        parents,
        principal: Some(Principal {
            actor_id: author.actor_id.clone(),
            actor_type: ActorType::Human,
            delegated_by: "ket-operator".into(),
            session_id: None,
        }),
        repository: ws.repository_binding().unwrap(),
    };
    let mut signed = sign_change_set(author, &params, members).unwrap();
    if let Some(co) = cosigner {
        let cosig = cosign_change_set(
            co,
            &signed.envelope,
            None,
            &["effects", "track_landing"],
        )
        .unwrap();
        signed.envelope.cosignatures.push(cosig);
    }
    signed
}

fn build_signed_cs(
    ws: &KetWorkspaceServer,
    author: &ActorKeyPair,
    intent: &str,
    metadata: BTreeMap<String, String>,
    members: Vec<MemberPatchPayload>,
    cosigner: Option<&ActorKeyPair>,
) -> SignedChangeSet {
    let base_frontier = ws.repo.frontier_id();
    let parents = ws.repo.causal_heads_at(&base_frontier);
    build_signed_cs_with_parents(ws, author, intent, metadata, parents, members, cosigner)
}

fn publish_cs(ws: &mut KetWorkspaceServer, signed: &SignedChangeSet) {
    let cosigner_certs = BTreeMap::new();
    let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
    opts.verify.replay_policy = ReplayPolicy::AllowIdempotentSameChangeSet;
    let guard = ChangeSetReplayGuard::default();
    ws.publish_signed_change_set_with_gate(
        ChangeSetWriteGate::with_writes_enabled(true),
        signed,
        &opts,
        &guard,
        None,
    )
    .unwrap();
}

#[test]
fn ketkeep_independently_accepts_v2_change_sets_and_rejects_forgeries_smuggling_and_downgrades() {
    let admin_token = "issue-395-admin-token-1";
    let (_srv_dir, server, ca_kp, base_url) =
        start_server_with_repo(admin_token, "acme", "core");
    let agent = http_agent();
    let repo_url = format!("{base_url}/v1/repos/acme/core");

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("api.ts"), "export function greet(): string { return 'hi'; }\n").unwrap();
    fs::write(root.join("priv.ts"), "export function privOp(): number { return 1; }\n").unwrap();

    let (_, _, alice) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let limited = ActorKeyPair::generate("limited").unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
        .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws.add_trusted_ca(&ca_kp);
    ws.keys.register_public_key("bob", &bob.public_key_b64);
    ws.keys
        .register_public_key("limited", &limited.public_key_b64);
    ws.policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    ws.policies
        .insert("limited".into(), CapabilityPolicy::operator_full());
    ws.human_actors.insert("bob".into());
    ws.human_actors.insert("limited".into());
    ws.persist_all().unwrap();

    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "core",
        &alice,
        &CapabilityPolicy::operator_full(),
    );
    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "core",
        &bob,
        &CapabilityPolicy::operator_full(),
    );
    // On KetKeep, `limited` is NOT allowed to mutate `priv.ts` (allowed_nodes restricts it to `fn_api_*`).
    let limited_server_pol = CapabilityPolicy {
        can_sync_remote: true,
        allowed_nodes: vec!["fn_api_*".into()],
        ..CapabilityPolicy::default()
    };
    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "core",
        &limited,
        &limited_server_pol,
    );

    let alice_tok = issue_token(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "core",
        "alice",
        true,
        true,
    );
    let alice_auth = RemoteAuth::bearer(&alice_tok);

    // 1. Legacy v1 patch -> push v1 -> activate v2 -> publish multi-patch v2 change set -> push v2!
    let api_id = find_node(&ws, "api", "greet");
    let priv_id = find_node(&ws, "priv", "privOp");
    ws.land_ops_patch_with_signer(
        "alice",
        "v1 initial edit",
        ws.repo.frontier_id(),
        vec![],
        vec![GraphOp::MutateBody {
            node_id: api_id.clone(),
            new_body: "export function greet(): string { return 'v1'; }".into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        Some(&alice),
    )
    .unwrap();
    let p1 = remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    assert_eq!(p1.new_entries, 1);

    activate_v2(&mut ws, &alice);
    let base_f = ws.repo.frontier_id();
    let m0 = make_member(
        "p_srv_v2_0",
        "alice",
        &base_f,
        vec![],
        &api_id,
        "export function greet(): string { return 'v2'; }",
        false,
    );
    let m1 = make_member(
        "p_srv_v2_1",
        "alice",
        &base_f,
        vec![],
        &priv_id,
        "export function privOp(): number { return 2; }",
        true,
    );
    let cs = build_signed_cs(&ws, &alice, "Co-signed v2 landing", BTreeMap::new(), vec![m0, m1], Some(&bob));
    publish_cs(&mut ws, &cs);

    let p2 = remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    assert_eq!(p2.new_entries, 1);

    // Duplicate push is idempotent.
    let p2_dup = remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    assert_eq!(p2_dup.new_entries, 0);

    // Pull into fresh replica over HTTP and verify full mixed v1+v2 integrity!
    let rep_dir = tempdir().unwrap();
    let mut rep = KetWorkspaceServer::new(rep_dir.path(), None, McpProfile::Full).unwrap();
    rep.keys.register_public_key("alice", &alice.public_key_b64);
    rep.keys.register_public_key("bob", &bob.public_key_b64);
    rep.keys
        .register_public_key("limited", &limited.public_key_b64);
    rep.policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    rep.policies
        .insert("bob".into(), CapabilityPolicy::operator_full());
    let pulled = remote::pull_url(&mut rep, &repo_url, Some(&alice_auth)).unwrap();
    assert_eq!(pulled.new_entries, 2);
    assert_eq!(rep.repo.graph.merkle_root_hex(), ws.repo.graph.merkle_root_hex());
    let rep_entries = rep.audit_entries().unwrap();
    let rep_integrity = verify_mixed_audit_log_integrity(
        &rep_entries,
        Some(&rep.repository_binding().unwrap()),
        Some(&rep.keys),
        Some(&rep.access.issued_certs),
        rep.format_activation.as_ref(),
    );
    assert!(rep_integrity.ok, "{:?}", rep_integrity.errors);

    // 2. Fetch current server inventory to craft negative server-acceptance tests!
    let mut refs_resp = agent
        .get(format!("{repo_url}/sync/refs"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .call()
        .unwrap();
    assert_eq!(refs_resp.status().as_u16(), 200);
    let refs_val: Value = refs_resp.body_mut().read_json().unwrap();
    let current_inv: SyncInventory =
        serde_json::from_value(refs_val["inventory"].clone()).unwrap();
    assert_eq!(current_inv.version, 2);
    assert!(current_inv.format_activation.is_some());

    // Negative A: Unsupported protocol version 3 -> 400 Bad Request!
    let mut bad_ver_inv = current_inv.clone();
    bad_ver_inv.version = 3;
    let bv_manifest = hex::encode(Sha384::digest(serde_json::to_vec(&bad_ver_inv).unwrap()));
    let mut bv_resp = agent
        .post(format!("{repo_url}/sync/push"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .send_json(SyncPushRequest {
            head: SyncHead {
                manifest: bv_manifest,
                signer: "alice".into(),
                signature: "AAAA".into(),
            },
            inventory: bad_ver_inv,
            signer_cert: None,
            signer_cert_chain: vec![],
            actor_certs: vec![],
        })
        .unwrap();
    assert_eq!(bv_resp.status().as_u16(), 400);
    let bv_text = bv_resp.body_mut().read_to_string().unwrap();
    assert!(bv_text.contains("UNSUPPORTED_PROTOCOL_VERSION"), "{bv_text}");

    // Negative B: Protocol downgrade (version 2 -> 1, omitting FormatActivationRecord) -> 403 Forbidden!
    let mut dg_inv = current_inv.clone();
    dg_inv.version = 1;
    dg_inv.format_activation = None;
    let dg_manifest = hex::encode(Sha384::digest(serde_json::to_vec(&dg_inv).unwrap()));
    let dg_sig = alice
        .sign_bytes(format!("ket-sync-v1:{dg_manifest}").as_bytes())
        .unwrap();
    let mut dg_resp = agent
        .post(format!("{repo_url}/sync/push"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .send_json(SyncPushRequest {
            head: SyncHead {
                manifest: dg_manifest,
                signer: "alice".into(),
                signature: dg_sig,
            },
            inventory: dg_inv,
            signer_cert: None,
            signer_cert_chain: vec![],
            actor_certs: vec![],
        })
        .unwrap();
    assert_eq!(dg_resp.status().as_u16(), 403);
    let dg_text = dg_resp.body_mut().read_to_string().unwrap();
    assert!(dg_text.contains("PROTOCOL_DOWNGRADE_FORBIDDEN"), "{dg_text}");

    // Negative C: Capability smuggling on KetKeep!
    // `limited` signs a 2-patch change set locally (where local policy allowed it) touching `api.ts`
    // AND unauthorized `priv.ts`. KetKeep MUST independently reject the ENTIRE atomic change set!
    let base_f3 = ws.repo.frontier_id();
    let sm_ok = make_member(
        "p_smuggle_ok",
        "limited",
        &base_f3,
        vec![],
        &api_id,
        "export function greet(): string { return 'smuggle'; }",
        false,
    );
    let sm_bad = make_member(
        "p_smuggle_bad",
        "limited",
        &base_f3,
        vec![],
        &priv_id,
        "export function privOp(): number { return 999; }",
        false,
    );
    let smuggle_cs = build_signed_cs(
        &ws,
        &limited,
        "Smuggled batch",
        BTreeMap::new(),
        vec![sm_ok, sm_bad],
        None,
    );
    publish_cs(&mut ws, &smuggle_cs);
    let smuggle_err = remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap_err();
    assert!(
        smuggle_err.contains("403") || smuggle_err.contains("Capability policy rejected"),
        "expected KetKeep independent capability smuggling rejection, got: {smuggle_err}"
    );

    // Negative D: Forged v2 audit entry with tampered membersRootSha512 uploaded directly -> rejected!
    let bad_entry = ws.audit_entries().unwrap().last().cloned().unwrap();
    if let ket_crypto::change_set::AuditLogEntry::V2(mut tampered) = bad_entry {
        tampered.envelope.header.intent = "TAMPERED INTENT".into();
        let raw = encode_audit_log_object(&ket_crypto::change_set::AuditLogEntry::V2(tampered))
            .unwrap();
        let bad_hash = hex::encode(Sha384::digest(&raw));
        let put_resp = agent
            .post(format!("{repo_url}/sync/objects/{bad_hash}?ext=json"))
            .header("Authorization", format!("Bearer {alice_tok}"))
            .header("Content-Type", "application/octet-stream")
            .send(&raw[..])
            .unwrap();
        assert_eq!(put_resp.status().as_u16(), 200);
        let mut forged_inv = current_inv;
        forged_inv.audit.push(bad_hash);
        let forged_manifest = hex::encode(Sha384::digest(serde_json::to_vec(&forged_inv).unwrap()));
        let mut payload = ket_crypto::change_set::DOMAIN_SYNC_V2.to_vec();
        payload.extend_from_slice(forged_manifest.as_bytes());
        let forged_sig = alice.sign_bytes(&payload).unwrap();
        let forged_resp = agent
            .post(format!("{repo_url}/sync/push"))
            .header("Authorization", format!("Bearer {alice_tok}"))
            .send_json(SyncPushRequest {
                head: SyncHead {
                    manifest: forged_manifest,
                    signer: "alice".into(),
                    signature: forged_sig,
                },
                inventory: forged_inv,
                signer_cert: None,
                signer_cert_chain: vec![],
                actor_certs: vec![],
            })
            .unwrap();
        assert!(
            matches!(forged_resp.status().as_u16(), 400 | 401 | 403),
            "expected forged v2 envelope rejection, got {}",
            forged_resp.status().as_u16()
        );
    }

    drop(server);
}

#[test]
fn ketkeep_partial_sync_enforces_auth_restricted_visibility_header_hygiene_and_parity() {
    let admin_token = "issue-395-admin-token-2";
    let (_srv_dir, server, ca_kp, base_url) =
        start_server_with_repo(admin_token, "acme", "vault");
    let agent = http_agent();
    let repo_url = format!("{base_url}/v1/repos/acme/vault");

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("public_api.ts"),
        "export function publicGreet(): string { return 'hello'; }\n",
    )
    .unwrap();
    fs::write(
        root.join("internal_billing.ts"),
        "export function internalCalc(x: number): number { return x * 111; }\n",
    )
    .unwrap();
    fs::write(
        root.join("proprietary_algo.ts"),
        "export function secretFormula(x: number): number { return x * 424242; }\n",
    )
    .unwrap();

    let (_, _, alice) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let reader = ActorKeyPair::generate("reader-bob").unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
        .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws.add_trusted_ca(&ca_kp);

    ws.set_module_confidentiality(
        "code/proprietary",
        "proprietary_algo",
        ConfidentialityMode::BodyOnly,
        Some(&alice),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_secret(
        SetSecretRequest {
            key_name: "PROD_API_KEY".into(),
            env_name: "prod".into(),
            scope_id: "secrets/prod".into(),
            value_kind: SecretValueKind::Secret,
            plaintext_value: b"super_secret_prod_token_888".to_vec(),
            description: None,
            required_envs: vec!["prod".into()],
            default_value: None,
            client_exposed: false,
            rotation_ttl_secs: None,
        },
        Some(&alice),
        Some(&alice_enc),
    )
    .unwrap();
    let stealth = SemanticNode {
        id: "fn_stealth_op".into(),
        kind: NodeKind::Function,
        module: "stealth_ops".into(),
        name: "hiddenKernel".into(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some("stealth/hidden.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "export function hiddenKernel(n: number): number".into(),
            behavior_tags: vec!["classified".into()],
            signature_spans: vec![],
        },
        body: "export function hiddenKernel(n: number): number { return n + 99999; }".into(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };
    ws.add_confidential_node(
        "code/stealth",
        &stealth,
        ConfidentialityMode::OpaqueScope,
        Some(&alice),
        Some(&alice_enc),
    )
    .unwrap();

    activate_v2(&mut ws, &alice);

    let pub_id = find_node(&ws, "public_api", "publicGreet");
    let bill_id = find_node(&ws, "internal_billing", "internalCalc");
    let base_f = ws.repo.frontier_id();
    let m_pub = make_member(
        "p_http_pub_1",
        "alice",
        &base_f,
        vec![],
        &pub_id,
        "export function publicGreet(): string { return 'hello_http_v2'; }",
        false,
    );
    let m_bill = make_member(
        "p_http_restricted_billing_1",
        "alice",
        &base_f,
        vec![],
        &bill_id,
        "export function internalCalc(x: number): number { return x * 7777; }",
        false,
    );
    let cs = build_signed_cs_with_parents(
        &ws,
        &alice,
        "Service update v2",
        BTreeMap::new(),
        vec![],
        vec![m_pub.clone(), m_bill],
        None,
    );
    publish_cs(&mut ws, &cs);

    // Also publish a selective revert of p_http_pub_1 to verify revert provenance survives KetKeep!
    let base_f2 = ws.repo.frontier_id();
    let mut rev_meta = BTreeMap::new();
    rev_meta.insert("ket.revertOf".into(), m_pub.patch_id.clone());
    rev_meta.insert(
        "ket.revertDigest".into(),
        member_patch_digest_hex(&m_pub).unwrap(),
    );
    rev_meta.insert(
        "ket.revertOriginChangeSet".into(),
        cs.envelope.change_set_id.clone(),
    );
    let m_rev = make_member(
        "p_http_pub_revert",
        "alice",
        &base_f2,
        vec!["p_http_pub_1".into()],
        &pub_id,
        "export function publicGreet(): string { return 'hello_reverted'; }",
        false,
    );
    // Use explicit causal parent ["p_http_pub_1"] only so the public revert header does not
    // disclose unrelated restricted sibling patch IDs (header privacy hygiene!).
    let cs_rev = build_signed_cs_with_parents(
        &ws,
        &alice,
        "Revert public greet",
        rev_meta,
        vec!["p_http_pub_1".into()],
        vec![m_rev],
        None,
    );
    publish_cs(&mut ws, &cs_rev);

    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "vault",
        &alice,
        &CapabilityPolicy::operator_full(),
    );
    let reader_pol = CapabilityPolicy {
        allowed_read_modules: vec!["public_api".into(), "proprietary_algo".into()],
        allowed_secret_scopes: vec![],
        ..CapabilityPolicy::default()
    };
    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "vault",
        &reader,
        &reader_pol,
    );

    let alice_tok = issue_token(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "vault",
        "alice",
        true,
        true,
    );
    let alice_auth = RemoteAuth::bearer(&alice_tok);
    let pushed = remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    assert!(pushed.new_entries >= 2);

    // Issue a short-lived X-Ket-Cert for restricted reader-bob.
    let now = unix_now();
    let reader_scope = CertScope {
        allowed_repos: vec!["acme/vault".into()],
        allowed_read_modules: vec!["public_api".into(), "proprietary_algo".into()],
        allowed_secret_scopes: vec![],
        ..CertScope::default()
    };
    let reader_cert = sign_cert(
        &ca_kp,
        ShortLivedCert {
            cert_id: "cert-reader-bob-1".into(),
            actor_id: "reader-bob".into(),
            issuer_id: ca_kp.actor_id.clone(),
            issuer_cert_id: None,
            subject_public_key_b64: reader.public_key_b64.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            allowed_nodes: vec!["*".into()],
            scope: Some(reader_scope.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    let reader_auth = RemoteAuth::with_cert(reader_cert.clone(), reader.clone());

    // 1. Direct GET /sync/objects/{v2_hash} for the mixed LogEntryV2 MUST be denied (403)!
    let v2_entry_hash = {
        let entries = ws.audit_entries().unwrap();
        let mixed_cs_entry = entries
            .iter()
            .find(|e| e.change_set_id() == Some(cs.envelope.change_set_id.as_str()))
            .unwrap();
        remote::audit_entry_digest(mixed_cs_entry).unwrap()
    };
    let obj_path = format!("/v1/repos/acme/vault/sync/objects/{v2_entry_hash}?ext=json");
    let obj_resp = apply_pop_headers(
        agent.get(format!("{base_url}{obj_path}")),
        &reader_cert,
        &reader,
        "GET",
        &obj_path,
        &[],
        "nonce-obj-deny-1",
    )
    .call()
    .unwrap();
    assert_eq!(obj_resp.status().as_u16(), 403);

    // 1b. Alternate full routes GET /sync/refs and POST /sync/pull MUST NOT leak restricted
    //     sibling patchIds, module names, symbol names, bodies, or secrets!
    let mut refs_restricted = apply_pop_headers(
        agent.get(format!("{base_url}/v1/repos/acme/vault/sync/refs")),
        &reader_cert,
        &reader,
        "GET",
        "/v1/repos/acme/vault/sync/refs",
        &[],
        "nonce-refs-restricted-1",
    )
    .call()
    .unwrap();
    assert_eq!(refs_restricted.status().as_u16(), 200);
    let refs_restricted_raw = refs_restricted.body_mut().read_to_string().unwrap();
    for forbidden in [
        "p_http_restricted_billing_1",
        "internal_billing",
        "internalCalc",
        "7777",
        "PROD_API_KEY",
        "super_secret_prod_token_888",
        "hiddenKernel",
        "stealth_ops",
    ] {
        assert!(
            !refs_restricted_raw.contains(forbidden),
            "restricted token '{forbidden}' leaked over GET /sync/refs!"
        );
    }
    let pull_body = b"{}";
    let mut pull_restricted = apply_pop_headers(
        agent
            .post(format!("{base_url}/v1/repos/acme/vault/sync/pull"))
            .header("Content-Type", "application/json"),
        &reader_cert,
        &reader,
        "POST",
        "/v1/repos/acme/vault/sync/pull",
        pull_body,
        "nonce-pull-restricted-1",
    )
    .send(&pull_body[..])
    .unwrap();
    assert_eq!(pull_restricted.status().as_u16(), 200);
    let pull_restricted_raw = pull_restricted.body_mut().read_to_string().unwrap();
    assert!(!pull_restricted_raw.contains("p_http_restricted_billing_1"));
    assert!(!pull_restricted_raw.contains("internalCalc"));
    assert!(!pull_restricted_raw.contains("hiddenKernel"));

    // 2. Authenticated POST /sync/partial succeeds and returns zero restricted sibling data!
    let trusted_keys = BTreeMap::from([("alice".into(), alice.public_key_b64.clone())]);
    let trusted_cas = BTreeMap::from([(ca_kp.actor_id.clone(), ca_kp.public_only())]);
    let expected_repo = ws.repository_binding().unwrap();

    let (partial_resp, verified_partial) = pull_partial_url(
        &repo_url,
        Some(&reader_auth),
        &PartialChangeSetSyncRequest::default(),
        &expected_repo,
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap();

    assert!(!verified_partial.history_status.complete_history);
    assert!(verified_partial.history_status.omitted_members_restricted >= 1);
    assert!(verified_partial.history_status.contract_stub_nodes >= 1);

    // Inspect raw wire JSON for ZERO restricted sibling leakage!
    let raw_wire = serde_json::to_string(&partial_resp).unwrap();
    for forbidden in [
        "p_http_restricted_billing_1",
        "internal_billing",
        "internalCalc",
        "7777",
        "424242",
        "PROD_API_KEY",
        "super_secret_prod_token_888",
        "hiddenKernel",
        "stealth_ops",
        "99999",
    ] {
        assert!(
            !raw_wire.contains(forbidden),
            "restricted token '{forbidden}' leaked over HTTP /sync/partial!"
        );
    }
    assert!(raw_wire.contains("p_http_pub_1"));
    assert!(raw_wire.contains("p_http_pub_revert"));
    assert!(raw_wire.contains("ket.revertOf"));

    // 3. Compare full-sync client replica vs partial-sync HTTP replica for exact authorized parity!
    let full_dir = tempdir().unwrap();
    let mut full_ws = KetWorkspaceServer::new(full_dir.path(), None, McpProfile::Full).unwrap();
    full_ws.keys.register_public_key("alice", &alice.public_key_b64);
    full_ws
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    remote::pull_url(&mut full_ws, &repo_url, Some(&alice_auth)).unwrap();

    let parity = compare_full_and_partial_authorized_state(
        &full_ws.repo.graph,
        &full_ws.audit_entries().unwrap(),
        &verified_partial,
        &reader_pol,
        &PartialSyncDisclosurePolicy::default(),
        &full_ws.excised_patch_ids,
    )
    .unwrap();
    assert!(
        parity.equivalent,
        "HTTP full vs partial parity mismatch: {:?}",
        parity.mismatches
    );

    // 4. Unsupported partial sync protocolVersion 99 -> 400 Bad Request!
    let bad_req_body = serde_json::to_vec(&json!({ "protocolVersion": 99 })).unwrap();
    let bad_ver_resp = apply_pop_headers(
        agent
            .post(format!("{repo_url}/sync/partial"))
            .header("Content-Type", "application/json"),
        &reader_cert,
        &reader,
        "POST",
        "/v1/repos/acme/vault/sync/partial",
        &bad_req_body,
        "nonce-bad-ver-1",
    )
    .send(&bad_req_body[..])
    .unwrap();
    assert_eq!(bad_ver_resp.status().as_u16(), 400);

    // 5. Server policy forbids partial header disclosure -> 403 Forbidden fail-closed!
    let set_pol_resp = agent
        .put(format!("{repo_url}/partial-sync-policy"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .send_json(PartialSyncDisclosurePolicy {
            allow_partial_header_disclosure: false,
            forbid_restricted_names_in_header: true,
            allow_partial_excision_metadata: true,
        })
        .unwrap();
    assert_eq!(set_pol_resp.status().as_u16(), 200);

    let policy_denied = pull_partial_url(
        &repo_url,
        Some(&reader_auth),
        &PartialChangeSetSyncRequest::default(),
        &expected_repo,
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap_err();
    assert!(
        policy_denied.contains("403"),
        "expected 403 when partial header disclosure disabled, got: {policy_denied}"
    );

    // Re-enable header disclosure, then push a mixed change set whose header.intent leaks a
    // restricted sibling name -> live HTTP POST /sync/partial MUST fail closed with 403!
    let reset_pol = agent
        .put(format!("{repo_url}/partial-sync-policy"))
        .header("Authorization", format!("Bearer {alice_tok}"))
        .send_json(PartialSyncDisclosurePolicy::default())
        .unwrap();
    assert_eq!(reset_pol.status().as_u16(), 200);

    let base_f3 = ws.repo.frontier_id();
    let m_pub_l = make_member(
        "p_http_pub_after_leak",
        "alice",
        &base_f3,
        vec![],
        &pub_id,
        "export function publicGreet(): string { return 'after_leak'; }",
        false,
    );
    let m_bill_l = make_member(
        "p_http_bill_after_leak",
        "alice",
        &base_f3,
        vec![],
        &bill_id,
        "export function internalCalc(x: number): number { return x * 1234; }",
        false,
    );
    let cs_leaky = build_signed_cs(
        &ws,
        &alice,
        "Refactor publicGreet alongside internalCalc",
        BTreeMap::new(),
        vec![m_pub_l, m_bill_l],
        None,
    );
    publish_cs(&mut ws, &cs_leaky);
    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    let header_leak_err = pull_partial_url(
        &repo_url,
        Some(&reader_auth),
        &PartialChangeSetSyncRequest::default(),
        &expected_repo,
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap_err();
    assert!(
        header_leak_err.contains("403") && header_leak_err.contains("UNAUTHORIZED_PARTIAL_READ"),
        "expected live HTTP 403 on leaky ChangeSetHeader.intent, got: {header_leak_err}"
    );
    // Denied HTTP 403 response MUST NOT echo restricted sibling names, patchIds, or field oracle hints!
    for forbidden in [
        "internalCalc",
        "internal_billing",
        "p_http_bill_after_leak",
        "ChangeSetHeader.intent",
        &bill_id,
    ] {
        assert!(
            !header_leak_err.contains(forbidden),
            "denied HTTP 403 leaked '{forbidden}': {header_leak_err}"
        );
    }

    // Also verify persistentInvariant.targetNodes / description referencing a restricted node
    // fails closed with 403 and zero leakage on KetKeep!
    let base_f4 = ws.repo.frontier_id();
    let m_pub_inv = make_member(
        "p_http_pub_inv",
        "alice",
        &base_f4,
        vec![],
        &pub_id,
        "export function publicGreet(): string { return 'after_inv'; }",
        false,
    );
    let mut inv_constraints = ApplicationConstraints::atomic_default(false);
    inv_constraints
        .persistent_invariants
        .push(ket_crypto::change_set::PersistentInvariant {
            id: "inv-clean-id".into(),
            kind: ket_crypto::change_set::PersistentInvariantKind::Contract,
            description: Some("Preserve compatibility".into()),
            target_nodes: vec![bill_id.clone()],
        });
    let inv_params = ChangeSetBuildParams {
        application_constraints: inv_constraints,
        author: alice.actor_id.clone(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".into(),
            target_track: ws.default_landing_track(),
        },
        base_frontier: base_f4,
        goal_id: None,
        intent: "Neutral public update".into(),
        metadata: BTreeMap::new(),
        parents: vec!["p_http_pub_revert".into()],
        principal: Some(Principal {
            actor_id: alice.actor_id.clone(),
            actor_type: ActorType::Human,
            delegated_by: "ket-operator".into(),
            session_id: None,
        }),
        repository: ws.repository_binding().unwrap(),
    };
    let cs_inv = sign_change_set(&alice, &inv_params, vec![m_pub_inv]).unwrap();
    publish_cs(&mut ws, &cs_inv);
    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();
    let inv_leak_err = pull_partial_url(
        &repo_url,
        Some(&reader_auth),
        &PartialChangeSetSyncRequest {
            change_set_ids: vec![cs_inv.envelope.change_set_id],
            ..PartialChangeSetSyncRequest::default()
        },
        &expected_repo,
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap_err();
    assert!(
        inv_leak_err.contains("403") && inv_leak_err.contains("UNAUTHORIZED_PARTIAL_READ"),
        "expected live HTTP 403 on persistentInvariant.targetNodes leak, got: {inv_leak_err}"
    );
    assert!(!inv_leak_err.contains(&bill_id), "leaked bill_id: {inv_leak_err}");
    assert!(
        !inv_leak_err.contains("internal_billing"),
        "leaked module: {inv_leak_err}"
    );

    // Expired cert fails immediately (401)!
    let expired_cert = sign_cert(
        &ca_kp,
        ShortLivedCert {
            cert_id: "cert-reader-expired".into(),
            actor_id: "reader-bob".into(),
            issuer_id: ca_kp.actor_id.clone(),
            issuer_cert_id: None,
            subject_public_key_b64: reader.public_key_b64.clone(),
            not_before: now.saturating_sub(7200),
            not_after: now.saturating_sub(3600),
            allowed_nodes: vec!["*".into()],
            scope: Some(reader_scope),
            issuer_signature: None,
        },
    )
    .unwrap();
    let expired_auth = RemoteAuth::with_cert(expired_cert, reader);
    let expired_err = pull_partial_url(
        &repo_url,
        Some(&expired_auth),
        &PartialChangeSetSyncRequest::default(),
        &expected_repo,
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap_err();
    assert!(
        expired_err.contains("401"),
        "expected 401 on expired cert, got: {expired_err}"
    );

    // Revoke active reader cert via CA CRL -> immediate 401!
    let revoke_resp = agent
        .post(format!("{base_url}/v1/ca/revoke"))
        .header("Authorization", format!("Bearer {admin_token}"))
        .send_json(json!({
            "certId": reader_cert.cert_id,
            "reason": "rotated",
        }))
        .unwrap();
    assert_eq!(revoke_resp.status().as_u16(), 200);
    let revoked_err = pull_partial_url(
        &repo_url,
        Some(&reader_auth),
        &PartialChangeSetSyncRequest::default(),
        &expected_repo,
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap_err();
    assert!(
        revoked_err.contains("401"),
        "expected 401 on revoked cert, got: {revoked_err}"
    );

    drop(server);
}

#[test]
fn ketkeep_preserves_signed_excision_across_full_and_partial_replicas() {
    let admin_token = "issue-395-admin-token-3";
    let (_srv_dir, server, ca_kp, base_url) =
        start_server_with_repo(admin_token, "acme", "excise");
    let agent = http_agent();
    let repo_url = format!("{base_url}/v1/repos/acme/excise");

    let ws_dir = tempdir().unwrap();
    let root = ws_dir.path().join("project");
    let home = ws_dir.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("public_api.ts"),
        "export function publicFn(): string { return 'base'; }\n",
    )
    .unwrap();
    fs::write(
        root.join("other.ts"),
        "export function otherFn(): number { return 1; }\n",
    )
    .unwrap();

    let (_, _, alice) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let mallory = ActorKeyPair::generate("mallory").unwrap();
    let reader = ActorKeyPair::generate("reader").unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
        .unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws.add_trusted_ca(&ca_kp);
    ws.keys
        .register_public_key("mallory", &mallory.public_key_b64);
    ws.keys.register_public_key("reader", &reader.public_key_b64);
    ws.policies
        .insert("mallory".into(), CapabilityPolicy::operator_full());
    let reader_pol = CapabilityPolicy {
        allowed_read_modules: vec!["public_api".into()],
        ..CapabilityPolicy::default()
    };
    ws.policies.insert("reader".into(), reader_pol.clone());
    ws.human_actors.insert("mallory".into());
    ws.human_actors.insert("reader".into());
    ws.persist_all().unwrap();

    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "excise",
        &alice,
        &CapabilityPolicy::operator_full(),
    );
    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "excise",
        &mallory,
        &CapabilityPolicy::operator_full(),
    );
    enroll_actor(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "excise",
        &reader,
        &reader_pol,
    );

    activate_v2(&mut ws, &alice);
    let pub_id = find_node(&ws, "public_api", "publicFn");
    let other_id = find_node(&ws, "other", "otherFn");

    // 1. Alice lands clean public_api change set.
    let cs_alice = build_signed_cs(
        &ws,
        &alice,
        "Alice clean change",
        BTreeMap::new(),
        vec![make_member(
            "p_alice_clean",
            "alice",
            &ws.repo.frontier_id(),
            vec![],
            &pub_id,
            "export function publicFn(): string { return 'clean_alice'; }",
            false,
        )],
        None,
    );
    publish_cs(&mut ws, &cs_alice);

    // 2. Mallory lands a compromised change set touching `other.ts`.
    let cs_mallory = build_signed_cs(
        &ws,
        &mallory,
        "Mallory change",
        BTreeMap::new(),
        vec![make_member(
            "p_mallory_bad",
            "mallory",
            &ws.repo.frontier_id(),
            vec![],
            &other_id,
            "export function otherFn(): number { return 666; }",
            false,
        )],
        None,
    );
    publish_cs(&mut ws, &cs_mallory);

    let alice_tok = issue_token(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "excise",
        "alice",
        true,
        true,
    );
    let reader_tok = issue_token(
        &agent,
        &base_url,
        admin_token,
        "acme",
        "excise",
        "reader",
        false,
        false,
    );
    let alice_auth = RemoteAuth::bearer(&alice_tok);
    let reader_auth = RemoteAuth::bearer(&reader_tok);

    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();

    // 3. Alice signs an ExcisionSyncRecord excising Mallory, rebuilds local surviving graph,
    //    and pushes the post-excision epoch to KetKeep!
    let pre_exc_frontier = ws.repo.frontier_id();
    let now = unix_now();
    let exc_payload = ket_crypto::canonical_rpc_action_payload(
        "ket_excise_actor",
        &ws.workspace_id(),
        &pre_exc_frontier,
        "alice",
        &json!({ "actorId": "mallory" }),
        "exc-mallory-1",
        now,
    )
    .unwrap();
    let exc_sig = alice.sign_bytes(&exc_payload).unwrap();
    let mut excised_set = BTreeSet::new();
    excised_set.insert("p_mallory_bad".to_string());
    let exc_rec = ExcisionSyncRecord {
        goal_id: None,
        whole_goals: false,
        epoch: 1,
        workspace_id: ws.workspace_id(),
        pre_excision_frontier: pre_exc_frontier,
        excised_actor: "mallory".into(),
        excised_patch_ids: excised_set.clone(),
        audit_entry_count: ws.audit_entry_count(),
        audit_tip_hash: ws.audit_tip_hash(),
        signer_id: "alice".into(),
        nonce: "exc-mallory-1".into(),
        timestamp: now,
        signature: exc_sig,
    };

    // Rebuild ws active state with Mallory excised while preserving both envelopes in audit log.
    let mut rebuilt = ket_core::KetRepo::new(ws.genesis_graph.clone(), vec![]);
    let clean_patch = cs_alice.members[0].to_causal_patch();
    ket_lang::replay_frontier_batch_on_repo(&ws.registry, &mut rebuilt, &[clean_patch]).unwrap();
    ws.excised_patch_ids = excised_set;
    ws.excision_records.push(exc_rec);
    ws.finality
        .excise_compromised("p_mallory_bad", "excised mallory");
    ws.tracks.excise_patches(&ws.excised_patch_ids);
    ws.repo = rebuilt;
    ws.persist_all().unwrap();

    remote::push_url(&ws, &repo_url, Some(&alice_auth)).unwrap();

    // 4. Full replica pulls from KetKeep -> surviving state has Alice's edit, NOT Mallory's,
    //    and preserves both original ChangeSetEnvelopes + signed ExcisionSyncRecord!
    let full_dir = tempdir().unwrap();
    let mut full_ws = KetWorkspaceServer::new(full_dir.path(), None, McpProfile::Full).unwrap();
    full_ws.keys.register_public_key("alice", &alice.public_key_b64);
    full_ws
        .keys
        .register_public_key("mallory", &mallory.public_key_b64);
    full_ws
        .keys
        .register_public_key("reader", &reader.public_key_b64);
    full_ws
        .policies
        .insert("alice".into(), CapabilityPolicy::operator_full());
    full_ws
        .policies
        .insert("mallory".into(), CapabilityPolicy::operator_full());
    remote::pull_url(&mut full_ws, &repo_url, Some(&alice_auth)).unwrap();

    assert_eq!(full_ws.excision_records.len(), 1);
    assert!(full_ws.excised_patch_ids.contains("p_mallory_bad"));
    assert!(full_ws
        .repo
        .graph
        .get_node(&pub_id)
        .unwrap()
        .body
        .contains("clean_alice"));
    assert!(!full_ws
        .repo
        .graph
        .get_node(&other_id)
        .unwrap()
        .body
        .contains("666"));

    // 5. Restricted partial replica pulls via /sync/partial -> sees Alice's clean change,
    //    does NOT see Mallory's restricted `other.ts` patch/body, and passes verification!
    let trusted_keys = BTreeMap::from([("alice".into(), alice.public_key_b64.clone())]);
    let trusted_cas = BTreeMap::from([(ca_kp.actor_id.clone(), ca_kp.public_only())]);
    let (partial_resp, verified) = pull_partial_url(
        &repo_url,
        Some(&reader_auth),
        &PartialChangeSetSyncRequest::default(),
        &ws.repository_binding().unwrap(),
        &trusted_keys,
        &trusted_cas,
        &BTreeSet::new(),
        &[],
        &[],
        &reader_pol,
        ws.format_activation.as_ref(),
    )
    .unwrap();
    let raw = serde_json::to_string(&partial_resp).unwrap();
    assert!(raw.contains("p_alice_clean"));
    assert!(!raw.contains("p_mallory_bad"));
    assert!(!raw.contains("666"));
    assert_eq!(verified.excision_epoch, 1);

    drop(server);
}
