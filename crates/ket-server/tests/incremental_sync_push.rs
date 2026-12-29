//! Scaling and differential parity tests for Issue #174:
//! Incremental `O(new_entries)` `ket-server` `sync_push` vs. full genesis replay.

use ket_core::{
    ActorType, CausalPatch, GraphOp, Principal, SemanticGraph, SemanticNode, TelemetryCollector,
};
use ket_crypto::{
    sign_patch, ActorKeyPair, CapabilityPolicy, LogEntry, OrgCapabilityPolicy, PatchLogStore,
    RepoCapabilityOverride,
};
use ket_daemon::object_store::{FrontierCheckpoint, NodeHeader};
use ket_daemon::remote::{SyncHead, SyncInventory, SyncPushRequest};
use ket_lang::create_default_language_registry;
use ket_server::{
    CaService, InMemoryObjectStore, InMemorySqlBackend, MetadataStore, ObjectStore,
    StructuredSqlMetadataStore, SyncVerificationMode, TenantCaller, TenantManager,
};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

fn sha384_hex(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}

fn make_manager(admin: &str) -> TenantManager {
    let objects: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let metadata: Arc<dyn MetadataStore> =
        Arc::new(StructuredSqlMetadataStore::new(InMemorySqlBackend::default()));
    let ca_key = ActorKeyPair::generate("ket-ca-174").unwrap();
    let ca = Arc::new(CaService::new(ca_key, vec![], metadata.clone()).unwrap());
    let telemetry = TelemetryCollector::new("ket-server-174");
    TenantManager::new(objects, metadata, ca, telemetry, admin)
}

fn setup_tenant(
    mgr: &TenantManager,
    org: &str,
    repo: &str,
    actors: &[&ActorKeyPair],
) -> TenantCaller {
    let baseline = CapabilityPolicy {
        can_sync_remote: true,
        can_excise_actors: true,
        ..CapabilityPolicy::default()
    };
    mgr.create_or_update_org(org, org, OrgCapabilityPolicy::new(org, baseline.clone()))
        .unwrap();
    mgr.create_repo(org, repo, RepoCapabilityOverride::default())
        .unwrap();
    for kp in actors {
        mgr.enroll_repo_actor(
            org,
            repo,
            &kp.actor_id,
            &kp.public_key_b64,
            Some(baseline.clone()),
        )
        .unwrap();
    }
    TenantCaller {
        org: org.to_string(),
        repo: repo.to_string(),
        actor_id: actors[0].actor_id.clone(),
        is_admin: true,
        can_write: true,
        can_manage_policy: true,
        cert: None,
        cert_chain: vec![],
    }
}

fn store_json_obj(
    objects: &Arc<dyn ObjectStore>,
    ns: &str,
    value: &impl serde::Serialize,
) -> String {
    let bytes = serde_json::to_vec(value).unwrap();
    let hash = sha384_hex(&bytes);
    objects
        .put_object(ns, &format!("{hash}.json"), &bytes)
        .unwrap();
    hash
}

fn make_checkpoint(
    objects: &Arc<dyn ObjectStore>,
    ns: &str,
    frontier_index: usize,
    log_entry_count: usize,
    graph: &SemanticGraph,
) -> String {
    let mut node_headers = BTreeMap::new();
    for (id, node) in &graph.nodes {
        let blob_hash = store_json_obj(objects, ns, node);
        node_headers.insert(
            id.to_string(),
            NodeHeader {
                id: id.to_string(),
                module: node.module.clone(),
                name: node.name.clone(),
                kind: node.kind.clone(),
                language: node.language.clone(),
                contract_hash: sha384_hex(
                    serde_json::to_vec(&node.contract).unwrap().as_slice(),
                ),
                blob_hash,
            },
        );
    }
    let cp = FrontierCheckpoint {
        frontier_id: format!("F{frontier_index}"),
        frontier_index,
        log_entry_count,
        merkle_root_hex: graph.merkle_root_hex(),
        history_hash: None,
        prefix_cache_sha512: None,
        base_checkpoint: None,
        delta_packs: vec![],
        removed_node_ids: vec![],
        node_headers,
    };
    store_json_obj(objects, ns, &cp)
}

fn build_push_request(
    signer: &ActorKeyPair,
    genesis_hash: String,
    latest_hash: String,
    audit_hashes: Vec<String>,
    frontier_tips: BTreeMap<String, Vec<String>>,
    public_keys: BTreeMap<String, String>,
) -> SyncPushRequest {
    let inventory = SyncInventory {
        goals: BTreeMap::new(),
        releases: BTreeMap::new(),
        version: 1,
        genesis: genesis_hash,
        latest: latest_hash,
        audit: audit_hashes,
        frontier_tips,
        public_keys,
        certs: vec![],
        excision_epoch: 0,
        excision_records: vec![],
        tracks: None,
        track_heads: BTreeMap::new(),
        required_plugins: BTreeMap::new(),
        opaque_path_hashes: std::collections::BTreeSet::new(),
    };
    let inv_bytes = serde_json::to_vec(&inventory).unwrap();
    let manifest = sha384_hex(&inv_bytes);
    let signature = signer
        .sign_bytes(format!("ket-sync-v1:{manifest}").as_bytes())
        .unwrap();
    SyncPushRequest {
        head: SyncHead {
            manifest,
            signer: signer.actor_id.clone(),
            signature,
        },
        inventory,
        signer_cert: None,
        signer_cert_chain: vec![],
        actor_certs: vec![],
    }
}

fn ingest_ts_genesis(source: &str) -> SemanticGraph {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("lib.ts"), source).unwrap();
    let registry = create_default_language_registry();
    registry.ingest_polyglot_repo(dir.path()).unwrap().graph
}

fn apply_entry_to_graph(graph: &mut SemanticGraph, entry: &LogEntry) {
    let registry = create_default_language_registry();
    let (next, _) =
        ket_lang::replay_frontier_batch_on_graph(&registry, graph, std::slice::from_ref(&entry.patch))
            .unwrap();
    *graph = next;
}

fn set_node_body_raw(graph: &mut SemanticGraph, node_id: &str, new_body: String) {
    let mut node: SemanticNode = graph.get_node(node_id).unwrap().clone();
    node.body = new_body;
    graph.upsert_node(node);
}

fn make_signed_entry(
    idx: usize,
    prev_hash: &str,
    signer: &ActorKeyPair,
    patch_id: &str,
    node_id: &str,
    val: usize,
    parents: Vec<String>,
) -> LogEntry {
    let mut patch = CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: patch_id.to_string(),
        author: signer.actor_id.clone(),
        intent: format!("Update {node_id} to {val}"),
        goal_id: None,
        base_frontier: format!("F{idx}"),
        parents,
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.to_string(),
            new_body: format!("export function @{{self}}(): number {{ return {val}; }}"),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: signer.actor_id.clone(),
            actor_type: ActorType::Agent,
            delegated_by: "ket-operator".to_string(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    };
    sign_patch(&mut patch, signer).unwrap();
    let entry_hash = PatchLogStore::compute_entry_hash(prev_hash, &patch).unwrap();
    LogEntry {
        index: idx,
        prev_hash: prev_hash.to_string(),
        entry_hash,
        patch,
    }
}

#[test]
fn fast_forward_sync_push_scales_o_new_entries_on_2000_entry_repo() {
    let mgr = make_manager("adm-174-scale");
    let alice = ActorKeyPair::generate("alice").unwrap();
    let caller = setup_tenant(&mgr, "acme", "scale", &[&alice]);
    let ns = "acme/scale";

    let genesis_graph = ingest_ts_genesis("export function price(): number { return 0; }\n");
    let genesis_hash = make_checkpoint(&mgr.objects, ns, 0, 0, &genesis_graph);

    let mut graph = genesis_graph;
    let mut prev_hash = PatchLogStore::genesis_hash();
    let mut audit_hashes = Vec::with_capacity(2010);
    let mut frontier_tips = BTreeMap::new();
    let mut last_pid: Option<String> = None;
    let mut pub_keys = BTreeMap::new();
    pub_keys.insert(alice.actor_id.clone(), alice.public_key_b64.clone());

    for i in 0..2000usize {
        let pid = format!("p_{}_alice", i + 1);
        let parents = last_pid.iter().cloned().collect();
        let entry = make_signed_entry(i, &prev_hash, &alice, &pid, "fn_lib_price", i + 1, parents);
        prev_hash = entry.entry_hash.clone();
        let entry_obj = store_json_obj(&mgr.objects, ns, &entry);
        audit_hashes.push(entry_obj);
        frontier_tips.insert(format!("F{}", i + 1), vec![pid.clone()]);
        apply_entry_to_graph(&mut graph, &entry);
        last_pid = Some(pid);
    }
    let tip_2000_hash = make_checkpoint(&mgr.objects, ns, 2000, 2000, &graph);
    let bootstrap_req = build_push_request(
        &alice,
        genesis_hash.clone(),
        tip_2000_hash,
        audit_hashes.clone(),
        frontier_tips.clone(),
        pub_keys.clone(),
    );
    let boot_resp = mgr.commit_sync_push(&caller, bootstrap_req).unwrap();
    assert_eq!(boot_resp.frontier, "F2000");
    assert_eq!(mgr.full_replay_push_count(), 1);
    assert_eq!(mgr.incremental_push_count(), 0);

    let mut incremental_times = Vec::new();
    for step in 2000..2005usize {
        if step == 2003 {
            mgr.clear_tip_cache();
        }
        let pid = format!("p_{}_alice", step + 1);
        let parents = last_pid.iter().cloned().collect();
        let entry = make_signed_entry(
            step,
            &prev_hash,
            &alice,
            &pid,
            "fn_lib_price",
            step + 1,
            parents,
        );
        prev_hash = entry.entry_hash.clone();
        let entry_obj = store_json_obj(&mgr.objects, ns, &entry);
        audit_hashes.push(entry_obj);
        frontier_tips.insert(format!("F{}", step + 1), vec![pid.clone()]);
        apply_entry_to_graph(&mut graph, &entry);
        last_pid = Some(pid);

        let cp_hash = make_checkpoint(&mgr.objects, ns, step + 1, step + 1, &graph);
        let req = build_push_request(
            &alice,
            genesis_hash.clone(),
            cp_hash,
            audit_hashes.clone(),
            frontier_tips.clone(),
            pub_keys.clone(),
        );
        let t0 = Instant::now();
        let resp = mgr.commit_sync_push(&caller, req).unwrap();
        incremental_times.push(t0.elapsed());
        assert_eq!(resp.frontier, format!("F{}", step + 1));
        assert_eq!(resp.new_entries, 1);
    }
    assert_eq!(mgr.incremental_push_count(), 5);
    assert_eq!(mgr.full_replay_push_count(), 1);

    let pid = "p_2006_alice".to_string();
    let entry = make_signed_entry(
        2005,
        &prev_hash,
        &alice,
        &pid,
        "fn_lib_price",
        2006,
        last_pid.iter().cloned().collect(),
    );
    let entry_obj = store_json_obj(&mgr.objects, ns, &entry);
    audit_hashes.push(entry_obj);
    frontier_tips.insert("F2006".to_string(), vec![pid]);
    apply_entry_to_graph(&mut graph, &entry);
    let cp_hash = make_checkpoint(&mgr.objects, ns, 2006, 2006, &graph);
    let full_req = build_push_request(
        &alice,
        genesis_hash,
        cp_hash,
        audit_hashes,
        frontier_tips,
        pub_keys,
    );
    let t_full = Instant::now();
    let full_resp = mgr
        .commit_sync_push_with_mode(&caller, full_req, SyncVerificationMode::ForceFullReplay)
        .unwrap();
    let full_elapsed = t_full.elapsed();
    assert_eq!(full_resp.frontier, "F2006");
    assert_eq!(mgr.full_replay_push_count(), 2);

    let hot_inc = incremental_times[1];
    assert!(
        hot_inc * 5 < full_elapsed,
        "expected incremental push ({hot_inc:?}) to be at least 5x faster than full replay ({full_elapsed:?})"
    );
}

#[test]
fn differential_parity_between_incremental_and_full_replay_across_valid_and_adversarial_pushes() {
    let mgr_inc = make_manager("adm-174-inc");
    let mgr_full = make_manager("adm-174-full");
    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    let caller_inc = setup_tenant(&mgr_inc, "acme", "diff", &[&alice, &bob]);
    let caller_full = setup_tenant(&mgr_full, "acme", "diff", &[&alice, &bob]);
    let ns = "acme/diff";

    let genesis_graph = ingest_ts_genesis(
        "export function price(): number { return 1; }\nexport function tax(): number { return 2; }\n",
    );
    let g_inc = make_checkpoint(&mgr_inc.objects, ns, 0, 0, &genesis_graph);
    let g_full = make_checkpoint(&mgr_full.objects, ns, 0, 0, &genesis_graph);
    assert_eq!(g_inc, g_full);

    let mut pub_keys = BTreeMap::new();
    pub_keys.insert(alice.actor_id.clone(), alice.public_key_b64.clone());
    pub_keys.insert(bob.actor_id.clone(), bob.public_key_b64.clone());

    let mut graph = genesis_graph;
    let mut audit_hashes = Vec::new();
    let mut frontier_tips = BTreeMap::new();

    let put_both = |val: &LogEntry| -> String {
        let h1 = store_json_obj(&mgr_inc.objects, ns, val);
        let h2 = store_json_obj(&mgr_full.objects, ns, val);
        assert_eq!(h1, h2);
        h1
    };
    let cp_both = |fi: usize, count: usize, g: &SemanticGraph| -> String {
        let h1 = make_checkpoint(&mgr_inc.objects, ns, fi, count, g);
        let h2 = make_checkpoint(&mgr_full.objects, ns, fi, count, g);
        assert_eq!(h1, h2);
        h1
    };

    let e0 = make_signed_entry(
        0,
        &PatchLogStore::genesis_hash(),
        &alice,
        "p_1_alice",
        "fn_lib_price",
        10,
        vec![],
    );
    audit_hashes.push(put_both(&e0));
    frontier_tips.insert("F1".to_string(), vec!["p_1_alice".to_string()]);
    apply_entry_to_graph(&mut graph, &e0);
    let cp1 = cp_both(1, 1, &graph);
    let req1 = build_push_request(
        &alice,
        g_inc.clone(),
        cp1,
        audit_hashes.clone(),
        frontier_tips.clone(),
        pub_keys.clone(),
    );
    let r_inc = mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req1.clone(), SyncVerificationMode::Auto)
        .unwrap();
    let r_full = mgr_full
        .commit_sync_push_with_mode(&caller_full, req1, SyncVerificationMode::ForceFullReplay)
        .unwrap();
    assert_eq!(r_inc, r_full);

    let mut events = mgr_inc.subscribe_repo_events("acme", "diff");
    let mut e1 = make_signed_entry(
        1,
        &e0.entry_hash,
        &bob,
        "p_2_bob",
        "fn_lib_tax",
        20,
        vec!["p_1_alice".to_string()],
    );
    e1.patch.goal_id = Some("tax".into());
    e1.patch.principal.as_mut().unwrap().session_id = Some("bob-session".into());
    e1.patch.metadata.insert("task".into(), "B-123".into());
    sign_patch(&mut e1.patch, &bob).unwrap();
    e1.entry_hash = PatchLogStore::compute_entry_hash(&e1.prev_hash, &e1.patch).unwrap();
    audit_hashes.push(put_both(&e1));
    frontier_tips.insert("F2".to_string(), vec!["p_2_bob".to_string()]);
    apply_entry_to_graph(&mut graph, &e1);
    let cp2 = cp_both(2, 2, &graph);
    let mut oversized = e1.clone();
    oversized
        .patch
        .metadata
        .insert("run".into(), "x".repeat(257));
    let bad = build_push_request(
        &alice,
        g_inc.clone(),
        cp2.clone(),
        vec![audit_hashes[0].clone(), put_both(&oversized)],
        frontier_tips.clone(),
        pub_keys.clone(),
    );
    for (manager, caller, mode) in [
        (&mgr_inc, &caller_inc, SyncVerificationMode::Auto),
        (
            &mgr_full,
            &caller_full,
            SyncVerificationMode::ForceFullReplay,
        ),
    ] {
        let error = manager
            .commit_sync_push_with_mode(caller, bad.clone(), mode)
            .unwrap_err();
        assert!(error.to_string().contains("metadata"), "{error}");
    }
    let req2 = build_push_request(
        &alice,
        g_inc.clone(),
        cp2,
        audit_hashes.clone(),
        frontier_tips.clone(),
        pub_keys.clone(),
    );
    let r_inc = mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req2.clone(), SyncVerificationMode::Auto)
        .unwrap();
    let r_full = mgr_full
        .commit_sync_push_with_mode(&caller_full, req2, SyncVerificationMode::ForceFullReplay)
        .unwrap();
    assert_eq!(r_inc, r_full);
    assert_eq!(mgr_inc.incremental_push_count(), 1);
    let event = events.try_recv().unwrap().event;
    assert_eq!(event.goal_id.as_deref(), Some("tax"));
    assert_eq!(event.session_id.as_deref(), Some("bob-session"));
    assert_eq!(event.metadata["task"], "B-123");

    let bad_prev = make_signed_entry(
        2,
        "0000badprev",
        &alice,
        "p_3_badprev",
        "fn_lib_price",
        30,
        vec!["p_2_bob".to_string()],
    );
    let mut bad_audit = audit_hashes.clone();
    bad_audit.push(put_both(&bad_prev));
    let mut bad_tips = frontier_tips.clone();
    bad_tips.insert("F3".to_string(), vec!["p_3_badprev".to_string()]);
    let mut g_bad = graph.clone();
    apply_entry_to_graph(&mut g_bad, &bad_prev);
    let cp_bad = cp_both(3, 3, &g_bad);
    let req_bad_prev = build_push_request(
        &alice,
        g_inc.clone(),
        cp_bad.clone(),
        bad_audit,
        bad_tips,
        pub_keys.clone(),
    );
    assert!(mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req_bad_prev.clone(), SyncVerificationMode::Auto)
        .is_err());
    assert!(mgr_full
        .commit_sync_push_with_mode(
            &caller_full,
            req_bad_prev,
            SyncVerificationMode::ForceFullReplay
        )
        .is_err());

    let bad_parent = make_signed_entry(
        2,
        &e1.entry_hash,
        &alice,
        "p_3_dangling",
        "fn_lib_price",
        30,
        vec!["p_ghost_999".to_string()],
    );
    let mut bad_audit = audit_hashes.clone();
    bad_audit.push(put_both(&bad_parent));
    let mut bad_tips = frontier_tips.clone();
    bad_tips.insert("F3".to_string(), vec!["p_3_dangling".to_string()]);
    let req_dangling = build_push_request(
        &alice,
        g_inc.clone(),
        cp_bad.clone(),
        bad_audit,
        bad_tips,
        pub_keys.clone(),
    );
    assert!(mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req_dangling.clone(), SyncVerificationMode::Auto)
        .is_err());
    assert!(mgr_full
        .commit_sync_push_with_mode(
            &caller_full,
            req_dangling,
            SyncVerificationMode::ForceFullReplay
        )
        .is_err());

    let mut bad_sig = make_signed_entry(
        2,
        &e1.entry_hash,
        &alice,
        "p_3_badsig",
        "fn_lib_price",
        30,
        vec!["p_2_bob".to_string()],
    );
    bad_sig.patch.signature = Some("AAAA".to_string());
    bad_sig.entry_hash = PatchLogStore::compute_entry_hash(&e1.entry_hash, &bad_sig.patch).unwrap();
    let mut bad_audit = audit_hashes.clone();
    bad_audit.push(put_both(&bad_sig));
    let mut bad_tips = frontier_tips.clone();
    bad_tips.insert("F3".to_string(), vec!["p_3_badsig".to_string()]);
    let req_badsig = build_push_request(
        &alice,
        g_inc.clone(),
        cp_bad.clone(),
        bad_audit,
        bad_tips,
        pub_keys.clone(),
    );
    assert!(mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req_badsig.clone(), SyncVerificationMode::Auto)
        .is_err());
    assert!(mgr_full
        .commit_sync_push_with_mode(&caller_full, req_badsig, SyncVerificationMode::ForceFullReplay)
        .is_err());

    let good_e2 = make_signed_entry(
        2,
        &e1.entry_hash,
        &alice,
        "p_3_alice",
        "fn_lib_price",
        30,
        vec!["p_2_bob".to_string()],
    );
    let good_e2_hash = put_both(&good_e2);
    let mut audit_3 = audit_hashes;
    audit_3.push(good_e2_hash);
    let mut tips_3 = frontier_tips;
    tips_3.insert("F3".to_string(), vec!["p_3_alice".to_string()]);
    let mut wrong_graph = graph;
    set_node_body_raw(
        &mut wrong_graph,
        "fn_lib_price",
        "export function @{self}(): number { return 999; }".to_string(),
    );
    let wrong_cp = cp_both(3, 3, &wrong_graph);
    let req_wrong_merkle = build_push_request(
        &alice,
        g_inc.clone(),
        wrong_cp,
        audit_3.clone(),
        tips_3.clone(),
        pub_keys.clone(),
    );
    assert!(mgr_inc
        .commit_sync_push_with_mode(
            &caller_inc,
            req_wrong_merkle.clone(),
            SyncVerificationMode::Auto
        )
        .is_err());
    assert!(mgr_full
        .commit_sync_push_with_mode(
            &caller_full,
            req_wrong_merkle,
            SyncVerificationMode::ForceFullReplay
        )
        .is_err());

    let req3 = build_push_request(
        &alice,
        g_inc.clone(),
        cp_bad,
        audit_3.clone(),
        tips_3.clone(),
        pub_keys.clone(),
    );
    let r_inc = mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req3.clone(), SyncVerificationMode::Auto)
        .unwrap();
    let r_full = mgr_full
        .commit_sync_push_with_mode(&caller_full, req3, SyncVerificationMode::ForceFullReplay)
        .unwrap();
    assert_eq!(r_inc, r_full);

    mgr_inc
        .ca
        .revoke_cert_with_options(
            "cert-bob-1".to_string(),
            Some("bob".to_string()),
            "compromised".to_string(),
            None,
            true,
        )
        .unwrap();
    mgr_full
        .ca
        .revoke_cert_with_options(
            "cert-bob-1".to_string(),
            Some("bob".to_string()),
            "compromised".to_string(),
            None,
            true,
        )
        .unwrap();

    let e3 = make_signed_entry(
        3,
        &good_e2.entry_hash,
        &alice,
        "p_4_alice",
        "fn_lib_price",
        40,
        vec!["p_3_alice".to_string()],
    );
    let mut audit_4 = audit_3;
    audit_4.push(put_both(&e3));
    let mut tips_4 = tips_3;
    tips_4.insert("F4".to_string(), vec!["p_4_alice".to_string()]);
    let mut g4 = g_bad;
    apply_entry_to_graph(&mut g4, &e3);
    let cp4 = cp_both(4, 4, &g4);
    let req4 = build_push_request(&alice, g_inc, cp4, audit_4, tips_4, pub_keys);
    assert!(mgr_inc
        .commit_sync_push_with_mode(&caller_inc, req4.clone(), SyncVerificationMode::Auto)
        .is_err());
    assert!(mgr_full
        .commit_sync_push_with_mode(&caller_full, req4, SyncVerificationMode::ForceFullReplay)
        .is_err());

    let repo_inc = mgr_inc.metadata.get_repo("acme", "diff").unwrap().unwrap();
    let repo_full = mgr_full.metadata.get_repo("acme", "diff").unwrap().unwrap();
    assert_eq!(repo_inc.latest_frontier, repo_full.latest_frontier);
    assert_eq!(repo_inc.latest_merkle_root, repo_full.latest_merkle_root);
    assert_eq!(repo_inc.audit_tip_hash, repo_full.audit_tip_hash);
    assert_eq!(repo_inc.audit_entry_count, repo_full.audit_entry_count);
}

#[test]
fn replay_signed_community_nodes_without_their_package() {
    let mgr = make_manager("admin-206");
    let alice = ActorKeyPair::generate("alice").unwrap();
    let caller = setup_tenant(&mgr, "acme", "community", &[&alice]);
    let ns = "acme/community";
    let mut graph = ingest_ts_genesis("export function price(): number { return 0; }\n");
    let mut node = graph.get_node("fn_lib_price").unwrap().clone();
    node.language = "unavailable".into();
    node.file_path = Some("lib.unavailable".into());
    graph.upsert_node(node);
    let genesis = make_checkpoint(&mgr.objects, ns, 0, 0, &graph);
    let entry = make_signed_entry(
        0,
        &PatchLogStore::genesis_hash(),
        &alice,
        "p_1_alice",
        "fn_lib_price",
        1,
        vec![],
    );
    apply_entry_to_graph(&mut graph, &entry);
    let mut request = build_push_request(
        &alice,
        genesis,
        make_checkpoint(&mgr.objects, ns, 1, 1, &graph),
        vec![store_json_obj(&mgr.objects, ns, &entry)],
        [("F1".into(), vec![entry.patch.id])].into(),
        [(alice.actor_id.clone(), alice.public_key_b64.clone())].into(),
    );
    request
        .inventory
        .required_plugins
        .insert("unavailable".into(), "a".repeat(128));
    request.head.manifest = sha384_hex(&serde_json::to_vec(&request.inventory).unwrap());
    request.head.signature = alice
        .sign_bytes(format!("ket-sync-v1:{}", request.head.manifest).as_bytes())
        .unwrap();
    assert_eq!(
        mgr.commit_sync_push(&caller, request).unwrap().frontier,
        "F1"
    );
}

#[test]
fn replay_signed_resource_edit_without_the_authoring_plugin() {
    use ket_lang::plugin::resource::Handler;
    use ket_lang::{
        ExternalLanguagePluginPin, ExternalPluginAdapter, ResourceAdapter, SandboxPolicy,
        StorageCodecRegistry,
    };
    let (graph, bound) = {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("records.py");
        let source = include_bytes!("../../../plugins/resources/records.py");
        std::fs::write(&path, source).unwrap();
        let pin = ExternalLanguagePluginPin {
            id: "records".into(),
            extensions: vec![".records".into()],
            entry_path: path.display().to_string(),
            expected_sha512: ket_lang::sha512_hex(source),
        };
        let worker = ExternalPluginAdapter::new(pin, SandboxPolicy::default()).unwrap();
        let h = Arc::new(Handler::new(worker, 1, 1, &["resource".into()].into()).unwrap());
        let mut reg = ket_lang::create_default_resource_registry();
        reg.register_plugin(
            h.id().into(),
            true,
            |p, _| p.ends_with(".records"),
            move || Ok(Arc::clone(&h)),
        );
        let root = tmp.path().join("repo");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            root.join("catalog.records"),
            "item=@data.json#price\nqty=1\n",
        )
        .unwrap();
        std::fs::write(root.join("data.json"), "{\"price\": 42}\n").unwrap();
        let codecs = StorageCodecRegistry::default();
        let graph = reg.ingest_directory(&root, None, &codecs).unwrap();
        let bound = reg
            .bind_edit(
                &graph,
                "catalog.records",
                b"item=@data.json#price\nqty=2\n",
                None,
                &codecs,
            )
            .unwrap();
        (graph, bound)
    };
    replay_resource(graph, bound);
}

#[test]
#[ignore = "requires release resource workers"]
fn official_resource_server_replay() {
    use ket_lang::{
        ExternalLanguagePluginPin, ExternalPluginAdapter, ResourceAdapter, SandboxPolicy,
        StorageCodecRegistry,
    };
    use std::{env, fs, path::Path};
    for (id, ext, original, edited) in [
        ("markdown", ".md", "# Title\n\nOld\n", "# Title\n\nNew\n"),
        ("structured", ".json", "{\"price\":1}\n", "{\"price\":2}\n"),
    ] {
        let (graph, bound) = {
            let tmp = tempfile::tempdir().unwrap();
            let bin = format!("{id}{}", env::consts::EXE_SUFFIX);
            let source = Path::new(&env::var_os("KET_RESOURCE_BIN_DIR").unwrap()).join(&bin);
            let path = tmp.path().join(&bin);
            fs::copy(source, &path).unwrap();
            let pin = ExternalLanguagePluginPin {
                id: id.into(),
                extensions: vec![ext.into()],
                entry_path: path.display().to_string(),
                expected_sha512: ket_lang::sha512_hex(&fs::read(&path).unwrap()),
            };
            let worker =
                ExternalPluginAdapter::new_resource(pin, SandboxPolicy::default()).unwrap();
            let handler = ket_lang::plugin::resource::Handler::new(
                worker,
                1,
                1,
                &["resource".into(), "resource.layout".into()].into(),
            )
            .unwrap();
            let codecs = StorageCodecRegistry::default();
            let file = format!("test{ext}");
            let graph = SemanticGraph::new(
                handler
                    .ingest(&ket_lang::ResourceIngestInput {
                        relative_path: &file,
                        bytes: original.as_bytes(),
                        media_type: "",
                        chunk_store: None,
                        codec_registry: &codecs,
                    })
                    .unwrap()
                    .nodes,
            );
            let bound = handler
                .bind_edit(&graph, &file, edited.as_bytes(), None, &codecs)
                .unwrap();
            (graph, bound)
        };
        replay_resource(graph, bound);
    }
}

fn replay_resource(mut graph: SemanticGraph, bound: ket_lang::ResourceBindResult) {
    let mgr = make_manager("admin-240");
    let alice = ActorKeyPair::generate("alice").unwrap();
    let caller = setup_tenant(&mgr, "acme", "resources", &[&alice]);
    let ns = "acme/resources";
    let genesis = make_checkpoint(&mgr.objects, ns, 0, 0, &graph);
    let mut entry = make_signed_entry(
        0,
        &PatchLogStore::genesis_hash(),
        &alice,
        "p_1_alice",
        bound.ops[0].target_node_id(),
        1,
        vec![],
    );
    entry.patch.mutates = bound.ops;
    entry.patch.assumes = bound.assumes;
    entry.patch.signature = None;
    sign_patch(&mut entry.patch, &alice).unwrap();
    entry.entry_hash = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch).unwrap();
    apply_entry_to_graph(&mut graph, &entry);
    let request = build_push_request(
        &alice,
        genesis,
        make_checkpoint(&mgr.objects, ns, 1, 1, &graph),
        vec![store_json_obj(&mgr.objects, ns, &entry)],
        [("F1".into(), vec![entry.patch.id])].into(),
        [(alice.actor_id.clone(), alice.public_key_b64.clone())].into(),
    );
    assert_eq!(
        mgr.commit_sync_push(&caller, request).unwrap().frontier,
        "F1"
    );
}
