//! Deterministic multi-tenant hosted cache bounds, tenant isolation, rights invalidation,
//! and no-source-leakage tests for `ket-server` (#349).

use ket_core::{
    ActorType, CausalPatch, Contract, GraphOp, HostedCacheBudgets, NodeKind, Principal,
    SemanticGraph, SemanticNode, TelemetryCollector,
};
use ket_crypto::{
    sign_patch, ActorKeyPair, CapabilityPolicy, LogEntry, OrgCapabilityPolicy, PatchLogStore,
    RepoCapabilityOverride,
};
use ket_workspace::object_store::{FrontierCheckpoint, NodeHeader};
use ket_workspace::remote::{SyncHead, SyncInventory, SyncPushRequest};
use ket_server::{
    CaService, InMemoryObjectStore, InMemorySqlBackend, KetServerConfig, KetServerHandle,
    MetadataStore, ObjectStore, StructuredSqlMetadataStore, TenantCaller, TenantManager,
};
use serde_json::Value;
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

const TENANT_SECRET_SENTINEL: &str = "HOSTED_TENANT_SECRET_PAYLOAD_DO_NOT_LOG";

fn sha384_hex(data: &[u8]) -> String {
    hex::encode(Sha384::digest(data))
}

fn make_node(id: &str, name: &str, body_pad: usize) -> SemanticNode {
    let mut body = format!("export function {name}(): number {{ const s = \"{TENANT_SECRET_SENTINEL}\"; const p = \"");
    body.extend(std::iter::repeat_n('x', body_pad));
    body.push_str("\"; return s.length + p.length; }");
    SemanticNode {
        id: id.to_owned(),
        module: "lib".into(),
        kind: NodeKind::Function,
        name: name.into(),
        language: "ts".into(),
        file_path: Some("lib.ts".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}(): number"),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body,
        edges: vec![],
        external_imports: vec![].into(),
        span_indexed: false,
        symbol_spans: vec![],
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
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
                module: node.module.to_string(),
                name: node.name.clone(),
                kind: node.kind.clone(),
                language: node.language.to_string(),
                contract_hash: sha384_hex(serde_json::to_vec(&node.contract).unwrap().as_slice()),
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

struct TenantPushState {
    ns: String,
    caller: TenantCaller,
    signer: ActorKeyPair,
    genesis_hash: String,
    graph: SemanticGraph,
    prev_hash: String,
    audit_hashes: Vec<String>,
    frontier_tips: BTreeMap<String, Vec<String>>,
    last_patch_id: Option<String>,
    step: usize,
}

impl TenantPushState {
    fn new(mgr: &TenantManager, org: &str, repo: &str, actor: &str) -> Self {
        let baseline = CapabilityPolicy {
            can_sync_remote: true,
            can_excise_actors: true,
            ..CapabilityPolicy::default()
        };
        mgr.create_or_update_org(org, org, OrgCapabilityPolicy::new(org, baseline.clone()))
            .unwrap();
        mgr.create_repo(org, repo, RepoCapabilityOverride::default())
            .unwrap();
        let signer = ActorKeyPair::generate(actor).unwrap();
        mgr.enroll_repo_actor(
            org,
            repo,
            &signer.actor_id,
            &signer.public_key_b64,
            Some(baseline),
        )
        .unwrap();
        let ns = format!("{org}/{repo}");
        let graph = SemanticGraph::new(vec![]);
        let genesis_hash = make_checkpoint(&mgr.objects, &ns, 0, 0, &graph);
        let caller = TenantCaller {
            org: org.to_owned(),
            repo: repo.to_owned(),
            actor_id: signer.actor_id.clone(),
            is_admin: true,
            can_write: true,
            can_manage_policy: true,
            cert: None,
            cert_chain: vec![],
        };
        Self {
            ns,
            caller,
            signer,
            genesis_hash,
            graph,
            prev_hash: PatchLogStore::genesis_hash(),
            audit_hashes: Vec::new(),
            frontier_tips: BTreeMap::new(),
            last_patch_id: None,
            step: 0,
        }
    }

    fn push_add_node(&mut self, mgr: &TenantManager, id: &str, name: &str, pad: usize) {
        let node = make_node(id, name, pad);
        let patch_id = format!("p-{}-{}", self.signer.actor_id, self.step + 1);
        let mut patch = CausalPatch {
            metadata: BTreeMap::new(),
            id: patch_id.clone(),
            author: self.signer.actor_id.clone(),
            intent: format!("add {name}"),
            goal_id: None,
            base_frontier: format!("F{}", self.step),
            parents: self.last_patch_id.iter().cloned().collect(),
            assumes: vec![],
            mutates: vec![GraphOp::AddNode { node: node.clone() }],
            read_deps: vec![],
            removed_witnesses: vec![],
            witnesses: vec![],
            principal: Some(Principal {
                actor_id: self.signer.actor_id.clone(),
                actor_type: ActorType::Agent,
                delegated_by: "ket-operator".to_owned(),
                session_id: None,
            }),
            signature: None,
            co_signed: false,
            authorization: None,
        };
        sign_patch(&mut patch, &self.signer).unwrap();
        let entry_hash = PatchLogStore::compute_entry_hash(&self.prev_hash, &patch).unwrap();
        let entry = LogEntry {
            index: self.step,
            prev_hash: self.prev_hash.clone(),
            entry_hash,
            patch,
        };
        self.prev_hash.clone_from(&entry.entry_hash);
        let entry_hash = store_json_obj(&mgr.objects, &self.ns, &entry);
        self.audit_hashes.push(entry_hash);
        self.graph.upsert_node(node);
        self.step += 1;
        self.frontier_tips
            .insert(format!("F{}", self.step), vec![patch_id.clone()]);
        self.last_patch_id = Some(patch_id);
        let latest_hash = make_checkpoint(
            &mgr.objects,
            &self.ns,
            self.step,
            self.audit_hashes.len(),
            &self.graph,
        );
        let inventory = SyncInventory {
            goals: BTreeMap::new(),
            releases: BTreeMap::new(),
            version: 1,
            genesis: self.genesis_hash.clone(),
            latest: latest_hash,
            audit: self.audit_hashes.clone(),
            frontier_tips: self.frontier_tips.clone(),
            public_keys: BTreeMap::from([(
                self.signer.actor_id.clone(),
                self.signer.public_key_b64.clone(),
            )]),
            certs: vec![],
            excision_epoch: 0,
            excision_records: vec![],
            tracks: None,
            track_heads: BTreeMap::new(),
            required_plugins: BTreeMap::new(),
            opaque_path_hashes: BTreeSet::new(),
            format_activation: None,
        };
        let manifest = sha384_hex(&serde_json::to_vec(&inventory).unwrap());
        let signature = self
            .signer
            .sign_bytes(format!("ket-sync-v1:{manifest}").as_bytes())
            .unwrap();
        let req = SyncPushRequest {
            head: SyncHead {
                manifest,
                signer: self.signer.actor_id.clone(),
                signature,
            },
            inventory,
            signer_cert: None,
            signer_cert_chain: vec![],
            actor_certs: vec![],
        };
        let resp = mgr.commit_sync_push(&self.caller, req).unwrap();
        assert!(resp.ok);
    }
}

#[test]
fn hosted_tip_cache_enforces_tenant_isolation_eviction_and_rights_invalidation() {
    let objects: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::default());
    let metadata: Arc<dyn MetadataStore> =
        Arc::new(StructuredSqlMetadataStore::new(InMemorySqlBackend::default()));
    let ca_key = ActorKeyPair::generate("ket-ca-349").unwrap();
    let ca = Arc::new(CaService::new(ca_key, vec![], metadata.clone()).unwrap());
    let telemetry = TelemetryCollector::new("ket-server-349");
    let mgr = TenantManager::new(objects, metadata, ca, telemetry, "admin-token");

    mgr.set_cache_budgets(HostedCacheBudgets {
        tip_cache_total_bytes: 16_000,
        tip_cache_per_tenant_bytes: 7_500,
    });

    let mut alpha_repo = TenantPushState::new(&mgr, "org-a", "repo-1", "actor-a1");
    let mut noisy_repo = TenantPushState::new(&mgr, "org-a", "repo-2", "actor-a2");
    let mut beta_repo = TenantPushState::new(&mgr, "org-b", "repo-1", "actor-b1");

    alpha_repo.push_add_node(&mgr, "ts_fn_a1_1", "fn_a1_1", 2000);
    beta_repo.push_add_node(&mgr, "ts_fn_b1_1", "fn_b1_1", 2000);

    assert!(mgr.tenant_tip_cache_bytes("org-a", "repo-1") > 0);
    assert!(mgr.tenant_tip_cache_bytes("org-b", "repo-1") > 0);

    noisy_repo.push_add_node(&mgr, "ts_fn_a2_big", "fn_a2_big", 10_000);
    assert_eq!(
        mgr.tenant_tip_cache_bytes("org-a", "repo-2"),
        0,
        "oversized noisy tenant must bypass cache rather than evicting isolated tenants"
    );
    assert!(
        mgr.tenant_tip_cache_bytes("org-a", "repo-1") > 0
            && mgr.tenant_tip_cache_bytes("org-b", "repo-1") > 0,
        "isolated tenants must remain cached when a noisy tenant exceeds per-tenant cap"
    );
    let m1 = mgr.tip_cache_metrics();
    assert_eq!(m1.oversized_bypasses, 1);
    assert!(m1.resident_bytes <= m1.budget_bytes);

    mgr.update_repo_policy("org-a", "repo-1", RepoCapabilityOverride::default())
        .unwrap();
    assert_eq!(
        mgr.tenant_tip_cache_bytes("org-a", "repo-1"),
        0,
        "repo policy update must invalidate that tenant's cached tip"
    );
    assert!(
        mgr.tenant_tip_cache_bytes("org-b", "repo-1") > 0,
        "policy update in org-a/repo-1 must not invalidate org-b/repo-1"
    );

    alpha_repo.push_add_node(&mgr, "ts_fn_a1_2", "fn_a1_2", 500);
    beta_repo.push_add_node(&mgr, "ts_fn_b1_2", "fn_b1_2", 500);

    let m2 = mgr.tip_cache_metrics();
    assert!(m2.hits >= 1, "org-b/repo-1 should hit cached tip: {m2:?}");
    assert!(
        m2.misses >= 1,
        "invalidated org-a/repo-1 should reload cleanly: {m2:?}"
    );
    assert!(m2.invalidations >= 1);
    assert!(m2.resident_bytes <= m2.budget_bytes);

    mgr.revoke_repo_actor("org-b", "repo-1", "actor-b1").unwrap();
    assert_eq!(
        mgr.tenant_tip_cache_bytes("org-b", "repo-1"),
        0,
        "revoking actor must invalidate that tenant's cached tip"
    );
}

#[test]
fn hosted_metrics_endpoint_exposes_cache_metrics_without_source_content() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = KetServerConfig::local(tmp.path(), "127.0.0.1:0", "admin-token").unwrap();
    let server = KetServerHandle::start(cfg).unwrap();

    let client = ureq::Agent::new_with_defaults();
    let json_resp = client
        .get(&format!("{}/v1/metrics", server.addr))
        .header("Authorization", "Bearer admin-token")
        .call()
        .unwrap();
    assert_eq!(json_resp.status(), 200);
    let body: Value = json_resp.into_body().read_json().unwrap();
    let raw_json = serde_json::to_string(&body).unwrap();
    assert!(!raw_json.contains(TENANT_SECRET_SENTINEL));
    assert_eq!(body["caches"][0]["name"], "hosted_repo_tips");

    let prom_resp = client
        .get(&format!("{}/v1/metrics?format=prometheus", server.addr))
        .header("Authorization", "Bearer admin-token")
        .call()
        .unwrap();
    assert_eq!(prom_resp.status(), 200);
    let prom_text = prom_resp.into_body().read_to_string().unwrap();
    assert!(prom_text.contains("ket_cache_resident_bytes{cache=\"hosted_repo_tips\"}"));
    assert!(!prom_text.contains(TENANT_SECRET_SENTINEL));
}
