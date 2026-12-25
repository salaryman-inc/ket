use crate::object_store::ContentObjectStore;
use crate::transaction::{revision, Transaction};
use crate::write_atomic;
use ket_core::{
    apply_patch_set, ActorType, Assumption, CausalPatch, EnvironmentManager, FinalityController,
    FrontierId, GraphOp, KetRepo, MetricsTracker, NarrativeEntry, NarrativeLedger, NodeId, NodeKind,
    PersistedEnvState, PreviewDeployEvent, PreviewDeployHook, PreviewDeployStatus, Principal,
    SemanticGraph, SolveReport, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::persistence::{read_json_lines, WorkspaceLock};
use ket_crypto::{
    authorize_patch, partition_for_excision, sign_patch, verify_patch_signature,
    verify_signed_cert_offline, ActorKeyPair, AuthDecision, CapabilityPolicy, CertDecision,
    KeyRegistry, LmsReleaseAttestation, LmsReleaseKeyPair, PatchLogStore, ReleaseManifest,
    ShortLivedCert,
};
use ket_lang::{
    create_default_language_registry, LanguageBindRequest, LanguageRegistry,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpProfile {
    Full,
    Agent,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedKetConfig {
    pub version: u32,
    pub domain: String,
    pub policies: BTreeMap<String, CapabilityPolicy>,
    pub public_keys: BTreeMap<String, String>,
    #[serde(default)]
    pub human_actors: BTreeSet<String>,
    #[serde(default)]
    pub deploy_webhook_urls: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceState {
    #[serde(flatten)]
    env: PersistedEnvState,
    #[serde(default)]
    patch_counter: usize,
    #[serde(default)]
    log_entry_count: usize,
    #[serde(default)]
    log_tip: Option<String>,
    #[serde(default)]
    frontier_tips: BTreeMap<FrontierId, Vec<String>>,
    #[serde(default)]
    pending: Vec<CausalPatch>,
    #[serde(default)]
    superpositions: Vec<ket_core::SuperpositionNode>,
    #[serde(default)]
    conflicts: Vec<ket_core::CausalConflict>,
}

pub fn canonical_client_edit_payload(actor_id: &str, module: &str, code: &str) -> Vec<u8> {
    format!("ket-client-edit-v1:{actor_id}:{module}:{code}").into_bytes()
}

pub fn canonical_human_cosign_payload(actor_id: &str, module: &str, code: &str) -> Vec<u8> {
    format!("ket-human-cosign-v1:{actor_id}:{module}:{code}").into_bytes()
}

pub fn canonical_preview_approval_payload(slug: &str, approver_id: &str) -> Vec<u8> {
    format!("ket-preview-approve-v1:{slug}:{approver_id}").into_bytes()
}

/// Issue #9: Vendor-neutral HTTP POST Preview Deploy Webhook dispatcher.
#[derive(Debug)]
pub struct HttpPreviewWebhookHook {
    pub urls: Arc<Mutex<Vec<String>>>,
}

impl PreviewDeployHook for HttpPreviewWebhookHook {
    fn on_preview_event(&self, event: &PreviewDeployEvent) {
        let urls = self.urls.lock().unwrap().clone();
        let body = serde_json::to_string(event).unwrap_or_default();
        for url in urls {
            let _ = post_json_best_effort(&url, &body);
        }
    }
}

fn post_json_best_effort(url: &str, body: &str) -> Result<(), String> {
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| "Only http:// supported for built-in webhook POST".to_string())?;
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let mut stream = TcpStream::connect(host_port).map_err(|e| e.to_string())?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

pub type CustomVerifierFn =
    Arc<dyn Fn(&SemanticGraph, &[Witness]) -> VerificationResult + Send + Sync>;

struct VerifierHook(CustomVerifierFn);

impl std::fmt::Debug for VerifierHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifierHook(..)")
    }
}

fn run_verifier(
    registry: &LanguageRegistry,
    custom: Option<&VerifierHook>,
    graph: &SemanticGraph,
    witnesses: &[Witness],
) -> VerificationResult {
    if let Some(hook) = custom {
        return (hook.0)(graph, witnesses);
    }
    match registry.verify_polyglot_graph(graph, witnesses) {
        Ok(res) => res,
        Err(err) => VerificationResult {
            ok: false,
            type_errors: vec![format!("Verification failed (fail-closed): {err}")],
            witness_results: vec![],
            timings: VerificationTimings {
                projection_ms: 0.0,
                typecheck_ms: 0.0,
                witnesses_ms: 0.0,
                total_ms: 0.0,
            },
        },
    }
}

fn parse_witnesses_arg(args: &Value) -> Vec<Witness> {
    if let Some(arr) = args["witnesses"].as_array() {
        arr.iter()
            .filter_map(|v| serde_json::from_value::<Witness>(v.clone()).ok())
            .collect()
    } else {
        Vec::new()
    }
}

#[derive(Debug)]
pub struct KetWorkspaceServer {
    pub source_dir: PathBuf,
    pub store_root: PathBuf,
    pub profile: McpProfile,
    pub registry: LanguageRegistry,
    pub genesis_graph: SemanticGraph,
    pub repo: KetRepo,
    pub envs: EnvironmentManager,
    pub keys: KeyRegistry,
    pub policies: BTreeMap<String, CapabilityPolicy>,
    pub human_actors: BTreeSet<String>,
    pub trusted_cas: BTreeMap<String, ActorKeyPair>,
    pub revoked_cert_ids: Vec<String>,
    pub log: PatchLogStore,
    pub object_store: ContentObjectStore,
    pub checkpoint_replayed_from: usize,
    pub finality: FinalityController,
    pub excised_patch_ids: BTreeSet<String>,
    pub narrative: NarrativeLedger,
    pub metrics: MetricsTracker,
    pub deploy_webhook_urls: Arc<Mutex<Vec<String>>>,
    persisted_actors: RefCell<BTreeSet<String>>,
    disk_revision: Cell<Option<[u8; 64]>>,
    patch_counter: usize,
    read_tracking: BTreeMap<String, BTreeMap<NodeId, FrontierId>>,
    custom_verifier: Option<VerifierHook>,
    pub sse_events: Vec<String>,
}

impl KetWorkspaceServer {
    pub fn new(
        source_dir: impl AsRef<Path>,
        store_root: Option<PathBuf>,
        profile: McpProfile,
    ) -> Result<Self, String> {
        let source_dir = source_dir.as_ref().to_path_buf();
        let store_root = store_root.unwrap_or_else(|| source_dir.clone());
        let ket_dir = store_root.join(".ket");
        let lock = WorkspaceLock::acquire(&ket_dir)?;
        Transaction::recover(&ket_dir)?;
        Self::load_locked(source_dir, store_root, profile, &lock)
    }

    fn load_locked(
        source_dir: PathBuf,
        store_root: PathBuf,
        profile: McpProfile,
        lock: &WorkspaceLock,
    ) -> Result<Self, String> {
        let ket_dir = store_root.join(".ket");
        let registry = create_default_language_registry();
        let object_store = ContentObjectStore::open(&store_root)?;
        let log = PatchLogStore::open_locked(ket_dir.join("log.jsonl"), lock)?;
        let integrity = log.verify_integrity(None);
        if !integrity.ok {
            return Err(format!("Corrupt log.jsonl: {}", integrity.errors.join(", ")));
        }
        let metrics = MetricsTracker {
            events: read_json_lines(&ket_dir.join("metrics.jsonl"))?,
        };

        let genesis_graph = if let Some(genesis_cp) = object_store.load_named_checkpoint("genesis")?
        {
            object_store.hydrate_graph(&genesis_cp)?
        } else {
            let ingested = registry.ingest_polyglot_repo(&source_dir)?;
            object_store.write_checkpoint_locked(
                Some("genesis"), "F0", 0, 0, &ingested.graph, None,
            )?;
            ingested.graph
        };

        let repo = KetRepo::new(genesis_graph.clone(), vec![]);
        let mut envs = EnvironmentManager::new(genesis_graph.clone());
        let webhook_urls = Arc::new(Mutex::new(Vec::new()));
        envs.register_deploy_hook(Box::new(HttpPreviewWebhookHook {
            urls: webhook_urls.clone(),
        }));

        let mut server = Self {
            source_dir,
            store_root,
            profile,
            registry,
            genesis_graph,
            repo,
            envs,
            keys: KeyRegistry::default(),
            policies: BTreeMap::new(),
            human_actors: BTreeSet::new(),
            trusted_cas: BTreeMap::new(),
            revoked_cert_ids: Vec::new(),
            log,
            object_store,
            checkpoint_replayed_from: 0,
            finality: FinalityController::default(),
            excised_patch_ids: BTreeSet::new(),
            narrative: NarrativeLedger::default(),
            metrics,
            deploy_webhook_urls: webhook_urls,
            persisted_actors: RefCell::default(),
            disk_revision: Cell::new(Some(revision(&ket_dir)?)),
            patch_counter: 0,
            read_tracking: BTreeMap::new(),
            custom_verifier: None,
            sse_events: Vec::new(),
        };

        server.load_persisted_config()?;
        server.load_persisted_state()?;
        if let Some(cp) = server.object_store.load_latest_checkpoint()? {
            if cp.log_entry_count > server.log.entries.len() {
                return Err("Checkpoint is ahead of log.jsonl: possible audit log truncation".into());
            }
            if cp.history_hash.as_ref() == Some(&server.history_hash(cp.log_entry_count)) {
                server.repo.graph = server.object_store.hydrate_graph(&cp)?;
                server.repo.frontier_index = cp.frontier_index;
                server.repo.record_current_snapshot();
                server.checkpoint_replayed_from = cp.log_entry_count;
                server.hydrate_dag_from_log(cp.log_entry_count);
            }
        }
        server.replay_log_from(server.checkpoint_replayed_from)?;

        Ok(server)
    }

    fn history_hash(&self, count: usize) -> String {
        let mut hash = Sha512::new();
        if let Some(last) = self.log.entries[..count].last() {
            hash.update(last.entry_hash.as_bytes());
        }
        for id in &self.excised_patch_ids {
            hash.update([0]);
            hash.update(id.as_bytes());
        }
        hex::encode(hash.finalize())
    }

    fn hydrate_dag_from_log(&mut self, up_to: usize) {
        let limit = up_to.min(self.log.entries.len());
        self.repo
            .frontier_snapshots
            .insert("F0".to_string(), self.genesis_graph.clone());
        for entry in &self.log.entries[..limit] {
            if self.excised_patch_ids.contains(&entry.patch.id) {
                continue;
            }
            self.repo.dag.record_committed(&entry.patch);
            self.repo.registered_witnesses.extend(entry.patch.witnesses.clone());
            for op in &entry.patch.mutates {
                self.repo
                    .last_writer_by_node
                    .insert(op.target_node_id().to_string(), entry.patch.clone());
            }
        }
    }

    pub fn set_custom_verifier(&mut self, verifier: Option<CustomVerifierFn>) {
        self.custom_verifier = verifier.map(VerifierHook);
    }

    pub fn verify_graph(
        &self,
        graph: &SemanticGraph,
        witnesses: &[Witness],
    ) -> VerificationResult {
        run_verifier(&self.registry, self.custom_verifier.as_ref(), graph, witnesses)
    }

    fn solve_repo(&mut self) -> SolveReport {
        let registry = &self.registry;
        let custom = self.custom_verifier.as_ref();
        let verifier = |g: &SemanticGraph, w: &[Witness]| run_verifier(registry, custom, g, w);
        self.repo.solve(Some(&verifier))
    }

    fn commit_advanced_patches(
        &mut self,
        report: &ket_core::SolveReport,
        default_env: &str,
        trigger_patch_id: Option<&str>,
        trigger_env: Option<&str>,
    ) {
        let mut any_committed = false;
        for pid in &report.advanced_patch_ids {
            if self.log.entries.iter().any(|e| e.patch.id == *pid) {
                continue;
            }
            let Some(landed_patch) = self
                .repo
                .landed_patches
                .iter()
                .rfind(|lp| lp.id == *pid)
                .cloned()
            else {
                continue;
            };
            let actor_reads = self
                .read_tracking
                .entry(landed_patch.author.clone())
                .or_default();
            for op in &landed_patch.mutates {
                actor_reads.insert(
                    op.target_node_id().to_string(),
                    report.new_frontier.clone(),
                );
            }
            self.log.stage(landed_patch.clone());
            self.finality.mark_tentative(pid);
            let verified_ms = report.components.iter().find_map(|cr| {
                if cr.advanced_patch_ids.contains(pid) {
                    cr.verification
                        .as_ref()
                        .filter(|v| v.ok)
                        .map(|v| v.timings.total_ms)
                } else {
                    None
                }
            });
            if let Some(ms) = verified_ms {
                self.finality.settle(pid);
                self.metrics.record("verify", Some(ms), pid);
            }
            let env_name = if trigger_patch_id == Some(pid.as_str()) {
                trigger_env.unwrap_or(default_env)
            } else {
                default_env
            };
            let _ = self.envs.land_in_env(env_name, landed_patch.clone());
            if let Some(ref gid) = landed_patch.goal_id {
                self.narrative.append(NarrativeEntry {
                    goal_id: gid.clone(),
                    frontier: report.new_frontier.clone(),
                    actor_id: landed_patch.author.clone(),
                    patch_id: pid.clone(),
                    summary: landed_patch.intent.clone(),
                    kind: "edit_collapsed".to_string(),
                });
            }
            self.metrics.record("edit_collapsed", None, pid);
            any_committed = true;
        }
        if any_committed {
            self.sse_events
                .push(format!("event: frontier\ndata: {}\n\n", report.new_frontier));
        }
    }

    /// Submit and solve pre-computed semantic graph operations (used by per-node IDE lens landing).
    pub fn land_ops_patch(
        &mut self,
        actor_id: &str,
        intent: &str,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
    ) -> Result<Option<String>, String> {
        self.land_ops_patch_with_signer(actor_id, intent, base_frontier, assumes, mutates, None)
    }

    /// Submit and solve pre-computed semantic graph operations signed with an optional local client keypair.
    pub fn land_ops_patch_with_signer(
        &mut self,
        actor_id: &str,
        intent: &str,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        local_signer: Option<&ActorKeyPair>,
    ) -> Result<Option<String>, String> {
        self.mutate(false, |ws| {
            ws.land_ops_locked(actor_id, intent, base_frontier, assumes, mutates, local_signer)
        })
    }

    fn land_ops_locked(
        &mut self,
        actor_id: &str,
        intent: &str,
        base_frontier: FrontierId,
        assumes: Vec<Assumption>,
        mutates: Vec<GraphOp>,
        local_signer: Option<&ActorKeyPair>,
    ) -> Result<Option<String>, String> {
        if mutates.is_empty() {
            return Ok(None);
        }
        let Some(registered_kp) = self.keys.get(actor_id).cloned() else {
            return Err(format!("Unknown actor {actor_id}: actor is not registered"));
        };
        let Some(pol) = self.policies.get(actor_id).cloned() else {
            return Err(format!("No capability policy registered for actor {actor_id}"));
        };
        self.patch_counter += 1;
        let patch_id = format!("p_{}_{}", self.patch_counter, actor_id);
        let parents = self.repo.tip_patch_ids_at(&base_frontier);

        let mut patch = CausalPatch {
            id: patch_id.clone(),
            author: actor_id.to_string(),
            intent: intent.to_string(),
            goal_id: None,
            base_frontier,
            parents,
            assumes,
            mutates,
            witnesses: vec![],
            principal: Some(Principal {
                actor_id: actor_id.to_string(),
                actor_type: if self.human_actors.contains(actor_id) {
                    ActorType::Human
                } else {
                    ActorType::Agent
                },
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            }),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            human_co_signed: false,
        };

        if let Some(signer) = local_signer {
            sign_patch(&mut patch, signer)?;
            if !verify_patch_signature(&patch, &registered_kp) {
                return Err("Invalid ML-DSA-87 signature from local client keypair".to_string());
            }
        } else if registered_kp.private_key_b64.is_some() {
            sign_patch(&mut patch, &registered_kp)?;
        } else {
            return Err(format!(
                "Actor {actor_id} is registered public-key-only and requires a signed patch"
            ));
        }

        let decision = authorize_patch(&pol, &patch);
        if decision != AuthDecision::Allowed {
            self.metrics.record("security_rejected", None, &patch_id);
            return Err(format!("Security policy rejected lens patch: {decision:?}"));
        }

        self.envs.record_patch(patch.clone());
        self.repo.submit_patch(patch);
        let report = self.solve_repo();
        let landed = report.advanced_patch_ids.contains(&patch_id);
        self.commit_advanced_patches(&report, "dev", Some(patch_id.as_str()), Some("dev"));
        if landed {
            Ok(Some(patch_id))
        } else {
            Ok(None)
        }
    }

    pub fn add_deploy_webhook(&mut self, url: impl Into<String>) {
        let u = url.into();
        let mut list = self.deploy_webhook_urls.lock().unwrap();
        if !list.contains(&u) {
            list.push(u);
        }
    }

    pub fn register_public_key_agent(
        &mut self,
        actor_id: &str,
        public_key_b64: &str,
        policy: CapabilityPolicy,
    ) {
        self.keys.register_public_key(actor_id, public_key_b64);
        self.policies.insert(actor_id.to_string(), policy);
    }

    pub fn register_human_public_key(
        &mut self,
        actor_id: &str,
        public_key_b64: &str,
        policy: CapabilityPolicy,
    ) {
        self.keys.register_public_key(actor_id, public_key_b64);
        self.policies.insert(actor_id.to_string(), policy);
        self.human_actors.insert(actor_id.to_string());
    }

    pub fn add_trusted_ca(&mut self, ca_public: &ActorKeyPair) {
        self.trusted_cas
            .insert(ca_public.actor_id.clone(), ca_public.public_only());
    }

    pub fn revoke_cert(&mut self, cert_id: impl Into<String>) {
        let id = cert_id.into();
        if !self.revoked_cert_ids.contains(&id) {
            self.revoked_cert_ids.push(id);
        }
    }

    fn reject(&mut self, actor: &str, reason: &str) -> Value {
        self.metrics.record("security_rejected", None, actor);
        json!({"ok": false, "status": "security_rejected", "reason": reason})
    }

    fn actor_credentials(
        &mut self,
        actor: &str,
        args: &Value,
    ) -> Result<(ActorKeyPair, CapabilityPolicy), Value> {
        if args["cert"].is_null() {
            return match (self.keys.get(actor), self.policies.get(actor)) {
                (Some(key), Some(policy)) => Ok((key.clone(), policy.clone())),
                _ => Err(self.reject(actor, "unknown_actor_not_registered")),
            };
        }
        let Ok(cert) = serde_json::from_value::<ShortLivedCert>(args["cert"].clone()) else {
            return Err(self.reject(actor, "invalid_certificate"));
        };
        if cert.actor_id != actor {
            return Err(self.reject(actor, "cert_actor_mismatch"));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let decision =
            verify_signed_cert_offline(&self.trusted_cas, &self.revoked_cert_ids, now, &cert);
        if decision != CertDecision::Valid {
            let mut rejection = self.reject(actor, "invalid_certificate");
            rejection["certDecision"] = json!(decision);
            return Err(rejection);
        }
        if self
            .keys
            .get(actor)
            .is_some_and(|key| key.public_key_b64 != cert.subject_public_key_b64)
        {
            return Err(self.reject(actor, "cert_key_mismatch"));
        }
        let key = ActorKeyPair {
            actor_id: cert.actor_id,
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: cert.subject_public_key_b64,
            private_key_b64: None,
        };
        let mut policy = self
            .policies
            .get(actor)
            .cloned()
            .unwrap_or_else(|| CapabilityPolicy {
                allowed_nodes: cert.allowed_nodes.clone(),
                allow_new_network_effect: false,
                allow_new_db_effect: false,
                protected_witnesses: vec![],
            });
        if !cert.allowed_nodes.iter().any(|n| n == "*") {
            if policy.allowed_nodes.iter().any(|n| n == "*") {
                policy.allowed_nodes = cert.allowed_nodes;
            } else {
                policy
                    .allowed_nodes
                    .retain(|n| cert.allowed_nodes.contains(n));
            }
        }
        Ok((key, policy))
    }

    /// Keep the public audit key without granting a certificate holder a permanent policy.
    fn remember_signer(&mut self, key: &ActorKeyPair) {
        if self.keys.get(&key.actor_id).is_none() {
            self.keys
                .register_public_key(&key.actor_id, &key.public_key_b64);
        }
    }

    fn verify_human_cosign_arg(
        &self,
        actor_id: &str,
        module: &str,
        code: &str,
        args: &Value,
    ) -> Result<bool, String> {
        let cosigner_opt = args["humanCoSignerId"].as_str();
        let cosig_opt = args["humanCoSignature"].as_str();
        match (cosigner_opt, cosig_opt) {
            (None, None) => Ok(false),
            (Some(cosigner_id), Some(sig)) => {
                if cosigner_id == actor_id {
                    return Err("Actor cannot self-cosign its own patch".to_string());
                }
                if !self.human_actors.contains(cosigner_id) {
                    return Err(format!(
                        "Co-signer {cosigner_id} is not a registered human principal"
                    ));
                }
                let Some(kp) = self.keys.get(cosigner_id) else {
                    return Err(format!("No public key registered for human {cosigner_id}"));
                };
                let payload = canonical_human_cosign_payload(actor_id, module, code);
                if kp.verify_bytes(&payload, sig) {
                    Ok(true)
                } else {
                    Err("Invalid ML-DSA-87 human co-signature".to_string())
                }
            }
            _ => Err("Human co-sign requires both humanCoSignerId and humanCoSignature".to_string()),
        }
    }

    pub fn ensure_agent(&mut self, actor_id: &str) -> Result<(), String> {
        if self.keys.get(actor_id).is_none() {
            self.keys.generate_for(actor_id)?;
        }
        self.policies
            .entry(actor_id.to_string())
            .or_insert_with(|| CapabilityPolicy {
                allowed_nodes: vec!["*".to_string()],
                allow_new_network_effect: false,
                allow_new_db_effect: false,
                protected_witnesses: vec![],
            });
        Ok(())
    }

    /// Refresh only after locking. A long-lived daemon must never solve a new
    /// edit on a snapshot taken before a concurrent CLI writer committed.
    fn lock_current(&mut self) -> Result<WorkspaceLock, String> {
        let dir = self.store_root.join(".ket");
        let lock = WorkspaceLock::acquire(&dir)?;
        Transaction::recover(&dir)?;
        if self.disk_revision.get() != Some(revision(&dir)?) {
            let mut fresh = Self::load_locked(
                self.source_dir.clone(), self.store_root.clone(), self.profile, &lock,
            )?;
            for (id, key) in &self.keys.keys {
                if let Some(public) = fresh.keys.keys.get_mut(id) {
                    if key.public_key_b64 == public.public_key_b64 {
                        public.private_key_b64.clone_from(&key.private_key_b64);
                    } else if key.private_key_b64.is_some() {
                        return Err(format!("Actor {id} key changed in another process"));
                    }
                } else if !self.persisted_actors.borrow().contains(id) {
                    fresh.keys.keys.insert(id.clone(), key.clone());
                    if let Some(policy) = self.policies.get(id) {
                        fresh.policies.insert(id.clone(), policy.clone());
                    }
                    if self.human_actors.contains(id) {
                        fresh.human_actors.insert(id.clone());
                    }
                }
            }
            for url in self.deploy_webhook_urls.lock().unwrap().iter() {
                fresh.add_deploy_webhook(url);
            }
            fresh.custom_verifier = self.custom_verifier.take();
            fresh.trusted_cas = std::mem::take(&mut self.trusted_cas);
            fresh.revoked_cert_ids = std::mem::take(&mut self.revoked_cert_ids);
            fresh.read_tracking = std::mem::take(&mut self.read_tracking);
            fresh.sse_events = std::mem::take(&mut self.sse_events);
            fresh.narrative = std::mem::take(&mut self.narrative);
            fresh.finality = std::mem::take(&mut self.finality);
            *self = fresh;
        }
        Ok(lock)
    }

    /// Hold the workspace lock across an operation on a current immutable
    /// snapshot, including CLI projection or stateful release signing.
    pub fn with_snapshot<T>(
        &mut self,
        operation: impl FnOnce(&Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = self.lock_current()?;
        operation(self)
    }

    /// Invalidate the cached revision until publication finishes. On any error
    /// the next request reloads the last durable state.
    fn mutate<T>(
        &mut self,
        checkpoint: bool,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let _lock = self.lock_current()?;
        let before = self.log.entries.len();
        self.disk_revision.set(None);
        let value = operation(self)?;
        self.persist_metadata()?;
        if checkpoint || self.log.entries.len() > before + 1 {
            self.persist_checkpoint()?;
        }
        Ok(value)
    }

    pub fn persist_all(&self) -> Result<(), String> {
        let dir = self.store_root.join(".ket");
        let _lock = WorkspaceLock::acquire(&dir)?;
        Transaction::recover(&dir)?;
        if self.disk_revision.get() != Some(revision(&dir)?) {
            return Err("Stale workspace: refusing to persist over newer changes. Reopen and retry.".into());
        }
        self.persist_metadata()?;
        self.persist_checkpoint()
    }

    fn persist_metadata(&self) -> Result<(), String> {
        let ket_dir = self.store_root.join(".ket");
        let mut public_keys = BTreeMap::new();
        for (aid, kp) in &self.keys.keys {
            public_keys.insert(aid.clone(), kp.public_key_b64.clone());
        }
        let cfg = PersistedKetConfig {
            version: 1,
            domain: "ket.local".to_string(),
            policies: self.policies.clone(),
            public_keys,
            human_actors: self.human_actors.clone(),
            deploy_webhook_urls: self.deploy_webhook_urls.lock().unwrap().clone(),
        };
        let mut env_state = self.envs.export_persisted_state();
        env_state
            .excised_patch_ids
            .clone_from(&self.excised_patch_ids);
        let state = WorkspaceState {
            env: env_state,
            patch_counter: self.patch_counter,
            log_entry_count: self.log.entries.len(),
            log_tip: Some(self.log.tip_hash()),
            frontier_tips: self.repo.frontier_tips.clone(),
            pending: self.repo.pending_patches.clone(),
            superpositions: self.repo.active_superpositions.clone(),
            conflicts: self.repo.active_causal_conflicts.clone(),
        };
        let mut metrics = String::new();
        for ev in &self.metrics.events {
            metrics.push_str(&serde_json::to_string(ev).map_err(|e| e.to_string())?);
            metrics.push('\n');
        }
        let tx = Transaction {
            config: serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?,
            state: serde_json::to_string(&state).map_err(|e| e.to_string())?,
            log: self.log.encode()?,
            metrics,
        };
        tx.commit(&ket_dir)?;
        self.disk_revision.set(Some(revision(&ket_dir)?));
        self.persisted_actors.replace(cfg.public_keys.into_keys().collect());
        Ok(())
    }

    fn persist_checkpoint(&self) -> Result<(), String> {
        self.object_store.write_checkpoint_locked(
            None,
            &self.repo.frontier_id(),
            self.repo.frontier_index,
            self.log.entries.len(),
            &self.repo.graph,
            Some(self.history_hash(self.log.entries.len())),
        )?;
        Ok(())
    }

    fn load_persisted_config(&mut self) -> Result<(), String> {
        let cfg_path = self.store_root.join(".ket/config.json");
        if !cfg_path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(cfg_path).map_err(|e| e.to_string())?;
        let cfg: PersistedKetConfig = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        self.persisted_actors.replace(cfg.public_keys.keys().cloned().collect());
        for (aid, pol) in cfg.policies {
            self.policies.insert(aid, pol);
        }
        for (aid, pk) in cfg.public_keys {
            if self.keys.get(&aid).is_none() {
                self.keys.register_public_key(&aid, &pk);
            }
        }
        for ha in cfg.human_actors {
            self.human_actors.insert(ha);
        }
        *self.deploy_webhook_urls.lock().unwrap() = cfg.deploy_webhook_urls;
        Ok(())
    }

    fn load_persisted_state(&mut self) -> Result<(), String> {
        let st_path = self.store_root.join(".ket/state.json");
        if !st_path.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(st_path).map_err(|e| e.to_string())?;
        let st: WorkspaceState = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        if let Some(tip) = st.log_tip {
            let Some(prefix) = self.log.entries.get(..st.log_entry_count) else {
                return Err("Workspace state is ahead of log.jsonl: possible audit log truncation".into());
            };
            let actual = prefix.last().map_or_else(PatchLogStore::genesis_hash, |e| e.entry_hash.clone());
            if actual != tip {
                return Err("Workspace state and log.jsonl history disagree".into());
            }
        }
        self.excised_patch_ids.clone_from(&st.env.excised_patch_ids);
        self.envs.restore_persisted_state(st.env);
        self.patch_counter = st.patch_counter;
        self.repo.frontier_tips.extend(st.frontier_tips);
        self.repo.pending_patches = st.pending;
        self.repo.active_superpositions = st.superpositions;
        self.repo.active_causal_conflicts = st.conflicts;
        Ok(())
    }

    /// Reconstruct each solver advance as a single frontier even if it contains
    /// several patches and the process died before publishing its checkpoint.
    fn replay_log_from(&mut self, start_index: usize) -> Result<(), String> {
        self.patch_counter = self.patch_counter.max(self.log.entries.len());
        let mut patches = self.log.entries[start_index..]
            .iter()
            .map(|entry| &entry.patch)
            .filter(|patch| !self.excised_patch_ids.contains(&patch.id))
            .peekable();
        while let Some(first) = patches.peek() {
            let base = self.repo.frontier_index;
            let next = format!("F{}", base + 1);
            let mut tips = self.repo.tip_patch_ids_at(&next);
            if tips.is_empty() {
                tips.push(first.id.clone());
            }
            for id in &tips {
                let patch = patches.next().filter(|patch| &patch.id == id)
                    .ok_or_else(|| format!("Mismatched log batch at {next}"))?;
                self.repo.frontier_index = base;
                self.repo.replay_committed_patch(patch.clone())?;
            }
            self.repo.frontier_tips.insert(next, tips);
        }
        Ok(())
    }

    pub fn resolve_symbol_alias(&self, symbol: &str) -> Option<NodeId> {
        if self.repo.graph.get_node(symbol).is_some() {
            return Some(symbol.to_string());
        }
        if let Some((module, name)) = symbol.split_once("::") {
            if let Some(node) = self.repo.graph.find_by_module_and_name(module, name) {
                return Some(node.id.clone());
            }
            return self
                .repo
                .graph
                .get_nodes_by_module(module)
                .into_iter()
                .find(|n| n.previous_names.iter().any(|prev| prev == name))
                .map(|n| n.id.clone());
        }
        self.repo
            .graph
            .find_by_name(symbol)
            .into_iter()
            .next()
            .map(|n| n.id.clone())
    }

    pub fn get_tool_definitions(&self) -> Vec<Value> {
        if self.profile == McpProfile::Agent {
            return vec![
                json!({ "name": "ket_explore", "description": "Explore semantic graph nodes, Frontier status & active superpositions" }),
                json!({ "name": "ket_read", "description": "Read a semantic node by nodeId or module::name symbol alias" }),
                json!({ "name": "ket_check", "description": "Dry-run check a plain-code edit against typechecker & capabilities" }),
                json!({ "name": "ket_land", "description": "Submit & collapse (or queue) a plain-code semantic edit" }),
                json!({ "name": "ket_resolve", "description": "Resolve an A ⊕ B superposition with unified code" }),
            ];
        }
        vec![
            json!({ "name": "ket_status", "description": "Inspect Frontier, superpositions, pending patches & SHA-512 log integrity" }),
            json!({ "name": "ket_list_nodes", "description": "List semantic nodes in the active Frontier" }),
            json!({ "name": "ket_read", "description": "Read a node by nodeId or module::name alias" }),
            json!({ "name": "ket_edit", "description": "Submit a plain-code semantic edit" }),
            json!({ "name": "ket_solve", "description": "Solve queued patches component-by-component" }),
            json!({ "name": "ket_resolve_superposition", "description": "Resolve an active A ⊕ B superposition" }),
            json!({ "name": "ket_withdraw", "description": "Withdraw a pending patch" }),
            json!({ "name": "ket_story", "description": "Read intent-grouped narrative entries for a goalId" }),
            json!({ "name": "ket_envs", "description": "List dev/staging/prod environments and active preview Lenses" }),
            json!({ "name": "ket_preview_create", "description": "Create an auto-rebasing Preview Lens" }),
            json!({ "name": "ket_preview_approve", "description": "Record human approval on a Preview Lens" }),
            json!({ "name": "ket_preview_set_deployment", "description": "Callback to record live preview URL & deployment status (Issue #9)" }),
            json!({ "name": "ket_promote", "description": "Promote an environment or approved preview to staging/prod" }),
            json!({ "name": "ket_excise_actor", "description": "Excise a compromised actor via transitive causal taint tracing" }),
            json!({ "name": "ket_metrics", "description": "Return dogfood telemetry summary" }),
        ]
    }

    pub fn call_tool(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "ket_status" | "ket_explore" | "ket_read" | "ket_check" | "ket_story"
            | "ket_envs" | "ket_metrics" | "ket_list_nodes" => {
                let _lock = self.lock_current()?;
                self.call_tool_locked(name, args)
            }
            _ => self.mutate(name == "ket_excise_actor", |ws| ws.call_tool_locked(name, args)),
        }
    }

    fn call_tool_locked(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "ket_status" | "ket_explore" => {
                let integrity = self.log.verify_integrity(Some(&self.keys));
                let nodes: Vec<Value> = self
                    .repo
                    .graph
                    .nodes
                    .values()
                    .map(|n| {
                        json!({
                            "id": n.id,
                            "symbol": format!("{}::{}", n.module, n.name),
                            "module": n.module,
                            "name": n.name,
                            "kind": n.kind,
                            "language": n.language,
                            "signature": n.contract.signature,
                        })
                    })
                    .collect();
                Ok(json!({
                    "ok": true,
                    "frontier": self.repo.frontier_id(),
                    "nodeCount": self.repo.graph.nodes.len(),
                    "nodes": nodes,
                    "pendingPatches": self.repo.pending_patches.iter().map(|p| &p.id).collect::<Vec<_>>(),
                    "activeSuperpositions": self.repo.active_superpositions,
                    "activeCausalConflicts": self.repo.active_causal_conflicts,
                    "logIntegrity": integrity,
                }))
            }
            "ket_list_nodes" => {
                let nodes: Vec<Value> = self
                    .repo
                    .graph
                    .nodes
                    .values()
                    .map(|n| {
                        json!({
                            "id": n.id,
                            "module": n.module,
                            "name": n.name,
                            "kind": n.kind,
                            "language": n.language,
                            "signature": n.contract.signature,
                        })
                    })
                    .collect();
                Ok(json!({
                    "ok": true,
                    "frontier": self.repo.frontier_id(),
                    "nodes": nodes,
                }))
            }
            "ket_read" => {
                let actor_id = args["actorId"].as_str().unwrap_or("anonymous");
                let raw_ref = args["nodeId"]
                    .as_str()
                    .or_else(|| args["symbol"].as_str())
                    .ok_or_else(|| "ket_read requires nodeId or symbol".to_string())?;
                let node_id = self
                    .resolve_symbol_alias(raw_ref)
                    .ok_or_else(|| format!("Node not found: {raw_ref}"))?;
                let node = self
                    .repo
                    .graph
                    .get_node(&node_id)
                    .ok_or_else(|| format!("Node not found: {node_id}"))?;
                let rendered = ket_core::resolve_template(&node.body, &self.repo.graph, Some(node))?;
                let current_frontier = self.repo.frontier_id();
                self.read_tracking
                    .entry(actor_id.to_string())
                    .or_default()
                    .insert(node_id.clone(), current_frontier.clone());
                Ok(json!({
                    "ok": true,
                    "frontier": current_frontier,
                    "baseFrontier": current_frontier,
                    "nodeId": node.id,
                    "symbol": format!("{}::{}", node.module, node.name),
                    "module": node.module,
                    "language": node.language,
                    "code": rendered,
                    "readTracked": true,
                }))
            }
            "ket_check" => {
                let actor_id = args["actorId"].as_str().unwrap_or("agent").to_string();
                let target_node_id = args["nodeId"]
                    .as_str()
                    .or_else(|| args["symbol"].as_str())
                    .and_then(|s| self.resolve_symbol_alias(s));
                let module = args["module"]
                    .as_str()
                    .map(String::from)
                    .or_else(|| {
                        target_node_id
                            .as_deref()
                            .and_then(|id| self.repo.graph.get_node(id))
                            .map(|n| n.module.clone())
                    })
                    .unwrap_or_else(|| "pricing".to_string());
                let code = args["code"]
                    .as_str()
                    .ok_or_else(|| "ket_check requires code".to_string())?
                    .to_string();
                let lang = target_node_id
                    .as_deref()
                    .and_then(|id| self.repo.graph.get_node(id))
                    .map_or_else(
                        || args["language"].as_str().unwrap_or("ts").to_string(),
                        |n| n.language.clone(),
                    );
                let adapter = self.registry.get_adapter(&lang)?;
                let bound = adapter.bind_edit(
                    &self.repo.graph,
                    &LanguageBindRequest {
                        module: module.clone(),
                        code: code.clone(),
                        target_node_id,
                        behavior_tags: vec![],
                    },
                )?;
                let extra_witnesses = parse_witnesses_arg(args);
                let removed_witnesses: Vec<String> =
                    if let Some(arr) = args["removedWitnesses"].as_array() {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    } else {
                        Vec::new()
                    };
                let human_co_signed =
                    match self.verify_human_cosign_arg(&actor_id, &module, &code, args) {
                        Ok(v) => v,
                        Err(reason) => {
                            return Ok(json!({
                                "ok": false,
                                "dryRun": true,
                                "reason": reason,
                            }));
                        }
                    };
                let dry_patch = CausalPatch {
                    id: "__ket_check_dry_run__".to_string(),
                    author: actor_id.clone(),
                    intent: "dry_run_check".to_string(),
                    goal_id: None,
                    base_frontier: self.repo.frontier_id(),
                    parents: self.repo.tip_patch_ids_at(&self.repo.frontier_id()),
                    assumes: bound.assumes,
                    mutates: bound.ops.clone(),
                    witnesses: extra_witnesses.clone(),
                    principal: Some(Principal {
                        actor_id: actor_id.clone(),
                        actor_type: if self.human_actors.contains(&actor_id) {
                            ActorType::Human
                        } else {
                            ActorType::Agent
                        },
                        delegated_by: "ket-operator".to_string(),
                        session_id: None,
                    }),
                    signature: None,
                    read_deps: vec![],
                    removed_witnesses,
                    human_co_signed,
                };

                let Some(pol) = self.policies.get(&actor_id) else {
                    return Ok(json!({
                        "ok": false,
                        "dryRun": true,
                        "reason": "unknown_actor_not_registered",
                    }));
                };
                let auth_decision = Some(authorize_patch(pol, &dry_patch));
                if let Some(ref dec) = auth_decision {
                    if *dec != AuthDecision::Allowed {
                        return Ok(json!({
                            "ok": false,
                            "dryRun": true,
                            "opCount": bound.ops.len(),
                            "boundSymbols": bound.bound_symbols,
                            "authDecision": dec,
                        }));
                    }
                }

                let dry_res = apply_patch_set(&self.repo.graph, &[dry_patch]);
                let has_conflicts = !dry_res.structural_conflicts.is_empty()
                    || !dry_res.superpositions.is_empty()
                    || !dry_res.causal_conflicts.is_empty();
                let verification = if has_conflicts {
                    None
                } else {
                    let mut all_w = self.repo.registered_witnesses.clone();
                    all_w.extend(extra_witnesses.clone());
                    let changed_ids = self.repo.graph.diff_node_ids(&dry_res.graph);
                    let mut targeted: Vec<Witness> = dry_res
                        .graph
                        .select_affected_witnesses(&changed_ids, &all_w)
                        .into_iter()
                        .cloned()
                        .collect();
                    for w in &extra_witnesses {
                        if !targeted.iter().any(|tw| tw.id == w.id) {
                            targeted.push(w.clone());
                        }
                    }
                    Some(self.verify_graph(&dry_res.graph, &targeted))
                };
                let ok = !has_conflicts && verification.as_ref().is_some_and(|v| v.ok);
                Ok(json!({
                    "ok": ok,
                    "dryRun": true,
                    "opCount": bound.ops.len(),
                    "boundSymbols": bound.bound_symbols,
                    "authDecision": auth_decision,
                    "structuralConflicts": dry_res.structural_conflicts,
                    "superpositions": dry_res.superpositions,
                    "causalConflicts": dry_res.causal_conflicts,
                    "verification": verification,
                }))
            }
            "ket_edit" | "ket_land" => {
                let actor_id = args["actorId"].as_str().unwrap_or("agent").to_string();

                let (key, effective_policy) = match self.actor_credentials(&actor_id, args) {
                    Ok(credentials) => credentials,
                    Err(rejection) => return Ok(rejection),
                };

                let target_node_id = args["nodeId"]
                    .as_str()
                    .or_else(|| args["symbol"].as_str())
                    .and_then(|s| self.resolve_symbol_alias(s));

                let module = args["module"]
                    .as_str()
                    .map(String::from)
                    .or_else(|| {
                        target_node_id
                            .as_deref()
                            .and_then(|id| self.repo.graph.get_node(id))
                            .map(|n| n.module.clone())
                    })
                    .ok_or_else(|| "ket_edit requires module or existing symbol/nodeId".to_string())?;

                let code = args["code"]
                    .as_str()
                    .ok_or_else(|| "ket_edit requires code".to_string())?
                    .to_string();
                let intent = args["intent"]
                    .as_str()
                    .unwrap_or("Semantic edit")
                    .to_string();
                let goal_id = args["goalId"].as_str().map(String::from);
                let solve_mode = args["solveMode"].as_str().unwrap_or_else(|| {
                    if args["solve"].as_bool() == Some(false) {
                        "queue"
                    } else {
                        "immediate"
                    }
                });

                let human_co_signed =
                    match self.verify_human_cosign_arg(&actor_id, &module, &code, args) {
                        Ok(v) => v,
                        Err(reason) => {
                            self.metrics.record("security_rejected", None, &actor_id);
                            return Ok(json!({
                                "ok": false,
                                "status": "security_rejected",
                                "reason": reason,
                            }));
                        }
                    };

                let target_env = args["targetEnv"].as_str().unwrap_or("dev");
                if self
                    .envs
                    .environments
                    .get(target_env)
                    .is_some_and(|e| e.require_human_approval)
                    && !human_co_signed
                {
                    self.metrics.record("security_rejected", None, &actor_id);
                    return Ok(json!({
                        "ok": false,
                        "status": "security_rejected",
                        "reason": format!(
                            "Direct landing into {target_env} requires human approval"
                        ),
                    }));
                }

                let lang = target_node_id
                    .as_deref()
                    .and_then(|id| self.repo.graph.get_node(id))
                    .map_or_else(
                        || args["language"].as_str().unwrap_or("ts").to_string(),
                        |n| n.language.clone(),
                    );

                let effective_base_frontier = args["baseFrontier"]
                    .as_str()
                    .map(String::from)
                    .or_else(|| {
                        target_node_id.as_deref().and_then(|nid| {
                            self.read_tracking
                                .get(&actor_id)
                                .and_then(|reads| reads.get(nid))
                                .cloned()
                        })
                    })
                    .unwrap_or_else(|| self.repo.frontier_id());
                let bind_graph = self
                    .repo
                    .graph_at_frontier(&effective_base_frontier)
                    .unwrap_or(&self.repo.graph)
                    .clone();
                let parents = args["parents"].as_array().map_or_else(
                    || self.repo.tip_patch_ids_at(&effective_base_frontier),
                    |arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect::<Vec<_>>()
                    },
                );

                let adapter = self.registry.get_adapter(&lang)?;
                let bound = adapter.bind_edit(
                    &bind_graph,
                    &LanguageBindRequest {
                        module: module.clone(),
                        code: code.clone(),
                        target_node_id,
                        behavior_tags: vec![],
                    },
                )?;

                self.patch_counter += 1;
                let patch_id = format!("p_{}_{}", self.patch_counter, actor_id);
                let read_deps: Vec<NodeId> = if let Some(m) = self.read_tracking.get(&actor_id) {
                    m.keys().cloned().collect()
                } else {
                    Vec::new()
                };
                let removed_witnesses: Vec<String> =
                    if let Some(arr) = args["removedWitnesses"].as_array() {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    } else {
                        Vec::new()
                    };

                let mut patch = CausalPatch {
                    id: patch_id.clone(),
                    author: actor_id.clone(),
                    intent,
                    goal_id,
                    base_frontier: effective_base_frontier,
                    parents,
                    assumes: bound.assumes,
                    mutates: bound.ops,
                    witnesses: parse_witnesses_arg(args),
                    principal: Some(Principal {
                        actor_id: actor_id.clone(),
                        actor_type: if self.human_actors.contains(&actor_id) {
                            ActorType::Human
                        } else {
                            ActorType::Agent
                        },
                        delegated_by: "ket-operator".to_string(),
                        session_id: None,
                    }),
                    signature: args["clientSignature"].as_str().map(String::from),
                    read_deps,
                    removed_witnesses,
                    human_co_signed,
                };

                if let Some(sig) = patch.signature.as_deref() {
                    let req_payload = canonical_client_edit_payload(&actor_id, &module, &code);
                    if !verify_patch_signature(&patch, &key) && !key.verify_bytes(&req_payload, sig)
                    {
                        return Ok(self.reject(&actor_id, "Invalid ML-DSA-87 client signature"));
                    }
                } else if key.private_key_b64.is_some() {
                    sign_patch(&mut patch, &key)?;
                } else {
                    return Ok(self.reject(
                        &actor_id,
                        "Missing ML-DSA-87 clientSignature for public-key-only actor",
                    ));
                }

                let decision = authorize_patch(&effective_policy, &patch);
                if decision != AuthDecision::Allowed {
                    self.metrics.record("security_rejected", None, &patch_id);
                    return Ok(json!({
                        "ok": false,
                        "status": "security_rejected",
                        "patchId": patch_id,
                        "decision": decision,
                    }));
                }

                self.remember_signer(&key);
                self.envs.record_patch(patch.clone());

                if solve_mode == "queue" {
                    self.repo.submit_patch(patch);
                    return Ok(json!({
                        "ok": true,
                        "status": "queued",
                        "patchId": patch_id,
                        "frontier": self.repo.frontier_id(),
                        "boundSymbols": bound.bound_symbols,
                    }));
                }

                self.repo.submit_patch(patch);
                let report = self.solve_repo();
                let landed = report.advanced_patch_ids.contains(&patch_id);
                self.commit_advanced_patches(
                    &report,
                    "dev",
                    Some(patch_id.as_str()),
                    Some(target_env),
                );
                if !landed && !report.active_superpositions.is_empty() {
                    self.metrics.record("superposition_created", None, &patch_id);
                }
                let verification = report
                    .components
                    .iter()
                    .find(|cr| cr.patch_ids.contains(&patch_id))
                    .and_then(|cr| cr.verification.clone());

                Ok(json!({
                    "ok": landed,
                    "status": if landed { "collapsed" } else if !report.active_superpositions.is_empty() { "superposition" } else { "held" },
                    "patchId": patch_id,
                    "frontier": report.new_frontier,
                    "boundSymbols": bound.bound_symbols,
                    "verification": verification,
                    "activeSuperpositions": report.active_superpositions,
                    "activeCausalConflicts": report.active_causal_conflicts,
                }))
            }
            "ket_solve" => {
                let report = self.solve_repo();
                self.commit_advanced_patches(&report, "dev", None, None);
                Ok(json!({
                    "ok": true,
                    "report": report,
                }))
            }
            "ket_resolve_superposition" | "ket_resolve" => {
                let Some(synth_actor) = args["actorId"].as_str().filter(|id| !id.is_empty()) else {
                    return Ok(self.reject("", "unknown_actor_not_registered"));
                };
                let (key, policy) = match self.actor_credentials(synth_actor, args) {
                    Ok(credentials) => credentials,
                    Err(rejection) => return Ok(rejection),
                };
                let node_id = args["nodeId"]
                    .as_str()
                    .or_else(|| args["symbol"].as_str())
                    .and_then(|s| self.resolve_symbol_alias(s))
                    .ok_or_else(|| "ket_resolve requires nodeId or symbol".to_string())?;
                let code = args["code"]
                    .as_str()
                    .ok_or_else(|| "ket_resolve requires code".to_string())?
                    .to_string();
                let sup = self
                    .repo
                    .active_superpositions
                    .iter()
                    .find(|s| s.node_id == node_id)
                    .cloned()
                    .ok_or_else(|| format!("No active superposition on {node_id}"))?;

                let human_co_signed = match self.verify_human_cosign_arg(
                    synth_actor,
                    &sup.base.module,
                    &code,
                    args,
                ) {
                    Ok(value) => value,
                    Err(reason) => return Ok(self.reject(synth_actor, &reason)),
                };
                let lang = sup.base.language.clone();
                let adapter = self.registry.get_adapter(&lang)?;
                let bound = adapter.bind_edit(
                    &self.repo.graph,
                    &LanguageBindRequest {
                        module: sup.base.module.clone(),
                        code,
                        target_node_id: Some(node_id.clone()),
                        behavior_tags: vec![],
                    },
                )?;

                let (unified_body, unified_edges, unified_contract) = bound
                    .ops
                    .iter()
                    .find_map(|op| match op {
                        GraphOp::MutateBody {
                            new_body,
                            new_edges,
                            ..
                        } => Some((new_body.clone(), new_edges.clone(), sup.base.contract.clone())),
                        GraphOp::ChangeContract {
                            new_contract,
                            new_body,
                            new_edges,
                            ..
                        } => Some((new_body.clone(), new_edges.clone(), new_contract.clone())),
                        _ => None,
                    })
                    .ok_or_else(|| "Could not extract unified body for resolution".to_string())?;

                let synth_id = format!("p_synth_{}", self.patch_counter + 1);
                let supersedes: Vec<String> =
                    sup.variants.iter().map(|v| v.patch_id.clone()).collect();
                let mut synth_patch = CausalPatch {
                    id: synth_id.clone(),
                    author: synth_actor.to_string(),
                    intent: args["rationale"]
                        .as_str()
                        .unwrap_or("Synthesize superposition")
                        .to_string(),
                    goal_id: None,
                    base_frontier: self.repo.frontier_id(),
                    parents: supersedes.clone(),
                    assumes: bound.assumes,
                    mutates: vec![GraphOp::ResolveSuperposition {
                        node_id: node_id.clone(),
                        unified_contract,
                        unified_body,
                        unified_edges,
                        supersedes,
                    }],
                    witnesses: vec![],
                    principal: Some(Principal {
                        actor_id: synth_actor.to_string(),
                        actor_type: ActorType::Synthesizer,
                        delegated_by: "ket-operator".to_string(),
                        session_id: None,
                    }),
                    signature: args["clientSignature"].as_str().map(String::from),
                    read_deps: vec![],
                    removed_witnesses: vec![],
                    human_co_signed,
                };
                let decision = authorize_patch(&policy, &synth_patch);
                if decision != AuthDecision::Allowed {
                    let mut rejection = self.reject(synth_actor, "policy_denied");
                    rejection["decision"] = json!(decision);
                    return Ok(rejection);
                }
                if args["prepareOnly"].as_bool() == Some(true) {
                    synth_patch.signature = None;
                    return Ok(json!({"ok": true, "unsignedPatch": synth_patch}));
                }
                if !verify_patch_signature(&synth_patch, &key) {
                    return Ok(self.reject(
                        synth_actor,
                        "Missing or invalid ML-DSA-87 resolution signature",
                    ));
                }
                self.patch_counter += 1;
                self.remember_signer(&key);
                self.repo.submit_patch(synth_patch);
                let report = self.solve_repo();
                let ok = report.advanced_patch_ids.contains(&synth_id);
                self.commit_advanced_patches(&report, "dev", Some(synth_id.as_str()), Some("dev"));
                if ok {
                    self.metrics.record("superposition_resolved", None, &synth_id);
                }
                Ok(json!({
                    "ok": ok,
                    "resolutionPatchId": synth_id,
                    "resolvedNodeId": if ok { Some(node_id) } else { None },
                    "frontier": report.new_frontier,
                    "remainingSuperpositions": report.active_superpositions.len(),
                }))
            }
            "ket_withdraw" => {
                let pid = args["patchId"]
                    .as_str()
                    .ok_or_else(|| "ket_withdraw requires patchId".to_string())?;
                if self
                    .envs
                    .environments
                    .values()
                    .any(|env| env.patch_ids.iter().any(|id| id == pid))
                {
                    return Err("Cannot withdraw a patch already in an environment".to_string());
                }
                let removed = self.repo.withdraw_patch(pid);
                if removed {
                    self.repo.active_superpositions.retain_mut(|sup| {
                        sup.variants.retain(|v| v.patch_id != pid);
                        sup.variants.len() > 1
                    });
                    self.repo.active_causal_conflicts.retain(|c| {
                        c.patch_id != pid && !c.caused_by_patch_ids.iter().any(|id| id == pid)
                    });
                    for preview in self.envs.previews.values_mut() {
                        if preview.patch_ids.iter().any(|id| id == pid) {
                            preview.patch_ids.retain(|id| id != pid);
                            preview.approved_by.clear();
                            preview.deploy_status = PreviewDeployStatus::Pending;
                            preview.preview_url = None;
                            preview.deploy_message = None;
                            preview.base_frontier.clear();
                        }
                    }
                    self.envs.refresh_all_previews();
                    self.envs.patch_catalog.remove(pid);
                }
                Ok(json!({ "ok": removed, "patchId": pid }))
            }
            "ket_story" => {
                let gid = args["goalId"]
                    .as_str()
                    .ok_or_else(|| "ket_story requires goalId".to_string())?;
                let entries = self.narrative.story_for_goal(gid);
                Ok(json!({ "ok": true, "goalId": gid, "entries": entries }))
            }
            "ket_envs" => Ok(json!({
                "ok": true,
                "environments": self.envs.environments.values().collect::<Vec<_>>(),
                "previews": self.envs.previews.values().collect::<Vec<_>>(),
                "emittedEvents": self.envs.emitted_events,
            })),
            "ket_preview_create" => {
                let slug = args["slug"].as_str().ok_or("slug required")?;
                let author = args["author"].as_str().unwrap_or("agent");
                let base_env = args["baseEnv"].as_str().unwrap_or("prod");
                let patch_ids: Vec<String> = if let Some(a) = args["patchIds"].as_array() {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                } else {
                    Vec::new()
                };
                let pv = self.envs.create_preview(slug, author, base_env, patch_ids)?;
                Ok(json!({ "ok": true, "preview": pv }))
            }
            "ket_preview_approve" => {
                let slug = args["slug"].as_str().ok_or("slug required")?;
                let approver = args["approverId"].as_str().ok_or("approverId required")?;
                if !self.human_actors.contains(approver) {
                    self.metrics.record("security_rejected", None, approver);
                    return Ok(json!({
                        "ok": false,
                        "status": "security_rejected",
                        "reason": format!("Approver {approver} is not a registered human principal"),
                    }));
                }
                if let Some(kp) = self.keys.get(approver) {
                    if kp.private_key_b64.is_none() {
                        let Some(sig) = args["approverSignature"].as_str() else {
                            self.metrics.record("security_rejected", None, approver);
                            return Ok(json!({
                                "ok": false,
                                "status": "security_rejected",
                                "reason": "Missing ML-DSA-87 approverSignature for public-key-only human",
                            }));
                        };
                        let payload = canonical_preview_approval_payload(slug, approver);
                        if !kp.verify_bytes(&payload, sig) {
                            self.metrics.record("security_rejected", None, approver);
                            return Ok(json!({
                                "ok": false,
                                "status": "security_rejected",
                                "reason": "Invalid ML-DSA-87 approverSignature",
                            }));
                        }
                    }
                }
                let pv = self.envs.approve_preview(slug, approver)?;
                Ok(json!({ "ok": true, "preview": pv }))
            }
            "ket_preview_set_deployment" => {
                let slug = args["slug"].as_str().ok_or("slug required")?;
                let url = args["previewUrl"].as_str().map(String::from);
                let status = match args["status"].as_str().unwrap_or("ready") {
                    "pending" => PreviewDeployStatus::Pending,
                    "building" => PreviewDeployStatus::Building,
                    "failed" => PreviewDeployStatus::Failed,
                    _ => PreviewDeployStatus::Ready,
                };
                let msg = args["message"].as_str().map(String::from);
                let pv = self.envs.set_preview_deployment(slug, url, status, msg)?;
                Ok(json!({ "ok": true, "preview": pv }))
            }
            "ket_promote" => {
                let to_env = args["toEnv"].as_str().unwrap_or("prod");
                let by = args["promotedBy"].as_str().unwrap_or("human");
                let env_state = if let Some(slug) = args["previewSlug"].as_str() {
                    self.envs.promote_preview(slug, to_env, by)?
                } else {
                    let from_env = args["fromEnv"].as_str().unwrap_or("dev");
                    self.envs.promote_env(from_env, to_env)?
                };
                Ok(json!({
                    "ok": true,
                    "target": {
                        "name": env_state.name,
                        "frontierLabel": env_state.frontier_label(),
                        "patchIds": env_state.patch_ids,
                    }
                }))
            }
            "ket_excise_actor" => {
                let bad_actor = args["actorId"].as_str().ok_or("actorId required")?;
                let all_patches: Vec<CausalPatch> =
                    self.log.entries.iter().map(|e| e.patch.clone()).collect();
                let part = partition_for_excision(&all_patches, bad_actor);
                for pid in part.malicious.iter().chain(part.tainted.iter()) {
                    self.excised_patch_ids.insert(pid.clone());
                    self.finality
                        .excise(pid, &format!("Excised compromised actor {bad_actor}"));
                }

                let mut rebuilt = KetRepo::new(self.genesis_graph.clone(), vec![]);
                for entry in &self.log.entries {
                    if self.excised_patch_ids.contains(&entry.patch.id) {
                        continue;
                    }
                    rebuilt.replay_committed_patch(entry.patch.clone())?;
                }
                let remaining_pending: Vec<CausalPatch> = self
                    .repo
                    .pending_patches
                    .iter()
                    .filter(|p| {
                        p.author != bad_actor
                            && !self.excised_patch_ids.contains(&p.id)
                            && !p
                                .parents
                                .iter()
                                .any(|par| self.excised_patch_ids.contains(par))
                    })
                    .cloned()
                    .collect();
                rebuilt.pending_patches = remaining_pending;
                self.repo = rebuilt;

                self.envs.excise_patches(&self.excised_patch_ids);
                self.read_tracking.remove(bad_actor);

                Ok(json!({
                    "ok": true,
                    "partition": part,
                    "excisedCount": self.excised_patch_ids.len(),
                    "frontier": self.repo.frontier_id(),
                    "remainingNodes": self.repo.graph.nodes.len(),
                }))
            }
            "ket_metrics" => Ok(json!({
                "ok": true,
                "summary": self.metrics.summarize(),
            })),
            other => Err(format!("Unknown ket tool: {other}")),
        }
    }

    /// Compute the `O(1)` `SHA-512` digest of the Frontier from its Merkle root hash.
    pub fn graph_sha512(&self) -> String {
        let mut h = Sha512::new();
        h.update(b"ket-merkle-frontier-v1:");
        h.update(self.repo.graph.merkle_root_hex().as_bytes());
        hex::encode(h.finalize())
    }

    /// Issue #10: Sign a frozen `prod`/Frontier release snapshot with stateful LMS (SP 800-208).
    pub fn sign_release_snapshot(
        &self,
        lms_keys: &mut LmsReleaseKeyPair,
        release_tag: &str,
    ) -> Result<LmsReleaseAttestation, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let manifest = ReleaseManifest {
            release_tag: release_tag.to_string(),
            frontier_id: self.repo.frontier_id(),
            graph_sha512: self.graph_sha512(),
            log_tip_sha512: self.log.tip_hash(),
            issued_at_unix: now,
        };
        lms_keys.sign_release(manifest)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalLensManifest {
    pub base_frontier: FrontierId,
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub base_file_nodes: BTreeMap<String, BTreeMap<NodeId, String>>,
}

fn sha512_str(s: &str) -> String {
    let mut h = Sha512::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}

fn norm_ws_hash(s: &str) -> String {
    let normalized = s.split_whitespace().collect::<Vec<_>>().join(" ");
    sha512_str(&normalized)
}

fn infer_lang_and_module(rel: &str) -> Option<(&'static str, String)> {
    let path = Path::new(rel);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)?;
    let lang = match ext.as_str() {
        "ts" | "tsx" => "ts",
        "rs" => "rs",
        "svelte" => "svelte",
        "py" => "py",
        _ => return None,
    };
    let stem = rel
        .trim_end_matches(".tsx")
        .trim_end_matches(".ts")
        .trim_end_matches(".rs")
        .trim_end_matches(".svelte")
        .trim_end_matches(".py");
    Some((lang, stem.replace('/', "__")))
}

fn collect_lens_files(root: &Path) -> Vec<String> {
    fn walk(root: &Path, cur: &Path, out: &mut Vec<String>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if matches!(
                name.as_str(),
                ".ket-lens" | ".ket" | ".git" | "node_modules" | "target"
            ) {
                continue;
            }
            let p = entry.path();
            if p.is_dir() {
                walk(root, &p, out);
            } else if let Ok(rel) = p.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

pub fn init_ket_workspace(
    store_root: &Path,
    actor_id: &str,
) -> Result<(PathBuf, PathBuf, ActorKeyPair), String> {
    let ket_dir = store_root.join(".ket");
    let _lock = WorkspaceLock::acquire(&ket_dir)?;
    Transaction::recover(&ket_dir)?;
    let config_path = ket_dir.join("config.json");
    let key_path = ket_dir.join("human-key.json");
    if config_path.try_exists().map_err(|e| e.to_string())? {
        return Err("Workspace already initialized. Refusing to replace existing keys.".into());
    }
    let kp = match fs::read(&key_path) {
        Ok(bytes) => {
            let existing: ActorKeyPair = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            if existing.actor_id != actor_id || existing.private_key_b64.is_none() {
                return Err("Refusing to replace an existing human key".into());
            }
            existing
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = ActorKeyPair::generate(actor_id)?;
            write_atomic(
                &key_path,
                &serde_json::to_vec_pretty(&key).map_err(|e| e.to_string())?,
            )?;
            key
        }
        Err(e) => return Err(e.to_string()),
    };

    let mut policies = BTreeMap::new();
    policies.insert(
        actor_id.to_string(),
        CapabilityPolicy {
            allowed_nodes: vec!["*".to_string()],
            allow_new_network_effect: true,
            allow_new_db_effect: true,
            protected_witnesses: vec![],
        },
    );
    let mut public_keys = BTreeMap::new();
    public_keys.insert(actor_id.to_string(), kp.public_key_b64.clone());

    let mut human_actors = BTreeSet::new();
    human_actors.insert(actor_id.to_string());

    let cfg = PersistedKetConfig {
        version: 1,
        domain: "ket.local".to_string(),
        policies,
        public_keys,
        human_actors,
        deploy_webhook_urls: vec![],
    };
    write_atomic(
        &config_path,
        &serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?,
    )?;

    Ok((config_path, key_path, kp))
}

pub fn open_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<LocalLensManifest, String> {
    let written = registry.export_polyglot_graph(graph, work_dir)?;
    let mut file_hashes = BTreeMap::new();
    for abs_str in written {
        let abs = PathBuf::from(&abs_str);
        let rel = abs
            .strip_prefix(work_dir)
            .unwrap_or(&abs)
            .to_string_lossy()
            .replace('\\', "/");
        if let Ok(content) = fs::read_to_string(&abs) {
            file_hashes.insert(rel, sha512_str(&content));
        }
    }
    let mut base_file_nodes: BTreeMap<String, BTreeMap<NodeId, String>> = BTreeMap::new();
    for node in graph.nodes.values() {
        if matches!(node.kind, NodeKind::Asset | NodeKind::TauriCommand) {
            continue;
        }
        let ext = match node.language.as_str() {
            "rs" => "rs",
            "svelte" => "svelte",
            "py" => "py",
            _ => "ts",
        };
        let rel = node
            .file_path
            .clone()
            .unwrap_or_else(|| format!("{}.{ext}", node.module.replace("__", "/")));
        base_file_nodes
            .entry(rel)
            .or_default()
            .insert(node.id.clone(), norm_ws_hash(&node.body));
    }
    let manifest = LocalLensManifest {
        base_frontier: frontier.to_string(),
        file_hashes,
        base_file_nodes,
    };
    fs::create_dir_all(work_dir.join(".ket-lens")).map_err(|e| e.to_string())?;
    write_atomic(
        &work_dir.join(".ket-lens/manifest.json"),
        &serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?,
    )?;
    Ok(manifest)
}

pub fn land_human_lens(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
) -> Result<(Vec<String>, Vec<String>, FrontierId), String> {
    server.mutate(true, |ws| land_human_lens_locked(work_dir, ws, actor_id, intent))
}

fn land_human_lens_locked(
    work_dir: &Path,
    server: &mut KetWorkspaceServer,
    actor_id: &str,
    intent: &str,
) -> Result<(Vec<String>, Vec<String>, FrontierId), String> {
    let manifest_path = work_dir.join(".ket-lens/manifest.json");
    let manifest: LocalLensManifest = serde_json::from_str(
        &fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let base_graph = server
        .repo
        .graph_at_frontier(&manifest.base_frontier)
        .unwrap_or(&server.repo.graph)
        .clone();

    let local_signer = fs::read_to_string(server.store_root.join(".ket/human-key.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<ActorKeyPair>(&raw).ok())
        .filter(|kp| kp.actor_id == actor_id && kp.private_key_b64.is_some());

    let mut landed_patches = Vec::new();
    let mut processed_files = Vec::new();
    let disk_files = collect_lens_files(work_dir);

    for (rel, old_hash) in &manifest.file_hashes {
        let abs = work_dir.join(rel);
        if !abs.exists() {
            if let Some(node_map) = manifest.base_file_nodes.get(rel) {
                let mut remove_ops = Vec::new();
                for nid in node_map.keys() {
                    if server.repo.graph.get_node(nid).is_some() {
                        remove_ops.push(GraphOp::RemoveNode {
                            node_id: nid.clone(),
                        });
                    }
                }
                if !remove_ops.is_empty() {
                    processed_files.push(rel.clone());
                    if let Some(pid) = server.land_ops_locked(
                        actor_id,
                        intent,
                        manifest.base_frontier.clone(),
                        vec![],
                        remove_ops,
                        local_signer.as_ref(),
                    )? {
                        landed_patches.push(pid);
                    }
                }
            }
            continue;
        }
        let content = fs::read_to_string(&abs).map_err(|e| e.to_string())?;
        if sha512_str(&content) == *old_hash {
            continue;
        }
        let Some((lang, module)) = infer_lang_and_module(rel) else {
            continue;
        };
        processed_files.push(rel.clone());
        let adapter = server.registry.get_adapter(lang)?;
        let bound = adapter.bind_edit(
            &base_graph,
            &LanguageBindRequest {
                module,
                code: content,
                target_node_id: None,
                behavior_tags: vec![],
            },
        )?;

        let mut seen_ids = std::collections::BTreeSet::new();
        let mut minimal_ops = Vec::new();
        let base_node_hashes = manifest.base_file_nodes.get(rel);

        for op in bound.ops {
            match &op {
                GraphOp::MutateBody {
                    node_id, new_body, ..
                }
                | GraphOp::ChangeContract {
                    node_id, new_body, ..
                } => {
                    seen_ids.insert(node_id.clone());
                    let unchanged = base_node_hashes
                        .and_then(|m| m.get(node_id))
                        .is_some_and(|h| *h == norm_ws_hash(new_body));
                    if !unchanged {
                        minimal_ops.push(op);
                    }
                }
                GraphOp::RenameSymbol { node_id, .. } => {
                    seen_ids.insert(node_id.clone());
                    minimal_ops.push(op);
                }
                _ => {
                    minimal_ops.push(op);
                }
            }
        }

        if let Some(node_map) = base_node_hashes {
            for nid in node_map.keys() {
                if !seen_ids.contains(nid) && server.repo.graph.get_node(nid).is_some() {
                    minimal_ops.push(GraphOp::RemoveNode {
                        node_id: nid.clone(),
                    });
                }
            }
        }

        if let Some(pid) = server.land_ops_locked(
            actor_id,
            intent,
            manifest.base_frontier.clone(),
            bound.assumes,
            minimal_ops,
            local_signer.as_ref(),
        )? {
            landed_patches.push(pid);
        }
    }

    for rel in disk_files {
        if manifest.file_hashes.contains_key(&rel) {
            continue;
        }
        let Some((lang, module)) = infer_lang_and_module(&rel) else {
            continue;
        };
        let content = fs::read_to_string(work_dir.join(&rel)).map_err(|e| e.to_string())?;
        processed_files.push(rel.clone());
        let adapter = server.registry.get_adapter(lang)?;
        let bound = adapter.bind_edit(
            &server.repo.graph,
            &LanguageBindRequest {
                module,
                code: content,
                target_node_id: None,
                behavior_tags: vec![],
            },
        )?;
        if let Some(pid) = server.land_ops_locked(
            actor_id,
            intent,
            server.repo.frontier_id(),
            bound.assumes,
            bound.ops,
            local_signer.as_ref(),
        )? {
            landed_patches.push(pid);
        }
    }

    Ok((landed_patches, processed_files, server.repo.frontier_id()))
}

pub fn sync_human_lens(
    registry: &LanguageRegistry,
    graph: &SemanticGraph,
    work_dir: &Path,
    frontier: &str,
) -> Result<(Vec<String>, Vec<String>), String> {
    let manifest_path = work_dir.join(".ket-lens/manifest.json");
    let mut manifest: LocalLensManifest = serde_json::from_str(
        &fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let exported = registry.export_polyglot_graph(graph, tmp.path())?;
    let mut updated = Vec::new();
    let mut preserved = Vec::new();

    for abs_str in exported {
        let abs = PathBuf::from(&abs_str);
        let rel = abs
            .strip_prefix(tmp.path())
            .unwrap_or(&abs)
            .to_string_lossy()
            .replace('\\', "/");
        let new_content = fs::read_to_string(&abs).map_err(|e| e.to_string())?;
        let dest = work_dir.join(&rel);
        if dest.exists() {
            let local_content = fs::read_to_string(&dest).map_err(|e| e.to_string())?;
            if let Some(base_hash) = manifest.file_hashes.get(&rel) {
                if sha512_str(&local_content) != *base_hash {
                    preserved.push(rel);
                    continue;
                }
            }
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(&dest, &new_content).map_err(|e| e.to_string())?;
        manifest.file_hashes.insert(rel.clone(), sha512_str(&new_content));
        let mut node_hashes = BTreeMap::new();
        for node in graph.nodes.values() {
            if matches!(node.kind, NodeKind::Asset | NodeKind::TauriCommand) {
                continue;
            }
            let ext = match node.language.as_str() {
                "rs" => "rs",
                "svelte" => "svelte",
                "py" => "py",
                _ => "ts",
            };
            let node_rel = node
                .file_path
                .clone()
                .unwrap_or_else(|| format!("{}.{ext}", node.module.replace("__", "/")));
            if node_rel == rel {
                node_hashes.insert(node.id.clone(), norm_ws_hash(&node.body));
            }
        }
        manifest.base_file_nodes.insert(rel.clone(), node_hashes);
        updated.push(rel);
    }

    manifest.base_frontier = frontier.to_string();
    write_atomic(
        &manifest_path,
        &serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?,
    )?;
    Ok((updated, preserved))
}

pub fn export_frontier_to_git(
    server: &KetWorkspaceServer,
    git_dir: &Path,
) -> Result<(String, usize, bool), String> {
    fs::create_dir_all(git_dir).map_err(|e| e.to_string())?;
    if !git_dir.join(".git").exists() {
        Command::new("git")
            .args(["init"])
            .current_dir(git_dir)
            .output()
            .map_err(|e| e.to_string())?;
        let _ = Command::new("git")
            .args(["config", "user.email", "ket@kethub.dev"])
            .current_dir(git_dir)
            .output();
        let _ = Command::new("git")
            .args(["config", "user.name", "ket-frontier"])
            .current_dir(git_dir)
            .output();
    }
    let written = server
        .registry
        .export_polyglot_graph(&server.repo.graph, git_dir)?;
    let integrity = server.log.verify_integrity(Some(&server.keys));

    Command::new("git")
        .args(["add", "-A"])
        .current_dir(git_dir)
        .output()
        .map_err(|e| e.to_string())?;
    let msg = format!(
        "ket frontier {} (logTip={})",
        server.repo.frontier_id(),
        &integrity.tip_hash[..16]
    );
    let _ = Command::new("git")
        .args(["commit", "--allow-empty", "-m", &msg])
        .current_dir(git_dir)
        .output();
    let sha_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(git_dir)
        .output()
        .map_err(|e| e.to_string())?;
    let sha = String::from_utf8_lossy(&sha_out.stdout).trim().to_string();
    Ok((sha, written.len(), integrity.ok))
}
