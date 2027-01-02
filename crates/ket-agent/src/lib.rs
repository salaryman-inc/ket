//! Local agent signing for Ket MCP clients. The transport sees only public credentials.

pub mod change_set_signer;
mod client;
mod renewal;
mod subscription;
pub use change_set_signer::{
    ClientChangeSetSigner, IntendedMemberOperation, PreparedChangeSetCandidate,
};
pub use client::{AgentClient, ConnectionState, ReconnectConfig, CONNECTION_NOTIFICATION_METHOD};
pub use renewal::{
    fetch_ca_public_key, parse_renewed_credential_json, split_command_args,
    verify_non_widened_scope, CertRenewalConfig, CertRenewalContext, CertRenewalError, CertRenewer,
    CommandCertRenewer, DelegatedCaRenewer, HostedCaRenewer, OidcTokenSource, RenewedCredential,
};
pub use subscription::{
    CanonicalScopedView, CatchUpOutcome, ConsumerState, ScopedConsumer, SubscriptionScope,
};

use ket_core::{
    binding_node_digest, binding_stub_digest, extract_contract_refs, extract_span_refs,
    extract_template_refs, ActorType, Assumption, BindingContext, BindingContextCacheHint,
    BindingSymbolStub, CausalPatch, EdgeKind, GraphOp, LandingAuthorization, NodeId, PhaseTimings,
    Principal, SemanticGraph, SemanticNode, SuperpositionNode, SymbolSpanRef,
    BINDING_CONTEXT_VERSION,
};
use ket_crypto::{
    canonical_read_payload, canonical_read_target, cert_digest_sha256, patch_digest_sha512,
    sign_patch, ActorKeyPair, ShortLivedCert,
};
use ket_lang::surgical::{
    compile_change_specs, parse_change_specs, parse_resolve_payload, resolve_file_nodes,
    resolve_symbol_alias, synthesize_resolve_code, ChangeTarget, EditPayload,
};
use ket_lang::{create_default_language_registry, LanguageBindRequest, LanguageRegistry};
use renewal::{signal_stop, CredentialManager};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_CACHED_FULL_NODES: usize = 256;
const MAX_CACHED_STUBS: usize = 512;
const MAX_EDIT_ATTEMPTS: usize = 3;
const MAX_RECONCILE_ATTEMPTS: usize = 2;

const PROXY_MANAGED_FIELDS: &[&str] = &[
    "actorId",
    "cert",
    "certRef",
    "prepareOnly",
    "reconcileOnly",
    "expectedPatchId",
    "expectedPatchDigest",
    "expectedChangeSetId",
    "expectedCandidateBinding",
    "signedChangeSet",
    "clientSignature",
    "readSignature",
    "timestamp",
    "includeBindingContext",
    "bindingContextVersion",
    "bindingContextCache",
];

fn rewrite_proxy_tool(tool: &mut Value) {
    let signed_proposal = matches!(
        tool["name"].as_str(),
        Some(
            "ket_goal_complete"
                | "ket_goal_create"
                | "ket_proposal_create"
                | "ket_proposal_inspect"
                | "ket_proposal_revise"
                | "ket_proposal_verify"
                | "ket_proposal_review"
                | "ket_proposal_withdraw"
        )
    );
    if let Some(schema) = tool.get_mut("inputSchema").and_then(Value::as_object_mut) {
        if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            if signed_proposal {
                properties.remove("nonce");
                properties.remove("signature");
            }
            for field in PROXY_MANAGED_FIELDS {
                properties.remove(*field);
            }
        }
        if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
            required.retain(|item| {
                item.as_str()
                    .is_none_or(|field| !PROXY_MANAGED_FIELDS.contains(&field))
            });
            if required.is_empty() {
                schema.remove("required");
            }
        }
    }
    match tool["name"].as_str() {
        Some("ket_explore") => {
            tool["description"] =
                json!("Explore semantic graph nodes, active Frontier status, and superpositions with optional module/file/kind/query filters, limit/cursor pagination, or summaryOnly overview.");
        }
        Some("ket_search") => {
            tool["description"] = json!("Search rendered code bodies, symbol names, and signatures by substring or regex, or query direct and cross-language callersOf/calleesOf references with snapshot-pinned cursor pagination.");
        }
        Some("ket_read") => {
            tool["description"] = json!("Read a single semantic node (nodeId or symbol), a grouped multi-symbol/node context at one consistent Frontier with bounded dependency expansion and snapshot-pinned pagination (symbols, nodeIds, depth, direction, codeMode, limit, maxBytes, cursor, pinSnapshot), or a line-numbered projected file/module view (file or module); read tracking and authentication are handled automatically.");
        }
        Some("ket_changes") => {
            tool["description"] = json!("Resume scoped Goal, Track, symbol, or module subscriptions with bounded paginated authorized deltas since an event cursor and/or semantic Frontier, including verification and Proposal changes without Frontier advance, or reconcile via includeSnapshot: true; authentication is handled automatically.");
        }
        Some("ket_check") => {
            tool["description"] = json!("Run on-demand typechecking and tests on the live Frontier (with {} or optional symbol/nodeId/file/module/witnessId/witnessIds/testsOnly/typecheckOnly filters) or dry-run check a proposed edit/changes batch with compiler-style diagnostics without mutating the workspace.");
        }
        Some("ket_land" | "ket_edit") => {
            tool["description"] = json!("Land a verified semantic edit using code, surgical edits, or unified patch (targeting symbol, nodeId, file, or module) or an atomic multi-symbol/multi-file changes batch (with optional intent, goalId, sessionId and metadata); signing is handled automatically.");
        }
        Some("ket_resolve" | "ket_resolve_superposition") => {
            tool["description"] = json!("Resolve an active A ⊕ B superposition by accepting a variant (take: 1 | 2), surgically editing a variant (baseVariant + edits), or supplying unified code with a nodeId or symbol (with optional rationale, goalId, sessionId and metadata); signing is handled automatically.");
        }
        _ => {}
    }
}

#[derive(Debug, Clone, Default)]
struct CertRefState {
    server_supports_cert_ref: bool,
    server_supports_reconcile: bool,
    confirmed_cert_id: Option<String>,
    confirmed_cert_digest: Option<String>,
}

#[derive(Debug, Clone, Default)]
struct BindingContextCache {
    workspace_id: Option<String>,
    actor_id: Option<String>,
    cert_id: Option<String>,
    policy_fingerprint: Option<String>,
    frontier: Option<String>,
    frontier_root: Option<String>,
    full_nodes: BTreeMap<NodeId, SemanticNode>,
    stubs: BTreeMap<NodeId, BindingSymbolStub>,
    graph: SemanticGraph,
}

impl BindingContextCache {
    fn hint(&self, actor_id: &str, cert_id: &str) -> Option<BindingContextCacheHint> {
        let frontier = self.frontier.as_ref()?;
        let frontier_root = self.frontier_root.as_ref()?;
        if self.actor_id.as_deref() != Some(actor_id)
            || self.cert_id.as_deref() != Some(cert_id)
        {
            return None;
        }
        if self.full_nodes.is_empty() && self.stubs.is_empty() {
            return None;
        }
        let full_node_digests: BTreeMap<NodeId, String> = self
            .full_nodes
            .iter()
            .map(|(id, node)| (id.clone(), binding_node_digest(node)))
            .collect();
        let stub_node_digests: BTreeMap<NodeId, String> = self
            .stubs
            .iter()
            .map(|(id, stub)| (id.clone(), binding_stub_digest(stub)))
            .collect();
        Some(BindingContextCacheHint {
            version: BINDING_CONTEXT_VERSION,
            workspace_id: self.workspace_id.clone(),
            actor_id: self.actor_id.clone(),
            cert_id: self.cert_id.clone(),
            policy_fingerprint: self.policy_fingerprint.clone(),
            frontier: frontier.clone(),
            frontier_root: frontier_root.clone(),
            full_node_ids: self.full_nodes.keys().cloned().collect(),
            stub_node_ids: self.stubs.keys().cloned().collect(),
            full_node_digests,
            stub_node_digests,
        })
    }

    fn matches_scope(
        &self,
        workspace_id: Option<&str>,
        actor_id: &str,
        cert_id: &str,
        policy_fingerprint: Option<&str>,
    ) -> bool {
        self.workspace_id.as_deref() == workspace_id
            && self.actor_id.as_deref() == Some(actor_id)
            && self.cert_id.as_deref() == Some(cert_id)
            && self.policy_fingerprint.as_deref() == policy_fingerprint
    }

    fn matches_exact_frontier(
        &self,
        workspace_id: Option<&str>,
        actor_id: &str,
        cert_id: &str,
        policy_fingerprint: Option<&str>,
        frontier: &str,
        frontier_root: &str,
    ) -> bool {
        self.matches_scope(workspace_id, actor_id, cert_id, policy_fingerprint)
            && self.frontier.as_deref() == Some(frontier)
            && self.frontier_root.as_deref() == Some(frontier_root)
    }

    fn fresh(
        workspace_id: Option<String>,
        actor_id: String,
        cert_id: String,
        policy_fingerprint: Option<String>,
        frontier: String,
        frontier_root: String,
    ) -> Self {
        Self {
            workspace_id,
            actor_id: Some(actor_id),
            cert_id: Some(cert_id),
            policy_fingerprint,
            frontier: Some(frontier),
            frontier_root: Some(frontier_root),
            full_nodes: BTreeMap::new(),
            stubs: BTreeMap::new(),
            graph: SemanticGraph::default(),
        }
    }

    fn apply_context(
        &mut self,
        context: BindingContext,
        prior_for_delta: Option<&Self>,
    ) -> Result<(), String> {
        let mut seen_ids = BTreeSet::new();

        for node in context.targets {
            if node.id.is_empty() || node.name.is_empty() || node.language.is_empty() {
                return Err("Incomplete binding context: malformed target node entry".into());
            }
            if !seen_ids.insert(node.id.clone()) {
                return Err(format!(
                    "Incomplete binding context: duplicate node '{}' in bindingContext",
                    node.id
                ));
            }
            if let Some(prev) = self.full_nodes.get(&node.id) {
                if prev != &node {
                    return Err(format!(
                        "Inconsistent binding context: target node '{}' changed within frontier {}",
                        node.id, context.frontier
                    ));
                }
            } else if let Some(prev_stub) = self.stubs.get(&node.id) {
                if BindingSymbolStub::from_node(&node) != *prev_stub {
                    return Err(format!(
                        "Inconsistent binding context: target node '{}' disagrees with cached stub",
                        node.id
                    ));
                }
                self.stubs.remove(&node.id);
            }
            self.full_nodes.insert(node.id.clone(), node.clone());
            self.graph.upsert_node(node);
        }

        for stub in context.stubs {
            if stub.id.is_empty() || stub.name.is_empty() || stub.language.is_empty() {
                return Err("Incomplete binding context: malformed symbol stub entry".into());
            }
            if !seen_ids.insert(stub.id.clone()) {
                return Err(format!(
                    "Incomplete binding context: duplicate stub '{}' in bindingContext",
                    stub.id
                ));
            }
            if let Some(prev_full) = self.full_nodes.get(&stub.id) {
                if BindingSymbolStub::from_node(prev_full) != stub {
                    return Err(format!(
                        "Inconsistent binding context: stub '{}' disagrees with cached node",
                        stub.id
                    ));
                }
                continue;
            }
            if let Some(prev_stub) = self.stubs.get(&stub.id) {
                if prev_stub != &stub {
                    return Err(format!(
                        "Inconsistent binding context: stub '{}' changed within frontier {}",
                        stub.id, context.frontier
                    ));
                }
                continue;
            }
            let sem_node = stub.to_semantic_node();
            self.stubs.insert(stub.id.clone(), stub);
            self.graph.upsert_node(sem_node);
        }

        for id in context.omitted_target_ids {
            if !seen_ids.insert(id.clone()) {
                return Err(format!(
                    "Incomplete binding context: duplicate omitted target '{id}'"
                ));
            }
            let expected_digest = context.omitted_target_digests.get(&id);
            if let Some(prior) = prior_for_delta {
                let Some(expected) = expected_digest else {
                    return Err(format!(
                        "Incomplete binding context: missing digest for cross-frontier omitted target '{id}'"
                    ));
                };
                let Some(node) = prior.full_nodes.get(&id) else {
                    return Err(format!(
                        "Incomplete binding context: cached target node '{id}' is missing for frontier {}",
                        context.frontier
                    ));
                };
                if &binding_node_digest(node) != expected {
                    return Err(format!(
                        "Inconsistent binding context: digest mismatch for cached target node '{id}'"
                    ));
                }
                self.full_nodes.insert(id, node.clone());
                self.graph.upsert_node(node.clone());
            } else {
                let Some(node) = self.full_nodes.get(&id) else {
                    return Err(format!(
                        "Incomplete binding context: cached target node '{id}' is missing for frontier {}",
                        context.frontier
                    ));
                };
                if let Some(expected) = expected_digest {
                    if &binding_node_digest(node) != expected {
                        return Err(format!(
                            "Inconsistent binding context: digest mismatch for cached target node '{id}'"
                        ));
                    }
                }
            }
        }

        for id in context.omitted_stub_ids {
            if !seen_ids.insert(id.clone()) {
                return Err(format!(
                    "Incomplete binding context: duplicate omitted stub '{id}'"
                ));
            }
            let expected_digest = context.omitted_stub_digests.get(&id);
            if let Some(prior) = prior_for_delta {
                let Some(expected) = expected_digest else {
                    return Err(format!(
                        "Incomplete binding context: missing digest for cross-frontier omitted stub '{id}'"
                    ));
                };
                let candidate_stub = prior.stubs.get(&id).cloned().or_else(|| {
                    prior
                        .full_nodes
                        .get(&id)
                        .map(BindingSymbolStub::from_node)
                });
                let Some(stub) = candidate_stub else {
                    return Err(format!(
                        "Incomplete binding context: cached symbol stub '{id}' is missing for frontier {}",
                        context.frontier
                    ));
                };
                if &binding_stub_digest(&stub) != expected {
                    return Err(format!(
                        "Inconsistent binding context: digest mismatch for cached symbol stub '{id}'"
                    ));
                }
                let sem_node = stub.to_semantic_node();
                self.stubs.insert(id, stub);
                self.graph.upsert_node(sem_node);
            } else {
                let candidate_stub = self.stubs.get(&id).cloned().or_else(|| {
                    self.full_nodes
                        .get(&id)
                        .map(BindingSymbolStub::from_node)
                });
                let Some(stub) = candidate_stub else {
                    return Err(format!(
                        "Incomplete binding context: cached symbol stub '{id}' is missing for frontier {}",
                        context.frontier
                    ));
                };
                if let Some(expected) = expected_digest {
                    if &binding_stub_digest(&stub) != expected {
                        return Err(format!(
                            "Inconsistent binding context: digest mismatch for cached symbol stub '{id}'"
                        ));
                    }
                }
            }
        }

        self.trim(&seen_ids);
        Ok(())
    }

    fn trim(&mut self, protected: &BTreeSet<NodeId>) {
        let mut evicted = Vec::new();
        if self.full_nodes.len() > MAX_CACHED_FULL_NODES {
            let excess = self.full_nodes.len() - MAX_CACHED_FULL_NODES;
            let victims: Vec<NodeId> = self
                .full_nodes
                .keys()
                .filter(|id| !protected.contains(*id))
                .take(excess)
                .cloned()
                .collect();
            for id in victims {
                self.full_nodes.remove(&id);
                evicted.push(id);
            }
        }
        if self.stubs.len() > MAX_CACHED_STUBS {
            let excess = self.stubs.len() - MAX_CACHED_STUBS;
            let victims: Vec<NodeId> = self
                .stubs
                .keys()
                .filter(|id| !protected.contains(*id))
                .take(excess)
                .cloned()
                .collect();
            for id in victims {
                self.stubs.remove(&id);
                evicted.push(id);
            }
        }
        if !evicted.is_empty() {
            let nodes = self
                .full_nodes
                .values()
                .cloned()
                .chain(self.stubs.values().map(BindingSymbolStub::to_semantic_node));
            self.graph = SemanticGraph::new(nodes);
        }
    }
}

/// A local signing capability bound to exactly one certificate subject.
pub struct AgentSigner {
    key: Arc<ActorKeyPair>,
    credentials: Arc<CredentialManager>,
    cache: Arc<Mutex<BindingContextCache>>,
    cert_ref: Arc<Mutex<CertRefState>>,
    registry: Arc<Mutex<Arc<LanguageRegistry>>>,
    pinned_workspace_id: Mutex<Option<String>>,
    pinned_default_track: Mutex<Option<String>>,
    renewal_stop: Arc<(Mutex<bool>, Condvar)>,
    renewal_thread: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for AgentSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentSigner")
            .field("actor", &self.key.actor_id)
            .field("cert_id", &self.credentials.current_cert().cert_id)
            .field("renewal_count", &self.credentials.renewal_count())
            .finish_non_exhaustive()
    }
}

impl Drop for AgentSigner {
    fn drop(&mut self) {
        signal_stop(&self.renewal_stop);
        let handle = self
            .renewal_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }
}

impl AgentSigner {
    pub fn new(key: ActorKeyPair, cert: ShortLivedCert) -> Result<Self, String> {
        if key.algorithm != "ML-DSA-87"
            || key.actor_id != cert.actor_id
            || key.public_key_b64 != cert.subject_public_key_b64
            || cert.actor_id.is_empty()
            || !key.verify_bytes(
                b"ket-agent-key-check",
                &key.sign_bytes(b"ket-agent-key-check")?,
            )
        {
            return Err("Expected a matching ML-DSA-87 key and certificate".into());
        }
        let key = Arc::new(key);
        let credentials = Arc::new(CredentialManager::new_static(Arc::clone(&key), cert));
        Ok(Self {
            key,
            credentials,
            cache: Arc::new(Mutex::new(BindingContextCache::default())),
            cert_ref: Arc::new(Mutex::new(CertRefState::default())),
            registry: Arc::new(Mutex::new(Arc::new(create_default_language_registry()))),
            pinned_workspace_id: Mutex::new(None),
            pinned_default_track: Mutex::new(None),
            renewal_stop: Arc::new((Mutex::new(false), Condvar::new())),
            renewal_thread: Mutex::new(None),
        })
    }

    /// Pin this signer to an independently verified repository `workspaceId` (`ket-ws-v1:...`)
    /// so a compromised server cannot redirect signing to another repository (`#391`).
    #[must_use]
    pub fn with_expected_workspace_id(self, workspace_id: impl Into<String>) -> Self {
        *self
            .pinned_workspace_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(workspace_id.into());
        self
    }

    /// Pin this signer to an independently verified default landing track when tool calls
    /// omit an explicit `targetTrack` (`#391`).
    #[must_use]
    pub fn with_expected_default_track(self, track: impl Into<String>) -> Self {
        *self
            .pinned_default_track
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(track.into());
        self
    }

    fn verify_or_pin_workspace_id(&self, observed_ws: &str) -> Result<(), String> {
        let trimmed = observed_ws.trim();
        let Some(genesis_hex) = trimmed.strip_prefix(ket_crypto::change_set::WORKSPACE_ID_PREFIX)
        else {
            return Err(format!("Invalid workspaceId '{observed_ws}'"));
        };
        ket_crypto::change_set::RepositoryBinding::from_genesis_root(genesis_hex)
            .map_err(|e| format!("Invalid workspaceId '{observed_ws}': {e}"))?;
        let mut guard = self
            .pinned_workspace_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match guard.as_deref() {
            Some(pinned) if pinned != trimmed => Err(format!(
                "Prepared workspaceId '{trimmed}' disagrees with pinned session workspace '{pinned}'"
            )),
            Some(_) => Ok(()),
            None => {
                *guard = Some(trimmed.to_owned());
                Ok(())
            }
        }
    }

    /// Enable compact `certRef` and lost-response reconciliation directly (for direct tool
    /// harnesses that bypass MCP `initialize`).
    pub fn enable_compact_protocol(&self) {
        let mut st = self
            .cert_ref
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.server_supports_cert_ref = true;
        st.server_supports_reconcile = true;
    }

    fn observe_initialize_capabilities(&self, response: &Value) {
        if let Some(exp) = response.pointer("/result/capabilities/experimental") {
            let mut st = self
                .cert_ref
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if exp["ketCertRef"].as_bool() == Some(true) {
                st.server_supports_cert_ref = true;
            }
            if exp["ketReconcile"].as_bool() == Some(true) {
                st.server_supports_reconcile = true;
            }
        }
    }

    fn apply_credential_args(
        &self,
        args: &mut Value,
        cert: &ShortLivedCert,
        force_full_cert: bool,
    ) -> bool {
        let digest = cert_digest_sha256(cert);
        let use_ref = if force_full_cert {
            false
        } else {
            let st = self
                .cert_ref
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.server_supports_cert_ref
                && st.confirmed_cert_id.as_deref() == Some(cert.cert_id.as_str())
                && st.confirmed_cert_digest.as_deref() == Some(digest.as_str())
        };
        let map = args.as_object_mut().unwrap();
        if use_ref {
            map.remove("cert");
            map.insert(
                "certRef".into(),
                json!({
                    "certId": cert.cert_id,
                    "certDigest": digest,
                }),
            );
            true
        } else {
            map.remove("certRef");
            map.insert("cert".into(), json!(cert));
            false
        }
    }

    fn confirm_cert_accepted(&self, cert: &ShortLivedCert, response: &Value) {
        if !response["error"].is_null() || response["result"]["isError"] == true {
            return;
        }
        let digest = cert_digest_sha256(cert);
        let mut st = self
            .cert_ref
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.server_supports_cert_ref {
            st.confirmed_cert_id = Some(cert.cert_id.clone());
            st.confirmed_cert_digest = Some(digest);
        }
    }

    fn supports_reconcile(&self) -> bool {
        self.cert_ref
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .server_supports_reconcile
    }

    fn invalidate_confirmed_cert_ref(&self) {
        let mut st = self
            .cert_ref
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.confirmed_cert_id = None;
        st.confirmed_cert_digest = None;
    }

    /// Enable automatic background and on-demand short-lived certificate renewal
    /// with fail-closed local cryptographic verification.
    #[must_use]
    pub fn with_cert_renewal(
        mut self,
        renewer: Arc<dyn CertRenewer>,
        config: CertRenewalConfig,
    ) -> Self {
        signal_stop(&self.renewal_stop);
        let handle = self
            .renewal_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        let current_cert = self.credentials.current_cert();
        let cache_for_rotation = Arc::clone(&self.cache);
        let cert_ref_for_rotation = Arc::clone(&self.cert_ref);
        let registry_for_rotation = Arc::clone(&self.registry);
        let on_rotated: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            *cache_for_rotation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                BindingContextCache::default();
            let mut st = cert_ref_for_rotation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.confirmed_cert_id = None;
            st.confirmed_cert_digest = None;
            *registry_for_rotation
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Arc::new(create_default_language_registry());
        });
        let manager = Arc::new(CredentialManager::new_renewable(
            Arc::clone(&self.key),
            current_cert,
            renewer,
            config,
            Some(on_rotated),
        ));
        let (stop, handle) = manager.spawn_background_loop();
        self.credentials = manager;
        self.renewal_stop = stop;
        *self
            .renewal_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handle;
        self
    }

    /// Return whether proactive or expiry-driven certificate renewal is due now.
    pub fn needs_renewal_now(&self) -> bool {
        self.credentials.needs_renewal_now()
    }

    /// Ensure an active, verified certificate is available, running serialized renewal if due.
    pub fn ensure_fresh_cert(&self) -> Result<ShortLivedCert, String> {
        self.credentials.active_cert_for_request()
    }

    /// Fail-close this signer locally when revocation is observed.
    pub fn mark_revoked(&self, reason: impl Into<String>) {
        self.credentials.mark_revoked(reason.into());
        self.clear_cache();
    }

    /// Return the currently active short-lived certificate.
    pub fn current_cert(&self) -> ShortLivedCert {
        self.credentials.current_cert()
    }

    /// Borrow the local ML-DSA-87 signing key strictly for in-process client-side proofs.
    pub fn signing_key(&self) -> &ActorKeyPair {
        &self.key
    }

    /// Construct a [`ClientChangeSetSigner`] bound to this agent's local ML-DSA-87 key and
    /// active verified short-lived certificate (shared contract across `#406` and `#411`).
    pub fn change_set_signer(
        &self,
    ) -> Result<ClientChangeSetSigner, ket_crypto::change_set::ChangeSetError> {
        let cert = self.ensure_fresh_cert().map_err(|e| {
            ket_crypto::change_set::ChangeSetError::new(
                ket_crypto::change_set::ChangeSetErrorCode::CredentialRejected,
                e,
            )
        })?;
        ClientChangeSetSigner::from_shared(Arc::clone(&self.key), Some(cert))
    }

    /// Construct a [`ClientChangeSetSigner`] bound to this agent's local ML-DSA-87 key and a
    /// pinned [`ShortLivedCert`] for the current request (`#391`).
    pub fn change_set_signer_for_cert(
        &self,
        cert: ShortLivedCert,
    ) -> Result<ClientChangeSetSigner, ket_crypto::change_set::ChangeSetError> {
        ClientChangeSetSigner::from_shared(Arc::clone(&self.key), Some(cert))
    }

    /// Return the currently active delegation chain (if any).
    pub fn current_cert_chain(&self) -> Vec<ShortLivedCert> {
        self.credentials.current_chain()
    }

    /// Return the number of successful certificate rotations completed by this signer.
    pub fn renewal_count(&self) -> u64 {
        self.credentials.renewal_count()
    }

    /// Return the terminal renewal error if this signer failed closed (e.g. revoked actor).
    pub fn terminal_renewal_error(&self) -> Option<CertRenewalError> {
        self.credentials.terminal_error()
    }

    /// Force an immediate serialized renewal and local verification check.
    pub fn renew_now(&self) -> Result<ShortLivedCert, CertRenewalError> {
        self.credentials.renew_now()
    }

    /// Clear cached frontier binding context and compact credential references so the next
    /// operation runs cold with full certificate and binding-context validation.
    pub fn clear_cache(&self) {
        *self
            .cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = BindingContextCache::default();
        self.invalidate_confirmed_cert_ref();
        *self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Arc::new(create_default_language_registry());
    }

    /// Forward one MCP request, preparing and signing writes. `send` must return
    /// the corresponding JSON-RPC response (null for notifications). Never retry
    /// a transport failure since the server may already have committed the edit.
    pub fn forward(
        &self,
        request: Value,
        send: impl FnMut(&Value) -> Result<Value, String>,
    ) -> Result<Value, String> {
        self.forward_with_timings(request, send)
            .map(|(response, _)| response)
    }

    /// Forward one MCP request while returning client-side signing, preparation,
    /// retry, and transport phase timings.
    pub fn forward_with_timings(
        &self,
        mut request: Value,
        mut send: impl FnMut(&Value) -> Result<Value, String>,
    ) -> Result<(Value, PhaseTimings), String> {
        let mut timings = PhaseTimings::default();
        let mut timed_send = |msg: &Value, t: &mut PhaseTimings| -> Result<Value, String> {
            let started = Instant::now();
            let resp = send(msg)?;
            t.transport_us += PhaseTimings::elapsed_us(started);
            t.round_trips = t.round_trips.saturating_add(1);
            Ok(resp)
        };
        if request["method"] == "initialize" {
            let resp = timed_send(&request, &mut timings)?;
            self.observe_initialize_capabilities(&resp);
            return Ok((resp, timings));
        }
        if request["method"] == "tools/list" {
            let mut response = timed_send(&request, &mut timings)?;
            if let Some(tools) = response
                .pointer_mut("/result/tools")
                .and_then(Value::as_array_mut)
            {
                for tool in tools {
                    rewrite_proxy_tool(tool);
                }
            }
            return Ok((response, timings));
        }
        if request["method"] == "resources/read"
            && request.pointer("/params/uri").and_then(Value::as_str) == Some("ket://drafts")
        {
            let mut force_full_cert = false;
            for fallback_attempt in 0..=1 {
                let (resp, used_ref, used_cert) = {
                    let cred_start = Instant::now();
                    let (active_cert, _gate) = self.credentials.pin_for_request()?;
                    let params = &mut request["params"];
                    if params.is_object() {
                        params["actorId"] = json!(active_cert.actor_id);
                        let used_ref =
                            self.apply_credential_args(params, &active_cert, force_full_cert);
                        timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                        let resp = timed_send(&request, &mut timings)?;
                        (resp, used_ref, active_cert)
                    } else {
                        let resp = timed_send(&request, &mut timings)?;
                        return Ok((resp, timings));
                    }
                };
                if used_ref && fallback_attempt == 0 && response_needs_full_cert_fallback(&resp) {
                    self.invalidate_confirmed_cert_ref();
                    force_full_cert = true;
                    timings.retries = timings.retries.saturating_add(1);
                    continue;
                }
                if response_indicates_revocation(&resp) {
                    self.clear_cache();
                } else {
                    self.confirm_cert_accepted(&used_cert, &resp);
                }
                return Ok((resp, timings));
            }
            return Err("Credential fallback exhausted".into());
        }
        if request["method"] != "tools/call" {
            let resp = timed_send(&request, &mut timings)?;
            return Ok((resp, timings));
        }
        let name = request["params"]["name"].as_str().unwrap_or_default();
        let proposal = matches!(
            name,
            "ket_goal_complete"
                | "ket_goal_create"
                | "ket_proposal_create"
                | "ket_proposal_inspect"
                | "ket_proposal_revise"
                | "ket_proposal_verify"
                | "ket_proposal_review"
                | "ket_proposal_withdraw"
        );
        let action = name.to_owned();
        let resolve = matches!(name, "ket_resolve" | "ket_resolve_superposition");
        let edit = matches!(name, "ket_land" | "ket_edit");
        let read = name == "ket_read";
        let discovery = matches!(name, "ket_explore" | "ket_search" | "ket_changes");
        let check = name == "ket_check";
        if !edit && !resolve && !read && !discovery && !check && !proposal {
            let resp = timed_send(&request, &mut timings)?;
            return Ok((resp, timings));
        }
        let active_cert = self.credentials.active_cert_for_request()?;
        let args = &mut request["params"]["arguments"];
        if (discovery || check) && args.is_null() {
            *args = json!({});
        }
        if !args.is_object()
            || (!args["actorId"].is_null() && args["actorId"] != active_cert.actor_id)
        {
            return Err("Expected tool arguments for the certificate subject".into());
        }
        args["actorId"] = json!(active_cert.actor_id);
        if edit || resolve || action.starts_with("ket_goal_") {
            if let Some(pin) = active_cert
                .scope
                .as_ref()
                .and_then(|s| s.pinned_goal_id.as_ref())
            {
                if !args["goalId"].is_null() && args["goalId"] != *pin {
                    return Err("Outside pinned Goal".into());
                }
                args["goalId"] = json!(pin);
            }
        }
        if !args["clientSignature"].is_null()
            || !args["signedChangeSet"].is_null()
            || !args["expectedChangeSetId"].is_null()
            || !args["expectedCandidateBinding"].is_null()
            || !args["readSignature"].is_null()
            || !args["cert"].is_null()
            || !args["certRef"].is_null()
            || args["prepareOnly"] == true
            || args["reconcileOnly"] == true
            || !args["expectedPatchId"].is_null()
            || !args["expectedPatchDigest"].is_null()
            || !args["includeBindingContext"].is_null()
            || !args["bindingContextVersion"].is_null()
            || !args["bindingContextCache"].is_null()
        {
            return Err(
                "The proxy manages cert, clientSignature, signedChangeSet, prepareOnly and binding context"
                    .into(),
            );
        }
        args["cert"] = json!(active_cert);
        if proposal {
            let (active_cert, _gate) = self.credentials.pin_for_request()?;
            args["cert"] = json!(active_cert);
            if !args["signature"].is_null() || !args["nonce"].is_null() {
                return Err("The proxy manages proposal signatures".into());
            }
            let mut target = args.clone();
            for field in PROXY_MANAGED_FIELDS {
                target.as_object_mut().unwrap().remove(*field);
            }
            target
                .as_object_mut()
                .unwrap()
                .retain(|_, value| !value.is_null());
            args["prepareOnly"] = json!(true);
            let response = timed_send(&request, &mut timings)?;
            if !response["error"].is_null() || response["result"]["isError"] == true {
                return Ok((response, timings));
            }
            let prepared = tool_result(&response)?;
            if prepared["ok"] != true {
                return Ok((response, timings));
            }
            if action == "ket_proposal_create" {
                if target["baseTrack"].is_null() {
                    target["baseTrack"] = prepared["target"]["baseTrack"].clone();
                }
                if target["patchIds"].is_null() {
                    target["patchIds"] = json!([]);
                }
            }
            if matches!(
                action.as_str(),
                "ket_proposal_revise" | "ket_proposal_create"
            ) && target["goalId"].is_string()
                && (target["patchIds"].is_null() || target["patchIds"] == json!([]))
            {
                target["patchIds"] = prepared["target"]["patchIds"].clone();
            }
            if action == "ket_goal_complete"
                || (action == "ket_proposal_create" && target["complete"] == true)
            {
                target["goalMembers"] = prepared["target"]["goalMembers"].clone();
            }
            if target != prepared["target"] {
                return Err("Proposal action changed during preparation".into());
            }
            let sign_start = Instant::now();
            let payload = ket_crypto::canonical_rpc_action_payload(
                &action,
                prepared["workspaceId"]
                    .as_str()
                    .ok_or("Missing workspace")?,
                prepared["frontier"].as_str().ok_or("Missing Frontier")?,
                &active_cert.actor_id,
                &target,
                prepared["nonce"].as_str().ok_or("Missing nonce")?,
                prepared["timestamp"].as_u64().ok_or("Missing timestamp")?,
            )?;
            let sig = self.key.sign_bytes(&payload)?;
            timings.signing_us += PhaseTimings::elapsed_us(sign_start);
            let args = &mut request["params"]["arguments"];
            args["signature"] = json!(sig);
            args["nonce"] = prepared["nonce"].clone();
            args["timestamp"] = prepared["timestamp"].clone();
            args["prepareOnly"] = json!(false);
            let resp = timed_send(&request, &mut timings)?;
            return Ok((resp, timings));
        }
        if read {
            let mut force_full_cert = false;
            for fallback_attempt in 0..=1 {
                let (resp, used_ref, used_cert) = {
                    let cred_start = Instant::now();
                    let (active_cert, _gate) = self.credentials.pin_for_request()?;
                    let args = &mut request["params"]["arguments"];
                    args["actorId"] = json!(active_cert.actor_id);
                    let used_ref = self.apply_credential_args(args, &active_cert, force_full_cert);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    args.as_object_mut().unwrap().remove("timestamp");
                    args.as_object_mut().unwrap().remove("readSignature");
                    let target = canonical_read_target(args).unwrap_or_default();
                    let now = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let sign_start = Instant::now();
                    let read_payload =
                        canonical_read_payload(&active_cert.actor_id, &target, now)?;
                    let sig = self.key.sign_bytes(&read_payload)?;
                    timings.signing_us += PhaseTimings::elapsed_us(sign_start);
                    args["timestamp"] = json!(now);
                    args["readSignature"] = json!(sig);
                    let resp = timed_send(&request, &mut timings)?;
                    (resp, used_ref, active_cert)
                };
                if used_ref && fallback_attempt == 0 && response_needs_full_cert_fallback(&resp) {
                    self.invalidate_confirmed_cert_ref();
                    force_full_cert = true;
                    timings.retries = timings.retries.saturating_add(1);
                    continue;
                }
                if response_indicates_revocation(&resp) {
                    self.clear_cache();
                } else {
                    self.confirm_cert_accepted(&used_cert, &resp);
                }
                return Ok((resp, timings));
            }
            return Err("Credential fallback exhausted".into());
        }
        if !edit && !resolve {
            let mut force_full_cert = false;
            for fallback_attempt in 0..=1 {
                let (resp, used_ref, used_cert) = {
                    let cred_start = Instant::now();
                    let (active_cert, _gate) = self.credentials.pin_for_request()?;
                    let args = &mut request["params"]["arguments"];
                    args["actorId"] = json!(active_cert.actor_id);
                    let used_ref = self.apply_credential_args(args, &active_cert, force_full_cert);
                    timings.credential_us += PhaseTimings::elapsed_us(cred_start);
                    let resp = timed_send(&request, &mut timings)?;
                    (resp, used_ref, active_cert)
                };
                if used_ref && fallback_attempt == 0 && response_needs_full_cert_fallback(&resp) {
                    self.invalidate_confirmed_cert_ref();
                    force_full_cert = true;
                    timings.retries = timings.retries.saturating_add(1);
                    continue;
                }
                if response_indicates_revocation(&resp) {
                    self.clear_cache();
                } else {
                    self.confirm_cert_accepted(&used_cert, &resp);
                }
                return Ok((resp, timings));
            }
            return Err("Credential fallback exhausted".into());
        }

        let op_id = if let Some(id) = request["params"]["arguments"]["operationId"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            id.to_owned()
        } else {
            // Separate proxy processes can share an actor and start in the same millisecond.
            use rand_core::RngCore;
            let mut nonce = [0u8; 16];
            rand_core::OsRng
                .try_fill_bytes(&mut nonce)
                .map_err(|e| e.to_string())?;
            format!("op_{:032x}", u128::from_be_bytes(nonce))
        };
        request["params"]["arguments"]["operationId"] = json!(op_id);

        let mut reconcile_attempts = 0usize;
        let mut force_full_cert = false;
        for attempt in 0..MAX_EDIT_ATTEMPTS {
            let attempt_start = Instant::now();
            if attempt > 0 {
                timings.retries = timings.retries.saturating_add(1);
            }
            let cred_start = Instant::now();
            let (latest_cert, prepare_gate) = self.credentials.pin_for_request()?;
            let cache_hint = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .hint(&latest_cert.actor_id, &latest_cert.cert_id);
            let args = &mut request["params"]["arguments"];
            let used_ref_prepare = self.apply_credential_args(args, &latest_cert, force_full_cert);
            timings.credential_us += PhaseTimings::elapsed_us(cred_start);
            let args_map = args.as_object_mut().unwrap();
            args_map.remove("clientSignature");
            args_map.remove("signedChangeSet");
            args_map.remove("expectedChangeSetId");
            args_map.remove("expectedCandidateBinding");
            args_map.remove("reconcileOnly");
            args_map.remove("expectedPatchId");
            args_map.remove("expectedPatchDigest");
            args_map.insert("prepareOnly".into(), json!(true));
            args_map.insert("includeBindingContext".into(), json!(true));
            args_map.insert(
                "bindingContextVersion".into(),
                json!(BINDING_CONTEXT_VERSION),
            );
            if let Some(hint) = cache_hint {
                args_map.insert(
                    "bindingContextCache".into(),
                    serde_json::to_value(hint).map_err(|e| e.to_string())?,
                );
            } else {
                args_map.remove("bindingContextCache");
            }
            let prep_call_start = Instant::now();
            let mut response = timed_send(&request, &mut timings)?;
            if used_ref_prepare && response_needs_full_cert_fallback(&response) {
                self.invalidate_confirmed_cert_ref();
                let args = &mut request["params"]["arguments"];
                self.apply_credential_args(args, &latest_cert, true);
                timings.retries = timings.retries.saturating_add(1);
                response = timed_send(&request, &mut timings)?;
            }
            timings.prepare_call_us += PhaseTimings::elapsed_us(prep_call_start);
            if !response["error"].is_null() || response["result"]["isError"] == true {
                if response_indicates_revocation(&response) {
                    self.clear_cache();
                }
                if attempt > 0 {
                    timings.retry_us += PhaseTimings::elapsed_us(attempt_start);
                }
                return Ok((response, timings));
            }
            self.confirm_cert_accepted(&latest_cert, &response);
            force_full_cert = false;

            let prep_local_start = Instant::now();
            let mut prepared = tool_result(&response)?;
            if prepared["ok"] != true {
                return Err("Expected a successful preparation".into());
            }
            let args = &mut request["params"]["arguments"];
            let mut patch: CausalPatch = serde_json::from_value(prepared["unsignedPatch"].take())
                .map_err(|e| format!("Invalid unsigned patch: {e}"))?;
            let next_cache = self.validate(args, &patch, &mut prepared, resolve, &latest_cert)?;
            *self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = next_cache;
            let local_us = PhaseTimings::elapsed_us(prep_local_start);
            timings.preparation_us += local_us;
            timings.local_rebind_us += local_us;
            drop(prepare_gate);

            let commit_cred_start = Instant::now();
            let (commit_cert, _commit_gate) = self.credentials.pin_for_request()?;
            timings.credential_us += PhaseTimings::elapsed_us(commit_cred_start);
            if commit_cert.cert_id != latest_cert.cert_id {
                self.clear_cache();
                force_full_cert = true;
                if attempt + 1 < MAX_EDIT_ATTEMPTS {
                    continue;
                }
                return Err("Certificate rotated during edit preparation".into());
            }

            let sign_start = Instant::now();
            let patch_digest = patch_digest_sha512(&patch)?;
            let unsigned_cs_val = prepared["unsignedChangeSet"].take();
            let mut signed_cs_id: Option<String> = None;
            let mut v1_signature: Option<String> = None;

            if unsigned_cs_val.is_object() {
                let candidate: PreparedChangeSetCandidate =
                    serde_json::from_value(unsigned_cs_val)
                        .map_err(|e| format!("Invalid unsignedChangeSet candidate: {e}"))?;
                let expected_ws = patch
                    .authorization
                    .as_ref()
                    .map(|a| a.workspace_id.as_str())
                    .or_else(|| prepared["workspaceId"].as_str())
                    .ok_or("Missing workspaceId in prepared response")?;
                self.verify_or_pin_workspace_id(expected_ws)?;
                let genesis_hex = expected_ws
                    .strip_prefix(ket_crypto::change_set::WORKSPACE_ID_PREFIX)
                    .ok_or("Invalid expected workspaceId format")?;
                let expected_repository =
                    ket_crypto::change_set::RepositoryBinding::from_genesis_root(genesis_hex)
                        .map_err(|e| format!("Invalid expected repository binding: {e}"))?;
                let requested_track = request["params"]["arguments"]["targetTrack"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty());
                let pinned_default_track = self
                    .pinned_default_track
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone();
                let expected_track_owned = if let Some(explicit) = requested_track {
                    explicit.to_owned()
                } else if let Some(pinned) = pinned_default_track {
                    pinned
                } else {
                    patch
                        .authorization
                        .as_ref()
                        .map(|a| a.target_track.clone())
                        .or_else(|| prepared["targetTrack"].as_str().map(str::to_owned))
                        .ok_or("Missing targetTrack in prepared response")?
                };
                if let Some(ref scope) = commit_cert.scope {
                    if !ket_crypto::allows_pattern(&scope.allowed_tracks, &expected_track_owned) {
                        return Err(format!(
                            "Prepared targetTrack '{expected_track_owned}' is outside agent certificate scope"
                        ));
                    }
                }
                let expected_solve_mode = if resolve {
                    "immediate"
                } else {
                    request["params"]["arguments"]["solveMode"]
                        .as_str()
                        .unwrap_or_else(|| {
                            if request["params"]["arguments"]["solve"].as_bool() == Some(false) {
                                "queue"
                            } else {
                                "immediate"
                            }
                        })
                };
                let expected_cert_digest = cert_digest_sha256(&commit_cert);
                if candidate.repository != expected_repository {
                    return Err(
                        "Prepared unsignedChangeSet repository disagrees with locally verified workspace binding"
                            .into(),
                    );
                }
                // The header canonicalizes the parent set. The member below
                // still has to match the exact signed patch order.
                let mut header_parents = patch.parents.clone();
                header_parents.sort_unstable();
                if candidate.candidate_binding.author != patch.author
                    || candidate.candidate_binding.author != commit_cert.actor_id
                    || candidate.intent != patch.intent
                    || candidate.goal_id != patch.goal_id
                    || candidate.base_frontier != patch.base_frontier
                    || candidate.parents != header_parents
                    || candidate.metadata != patch.metadata
                    || candidate
                        .metadata
                        .get(ket_core::OPERATION_ID_METADATA_KEY)
                        .map(String::as_str)
                        != Some(op_id.as_str())
                {
                    return Err(
                        "Prepared unsignedChangeSet header identity, frontier, correlation, or operationId disagrees with requested edit"
                            .into(),
                    );
                }
                if candidate.authorization_context.target_track != expected_track_owned
                    || candidate.authorization_context.solve_mode != expected_solve_mode
                    || candidate.authorization_context.cert_id.as_deref()
                        != Some(commit_cert.cert_id.as_str())
                    || candidate.authorization_context.cert_digest_sha256.as_deref()
                        != Some(expected_cert_digest.as_str())
                    || candidate
                        .authorization_context
                        .policy_context_digest_sha512
                        .is_some()
                {
                    return Err(
                        "Prepared unsignedChangeSet authorizationContext disagrees with requested track, solveMode, or active certificate"
                            .into(),
                    );
                }
                let expected_constraints =
                    ket_crypto::change_set::ApplicationConstraints::atomic_default(
                        candidate.application_constraints.requires_independent_cosign,
                    );
                if candidate.application_constraints != expected_constraints
                    || (patch.co_signed
                        && !candidate.application_constraints.requires_independent_cosign)
                {
                    return Err(
                        "Prepared unsignedChangeSet applicationConstraints failed local verification"
                            .into(),
                    );
                }
                if candidate.members.len() != 1 {
                    return Err(
                        "Prepared unsignedChangeSet for single MCP call must contain exactly one member"
                            .into(),
                    );
                }
                let member_patch = candidate.members[0].to_causal_patch();
                if member_patch.id != patch.id
                    || member_patch.author != patch.author
                    || member_patch.intent != patch.intent
                    || member_patch.goal_id != patch.goal_id
                    || member_patch.base_frontier != patch.base_frontier
                    || member_patch.parents != patch.parents
                    || member_patch.metadata != patch.metadata
                    || member_patch.principal != patch.principal
                    || member_patch.co_signed != patch.co_signed
                    || member_patch.mutates != patch.mutates
                    || member_patch.assumes != patch.assumes
                    || member_patch.read_deps != patch.read_deps
                    || member_patch.witnesses != patch.witnesses
                    || member_patch.removed_witnesses != patch.removed_witnesses
                {
                    return Err(
                        "Prepared unsignedChangeSet member payload disagrees with locally validated patch"
                            .into(),
                    );
                }
                let intended = vec![IntendedMemberOperation::from_causal_patch(&patch)];
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let cs_signer = self
                    .change_set_signer_for_cert(commit_cert.clone())
                    .map_err(|e| e.to_string())?;
                let (signed_cs, binding) = cs_signer
                    .review_and_sign_candidate(
                        &expected_repository,
                        &expected_track_owned,
                        &intended,
                        &candidate,
                        now_unix,
                    )
                    .map_err(|e| format!("Local change-set verification/signing failed: {e}"))?;
                let cs_id = signed_cs.envelope.change_set_id.clone();
                signed_cs_id = Some(cs_id.clone());
                timings.signing_us += PhaseTimings::elapsed_us(sign_start);

                let args = &mut request["params"]["arguments"];
                let used_ref_submit = self.apply_credential_args(args, &commit_cert, false);
                let args_map = args.as_object_mut().unwrap();
                args_map.remove("includeBindingContext");
                args_map.remove("bindingContextVersion");
                args_map.remove("bindingContextCache");
                args_map.remove("reconcileOnly");
                args_map.remove("clientSignature");
                args_map.insert(
                    "signedChangeSet".into(),
                    serde_json::to_value(&signed_cs).map_err(|e| e.to_string())?,
                );
                args_map.insert("expectedChangeSetId".into(), json!(cs_id));
                args_map.insert(
                    "expectedCandidateBinding".into(),
                    serde_json::to_value(&binding).map_err(|e| e.to_string())?,
                );
                args_map.insert("expectedPatchId".into(), json!(patch.id));
                args_map.insert("expectedPatchDigest".into(), json!(patch_digest));
                args_map.insert("prepareOnly".into(), json!(false));
                let _ = used_ref_submit;
            } else {
                let signature = sign_patch(&mut patch, &self.key)?;
                v1_signature = Some(signature.clone());
                timings.signing_us += PhaseTimings::elapsed_us(sign_start);

                let args = &mut request["params"]["arguments"];
                let _ = self.apply_credential_args(args, &commit_cert, false);
                let args_map = args.as_object_mut().unwrap();
                args_map.remove("includeBindingContext");
                args_map.remove("bindingContextVersion");
                args_map.remove("bindingContextCache");
                args_map.remove("reconcileOnly");
                args_map.remove("signedChangeSet");
                args_map.remove("expectedChangeSetId");
                args_map.remove("expectedCandidateBinding");
                args_map.insert("clientSignature".into(), json!(signature));
                args_map.insert("expectedPatchId".into(), json!(patch.id));
                args_map.insert("expectedPatchDigest".into(), json!(patch_digest));
                args_map.insert("prepareOnly".into(), json!(false));
            }
            if !resolve {
                // The default frontier can advance while the client signs.
                request["params"]["arguments"]["baseFrontier"] = json!(patch.base_frontier);
            }
            let used_ref_submit = request["params"]["arguments"]
                .get("certRef")
                .is_some_and(|v| !v.is_null());

            let submit_call_start = Instant::now();
            let submit_res = timed_send(&request, &mut timings);
            let result = match submit_res {
                Ok(mut resp) => {
                    if used_ref_submit && response_needs_full_cert_fallback(&resp) {
                        self.invalidate_confirmed_cert_ref();
                        let args = &mut request["params"]["arguments"];
                        self.apply_credential_args(args, &commit_cert, true);
                        timings.retries = timings.retries.saturating_add(1);
                        resp = timed_send(&request, &mut timings)?;
                    }
                    timings.submit_call_us += PhaseTimings::elapsed_us(submit_call_start);
                    resp
                }
                Err(transport_err) => {
                    timings.submit_call_us += PhaseTimings::elapsed_us(submit_call_start);
                    if !self.supports_reconcile() {
                        return Err(transport_err);
                    }
                    if reconcile_attempts >= MAX_RECONCILE_ATTEMPTS {
                        return Err(format!(
                            "Ambiguous submission response after bounded reconciliation limit: {transport_err}"
                        ));
                    }
                    reconcile_attempts += 1;
                    timings.reconciliations = timings.reconciliations.saturating_add(1);
                    let mut reconcile_args = json!({
                        "actorId": commit_cert.actor_id,
                        "reconcileOnly": true,
                        "expectedPatchId": patch.id,
                        "expectedPatchDigest": patch_digest,
                        "operationId": op_id,
                    });
                    if let Some(ref sig) = v1_signature {
                        reconcile_args["clientSignature"] = json!(sig);
                    }
                    if let Some(ref cs_id) = signed_cs_id {
                        reconcile_args["expectedChangeSetId"] = json!(cs_id);
                    }
                    let mut reconcile_req = json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "method": "tools/call",
                        "params": {
                            "name": request["params"]["name"],
                            "arguments": reconcile_args,
                        }
                    });
                    let used_ref_rec = self.apply_credential_args(
                        &mut reconcile_req["params"]["arguments"],
                        &commit_cert,
                        false,
                    );
                    let mut rec_resp = timed_send(&reconcile_req, &mut timings).map_err(|rec_err| {
                        format!(
                            "Ambiguous submission response (reconciliation failed after '{transport_err}'): {rec_err}"
                        )
                    })?;
                    if used_ref_rec && response_needs_full_cert_fallback(&rec_resp) {
                        self.invalidate_confirmed_cert_ref();
                        self.apply_credential_args(
                            &mut reconcile_req["params"]["arguments"],
                            &commit_cert,
                            true,
                        );
                        rec_resp = timed_send(&reconcile_req, &mut timings).map_err(|rec_err| {
                            format!(
                                "Ambiguous submission response (reconciliation fallback failed after '{transport_err}'): {rec_err}"
                            )
                        })?;
                    }
                    if !rec_resp["error"].is_null() {
                        return Err(format!(
                            "Ambiguous submission response (reconciliation returned JSON-RPC error after '{transport_err}')"
                        ));
                    }
                    let rec_payload = tool_result(&rec_resp)?;
                    if rec_payload["reconciled"] == true {
                        if attempt > 0 {
                            timings.retry_us += PhaseTimings::elapsed_us(attempt_start);
                        }
                        return Ok((rec_resp, timings));
                    }
                    if rec_payload["safeToRetry"] == true
                        && rec_payload["found"] == false
                        && attempt + 1 < MAX_EDIT_ATTEMPTS
                    {
                        timings.retry_us += PhaseTimings::elapsed_us(attempt_start);
                        continue;
                    }
                    if rec_payload["status"] == "security_rejected" {
                        return Ok((rec_resp, timings));
                    }
                    return Err(format!(
                        "Ambiguous submission response could not be safely retried after '{transport_err}'"
                    ));
                }
            };

            if attempt > 0 {
                timings.retry_us += PhaseTimings::elapsed_us(attempt_start);
            }
            if response_indicates_revocation(&result) {
                self.clear_cache();
                return Ok((result, timings));
            }
            self.confirm_cert_accepted(&commit_cert, &result);
            if attempt + 1 == MAX_EDIT_ATTEMPTS
                || result["result"]["isError"] != true
                || tool_result(&result)?["retryPreparation"] != true
            {
                return Ok((result, timings));
            }
        }
        Err("Stale preparation".into())
    }

    fn validate(
        &self,
        args: &Value,
        patch: &CausalPatch,
        prepared: &mut Value,
        resolve: bool,
        active_cert: &ShortLivedCert,
    ) -> Result<BindingContextCache, String> {
        let actor = args["actorId"].as_str().ok_or("Missing actor")?;
        let correlation = ket_core::PatchCorrelation::from_args(args)?;
        let operation_patch_id = correlation.operation_patch_id(actor);
        let principal = Principal {
            actor_id: actor.to_owned(),
            actor_type: if resolve {
                ActorType::Synthesizer
            } else {
                ActorType::Agent
            },
            delegated_by: "ket-operator".into(),
            session_id: correlation.session_id,
        };
        let intent = if resolve {
            args["rationale"]
                .as_str()
                .unwrap_or("Synthesize superposition")
        } else {
            args["intent"].as_str().unwrap_or("Semantic edit")
        };
        let id = if !resolve && patch.id.starts_with("p_op_") {
            operation_patch_id.ok_or("Unexpected operation patch ID")?
        } else {
            // Older servers and synthesis patches use numeric IDs.
            let sequence = if resolve {
                patch.id.strip_prefix("p_synth_")
            } else {
                patch.id.strip_prefix("p_").and_then(|id| id.strip_suffix(&format!("_{actor}")))
            }
            .and_then(|id| id.parse::<u64>().ok())
            .filter(|n| *n > 0)
            .ok_or("Unexpected patch ID")?;
            if resolve {
                format!("p_synth_{sequence}")
            } else {
                format!("p_{sequence}_{actor}")
            }
        };
        let mut expected = CausalPatch {
            metadata: correlation.metadata,
            id,
            author: actor.to_owned(),
            intent: intent.to_owned(),
            goal_id: correlation.goal_id,
            base_frontier: prepared["baseFrontier"]
                .as_str()
                .ok_or("Missing base Frontier")?
                .to_owned(),
            parents: vec![],
            assumes: vec![],
            mutates: vec![],
            witnesses: vec![],
            principal: Some(principal),
            signature: None,
            read_deps: vec![],
            removed_witnesses: vec![],
            co_signed: (args["cosignerId"].is_string() || args["humanCoSignerId"].is_string())
                && (args["cosignature"].is_string() || args["humanCoSignature"].is_string()),
            authorization: None,
        };

        let workspace_id = prepared["workspaceId"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        let raw_ctx = prepared["bindingContext"].take();
        if raw_ctx.is_null() {
            return Err("Incomplete binding context: missing bindingContext".into());
        }
        let context: BindingContext = serde_json::from_value(raw_ctx)
            .map_err(|e| format!("Incomplete binding context: malformed bindingContext: {e}"))?;
        if context.version != BINDING_CONTEXT_VERSION {
            return Err(format!(
                "Unsupported binding context version {}: expected {BINDING_CONTEXT_VERSION}",
                context.version
            ));
        }
        if context.frontier != expected.base_frontier {
            return Err(format!(
                "Incomplete binding context: frontier mismatch (expected {}, got {})",
                expected.base_frontier, context.frontier
            ));
        }
        if context.frontier_root.len() != 128
            || !context.frontier_root.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("Incomplete binding context: missing or invalid frontierRoot".into());
        }

        let (mut working, prior_for_delta) = {
            let guard = self
                .cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.matches_exact_frontier(
                workspace_id.as_deref(),
                actor,
                &active_cert.cert_id,
                context.policy_fingerprint.as_deref(),
                &context.frontier,
                &context.frontier_root,
            ) {
                (guard.clone(), None)
            } else if guard.matches_scope(
                workspace_id.as_deref(),
                actor,
                &active_cert.cert_id,
                context.policy_fingerprint.as_deref(),
            ) && context.policy_fingerprint.is_some()
                && guard
                    .frontier
                    .as_deref()
                    .is_some_and(|prev_f| prev_f != context.frontier)
            {
                (
                    BindingContextCache::fresh(
                        workspace_id.clone(),
                        actor.to_owned(),
                        active_cert.cert_id.clone(),
                        context.policy_fingerprint.clone(),
                        context.frontier.clone(),
                        context.frontier_root.clone(),
                    ),
                    Some(guard.clone()),
                )
            } else {
                (
                    BindingContextCache::fresh(
                        workspace_id.clone(),
                        actor.to_owned(),
                        active_cert.cert_id.clone(),
                        context.policy_fingerprint.clone(),
                        context.frontier.clone(),
                        context.frontier_root.clone(),
                    ),
                    None,
                )
            }
        };
        working.apply_context(context, prior_for_delta.as_ref())?;

        verify_patch_context_completeness(&working.graph, patch)?;

        if args["baseFrontier"]
            .as_str()
            .is_some_and(|f| f != expected.base_frontier)
        {
            return Err("Unexpected module or base Frontier".into());
        }

        let registry = Arc::clone(
            &self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if resolve {
            let target = args["nodeId"]
                .as_str()
                .or_else(|| args["symbol"].as_str())
                .map(|id| {
                    let resolved_id = resolve_symbol_alias(&working.graph, id).ok_or_else(|| {
                        format!("Incomplete binding context: missing edit target '{id}'")
                    })?;
                    let node = working.graph.get_node(&resolved_id).ok_or_else(|| {
                        format!("Incomplete binding context: missing edit target '{id}'")
                    })?;
                    if !working.full_nodes.contains_key(&node.id) {
                        return Err(format!(
                            "Incomplete binding context: target node '{}' is missing full definition",
                            node.id
                        ));
                    }
                    Ok(node)
                })
                .transpose()?;
            let node = target.ok_or("Missing resolution target")?;
            verify_target_node_refs(&working.graph, node)?;
            let module = node.module.as_str();
            let lang = node.language.as_str();
            if args["module"].as_str().is_some_and(|m| m != module) {
                return Err("Unexpected module or base Frontier".into());
            }
            if args["nodeId"].as_str().is_some_and(|id| node.id != id)
                || args["language"]
                    .as_str()
                    .is_some_and(|language| language != lang)
            {
                return Err("Unexpected target node or language".into());
            }
            let sup: SuperpositionNode = serde_json::from_value(prepared["superposition"].take())
                .map_err(|e| e.to_string())?;
            if sup.node_id != node.id
                || sup.base.id != node.id
                || sup.base.module != module
                || sup.base.language != lang
            {
                return Err("Unexpected resolution target".into());
            }
            let sup_matches_frontier_node = (sup.base.body == node.body
                && sup.base.contract == node.contract)
                || sup
                    .variants
                    .iter()
                    .any(|v| v.body == node.body && v.contract == node.contract);
            if !sup_matches_frontier_node {
                return Err("Superposition does not match target node in binding context".into());
            }
            let resolve_payload = parse_resolve_payload(args, "ket_resolve")?;
            let resolved_code = synthesize_resolve_code(&resolve_payload, &sup, &working.graph)?;
            let bound = registry.get_adapter(lang)?.bind_edit(
                &working.graph,
                &LanguageBindRequest {
                    module: module.to_owned(),
                    code: resolved_code,
                    target_node_id: Some(node.id.clone()),
                    behavior_tags: vec![],
                },
            )?;
            expected.assumes = bound.assumes;
            let (
                unified_body,
                unified_edges,
                unified_contract,
                unified_symbol_spans,
                unified_blob_ref,
            ) = bound
                .ops
                .into_iter()
                .find_map(|op| match op {
                    GraphOp::MutateBody {
                        node_id,
                        new_body,
                        new_edges,
                        new_symbol_spans,
                        new_blob_ref,
                    } if node_id == node.id => Some((
                        new_body,
                        new_edges,
                        sup.base.contract.clone(),
                        new_symbol_spans,
                        new_blob_ref,
                    )),
                    GraphOp::ChangeContract {
                        node_id,
                        new_body,
                        new_edges,
                        new_contract,
                        new_symbol_spans,
                        new_blob_ref,
                    } if node_id == node.id => Some((
                        new_body,
                        new_edges,
                        new_contract,
                        new_symbol_spans,
                        new_blob_ref,
                    )),
                    _ => None,
                })
                .ok_or("Missing unified body")?;
            expected.parents = sup.variants.into_iter().map(|v| v.patch_id).collect();
            if expected.parents.is_empty() {
                return Err("Missing superposition variants".into());
            }
            if args
                .get("parents")
                .is_some_and(|parents| parents != &json!(expected.parents))
            {
                return Err("Unexpected resolution parents".into());
            }
            expected.mutates = vec![GraphOp::ResolveSuperposition {
                node_id: node.id.clone(),
                unified_body,
                unified_edges,
                unified_contract,
                supersedes: expected.parents.clone(),
                unified_symbol_spans,
                unified_blob_ref,
            }];
        } else {
            let specs = parse_change_specs(args, "ket_land")?;
            for spec in &specs {
                match &spec.target {
                    ChangeTarget::SymbolOrNode {
                        node_id,
                        symbol,
                        module,
                        language,
                    } => {
                        let raw_ref = node_id.as_deref().or(symbol.as_deref());
                        if let Some(raw) = raw_ref {
                            let resolved = resolve_symbol_alias(&working.graph, raw)
                                .and_then(|id| working.graph.get_node(&id));
                            if let Some(node) = resolved {
                                if !working.full_nodes.contains_key(&node.id) {
                                    return Err(format!(
                                        "Incomplete binding context: target node '{}' is missing full definition",
                                        node.id
                                    ));
                                }
                                if let Some(explicit_id) = node_id.as_deref() {
                                    if node.id != explicit_id {
                                        return Err("Unexpected target node or language".into());
                                    }
                                }
                                if let Some(explicit_mod) = module.as_deref() {
                                    if node.module != explicit_mod {
                                        return Err("Unexpected module or base Frontier".into());
                                    }
                                }
                                if let Some(explicit_lang) = language.as_deref() {
                                    if node.language != explicit_lang {
                                        return Err("Unexpected target node or language".into());
                                    }
                                }
                                verify_target_node_refs(&working.graph, node)?;
                            } else if module.is_none()
                                || !matches!(spec.payload, EditPayload::Code(_))
                            {
                                return Err(format!(
                                    "Incomplete binding context: missing edit target '{raw}'"
                                ));
                            }
                        }
                    }
                    ChangeTarget::File { file, .. } => {
                        let (_, file_nodes) = resolve_file_nodes(&working.graph, file);
                        if file_nodes.is_empty() && !matches!(spec.payload, EditPayload::Code(_)) {
                            return Err(format!(
                                "Incomplete binding context: missing target file '{file}'"
                            ));
                        }
                        for node in file_nodes {
                            if !working.full_nodes.contains_key(&node.id) {
                                return Err(format!(
                                    "Incomplete binding context: file target node '{}' is missing full definition",
                                    node.id
                                ));
                            }
                            verify_target_node_refs(&working.graph, node)?;
                        }
                    }
                    ChangeTarget::Module { .. } => {}
                }
            }
            let compiled = compile_change_specs(&registry, &working.graph, &specs, None)?;
            expected.assumes = compiled.assumes;
            expected.parents = serde_json::from_value(
                args.get("parents")
                    .unwrap_or_else(|| &prepared["tips"])
                    .clone(),
            )
            .map_err(|e| e.to_string())?;
            expected.read_deps =
                serde_json::from_value(prepared["reads"].take()).map_err(|e| e.to_string())?;
            expected.witnesses =
                serde_json::from_value(args.get("witnesses").cloned().unwrap_or_else(|| json!([])))
                    .map_err(|e| e.to_string())?;
            expected.removed_witnesses = serde_json::from_value(
                args.get("removedWitnesses")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            )
            .map_err(|e| e.to_string())?;
            expected.mutates = compiled.ops;
        }
        let mut unique_parents = BTreeSet::new();
        for parent in &expected.parents {
            if parent.is_empty()
                || parent == &expected.id
                || !unique_parents.insert(parent.as_str())
            {
                return Err("Invalid causal parent in prepared patch".into());
            }
        }
        let target_track = if resolve {
            prepared["targetTrack"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or("Missing targetTrack in prepared resolution response")?
        } else {
            args["targetTrack"]
                .as_str()
                .or_else(|| prepared["targetTrack"].as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or("Missing targetTrack in edit request and prepared response")?
        };
        let solve_mode = if resolve {
            "immediate"
        } else {
            args["solveMode"].as_str().unwrap_or_else(|| {
                if args["solve"].as_bool() == Some(false) {
                    "queue"
                } else {
                    "immediate"
                }
            })
        };
        if !matches!(solve_mode, "immediate" | "queue") {
            return Err("Unsupported solveMode".into());
        }
        if let Some(workspace_id) = workspace_id {
            expected.authorization = Some(LandingAuthorization {
                version: 1,
                patch_digest_sha512: patch_digest_sha512(&expected)?,
                workspace_id,
                target_track: target_track.to_owned(),
                solve_mode: solve_mode.to_owned(),
                cosigner_id: args["cosignerId"]
                    .as_str()
                    .or_else(|| args["humanCoSignerId"].as_str())
                    .map(String::from),
                cosignature: args["cosignature"]
                    .as_str()
                    .or_else(|| args["humanCoSignature"].as_str())
                    .map(String::from),
            });
        } else if patch.authorization.is_some() {
            return Err("Missing workspaceId for landing authorization".into());
        }
        if expected.mutates.is_empty() || &expected != patch {
            return Err("Prepared patch differs from the requested edit".into());
        }
        Ok(working)
    }
}

fn verify_target_node_refs(graph: &SemanticGraph, node: &SemanticNode) -> Result<(), String> {
    for ref_id in extract_contract_refs(&node.contract, node.is_span_indexed()) {
        if graph.get_node(&ref_id).is_none() {
            return Err(format!(
                "Incomplete binding context: missing signature symbol '{ref_id}' referenced by '{}'",
                node.id
            ));
        }
    }
    for edge in &node.edges {
        if edge.kind == EdgeKind::Implements
            && !edge.to.starts_with("effect:")
            && graph.get_node(&edge.to).is_none()
        {
            return Err(format!(
                "Incomplete binding context: missing implemented resource '{}' for '{}'",
                edge.to, node.id
            ));
        }
    }
    Ok(())
}

fn verify_patch_context_completeness(
    graph: &SemanticGraph,
    patch: &CausalPatch,
) -> Result<(), String> {
    let added_ids: BTreeSet<&str> = patch
        .mutates
        .iter()
        .filter_map(|op| match op {
            GraphOp::AddNode { node } => Some(node.id.as_str()),
            _ => None,
        })
        .collect();
    for assumption in &patch.assumes {
        match assumption {
            Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
                if graph.get_node(node_id).is_none() && !added_ids.contains(node_id.as_str()) {
                    return Err(format!(
                        "Incomplete binding context: missing referenced symbol '{node_id}' required by patch assumptions"
                    ));
                }
            }
            Assumption::Query { .. } => {}
        }
    }
    for op in &patch.mutates {
        match op {
            GraphOp::MutateBody {
                new_body,
                new_symbol_spans,
                ..
            } => {
                check_body_refs_present(
                    graph,
                    &added_ids,
                    new_body,
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                )?;
            }
            GraphOp::ChangeContract {
                new_contract,
                new_body,
                new_symbol_spans,
                ..
            } => {
                check_contract_refs_present(
                    graph,
                    &added_ids,
                    new_contract,
                    new_symbol_spans.is_some(),
                )?;
                check_body_refs_present(
                    graph,
                    &added_ids,
                    new_body,
                    new_symbol_spans.as_deref(),
                    new_symbol_spans.is_some(),
                )?;
            }
            GraphOp::ResolveSuperposition {
                unified_contract,
                unified_body,
                unified_symbol_spans,
                ..
            } => {
                check_contract_refs_present(
                    graph,
                    &added_ids,
                    unified_contract,
                    unified_symbol_spans.is_some(),
                )?;
                check_body_refs_present(
                    graph,
                    &added_ids,
                    unified_body,
                    unified_symbol_spans.as_deref(),
                    unified_symbol_spans.is_some(),
                )?;
            }
            GraphOp::AddNode { node } => {
                check_contract_refs_present(
                    graph,
                    &added_ids,
                    &node.contract,
                    node.is_span_indexed(),
                )?;
                check_body_refs_present(
                    graph,
                    &added_ids,
                    &node.body,
                    Some(&node.symbol_spans),
                    node.is_span_indexed(),
                )?;
            }
            GraphOp::RenameSymbol { .. }
            | GraphOp::MoveNode { .. }
            | GraphOp::RemoveNode { .. }
            | GraphOp::SetProjection { .. } => {}
        }
    }
    Ok(())
}

fn check_body_refs_present(
    graph: &SemanticGraph,
    added_ids: &BTreeSet<&str>,
    body: &str,
    spans: Option<&[SymbolSpanRef]>,
    span_indexed: bool,
) -> Result<(), String> {
    let refs = if let Some(s) = spans {
        if span_indexed || !s.is_empty() {
            extract_span_refs(s)
        } else {
            extract_template_refs(body)
        }
    } else if span_indexed {
        Vec::new()
    } else {
        extract_template_refs(body)
    };
    for ref_id in refs {
        if graph.get_node(&ref_id).is_none() && !added_ids.contains(ref_id.as_str()) {
            return Err(format!(
                "Incomplete binding context: missing referenced symbol '{ref_id}'"
            ));
        }
    }
    Ok(())
}

fn check_contract_refs_present(
    graph: &SemanticGraph,
    added_ids: &BTreeSet<&str>,
    contract: &ket_core::Contract,
    span_indexed: bool,
) -> Result<(), String> {
    for ref_id in extract_contract_refs(contract, span_indexed) {
        if graph.get_node(&ref_id).is_none() && !added_ids.contains(ref_id.as_str()) {
            return Err(format!(
                "Incomplete binding context: missing referenced symbol '{ref_id}'"
            ));
        }
    }
    Ok(())
}

fn tool_result(response: &Value) -> Result<Value, String> {
    serde_json::from_str(
        response["result"]["content"][0]["text"]
            .as_str()
            .ok_or("Missing tool result")?,
    )
    .map_err(|e| format!("Malformed tool response: {e}"))
}

fn response_needs_full_cert_fallback(response: &Value) -> bool {
    let Ok(payload) = tool_result(response) else {
        return false;
    };
    payload["status"] == "security_rejected"
        && payload["retryWithFullCert"] == true
        && payload["reason"].as_str() == Some("cert_ref_unknown")
}

fn response_indicates_revocation(response: &Value) -> bool {
    let Ok(payload) = tool_result(response) else {
        return false;
    };
    if payload["status"] != "security_rejected" {
        return false;
    }
    payload["reason"].as_str() == Some("actor_revoked")
        || payload
            .pointer("/certDecision/status")
            .and_then(Value::as_str)
            == Some("denied_revoked")
        || payload
            .get("certDecision")
            .and_then(Value::as_object)
            .is_some_and(|obj| obj.contains_key("DeniedRevoked"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{Contract, NodeKind};

    fn make_node(id: &str, module: &str, name: &str) -> SemanticNode {
        SemanticNode {
            id: id.into(),
            module: module.into(),
            kind: NodeKind::Function,
            name: name.into(),
            language: "py".into(),
            file_path: Some(format!("{module}.py").into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: "def @{self}():".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: "def @{self}():\n    return 1".into(),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    #[test]
    fn binding_context_cache_bounds_entries_and_preserves_active_ids() {
        let root = "a".repeat(128);
        let mut cache = BindingContextCache::fresh(
            Some("ws".into()),
            "alice".into(),
            "cert-1".into(),
            Some("pol-1".into()),
            "F0".into(),
            root.clone(),
        );
        let batch: Vec<SemanticNode> = (0..(MAX_CACHED_FULL_NODES + 8))
            .map(|i| make_node(&format!("n_{i:04}"), "m", &format!("f_{i}")))
            .collect();
        cache
            .apply_context(
                BindingContext {
                    version: BINDING_CONTEXT_VERSION,
                    frontier: "F0".into(),
                    frontier_root: root.clone(),
                    policy_fingerprint: Some("pol-1".into()),
                    targets: batch[..MAX_CACHED_FULL_NODES].to_vec(),
                    stubs: vec![],
                    omitted_target_ids: vec![],
                    omitted_stub_ids: vec![],
                    omitted_target_digests: BTreeMap::new(),
                    omitted_stub_digests: BTreeMap::new(),
                },
                None,
            )
            .unwrap();
        assert_eq!(cache.full_nodes.len(), MAX_CACHED_FULL_NODES);

        cache
            .apply_context(
                BindingContext {
                    version: BINDING_CONTEXT_VERSION,
                    frontier: "F0".into(),
                    frontier_root: root,
                    policy_fingerprint: Some("pol-1".into()),
                    targets: batch[MAX_CACHED_FULL_NODES..].to_vec(),
                    stubs: vec![],
                    omitted_target_ids: vec![],
                    omitted_stub_ids: vec![],
                    omitted_target_digests: BTreeMap::new(),
                    omitted_stub_digests: BTreeMap::new(),
                },
                None,
            )
            .unwrap();
        assert_eq!(cache.full_nodes.len(), MAX_CACHED_FULL_NODES);
        for active in &batch[MAX_CACHED_FULL_NODES..] {
            assert!(cache.full_nodes.contains_key(&active.id));
            assert!(cache.graph.get_node(&active.id).is_some());
        }
        assert_eq!(cache.graph.nodes.len(), MAX_CACHED_FULL_NODES);
    }

    #[test]
    fn binding_context_rejects_duplicate_and_conflicting_stub_entries() {
        let root = "b".repeat(128);
        let node = make_node("fn_a", "m", "a");
        let stub = BindingSymbolStub::from_node(&node);
        let mut cache = BindingContextCache::fresh(
            Some("ws".into()),
            "alice".into(),
            "cert-1".into(),
            Some("pol-1".into()),
            "F0".into(),
            root.clone(),
        );
        let dup_err = cache
            .apply_context(
                BindingContext {
                    version: BINDING_CONTEXT_VERSION,
                    frontier: "F0".into(),
                    frontier_root: root.clone(),
                    policy_fingerprint: Some("pol-1".into()),
                    targets: vec![node.clone()],
                    stubs: vec![stub],
                    omitted_target_ids: vec![],
                    omitted_stub_ids: vec![],
                    omitted_target_digests: BTreeMap::new(),
                    omitted_stub_digests: BTreeMap::new(),
                },
                None,
            )
            .unwrap_err();
        assert!(dup_err.contains("duplicate"), "{dup_err}");

        let mut cache = BindingContextCache::fresh(
            Some("ws".into()),
            "alice".into(),
            "cert-1".into(),
            Some("pol-1".into()),
            "F0".into(),
            root.clone(),
        );
        cache
            .apply_context(
                BindingContext {
                    version: BINDING_CONTEXT_VERSION,
                    frontier: "F0".into(),
                    frontier_root: root.clone(),
                    policy_fingerprint: Some("pol-1".into()),
                    targets: vec![],
                    stubs: vec![BindingSymbolStub::from_node(&node)],
                    omitted_target_ids: vec![],
                    omitted_stub_ids: vec![],
                    omitted_target_digests: BTreeMap::new(),
                    omitted_stub_digests: BTreeMap::new(),
                },
                None,
            )
            .unwrap();
        let mut altered = node;
        altered.contract.signature = "def @{self}(x):".into();
        let conflict = cache
            .apply_context(
                BindingContext {
                    version: BINDING_CONTEXT_VERSION,
                    frontier: "F0".into(),
                    frontier_root: root,
                    policy_fingerprint: Some("pol-1".into()),
                    targets: vec![altered],
                    stubs: vec![],
                    omitted_target_ids: vec![],
                    omitted_stub_ids: vec![],
                    omitted_target_digests: BTreeMap::new(),
                    omitted_stub_digests: BTreeMap::new(),
                },
                None,
            )
            .unwrap_err();
        assert!(
            conflict.contains("Inconsistent binding context"),
            "{conflict}"
        );
    }
}
