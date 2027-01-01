//! Typed, tenant-bound security signals and durable response restrictions.
use ket_core::{EdgeKind, KetEvent, SandboxTelemetry, SandboxViolationKind, SemanticGraph};
use ket_crypto::ShortLivedCert;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{mpsc, Arc, OnceLock},
};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Restrictions {
    pub held: BTreeMap<String, String>,
    pub actors: BTreeMap<String, u64>,
    pub certificates: BTreeMap<String, u64>,
    pub nonces: BTreeMap<String, u64>,
}

impl Restrictions {
    pub fn stepped(
        &self,
        actor: &str,
        cert: Option<&ShortLivedCert>,
        chain: &BTreeMap<String, ShortLivedCert>,
        now: u64,
    ) -> bool {
        if self.actors.get(actor).is_some_and(|end| now < *end) {
            return true;
        }
        let mut next = cert.map(|c| c.cert_id.as_str());
        for i in 0..=chain.len() + 1 {
            let Some(id) = next else { return false };
            if self.certificates.get(id).is_some_and(|end| now < *end) {
                return true;
            }
            next =
                if i == 0 { cert } else { chain.get(id) }.and_then(|c| c.issuer_cert_id.as_deref());
        }
        next.is_some()
    }
    pub fn tighten(&mut self, actor: &str, cert: Option<&str>, until: u64) {
        let (map, key) = cert.map_or((&mut self.actors, actor), |id| (&mut self.certificates, id));
        let end = map.entry(key.into()).or_default();
        *end = (*end).max(until);
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    CapabilityDenial,
    AuthFailure,
    ProtectedWitnessAttempt,
    EffectEscalation,
    EffectPathIntroduced,
    SandboxViolation,
    CanaryLeak,
    ReadProbe,
    CertLifecycle,
    ProbeExcision,
    Response,
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Context {
    pub cert_id: Option<String>,
    pub issuer_cert_id: Option<String>,
    pub frontier_id: Option<String>,
    pub patch_id: Option<String>,
    pub target_modules: Vec<String>,
    pub target_nodes: Vec<String>,
}
impl Context {
    pub fn certificate(mut self, cert: Option<&ShortLivedCert>) -> Self {
        if let Some(c) = cert {
            self.cert_id = Some(c.cert_id.clone());
            self.issuer_cert_id.clone_from(&c.issuer_cert_id);
        }
        self
    }
}

pub fn signal(kind: Kind, context: &Context, detail: &'static str) -> (String, Value) {
    let mut payload = json!(context);
    payload["kind"] = json!(kind);
    payload["severity"] = json!(match kind {
        Kind::CertLifecycle | Kind::Response => "info",
        Kind::CanaryLeak | Kind::SandboxViolation | Kind::ProbeExcision => "high",
        _ => "warning",
    });
    payload["details"] = json!({"code":detail});
    (
        format!("security.{}", payload["kind"].as_str().unwrap_or_default()),
        payload,
    )
}

pub trait SecuritySink: Send + Sync {
    fn emit(&self, kind: Kind, actor: Option<String>, context: &Context, detail: &'static str);
}

#[derive(Clone, Default)]
pub struct Forwarder(pub Option<Arc<dyn SecuritySink>>);
impl std::fmt::Debug for Forwarder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Forwarder").field(&self.0.is_some()).finish()
    }
}
impl Forwarder {
    pub fn send(&self, kind: Kind, actor: &str, context: &Context, detail: &'static str) {
        if let Some(s) = &self.0 {
            s.emit(
                kind,
                (!actor.is_empty()).then(|| actor.to_owned()),
                context,
                detail,
            );
        }
    }
    pub fn graph_change(
        &self,
        base: &SemanticGraph,
        candidate: &SemanticGraph,
        actor: &str,
        mut ctx: Context,
        red: &ket_core::RedactionRegistry,
        touched: &BTreeSet<String>,
    ) {
        let sensitive: BTreeSet<String> = std::env::var("KET_SENSITIVE_SOURCES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if candidate.nodes.len() == base.nodes.len()
            && touched.iter().all(|nid| {
                node_effect_signature(base.get_node(nid), &sensitive)
                    == node_effect_signature(candidate.get_node(nid), &sensitive)
            })
        {
            return;
        }
        let (old_edges, old_paths) = effects(base, &sensitive);
        let (edges, paths) = effects(candidate, &sensitive);
        ctx.target_nodes = touched.iter().map(|n| red.redact_text(n)).collect();
        ctx.target_modules = touched
            .iter()
            .filter_map(|n| candidate.get_node(n))
            .map(|n| red.redact_text(&n.module))
            .collect();
        if !edges.is_subset(&old_edges) {
            self.send(Kind::EffectEscalation, actor, &ctx, "new_effect");
        }
        for (source, sink) in paths.difference(&old_paths) {
            ctx.target_nodes = vec![red.redact_text(source), red.redact_text(sink)];
            self.send(
                Kind::EffectPathIntroduced,
                actor,
                &ctx,
                "sensitive_to_network",
            );
        }
    }
    pub fn sandbox(&self, actor: &str, context: &Context, telemetry: &SandboxTelemetry) {
        for v in &telemetry.violations {
            let code = match v {
                SandboxViolationKind::CanaryLeak => {
                    self.send(Kind::CanaryLeak, actor, context, "synthetic_token");
                    continue;
                }

                SandboxViolationKind::TimeoutExceeded => "timeout",
                SandboxViolationKind::NetworkBlocked if telemetry.network_isolated => {
                    "network_denial_reported"
                }
                SandboxViolationKind::FilesystemBlocked if telemetry.filesystem_isolated => {
                    "filesystem_denial_reported"
                }
                SandboxViolationKind::CpuLimitExceeded if telemetry.resource_limited => "cpu_limit",
                SandboxViolationKind::MemoryLimitExceeded if telemetry.resource_limited => {
                    "memory_limit"
                }
                SandboxViolationKind::ProcessLimitExceeded if telemetry.resource_limited => {
                    "process_limit"
                }
                _ => continue,
            };
            self.send(Kind::SandboxViolation, actor, context, code);
        }
    }
}

pub fn sensitive_read(node: &ket_core::SemanticNode) -> bool {
    ket_core::node_confidentiality_level(node).is_restricted_target()
        || std::env::var("KET_SENSITIVE_SOURCES").is_ok_and(|list| {
            list.split(',')
                .map(str::trim)
                .any(|source| source == node.id || source == node.module)
        })
}

/// Classify whether reading `meta` touches a sensitive/restricted source without decoding node bodies.
pub fn sensitive_read_meta(meta: &ket_core::SemanticNodeMeta) -> bool {
    ket_core::node_meta_confidentiality_level(meta).is_restricted_target()
        || std::env::var("KET_SENSITIVE_SOURCES").is_ok_and(|list| {
            list.split(',')
                .map(str::trim)
                .any(|source| source == meta.id || source == meta.module)
        })
}

type NodeEffectSignature = (bool, bool, Vec<(String, EdgeKind)>);

fn node_effect_signature(
    node: Option<&ket_core::SemanticNode>,
    sensitive: &BTreeSet<String>,
) -> Option<NodeEffectSignature> {
    let node = node?;
    let has_env = !ket_lang::secrets::extract_env_var_refs(node).is_empty();
    let is_sensitive =
        sensitive.contains(node.id.as_str()) || sensitive.contains(node.module.as_str());
    let mut relevant: Vec<(String, EdgeKind)> = node
        .edges
        .iter()
        .filter(|e| {
            matches!(
                e.kind,
                EdgeKind::EffectNet
                    | EdgeKind::EffectEnv
                    | EdgeKind::EffectFs
                    | EdgeKind::EffectDb
                    | EdgeKind::Calls
                    | EdgeKind::Reads
                    | EdgeKind::UsesResource
                    | EdgeKind::DerivedFrom
                    | EdgeKind::References
            )
        })
        .map(|e| (e.to.to_string(), e.kind.clone()))
        .collect();
    relevant.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| format!("{:?}", a.1).cmp(&format!("{:?}", b.1)))
    });
    Some((has_env, is_sensitive, relevant))
}

pub type EffectSnapshot = (
    BTreeSet<(String, String, String)>,
    BTreeSet<(String, String)>,
);
pub fn effects(graph: &SemanticGraph, sensitive: &BTreeSet<String>) -> EffectSnapshot {
    let mut edges = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut reverse: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut sinks = BTreeSet::new();
    let mut sources = BTreeSet::new();
    for node in graph.nodes.values() {
        let id = node.id.as_str();
        if !ket_lang::secrets::extract_env_var_refs(node).is_empty() {
            sources.insert(id);
            edges.insert((node.id.clone(), "EffectEnv".into(), String::new()));
        }
        if sensitive.contains(id) || sensitive.contains(node.module.as_str()) {
            sources.insert(id);
        }
        for e in &node.edges {
            if matches!(
                e.kind,
                EdgeKind::EffectNet | EdgeKind::EffectEnv | EdgeKind::EffectFs | EdgeKind::EffectDb
            ) {
                edges.insert((node.id.clone(), format!("{:?}", e.kind), e.to.to_string()));
            }
            match e.kind {
                EdgeKind::EffectNet => {
                    sinks.insert(id);
                }
                EdgeKind::EffectEnv => {
                    sources.insert(id);
                }
                EdgeKind::Calls
                | EdgeKind::Reads
                | EdgeKind::UsesResource
                | EdgeKind::DerivedFrom
                | EdgeKind::References => reverse.entry(&e.to).or_default().push(id),
                _ => {}
            }
        }
    }
    if sinks.is_empty() {
        return (edges, paths);
    }
    for source in sources {
        let mut stack = vec![source];
        let mut seen = BTreeSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            if let Some(node) = graph.get_node(id) {
                for edge in &node.edges {
                    if matches!(
                        edge.kind,
                        EdgeKind::Calls
                            | EdgeKind::Reads
                            | EdgeKind::UsesResource
                            | EdgeKind::DerivedFrom
                            | EdgeKind::References
                    ) {
                        stack.push(&edge.to);
                    }
                }
            }
        }
        let mut callers = vec![source];
        let mut visited = BTreeSet::new();
        while let Some(id) = callers.pop() {
            if visited.insert(id) {
                callers.extend(reverse.get(id).into_iter().flatten().copied());
            }
        }
        for sink in seen.union(&visited).filter(|sink| sinks.contains(*sink)) {
            paths.insert((source.into(), (*sink).into()));
        }
    }
    (edges, paths)
}

pub fn export(event: &KetEvent) {
    static QUEUE: OnceLock<mpsc::SyncSender<KetEvent>> = OnceLock::new();
    if !event.event_type.starts_with("security.")
        || std::env::var("KET_SECURITY_TENANT").as_deref() != Ok(&event.tenant)
    {
        return;
    }

    let queue = QUEUE.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<KetEvent>(256);
        std::thread::spawn(move || {
            for ev in rx {
                let cfg = crate::workspace::WebhookConfig::default();
                if let (Ok(url), Ok(secret)) = (
                    std::env::var("KET_SECURITY_WEBHOOK_URL"),
                    std::env::var("KET_SECURITY_WEBHOOK_SECRET"),
                ) {
                    if !secret.is_empty() {
                        let _ = crate::workspace::deliver_webhook_json(
                            &url,
                            &ev.event_type,
                            &serde_json::to_vec(&ev).unwrap_or_default(),
                            Some(&secret),
                            &cfg,
                        );
                    }
                }
                if let Ok(url) = std::env::var("KET_SECURITY_OTLP_LOGS_URL") {
                    let body = otlp(&ev);
                    let _ = crate::workspace::deliver_webhook_json(
                        &url,
                        &ev.event_type,
                        body.to_string().as_bytes(),
                        None,
                        &cfg,
                    );
                }
            }
        });
        tx
    });
    let _ = queue.try_send(event.clone());
}
pub fn otlp(ev: &KetEvent) -> Value {
    json!({"resourceLogs":[{"scopeLogs":[{"scope":{"name":"ket.security"},"logRecords":[{"timeUnixNano":ev.timestamp_unix_secs.saturating_mul(1_000_000_000).to_string(),"severityText":ev.payload["severity"],"body":{"stringValue":json!(ev).to_string()}}]}]}]})
}

pub fn preview(
    part: &ket_crypto::ExcisionPartition,
    tracks: &BTreeMap<String, ket_core::TrackState>,
    proposals: &BTreeMap<String, ket_core::Proposal>,
) -> Value {
    let removed: BTreeSet<_> = part.malicious.iter().chain(&part.tainted).collect();
    let affected = |ids: &[String]| ids.iter().any(|id| removed.contains(id));
    json!({"ok":true,"malicious":part.malicious,"tainted":part.tainted,"clean":part.clean,
        "affectedTracks":tracks.iter().filter(|(_,t)|affected(&t.patch_ids)).map(|(k,_)|k).collect::<Vec<_>>(),
        "affectedProposals":proposals.iter().filter(|(_,p)|affected(&p.patch_ids)).map(|(k,_)|k).collect::<Vec<_>>()})
}
