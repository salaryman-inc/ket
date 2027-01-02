//! Dependency inventory v1. Re-authorize and replay on every read. Tokens never carry graph data.
pub mod scan;
use super::{Endpoint, History, KetWorkspaceServer, Releases, SemanticGraph, SemanticNode};
use crate::{
    plugins::{Contract, FILE},
    workspace::schema_change::owner,
};
use hmac::{Hmac, Mac};
use ket_core::{
    diff::public_node, info_flow::is_restricted_export_path, redaction::redact_secret_patterns,
    GraphOp,
};
use ket_crypto::CapabilityPolicy;
use ket_lang::sha512_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;

mod evidence;
mod interfaces;
mod packages;

pub const UNAVAILABLE: &str =
    "Inventory unavailable or stale. Discard the index and take a fresh snapshot.";
const VERSION: u8 = 1;

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Query {
    pub at: String,
    pub from: Option<String>,
    pub base_pin: Option<String>,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Page {
    pub schema_version: u8,
    pub pin: String,
    pub base_pin: Option<String>,
    pub gaps: BTreeSet<&'static str>,
    pub changes: Vec<Value>,
    pub next_cursor: Option<String>,
}

/// The key stays with the serving instance. Only keyed commitments leave this boundary.
pub struct Access<'a> {
    pub key: &'a [u8],
    pub namespace: &'a str,
    pub actor: &'a str,
    pub policy: &'a CapabilityPolicy,
    pub current: &'a SemanticGraph,
    pub opaque: &'a dyn Fn(&str) -> bool,
}

impl std::fmt::Debug for Access<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Access").finish_non_exhaustive()
    }
}

fn tag(key: &[u8], data: &impl Serialize) -> String {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).expect("HMAC accepts any key");
    mac.update(b"ket/dependency-inventory/v1\0");
    mac.update(&serde_json::to_vec(data).expect("inventory values are JSON"));
    hex::encode(mac.finalize().into_bytes())
}

#[derive(Default)]
struct Index {
    rows: BTreeMap<String, Value>,
    gaps: BTreeSet<&'static str>,
}

fn safe(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-$".contains(&b))
        && redact_secret_patterns(s) == s
}

fn field(s: &str) -> Option<&str> {
    safe(s).then_some(s)
}

fn protected(path: &str) -> bool {
    let leaf = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    is_restricted_export_path(path)
        || leaf == ".env"
        || leaf.starts_with(".env.")
        || leaf
            .rsplit_once('.')
            .is_some_and(|(_, ext)| matches!(ext, "key" | "pem"))
}

#[derive(Default)]
struct Filter {
    ids: BTreeSet<String>,
    paths: BTreeSet<String>,
}

impl Filter {
    fn inspect(&mut self, n: &SemanticNode, access: &Access<'_>) {
        if n.file_path.as_deref() == Some(FILE) {
            if let Ok(contract) = Contract::decode(n.body.as_bytes()) {
                self.paths.extend(contract.opaque);
            }
        }
        if !public_node(n)
            || !access.policy.allows_read_module(&n.module)
            || n.file_path
                .as_deref()
                .is_some_and(|p| protected(p) || (access.opaque)(p))
        {
            self.ids.insert(n.id.clone());
            self.paths.extend(n.file_path.as_deref().map(str::to_owned));
        }
    }

    fn contract(&mut self, graph: &SemanticGraph) -> Result<Option<Contract>, String> {
        let contract = Contract::read(graph)?;
        if let Some(c) = &contract {
            self.paths.extend(c.opaque.iter().cloned());
        }
        Ok(contract)
    }

    const fn restricted(&self) -> bool {
        !self.ids.is_empty() || !self.paths.is_empty()
    }

    fn visible(&self, n: &SemanticNode) -> bool {
        if self.restricted() && n.kind.is_polyglot_resource() {
            return false;
        }
        !self.ids.contains(&n.id)
            && !n
                .file_path
                .as_deref()
                .is_some_and(|p| self.paths.contains(p))
    }
}

fn entity_id(id: &str) -> String {
    format!("n-{}", sha512_hex(id.as_bytes()))
}

fn external_id(id: &str, specifier: &str, type_only: bool) -> String {
    let key = sha512_hex(&serde_json::to_vec(&(id, specifier, type_only)).expect("import key"));
    format!("x-{key}")
}

impl Index {
    fn build(
        graph: &SemanticGraph,
        recorded: &BTreeMap<&str, &[ket_core::Edge]>,
        filter: &Filter,
        contract: Option<&Contract>,
        registry: &ket_lang::LanguageRegistry,
    ) -> Self {
        let mut out = Self::default();
        let restricted = filter.restricted();
        if restricted {
            out.gaps.insert("restricted");
        }
        let contract_visible = graph
            .nodes
            .values()
            .any(|n| n.file_path.as_deref() == Some(FILE) && filter.visible(n));
        for n in graph.nodes.values().filter(|n| filter.visible(n)) {
            let id = entity_id(&n.id);
            let handler = owner(n);
            let declaration = contract
                .filter(|_| contract_visible)
                .and_then(|c| c.manifest.get(handler));
            let evidence = if !safe(handler) {
                out.gaps.insert("unknown_handler");
                Value::Null
            } else if let Some(d) = declaration.filter(|d| safe(&d.version.to_string())) {
                out.gaps.insert("handler_not_run");
                json!({"origin":"recorded","version":d.version.to_string(),"schema":d.semantic_schema})
            } else if (registry.has_adapter(handler) && contract.is_none())
                || (handler == "asset"
                    && n.file_path
                        .as_deref()
                        .is_some_and(|p| evidence::handler(p, &n.body).is_some()))
            {
                json!({"origin":"derived","version":env!("CARGO_PKG_VERSION")})
            } else {
                out.gaps.insert("unknown_handler");
                Value::Null
            };

            let file = n.file_path.as_deref().and_then(field);
            let name = field(&n.name);
            if file.is_none() || name.is_none() || !safe(handler) {
                out.gaps.insert("metadata_unavailable");
            }
            let origin = if recorded.contains_key(n.id.as_str()) {
                "recorded"
            } else {
                "derived"
            };
            out.rows.insert(
                id.clone(),
                json!({
                    "type": "entity", "kind": n.kind, "name": name, "file": file,
                    "handler": field(handler), "handlerEvidence": evidence, "origin": origin,
                }),
            );
            for edge in &n.edges {
                let Some(target) = graph.get_node(&edge.to).filter(|t| filter.visible(t)) else {
                    out.gaps.insert("incomplete_links");
                    continue;
                };
                let to = entity_id(&target.id);
                let key =
                    sha512_hex(&serde_json::to_vec(&(&id, &edge.kind, &to)).expect("edge key"));
                let origin = if recorded
                    .get(n.id.as_str())
                    .is_some_and(|edges| edges.contains(edge))
                {
                    "recorded"
                } else {
                    "derived"
                };
                if restricted && origin == "derived" {
                    continue;
                }
                out.rows.insert(
                    format!("r-{key}"),
                    json!({
                        "type": "relationship", "source": id, "target": to,
                        "kind": edge.kind, "origin": origin,
                    }),
                );
            }
            for import in &n.external_imports {
                let s = &import.specifier;
                let bare = s.strip_prefix('@').unwrap_or(s);
                if !safe(bare) || bare.starts_with(['.', '/']) || bare.contains("..") || restricted
                {
                    out.gaps.insert("incomplete_links");
                    continue;
                }
                out.rows.insert(
                    external_id(&id, s, import.is_type_only),
                    json!({
                        "type": "external", "source": id, "specifier": s,
                        "typeOnly": import.is_type_only, "origin": "recorded",
                    }),
                );
            }
        }
        if restricted {
            out.gaps.remove("incomplete_links");
        } else {
            packages::extend(graph, &mut out);
            evidence::extend(graph, &mut out);
            interfaces::extend(graph, &mut out);
        }
        out
    }
}

impl History<'_> {
    fn inventory_state(
        &self,
        name: &str,
        expected: Option<&str>,
        records: &Releases,
        access: &Access<'_>,
        key: &[u8],
    ) -> Result<(String, Index), String> {
        let mut filter = Filter::default();
        filter.contract(access.current)?;
        filter.contract(self.genesis)?;
        let mut inspect = |n: &SemanticNode| filter.inspect(n, access);
        for n in self
            .genesis
            .nodes
            .values()
            .chain(access.current.nodes.values())
        {
            inspect(n);
        }
        let mut prefix = tag(key, &("ref", name));
        let endpoint = if let Some(track) = name.strip_prefix("track:") {
            let track = self.tracks.tracks.get(track).ok_or(UNAVAILABLE)?;
            let mut endpoint = Endpoint {
                batches: vec![],
                label: String::new(),
                graph: self.genesis.clone(),
                patches: BTreeMap::new(),
            };
            for id in &track.patch_ids {
                if expected.is_some_and(|p| p.starts_with(&prefix)) {
                    break;
                }
                let patch = self
                    .tracks
                    .patch_catalog
                    .get(id)
                    .filter(|p| p.id == *id && !self.excised.contains(id))
                    .ok_or(UNAVAILABLE)?;
                prefix = tag(key, &("append", &prefix, patch));
                self.advance(&mut endpoint, vec![patch], &mut inspect)?;
            }
            endpoint
        } else if let Some(label) = name.strip_prefix("release:") {
            if !ket_crypto::allows_pattern(&access.policy.allowed_read_modules, "*")
                || !ket_crypto::allows_pattern(&access.policy.allowed_secret_scopes, "*")
            {
                return Err(UNAVAILABLE.into());
            }
            self.recover(records.get(label).ok_or(UNAVAILABLE)?, &mut inspect)?
        } else if name
            .strip_prefix('F')
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        {
            self.resolve(name, &|_| None, &mut inspect)?
        } else {
            return Err(UNAVAILABLE.into());
        };
        for n in endpoint.graph.nodes.values() {
            inspect(n);
        }
        let contract = filter.contract(&endpoint.graph)?;
        let mut recorded: BTreeMap<_, _> = self
            .genesis
            .nodes
            .values()
            .map(|n| (n.id.as_str(), n.edges.as_slice()))
            .collect();
        for id in endpoint.batches.iter().flatten() {
            for op in &endpoint.patches[id.as_str()].mutates {
                match op {
                    GraphOp::RemoveNode { node_id } => {
                        recorded.remove(node_id.as_str());
                    }
                    GraphOp::AddNode { node } => {
                        recorded.insert(&node.id, &node.edges);
                    }
                    GraphOp::ChangeContract {
                        node_id, new_edges, ..
                    }
                    | GraphOp::MutateBody {
                        node_id, new_edges, ..
                    }
                    | GraphOp::ResolveSuperposition {
                        node_id,
                        unified_edges: new_edges,
                        ..
                    } => {
                        recorded.insert(node_id, new_edges);
                    }
                    _ => {}
                }
            }
        }
        let index = Index::build(
            &endpoint.graph,
            &recorded,
            &filter,
            contract.as_ref(),
            self.registry,
        );
        let digest = tag(
            key,
            &(
                "state",
                &prefix,
                &endpoint.batches,
                Self::history_digest(&endpoint.patches)?,
                &index.rows,
                &index.gaps,
            ),
        );
        let pin = format!("{prefix}{digest}");
        if expected.is_some_and(|p| !bool::from(p.as_bytes().ct_eq(pin.as_bytes()))) {
            return Err(UNAVAILABLE.into());
        }
        Ok((pin, index))
    }

    pub fn inventory(
        &self,
        q: &Query,
        records: &Releases,
        access: &Access<'_>,
    ) -> Result<Page, String> {
        self.inventory_page(q, records, access)
            .map_err(|_| UNAVAILABLE.into())
    }

    fn inventory_page(
        &self,
        q: &Query,
        records: &Releases,
        access: &Access<'_>,
    ) -> Result<Page, String> {
        let limit = q.limit.unwrap_or(100);
        if !(1..=500).contains(&limit)
            || q.from.is_some() != q.base_pin.is_some()
            || q.base_pin.as_ref().is_some_and(|p| p.len() != 128)
        {
            return Err(UNAVAILABLE.into());
        }
        let key = tag(
            access.key,
            &(
                "scope",
                VERSION,
                env!("CARGO_PKG_VERSION"),
                access.namespace,
                access.actor,
                access.policy,
                self.genesis.merkle_root_hex(),
            ),
        );
        let key = key.as_bytes();
        let cursor = |pin: &str, offset: usize| {
            let signature = tag(
                key,
                &("cursor", &q.at, &q.from, &q.base_pin, pin, offset, limit),
            );
            format!("{pin}.{offset}.{signature}")
        };
        let (expected, start) = if let Some(c) = &q.cursor {
            let mut parts = c.split('.');
            let pin = parts.next().ok_or(UNAVAILABLE)?;
            let offset = parts
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or(UNAVAILABLE)?;
            if pin.len() != 128 || !bool::from(c.as_bytes().ct_eq(cursor(pin, offset).as_bytes())) {
                return Err(UNAVAILABLE.into());
            }
            (Some(pin), offset)
        } else {
            (None, 0)
        };
        let old = if let Some(name) = &q.from {
            self.inventory_state(name, q.base_pin.as_deref(), records, access, key)?
                .1
        } else {
            Index::default()
        };
        let (pin, new) = self.inventory_state(&q.at, expected, records, access, key)?;
        let mut rows = old
            .rows
            .keys()
            .filter(|id| !new.rows.contains_key(*id))
            .map(|id| json!({"id":id,"op":"remove"}))
            .chain(
                new.rows
                    .iter()
                    .filter(|(id, v)| old.rows.get(*id) != Some(*v))
                    .map(|(id, v)| json!({"id":id,"op":"put","value":v})),
            )
            .skip(start);
        let changes = rows.by_ref().take(limit).collect();
        let next_cursor = rows.next().map(|_| cursor(&pin, start + limit));
        Ok(Page {
            schema_version: VERSION,
            pin,
            base_pin: q.base_pin.clone(),
            gaps: new.gaps,
            changes,
            next_cursor,
        })
    }
}

impl KetWorkspaceServer {
    pub fn dependency_inventory(&self, q: &Query) -> Result<Page, String> {
        let signer = self.local_signer()?;
        let policy = self
            .effective_actor_policy(&signer.actor_id)
            .ok_or(UNAVAILABLE)?;
        self.dependency_inventory_for_actor(q, &signer.actor_id, &policy)
    }

    /// Export one page of dependency inventory scoped to an authenticated caller and policy.
    pub fn dependency_inventory_for_actor(
        &self,
        q: &Query,
        actor_id: &str,
        policy: &ket_crypto::CapabilityPolicy,
    ) -> Result<Page, String> {
        let key = self.inventory_key()?;
        let registry = ket_lang::create_default_language_registry();
        let mut history = self.history()?;
        history.registry = &registry;
        history.inventory(
            q,
            &self.releases,
            &Access {
                key: &key,
                namespace: "local",
                actor: actor_id,
                policy,
                current: &self.repo.graph,
                opaque: &|path| self.superposition_policy.opaque_paths.contains(path),
            },
        )
    }
}
