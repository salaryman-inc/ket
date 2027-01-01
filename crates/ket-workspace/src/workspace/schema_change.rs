//! Plan against one immutable Frontier. Only the signed operation stream is authoritative.
use super::{KetWorkspaceServer, LensPatchOutcome};
use crate::plugins::{Contract, Manager, FILE};
use ket_core::{
    schema_change::{digest, Receipt},
    GraphOp, NodeKind, SemanticGraph, SemanticNode,
};
use ket_lang::{sha512_hex, ChunkStore, LanguageRegistry, StorageCodecRegistry};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

type Lineage = BTreeMap<String, BTreeSet<String>>;
type Files = BTreeMap<String, Vec<SemanticNode>>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
pub(crate) fn hash(v: &impl serde::Serialize) -> Result<String, String> {
    Ok(sha512_hex(&serde_json::to_vec(v).map_err(err)?))
}

pub(crate) fn files(graph: &SemanticGraph) -> Files {
    let mut out = Files::new();
    for n in graph.nodes.values() {
        if let Some(path) = &n.file_path {
            if !n.kind.is_polyglot_resource() {
                out.entry(path.to_string()).or_default().push(n.clone());
            }
        }
    }
    for nodes in out.values_mut() {
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
    }
    out
}

pub(crate) fn recover(
    reg: &LanguageRegistry,
    g: &SemanticGraph,
    path: &str,
    nodes: &[SemanticNode],
) -> Result<(Vec<u8>, &'static str), String> {
    let n = nodes.first().ok_or("No representation")?;
    let store = g.store_root().map(ChunkStore::open_readonly);
    let codecs = StorageCodecRegistry::default();
    if n.kind == NodeKind::Asset {
        if nodes.len() != 1 {
            return Err("Ambiguous asset root".into());
        }
        return Ok((
            ket_lang::asset_bytes_with_store(n, store.as_ref(), &codecs)?,
            "original",
        ));
    }
    if nodes.iter().any(|m| m.language != n.language) {
        return Err("Ambiguous ownership".into());
    }
    if n.kind.is_resource_semantic() {
        let file = reg
            .resources()
            .project_file(g, path, store.as_ref(), &codecs)?
            .ok_or("Resource unavailable")?;
        return Ok((
            file.bytes,
            if n.language.starts_with(ket_lang::plugin::resource::PREFIX) {
                "original"
            } else {
                "projection"
            },
        ));
    }
    let modules = nodes.iter().map(|n| n.module.to_string()).collect();
    let projected = reg.get_adapter(&n.language)?.project_modules(g, &modules)?;
    let [file] = projected.as_slice() else {
        return Err("Ambiguous projection".into());
    };
    if file.file_path.as_deref().unwrap_or(&file.file_name) != path {
        return Err("Projection changed path".into());
    }
    Ok((file.code.as_bytes().to_vec(), "projection"))
}

pub(crate) fn ingest(
    reg: &LanguageRegistry,
    store: &ChunkStore,
    path: &str,
    bytes: &[u8],
) -> Result<Vec<SemanticNode>, String> {
    let codecs = StorageCodecRegistry::default();
    let mut nodes = if let Some(id) = reg.language_for_content(path, bytes)? {
        let tmp = tempfile::tempdir().map_err(err)?;
        let file = tmp.path().join(path);
        fs::create_dir_all(file.parent().ok_or("Missing parent")?).map_err(err)?;
        fs::write(&file, bytes).map_err(err)?;
        let parsed = reg.get_adapter(id)?.ingest_files(tmp.path(), &[file])?;
        if parsed.graph.nodes.values().any(|n| {
            n.language != id
                || n.kind == NodeKind::Asset
                || n.kind.is_resource_semantic()
                || n.blob_ref.is_some()
        }) {
            return Err("Invalid language representation".into());
        }
        parsed.graph.nodes.values().cloned().collect()
    } else if reg.allows_resource(path) {
        reg.resources()
            .ingest_file(path, bytes, Some(store), &codecs)?
            .nodes
    } else {
        vec![ket_lang::try_asset_node_with_store(
            path, bytes, store, None, &codecs,
        )?]
    };
    nodes.sort_by(|a, b| a.id.cmp(&b.id));
    if nodes.is_empty()
        || nodes.iter().any(|n| {
            n.file_path.as_deref() != Some(path)
                || n.id.is_empty()
                || n.is_confidential()
                || n.kind.is_secret()
                || n.is_opaque_scope()
        })
        || nodes.windows(2).any(|p| p[0].id == p[1].id)
    {
        return Err("Missing, protected or ambiguous identities".into());
    }
    Ok(nodes)
}

pub(crate) fn owner(n: &SemanticNode) -> &str {
    if let Some(id @ ("markdown" | "structured")) = ket_lang::adapter_id_from_language(&n.language)
    {
        return id;
    }
    n.language
        .strip_prefix(ket_lang::plugin::resource::PREFIX)
        .and_then(|s| s.split_once('/'))
        .map_or(&n.language, |(id, _)| id)
}

fn mapping(
    old: &[SemanticNode],
    new: &[SemanticNode],
    explicit: &mut Lineage,
) -> Result<Lineage, String> {
    let mut result = Lineage::new();
    for n in old {
        let targets = if let Some(ids) = explicit.remove(&n.id) {
            ids
        } else if new.iter().any(|m| m.id == n.id) {
            [n.id.clone()].into()
        } else if n.kind == NodeKind::Asset || new.len() == 1 && new[0].kind == NodeKind::Asset {
            new.iter().map(|m| m.id.clone()).collect()
        } else {
            let matches: BTreeSet<_> = new
                .iter()
                .filter(|m| m.kind == n.kind && m.name == n.name)
                .map(|m| m.id.clone())
                .collect();
            if matches.len() != 1 {
                return Err(format!("Unresolved lineage for {}. Supply --lineage with target IDs {:?} or [] for retirement",n.id,new.iter().map(|m|&m.id).collect::<Vec<_>>()));
            }
            matches
        };
        result.insert(n.id.clone(), targets);
    }
    Ok(result)
}

struct Prepared {
    report: Value,
    ops: Vec<GraphOp>,
    receipt: Receipt,
    target: Contract,
}

impl KetWorkspaceServer {
    fn rollback_source(
        &self,
        id: &str,
        current: &Files,
        explicit: &mut Lineage,
    ) -> Result<(Contract, Files, Receipt), String> {
        let patch = self
            .log
            .entries_from(0)?
            .iter()
            .find(|e| e.patch.id == id)
            .ok_or("Unknown migration")?
            .patch
            .clone();
        let receipt = Receipt::read(&patch)?;
        let base = self
            .load_frontier_snapshot_readonly(&patch.base_frontier)?
            .ok_or("Migration base unavailable")?;
        let history = files(&base);
        let replay = ket_core::apply_patch_set(&base, std::slice::from_ref(&patch));
        if !replay.structural_conflicts.is_empty() || !replay.causal_conflicts.is_empty() {
            return Err("Cannot replay migration base".into());
        }
        let mut after = replay.graph;
        ket_lang::create_default_language_registry()
            .relink_incremental(&mut after, &ket_lang::collect_touched_node_ids(&[patch]))?;
        let mut expected = files(&after);
        for path in receipt.content.keys().map(String::as_str).chain([FILE]) {
            let live = current.get(path).cloned().unwrap_or_default();
            let after = expected.remove(path).unwrap_or_default();

            if live != after {
                return Err(format!("Unsafe rollback: subsequent edits to {path}"));
            }
        }
        for n in current
            .values()
            .flatten()
            .filter(|n| {
                receipt
                    .content
                    .contains_key(n.file_path.as_deref().unwrap())
            })
        {
            explicit.insert(
                n.id.clone(),
                receipt
                    .lineage
                    .iter()
                    .filter(|(_, v)| v.contains(&n.id))
                    .map(|(id, _)| id.clone())
                    .collect(),
            );
        }
        Ok((Contract::read(&base)?.unwrap_or_default(), history, receipt))
    }

    fn prepared_nodes(
        &self,
        cache_scope: &str,
        dest: &LanguageRegistry,
        store: &ChunkStore,
        path: &str,
        bytes: &[u8],
        refresh: bool,
    ) -> Result<Vec<SemanticNode>, String> {
        let key = hash(&(cache_scope, path, sha512_hex(bytes)))?;
        let cache = self.store_root.join(".ket/schema-prep").join(&key);
        let next: Vec<SemanticNode> = if !refresh && cache.is_file() {
            let (checksum, nodes): (String, Vec<SemanticNode>) =
                serde_json::from_slice(&fs::read(&cache).map_err(err)?).map_err(err)?;
            if hash(&(&key, &nodes))? != checksum {
                return Err(format!(
                    "Corrupt preparation for {path}. Retry with --refresh"
                ));
            }
            nodes
        } else {
            let nodes =
                ingest(dest, store, path, bytes).map_err(|e| format!("Parse {path}: {e}"))?;

            crate::write_atomic(
                &cache,
                &serde_json::to_vec(&(hash(&(&key, &nodes))?, &nodes)).map_err(err)?,
            )?;
            nodes
        };
        if next.is_empty() {
            return Err(format!("Empty preparation for {path}"));
        }
        Ok(next)
    }

    fn prepare_schema(
        &self,
        proposal: Option<Contract>,
        rollback: Option<&str>,
        mut explicit: Lineage,
        offline: bool,
        refresh: bool,
    ) -> Result<Prepared, String> {
        if !self.repo.pending_patches.is_empty() || !self.repo.active_superpositions.is_empty() {
            return Err("Resolve pending work before migration".into());
        }
        let g = &self.repo.graph;
        let old = Contract::read(g)?.unwrap_or_default();
        let current = files(g);
        let lens = self
            .source_dir
            .join(".ket-lens/manifest.json")
            .is_file()
            .then(|| super::LocalLensManifest::load(&self.source_dir))
            .transpose()?;
        let mut undo = None;
        let target = if let Some(id) = rollback {
            let (contract, history, receipt) = self.rollback_source(id, &current, &mut explicit)?;
            undo = Some((history, receipt));
            contract
        } else {
            proposal.ok_or("Missing proposed contract")?
        };
        let prep = self.store_root.join(".ket/schema-prep");
        if prep.is_symlink() || prep.join("projections").is_symlink() {
            return Err("Unsafe preparation directory".into());
        }
        let manager = Manager::open()?;
        let policy =
            manager.migration_policy(target.opaque.difference(&old.opaque).next().is_some())?;
        for c in [&old, &target] {
            c.check(&c.lock)?;
            manager.resolve(&c.lock, offline)?;
        }
        let source = old.registry(true)?;
        let dest = target.registry(true)?;
        let store = ChunkStore::open(&self.store_root)?;
        let mut ops = vec![];
        let mut receipt = Receipt {
            plan: String::new(),
            rollback_of: rollback.map(str::to_owned),
            before: BTreeMap::new(),
            lineage: Lineage::new(),
            content: BTreeMap::new(),
        };
        let mut report = vec![];
        let mut snapshots = BTreeMap::new();
        let revision = self.revision_id()?;
        let cache_scope = hash(&(&revision, &policy, &target))?;
        let mut packages = BTreeMap::new();
        for id in old.manifest.keys().chain(target.manifest.keys()) {
            if old.lock.packages.get(id) != target.lock.packages.get(id) {
                packages.insert(id,json!({
                    "from":old.manifest.get(id), "to":target.manifest.get(id),
                    "beforeArtifacts":old.lock.packages.get(id).map(|r|&r.release.package.platforms),
                    "afterArtifacts":target.lock.packages.get(id).map(|r|&r.release.package.platforms)
                }));
            }
        }
        for (path, prior) in &current {
            if path == FILE {
                continue;
            }
            let first = &prior[0];
            let owned = old.manifest.contains_key(owner(first));
            if let Some((_, r)) = &undo {
                if !r.content.contains_key(path) {
                    continue;
                }
            } else if !owned
                && !target.lock.packages.values().any(|r| {
                    let p = &r.release.package;
                    (p.capabilities.contains("language") || p.capabilities.contains("resource"))
                        && (p.matches(path, first.body.as_bytes())
                            || !p.signatures.is_empty()
                            || !p.media_types.is_empty())
                })
                && old.opaque.contains(path) == target.opaque.contains(path)
            {
                continue;
            }
            ket_core::validate_relative_path(path)?;
            if prior
                .iter()
                .any(|n| n.is_confidential() || n.kind.is_secret() || n.is_opaque_scope())
                || self.superposition_policy.opaque_paths.contains(path)
            {
                return Err(format!("Protected migration path {path}"));
            }
            let leaf = path
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            if leaf == ".env"
                || leaf.starts_with(".env.")
                || leaf
                    .rsplit_once('.')
                    .is_some_and(|(_, ext)| matches!(ext, "key" | "pem"))
            {
                return Err(format!("Protected migration path {path}"));
            }
            let (bytes, origin) =
                recover(&source, g, path, prior).map_err(|e| format!("Recover {path}: {e}"))?;
            let content = sha512_hex(&bytes);
            if undo.is_none()
                && !owned
                && !target
                    .lock
                    .packages
                    .values()
                    .any(|r| r.release.package.matches(path, &bytes))
                && old.opaque.contains(path) == target.opaque.contains(path)
            {
                continue;
            }
            if origin == "projection" {
                if recover(&source, g, path, prior)?.0 != bytes {
                    return Err(format!("Unstable source projection for {path}"));
                }
                let snapshot = self
                    .store_root
                    .join(".ket/schema-prep/projections")
                    .join(&content);
                if snapshot.is_file() && !refresh {
                    if fs::read(&snapshot).map_err(err)? != bytes {
                        return Err(format!("Corrupt projection snapshot for {path}"));
                    }
                } else {
                    crate::write_atomic(&snapshot, &bytes)?;
                }
            }
            let mut next = if let Some((history, r)) = &undo {
                if r.content[path] != content {
                    return Err(format!("Unsafe rollback: bytes changed for {path}"));
                }
                history
                    .get(path)
                    .ok_or("Missing historical representation")?
                    .clone()
            } else {
                let mut next =
                    self.prepared_nodes(&cache_scope, &dest, &store, path, &bytes, refresh)?;
                if let Some(root) = prior.iter().find(|n| {
                    n.kind == NodeKind::Asset
                        || n.kind == NodeKind::ResourceDocument && n.id.starts_with("asset_")
                }) {
                    for n in &mut next {
                        if n.kind == NodeKind::Asset || n.kind == NodeKind::ResourceDocument {
                            n.id.clone_from(&root.id);
                            if n.kind == NodeKind::Asset && root.kind == NodeKind::Asset {
                                *n = root.clone();
                            }
                        }
                    }
                }
                next
            };
            next.sort_by(|a, b| a.id.cmp(&b.id));
            let schema_changed = old
                .manifest
                .get(owner(first))
                .map(|d| (&d.protocol, d.semantic_schema, &d.publisher))
                != target
                    .manifest
                    .get(owner(&next[0]))
                    .map(|d| (&d.protocol, d.semantic_schema, &d.publisher));
            let changed = prior != &next || schema_changed || undo.is_some();
            report.push(json!({
                "path":path, "recovery":origin, "bytes":bytes.len(), "sha512":content,
                "byteDifferences":0, "from":first.language, "to":next[0].language, "changed":changed,
                "before":prior.iter().map(|n|&n.id).collect::<Vec<_>>(),
                "after":next.iter().map(|n|&n.id).collect::<Vec<_>>()
            }));
            snapshots.insert(path.clone(), content.clone());
            if !changed {
                continue;
            }
            if let Some(manifest) = &lens {
                let disk = super::lens::file_sha512_streaming(&self.source_dir, path)?;
                if manifest.has_preserved_for(path)
                    || disk.is_some() && disk.as_ref() != Some(&content)
                    || disk.is_none() && !manifest.lazy_assets.contains_key(path)
                {
                    return Err(format!("Migration conflict on local {path}. Reconcile outstanding edits against {}",manifest.base_frontier));
                }
            }
            if undo.is_none() {
                if let Some(req) = target.lock.packages.get(owner(&next[0])) {
                    if req.release.package.capabilities.contains("migrate") {
                        if !target.manifest[owner(&next[0])]
                            .operations
                            .get(&crate::plugins::Operation::Edit)
                            .is_some_and(|grants| grants.contains("migrate"))
                        {
                            return Err("Repository has not granted migration hook access".into());
                        }
                        let worker = manager.migration_worker(req)?;
                        let proposed = worker.migration_lineage(
                            &json!({"path":path,"sha512":content,"before":prior,"after":next}),
                        )?;
                        for (id, ids) in proposed {
                            if !prior.iter().any(|n| n.id == id)
                                || explicit.insert(id, ids).is_some()
                            {
                                return Err("Ambiguous migration hook lineage".into());
                            }
                        }
                    }
                }
            }
            receipt
                .lineage
                .extend(mapping(prior, &next, &mut explicit)?);
            receipt.content.insert(path.clone(), content);
            for n in prior {
                receipt.before.insert(n.id.clone(), digest(n));
                ops.push(GraphOp::RemoveNode {
                    node_id: n.id.clone(),
                });
            }
            ops.extend(next.into_iter().map(|node| GraphOp::AddNode { node }));
        }
        if !explicit.is_empty() {
            return Err("Unused lineage mapping".into());
        }
        let existing = g.find_asset_by_path(FILE);
        let mut lock_node =
            ket_lang::try_asset_node(FILE, &serde_json::to_vec_pretty(&target).map_err(err)?)?;
        if let Some(n) = existing {
            lock_node.id.clone_from(&n.id);
            receipt.before.insert(n.id.clone(), digest(n));
            ops.push(GraphOp::RemoveNode {
                node_id: n.id.clone(),
            });
            receipt.lineage.insert(n.id.clone(), [n.id.clone()].into());
        }
        if let Some((history, _)) = &undo {
            if let Some(nodes) = history.get(FILE) {
                lock_node = nodes[0].clone();
            } else if let Some(n) = existing {
                receipt.lineage.insert(n.id.clone(), BTreeSet::new());
            }
        }
        if undo.as_ref().is_none_or(|(h, _)| h.contains_key(FILE)) {
            ops.push(GraphOp::AddNode { node: lock_node });
        }
        if receipt.content.is_empty() && hash(&old)? == hash(&target)? && undo.is_none() {
            return Err("No schema or pin changes".into());
        }
        let signer = self.local_signer()?;
        let frontier = self.repo.frontier_id();
        receipt.plan = hash(&(
            &revision,
            &frontier,
            &policy,
            &signer.actor_id,
            &ops,
            &receipt,
            &snapshots,
        ))?;
        let patch = self.lens_patch(
            &signer.actor_id,
            &receipt.encode()?,
            ket_core::PatchCorrelation::default(),
            frontier.clone(),
            vec![],
            ops.clone(),
            vec![],
        )?;
        let (_, authority) = self
            .resolve_actor_authority(&signer.actor_id, &Value::Null)
            .map_err(|(reason, _)| reason)?;
        if !authority.policy.can_land_lens
            || authority.authorize(self, &patch, &self.default_landing_track())
                != ket_crypto::AuthDecision::Allowed
        {
            return Err("Policy denies schema migration".into());
        }
        self.validate_patch_info_flow_against(g, &patch)?;
        let trial = ket_core::apply_patch_set(g, std::slice::from_ref(&patch));
        if !trial.structural_conflicts.is_empty() || !trial.causal_conflicts.is_empty() {
            return Err(format!(
                "Migration conflict: {:?} {:?}",
                trial.structural_conflicts, trial.causal_conflicts
            ));
        }
        let mut candidate = trial.graph;
        dest.relink_incremental(
            &mut candidate,
            &ket_lang::collect_touched_node_ids(&[patch]),
        )?;
        let projected = files(&candidate);
        for (path, expected) in snapshots {
            let nodes = projected.get(&path).ok_or("Lost file during migration")?;
            let (bytes, _) = recover(&dest, &candidate, &path, nodes)?;
            if sha512_hex(&bytes) != expected {
                return Err(format!(
                    "Byte differences for {path}. Refusing implicit source edits"
                ));
            }
        }
        if !candidate.collect_stale_assumption_conflicts(&[]).is_empty() {
            return Err("Stale dependent contracts".into());
        }
        let verification = self.verify_with_options(
            &candidate,
            &self.repo.registered_witnesses.to_vec(),
            true,
            None,
        );
        if !verification.ok {
            return Err(format!(
                "Migration verification failed: {:?} {:?}",
                verification.type_errors, verification.witness_results
            ));
        }
        receipt.plan = hash(&(
            &receipt.plan,
            candidate.merkle_root_hex(),
            &verification.witness_results,
        ))?;
        let report = json!({
            "plan":receipt.plan, "frontier":frontier, "baseRoot":g.merkle_root_hex(),
            "targetRoot":candidate.merkle_root_hex(), "rollbackOf":rollback,
            "packages":packages, "pinOnly":receipt.content.is_empty(), "files":report,
            "lineage":receipt.lineage, "operations":ops.len(),
            "witnesses":verification.witness_results, "excluded":target.opaque
        });
        Ok(Prepared {
            report,
            ops,
            receipt,
            target,
        })
    }

    /// Regenerate reviewed operations under the publication lock. Never execute a saved plan.
    pub fn migrate_plugins(
        &mut self,
        proposal: Option<Contract>,
        rollback: Option<&str>,
        explicit: Lineage,
        offline: bool,
        refresh: bool,
        apply: Option<&str>,
    ) -> Result<Value, String> {
        let _guard = self.lock_current()?;
        let draft = super::lens::file_sha512_streaming(&self.source_dir, FILE)?;
        let Prepared {
            mut report,
            ops,
            receipt,
            target,
        } = self.prepare_schema(
            proposal,
            rollback,
            explicit,
            offline || apply.is_some(),
            refresh || apply.is_some(),
        )?;
        let Some(plan) = apply else { return Ok(report) };
        if plan != receipt.plan {
            return Err("Stale migration plan. Preview again".into());
        }
        let signer = self.local_signer()?;
        let previous = self.repo.frontier_id();
        if draft != super::lens::file_sha512_streaming(&self.source_dir, FILE)? {
            return Err("Stale plugin proposal".into());
        }
        if rollback.is_some()
            && draft
                != self
                    .repo
                    .graph
                    .find_asset_by_path(FILE)
                    .map(|n| sha512_hex(n.body.as_bytes()))
        {
            return Err("Local ket.plugins proposal differs from the active contract. Preserve it before rollback".into());
        }
        let lock = target.lock.encode()?;
        self.clear_staged_webhooks();
        self.disk_revision.set(None);
        let mut registry = target.registry(true)?;
        registry.extend_opaque_paths(&self.superposition_policy.opaque_paths);
        registry.formatters.clone_from(&self.registry.formatters);
        let original = std::mem::replace(&mut self.registry, std::sync::Arc::new(registry));
        self.invalidate_discovered_witnesses_cache();
        let outcome = self.land_ops_locked(
            &signer.actor_id,
            &receipt.encode()?,
            self.repo.frontier_id(),
            vec![],
            ops,
            Some(&signer),
        );
        if !matches!(outcome, Ok(LensPatchOutcome::Landed { .. })) {
            self.registry = original;
            self.invalidate_discovered_witnesses_cache();
        }
        let outcome = outcome?;
        let LensPatchOutcome::Landed { patch_id, .. } = outcome else {
            return Err(format!("Migration did not land: {outcome:?}"));
        };
        if report["targetRoot"] != self.repo.graph.merkle_root_hex() {
            return Err("Migration produced an unreviewed graph".into());
        }
        self.enforce_metrics_bounds();
        self.persist_metadata_with_lock(Some(lock))?;
        report["patch"] = json!(patch_id);
        if let Err(reason) =
            super::lens::advance_schema(self, &previous, draft.as_deref(), &receipt)
        {
            report["lensWarning"] = json!(reason);
        }
        Ok(report)
    }
}

/// A plain pin edit must prove identical interpretation on every assigned file.
pub(super) fn check_pin_edit(
    base: &SemanticGraph,
    candidate: &SemanticGraph,
    patches: &[ket_core::CausalPatch],
) -> Result<(), String> {
    if patches.is_empty() || base.find_asset_by_path(FILE) == candidate.find_asset_by_path(FILE) {
        return Ok(());
    }
    let old = Contract::read(base)?.unwrap_or_default();
    let new = Contract::read(candidate)?.unwrap_or_default();
    Manager::open()?.migration_policy(new.opaque.difference(&old.opaque).next().is_some())?;
    if patches.iter().any(|p| {
        p.intent.starts_with(ket_core::schema_change::PREFIX)
            && p.mutates.iter().any(|op| match op {
                GraphOp::AddNode { node } => Some(node) == candidate.find_asset_by_path(FILE),
                GraphOp::RemoveNode { node_id } => {
                    candidate.find_asset_by_path(FILE).is_none()
                        && base
                            .find_asset_by_path(FILE)
                            .is_some_and(|n| &n.id == node_id)
                }
                _ => false,
            })
    }) {
        return Ok(());
    }
    let old_registry = old.registry(true)?;
    let new_registry = new.registry(crate::plugins::offline())?;
    let scratch = tempfile::tempdir().map_err(err)?;
    let store = ChunkStore::open(scratch.path())?;
    for (path, nodes) in files(base) {
        let id = owner(&nodes[0]);
        let Some(before) = old.manifest.get(id) else {
            continue;
        };
        if old.lock.packages.get(id) == new.lock.packages.get(id)
            && old.opaque.contains(&path) == new.opaque.contains(&path)
        {
            continue;
        }
        let fail =
            || format!("Explicit migration required for {path}. Preview with ket plugin migrate");
        let after = new.manifest.get(id).ok_or_else(fail)?;
        if before.publisher != after.publisher
            || before.protocol != after.protocol
            || before.semantic_schema != after.semantic_schema
            || before.storage_version != after.storage_version
            || new.opaque.contains(&path)
        {
            return Err(fail());
        }
        let (bytes, _) = recover(&old_registry, base, &path, &nodes)?;
        if ingest(&old_registry, &store, &path, &bytes)?
            != ingest(&new_registry, &store, &path, &bytes)?
            || recover(&new_registry, base, &path, &nodes)?.0 != bytes
        {
            return Err(fail());
        }
    }
    Ok(())
}
