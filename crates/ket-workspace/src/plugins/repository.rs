//! A normal tracked Asset carries both halves of the reviewed contract.
use super::{err, register_packages, safe, write_atomic, Lock, Manager, Requirement, Result};
use ket_core::SemanticGraph;
use ket_lang::plugin::resource::LAYOUT;
use ket_lang::LanguageRegistry;
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const FILE: &str = "ket.plugins";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Edit,
    Project,
    Verify,
    View,
    Decode,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Declaration {
    pub publisher: String,
    pub source: String,
    pub version: Version,
    pub protocol: String,
    pub semantic_schema: u32,
    pub storage_version: u32,
    pub operations: BTreeMap<Operation, BTreeSet<String>>,
    pub dependencies: BTreeMap<Operation, BTreeSet<String>>,
    pub optional: BTreeSet<Operation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Contract {
    pub schema_version: u32,
    pub manifest: BTreeMap<String, Declaration>,
    pub opaque: BTreeSet<String>,
    pub lock: Lock,
}

impl Default for Contract {
    fn default() -> Self {
        Self {
            schema_version: 1,
            manifest: BTreeMap::new(),
            opaque: BTreeSet::new(),
            lock: Lock::default(),
        }
    }
}

impl Contract {
    pub fn add(&mut self, manager: &Manager, req: Requirement) -> Result<()> {
        manager.validate(&req)?;
        let p = &req.release.package;
        let mut operations = BTreeMap::new();
        for op in [Operation::Edit, Operation::Project, Operation::Verify] {
            let mut grants = BTreeSet::new();
            if p.capabilities.contains("language") {
                grants.insert("language".into());
            }
            if op != Operation::Project && p.capabilities.contains("resource") {
                grants.insert("resource".into());
                if p.capabilities.contains(LAYOUT) {
                    grants.insert(LAYOUT.into());
                }
            }
            if op == Operation::Verify
                && p.capabilities
                    .contains(ket_lang::test_runner::TEST_RUNNER_CAPABILITY)
            {
                grants.insert(ket_lang::test_runner::TEST_RUNNER_CAPABILITY.into());
            }
            if op == Operation::Edit && p.capabilities.contains("migrate") {
                grants.insert("migrate".into());
            }
            if op == Operation::Edit && p.capabilities.contains("codec") {
                grants.insert("codec".into());
                grants.extend(
                    p.capabilities
                        .iter()
                        .filter(|c| matches!(c.as_str(), "resource.diff" | "resource.inspect"))
                        .cloned(),
                );
            }
            if !grants.is_empty() {
                operations.insert(op, grants);
            }
        }
        let view: BTreeSet<_> = p
            .capabilities
            .iter()
            .filter(|c| c.starts_with("resource"))
            .cloned()
            .collect();
        if !view.is_empty() {
            operations.insert(Operation::View, view);
        }
        let mut entry = Declaration {
            publisher: manager.publisher(&req.source)?,
            source: req.source.clone(),
            version: p.version.clone(),
            protocol: p.protocol.clone(),
            semantic_schema: p.semantic_schema,
            storage_version: p.storage_version,
            operations,
            dependencies: BTreeMap::new(),
            optional: BTreeSet::new(),
        };
        if entry.operations.contains_key(&Operation::View) {
            entry.optional.insert(Operation::View);
        }
        if let Some(old) = self.manifest.get(&p.id) {
            entry.dependencies.clone_from(&old.dependencies);
            entry.optional.clone_from(&old.optional);
            entry.operations.clone_from(&old.operations);
        }
        self.manifest.insert(p.id.clone(), entry);
        self.lock.add(req);
        Ok(())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() >= ket_lang::BINARY_INLINE_THRESHOLD {
            return Err("ket.plugins must be an inline asset".into());
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|e| format!("{FILE}: {e}"))?;
        value.validate()?;
        Ok(value)
    }

    pub fn read(graph: &SemanticGraph) -> Result<Option<Self>> {
        let ids = graph.plugin_contract_node_ids();
        if ids.is_empty() {
            return Ok(None);
        }
        if ids.len() > 1 {
            return Err("Expected one inline ket.plugins asset".into());
        }
        let id = ids.into_iter().next().expect("single plugin contract id");
        let Some(node) = graph.get_node_arc(&id) else {
            return Ok(None);
        };
        if node.kind != ket_core::NodeKind::Asset || node.blob_ref.is_some() {
            return Err("Expected one inline ket.plugins asset".into());
        }
        Self::decode(&ket_lang::asset_bytes(&node)?).map(Some)
    }

    /// Compare the selected contract with the last value observed by an authorized client.
    pub fn changed(
        graph: &SemanticGraph,
        since: Option<&str>,
    ) -> Result<Option<serde_json::Value>> {
        let contract = Self::read(graph)?;
        let digest = ket_lang::sha512_hex(&serde_json::to_vec(&contract).map_err(err)?);
        Ok((since != Some(digest.as_str()))
            .then(|| serde_json::json!({"digest":digest,"contract":contract})))
    }

    pub fn propose(&self, root: &Path) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(err)?;
        Self::decode(&bytes)?;
        write_atomic(&root.join(FILE), &bytes)
    }

    fn validate(&self) -> Result<()> {
        if self.schema_version != 1 || self.manifest.keys().ne(self.lock.packages.keys()) {
            return Err("Invalid ket.plugins schema or package set".into());
        }
        for path in &self.opaque {
            ket_core::validate_relative_path(path).map_err(err)?;
        }
        for (id, d) in &self.manifest {
            let r = &self.lock.packages[id];
            let p = &r.release.package;
            if !safe(id)
                || !safe(&d.source)
                || d.publisher.len() != 128
                || hex::decode(&d.publisher).is_err()
                || p.extensions.iter().any(|e| e == ".plugins")
                || (p.capabilities.contains("language") && p.extensions.is_empty())
                || p.id != *id
                || (p.capabilities.contains(LAYOUT)
                    && (!p.valid_layout()
                        || [Operation::Edit, Operation::Verify].iter().any(|op| {
                            !d.operations.get(op).is_some_and(|caps| {
                                caps.contains(LAYOUT) && caps.contains("resource")
                            })
                        })
                        || d.operations.get(&Operation::View).is_some_and(|caps| {
                            !caps.contains(LAYOUT) || !caps.contains("resource")
                        })))
                || d.source != r.source
                || d.version != p.version
                || d.protocol != p.protocol
                || d.semantic_schema != p.semantic_schema
                || d.storage_version != p.storage_version
                || d.operations
                    .values()
                    .any(|caps| caps.is_empty() || !caps.is_subset(&p.capabilities))
                || d.optional.iter().any(|op| *op != Operation::View)
                || d.dependencies
                    .values()
                    .flatten()
                    .any(|dep| !self.manifest.contains_key(dep))
                || (p.capabilities.contains("language")
                    && [Operation::Edit, Operation::Project, Operation::Verify]
                        .iter()
                        .any(|op| !d.operations.get(op).is_some_and(|c| c.contains("language"))))
            {
                return Err(format!("Invalid manifest/lock binding for {id}"));
            }
        }
        Ok(())
    }

    /// Select by assigned node identity before considering format hints for new paths.
    pub fn plan(&self, graph: &SemanticGraph, op: Operation, paths: &[String]) -> Result<Lock> {
        self.validate()?;
        let builtin = ket_lang::create_default_language_registry();
        if matches!(op, Operation::Verify | Operation::Edit | Operation::Project) {
            for n in graph.nodes.values() {
                if let Some(owner) = n.language.strip_prefix(ket_lang::plugin::resource::PREFIX) {
                    if op != Operation::Project
                        && (paths.is_empty()
                            || paths.iter().any(|prefix| {
                                n.file_path
                                    .as_ref()
                                    .is_some_and(|path| Path::new(path).starts_with(prefix))
                            }))
                    {
                        let (id, schema) = owner.split_once('/').ok_or("Invalid resource owner")?;
                        if !self.manifest.get(id).is_some_and(|d| {
                            d.semantic_schema.to_string() == schema
                                && d.operations
                                    .get(&op)
                                    .is_some_and(|caps| caps.contains("resource"))
                        }) {
                            return Err(format!("{op:?} requires resource {owner}. Restore the pinned handler with ket plugin sync or migrate explicitly"));
                        }
                    }
                }
                if n.kind != ket_core::NodeKind::Asset
                    && !n.kind.is_resource_semantic()
                    && !n.kind.is_polyglot_resource()
                    && !n.kind.is_secret()
                    && !n.is_opaque_scope()
                    && !builtin.has_adapter(&n.language)
                    && (paths.is_empty()
                        || n.file_path.as_deref().is_none_or(|p| {
                            paths.iter().any(|prefix| Path::new(p).starts_with(prefix))
                        }))
                    && !self
                        .lock
                        .packages
                        .get(n.language.as_str())
                        .is_some_and(|r| r.release.package.capabilities.contains("language"))
                {
                    return Err(format!(
                        "{op:?} requires a pinned language handler for {}",
                        n.language
                    ));
                }
            }
        }
        let mut pending = Vec::new();
        for (id, req) in &self.lock.packages {
            let p = &req.release.package;
            if !self.manifest[id].operations.contains_key(&op) {
                continue;
            }
            let matches = graph.nodes.values().any(|n| {
                let path = n.file_path.as_deref().unwrap_or_default();
                (paths.is_empty()
                    || paths
                        .iter()
                        .any(|prefix| Path::new(path).starts_with(prefix)))
                    && (n.language == *id
                        || (p.capabilities.contains(LAYOUT)
                            && ket_lang::adapter_id_from_language(&n.language)
                                == Some(id.as_str()))
                        || n.language
                            == format!(
                                "{}{id}/{}",
                                ket_lang::plugin::resource::PREFIX,
                                p.semantic_schema
                            )
                        || (op == Operation::View
                            && !p.capabilities.contains("language")
                            && !self.opaque.contains(path)
                            && p.matches(path, n.body.as_bytes())))
            });
            let is_verify_test_runner = op == Operation::Verify
                && self.manifest[id]
                    .operations
                    .get(&Operation::Verify)
                    .is_some_and(|caps| {
                        caps.contains(ket_lang::test_runner::TEST_RUNNER_CAPABILITY)
                    });
            if is_verify_test_runner
                || matches
                || paths.iter().any(|path| {
                    !self.opaque.contains(path)
                        && !graph
                            .nodes
                            .values()
                            .any(|n| n.file_path.as_deref() == Some(path.as_str()))
                        && p.matches(path, &[])
                })
            {
                pending.push(id.clone());
            }
        }
        Ok(self.closure(op, pending))
    }

    fn closure(&self, op: Operation, mut pending: Vec<String>) -> Lock {
        let mut selected = Lock::default();
        while let Some(id) = pending.pop() {
            if selected.packages.contains_key(&id) {
                continue;
            }
            selected.add(self.lock.packages[&id].clone());
            if let Some(deps) = self.manifest[&id].dependencies.get(&op) {
                pending.extend(deps.iter().cloned());
            }
        }
        selected
    }

    pub fn resolve(
        &self,
        graph: &SemanticGraph,
        op: Operation,
        paths: &[String],
        offline: bool,
    ) -> Result<Lock> {
        self.acquire(self.plan(graph, op, paths)?, op, offline)
    }

    pub(super) fn acquire_id(&self, id: &str, op: Operation, offline: bool) -> Result<()> {
        self.acquire(self.closure(op, vec![id.into()]), op, offline)
            .map(|_| ())
    }

    fn acquire(&self, mut selected: Lock, op: Operation, offline: bool) -> Result<Lock> {
        if selected.packages.is_empty() {
            return Ok(selected);
        }
        let manager = Manager::open()?;
        for (id, req) in selected.packages.clone() {
            let mut one = Lock::default();
            one.add(req.clone());
            let d = &self.manifest[&id];
            let result = manager
                .check_publisher(&req.source, &d.publisher)
                .and_then(|()| manager.resolve(&one, offline || super::offline()));
            if let Err(e) = result {
                if d.optional.contains(&op) {
                    selected.packages.remove(&id);
                } else {
                    return Err(format!("{op:?} requires {id}@{}: {e}. Restore the trusted source and run ket plugin sync", d.version));
                }
            }
        }
        Ok(selected)
    }

    pub fn check(&self, lock: &Lock) -> Result<()> {
        let manager = Manager::open()?;
        for (id, req) in &lock.packages {
            if self.lock.packages.get(id) != Some(req) {
                return Err(format!("Unexpected requirement {id}"));
            }
            manager.check_publisher(
                &req.source,
                &self
                    .manifest
                    .get(id)
                    .ok_or("Missing declaration")?
                    .publisher,
            )?;
            manager.validate(req)?;
        }
        Ok(())
    }

    pub fn registry(&self, offline: bool) -> Result<LanguageRegistry> {
        self.registry_for_operation(Operation::Edit, offline)
    }

    fn registry_for_operation(&self, op: Operation, offline: bool) -> Result<LanguageRegistry> {
        self.validate()?;
        let mut registry = ket_lang::create_default_language_registry();
        registry.set_opaque_paths(&self.opaque);
        registry.extend_opaque_paths(&[FILE.to_owned()].into());
        register_packages(
            &mut registry,
            &self.lock,
            offline || super::offline(),
            Some(&(std::sync::Arc::new(self.clone()), op)),
        )?;
        Ok(registry)
    }
}

pub fn track_graph(ws: &crate::KetWorkspaceServer, name: &str) -> Result<SemanticGraph> {
    let ids = &ws
        .tracks
        .tracks
        .get(name)
        .ok_or_else(|| format!("Unknown Track {name}"))?
        .patch_ids;
    let registry = ket_lang::create_default_language_registry();
    let relink = |graph: &mut SemanticGraph, patch: &ket_core::CausalPatch| {
        let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
        registry.relink_incremental(graph, &touched).map(|_| ())
    };
    let graph = if ids
        .iter()
        .all(|id| ws.tracks.patch_catalog.contains_key(id))
    {
        ws.tracks.materialize_graph_with(ids, relink)?
    } else {
        let mut hydrated = ket_core::TrackManager::new(ws.genesis_graph.clone());
        hydrated.restore_persisted_state(ws.tracks.export_persisted_state());
        for entry in ws.log.entries.try_as_slice()? {
            hydrated
                .patch_catalog
                .entry(entry.patch.id.clone())
                .or_insert_with(|| entry.patch.clone());
        }
        hydrated.materialize_graph_with(ids, relink)?
    };
    Ok(graph
        .with_store_root(&ws.store_root)
        .with_project_root(&ws.source_dir))
}

/// Check changed declarations even before their first file is added.
pub fn verification_registry(
    base: &SemanticGraph,
    graph: &SemanticGraph,
) -> Result<Option<LanguageRegistry>> {
    let before = base.find_asset_by_path(FILE);
    let after = graph.find_asset_by_path(FILE);
    if before != after {
        if let Some(contract) = Contract::read(graph)? {
            let previous = Contract::read(base)?.unwrap_or_default();
            let mut changed = Lock::default();
            for (id, req) in &contract.lock.packages {
                if previous.lock.packages.get(id) != Some(req)
                    || previous
                        .manifest
                        .get(id)
                        .is_none_or(|old| old.publisher != contract.manifest[id].publisher)
                {
                    changed.add(req.clone());
                }
            }
            contract.check(&changed)?;
        } else if before.is_some() {
            Contract::default().plan(graph, Operation::Verify, &[])?;
            return Ok(Some(ket_lang::create_default_language_registry()));
        }
    }
    registry_for(graph, Operation::Verify, &[], false)
}

pub fn registry_for(
    graph: &SemanticGraph,
    op: Operation,
    paths: &[String],
    offline: bool,
) -> Result<Option<LanguageRegistry>> {
    Contract::read(graph)?
        .map(|contract| {
            contract.resolve(graph, op, paths, offline)?;
            contract.registry_for_operation(op, offline)
        })
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::{Contract, Lock, Manager, Operation, Requirement};
    use crate::plugins::{Artifact, Package, Release};
    use ket_crypto::ActorKeyPair;
    use ket_lang::sha512_hex;
    use std::fs;

    #[test]
    fn platform_selection_preserves_signed_semantics_and_dependency_closure() {
        let tmp = tempfile::tempdir().unwrap();
        let mut manager = Manager {
            home: tmp.path().join("cache"),
            sources: std::collections::BTreeMap::new(),
        };
        let key = ActorKeyPair::generate("publisher").unwrap();
        let mut package = Package {
            id: "toy".into(),
            version: "3.1.0".parse().unwrap(),
            protocol: "ket.plugin/v2".into(),
            semantic_schema: 1,
            storage_version: 1,
            capabilities: ["language".into()].into(),
            extensions: vec![".toy".into()],
            media_types: vec![],
            signatures: vec![],
            platforms: std::collections::BTreeMap::new(),
        };
        for platform in ["linux-x86_64", "macos-aarch64"] {
            fs::write(tmp.path().join(platform), platform).unwrap();
            package.platforms.insert(
                platform.into(),
                Artifact {
                    file: platform.into(),
                    sha512: sha512_hex(platform.as_bytes()),
                },
            );
        }
        let release = Release {
            signature: key.sign_bytes(&package.payload().unwrap()).unwrap(),
            package,
        };
        fs::write(
            tmp.path().join("index.json"),
            serde_json::to_vec(&[&release]).unwrap(),
        )
        .unwrap();
        manager
            .source(
                "team".into(),
                Some((tmp.path().display().to_string(), key.public_key_b64.clone())),
            )
            .unwrap();
        let mut lock = Lock::default();
        lock.add(Requirement {
            source: "team".into(),
            release,
        });
        let linux = manager.resolve_for(&lock, false, "linux-x86_64").unwrap();
        let mac = manager.resolve_for(&lock, false, "macos-aarch64").unwrap();
        assert_ne!(linux[0].expected_sha512, mac[0].expected_sha512);
        assert_eq!(linux[0].id, mac[0].id);
        assert!(manager
            .resolve_for(&lock, false, "windows-aarch64")
            .is_err());
        let mut forged = lock.clone();
        forged
            .packages
            .get_mut("toy")
            .unwrap()
            .release
            .package
            .semantic_schema = 2;
        assert!(manager
            .resolve_for(&forged, true, "linux-x86_64")
            .unwrap_err()
            .contains("signature"));
        let mut contract = Contract::default();
        let mut req = lock.packages["toy"].clone();
        req.release.package.platforms.insert(
            "any".into(),
            req.release.package.platforms["linux-x86_64"].clone(),
        );
        req.release.signature = key
            .sign_bytes(&req.release.package.payload().unwrap())
            .unwrap();
        contract.add(&manager, req.clone()).unwrap();
        req.release.package.id = "helper".into();
        req.release.package.extensions = vec![".helper".into()];
        req.release.signature = key
            .sign_bytes(&req.release.package.payload().unwrap())
            .unwrap();
        contract.add(&manager, req).unwrap();
        contract
            .manifest
            .get_mut("toy")
            .unwrap()
            .dependencies
            .insert(Operation::Verify, ["helper".into()].into());
        let graph = ket_core::SemanticGraph::default();
        let files = vec!["new.toy".into()];
        assert_eq!(
            contract
                .plan(&graph, Operation::Project, &files)
                .unwrap()
                .packages
                .len(),
            1
        );
        assert_eq!(
            contract
                .plan(&graph, Operation::Verify, &files)
                .unwrap()
                .packages
                .len(),
            2
        );
        contract.manifest.get_mut("toy").unwrap().storage_version = 9;
        assert!(contract.plan(&graph, Operation::Verify, &files).is_err());
    }
}
