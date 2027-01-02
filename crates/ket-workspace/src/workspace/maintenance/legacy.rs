//! Read-only diagnostic and non-destructive recovery for pre-#66 legacy request-signed history.
use super::{exists, read, PersistedKetConfig, Result, WorkspaceState};
use crate::{open_human_lens, write_atomic, ContentObjectStore, KetWorkspaceServer, McpProfile};
use ket_core::{apply_patch_set, Assumption, CausalPatch, GraphOp, NodeKind, SemanticGraph};
use ket_crypto::{
    schema, verify_patch_signature, ActorKeyPair, KeyRegistry, LogEntry, PatchLogStore,
};
use ket_lang::create_default_language_registry;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyEntryStatus {
    Verified,
    VerifiedAfterUnverified,
    LegacyRequestSigned,
    InvalidSignature,
    MissingSignature,
    UnregisteredActor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyEntryReport {
    pub index: usize,
    pub patch_id: String,
    pub author: String,
    pub intent: String,
    pub base_frontier: String,
    pub parents: Vec<String>,
    pub status: LegacyEntryStatus,
    pub depends_on_unverified: bool,
    pub modules: Vec<String>,
    pub target_nodes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LegacyInspectionReport {
    pub total_entries: usize,
    pub last_verified_prefix: usize,
    pub legacy_request_signed_count: usize,
    pub other_unverified_count: usize,
    pub dependent_entries_count: usize,
    pub entries: Vec<LegacyEntryReport>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryCandidate {
    pub index: usize,
    pub patch_id: String,
    pub author: String,
    pub intent: String,
    pub status: LegacyEntryStatus,
    pub depends_on_unverified: bool,
    pub parents: Vec<String>,
    pub assumes: Vec<Assumption>,
    pub mutates: Vec<GraphOp>,
    pub diff: String,
    pub re_signed_as: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryBundle {
    pub source_root: String,
    pub backup_dir: String,
    pub last_verified_prefix: usize,
    pub verified_frontier: String,
    pub candidates: Vec<RecoveryCandidate>,
}

fn read_log_entries(log_path: &Path) -> Result<(Vec<LogEntry>, Vec<String>)> {
    let ket_dir = log_path.parent().unwrap_or_else(|| Path::new("."));
    let sealed = crate::log_pack::open_optional_log_pack(ket_dir)?;
    let mut tail_entries = Vec::new();
    let mut tail_lines = Vec::new();
    if exists(log_path)? {
        let raw = String::from_utf8(read(log_path)?).map_err(|e| e.to_string())?;
        for (idx, line) in raw.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: LogEntry = schema::decode(line.as_bytes())
                .map_err(|e| format!("{} line {}: {e}", log_path.display(), idx + 1))?;
            tail_entries.push(entry);
            tail_lines.push(line.to_string());
        }
    }
    if let Some(pack) = sealed {
        let reconciled = crate::log_pack::reconcile_tail_entries_with_sealed(&pack, tail_entries)?;
        let mut entries = pack.read_all_entries()?;
        let mut lines = Vec::with_capacity(entries.len() + reconciled.len());
        for entry in &entries {
            lines.push(schema::encode(entry)?);
        }
        for entry in &reconciled {
            lines.push(schema::encode(entry)?);
        }
        entries.extend(reconciled);
        return Ok((entries, lines));
    }
    Ok((tail_entries, tail_lines))
}

fn project_graph_files(graph: &SemanticGraph) -> BTreeMap<String, String> {
    let registry = create_default_language_registry();
    let mut langs = BTreeSet::new();
    for node in graph.nodes.values() {
        if !matches!(node.kind, NodeKind::Asset | NodeKind::TauriCommand) {
            langs.insert(node.language.clone());
        }
    }
    let mut files = BTreeMap::new();
    for lang in langs {
        if let Ok(adapter) = registry.get_adapter(&lang) {
            if let Ok(projected) = adapter.project(graph) {
                for module in projected {
                    files.insert(module.file_path.unwrap_or(module.file_name), module.code);
                }
            }
        }
    }
    files
}

#[allow(deprecated)]
fn matches_legacy_request_signature(
    patch: &CausalPatch,
    kp: &ActorKeyPair,
    after_graph: &SemanticGraph,
) -> bool {
    let Some(sig) = patch.signature.as_deref() else {
        return false;
    };
    let mut modules = BTreeSet::new();
    let mut candidates: Vec<(String, String)> = Vec::new();
    for op in &patch.mutates {
        if let Some(node) = after_graph.get_node(op.target_node_id()) {
            modules.insert(node.module.clone());
            let rendered = ket_core::render_node_body(node, after_graph).unwrap_or_else(|_| {
                let mut r = node.body.replace("@{self}", &node.name);
                for edge in &node.edges {
                    if let Some(target) = after_graph.get_node(&edge.to) {
                        r = r.replace(&format!("@{{{}}}", edge.to), &target.name);
                    }
                }
                r
            });
            candidates.push((node.module.to_string(), rendered.clone()));
            candidates.push((node.module.to_string(), rendered.trim_end().to_string()));
            candidates.push((
                node.module.to_string(),
                format!("{}\n", rendered.trim_end()),
            ));
            candidates.push((node.module.to_string(), node.body.clone()));
        }
    }
    let files = project_graph_files(after_graph);
    for module in &modules {
        let matching_paths: Vec<String> = after_graph
            .get_nodes_by_module(module)
            .into_iter()
            .filter_map(|n| n.file_path.as_deref().map(str::to_owned))
            .collect();
        for path in matching_paths {
            if let Some(content) = files.get(&path) {
                candidates.push((module.to_string(), content.clone()));
                candidates.push((module.to_string(), content.trim_end().to_string()));
            }
        }
    }
    let actor = patch
        .principal
        .as_ref()
        .map_or(patch.author.as_str(), |p| p.actor_id.as_str());
    candidates.into_iter().any(|(module, code)| {
        let payload = crate::canonical_client_edit_payload(actor, &module, &code);
        kp.verify_bytes(&payload, sig)
    })
}

fn patch_modules_and_targets(
    patch: &CausalPatch,
    before: &SemanticGraph,
    after: &SemanticGraph,
) -> (Vec<String>, Vec<String>) {
    let mut modules = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for op in &patch.mutates {
        let id = op.target_node_id().to_string();
        if let Some(node) = after.get_node(&id).or_else(|| before.get_node(&id)) {
            modules.insert(node.module.to_string());
        }
        targets.insert(id);
    }
    (modules.into_iter().collect(), targets.into_iter().collect())
}

fn render_diff(before: &SemanticGraph, after: &SemanticGraph) -> String {
    let before_files = project_graph_files(before);
    let after_files = project_graph_files(after);
    let mut paths: BTreeSet<String> = before_files.keys().cloned().collect();
    paths.extend(after_files.keys().cloned());
    let mut out = String::new();
    for path in paths {
        let old = before_files.get(&path).map_or("", String::as_str);
        let new = after_files.get(&path).map_or("", String::as_str);
        if old == new {
            continue;
        }
        let _ = writeln!(out, "--- a/{path}\n+++ b/{path}");
        for line in old.lines() {
            let _ = writeln!(out, "-{line}");
        }
        for line in new.lines() {
            let _ = writeln!(out, "+{line}");
        }
    }
    out
}

struct LoadedHistory {
    config: PersistedKetConfig,
    keys: KeyRegistry,
    genesis: SemanticGraph,
    entries: Vec<LogEntry>,
    raw_lines: Vec<String>,
    state: Option<WorkspaceState>,
}

fn load_readonly(root: &Path) -> Result<LoadedHistory> {
    let dir = root.join(".ket");
    if !exists(&dir)? || !dir.is_dir() {
        return Err("Missing .ket store. Run ket init or specify the workspace root.".into());
    }
    if exists(&dir.join("transaction.json"))? {
        return Err("Pending transaction. Back up the store and recover before inspecting legacy history.".into());
    }
    let config: PersistedKetConfig = schema::decode(&read(&dir.join("config.json"))?)?;
    config.validate_version()?;
    let mut keys = KeyRegistry::default();
    for (actor, pk) in &config.public_keys {
        keys.register_public_key(actor, pk);
    }
    let log_path = dir.join("log.jsonl");
    let (entries, raw_lines) = read_log_entries(&log_path)?;
    let log = PatchLogStore::from_entries(log_path, entries.clone());
    let hash_check = log.verify_integrity(None);
    if !hash_check.ok {
        return Err(format!(
            "Audit log hash chain is damaged: {}",
            hash_check.errors.join(", ")
        ));
    }
    let object_store = ContentObjectStore::open(root)?;
    let genesis_cp = object_store
        .load_named_checkpoint("genesis")?
        .ok_or_else(|| "Missing genesis checkpoint in .ket/checkpoints/genesis.json".to_string())?;
    let genesis = object_store.hydrate_graph(&genesis_cp)?;
    let state_path = dir.join("state.json");
    let state = if exists(&state_path)? {
        Some(schema::decode(&read(&state_path)?)?)
    } else {
        None
    };
    Ok(LoadedHistory {
        config,
        keys,
        genesis,
        entries,
        raw_lines,
        state,
    })
}

fn analyze(loaded: &LoadedHistory) -> (LegacyInspectionReport, Vec<RecoveryCandidate>) {
    let mut graph = loaded.genesis.clone();
    let mut last_verified_prefix = 0usize;
    let mut prefix_open = true;
    let mut unverified_ids = BTreeSet::new();
    let mut unverified_nodes = BTreeSet::new();
    let mut legacy_count = 0usize;
    let mut other_unverified_count = 0usize;
    let mut dependent_count = 0usize;
    let mut reports = Vec::with_capacity(loaded.entries.len());
    let mut candidates = Vec::new();

    for entry in &loaded.entries {
        let patch = &entry.patch;
        let before = graph.clone();
        let applied = apply_patch_set(&graph, std::slice::from_ref(patch));
        let after = applied.graph;
        let actor = patch
            .principal
            .as_ref()
            .map_or(patch.author.as_str(), |p| p.actor_id.as_str());

        let (mut status, sig_ok) = if patch.signature.is_none() {
            (LegacyEntryStatus::MissingSignature, false)
        } else if let Some(kp) = loaded.keys.get(actor) {
            if verify_patch_signature(patch, kp) {
                (LegacyEntryStatus::Verified, true)
            } else if matches_legacy_request_signature(patch, kp, &after) {
                (LegacyEntryStatus::LegacyRequestSigned, false)
            } else {
                (LegacyEntryStatus::InvalidSignature, false)
            }
        } else {
            (LegacyEntryStatus::UnregisteredActor, false)
        };

        let (modules, target_nodes) = patch_modules_and_targets(patch, &before, &after);
        let touches_unverified_parent = patch
            .parents
            .iter()
            .any(|p| unverified_ids.contains(p))
            || patch.mutates.iter().any(|op| match op {
                GraphOp::ResolveSuperposition { supersedes, .. } => {
                    supersedes.iter().any(|s| unverified_ids.contains(s))
                }
                _ => false,
            });
        let touches_unverified_node = target_nodes.iter().any(|n| unverified_nodes.contains(n))
            || patch.read_deps.iter().any(|n| unverified_nodes.contains(n));
        let depends_on_unverified =
            !prefix_open && (touches_unverified_parent || touches_unverified_node);

        if prefix_open && sig_ok {
            last_verified_prefix += 1;
        } else {
            prefix_open = false;
            if sig_ok {
                status = LegacyEntryStatus::VerifiedAfterUnverified;
            }
            match status {
                LegacyEntryStatus::LegacyRequestSigned => legacy_count += 1,
                LegacyEntryStatus::InvalidSignature
                | LegacyEntryStatus::MissingSignature
                | LegacyEntryStatus::UnregisteredActor => other_unverified_count += 1,
                LegacyEntryStatus::Verified | LegacyEntryStatus::VerifiedAfterUnverified => {}
            }
            if !sig_ok || depends_on_unverified {
                unverified_ids.insert(patch.id.clone());
                unverified_nodes.extend(target_nodes.iter().cloned());
            }
            if sig_ok && depends_on_unverified {
                dependent_count += 1;
            }
            candidates.push(RecoveryCandidate {
                index: entry.index,
                patch_id: patch.id.clone(),
                author: patch.author.clone(),
                intent: patch.intent.clone(),
                status,
                depends_on_unverified,
                parents: patch.parents.clone(),
                assumes: patch.assumes.clone(),
                mutates: patch.mutates.clone(),
                diff: render_diff(&before, &after),
                re_signed_as: None,
            });
        }

        reports.push(LegacyEntryReport {
            index: entry.index,
            patch_id: patch.id.clone(),
            author: patch.author.clone(),
            intent: patch.intent.clone(),
            base_frontier: patch.base_frontier.clone(),
            parents: patch.parents.clone(),
            status,
            depends_on_unverified,
            modules,
            target_nodes,
        });
        graph = after;
    }

    (
        LegacyInspectionReport {
            total_entries: loaded.entries.len(),
            last_verified_prefix,
            legacy_request_signed_count: legacy_count,
            other_unverified_count,
            dependent_entries_count: dependent_count,
            entries: reports,
        },
        candidates,
    )
}

/// Inspect `.ket/log.jsonl` strictly read-only to identify legacy request-signed or unverified entries.
pub fn inspect_legacy_history(root: &Path) -> Result<LegacyInspectionReport> {
    let loaded = load_readonly(root)?;
    Ok(analyze(&loaded).0)
}

fn copy_dir_excluding_secrets(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("{}: {e}", src.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        let lossy = name.to_string_lossy();
        if matches!(
            lossy.as_ref(),
            "signer-key.json"
                | "human-key.json"
                | "lms-release-key.json"
                | "trust-anchor.key"
                | "agent.key"
                | "agent.cert"
                | "daemon.json"
                | "daemon.lock"
                | "daemon.start.lock"
                | "daemon.land.lock"
                | "daemon.log"
                | "lock"
                | "probes.lock"
                | "lenses.json"
                | "lenses.lock"
                | "webhook_outbox.lock"
                | "advisory.json"
                | "preview-nonces.json"
                | "cache"
                | "graph"
                | "search"
                | "deps"
                | "deps-runtime"
                | "deps-state.json"
                | "witness-index.bin"
        ) || super::portability::is_temp_artifact_name(&lossy)
        {
            continue;
        }
        let from = entry.path();
        let meta = fs::symlink_metadata(&from).map_err(|e| e.to_string())?;
        if meta.is_symlink() {
            return Err(format!("Refusing symlink {}", from.display()));
        }
        let to = dst.join(&name);
        if meta.is_dir() {
            copy_dir_excluding_secrets(&from, &to)?;
        } else {
            fs::copy(&from, &to).map_err(|e| format!("{}: {e}", to.display()))?;
        }
    }
    Ok(())
}

fn ensure_fresh_target(root: &Path, target: &Path, label: &str) -> Result<PathBuf> {
    let canon_root = root.canonicalize().map_err(|e| e.to_string())?;
    if target.try_exists().map_err(|e| e.to_string())? {
        if !target.is_dir() {
            return Err(format!("{label} {} is not a directory", target.display()));
        }
        if fs::read_dir(target)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
        {
            return Err(format!(
                "{label} {} already exists and is not empty",
                target.display()
            ));
        }
    } else {
        fs::create_dir_all(target).map_err(|e| format!("{}: {e}", target.display()))?;
    }
    let canon_target = target.canonicalize().map_err(|e| e.to_string())?;
    if canon_target == canon_root || canon_target.starts_with(&canon_root) {
        return Err(format!(
            "{label} must be outside the original workspace so the original audit log remains immutable"
        ));
    }
    Ok(canon_target)
}

/// Preserve an immutable audit backup and build a clean verified workspace at the last verified prefix.
pub fn prepare_legacy_recovery(
    root: &Path,
    out_dir: &Path,
    backup_dir: &Path,
    key_home: Option<&Path>,
) -> Result<RecoveryBundle> {
    let loaded = load_readonly(root)?;
    let (report, candidates) = analyze(&loaded);
    if report.last_verified_prefix == report.total_entries {
        return Err(
            "All log entries already pass full-patch signature verification; no recovery needed."
                .into(),
        );
    }
    let out_canon = ensure_fresh_target(root, out_dir, "Recovery directory")?;
    let backup_canon = ensure_fresh_target(root, backup_dir, "Audit backup directory")?;
    if out_canon == backup_canon
        || out_canon.starts_with(&backup_canon)
        || backup_canon.starts_with(&out_canon)
    {
        return Err("Recovery directory and audit backup directory must be separate paths".into());
    }

    copy_dir_excluding_secrets(&root.join(".ket"), &backup_canon.join(".ket"))?;

    let new_ket = out_canon.join(".ket");
    fs::create_dir_all(new_ket.join("checkpoints")).map_err(|e| e.to_string())?;
    write_atomic(&new_ket.join("config.json"), schema::encode(&loaded.config)?.as_bytes())?;
    if root.join(".ket/objects").is_dir() {
        copy_dir_excluding_secrets(&root.join(".ket/objects"), &new_ket.join("objects"))?;
    }
    for name in ["genesis.json", "genesis.pack"] {
        let src = root.join(".ket/checkpoints").join(name);
        if src.is_file() {
            fs::copy(&src, new_ket.join("checkpoints").join(name)).map_err(|e| e.to_string())?;
        }
    }

    let mut prefix_log = String::new();
    for line in loaded.raw_lines.iter().take(report.last_verified_prefix) {
        prefix_log.push_str(line);
        prefix_log.push('\n');
    }
    write_atomic(&new_ket.join("log.jsonl"), prefix_log.as_bytes())?;

    let prefix_ids: BTreeSet<String> = loaded
        .entries
        .iter()
        .take(report.last_verified_prefix)
        .map(|e| e.patch.id.clone())
        .collect();
    let excised: BTreeSet<String> = loaded.state.as_ref().map_or_default(|s| {
        s.track
            .excised_patch_ids
            .iter()
            .filter(|id| prefix_ids.contains(*id))
            .cloned()
            .collect()
    });

    let mut ws = KetWorkspaceServer::new(&out_canon, None, McpProfile::Full)?;
    if let Some(home) = key_home {
        ws.set_key_home(Some(home.to_path_buf()));
    }
    ws.excised_patch_ids.clone_from(&excised);
    let default_landing = ws.default_landing_track();
    for entry in loaded.entries.iter().take(report.last_verified_prefix) {
        ws.tracks.record_patch(entry.patch.clone());
        if excised.contains(&entry.patch.id) {
            ws.finality
                .excise(&entry.patch.id, "Preserved excised prefix entry");
        } else {
            let target_track = entry
                .patch
                .authorization
                .as_ref()
                .map(|a| a.target_track.as_str())
                .filter(|name| ws.tracks.tracks.contains_key(*name))
                .unwrap_or(default_landing.as_str())
                .to_string();
            let relink_registry = &ws.registry;
            ws.tracks.land_in_track_with(
                &target_track,
                entry.patch.clone(),
                |graph, patch| {
                    let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
                    relink_registry
                        .relink_incremental(graph, &touched)
                        .map(|_| ())
                },
            )?;
            ws.finality
                .settle_with_reason(&entry.patch.id, "Verified prefix entry");
        }
    }
    ws.persist_all()?;
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        &out_canon,
        &ws.repo.frontier_id(),
    )?;
    let verified_frontier = ws.repo.frontier_id();
    drop(ws);
    super::fsck(&out_canon, false, None)?;
    let bundle = RecoveryBundle {
        source_root: root
            .canonicalize()
            .map_err(|e| e.to_string())?
            .display()
            .to_string(),
        backup_dir: backup_canon.display().to_string(),
        last_verified_prefix: report.last_verified_prefix,
        verified_frontier,
        candidates,
    };
    write_atomic(
        &out_canon.join(".ket-recovery/review.json"),
        &serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?,
    )?;
    Ok(bundle)
}

/// Re-sign one explicitly reviewed recovery candidate onto the recovered workspace as a new patch.
pub fn apply_legacy_recovery_entry(
    recovery_dir: &Path,
    patch_id: &str,
    key_file: Option<&Path>,
    key_home: Option<&Path>,
) -> Result<(String, String)> {
    let review_path = recovery_dir.join(".ket-recovery/review.json");
    let raw = read(&review_path)?;
    let mut bundle: RecoveryBundle =
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid review bundle: {e}"))?;
    let position = bundle
        .candidates
        .iter()
        .position(|c| c.patch_id == patch_id)
        .ok_or_else(|| format!("Unknown recovery entry {patch_id}"))?;
    if let Some(existing) = &bundle.candidates[position].re_signed_as {
        return Err(format!(
            "Recovery entry {patch_id} was already re-signed as {existing}"
        ));
    }
    let candidate = bundle.candidates[position].clone();

    let mut ws = KetWorkspaceServer::new(recovery_dir, None, McpProfile::Full)?;
    if let Some(home) = key_home {
        ws.set_key_home(Some(home.to_path_buf()));
    }
    let signer = match key_file {
        Some(path) => ws.signer_at(path)?,
        None => ws.local_signer()?,
    };
    let intent = format!("Re-signed recovery of {}: {}", candidate.patch_id, candidate.intent);
    let landed = ws.land_ops_patch_with_signer(
        &signer.actor_id,
        &intent,
        ws.repo.frontier_id(),
        candidate.assumes,
        candidate.mutates,
        Some(&signer),
    )?;
    let new_patch_id = landed.ok_or_else(|| {
        format!(
            "Recovery entry {patch_id} could not collapse cleanly onto {}",
            ws.repo.frontier_id()
        )
    })?;
    let frontier = ws.repo.frontier_id();
    open_human_lens(&ws.registry, &ws.repo.graph, recovery_dir, &frontier)?;
    bundle.candidates[position].re_signed_as = Some(new_patch_id.clone());
    write_atomic(
        &review_path,
        &serde_json::to_vec_pretty(&bundle).map_err(|e| e.to_string())?,
    )?;
    Ok((new_patch_id, frontier))
}
