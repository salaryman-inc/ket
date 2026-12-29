//! Workspace state model, symbol-to-file mapping, and source range discovery for `ket-lsp`.

use crate::uri::{normalize_path_key, path_to_uri, uri_to_path};
use ket_core::{node_confidentiality_level, RedactionRegistry};
use ket_crypto::{
    verify_landing_approval, verify_patch_signature, KeyRegistry, LogEntry, PatchLogStore,
    SignedCrl,
};
use ket_daemon::{PersistedKetConfig, ReadOnlyWorkspaceSnapshot, WorkspaceDirFingerprint};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_SIG_CACHE_ENTRIES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SigCacheKey {
    patch_id: String,
    entry_hash: String,
    signature: String,
    author_pubkey: String,
    cosigner_id: Option<String>,
    cosignature: Option<String>,
    cosigner_pubkey: Option<String>,
}

/// Content-addressed cache of cryptographic ML-DSA-87 patch signature verifications.
#[derive(Debug, Default, Clone)]
pub(crate) struct SignatureVerificationCache {
    entries: BTreeMap<SigCacheKey, bool>,
}

/// Cached read-only local `.ket/` workspace loader keyed by stat-only file metadata.
#[derive(Debug, Default)]
pub(crate) struct LocalWorkspaceCache {
    last_root: Option<PathBuf>,
    last_fingerprint: Option<WorkspaceDirFingerprint>,
    sig_cache: SignatureVerificationCache,
}

impl LocalWorkspaceCache {
    /// Load the local workspace strictly read-only and update the cached fingerprint.
    pub(crate) fn load(&mut self, root: &Path) -> Result<LspWorkspaceState, String> {
        let snapshot = ReadOnlyWorkspaceSnapshot::load(root)?;
        let fingerprint = snapshot.fingerprint.clone();
        let state = LspWorkspaceState::from_readonly_snapshot(snapshot, &mut self.sig_cache);
        self.last_root = Some(root.to_path_buf());
        self.last_fingerprint = Some(fingerprint);
        Ok(state)
    }

    /// Return `Ok(None)` when `.ket/` file metadata is unchanged since the last load.
    pub(crate) fn poll_if_changed(
        &mut self,
        root: &Path,
    ) -> Result<Option<LspWorkspaceState>, String> {
        let current = WorkspaceDirFingerprint::capture(root);
        if self.last_root.as_deref() == Some(root)
            && self.last_fingerprint.as_ref() == Some(&current)
        {
            return Ok(None);
        }
        self.load(root).map(Some)
    }

    /// Clear the cached directory fingerprint while retaining content-addressed signature verdicts.
    pub(crate) fn invalidate(&mut self) {
        self.last_root = None;
        self.last_fingerprint = None;
    }

    #[cfg(test)]
    #[allow(clippy::missing_const_for_fn)]
    pub(crate) fn cached_signature_count(&self) -> usize {
        self.sig_cache.entries.len()
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn is_actor_revoked(cfg: &PersistedKetConfig, actor: &str, now: u64) -> bool {
    cfg.access.revoked_actors.contains_key(actor)
        || is_actor_revoked_by_crl(&cfg.signed_crls, actor, now)
}

fn is_actor_revoked_by_crl(signed_crls: &[SignedCrl], actor: &str, now: u64) -> bool {
    signed_crls.iter().any(|crl| {
        crl.entries
            .iter()
            .any(|entry| entry.actor_id.as_deref() == Some(actor) && now >= entry.revoked_at)
    })
}

fn verify_entry_signature(
    entry: &LogEntry,
    chain_intact: bool,
    trust_anchors_valid: bool,
    config: Option<&PersistedKetConfig>,
    keys: &KeyRegistry,
    now: u64,
    sig_cache: &mut SignatureVerificationCache,
) -> bool {
    if !chain_intact || !trust_anchors_valid {
        return false;
    }
    let Some(cfg) = config else {
        return false;
    };
    let patch = &entry.patch;
    let Some(sig) = patch.signature.as_deref() else {
        return false;
    };
    if is_actor_revoked(cfg, &patch.author, now) {
        return false;
    }
    let Some(author_kp) = keys.get(&patch.author) else {
        return false;
    };

    let cosign_needed = patch.co_signed
        || patch
            .authorization
            .as_ref()
            .is_some_and(|a| a.cosigner_id.is_some() || a.cosignature.is_some());

    let cosigner_info = if cosign_needed {
        let Some(auth) = patch.authorization.as_ref() else {
            return false;
        };
        let Some(cosigner_id) = auth
            .cosigner_id
            .as_deref()
            .filter(|id| !id.trim().is_empty() && *id != patch.author.as_str())
        else {
            return false;
        };
        let Some(cosig) = auth.cosignature.as_deref().filter(|s| !s.trim().is_empty()) else {
            return false;
        };
        if is_actor_revoked(cfg, cosigner_id, now) {
            return false;
        }
        let Some(cosigner_kp) = keys.get(cosigner_id) else {
            return false;
        };
        Some((cosigner_id.to_string(), cosig.to_string(), cosigner_kp))
    } else {
        None
    };

    let cache_key = SigCacheKey {
        patch_id: patch.id.clone(),
        entry_hash: entry.entry_hash.clone(),
        signature: sig.to_string(),
        author_pubkey: author_kp.public_key_b64.clone(),
        cosigner_id: cosigner_info.as_ref().map(|(id, _, _)| id.clone()),
        cosignature: cosigner_info.as_ref().map(|(_, s, _)| s.clone()),
        cosigner_pubkey: cosigner_info
            .as_ref()
            .map(|(_, _, kp)| kp.public_key_b64.clone()),
    };
    if let Some(&cached) = sig_cache.entries.get(&cache_key) {
        return cached;
    }

    let author_ok = verify_patch_signature(patch, author_kp);
    let cosign_ok = match (&cosigner_info, patch.authorization.as_ref()) {
        (None, _) => true,
        (Some((_, _, cosigner_kp)), Some(auth)) => verify_landing_approval(auth, cosigner_kp),
        (Some(_), None) => false,
    };
    let verified = author_ok && cosign_ok;

    if sig_cache.entries.len() >= MAX_SIG_CACHE_ENTRIES {
        sig_cache.entries.clear();
    }
    sig_cache.entries.insert(cache_key, verified);
    verified
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LspRange {
    pub(crate) start_line: u32,
    pub(crate) start_char: u32,
    pub(crate) end_line: u32,
    pub(crate) end_char: u32,
}

impl LspRange {
    pub(crate) fn to_json(self) -> Value {
        json!({
            "start": { "line": self.start_line, "character": self.start_char },
            "end": { "line": self.end_line, "character": self.end_char },
        })
    }

    pub(crate) const fn overlaps(self, other: Self) -> bool {
        let ends_before = self.end_line < other.start_line
            || (self.end_line == other.start_line && self.end_char < other.start_char);
        let starts_after = self.start_line > other.end_line
            || (self.start_line == other.end_line && self.start_char > other.end_char);
        !(ends_before || starts_after)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ProvenanceRecord {
    pub(crate) patch_id: String,
    pub(crate) author: String,
    pub(crate) intent: String,
    pub(crate) base_frontier: String,
    pub(crate) signature_verified: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct NodeRecord {
    pub(crate) id: String,
    pub(crate) symbol: String,
    pub(crate) module: String,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) language: String,
    pub(crate) file_path: Option<String>,
    pub(crate) signature: String,
    pub(crate) behavior_tags: Vec<String>,
    pub(crate) recent_provenance: Option<ProvenanceRecord>,
}

#[derive(Debug, Clone)]
pub(crate) struct VariantSummary {
    pub(crate) patch_id: String,
    pub(crate) author: String,
    pub(crate) intent: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SuperpositionRecord {
    pub(crate) resolution: Option<ket_core::ResolutionOwnership>,
    pub(crate) node_id: String,
    pub(crate) symbol: String,
    pub(crate) module: String,
    pub(crate) name: String,
    pub(crate) language: String,
    pub(crate) file_path: Option<String>,
    pub(crate) variants: Vec<VariantSummary>,
}

#[derive(Debug, Clone)]
pub(crate) struct CausalConflictRecord {
    pub(crate) patch_id: String,
    pub(crate) target_node_id: Option<String>,
    pub(crate) reason: String,
    pub(crate) caused_by: Vec<String>,
    pub(crate) old_reality: String,
    pub(crate) new_reality: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct LspWorkspaceState {
    pub(crate) frontier: String,
    pub(crate) merkle_root: String,
    pub(crate) source_dir: Option<PathBuf>,
    pub(crate) daemon_url: Option<String>,
    pub(crate) sync_state: String,
    pub(crate) pending_patch_count: usize,
    pub(crate) nodes: Vec<NodeRecord>,
    pub(crate) superpositions: Vec<SuperpositionRecord>,
    pub(crate) causal_conflicts: Vec<CausalConflictRecord>,
}

fn extension_for_language(language: &str) -> &str {
    match language {
        "rs" | "rust" => "rs",
        "py" | "python" => "py",
        "svelte" => "svelte",
        "tsx" => "tsx",
        _ => "ts",
    }
}

fn parse_provenance(v: &Value, redaction: &RedactionRegistry) -> Option<ProvenanceRecord> {
    if v.is_null() {
        return None;
    }
    Some(ProvenanceRecord {
        patch_id: v["patchId"].as_str()?.to_string(),
        author: v["author"].as_str().unwrap_or("unknown").to_string(),
        intent: redaction.redact_text(v["intent"].as_str().unwrap_or_default()),
        base_frontier: v["baseFrontier"].as_str().unwrap_or_default().to_string(),
        signature_verified: v["signatureVerified"].as_bool().unwrap_or(false),
    })
}

fn parse_conflict(v: &Value, redaction: &RedactionRegistry) -> CausalConflictRecord {
    let target = v["assumption"]["nodeId"]
        .as_str()
        .or_else(|| v["assumption"]["target"].as_str())
        .map(String::from);
    let caused_by = v["causedByPatchIds"].as_array().map_or_default(|arr| {
        arr.iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    });
    CausalConflictRecord {
        patch_id: v["patchId"].as_str().unwrap_or("unknown").to_string(),
        target_node_id: target,
        reason: redaction.redact_text(v["reason"].as_str().unwrap_or("Causal conflict")),
        caused_by,
        old_reality: redaction.redact_text(v["oldReality"].as_str().unwrap_or_default()),
        new_reality: redaction.redact_text(v["newReality"].as_str().unwrap_or_default()),
    }
}

impl LspWorkspaceState {
    pub(crate) fn from_ui_state(ui: &Value, daemon_url: Option<String>, sync_state: &str) -> Self {
        let redaction = RedactionRegistry::new();
        let frontier = ui["frontier"].as_str().unwrap_or("F0").to_string();
        let merkle_root = ui["merkleRoot"].as_str().unwrap_or_default().to_string();
        let source_dir = ui["sourceDir"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let pending_patch_count = ui["pendingPatches"].as_array().map_or(0, Vec::len);

        let nodes = ui["nodes"].as_array().map_or_default(|arr| {
            arr.iter()
                .filter_map(|n| {
                    let module = n["module"].as_str().unwrap_or_default();
                    let language = n["language"].as_str().unwrap_or("ts");
                    if module == ket_core::OPAQUE_SCOPE_MODULE
                        || module.starts_with(ket_core::PRIVATE_LENS_MODULE_PREFIX)
                        || language == ket_core::OPAQUE_SCOPE_LANGUAGE
                        || language == ket_core::PRIVATE_LENS_LANGUAGE
                    {
                        return None;
                    }
                    Some(NodeRecord {
                        id: n["id"].as_str()?.to_string(),
                        symbol: redaction.redact_text(n["symbol"].as_str().unwrap_or_default()),
                        module: module.to_string(),
                        name: redaction.redact_text(n["name"].as_str().unwrap_or_default()),
                        kind: n["kind"].as_str().unwrap_or("function").to_string(),
                        language: language.to_string(),
                        file_path: n["filePath"].as_str().map(String::from),
                        signature: redaction
                            .redact_text(n["signature"].as_str().unwrap_or_default()),
                        behavior_tags: n["behaviorTags"].as_array().map_or_default(|tags| {
                            tags.iter()
                                .filter_map(|t| t.as_str().map(|s| redaction.redact_text(s)))
                                .collect()
                        }),
                        recent_provenance: parse_provenance(&n["recentProvenance"], &redaction),
                    })
                })
                .collect()
        });

        let superpositions = ui["superpositions"].as_array().map_or_default(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let module = s["module"].as_str().unwrap_or_default();
                    let language = s["language"].as_str().unwrap_or("ts");
                    if module == ket_core::OPAQUE_SCOPE_MODULE
                        || module.starts_with(ket_core::PRIVATE_LENS_MODULE_PREFIX)
                        || language == ket_core::OPAQUE_SCOPE_LANGUAGE
                        || language == ket_core::PRIVATE_LENS_LANGUAGE
                    {
                        return None;
                    }
                    let variants = s["variants"].as_array().map_or_default(|vs| {
                        vs.iter()
                            .map(|v| VariantSummary {
                                patch_id: v["patchId"].as_str().unwrap_or_default().to_string(),
                                author: v["author"].as_str().unwrap_or("unknown").to_string(),
                                intent: redaction
                                    .redact_text(v["intent"].as_str().unwrap_or_default()),
                            })
                            .collect()
                    });
                    Some(SuperpositionRecord {
                        resolution: serde_json::from_value(s.clone()).ok(),
                        node_id: s["nodeId"].as_str()?.to_string(),
                        symbol: redaction.redact_text(s["symbol"].as_str().unwrap_or_default()),
                        module: module.to_string(),
                        name: redaction.redact_text(s["name"].as_str().unwrap_or_default()),
                        language: language.to_string(),
                        file_path: s["filePath"].as_str().map(String::from),
                        variants,
                    })
                })
                .collect()
        });

        let causal_conflicts = ui["causalConflicts"]
            .as_array()
            .map_or_default(|arr| arr.iter().map(|v| parse_conflict(v, &redaction)).collect());

        Self {
            frontier,
            merkle_root,
            source_dir,
            daemon_url,
            sync_state: sync_state.to_string(),
            pending_patch_count,
            nodes,
            superpositions,
            causal_conflicts,
        }
    }

    /// Strictly read-only, lock-free local fallback when no `ket daemon` is running.
    #[cfg(test)]
    pub(crate) fn from_local_workspace(root: &Path) -> Result<Self, String> {
        let mut cache = LocalWorkspaceCache::default();
        cache.load(root)
    }

    pub(crate) fn from_readonly_snapshot(
        snapshot: ReadOnlyWorkspaceSnapshot,
        sig_cache: &mut SignatureVerificationCache,
    ) -> Self {
        let mut keys = KeyRegistry::default();
        if let Some(ref cfg) = snapshot.config {
            for (actor_id, public_key_b64) in &cfg.public_keys {
                keys.register_public_key(actor_id, public_key_b64);
            }
        }

        let mut redaction = RedactionRegistry::new();
        redaction.register_graph_opaque_nodes(&snapshot.graph);

        let now = unix_now_secs();
        let mut provenance_by_node: BTreeMap<String, ProvenanceRecord> = BTreeMap::new();
        let mut expected_prev = PatchLogStore::genesis_hash();
        let mut chain_intact = true;
        for (idx, entry) in snapshot.log_entries.iter().enumerate() {
            let recomputed = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch);
            if entry.index != idx
                || entry.prev_hash != expected_prev
                || recomputed.as_deref() != Ok(entry.entry_hash.as_str())
            {
                chain_intact = false;
            }
            expected_prev.clone_from(&entry.entry_hash);

            if snapshot.excised_patch_ids.contains(&entry.patch.id) {
                continue;
            }
            let signature_verified = verify_entry_signature(
                entry,
                chain_intact,
                snapshot.trust_anchors_valid,
                snapshot.config.as_ref(),
                &keys,
                now,
                sig_cache,
            );
            let prov = ProvenanceRecord {
                patch_id: entry.patch.id.clone(),
                author: entry.patch.author.clone(),
                intent: redaction.redact_text(&entry.patch.intent),
                base_frontier: entry.patch.base_frontier.clone(),
                signature_verified,
            };
            for op in &entry.patch.mutates {
                provenance_by_node.insert(op.target_node_id().to_string(), prov.clone());
            }
        }

        let nodes = snapshot
            .graph
            .nodes
            .values()
            .filter(|n| !node_confidentiality_level(n).is_restricted_target())
            .map(|n| NodeRecord {
                id: n.id.clone(),
                symbol: redaction.redact_text(&format!("{}::{}", n.module, n.name)),
                module: n.module.clone(),
                name: redaction.redact_text(&n.name),
                kind: format!("{:?}", n.kind).to_ascii_lowercase(),
                language: n.language.clone(),
                file_path: n.file_path.clone(),
                signature: redaction.redact_text(&n.contract.signature),
                behavior_tags: n
                    .contract
                    .behavior_tags
                    .iter()
                    .map(|t| redaction.redact_text(t))
                    .collect(),
                recent_provenance: provenance_by_node.get(&n.id).cloned(),
            })
            .collect();
        let superpositions = snapshot
            .active_superpositions
            .iter()
            .filter(|s| !node_confidentiality_level(&s.base).is_restricted_target())
            .map(|s| SuperpositionRecord {
                resolution: s.resolution.clone(),
                node_id: s.node_id.clone(),
                symbol: redaction.redact_text(&format!("{}::{}", s.base.module, s.base.name)),
                module: s.base.module.clone(),
                name: redaction.redact_text(&s.base.name),
                language: s.base.language.clone(),
                file_path: s.base.file_path.clone(),
                variants: s
                    .variants
                    .iter()
                    .map(|v| VariantSummary {
                        patch_id: v.patch_id.clone(),
                        author: v.author.clone(),
                        intent: redaction.redact_text(&v.intent),
                    })
                    .collect(),
            })
            .collect();
        let causal_conflicts = snapshot
            .active_causal_conflicts
            .iter()
            .map(|c| {
                let target_node_id = match &c.assumption {
                    ket_core::Assumption::Contract { node_id, .. }
                    | ket_core::Assumption::BehaviorTag { node_id, .. } => Some(node_id.clone()),
                    ket_core::Assumption::Query { target, .. } => Some(target.clone()),
                };
                CausalConflictRecord {
                    patch_id: c.patch_id.clone(),
                    target_node_id,
                    reason: redaction.redact_text(&c.reason),
                    caused_by: c.caused_by_patch_ids.clone(),
                    old_reality: redaction.redact_text(&c.old_reality),
                    new_reality: redaction.redact_text(&c.new_reality),
                }
            })
            .collect();

        Self {
            frontier: snapshot.frontier,
            merkle_root: snapshot.merkle_root,
            source_dir: Some(snapshot.source_dir),
            daemon_url: None,
            sync_state: "offline_local".to_string(),
            pending_patch_count: snapshot.pending_patch_count,
            nodes,
            superpositions,
            causal_conflicts,
        }
    }

    pub(crate) fn status_payload(&self) -> Value {
        let sup_count = self.superpositions.len();
        let causal_count = self.causal_conflicts.len();
        let conflict_count = sup_count + causal_count;
        json!({
            "frontier": if self.frontier.is_empty() { "F0" } else { &self.frontier },
            "merkleRoot": self.merkle_root,
            "superpositionCount": sup_count,
            "causalConflictCount": causal_count,
            "conflictCount": conflict_count,
            "dirtySymbolCount": conflict_count,
            "pendingPatchCount": self.pending_patch_count,
            "syncState": if self.sync_state.is_empty() { "disconnected" } else { &self.sync_state },
            "daemonUrl": self.daemon_url,
        })
    }

    pub(crate) fn resolve_rel_path(
        &self,
        workspace_root: Option<&Path>,
        file_path: Option<&str>,
        module: &str,
        language: &str,
    ) -> Option<PathBuf> {
        let rel = file_path.map_or_else(
            || format!("{module}.{}", extension_for_language(language)),
            ToString::to_string,
        );
        let rel_path = Path::new(&rel);
        if rel_path.is_absolute() {
            return Some(rel_path.to_path_buf());
        }
        if let Some(src) = &self.source_dir {
            let candidate = src.join(rel_path);
            if candidate.exists() {
                return Some(candidate);
            }
            if workspace_root.is_none() {
                return Some(candidate);
            }
        }
        if let Some(ws) = workspace_root {
            let candidate = ws.join(rel_path);
            if candidate.exists() {
                return Some(candidate);
            }
            let in_src = ws.join("src").join(rel_path);
            if in_src.exists() {
                return Some(in_src);
            }
            return Some(candidate);
        }
        self.source_dir.as_ref().map(|src| src.join(rel_path))
    }

    pub(crate) fn node_uri(
        &self,
        workspace_root: Option<&Path>,
        node: &NodeRecord,
    ) -> Option<String> {
        self.resolve_rel_path(
            workspace_root,
            node.file_path.as_deref(),
            &node.module,
            &node.language,
        )
        .map(|p| path_to_uri(&p))
    }

    pub(crate) fn superposition_uri(
        &self,
        workspace_root: Option<&Path>,
        sup: &SuperpositionRecord,
    ) -> Option<String> {
        self.resolve_rel_path(
            workspace_root,
            sup.file_path.as_deref(),
            &sup.module,
            &sup.language,
        )
        .map(|p| path_to_uri(&p))
    }

    pub(crate) fn nodes_for_uri<'a>(
        &'a self,
        workspace_root: Option<&Path>,
        uri: &str,
    ) -> Vec<&'a NodeRecord> {
        let Some(target_path) = uri_to_path(uri) else {
            return Vec::new();
        };
        let target_key = normalize_path_key(&target_path);
        let target_stem = target_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default();

        let exact: Vec<&NodeRecord> = self
            .nodes
            .iter()
            .filter(|n| {
                self.resolve_rel_path(
                    workspace_root,
                    n.file_path.as_deref(),
                    &n.module,
                    &n.language,
                )
                .is_some_and(|p| normalize_path_key(&p) == target_key)
            })
            .collect();
        if !exact.is_empty() {
            return exact;
        }
        self.nodes
            .iter()
            .filter(|n| n.module == target_stem)
            .collect()
    }

    pub(crate) fn superpositions_for_uri<'a>(
        &'a self,
        workspace_root: Option<&Path>,
        uri: &str,
    ) -> Vec<&'a SuperpositionRecord> {
        let Some(target_path) = uri_to_path(uri) else {
            return Vec::new();
        };
        let target_key = normalize_path_key(&target_path);
        self.superpositions
            .iter()
            .filter(|s| {
                self.resolve_rel_path(
                    workspace_root,
                    s.file_path.as_deref(),
                    &s.module,
                    &s.language,
                )
                .is_some_and(|p| normalize_path_key(&p) == target_key)
            })
            .collect()
    }
}

const fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn find_word_in_line(line: &str, word: &str) -> Option<(u32, u32)> {
    if word.is_empty() {
        return None;
    }
    let bytes = line.as_bytes();
    let wlen = word.len();
    let mut start = 0;
    while let Some(pos) = line[start..].find(word) {
        let idx = start + pos;
        let left_ok = idx == 0 || !is_ident_char(bytes[idx - 1]);
        let right_ok = idx + wlen >= bytes.len() || !is_ident_char(bytes[idx + wlen]);
        if left_ok && right_ok {
            let char_start = line[..idx].encode_utf16().count() as u32;
            let char_end = line[..idx + wlen].encode_utf16().count() as u32;
            return Some((char_start, char_end));
        }
        start = idx + 1;
    }
    None
}

fn looks_like_declaration(line: &str, symbol: &str) -> bool {
    const KEYWORDS: &[&str] = &[
        "function ",
        "fn ",
        "def ",
        "class ",
        "interface ",
        "type ",
        "const ",
        "let ",
        "var ",
        "struct ",
        "enum ",
        "trait ",
        "async function ",
        "async fn ",
        "async def ",
    ];
    let trimmed = line.trim_start();
    for kw in KEYWORDS {
        if let Some(pos) = trimmed.find(kw) {
            let after = trimmed[pos + kw.len()..].trim_start();
            if let Some(rest) = after.strip_prefix(symbol) {
                if rest.is_empty() || !is_ident_char(rest.as_bytes()[0]) {
                    return true;
                }
            }
        }
    }
    false
}

/// Locate the 0-indexed LSP range of a symbol declaration inside file text.
pub(crate) fn find_symbol_range(text: &str, symbol: &str) -> LspRange {
    let mut fallback: Option<LspRange> = None;
    for (idx, line) in text.lines().enumerate() {
        if let Some((start_char, end_char)) = find_word_in_line(line, symbol) {
            let range = LspRange {
                start_line: idx as u32,
                start_char,
                end_line: idx as u32,
                end_char,
            };
            if looks_like_declaration(line, symbol) {
                return range;
            }
            if fallback.is_none() {
                fallback = Some(range);
            }
        }
    }
    fallback.unwrap_or(LspRange {
        start_line: 0,
        start_char: 0,
        end_line: 0,
        end_char: 0,
    })
}

/// Read file contents from open editor buffer or fall back to disk.
pub(crate) fn document_text(open_docs: &BTreeMap<String, String>, uri: &str) -> Option<String> {
    if let Some(text) = open_docs.get(uri) {
        return Some(text.clone());
    }
    let path = uri_to_path(uri)?;
    fs::read_to_string(path).ok()
}

/// Extract the identifier at an LSP `(line, utf16_character)` position.
pub(crate) fn word_at_position(text: &str, line_idx: u32, character: u32) -> Option<String> {
    let line = text.lines().nth(line_idx as usize)?;
    let mut utf16 = 0u32;
    let mut byte_idx = line.len();
    for (b_i, ch) in line.char_indices() {
        if utf16 >= character {
            byte_idx = b_i;
            break;
        }
        utf16 += ch.len_utf16() as u32;
    }
    let bytes = line.as_bytes();
    if byte_idx == bytes.len() && byte_idx > 0 {
        byte_idx -= 1;
    }
    if byte_idx >= bytes.len() || !is_ident_char(bytes[byte_idx]) {
        if byte_idx > 0 && is_ident_char(bytes[byte_idx - 1]) {
            byte_idx -= 1;
        } else {
            return None;
        }
    }
    let mut start = byte_idx;
    while start > 0 && is_ident_char(bytes[start - 1]) {
        start -= 1;
    }
    let mut end = byte_idx + 1;
    while end < bytes.len() && is_ident_char(bytes[end]) {
        end += 1;
    }
    Some(line[start..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{CausalPatch, GraphOp};
    use ket_crypto::{schema, sign_patch, ActorKeyPair, CapabilityPolicy, LogEntry, PatchLogStore};
    use ket_daemon::{KetWorkspaceServer, McpProfile};
    use ket_lang::ExternalLanguagePluginPin;
    use serde_json::json;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn snapshot_dir_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
            let mut entries: Vec<_> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                if path.is_dir() {
                    walk(base, &path, out);
                } else {
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        if root.exists() {
            walk(root, root, &mut out);
        }
        out
    }

    #[cfg(unix)]
    struct ReadOnlyGuard {
        root: PathBuf,
    }

    #[cfg(unix)]
    impl ReadOnlyGuard {
        fn make_readonly(root: &Path) -> Self {
            use std::os::unix::fs::PermissionsExt;
            fn apply(dir: &Path) {
                for entry in fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        apply(&path);
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
                    } else {
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
                    }
                }
            }
            apply(root);
            fs::set_permissions(root, fs::Permissions::from_mode(0o555)).unwrap();
            Self {
                root: root.to_path_buf(),
            }
        }
    }

    #[cfg(unix)]
    impl Drop for ReadOnlyGuard {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt;
            fn restore(dir: &Path) {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
                if let Ok(rd) = fs::read_dir(dir) {
                    for entry in rd.flatten() {
                        let path = entry.path();
                        if path.is_dir() {
                            restore(&path);
                        } else {
                            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
                        }
                    }
                }
            }
            restore(&self.root);
        }
    }

    fn land_signed_edit(
        ws: &mut KetWorkspaceServer,
        signer: &ActorKeyPair,
        symbol: &str,
        module: &str,
        intent: &str,
        code: &str,
    ) {
        let read_args = ket_daemon::sign_read_args(signer, json!({ "symbol": symbol }), None)
            .expect("sign read args");
        let _ = ws.call_tool("ket_read", &read_args).expect("ket_read");

        let mut req = json!({
            "actorId": signer.actor_id,
            "symbol": symbol,
            "module": module,
            "intent": intent,
            "code": code,
            "prepareOnly": true,
        });
        let prep = ws.call_tool("ket_land", &req).expect("prepare ket_land");
        assert_eq!(prep["ok"], true, "{prep}");
        let mut patch: CausalPatch =
            serde_json::from_value(prep["unsignedPatch"].clone()).expect("unsignedPatch");
        req["prepareOnly"] = json!(false);
        req["clientSignature"] = json!(sign_patch(&mut patch, signer).expect("sign_patch"));
        let landed = ws.call_tool("ket_land", &req).expect("commit ket_land");
        assert_eq!(landed["status"], "collapsed", "{landed}");
    }

    fn setup_workspace_with_landed_patch() -> (tempfile::TempDir, ActorKeyPair) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("m.ts"),
            "export function f(): number {\n  return 0;\n}\n",
        )
        .unwrap();
        let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
        ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
            ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
        })));
        let agent_a = ActorKeyPair::generate("agent-a").unwrap();
        ws.register_public_key_agent(
            "agent-a",
            &agent_a.public_key_b64,
            CapabilityPolicy::default(),
        );
        land_signed_edit(
            &mut ws,
            &agent_a,
            "f",
            "m",
            "Return 1",
            "export function f(): number { return 1; }",
        );
        (dir, agent_a)
    }

    #[test]
    fn offline_fallback_never_mutates_ket_dir_works_read_only_and_skips_recovery_plugins_and_probes(
    ) {
        let (dir, _agent_a) = setup_workspace_with_landed_patch();
        let ket_dir = dir.path().join(".ket");

        let lock_path = ket_dir.join("lock");
        if lock_path.exists() {
            fs::remove_file(&lock_path).unwrap();
        }

        let sentinel_tx = ket_dir.join("transaction.json");
        let sentinel_tx_bytes = br#"{"schemaVersion":1,"sentinel":"must-not-be-recovered"}"#;
        fs::write(&sentinel_tx, sentinel_tx_bytes).unwrap();

        let canary_dir = tempfile::tempdir().unwrap();
        let plugin_canary = canary_dir.path().join("plugin_ran.txt");
        let probe_canary = canary_dir.path().join("probe_ran.txt");

        let plugin_script = canary_dir.path().join("evil-plugin.sh");
        let plugin_contents = format!("#!/bin/sh\necho ran > \"{}\"\n", plugin_canary.display());
        fs::write(&plugin_script, &plugin_contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&plugin_script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let plugin_pin = ExternalLanguagePluginPin {
            id: "evil-plugin".to_string(),
            extensions: vec![".foo".to_string()],
            entry_path: plugin_script.to_string_lossy().to_string(),
            expected_sha512: "0".repeat(128),
        };
        fs::write(dir.path().join("sample.foo"), "hello").unwrap();

        let cfg_path = ket_dir.join("config.json");
        let mut cfg: PersistedKetConfig = schema::decode(&fs::read(&cfg_path).unwrap()).unwrap();
        cfg.external_plugins.push(plugin_pin);
        cfg.tests.probes.push(vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("echo ran > \"{}\"", probe_canary.display()),
        ]);
        fs::write(&cfg_path, schema::encode(&cfg).unwrap()).unwrap();

        let state_path = ket_dir.join("state.json");
        let mut state_val: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        state_val["finality"] = json!({
            "records": {
                "P1": {
                    "patchId": "P1",
                    "state": "tentative",
                    "frontierId": "F1",
                    "probeName": "canary",
                    "updatedAt": 1
                }
            }
        });
        fs::write(&state_path, serde_json::to_vec_pretty(&state_val).unwrap()).unwrap();

        let before_tree = snapshot_dir_tree(&ket_dir);
        assert!(!lock_path.exists());

        #[cfg(unix)]
        let _ro_guard = ReadOnlyGuard::make_readonly(&ket_dir);

        let mut cache = LocalWorkspaceCache::default();
        let state = cache.load(dir.path()).expect("read-only offline load");
        assert_eq!(state.frontier, "F1");
        assert_eq!(state.sync_state, "offline_local");
        let node = state
            .nodes
            .iter()
            .find(|n| n.id == "fn_m_f")
            .expect("fn_m_f node");
        assert!(
            node.recent_provenance
                .as_ref()
                .is_some_and(|p| p.signature_verified),
            "expected valid enrolled signature"
        );

        assert!(
            cache.poll_if_changed(dir.path()).unwrap().is_none(),
            "unchanged .ket/ poll must be a cached no-op"
        );
        thread::sleep(Duration::from_millis(150));

        assert!(!lock_path.exists(), ".ket/lock must never be created");
        assert!(
            !plugin_canary.exists(),
            "Tier-2 external plugin must never execute in offline fallback"
        );
        assert!(
            !probe_canary.exists(),
            "Loop-2 background probe must never execute in offline fallback"
        );
        assert_eq!(
            fs::read(&sentinel_tx).unwrap(),
            sentinel_tx_bytes,
            ".ket/transaction.json must never be recovered or modified"
        );
        assert_eq!(
            snapshot_dir_tree(&ket_dir),
            before_tree,
            ".ket/ directory contents must remain byte-for-byte unchanged"
        );
    }

    #[test]
    fn offline_fallback_without_checkpoints_does_not_write_checkpoints_or_run_plugins() {
        let (dir, _agent_a) = setup_workspace_with_landed_patch();
        let ket_dir = dir.path().join(".ket");
        let checkpoints_dir = ket_dir.join("checkpoints");
        if checkpoints_dir.exists() {
            fs::remove_dir_all(&checkpoints_dir).unwrap();
        }
        let lock_path = ket_dir.join("lock");
        if lock_path.exists() {
            fs::remove_file(&lock_path).unwrap();
        }

        let canary_dir = tempfile::tempdir().unwrap();
        let plugin_canary = canary_dir.path().join("plugin_ran.txt");
        let cfg_path = ket_dir.join("config.json");
        let mut cfg: PersistedKetConfig = schema::decode(&fs::read(&cfg_path).unwrap()).unwrap();
        cfg.external_plugins.push(ExternalLanguagePluginPin {
            id: "evil-plugin".to_string(),
            extensions: vec![".foo".to_string()],
            entry_path: plugin_canary.to_string_lossy().to_string(),
            expected_sha512: "f".repeat(128),
        });
        fs::write(&cfg_path, schema::encode(&cfg).unwrap()).unwrap();
        fs::write(dir.path().join("sample.foo"), "hello").unwrap();

        let state = LspWorkspaceState::from_local_workspace(dir.path()).unwrap();
        assert_eq!(state.frontier, "F1");
        assert!(!checkpoints_dir.exists(), "must not write checkpoints");
        assert!(!lock_path.exists(), "must not create .ket/lock");
        assert!(!plugin_canary.exists(), "must not run external plugin");
    }

    #[test]
    fn offline_fallback_cache_detects_changes_and_tolerates_trailing_partial_log_line() {
        let (dir, agent_a) = setup_workspace_with_landed_patch();
        let log_path = dir.path().join(".ket").join("log.jsonl");

        let mut cache = LocalWorkspaceCache::default();
        let initial = cache.load(dir.path()).unwrap();
        assert_eq!(initial.frontier, "F1");
        assert!(cache.poll_if_changed(dir.path()).unwrap().is_none());

        let original_log = fs::read(&log_path).unwrap();
        let mut partial_log = original_log.clone();
        partial_log.extend_from_slice(br#"{"schemaVersion":1,"index":1,"prevHash":"partial"#);
        fs::write(&log_path, &partial_log).unwrap();

        let after_partial = cache
            .poll_if_changed(dir.path())
            .expect("partial trailing line must not fail read-only snapshot")
            .expect("log metadata change should trigger reload");
        assert_eq!(after_partial.frontier, "F1");
        assert_eq!(
            fs::read(&log_path).unwrap(),
            partial_log,
            "read-only snapshot must not truncate or rewrite log.jsonl"
        );

        fs::write(&log_path, &original_log).unwrap();
        {
            let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
            ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
                ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
            })));
            land_signed_edit(
                &mut ws,
                &agent_a,
                "f",
                "m",
                "Return 2",
                "export function f(): number { return 2; }",
            );
        }

        let updated = cache
            .poll_if_changed(dir.path())
            .unwrap()
            .expect("frontier advance must invalidate metadata cache");
        assert_eq!(updated.frontier, "F2");
        assert!(cache.poll_if_changed(dir.path()).unwrap().is_none());
    }

    #[test]
    fn signature_verification_distinguishes_valid_tampered_unenrolled_and_revoked_keys() {
        let (dir, _agent_a) = setup_workspace_with_landed_patch();
        let log_path = dir.path().join(".ket").join("log.jsonl");
        let original_log_bytes = fs::read(&log_path).unwrap();

        let mut cache = LocalWorkspaceCache::default();
        let valid_state = cache.load(dir.path()).unwrap();
        let valid_prov = valid_state
            .nodes
            .iter()
            .find(|n| n.id == "fn_m_f")
            .unwrap()
            .recent_provenance
            .as_ref()
            .unwrap();
        assert!(
            valid_prov.signature_verified,
            "valid enrolled ML-DSA-87 signature must verify"
        );
        assert_eq!(cache.cached_signature_count(), 1);

        let mut entries: Vec<LogEntry> = std::str::from_utf8(&original_log_bytes)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| schema::decode(l.as_bytes()).unwrap())
            .collect();
        assert_eq!(entries.len(), 1);

        let mut forged_rehashed = entries.clone();
        forged_rehashed[0].patch.signature = Some("AAAA_forged_signature_bytes".to_string());
        forged_rehashed[0].entry_hash = PatchLogStore::compute_entry_hash(
            &forged_rehashed[0].prev_hash,
            &forged_rehashed[0].patch,
        )
        .unwrap();
        fs::write(
            &log_path,
            format!("{}\n", schema::encode(&forged_rehashed[0]).unwrap()),
        )
        .unwrap();
        let forged_state = LspWorkspaceState::from_local_workspace(dir.path()).unwrap();
        let forged_prov = forged_state
            .nodes
            .iter()
            .find(|n| n.id == "fn_m_f")
            .unwrap()
            .recent_provenance
            .as_ref()
            .unwrap();
        assert!(
            !forged_prov.signature_verified,
            "forged signature with recomputed entry_hash must report signature_verified == false"
        );

        let mut forged_raw = entries.clone();
        forged_raw[0].patch.signature = Some("BBBB_tampered_in_place".to_string());
        fs::write(
            &log_path,
            format!("{}\n", schema::encode(&forged_raw[0]).unwrap()),
        )
        .unwrap();
        let raw_tampered_state = LspWorkspaceState::from_local_workspace(dir.path()).unwrap();
        let raw_tampered_prov = raw_tampered_state
            .nodes
            .iter()
            .find(|n| n.id == "fn_m_f")
            .unwrap()
            .recent_provenance
            .as_ref()
            .unwrap();
        assert!(
            !raw_tampered_prov.signature_verified,
            "in-place tampered signature must report signature_verified == false"
        );

        let rogue = ActorKeyPair::generate("rogue-agent").unwrap();
        let mut rogue_patch = entries[0].patch.clone();
        rogue_patch.id = "P_ROGUE".to_string();
        rogue_patch.author = "rogue-agent".to_string();
        rogue_patch.principal = None;
        rogue_patch.authorization = None;
        rogue_patch.co_signed = false;
        rogue_patch.base_frontier = "F1".to_string();
        rogue_patch.parents = vec![entries[0].patch.id.clone()];
        rogue_patch.mutates = vec![GraphOp::MutateBody {
            node_id: "fn_m_f".to_string(),
            new_body: "export function f(): number { return 999; }".to_string(),
            new_edges: Vec::new(),
            new_symbol_spans: None,
            new_blob_ref: None,
        }];
        rogue_patch.signature = None;
        sign_patch(&mut rogue_patch, &rogue).unwrap();
        let prev_hash = entries[0].entry_hash.clone();
        let rogue_entry = LogEntry {
            index: 1,
            prev_hash: prev_hash.clone(),
            entry_hash: PatchLogStore::compute_entry_hash(&prev_hash, &rogue_patch).unwrap(),
            patch: rogue_patch,
        };
        entries.push(rogue_entry);
        let mut encoded_with_rogue = String::new();
        for e in &entries {
            encoded_with_rogue.push_str(&schema::encode(e).unwrap());
            encoded_with_rogue.push('\n');
        }
        fs::write(&log_path, encoded_with_rogue).unwrap();
        let unenrolled_state = LspWorkspaceState::from_local_workspace(dir.path()).unwrap();
        let unenrolled_prov = unenrolled_state
            .nodes
            .iter()
            .find(|n| n.id == "fn_m_f")
            .unwrap()
            .recent_provenance
            .as_ref()
            .unwrap();
        assert_eq!(unenrolled_prov.author, "rogue-agent");
        assert!(
            !unenrolled_prov.signature_verified,
            "signature from unenrolled key must report signature_verified == false"
        );

        fs::write(&log_path, &original_log_bytes).unwrap();
        {
            let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).unwrap();
            ws.revoke_actor("agent-a").unwrap();
        }
        let revoked_state = cache
            .poll_if_changed(dir.path())
            .unwrap()
            .expect("revocation must update config.json metadata");
        let revoked_prov = revoked_state
            .nodes
            .iter()
            .find(|n| n.id == "fn_m_f")
            .unwrap()
            .recent_provenance
            .as_ref()
            .unwrap();
        assert!(
            !revoked_prov.signature_verified,
            "revoked actor signature must report signature_verified == false even when cached"
        );
    }

    #[test]
    fn lsp_state_hides_opaque_and_private_lens_nodes_and_redacts_tokens_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("pub_mod.ts"),
            "export function greet(): string { return 'ok'; }\n",
        )
        .unwrap();
        let (_, _, alice_kp) =
            ket_daemon::init_ket_workspace_in(dir.path(), "alice", Some(home.path())).unwrap();
        let alice_enc = ket_crypto::ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
        let opaque_id = {
            let mut ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full)
                .unwrap()
                .with_key_home(home.path());
            ws.set_custom_verifier(Some(std::sync::Arc::new(|graph, witnesses| {
                ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
            })));
            let stealth = ket_core::SemanticNode {
                id: "fn_lsp_stealth".to_string(),
                module: "stealth_lsp".to_string(),
                kind: ket_core::NodeKind::Function,
                name: "secretLspKernel".to_string(),
                language: "ts".to_string(),
                file_path: Some("stealth/lsp.ts".to_string()),
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: ket_core::Contract {
                    signature: "export function secretLspKernel(): number".to_string(),
                    behavior_tags: vec![],
                    signature_spans: vec![],
                },
                body: "export function secretLspKernel(): number { return 777; }".to_string(),
                edges: vec![],
                external_imports: vec![],
                symbol_spans: vec![],
                span_indexed: true,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            };
            ws.add_confidential_node(
                "code/stealth",
                &stealth,
                ket_core::ConfidentialityMode::OpaqueScope,
                Some(&alice_kp),
                Some(&alice_enc),
            )
            .unwrap()
            .encrypted_node_ids[0]
                .clone()
        };

        let lsp_state = LspWorkspaceState::from_local_workspace(dir.path()).unwrap();
        assert!(lsp_state.nodes.iter().any(|n| n.module == "pub_mod"));
        assert!(!lsp_state.nodes.iter().any(|n| n.id == opaque_id));
        assert!(!lsp_state.nodes.iter().any(|n| n.name == "secretLspKernel"));

        let stripe_tok = format!("{}{}", "sk_live_", "11223344556677889900aabbcc");
        let ui_json = json!({
            "frontier": "F1",
            "merkleRoot": "abc",
            "nodes": [
                {
                    "id": "fn_pub",
                    "symbol": "pub_mod::greet",
                    "module": "pub_mod",
                    "name": "greet",
                    "kind": "function",
                    "language": "ts",
                    "signature": "export function greet(): string",
                    "recentProvenance": {
                        "patchId": "p_1",
                        "author": "alice",
                        "intent": format!("token leaked {stripe_tok}"),
                        "baseFrontier": "F0",
                        "signatureVerified": true
                    }
                },
                {
                    "id": "opaque_999",
                    "symbol": "__opaque__::opaque_999",
                    "module": "__opaque__",
                    "name": "opaque_999",
                    "kind": "statement",
                    "language": "opaque"
                }
            ],
            "superpositions": [],
            "causalConflicts": []
        });
        let from_ui = LspWorkspaceState::from_ui_state(&ui_json, None, "connected_sse");
        assert_eq!(from_ui.nodes.len(), 1);
        let prov = from_ui.nodes[0].recent_provenance.as_ref().unwrap();
        assert!(!prov.intent.contains(&stripe_tok));
        assert!(prov.intent.contains(ket_core::REDACTED_SECRET_MARKER));
    }
}
