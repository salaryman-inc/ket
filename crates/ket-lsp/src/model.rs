//! Workspace state model, symbol-to-file mapping, and source range discovery for `ket-lsp`.

use crate::uri::{normalize_path_key, path_to_uri, uri_to_path};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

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

fn parse_provenance(v: &Value) -> Option<ProvenanceRecord> {
    if v.is_null() {
        return None;
    }
    Some(ProvenanceRecord {
        patch_id: v["patchId"].as_str()?.to_string(),
        author: v["author"].as_str().unwrap_or("unknown").to_string(),
        intent: v["intent"].as_str().unwrap_or_default().to_string(),
        base_frontier: v["baseFrontier"].as_str().unwrap_or_default().to_string(),
        signature_verified: v["signatureVerified"].as_bool().unwrap_or(false),
    })
}

fn parse_conflict(v: &Value) -> CausalConflictRecord {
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
        reason: v["reason"].as_str().unwrap_or("Causal conflict").to_string(),
        caused_by,
        old_reality: v["oldReality"].as_str().unwrap_or_default().to_string(),
        new_reality: v["newReality"].as_str().unwrap_or_default().to_string(),
    }
}

impl LspWorkspaceState {
    pub(crate) fn from_ui_state(ui: &Value, daemon_url: Option<String>, sync_state: &str) -> Self {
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
                    Some(NodeRecord {
                        id: n["id"].as_str()?.to_string(),
                        symbol: n["symbol"].as_str().unwrap_or_default().to_string(),
                        module: n["module"].as_str().unwrap_or_default().to_string(),
                        name: n["name"].as_str().unwrap_or_default().to_string(),
                        kind: n["kind"].as_str().unwrap_or("function").to_string(),
                        language: n["language"].as_str().unwrap_or("ts").to_string(),
                        file_path: n["filePath"].as_str().map(String::from),
                        signature: n["signature"].as_str().unwrap_or_default().to_string(),
                        behavior_tags: n["behaviorTags"].as_array().map_or_default(|tags| {
                            tags.iter()
                                .filter_map(|t| t.as_str().map(String::from))
                                .collect()
                        }),
                        recent_provenance: parse_provenance(&n["recentProvenance"]),
                    })
                })
                .collect()
        });

        let superpositions = ui["superpositions"].as_array().map_or_default(|arr| {
            arr.iter()
                .filter_map(|s| {
                    let variants = s["variants"].as_array().map_or_default(|vs| {
                        vs.iter()
                            .map(|v| VariantSummary {
                                patch_id: v["patchId"].as_str().unwrap_or_default().to_string(),
                                author: v["author"].as_str().unwrap_or("unknown").to_string(),
                                intent: v["intent"].as_str().unwrap_or_default().to_string(),
                            })
                            .collect()
                    });
                    Some(SuperpositionRecord {
                        node_id: s["nodeId"].as_str()?.to_string(),
                        symbol: s["symbol"].as_str().unwrap_or_default().to_string(),
                        module: s["module"].as_str().unwrap_or_default().to_string(),
                        name: s["name"].as_str().unwrap_or_default().to_string(),
                        language: s["language"].as_str().unwrap_or("ts").to_string(),
                        file_path: s["filePath"].as_str().map(String::from),
                        variants,
                    })
                })
                .collect()
        });

        let causal_conflicts = ui["causalConflicts"]
            .as_array()
            .map_or_default(|arr| arr.iter().map(parse_conflict).collect());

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

    /// Read-only local fallback when no `ket serve-http` daemon is running.
    pub(crate) fn from_local_workspace(root: &Path) -> Result<Self, String> {
        let ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
        let frontier = ws.repo.frontier_id();
        let merkle_root = ws.repo.graph.merkle_root_hex();
        let mut provenance_by_node: BTreeMap<String, ProvenanceRecord> = BTreeMap::new();
        if let Ok(entries) = ws.log.entries.try_as_slice() {
            for entry in entries {
                if ws.excised_patch_ids.contains(&entry.patch.id) {
                    continue;
                }
                let prov = ProvenanceRecord {
                    patch_id: entry.patch.id.clone(),
                    author: entry.patch.author.clone(),
                    intent: entry.patch.intent.clone(),
                    base_frontier: entry.patch.base_frontier.clone(),
                    signature_verified: entry.patch.signature.is_some(),
                };
                for op in &entry.patch.mutates {
                    provenance_by_node.insert(op.target_node_id().to_string(), prov.clone());
                }
            }
        }
        let nodes = ws
            .repo
            .graph
            .nodes
            .values()
            .map(|n| NodeRecord {
                id: n.id.clone(),
                symbol: format!("{}::{}", n.module, n.name),
                module: n.module.clone(),
                name: n.name.clone(),
                kind: format!("{:?}", n.kind).to_ascii_lowercase(),
                language: n.language.clone(),
                file_path: n.file_path.clone(),
                signature: n.contract.signature.clone(),
                behavior_tags: n.contract.behavior_tags.clone(),
                recent_provenance: provenance_by_node.get(&n.id).cloned(),
            })
            .collect();
        let superpositions = ws
            .repo
            .active_superpositions
            .iter()
            .map(|s| SuperpositionRecord {
                node_id: s.node_id.clone(),
                symbol: format!("{}::{}", s.base.module, s.base.name),
                module: s.base.module.clone(),
                name: s.base.name.clone(),
                language: s.base.language.clone(),
                file_path: s.base.file_path.clone(),
                variants: s
                    .variants
                    .iter()
                    .map(|v| VariantSummary {
                        patch_id: v.patch_id.clone(),
                        author: v.author.clone(),
                        intent: v.intent.clone(),
                    })
                    .collect(),
            })
            .collect();
        let causal_conflicts = ws
            .repo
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
                    reason: c.reason.clone(),
                    caused_by: c.caused_by_patch_ids.clone(),
                    old_reality: c.old_reality.clone(),
                    new_reality: c.new_reality.clone(),
                }
            })
            .collect();

        Ok(Self {
            frontier,
            merkle_root,
            source_dir: Some(ws.source_dir),
            daemon_url: None,
            sync_state: "offline_local".to_string(),
            pending_patch_count: ws.repo.pending_patches.len(),
            nodes,
            superpositions,
            causal_conflicts,
        })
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

    pub(crate) fn node_uri(&self, workspace_root: Option<&Path>, node: &NodeRecord) -> Option<String> {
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
