use crate::registry::PolyglotResourceLinkResult;
use ket_core::{
    format_contract_summary, hash_contract, render_contract_signature, Assumption, Contract, Edge,
    EdgeKind, NodeId, NodeKind, SemanticGraph, SemanticNode,
};
use std::collections::{BTreeMap, BTreeSet};

/// Extract all Tauri `invoke("cmd_name", ...)` or `invoke<T>("cmd_name", ...)` command names.
pub fn extract_tauri_invoke_calls(code: &str) -> Vec<String> {
    if !code.contains("invoke") {
        return Vec::new();
    }
    let mut names = BTreeSet::new();
    let bytes = code.as_bytes();
    for (i, ch) in code.char_indices() {
        if ch != 'i' || !bytes[i..].starts_with(b"invoke") {
            continue;
        }
        let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_ok {
            continue;
        }
        let mut p = i + 6;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < bytes.len() && bytes[p] == b'<' {
            let mut depth = 1usize;
            p += 1;
            while p < bytes.len() && depth > 0 {
                if bytes[p] == b'<' {
                    depth += 1;
                } else if bytes[p] == b'>' {
                    depth -= 1;
                }
                p += 1;
            }
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
        }
        if p < bytes.len() && bytes[p] == b'(' {
            p += 1;
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if p < bytes.len() && matches!(bytes[p], b'"' | b'\'' | b'`') {
                let quote = bytes[p];
                p += 1;
                let start = p;
                while p < bytes.len() && bytes[p] != quote {
                    p += 1;
                }
                if p < bytes.len() {
                    let cmd = &code[start..p];
                    if !cmd.is_empty()
                        && cmd
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        names.insert(cmd.to_string());
                    }
                }
            }
        }
    }
    names.into_iter().collect()
}

pub fn is_rust_tauri_command_handler(node: &SemanticNode) -> bool {
    if node.language != "rs" || node.kind != NodeKind::Function {
        return false;
    }
    node.leading_trivia
        .as_deref()
        .is_some_and(|t| t.contains("tauri::command"))
        || node.body.contains("tauri::command")
        || node
            .contract
            .behavior_tags
            .iter()
            .any(|t| t == "tauri_command")
}

/// Precompiled Tauri command contract table for single-pass streaming consumer linking.
pub(crate) struct TauriContractIndex {
    commands_by_name: BTreeMap<String, (NodeId, String, String)>,
}

impl TauriContractIndex {
    pub(crate) fn build(graph: &SemanticGraph) -> (Self, PolyglotResourceLinkResult) {
        let mut added_nodes = Vec::new();
        let mut added_edges = Vec::new();
        let mut command_by_name: BTreeMap<String, SemanticNode> = BTreeMap::new();

        for node in graph.nodes.values() {
            if node.kind == NodeKind::TauriCommand {
                command_by_name.insert(node.name.clone(), node.clone());
            }
        }

        for node in graph.nodes.values() {
            if !is_rust_tauri_command_handler(node) {
                continue;
            }
            let resolved_sig = render_contract_signature(&node.contract, graph, Some(node))
                .unwrap_or_else(|_| node.contract.signature.clone());
            let tauri_id: NodeId = format!("tauri_cmd_{}", node.name);

            let tauri_node = SemanticNode {
                id: tauri_id,
                module: "__tauri__".into(),
                kind: NodeKind::TauriCommand,
                name: node.name.clone(),
                language: "tauri".into(),
                file_path: None,
                directive: None,
                order_rank: None,
                leading_trivia: None,
                previous_names: vec![],
                exported: true,
                is_default_export: false,
                contract: Contract {
                    signature: format!("tauri::command {resolved_sig}"),
                    behavior_tags: vec![
                        "tauri_ipc".to_string(),
                        format!("rust_handler:{}", node.id),
                    ],
                    signature_spans: vec![],
                },
                body: format!(
                    "// Tauri IPC Command Contract ({})\n// {}",
                    node.file_path.as_deref().unwrap_or(&node.module),
                    resolved_sig
                ),
                edges: vec![],
                external_imports: ket_core::SharedExternalImports::empty(),
                symbol_spans: vec![],
                span_indexed: true,
                assumptions: vec![],
                blob_ref: None,
                secret_metadata: None,
                confidentiality: None,
                source_layout: None,
            };
            added_nodes.push(tauri_node.clone());

            command_by_name.insert(node.name.clone(), tauri_node.clone());
            added_edges.push((
                node.id.clone(),
                Edge {
                    to: tauri_node.id.into(),
                    kind: EdgeKind::Implements,
                },
            ));
        }

        let indexed_commands = command_by_name
            .into_iter()
            .map(|(k, target)| {
                let hash = hash_contract(&target.contract);
                let summary = format_contract_summary(&target.contract);
                (k, (target.id, hash, summary))
            })
            .collect();

        (
            Self {
                commands_by_name: indexed_commands,
            },
            PolyglotResourceLinkResult {
                added_nodes,
                added_edges,
                added_assumptions: Vec::new(),
            },
        )
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.commands_by_name.is_empty()
    }

    pub(crate) fn link_consumer_node(
        &self,
        node: &SemanticNode,
        added_edges: &mut Vec<(NodeId, Edge)>,
        added_assumptions: &mut Vec<(NodeId, Assumption)>,
    ) {
        if (node.language != "svelte" && node.language != "ts")
            || node.kind == NodeKind::Asset
            || node.kind.is_polyglot_resource()
            || node.kind.is_secret()
        {
            return;
        }
        for cmd_name in extract_tauri_invoke_calls(&node.body) {
            if let Some((target_id, expected_contract_hash, expected_summary)) =
                self.commands_by_name.get(&cmd_name)
            {
                added_edges.push((
                    node.id.clone(),
                    Edge {
                        to: target_id.as_str().into(),
                        kind: EdgeKind::UsesResource,
                    },
                ));
                added_assumptions.push((
                    node.id.clone(),
                    Assumption::Contract {
                        node_id: target_id.clone(),
                        expected_contract_hash: expected_contract_hash.clone(),
                        expected_summary: expected_summary.clone(),
                    },
                ));
            }
        }
    }
}

/// Issue #7: Cross-Language Tauri `#[tauri::command]` <-> `invoke()` Polyglot Resource Linker.
pub fn link_tauri_commands(graph: &SemanticGraph) -> PolyglotResourceLinkResult {
    let (index, mut res) = TauriContractIndex::build(graph);
    if index.is_empty() {
        return res;
    }
    for node in graph.nodes.values() {
        index.link_consumer_node(node, &mut res.added_edges, &mut res.added_assumptions);
    }
    res
}
