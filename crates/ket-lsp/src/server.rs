//! Core LSP JSON-RPC 2.0 event loop, diagnostics publisher, hover, `CodeLens`, and `CodeAction` handlers.

use crate::backend::{load_initial_state, spawn_sse_watcher};
use crate::model::{
    document_text, find_symbol_range, word_at_position, LspRange, LspWorkspaceState, NodeRecord,
};
use crate::transport::{read_message, write_message};
use crate::uri::{path_to_uri, uri_to_path};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

pub(crate) enum ServerEvent {
    ClientMessage(Value),
    ClientEof,
    StateUpdated(LspWorkspaceState),
}

/// Strictly validate a semantic node identifier before emitting CLI resolve commands.
pub(crate) fn is_valid_node_id(node_id: &str) -> bool {
    let mut bytes = node_id.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if first == b'-' {
        return false;
    }
    let is_allowed = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-');
    is_allowed(first) && bytes.all(is_allowed)
}

struct LspServer {
    workspace_root: Option<PathBuf>,
    state: LspWorkspaceState,
    open_docs: BTreeMap<String, String>,
    diagnosed_uris: BTreeSet<String>,
    initialized: bool,
    shutdown_requested: bool,
    stop_watcher: Arc<AtomicBool>,
    watcher_started: bool,
}

impl LspServer {
    fn new(workspace_override: Option<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_override,
            state: LspWorkspaceState::default(),
            open_docs: BTreeMap::new(),
            diagnosed_uris: BTreeSet::new(),
            initialized: false,
            shutdown_requested: false,
            stop_watcher: Arc::new(AtomicBool::new(false)),
            watcher_started: false,
        }
    }

    fn resolve_root_from_init(&mut self, params: &Value) {
        if self.workspace_root.is_some() {
            return;
        }
        if let Some(uri) = params["rootUri"].as_str() {
            if let Some(p) = uri_to_path(uri) {
                self.workspace_root = Some(p);
                return;
            }
        }
        if let Some(path) = params["rootPath"].as_str().filter(|s| !s.is_empty()) {
            self.workspace_root = Some(PathBuf::from(path));
            return;
        }
        if let Some(folders) = params["workspaceFolders"].as_array() {
            for folder in folders {
                if let Some(uri) = folder["uri"].as_str() {
                    if let Some(p) = uri_to_path(uri) {
                        self.workspace_root = Some(p);
                        return;
                    }
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            self.workspace_root = Some(cwd);
        }
    }

    fn emit_status(&self, out: &mut impl io::Write) -> io::Result<()> {
        let mut params = self.state.status_payload();
        if let Some(root) = self.workspace_root.as_deref() {
            params["advisoryLeases"] = json!(ket_daemon::advisory::cached(root));
        }
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "ket/status",
            "params": params,
        });
        write_message(out, &notif)
    }

    fn diagnostics_by_uri(&self) -> BTreeMap<String, Vec<Value>> {
        let mut by_uri: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        let ws_root = self.workspace_root.as_deref();

        for sup in &self.state.superpositions {
            let Some(uri) = self.state.superposition_uri(ws_root, sup) else {
                continue;
            };
            let range = document_text(&self.open_docs, &uri).map_or(
                LspRange {
                    start_line: 0,
                    start_char: 0,
                    end_line: 0,
                    end_char: 0,
                },
                |text| find_symbol_range(&text, &sup.name),
            );
            let authors: Vec<String> = sup
                .variants
                .iter()
                .map(|v| format!("{} ({})", v.author, v.patch_id))
                .collect();
            let mut msg = if is_valid_node_id(&sup.node_id) {
                format!(
                    "Active superposition on {} ({}): {} competing variants [{}]. Run `Open Superposition Diff` or `ket resolve {}`.",
                    sup.symbol,
                    sup.node_id,
                    sup.variants.len(),
                    authors.join(" vs "),
                    sup.node_id
                )
            } else {
                format!(
                    "Active superposition on {} ({}): {} competing variants [{}]. Run `Open Superposition Diff`.",
                    sup.symbol,
                    sup.node_id,
                    sup.variants.len(),
                    authors.join(" vs ")
                )
            };
            if let Some(state) = &sup.resolution {
                use std::fmt::Write;
                let _ = write!(msg, " {state}");
            }
            by_uri.entry(uri).or_default().push(json!({
                "range": range.to_json(),
                "severity": 1,
                "code": "ket/superposition",
                "source": "ket",
                "message": msg,
                "data": {
                    "kind": "superposition",
                    "nodeId": sup.node_id,
                    "symbol": sup.symbol,
                    "daemonUrl": self.state.daemon_url,
                },
            }));
        }

        for conflict in &self.state.causal_conflicts {
            let target_node = conflict
                .target_node_id
                .as_deref()
                .and_then(|nid| self.state.nodes.iter().find(|n| n.id == nid));
            let uri = target_node
                .and_then(|n| self.state.node_uri(ws_root, n))
                .or_else(|| self.open_docs.keys().next().cloned())
                .or_else(|| ws_root.map(path_to_uri));
            let Some(uri) = uri else {
                continue;
            };
            let range = target_node
                .and_then(|n| {
                    document_text(&self.open_docs, &uri)
                        .map(|text| find_symbol_range(&text, &n.name))
                })
                .unwrap_or(LspRange {
                    start_line: 0,
                    start_char: 0,
                    end_line: 0,
                    end_char: 0,
                });
            let msg = format!(
                "Causal contract conflict in {} (caused by [{}]): {} (expected: {}, actual: {})",
                conflict.patch_id,
                conflict.caused_by.join(", "),
                conflict.reason,
                conflict.old_reality,
                conflict.new_reality
            );
            by_uri.entry(uri).or_default().push(json!({
                "range": range.to_json(),
                "severity": 1,
                "code": "ket/causal-conflict",
                "source": "ket",
                "message": msg,
                "data": {
                    "kind": "causal_conflict",
                    "patchId": conflict.patch_id,
                    "nodeId": conflict.target_node_id,
                    "daemonUrl": self.state.daemon_url,
                },
            }));
        }

        by_uri
    }

    fn publish_all_diagnostics(&mut self, out: &mut impl io::Write) -> io::Result<()> {
        let current = self.diagnostics_by_uri();
        let mut next_diagnosed = BTreeSet::new();

        for (uri, diags) in &current {
            next_diagnosed.insert(uri.clone());
            write_message(
                out,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {
                        "uri": uri,
                        "diagnostics": diags,
                    },
                }),
            )?;
        }

        for stale_uri in self.diagnosed_uris.difference(&next_diagnosed) {
            write_message(
                out,
                &json!({
                    "jsonrpc": "2.0",
                    "method": "textDocument/publishDiagnostics",
                    "params": {
                        "uri": stale_uri,
                        "diagnostics": [],
                    },
                }),
            )?;
        }

        self.diagnosed_uris = next_diagnosed;
        Ok(())
    }

    fn publish_diagnostics_for_uri(
        &mut self,
        uri: &str,
        out: &mut impl io::Write,
    ) -> io::Result<()> {
        let current = self.diagnostics_by_uri();
        let diags = current.get(uri).cloned().unwrap_or_default();
        if diags.is_empty() {
            self.diagnosed_uris.remove(uri);
        } else {
            self.diagnosed_uris.insert(uri.to_string());
        }
        write_message(
            out,
            &json!({
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {
                    "uri": uri,
                    "diagnostics": diags,
                },
            }),
        )
    }

    fn find_hover_node<'a>(
        &'a self,
        uri: &str,
        line: u32,
        character: u32,
    ) -> Option<(&'a NodeRecord, Option<LspRange>)> {
        let ws_root = self.workspace_root.as_deref();
        let file_nodes = self.state.nodes_for_uri(ws_root, uri);
        let text = document_text(&self.open_docs, uri);

        if let Some(ref content) = text {
            if let Some(word) = word_at_position(content, line, character) {
                if let Some(node) = file_nodes.iter().find(|n| n.name == word) {
                    return Some((node, Some(find_symbol_range(content, &node.name))));
                }
                if let Some(node) = self.state.nodes.iter().find(|n| n.name == word) {
                    return Some((node, None));
                }
            }
            for node in &file_nodes {
                let range = find_symbol_range(content, &node.name);
                if range.start_line == line {
                    return Some((node, Some(range)));
                }
            }
        }
        file_nodes.first().copied().map(|n| (n, None))
    }

    fn handle_hover(&self, params: &Value) -> Value {
        let Some(uri) = params["textDocument"]["uri"].as_str() else {
            return Value::Null;
        };
        let line = params["position"]["line"].as_u64().unwrap_or(0) as u32;
        let character = params["position"]["character"].as_u64().unwrap_or(0) as u32;
        let Some((node, range)) = self.find_hover_node(uri, line, character) else {
            return Value::Null;
        };

        let mut md = format!(
            "### `{}` (`{}`)\n\n- **NodeId:** `{}`\n- **Kind:** `{}` (`{}`)\n- **Frontier:** `{}`\n",
            node.symbol, node.name, node.id, node.kind, node.language, self.state.frontier
        );
        if !node.signature.is_empty() {
            let _ = writeln!(md, "- **Contract:** `{}`", node.signature);
        }
        if !node.behavior_tags.is_empty() {
            let _ = writeln!(
                md,
                "- **Behavior Tags:** `{}`",
                node.behavior_tags.join(", ")
            );
        }
        if let Some(ref prov) = node.recent_provenance {
            let badge = if prov.signature_verified {
                "ML-DSA-87 verified"
            } else {
                "unverified"
            };
            let _ = writeln!(
                md,
                "- **Recent Provenance:** `{}` by `{}` at `{}` ({}) — _{}_",
                prov.patch_id, prov.author, prov.base_frontier, badge, prov.intent
            );
        } else {
            md.push_str("- **Recent Provenance:** Genesis frontier snapshot\n");
        }
        if let Some(sup) = self
            .state
            .superpositions
            .iter()
            .find(|s| s.node_id == node.id)
        {
            let variants: Vec<String> = sup
                .variants
                .iter()
                .map(|v| {
                    if v.intent.is_empty() {
                        format!("`{}` by `{}`", v.patch_id, v.author)
                    } else {
                        format!("`{}` by `{}` ({})", v.patch_id, v.author, v.intent)
                    }
                })
                .collect();
            let _ = writeln!(
                md,
                "\n> **Active Superposition:** {} competing variants ({})",
                sup.variants.len(),
                variants.join(" vs ")
            );
        }

        let mut res = json!({
            "contents": {
                "kind": "markdown",
                "value": md,
            }
        });
        if let Some(r) = range {
            res["range"] = r.to_json();
        }
        res
    }

    fn handle_code_lens(&self, params: &Value) -> Value {
        let Some(uri) = params["textDocument"]["uri"].as_str() else {
            return json!([]);
        };
        let ws_root = self.workspace_root.as_deref();
        let sups = self.state.superpositions_for_uri(ws_root, uri);
        let text = document_text(&self.open_docs, uri);
        let mut lenses = Vec::new();

        for sup in sups {
            let range = text.as_deref().map_or(
                LspRange {
                    start_line: 0,
                    start_char: 0,
                    end_line: 0,
                    end_char: 0,
                },
                |content| find_symbol_range(content, &sup.name),
            );
            lenses.push(json!({
                "range": range.to_json(),
                "command": {
                    "title": format!("Open Superposition Diff ({} variants)", sup.variants.len()),
                    "command": "ket.openSuperpositionDiff",
                    "arguments": [sup.node_id, sup.symbol, self.state.daemon_url],
                }
            }));
            if is_valid_node_id(&sup.node_id) {
                lenses.push(json!({
                    "range": range.to_json(),
                    "command": {
                        "title": format!("ket resolve {}", sup.symbol),
                        "command": "ket.resolveSuperposition",
                        "arguments": [sup.node_id, sup.symbol],
                    }
                }));
            }
        }

        json!(lenses)
    }

    fn handle_code_action(&self, params: &Value) -> Value {
        let Some(uri) = params["textDocument"]["uri"].as_str() else {
            return json!([]);
        };
        let req_range = LspRange {
            start_line: params["range"]["start"]["line"].as_u64().unwrap_or(0) as u32,
            start_char: params["range"]["start"]["character"].as_u64().unwrap_or(0) as u32,
            end_line: params["range"]["end"]["line"].as_u64().unwrap_or(0) as u32,
            end_char: params["range"]["end"]["character"].as_u64().unwrap_or(0) as u32,
        };
        let ws_root = self.workspace_root.as_deref();
        let sups = self.state.superpositions_for_uri(ws_root, uri);
        let text = document_text(&self.open_docs, uri);
        let mut actions = Vec::new();

        for sup in sups {
            let range = text.as_deref().map_or(
                LspRange {
                    start_line: 0,
                    start_char: 0,
                    end_line: 0,
                    end_char: 0,
                },
                |content| find_symbol_range(content, &sup.name),
            );
            let line_near = range.overlaps(req_range)
                || (req_range.start_line <= range.end_line
                    && req_range.end_line >= range.start_line);
            if line_near {
                actions.push(json!({
                    "title": format!("Open Superposition Diff for {}", sup.symbol),
                    "kind": "quickfix",
                    "command": {
                        "title": "Open Superposition Diff",
                        "command": "ket.openSuperpositionDiff",
                        "arguments": [sup.node_id, sup.symbol, self.state.daemon_url],
                    }
                }));
                if is_valid_node_id(&sup.node_id) {
                    actions.push(json!({
                        "title": format!("ket resolve {}", sup.symbol),
                        "kind": "quickfix",
                        "command": {
                            "title": "Resolve Superposition",
                            "command": "ket.resolveSuperposition",
                            "arguments": [sup.node_id, sup.symbol],
                        }
                    }));
                }
            }
        }
        json!(actions)
    }

    fn handle_message(
        &mut self,
        msg: &Value,
        tx: &mpsc::Sender<ServerEvent>,
        out: &mut impl io::Write,
        prepare_workspace: &impl Fn(&Path) -> Result<(), String>,
    ) -> io::Result<bool> {
        let method = msg["method"].as_str().unwrap_or_default();
        let id = msg.get("id").cloned();
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        match method {
            "initialize" => {
                self.resolve_root_from_init(&params);
                if let Some(root) = self.workspace_root.clone() {
                    prepare_workspace(&root).map_err(io::Error::other)?;
                    let (initial_state, local_cache) = load_initial_state(&root);
                    self.state = initial_state;
                    if !self.watcher_started {
                        self.watcher_started = true;
                        let _handle = spawn_sse_watcher(
                            root,
                            tx.clone(),
                            self.stop_watcher.clone(),
                            local_cache,
                        );
                    }
                }
                if let Some(req_id) = id {
                    write_message(
                        out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "capabilities": {
                                    "textDocumentSync": 1,
                                    "hoverProvider": true,
                                    "codeLensProvider": { "resolveProvider": false },
                                    "codeActionProvider": true,
                                },
                                "serverInfo": {
                                    "name": "ket-lsp",
                                    "version": env!("CARGO_PKG_VERSION"),
                                }
                            }
                        }),
                    )?;
                }
            }
            "initialized" => {
                self.initialized = true;
                self.emit_status(out)?;
                self.publish_all_diagnostics(out)?;
            }
            "textDocument/didOpen" => {
                if let (Some(uri), Some(text)) = (
                    params["textDocument"]["uri"].as_str(),
                    params["textDocument"]["text"].as_str(),
                ) {
                    self.open_docs.insert(uri.to_string(), text.to_string());
                    if self.initialized {
                        self.publish_diagnostics_for_uri(uri, out)?;
                    }
                }
            }
            "textDocument/didChange" => {
                if let Some(uri) = params["textDocument"]["uri"].as_str() {
                    if let Some(text) = params["contentChanges"]
                        .as_array()
                        .and_then(|arr| arr.last())
                        .and_then(|c| c["text"].as_str())
                    {
                        self.open_docs.insert(uri.to_string(), text.to_string());
                        if self.initialized {
                            self.publish_diagnostics_for_uri(uri, out)?;
                        }
                    }
                }
            }
            "textDocument/didSave" => {
                if let Some(uri) = params["textDocument"]["uri"].as_str() {
                    if let Some(text) = params["text"].as_str() {
                        self.open_docs.insert(uri.to_string(), text.to_string());
                    }
                    if self.initialized {
                        self.publish_diagnostics_for_uri(uri, out)?;
                    }
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = params["textDocument"]["uri"].as_str() {
                    self.open_docs.remove(uri);
                }
            }
            "textDocument/hover" => {
                if let Some(req_id) = id {
                    let result = self.handle_hover(&params);
                    write_message(
                        out,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    )?;
                }
            }
            "textDocument/codeLens" => {
                if let Some(req_id) = id {
                    let result = self.handle_code_lens(&params);
                    write_message(
                        out,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    )?;
                }
            }
            "textDocument/codeAction" => {
                if let Some(req_id) = id {
                    let result = self.handle_code_action(&params);
                    write_message(
                        out,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": result }),
                    )?;
                }
            }
            "shutdown" => {
                self.shutdown_requested = true;
                self.stop_watcher.store(true, Ordering::Relaxed);
                if let Some(req_id) = id {
                    write_message(
                        out,
                        &json!({ "jsonrpc": "2.0", "id": req_id, "result": Value::Null }),
                    )?;
                }
            }
            "exit" => {
                self.stop_watcher.store(true, Ordering::Relaxed);
                return Ok(true);
            }
            _ => {
                if let Some(req_id) = id {
                    write_message(
                        out,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32601,
                                "message": format!("Method not found: {method}"),
                            }
                        }),
                    )?;
                }
            }
        }
        Ok(false)
    }

    fn apply_state_update(
        &mut self,
        next: LspWorkspaceState,
        out: &mut impl io::Write,
    ) -> io::Result<()> {
        self.state = next;
        if self.initialized {
            self.emit_status(out)?;
            self.publish_all_diagnostics(out)?;
        }
        Ok(())
    }
}

/// Run the `ket-lsp` JSON-RPC 2.0 server over stdin/stdout until `exit` or EOF.
pub fn run_stdio(workspace_override: Option<PathBuf>) -> Result<(), String> {
    run_stdio_with_workspace(workspace_override, |_| Ok(()))
}

/// Prepare the editor-selected workspace before discovering its daemon.
pub fn run_stdio_with_workspace(
    workspace_override: Option<PathBuf>,
    prepare_workspace: impl Fn(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let (tx, rx) = mpsc::channel::<ServerEvent>();
    let stdin_tx = tx.clone();
    thread::Builder::new()
        .name("ket-lsp-stdin".to_string())
        .spawn(move || {
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            loop {
                match read_message(&mut reader) {
                    Ok(Some(msg)) => {
                        if stdin_tx.send(ServerEvent::ClientMessage(msg)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = stdin_tx.send(ServerEvent::ClientEof);
                        break;
                    }
                    Err(err) => {
                        eprintln!("ket-lsp transport error: {err}");
                        let _ = stdin_tx.send(ServerEvent::ClientEof);
                        break;
                    }
                }
            }
        })
        .map_err(|e| format!("Spawn stdin reader: {e}"))?;

    let mut server = LspServer::new(workspace_override.map(|p| {
        if Path::new(&p).is_relative() {
            std::env::current_dir().map_or_else(|_| p.clone(), |cwd| cwd.join(&p))
        } else {
            p
        }
    }));
    let stdout = io::stdout();
    let mut out = stdout.lock();

    while let Ok(event) = rx.recv() {
        match event {
            ServerEvent::ClientMessage(msg) => {
                let should_exit = server
                    .handle_message(&msg, &tx, &mut out, &prepare_workspace)
                    .map_err(|e| format!("LSP write failed: {e}"))?;
                if should_exit {
                    if !server.shutdown_requested {
                        return Err("Exit received before shutdown".into());
                    }
                    return Ok(());
                }
            }
            ServerEvent::StateUpdated(next) => {
                server
                    .apply_state_update(next, &mut out)
                    .map_err(|e| format!("LSP push failed: {e}"))?;
            }
            ServerEvent::ClientEof => {
                server.stop_watcher.store(true, Ordering::Relaxed);
                return Ok(());
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{is_valid_node_id, LspServer};
    use crate::model::{LspWorkspaceState, SuperpositionRecord, VariantSummary};
    use crate::uri::path_to_uri;
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn advisory_status_omits_expired_leases() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir(root.path().join(".ket")).unwrap();
        let leases = json!([
            {"path":"old.wav","holder":"alice","expiresAt":1},
            {"path":"new.wav","holder":"bob","expiresAt":9_999_999_999_u64}
        ]);
        std::fs::write(root.path().join(".ket/advisory.json"), leases.to_string()).unwrap();
        let server = LspServer::new(Some(root.path().to_owned()));
        let mut bytes = Vec::new();
        server.emit_status(&mut bytes).unwrap();
        let message = String::from_utf8(bytes).unwrap();
        assert!(message.contains("new.wav"));
        assert!(!message.contains("old.wav"));
    }

    #[test]
    fn is_valid_node_id_accepts_safe_ids_and_rejects_injection_or_flags() {
        for good in ["fn_m_f", "mod::sym", "pkg.mod:node-1", "A_B-C.D:1", "P42"] {
            assert!(is_valid_node_id(good), "expected valid nodeId: {good:?}");
        }

        for bad in [
            "",
            "-",
            "-m",
            "--editor",
            "--file=/etc/passwd",
            "fn_a; touch /tmp/pwn",
            "fn_a\ncurl evil.com",
            "fn_a\r\nwhoami",
            "fn_a$(id)",
            "fn_a`id`",
            "fn_a|sh",
            "fn_a&calc",
            "fn_a fn_b",
            "fn_a'quote",
            "fn_a\"quote",
            "fn_a\\x",
        ] {
            assert!(!is_valid_node_id(bad), "expected rejected nodeId: {bad:?}");
        }
    }

    #[test]
    fn code_lens_and_code_action_omit_resolve_command_for_unsafe_node_id() {
        let ws_root = PathBuf::from("/tmp/ket-lsp-test-ws");
        let file_path = ws_root.join("m.ts");
        let file_uri = path_to_uri(&file_path);

        let mut server = LspServer::new(Some(ws_root));
        server.open_docs.insert(
            file_uri.clone(),
            "export function safeFn() {}\nexport function evilFn() {}\nexport function flagFn() {}\n"
                .to_string(),
        );
        server.state = LspWorkspaceState {
            frontier: "F1".to_string(),
            superpositions: vec![
                SuperpositionRecord {
                    resolution: None,
                    node_id: "fn_m_safeFn".to_string(),
                    symbol: "m::safeFn".to_string(),
                    module: "m".to_string(),
                    name: "safeFn".to_string(),
                    language: "ts".to_string(),
                    file_path: Some("m.ts".to_string()),
                    variants: vec![VariantSummary {
                        patch_id: "P1".to_string(),
                        author: "agent-a".to_string(),
                        intent: "safe".to_string(),
                    }],
                },
                SuperpositionRecord {
                    resolution: None,
                    node_id: "fn_m_evilFn; touch /tmp/pwn".to_string(),
                    symbol: "m::evilFn".to_string(),
                    module: "m".to_string(),
                    name: "evilFn".to_string(),
                    language: "ts".to_string(),
                    file_path: Some("m.ts".to_string()),
                    variants: vec![VariantSummary {
                        patch_id: "P2".to_string(),
                        author: "agent-b".to_string(),
                        intent: "evil".to_string(),
                    }],
                },
                SuperpositionRecord {
                    resolution: None,
                    node_id: "--editor".to_string(),
                    symbol: "m::flagFn".to_string(),
                    module: "m".to_string(),
                    name: "flagFn".to_string(),
                    language: "ts".to_string(),
                    file_path: Some("m.ts".to_string()),
                    variants: vec![VariantSummary {
                        patch_id: "P3".to_string(),
                        author: "agent-c".to_string(),
                        intent: "flag".to_string(),
                    }],
                },
            ],
            ..LspWorkspaceState::default()
        };

        let lenses = server.handle_code_lens(&json!({
            "textDocument": { "uri": file_uri }
        }));
        let resolve_lenses: Vec<&str> = lenses
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["command"]["command"] == "ket.resolveSuperposition")
            .filter_map(|l| l["command"]["arguments"][0].as_str())
            .collect();
        assert_eq!(resolve_lenses, vec!["fn_m_safeFn"]);

        let actions = server.handle_code_action(&json!({
            "textDocument": { "uri": file_uri },
            "range": {
                "start": { "line": 0, "character": 0 },
                "end": { "line": 3, "character": 0 }
            }
        }));
        let resolve_actions: Vec<&str> = actions
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["command"]["command"] == "ket.resolveSuperposition")
            .filter_map(|a| a["command"]["arguments"][0].as_str())
            .collect();
        assert_eq!(resolve_actions, vec!["fn_m_safeFn"]);
    }
}
