//! Private, symlink-safe recoverable draft persistence for foreground MCP sessions.

use super::state::Snapshot;
use crate::workspace::{classify_node_meta_read_access, resolve_symbol_alias, NodeReadAccess};
use ket_crypto::persistence::write_private;
use ket_crypto::CapabilityPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Schema version for persisted `.ket/mcp-drafts/*.json` records.
pub const MCP_DRAFTS_SCHEMA_VERSION: u32 = 1;

const DRAFTS_DIR_NAME: &str = "mcp-drafts";
const MAX_STORED_DRAFTS: usize = 64;

const STRIPPED_ARGUMENT_KEYS: &[&str] = &[
    "actorId",
    "authorization",
    "bindingContextCache",
    "bindingContextVersion",
    "cert",
    "certRef",
    "clientSignature",
    "depsSignature",
    "expectedPatchDigest",
    "expectedPatchId",
    "includeBindingContext",
    "nonce",
    "prepareOnly",
    "privateKeyB64",
    "readSignature",
    "reconcileOnly",
    "signature",
    "token",
];

/// Lifecycle state of a recoverable MCP edit or check draft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpDraftStatus {
    Prepared,
    InFlight,
    Checked,
    Failed,
    Cancelled,
    Interrupted,
}

impl McpDraftStatus {
    const fn is_active(self) -> bool {
        matches!(self, Self::Prepared | Self::InFlight)
    }
}

/// Durable, credential-redacted MCP draft captured in `.ket/mcp-drafts/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDraftRecord {
    pub schema_version: u32,
    pub draft_id: String,
    pub session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    pub tool: String,
    pub status: McpDraftStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
    pub arguments: Value,
}

/// Reconciled view of a recoverable draft exposed via `ket://drafts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpDraftView {
    #[serde(flatten)]
    pub record: McpDraftRecord,
    pub already_committed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_patch_id: Option<String>,
}

fn drafts_dir(store_root: &Path) -> Result<PathBuf, String> {
    let ket_dir = store_root.join(".ket");
    if let Ok(meta) = fs::symlink_metadata(&ket_dir) {
        if meta.file_type().is_symlink() {
            return Err("Refusing symlinked .ket directory".into());
        }
    }
    let dir = ket_dir.join(DRAFTS_DIR_NAME);
    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err("Refusing unsafe .ket/mcp-drafts directory".into());
        }
    }
    Ok(dir)
}

fn ensure_drafts_dir(store_root: &Path) -> Result<PathBuf, String> {
    let dir = drafts_dir(store_root)?;
    ket_crypto::persistence::ensure_directory(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn short_digest(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    hex::encode(&digest[..8])
}

/// Return `true` when `tool` with `args` carries an edit or resolution candidate worth preserving.
pub(super) fn is_draft_worthy_tool_call(tool: &str, args: &Value) -> bool {
    if args["reconcileOnly"].as_bool() == Some(true) {
        return false;
    }
    match tool {
        "ket_land" | "ket_edit" | "ket_resolve" | "ket_resolve_superposition" => true,
        "ket_check" => ["code", "edits", "patch", "changes"]
            .iter()
            .any(|field| args.get(*field).is_some_and(|v| !v.is_null())),
        _ => false,
    }
}

/// Strip credentials, signatures, and protocol-internal fields before persisting a draft.
pub fn sanitize_draft_arguments(args: &Value) -> Value {
    let Some(obj) = args.as_object() else {
        return json!({});
    };
    let mut clean = Map::new();
    for (key, value) in obj {
        if STRIPPED_ARGUMENT_KEYS.contains(&key.as_str()) {
            continue;
        }
        clean.insert(key.clone(), value.clone());
    }
    Value::Object(clean)
}

fn compute_target_key(args: &Value) -> Option<String> {
    let mut parts = BTreeSet::new();
    for field in ["nodeId", "symbol", "file", "module"] {
        if let Some(v) = args
            .get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.insert(format!("{field}:{v}"));
        }
    }
    if let Some(changes) = args.get("changes").and_then(Value::as_array) {
        for item in changes {
            for field in ["nodeId", "symbol", "file", "module"] {
                if let Some(v) = item
                    .get(field)
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    parts.insert(format!("{field}:{v}"));
                }
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.into_iter().collect::<Vec<_>>().join(","))
    }
}

fn draft_file_path(dir: &Path, draft_id: &str) -> Result<PathBuf, String> {
    if draft_id.is_empty()
        || !draft_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Invalid MCP draft identifier".into());
    }
    let path = dir.join(format!("{draft_id}.json"));
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err("Refusing unsafe MCP draft file".into());
        }
    }
    Ok(path)
}

fn read_draft_file(path: &Path) -> Option<McpDraftRecord> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    let record: McpDraftRecord = serde_json::from_slice(&bytes).ok()?;
    if record.schema_version != MCP_DRAFTS_SCHEMA_VERSION {
        return None;
    }
    Some(record)
}

fn read_all_drafts_raw(store_root: &Path) -> Result<Vec<McpDraftRecord>, String> {
    let dir = drafts_dir(store_root)?;
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut records = Vec::new();
    let entries = fs::read_dir(&dir).map_err(|e| format!("Read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Some(record) = read_draft_file(&path) {
            records.push(record);
        }
    }
    records.sort_by(|a, b| {
        b.updated_at
            .cmp(&a.updated_at)
            .then_with(|| a.draft_id.cmp(&b.draft_id))
    });
    Ok(records)
}

fn prune_old_drafts(store_root: &Path) {
    let Ok(dir) = drafts_dir(store_root) else {
        return;
    };
    let Ok(records) = read_all_drafts_raw(store_root) else {
        return;
    };
    if records.len() <= MAX_STORED_DRAFTS {
        return;
    }
    let mut terminal: Vec<&McpDraftRecord> =
        records.iter().filter(|r| !r.status.is_active()).collect();
    terminal.sort_by(|a, b| {
        a.updated_at
            .cmp(&b.updated_at)
            .then_with(|| a.draft_id.cmp(&b.draft_id))
    });
    let excess = records.len().saturating_sub(MAX_STORED_DRAFTS);
    for victim in terminal.into_iter().take(excess) {
        if let Ok(path) = draft_file_path(&dir, &victim.draft_id) {
            let _ = fs::remove_file(path);
        }
    }
}

/// Derive a deterministic draft identifier for a tool call within `session_id`.
pub(super) fn draft_id_for_call(session_id: &str, tool: &str, args: &Value) -> String {
    if let Some(op_id) = args
        .get("operationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return format!("op-{}", short_digest(op_id));
    }
    let target = compute_target_key(args).unwrap_or_else(|| "default".to_owned());
    let key = format!("{session_id}:{tool}:{target}");
    format!("sess-{}", short_digest(&key))
}

/// Persist or update a recoverable draft atomically with private file permissions.
pub(super) fn save_draft(
    store_root: &Path,
    session_id: &str,
    tool: &str,
    args: &Value,
    status: McpDraftStatus,
    base_frontier: Option<String>,
    reason: Option<String>,
) -> Result<McpDraftRecord, String> {
    let dir = ensure_drafts_dir(store_root)?;
    let draft_id = draft_id_for_call(session_id, tool, args);
    let path = draft_file_path(&dir, &draft_id)?;
    let now = crate::workspace::unix_now_secs();
    let existing = read_draft_file(&path);
    let actor_id = args
        .get("actorId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.as_ref().and_then(|r| r.actor_id.clone()));
    let operation_id = args
        .get("operationId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.as_ref().and_then(|r| r.operation_id.clone()));
    let target_key =
        compute_target_key(args).or_else(|| existing.as_ref().and_then(|r| r.target_key.clone()));
    let sanitized_args = sanitize_draft_arguments(args);
    let record = McpDraftRecord {
        schema_version: MCP_DRAFTS_SCHEMA_VERSION,
        draft_id,
        session_id: session_id.to_owned(),
        actor_id,
        tool: tool.to_owned(),
        status,
        base_frontier: base_frontier
            .or_else(|| existing.as_ref().and_then(|r| r.base_frontier.clone())),
        operation_id,
        target_key,
        reason,
        created_at: existing.as_ref().map_or(now, |r| r.created_at),
        updated_at: now,
        arguments: sanitized_args,
    };
    let bytes = serde_json::to_vec_pretty(&record).map_err(|e| e.to_string())?;
    write_private(&path, &bytes, true)?;
    prune_old_drafts(store_root);
    Ok(record)
}

/// Remove a specific draft and any matching session `Checked` draft for the same target.
pub(super) fn retire_draft(
    store_root: &Path,
    session_id: &str,
    draft_id: &str,
    target_key: Option<&str>,
) {
    let Ok(dir) = drafts_dir(store_root) else {
        return;
    };
    if let Ok(path) = draft_file_path(&dir, draft_id) {
        let _ = fs::remove_file(path);
    }
    if let Some(target) = target_key {
        if let Ok(records) = read_all_drafts_raw(store_root) {
            for rec in records {
                if rec.session_id == session_id
                    && rec.status == McpDraftStatus::Checked
                    && rec.target_key.as_deref() == Some(target)
                {
                    if let Ok(path) = draft_file_path(&dir, &rec.draft_id) {
                        let _ = fs::remove_file(path);
                    }
                }
            }
        }
    }
}

/// Mark any still-active (`Prepared` / `InFlight`) drafts owned by `session_id` as `Interrupted`
/// so they remain recoverable after EOF or abrupt disconnect.
pub(super) fn mark_session_drafts_interrupted(
    store_root: &Path,
    session_id: &str,
    reason: &str,
) -> Result<usize, String> {
    let dir = drafts_dir(store_root)?;
    if !dir.exists() {
        return Ok(0);
    }
    let records = read_all_drafts_raw(store_root)?;
    let now = crate::workspace::unix_now_secs();
    let mut updated = 0usize;
    for mut rec in records {
        if rec.session_id == session_id && rec.status.is_active() {
            rec.status = McpDraftStatus::Interrupted;
            rec.reason = Some(reason.to_owned());
            rec.updated_at = now;
            let path = draft_file_path(&dir, &rec.draft_id)?;
            let bytes = serde_json::to_vec_pretty(&rec).map_err(|e| e.to_string())?;
            write_private(&path, &bytes, true)?;
            updated += 1;
        }
    }
    Ok(updated)
}

/// List all raw recoverable drafts stored under `<store_root>/.ket/mcp-drafts/`.
pub fn list_stored_drafts(store_root: &Path) -> Result<Vec<McpDraftRecord>, String> {
    read_all_drafts_raw(store_root)
}

/// Remove a recoverable draft by identifier from `<store_root>/.ket/mcp-drafts/`.
pub fn remove_stored_draft(store_root: &Path, draft_id: &str) -> Result<bool, String> {
    let dir = drafts_dir(store_root)?;
    let path = draft_file_path(&dir, draft_id)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(format!("Remove draft {draft_id}: {err}")),
    }
}

fn argument_target_visible(
    view: &Snapshot,
    item: &Value,
    policy: &CapabilityPolicy,
) -> bool {
    if let Some(module) = item
        .get("module")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !policy.allows_read_module(module) {
            return false;
        }
    }
    for key in ["nodeId", "symbol"] {
        if let Some(raw) = item
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if let Some(nid) = resolve_symbol_alias(&view.graph, raw) {
                if let Some(meta) = view.graph.get_node_meta(&nid) {
                    if classify_node_meta_read_access(&meta, Some(policy))
                        == NodeReadAccess::Denied
                    {
                        return false;
                    }
                }
            } else if let Some((module, _)) = raw.split_once("::") {
                if !policy.allows_read_module(module) {
                    return false;
                }
            }
        }
    }
    if let Some(file) = item
        .get("file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let (_, nodes) = ket_lang::surgical::resolve_file_nodes(&view.graph, file);
        if nodes.is_empty() {
            if let Some(lang) = ket_lang::surgical::infer_file_language(file) {
                let inferred = ket_lang::surgical::infer_module_name(file, lang);
                if !policy.allows_read_module(&inferred) {
                    return false;
                }
            }
        } else if nodes.iter().any(|n| {
            view.graph.get_node_meta(&n.id).is_some_and(|meta| {
                classify_node_meta_read_access(&meta, Some(policy)) == NodeReadAccess::Denied
            })
        }) {
            return false;
        }
    }
    true
}

fn draft_visible_to_caller(
    view: &Snapshot,
    draft: &McpDraftRecord,
    caller_actor_id: Option<&str>,
    policy: Option<&CapabilityPolicy>,
) -> bool {
    if let Some(caller) = caller_actor_id {
        if let Some(owner) = draft.actor_id.as_deref() {
            if owner != caller {
                return false;
            }
        }
    }
    if let Some(pol) = policy {
        if !argument_target_visible(view, &draft.arguments, pol) {
            return false;
        }
        if let Some(changes) = draft.arguments.get("changes").and_then(Value::as_array) {
            if changes
                .iter()
                .any(|item| !argument_target_visible(view, item, pol))
            {
                return false;
            }
        }
    }
    true
}

fn find_committed_patch_for_operation(view: &Snapshot, operation_id: &str) -> Option<String> {
    view.patch_meta
        .iter()
        .find(|(patch_id, (_, corr))| {
            !view.excised.contains(*patch_id)
                && corr
                    .metadata
                    .get("ket.operationId")
                    .map(String::as_str)
                    == Some(operation_id)
        })
        .map(|(patch_id, _)| patch_id.clone())
}

/// Read recoverable drafts reconciled against `view` and filtered by caller identity/policy.
pub(super) fn read_drafts_payload(
    view: &Snapshot,
    caller_actor_id: Option<&str>,
    policy: Option<&CapabilityPolicy>,
) -> Result<Value, String> {
    let raw = read_all_drafts_raw(&view.store_root)?;
    let mut visible = Vec::new();
    for record in raw {
        if !draft_visible_to_caller(view, &record, caller_actor_id, policy) {
            continue;
        }
        let committed_patch_id = record
            .operation_id
            .as_deref()
            .and_then(|op| find_committed_patch_for_operation(view, op));
        let already_committed = committed_patch_id.is_some();
        visible.push(McpDraftView {
            record,
            already_committed,
            committed_patch_id,
        });
    }
    Ok(json!({
        "frontier": view.frontier,
        "count": visible.len(),
        "drafts": visible,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_strips_credentials_and_signatures_only() {
        let raw = json!({
            "actorId": "alice",
            "cert": { "certId": "c1" },
            "certRef": { "certId": "c1", "certDigest": "abc" },
            "clientSignature": "sig-secret",
            "readSignature": "rsig",
            "privateKeyB64": "top-secret",
            "prepareOnly": true,
            "symbol": "pricing::price",
            "code": "def price():\n    return 42\n",
            "intent": "Update price",
            "operationId": "op-123"
        });
        let clean = sanitize_draft_arguments(&raw);
        assert!(clean.get("actorId").is_none());
        assert!(clean.get("cert").is_none());
        assert!(clean.get("certRef").is_none());
        assert!(clean.get("clientSignature").is_none());
        assert!(clean.get("readSignature").is_none());
        assert!(clean.get("privateKeyB64").is_none());
        assert!(clean.get("prepareOnly").is_none());
        assert_eq!(clean["symbol"], "pricing::price");
        assert_eq!(clean["intent"], "Update price");
        assert_eq!(clean["operationId"], "op-123");
    }

    #[test]
    fn draft_lifecycle_persists_interrupts_and_retires_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let args = json!({
            "actorId": "alice",
            "cert": { "certId": "secret-cert" },
            "symbol": "m::price",
            "code": "def price():\n    return 7\n",
            "operationId": "op_alice_1",
            "prepareOnly": true
        });
        let staged = save_draft(
            tmp.path(),
            "sess-1",
            "ket_land",
            &args,
            McpDraftStatus::Prepared,
            Some("F0".into()),
            None,
        )
        .unwrap();
        assert_eq!(staged.status, McpDraftStatus::Prepared);
        assert_eq!(staged.actor_id.as_deref(), Some("alice"));
        assert!(staged.arguments.get("cert").is_none());

        let interrupted =
            mark_session_drafts_interrupted(tmp.path(), "sess-1", "EOF disconnect").unwrap();
        assert_eq!(interrupted, 1);
        let listed = list_stored_drafts(tmp.path()).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].status, McpDraftStatus::Interrupted);
        assert_eq!(listed[0].reason.as_deref(), Some("EOF disconnect"));

        retire_draft(
            tmp.path(),
            "sess-1",
            &staged.draft_id,
            staged.target_key.as_deref(),
        );
        assert!(list_stored_drafts(tmp.path()).unwrap().is_empty());
    }
}
