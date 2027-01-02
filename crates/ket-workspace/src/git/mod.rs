//! Bidirectional Git bridge with fail-closed public-surface export boundary, pre-commit
//! redaction/leak gate, and configurable `BlobRef` size policies.

mod reconcile;
pub(crate) use reconcile::align_with_registry;
mod transport;

use crate::KetWorkspaceServer;
use ket_core::{
    hash_contract, is_restricted_export_path, node_confidentiality_level, BodyOnlyExportPolicy,
    ConfidentialityLevel, GitBlobManifest, GitBlobManifestEntry, GitExportPolicy, GraphOp,
    NodeKind, OversizedBlobMode, RedactionRegistry, SecretEnvelopeAad, SemanticGraph,
    PRIVATE_LENS_DIR_PREFIX, PRIVATE_LENS_MODULE_PREFIX, SECRET_ENVELOPE_ALGORITHM,
};
use ket_crypto::{
    decrypt_body_only_node, decrypt_opaque_node, decrypt_secret_value, ActorEncryptionKeyPair,
};
use ket_lang::StorageCodecRegistry;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use transport::{Git, GitBlobContent};

type Result<T> = std::result::Result<T, String>;

/// Deterministic filename written when `OversizedBlobMode::SkipWithManifest` omits oversized blobs.
pub const GIT_BLOB_MANIFEST_FILE: &str = ".ket-blob-manifest.json";

/// Runtime options controlling `git-export` and `git-sync` public-surface policy and leak checks.
#[derive(Debug, Clone, Default)]
pub struct GitExportOptions {
    pub policy: GitExportPolicy,
    pub extra_redaction: Option<RedactionRegistry>,
    pub local_encryption_key: Option<ActorEncryptionKeyPair>,
    pub projection_mode: ket_core::ProjectionMode,
    pub canonical_projection: Option<ket_core::CanonicalProjectionConfig>,
}

impl GitExportOptions {
    /// Construct export options initialized from a [`GitExportPolicy`] in default preserved mode.
    pub const fn from_policy(policy: GitExportPolicy) -> Self {
        Self {
            policy,
            extra_redaction: None,
            local_encryption_key: None,
            projection_mode: ket_core::ProjectionMode::Preserved,
            canonical_projection: None,
        }
    }

    /// Select an explicit [`ket_core::ProjectionMode`] (`Preserved` or `Canonical`).
    pub const fn with_projection_mode(mut self, mode: ket_core::ProjectionMode) -> Self {
        self.projection_mode = mode;
        self
    }

    /// Override the project canonical projection configuration for canonical exports.
    pub fn with_canonical_projection(
        mut self,
        config: ket_core::CanonicalProjectionConfig,
    ) -> Self {
        self.canonical_projection = Some(config);
        self
    }
}

fn io(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn check_path(path: &str) -> Result<()> {
    ket_core::validate_relative_path(path)
        .map_err(|e| format!("unsafe or reserved Git path {path}: {e}"))
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Cursor {
    sha: String,
    frontier: String,
    graph: SemanticGraph,
    /// Exact local contracts retained by body-only imports of reformatted signatures.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retained_contracts: BTreeMap<String, ket_core::Contract>,
    /// Digests of raw and formatted bytes in this Git tree, outside the graph.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    formatted: BTreeMap<String, (String, String)>,
}

impl Cursor {
    fn path(ws: &KetWorkspaceServer, dir: &Path) -> Result<PathBuf> {
        let name = hex::encode(Sha384::digest(
            dir.canonicalize()
                .map_err(io)?
                .as_os_str()
                .as_encoded_bytes(),
        ));
        Ok(ws.store_root.join(".ket").join(format!("git-{name}.json")))
    }

    fn read(ws: &KetWorkspaceServer, dir: &Path) -> Result<Self> {
        let path = Self::path(ws, dir)?;
        if !path.try_exists().map_err(io)? {
            return Ok(Self {
                sha: String::new(),
                frontier: "F0".into(),
                graph: ws.genesis_graph.clone(),
                retained_contracts: BTreeMap::new(),
                formatted: BTreeMap::new(),
            });
        }
        let mut cursor: Self = ket_crypto::schema::read(&path)?;
        if !matches!(cursor.sha.len(), 40 | 64)
            || !cursor.sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid Git cursor".into());
        }
        cursor.graph = cursor.graph.with_store_root(&ws.store_root);
        Ok(cursor)
    }

    fn save(&self, ws: &KetWorkspaceServer, dir: &Path) -> Result<()> {
        let path = Self::path(ws, dir)?;
        crate::write_atomic(&path, ket_crypto::schema::encode(self)?.as_bytes())
    }
}

fn integrity(ws: &KetWorkspaceServer) -> Result<()> {
    let report = ws.log.verify_integrity(Some(&ws.keys));
    if !report.ok {
        return Err(report.errors.join("\n"));
    }
    if !ws.repo.pending_patches.is_empty() {
        return Err(format!(
            "resolve pending Ket patches before Git sync: {:?}",
            ws.repo
                .pending_patches
                .iter()
                .map(|p| &p.id)
                .collect::<Vec<_>>()
        ));
    }
    Ok(())
}

fn verify(ws: &KetWorkspaceServer) -> Result<()> {
    integrity(ws)?;
    let witnesses = ws.repo.registered_witnesses.to_vec();
    let result = ws.verify_graph(&ws.repo.graph, &witnesses);
    if !result.ok {
        return Err(format!(
            "Frontier verification failed: {:?}",
            result.type_errors
        ));
    }
    Ok(())
}

fn build_public_surface_graph(
    graph: &SemanticGraph,
    policy: &GitExportPolicy,
) -> (SemanticGraph, Vec<(String, ket_core::BlobRef)>) {
    let mut public_nodes = Vec::new();
    let mut blob_assets = Vec::new();

    for node in graph.nodes.values() {
        let level = node_confidentiality_level(node);
        if level.is_restricted_target() {
            continue;
        }
        if node.kind.is_secret() {
            continue;
        }
        if level == ConfidentialityLevel::BodyOnly
            && policy.body_only_policy == BodyOnlyExportPolicy::Omit
        {
            continue;
        }
        if let Some(ref fp) = node.file_path {
            if is_restricted_export_path(fp) {
                continue;
            }
        }
        if node.kind == NodeKind::Asset {
            let rel = node.file_path.as_deref().unwrap_or(&node.name);
            if is_restricted_export_path(rel) {
                continue;
            }
            if let Some(ref blob_ref) = node.blob_ref {
                blob_assets.push((rel.to_string(), (**blob_ref).clone()));
                continue;
            }
        }
        public_nodes.push(node.clone());
    }

    blob_assets.sort_by(|a, b| a.0.cmp(&b.0));
    let mut filtered = SemanticGraph::new(public_nodes);
    if let Some(root) = graph.project_root() {
        filtered = filtered.with_project_root(root);
    }
    if let Some(store) = graph.store_root() {
        filtered = filtered.with_store_root(store);
    }
    (filtered, blob_assets)
}

fn format_git_lfs_v1_pointer(sha256_hex: &str, byte_len: u64) -> String {
    format!("version https://git-lfs.github.com/spec/v1\noid sha256:{sha256_hex}\nsize {byte_len}\n")
}

fn project_public_surface(
    ws: &KetWorkspaceServer,
    graph: &SemanticGraph,
    policy: &GitExportPolicy,
    enforce_blob_policy: bool,
) -> Result<BTreeMap<String, GitBlobContent>> {
    let options = GitExportOptions::from_policy(policy.clone());
    project_public_surface_typed(ws, graph, &options, enforce_blob_policy)
        .map_err(crate::error::WorkspaceError::into_message)
}

fn project_public_surface_typed(
    ws: &KetWorkspaceServer,
    graph: &SemanticGraph,
    options: &GitExportOptions,
    enforce_blob_policy: bool,
) -> crate::error::WorkspaceResult<BTreeMap<String, GitBlobContent>> {
    use crate::error::WorkspaceError;

    let policy = &options.policy;
    let graph = graph.clone().with_store_root(&ws.store_root);
    let (public_graph, blob_assets) = build_public_surface_graph(&graph, policy);
    let dir = tempfile::tempdir().map_err(|e| WorkspaceError::from_io_error("Create git export temp dir", &e))?;
    let mut files = BTreeMap::new();

    for node in public_graph.nodes.values() {
        if let Some(path) = &node.file_path {
            check_path(path).map_err(WorkspaceError::integrity_error)?;
        } else {
            check_path(&node.module).map_err(WorkspaceError::integrity_error)?;
        }
    }

    let exported_paths = if options.projection_mode.is_canonical() {
        let canonical_cfg = ws
            .effective_canonical_projection_config(
                &public_graph,
                options.canonical_projection.as_ref(),
            )
            .map_err(WorkspaceError::from_legacy_message)?;
        let proj_opts = ket_core::CanonicalProjectionOptions::canonical(
            canonical_cfg,
            ket_core::CanonicalVisibilityContext::public(policy.body_only_policy),
        )
        .map_err(WorkspaceError::from_legacy_message)?;
        ws.registry
            .export_polyglot_graph_with_options(&public_graph, dir.path(), &proj_opts)
            .map_err(WorkspaceError::from_legacy_message)?
    } else {
        ws.registry
            .export_polyglot_graph(&public_graph, dir.path())
            .map_err(WorkspaceError::from_legacy_message)?
    };

    for file in exported_paths {
        let path = Path::new(&file);
        let rel = path
            .strip_prefix(dir.path())
            .map_err(|e| WorkspaceError::integrity_error(e.to_string()))?
            .to_str()
            .ok_or_else(|| WorkspaceError::integrity_error("invalid projection path"))?
            .replace('\\', "/");
        check_path(&rel).map_err(WorkspaceError::integrity_error)?;
        if is_restricted_export_path(&rel) {
            continue;
        }
        let bytes = fs::read(path)
            .map_err(|e| WorkspaceError::from_io_error("Read projected file", &e))?;
        files.insert(rel, GitBlobContent::Bytes(bytes));
    }

    if let Some(redacted_env) = ket_lang::render_redacted_env_projection(&graph) {
        files.insert(
            ".env.example".to_string(),
            GitBlobContent::Bytes(redacted_env.into_bytes()),
        );
    }

    let chunk_store = ws.object_store.chunk_store();
    let codecs = StorageCodecRegistry::default();
    let mut skipped_entries = Vec::new();

    for (rel, blob_ref) in blob_assets {
        check_path(&rel).map_err(WorkspaceError::integrity_error)?;
        blob_ref
            .validate()
            .map_err(WorkspaceError::integrity_error)?;
        if !enforce_blob_policy || blob_ref.byte_len <= policy.blob_policy.max_blob_bytes {
            if enforce_blob_policy {
                let manifest_hash = blob_ref.chunk_manifest.as_deref().ok_or_else(|| {
                    WorkspaceError::integrity_error(format!(
                        "BlobRef asset '{rel}' ({}) missing chunk_manifest",
                        blob_ref.sha512
                    ))
                })?;
                let manifest = chunk_store
                    .get_manifest_verified(manifest_hash)
                    .map_err(WorkspaceError::integrity_error)?;
                manifest
                    .verify_matches_blob_ref(manifest_hash, &blob_ref)
                    .map_err(WorkspaceError::integrity_error)?;
            }
            files.insert(rel, GitBlobContent::StreamBlob(blob_ref));
        } else {
            match policy.blob_policy.oversized_mode {
                OversizedBlobMode::FailClosed => {
                    return Err(WorkspaceError::resource_limit(format!(
                        "Git export rejected (fail-closed): BlobRef asset '{rel}' size {} bytes exceeds max_blob_bytes threshold of {} bytes",
                        blob_ref.byte_len, policy.blob_policy.max_blob_bytes
                    ))
                    .with_details(serde_json::json!({
                        "path": rel,
                        "byteLen": blob_ref.byte_len,
                        "maxBlobBytes": policy.blob_policy.max_blob_bytes,
                    })));
                }
                OversizedBlobMode::SkipWithManifest => {
                    skipped_entries.push(GitBlobManifestEntry {
                        path: rel,
                        sha512: blob_ref.sha512,
                        byte_len: blob_ref.byte_len,
                        media_type: blob_ref.media_type,
                        codec_id: blob_ref.codec_id,
                    });
                }
                OversizedBlobMode::GitLfsPointer => {
                    let (sha256_hex, streamed_len) = chunk_store
                        .compute_blob_sha256_streaming(&blob_ref, &codecs)
                        .map_err(WorkspaceError::integrity_error)?;
                    let pointer = format_git_lfs_v1_pointer(&sha256_hex, streamed_len);
                    files.insert(rel, GitBlobContent::Bytes(pointer.into_bytes()));
                }
            }
        }
    }

    if !skipped_entries.is_empty() {
        skipped_entries.sort_by(|a, b| a.path.cmp(&b.path));
        let manifest = GitBlobManifest {
            version: 1,
            max_blob_bytes: policy.blob_policy.max_blob_bytes,
            entries: skipped_entries,
        };
        let mut encoded = serde_json::to_string_pretty(&manifest)
            .map_err(|e| WorkspaceError::general(format!("Serialize {GIT_BLOB_MANIFEST_FILE}: {e}")))?;
        encoded.push('\n');
        files.insert(
            GIT_BLOB_MANIFEST_FILE.to_string(),
            GitBlobContent::Bytes(encoded.into_bytes()),
        );
    }

    Ok(files)
}

#[derive(Default)]
struct LeakGateContext {
    redaction: RedactionRegistry,
    opaque_paths: BTreeSet<String>,
    opaque_tokens: BTreeSet<String>,
    raw_body_only_snippets: Vec<String>,
    envelope_markers: BTreeSet<String>,
}

const fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_token_boundary(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(needle) {
        let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
        let right_idx = idx + needle.len();
        let right_ok = right_idx == bytes.len() || !is_ident_byte(bytes[right_idx]);
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

fn build_leak_gate_context(
    ws: &KetWorkspaceServer,
    graph: &SemanticGraph,
    options: &GitExportOptions,
) -> LeakGateContext {
    let mut ctx = LeakGateContext::default();
    ctx.redaction.merge(&ws.redaction_snapshot());
    if let Some(ref extra) = options.extra_redaction {
        ctx.redaction.merge(extra);
    }
    ctx.redaction.register_graph_opaque_nodes(graph);

    for ident in ctx.redaction.opaque_identifiers().clone() {
        if ident.contains('/') || ident.contains('.') {
            ctx.opaque_paths.insert(ident);
        } else if ident.len() >= 3 {
            ctx.opaque_tokens.insert(ident);
        }
    }

    for node in graph.nodes.values() {
        let level = node_confidentiality_level(node);
        if level.is_restricted_target() {
            ctx.opaque_tokens.insert(node.id.clone());
            if let Some(ref fp) = node.file_path {
                ctx.opaque_paths.insert(fp.to_string());
            }
        }
        if let Some(ref conf) = node.confidentiality {
            if conf.envelope.ciphertext_b64.len() >= 16 {
                ctx.envelope_markers
                    .insert(conf.envelope.ciphertext_b64.clone());
            }
            if conf.envelope.envelope_sha512.len() >= 32 {
                ctx.envelope_markers
                    .insert(conf.envelope.envelope_sha512.clone());
            }
        }
        if let Some(ref meta) = node.secret_metadata {
            for env in meta.encrypted_values.values() {
                if env.ciphertext_b64.len() >= 16 {
                    ctx.envelope_markers.insert(env.ciphertext_b64.clone());
                }
            }
        }
    }

    let enc_kp = options
        .local_encryption_key
        .clone()
        .or_else(|| ws.local_encryption_key().ok());
    if let Some(ref kp) = enc_kp {
        if let Ok(Some(manifest)) = ws.load_verified_keyring() {
            let workspace_id = ws.workspace_id();
            for node in graph.nodes.values() {
                if node.kind.is_secret() {
                    if let Some(ref meta) = node.secret_metadata {
                        for env in meta.encrypted_values.values() {
                            if let Ok(dek) = manifest.unwrap_dek(&env.scope_id, env.dek_epoch, kp) {
                                let author_pk = ws.keys.get(&env.author);
                                let aad = SecretEnvelopeAad {
                                    workspace_id: workspace_id.clone(),
                                    node_id: node.id.clone(),
                                    scope_id: env.scope_id.clone(),
                                    dek_epoch: env.dek_epoch,
                                    contract_hash: hash_contract(&node.contract),
                                    author: env.author.clone(),
                                };
                                if let Ok(plain) = decrypt_secret_value(&dek, env, &aad, author_pk) {
                                    let is_sensitive = meta.value_kind
                                        == ket_core::SecretValueKind::Secret
                                        || (!meta.client_exposed
                                            && meta.default_value.as_deref()
                                                != std::str::from_utf8(&plain).ok());
                                    if is_sensitive {
                                        ctx.redaction.register_secret_bytes(&plain);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(ref conf) = node.confidentiality {
                    if let Ok(dek) =
                        manifest.unwrap_dek(&conf.scope_id, conf.envelope.dek_epoch, kp)
                    {
                        let author_pk = ws.keys.get(&conf.envelope.author);
                        match conf.mode {
                            ket_core::ConfidentialityMode::OpaqueScope => {
                                if let Ok(plain) =
                                    decrypt_opaque_node(node, &dek, &workspace_id, author_pk)
                                {
                                    ctx.opaque_tokens.insert(plain.id.clone());
                                    if plain.name.len() >= 3 {
                                        ctx.opaque_tokens.insert(plain.name.clone());
                                    }
                                    if plain.module.len() >= 3 {
                                        ctx.opaque_tokens.insert(plain.module.to_string());
                                    }
                                    if let Some(ref fp) = plain.file_path {
                                        ctx.opaque_paths.insert(fp.to_string());
                                    }
                                    let trimmed = plain.body.trim();
                                    if trimmed.len() >= 12 {
                                        ctx.raw_body_only_snippets.push(trimmed.to_string());
                                    }
                                }
                            }
                            ket_core::ConfidentialityMode::BodyOnly => {
                                if let Ok(plain) =
                                    decrypt_body_only_node(node, &dek, &workspace_id, author_pk)
                                {
                                    let trimmed = plain.body.trim();
                                    if trimmed.len() >= 12 {
                                        ctx.raw_body_only_snippets.push(trimmed.to_string());
                                    }
                                }
                            }
                            ket_core::ConfidentialityMode::Public => {}
                        }
                    }
                }
            }
        }
    }

    ctx
}

fn run_pre_commit_leak_gate(
    ws: &KetWorkspaceServer,
    graph: &SemanticGraph,
    files: &BTreeMap<String, GitBlobContent>,
    options: &GitExportOptions,
) -> Result<()> {
    let ctx = build_leak_gate_context(ws, graph, options);
    let secret_needles = ctx.redaction.expanded_secret_needles();

    for (path, content) in files {
        if is_restricted_export_path(path) {
            return Err(format!(
                "Pre-commit redaction gate blocked Git export (fail-closed): restricted path '{path}' cannot be exported"
            ));
        }
        for op_path in &ctx.opaque_paths {
            if !op_path.is_empty() && path.contains(op_path.as_str()) {
                return Err(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file path leaks an OpaqueScope/PrivateLens path (<REDACTED:opaque_scope>)"
                        .to_string(),
                );
            }
        }
        for tok in &ctx.opaque_tokens {
            if contains_token_boundary(path, tok) {
                return Err(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file path leaks an OpaqueScope/PrivateLens identifier (<REDACTED:opaque_scope>)"
                        .to_string(),
                );
            }
        }

        let GitBlobContent::Bytes(bytes) = content else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            continue;
        };

        let findings = ket_lang::scan_text_for_plaintext_secrets(path, text);
        if let Some(first) = findings.first() {
            return Err(format!(
                "Pre-commit redaction gate blocked Git export (fail-closed): {}",
                first.message
            ));
        }

        for needle in &secret_needles {
            if !needle.is_empty() && text.contains(needle.as_str()) {
                return Err(format!(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file '{path}' contains a decrypted secret value (<REDACTED:secret>)"
                ));
            }
        }

        for op_path in &ctx.opaque_paths {
            if !op_path.is_empty() && text.contains(op_path.as_str()) {
                return Err(format!(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file '{path}' leaks an OpaqueScope/PrivateLens path (<REDACTED:opaque_scope>)"
                ));
            }
        }

        for tok in &ctx.opaque_tokens {
            if contains_token_boundary(text, tok) {
                return Err(format!(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file '{path}' leaks an OpaqueScope/PrivateLens identifier (<REDACTED:opaque_scope>)"
                ));
            }
        }

        for snippet in &ctx.raw_body_only_snippets {
            if text.contains(snippet.as_str()) {
                return Err(format!(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file '{path}' contains a decrypted confidential BodyOnly/OpaqueScope body"
                ));
            }
        }

        for marker in &ctx.envelope_markers {
            if text.contains(marker.as_str()) {
                return Err(format!(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file '{path}' contains raw encrypted envelope ciphertext"
                ));
            }
        }

        for forbidden_marker in [
            SECRET_ENVELOPE_ALGORITHM,
            "\"mode\":\"body_only\"",
            "\"mode\":\"opaque_scope\"",
            PRIVATE_LENS_MODULE_PREFIX,
            PRIVATE_LENS_DIR_PREFIX,
        ] {
            if text.contains(forbidden_marker) {
                return Err(format!(
                    "Pre-commit redaction gate blocked Git export (fail-closed): exported file '{path}' contains restricted confidentiality/private-lens marker"
                ));
            }
        }
    }

    Ok(())
}

fn provenance(ws: &KetWorkspaceServer) -> String {
    format!(
        "ket frontier {}\n\nKet-Root: {}\nKet-Log-Tip: {}",
        ws.repo.frontier_id(),
        ws.repo.graph.merkle_root_hex(),
        ws.log.tip_hash()
    )
}

/// Compare canonical projections before invoking tools. The Git tree may already
/// contain formatted bytes, which must never be used as the semantic baseline.
fn format_changes(
    ws: &KetWorkspaceServer,
    before: &BTreeMap<String, GitBlobContent>,
    after: &mut BTreeMap<String, GitBlobContent>,
    digests: &mut BTreeMap<String, (String, String)>,
) -> Result<BTreeSet<String>> {
    digests.retain(|path, _| after.contains_key(path) && before.get(path) == after.get(path));
    let Some(fmt) = &ws.registry.formatters else {
        return Ok(BTreeSet::new());
    };
    let mut formatted = BTreeMap::new();
    for (path, data) in &*after {
        let GitBlobContent::Bytes(bytes) = data else {
            continue;
        };
        let Some(lang) = crate::workspace::lens::language(&ws.registry, path) else {
            continue;
        };
        if before.get(path) == Some(data) || !fmt.commands.contains_key(lang) {
            continue;
        }
        let output = fmt.format(
            Some(&ws.source_dir),
            lang,
            path,
            bytes,
            |config| match after.get(config) {
                Some(GitBlobContent::Bytes(data)) => Some(data.as_slice()),
                _ => None,
            },
        )?;
        if &output != bytes {
            digests.insert(
                path.clone(),
                (ket_lang::sha512_hex(bytes), ket_lang::sha512_hex(&output)),
            );
        }
        formatted.insert(path.clone(), GitBlobContent::Bytes(output));
    }
    let targets = formatted.keys().cloned().collect();
    after.extend(formatted);
    Ok(targets)
}

fn save_export(
    ws: &KetWorkspaceServer,
    git: &Git<'_>,
    sha: &str,
    formatted: BTreeMap<String, (String, String)>,
) -> Result<()> {
    Cursor {
        sha: sha.to_string(),
        frontier: ws.repo.frontier_id(),
        graph: ws.repo.graph.clone(),
        retained_contracts: BTreeMap::new(),
        formatted,
    }
    .save(ws, git.0)
}

/// Export the verified public-surface Frontier to a Git commit using the workspace's configured
/// [`GitExportPolicy`], failing closed on any secret, confidential-body, opaque-scope,
/// private-lens, or oversized-`BlobRef` violation before staging or creating any commit.
pub(crate) fn export(ws: &KetWorkspaceServer, dir: &Path) -> Result<(String, usize, bool)> {
    let options = GitExportOptions::from_policy(ws.git_export_policy.clone());
    export_with_options(ws, dir, &options)
}

/// Export the verified public-surface Frontier to a Git commit with explicit [`GitExportOptions`].
pub fn export_with_options(
    ws: &KetWorkspaceServer,
    dir: &Path,
    options: &GitExportOptions,
) -> Result<(String, usize, bool)> {
    export_with_options_typed(ws, dir, options).map_err(crate::error::WorkspaceError::into_message)
}

/// Export the verified public-surface Frontier to a Git commit with typed errors.
///
/// Maps resource limit, integrity, conflict, and stale-state failures directly to
/// [`crate::error::WorkspaceError`].
pub fn export_with_options_typed(
    ws: &KetWorkspaceServer,
    dir: &Path,
    options: &GitExportOptions,
) -> crate::error::WorkspaceResult<(String, usize, bool)> {
    use crate::error::WorkspaceError;

    let _lock = ws
        .lock_snapshot()
        .map_err(WorkspaceError::from_legacy_message)?;
    verify(ws).map_err(WorkspaceError::integrity_error)?;

    let mut files = project_public_surface_typed(ws, &ws.repo.graph, options, true)?;
    run_pre_commit_leak_gate(ws, &ws.repo.graph, &files, options)
        .map_err(WorkspaceError::permission_denied)?;

    fs::create_dir_all(dir)
        .map_err(|e| WorkspaceError::from_io_error("Create Git export directory", &e))?;
    let git = Git(dir);
    if !dir.join(".git").exists() {
        git.run(&["init"])
            .map_err(WorkspaceError::from_legacy_message)?;
    }
    if !git
        .run(&["status", "--porcelain", "--untracked-files=no"])
        .map_err(WorkspaceError::from_legacy_message)?
        .is_empty()
    {
        return Err(WorkspaceError::conflict(
            "Git index or tracked files are dirty",
        ));
    }
    let parent = git.run(&["rev-parse", "--verify", "HEAD"]).ok();
    let cursor = Cursor::read(ws, dir).map_err(WorkspaceError::from_legacy_message)?;
    if parent
        .as_ref()
        .is_some_and(|sha| !cursor.sha.is_empty() && *sha != cursor.sha)
    {
        return Err(WorkspaceError::stale_state(
            "Git HEAD moved; import before exporting",
        ));
    }
    let count = files.len();
    let checkout = parent
        .as_deref()
        .map(|sha| git.checkout(sha))
        .transpose()
        .map_err(WorkspaceError::from_legacy_message)?;
    let mut before = if cursor.sha.is_empty() {
        BTreeMap::new()
    } else {
        project_public_surface_typed(ws, &cursor.graph, options, false)?
    };
    if let Some(tree) = checkout.as_ref().filter(|_| {
        cursor.sha.is_empty()
            && !options.projection_mode.is_canonical()
            && ws.registry.formatters.is_some()
    }) {
        for (path, data) in &files {
            if let GitBlobContent::Bytes(bytes) = data {
                if tree.modes.contains_key(path)
                    && crate::workspace::lens::language(&ws.registry, path).is_some()
                    && fs::read(tree.dir.path().join(path))
                        .map_err(|e| WorkspaceError::from_io_error("Read Git checkout file", &e))?
                        == *bytes
                {
                    before.insert(path.clone(), data.clone());
                }
            }
        }
    }
    let mut formatted = cursor.formatted;
    if !options.projection_mode.is_canonical() {
        format_changes(ws, &before, &mut files, &mut formatted)
            .map_err(WorkspaceError::from_legacy_message)?;
    }
    let mut modes = BTreeMap::new();
    if let Some(checkout) = checkout {
        modes = checkout.modes;
        for (path, (raw, styled)) in &formatted {
            if let Some(GitBlobContent::Bytes(bytes)) = files.get_mut(path) {
                if modes.contains_key(path) && ket_lang::sha512_hex(bytes) == *raw {
                    let existing = fs::read(checkout.dir.path().join(path)).map_err(|e| {
                        WorkspaceError::from_io_error("Read formatted Git file", &e)
                    })?;
                    if ket_lang::sha512_hex(&existing) == *styled {
                        *bytes = existing;
                    }
                }
            }
        }
    }
    if !formatted.is_empty() {
        run_pre_commit_leak_gate(ws, &ws.repo.graph, &files, options)
            .map_err(WorkspaceError::permission_denied)?;
    }
    let mut changes = BTreeMap::new();
    for path in before.into_keys() {
        if !files.contains_key(&path) {
            changes.insert(path, None);
        }
    }
    for (path, data) in files {
        changes.insert(path, Some(data));
    }
    let sha = git
        .commit(
            parent.as_deref(),
            &modes,
            &changes,
            Some(ws.object_store.chunk_store()),
            &provenance(ws),
        )
        .map_err(WorkspaceError::from_legacy_message)?;
    if parent.as_ref() != Some(&sha) {
        git.run(&["merge", "--ff-only", &sha])
            .map_err(WorkspaceError::from_legacy_message)?;
    }
    save_export(ws, &git, &sha, formatted).map_err(WorkspaceError::from_legacy_message)?;
    Ok((sha, count, true))
}

fn reconcile_commit(ws: &mut KetWorkspaceServer, git: &Git<'_>, sha: String) -> Result<Cursor> {
    integrity(ws)?;
    let cursor = Cursor::read(ws, git.0)?;
    if cursor.sha == sha {
        return Ok(cursor);
    }
    if !cursor.sha.is_empty() {
        git.run(&["merge-base", "--is-ancestor", &cursor.sha, &sha])
            .map_err(|_| {
                format!(
                    "Git history diverged from {}; refusing to reset the import base",
                    cursor.sha
                )
            })?;
    }
    let checkout = git.checkout(&sha)?;
    let mut formatted = BTreeMap::new();
    if !cursor.formatted.is_empty() {
        let projected = project_public_surface(ws, &cursor.graph, &ws.git_export_policy, false)?;
        for (path, (raw, styled)) in cursor.formatted {
            let Some(GitBlobContent::Bytes(bytes)) = projected.get(&path) else {
                continue;
            };
            if checkout.modes.contains_key(&path) && ket_lang::sha512_hex(bytes) == raw {
                let target = checkout.dir.path().join(&path);
                if ket_lang::sha512_hex(&fs::read(&target).map_err(io)?) == styled {
                    fs::write(target, bytes).map_err(io)?;
                    formatted.insert(path, (raw, styled));
                }
            }
        }
    }
    let codecs = ket_lang::StorageCodecRegistry::default();
    let raw = ws
        .registry
        .ingest_polyglot_repo_with_store(
            checkout.dir.path(),
            Some(ws.object_store.chunk_store()),
            &codecs,
        )?
        .graph;
    let reserved = ws
        .log
        .entries
        .iter()
        .flat_map(|e| e.patch.mutates.iter())
        .filter_map(|op| match op {
            GraphOp::RemoveNode { node_id } => Some(node_id.clone()),
            _ => None,
        })
        .collect();
    let graph = reconcile::align_with_registry(&cursor.graph, &raw, &reserved, Some(&ws.registry));
    let mut delta = reconcile::delta_with_registry(
        &cursor.graph,
        &ws.repo.graph,
        &graph,
        Some(&ws.registry),
        &cursor.retained_contracts,
    )?;
    let mut retained_contracts = cursor.retained_contracts;
    for op in &delta.clean {
        match op {
            GraphOp::MutateBody { node_id, .. } => {
                if let (Some(local), Some(incoming)) =
                    (ws.repo.graph.get_node(node_id), graph.get_node(node_id))
                {
                    if local.contract == incoming.contract {
                        retained_contracts.remove(node_id);
                    } else {
                        retained_contracts.insert(node_id.clone(), local.contract.clone());
                    }
                }
            }
            GraphOp::ChangeContract { node_id, .. } | GraphOp::RemoveNode { node_id } => {
                retained_contracts.remove(node_id);
            }
            _ => {}
        }
    }
    let intent = format!(
        "git-import {sha} from {} @ {}",
        if cursor.sha.is_empty() {
            "genesis"
        } else {
            &cursor.sha
        },
        cursor.frontier
    );
    delta.conflicts.retain(|op| {
        !ws.log
            .entries
            .iter()
            .any(|e| e.patch.intent == intent && e.patch.mutates.contains(op))
    });
    if !delta.clean.is_empty() || !delta.conflicts.is_empty() {
        let signer = ws.local_signer()?;
        if !ws
            .policies
            .get(&signer.actor_id)
            .is_some_and(|p| p.can_sync_remote)
        {
            return Err(format!(
                "Actor '{}' lacks remote/git sync capability (canSyncRemote)",
                signer.actor_id
            ));
        }
        let frontier = ws.repo.frontier_id();
        if !delta.clean.is_empty()
            && !ws
                .land_ops_locked(
                    &signer.actor_id,
                    &intent,
                    frontier,
                    vec![],
                    delta.clean,
                    Some(&signer),
                )?
                .is_landed()
        {
            ws.publish_locked()?;
            return Err(format!(
                "Git import held by solver or verification at {sha}"
            ));
        }
        if !delta.conflicts.is_empty() {
            let base = format!(
                "git:{}",
                if cursor.sha.is_empty() {
                    "genesis"
                } else {
                    &cursor.sha
                }
            );
            ws.repo
                .frontier_snapshots
                .insert(base.clone(), cursor.graph);
            let mut ids = Vec::new();
            for op in delta.conflicts {
                ids.push(op.target_node_id().to_string());
                ws.land_ops_locked(
                    &signer.actor_id,
                    &intent,
                    base.clone(),
                    vec![],
                    vec![op],
                    Some(&signer),
                )?;
            }
            ws.publish_locked()?;
            return Err(format!(
                "Git import held as Ket superpositions at {sha}: {}",
                ids.join(", ")
            ));
        }
    }
    ws.publish_locked()?;
    let next = Cursor {
        sha,
        frontier: ws.repo.frontier_id(),
        graph,
        retained_contracts,
        formatted,
    };
    next.save(ws, git.0)?;
    Ok(next)
}

/// Import the local branch (or HEAD) or fetch a named remote branch first.
pub fn import(
    ws: &mut KetWorkspaceServer,
    dir: &Path,
    remote: Option<&str>,
    branch: &str,
) -> Result<String> {
    let git = Git(dir);
    let _lock = ws.lock_current()?;
    let tip = git.tip(remote, branch)?;
    Ok(reconcile_commit(ws, &git, tip)?.sha)
}

/// Fetch, reconcile, verify, and push a public-surface direct descendant of the fetched tip.
/// A racing remote update fails the push, leaving the import cursor safe for retry.
pub fn sync(ws: &mut KetWorkspaceServer, dir: &Path, remote: &str, branch: &str) -> Result<String> {
    let options = GitExportOptions::from_policy(ws.git_export_policy.clone());
    sync_with_options(ws, dir, remote, branch, &options)
}

/// Fetch, reconcile, verify, and push a public-surface direct descendant with explicit [`GitExportOptions`].
pub fn sync_with_options(
    ws: &mut KetWorkspaceServer,
    dir: &Path,
    remote: &str,
    branch: &str,
    options: &GitExportOptions,
) -> Result<String> {
    let git = Git(dir);
    let _lock = ws.lock_current()?;
    let tip = git.tip(Some(remote), branch)?;
    let base = reconcile_commit(ws, &git, tip)?;
    verify(ws)?;
    let before = project_public_surface(ws, &base.graph, &options.policy, false)?;
    let mut after = project_public_surface(ws, &ws.repo.graph, &options.policy, true)?;
    run_pre_commit_leak_gate(ws, &ws.repo.graph, &after, options)?;
    let mut formatted = base.formatted;
    let targets = format_changes(ws, &before, &mut after, &mut formatted)?;
    if !formatted.is_empty() {
        run_pre_commit_leak_gate(ws, &ws.repo.graph, &after, options)?;
    }

    let mut changes = BTreeMap::new();
    for (path, data) in before {
        let next = after.remove(&path);
        if next.as_ref() != Some(&data) || targets.contains(&path) {
            changes.insert(path, next);
        }
    }
    if changes.is_empty() && after.is_empty() {
        return Ok(base.sha);
    }
    let checkout = git.checkout(&base.sha)?;
    for (path, contents) in after {
        if checkout.modes.contains_key(&path) {
            return Err(format!(
                "new Ket file would overwrite unmodeled Git file {path}"
            ));
        }
        changes.insert(path, Some(contents));
    }
    let sha = git.commit(
        Some(&base.sha),
        &checkout.modes,
        &changes,
        Some(ws.object_store.chunk_store()),
        &provenance(ws),
    )?;
    if sha != base.sha {
        git.run(&["push", "--", remote, &format!("{sha}:refs/heads/{branch}")])?;
    }
    save_export(ws, &git, &sha, formatted)?;
    Ok(sha)
}
