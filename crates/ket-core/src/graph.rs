use crate::merkle::{
    compute_single_leaf_hash_with, default_sha512, hash_key_fast, hash_key_merkle_with,
    nibble_at_bytes, nibble_at_u64, EntryAction, FastMap, GraphReadTelemetry, MerkleBacking,
    MerkleNodeMap, MerkleValue, PersistentMap, PersistentSet, PrehashedMerkleEntry, Sha512Fn,
};
use crate::types::{
    effective_file_path_for_node, Assumption, CausalConflict, Contract, Edge, EdgeKind, GraphOp,
    ModuleName, NodeId, NodeKind, PatchId, QueryKind, SemanticNode, SemanticNodeMeta, SourceLayout,
    SpanBindingMode, SuperpositionVariant, SymbolRefTarget, SymbolSpanKind, SymbolSpanRef, Witness,
};
use crate::witness::{WitnessIndex, WitnessSelection};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha384, Sha512};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

const PARALLEL_GRAPH_BUILD_THRESHOLD: usize = 4_096;
static NEXT_NODE_UID: AtomicU64 = AtomicU64::new(1);

trait DigestSink {
    fn update_bytes(&mut self, bytes: &[u8]);
}

impl DigestSink for Sha512 {
    #[inline]
    fn update_bytes(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

impl DigestSink for Vec<u8> {
    #[inline]
    fn update_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn feed_str<S: DigestSink>(h: &mut S, s: &str) {
    h.update_bytes(&(s.len() as u64).to_be_bytes());
    h.update_bytes(s.as_bytes());
}

fn feed_opt_str<S: DigestSink>(h: &mut S, opt: Option<&str>) {
    match opt {
        Some(s) => {
            h.update_bytes(&[1u8]);
            feed_str(h, s);
        }
        None => h.update_bytes(&[0u8]),
    }
}

fn feed_semantic_node_merkle_preimage<S: DigestSink>(node: &SemanticNode, h: &mut S) {
    h.update_bytes(b"ket-node-bin-v3:");
    feed_str(h, &node.id);
    feed_str(h, &node.module);
    h.update_bytes(&[node.kind.rank()]);
    feed_str(h, &node.name);
    feed_str(h, &node.language);
    feed_opt_str(h, node.file_path.as_deref());
    feed_opt_str(h, node.directive.as_deref());
    match node.order_rank {
        Some(r) => {
            h.update_bytes(&[1u8]);
            h.update_bytes(&r.to_be_bytes());
        }
        None => h.update_bytes(&[0u8]),
    }
    feed_opt_str(h, node.leading_trivia.as_deref());
    h.update_bytes(&(node.previous_names.len() as u64).to_be_bytes());
    for pn in &node.previous_names {
        feed_str(h, pn);
    }
    h.update_bytes(&[u8::from(node.exported), u8::from(node.is_default_export)]);
    feed_str(h, &node.contract.signature);
    h.update_bytes(&(node.contract.behavior_tags.len() as u64).to_be_bytes());
    for tag in &node.contract.behavior_tags {
        feed_str(h, tag);
    }
    feed_spans(h, &node.contract.signature_spans);
    feed_str(h, &node.body);
    h.update_bytes(&(node.edges.len() as u64).to_be_bytes());
    for e in &node.edges {
        feed_str(h, &e.to);
        h.update_bytes(&[edge_kind_code(&e.kind)]);
    }
    h.update_bytes(&(node.external_imports.len() as u64).to_be_bytes());
    for ei in &node.external_imports {
        feed_str(h, &ei.specifier);
        feed_str(h, &ei.clause);
        h.update_bytes(&[u8::from(ei.is_type_only)]);
    }
    h.update_bytes(&[u8::from(node.span_indexed)]);
    feed_spans(h, &node.symbol_spans);
    if !node.assumptions.is_empty() {
        h.update_bytes(b"ket-node-assumptions-v1:");
        feed_assumptions(h, &node.assumptions);
    }
    if let Some(ref blob_ref) = node.blob_ref {
        h.update_bytes(b"ket-node-blobref-v1:");
        feed_str(h, &blob_ref.sha512);
        h.update_bytes(&blob_ref.byte_len.to_be_bytes());
        feed_str(h, &blob_ref.media_type);
        feed_str(h, &blob_ref.tree_root);
        feed_str(h, &blob_ref.codec_id);
        feed_opt_str(h, blob_ref.chunk_manifest.as_deref());
    }
    if let Some(ref sm) = node.secret_metadata {
        h.update_bytes(b"ket-node-secret-meta-v1:");
        feed_secret_metadata(h, sm);
    }
    if let Some(ref conf) = node.confidentiality {
        h.update_bytes(b"ket-node-confidentiality-v1:");
        feed_confidentiality_envelope(h, conf);
    }
    if let Some(ref layout) = node.source_layout {
        h.update_bytes(b"ket-node-source-layout-v1:");
        feed_source_layout(h, layout);
    }
}

/// Precompute the Merkle trie key hash, value digest, and leaf content hash for `node` into
/// a reusable `scratch` buffer using `sha512`.
pub fn prehash_semantic_node_with_digest(
    node: Arc<SemanticNode>,
    scratch: &mut Vec<u8>,
    sha512: Sha512Fn,
) -> (usize, [u8; 64], PrehashedMerkleEntry<SemanticNode>) {
    let key_hash = hash_key_merkle_with(&node.id, sha512);
    scratch.clear();
    feed_semantic_node_merkle_preimage(&node, scratch);
    let value_digest = sha512(scratch);
    let leaf_hash = compute_single_leaf_hash_with(&key_hash, &node.id, &value_digest, sha512);
    let nibble = nibble_at_bytes(&key_hash, 0);
    let key = Arc::from(node.id.as_str());
    (
        nibble,
        value_digest,
        PrehashedMerkleEntry {
            key_hash,
            key,
            value: node,
            leaf_hash,
        },
    )
}

/// Precompute the Merkle trie key hash and leaf content hash for `node` into a reusable `scratch`
/// buffer using `sha512`, returning an entry ready for [`SemanticGraph::from_prehashed_buckets`].
pub fn prehash_semantic_node(
    node: Arc<SemanticNode>,
    scratch: &mut Vec<u8>,
    sha512: Sha512Fn,
) -> (usize, PrehashedMerkleEntry<SemanticNode>) {
    let (nibble, _, entry) = prehash_semantic_node_with_digest(node, scratch, sha512);
    (nibble, entry)
}

impl MerkleValue for SemanticNode {
    fn merkle_digest(&self) -> [u8; 64] {
        let mut h = Sha512::new();
        feed_semantic_node_merkle_preimage(self, &mut h);
        h.finalize().into()
    }
}

fn feed_source_layout<S: DigestSink>(h: &mut S, layout: &SourceLayout) {
    feed_str(h, &layout.prefix);
    h.update_bytes(&(layout.prefix_sep_len as u64).to_be_bytes());
    feed_str(h, &layout.suffix);
    feed_opt_str(h, layout.file_header.as_deref());
    feed_opt_str(h, layout.header_sep.as_deref());
    feed_opt_str(h, layout.file_suffix.as_deref());
    feed_opt_str(h, layout.module.as_deref());
    feed_opt_str(h, layout.file_path.as_deref());
    h.update_bytes(&(layout.module_node_ids.len() as u64).to_be_bytes());
    for id in &layout.module_node_ids {
        feed_str(h, id);
    }
    h.update_bytes(&(layout.import_deps.len() as u64).to_be_bytes());
    for dep in &layout.import_deps {
        feed_str(h, &dep.node_id);
        feed_str(h, &dep.module);
        feed_opt_str(h, dep.file_path.as_deref());
        feed_str(h, &dep.name);
        h.update_bytes(&[dep.kind.rank()]);
        h.update_bytes(&[
            u8::from(dep.used),
            u8::from(dep.target_is_body_only),
            u8::from(dep.is_type_only),
            u8::from(dep.is_default),
        ]);
        feed_opt_str(h, dep.local_name.as_deref());
        feed_opt_str(h, dep.specifier.as_deref());
    }
    feed_opt_str(h, layout.projection_digest.as_deref());
    feed_opt_str(h, layout.node_projection_digest.as_deref());
}

fn feed_encrypted_env_value<S: DigestSink>(h: &mut S, ev: &crate::secrets::EncryptedEnvValue) {
    h.update_bytes(&ev.version.to_be_bytes());
    feed_str(h, &ev.algorithm);
    feed_str(h, &ev.workspace_id);
    feed_str(h, &ev.node_id);
    feed_str(h, &ev.patch_id);
    feed_str(h, &ev.scope_id);
    h.update_bytes(&ev.dek_epoch.to_be_bytes());
    feed_str(h, &ev.contract_hash);
    feed_str(h, &ev.author);
    feed_str(h, &ev.nonce_b64);
    feed_str(h, &ev.ciphertext_b64);
    feed_str(h, &ev.envelope_sha512);
    feed_opt_str(h, ev.signature.as_deref());
    h.update_bytes(&ev.updated_at_unix.to_be_bytes());
}

fn feed_confidentiality_envelope<S: DigestSink>(
    h: &mut S,
    conf: &crate::secrets::ConfidentialityEnvelope,
) {
    feed_str(h, conf.mode.as_str());
    feed_str(h, &conf.scope_id);
    feed_encrypted_env_value(h, &conf.envelope);
}

fn feed_secret_metadata<S: DigestSink>(h: &mut S, sm: &crate::secrets::SecretMetadata) {
    feed_str(h, &sm.key_name);
    feed_str(h, sm.value_kind.as_str());
    feed_str(h, &sm.scope_id);
    h.update_bytes(&(sm.required_envs.len() as u64).to_be_bytes());
    for env in &sm.required_envs {
        feed_str(h, env);
    }
    match sm.rotation_ttl_secs {
        Some(ttl) => {
            h.update_bytes(&[1u8]);
            h.update_bytes(&ttl.to_be_bytes());
        }
        None => h.update_bytes(&[0u8]),
    }
    feed_opt_str(h, sm.default_value.as_deref());
    h.update_bytes(&[u8::from(sm.client_exposed)]);
    feed_opt_str(h, sm.description.as_deref());
    h.update_bytes(&(sm.encrypted_values.len() as u64).to_be_bytes());
    for (env, ev) in &sm.encrypted_values {
        feed_str(h, env);
        feed_encrypted_env_value(h, ev);
    }
}

const fn assumption_target_id(assumption: &Assumption) -> Option<&str> {
    match assumption {
        Assumption::Contract { node_id, .. } | Assumption::BehaviorTag { node_id, .. } => {
            Some(node_id.as_str())
        }
        Assumption::Query { .. } => None,
    }
}

fn feed_assumptions<S: DigestSink>(h: &mut S, assumptions: &[Assumption]) {
    h.update_bytes(&(assumptions.len() as u64).to_be_bytes());
    for a in assumptions {
        match a {
            Assumption::Contract {
                node_id,
                expected_contract_hash,
                expected_summary,
            } => {
                h.update_bytes(&[0u8]);
                feed_str(h, node_id);
                feed_str(h, expected_contract_hash);
                feed_str(h, expected_summary);
            }
            Assumption::BehaviorTag {
                node_id,
                tag,
                expected_present,
            } => {
                h.update_bytes(&[1u8]);
                feed_str(h, node_id);
                feed_str(h, tag);
                h.update_bytes(&[u8::from(*expected_present)]);
            }
            Assumption::Query {
                query,
                target,
                expected_node_ids,
            } => {
                h.update_bytes(&[2u8]);
                h.update_bytes(&[match query {
                    QueryKind::ModuleNodes => 0u8,
                    QueryKind::Implementors => 1u8,
                    QueryKind::Callers => 2u8,
                }]);
                feed_str(h, target);
                h.update_bytes(&(expected_node_ids.len() as u64).to_be_bytes());
                for id in expected_node_ids {
                    feed_str(h, id);
                }
            }
        }
    }
}

fn feed_spans<S: DigestSink>(h: &mut S, spans: &[SymbolSpanRef]) {
    h.update_bytes(&(spans.len() as u64).to_be_bytes());
    for s in spans {
        h.update_bytes(&(s.start as u64).to_be_bytes());
        h.update_bytes(&(s.end as u64).to_be_bytes());
        match &s.target {
            SymbolRefTarget::SelfDecl => h.update_bytes(&[0u8]),
            SymbolRefTarget::Node { node_id } => {
                h.update_bytes(&[1u8]);
                feed_str(h, node_id);
            }
        }
        h.update_bytes(&[
            symbol_span_kind_code(s.kind),
            span_binding_mode_code(s.binding_mode),
        ]);
    }
}

const fn symbol_span_kind_code(kind: SymbolSpanKind) -> u8 {
    match kind {
        SymbolSpanKind::Declaration => 0,
        SymbolSpanKind::Reference => 1,
        SymbolSpanKind::TypeReference => 2,
        SymbolSpanKind::ShorthandProperty => 3,
        SymbolSpanKind::MarkupExpression => 4,
    }
}

const fn span_binding_mode_code(mode: SpanBindingMode) -> u8 {
    match mode {
        SpanBindingMode::Direct => 0,
        SpanBindingMode::ShorthandExpand => 1,
        SpanBindingMode::QualifiedSegment => 2,
    }
}

const fn edge_kind_code(kind: &EdgeKind) -> u8 {
    match kind {
        EdgeKind::Calls => 0,
        EdgeKind::UsesType => 1,
        EdgeKind::Reads => 2,
        EdgeKind::Implements => 3,
        EdgeKind::UsesResource => 4,
        EdgeKind::OrderedAfter => 5,
        EdgeKind::EffectNet => 6,
        EdgeKind::EffectDb => 7,
        EdgeKind::EffectFs => 8,
        EdgeKind::EffectEnv => 9,
        EdgeKind::References => 10,
        EdgeKind::DerivedFrom => 11,
    }
}

struct Sha384Writer(Sha384);

impl std::io::Write for Sha384Writer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct CanonicalContractNoSpans<'a> {
    #[serde(rename = "behaviorTags")]
    behavior_tags: &'a [&'a str],
    signature: &'a str,
}

pub fn hash_contract_bytes(contract: &Contract) -> [u8; 48] {
    let mut tags: Vec<&str> = contract.behavior_tags.iter().map(String::as_str).collect();
    if tags.len() > 1 {
        tags.sort_unstable();
    }
    let mut writer = Sha384Writer(Sha384::new());
    let signature = contract.signature.trim();
    if contract.signature_spans.is_empty() {
        let payload = CanonicalContractNoSpans {
            behavior_tags: &tags,
            signature,
        };
        let _ = serde_json::to_writer(&mut writer, &payload);
    } else {
        let payload = serde_json::json!({
            "signature": signature,
            "behaviorTags": tags,
            "signatureSpans": &contract.signature_spans,
        });
        let _ = serde_json::to_writer(&mut writer, &payload);
    }
    writer.0.finalize().into()
}

pub fn hash_contract(contract: &Contract) -> String {
    hex::encode(hash_contract_bytes(contract))
}

pub fn hash_body(body: &str) -> String {
    let mut hasher = Sha384::new();
    hasher.update(body.trim().as_bytes());
    hex::encode(hasher.finalize())
}

pub fn format_contract_summary(contract: &Contract) -> String {
    if contract.behavior_tags.is_empty() {
        contract.signature.clone()
    } else {
        let mut tags = contract.behavior_tags.clone();
        tags.sort();
        format!("{} [tags: {}]", contract.signature, tags.join(", "))
    }
}

/// Visit every `@{nodeId}` reference in legacy template code (skipping `@{self}` and escaped `@@{`).
pub fn visit_template_refs<'a>(code: &'a str, mut f: impl FnMut(&'a str)) {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'@' && bytes[i + 1] == b'{' {
            let escaped = i > 0 && bytes[i - 1] == b'@';
            if !escaped {
                if let Some(rel_end) = code[i + 2..].find('}') {
                    let token = &code[i + 2..i + 2 + rel_end];
                    if !token.is_empty()
                        && token != "self"
                        && token
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
                    {
                        f(token);
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
}

pub(crate) fn has_any_template_ref(code: &str) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'@' && bytes[i + 1] == b'{' {
            let escaped = i > 0 && bytes[i - 1] == b'@';
            if !escaped {
                if let Some(rel_end) = code[i + 2..].find('}') {
                    let token = &code[i + 2..i + 2 + rel_end];
                    if !token.is_empty()
                        && token != "self"
                        && token
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
                    {
                        return true;
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    false
}

/// Extract all `@{nodeId}` references from legacy template code (skipping `@{self}` and escaped `@@{`).
pub fn extract_template_refs(code: &str) -> Vec<NodeId> {
    let mut refs = BTreeSet::new();
    visit_template_refs(code, |token| {
        refs.insert(token.to_string());
    });
    refs.into_iter().collect()
}

/// Visit every external `NodeId` referenced by a body (via `spans` when span-indexed, or legacy `@{nodeId}` otherwise).
pub(crate) fn visit_body_refs<'a>(
    body: &'a str,
    spans: Option<&'a [SymbolSpanRef]>,
    span_indexed: bool,
    mut f: impl FnMut(&'a str),
) {
    if let Some(span_list) = spans {
        if span_indexed || !span_list.is_empty() {
            for s in span_list {
                if let Some(id) = s.target_node_id() {
                    f(id);
                }
            }
            return;
        }
    } else if span_indexed {
        return;
    }
    visit_template_refs(body, f);
}

/// Visit every external `NodeId` referenced by a `SemanticNode`'s body (span-indexed or legacy template).
pub fn visit_node_refs<'a>(node: &'a SemanticNode, f: impl FnMut(&'a str)) {
    visit_body_refs(&node.body, Some(&node.symbol_spans), node.span_indexed, f);
}

pub(crate) fn has_any_body_ref(
    body: &str,
    spans: Option<&[SymbolSpanRef]>,
    span_indexed: bool,
) -> bool {
    if let Some(span_list) = spans {
        if span_indexed || !span_list.is_empty() {
            return span_list.iter().any(|s| s.target_node_id().is_some());
        }
    } else if span_indexed {
        return false;
    }
    has_any_template_ref(body)
}

/// Extract all unique referenced `NodeId`s from a slice of `SymbolSpanRef`s.
pub fn extract_span_refs(spans: &[SymbolSpanRef]) -> Vec<NodeId> {
    let mut refs = BTreeSet::new();
    for s in spans {
        if let Some(id) = s.target_node_id() {
            refs.insert(id.to_string());
        }
    }
    refs.into_iter().collect()
}

/// Extract all unique referenced `NodeId`s from a `SemanticNode` body (span-indexed or legacy).
pub fn extract_node_refs(node: &SemanticNode) -> Vec<NodeId> {
    if node.is_span_indexed() {
        extract_span_refs(&node.symbol_spans)
    } else {
        extract_template_refs(&node.body)
    }
}

/// Extract all unique referenced `NodeId`s from a `SemanticNode` body as [`crate::SharedStr`]s,
/// reusing existing `Arc<str>` allocations from `symbol_spans` when span-indexed.
pub fn extract_node_refs_shared(node: &SemanticNode) -> Vec<crate::SharedStr> {
    let mut refs: BTreeSet<crate::SharedStr> = BTreeSet::new();
    if node.is_span_indexed() {
        for s in &node.symbol_spans {
            if let SymbolRefTarget::Node { ref node_id } = s.target {
                refs.insert(node_id.clone());
            }
        }
    } else {
        visit_template_refs(&node.body, |token| {
            refs.insert(crate::SharedStr::new(token));
        });
    }
    refs.into_iter().collect()
}

/// Visit every external `NodeId` referenced by a `Contract` signature
/// (via `signature_spans` when present, or legacy `@{nodeId}` when not span-indexed).
pub fn visit_contract_refs<'a>(
    contract: &'a Contract,
    span_indexed: bool,
    mut f: impl FnMut(&'a str),
) {
    if !contract.signature_spans.is_empty() {
        for s in &contract.signature_spans {
            if let Some(id) = s.target_node_id() {
                f(id);
            }
        }
    } else if !span_indexed {
        visit_template_refs(&contract.signature, f);
    }
}

/// Visit every external `NodeId` referenced by a `GraphOp` via edges, body spans/templates,
/// and contract signature spans/templates (excluding `op.target_node_id()`).
pub fn visit_graph_op_refs<'a>(op: &'a GraphOp, mut f: impl FnMut(&'a str)) {
    for edge in op.edges() {
        f(edge.to.as_str());
    }
    match op {
        GraphOp::AddNode { node } => {
            visit_node_refs(node, &mut f);
            visit_contract_refs(&node.contract, node.is_span_indexed(), &mut f);
        }
        GraphOp::MutateBody {
            new_body,
            new_symbol_spans,
            ..
        } => {
            visit_body_refs(
                new_body,
                new_symbol_spans.as_deref(),
                new_symbol_spans.is_some(),
                &mut f,
            );
        }
        GraphOp::ChangeContract {
            new_contract,
            new_body,
            new_symbol_spans,
            ..
        } => {
            let span_indexed = new_symbol_spans.is_some();
            visit_body_refs(new_body, new_symbol_spans.as_deref(), span_indexed, &mut f);
            visit_contract_refs(new_contract, span_indexed, &mut f);
        }
        GraphOp::ResolveSuperposition {
            unified_contract,
            unified_body,
            unified_symbol_spans,
            ..
        } => {
            let span_indexed = unified_symbol_spans.is_some();
            visit_body_refs(
                unified_body,
                unified_symbol_spans.as_deref(),
                span_indexed,
                &mut f,
            );
            visit_contract_refs(unified_contract, span_indexed, &mut f);
        }
        GraphOp::RemoveNode { .. }
        | GraphOp::RenameSymbol { .. }
        | GraphOp::MoveNode { .. }
        | GraphOp::SetProjection { .. } => {}
    }
}

/// Extract all unique referenced `NodeId`s from a `Contract` signature (span-indexed or legacy).
pub fn extract_contract_refs(contract: &Contract, span_indexed: bool) -> Vec<NodeId> {
    let mut refs = BTreeSet::new();
    visit_contract_refs(contract, span_indexed, |id| {
        refs.insert(id.to_string());
    });
    refs.into_iter().collect()
}

/// Normalize all `SelfDecl` spans (or legacy `@{self}` tokens) to a canonical placeholder
/// so rename/move identity matchers compare body/signature structure independently of symbol names.
pub fn normalize_self_spans(text: &str, spans: &[SymbolSpanRef], span_indexed: bool) -> String {
    if !span_indexed && spans.is_empty() {
        return text.replace("@{self}", "__ket_self__");
    }
    let mut self_spans: Vec<(usize, usize)> = spans
        .iter()
        .filter(|s| s.target == SymbolRefTarget::SelfDecl && s.start < s.end && s.end <= text.len())
        .map(|s| (s.start, s.end))
        .collect();
    if self_spans.is_empty() {
        return text.to_string();
    }
    self_spans.sort_by_key(|&(s, e)| (s, e));
    let mut out = String::with_capacity(text.len() + 16);
    let mut cursor = 0usize;
    for (s, e) in self_spans {
        if s < cursor || !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            continue;
        }
        out.push_str(&text[cursor..s]);
        out.push_str("__ket_self__");
        cursor = e;
    }
    out.push_str(&text[cursor..]);
    out
}

/// Remap `SymbolRefTarget::Node` IDs in-place using `id_map`.
pub fn remap_symbol_spans(spans: &mut [SymbolSpanRef], id_map: &BTreeMap<NodeId, NodeId>) {
    for span in spans {
        if let SymbolRefTarget::Node { node_id } = &mut span.target {
            if let Some(stable) = id_map.get(node_id.as_str()) {
                *node_id = crate::SharedStr::from(stable);
            }
        }
    }
}

/// Remap node IDs recorded inside [`SourceLayout`] using `id_map`.
pub fn remap_source_layout(
    layout: &mut Option<Box<SourceLayout>>,
    id_map: &BTreeMap<NodeId, NodeId>,
) {
    let Some(layout) = layout.as_mut() else {
        return;
    };
    for id in &mut layout.module_node_ids {
        if let Some(stable) = id_map.get(id.as_str()) {
            *id = crate::SharedStr::from(stable);
        }
    }
    for dep in &mut layout.import_deps {
        if let Some(stable) = id_map.get(dep.node_id.as_str()) {
            dep.node_id = crate::SharedStr::from(stable);
        }
    }
    layout.import_deps.sort();
    layout.import_deps.dedup();
}

fn feed_node_projection_sha384(h: &mut Sha384, n: &SemanticNode) {
    let feed_s = |h: &mut Sha384, s: &str| {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s.as_bytes());
    };
    let feed_opt = |h: &mut Sha384, opt: Option<&str>| match opt {
        Some(s) => {
            h.update([1u8]);
            feed_s(h, s);
        }
        None => h.update([0u8]),
    };
    feed_opt(h, n.file_path.as_deref());
    feed_opt(h, n.directive.as_deref());
    match n.order_rank {
        Some(r) => {
            h.update([1u8]);
            h.update(r.to_be_bytes());
        }
        None => h.update([0u8]),
    }
    feed_opt(h, n.leading_trivia.as_deref());
    h.update([u8::from(n.exported), u8::from(n.is_default_export)]);
    h.update((n.external_imports.len() as u64).to_be_bytes());
    for ei in &n.external_imports {
        feed_s(h, &ei.specifier);
        feed_s(h, &ei.clause);
        h.update([u8::from(ei.is_type_only)]);
    }
}

/// Compute a SHA-384 digest over a single node's `NodeProjection` metadata.
///
/// Used by incremental projection to detect `SetProjection` updates on surviving nodes
/// even after sibling declarations are added or removed.
pub fn compute_node_projection_digest(node: &SemanticNode) -> String {
    let mut h = Sha384::new();
    h.update(b"ket-node-proj-v1:");
    feed_node_projection_sha384(&mut h, node);
    hex::encode(h.finalize())
}

/// Compute a deterministic SHA-384 digest over the ordered `NodeProjection` metadata of all
/// nodes in a module so direct `SetProjection` or struct updates invalidate stale layouts.
pub fn compute_module_projection_digest(nodes: &[&SemanticNode]) -> String {
    let mut h = Sha384::new();
    h.update(b"ket-mod-proj-v1:");
    h.update((nodes.len() as u64).to_be_bytes());
    for n in nodes {
        feed_node_projection_sha384(&mut h, n);
    }
    hex::encode(h.finalize())
}

/// Normalize whitespace runs in `src` to single spaces while remapping every span inside `0..src.len()`
/// to its exact byte range in the normalized output.
pub fn normalize_ws_with_spans(src: &str, spans: &[SymbolSpanRef]) -> (String, Vec<SymbolSpanRef>) {
    let len = src.len();
    let mut byte_map = vec![0usize; len + 1];
    let mut out = String::with_capacity(len);
    let mut in_word = false;
    let mut pending_space = false;

    for (idx, ch) in src.char_indices() {
        if ch.is_whitespace() {
            byte_map[idx] = out.len();
            if in_word {
                pending_space = true;
                in_word = false;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            let out_start = out.len();
            out.push(ch);
            let out_end = out.len();
            for slot in &mut byte_map[idx..idx + ch.len_utf8()] {
                *slot = out_start;
            }
            byte_map[idx + ch.len_utf8()] = out_end;
            in_word = true;
        }
    }
    byte_map[len] = out.len();

    let mut mapped = Vec::with_capacity(spans.len());
    for span in spans {
        if span.end <= len && span.start < span.end {
            let ns = byte_map[span.start];
            let ne = byte_map[span.end];
            if ns < ne && ne <= out.len() && out.is_char_boundary(ns) && out.is_char_boundary(ne) {
                let mut cloned = span.clone();
                cloned.start = ns;
                cloned.end = ne;
                mapped.push(cloned);
            }
        }
    }
    (out, mapped)
}

/// Render lossless source text by applying typed `SymbolSpanRef` projections against `graph`.
///
/// Untouched spans (where the resolved name equals `&code[start..end]`) incur zero mutation so
/// original source bytes, inline comments, formatting, and literal `@{...}` text round-trip
/// byte-for-byte.
pub fn render_span_indexed(
    code: &str,
    spans: &[SymbolSpanRef],
    graph: &SemanticGraph,
    self_name: Option<&str>,
) -> Result<String, String> {
    if spans.is_empty() {
        return Ok(code.to_string());
    }

    let mut ordered: Vec<&SymbolSpanRef> = spans.iter().collect();
    ordered.sort_by_key(|s| (s.start, s.end));

    let mut resolved_targets: Vec<(&SymbolSpanRef, std::borrow::Cow<'_, str>)> =
        Vec::with_capacity(ordered.len());
    let mut any_changed = false;
    let mut prev_end = 0usize;

    for span in ordered {
        if span.start > span.end
            || span.end > code.len()
            || !code.is_char_boundary(span.start)
            || !code.is_char_boundary(span.end)
        {
            return Err(format!(
                "Invalid symbol span {}..{} for body of length {}",
                span.start,
                span.end,
                code.len()
            ));
        }
        if span.start < prev_end {
            continue;
        }
        prev_end = span.end;

        let target_name: std::borrow::Cow<'_, str> = match &span.target {
            SymbolRefTarget::SelfDecl => std::borrow::Cow::Borrowed(
                self_name.ok_or_else(|| "SelfDecl span used outside a node body".to_string())?,
            ),
            SymbolRefTarget::Node { node_id } => {
                let target_name = graph.try_get_node_name(node_id)?.ok_or_else(|| {
                    format!("Dangling symbol reference {node_id} during projection")
                })?;
                std::borrow::Cow::Owned(target_name)
            }
        };

        if &code[span.start..span.end] != target_name.as_ref() {
            any_changed = true;
        }
        resolved_targets.push((span, target_name));
    }

    if !any_changed {
        return Ok(code.to_string());
    }

    let mut out = String::with_capacity(code.len() + 16);
    let mut cursor = 0usize;
    for (span, target_name) in resolved_targets {
        out.push_str(&code[cursor..span.start]);
        let orig = &code[span.start..span.end];
        match span.binding_mode {
            SpanBindingMode::ShorthandExpand if orig != target_name.as_ref() => {
                out.push_str(orig);
                out.push_str(": ");
                out.push_str(&target_name);
            }
            SpanBindingMode::Direct
            | SpanBindingMode::ShorthandExpand
            | SpanBindingMode::QualifiedSegment => {
                out.push_str(&target_name);
            }
        }
        cursor = span.end;
    }
    out.push_str(&code[cursor..]);
    Ok(out)
}

/// Project a `SemanticNode`'s body using span-indexed projection (or legacy `@{...}` fallback).
pub fn render_node_body(node: &SemanticNode, graph: &SemanticGraph) -> Result<String, String> {
    if node.is_span_indexed() {
        render_span_indexed(&node.body, &node.symbol_spans, graph, Some(&node.name))
    } else {
        resolve_template(&node.body, graph, Some(node))
    }
}

/// Project a `Contract`'s signature using `signature_spans` when present (or legacy fallback).
pub fn render_contract_signature(
    contract: &Contract,
    graph: &SemanticGraph,
    self_node: Option<&SemanticNode>,
) -> Result<String, String> {
    render_contract_signature_meta(
        contract,
        graph,
        self_node.map(|n| n.name.as_str()),
        self_node.is_some_and(SemanticNode::is_span_indexed),
    )
}

/// Project a `Contract`'s signature from lightweight metadata (`self_name`, `span_indexed`)
/// without loading heavy node bodies.
pub fn render_contract_signature_meta(
    contract: &Contract,
    graph: &SemanticGraph,
    self_name: Option<&str>,
    span_indexed: bool,
) -> Result<String, String> {
    if !contract.signature_spans.is_empty() {
        render_span_indexed(
            &contract.signature,
            &contract.signature_spans,
            graph,
            self_name,
        )
    } else if span_indexed {
        Ok(contract.signature.clone())
    } else {
        resolve_template_with_self_name(&contract.signature, graph, self_name)
    }
}

/// Project a `Contract`'s signature with `SelfDecl` normalized to `self_placeholder` for rename-invariant comparison.
pub fn render_contract_signature_normalized(
    contract: &Contract,
    graph: &SemanticGraph,
    self_placeholder: &str,
    span_indexed: bool,
) -> Result<String, String> {
    if !contract.signature_spans.is_empty() {
        render_span_indexed(
            &contract.signature,
            &contract.signature_spans,
            graph,
            Some(self_placeholder),
        )
    } else if span_indexed {
        Ok(contract.signature.clone())
    } else {
        let mut dummy = SemanticNode {
            id: String::new(),
            module: crate::SharedStr::default(),
            kind: NodeKind::Function,
            name: self_placeholder.to_string(),
            language: crate::SharedStr::default(),
            file_path: None,
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract::default(),
            body: String::new(),
            edges: Vec::new(),
            external_imports: crate::SharedExternalImports::empty(),
            symbol_spans: Vec::new(),
            span_indexed: false,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        dummy.name = self_placeholder.to_string();
        resolve_template(&contract.signature, graph, Some(&dummy))
    }
}

/// Project a `SuperpositionVariant`'s body against `graph` and `base`.
pub fn render_variant_body(
    variant: &SuperpositionVariant,
    graph: &SemanticGraph,
    base: &SemanticNode,
) -> Result<String, String> {
    if let Some(spans) = &variant.symbol_spans {
        render_span_indexed(&variant.body, spans, graph, Some(&base.name))
    } else if base.is_span_indexed() && !has_any_template_ref(&variant.body) && !variant.body.contains("@{self}") {
        Ok(variant.body.clone())
    } else {
        resolve_template(&variant.body, graph, Some(base))
    }
}

/// Resolve legacy `@{self}` and `@{nodeId}` tokens back to concrete symbol names and unescape `@@{` -> `@{`.
pub fn resolve_template(
    code: &str,
    graph: &SemanticGraph,
    self_node: Option<&SemanticNode>,
) -> Result<String, String> {
    resolve_template_with_self_name(code, graph, self_node.map(|n| n.name.as_str()))
}

fn resolve_template_with_self_name(
    code: &str,
    graph: &SemanticGraph,
    self_name: Option<&str>,
) -> Result<String, String> {
    let mut out = String::with_capacity(code.len());
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b'@' && bytes[i + 1] == b'@' && bytes[i + 2] == b'{' {
            out.push_str("@{");
            i += 3;
            continue;
        }
        if i + 2 < bytes.len() && bytes[i] == b'@' && bytes[i + 1] == b'{' {
            if let Some(rel_end) = code[i + 2..].find('}') {
                let token = &code[i + 2..i + 2 + rel_end];
                if !token.is_empty()
                    && token
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b':' || b == b'-')
                {
                    if token == "self" {
                        let name = self_name
                            .ok_or_else(|| "Used @{self} outside a node body".to_string())?;
                        out.push_str(name);
                    } else {
                        let target_name = graph.try_get_node_name(token)?.ok_or_else(|| {
                            format!("Dangling symbol reference @{{{token}}} during projection")
                        })?;
                        out.push_str(&target_name);
                    }
                    i = i + 2 + rel_end + 1;
                    continue;
                }
            }
        }
        let ch = code[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

type PersistentNodeSet = PersistentSet;
type PersistentNodeSetMap = FastMap<PersistentNodeSet>;

fn set_insert(map: &mut PersistentNodeSetMap, key: &str, value: &str) {
    map.update_entry(key, |slot| match slot {
        Some(set) => {
            set.insert(value);
            EntryAction::Keep
        }
        None => EntryAction::Insert(PersistentSet::one(Arc::from(value))),
    });
}

fn set_insert_arc(map: &mut PersistentNodeSetMap, key: &str, value: &Arc<str>) {
    map.update_entry(key, |slot| match slot {
        Some(set) => {
            set.insert_arc(Arc::clone(value));
            EntryAction::Keep
        }
        None => EntryAction::Insert(PersistentSet::one(Arc::clone(value))),
    });
}

fn apply_assumption_in_place(assumptions: &mut Vec<Assumption>, assumption: Assumption) -> bool {
    if assumptions.contains(&assumption) {
        return false;
    }
    match &assumption {
        Assumption::Contract {
            node_id: target, ..
        } => {
            assumptions.retain(|existing| {
                !matches!(
                    existing,
                    Assumption::Contract { node_id: cur, .. } if cur == target
                )
            });
        }
        Assumption::BehaviorTag {
            node_id: target,
            tag,
            ..
        } => {
            assumptions.retain(|existing| {
                !matches!(
                    existing,
                    Assumption::BehaviorTag {
                        node_id: cur,
                        tag: cur_tag,
                        ..
                    } if cur == target && cur_tag == tag
                )
            });
        }
        Assumption::Query { query, target, .. } => {
            assumptions.retain(|existing| {
                !matches!(
                    existing,
                    Assumption::Query {
                        query: cur_q,
                        target: cur_t,
                        ..
                    } if cur_q == query && cur_t == target
                )
            });
        }
    }
    assumptions.push(assumption);
    true
}

fn set_remove(map: &mut PersistentNodeSetMap, key: &str, value: &str) {
    map.update_entry(key, |slot| match slot {
        Some(set) => {
            set.remove(value);
            if set.is_empty() {
                EntryAction::Remove
            } else {
                EntryAction::Keep
            }
        }
        None => EntryAction::Keep,
    });
}

#[derive(Debug, Clone)]
struct LazyIndex {
    slot: Arc<OnceLock<PersistentNodeSetMap>>,
}

impl Default for LazyIndex {
    fn default() -> Self {
        Self::initialized(FastMap::new())
    }
}

impl LazyIndex {
    fn initialized(map: PersistentNodeSetMap) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(map);
        Self {
            slot: Arc::new(cell),
        }
    }

    fn uninitialized() -> Self {
        Self {
            slot: Arc::new(OnceLock::new()),
        }
    }

    fn get_if_init(&self) -> Option<&PersistentNodeSetMap> {
        self.slot.get()
    }

    fn get_or_init(&self, build: impl FnOnce() -> PersistentNodeSetMap) -> &PersistentNodeSetMap {
        self.slot.get_or_init(build)
    }

    fn is_uninit_and_detach(&mut self) -> bool {
        if self.slot.get().is_none() {
            if Arc::strong_count(&self.slot) > 1 {
                self.slot = Arc::new(OnceLock::new());
            }
            return true;
        }
        false
    }

    fn mutate_if_init(&mut self, f: impl FnOnce(&mut PersistentNodeSetMap)) {
        if self.is_uninit_and_detach() {
            return;
        }
        if let Some(cell) = Arc::get_mut(&mut self.slot) {
            if let Some(map) = cell.get_mut() {
                f(map);
            }
            return;
        }
        if let Some(existing) = self.slot.get() {
            let mut cloned = existing.clone();
            f(&mut cloned);
            self.slot = Arc::new({
                let cell = OnceLock::new();
                let _ = cell.set(cloned);
                cell
            });
        }
    }
}

/// Verified read-only secondary index backing for a file-backed [`SemanticGraph`].
pub trait GraphIndexBacking: std::fmt::Debug + Send + Sync {
    /// Return all base node IDs belonging to `module`.
    fn module_node_ids(&self, module: &str) -> Result<Vec<NodeId>, String>;
    /// Return all base node IDs with symbol `name`.
    fn name_node_ids(&self, name: &str) -> Result<Vec<NodeId>, String>;
    /// Optionally return base node IDs with symbol `name` matching `lang` without decoding
    /// per-node metadata blocks.
    fn name_node_ids_for_lang(&self, _name: &str, _lang: &str) -> Result<Option<Vec<NodeId>>, String> {
        Ok(None)
    }
    /// Return all base node IDs referencing `target_id` via edges or body refs.
    fn reverse_edge_referrers(&self, target_id: &str) -> Result<Vec<NodeId>, String>;
    /// Return all module names in the immutable base graph.
    fn all_modules(&self) -> Result<Vec<ModuleName>, String>;
    /// Return lightweight node metadata without decoding the full node body.
    fn get_node_meta(&self, node_id: &str) -> Result<Option<Arc<SemanticNodeMeta>>, String>;
    /// Optionally return the backing metadata block index containing `node_id` without decoding
    /// the block, enabling pre-load metadata-block traversal budgets.
    fn meta_block_id(&self, _node_id: &str) -> Option<usize> {
        None
    }
    /// Return all base node IDs whose normalized effective file path equals `file_path`.
    fn file_node_ids(&self, file_path: &str) -> Result<Vec<NodeId>, String>;
    /// Return all normalized effective file paths in the immutable base graph.
    fn all_files(&self) -> Result<Vec<String>, String>;
    /// Return cumulative metadata and body materialization telemetry.
    fn telemetry_snapshot(&self) -> GraphReadTelemetry {
        GraphReadTelemetry::default()
    }
    /// Stream every base [`SemanticNodeMeta`] in deterministic ID order without decoding full node bodies.
    /// Returns `Ok(true)` when supported, or `Ok(false)` to fall back to node iteration.
    fn visit_all_node_metas(
        &self,
        _visitor: &mut dyn FnMut(&SemanticNodeMeta),
    ) -> Result<bool, String> {
        Ok(false)
    }
}

#[derive(Debug, Clone)]
struct BackedGraphIndexes {
    backing: Arc<dyn GraphIndexBacking>,
    module_added: PersistentNodeSetMap,
    module_removed: PersistentNodeSetMap,
    file_added: PersistentNodeSetMap,
    file_removed: PersistentNodeSetMap,
    name_added: PersistentNodeSetMap,
    name_removed: PersistentNodeSetMap,
    rev_added: PersistentNodeSetMap,
    rev_removed: PersistentNodeSetMap,
    touched_modules: PersistentNodeSet,
    touched_files: PersistentNodeSet,
}

impl BackedGraphIndexes {
    fn new(backing: Arc<dyn GraphIndexBacking>) -> Self {
        Self {
            backing,
            module_added: FastMap::new(),
            module_removed: FastMap::new(),
            file_added: FastMap::new(),
            file_removed: FastMap::new(),
            name_added: FastMap::new(),
            name_removed: FastMap::new(),
            rev_added: FastMap::new(),
            rev_removed: FastMap::new(),
            touched_modules: PersistentSet::new(),
            touched_files: PersistentSet::new(),
        }
    }

    fn record_add(
        added: &mut PersistentNodeSetMap,
        removed: &mut PersistentNodeSetMap,
        key: &str,
        id: &str,
    ) {
        set_remove(removed, key, id);
        set_insert(added, key, id);
    }

    fn record_remove(
        added: &mut PersistentNodeSetMap,
        removed: &mut PersistentNodeSetMap,
        key: &str,
        id: &str,
    ) {
        set_remove(added, key, id);
        set_insert(removed, key, id);
    }

    fn add_module(&mut self, module: &str, id: &str) {
        Self::record_add(&mut self.module_added, &mut self.module_removed, module, id);
        self.touched_modules.insert(module);
    }

    fn remove_module(&mut self, module: &str, id: &str) {
        Self::record_remove(&mut self.module_added, &mut self.module_removed, module, id);
        self.touched_modules.insert(module);
    }

    fn add_file(&mut self, file_path: &str, id: &str) {
        Self::record_add(&mut self.file_added, &mut self.file_removed, file_path, id);
        self.touched_files.insert(file_path);
    }

    fn remove_file(&mut self, file_path: &str, id: &str) {
        Self::record_remove(&mut self.file_added, &mut self.file_removed, file_path, id);
        self.touched_files.insert(file_path);
    }

    fn add_name(&mut self, name: &str, id: &str) {
        Self::record_add(&mut self.name_added, &mut self.name_removed, name, id);
    }

    fn remove_name(&mut self, name: &str, id: &str) {
        Self::record_remove(&mut self.name_added, &mut self.name_removed, name, id);
    }

    fn add_rev(&mut self, target: &str, referrer: &str) {
        Self::record_add(&mut self.rev_added, &mut self.rev_removed, target, referrer);
    }

    fn remove_rev(&mut self, target: &str, referrer: &str) {
        Self::record_remove(&mut self.rev_added, &mut self.rev_removed, target, referrer);
    }

    fn merged_ids(
        base: Result<Vec<NodeId>, String>,
        added: &PersistentNodeSetMap,
        removed: &PersistentNodeSetMap,
        key: &str,
    ) -> Result<BTreeSet<NodeId>, String> {
        let mut set: BTreeSet<NodeId> = base?.into_iter().collect();
        if let Some(rem) = removed.get(key) {
            rem.visit_keys(|id| {
                set.remove(id);
            });
        }
        if let Some(add) = added.get(key) {
            add.visit_keys(|id| {
                set.insert(id.to_owned());
            });
        }
        Ok(set)
    }

    fn module_ids(&self, module: &str) -> Result<BTreeSet<NodeId>, String> {
        Self::merged_ids(
            self.backing.module_node_ids(module),
            &self.module_added,
            &self.module_removed,
            module,
        )
    }

    fn file_ids(&self, file_path: &str) -> Result<BTreeSet<NodeId>, String> {
        Self::merged_ids(
            self.backing.file_node_ids(file_path),
            &self.file_added,
            &self.file_removed,
            file_path,
        )
    }

    fn name_ids(&self, name: &str) -> Result<BTreeSet<NodeId>, String> {
        Self::merged_ids(
            self.backing.name_node_ids(name),
            &self.name_added,
            &self.name_removed,
            name,
        )
    }

    fn reverse_referrers(&self, target_id: &str) -> Result<BTreeSet<NodeId>, String> {
        Self::merged_ids(
            self.backing.reverse_edge_referrers(target_id),
            &self.rev_added,
            &self.rev_removed,
            target_id,
        )
    }

    fn all_modules(&self) -> Result<Vec<ModuleName>, String> {
        let mut mods: BTreeSet<ModuleName> = self.backing.all_modules()?.into_iter().collect();
        for module in self.touched_modules.keys_sorted() {
            if self.module_ids(&module)?.is_empty() {
                mods.remove(&module);
            } else {
                mods.insert(module);
            }
        }
        Ok(mods.into_iter().collect())
    }

    fn all_files(&self) -> Result<Vec<String>, String> {
        let mut files: BTreeSet<String> = self.backing.all_files()?.into_iter().collect();
        for fp in self.touched_files.keys_sorted() {
            if self.file_ids(&fp)?.is_empty() {
                files.remove(&fp);
            } else {
                files.insert(fp);
            }
        }
        Ok(files.into_iter().collect())
    }
}

/// Sparse auxiliary metadata collected inline during parallel checkpoint decoding.
#[derive(Debug, Default)]
pub struct GraphAuxMeta {
    pub by_assumed_resource: HashMap<String, Vec<Arc<str>>>,
    pub nodes_with_assumptions: Vec<Arc<str>>,
    pub polyglot_resources: Vec<Arc<str>>,
    pub restricted_nodes: Vec<Arc<str>>,
    pub secret_nodes: Vec<Arc<str>>,
    pub plugin_contract_nodes: Vec<Arc<str>>,
}

impl GraphAuxMeta {
    /// Record sparse assumption, polyglot-resource, secret, plugin-contract, and confidentiality
    /// metadata for `node`.
    pub fn record_node(&mut self, id_arc: &Arc<str>, node: &SemanticNode) {
        if !node.assumptions.is_empty() {
            self.nodes_with_assumptions.push(Arc::clone(id_arc));
            for a in &node.assumptions {
                if let Some(target) = assumption_target_id(a) {
                    self.by_assumed_resource
                        .entry(target.to_owned())
                        .or_default()
                        .push(Arc::clone(id_arc));
                }
            }
        }
        if node.kind.is_polyglot_resource() {
            self.polyglot_resources.push(Arc::clone(id_arc));
        }
        if crate::info_flow::node_confidentiality_level(node).is_restricted_target() {
            self.restricted_nodes.push(Arc::clone(id_arc));
        }
        if node.kind.is_secret() {
            self.secret_nodes.push(Arc::clone(id_arc));
        }
        if node.file_path.as_deref() == Some("ket.plugins") {
            self.plugin_contract_nodes.push(Arc::clone(id_arc));
        }
    }

    /// Merge another worker's sparse metadata into `self`.
    pub fn merge(&mut self, other: Self) {
        for (target, mut ids) in other.by_assumed_resource {
            self.by_assumed_resource
                .entry(target)
                .or_default()
                .append(&mut ids);
        }
        self.nodes_with_assumptions
            .extend(other.nodes_with_assumptions);
        self.polyglot_resources.extend(other.polyglot_resources);
        self.restricted_nodes.extend(other.restricted_nodes);
        self.secret_nodes.extend(other.secret_nodes);
        self.plugin_contract_nodes
            .extend(other.plugin_contract_nodes);
    }

    fn into_indexes(
        mut self,
    ) -> (
        PersistentNodeSetMap,
        PersistentNodeSet,
        PersistentNodeSet,
        PersistentNodeSet,
        PersistentNodeSet,
        PersistentNodeSet,
    ) {
        let mut by_res = FastMap::new();
        for (target, mut ids) in self.by_assumed_resource {
            ids.sort_unstable();
            ids.dedup();
            by_res.insert_arc(
                Arc::from(target.as_str()),
                PersistentSet::from_sorted_unique(ids),
            );
        }
        self.nodes_with_assumptions.sort_unstable();
        self.nodes_with_assumptions.dedup();
        self.polyglot_resources.sort_unstable();
        self.polyglot_resources.dedup();
        self.restricted_nodes.sort_unstable();
        self.restricted_nodes.dedup();
        self.secret_nodes.sort_unstable();
        self.secret_nodes.dedup();
        self.plugin_contract_nodes.sort_unstable();
        self.plugin_contract_nodes.dedup();
        (
            by_res,
            PersistentSet::from_sorted_unique(self.nodes_with_assumptions),
            PersistentSet::from_sorted_unique(self.polyglot_resources),
            PersistentSet::from_sorted_unique(self.restricted_nodes),
            PersistentSet::from_sorted_unique(self.secret_nodes),
            PersistentSet::from_sorted_unique(self.plugin_contract_nodes),
        )
    }
}

/// Persistent, content-addressed `SemanticGraph` backed by a 16-way Merkle trie for `nodes`
/// and nested persistent `Arc`-shared set tries for derived secondary indexes.
///
/// Cloning is `O(1)` (structural sharing), point updates are `O(deg(v) log_16 N)` even on
/// shared snapshots (no full bucket clones), bulk construction hashes each Merkle node once
/// bottom-up, Frontier hashing is `O(1)`, and diffing two Frontiers is `O(k log N)`.
#[derive(Debug, Clone, Default)]
pub struct SemanticGraph {
    pub nodes: MerkleNodeMap<SemanticNode>,
    index_backing: Option<BackedGraphIndexes>,
    by_module: LazyIndex,
    by_name: LazyIndex,
    reverse_edges: LazyIndex,
    by_assumed_resource: PersistentNodeSetMap,
    nodes_with_assumptions: PersistentNodeSet,
    polyglot_resources: PersistentNodeSet,
    restricted_nodes: PersistentNodeSet,
    secret_nodes: PersistentNodeSet,
    plugin_contract_nodes: PersistentNodeSet,
    tombstones: PersistentMap<Option<String>>,
    dependency_roots: BTreeMap<String, Arc<std::path::Path>>,
    project_root: Option<Arc<std::path::Path>>,
    store_root: Option<Arc<std::path::Path>>,
}

impl PartialEq for SemanticGraph {
    fn eq(&self, other: &Self) -> bool {
        self.nodes == other.nodes
    }
}

impl Eq for SemanticGraph {}

impl Serialize for SemanticGraph {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut entries = self.nodes.entries();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let mut wrapper = serializer.serialize_map(Some(1))?;
        let ordered: BTreeMap<&str, &SemanticNode> = entries.into_iter().collect();
        wrapper.serialize_entry("nodes", &ordered)?;
        wrapper.end()
    }
}

impl<'de> Deserialize<'de> for SemanticGraph {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct RawGraph {
            nodes: BTreeMap<NodeId, SemanticNode>,
        }
        let raw = RawGraph::deserialize(deserializer)?;
        Ok(Self::new(raw.nodes.into_values()))
    }
}

impl SemanticGraph {
    /// Local dependency discovery context. Excluded from hashes, equality and serialized graphs.
    pub fn with_project_root(mut self, root: &std::path::Path) -> Self {
        self.project_root = Some(Arc::from(root));
        self
    }

    /// Local verification inputs, excluded from graph identity and persistence.
    pub fn with_dependency_root(mut self, ecosystem: &str, root: &std::path::Path) -> Self {
        self.dependency_roots
            .insert(ecosystem.into(), Arc::from(root));
        self
    }

    pub fn dependency_root(&self, ecosystem: &str) -> Option<&std::path::Path> {
        self.dependency_roots.get(ecosystem).map(AsRef::as_ref)
    }

    pub fn project_root(&self) -> Option<&std::path::Path> {
        self.project_root.as_deref()
    }

    /// Local `.ket` store root context for out-of-band `BlobRef` chunk resolution.
    /// Excluded from hashes, equality, and serialized graphs.
    pub fn with_store_root(mut self, root: &std::path::Path) -> Self {
        self.store_root = Some(Arc::from(root));
        self
    }

    /// Return the local workspace/store root associated with this graph, if any.
    pub fn store_root(&self) -> Option<&std::path::Path> {
        self.store_root.as_deref().or(self.project_root.as_deref())
    }

    /// Bulk-construct a `SemanticGraph` from already-wrapped `Arc<SemanticNode>` handles,
    /// avoiding a contiguous `Vec<SemanticNode>` intermediate buffer on large checkpoint loads.
    pub fn from_arcs(nodes: Vec<Arc<SemanticNode>>) -> Self {
        if nodes.len() < PARALLEL_GRAPH_BUILD_THRESHOLD {
            let mut graph = Self::default();
            for node in nodes {
                let id_arc: Arc<str> = Arc::from(node.id.as_str());
                if let Some(old) = graph.nodes.get(&node.id).cloned() {
                    graph.unindex_node(&old);
                }
                graph.index_node(&node);
                graph.nodes.insert_deferred_arc_key(id_arc, node);
            }
            graph.nodes.finalize_hashes();
            return graph;
        }
        Self::build_parallel_from_arcs(nodes)
    }

    /// Bulk-construct a `SemanticGraph` with in-place index building and a single
    /// bottom-up SHA-512 Merkle hash pass over `nodes`.
    ///
    /// Above `PARALLEL_GRAPH_BUILD_THRESHOLD`, constructs the primary Merkle trie and
    /// all derived secondary indexes concurrently via `std::thread::scope`.
    pub fn new(nodes: impl IntoIterator<Item = SemanticNode>) -> Self {
        let list: Vec<SemanticNode> = nodes.into_iter().collect();
        if list.len() < PARALLEL_GRAPH_BUILD_THRESHOLD {
            let mut graph = Self::default();
            for node in list {
                if let Some(old) = graph.nodes.get(&node.id).cloned() {
                    graph.unindex_node(&old);
                }
                graph.index_node(&node);
                graph.nodes.insert_deferred(node.id.clone(), node);
            }
            graph.nodes.finalize_hashes();
            return graph;
        }
        let arcs: Vec<Arc<SemanticNode>> = list.into_iter().map(Arc::new).collect();
        Self::build_parallel_from_arcs(arcs)
    }

    /// Construct a file-backed [`SemanticGraph`] over a verified [`MerkleBacking`] and
    /// [`GraphIndexBacking`] without eagerly decoding all nodes or building RAM secondary tries.
    pub fn from_file_backed(
        merkle_backing: Arc<dyn MerkleBacking<SemanticNode>>,
        index_backing: Arc<dyn GraphIndexBacking>,
        aux_meta: GraphAuxMeta,
        sha512: Sha512Fn,
    ) -> Self {
        let nodes = MerkleNodeMap::from_backing(merkle_backing, sha512);
        let (
            by_assumed_resource,
            nodes_with_assumptions,
            polyglot_resources,
            restricted_nodes,
            secret_nodes,
            plugin_contract_nodes,
        ) = aux_meta.into_indexes();
        Self {
            nodes,
            index_backing: Some(BackedGraphIndexes::new(index_backing)),
            by_module: LazyIndex::uninitialized(),
            by_name: LazyIndex::uninitialized(),
            reverse_edges: LazyIndex::uninitialized(),
            by_assumed_resource,
            nodes_with_assumptions,
            polyglot_resources,
            restricted_nodes,
            secret_nodes,
            plugin_contract_nodes,
            tombstones: PersistentMap::new(),
            dependency_roots: BTreeMap::new(),
            project_root: None,
            store_root: None,
        }
    }

    /// Returns `true` if this graph is backed by a verified file store.
    pub const fn is_file_backed(&self) -> bool {
        self.nodes.is_backed()
    }

    /// Returns `true` if all nodes are currently materialized in memory.
    pub fn is_materialized(&self) -> bool {
        self.nodes.is_materialized()
    }

    /// Bulk-construct a `SemanticGraph` from 256 top-byte (`key_hash[0]`) pre-hashed Merkle
    /// shards and sparse auxiliary metadata, eliminating heterogeneous-core tail latency while
    /// deferring heavy derived indexes (`by_module`, `by_name`, `reverse_edges`).
    pub fn from_prehashed_byte_shards(
        worker_shards: Vec<Vec<Vec<PrehashedMerkleEntry<SemanticNode>>>>,
        aux_meta: GraphAuxMeta,
        sha512: Sha512Fn,
    ) -> Self {
        let nodes = MerkleNodeMap::from_prehashed_byte_shards(worker_shards, sha512);
        let (
            by_assumed_resource,
            nodes_with_assumptions,
            polyglot_resources,
            restricted_nodes,
            secret_nodes,
            plugin_contract_nodes,
        ) = aux_meta.into_indexes();
        Self {
            nodes,
            index_backing: None,
            by_module: LazyIndex::uninitialized(),
            by_name: LazyIndex::uninitialized(),
            reverse_edges: LazyIndex::uninitialized(),
            by_assumed_resource,
            nodes_with_assumptions,
            polyglot_resources,
            restricted_nodes,
            secret_nodes,
            plugin_contract_nodes,
            tombstones: PersistentMap::new(),
            dependency_roots: BTreeMap::new(),
            project_root: None,
            store_root: None,
        }
    }

    /// Bulk-construct a `SemanticGraph` directly from 16 pre-hashed Merkle nibble shards
    /// (zero single-threaded merge copy) and sparse auxiliary metadata, deferring heavy derived
    /// indexes (`by_module`, `by_name`, `reverse_edges`) to parallel first-use materialization.
    pub fn from_prehashed_shards(
        shards: [Vec<Vec<PrehashedMerkleEntry<SemanticNode>>>; 16],
        aux_meta: GraphAuxMeta,
        sha512: Sha512Fn,
    ) -> Self {
        let nodes = MerkleNodeMap::from_prehashed_bucket_shards(shards, sha512);
        let (
            by_assumed_resource,
            nodes_with_assumptions,
            polyglot_resources,
            restricted_nodes,
            secret_nodes,
            plugin_contract_nodes,
        ) = aux_meta.into_indexes();
        Self {
            nodes,
            index_backing: None,
            by_module: LazyIndex::uninitialized(),
            by_name: LazyIndex::uninitialized(),
            reverse_edges: LazyIndex::uninitialized(),
            by_assumed_resource,
            nodes_with_assumptions,
            polyglot_resources,
            restricted_nodes,
            secret_nodes,
            plugin_contract_nodes,
            tombstones: PersistentMap::new(),
            dependency_roots: BTreeMap::new(),
            project_root: None,
            store_root: None,
        }
    }

    /// Bulk-construct a `SemanticGraph` directly from 16 pre-hashed Merkle nibble buckets
    /// and sparse auxiliary metadata, deferring heavy derived indexes (`by_module`, `by_name`,
    /// `reverse_edges`) to parallel first-use materialization.
    pub fn from_prehashed_buckets(
        buckets: [Vec<PrehashedMerkleEntry<SemanticNode>>; 16],
        aux_meta: GraphAuxMeta,
        sha512: Sha512Fn,
    ) -> Self {
        Self::from_prehashed_shards(buckets.map(|b| vec![b]), aux_meta, sha512)
    }

    fn build_parallel_from_arcs(list: Vec<Arc<SemanticNode>>) -> Self {
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(16)
            .min(list.len().max(1));
        let mut shards: [Vec<Vec<PrehashedMerkleEntry<SemanticNode>>>; 16] =
            std::array::from_fn(|_| Vec::new());
        let mut aux_meta = GraphAuxMeta::default();

        if workers <= 1 {
            let mut local_buckets: [Vec<PrehashedMerkleEntry<SemanticNode>>; 16] =
                std::array::from_fn(|_| Vec::new());
            let mut scratch = Vec::with_capacity(4096);
            for node in list {
                let (nibble, entry) = prehash_semantic_node(node, &mut scratch, default_sha512);
                aux_meta.record_node(&entry.key, &entry.value);
                local_buckets[nibble].push(entry);
            }
            for (dst, src) in shards.iter_mut().zip(local_buckets) {
                if !src.is_empty() {
                    dst.push(src);
                }
            }
        } else {
            let slice = list.as_slice();
            let next_idx = AtomicUsize::new(0);
            let batch_size = 512usize;
            let partials: Vec<([Vec<PrehashedMerkleEntry<SemanticNode>>; 16], GraphAuxMeta)> =
                thread::scope(|scope| {
                    let next_ref = &next_idx;
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        handles.push(scope.spawn(move || {
                            let mut local_buckets: [Vec<PrehashedMerkleEntry<SemanticNode>>; 16] =
                                std::array::from_fn(|_| Vec::new());
                            let mut local_aux = GraphAuxMeta::default();
                            let mut scratch = Vec::with_capacity(4096);
                            loop {
                                let start = next_ref.fetch_add(batch_size, Ordering::Relaxed);
                                if start >= slice.len() {
                                    break;
                                }
                                let end = (start + batch_size).min(slice.len());
                                for node in &slice[start..end] {
                                    let (nibble, entry) = prehash_semantic_node(
                                        Arc::clone(node),
                                        &mut scratch,
                                        default_sha512,
                                    );
                                    local_aux.record_node(&entry.key, &entry.value);
                                    local_buckets[nibble].push(entry);
                                }
                            }
                            (local_buckets, local_aux)
                        }));
                    }
                    handles
                        .into_iter()
                        .map(|h| h.join().expect("prehash worker panicked"))
                        .collect()
                });
            drop(list);
            for (local_buckets, local_aux) in partials {
                aux_meta.merge(local_aux);
                for (dst, src) in shards.iter_mut().zip(local_buckets) {
                    if !src.is_empty() {
                        dst.push(src);
                    }
                }
            }
        }

        Self::from_prehashed_shards(shards, aux_meta, default_sha512)
    }

    fn build_parallel_set_map<F>(&self, emit: F) -> PersistentNodeSetMap
    where
        F: for<'a> Fn(&'a Arc<str>, &'a SemanticNode, &mut [Vec<(u64, &'a str, Arc<str>)>; 16])
            + Sync,
    {
        type BorrowedEntry<'a> = (u64, &'a str, Arc<str>);
        type BorrowedBuckets<'a> = [Vec<BorrowedEntry<'a>>; 16];
        type BorrowedShards<'a> = [Vec<Vec<BorrowedEntry<'a>>>; 16];
        type GroupedBucket = Vec<(u64, Arc<str>, PersistentSet)>;

        let partitions = self.nodes.partitions();
        if partitions.is_empty() {
            return FastMap::new();
        }
        let workers = thread::available_parallelism()
            .map_or(1, std::num::NonZeroUsize::get)
            .min(16)
            .min(partitions.len());
        let mut sharded: BorrowedShards<'_> = std::array::from_fn(|_| Vec::new());

        if workers <= 1 || self.nodes.len() < PARALLEL_GRAPH_BUILD_THRESHOLD {
            let mut local: BorrowedBuckets<'_> = std::array::from_fn(|_| Vec::new());
            for part in &partitions {
                part.visit(|id_arc, node| {
                    emit(id_arc, node, &mut local);
                });
            }
            for (dst, src) in sharded.iter_mut().zip(local) {
                if !src.is_empty() {
                    dst.push(src);
                }
            }
        } else {
            let next_part = AtomicUsize::new(0);
            let partials: Vec<BorrowedBuckets<'_>> = thread::scope(|scope| {
                let emit_ref = &emit;
                let parts_ref = partitions.as_slice();
                let next_ref = &next_part;
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    handles.push(scope.spawn(move || {
                        let mut local: BorrowedBuckets<'_> = std::array::from_fn(|_| Vec::new());
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= parts_ref.len() {
                                break;
                            }
                            parts_ref[idx].visit(|id_arc, node| {
                                emit_ref(id_arc, node, &mut local);
                            });
                        }
                        local
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| h.join().expect("secondary index scan worker panicked"))
                    .collect()
            });
            for local in partials {
                for (dst, src) in sharded.iter_mut().zip(local) {
                    if !src.is_empty() {
                        dst.push(src);
                    }
                }
            }
        }

        let build_nibble = |vecs: Vec<Vec<BorrowedEntry<'_>>>| -> GroupedBucket {
            let total_entries: usize = vecs.iter().map(Vec::len).sum();
            if total_entries == 0 {
                return Vec::new();
            }
            let mut grouped: HashMap<&str, (u64, Vec<Arc<str>>)> =
                HashMap::with_capacity(total_entries / 2 + 1);
            for entries in vecs {
                for (kh, key, id_arc) in entries {
                    grouped
                        .entry(key)
                        .or_insert_with(|| (kh, Vec::new()))
                        .1
                        .push(id_arc);
                }
            }
            let mut out = Vec::with_capacity(grouped.len());
            for (key, (kh, mut ids)) in grouped {
                ids.sort_unstable();
                ids.dedup();
                out.push((kh, Arc::from(key), PersistentSet::from_sorted_unique(ids)));
            }
            out
        };

        let grouped_buckets: [GroupedBucket; 16] =
            if workers <= 1 || self.nodes.len() < PARALLEL_GRAPH_BUILD_THRESHOLD {
                sharded.map(build_nibble)
            } else {
                let slots: [Mutex<Option<Vec<Vec<BorrowedEntry<'_>>>>>; 16] =
                    sharded.map(|v| Mutex::new(Some(v)));
                let results: [Mutex<GroupedBucket>; 16] =
                    std::array::from_fn(|_| Mutex::new(Vec::new()));
                let next_idx = AtomicUsize::new(0);
                thread::scope(|scope| {
                    let slots_ref = &slots;
                    let results_ref = &results;
                    let next_ref = &next_idx;
                    for _ in 0..workers {
                        scope.spawn(move || loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= 16 {
                                break;
                            }
                            let vecs = slots_ref[idx]
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take();
                            if let Some(vecs) = vecs {
                                let part = build_nibble(vecs);
                                *results_ref[idx]
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) = part;
                            }
                        });
                    }
                });
                results.map(|m| m.into_inner().unwrap_or_else(std::sync::PoisonError::into_inner))
            };

        FastMap::from_prehashed_buckets(grouped_buckets)
    }

    fn by_module_index(&self) -> &PersistentNodeSetMap {
        self.by_module.get_or_init(|| {
            self.build_parallel_set_map(|id_arc, node, buckets| {
                let kh = hash_key_fast(&node.module);
                buckets[nibble_at_u64(kh, 0)].push((kh, node.module.as_str(), Arc::clone(id_arc)));
            })
        })
    }

    fn by_name_index(&self) -> &PersistentNodeSetMap {
        self.by_name.get_or_init(|| {
            self.build_parallel_set_map(|id_arc, node, buckets| {
                let kh = hash_key_fast(&node.name);
                buckets[nibble_at_u64(kh, 0)].push((kh, node.name.as_str(), Arc::clone(id_arc)));
            })
        })
    }

    pub(crate) fn warm_reverse_edges(&self) {
        let _ = self.reverse_edges_index();
    }

    /// Release lazily materialized secondary indexes (`by_module`, `by_name`, `reverse_edges`)
    /// so initialization-only traversals do not retain derived index tries across clones.
    pub fn clear_lazy_indexes(&mut self) {
        self.by_module = LazyIndex::uninitialized();
        self.by_name = LazyIndex::uninitialized();
        self.reverse_edges = LazyIndex::uninitialized();
    }

    /// Report whether each lazy secondary index (`by_module`, `by_name`, `reverse_edges`) is
    /// currently materialized.
    pub fn lazy_index_state(&self) -> (bool, bool, bool) {
        (
            self.by_module.get_if_init().is_some(),
            self.by_name.get_if_init().is_some(),
            self.reverse_edges.get_if_init().is_some(),
        )
    }

    #[cfg(test)]
    pub(crate) fn has_initialized_reverse_edges(&self) -> bool {
        self.reverse_edges.get_if_init().is_some()
    }

    fn reverse_edges_index(&self) -> &PersistentNodeSetMap {
        self.reverse_edges.get_or_init(|| {
            self.build_parallel_set_map(|id_arc, node, buckets| {
                for e in &node.edges {
                    let kh = hash_key_fast(&e.to);
                    buckets[nibble_at_u64(kh, 0)].push((kh, e.to.as_str(), Arc::clone(id_arc)));
                }
                visit_node_refs(node, |r| {
                    let kh = hash_key_fast(r);
                    buckets[nibble_at_u64(kh, 0)].push((kh, r, Arc::clone(id_arc)));
                });
            })
        })
    }

    /// Return the `O(1)` SHA-512 Merkle root hash of the entire semantic graph.
    pub fn merkle_root_hex(&self) -> String {
        self.nodes.merkle_root_hex()
    }

    /// Build a bounded `O(log_16 N)` cryptographic Merkle inclusion proof for `node_id`.
    pub fn prove_node_inclusion(&self, node_id: &str) -> Option<crate::merkle::MerkleInclusionProof> {
        self.nodes.prove_key(node_id)
    }

    /// Insert or replace a node while maintaining persistent module, symbol-name,
    /// and reverse-edge indexes in `O(deg(v) log_16 N)`.
    pub fn upsert_node(&mut self, node: SemanticNode) {
        let kh = MerkleNodeMap::<SemanticNode>::key_hash(&node.id);
        if let Some(old) = self.nodes.get_arc_with_hash(&node.id, &kh) {
            self.update_indexes_for_replace(&old, &node);
        } else {
            self.index_node(&node);
        }
        let id = node.id.clone();
        self.nodes.insert_with_hash(&id, kh, node);
    }

    fn transfer_module_source_layout(&mut self, departing: &SemanticNode, defer_merkle_hash: bool) {
        let Some(ref dep_layout) = departing.source_layout else {
            return;
        };
        if dep_layout.module_node_ids.is_empty() {
            return;
        }
        let target_id = dep_layout.module_node_ids.iter().find(|cand_id| {
            cand_id.as_str() != departing.id.as_str()
                && self.nodes.get_arc(cand_id.as_str()).is_some_and(|cand| {
                    cand.module == departing.module
                        && cand.file_path == departing.file_path
                        && !cand.is_confidential()
                        && cand.source_layout.is_some()
                })
        });
        let Some(target_id) = target_id.cloned() else {
            return;
        };
        let kh = MerkleNodeMap::<SemanticNode>::key_hash(&target_id);
        let Some(existing) = self.nodes.get_arc_with_hash(&target_id, &kh) else {
            return;
        };
        let mut updated = (*existing).clone();
        if let Some(ref mut target_layout) = updated.source_layout {
            target_layout.file_header.clone_from(&dep_layout.file_header);
            target_layout.header_sep.clone_from(&dep_layout.header_sep);
            target_layout.file_suffix.clone_from(&dep_layout.file_suffix);
            target_layout.module.clone_from(&dep_layout.module);
            target_layout.file_path.clone_from(&dep_layout.file_path);
            target_layout
                .module_node_ids
                .clone_from(&dep_layout.module_node_ids);
            target_layout
                .import_deps
                .clone_from(&dep_layout.import_deps);
            target_layout
                .projection_digest
                .clone_from(&dep_layout.projection_digest);
        }
        self.insert_node_with_mode(&target_id, kh, updated, defer_merkle_hash);
    }

    /// Remove a node by ID while updating all persistent indexes and reserving its ID tombstone.
    pub fn remove_node(&mut self, id: &str) -> bool {
        let kh = MerkleNodeMap::<SemanticNode>::key_hash(id);
        let Some(old) = self.nodes.get_arc_with_hash(id, &kh) else {
            return false;
        };
        self.unindex_node(&old);
        self.tombstones.mutate_entry(id, |slot| {
            *slot = Some(Arc::new(None));
        });
        let removed = self.nodes.remove_with_hash(id, &kh);
        if removed {
            self.transfer_module_source_layout(&old, false);
        }
        removed
    }

    /// Remove a node from this graph snapshot without recording a tombstone or transferring
    /// module source layout to siblings, for mirror synchronization across snapshots.
    pub fn evict_node(&mut self, id: &str) -> bool {
        let kh = MerkleNodeMap::<SemanticNode>::key_hash(id);
        let Some(old) = self.nodes.get_arc_with_hash(id, &kh) else {
            return false;
        };
        self.unindex_node(&old);
        self.nodes.remove_with_hash(id, &kh)
    }

    /// Returns `true` if `id` was previously removed and reserved as a tombstone.
    pub fn is_tombstoned(&self, id: &str) -> bool {
        self.tombstones.get(id).is_some()
    }

    /// Returns `true` when this graph snapshot contains at least one tombstoned node ID.
    pub const fn has_tombstones(&self) -> bool {
        !self.tombstones.is_empty()
    }

    /// Collect all tombstoned node IDs in sorted order.
    pub fn tombstone_ids(&self) -> BTreeSet<String> {
        self.tombstones.keys_sorted()
    }

    /// Record a tombstone for `id` in this graph snapshot without mutating live nodes.
    pub fn mark_tombstone(&mut self, id: &str) {
        self.tombstones.mutate_entry(id, |slot| {
            if slot.is_none() {
                *slot = Some(Arc::new(None));
            }
        });
    }

    /// Remove any tombstone entry for `id` from this graph snapshot.
    pub fn clear_tombstone(&mut self, id: &str) {
        self.tombstones.mutate_entry(id, |slot| *slot = None);
    }

    /// Share the tombstone set from `other` into this graph snapshot in `O(1)`.
    pub fn copy_tombstones_from(&mut self, other: &Self) {
        self.tombstones = other.tombstones.clone();
    }

    /// Compute sorted `(added, removed)` tombstone IDs when transitioning from `self` to `other`.
    pub fn diff_tombstones(&self, other: &Self) -> (Vec<String>, Vec<String>) {
        if self.tombstones.same_root(&other.tombstones) {
            return (Vec::new(), Vec::new());
        }
        let mut added = Vec::new();
        other.tombstones.visit_keys(|id| {
            if self.tombstones.get(id).is_none() {
                added.push(id.to_owned());
            }
        });
        let mut removed = Vec::new();
        self.tombstones.visit_keys(|id| {
            if other.tombstones.get(id).is_none() {
                removed.push(id.to_owned());
            }
        });
        added.sort();
        removed.sort();
        (added, removed)
    }

    pub(crate) fn reserve_migration_id(&mut self, id: &str, digest: &str) {
        self.tombstones
            .mutate_entry(id, |slot| *slot = Some(Arc::new(Some(digest.to_owned()))));
    }

    pub(crate) fn can_restore_migration(&self, n: &SemanticNode) -> bool {
        self.tombstones.get(&n.id).and_then(Option::as_ref)
            == Some(&crate::schema_change::digest(n))
    }

    pub(crate) fn release_migration_id(&mut self, id: &str) {
        self.tombstones.mutate_entry(id, |slot| *slot = None);
    }

    /// Allocate a fresh, unique opaque `NodeId` that collides with neither live nodes nor tombstones.
    pub fn allocate_unique_id(&self, prefix: &str, module: &str, name: &str) -> NodeId {
        loop {
            let seq = NEXT_NODE_UID.fetch_add(1, Ordering::Relaxed);
            let mut hasher = Sha384::new();
            hasher.update(prefix.as_bytes());
            hasher.update(b"::");
            hasher.update(module.as_bytes());
            hasher.update(b"::");
            hasher.update(name.as_bytes());
            hasher.update(b"::");
            hasher.update(seq.to_be_bytes());
            let digest = hex::encode(hasher.finalize());
            let candidate = format!("{prefix}_{}", &digest[..12]);
            if !self.nodes.contains_key(&candidate) && !self.is_tombstoned(&candidate) {
                return candidate;
            }
        }
    }

    /// Compute the deterministic candidate `NodeId` for `(prefix, module, name, attempt)`.
    pub fn deterministic_id_candidate(
        prefix: &str,
        module: &str,
        name: &str,
        attempt: u64,
    ) -> NodeId {
        let mut hasher = Sha384::new();
        hasher.update(prefix.as_bytes());
        hasher.update(b"::");
        hasher.update(module.as_bytes());
        hasher.update(b"::");
        hasher.update(name.as_bytes());
        hasher.update(b"::");
        hasher.update(attempt.to_be_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("{prefix}_{}", &digest[..12])
    }

    /// Deterministically derive the first unused, non-tombstoned node ID for `(prefix, module, name)`
    /// against this graph snapshot so `prepareOnly` and signed submission produce identical new IDs.
    pub fn allocate_deterministic_id(&self, prefix: &str, module: &str, name: &str) -> NodeId {
        let mut attempt: u64 = 0;
        loop {
            let candidate = Self::deterministic_id_candidate(prefix, module, name, attempt);
            if !self.nodes.contains_key(&candidate) && !self.is_tombstoned(&candidate) {
                return candidate;
            }
            attempt = attempt.saturating_add(1);
        }
    }

    /// Append a typed edge to `from` and update the reverse-edge index incrementally.
    pub fn add_edge(&mut self, from: &str, edge: Edge) -> bool {
        let Some(existing) = self.nodes.get_arc(from) else {
            return false;
        };
        let mut node = (*existing).clone();
        if node
            .edges
            .iter()
            .any(|e| e.to == edge.to && e.kind == edge.kind)
        {
            return false;
        }
        if let Some(ref mut backed) = self.index_backing {
            backed.add_rev(&edge.to, &node.id);
        }
        self.reverse_edges
            .mutate_if_init(|map| set_insert(map, &edge.to, &node.id));
        node.edges.push(edge);
        self.nodes.insert(node.id.clone(), node);
        true
    }

    /// Append or update a typed assumption on `node_id` and update the assumption index.
    pub fn add_assumption(&mut self, node_id: &str, assumption: Assumption) -> bool {
        let Some(old) = self.nodes.get_arc(node_id) else {
            return false;
        };
        let mut node = (*old).clone();
        if !apply_assumption_in_place(&mut node.assumptions, assumption) {
            return false;
        }
        self.update_assumptions_index_diff(&old.id, &old.assumptions, &node.assumptions);
        self.nodes.insert(node.id.clone(), node);
        true
    }

    /// Bulk-apply resource link additions (nodes, edges, assumptions) with a single
    /// bottom-up dirty Merkle rehash pass, preserving exact per-node edge/assumption order.
    pub fn apply_link_batch(
        &mut self,
        added_nodes: Vec<SemanticNode>,
        added_edges: Vec<(NodeId, Edge)>,
        added_assumptions: Vec<(NodeId, Assumption)>,
    ) -> (usize, usize) {
        if added_nodes.is_empty() && added_edges.is_empty() && added_assumptions.is_empty() {
            return (0, 0);
        }
        let mut nodes_added = 0usize;
        let mut edges_added = 0usize;
        let mut dirty = false;

        for mut node in added_nodes {
            node.compact();
            let kh = MerkleNodeMap::<SemanticNode>::key_hash(&node.id);
            if let Some(old) = self.nodes.get_arc_with_hash(&node.id, &kh) {
                self.update_indexes_for_replace(&old, &node);
            } else {
                self.index_node(&node);
            }
            let id = node.id.clone();
            self.nodes.insert_dirty_with_hash(&id, kh, node);
            nodes_added += 1;
            dirty = true;
        }

        if !added_edges.is_empty() || !added_assumptions.is_empty() {
            let mut order: Vec<NodeId> = Vec::new();
            let mut grouped: HashMap<NodeId, (Vec<Edge>, Vec<Assumption>)> = HashMap::new();
            for (from, edge) in added_edges {
                let entry = grouped.entry(from.clone()).or_insert_with(|| {
                    order.push(from);
                    (Vec::new(), Vec::new())
                });
                entry.0.push(edge);
            }
            for (node_id, assumption) in added_assumptions {
                let entry = grouped.entry(node_id.clone()).or_insert_with(|| {
                    order.push(node_id);
                    (Vec::new(), Vec::new())
                });
                entry.1.push(assumption);
            }

            for id in order {
                let Some((edges, assumptions)) = grouped.remove(&id) else {
                    continue;
                };
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(&id);
                let Some(existing_arc) = self.nodes.get_arc_with_hash(&id, &kh) else {
                    continue;
                };
                let mut node = (*existing_arc).clone();
                let mut changed = false;
                let mut assumptions_changed = false;

                for edge in edges {
                    if !node
                        .edges
                        .iter()
                        .any(|e| e.to == edge.to && e.kind == edge.kind)
                    {
                        if let Some(ref mut backed) = self.index_backing {
                            backed.add_rev(&edge.to, &node.id);
                        }
                        self.reverse_edges
                            .mutate_if_init(|map| set_insert(map, &edge.to, &node.id));
                        node.edges.push(edge);
                        edges_added += 1;
                        changed = true;
                    }
                }

                for assumption in assumptions {
                    if apply_assumption_in_place(&mut node.assumptions, assumption) {
                        assumptions_changed = true;
                        changed = true;
                    }
                }

                if changed {
                    if assumptions_changed {
                        self.update_assumptions_index_diff(
                            &existing_arc.id,
                            &existing_arc.assumptions,
                            &node.assumptions,
                        );
                    }
                    node.compact();
                    self.nodes.insert_dirty_with_hash(&id, kh, node);
                    dirty = true;
                }
            }
        }

        if dirty {
            self.nodes.rehash_dirty();
        }
        (nodes_added, edges_added)
    }

    /// Replace all stored resource/contract assumptions on `node_id` and update indexes.
    pub fn replace_assumptions(&mut self, node_id: &str, assumptions: Vec<Assumption>) -> bool {
        let Some(old) = self.nodes.get_arc(node_id) else {
            return false;
        };
        if old.assumptions == assumptions {
            return false;
        }
        let mut node = (*old).clone();
        node.assumptions = assumptions;
        self.update_assumptions_index_diff(&old.id, &old.assumptions, &node.assumptions);
        self.nodes.insert(node.id.clone(), node);
        true
    }

    /// Replace polyglot resource edges (`UsesResource` and `Implements` targeting resource nodes)
    /// on `node_id` while preserving all non-resource semantic edges.
    pub fn replace_resource_edges(&mut self, node_id: &str, new_resource_edges: Vec<Edge>) -> bool {
        let Some(old) = self.nodes.get_arc(node_id) else {
            return false;
        };
        let mut next_edges: Vec<Edge> = old
            .edges
            .iter()
            .filter(|e| {
                if e.kind == EdgeKind::UsesResource || e.kind == EdgeKind::References {
                    return false;
                }
                if e.kind == EdgeKind::Implements {
                    let points_to_resource = self
                        .get_node_meta(&e.to)
                        .is_none_or(|target| target.kind.is_polyglot_resource());
                    if points_to_resource {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        for edge in new_resource_edges {
            if !next_edges
                .iter()
                .any(|e| e.to == edge.to && e.kind == edge.kind)
            {
                next_edges.push(edge);
            }
        }
        if old.edges == next_edges {
            return false;
        }
        let mut node = (*old).clone();
        node.edges = next_edges;
        self.update_reverse_edges_diff(&old.id, &old, &node);
        self.nodes.insert(node.id.clone(), node);
        true
    }

    /// Return stored cross-language assumptions attached to `node_id`.
    pub fn node_assumptions(&self, node_id: &str) -> &[Assumption] {
        self.nodes
            .get(node_id)
            .map_or(&[], |n| n.assumptions.as_slice())
    }

    /// Return all consumer node IDs holding stored assumptions targeting `resource_id`.
    pub fn assumption_dependents(&self, resource_id: &str) -> BTreeSet<NodeId> {
        self.by_assumed_resource
            .get(resource_id)
            .map_or_else(BTreeSet::new, PersistentSet::keys_sorted)
    }

    /// Return all node IDs that currently store one or more assumptions.
    pub fn nodes_with_assumptions(&self) -> BTreeSet<NodeId> {
        self.nodes_with_assumptions.keys_sorted()
    }

    /// Evaluate every node's stored resource assumptions against the current graph and emit
    /// a `CausalConflict` for each broken assumption.
    pub fn collect_stale_assumption_conflicts(
        &self,
        caused_by_patch_ids: &[PatchId],
    ) -> Vec<CausalConflict> {
        let mut conflicts = Vec::new();
        for consumer_id in self.nodes_with_assumptions.keys_sorted() {
            let Some(consumer) = self.nodes.get_arc(&consumer_id) else {
                continue;
            };
            for assumption in &consumer.assumptions {
                if let Err((reason, old_reality, new_reality)) = self.check_assumption(assumption) {
                    conflicts.push(CausalConflict {
                        patch_id: format!("stale_consumer:{}", consumer.id),
                        caused_by_patch_ids: caused_by_patch_ids.to_vec(),
                        assumption: assumption.clone(),
                        reason: format!(
                            "Stale consumer {} ({}) broken by resource contract change: {reason}",
                            consumer.name, consumer.id
                        ),
                        old_reality,
                        new_reality,
                    });
                }
            }
        }
        conflicts
    }

    fn index_node(&mut self, node: &SemanticNode) {
        let id_arc: Arc<str> = Arc::from(node.id.as_str());
        if let Some(ref mut backed) = self.index_backing {
            backed.add_module(&node.module, &node.id);
            if let Some(fp) = effective_file_path_for_node(node) {
                backed.add_file(&fp, &node.id);
            }
            backed.add_name(&node.name, &node.id);
            for e in &node.edges {
                backed.add_rev(&e.to, &node.id);
            }
            visit_node_refs(node, |r| {
                backed.add_rev(r, &node.id);
            });
        }
        self.by_module
            .mutate_if_init(|map| set_insert_arc(map, &node.module, &id_arc));
        self.by_name
            .mutate_if_init(|map| set_insert_arc(map, &node.name, &id_arc));
        self.reverse_edges.mutate_if_init(|map| {
            for e in &node.edges {
                set_insert_arc(map, &e.to, &id_arc);
            }
            visit_node_refs(node, |r| {
                set_insert_arc(map, r, &id_arc);
            });
        });
        if !node.assumptions.is_empty() {
            self.nodes_with_assumptions.insert_arc(Arc::clone(&id_arc));
            for a in &node.assumptions {
                if let Some(target) = assumption_target_id(a) {
                    set_insert_arc(&mut self.by_assumed_resource, target, &id_arc);
                }
            }
        }
        if node.kind.is_polyglot_resource() {
            self.polyglot_resources.insert_arc(Arc::clone(&id_arc));
        }
        if crate::info_flow::node_confidentiality_level(node).is_restricted_target() {
            self.restricted_nodes.insert_arc(Arc::clone(&id_arc));
        }
        if node.kind.is_secret() {
            self.secret_nodes.insert_arc(Arc::clone(&id_arc));
        }
        if node.file_path.as_deref() == Some("ket.plugins") {
            self.plugin_contract_nodes.insert_arc(id_arc);
        }
    }

    fn unindex_node(&mut self, node: &SemanticNode) {
        if let Some(ref mut backed) = self.index_backing {
            backed.remove_module(&node.module, &node.id);
            if let Some(fp) = effective_file_path_for_node(node) {
                backed.remove_file(&fp, &node.id);
            }
            backed.remove_name(&node.name, &node.id);
            for e in &node.edges {
                backed.remove_rev(&e.to, &node.id);
            }
            visit_node_refs(node, |r| {
                backed.remove_rev(r, &node.id);
            });
        }
        self.by_module
            .mutate_if_init(|map| set_remove(map, &node.module, &node.id));
        self.by_name
            .mutate_if_init(|map| set_remove(map, &node.name, &node.id));
        self.reverse_edges.mutate_if_init(|map| {
            for e in &node.edges {
                set_remove(map, &e.to, &node.id);
            }
            visit_node_refs(node, |r| {
                set_remove(map, r, &node.id);
            });
        });
        if !node.assumptions.is_empty() {
            self.nodes_with_assumptions.remove(&node.id);
            for a in &node.assumptions {
                if let Some(target) = assumption_target_id(a) {
                    set_remove(&mut self.by_assumed_resource, target, &node.id);
                }
            }
        }
        if node.kind.is_polyglot_resource() {
            self.polyglot_resources.remove(&node.id);
        }
        if crate::info_flow::node_confidentiality_level(node).is_restricted_target() {
            self.restricted_nodes.remove(&node.id);
        }
        if node.kind.is_secret() {
            self.secret_nodes.remove(&node.id);
        }
        if node.file_path.as_deref() == Some("ket.plugins") {
            self.plugin_contract_nodes.remove(&node.id);
        }
    }

    fn update_assumptions_index_diff(
        &mut self,
        node_id: &str,
        old_assumptions: &[Assumption],
        new_assumptions: &[Assumption],
    ) {
        if old_assumptions == new_assumptions {
            return;
        }
        if old_assumptions.is_empty() && !new_assumptions.is_empty() {
            self.nodes_with_assumptions.insert(node_id);
        } else if !old_assumptions.is_empty() && new_assumptions.is_empty() {
            self.nodes_with_assumptions.remove(node_id);
        }
        let old_targets: BTreeSet<&str> = old_assumptions
            .iter()
            .filter_map(assumption_target_id)
            .collect();
        let new_targets: BTreeSet<&str> = new_assumptions
            .iter()
            .filter_map(assumption_target_id)
            .collect();
        for removed in old_targets.difference(&new_targets) {
            set_remove(&mut self.by_assumed_resource, removed, node_id);
        }
        for added in new_targets.difference(&old_targets) {
            set_insert(&mut self.by_assumed_resource, added, node_id);
        }
    }

    fn update_reverse_edges_diff(&mut self, node_id: &str, old: &SemanticNode, new: &SemanticNode) {
        let need_backed = self.index_backing.is_some();
        let need_mem = !self.reverse_edges.is_uninit_and_detach();
        if !need_backed && !need_mem {
            return;
        }
        if old.edges == new.edges
            && old.body == new.body
            && old.symbol_spans == new.symbol_spans
            && old.span_indexed == new.span_indexed
        {
            return;
        }
        if old.edges.is_empty()
            && new.edges.is_empty()
            && !has_any_body_ref(&old.body, Some(&old.symbol_spans), old.span_indexed)
            && !has_any_body_ref(&new.body, Some(&new.symbol_spans), new.span_indexed)
        {
            return;
        }
        let mut old_refs: BTreeSet<&str> = BTreeSet::new();
        for e in &old.edges {
            old_refs.insert(e.to.as_str());
        }
        visit_node_refs(old, |r| {
            old_refs.insert(r);
        });
        let mut new_refs: BTreeSet<&str> = BTreeSet::new();
        for e in &new.edges {
            new_refs.insert(e.to.as_str());
        }
        visit_node_refs(new, |r| {
            new_refs.insert(r);
        });
        if let Some(ref mut backed) = self.index_backing {
            for removed in old_refs.difference(&new_refs) {
                backed.remove_rev(removed, node_id);
            }
            for added in new_refs.difference(&old_refs) {
                backed.add_rev(added, node_id);
            }
        }
        if need_mem {
            self.reverse_edges.mutate_if_init(|map| {
                for removed in old_refs.difference(&new_refs) {
                    set_remove(map, removed, node_id);
                }
                for added in new_refs.difference(&old_refs) {
                    set_insert(map, added, node_id);
                }
            });
        }
    }

    fn update_file_index_diff(&mut self, old: &SemanticNode, new: &SemanticNode) {
        let Some(ref mut backed) = self.index_backing else {
            return;
        };
        let old_fp = effective_file_path_for_node(old);
        let new_fp = effective_file_path_for_node(new);
        if old_fp != new_fp {
            if let Some(fp) = old_fp {
                backed.remove_file(&fp, &old.id);
            }
            if let Some(fp) = new_fp {
                backed.add_file(&fp, &new.id);
            }
        }
    }

    fn update_indexes_for_replace(&mut self, old: &SemanticNode, new: &SemanticNode) {
        if old.module != new.module {
            if let Some(ref mut backed) = self.index_backing {
                backed.remove_module(&old.module, &old.id);
                backed.add_module(&new.module, &new.id);
            }
            self.by_module.mutate_if_init(|map| {
                set_remove(map, &old.module, &old.id);
                set_insert(map, &new.module, &new.id);
            });
        }
        self.update_file_index_diff(old, new);
        if old.name != new.name {
            if let Some(ref mut backed) = self.index_backing {
                backed.remove_name(&old.name, &old.id);
                backed.add_name(&new.name, &new.id);
            }
            self.by_name.mutate_if_init(|map| {
                set_remove(map, &old.name, &old.id);
                set_insert(map, &new.name, &new.id);
            });
        }
        self.update_reverse_edges_diff(&old.id, old, new);
        self.update_assumptions_index_diff(&old.id, &old.assumptions, &new.assumptions);
        let old_poly = old.kind.is_polyglot_resource();
        let new_poly = new.kind.is_polyglot_resource();
        if old_poly != new_poly {
            if new_poly {
                self.polyglot_resources.insert(&new.id);
            } else {
                self.polyglot_resources.remove(&old.id);
            }
        }
        let old_restricted =
            crate::info_flow::node_confidentiality_level(old).is_restricted_target();
        let new_restricted =
            crate::info_flow::node_confidentiality_level(new).is_restricted_target();
        if old_restricted != new_restricted {
            if new_restricted {
                self.restricted_nodes.insert(&new.id);
            } else {
                self.restricted_nodes.remove(&old.id);
            }
        }
        let old_secret = old.kind.is_secret();
        let new_secret = new.kind.is_secret();
        if old_secret != new_secret {
            if new_secret {
                self.secret_nodes.insert(&new.id);
            } else {
                self.secret_nodes.remove(&old.id);
            }
        }
        let old_plugin = old.file_path.as_deref() == Some("ket.plugins");
        let new_plugin = new.file_path.as_deref() == Some("ket.plugins");
        if old_plugin != new_plugin {
            if new_plugin {
                self.plugin_contract_nodes.insert(&new.id);
            } else {
                self.plugin_contract_nodes.remove(&old.id);
            }
        }
    }

    /// Return all `NodeKind::Secret` node IDs in `O(|secrets| log N)`.
    pub fn secret_node_ids(&self) -> BTreeSet<NodeId> {
        self.secret_nodes.keys_sorted()
    }

    /// Returns `true` if the graph contains any `NodeKind::Secret` nodes.
    pub const fn has_secret_nodes(&self) -> bool {
        !self.secret_nodes.is_empty()
    }

    /// Return all node IDs whose `file_path` is `"ket.plugins"` in `O(|matches| log N)`.
    pub fn plugin_contract_node_ids(&self) -> BTreeSet<NodeId> {
        self.plugin_contract_nodes.keys_sorted()
    }

    /// Return all polyglot resource nodes (`HttpRoute`, `DbTable`, `DbColumn`, `GraphQlType`,
    /// `GraphQlOperation`, `TauriCommand`) via the persistent index in `O(|resources| log N)`.
    pub fn polyglot_resource_nodes(&self) -> Vec<&SemanticNode> {
        let mut out = Vec::with_capacity(self.polyglot_resources.len());
        self.polyglot_resources.visit_keys_sorted(|id| {
            if let Some(n) = self.nodes.get(id) {
                out.push(n);
            }
        });
        out
    }

    /// Return all `OpaqueScope` and `PrivateLens` restricted node IDs in `O(|restricted| log N)`.
    pub fn restricted_node_ids(&self) -> BTreeSet<NodeId> {
        self.restricted_nodes.keys_sorted()
    }

    /// Returns `true` if the graph contains any `OpaqueScope` or `PrivateLens` restricted nodes.
    pub const fn has_restricted_nodes(&self) -> bool {
        !self.restricted_nodes.is_empty()
    }

    pub(crate) fn rehash_dirty(&mut self) {
        self.nodes.rehash_dirty();
    }

    pub fn get_node(&self, id: &str) -> Option<&SemanticNode> {
        self.nodes.get(id)
    }

    /// Lookup a node as an `Arc<SemanticNode>` without forcing full materialization of a
    /// file-backed graph.
    pub fn get_node_arc(&self, id: &str) -> Option<Arc<SemanticNode>> {
        self.nodes.get_arc(id)
    }

    /// Fallible `Arc<SemanticNode>` lookup surfacing backing I/O or integrity errors.
    pub fn try_get_node_arc(&self, id: &str) -> Result<Option<Arc<SemanticNode>>, String> {
        self.nodes.try_get_arc(id)
    }

    /// Return cumulative metadata and body materialization telemetry for this graph.
    pub fn read_telemetry(&self) -> GraphReadTelemetry {
        if let Some(ref backed) = self.index_backing {
            backed.backing.telemetry_snapshot()
        } else {
            self.nodes.backing_telemetry()
        }
    }

    /// Return evictable cache metrics for this graph's backing store, if file-backed.
    pub fn backing_cache_metrics(&self) -> Vec<crate::cache::CacheMetricsSnapshot> {
        self.nodes.backing_cache_metrics()
    }

    /// Return `(backing_directory_bytes, live_overlay_bytes)` for baseline memory attribution.
    pub fn baseline_memory_bytes(&self) -> (u64, u64) {
        let dir_bytes = self.nodes.backing_directory_bytes();
        let overlay_bytes = if self.nodes.is_backed() && !self.nodes.is_materialized() {
            let mut sum = (self.nodes.overlay_len() as u64).saturating_mul(96);
            self.nodes.visit_overlay_upserts(|_, node| {
                sum = sum.saturating_add(node.approx_heap_bytes() as u64);
            });
            sum
        } else {
            let mut sum = 0u64;
            for node in self.nodes.values() {
                sum = sum.saturating_add(node.approx_heap_bytes() as u64);
            }
            sum
        };
        (dir_bytes, overlay_bytes)
    }

    /// Return `(identity, strong_count)` of the shared file backing store, if file-backed.
    pub fn backing_identity(&self) -> Option<(usize, usize)> {
        self.nodes.backing_identity()
    }

    /// Propagate updated cache byte budgets to this graph's file backing store.
    pub fn apply_cache_budgets(&self, budgets: &crate::cache::WorkspaceCacheBudgets) {
        self.nodes.apply_cache_budgets(budgets);
    }

    /// Attach a workspace shared cache pool to this graph's file backing store.
    pub fn attach_cache_pool(&self, pool: &Arc<crate::cache_pool::WorkspaceCachePool>) {
        self.nodes.attach_cache_pool(pool);
    }

    /// Invalidate evictable caches on this graph's file backing store.
    pub fn invalidate_backing_caches(&self) {
        self.nodes.invalidate_backing_caches();
    }

    /// Visit lightweight [`SemanticNodeMeta`] for every live node in this graph without
    /// hydrating full node bodies or materializing a file-backed graph.
    pub fn visit_all_node_metas(&self, mut visitor: impl FnMut(&SemanticNodeMeta)) {
        if let Some(ref backed) = self.index_backing {
            let mut inner = |meta: &SemanticNodeMeta| {
                if self.nodes.get_overlay_entry(&meta.id).is_none() {
                    visitor(meta);
                }
            };
            if matches!(backed.backing.visit_all_node_metas(&mut inner), Ok(true)) {
                self.nodes.visit_overlay_upserts(|_, node| {
                    let meta = SemanticNodeMeta::from_node(node);
                    visitor(&meta);
                });
                return;
            }
        }
        for node in self.nodes.values() {
            let meta = SemanticNodeMeta::from_node(node);
            visitor(&meta);
        }
    }

    /// Fallible lightweight metadata lookup without decoding heavy node bodies from `.kpack`.
    pub fn try_get_node_meta(&self, id: &str) -> Result<Option<Arc<SemanticNodeMeta>>, String> {
        if let Some(overlay_entry) = self.nodes.get_overlay_entry(id) {
            return Ok(overlay_entry.map(|n| Arc::new(SemanticNodeMeta::from_node(&n))));
        }
        if let Some(ref backed) = self.index_backing {
            return backed.backing.get_node_meta(id);
        }
        Ok(self
            .nodes
            .get_arc(id)
            .map(|n| Arc::new(SemanticNodeMeta::from_node(&n))))
    }

    /// Lightweight metadata lookup without decoding heavy node bodies when file-backed.
    pub fn get_node_meta(&self, id: &str) -> Option<Arc<SemanticNodeMeta>> {
        self.try_get_node_meta(id).ok().flatten()
    }

    /// Fallible symbol name lookup without decoding heavy node bodies when file-backed.
    pub fn try_get_node_name(&self, id: &str) -> Result<Option<String>, String> {
        Ok(self.try_get_node_meta(id)?.map(|m| m.name.clone()))
    }

    /// Symbol name lookup without decoding heavy node bodies when file-backed.
    pub fn get_node_name(&self, id: &str) -> Option<String> {
        self.try_get_node_name(id).ok().flatten()
    }

    /// Return all normalized effective file paths in deterministic sorted order.
    pub fn get_files(&self) -> Vec<String> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(files) = backed.all_files() {
                return files;
            }
        }
        let mut files = BTreeSet::new();
        for node in self.nodes.values() {
            if let Some(fp) = effective_file_path_for_node(node) {
                files.insert(fp);
            }
        }
        files.into_iter().collect()
    }

    /// Return sorted node IDs belonging to `module` without decoding metadata blocks when
    /// file-backed.
    pub fn get_node_ids_by_module(&self, module: &str) -> Vec<NodeId> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.module_ids(module) {
                return ids.into_iter().collect();
            }
        }
        self.by_module_index()
            .get(module)
            .map_or_else(Vec::new, |ids| ids.keys_sorted().into_iter().collect())
    }

    /// Return the number of live nodes belonging to `module` without decoding metadata blocks
    /// when file-backed.
    pub fn module_node_count(&self, module: &str) -> usize {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.module_ids(module) {
                return ids.len();
            }
        }
        self.by_module_index()
            .get(module)
            .map_or(0, PersistentSet::len)
    }

    /// Return lightweight metadata for all nodes belonging to `module` in sorted ID order
    /// without decoding heavy node bodies when file-backed.
    pub fn get_node_metas_by_module(&self, module: &str) -> Vec<Arc<SemanticNodeMeta>> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.module_ids(module) {
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(m) = self.get_node_meta(&id) {
                        out.push(m);
                    }
                }
                return out;
            }
        }
        let Some(ids) = self.by_module_index().get(module) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(ids.len());
        ids.visit_keys_sorted(|id| {
            if let Some(m) = self.get_node_meta(id) {
                out.push(m);
            }
        });
        out
    }

    /// Return the backing metadata block index containing `id` when file-backed and not
    /// overridden by an in-memory overlay entry, without decoding the block.
    pub fn meta_block_id(&self, id: &str) -> Option<usize> {
        if self.nodes.get_overlay_entry(id).is_some() {
            return None;
        }
        self.index_backing
            .as_ref()
            .and_then(|backed| backed.backing.meta_block_id(id))
    }

    /// Return sorted node IDs whose normalized effective file path equals `file_path` without
    /// decoding metadata blocks when file-backed.
    pub fn get_node_ids_by_file(&self, file_path: &str) -> Vec<NodeId> {
        let norm = crate::types::normalize_rel_path_str(file_path);
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.file_ids(&norm) {
                return ids.into_iter().collect();
            }
        }
        let mut out = Vec::new();
        if let Some(name_ids) = self.by_name_index().get(&norm) {
            name_ids.visit_keys_sorted(|id| {
                if let Some(node) = self.nodes.get(id) {
                    if effective_file_path_for_node(node).as_deref() == Some(norm.as_str()) {
                        out.push(node.id.clone());
                    }
                }
            });
            if !out.is_empty() {
                return out;
            }
        }
        for node in self.nodes.values() {
            if effective_file_path_for_node(node).as_deref() == Some(norm.as_str()) {
                out.push(node.id.clone());
            }
        }
        out.sort();
        out
    }

    /// Return lightweight metadata for all nodes whose normalized effective file path equals
    /// `file_path` without decoding heavy node bodies or materializing the full graph.
    pub fn get_node_metas_by_file(&self, file_path: &str) -> Vec<Arc<SemanticNodeMeta>> {
        let norm = crate::types::normalize_rel_path_str(file_path);
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.file_ids(&norm) {
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(m) = self.get_node_meta(&id) {
                        out.push(m);
                    }
                }
                return out;
            }
        }
        let mut out = Vec::new();
        for node in self.nodes.values() {
            if effective_file_path_for_node(node).as_deref() == Some(norm.as_str()) {
                out.push(Arc::new(SemanticNodeMeta::from_node(node)));
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    /// Lookup lightweight metadata for all nodes with symbol `name` in sorted ID order
    /// without decoding heavy node bodies when file-backed.
    pub fn find_metas_by_name(&self, name: &str) -> Vec<Arc<SemanticNodeMeta>> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.name_ids(name) {
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(m) = self.get_node_meta(&id) {
                        out.push(m);
                    }
                }
                return out;
            }
        }
        let Some(ids) = self.by_name_index().get(name) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(ids.len());
        ids.visit_keys_sorted(|id| {
            if let Some(m) = self.get_node_meta(id) {
                out.push(m);
            }
        });
        out
    }

    /// Visit node IDs with symbol `name` and language `lang`, preferring language-tagged
    /// file-backed name indexes to avoid decoding per-node metadata blocks.
    pub fn visit_node_ids_by_name_and_lang(
        &self,
        name: &str,
        lang: &str,
        mut f: impl FnMut(&str),
    ) {
        if let Some(ref backed) = self.index_backing {
            if let Ok(Some(base_ids)) = backed.backing.name_node_ids_for_lang(name, lang) {
                let mut seen = BTreeSet::new();
                for id in base_ids {
                    if let Some(overlay) = self.nodes.get_overlay_entry(&id) {
                        if let Some(node) = overlay {
                            if node.name == name && node.language == lang {
                                seen.insert(id);
                            }
                        }
                        continue;
                    }
                    seen.insert(id);
                }
                if let Some(rem) = backed.name_removed.get(name) {
                    rem.visit_keys(|id| {
                        seen.remove(id);
                    });
                }
                if let Some(added) = backed.name_added.get(name) {
                    added.visit_keys(|id| {
                        if let Some(meta) = self.get_node_meta(id) {
                            if meta.language == lang {
                                seen.insert(id.to_owned());
                            }
                        }
                    });
                }
                for id in &seen {
                    f(id);
                }
                return;
            }
        }
        self.visit_node_metas_by_name(name, |meta| {
            if meta.language == lang {
                f(&meta.id);
            }
        });
    }

    /// Visit lightweight metadata for all nodes with symbol `name` without decoding heavy bodies.
    pub fn visit_node_metas_by_name(&self, name: &str, mut f: impl FnMut(&SemanticNodeMeta)) {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.name_ids(name) {
                for id in ids {
                    if let Some(meta) = self.get_node_meta(&id) {
                        f(&meta);
                    }
                }
                return;
            }
        }
        if let Some(ids) = self.by_name_index().get(name) {
            ids.visit_keys(|id| {
                if let Some(node) = self.nodes.get_arc(id) {
                    let meta = SemanticNodeMeta::from_node(&node);
                    f(&meta);
                }
            });
        }
    }

    /// Lookup lightweight metadata by `(module, name)` without decoding heavy node bodies.
    pub fn find_meta_by_module_and_name(
        &self,
        module: &str,
        name: &str,
    ) -> Option<Arc<SemanticNodeMeta>> {
        if let Some(ref backed) = self.index_backing {
            if module == "__assets__" {
                if let Ok(name_ids) = backed.name_ids(name) {
                    for id in name_ids {
                        if let Some(m) = self.get_node_meta(&id) {
                            if m.module == module && m.name == name {
                                return Some(m);
                            }
                        }
                    }
                    return None;
                }
            }
            if let Ok(mod_ids) = backed.module_ids(module) {
                if mod_ids.len() <= 64 {
                    for id in mod_ids {
                        if let Some(m) = self.get_node_meta(&id) {
                            if m.name == name {
                                return Some(m);
                            }
                        }
                    }
                    return None;
                }
                if let Ok(name_ids) = backed.name_ids(name) {
                    for id in name_ids {
                        if mod_ids.contains(&id) {
                            if let Some(m) = self.get_node_meta(&id) {
                                if m.module == module && m.name == name {
                                    return Some(m);
                                }
                            }
                        }
                    }
                    return None;
                }
            }
        }
        self.find_by_module_and_name_arc(module, name)
            .map(|n| Arc::new(SemanticNodeMeta::from_node(&n)))
    }

    /// Return all module names in deterministic sorted order via the module index.
    pub fn get_modules(&self) -> Vec<ModuleName> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(mods) = backed.all_modules() {
                return mods;
            }
        }
        self.by_module_index().keys_sorted().into_iter().collect()
    }

    /// Return all nodes belonging to `module` in deterministic sorted order as `Arc<SemanticNode>`,
    /// avoiding full graph or secondary-trie materialization when file-backed.
    pub fn get_nodes_by_module_arc(&self, module: &str) -> Vec<Arc<SemanticNode>> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.module_ids(module) {
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(n) = self.nodes.get_arc(&id) {
                        out.push(n);
                    }
                }
                return out;
            }
        }
        let Some(ids) = self.by_module_index().get(module) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(ids.len());
        ids.visit_keys_sorted(|id| {
            if let Some(n) = self.nodes.get_arc(id) {
                out.push(n);
            }
        });
        out
    }

    /// Return all nodes belonging to `module` in deterministic sorted order.
    pub fn get_nodes_by_module(&self, module: &str) -> Vec<&SemanticNode> {
        let Some(ids) = self.by_module_index().get(module) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(ids.len());
        ids.visit_keys_sorted(|id| {
            if let Some(n) = self.nodes.get(id) {
                out.push(n);
            }
        });
        out
    }

    /// Lookup all nodes with symbol `name` in deterministic sorted order as `Arc<SemanticNode>`
    /// without forcing full graph or secondary-trie materialization when file-backed.
    pub fn find_by_name_arc(&self, name: &str) -> Vec<Arc<SemanticNode>> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.name_ids(name) {
                let mut out = Vec::with_capacity(ids.len());
                for id in ids {
                    if let Some(n) = self.nodes.get_arc(&id) {
                        out.push(n);
                    }
                }
                return out;
            }
        }
        let Some(ids) = self.by_name_index().get(name) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(ids.len());
        ids.visit_keys_sorted(|id| {
            if let Some(n) = self.nodes.get_arc(id) {
                out.push(n);
            }
        });
        out
    }

    /// Lookup all nodes with symbol `name` in deterministic sorted order via the symbol index.
    pub fn find_by_name(&self, name: &str) -> Vec<&SemanticNode> {
        let Some(ids) = self.by_name_index().get(name) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(ids.len());
        ids.visit_keys_sorted(|id| {
            if let Some(n) = self.nodes.get(id) {
                out.push(n);
            }
        });
        out
    }

    /// Visit all nodes with symbol `name` via the symbol index without allocating intermediate collections.
    pub fn visit_nodes_by_name(&self, name: &str, mut f: impl FnMut(&SemanticNode)) {
        if let Some(ref backed) = self.index_backing {
            if let Ok(ids) = backed.name_ids(name) {
                for id in ids {
                    if let Some(node) = self.nodes.get_arc(&id) {
                        f(&node);
                    }
                }
                return;
            }
        }
        if let Some(ids) = self.by_name_index().get(name) {
            ids.visit_keys(|id| {
                if let Some(node) = self.nodes.get(id) {
                    f(node);
                }
            });
        }
    }

    /// Lookup a node by `(module, name)` as an `Arc<SemanticNode>` without materializing a
    /// file-backed graph or in-memory secondary tries.
    pub fn find_by_module_and_name_arc(&self, module: &str, name: &str) -> Option<Arc<SemanticNode>> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(mod_ids) = backed.module_ids(module) {
                if mod_ids.len() <= 64 {
                    for id in mod_ids {
                        if let Some(n) = self.nodes.get_arc(&id) {
                            if n.name == name {
                                return Some(n);
                            }
                        }
                    }
                    return None;
                }
                if let Ok(name_ids) = backed.name_ids(name) {
                    for id in name_ids {
                        if mod_ids.contains(&id) {
                            if let Some(n) = self.nodes.get_arc(&id) {
                                if n.module == module && n.name == name {
                                    return Some(n);
                                }
                            }
                        }
                    }
                    return None;
                }
            }
        }
        if let Some(by_name) = self.by_name.get_if_init() {
            let ids = by_name.get(name)?;
            let mut found = None;
            ids.visit_keys_sorted(|id| {
                if found.is_none() {
                    if let Some(n) = self.nodes.get_arc(id) {
                        if n.module == module {
                            found = Some(n);
                        }
                    }
                }
            });
            return found;
        }
        let ids = self.by_module_index().get(module)?;
        if ids.len() <= 64 {
            let mut found = None;
            ids.visit_keys_sorted(|id| {
                if found.is_none() {
                    if let Some(n) = self.nodes.get_arc(id) {
                        if n.name == name {
                            found = Some(n);
                        }
                    }
                }
            });
            return found;
        }
        let name_ids = self.by_name_index().get(name)?;
        let mut found = None;
        name_ids.visit_keys_sorted(|id| {
            if found.is_none() {
                if let Some(n) = self.nodes.get_arc(id) {
                    if n.module == module {
                        found = Some(n);
                    }
                }
            }
        });
        found
    }

    /// Lookup a node by `(module, name)` via the symbol or module index.
    pub fn find_by_module_and_name(&self, module: &str, name: &str) -> Option<&SemanticNode> {
        if let Some(by_name) = self.by_name.get_if_init() {
            let ids = by_name.get(name)?;
            let mut found = None;
            ids.visit_keys_sorted(|id| {
                if found.is_none() {
                    if let Some(n) = self.nodes.get(id) {
                        if n.module == module {
                            found = Some(n);
                        }
                    }
                }
            });
            return found;
        }
        let ids = self.by_module_index().get(module)?;
        if ids.len() <= 64 {
            let mut found = None;
            ids.visit_keys_sorted(|id| {
                if found.is_none() {
                    if let Some(n) = self.nodes.get(id) {
                        if n.name == name {
                            found = Some(n);
                        }
                    }
                }
            });
            return found;
        }
        let name_ids = self.by_name_index().get(name)?;
        let mut found = None;
        name_ids.visit_keys_sorted(|id| {
            if found.is_none() {
                if let Some(n) = self.nodes.get(id) {
                    if n.module == module {
                        found = Some(n);
                    }
                }
            }
        });
        found
    }

    /// Lookup an asset node by its current `file_path` (or legacy `name` fallback),
    /// supporting stable creation `NodeId`s that survive `MoveNode` / `SetProjection`.
    pub fn find_asset_by_path(&self, rel_path: &str) -> Option<&SemanticNode> {
        self.get_nodes_by_module("__assets__")
            .into_iter()
            .find(|n| {
                n.kind == NodeKind::Asset
                    && n.file_path.as_deref().unwrap_or(&n.name) == rel_path
            })
            .or_else(|| {
                self.find_by_module_and_name("__assets__", rel_path)
                    .filter(|n| n.kind == NodeKind::Asset)
            })
    }

    /// Return all node IDs referencing `target_id` via edges or `@{target_id}` templates.
    pub fn incoming_referrers(&self, target_id: &str) -> BTreeSet<NodeId> {
        if let Some(ref backed) = self.index_backing {
            if let Ok(referrers) = backed.reverse_referrers(target_id) {
                return referrers;
            }
        }
        if let Some(referrers) = self.reverse_edges_index().get(target_id) {
            referrers.keys_sorted()
        } else {
            BTreeSet::new()
        }
    }

    /// Compute the exact set of node IDs added, removed, or modified between `self` and `other`
    /// in `O(k log N)`, skipping unchanged Merkle subtrees in `O(1)`.
    pub fn diff_node_ids(&self, other: &Self) -> BTreeSet<NodeId> {
        self.nodes.diff_keys(&other.nodes)
    }

    /// Return ONLY the module names affected between `self` and `other` in `O(k log N)`.
    pub fn dirty_modules(&self, other: &Self) -> BTreeSet<ModuleName> {
        let mut mods = BTreeSet::new();
        for id in self.diff_node_ids(other) {
            if let Some(n) = self.get_node_arc(&id) {
                mods.insert(n.module.as_str().to_owned());
            }
            if let Some(n) = other.get_node_arc(&id) {
                mods.insert(n.module.as_str().to_owned());
            }
        }
        mods
    }

    /// Compute the transitive reverse-dependency cone of `changed_ids` via `reverse_edges`.
    pub fn dirty_cone(&self, changed_ids: &BTreeSet<NodeId>) -> BTreeSet<NodeId> {
        let mut cone = BTreeSet::new();
        let mut queue = VecDeque::new();
        for id in changed_ids {
            if cone.insert(id.clone()) {
                queue.push_back(id.clone());
            }
        }
        if self.index_backing.is_some() {
            while let Some(cur) = queue.pop_front() {
                for r in self.incoming_referrers(&cur) {
                    if cone.insert(r.clone()) {
                        queue.push_back(r);
                    }
                }
            }
            return cone;
        }
        let rev = self.reverse_edges_index();
        while let Some(cur) = queue.pop_front() {
            if let Some(referrers) = rev.get(&cur) {
                referrers.visit_keys(|r| {
                    if cone.insert(r.to_string()) {
                        queue.push_back(r.to_string());
                    }
                });
            }
        }
        cone
    }

    /// Compute the transitive reverse-dependency cone of `changed_ids` alongside the shortest
    /// seed-to-affected path (`[seed, ..., node]`) for each reached node.
    ///
    /// Intended strictly for opt-in `--explain` / MCP `explain: true` provenance; standard
    /// verification paths should continue calling [`Self::dirty_cone`] to avoid path allocations.
    pub fn dirty_cone_with_paths(
        &self,
        changed_ids: &BTreeSet<NodeId>,
        max_hops: usize,
    ) -> BTreeMap<NodeId, Vec<NodeId>> {
        let mut paths: BTreeMap<NodeId, Vec<NodeId>> = BTreeMap::new();
        let mut queue: VecDeque<NodeId> = VecDeque::new();
        for id in changed_ids {
            if !paths.contains_key(id) {
                paths.insert(id.clone(), vec![id.clone()]);
                queue.push_back(id.clone());
            }
        }
        let limit = max_hops.max(1);
        if self.index_backing.is_some() {
            while let Some(cur) = queue.pop_front() {
                let cur_path = paths.get(&cur).cloned().unwrap_or_default();
                for r in self.incoming_referrers(&cur) {
                    if !paths.contains_key(&r) {
                        let mut next_path = cur_path.clone();
                        if next_path.len() < limit {
                            next_path.push(r.clone());
                        }
                        paths.insert(r.clone(), next_path);
                        queue.push_back(r);
                    }
                }
            }
            return paths;
        }
        let rev = self.reverse_edges_index();
        while let Some(cur) = queue.pop_front() {
            let cur_path = paths.get(&cur).cloned().unwrap_or_default();
            if let Some(referrers) = rev.get(&cur) {
                let mut sorted = Vec::new();
                referrers.visit_keys(|r| sorted.push(r.to_owned()));
                sorted.sort();
                for r in sorted {
                    if !paths.contains_key(&r) {
                        let mut next_path = cur_path.clone();
                        if next_path.len() < limit {
                            next_path.push(r.clone());
                        }
                        paths.insert(r.clone(), next_path);
                        queue.push_back(r);
                    }
                }
            }
        }
        paths
    }

    /// Compute the forward transitive dependency closure of `seeds`, including
    /// same-module siblings, outgoing graph edges, span-indexed references, and
    /// legacy `@{nodeId}` template references.
    ///
    /// Missing seed IDs remain in the returned set so [`Self::subgraph_digest`] distinguishes
    /// absent targets from present ones.
    pub fn forward_closure(&self, seeds: &BTreeSet<NodeId>) -> BTreeSet<NodeId> {
        let mut closure = BTreeSet::new();
        let mut queue = VecDeque::new();
        let mut expanded_modules = BTreeSet::new();
        for id in seeds {
            if closure.insert(id.clone()) {
                queue.push_back(id.clone());
            }
        }
        while let Some(cur) = queue.pop_front() {
            let Some(node) = self.get_node_arc(&cur) else {
                continue;
            };
            if node.kind != NodeKind::Asset
                && !node.kind.is_polyglot_resource()
                && !node.kind.is_secret()
                && expanded_modules.insert(node.module.clone())
            {
                for sibling in self.get_nodes_by_module_arc(&node.module) {
                    if closure.insert(sibling.id.clone()) {
                        queue.push_back(sibling.id.clone());
                    }
                }
            }
            for edge in &node.edges {
                if self.nodes.contains_key(edge.to.as_str())
                    && closure.insert(edge.to.as_str().to_owned())
                {
                    queue.push_back(edge.to.as_str().to_owned());
                }
            }
            visit_node_refs(&node, |target| {
                if self.nodes.contains_key(target) && closure.insert(target.to_string()) {
                    queue.push_back(target.to_string());
                }
            });
        }
        closure
    }

    /// Compute the verification cone for `seeds` relative to an optional `base` graph:
    /// reverse dependents in both `self` and `base`, remaining siblings of deleted nodes,
    /// and the full forward transitive dependency closure in `self`.
    ///
    /// When any seed is a `NodeKind::Asset` (e.g., compiler config, manifest, lockfile, or
    /// ambient declaration file), includes all non-asset nodes in `self` so downstream callers
    /// cannot collapse an asset-only edit to an empty source cone.
    pub fn verification_cone(
        &self,
        base: Option<&Self>,
        seeds: &BTreeSet<NodeId>,
    ) -> BTreeSet<NodeId> {
        let mut affected = self.dirty_cone(seeds);
        let mut touches_asset = false;
        for id in seeds {
            if self
                .get_node_meta(id)
                .is_some_and(|n| n.kind == NodeKind::Asset)
                || base
                    .and_then(|prev| prev.get_node_meta(id))
                    .is_some_and(|n| n.kind == NodeKind::Asset)
            {
                touches_asset = true;
                break;
            }
        }
        if let Some(prev) = base {
            for id in prev.dirty_cone(seeds) {
                affected.insert(id.clone());
                if !self.nodes.contains_key(&id) {
                    if let Some(old_node) = prev.get_node_meta(&id) {
                        if old_node.kind != NodeKind::Asset
                            && !old_node.kind.is_polyglot_resource()
                            && !old_node.kind.is_secret()
                        {
                            for sibling in self.get_node_metas_by_module(&old_node.module) {
                                affected.insert(sibling.id.clone());
                            }
                        }
                    }
                }
            }
        }
        if touches_asset {
            for node in self.nodes.values() {
                if node.kind != NodeKind::Asset {
                    affected.insert(node.id.clone());
                }
            }
        }
        self.forward_closure(&affected)
    }

    /// Compute a canonical SHA-512 content digest over `node_ids`, hashing every semantic
    /// field of present nodes via [`MerkleValue::merkle_digest`] and explicitly tagging
    /// missing IDs.
    pub fn subgraph_digest(&self, node_ids: &BTreeSet<NodeId>) -> String {
        let mut h = Sha512::new();
        h.update(b"ket-subgraph-v2:");
        h.update((node_ids.len() as u64).to_be_bytes());
        for id in node_ids {
            if let Some(node) = self.get_node(id) {
                h.update([1u8]);
                feed_str(&mut h, id);
                h.update(node.merkle_digest());
            } else {
                h.update([0u8]);
                feed_str(&mut h, id);
            }
        }
        hex::encode(h.finalize())
    }

    /// Returns `true` if any live node in `node_ids` carries an outgoing edge of `effect`.
    pub fn has_effect_in_subgraph(&self, node_ids: &BTreeSet<NodeId>, effect: &EdgeKind) -> bool {
        node_ids
            .iter()
            .filter_map(|id| self.get_node_meta(id))
            .any(|node| node.edges.iter().any(|edge| &edge.kind == effect))
    }

    /// Select witnesses whose `target_nodes` intersect the dirty reverse-dependency cone,
    /// plus global witnesses (`target_nodes.is_empty()`).
    pub fn select_affected_witnesses<'a>(
        &self,
        changed_ids: &BTreeSet<NodeId>,
        witnesses: &'a [Witness],
    ) -> Vec<&'a Witness> {
        if changed_ids.is_empty() {
            return Vec::new();
        }
        let cone = self.dirty_cone(changed_ids);
        witnesses
            .iter()
            .filter(|w| {
                w.target_nodes.is_empty() || w.target_nodes.iter().any(|t| cone.contains(t))
            })
            .collect()
    }

    /// Select affected witnesses via a target-indexed [`WitnessIndex`], touching only
    /// buckets for nodes in the dirty reverse-dependency cone plus the global bucket.
    pub fn select_affected_witnesses_indexed<'a>(
        &self,
        changed_ids: &BTreeSet<NodeId>,
        index: &'a WitnessIndex,
    ) -> WitnessSelection<'a> {
        if changed_ids.is_empty() {
            return WitnessSelection {
                witnesses: Vec::new(),
                examined_candidates: 0,
            };
        }
        let cone = self.dirty_cone(changed_ids);
        index.select_for_cone(&cone)
    }

    pub fn assume_contract(&self, node_id: &str) -> Result<Assumption, String> {
        let node = self
            .get_node_meta(node_id)
            .ok_or_else(|| format!("Cannot assume contract of missing node {node_id}"))?;
        Ok(Assumption::Contract {
            node_id: node.id.clone(),
            expected_contract_hash: hash_contract(&node.contract),
            expected_summary: format_contract_summary(&node.contract),
        })
    }

    pub fn query_node_ids(&self, query: &QueryKind, target: &str) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = match query {
            QueryKind::ModuleNodes => {
                if let Some(ref backed) = self.index_backing {
                    if let Ok(set) = backed.module_ids(target) {
                        set.into_iter().collect()
                    } else if let Some(s) = self.by_module_index().get(target) {
                        s.keys_sorted().into_iter().collect()
                    } else {
                        Vec::new()
                    }
                } else if let Some(s) = self.by_module_index().get(target) {
                    s.keys_sorted().into_iter().collect()
                } else {
                    Vec::new()
                }
            }
            QueryKind::Implementors => self
                .incoming_referrers(target)
                .into_iter()
                .filter(|id| {
                    self.get_node_arc(id).is_some_and(|n| {
                        n.edges
                            .iter()
                            .any(|e| e.to == target && e.kind == EdgeKind::Implements)
                    })
                })
                .collect(),
            QueryKind::Callers => self
                .incoming_referrers(target)
                .into_iter()
                .filter(|id| {
                    self.get_node_arc(id).is_some_and(|n| {
                        n.edges
                            .iter()
                            .any(|e| e.to == target && e.kind == EdgeKind::Calls)
                    })
                })
                .collect(),
        };
        ids.sort();
        ids
    }

    pub fn assume_query(&self, query: QueryKind, target: &str) -> Assumption {
        let expected_node_ids = self.query_node_ids(&query, target);
        Assumption::Query {
            query,
            target: target.to_string(),
            expected_node_ids,
        }
    }

    pub fn check_assumption(&self, assumption: &Assumption) -> Result<(), (String, String, String)> {
        match assumption {
            Assumption::Contract {
                node_id,
                expected_contract_hash,
                expected_summary,
            } => {
                let Some(node) = self.get_node_meta(node_id) else {
                    return Err((
                        format!("Assumed node {node_id} was deleted"),
                        expected_summary.clone(),
                        "<deleted>".to_string(),
                    ));
                };
                let actual_hash = hash_contract(&node.contract);
                if &actual_hash != expected_contract_hash {
                    return Err((
                        format!("Contract of {} ({}) changed", node.name, node_id),
                        expected_summary.clone(),
                        format_contract_summary(&node.contract),
                    ));
                }
            }
            Assumption::BehaviorTag {
                node_id,
                tag,
                expected_present,
            } => {
                let Some(node) = self.get_node_meta(node_id) else {
                    return Err((
                        format!("Assumed node {node_id} was deleted"),
                        format!("tag {tag}={expected_present}"),
                        "<deleted>".to_string(),
                    ));
                };
                let present = node.contract.behavior_tags.iter().any(|t| t == tag);
                if present != *expected_present {
                    return Err((
                        format!("Behavior tag {tag} on {} changed", node.name),
                        format!("{tag}={expected_present}"),
                        format!("{tag}={present}"),
                    ));
                }
            }
            Assumption::Query {
                query,
                target,
                expected_node_ids,
            } => {
                let mut expected = expected_node_ids.clone();
                expected.sort();
                let actual = self.query_node_ids(query, target);
                if actual != expected {
                    return Err((
                        format!("Query {query:?}({target}) membership changed"),
                        format!("{expected:?}"),
                        format!("{actual:?}"),
                    ));
                }
            }
        }
        Ok(())
    }

    fn insert_node_with_mode(
        &mut self,
        node_id: &str,
        kh: [u8; 64],
        node: SemanticNode,
        defer_merkle_hash: bool,
    ) {
        if defer_merkle_hash {
            self.nodes.insert_dirty_with_hash(node_id, kh, node);
        } else {
            self.nodes.insert_with_hash(node_id, kh, node);
        }
    }

    pub(crate) fn apply_body_or_proj_with_cached(
        &mut self,
        op: &GraphOp,
        kh: [u8; 64],
        old: &SemanticNode,
        defer_merkle_hash: bool,
    ) {
        match op {
            GraphOp::SetProjection {
                node_id,
                projection,
            } => {
                let source_layout = old.source_layout.clone();
                let node = SemanticNode {
                    id: old.id.clone(),
                    module: old.module.clone(),
                    kind: old.kind.clone(),
                    name: old.name.clone(),
                    language: old.language.clone(),
                    file_path: projection.file_path.clone(),
                    directive: projection.directive.clone(),
                    order_rank: projection.order_rank,
                    leading_trivia: projection.leading_trivia.clone(),
                    previous_names: old.previous_names.clone(),
                    exported: projection.exported,
                    is_default_export: projection.is_default_export,
                    contract: old.contract.clone(),
                    body: old.body.clone(),
                    edges: old.edges.clone(),
                    external_imports: projection.external_imports.clone(),
                    symbol_spans: old.symbol_spans.clone(),
                    span_indexed: old.span_indexed,
                    assumptions: old.assumptions.clone(),
                    blob_ref: old.blob_ref.clone(),
                    secret_metadata: old.secret_metadata.clone(),
                    confidentiality: old.confidentiality.clone(),
                    source_layout,
                };
                self.update_file_index_diff(old, &node);
                self.insert_node_with_mode(node_id, kh, node, defer_merkle_hash);
            }
            GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges,
                new_symbol_spans,
                new_blob_ref,
            } => {
                let (symbol_spans, span_indexed) = match new_symbol_spans {
                    Some(spans) => (spans.clone(), true),
                    None => (Vec::new(), false),
                };
                let secret_metadata = if old.kind.is_secret() {
                    serde_json::from_str::<crate::secrets::SecretMetadata>(new_body)
                        .ok()
                        .map(Box::new)
                        .or_else(|| old.secret_metadata.clone())
                } else {
                    old.secret_metadata.clone()
                };
                let confidentiality =
                    crate::secrets::ConfidentialityEnvelope::try_parse_from_body(new_body)
                        .map(Box::new)
                        .or_else(|| old.confidentiality.clone());
                let is_confidential = confidentiality.is_some();
                let node = SemanticNode {
                    id: old.id.clone(),
                    module: old.module.clone(),
                    kind: old.kind.clone(),
                    name: old.name.clone(),
                    language: old.language.clone(),
                    file_path: old.file_path.clone(),
                    directive: old.directive.clone(),
                    order_rank: old.order_rank,
                    leading_trivia: if is_confidential {
                        None
                    } else {
                        old.leading_trivia.clone()
                    },
                    previous_names: old.previous_names.clone(),
                    exported: old.exported,
                    is_default_export: old.is_default_export,
                    contract: old.contract.clone(),
                    body: new_body.clone(),
                    edges: new_edges.clone(),
                    external_imports: old.external_imports.clone(),
                    symbol_spans,
                    span_indexed,
                    assumptions: old.assumptions.clone(),
                    blob_ref: new_blob_ref.clone().map(Box::new),
                    secret_metadata,
                    confidentiality,
                    source_layout: if is_confidential {
                        None
                    } else {
                        old.source_layout.clone()
                    },
                };
                self.update_reverse_edges_diff(node_id, old, &node);
                self.insert_node_with_mode(node_id, kh, node, defer_merkle_hash);
            }
            GraphOp::ChangeContract {
                node_id,
                new_contract,
                new_body,
                new_edges,
                new_symbol_spans,
                new_blob_ref,
            } => {
                let (symbol_spans, span_indexed) = match new_symbol_spans {
                    Some(spans) => (spans.clone(), true),
                    None => (Vec::new(), false),
                };
                let secret_metadata = if old.kind.is_secret() {
                    serde_json::from_str::<crate::secrets::SecretMetadata>(new_body)
                        .ok()
                        .map(Box::new)
                        .or_else(|| old.secret_metadata.clone())
                } else {
                    old.secret_metadata.clone()
                };
                let confidentiality =
                    crate::secrets::ConfidentialityEnvelope::try_parse_from_body(new_body)
                        .map(Box::new)
                        .or_else(|| old.confidentiality.clone());
                let is_confidential = confidentiality.is_some();
                let node = SemanticNode {
                    id: old.id.clone(),
                    module: old.module.clone(),
                    kind: old.kind.clone(),
                    name: old.name.clone(),
                    language: old.language.clone(),
                    file_path: old.file_path.clone(),
                    directive: old.directive.clone(),
                    order_rank: old.order_rank,
                    leading_trivia: if is_confidential {
                        None
                    } else {
                        old.leading_trivia.clone()
                    },
                    previous_names: old.previous_names.clone(),
                    exported: old.exported,
                    is_default_export: old.is_default_export,
                    contract: new_contract.clone(),
                    body: new_body.clone(),
                    edges: new_edges.clone(),
                    external_imports: old.external_imports.clone(),
                    symbol_spans,
                    span_indexed,
                    assumptions: old.assumptions.clone(),
                    blob_ref: new_blob_ref.clone().map(Box::new),
                    secret_metadata,
                    confidentiality,
                    source_layout: if is_confidential {
                        None
                    } else {
                        old.source_layout.clone()
                    },
                };
                self.update_reverse_edges_diff(node_id, old, &node);
                self.insert_node_with_mode(node_id, kh, node, defer_merkle_hash);
            }
            _ => unreachable!("apply_body_or_proj_with_cached called with unsupported op"),
        }
    }

    pub fn apply_op(&mut self, op: &GraphOp) -> Result<(), String> {
        self.apply_op_with_mode(op, false)
    }

    pub(crate) fn apply_op_with_mode(
        &mut self,
        op: &GraphOp,
        defer_merkle_hash: bool,
    ) -> Result<(), String> {
        match op {
            GraphOp::SetProjection { node_id, .. } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
                let old = self
                    .nodes
                    .get_arc_with_hash(node_id, &kh)
                    .ok_or_else(|| format!("SetProjection on missing node {node_id}"))?;
                self.apply_body_or_proj_with_cached(op, kh, &old, defer_merkle_hash);
            }
            GraphOp::AddNode { node } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(&node.id);
                if self.nodes.contains_key(&node.id) {
                    return Err(format!(
                        "AddNode collision: node {} already exists",
                        node.id
                    ));
                }
                if self.is_tombstoned(&node.id) {
                    return Err(format!(
                        "AddNode rejected: node {} was previously removed",
                        node.id
                    ));
                }
                self.index_node(node);
                self.insert_node_with_mode(&node.id, kh, node.clone(), defer_merkle_hash);
            }
            GraphOp::RemoveNode { node_id } => {
                if defer_merkle_hash {
                    self.nodes.rehash_dirty();
                }
                self.remove_node(node_id);
            }
            GraphOp::MutateBody { node_id, .. } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
                let old = self
                    .nodes
                    .get_arc_with_hash(node_id, &kh)
                    .ok_or_else(|| format!("MutateBody on missing node {node_id}"))?;
                self.apply_body_or_proj_with_cached(op, kh, &old, defer_merkle_hash);
            }
            GraphOp::ChangeContract { node_id, .. } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
                let old = self
                    .nodes
                    .get_arc_with_hash(node_id, &kh)
                    .ok_or_else(|| format!("ChangeContract on missing node {node_id}"))?;
                self.apply_body_or_proj_with_cached(op, kh, &old, defer_merkle_hash);
            }
            GraphOp::RenameSymbol { node_id, new_name } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
                let old = self
                    .nodes
                    .get_arc_with_hash(node_id, &kh)
                    .ok_or_else(|| format!("RenameSymbol on missing node {node_id}"))?;
                let mut node = (*old).clone();
                if node.name != *new_name && !node.previous_names.contains(&node.name) {
                    node.previous_names.push(node.name.clone());
                }
                node.name.clone_from(new_name);
                if old.name != node.name {
                    if let Some(ref mut backed) = self.index_backing {
                        backed.remove_name(&old.name, node_id);
                        backed.add_name(&node.name, node_id);
                    }
                    self.by_name.mutate_if_init(|map| {
                        set_remove(map, &old.name, node_id);
                        set_insert(map, &node.name, node_id);
                    });
                }
                self.update_file_index_diff(&old, &node);
                self.insert_node_with_mode(node_id, kh, node, defer_merkle_hash);
            }
            GraphOp::MoveNode {
                node_id,
                target_module,
                target_file_path,
            } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
                let old = self
                    .nodes
                    .get_arc_with_hash(node_id, &kh)
                    .ok_or_else(|| format!("MoveNode on missing node {node_id}"))?;
                let mut node = (*old).clone();
                let moved = old.module != *target_module
                    || old.file_path.as_deref() != target_file_path.as_deref();
                if moved {
                    self.transfer_module_source_layout(&old, defer_merkle_hash);
                }
                node.module = crate::SharedStr::from(target_module);
                node.file_path = target_file_path.as_deref().map(crate::SharedStr::new);
                if moved {
                    node.source_layout = None;
                }
                if old.module != node.module {
                    if let Some(ref mut backed) = self.index_backing {
                        backed.remove_module(&old.module, node_id);
                        backed.add_module(&node.module, node_id);
                    }
                    self.by_module.mutate_if_init(|map| {
                        set_remove(map, &old.module, node_id);
                        set_insert(map, &node.module, node_id);
                    });
                }
                let old_plugin = old.file_path.as_deref() == Some("ket.plugins");
                let new_plugin = node.file_path.as_deref() == Some("ket.plugins");
                if old_plugin != new_plugin {
                    if new_plugin {
                        self.plugin_contract_nodes.insert(node_id);
                    } else {
                        self.plugin_contract_nodes.remove(node_id);
                    }
                }
                self.update_file_index_diff(&old, &node);
                self.insert_node_with_mode(node_id, kh, node, defer_merkle_hash);
            }
            GraphOp::ResolveSuperposition {
                node_id,
                unified_contract,
                unified_body,
                unified_edges,
                unified_symbol_spans,
                unified_blob_ref,
                ..
            } => {
                let kh = MerkleNodeMap::<SemanticNode>::key_hash(node_id);
                let old = self
                    .nodes
                    .get_arc_with_hash(node_id, &kh)
                    .ok_or_else(|| format!("ResolveSuperposition on missing node {node_id}"))?;
                let (symbol_spans, span_indexed) = match unified_symbol_spans {
                    Some(spans) => (spans.clone(), true),
                    None => (Vec::new(), false),
                };
                let secret_metadata = if old.kind.is_secret() {
                    serde_json::from_str::<crate::secrets::SecretMetadata>(unified_body)
                        .ok()
                        .map(Box::new)
                        .or_else(|| old.secret_metadata.clone())
                } else {
                    old.secret_metadata.clone()
                };
                let confidentiality =
                    crate::secrets::ConfidentialityEnvelope::try_parse_from_body(unified_body)
                        .map(Box::new)
                        .or_else(|| old.confidentiality.clone());
                let is_confidential = confidentiality.is_some();
                let node = SemanticNode {
                    id: old.id.clone(),
                    module: old.module.clone(),
                    kind: old.kind.clone(),
                    name: old.name.clone(),
                    language: old.language.clone(),
                    file_path: old.file_path.clone(),
                    directive: old.directive.clone(),
                    order_rank: old.order_rank,
                    leading_trivia: if is_confidential {
                        None
                    } else {
                        old.leading_trivia.clone()
                    },
                    previous_names: old.previous_names.clone(),
                    exported: old.exported,
                    is_default_export: old.is_default_export,
                    contract: unified_contract.clone(),
                    body: unified_body.clone(),
                    edges: unified_edges.clone(),
                    external_imports: old.external_imports.clone(),
                    symbol_spans,
                    span_indexed,
                    assumptions: old.assumptions.clone(),
                    blob_ref: unified_blob_ref.clone().map(Box::new),
                    secret_metadata,
                    confidentiality,
                    source_layout: if is_confidential {
                        None
                    } else {
                        old.source_layout.clone()
                    },
                };
                self.update_reverse_edges_diff(node_id, &old, &node);
                self.insert_node_with_mode(node_id, kh, node, defer_merkle_hash);
            }
        }
        Ok(())
    }

    /// Pull the exact transitive closure of `roots` (matches `KetSpec.Dependencies.pullSubgraph`).
    pub fn pull_subgraph(&self, roots: &[NodeId]) -> Vec<SemanticNode> {
        let mut visited = BTreeSet::new();
        let mut queue: VecDeque<NodeId> = VecDeque::new();
        for r in roots {
            if self.nodes.contains_key(r) && visited.insert(r.clone()) {
                queue.push_back(r.clone());
            }
        }
        while let Some(id) = queue.pop_front() {
            if let Some(node) = self.nodes.get(&id) {
                for edge in &node.edges {
                    if self.nodes.contains_key(edge.to.as_str())
                        && visited.insert(edge.to.as_str().to_owned())
                    {
                        queue.push_back(edge.to.as_str().to_owned());
                    }
                }
            }
        }
        visited
            .into_iter()
            .filter_map(|id| self.nodes.get(&id).cloned())
            .collect()
    }

    /// Supply-chain effect gate on a pulled subgraph (matches `KetSpec.Dependencies.authorizeSubgraphPull`).
    pub fn authorize_subgraph_pull(allow_network: bool, pulled: &[SemanticNode]) -> bool {
        if allow_network {
            return true;
        }
        !pulled
            .iter()
            .any(|n| n.edges.iter().any(|e| e.kind == EdgeKind::EffectNet))
    }

    /// Order nodes in a module respecting `orderRank`, `ordered_after`, TDZ safety, and `NodeKind::rank`.
    pub fn order_module_nodes<'a>(&self, nodes: &[&'a SemanticNode]) -> Vec<&'a SemanticNode> {
        let by_id: BTreeMap<&str, &'a SemanticNode> =
            nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
        let mut in_degree: BTreeMap<&str, usize> =
            nodes.iter().map(|n| (n.id.as_str(), 0usize)).collect();
        let mut after_map: BTreeMap<&str, Vec<&str>> =
            nodes.iter().map(|n| (n.id.as_str(), Vec::new())).collect();

        let mut add_order = |before: &'a str, after: &'a str| {
            if before == after || !by_id.contains_key(before) || !by_id.contains_key(after) {
                return;
            }
            let list = after_map.get_mut(before).unwrap();
            if !list.contains(&after) {
                list.push(after);
                *in_degree.get_mut(after).unwrap() += 1;
            }
        };

        for n in nodes {
            for edge in &n.edges {
                let target_id = edge.to.as_str();
                if let Some(&target_node) = by_id.get(target_id) {
                    let is_ordered_after = edge.kind == EdgeKind::OrderedAfter;
                    let is_tdz_pair = matches!(n.kind, NodeKind::Const | NodeKind::Class)
                        && matches!(target_node.kind, NodeKind::Const | NodeKind::Class);
                    if is_ordered_after || is_tdz_pair {
                        add_order(target_node.id.as_str(), n.id.as_str());
                    }
                }
            }
        }

        let cmp_nodes = |a: &&SemanticNode, b: &&SemanticNode| {
            match (a.order_rank, b.order_rank) {
                (Some(ra), Some(rb)) if ra != rb => ra.cmp(&rb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                _ => a
                    .kind
                    .rank()
                    .cmp(&b.kind.rank())
                    .then_with(|| a.id.cmp(&b.id)),
            }
        };

        let mut ready: Vec<&'a SemanticNode> = nodes
            .iter()
            .copied()
            .filter(|n| in_degree[n.id.as_str()] == 0)
            .collect();
        ready.sort_by(cmp_nodes);

        let mut result = Vec::with_capacity(nodes.len());
        while !ready.is_empty() {
            let cur = ready.remove(0);
            result.push(cur);
            if let Some(nexts) = after_map.get(cur.id.as_str()) {
                for &next_id in nexts {
                    let deg = in_degree.get_mut(next_id).unwrap();
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push(by_id[next_id]);
                        ready.sort_by(cmp_nodes);
                    }
                }
            }
        }

        if result.len() < nodes.len() {
            let seen: BTreeSet<&str> = result.iter().map(|n| n.id.as_str()).collect();
            let mut rest: Vec<&'a SemanticNode> = nodes
                .iter()
                .copied()
                .filter(|n| !seen.contains(n.id.as_str()))
                .collect();
            rest.sort_by(cmp_nodes);
            result.extend(rest);
        }

        result
    }

    /// Order lightweight node metadata in a module respecting `orderRank`, `ordered_after`,
    /// TDZ safety, and `NodeKind::rank` without decoding heavy node bodies.
    pub fn order_module_node_metas<'a>(
        &self,
        nodes: &[&'a SemanticNodeMeta],
    ) -> Vec<&'a SemanticNodeMeta> {
        let by_id: BTreeMap<&str, &'a SemanticNodeMeta> =
            nodes.iter().map(|n| (n.id.as_str(), *n)).collect();
        let mut in_degree: BTreeMap<&str, usize> =
            nodes.iter().map(|n| (n.id.as_str(), 0usize)).collect();
        let mut after_map: BTreeMap<&str, Vec<&str>> =
            nodes.iter().map(|n| (n.id.as_str(), Vec::new())).collect();

        let mut add_order = |before: &'a str, after: &'a str| {
            if before == after || !by_id.contains_key(before) || !by_id.contains_key(after) {
                return;
            }
            let list = after_map.get_mut(before).unwrap();
            if !list.contains(&after) {
                list.push(after);
                *in_degree.get_mut(after).unwrap() += 1;
            }
        };

        for n in nodes {
            for edge in &n.edges {
                let target_id = edge.to.as_str();
                if let Some(&target_node) = by_id.get(target_id) {
                    let is_ordered_after = edge.kind == EdgeKind::OrderedAfter;
                    let is_tdz_pair = matches!(n.kind, NodeKind::Const | NodeKind::Class)
                        && matches!(target_node.kind, NodeKind::Const | NodeKind::Class);
                    if is_ordered_after || is_tdz_pair {
                        add_order(target_node.id.as_str(), n.id.as_str());
                    }
                }
            }
        }

        let cmp_nodes = |a: &&SemanticNodeMeta, b: &&SemanticNodeMeta| {
            match (a.order_rank, b.order_rank) {
                (Some(ra), Some(rb)) if ra != rb => ra.cmp(&rb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                _ => a
                    .kind
                    .rank()
                    .cmp(&b.kind.rank())
                    .then_with(|| a.id.cmp(&b.id)),
            }
        };

        let mut ready: Vec<&'a SemanticNodeMeta> = nodes
            .iter()
            .copied()
            .filter(|n| in_degree[n.id.as_str()] == 0)
            .collect();
        ready.sort_by(cmp_nodes);

        let mut result = Vec::with_capacity(nodes.len());
        while !ready.is_empty() {
            let cur = ready.remove(0);
            result.push(cur);
            if let Some(nexts) = after_map.get(cur.id.as_str()) {
                for &next_id in nexts {
                    let deg = in_degree.get_mut(next_id).unwrap();
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.push(by_id[next_id]);
                        ready.sort_by(cmp_nodes);
                    }
                }
            }
        }

        if result.len() < nodes.len() {
            let seen: BTreeSet<&str> = result.iter().map(|n| n.id.as_str()).collect();
            let mut rest: Vec<&'a SemanticNodeMeta> = nodes
                .iter()
                .copied()
                .filter(|n| !seen.contains(n.id.as_str()))
                .collect();
            rest.sort_by(cmp_nodes);
            result.extend(rest);
        }

        result
    }
}

#[cfg(test)]
mod verification_cone_tests {
    use super::*;
    use crate::{Contract, SemanticNode};

    fn code_node(id: &str, module: &str, name: &str) -> SemanticNode {
        SemanticNode {
            id: id.into(),
            module: module.into(),
            kind: NodeKind::Function,
            name: name.into(),
            language: "ts".into(),
            file_path: Some(format!("{module}.ts").into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: Contract {
                signature: format!("export function {name}()"),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: format!("export function {name}() {{ return 1; }}"),
            edges: vec![],
            external_imports: crate::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    fn asset_node(id: &str, path: &str, body: &str) -> SemanticNode {
        SemanticNode {
            id: id.into(),
            module: "__assets__".into(),
            kind: NodeKind::Asset,
            name: path.into(),
            language: "asset".into(),
            file_path: Some(path.into()),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: vec![],
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: path.into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: body.into(),
            edges: vec![],
            external_imports: crate::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: false,
            assumptions: vec![],
            blob_ref: None,
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        }
    }

    #[test]
    fn verification_cone_expands_to_all_code_nodes_when_asset_seed_changes() {
        let a = code_node("fn_a", "a", "a");
        let b = code_node("fn_b", "b", "b");
        let cfg1 = asset_node("asset_tsconfig", "tsconfig.json", r#"{"compilerOptions":{}}"#);
        let cfg2 = asset_node(
            "asset_tsconfig",
            "tsconfig.json",
            r#"{"compilerOptions":{"strict":true}}"#,
        );

        let base = SemanticGraph::new([a.clone(), b.clone(), cfg1]);
        let next = SemanticGraph::new([a.clone(), b.clone(), cfg2]);

        let code_only_seeds: BTreeSet<NodeId> = std::iter::once("fn_a".to_string()).collect();
        let narrow = next.verification_cone(Some(&base), &code_only_seeds);
        assert!(narrow.contains("fn_a"));
        assert!(
            !narrow.contains("fn_b"),
            "unrelated code node should remain outside a pure code-node cone"
        );

        let asset_seeds: BTreeSet<NodeId> = std::iter::once("asset_tsconfig".to_string()).collect();
        let widened = next.verification_cone(Some(&base), &asset_seeds);
        assert!(
            widened.contains("fn_a") && widened.contains("fn_b"),
            "asset edit must include all non-asset nodes in verification_cone: {widened:?}"
        );

        let deleted_asset_graph = SemanticGraph::new([a, b]);
        let deleted_cone = deleted_asset_graph.verification_cone(Some(&base), &asset_seeds);
        assert!(
            deleted_cone.contains("fn_a") && deleted_cone.contains("fn_b"),
            "deleted asset must include all non-asset nodes: {deleted_cone:?}"
        );
    }

    #[test]
    fn hash_contract_streaming_matches_canonical_json_reference() {
        let reference = |contract: &Contract| -> String {
            let mut tags = contract.behavior_tags.clone();
            tags.sort();
            let canonical = if contract.signature_spans.is_empty() {
                serde_json::json!({
                    "signature": contract.signature.trim(),
                    "behaviorTags": tags,
                })
                .to_string()
            } else {
                serde_json::json!({
                    "signature": contract.signature.trim(),
                    "behaviorTags": tags,
                    "signatureSpans": &contract.signature_spans,
                })
                .to_string()
            };
            let mut h = Sha384::new();
            h.update(canonical.as_bytes());
            hex::encode(h.finalize())
        };

        let cases = [
            Contract {
                signature: "  fn foo(a: &str) -> Result<\"ok\"\\n>  ".into(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            Contract {
                signature: "export function compute(x: number): number".into(),
                behavior_tags: vec!["zeta".into(), "alpha".into(), "mid".into()],
                signature_spans: vec![],
            },
            Contract {
                signature: "fn bar(v: MyType) -> OtherType".into(),
                behavior_tags: vec!["pure".into()],
                signature_spans: vec![
                    SymbolSpanRef {
                        start: 10,
                        end: 16,
                        target: SymbolRefTarget::Node {
                            node_id: "type_m_MyType".into(),
                        },
                        kind: SymbolSpanKind::TypeReference,
                        binding_mode: SpanBindingMode::Direct,
                    },
                    SymbolSpanRef {
                        start: 3,
                        end: 6,
                        target: SymbolRefTarget::SelfDecl,
                        kind: SymbolSpanKind::Declaration,
                        binding_mode: SpanBindingMode::Direct,
                    },
                ],
            },
        ];

        for contract in &cases {
            assert_eq!(hash_contract(contract), reference(contract));
        }
    }
}
