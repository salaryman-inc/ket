//! Central redaction boundary for secrets and `OpaqueScope` / private-lens identifiers.
//!
//! Redacts plaintext secrets (raw UTF-8, base64, and URL-encoded forms), high-confidence
//! credential token patterns, and restricted scope identifiers across telemetry, metrics,
//! webhooks, diagnostics, and logs.

use crate::finality::MetricEvent;
use crate::graph::SemanticGraph;
use crate::info_flow::node_confidentiality_level;
use crate::types::VerificationResult;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Replacement marker inserted whenever a plaintext secret or secret token pattern is redacted.
pub const REDACTED_SECRET_MARKER: &str = "<REDACTED:secret>";

/// Replacement marker inserted whenever an `OpaqueScope` or private-lens identifier is redacted.
pub const REDACTED_OPAQUE_SCOPE_MARKER: &str = "<REDACTED:opaque_scope>";

const PEM_PRIVATE_KEY_HEADERS: &[&str] = &[
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN ENCRYPTED PRIVATE KEY-----",
    "-----BEGIN DSA PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
];

/// Reusable redaction registry tracking known decrypted secret byte sequences and restricted
/// `OpaqueScope` / private-lens identifiers (node IDs, symbol names, module names, file paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionRegistry {
    secret_values: BTreeSet<Vec<u8>>,
    opaque_identifiers: BTreeSet<String>,
    redact_token_patterns: bool,
}

impl Default for RedactionRegistry {
    fn default() -> Self {
        Self {
            secret_values: BTreeSet::new(),
            opaque_identifiers: BTreeSet::new(),
            redact_token_patterns: true,
        }
    }
}

impl RedactionRegistry {
    /// Construct an empty registry with deterministic secret-pattern redaction enabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register raw secret bytes so raw UTF-8, base64, and URL-encoded forms are redacted.
    pub fn register_secret_bytes(&mut self, value: &[u8]) {
        if !value.is_empty() {
            self.secret_values.insert(value.to_vec());
        }
    }

    /// Register a UTF-8 secret string for redaction.
    pub fn register_secret_str(&mut self, value: &str) {
        self.register_secret_bytes(value.as_bytes());
    }

    /// Register an `OpaqueScope` or private-lens identifier (node ID, symbol, module, or path).
    pub fn register_opaque_identifier(&mut self, ident: impl Into<String>) {
        let s = ident.into();
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            self.opaque_identifiers.insert(trimmed.to_string());
        }
    }

    /// Register all identifying metadata for an `OpaqueScope` or private-lens node.
    pub fn register_opaque_node(
        &mut self,
        node_id: &str,
        module: Option<&str>,
        name: Option<&str>,
        file_path: Option<&str>,
    ) {
        self.register_opaque_identifier(node_id);
        if let Some(m) = module {
            self.register_opaque_identifier(m);
        }
        if let Some(n) = name {
            self.register_opaque_identifier(n);
        }
        if let Some(fp) = file_path {
            self.register_opaque_identifier(fp);
        }
    }

    /// Register all `OpaqueScope` and `PrivateLens` node IDs currently present in `graph`.
    pub fn register_graph_opaque_nodes(&mut self, graph: &SemanticGraph) {
        if !graph.has_restricted_nodes() {
            return;
        }
        for id in graph.restricted_node_ids() {
            if let Some(node) = graph.get_node_arc(&id) {
                if node_confidentiality_level(&node).is_restricted_target() {
                    self.register_opaque_identifier(&node.id);
                    if let Some(ref fp) = node.file_path {
                        self.register_opaque_identifier(fp);
                    }
                }
            }
        }
    }

    /// Merge all registered secrets and opaque identifiers from `other` into `self`.
    pub fn merge(&mut self, other: &Self) {
        for secret in &other.secret_values {
            self.secret_values.insert(secret.clone());
        }
        for ident in &other.opaque_identifiers {
            self.opaque_identifiers.insert(ident.clone());
        }
        self.redact_token_patterns |= other.redact_token_patterns;
    }

    /// Return the registered raw secret byte sequences.
    pub const fn secret_values(&self) -> &BTreeSet<Vec<u8>> {
        &self.secret_values
    }

    /// Return the registered opaque / private-lens identifiers.
    pub const fn opaque_identifiers(&self) -> &BTreeSet<String> {
        &self.opaque_identifiers
    }

    /// Returns `true` when no custom secret values or opaque identifiers are registered.
    #[allow(clippy::missing_const_for_fn)]
    pub fn is_empty(&self) -> bool {
        self.secret_values.is_empty() && self.opaque_identifiers.is_empty()
    }

    /// Collect all encoded string forms (UTF-8, trimmed, Base64, URL-safe Base64, percent-encoded)
    /// for registered secrets, sorted longest-first for deterministic non-overlapping replacement.
    pub fn expanded_secret_needles(&self) -> Vec<String> {
        let mut needles: Vec<String> = Vec::new();
        for raw in &self.secret_values {
            if raw.is_empty() {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(raw) {
                if !s.is_empty() {
                    needles.push(s.to_string());
                    let trimmed = s.trim();
                    if !trimmed.is_empty() && trimmed != s {
                        needles.push(trimmed.to_string());
                    }
                    let url_upper = percent_encode(s, true);
                    if url_upper != s {
                        needles.push(url_upper);
                    }
                    let url_lower = percent_encode(s, false);
                    if url_lower != s {
                        needles.push(url_lower);
                    }
                    let form_upper = percent_encode_form(s, true);
                    if form_upper != s {
                        needles.push(form_upper);
                    }
                }
            }
            if raw.len() >= 4 {
                needles.push(encode_base64(raw, false, true));
                needles.push(encode_base64(raw, true, true));
                needles.push(encode_base64(raw, true, false));
            }
        }
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        needles
    }

    /// Redact all registered secrets (raw, base64, URL-encoded), high-confidence credential
    /// patterns, and `OpaqueScope` / private-lens identifiers from `text`.
    pub fn redact_text(&self, text: &str) -> String {
        if text.is_empty() {
            return String::new();
        }
        let mut out = text.to_string();

        if !self.secret_values.is_empty() {
            for needle in self.expanded_secret_needles() {
                if !needle.is_empty() && out.contains(needle.as_str()) {
                    out = out.replace(needle.as_str(), REDACTED_SECRET_MARKER);
                }
            }
        }

        if self.redact_token_patterns {
            out = redact_secret_patterns(&out);
        }

        if !self.opaque_identifiers.is_empty() {
            let mut idents: Vec<&str> = self
                .opaque_identifiers
                .iter()
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .collect();
            idents.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
            for ident in idents {
                if out.contains(ident) {
                    out = out.replace(ident, REDACTED_OPAQUE_SCOPE_MARKER);
                }
            }
        }

        out
    }

    /// Recursively redact all string values and object keys inside `value`.
    pub fn redact_json_value(&self, value: &mut Value) {
        match value {
            Value::String(s) => {
                *s = self.redact_text(s);
            }
            Value::Array(items) => {
                for item in items {
                    self.redact_json_value(item);
                }
            }
            Value::Object(map) => {
                let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
                for (k, mut v) in entries {
                    let red_k = self.redact_text(&k);
                    self.redact_json_value(&mut v);
                    map.insert(red_k, v);
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }

    /// Produce a redacted copy of a `.ket/metrics.jsonl` [`MetricEvent`].
    pub fn redact_metric_event(&self, event: &MetricEvent) -> MetricEvent {
        MetricEvent {
            kind: self.redact_text(&event.kind),
            duration_ms: event.duration_ms,
            detail: self.redact_text(&event.detail),
        }
    }

    /// Redact all compiler diagnostics, witness results, counterexamples, and sandbox details
    /// inside a [`VerificationResult`].
    pub fn redact_verification_result(&self, result: &mut VerificationResult) {
        for err in &mut result.type_errors {
            *err = self.redact_text(err);
        }
        for w in &mut result.witness_results {
            w.description = self.redact_text(&w.description);
            if let Some(ref mut err) = w.error {
                *err = self.redact_text(err);
            }
            if let Some(ref mut tel) = w.sandbox {
                if let Some(ref mut detail) = tel.detail {
                    *detail = self.redact_text(detail);
                }
            }
            if let Some(ref mut ce) = w.counterexample {
                if let Some(ref mut inp) = ce.minimal_input {
                    *inp = self.redact_text(inp);
                }
                if let Some(ref mut raw) = ce.raw_excerpt {
                    *raw = self.redact_text(raw);
                }
                if let Some(ref mut code) = ce.replay_code {
                    *code = self.redact_text(code);
                }
                if let Some(ref mut inv) = ce.invariant_violated {
                    *inv = self.redact_text(inv);
                }
                if let Some(ref mut spec) = ce.spec_file {
                    *spec = self.redact_text(spec);
                }
                for step in &mut ce.steps {
                    step.state = self.redact_text(&step.state);
                    if let Some(ref mut act) = step.action {
                        *act = self.redact_text(act);
                    }
                }
            }
        }
        if let Some(ref mut tel) = result.sandbox {
            if let Some(ref mut detail) = tel.detail {
                *detail = self.redact_text(detail);
            }
        }
        for decision in &mut result.timings.evidence.decisions {
            decision.check_id = self.redact_text(&decision.check_id);
            if let Some(ref mut detail) = decision.detail {
                *detail = self.redact_text(detail);
            }
        }
    }
}

/// Convenience helper redacting `text` with `registry`.
pub fn redact_sensitive_text(text: &str, registry: &RedactionRegistry) -> String {
    registry.redact_text(text)
}

/// Convenience helper recursively redacting `value` with `registry`.
pub fn redact_json_value(value: &mut Value, registry: &RedactionRegistry) {
    registry.redact_json_value(value);
}

fn encode_base64(input: &[u8], url_safe: bool, pad: bool) -> String {
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let alphabet = if url_safe { URL } else { STD };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(alphabet[((n >> 18) & 0x3f) as usize]));
        out.push(char::from(alphabet[((n >> 12) & 0x3f) as usize]));
        out.push(char::from(alphabet[((n >> 6) & 0x3f) as usize]));
        out.push(char::from(alphabet[(n & 0x3f) as usize]));
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(alphabet[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(alphabet[((n >> 12) & 0x3f) as usize]));
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(char::from(alphabet[((n >> 18) & 0x3f) as usize]));
            out.push(char::from(alphabet[((n >> 12) & 0x3f) as usize]));
            out.push(char::from(alphabet[((n >> 6) & 0x3f) as usize]));
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

fn percent_encode(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if uppercase {
            let _ = write!(out, "%{b:02X}");
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
    out
}

fn percent_encode_form(input: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else if uppercase {
            let _ = write!(out, "%{b:02X}");
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
    out
}

fn replace_prefixed_tokens(
    input: &str,
    prefix: &str,
    min_tail_len: usize,
    exact_tail_len: Option<usize>,
    tail_predicate: fn(u8) -> bool,
) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut cursor = 0usize;
    let mut search_from = 0usize;

    while let Some(rel_idx) = input[search_from..].find(prefix) {
        let idx = search_from + rel_idx;
        let left_ok =
            idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
        if !left_ok {
            search_from = idx + prefix.len();
            continue;
        }
        let tail_start = idx + prefix.len();
        let mut p = tail_start;
        while p < bytes.len() && tail_predicate(bytes[p]) {
            p += 1;
        }
        let tail_len = p - tail_start;
        let len_ok = match exact_tail_len {
            Some(exact) => tail_len == exact,
            None => tail_len >= min_tail_len,
        };
        if len_ok {
            out.push_str(&input[cursor..idx]);
            out.push_str(REDACTED_SECRET_MARKER);
            cursor = p;
            search_from = p;
        } else {
            search_from = tail_start;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Deterministically redact high-confidence plaintext credential token patterns (AWS, GitHub,
/// Stripe, Slack, Google, AI provider keys, and PEM private key headers) with `<REDACTED:secret>`.
pub fn redact_secret_patterns(text: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = text.to_string();

    for prefix in ["AKIA", "ASIA"] {
        out = replace_prefixed_tokens(&out, prefix, 16, Some(16), |b| {
            b.is_ascii_uppercase() || b.is_ascii_digit()
        });
    }
    for prefix in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        out = replace_prefixed_tokens(&out, prefix, 20, None, |b| b.is_ascii_alphanumeric());
    }
    out = replace_prefixed_tokens(&out, "github_pat_", 20, None, |b| {
        b.is_ascii_alphanumeric() || b == b'_'
    });
    for prefix in ["sk_live_", "rk_live_"] {
        out = replace_prefixed_tokens(&out, prefix, 16, None, |b| b.is_ascii_alphanumeric());
    }
    for prefix in ["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"] {
        out = replace_prefixed_tokens(&out, prefix, 10, None, |b| {
            b.is_ascii_alphanumeric() || b == b'-'
        });
    }
    out = replace_prefixed_tokens(&out, "AIza", 35, Some(35), |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    });
    for prefix in ["sk-ant-", "sk-proj-"] {
        out = replace_prefixed_tokens(&out, prefix, 20, None, |b| {
            b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
        });
    }
    for header in PEM_PRIVATE_KEY_HEADERS {
        if out.contains(header) {
            out = out.replace(header, REDACTED_SECRET_MARKER);
        }
    }
    out
}
