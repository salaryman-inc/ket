//! Ephemeral loopback signing callback server for warm-service remote sync.
//!
//! Keeps ML-DSA-87 private keys strictly inside the CLI process when delegating
//! remote sync execution to the active local daemon (`#449`), binds every
//! `SyncHead`, `ReconciledPatch`, and `X-Ket-Cert` `PoP` signature to trusted
//! pre-sync local workspace context (`#468`), and binds `POST .../sync/push`
//! `HttpPop` `bodySha384` to an approved canonical `SyncPushRequest` payload (`#491`).

use ket_core::CausalPatch;
use ket_crypto::change_set::{
    log_entry_v2_hash, parse_audit_log_object, verify_downgrade_guard, AuditLogEntry,
    LogEntryV2Body, AUDIT_LOG_SCHEMA_VERSION_V2,
};
use ket_crypto::{
    canonical_cert_pop_payload, patch_digest_sha512, sign_patch, ActorKeyPair, LogEntry,
    PatchLogStore, ShortLivedCert,
};
use ket_workspace::remote::{
    audit_entry_digest, inventory_manifest_digest, log_entry_digest, sync_push_request_digest,
    verify_format_activation_ratchet, ExcisionSyncRecord, ReconciledPatchSignContext,
    RemoteSyncTrustContext, SyncHead, SyncHeadSignContext, SyncInventory, SyncPushRequest,
    VerifiedRemoteSnapshot,
};
use ket_daemon::{DaemonSignerCallback, RemoteSignRequest, RemoteSignResponse};
use ket_workspace::generate_action_nonce;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const POP_TIMESTAMP_SKEW_SECS: u64 = 120;

/// Per-request loopback callback server that signs remote sync challenges
/// (`X-Ket-Cert` `PoP`, `SyncHead`, and reconciled patches) without ever
/// transmitting private key material to the daemon.
pub(crate) struct RemoteSyncCallbackServer {
    addr: SocketAddr,
    token: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

struct SignedReconciliation {
    source_patch_id: String,
    signed_patch: CausalPatch,
}

struct ReconciledRemoteSession {
    remote_audit: Vec<String>,
    remote_excision_epoch: u64,
    remote_excision_records: Vec<ExcisionSyncRecord>,
    expected_diverged_count: usize,
    reconciled: Vec<SignedReconciliation>,
}

#[derive(Default)]
struct SignerSessionState {
    reconciliations: BTreeMap<String, ReconciledRemoteSession>,
    approved_push_body_sha384s: BTreeSet<String>,
}

struct SignerPolicy {
    key: ActorKeyPair,
    cert: Option<ShortLivedCert>,
    cert_chain: Vec<ShortLivedCert>,
    remote_target: String,
    expected_remote_path_prefix: Option<String>,
    trust: RemoteSyncTrustContext,
    reconcile_mixed_allowed: bool,
    expected_auth_header: String,
    expected_hosts: [String; 2],
    session: Mutex<SignerSessionState>,
}

impl RemoteSyncCallbackServer {
    /// Start an ephemeral loopback HTTP signing server bound to `127.0.0.1:0` with
    /// explicit mixed-history reconciliation disabled (fail-closed).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn start(
        key: ActorKeyPair,
        cert: Option<&ShortLivedCert>,
        remote_target: &str,
        trust: RemoteSyncTrustContext,
    ) -> Result<Self, String> {
        Self::start_with_reconcile(key, cert, &[], remote_target, trust, false)
    }

    /// Start an ephemeral loopback HTTP signing server bound to `127.0.0.1:0` with an
    /// explicit user authorization flag for mixed v1/v2 reconciliation (`--reconcile`).
    pub(crate) fn start_with_reconcile(
        key: ActorKeyPair,
        cert: Option<&ShortLivedCert>,
        cert_chain: &[ShortLivedCert],
        remote_target: &str,
        trust: RemoteSyncTrustContext,
        reconcile_mixed_allowed: bool,
    ) -> Result<Self, String> {
        if key.private_key_b64.is_none() {
            return Err("Client-side remote sync signer requires a private key".into());
        }
        key.validate_public()?;
        if let Some(c) = cert {
            if key.public_key_b64 != c.subject_public_key_b64 {
                return Err(
                    "Signing key public key does not match X-Ket-Cert subjectPublicKeyB64".into(),
                );
            }
        }
        let token = format!("{}{}", generate_action_nonce()?, generate_action_nonce()?);
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("Bind loopback remote signer callback: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("Read loopback remote signer address: {e}"))?;
        let expected_remote_path_prefix = if ket_workspace::remote::is_http_remote(remote_target) {
            Some(remote_base_path_prefix(remote_target)?)
        } else {
            None
        };
        let policy = Arc::new(SignerPolicy {
            key,
            cert: cert.cloned(),
            cert_chain: cert_chain.to_vec(),
            remote_target: remote_target.to_owned(),
            expected_remote_path_prefix,
            trust,
            reconcile_mixed_allowed,
            expected_auth_header: format!("Bearer {token}"),
            expected_hosts: [
                format!("127.0.0.1:{}", addr.port()),
                format!("localhost:{}", addr.port()),
            ],
            session: Mutex::new(SignerSessionState::default()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("ket-remote-signer".into())
            .spawn(move || serve_loop(&listener, &policy, &stop_flag))
            .map_err(|e| format!("Spawn loopback remote signer thread: {e}"))?;
        Ok(Self {
            addr,
            token,
            stop,
            handle: Some(handle),
        })
    }

    /// Return the loopback callback descriptor passed to the daemon in `POST /api/remote/sync`.
    pub(crate) fn descriptor(&self) -> DaemonSignerCallback {
        DaemonSignerCallback {
            addr: format!("http://127.0.0.1:{}", self.addr.port()),
            token: self.token.clone(),
        }
    }
}

impl Drop for RemoteSyncCallbackServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn remote_base_path_prefix(remote_url: &str) -> Result<String, String> {
    let trimmed = remote_url.trim().trim_end_matches('/');
    let base = trimmed.strip_suffix("/sync").unwrap_or(trimmed);
    let rest = base
        .strip_prefix("https://")
        .or_else(|| base.strip_prefix("http://"))
        .ok_or_else(|| format!("Invalid HTTP(S) remote URL '{remote_url}'"))?;
    let path = rest.find('/').map_or("", |idx| &rest[idx..]);
    Ok(path.trim_end_matches('/').to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_sha384_hex(s: &str) -> bool {
    s.len() == 96 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_sha512_hex(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_allocated_patch_id(patch_id: &str, actor_id: &str) -> bool {
    let Some(rest) = patch_id.strip_prefix("p_") else {
        return false;
    };
    let Some(num_part) = rest.strip_suffix(&format!("_{actor_id}")) else {
        return false;
    };
    !num_part.is_empty()
        && num_part.bytes().all(|b| b.is_ascii_digit())
        && num_part.parse::<usize>().is_ok_and(|n| n > 0)
}

fn parse_frontier_index(frontier_id: &str) -> Option<usize> {
    let digits = frontier_id.strip_prefix('F')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<usize>().ok()
}

fn is_allowed_sync_pop_route(
    method: &str,
    path_and_query: &str,
    prefix: &str,
) -> Option<&'static str> {
    if path_and_query
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || path_and_query.contains("..")
        || path_and_query.contains('\\')
        || path_and_query.contains('#')
    {
        return None;
    }
    let lowered = path_and_query.to_ascii_lowercase();
    if lowered.contains("%2e") || lowered.contains("%2f") || lowered.contains("%5c") {
        return None;
    }
    let expected_sync_prefix = format!("{prefix}/sync/");
    let suffix = path_and_query.strip_prefix(&expected_sync_prefix)?;
    match (method, suffix) {
        ("GET", "refs") => Some("refs"),
        ("POST", "pull") => Some("pull"),
        ("POST", "push") => Some("push"),
        ("POST", "packs") => Some("packs"),
        ("POST", "chunks/missing") => Some("chunks/missing"),
        ("GET" | "POST", rest) if rest.starts_with("objects/") => {
            let (hash, ext) = rest.strip_prefix("objects/")?.split_once("?ext=")?;
            (is_valid_sha384_hex(hash) && matches!(ext, "json" | "bin")).then_some("objects")
        }
        ("POST", rest) if rest.starts_with("chunks/") => {
            let hash = rest.strip_prefix("chunks/")?.strip_suffix("/direct")?;
            is_valid_sha512_hex(hash).then_some("chunks/direct")
        }
        ("HEAD" | "GET" | "PUT", rest) if rest.starts_with("chunks/") => {
            let hash = rest.strip_prefix("chunks/")?;
            is_valid_sha512_hex(hash).then_some("chunks")
        }
        ("GET" | "PUT", rest) if rest.starts_with("manifests/") => {
            let hash = rest.strip_prefix("manifests/")?;
            is_valid_sha512_hex(hash).then_some("manifests")
        }
        _ => None,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn serve_loop(listener: &TcpListener, policy: &SignerPolicy, stop: &AtomicBool) {
    for stream in listener.incoming() {
        if stop.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut stream) = stream else {
            continue;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        handle_connection(&mut stream, policy);
    }
}

fn handle_connection(stream: &mut TcpStream, policy: &SignerPolicy) {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    break pos;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    write_http_error(
                        stream,
                        "431 Request Header Fields Too Large",
                        "Headers too large",
                    );
                    return;
                }
            }
        }
    };

    let Ok(header_str) = std::str::from_utf8(&buf[..header_end]) else {
        write_http_error(stream, "400 Bad Request", "Invalid UTF-8 headers");
        return;
    };
    let mut lines = header_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        write_http_error(stream, "400 Bad Request", "Missing request line");
        return;
    };
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let path = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        write_http_error(stream, "400 Bad Request", "Unsupported HTTP version");
        return;
    }
    if method != "POST" {
        write_http_error(stream, "405 Method Not Allowed", "Only POST is allowed");
        return;
    }
    if path != "/sign" {
        write_http_error(stream, "404 Not Found", "Unknown callback endpoint");
        return;
    }

    let mut host: Option<&str> = None;
    let mut auth: Option<&str> = None;
    let mut content_length: Option<usize> = None;
    let mut header_count = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        header_count += 1;
        if header_count > 64 {
            write_http_error(
                stream,
                "431 Request Header Fields Too Large",
                "Too many headers",
            );
            return;
        }
        let Some((name, value)) = line.split_once(':') else {
            write_http_error(stream, "400 Bad Request", "Malformed header");
            return;
        };
        let lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match lower.as_str() {
            "host" => host = Some(val),
            "authorization" => auth = Some(val),
            "content-length" => {
                let Ok(len) = val.parse::<usize>() else {
                    write_http_error(stream, "400 Bad Request", "Invalid Content-Length");
                    return;
                };
                content_length = Some(len);
            }
            "transfer-encoding" => {
                write_http_error(
                    stream,
                    "400 Bad Request",
                    "Chunked transfer encoding unsupported",
                );
                return;
            }
            _ => {}
        }
    }

    let Some(host_val) = host else {
        write_http_error(stream, "400 Bad Request", "Missing Host header");
        return;
    };
    if !policy.expected_hosts.iter().any(|h| h == host_val) {
        write_http_error(stream, "403 Forbidden", "Invalid Host header");
        return;
    }
    let Some(auth_val) = auth else {
        write_http_error(stream, "401 Unauthorized", "Missing Authorization header");
        return;
    };
    if !constant_time_eq(auth_val.as_bytes(), policy.expected_auth_header.as_bytes()) {
        write_http_error(stream, "401 Unauthorized", "Invalid bearer token");
        return;
    }
    let Some(body_len) = content_length else {
        write_http_error(stream, "411 Length Required", "Missing Content-Length");
        return;
    };
    if body_len > MAX_BODY_BYTES {
        write_http_error(stream, "413 Payload Too Large", "Request body exceeds limit");
        return;
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(body_len);
    body.extend_from_slice(&buf[body_start..buf.len().min(body_start + body_len)]);
    while body.len() < body_len {
        let remaining = body_len - body.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => {
                write_http_error(stream, "400 Bad Request", "Truncated request body");
                return;
            }
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(_) => return,
        }
    }

    let response: Result<RemoteSignResponse, String> =
        match serde_json::from_slice::<RemoteSignRequest>(&body) {
            Ok(req) => sign_request(policy, req).map(|signature| RemoteSignResponse { signature }),
            Err(e) => Err(format!("Invalid RemoteSignRequest payload: {e}")),
        };
    let payload = serde_json::to_vec(&response)
        .unwrap_or_else(|_| br#"{"Err":"Serialization failure"}"#.to_vec());
    write_http_json(stream, "200 OK", &payload);
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn sign_request(policy: &SignerPolicy, req: RemoteSignRequest) -> Result<String, String> {
    match req {
        RemoteSignRequest::HttpPop {
            method,
            path_and_query,
            body_sha384,
            cert_id,
            timestamp,
            nonce,
        } => sign_http_pop_request(
            policy,
            &method,
            &path_and_query,
            &body_sha384,
            &cert_id,
            timestamp,
            &nonce,
        ),
        RemoteSignRequest::SyncHead { context } => sign_sync_head_request(policy, *context),
        RemoteSignRequest::ReconciledPatch { context } => {
            sign_reconciled_patch_request(policy, *context)
        }
    }
}

fn sign_http_pop_request(
    policy: &SignerPolicy,
    method: &str,
    path_and_query: &str,
    body_sha384: &str,
    cert_id: &str,
    timestamp: u64,
    nonce: &str,
) -> Result<String, String> {
    let Some(ref expected_cert) = policy.cert else {
        return Err("HTTP PoP signing is not authorized without a remote certificate".into());
    };
    if expected_cert.cert_id != cert_id {
        return Err("HTTP PoP certId does not match the client-configured certificate".into());
    }
    let Some(ref prefix) = policy.expected_remote_path_prefix else {
        return Err("HTTP PoP signing is not authorized for non-HTTP remotes".into());
    };
    let Some(route_kind) = is_allowed_sync_pop_route(method, path_and_query, prefix) else {
        return Err(format!(
            "HTTP PoP request '{method} {path_and_query}' is outside allowed remote sync routes"
        ));
    };
    if !is_valid_sha384_hex(body_sha384) {
        return Err("HTTP PoP bodySha384 must be a 96-char hex SHA-384 digest".into());
    }
    if route_kind == "push" {
        let session = policy
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if session.approved_push_body_sha384s.is_empty() {
            return Err(
                "HTTP PoP push signing requires an approved SyncHead signature in this session"
                    .into(),
            );
        }
        if !session.approved_push_body_sha384s.contains(body_sha384) {
            return Err(
                "HTTP PoP push bodySha384 does not match an approved canonical SyncPushRequest payload"
                    .into(),
            );
        }
    }
    if nonce.is_empty() || nonce.len() > 128 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("HTTP PoP nonce must be a non-empty hex string".into());
    }
    if unix_now().abs_diff(timestamp) > POP_TIMESTAMP_SKEW_SECS {
        return Err("HTTP PoP timestamp is outside allowed skew window".into());
    }
    let payload = canonical_cert_pop_payload(
        method,
        path_and_query,
        body_sha384,
        cert_id,
        timestamp,
        nonce,
    )?;
    policy.key.sign_bytes(&payload)
}

fn frontier_max_index(frontier_tips: &BTreeMap<String, Vec<String>>) -> usize {
    frontier_tips
        .len()
        .saturating_sub(usize::from(frontier_tips.contains_key("F0")))
}

fn validate_frontier_tips_structure(
    frontier_tips: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeSet<String>, String> {
    if let Some(f0) = frontier_tips.get("F0") {
        if !f0.is_empty() {
            return Err("SyncInventory frontier_tips entry 'F0' must be empty".into());
        }
    }
    let max_idx = frontier_max_index(frontier_tips);
    let mut all_patch_ids = BTreeSet::new();
    for idx in 1..=max_idx {
        let fid = format!("F{idx}");
        let tips = frontier_tips
            .get(&fid)
            .ok_or_else(|| format!("SyncInventory frontier_tips is missing contiguous key '{fid}'"))?;
        if tips.is_empty() {
            return Err(format!(
                "SyncInventory frontier_tips entry '{fid}' must not be empty"
            ));
        }
        for pid in tips {
            if !all_patch_ids.insert(pid.clone()) {
                return Err(format!(
                    "SyncInventory frontier_tips duplicates patch ID '{pid}'"
                ));
            }
        }
    }
    Ok(all_patch_ids)
}

fn validate_merged_goals(
    inventory: &SyncInventory,
    local_goals: &ket_workspace::workspace::GoalRegistry,
    remote_goals: &ket_workspace::workspace::GoalRegistry,
) -> Result<(), String> {
    for (id, g) in local_goals {
        if inventory.goals.get(id).is_none_or(|n| !n.succeeds(g)) {
            return Err(format!(
                "SyncInventory would roll back or drop local goal '{id}'"
            ));
        }
    }
    for (id, g) in remote_goals {
        if inventory.goals.get(id).is_none_or(|n| !n.succeeds(g)) {
            return Err(format!(
                "SyncInventory would roll back or drop remote goal '{id}'"
            ));
        }
    }
    for id in inventory.goals.keys() {
        if !local_goals.contains_key(id) && !remote_goals.contains_key(id) {
            return Err(format!(
                "SyncInventory introduces unexpected goal '{id}' outside local and remote history"
            ));
        }
    }
    Ok(())
}

fn resolve_diverged_patches_for_remote(
    policy: &SignerPolicy,
    session: &SignerSessionState,
    remote: &VerifiedRemoteSnapshot,
) -> Result<(usize, Vec<CausalPatch>), String> {
    if policy.trust.is_mixed_v2()
        || remote.inventory.version == 2
        || remote.inventory.format_activation.is_some()
    {
        return Err(
            "ReconciledPatch rejected: mixed v1/v2 reconciliation preserves original signatures without re-signing"
                .into(),
        );
    }
    let prior_retry = session
        .reconciliations
        .values()
        .filter(|prev| {
            !prev.reconciled.is_empty()
                && prev.reconciled.len() == prev.expected_diverged_count
                && remote.inventory.audit.starts_with(&prev.remote_audit)
                && remote.inventory.excision_epoch >= prev.remote_excision_epoch
                && remote
                    .inventory
                    .excision_records
                    .starts_with(&prev.remote_excision_records)
                && (remote.inventory.audit.len() > prev.remote_audit.len()
                    || remote.inventory.excision_epoch > prev.remote_excision_epoch)
        })
        .max_by_key(|prev| (prev.remote_audit.len(), prev.remote_excision_epoch));

    if let Some(prev) = prior_retry {
        let diverged = prev
            .reconciled
            .iter()
            .map(|r| r.signed_patch.clone())
            .collect::<Vec<_>>();
        return Ok((prev.remote_audit.len(), diverged));
    }

    let common_prefix_len = policy
        .trust
        .local_audit_hashes
        .iter()
        .zip(remote.inventory.audit.iter())
        .take_while(|(local_h, remote_h)| local_h == remote_h)
        .count();
    if common_prefix_len >= policy.trust.local_audit_hashes.len() {
        return Err(
            "ReconciledPatch rejected: local workspace has no diverged patches relative to remote"
                .into(),
        );
    }
    let has_remote_advance = remote.inventory.audit.len() > common_prefix_len
        || remote.inventory.excision_epoch > policy.trust.local_excision_epoch();
    if !has_remote_advance {
        return Err(
            "ReconciledPatch rejected: remote history does not diverge from local history".into(),
        );
    }
    let diverged: Vec<CausalPatch> = policy
        .trust
        .local_audit_entries
        .iter()
        .skip(common_prefix_len)
        .filter(|e| !policy.trust.local_excised_patch_ids.contains(&e.patch.id))
        .map(|e| e.patch.clone())
        .collect();
    if diverged.is_empty() {
        return Err(
            "ReconciledPatch rejected: no non-excised local diverged patches remain to rebase"
                .into(),
        );
    }
    Ok((common_prefix_len, diverged))
}

fn validate_reconciled_patch_against_source(
    policy: &SignerPolicy,
    patch: &CausalPatch,
    orig: &CausalPatch,
    remote: &VerifiedRemoteSnapshot,
    common_prefix_len: usize,
    already_reconciled: &[SignedReconciliation],
    all_session_reconciled_ids: &BTreeSet<String>,
) -> Result<(), String> {
    if patch.signature.is_some() {
        return Err("ReconciledPatch must arrive unsigned".into());
    }
    if patch.author != policy.key.actor_id {
        return Err(format!(
            "ReconciledPatch author '{}' does not match client signer '{}'",
            patch.author, policy.key.actor_id
        ));
    }
    if patch.co_signed {
        return Err("ReconciledPatch must not set co_signed".into());
    }
    if !is_valid_allocated_patch_id(&patch.id, &policy.key.actor_id) {
        return Err(format!(
            "ReconciledPatch id '{}' does not match expected allocator format",
            patch.id
        ));
    }
    if patch.id == orig.id
        || policy
            .trust
            .local_audit_entries
            .iter()
            .any(|e| e.patch.id == patch.id)
        || remote
            .inventory
            .frontier_tips
            .values()
            .flatten()
            .any(|pid| pid == &patch.id)
        || all_session_reconciled_ids.contains(&patch.id)
    {
        return Err(format!(
            "ReconciledPatch id '{}' collides with an existing patch ID",
            patch.id
        ));
    }

    let same_author = orig.author == policy.key.actor_id;
    let expected_intent = if same_author {
        orig.intent.clone()
    } else {
        format!(
            "Reconcile {} (originally by {}): {}",
            orig.id, orig.author, orig.intent
        )
    };
    if patch.intent != expected_intent {
        return Err("ReconciledPatch intent does not match source local patch".into());
    }
    if patch.metadata != orig.metadata {
        return Err("ReconciledPatch metadata does not match source local patch".into());
    }
    if patch.goal_id != orig.goal_id {
        return Err("ReconciledPatch goal_id does not match source local patch".into());
    }
    if patch.assumes != orig.assumes {
        return Err("ReconciledPatch assumes does not match source local patch".into());
    }
    if patch.mutates != orig.mutates {
        return Err("ReconciledPatch mutations do not match source local patch".into());
    }
    if patch.witnesses != orig.witnesses {
        return Err("ReconciledPatch witnesses do not match source local patch".into());
    }
    if patch.read_deps != orig.read_deps {
        return Err("ReconciledPatch read_deps do not match source local patch".into());
    }
    if patch.removed_witnesses != orig.removed_witnesses {
        return Err("ReconciledPatch removed_witnesses do not match source local patch".into());
    }

    let Some(ref principal) = patch.principal else {
        return Err("ReconciledPatch is missing principal metadata".into());
    };
    if principal.actor_id != policy.key.actor_id {
        return Err("ReconciledPatch principal actor_id does not match client signer".into());
    }
    if same_author {
        if let Some(ref orig_principal) = orig.principal {
            if principal != orig_principal {
                return Err("ReconciledPatch principal does not match source local patch".into());
            }
        } else if principal.delegated_by != "ket-operator" || principal.session_id.is_some() {
            return Err("ReconciledPatch principal has unexpected delegation metadata".into());
        }
    } else if principal.delegated_by != "ket-operator" || principal.session_id.is_some() {
        return Err("ReconciledPatch principal has unexpected delegation metadata".into());
    }

    let authz = patch
        .authorization
        .as_ref()
        .ok_or_else(|| "ReconciledPatch is missing landing authorization".to_string())?;
    if authz.version != 1 {
        return Err("ReconciledPatch authorization version must be 1".into());
    }
    if authz.workspace_id != policy.trust.workspace_id {
        return Err("ReconciledPatch workspaceId does not match target workspace".into());
    }
    if authz.solve_mode != "immediate" {
        return Err("ReconciledPatch must use immediate solveMode".into());
    }
    if authz.cosigner_id.is_some() || authz.cosignature.is_some() {
        return Err("ReconciledPatch must not carry co-signer approval fields".into());
    }
    let expected_track = orig
        .authorization
        .as_ref()
        .map_or(policy.trust.default_landing_track.as_str(), |a| {
            a.target_track.as_str()
        });
    if authz.target_track != expected_track {
        return Err(format!(
            "ReconciledPatch targetTrack '{}' does not match source patch track '{expected_track}'",
            authz.target_track
        ));
    }
    let expected_digest = patch_digest_sha512(patch)?;
    if authz.patch_digest_sha512 != expected_digest {
        return Err("ReconciledPatch digest mismatch".into());
    }

    let Some(base_idx) = parse_frontier_index(&patch.base_frontier) else {
        return Err(format!(
            "ReconciledPatch base_frontier '{}' is invalid",
            patch.base_frontier
        ));
    };
    let max_frontier_idx = frontier_max_index(&remote.inventory.frontier_tips) + already_reconciled.len();
    if base_idx > max_frontier_idx {
        return Err(format!(
            "ReconciledPatch base_frontier '{}' exceeds verified remote frontier range",
            patch.base_frontier
        ));
    }

    let mut allowed_parents: BTreeSet<&str> = remote
        .inventory
        .frontier_tips
        .values()
        .flatten()
        .map(String::as_str)
        .collect();
    for prev in already_reconciled {
        allowed_parents.insert(prev.signed_patch.id.as_str());
    }
    if patch.parents.is_empty() {
        if common_prefix_len > 0 {
            return Err("ReconciledPatch parents must not be empty when common history exists".into());
        }
    } else if !patch
        .parents
        .iter()
        .all(|p| allowed_parents.contains(p.as_str()))
    {
        return Err(
            "ReconciledPatch parents reference unknown patch ID outside verified remote or session reconciliations"
                .into(),
        );
    }

    Ok(())
}

fn sign_reconciled_patch_request(
    policy: &SignerPolicy,
    ctx: ReconciledPatchSignContext,
) -> Result<String, String> {
    policy
        .trust
        .verify_remote_snapshot(&policy.remote_target, &ctx.remote)?;

    let mut session = policy
        .session
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (common_prefix_len, expected_diverged) =
        resolve_diverged_patches_for_remote(policy, &session, &ctx.remote)?;

    let already_reconciled = session
        .reconciliations
        .get(&ctx.remote.head.manifest)
        .map_or(&[][..], |entry| entry.reconciled.as_slice());

    if already_reconciled
        .iter()
        .any(|r| r.source_patch_id == ctx.source_patch_id)
    {
        return Err(format!(
            "ReconciledPatch source '{}' was already reconciled for this remote head",
            ctx.source_patch_id
        ));
    }
    let Some(orig) = expected_diverged.get(already_reconciled.len()) else {
        return Err(
            "ReconciledPatch rejected: all local diverged patches were already reconciled for this remote head"
                .into(),
        );
    };
    if orig.id != ctx.source_patch_id {
        return Err(format!(
            "ReconciledPatch sourcePatchId '{}' does not match next expected local diverged patch '{}'",
            ctx.source_patch_id, orig.id
        ));
    }

    let all_session_reconciled_ids: BTreeSet<String> = session
        .reconciliations
        .values()
        .flat_map(|s| s.reconciled.iter().map(|r| r.signed_patch.id.clone()))
        .collect();

    let mut patch = *ctx.patch;
    validate_reconciled_patch_against_source(
        policy,
        &patch,
        orig,
        &ctx.remote,
        common_prefix_len,
        already_reconciled,
        &all_session_reconciled_ids,
    )?;

    sign_patch(&mut patch, &policy.key)?;
    let sig = patch
        .signature
        .clone()
        .ok_or_else(|| "Failed to produce ReconciledPatch signature".to_string())?;

    let entry = session
        .reconciliations
        .entry(ctx.remote.head.manifest.clone())
        .or_insert_with(|| ReconciledRemoteSession {
            remote_audit: ctx.remote.inventory.audit.clone(),
            remote_excision_epoch: ctx.remote.inventory.excision_epoch,
            remote_excision_records: ctx.remote.inventory.excision_records.clone(),
            expected_diverged_count: expected_diverged.len(),
            reconciled: Vec::new(),
        });
    entry.reconciled.push(SignedReconciliation {
        source_patch_id: ctx.source_patch_id,
        signed_patch: patch,
    });

    Ok(sig)
}

fn verify_reconciled_push_inventory(
    policy: &SignerPolicy,
    session: &SignerSessionState,
    inventory: &SyncInventory,
    prev: &VerifiedRemoteSnapshot,
    reconciled_entries: &[LogEntry],
    frontier_patch_ids: &BTreeSet<String>,
) -> Result<(), String> {
    let rec_session = session
        .reconciliations
        .get(&prev.head.manifest)
        .ok_or_else(|| {
            "SyncHead reconciledEntries have no matching signed reconciliation session for previousRemote"
                .to_string()
        })?;
    if rec_session.reconciled.len() != rec_session.expected_diverged_count {
        return Err(
            "SyncHead cannot push reconciled history before all diverged local patches are reconciled"
                .into(),
        );
    }
    if reconciled_entries.len() != rec_session.reconciled.len() {
        return Err(format!(
            "SyncHead reconciledEntries length ({}) does not match signed reconciliations ({})",
            reconciled_entries.len(),
            rec_session.reconciled.len()
        ));
    }

    let mut expected_audit = prev.inventory.audit.clone();
    let mut expected_reconciled_ids = Vec::with_capacity(reconciled_entries.len());
    for (idx, (entry, signed_rec)) in reconciled_entries
        .iter()
        .zip(rec_session.reconciled.iter())
        .enumerate()
    {
        let expected_index = prev.inventory.audit.len() + idx;
        if entry.index != expected_index {
            return Err(format!(
                "SyncHead reconciled entry index {} does not match expected index {expected_index}",
                entry.index
            ));
        }
        if !is_valid_sha512_hex(&entry.prev_hash) {
            return Err("SyncHead reconciled entry has invalid prev_hash".into());
        }
        if idx > 0 && entry.prev_hash != reconciled_entries[idx - 1].entry_hash {
            return Err("SyncHead reconciled entries have broken hash chain".into());
        }
        let computed_hash = PatchLogStore::compute_entry_hash(&entry.prev_hash, &entry.patch)?;
        if entry.entry_hash != computed_hash {
            return Err("SyncHead reconciled entry hash mismatch".into());
        }
        if entry.patch != signed_rec.signed_patch {
            return Err(
                "SyncHead reconciled entry patch does not match client-signed reconciled patch"
                    .into(),
            );
        }
        expected_audit.push(log_entry_digest(entry)?);
        expected_reconciled_ids.push(entry.patch.id.clone());
    }

    if inventory.audit != expected_audit {
        return Err(
            "SyncHead audit log does not match verified remote history plus signed reconciled entries"
                .into(),
        );
    }
    if inventory.excision_epoch != prev.inventory.excision_epoch
        || inventory.excision_records != prev.inventory.excision_records
    {
        return Err(
            "SyncHead excision state disagrees with verified remote history after reconciliation"
                .into(),
        );
    }

    let prev_frontier_len = frontier_max_index(&prev.inventory.frontier_tips);
    let inv_frontier_len = frontier_max_index(&inventory.frontier_tips);
    if inv_frontier_len < prev_frontier_len {
        return Err("SyncHead frontier_tips rolls back verified remote frontiers".into());
    }
    for idx in 1..=prev_frontier_len {
        let fid = format!("F{idx}");
        if inventory.frontier_tips.get(&fid) != prev.inventory.frontier_tips.get(&fid) {
            return Err(format!(
                "SyncHead frontier_tips modifies verified remote frontier '{fid}'"
            ));
        }
    }
    let mut new_frontier_patch_ids = Vec::new();
    for idx in (prev_frontier_len + 1)..=inv_frontier_len {
        let fid = format!("F{idx}");
        if let Some(tips) = inventory.frontier_tips.get(&fid) {
            new_frontier_patch_ids.extend(tips.iter().cloned());
        }
    }
    if new_frontier_patch_ids != expected_reconciled_ids {
        return Err(
            "SyncHead new frontier tips do not match client-signed reconciled patch IDs".into(),
        );
    }

    validate_merged_goals(inventory, &policy.trust.local_goals, &prev.inventory.goals)?;
    let expected_releases =
        ket_workspace::releases::merge(&policy.trust.local_releases, &prev.inventory.releases)?;
    if inventory.releases != expected_releases {
        return Err("SyncHead releases do not match deterministic local/remote merge".into());
    }
    for (track, heads) in &inventory.track_heads {
        if !heads.iter().all(|pid| frontier_patch_ids.contains(pid)) {
            return Err(format!(
                "SyncHead track_heads for '{track}' references unknown patch ID"
            ));
        }
    }
    if inventory.latest == inventory.genesis {
        return Err("SyncHead latest checkpoint cannot equal genesis after reconciliation".into());
    }
    Ok(())
}

fn verify_previous_remote_tip_hash(
    prev: &VerifiedRemoteSnapshot,
    previous_remote_tip_entry: Option<&str>,
) -> Result<String, String> {
    let Some(expected_tip_digest) = prev.inventory.audit.last() else {
        if previous_remote_tip_entry.is_some() {
            return Err(
                "SyncHead previousRemoteTipEntry must be omitted when previousRemote audit log is empty"
                    .into(),
            );
        }
        return Ok(PatchLogStore::genesis_hash());
    };
    let raw_tip = previous_remote_tip_entry.ok_or_else(|| {
        "SyncHead mixed reconciliation requires canonical previousRemoteTipEntry to bind prev_hash to verified remote tip"
            .to_string()
    })?;
    let tip_entry = parse_audit_log_object(raw_tip.as_bytes())?;
    let expected_tip_index = prev.inventory.audit.len() - 1;
    if tip_entry.index() != expected_tip_index {
        return Err(format!(
            "SyncHead previousRemoteTipEntry index {} does not match verified remote tip index {expected_tip_index}",
            tip_entry.index()
        ));
    }
    if !is_valid_sha512_hex(tip_entry.prev_hash()) {
        return Err("SyncHead previousRemoteTipEntry has invalid prev_hash".into());
    }
    match &tip_entry {
        AuditLogEntry::V1(v1) => {
            let computed = PatchLogStore::compute_entry_hash(&v1.prev_hash, &v1.patch)?;
            if v1.entry_hash != computed {
                return Err("SyncHead previousRemoteTipEntry v1 entry_hash mismatch".into());
            }
        }
        AuditLogEntry::V2(v2) => {
            if v2.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                return Err(format!(
                    "SyncHead previousRemoteTipEntry has invalid schemaVersion {}",
                    v2.schema_version
                ));
            }
            let body = LogEntryV2Body {
                envelope: v2.envelope.clone(),
                index: v2.index,
                members: v2.members.clone(),
            };
            let computed = log_entry_v2_hash(&v2.prev_hash, &body).map_err(|e| e.to_string())?;
            if v2.entry_hash != computed {
                return Err("SyncHead previousRemoteTipEntry v2 entry_hash mismatch".into());
            }
        }
        AuditLogEntry::V2Shredded(s) => {
            if s.entry_hash.len() != 128
                || !s
                    .entry_hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(
                    "SyncHead previousRemoteTipEntry has invalid shredded entry_hash".into(),
                );
            }
        }
    }
    let computed_tip_digest = audit_entry_digest(&tip_entry)?;
    if &computed_tip_digest != expected_tip_digest {
        return Err(
            "SyncHead previousRemoteTipEntry digest does not match verified previousRemote audit tip"
                .into(),
        );
    }
    Ok(tip_entry.entry_hash().to_string())
}

fn verify_reconciled_mixed_push_inventory(
    policy: &SignerPolicy,
    inventory: &SyncInventory,
    prev: &VerifiedRemoteSnapshot,
    reconciled_mixed_entries: &[String],
    previous_remote_tip_entry: Option<&str>,
    frontier_patch_ids: &BTreeSet<String>,
) -> Result<(), String> {
    if !policy.reconcile_mixed_allowed {
        return Err(
            "MIXED_HISTORY_DIVERGED: SyncHead mixed reconciliation rejected because --reconcile was not authorized by the user"
                .into(),
        );
    }
    if inventory.version != 2 {
        return Err(
            "PROTOCOL_DOWNGRADE_FORBIDDEN: mixed reconciled SyncHead must use protocol version 2"
                .into(),
        );
    }

    let common_prefix_len = policy
        .trust
        .local_audit_hashes
        .iter()
        .zip(prev.inventory.audit.iter())
        .take_while(|(local_h, remote_h)| local_h == remote_h)
        .count();
    if common_prefix_len >= policy.trust.local_mixed_audit_entries.len() {
        return Err(
            "SyncHead mixed reconciliation rejected: local workspace has no diverged entries relative to previousRemote"
                .into(),
        );
    }
    let has_remote_advance = prev.inventory.audit.len() > common_prefix_len
        || prev.inventory.excision_epoch > policy.trust.local_excision_epoch();
    if !has_remote_advance {
        return Err(
            "SyncHead mixed reconciliation rejected: previousRemote does not diverge from local history"
                .into(),
        );
    }
    if let Some(ref act) = inventory.format_activation {
        if prev.inventory.format_activation.as_ref() != Some(act)
            && (act.payload.activation_log_index as usize) > common_prefix_len
        {
            return Err(
                "CONFLICTING_FORMAT_ACTIVATION: local FormatActivationRecord is anchored after divergence"
                    .into(),
            );
        }
    }

    let expected_diverged = &policy.trust.local_mixed_audit_entries[common_prefix_len..];
    if reconciled_mixed_entries.len() != expected_diverged.len() {
        return Err(format!(
            "SyncHead reconciledMixedEntries length ({}) does not match trusted local diverged entry count ({})",
            reconciled_mixed_entries.len(),
            expected_diverged.len()
        ));
    }

    let mut expected_audit = prev.inventory.audit.clone();
    let mut expected_prev_hash = verify_previous_remote_tip_hash(prev, previous_remote_tip_entry)?;
    for (idx, (raw_json, orig_entry)) in reconciled_mixed_entries
        .iter()
        .zip(expected_diverged.iter())
        .enumerate()
    {
        for pid in orig_entry.patch_ids() {
            if policy.trust.local_excised_patch_ids.contains(&pid) {
                return Err(format!(
                    "MIXED_RECONCILIATION_UNSUPPORTED: cannot reconcile locally excised diverged patch '{pid}'"
                ));
            }
        }
        let rechained = parse_audit_log_object(raw_json.as_bytes())?;
        let expected_index = prev.inventory.audit.len() + idx;
        if rechained.index() != expected_index {
            return Err(format!(
                "SyncHead reconciled mixed entry index {} does not match expected index {expected_index}",
                rechained.index()
            ));
        }
        if !is_valid_sha512_hex(rechained.prev_hash()) {
            return Err("SyncHead reconciled mixed entry has invalid prev_hash".into());
        }
        if rechained.prev_hash() != expected_prev_hash {
            return Err(if idx == 0 {
                "SyncHead first reconciled mixed entry prev_hash does not match verified previousRemote tip entry_hash"
                    .into()
            } else {
                "SyncHead reconciled mixed entries have broken hash chain".into()
            });
        }
        if let Some(ref act) = inventory.format_activation {
            verify_downgrade_guard(
                act.payload.activation_log_index,
                act.payload.min_write_protocol_version,
                expected_index as u64,
                rechained.protocol_version(),
            )
            .map_err(|e| format!("PROTOCOL_DOWNGRADE_FORBIDDEN: {e}"))?;
        }

        match (&rechained, orig_entry) {
            (AuditLogEntry::V1(r), AuditLogEntry::V1(o)) => {
                if r.patch != o.patch {
                    return Err(
                        "SyncHead reconciled mixed v1 entry mutates original local patch or signature"
                            .into(),
                    );
                }
                let computed = PatchLogStore::compute_entry_hash(&r.prev_hash, &r.patch)?;
                if r.entry_hash != computed {
                    return Err("SyncHead reconciled mixed v1 entry hash mismatch".into());
                }
            }
            (AuditLogEntry::V2(r), AuditLogEntry::V2(o)) => {
                if r.schema_version != AUDIT_LOG_SCHEMA_VERSION_V2 {
                    return Err(format!(
                        "SyncHead reconciled mixed v2 entry has invalid schemaVersion {}",
                        r.schema_version
                    ));
                }
                if r.envelope != o.envelope || r.members != o.members {
                    return Err(
                        "SyncHead reconciled mixed v2 entry mutates original ChangeSetEnvelope, signatures, or atomic members"
                            .into(),
                    );
                }
                let body = LogEntryV2Body {
                    envelope: r.envelope.clone(),
                    index: r.index,
                    members: r.members.clone(),
                };
                let computed = log_entry_v2_hash(&r.prev_hash, &body).map_err(|e| e.to_string())?;
                if r.entry_hash != computed {
                    return Err("SyncHead reconciled mixed v2 entry hash mismatch".into());
                }
            }
            (AuditLogEntry::V2Shredded(_), _) | (_, AuditLogEntry::V2Shredded(_)) => {
                return Err(
                    "MIXED_RECONCILIATION_UNSUPPORTED: cannot reconcile crypto-shredded diverged entry"
                        .into(),
                );
            }
            _ => {
                return Err(
                    "SyncHead reconciled mixed entry protocol version disagrees with original local diverged entry"
                        .into(),
                );
            }
        }

        expected_prev_hash = rechained.entry_hash().to_string();
        expected_audit.push(audit_entry_digest(&rechained)?);
    }

    if inventory.audit != expected_audit {
        return Err(
            "SyncHead audit log does not match verified remote history plus preserved mixed reconciled entries"
                .into(),
        );
    }
    if inventory.excision_epoch != prev.inventory.excision_epoch
        || inventory.excision_records != prev.inventory.excision_records
    {
        return Err(
            "SyncHead excision state disagrees with verified remote history after mixed reconciliation"
                .into(),
        );
    }

    let prev_frontier_len = frontier_max_index(&prev.inventory.frontier_tips);
    let inv_frontier_len = frontier_max_index(&inventory.frontier_tips);
    if inv_frontier_len != prev_frontier_len + expected_diverged.len() {
        return Err(format!(
            "SyncHead frontier_tips count ({inv_frontier_len}) does not match expected remote ({prev_frontier_len}) + reconciled ({}) atomic entries",
            expected_diverged.len()
        ));
    }
    for idx in 1..=prev_frontier_len {
        let fid = format!("F{idx}");
        if inventory.frontier_tips.get(&fid) != prev.inventory.frontier_tips.get(&fid) {
            return Err(format!(
                "SyncHead frontier_tips modifies verified remote frontier '{fid}'"
            ));
        }
    }
    for (offset, orig_entry) in expected_diverged.iter().enumerate() {
        let fid = format!("F{}", prev_frontier_len + 1 + offset);
        let expected_tips = orig_entry.patch_ids();
        if inventory.frontier_tips.get(&fid) != Some(&expected_tips) {
            return Err(format!(
                "SyncHead frontier_tips '{fid}' does not preserve atomic member group for reconciled entry {offset}"
            ));
        }
    }

    validate_merged_goals(inventory, &policy.trust.local_goals, &prev.inventory.goals)?;
    let expected_releases =
        ket_workspace::releases::merge(&policy.trust.local_releases, &prev.inventory.releases)?;
    if inventory.releases != expected_releases {
        return Err("SyncHead releases do not match deterministic local/remote merge".into());
    }
    for (track, heads) in &inventory.track_heads {
        if !heads.iter().all(|pid| frontier_patch_ids.contains(pid)) {
            return Err(format!(
                "SyncHead track_heads for '{track}' references unknown patch ID"
            ));
        }
    }
    if inventory.latest == inventory.genesis {
        return Err(
            "SyncHead latest checkpoint cannot equal genesis after mixed reconciliation".into(),
        );
    }
    Ok(())
}

fn sign_sync_head_request(
    policy: &SignerPolicy,
    ctx: SyncHeadSignContext,
) -> Result<String, String> {
    if !is_valid_sha384_hex(&ctx.manifest) {
        return Err("SyncHead manifest must be a 96-char hex SHA-384 digest".into());
    }
    let inventory = &ctx.inventory;
    if !matches!(inventory.version, 1 | 2) {
        return Err(format!(
            "UNSUPPORTED_PROTOCOL_VERSION: SyncHead inventory version {} is unsupported",
            inventory.version
        ));
    }
    if inventory.version == 1 && inventory.format_activation.is_some() {
        return Err(
            "PROTOCOL_DOWNGRADE_FORBIDDEN: v1 SyncHead inventory cannot carry FormatActivationRecord"
                .into(),
        );
    }
    verify_format_activation_ratchet(
        policy.trust.local_protocol_version_opt(),
        policy.trust.local_format_activation.as_ref(),
        inventory.version,
        inventory.format_activation.as_ref(),
    )?;
    if !ctx.reconciled_entries.is_empty() && !ctx.reconciled_mixed_entries.is_empty() {
        return Err(
            "SyncHead cannot carry both legacy v1 reconciledEntries and reconciledMixedEntries"
                .into(),
        );
    }
    if ctx.reconciled_mixed_entries.is_empty() && ctx.previous_remote_tip_entry.is_some() {
        return Err(
            "SyncHead previousRemoteTipEntry is only valid with reconciledMixedEntries".into(),
        );
    }
    let computed_manifest = inventory_manifest_digest(inventory)?;
    if computed_manifest != ctx.manifest {
        return Err("SyncHead manifest digest does not match supplied SyncInventory".into());
    }
    if inventory.genesis != policy.trust.genesis_digest {
        return Err("SyncHead inventory genesis does not match target local workspace".into());
    }
    if !is_valid_sha384_hex(&inventory.latest) {
        return Err("SyncHead inventory latest must be a 96-char hex SHA-384 digest".into());
    }
    if inventory.excision_records.len() as u64 != inventory.excision_epoch {
        return Err("SyncHead excision_epoch does not match excision_records length".into());
    }
    if let Some(ref tracks) = inventory.tracks {
        tracks.validate()?;
    }
    for hash in &inventory.opaque_path_hashes {
        if !is_valid_sha512_hex(hash) {
            return Err("SyncHead opaque_path_hashes contains invalid SHA-512 digest".into());
        }
    }
    for required_opaque in &policy.trust.local_opaque_path_hashes {
        if !inventory.opaque_path_hashes.contains(required_opaque) {
            return Err(
                "SyncHead inventory drops locally configured opaque path protection".into(),
            );
        }
    }

    if let Some(ref prev) = ctx.previous_remote {
        policy
            .trust
            .verify_remote_snapshot(&policy.remote_target, prev)?;
        verify_format_activation_ratchet(
            Some(prev.inventory.version),
            prev.inventory.format_activation.as_ref(),
            inventory.version,
            inventory.format_activation.as_ref(),
        )?;
        let expected_activation = match (
            policy.trust.local_format_activation.as_ref(),
            prev.inventory.format_activation.as_ref(),
        ) {
            (Some(local_act), Some(remote_act)) => {
                if local_act != remote_act {
                    return Err(
                        "CONFLICTING_FORMAT_ACTIVATION: local and remote have conflicting FormatActivationRecords"
                            .into(),
                    );
                }
                Some(remote_act)
            }
            (Some(act), None) | (None, Some(act)) => Some(act),
            (None, None) => None,
        };
        if inventory.format_activation.as_ref() != expected_activation {
            return Err(
                "SyncHead inventory FormatActivationRecord does not match verified local/remote state"
                    .into(),
            );
        }
        if !inventory.audit.starts_with(&prev.inventory.audit) {
            return Err("SyncHead inventory would rewrite verified remote audit history".into());
        }
        if inventory.excision_epoch < prev.inventory.excision_epoch
            || !inventory
                .excision_records
                .starts_with(&prev.inventory.excision_records)
        {
            return Err(
                "SyncHead inventory would roll back verified remote excision records".into(),
            );
        }
        for (id, g) in &prev.inventory.goals {
            if inventory.goals.get(id).is_none_or(|n| !n.succeeds(g)) {
                return Err(format!(
                    "SyncHead inventory would roll back remote goal '{id}'"
                ));
            }
        }
        ket_workspace::releases::ensure_extension(&prev.inventory.releases, &inventory.releases)?;
    } else if let Some(anchor) = policy.trust.remote_sync_anchor(&policy.remote_target) {
        if !anchor.audit.is_empty() || anchor.excision_epoch > 0 {
            return Err(
                "SyncHead omitted previousRemote for a remote with non-empty local sync anchor"
                    .into(),
            );
        }
        if inventory.format_activation != policy.trust.local_format_activation {
            return Err(
                "SyncHead inventory FormatActivationRecord does not match trusted local workspace"
                    .into(),
            );
        }
    } else if inventory.format_activation != policy.trust.local_format_activation {
        return Err(
            "SyncHead inventory FormatActivationRecord does not match trusted local workspace"
                .into(),
        );
    }

    for (plugin_id, digest) in &inventory.required_plugins {
        if !is_valid_sha512_hex(digest) {
            return Err(format!(
                "SyncHead required_plugins entry '{plugin_id}' has invalid SHA-512 digest"
            ));
        }
        let trusted_local = policy.trust.local_external_plugins.get(plugin_id) == Some(digest);
        let trusted_remote = ctx
            .previous_remote
            .as_ref()
            .is_some_and(|prev| prev.inventory.required_plugins.get(plugin_id) == Some(digest));
        if !trusted_local && !trusted_remote {
            return Err(format!(
                "SyncHead required_plugins introduces untrusted plugin pin '{plugin_id}'"
            ));
        }
    }

    let extra_certs = ctx
        .previous_remote
        .as_ref()
        .map_or(&[][..], |p| p.inventory.certs.as_slice());
    let extra_crl = ctx.previous_remote.as_ref().and_then(|p| p.crl.as_ref());
    policy.trust.verify_outgoing_inventory_keys(
        inventory,
        &policy.key,
        policy.cert.as_ref(),
        extra_certs,
        extra_crl,
    )?;
    if let Some(ref cert) = policy.cert {
        if !inventory.certs.iter().any(|c| c == cert) {
            return Err(
                "SyncInventory is missing the exact client-configured signer certificate".into(),
            );
        }
    }
    for chain_cert in &policy.cert_chain {
        if !inventory.certs.iter().any(|c| c == chain_cert) {
            return Err(format!(
                "SyncInventory is missing client-configured signer certificate chain entry '{}'",
                chain_cert.cert_id
            ));
        }
    }

    let frontier_patch_ids = validate_frontier_tips_structure(&inventory.frontier_tips)?;

    let mut session = policy
        .session
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if !ctx.reconciled_mixed_entries.is_empty() {
        let prev = ctx.previous_remote.as_deref().ok_or_else(|| {
            "SyncHead reconciledMixedEntries require verified previousRemote snapshot".to_string()
        })?;
        verify_reconciled_mixed_push_inventory(
            policy,
            inventory,
            prev,
            &ctx.reconciled_mixed_entries,
            ctx.previous_remote_tip_entry.as_deref(),
            &frontier_patch_ids,
        )?;
    } else if !ctx.reconciled_entries.is_empty() {
        if policy.trust.is_mixed_v2() || inventory.version == 2 {
            return Err(
                "SyncHead legacy v1 reconciledEntries are forbidden on mixed v1/v2 histories"
                    .into(),
            );
        }
        let prev = ctx.previous_remote.as_deref().ok_or_else(|| {
            "SyncHead reconciledEntries require verified previousRemote snapshot".to_string()
        })?;
        verify_reconciled_push_inventory(
            policy,
            &session,
            inventory,
            prev,
            &ctx.reconciled_entries,
            &frontier_patch_ids,
        )?;
    } else if inventory.audit == policy.trust.local_audit_hashes
        && inventory.goals == policy.trust.local_goals
        && inventory.releases == policy.trust.local_releases
        && inventory.excision_records == policy.trust.local_excision_records
        && inventory.excision_epoch == policy.trust.local_excision_epoch()
    {
        if inventory.frontier_tips != policy.trust.local_frontier_tips {
            return Err(
                "SyncHead frontier_tips does not match trusted local workspace state".into(),
            );
        }
        if inventory.track_heads != policy.trust.local_track_heads {
            return Err("SyncHead track_heads does not match trusted local workspace state".into());
        }
        policy
            .trust
            .verify_latest_checkpoint_digest(&inventory.latest)?;
    } else if let Some(ref prev) = ctx.previous_remote {
        if policy.trust.is_mixed_v2() && prev.inventory.version < 2 {
            return Err(
                "PROTOCOL_DOWNGRADE_FORBIDDEN: cannot fast-forward mixed v1/v2 workspace onto v1 remote"
                    .into(),
            );
        }
        if inventory.audit != prev.inventory.audit {
            return Err(
                "SyncHead audit log matches neither trusted local history nor verified remote fast-forward"
                    .into(),
            );
        }
        if !prev
            .inventory
            .audit
            .starts_with(&policy.trust.local_audit_hashes)
            || !prev
                .inventory
                .excision_records
                .starts_with(&policy.trust.local_excision_records)
        {
            return Err(
                "SyncHead fast-forward push requires verified remote to extend local history"
                    .into(),
            );
        }
        if inventory.frontier_tips != prev.inventory.frontier_tips {
            return Err(
                "SyncHead fast-forward push frontier_tips disagrees with verified remote".into(),
            );
        }
        if inventory.excision_epoch != prev.inventory.excision_epoch
            || inventory.excision_records != prev.inventory.excision_records
        {
            return Err(
                "SyncHead fast-forward push excision state disagrees with verified remote".into(),
            );
        }
        validate_merged_goals(inventory, &policy.trust.local_goals, &prev.inventory.goals)?;
        let expected_releases =
            ket_workspace::releases::merge(&policy.trust.local_releases, &prev.inventory.releases)?;
        if inventory.releases != expected_releases {
            return Err(
                "SyncHead fast-forward push releases do not match deterministic merge".into(),
            );
        }
        for (track, heads) in &inventory.track_heads {
            if !heads.iter().all(|pid| frontier_patch_ids.contains(pid)) {
                return Err(format!(
                    "SyncHead track_heads for '{track}' references unknown patch ID"
                ));
            }
        }
    } else {
        return Err(
            "SyncHead inventory does not match trusted local workspace state or signed reconciliations"
                .into(),
        );
    }

    let payload = ket_workspace::remote::sync_head_signing_payload(inventory.version, &ctx.manifest)?;
    let sig = policy.key.sign_bytes(&payload)?;
    let actor_certs = ctx.inventory.certs.clone();
    let approved_push = SyncPushRequest {
        head: SyncHead {
            manifest: ctx.manifest,
            signer: policy.key.actor_id.clone(),
            signature: sig.clone(),
        },
        inventory: *ctx.inventory,
        signer_cert: policy.cert.clone(),
        signer_cert_chain: policy.cert_chain.clone(),
        actor_certs,
    };
    let approved_push_body_sha384 = sync_push_request_digest(&approved_push)?;
    session
        .approved_push_body_sha384s
        .insert(approved_push_body_sha384);
    Ok(sig)
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_http_error(stream: &mut TcpStream, status: &str, msg: &str) {
    let payload = serde_json::to_vec(&Err::<RemoteSignResponse, &str>(msg))
        .unwrap_or_else(|_| br#"{"Err":"Callback error"}"#.to_vec());
    write_http_json(stream, status, &payload);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_core::{ActorType, GraphOp, LandingAuthorization, Principal, TracksConfig};
    use ket_crypto::{issue_signed_cert, CertScope};
    use ket_workspace::remote::checkpoint_digest;
    use ket_workspace::FrontierCheckpoint;
    use std::path::PathBuf;

    fn test_cert_and_key() -> (ActorKeyPair, ActorKeyPair, ShortLivedCert) {
        let ca = ActorKeyPair::generate("test-ca").unwrap();
        let subject = ActorKeyPair::generate("ci-bot").unwrap();
        let now = unix_now();
        let cert = issue_signed_cert(
            &ca,
            "cert-test-1",
            "ci-bot",
            &subject.public_key_b64,
            now.saturating_sub(10),
            now + 300,
            vec!["*".to_string()],
        )
        .unwrap();
        (ca, subject, cert)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_patch(
        key: &ActorKeyPair,
        id: &str,
        intent: &str,
        workspace_id: &str,
        base_frontier: &str,
        parents: Vec<String>,
        node_id: &str,
        body: &str,
    ) -> CausalPatch {
        let mut patch = CausalPatch {
            metadata: BTreeMap::new(),
            id: id.to_string(),
            author: key.actor_id.clone(),
            intent: intent.to_string(),
            goal_id: None,
            base_frontier: base_frontier.to_string(),
            parents,
            assumes: Vec::new(),
            mutates: vec![GraphOp::MutateBody {
                node_id: node_id.to_string(),
                new_body: body.to_string(),
                new_edges: Vec::new(),
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            witnesses: Vec::new(),
            principal: Some(Principal {
                actor_id: key.actor_id.clone(),
                actor_type: ActorType::Human,
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            }),
            signature: None,
            read_deps: Vec::new(),
            removed_witnesses: Vec::new(),
            co_signed: false,
            authorization: None,
        };
        let digest = patch_digest_sha512(&patch).unwrap();
        patch.authorization = Some(LandingAuthorization {
            version: 1,
            patch_digest_sha512: digest,
            workspace_id: workspace_id.to_string(),
            target_track: "main".to_string(),
            solve_mode: "immediate".to_string(),
            cosigner_id: None,
            cosignature: None,
        });
        sign_patch(&mut patch, key).unwrap();
        patch
    }

    fn make_log_entry(index: usize, prev_hash: &str, patch: CausalPatch) -> LogEntry {
        let entry_hash = PatchLogStore::compute_entry_hash(prev_hash, &patch).unwrap();
        LogEntry {
            index,
            prev_hash: prev_hash.to_string(),
            patch,
            entry_hash,
        }
    }

    struct TestFixture {
        ca: ActorKeyPair,
        ci_key: ActorKeyPair,
        ci_cert: ShortLivedCert,
        alice_key: ActorKeyPair,
        bob_key: ActorKeyPair,
        genesis_cp: FrontierCheckpoint,
        latest_cp: FrontierCheckpoint,
        genesis_digest: String,
        latest_digest: String,
        workspace_id: String,
        entry_common: LogEntry,
        entry_local_diverged: LogEntry,
        entry_remote_diverged: LogEntry,
        trust: RemoteSyncTrustContext,
    }

    impl TestFixture {
        fn build() -> Self {
            let (ca, ci_key, _) = test_cert_and_key();
            let now = unix_now();
            let ci_cert = ket_crypto::sign_cert(
                &ca,
                ShortLivedCert {
                    cert_id: "cert-test-1".to_string(),
                    actor_id: "ci-bot".to_string(),
                    issuer_id: ca.actor_id.clone(),
                    not_before: now.saturating_sub(10),
                    not_after: now + 300,
                    subject_public_key_b64: ci_key.public_key_b64.clone(),
                    allowed_nodes: vec!["*".to_string()],
                    scope: Some(CertScope {
                        allowed_modules: vec!["*".to_string()],
                        can_sync_remote: true,
                        ..CertScope::default()
                    }),
                    issuer_cert_id: None,
                    issuer_signature: None,
                },
            )
            .unwrap();
            let alice_key = ActorKeyPair::generate("alice").unwrap();
            let bob_key = ActorKeyPair::generate("bob").unwrap();

            let genesis_cp = FrontierCheckpoint {
                frontier_id: "F0".to_string(),
                frontier_index: 0,
                merkle_root_hex: "1".repeat(128),
                log_entry_count: 0,
                history_hash: None,
                prefix_cache_sha512: None,
                base_checkpoint: None,
                delta_packs: Vec::new(),
                removed_node_ids: Vec::new(),
                node_headers: BTreeMap::new(),
            };
            let latest_cp = FrontierCheckpoint {
                frontier_id: "F2".to_string(),
                frontier_index: 2,
                merkle_root_hex: "2".repeat(128),
                log_entry_count: 2,
                history_hash: None,
                prefix_cache_sha512: None,
                base_checkpoint: None,
                delta_packs: Vec::new(),
                removed_node_ids: Vec::new(),
                node_headers: BTreeMap::new(),
            };
            let workspace_id = format!("ket-ws-v1:{}", genesis_cp.merkle_root_hex);
            let genesis_digest = checkpoint_digest(&genesis_cp).unwrap();
            let latest_digest = checkpoint_digest(&latest_cp).unwrap();

            let p0 = make_signed_patch(
                &alice_key,
                "p_1_alice",
                "common base edit",
                &workspace_id,
                "F0",
                Vec::new(),
                "n_base",
                "def base(): return 1",
            );
            let entry_common = make_log_entry(0, &PatchLogStore::genesis_hash(), p0);

            let p_local = make_signed_patch(
                &alice_key,
                "p_2_alice",
                "local diverged edit",
                &workspace_id,
                "F1",
                vec!["p_1_alice".to_string()],
                "n_local",
                "def local(): return 2",
            );
            let entry_local_diverged = make_log_entry(1, &entry_common.entry_hash, p_local);

            let p_remote = make_signed_patch(
                &bob_key,
                "p_2_bob",
                "remote diverged edit",
                &workspace_id,
                "F1",
                vec!["p_1_alice".to_string()],
                "n_remote",
                "def remote(): return 3",
            );
            let entry_remote_diverged = make_log_entry(1, &entry_common.entry_hash, p_remote);

            let local_entries = vec![entry_common.clone(), entry_local_diverged.clone()];
            let local_hashes = local_entries
                .iter()
                .map(|e| log_entry_digest(e).unwrap())
                .collect::<Vec<_>>();

            let mut local_frontier_tips = BTreeMap::new();
            local_frontier_tips.insert("F1".to_string(), vec!["p_1_alice".to_string()]);
            local_frontier_tips.insert("F2".to_string(), vec!["p_2_alice".to_string()]);

            let mut local_track_heads = BTreeMap::new();
            local_track_heads.insert(
                "main".to_string(),
                vec!["p_1_alice".to_string(), "p_2_alice".to_string()],
            );

            let mut local_public_keys = BTreeMap::new();
            local_public_keys.insert("alice".to_string(), alice_key.public_key_b64.clone());
            local_public_keys.insert("ci-bot".to_string(), ci_key.public_key_b64.clone());

            let mut trusted_keys = local_public_keys.clone();
            trusted_keys.insert("bob".to_string(), bob_key.public_key_b64.clone());

            let mut trusted_cas = BTreeMap::new();
            trusted_cas.insert(ca.actor_id.clone(), ca.public_only());

            let trust = RemoteSyncTrustContext {
                store_root: PathBuf::from("/nonexistent-test-store"),
                workspace_id: workspace_id.clone(),
                key_id: None,
                genesis_digest: genesis_digest.clone(),
                genesis_checkpoint: genesis_cp.clone(),
                latest_checkpoint: Some(latest_cp.clone()),
                latest_checkpoint_digest: Some(latest_digest.clone()),
                remotes: BTreeMap::new(),
                local_public_keys,
                trusted_keys,
                trusted_cas,
                enrolled_actors: ["alice".to_string(), "ci-bot".to_string()]
                    .into_iter()
                    .collect(),
                revoked_actors: BTreeSet::new(),
                revoked_cert_ids: Vec::new(),
                signed_crls: Vec::new(),
                default_landing_track: "main".to_string(),
                local_audit_entries: local_entries.clone(),
                local_mixed_audit_entries: local_entries
                    .into_iter()
                    .map(AuditLogEntry::V1)
                    .collect(),
                local_audit_hashes: local_hashes,
                local_format_activation: None,
                local_frontier_tips,
                local_track_heads,
                local_excised_patch_ids: BTreeSet::new(),
                local_excision_records: Vec::new(),
                local_goals: BTreeMap::new(),
                local_releases: BTreeMap::new(),
                local_opaque_path_hashes: BTreeSet::new(),
                local_external_plugins: BTreeMap::new(),
                remote_sync_anchors: BTreeMap::new(),
            };

            Self {
                ca,
                ci_key,
                ci_cert,
                alice_key,
                bob_key,
                genesis_cp,
                latest_cp,
                genesis_digest,
                latest_digest,
                workspace_id,
                entry_common,
                entry_local_diverged,
                entry_remote_diverged,
                trust,
            }
        }

        fn pure_push_inventory(&self) -> SyncInventory {
            let mut public_keys = BTreeMap::new();
            public_keys.insert("alice".to_string(), self.alice_key.public_key_b64.clone());
            public_keys.insert("ci-bot".to_string(), self.ci_key.public_key_b64.clone());
            SyncInventory {
                goals: BTreeMap::new(),
                releases: BTreeMap::new(),
                version: 1,
                genesis: self.genesis_digest.clone(),
                latest: self.latest_digest.clone(),
                audit: self.trust.local_audit_hashes.clone(),
                frontier_tips: self.trust.local_frontier_tips.clone(),
                public_keys,
                certs: vec![self.ci_cert.clone()],
                excision_epoch: 0,
                excision_records: Vec::new(),
                tracks: Some(TracksConfig::default()),
                track_heads: self.trust.local_track_heads.clone(),
                required_plugins: BTreeMap::new(),
                opaque_path_hashes: BTreeSet::new(),
                format_activation: None,
            }
        }

        fn diverged_remote_snapshot(&self) -> VerifiedRemoteSnapshot {
            let mut public_keys = BTreeMap::new();
            public_keys.insert("alice".to_string(), self.alice_key.public_key_b64.clone());
            public_keys.insert("bob".to_string(), self.bob_key.public_key_b64.clone());
            let mut frontier_tips = BTreeMap::new();
            frontier_tips.insert("F1".to_string(), vec!["p_1_alice".to_string()]);
            frontier_tips.insert("F2".to_string(), vec!["p_2_bob".to_string()]);
            let mut track_heads = BTreeMap::new();
            track_heads.insert(
                "main".to_string(),
                vec!["p_1_alice".to_string(), "p_2_bob".to_string()],
            );
            let inventory = SyncInventory {
                goals: BTreeMap::new(),
                releases: BTreeMap::new(),
                version: 1,
                genesis: self.genesis_digest.clone(),
                latest: "3".repeat(96),
                audit: vec![
                    log_entry_digest(&self.entry_common).unwrap(),
                    log_entry_digest(&self.entry_remote_diverged).unwrap(),
                ],
                frontier_tips,
                public_keys,
                certs: Vec::new(),
                excision_epoch: 0,
                excision_records: Vec::new(),
                tracks: Some(TracksConfig::default()),
                track_heads,
                required_plugins: BTreeMap::new(),
                opaque_path_hashes: BTreeSet::new(),
                format_activation: None,
            };
            let manifest = inventory_manifest_digest(&inventory).unwrap();
            let signature = self
                .bob_key
                .sign_bytes(format!("ket-sync-v1:{manifest}").as_bytes())
                .unwrap();
            VerifiedRemoteSnapshot {
                head: SyncHead {
                    manifest,
                    signer: self.bob_key.actor_id.clone(),
                    signature,
                },
                inventory,
                crl: None,
            }
        }

        fn expected_rebased_patch(&self, id: &str, parents: Vec<String>) -> CausalPatch {
            let orig = &self.entry_local_diverged.patch;
            let mut patch = CausalPatch {
                metadata: orig.metadata.clone(),
                id: id.to_string(),
                author: self.ci_key.actor_id.clone(),
                intent: format!(
                    "Reconcile {} (originally by {}): {}",
                    orig.id, orig.author, orig.intent
                ),
                goal_id: orig.goal_id.clone(),
                base_frontier: "F2".to_string(),
                parents,
                assumes: orig.assumes.clone(),
                mutates: orig.mutates.clone(),
                witnesses: orig.witnesses.clone(),
                principal: Some(Principal {
                    actor_id: self.ci_key.actor_id.clone(),
                    actor_type: ActorType::Agent,
                    delegated_by: "ket-operator".to_string(),
                    session_id: None,
                }),
                signature: None,
                read_deps: orig.read_deps.clone(),
                removed_witnesses: orig.removed_witnesses.clone(),
                co_signed: false,
                authorization: None,
            };
            let digest = patch_digest_sha512(&patch).unwrap();
            patch.authorization = Some(LandingAuthorization {
                version: 1,
                patch_digest_sha512: digest,
                workspace_id: self.workspace_id.clone(),
                target_track: "main".to_string(),
                solve_mode: "immediate".to_string(),
                cosigner_id: None,
                cosignature: None,
            });
            patch
        }
    }

    fn send_sign(
        agent: &ureq::Agent,
        desc: &DaemonSignerCallback,
        req: RemoteSignRequest,
    ) -> Result<RemoteSignResponse, String> {
        agent
            .post(format!("{}/sign", desc.addr))
            .header("Authorization", format!("Bearer {}", desc.token))
            .send_json(req)
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap()
    }

    #[test]
    fn callback_server_enforces_auth_host_pop_and_pure_push_manifest_binding() {
        let fx = TestFixture::build();
        let server = RemoteSyncCallbackServer::start(
            fx.ci_key.clone(),
            Some(&fx.ci_cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust.clone(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let valid_inv = fx.pure_push_inventory();
        let valid_manifest = inventory_manifest_digest(&valid_inv).unwrap();

        let unauth = agent
            .post(format!("{}/sign", desc.addr))
            .header("Authorization", "Bearer wrong-token")
            .send_json(RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: valid_manifest.clone(),
                    inventory: Box::new(valid_inv.clone()),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            })
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401);

        let bad_host = agent
            .post(format!("{}/sign", desc.addr))
            .header("Host", "evil.example:80")
            .header("Authorization", format!("Bearer {}", desc.token))
            .send_json(RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: valid_manifest.clone(),
                    inventory: Box::new(valid_inv.clone()),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            })
            .unwrap();
        assert_eq!(bad_host.status().as_u16(), 403);

        let now = unix_now();
        let body_sha = "b".repeat(96);
        let push_before_head = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
        );
        assert!(
            push_before_head.is_err(),
            "POST /sync/push PoP must fail before any SyncHead is approved"
        );

        let unrelated_manifest = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: "a".repeat(96),
                    inventory: Box::new(valid_inv.clone()),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        );
        assert!(unrelated_manifest.is_err());

        let mut wrong_genesis_inv = valid_inv.clone();
        wrong_genesis_inv.genesis = "9".repeat(96);
        let wrong_genesis_manifest = inventory_manifest_digest(&wrong_genesis_inv).unwrap();
        let wrong_genesis = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: wrong_genesis_manifest,
                    inventory: Box::new(wrong_genesis_inv),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        );
        assert!(wrong_genesis.is_err());

        let mut wrong_latest_inv = valid_inv.clone();
        wrong_latest_inv.latest = "8".repeat(96);
        let wrong_latest_manifest = inventory_manifest_digest(&wrong_latest_inv).unwrap();
        let wrong_latest = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: wrong_latest_manifest,
                    inventory: Box::new(wrong_latest_inv),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        );
        assert!(wrong_latest.is_err());

        let mut extra_audit_inv = valid_inv.clone();
        extra_audit_inv.audit.push("7".repeat(96));
        let extra_audit_manifest = inventory_manifest_digest(&extra_audit_inv).unwrap();
        let extra_audit = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: extra_audit_manifest,
                    inventory: Box::new(extra_audit_inv),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        );
        assert!(extra_audit.is_err());

        let mut untrusted_key_inv = valid_inv.clone();
        let mallory = ActorKeyPair::generate("mallory").unwrap();
        untrusted_key_inv
            .public_keys
            .insert("mallory".to_string(), mallory.public_key_b64);
        let untrusted_key_manifest = inventory_manifest_digest(&untrusted_key_inv).unwrap();
        let untrusted_key = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: untrusted_key_manifest,
                    inventory: Box::new(untrusted_key_inv),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        );
        assert!(untrusted_key.is_err());

        let ok_head = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: valid_manifest.clone(),
                    inventory: Box::new(valid_inv.clone()),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        );
        let head_sig = ok_head.unwrap().signature;
        assert!(fx
            .ci_key
            .verify_bytes(format!("ket-sync-v1:{valid_manifest}").as_bytes(), &head_sig));

        let approved_push = SyncPushRequest {
            head: SyncHead {
                manifest: valid_manifest.clone(),
                signer: fx.ci_key.actor_id.clone(),
                signature: head_sig,
            },
            inventory: valid_inv.clone(),
            signer_cert: Some(fx.ci_cert.clone()),
            signer_cert_chain: Vec::new(),
            actor_certs: valid_inv.certs,
        };
        let approved_push_sha = sync_push_request_digest(&approved_push).unwrap();

        let mismatched_raw_push = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
        );
        assert!(
            mismatched_raw_push.is_err(),
            "POST /sync/push PoP with arbitrary bodySha384 must fail even after SyncHead approval"
        );

        let uppercase_push = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: approved_push_sha.to_ascii_uppercase(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
        );
        assert!(
            uppercase_push.is_err(),
            "POST /sync/push PoP must reject non-canonical uppercase bodySha384"
        );

        let mut swapped_head_push = approved_push.clone();
        swapped_head_push.head.signer = fx.bob_key.actor_id.clone();
        swapped_head_push.head.signature = fx
            .bob_key
            .sign_bytes(format!("ket-sync-v1:{valid_manifest}").as_bytes())
            .unwrap();
        let swapped_head_sha = sync_push_request_digest(&swapped_head_push).unwrap();

        let mut altered_actor_certs_push = approved_push.clone();
        altered_actor_certs_push.actor_certs.clear();
        let altered_actor_certs_sha = sync_push_request_digest(&altered_actor_certs_push).unwrap();

        let mut extra_actor_cert_push = approved_push.clone();
        let extra_cert = issue_signed_cert(
            &fx.ca,
            "cert-extra-actor",
            "bob",
            &fx.bob_key.public_key_b64,
            now.saturating_sub(10),
            now + 300,
            vec!["*".to_string()],
        )
        .unwrap();
        extra_actor_cert_push.actor_certs.push(extra_cert.clone());
        let extra_actor_cert_sha = sync_push_request_digest(&extra_actor_cert_push).unwrap();

        let mut dropped_signer_cert_push = approved_push.clone();
        dropped_signer_cert_push.signer_cert = None;
        let dropped_signer_cert_sha = sync_push_request_digest(&dropped_signer_cert_push).unwrap();

        let mut unexpected_chain_push = approved_push.clone();
        unexpected_chain_push.signer_cert_chain = vec![extra_cert];
        let unexpected_chain_sha = sync_push_request_digest(&unexpected_chain_push).unwrap();

        let mut altered_inv_push = approved_push;
        altered_inv_push.inventory.latest = "e".repeat(96);
        let altered_inv_sha = sync_push_request_digest(&altered_inv_push).unwrap();

        for (label, tampered_sha) in [
            ("swapped_head", swapped_head_sha),
            ("dropped_actor_certs", altered_actor_certs_sha),
            ("extra_actor_cert", extra_actor_cert_sha),
            ("dropped_signer_cert", dropped_signer_cert_sha),
            ("unexpected_signer_cert_chain", unexpected_chain_sha),
            ("altered_inventory", altered_inv_sha),
        ] {
            let res = send_sign(
                &agent,
                &desc,
                RemoteSignRequest::HttpPop {
                    method: "POST".to_string(),
                    path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                    body_sha384: tampered_sha,
                    cert_id: fx.ci_cert.cert_id.clone(),
                    timestamp: now,
                    nonce: "deadbeef".to_string(),
                },
            );
            assert!(
                res.is_err(),
                "POST /sync/push PoP must reject tampered payload ({label})"
            );
        }

        let push_after_head = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: approved_push_sha.clone(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
        )
        .unwrap();
        let expected_pop_payload = canonical_cert_pop_payload(
            "POST",
            "/v1/repos/acme/app/sync/push",
            &approved_push_sha,
            &fx.ci_cert.cert_id,
            now,
            "deadbeef",
        )
        .unwrap();
        assert!(fx
            .ci_key
            .verify_bytes(&expected_pop_payload, &push_after_head.signature));

        for bad_pop in [
            RemoteSignRequest::HttpPop {
                method: "GET".to_string(),
                path_and_query: "/v1/repos/other/app/sync/refs".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
            RemoteSignRequest::HttpPop {
                method: "GET".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/%2e%2e/admin".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
            RemoteSignRequest::HttpPop {
                method: "DELETE".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/refs".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: fx.ci_cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
            RemoteSignRequest::HttpPop {
                method: "GET".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/refs".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: "wrong-cert-id".to_string(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
            RemoteSignRequest::HttpPop {
                method: "GET".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/refs".to_string(),
                body_sha384: body_sha,
                cert_id: fx.ci_cert.cert_id,
                timestamp: now.saturating_sub(600),
                nonce: "deadbeef".to_string(),
            },
        ] {
            assert!(
                send_sign(&agent, &desc, bad_pop).is_err(),
                "expected out-of-policy HttpPop to be rejected"
            );
        }
        let _ = (&fx.ca, &fx.genesis_cp, &fx.latest_cp);
    }

    #[test]
    fn callback_server_binds_reconciled_patch_and_post_reconcile_sync_head() {
        let fx = TestFixture::build();
        let remote_snapshot = fx.diverged_remote_snapshot();
        let server = RemoteSyncCallbackServer::start(
            fx.ci_key.clone(),
            Some(&fx.ci_cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust.clone(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let mut tampered_mutates =
            fx.expected_rebased_patch("p_3_ci-bot", vec!["p_2_bob".to_string()]);
        tampered_mutates.mutates = vec![GraphOp::MutateBody {
            node_id: "n_local".to_string(),
            new_body: "def local(): return 999999".to_string(),
            new_edges: Vec::new(),
            new_symbol_spans: None,
            new_blob_ref: None,
        }];
        tampered_mutates.authorization.as_mut().unwrap().patch_digest_sha512 =
            patch_digest_sha512(&tampered_mutates).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::ReconciledPatch {
                    context: Box::new(ReconciledPatchSignContext {
                        patch: Box::new(tampered_mutates),
                        source_patch_id: "p_2_alice".to_string(),
                        remote: Box::new(remote_snapshot.clone()),
                    }),
                },
            )
            .is_err(),
            "reconciliation with tampered mutations must be rejected even when digest is valid"
        );

        let unrelated_source =
            fx.expected_rebased_patch("p_3_ci-bot", vec!["p_2_bob".to_string()]);
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::ReconciledPatch {
                    context: Box::new(ReconciledPatchSignContext {
                        patch: Box::new(unrelated_source),
                        source_patch_id: "p_1_alice".to_string(),
                        remote: Box::new(remote_snapshot.clone()),
                    }),
                },
            )
            .is_err(),
            "non-diverged prefix patch must not be accepted for reconciliation"
        );

        let mut bad_parent = fx.expected_rebased_patch("p_3_ci-bot", vec!["p_999_evil".into()]);
        bad_parent.authorization.as_mut().unwrap().patch_digest_sha512 =
            patch_digest_sha512(&bad_parent).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::ReconciledPatch {
                    context: Box::new(ReconciledPatchSignContext {
                        patch: Box::new(bad_parent),
                        source_patch_id: "p_2_alice".to_string(),
                        remote: Box::new(remote_snapshot.clone()),
                    }),
                },
            )
            .is_err(),
            "reconciliation with unknown parent patch ID must be rejected"
        );

        let mut forged_remote = remote_snapshot.clone();
        let mallory = ActorKeyPair::generate("mallory").unwrap();
        forged_remote.head.signer = mallory.actor_id.clone();
        forged_remote.head.signature = mallory
            .sign_bytes(format!("ket-sync-v1:{}", forged_remote.head.manifest).as_bytes())
            .unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::ReconciledPatch {
                    context: Box::new(ReconciledPatchSignContext {
                        patch: Box::new(
                            fx.expected_rebased_patch("p_3_ci-bot", vec!["p_2_bob".to_string()]),
                        ),
                        source_patch_id: "p_2_alice".to_string(),
                        remote: Box::new(forged_remote),
                    }),
                },
            )
            .is_err(),
            "reconciliation against untrusted remote head must be rejected"
        );

        let mut valid_rebased =
            fx.expected_rebased_patch("p_3_ci-bot", vec!["p_2_bob".to_string()]);
        let rebased_sig = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(valid_rebased.clone()),
                    source_patch_id: "p_2_alice".to_string(),
                    remote: Box::new(remote_snapshot.clone()),
                }),
            },
        )
        .unwrap()
        .signature;
        valid_rebased.signature = Some(rebased_sig);
        assert!(ket_crypto::verify_patch_signature(
            &valid_rebased,
            &fx.ci_key
        ));

        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::ReconciledPatch {
                    context: Box::new(ReconciledPatchSignContext {
                        patch: Box::new(
                            fx.expected_rebased_patch("p_4_ci-bot", vec!["p_2_bob".to_string()]),
                        ),
                        source_patch_id: "p_2_alice".to_string(),
                        remote: Box::new(remote_snapshot.clone()),
                    }),
                },
            )
            .is_err(),
            "duplicate reconciliation of the same source patch for the same remote head must be rejected"
        );

        let reconciled_entry = make_log_entry(
            2,
            &fx.entry_remote_diverged.entry_hash,
            valid_rebased,
        );
        let mut reconciled_inv = remote_snapshot.inventory.clone();
        reconciled_inv.latest = "4".repeat(96);
        reconciled_inv
            .audit
            .push(log_entry_digest(&reconciled_entry).unwrap());
        reconciled_inv
            .frontier_tips
            .insert("F3".to_string(), vec!["p_3_ci-bot".to_string()]);
        reconciled_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .push("p_3_ci-bot".to_string());
        reconciled_inv
            .public_keys
            .insert("ci-bot".to_string(), fx.ci_key.public_key_b64.clone());
        reconciled_inv.certs = vec![fx.ci_cert.clone()];
        let reconciled_manifest = inventory_manifest_digest(&reconciled_inv).unwrap();

        let forged_patch = make_signed_patch(
            &fx.alice_key,
            "p_9_alice",
            "unrelated forged entry",
            &fx.workspace_id,
            "F2",
            vec!["p_2_bob".to_string()],
            "n_evil",
            "def evil(): pass",
        );
        let forged_entry = make_log_entry(2, &fx.entry_remote_diverged.entry_hash, forged_patch);
        let mut forged_inv = reconciled_inv.clone();
        *forged_inv.audit.last_mut().unwrap() = log_entry_digest(&forged_entry).unwrap();
        forged_inv
            .frontier_tips
            .insert("F3".to_string(), vec!["p_9_alice".to_string()]);
        let forged_manifest = inventory_manifest_digest(&forged_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: forged_manifest,
                        inventory: Box::new(forged_inv),
                        previous_remote: Some(Box::new(remote_snapshot.clone())),
                        reconciled_entries: vec![forged_entry],
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                },
            )
            .is_err(),
            "SyncHead referencing an entry not signed by this callback must be rejected"
        );

        let ok_reconciled_head = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: reconciled_manifest.clone(),
                    inventory: Box::new(reconciled_inv),
                    previous_remote: Some(Box::new(remote_snapshot)),
                    reconciled_entries: vec![reconciled_entry],
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap();
        assert!(fx.ci_key.verify_bytes(
            format!("ket-sync-v1:{reconciled_manifest}").as_bytes(),
            &ok_reconciled_head.signature,
        ));
    }

    #[test]
    fn callback_server_supports_cas_retry_reconciliation_chain() {
        let fx = TestFixture::build();
        let remote_r1 = fx.diverged_remote_snapshot();

        let p_remote_2 = make_signed_patch(
            &fx.bob_key,
            "p_3_bob",
            "concurrent bob edit",
            &fx.workspace_id,
            "F2",
            vec!["p_2_bob".to_string()],
            "n_remote_2",
            "def remote2(): return 4",
        );
        let entry_remote_2 = make_log_entry(2, &fx.entry_remote_diverged.entry_hash, p_remote_2);
        let mut r2_inv = remote_r1.inventory.clone();
        r2_inv.latest = "5".repeat(96);
        r2_inv.audit.push(log_entry_digest(&entry_remote_2).unwrap());
        r2_inv
            .frontier_tips
            .insert("F3".to_string(), vec!["p_3_bob".to_string()]);
        r2_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .push("p_3_bob".to_string());
        let r2_manifest = inventory_manifest_digest(&r2_inv).unwrap();
        let r2_sig = fx
            .bob_key
            .sign_bytes(format!("ket-sync-v1:{r2_manifest}").as_bytes())
            .unwrap();
        let remote_r2 = VerifiedRemoteSnapshot {
            head: SyncHead {
                manifest: r2_manifest,
                signer: fx.bob_key.actor_id.clone(),
                signature: r2_sig,
            },
            inventory: r2_inv,
            crl: None,
        };

        let server = RemoteSyncCallbackServer::start(
            fx.ci_key.clone(),
            Some(&fx.ci_cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust.clone(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let mut rebased_r1 = fx.expected_rebased_patch("p_3_ci-bot", vec!["p_2_bob".to_string()]);
        let sig_r1 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(rebased_r1.clone()),
                    source_patch_id: "p_2_alice".to_string(),
                    remote: Box::new(remote_r1),
                }),
            },
        )
        .unwrap()
        .signature;
        rebased_r1.signature = Some(sig_r1);

        let mut rebased_r2 = rebased_r1;
        rebased_r2.id = "p_4_ci-bot".to_string();
        rebased_r2.base_frontier = "F3".to_string();
        rebased_r2.parents = vec!["p_3_bob".to_string()];
        rebased_r2.signature = None;
        rebased_r2.authorization.as_mut().unwrap().patch_digest_sha512 =
            patch_digest_sha512(&rebased_r2).unwrap();

        let sig_r2 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(rebased_r2.clone()),
                    source_patch_id: "p_3_ci-bot".to_string(),
                    remote: Box::new(remote_r2.clone()),
                }),
            },
        )
        .unwrap()
        .signature;
        rebased_r2.signature = Some(sig_r2);

        let entry_r2_rebased = make_log_entry(3, &entry_remote_2.entry_hash, rebased_r2);
        let mut push_r2_inv = remote_r2.inventory.clone();
        push_r2_inv.latest = "6".repeat(96);
        push_r2_inv
            .audit
            .push(log_entry_digest(&entry_r2_rebased).unwrap());
        push_r2_inv
            .frontier_tips
            .insert("F4".to_string(), vec!["p_4_ci-bot".to_string()]);
        push_r2_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .push("p_4_ci-bot".to_string());
        push_r2_inv
            .public_keys
            .insert("ci-bot".to_string(), fx.ci_key.public_key_b64.clone());
        push_r2_inv.certs = vec![fx.ci_cert.clone()];
        let push_r2_manifest = inventory_manifest_digest(&push_r2_inv).unwrap();

        let head_r2 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: push_r2_manifest.clone(),
                    inventory: Box::new(push_r2_inv),
                    previous_remote: Some(Box::new(remote_r2)),
                    reconciled_entries: vec![entry_r2_rebased],
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap();
        assert!(fx.ci_key.verify_bytes(
            format!("ket-sync-v1:{push_r2_manifest}").as_bytes(),
            &head_r2.signature,
        ));
    }

    #[test]
    fn callback_server_rejects_partial_reconcile_dropped_anchor_and_metadata_tampering() {
        let mut fx = TestFixture::build();
        let p_local_3 = make_signed_patch(
            &fx.alice_key,
            "p_3_alice",
            "second local diverged edit",
            &fx.workspace_id,
            "F2",
            vec!["p_2_alice".to_string()],
            "n_local_2",
            "def local2(): return 20",
        );
        let entry_local_3 = make_log_entry(2, &fx.entry_local_diverged.entry_hash, p_local_3);
        fx.trust.local_audit_entries.push(entry_local_3.clone());
        fx.trust
            .local_audit_hashes
            .push(log_entry_digest(&entry_local_3).unwrap());
        fx.trust
            .local_frontier_tips
            .insert("F3".to_string(), vec!["p_3_alice".to_string()]);
        fx.trust
            .local_track_heads
            .get_mut("main")
            .unwrap()
            .push("p_3_alice".to_string());
        let remote_url = "http://127.0.0.1:4180/v1/repos/acme/app";
        fx.trust.remote_sync_anchors.insert(
            format!("http:{remote_url}"),
            ket_workspace::workspace::RemoteSyncAnchor {
                audit: vec![log_entry_digest(&fx.entry_common).unwrap()],
                excision_epoch: 0,
                latest: "1".repeat(96),
                frontier: Some("F1".to_string()),
                synced_at_unix: Some(1_700_000_000),
                protocol_version: Some(1),
                format_activation: None,
            },
        );
        fx.trust
            .local_opaque_path_hashes
            .insert("c".repeat(128));

        let remote_snapshot = fx.diverged_remote_snapshot();
        let server = RemoteSyncCallbackServer::start(
            fx.ci_key.clone(),
            Some(&fx.ci_cert),
            remote_url,
            fx.trust.clone(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let pure_inv = fx.pure_push_inventory();
        let pure_manifest = inventory_manifest_digest(&pure_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: pure_manifest,
                        inventory: Box::new(pure_inv),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                },
            )
            .is_err(),
            "omitting previousRemote when a non-empty anchor exists or dropping opaque path hashes must fail"
        );

        let mut bad_track = fx.expected_rebased_patch("p_4_ci-bot", vec!["p_2_bob".to_string()]);
        bad_track.authorization.as_mut().unwrap().target_track = "prod".to_string();
        bad_track.authorization.as_mut().unwrap().patch_digest_sha512 =
            patch_digest_sha512(&bad_track).unwrap();
        assert!(send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(bad_track),
                    source_patch_id: "p_2_alice".to_string(),
                    remote: Box::new(remote_snapshot.clone()),
                }),
            },
        )
        .is_err());

        let mut bad_intent = fx.expected_rebased_patch("p_4_ci-bot", vec!["p_2_bob".to_string()]);
        bad_intent.intent = "forged intent".to_string();
        bad_intent.authorization.as_mut().unwrap().patch_digest_sha512 =
            patch_digest_sha512(&bad_intent).unwrap();
        assert!(send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(bad_intent),
                    source_patch_id: "p_2_alice".to_string(),
                    remote: Box::new(remote_snapshot.clone()),
                }),
            },
        )
        .is_err());

        let mut rebased_1 = fx.expected_rebased_patch("p_4_ci-bot", vec!["p_2_bob".to_string()]);
        let sig_1 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(rebased_1.clone()),
                    source_patch_id: "p_2_alice".to_string(),
                    remote: Box::new(remote_snapshot.clone()),
                }),
            },
        )
        .unwrap()
        .signature;
        rebased_1.signature = Some(sig_1);

        let entry_1 = make_log_entry(2, &fx.entry_remote_diverged.entry_hash, rebased_1);
        let mut partial_inv = remote_snapshot.inventory.clone();
        partial_inv.latest = "7".repeat(96);
        partial_inv.audit.push(log_entry_digest(&entry_1).unwrap());
        partial_inv
            .frontier_tips
            .insert("F3".to_string(), vec!["p_4_ci-bot".to_string()]);
        partial_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .push("p_4_ci-bot".to_string());
        partial_inv
            .public_keys
            .insert("ci-bot".to_string(), fx.ci_key.public_key_b64.clone());
        partial_inv.certs = vec![fx.ci_cert.clone()];
        partial_inv.opaque_path_hashes.insert("c".repeat(128));
        let partial_manifest = inventory_manifest_digest(&partial_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: partial_manifest,
                        inventory: Box::new(partial_inv),
                        previous_remote: Some(Box::new(remote_snapshot)),
                        reconciled_entries: vec![entry_1],
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                },
            )
            .is_err(),
            "SyncHead must reject pushing after silently dropping the second local diverged patch"
        );
    }

    #[test]
    fn callback_server_accepts_fast_forward_metadata_push_and_rejects_extra_entries() {
        let mut fx = TestFixture::build();
        fx.trust.local_audit_entries.truncate(1);
        fx.trust.local_audit_hashes.truncate(1);
        fx.trust.local_frontier_tips.remove("F2");
        fx.trust
            .local_track_heads
            .insert("main".to_string(), vec!["p_1_alice".to_string()]);

        let remote_snapshot = fx.diverged_remote_snapshot();
        let server = RemoteSyncCallbackServer::start(
            fx.ci_key.clone(),
            Some(&fx.ci_cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust.clone(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let mut ff_inv = remote_snapshot.inventory.clone();
        ff_inv
            .public_keys
            .insert("ci-bot".to_string(), fx.ci_key.public_key_b64.clone());
        ff_inv.certs = vec![fx.ci_cert.clone()];
        let ff_manifest = inventory_manifest_digest(&ff_inv).unwrap();

        let mut smuggled_inv = ff_inv.clone();
        smuggled_inv.audit.push("e".repeat(96));
        let smuggled_manifest = inventory_manifest_digest(&smuggled_inv).unwrap();
        assert!(send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: smuggled_manifest,
                    inventory: Box::new(smuggled_inv),
                    previous_remote: Some(Box::new(remote_snapshot.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .is_err());

        let mut untrusted_plugin_inv = ff_inv.clone();
        untrusted_plugin_inv
            .required_plugins
            .insert("evil-plugin".to_string(), "f".repeat(128));
        let untrusted_plugin_manifest = inventory_manifest_digest(&untrusted_plugin_inv).unwrap();
        assert!(send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: untrusted_plugin_manifest,
                    inventory: Box::new(untrusted_plugin_inv),
                    previous_remote: Some(Box::new(remote_snapshot.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .is_err());

        let ok_ff = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: ff_manifest.clone(),
                    inventory: Box::new(ff_inv),
                    previous_remote: Some(Box::new(remote_snapshot)),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap();
        assert!(fx
            .ci_key
            .verify_bytes(format!("ket-sync-v1:{ff_manifest}").as_bytes(), &ok_ff.signature));
    }

    #[test]
    fn sync_pop_route_allowlist_accepts_all_http_store_routes_and_rejects_others() {
        let prefix = "/v1/repos/acme/app";
        let sha384 = "a".repeat(96);
        let sha512 = "b".repeat(128);
        for (method, path, expected) in [
            ("GET", format!("{prefix}/sync/refs"), "refs"),
            ("POST", format!("{prefix}/sync/pull"), "pull"),
            ("POST", format!("{prefix}/sync/push"), "push"),
            ("POST", format!("{prefix}/sync/packs"), "packs"),
            ("POST", format!("{prefix}/sync/chunks/missing"), "chunks/missing"),
            ("GET", format!("{prefix}/sync/objects/{sha384}?ext=json"), "objects"),
            ("POST", format!("{prefix}/sync/objects/{sha384}?ext=bin"), "objects"),
            ("HEAD", format!("{prefix}/sync/chunks/{sha512}"), "chunks"),
            ("GET", format!("{prefix}/sync/chunks/{sha512}"), "chunks"),
            ("PUT", format!("{prefix}/sync/chunks/{sha512}"), "chunks"),
            ("POST", format!("{prefix}/sync/chunks/{sha512}/direct"), "chunks/direct"),
            ("GET", format!("{prefix}/sync/manifests/{sha512}"), "manifests"),
            ("PUT", format!("{prefix}/sync/manifests/{sha512}"), "manifests"),
        ] {
            assert_eq!(
                is_allowed_sync_pop_route(method, &path, prefix),
                Some(expected),
                "expected allowed route {method} {path}"
            );
        }
        for (method, path) in [
            ("GET", format!("{prefix}/sync/push")),
            ("POST", format!("{prefix}/sync/refs")),
            ("DELETE", format!("{prefix}/sync/chunks/{sha512}")),
            ("GET", format!("{prefix}/sync/objects/{sha384}?ext=exe")),
            ("GET", format!("{prefix}/sync/objects/notsha?ext=json")),
            ("GET", format!("{prefix}/sync/chunks/notsha")),
            ("POST", format!("{prefix}/sync/manifests/{sha512}")),
            ("GET", format!("{prefix}/sync/../admin")),
            ("GET", format!("{prefix}/sync/%2e%2e/admin")),
            ("GET", "/v1/repos/other/app/sync/refs".to_string()),
        ] {
            assert_eq!(
                is_allowed_sync_pop_route(method, &path, prefix),
                None,
                "expected disallowed route {method} {path}"
            );
        }
    }

    struct MixedTestFixture {
        base: TestFixture,
        activation: ket_crypto::change_set::FormatActivationRecord,
        entry_local_v2: ket_crypto::change_set::LogEntryV2,
        entry_remote_v2: ket_crypto::change_set::LogEntryV2,
        trust_v2: RemoteSyncTrustContext,
    }

    #[allow(clippy::too_many_arguments)]
    fn make_signed_v2_entry(
        index: usize,
        prev_hash: &str,
        author: &ActorKeyPair,
        cosigner: Option<&ActorKeyPair>,
        workspace_id: &str,
        genesis_root: &str,
        base_frontier: &str,
        parents: Vec<String>,
        members: Vec<ket_crypto::change_set::MemberPatchPayload>,
    ) -> ket_crypto::change_set::LogEntryV2 {
        use ket_crypto::change_set::{
            cosign_change_set, sign_change_set, ApplicationConstraints, AuthorizationContext,
            ChangeSetBuildParams, LogEntryV2, RepositoryBinding,
        };
        let any_cosign = members.iter().any(|m| m.co_signed) || cosigner.is_some();
        let params = ChangeSetBuildParams {
            application_constraints: ApplicationConstraints::atomic_default(any_cosign),
            author: author.actor_id.clone(),
            authorization_context: AuthorizationContext {
                cert_digest_sha256: None,
                cert_id: None,
                policy_context_digest_sha512: None,
                solve_mode: "immediate".to_string(),
                target_track: "main".to_string(),
            },
            base_frontier: base_frontier.to_string(),
            goal_id: None,
            intent: format!("v2 change set at {index}"),
            metadata: BTreeMap::new(),
            parents,
            principal: Some(Principal {
                actor_id: author.actor_id.clone(),
                actor_type: ActorType::Human,
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            }),
            repository: RepositoryBinding {
                genesis_merkle_root_sha512: genesis_root.to_string(),
                workspace_id: workspace_id.to_string(),
            },
        };
        let mut signed = sign_change_set(author, &params, members).unwrap();
        if let Some(co) = cosigner {
            let cs = cosign_change_set(co, &signed.envelope, None, &["track_landing"]).unwrap();
            signed.envelope.cosignatures.push(cs);
        }
        let body = LogEntryV2Body {
            envelope: signed.envelope.clone(),
            index,
            members: signed.members.clone(),
        };
        let entry_hash = log_entry_v2_hash(prev_hash, &body).unwrap();
        LogEntryV2 {
            schema_version: AUDIT_LOG_SCHEMA_VERSION_V2,
            index,
            prev_hash: prev_hash.to_string(),
            envelope: signed.envelope,
            members: signed.members,
            entry_hash,
        }
    }

    fn make_v2_member(
        patch_id: &str,
        author: &str,
        base_frontier: &str,
        parents: Vec<String>,
        node_id: &str,
        body: &str,
        co_signed: bool,
    ) -> ket_crypto::change_set::MemberPatchPayload {
        ket_crypto::change_set::MemberPatchPayload {
            assumes: Vec::new(),
            author: author.to_string(),
            base_frontier: base_frontier.to_string(),
            co_signed,
            goal_id: None,
            intent: format!("member {patch_id}"),
            metadata: BTreeMap::new(),
            mutates: vec![GraphOp::MutateBody {
                node_id: node_id.to_string(),
                new_body: body.to_string(),
                new_edges: Vec::new(),
                new_symbol_spans: None,
                new_blob_ref: None,
            }],
            parents,
            patch_id: patch_id.to_string(),
            principal: Some(Principal {
                actor_id: author.to_string(),
                actor_type: ActorType::Human,
                delegated_by: "ket-operator".to_string(),
                session_id: None,
            }),
            protocol_version: ket_crypto::change_set::PROTOCOL_VERSION,
            read_deps: Vec::new(),
            removed_witnesses: Vec::new(),
            witnesses: Vec::new(),
        }
    }

    fn rechain_v2(
        orig: &ket_crypto::change_set::LogEntryV2,
        new_index: usize,
        new_prev_hash: &str,
    ) -> ket_crypto::change_set::LogEntryV2 {
        let body = LogEntryV2Body {
            envelope: orig.envelope.clone(),
            index: new_index,
            members: orig.members.clone(),
        };
        let entry_hash = log_entry_v2_hash(new_prev_hash, &body).unwrap();
        ket_crypto::change_set::LogEntryV2 {
            schema_version: orig.schema_version,
            index: new_index,
            prev_hash: new_prev_hash.to_string(),
            envelope: orig.envelope.clone(),
            members: orig.members.clone(),
            entry_hash,
        }
    }

    impl MixedTestFixture {
        fn build() -> Self {
            let base = TestFixture::build();
            let activation = ket_crypto::change_set::sign_format_activation(
                &base.alice_key,
                ket_crypto::change_set::FormatActivationPayload {
                    activation_log_index: 1,
                    authorized_by: base.alice_key.actor_id.clone(),
                    min_write_protocol_version:
                        ket_crypto::change_set::MIN_WRITE_PROTOCOL_VERSION_V2,
                    prev_tip_hash_sha512: base.entry_common.entry_hash.clone(),
                    protocol_version: ket_crypto::change_set::PROTOCOL_VERSION,
                    repository_workspace_id: base.workspace_id.clone(),
                    timestamp: unix_now(),
                },
            )
            .unwrap();

            let entry_local_v2 = make_signed_v2_entry(
                1,
                &base.entry_common.entry_hash,
                &base.alice_key,
                Some(&base.ci_key),
                &base.workspace_id,
                &base.genesis_cp.merkle_root_hex,
                "F1",
                vec!["p_1_alice".to_string()],
                vec![
                    make_v2_member(
                        "p_v2_alice_0",
                        "alice",
                        "F1",
                        vec!["p_1_alice".to_string()],
                        "n_local_a",
                        "def local_a(): return 10",
                        false,
                    ),
                    make_v2_member(
                        "p_v2_alice_1",
                        "alice",
                        "F1",
                        vec!["p_v2_alice_0".to_string()],
                        "n_local_b",
                        "def local_b(): return 11",
                        true,
                    ),
                ],
            );

            let entry_remote_v2 = make_signed_v2_entry(
                1,
                &base.entry_common.entry_hash,
                &base.bob_key,
                None,
                &base.workspace_id,
                &base.genesis_cp.merkle_root_hex,
                "F1",
                vec!["p_1_alice".to_string()],
                vec![make_v2_member(
                    "p_v2_bob_0",
                    "bob",
                    "F1",
                    vec!["p_1_alice".to_string()],
                    "n_remote_a",
                    "def remote_a(): return 20",
                    false,
                )],
            );

            let mixed_local = vec![
                AuditLogEntry::V1(base.entry_common.clone()),
                AuditLogEntry::V2(entry_local_v2.clone()),
            ];
            let local_hashes = mixed_local
                .iter()
                .map(|e| audit_entry_digest(e).unwrap())
                .collect::<Vec<_>>();
            let mut local_frontier_tips = BTreeMap::new();
            local_frontier_tips.insert("F1".to_string(), vec!["p_1_alice".to_string()]);
            local_frontier_tips.insert(
                "F2".to_string(),
                vec!["p_v2_alice_0".to_string(), "p_v2_alice_1".to_string()],
            );
            let mut local_track_heads = BTreeMap::new();
            local_track_heads.insert(
                "main".to_string(),
                vec![
                    "p_1_alice".to_string(),
                    "p_v2_alice_0".to_string(),
                    "p_v2_alice_1".to_string(),
                ],
            );

            let mut trust_v2 = base.trust.clone();
            trust_v2.local_audit_entries.clear();
            trust_v2.local_mixed_audit_entries = mixed_local;
            trust_v2.local_audit_hashes = local_hashes;
            trust_v2.local_format_activation = Some(activation.clone());
            trust_v2.local_frontier_tips = local_frontier_tips;
            trust_v2.local_track_heads = local_track_heads;

            Self {
                base,
                activation,
                entry_local_v2,
                entry_remote_v2,
                trust_v2,
            }
        }

        fn pure_push_v2_inventory(&self) -> SyncInventory {
            let mut public_keys = BTreeMap::new();
            public_keys.insert(
                "alice".to_string(),
                self.base.alice_key.public_key_b64.clone(),
            );
            public_keys.insert(
                "ci-bot".to_string(),
                self.base.ci_key.public_key_b64.clone(),
            );
            SyncInventory {
                goals: BTreeMap::new(),
                releases: BTreeMap::new(),
                version: 2,
                genesis: self.base.genesis_digest.clone(),
                latest: self.base.latest_digest.clone(),
                audit: self.trust_v2.local_audit_hashes.clone(),
                frontier_tips: self.trust_v2.local_frontier_tips.clone(),
                public_keys,
                certs: vec![self.base.ci_cert.clone()],
                excision_epoch: 0,
                excision_records: Vec::new(),
                tracks: Some(TracksConfig::default()),
                track_heads: self.trust_v2.local_track_heads.clone(),
                required_plugins: BTreeMap::new(),
                opaque_path_hashes: BTreeSet::new(),
                format_activation: Some(self.activation.clone()),
            }
        }

        fn diverged_remote_v2_snapshot(&self) -> VerifiedRemoteSnapshot {
            let mut public_keys = BTreeMap::new();
            public_keys.insert(
                "alice".to_string(),
                self.base.alice_key.public_key_b64.clone(),
            );
            public_keys.insert(
                "bob".to_string(),
                self.base.bob_key.public_key_b64.clone(),
            );
            let mut frontier_tips = BTreeMap::new();
            frontier_tips.insert("F1".to_string(), vec!["p_1_alice".to_string()]);
            frontier_tips.insert("F2".to_string(), vec!["p_v2_bob_0".to_string()]);
            let mut track_heads = BTreeMap::new();
            track_heads.insert(
                "main".to_string(),
                vec!["p_1_alice".to_string(), "p_v2_bob_0".to_string()],
            );
            let inventory = SyncInventory {
                goals: BTreeMap::new(),
                releases: BTreeMap::new(),
                version: 2,
                genesis: self.base.genesis_digest.clone(),
                latest: "3".repeat(96),
                audit: vec![
                    audit_entry_digest(&AuditLogEntry::V1(self.base.entry_common.clone())).unwrap(),
                    audit_entry_digest(&AuditLogEntry::V2(self.entry_remote_v2.clone())).unwrap(),
                ],
                frontier_tips,
                public_keys,
                certs: Vec::new(),
                excision_epoch: 0,
                excision_records: Vec::new(),
                tracks: Some(TracksConfig::default()),
                track_heads,
                required_plugins: BTreeMap::new(),
                opaque_path_hashes: BTreeSet::new(),
                format_activation: Some(self.activation.clone()),
            };
            let manifest = inventory_manifest_digest(&inventory).unwrap();
            let payload = ket_workspace::remote::sync_head_signing_payload(2, &manifest).unwrap();
            let signature = self.base.bob_key.sign_bytes(&payload).unwrap();
            VerifiedRemoteSnapshot {
                head: SyncHead {
                    manifest,
                    signer: self.base.bob_key.actor_id.clone(),
                    signature,
                },
                inventory,
                crl: None,
            }
        }
    }

    #[test]
    fn callback_server_signs_pure_mixed_v2_push_and_rejects_downgrade_or_forged_activation() {
        let fx = MixedTestFixture::build();
        let server = RemoteSyncCallbackServer::start(
            fx.base.ci_key.clone(),
            Some(&fx.base.ci_cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust_v2.clone(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let valid_v2_inv = fx.pure_push_v2_inventory();
        let valid_v2_manifest = inventory_manifest_digest(&valid_v2_inv).unwrap();
        let ok = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: valid_v2_manifest.clone(),
                    inventory: Box::new(valid_v2_inv.clone()),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap();
        let expected_payload =
            ket_workspace::remote::sync_head_signing_payload(2, &valid_v2_manifest).unwrap();
        assert!(fx.base.ci_key.verify_bytes(&expected_payload, &ok.signature));

        let mut v1_ancestor_public_keys = BTreeMap::new();
        v1_ancestor_public_keys.insert(
            "alice".to_string(),
            fx.base.alice_key.public_key_b64.clone(),
        );
        let mut v1_ancestor_frontiers = BTreeMap::new();
        v1_ancestor_frontiers.insert("F1".to_string(), vec!["p_1_alice".to_string()]);
        let mut v1_ancestor_tracks = BTreeMap::new();
        v1_ancestor_tracks.insert("main".to_string(), vec!["p_1_alice".to_string()]);
        let v1_ancestor_inv = SyncInventory {
            goals: BTreeMap::new(),
            releases: BTreeMap::new(),
            version: 1,
            genesis: fx.base.genesis_digest.clone(),
            latest: "2".repeat(96),
            audit: vec![log_entry_digest(&fx.base.entry_common).unwrap()],
            frontier_tips: v1_ancestor_frontiers,
            public_keys: v1_ancestor_public_keys,
            certs: Vec::new(),
            excision_epoch: 0,
            excision_records: Vec::new(),
            tracks: Some(TracksConfig::default()),
            track_heads: v1_ancestor_tracks,
            required_plugins: BTreeMap::new(),
            opaque_path_hashes: BTreeSet::new(),
            format_activation: None,
        };
        let v1_ancestor_manifest = inventory_manifest_digest(&v1_ancestor_inv).unwrap();
        let v1_ancestor_sig = fx
            .base
            .alice_key
            .sign_bytes(format!("ket-sync-v1:{v1_ancestor_manifest}").as_bytes())
            .unwrap();
        let v1_ancestor_snap = VerifiedRemoteSnapshot {
            head: SyncHead {
                manifest: v1_ancestor_manifest,
                signer: fx.base.alice_key.actor_id.clone(),
                signature: v1_ancestor_sig,
            },
            inventory: v1_ancestor_inv,
            crl: None,
        };
        let upgrade_ok = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: valid_v2_manifest,
                    inventory: Box::new(valid_v2_inv.clone()),
                    previous_remote: Some(Box::new(v1_ancestor_snap)),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap();
        assert!(fx
            .base
            .ci_key
            .verify_bytes(&expected_payload, &upgrade_ok.signature));

        let mut downgraded_inv = valid_v2_inv.clone();
        downgraded_inv.version = 1;
        downgraded_inv.format_activation = None;
        let downgraded_manifest = inventory_manifest_digest(&downgraded_inv).unwrap();
        let downgrade_err = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: downgraded_manifest,
                    inventory: Box::new(downgraded_inv),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap_err();
        assert!(
            downgrade_err.contains("PROTOCOL_DOWNGRADE_FORBIDDEN"),
            "unexpected downgrade error: {downgrade_err}"
        );

        let mut dropped_activation_inv = valid_v2_inv;
        dropped_activation_inv.format_activation = None;
        let dropped_act_manifest = inventory_manifest_digest(&dropped_activation_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: dropped_act_manifest,
                        inventory: Box::new(dropped_activation_inv),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                },
            )
            .is_err(),
            "dropping local FormatActivationRecord must be rejected"
        );

        let remote_v2 = fx.diverged_remote_v2_snapshot();
        let rebased_err = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::ReconciledPatch {
                context: Box::new(ReconciledPatchSignContext {
                    patch: Box::new(
                        fx.base
                            .expected_rebased_patch("p_3_ci-bot", vec!["p_v2_bob_0".to_string()]),
                    ),
                    source_patch_id: "p_v2_alice_0".to_string(),
                    remote: Box::new(remote_v2),
                }),
            },
        )
        .unwrap_err();
        assert!(
            rebased_err.contains("mixed v1/v2 reconciliation preserves original signatures"),
            "ReconciledPatch must be denied on mixed v2 history: {rebased_err}"
        );
    }

    #[test]
    fn callback_server_verifies_explicit_mixed_reconciliation_cas_retry_and_denies_tampering() {
        let fx = MixedTestFixture::build();
        let remote_r1 = fx.diverged_remote_v2_snapshot();

        let remote_r1_tip_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                fx.entry_remote_v2.clone(),
            ))
            .unwrap(),
        )
        .unwrap();

        let rechained_r1 = rechain_v2(&fx.entry_local_v2, 2, &fx.entry_remote_v2.entry_hash);
        let rechained_r1_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                rechained_r1.clone(),
            ))
            .unwrap(),
        )
        .unwrap();

        let mut rec_inv = remote_r1.inventory.clone();
        rec_inv.latest = "4".repeat(96);
        rec_inv
            .audit
            .push(audit_entry_digest(&AuditLogEntry::V2(rechained_r1.clone())).unwrap());
        rec_inv.frontier_tips.insert(
            "F3".to_string(),
            vec!["p_v2_alice_0".to_string(), "p_v2_alice_1".to_string()],
        );
        rec_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .extend(["p_v2_alice_0".to_string(), "p_v2_alice_1".to_string()]);
        rec_inv.public_keys.insert(
            "ci-bot".to_string(),
            fx.base.ci_key.public_key_b64.clone(),
        );
        rec_inv.certs = vec![fx.base.ci_cert.clone()];
        let rec_manifest = inventory_manifest_digest(&rec_inv).unwrap();

        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let fail_closed_server = RemoteSyncCallbackServer::start(
            fx.base.ci_key.clone(),
            Some(&fx.base.ci_cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust_v2.clone(),
        )
        .unwrap();
        let denied = send_sign(
            &agent,
            &fail_closed_server.descriptor(),
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: rec_manifest.clone(),
                    inventory: Box::new(rec_inv.clone()),
                    previous_remote: Some(Box::new(remote_r1.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: vec![rechained_r1_json.clone()],
                    previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                }),
            },
        )
        .unwrap_err();
        assert!(
            denied.contains("MIXED_HISTORY_DIVERGED"),
            "mixed reconciliation without explicit user authorization must fail closed: {denied}"
        );

        let server = RemoteSyncCallbackServer::start_with_reconcile(
            fx.base.ci_key.clone(),
            Some(&fx.base.ci_cert),
            &[],
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust_v2.clone(),
            true,
        )
        .unwrap();
        let desc = server.descriptor();

        let ok_r1 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: rec_manifest.clone(),
                    inventory: Box::new(rec_inv.clone()),
                    previous_remote: Some(Box::new(remote_r1.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: vec![rechained_r1_json.clone()],
                    previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                }),
            },
        )
        .unwrap();
        let r1_payload = ket_workspace::remote::sync_head_signing_payload(2, &rec_manifest).unwrap();
        assert!(fx.base.ci_key.verify_bytes(&r1_payload, &ok_r1.signature));

        let entry_remote_2 = make_signed_v2_entry(
            2,
            &fx.entry_remote_v2.entry_hash,
            &fx.base.bob_key,
            None,
            &fx.base.workspace_id,
            &fx.base.genesis_cp.merkle_root_hex,
            "F2",
            vec!["p_v2_bob_0".to_string()],
            vec![make_v2_member(
                "p_v2_bob_1",
                "bob",
                "F2",
                vec!["p_v2_bob_0".to_string()],
                "n_remote_b",
                "def remote_b(): return 21",
                false,
            )],
        );
        let mut r2_inv = remote_r1.inventory.clone();
        r2_inv.latest = "5".repeat(96);
        r2_inv
            .audit
            .push(audit_entry_digest(&AuditLogEntry::V2(entry_remote_2.clone())).unwrap());
        r2_inv
            .frontier_tips
            .insert("F3".to_string(), vec!["p_v2_bob_1".to_string()]);
        r2_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .push("p_v2_bob_1".to_string());
        let r2_manifest = inventory_manifest_digest(&r2_inv).unwrap();
        let r2_sig = fx
            .base
            .bob_key
            .sign_bytes(&ket_workspace::remote::sync_head_signing_payload(2, &r2_manifest).unwrap())
            .unwrap();
        let remote_r2 = VerifiedRemoteSnapshot {
            head: SyncHead {
                manifest: r2_manifest,
                signer: fx.base.bob_key.actor_id.clone(),
                signature: r2_sig,
            },
            inventory: r2_inv,
            crl: None,
        };

        let remote_r2_tip_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                entry_remote_2.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let rechained_r2 = rechain_v2(&fx.entry_local_v2, 3, &entry_remote_2.entry_hash);
        let rechained_r2_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                rechained_r2.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut rec_r2_inv = remote_r2.inventory.clone();
        rec_r2_inv.latest = "6".repeat(96);
        rec_r2_inv
            .audit
            .push(audit_entry_digest(&AuditLogEntry::V2(rechained_r2)).unwrap());
        rec_r2_inv.frontier_tips.insert(
            "F4".to_string(),
            vec!["p_v2_alice_0".to_string(), "p_v2_alice_1".to_string()],
        );
        rec_r2_inv
            .track_heads
            .get_mut("main")
            .unwrap()
            .extend(["p_v2_alice_0".to_string(), "p_v2_alice_1".to_string()]);
        rec_r2_inv.public_keys.insert(
            "ci-bot".to_string(),
            fx.base.ci_key.public_key_b64.clone(),
        );
        rec_r2_inv.certs = vec![fx.base.ci_cert.clone()];
        let rec_r2_manifest = inventory_manifest_digest(&rec_r2_inv).unwrap();

        let stale_tip_on_r2 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: rec_r2_manifest.clone(),
                    inventory: Box::new(rec_r2_inv.clone()),
                    previous_remote: Some(Box::new(remote_r2.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: vec![rechained_r2_json.clone()],
                    previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                }),
            },
        );
        assert!(
            stale_tip_on_r2.is_err(),
            "stale R1 tip entry must be rejected during CAS retry against advanced R2"
        );

        let wrong_parent_on_r2 = rechain_v2(&fx.entry_local_v2, 3, &fx.entry_remote_v2.entry_hash);
        let wrong_parent_on_r2_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                wrong_parent_on_r2.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut wrong_parent_r2_inv = rec_r2_inv.clone();
        *wrong_parent_r2_inv.audit.last_mut().unwrap() =
            audit_entry_digest(&AuditLogEntry::V2(wrong_parent_on_r2)).unwrap();
        let wrong_parent_r2_manifest = inventory_manifest_digest(&wrong_parent_r2_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: wrong_parent_r2_manifest,
                        inventory: Box::new(wrong_parent_r2_inv),
                        previous_remote: Some(Box::new(remote_r2.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: vec![wrong_parent_on_r2_json],
                        previous_remote_tip_entry: Some(remote_r2_tip_json.clone()),
                    }),
                },
            )
            .is_err(),
            "re-chaining against stale R1 prev_hash on R2 with recomputed inventory must be rejected"
        );

        let ok_r2 = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: rec_r2_manifest.clone(),
                    inventory: Box::new(rec_r2_inv.clone()),
                    previous_remote: Some(Box::new(remote_r2)),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: vec![rechained_r2_json],
                    previous_remote_tip_entry: Some(remote_r2_tip_json),
                }),
            },
        )
        .unwrap();
        let r2_payload = ket_workspace::remote::sync_head_signing_payload(2, &rec_r2_manifest).unwrap();
        assert!(fx.base.ci_key.verify_bytes(&r2_payload, &ok_r2.signature));

        let now_mixed = unix_now();
        let push_r1 = SyncPushRequest {
            head: SyncHead {
                manifest: rec_manifest.clone(),
                signer: fx.base.ci_key.actor_id.clone(),
                signature: ok_r1.signature,
            },
            inventory: rec_inv.clone(),
            signer_cert: Some(fx.base.ci_cert.clone()),
            signer_cert_chain: Vec::new(),
            actor_certs: rec_inv.certs.clone(),
        };
        let push_r2 = SyncPushRequest {
            head: SyncHead {
                manifest: rec_r2_manifest,
                signer: fx.base.ci_key.actor_id.clone(),
                signature: ok_r2.signature,
            },
            inventory: rec_r2_inv.clone(),
            signer_cert: Some(fx.base.ci_cert.clone()),
            signer_cert_chain: Vec::new(),
            actor_certs: rec_r2_inv.certs,
        };
        let push_r1_sha = sync_push_request_digest(&push_r1).unwrap();
        let push_r2_sha = sync_push_request_digest(&push_r2).unwrap();
        assert!(send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: push_r1_sha,
                cert_id: fx.base.ci_cert.cert_id.clone(),
                timestamp: now_mixed,
                nonce: "11223344".to_string(),
            },
        )
        .is_ok());
        assert!(send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: push_r2_sha,
                cert_id: fx.base.ci_cert.cert_id.clone(),
                timestamp: now_mixed,
                nonce: "55667788".to_string(),
            },
        )
        .is_ok());

        let mut mismatched_mixed = push_r2;
        mismatched_mixed.head = push_r1.head;
        let mismatched_mixed_sha = sync_push_request_digest(&mismatched_mixed).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::HttpPop {
                    method: "POST".to_string(),
                    path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                    body_sha384: mismatched_mixed_sha,
                    cert_id: fx.base.ci_cert.cert_id.clone(),
                    timestamp: now_mixed,
                    nonce: "99aabbcc".to_string(),
                },
            )
            .is_err(),
            "mixing R1 SyncHead with R2 inventory must not produce an approved POST /sync/push PoP digest"
        );

        let missing_tip_err = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: rec_manifest.clone(),
                    inventory: Box::new(rec_inv.clone()),
                    previous_remote: Some(Box::new(remote_r1.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: vec![rechained_r1_json.clone()],
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap_err();
        assert!(
            missing_tip_err.contains("previousRemoteTipEntry"),
            "missing previousRemoteTipEntry on non-empty remote must be rejected: {missing_tip_err}"
        );

        let wrong_parent_entry = rechain_v2(&fx.entry_local_v2, 2, &"a".repeat(128));
        let wrong_parent_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                wrong_parent_entry.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut wrong_parent_inv = rec_inv.clone();
        *wrong_parent_inv.audit.last_mut().unwrap() =
            audit_entry_digest(&AuditLogEntry::V2(wrong_parent_entry)).unwrap();
        let wrong_parent_manifest = inventory_manifest_digest(&wrong_parent_inv).unwrap();
        let wrong_parent_err = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: wrong_parent_manifest,
                    inventory: Box::new(wrong_parent_inv),
                    previous_remote: Some(Box::new(remote_r1.clone())),
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: vec![wrong_parent_json],
                    previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                }),
            },
        )
        .unwrap_err();
        assert!(
            wrong_parent_err.contains("prev_hash"),
            "wrong first prev_hash with recomputed inventory must be rejected: {wrong_parent_err}"
        );

        let wrong_index_tip_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V1(
                fx.base.entry_common.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: rec_manifest.clone(),
                        inventory: Box::new(rec_inv.clone()),
                        previous_remote: Some(Box::new(remote_r1.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: vec![rechained_r1_json.clone()],
                        previous_remote_tip_entry: Some(wrong_index_tip_json),
                    }),
                },
            )
            .is_err(),
            "earlier prefix entry supplied as previousRemoteTipEntry must be rejected"
        );

        let forged_tip_entry = rechain_v2(&fx.entry_local_v2, 1, &fx.base.entry_common.entry_hash);
        let forged_tip_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                forged_tip_entry.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let rechained_on_forged_tip = rechain_v2(&fx.entry_local_v2, 2, &forged_tip_entry.entry_hash);
        let rechained_on_forged_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                rechained_on_forged_tip.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut forged_tip_inv = rec_inv.clone();
        *forged_tip_inv.audit.last_mut().unwrap() =
            audit_entry_digest(&AuditLogEntry::V2(rechained_on_forged_tip)).unwrap();
        let forged_tip_manifest = inventory_manifest_digest(&forged_tip_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: forged_tip_manifest,
                        inventory: Box::new(forged_tip_inv),
                        previous_remote: Some(Box::new(remote_r1.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: vec![rechained_on_forged_json],
                        previous_remote_tip_entry: Some(forged_tip_json),
                    }),
                },
            )
            .is_err(),
            "forged previousRemoteTipEntry matching index 1 but not verified remote digest must be rejected"
        );

        let pure_inv = fx.pure_push_v2_inventory();
        let pure_manifest = inventory_manifest_digest(&pure_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: pure_manifest,
                        inventory: Box::new(pure_inv),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                    }),
                },
            )
            .is_err(),
            "extraneous previousRemoteTipEntry without reconciledMixedEntries must be rejected"
        );

        let mut split_atomic_inv = rec_inv.clone();
        split_atomic_inv
            .frontier_tips
            .insert("F3".to_string(), vec!["p_v2_alice_0".to_string()]);
        split_atomic_inv
            .frontier_tips
            .insert("F4".to_string(), vec!["p_v2_alice_1".to_string()]);
        let split_manifest = inventory_manifest_digest(&split_atomic_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: split_manifest,
                        inventory: Box::new(split_atomic_inv),
                        previous_remote: Some(Box::new(remote_r1.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: vec![rechained_r1_json.clone()],
                        previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                    }),
                },
            )
            .is_err(),
            "splitting an atomic v2 group across separate frontiers must be rejected"
        );

        let mut tampered_v2 = rechained_r1.clone();
        tampered_v2.members[0].intent = "tampered member intent".to_string();
        let tampered_body = LogEntryV2Body {
            envelope: tampered_v2.envelope.clone(),
            index: tampered_v2.index,
            members: tampered_v2.members.clone(),
        };
        tampered_v2.entry_hash =
            log_entry_v2_hash(&tampered_v2.prev_hash, &tampered_body).unwrap();
        let tampered_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                tampered_v2.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut tampered_inv = rec_inv.clone();
        *tampered_inv.audit.last_mut().unwrap() =
            audit_entry_digest(&AuditLogEntry::V2(tampered_v2)).unwrap();
        let tampered_manifest = inventory_manifest_digest(&tampered_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: tampered_manifest,
                        inventory: Box::new(tampered_inv),
                        previous_remote: Some(Box::new(remote_r1.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: vec![tampered_json],
                        previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                    }),
                },
            )
            .is_err(),
            "tampering with a preserved v2 member must be rejected"
        );

        let mut bad_hash_v2 = rechained_r1;
        bad_hash_v2.entry_hash = "0".repeat(128);
        let bad_hash_json = String::from_utf8(
            ket_crypto::change_set::encode_audit_log_object(&AuditLogEntry::V2(
                bad_hash_v2.clone(),
            ))
            .unwrap(),
        )
        .unwrap();
        let mut bad_hash_inv = rec_inv.clone();
        *bad_hash_inv.audit.last_mut().unwrap() =
            audit_entry_digest(&AuditLogEntry::V2(bad_hash_v2)).unwrap();
        let bad_hash_manifest = inventory_manifest_digest(&bad_hash_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: bad_hash_manifest,
                        inventory: Box::new(bad_hash_inv),
                        previous_remote: Some(Box::new(remote_r1.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: vec![bad_hash_json],
                        previous_remote_tip_entry: Some(remote_r1_tip_json.clone()),
                    }),
                },
            )
            .is_err(),
            "broken v2 entry_hash chain must be rejected"
        );

        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: rec_manifest,
                        inventory: Box::new(rec_inv),
                        previous_remote: Some(Box::new(remote_r1)),
                        reconciled_entries: vec![fx.base.entry_local_diverged],
                        reconciled_mixed_entries: vec![rechained_r1_json],
                        previous_remote_tip_entry: Some(remote_r1_tip_json),
                    }),
                },
            )
            .is_err(),
            "combining legacy v1 reconciledEntries with reconciledMixedEntries must be rejected"
        );
    }

    #[test]
    fn callback_server_binds_push_pop_digest_with_signer_cert_chain() {
        let mut fx = TestFixture::build();
        let now = unix_now();
        let intermediate_key = ActorKeyPair::generate("delegator").unwrap();
        let intermediate_cert = ket_crypto::sign_cert(
            &fx.ca,
            ShortLivedCert {
                cert_id: "cert-intermediate-1".to_string(),
                actor_id: intermediate_key.actor_id.clone(),
                issuer_id: fx.ca.actor_id.clone(),
                not_before: now.saturating_sub(10),
                not_after: now + 600,
                subject_public_key_b64: intermediate_key.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_string()],
                scope: Some(CertScope {
                    allowed_modules: vec!["*".to_string()],
                    can_issue_certs: true,
                    can_sync_remote: true,
                    ..CertScope::default()
                }),
                issuer_cert_id: None,
                issuer_signature: None,
            },
        )
        .unwrap();
        let leaf_key = ActorKeyPair::generate("delegated-ci").unwrap();
        let leaf_cert = ket_crypto::sign_cert(
            &intermediate_key,
            ShortLivedCert {
                cert_id: "cert-leaf-1".to_string(),
                actor_id: leaf_key.actor_id.clone(),
                issuer_id: intermediate_key.actor_id.clone(),
                not_before: now.saturating_sub(10),
                not_after: now + 300,
                subject_public_key_b64: leaf_key.public_key_b64.clone(),
                allowed_nodes: vec!["*".to_string()],
                scope: Some(CertScope {
                    allowed_modules: vec!["*".to_string()],
                    can_sync_remote: true,
                    ..CertScope::default()
                }),
                issuer_cert_id: Some(intermediate_cert.cert_id.clone()),
                issuer_signature: None,
            },
        )
        .unwrap();
        fx.trust
            .local_public_keys
            .insert(leaf_key.actor_id.clone(), leaf_key.public_key_b64.clone());
        fx.trust
            .trusted_keys
            .insert(leaf_key.actor_id.clone(), leaf_key.public_key_b64.clone());

        let cert_chain = vec![intermediate_cert.clone()];
        let server = RemoteSyncCallbackServer::start_with_reconcile(
            leaf_key.clone(),
            Some(&leaf_cert),
            &cert_chain,
            "http://127.0.0.1:4180/v1/repos/acme/app",
            fx.trust.clone(),
            false,
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let mut base_inv = fx.pure_push_inventory();
        base_inv
            .public_keys
            .insert(leaf_key.actor_id.clone(), leaf_key.public_key_b64.clone());

        let mut missing_chain_inv = base_inv.clone();
        missing_chain_inv.certs = vec![leaf_cert.clone()];
        let missing_chain_manifest = inventory_manifest_digest(&missing_chain_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: missing_chain_manifest,
                        inventory: Box::new(missing_chain_inv),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                },
            )
            .is_err(),
            "SyncHead must reject an inventory omitting a client-configured cert chain entry"
        );

        let mut tampered_leaf_cert = leaf_cert.clone();
        tampered_leaf_cert.allowed_nodes = vec!["tampered".to_string()];
        let mut tampered_leaf_inv = base_inv.clone();
        tampered_leaf_inv.certs = vec![intermediate_cert.clone(), tampered_leaf_cert];
        let tampered_leaf_manifest = inventory_manifest_digest(&tampered_leaf_inv).unwrap();
        assert!(
            send_sign(
                &agent,
                &desc,
                RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: tampered_leaf_manifest,
                        inventory: Box::new(tampered_leaf_inv),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                },
            )
            .is_err(),
            "SyncHead must reject an inventory whose signer cert differs from the client-configured cert"
        );

        let mut valid_inv = base_inv;
        valid_inv.certs = vec![intermediate_cert, leaf_cert.clone()];
        let valid_manifest = inventory_manifest_digest(&valid_inv).unwrap();
        let head_sig = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::SyncHead {
                context: Box::new(SyncHeadSignContext {
                    manifest: valid_manifest.clone(),
                    inventory: Box::new(valid_inv.clone()),
                    previous_remote: None,
                    reconciled_entries: Vec::new(),
                    reconciled_mixed_entries: Vec::new(),
                    previous_remote_tip_entry: None,
                }),
            },
        )
        .unwrap()
        .signature;

        let approved_push = SyncPushRequest {
            head: SyncHead {
                manifest: valid_manifest,
                signer: leaf_key.actor_id.clone(),
                signature: head_sig,
            },
            inventory: valid_inv.clone(),
            signer_cert: Some(leaf_cert.clone()),
            signer_cert_chain: cert_chain,
            actor_certs: valid_inv.certs,
        };
        let approved_sha = sync_push_request_digest(&approved_push).unwrap();

        let mut dropped_chain_push = approved_push.clone();
        dropped_chain_push.signer_cert_chain.clear();
        let dropped_chain_sha = sync_push_request_digest(&dropped_chain_push).unwrap();

        let mut reordered_actor_certs_push = approved_push;
        reordered_actor_certs_push.actor_certs.reverse();
        let reordered_actor_certs_sha =
            sync_push_request_digest(&reordered_actor_certs_push).unwrap();

        for (label, bad_sha) in [
            ("dropped_signer_cert_chain", dropped_chain_sha),
            ("reordered_actor_certs", reordered_actor_certs_sha),
        ] {
            assert!(
                send_sign(
                    &agent,
                    &desc,
                    RemoteSignRequest::HttpPop {
                        method: "POST".to_string(),
                        path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                        body_sha384: bad_sha,
                        cert_id: leaf_cert.cert_id.clone(),
                        timestamp: now,
                        nonce: "abcdef01".to_string(),
                    },
                )
                .is_err(),
                "POST /sync/push PoP must reject {label}"
            );
        }

        let pop_resp = send_sign(
            &agent,
            &desc,
            RemoteSignRequest::HttpPop {
                method: "POST".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/push".to_string(),
                body_sha384: approved_sha.clone(),
                cert_id: leaf_cert.cert_id.clone(),
                timestamp: now,
                nonce: "abcdef01".to_string(),
            },
        )
        .unwrap();
        let expected_pop = canonical_cert_pop_payload(
            "POST",
            "/v1/repos/acme/app/sync/push",
            &approved_sha,
            &leaf_cert.cert_id,
            now,
            "abcdef01",
        )
        .unwrap();
        assert!(leaf_key.verify_bytes(&expected_pop, &pop_resp.signature));
    }
}
