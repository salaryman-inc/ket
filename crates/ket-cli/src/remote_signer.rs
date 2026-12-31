//! Ephemeral loopback signing callback server for warm-service remote sync.
//!
//! Keeps ML-DSA-87 private keys strictly inside the CLI process when delegating
//! remote sync execution to the active local daemon (`#449`).

use ket_crypto::{canonical_cert_pop_payload, patch_digest_sha512, sign_patch, ActorKeyPair, ShortLivedCert};
use ket_daemon::{
    generate_action_nonce, DaemonSignerCallback, RemoteSignRequest, RemoteSignResponse,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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

struct SignerPolicy {
    key: ActorKeyPair,
    expected_cert_id: Option<String>,
    expected_remote_path_prefix: Option<String>,
    expected_workspace_id: String,
    expected_auth_header: String,
    expected_hosts: [String; 2],
}

impl RemoteSyncCallbackServer {
    /// Start an ephemeral loopback HTTP signing server bound to `127.0.0.1:0`.
    pub(crate) fn start(
        key: ActorKeyPair,
        cert: Option<&ShortLivedCert>,
        remote_target: &str,
        workspace_id: String,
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
        let expected_remote_path_prefix = if ket_daemon::remote::is_http_remote(remote_target) {
            Some(remote_base_path_prefix(remote_target)?)
        } else {
            None
        };
        let policy = Arc::new(SignerPolicy {
            key,
            expected_cert_id: cert.map(|c| c.cert_id.clone()),
            expected_remote_path_prefix,
            expected_workspace_id: workspace_id,
            expected_auth_header: format!("Bearer {token}"),
            expected_hosts: [
                format!("127.0.0.1:{}", addr.port()),
                format!("localhost:{}", addr.port()),
            ],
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
                    write_http_error(stream, "431 Request Header Fields Too Large", "Headers too large");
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
            write_http_error(stream, "431 Request Header Fields Too Large", "Too many headers");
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
                write_http_error(stream, "400 Bad Request", "Chunked transfer encoding unsupported");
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
        } => {
            let Some(ref expected_cert_id) = policy.expected_cert_id else {
                return Err("HTTP PoP signing is not authorized without a remote certificate".into());
            };
            if expected_cert_id != &cert_id {
                return Err("HTTP PoP certId does not match the client-configured certificate".into());
            }
            let Some(ref prefix) = policy.expected_remote_path_prefix else {
                return Err("HTTP PoP signing is not authorized for non-HTTP remotes".into());
            };
            if !matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT") {
                return Err(format!("Unsupported HTTP PoP method '{method}'"));
            }
            let expected_sync_prefix = format!("{prefix}/sync/");
            let expected_sync_exact = format!("{prefix}/sync");
            if !(path_and_query.starts_with(&expected_sync_prefix)
                || path_and_query == expected_sync_exact)
                || path_and_query.contains("..")
                || path_and_query.bytes().any(|b| b.is_ascii_control())
            {
                return Err(format!(
                    "HTTP PoP path '{path_and_query}' is outside configured remote sync prefix"
                ));
            }
            if !is_valid_sha384_hex(&body_sha384) {
                return Err("HTTP PoP bodySha384 must be a 96-char hex SHA-384 digest".into());
            }
            if nonce.is_empty() || nonce.len() > 128 || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err("HTTP PoP nonce must be a non-empty hex string".into());
            }
            if unix_now().abs_diff(timestamp) > POP_TIMESTAMP_SKEW_SECS {
                return Err("HTTP PoP timestamp is outside allowed skew window".into());
            }
            let payload = canonical_cert_pop_payload(
                &method,
                &path_and_query,
                &body_sha384,
                &cert_id,
                timestamp,
                &nonce,
            )?;
            policy.key.sign_bytes(&payload)
        }
        RemoteSignRequest::SyncHead { manifest } => {
            if !is_valid_sha384_hex(&manifest) {
                return Err("SyncHead manifest must be a 96-char hex SHA-384 digest".into());
            }
            policy.key.sign_bytes(format!("ket-sync-v1:{manifest}").as_bytes())
        }
        RemoteSignRequest::ReconciledPatch { mut patch } => {
            if patch.author != policy.key.actor_id {
                return Err(format!(
                    "ReconciledPatch author '{}' does not match client signer '{}'",
                    patch.author, policy.key.actor_id
                ));
            }
            if patch.signature.is_some() {
                return Err("ReconciledPatch must arrive unsigned".into());
            }
            let authz = patch
                .authorization
                .as_ref()
                .ok_or_else(|| "ReconciledPatch is missing landing authorization".to_string())?;
            if authz.workspace_id != policy.expected_workspace_id {
                return Err("ReconciledPatch workspaceId does not match target workspace".into());
            }
            if authz.solve_mode != "immediate" {
                return Err("ReconciledPatch must use immediate solveMode".into());
            }
            let expected_digest = patch_digest_sha512(&patch)?;
            if authz.patch_digest_sha512 != expected_digest {
                return Err("ReconciledPatch digest mismatch".into());
            }
            sign_patch(&mut patch, &policy.key)?;
            patch
                .signature
                .ok_or_else(|| "Failed to produce ReconciledPatch signature".to_string())
        }
    }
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
    use ket_core::{CausalPatch, LandingAuthorization};
    use ket_crypto::issue_signed_cert;

    fn test_cert_and_key() -> (ActorKeyPair, ShortLivedCert) {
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
        (subject, cert)
    }

    #[test]
    fn callback_server_enforces_auth_host_and_request_policies() {
        let (key, cert) = test_cert_and_key();
        let server = RemoteSyncCallbackServer::start(
            key.clone(),
            Some(&cert),
            "http://127.0.0.1:4180/v1/repos/acme/app",
            "ws-123".to_string(),
        )
        .unwrap();
        let desc = server.descriptor();
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();

        let manifest = "a".repeat(96);
        let unauth = agent
            .post(format!("{}/sign", desc.addr))
            .header("Authorization", "Bearer wrong-token")
            .send_json(RemoteSignRequest::SyncHead {
                manifest: manifest.clone(),
            })
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 401);

        let bad_host = agent
            .post(format!("{}/sign", desc.addr))
            .header("Host", "evil.example:80")
            .header("Authorization", format!("Bearer {}", desc.token))
            .send_json(RemoteSignRequest::SyncHead {
                manifest: manifest.clone(),
            })
            .unwrap();
        assert_eq!(bad_host.status().as_u16(), 403);

        let ok_head: Result<RemoteSignResponse, String> = agent
            .post(format!("{}/sign", desc.addr))
            .header("Authorization", format!("Bearer {}", desc.token))
            .send_json(RemoteSignRequest::SyncHead {
                manifest: manifest.clone(),
            })
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        let head_sig = ok_head.unwrap().signature;
        assert!(key.verify_bytes(format!("ket-sync-v1:{manifest}").as_bytes(), &head_sig));

        let bad_manifest: Result<RemoteSignResponse, String> = agent
            .post(format!("{}/sign", desc.addr))
            .header("Authorization", format!("Bearer {}", desc.token))
            .send_json(RemoteSignRequest::SyncHead {
                manifest: "not-sha384".to_string(),
            })
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        assert!(bad_manifest.is_err());

        let now = unix_now();
        let body_sha = "b".repeat(96);
        for bad_pop in [
            RemoteSignRequest::HttpPop {
                method: "GET".to_string(),
                path_and_query: "/v1/repos/other/app/sync/refs".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: cert.cert_id.clone(),
                timestamp: now,
                nonce: "deadbeef".to_string(),
            },
            RemoteSignRequest::HttpPop {
                method: "DELETE".to_string(),
                path_and_query: "/v1/repos/acme/app/sync/refs".to_string(),
                body_sha384: body_sha.clone(),
                cert_id: cert.cert_id.clone(),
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
                cert_id: cert.cert_id,
                timestamp: now.saturating_sub(600),
                nonce: "deadbeef".to_string(),
            },
        ] {
            let res: Result<RemoteSignResponse, String> = agent
                .post(format!("{}/sign", desc.addr))
                .header("Authorization", format!("Bearer {}", desc.token))
                .send_json(bad_pop)
                .unwrap()
                .body_mut()
                .read_json()
                .unwrap();
            assert!(res.is_err(), "expected out-of-policy HttpPop to be rejected");
        }

        let mut wrong_ws_patch = CausalPatch {
            metadata: std::collections::BTreeMap::new(),
            id: "p_1_ci-bot".to_string(),
            author: "ci-bot".to_string(),
            intent: "reconcile".to_string(),
            goal_id: None,
            base_frontier: "F1".to_string(),
            parents: Vec::new(),
            assumes: Vec::new(),
            mutates: Vec::new(),
            witnesses: Vec::new(),
            principal: None,
            signature: None,
            read_deps: Vec::new(),
            removed_witnesses: Vec::new(),
            co_signed: false,
            authorization: None,
        };
        let digest = patch_digest_sha512(&wrong_ws_patch).unwrap();
        wrong_ws_patch.authorization = Some(LandingAuthorization {
            version: 1,
            patch_digest_sha512: digest,
            workspace_id: "wrong-ws".to_string(),
            target_track: "main".to_string(),
            solve_mode: "immediate".to_string(),
            cosigner_id: None,
            cosignature: None,
        });
        let bad_patch: Result<RemoteSignResponse, String> = agent
            .post(format!("{}/sign", desc.addr))
            .header("Authorization", format!("Bearer {}", desc.token))
            .send_json(RemoteSignRequest::ReconciledPatch {
                patch: Box::new(wrong_ws_patch),
            })
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap();
        assert!(bad_patch.is_err());
    }
}
