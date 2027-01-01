//! Mutual authentication primitives for the per-user loopback service endpoint.
//!
//! Uses established cryptographic primitives only:
//! - `ring::hmac::HMAC_SHA256` for mutual challenge-response and per-request MACs,
//! - `ring::hkdf::HKDF_SHA256` for session key derivation,
//! - `ket_crypto::ActorKeyPair` (FIPS 204 ML-DSA-87 via `fips204`) for service identity proofs,
//! - `rand_core::OsRng` for nonces, session IDs, and endpoint secrets.

use super::protocol::{NegotiatedContract, NegotiationOffer, ProtocolVersionRange, ServiceCapability};
use crate::server::LifecycleClock;
use crate::{WorkspaceError, WorkspaceResult};
use ket_crypto::persistence::{ensure_directory, write_private};
use ket_crypto::{canonical_domain_payload, fast_sha256, ActorKeyPair};
use rand_core::{OsRng, RngCore};
use ring::{hkdf, hmac};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// Wire schema version for [`ServiceEndpointDescriptor`].
pub const SERVICE_DESCRIPTOR_SCHEMA_VERSION: u32 = 1;

/// Default maximum clock skew / replay window in seconds for handshakes and request MACs.
pub const DEFAULT_REPLAY_WINDOW_SECS: u64 = 60;

/// Default maximum tracked nonces retained in [`NonceReplayWindow`].
pub const DEFAULT_NONCE_WINDOW_CAPACITY: usize = 8192;

/// Descriptor filename inside the per-user service state directory.
pub const SERVICE_DESCRIPTOR_FILE: &str = "service.json";

/// Advisory OS lock filename distinguishing a live service from a crashed stale descriptor.
pub const SERVICE_DESCRIPTOR_LOCK_FILE: &str = "service.lock";

/// HTTP header carrying the mutually negotiated session identifier.
pub const HEADER_IPC_SESSION: &str = "x-ket-ipc-session";

/// HTTP header carrying the negotiated protocol version.
pub const HEADER_IPC_PROTOCOL: &str = "x-ket-ipc-protocol";

/// HTTP header carrying the service fencing epoch.
pub const HEADER_IPC_SERVICE_EPOCH: &str = "x-ket-ipc-service-epoch";

/// HTTP header carrying the canonical workspace identity for multiplexed routing.
pub const HEADER_IPC_WORKSPACE_ID: &str = "x-ket-ipc-workspace-id";

/// HTTP header carrying the bound caller identity.
pub const HEADER_IPC_CALLER_ID: &str = "x-ket-ipc-caller-id";

/// HTTP header carrying the request timestamp in Unix seconds.
pub const HEADER_IPC_TIMESTAMP: &str = "x-ket-ipc-timestamp";

/// HTTP header carrying the fresh anti-replay nonce.
pub const HEADER_IPC_NONCE: &str = "x-ket-ipc-nonce";

/// HTTP header carrying the client's HMAC-SHA256 request authenticator.
pub const HEADER_IPC_CLIENT_MAC: &str = "x-ket-ipc-client-mac";

/// HTTP header carrying the service's HMAC-SHA256 response authenticator.
pub const HEADER_IPC_SERVER_MAC: &str = "x-ket-ipc-server-mac";

const CLIENT_HELLO_DOMAIN: &[u8] = b"ket-service-ipc-client-hello-v1:";
const SERVER_HELLO_DOMAIN: &[u8] = b"ket-service-ipc-server-hello-v1:";
const SESSION_KEY_INFO_PREFIX: &[u8] = b"ket-service-ipc-session-v1:";
const REQUEST_MAC_DOMAIN: &[u8] = b"ket-service-ipc-req-v1:";
const RESPONSE_MAC_DOMAIN: &[u8] = b"ket-service-ipc-resp-v1:";

/// Generate a cryptographically random hex string of `byte_len` bytes.
pub fn random_hex(byte_len: usize) -> WorkspaceResult<String> {
    let mut bytes = vec![0u8; byte_len];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| WorkspaceError::general(format!("Failed to read OS CSPRNG: {e}")))?;
    Ok(hex::encode(bytes))
}

/// Validate that `addr` is a numeric loopback HTTP origin (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
pub fn validate_loopback_origin(addr: &str) -> WorkspaceResult<SocketAddr> {
    let authority = addr.strip_prefix("http://").ok_or_else(|| {
        WorkspaceError::integrity_error(format!(
            "Service endpoint '{addr}' must use numeric loopback http://"
        ))
    })?;
    if authority.contains('/') || authority.contains('?') || authority.contains('#') {
        return Err(WorkspaceError::integrity_error(format!(
            "Service endpoint '{addr}' must not include path, query, or fragment components"
        )));
    }
    let parsed: SocketAddr = authority.parse().map_err(|_| {
        WorkspaceError::integrity_error(format!(
            "Service endpoint '{addr}' must use a numeric loopback socket address"
        ))
    })?;
    if !parsed.ip().is_loopback() || parsed.port() == 0 {
        return Err(WorkspaceError::integrity_error(format!(
            "Service endpoint '{addr}' must bind a non-zero loopback port"
        )));
    }
    Ok(parsed)
}

/// Validate that `raw` is a safe hexadecimal nonce or secret identifier of expected byte length.
pub fn validate_hex_token(label: &str, raw: &str, expected_bytes: usize) -> WorkspaceResult<Vec<u8>> {
    if raw.len() != expected_bytes * 2 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WorkspaceError::permission_denied(format!(
            "Malformed {label}: expected {expected_bytes}-byte hex value"
        )));
    }
    hex::decode(raw).map_err(|_| {
        WorkspaceError::permission_denied(format!(
            "Malformed {label}: invalid hex encoding"
        ))
    })
}

/// Validate that a `Host` header matches the exact loopback listener authority.
pub fn is_allowed_loopback_host(host_header: &str, bound_addr: SocketAddr) -> bool {
    let bound_str = bound_addr.to_string();
    if host_header.eq_ignore_ascii_case(&bound_str) {
        return true;
    }
    let localhost = format!("localhost:{}", bound_addr.port());
    host_header.eq_ignore_ascii_case(&localhost)
}

/// Validate that an optional `Origin` header matches the exact loopback origin and `Host`.
pub fn is_allowed_loopback_origin(origin: &str, host_header: &str, bound_addr: SocketAddr) -> bool {
    origin.strip_prefix("http://").is_some_and(|authority| {
        is_allowed_loopback_host(authority, bound_addr)
            && authority.eq_ignore_ascii_case(host_header)
    })
}

/// Redacted 32-byte symmetric key derived via HKDF-SHA256 for per-session mutual MACs.
#[derive(Clone)]
pub struct SessionAuthKey([u8; 32]);

impl fmt::Debug for SessionAuthKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionAuthKey")
            .field("key", &"<redacted>")
            .finish()
    }
}

struct SessionKeyLen;

impl hkdf::KeyType for SessionKeyLen {
    fn len(&self) -> usize {
        32
    }
}

impl SessionAuthKey {
    /// Derive a 32-byte session MAC key via RFC 5869 HKDF-SHA256 (`ring::hkdf`).
    pub fn derive(
        shared_secret: &[u8],
        service_id: &str,
        service_epoch: u64,
        session_id: &str,
        client_nonce: &str,
        server_nonce: &str,
    ) -> WorkspaceResult<Self> {
        if shared_secret.len() != 32 {
            return Err(WorkspaceError::integrity_error(
                "Service shared secret must be 32 bytes",
            ));
        }
        let mut salt_input = Vec::new();
        salt_input.extend_from_slice(client_nonce.as_bytes());
        salt_input.push(0);
        salt_input.extend_from_slice(server_nonce.as_bytes());
        salt_input.push(0);
        salt_input.extend_from_slice(service_id.as_bytes());
        salt_input.push(0);
        salt_input.extend_from_slice(&service_epoch.to_le_bytes());

        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt_input);
        let prk = salt.extract(shared_secret);
        let info = [SESSION_KEY_INFO_PREFIX, session_id.as_bytes()];
        let okm = prk
            .expand(&info, SessionKeyLen)
            .map_err(|_| WorkspaceError::integrity_error("HKDF-SHA256 session expansion failed"))?;
        let mut key = [0u8; 32];
        okm.fill(&mut key)
            .map_err(|_| WorkspaceError::integrity_error("HKDF-SHA256 session fill failed"))?;
        Ok(Self(key))
    }

    /// Sign a canonical request binding with HMAC-SHA256 (`ring::hmac`).
    pub fn sign_request(&self, binding: &RequestMacInput<'_>) -> WorkspaceResult<String> {
        let payload = binding.canonical_payload()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        Ok(hex::encode(hmac::sign(&key, &payload).as_ref()))
    }

    /// Verify a client's HMAC-SHA256 request authenticator in constant time.
    pub fn verify_request(
        &self,
        binding: &RequestMacInput<'_>,
        mac_hex: &str,
    ) -> WorkspaceResult<()> {
        let tag = validate_hex_token("X-Ket-Ipc-Client-Mac", mac_hex, 32)?;
        let payload = binding.canonical_payload()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        hmac::verify(&key, &payload, &tag).map_err(|_| {
            WorkspaceError::permission_denied(
                "Invalid client session MAC; request rejected fail-closed",
            )
            .with_details(json!({ "kind": "invalid_client_mac" }))
        })
    }

    /// Sign a canonical response binding with HMAC-SHA256 (`ring::hmac`).
    pub fn sign_response(&self, binding: &ResponseMacInput<'_>) -> WorkspaceResult<String> {
        let payload = binding.canonical_payload()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        Ok(hex::encode(hmac::sign(&key, &payload).as_ref()))
    }

    /// Verify a service's HMAC-SHA256 response authenticator in constant time.
    pub fn verify_response(
        &self,
        binding: &ResponseMacInput<'_>,
        mac_hex: &str,
    ) -> WorkspaceResult<()> {
        let tag = validate_hex_token("X-Ket-Ipc-Server-Mac", mac_hex, 32)?;
        let payload = binding.canonical_payload()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.0);
        hmac::verify(&key, &payload, &tag).map_err(|_| {
            WorkspaceError::permission_denied(
                "Service response failed mutual authentication; possible spoofed or stale endpoint",
            )
            .with_next_step("Inspect `ket service status` and verify no rogue process is bound to the service port.")
            .with_details(json!({ "kind": "spoofed_or_tampered_response" }))
        })
    }
}

/// Canonical inputs covered by a per-request client HMAC-SHA256 tag.
#[derive(Debug, Clone, Copy)]
pub struct RequestMacInput<'a> {
    /// Uppercase HTTP method (for example `"POST"`).
    pub method: &'a str,
    /// HTTP path and query string.
    pub path_and_query: &'a str,
    /// Raw request body bytes (hashed with SHA-256).
    pub body: &'a [u8],
    /// Negotiated session ID.
    pub session_id: &'a str,
    /// Live service instance ID.
    pub service_id: &'a str,
    /// Service fencing epoch.
    pub service_epoch: u64,
    /// Negotiated protocol version.
    pub protocol_version: u32,
    /// Canonical workspace ID (empty string only for service-level endpoints such as `/v1/health`).
    pub workspace_id: &'a str,
    /// Bound caller ID.
    pub caller_id: &'a str,
    /// Request Unix timestamp in seconds.
    pub timestamp_unix: u64,
    /// Fresh per-request anti-replay nonce.
    pub nonce: &'a str,
}

impl RequestMacInput<'_> {
    fn canonical_payload(&self) -> WorkspaceResult<Vec<u8>> {
        let body_sha256 = hex::encode(fast_sha256(self.body));
        let obj = json!({
            "method": self.method.to_ascii_uppercase(),
            "path": self.path_and_query,
            "bodySha256": body_sha256,
            "sessionId": self.session_id,
            "serviceId": self.service_id,
            "serviceEpoch": self.service_epoch,
            "protocolVersion": self.protocol_version,
            "workspaceId": self.workspace_id,
            "callerId": self.caller_id,
            "timestampUnix": self.timestamp_unix,
            "nonce": self.nonce,
        });
        canonical_domain_payload(REQUEST_MAC_DOMAIN, &obj).map_err(WorkspaceError::integrity_error)
    }
}

/// Canonical inputs covered by a per-response service HMAC-SHA256 tag.
#[derive(Debug, Clone, Copy)]
pub struct ResponseMacInput<'a> {
    /// HTTP status code returned by the service.
    pub status: u16,
    /// Raw response body bytes (hashed with SHA-256).
    pub body: &'a [u8],
    /// Negotiated session ID.
    pub session_id: &'a str,
    /// Live service instance ID.
    pub service_id: &'a str,
    /// Service fencing epoch.
    pub service_epoch: u64,
    /// Request nonce echoed into the response MAC to prevent response replay across requests.
    pub request_nonce: &'a str,
}

impl ResponseMacInput<'_> {
    fn canonical_payload(&self) -> WorkspaceResult<Vec<u8>> {
        let body_sha256 = hex::encode(fast_sha256(self.body));
        let obj = json!({
            "status": self.status,
            "bodySha256": body_sha256,
            "sessionId": self.session_id,
            "serviceId": self.service_id,
            "serviceEpoch": self.service_epoch,
            "requestNonce": self.request_nonce,
        });
        canonical_domain_payload(RESPONSE_MAC_DOMAIN, &obj).map_err(WorkspaceError::integrity_error)
    }
}

/// Per-user loopback service endpoint descriptor persisted in user-private `service.json`.
///
/// The `shared_secret_hex` authenticates the user-private endpoint boundary, while
/// `service_public_key` carries only the service's ML-DSA-87 public key (`private_key_b64`
/// is always rejected if present).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceEndpointDescriptor {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Unique per-instance identifier regenerated on every service startup.
    pub service_id: String,
    /// Monotonic ownership fencing epoch.
    pub service_epoch: u64,
    /// Numeric loopback HTTP origin (`http://127.0.0.1:<port>` or `http://[::1]:<port>`).
    pub addr: String,
    /// OS process ID of the live service instance.
    pub pid: u32,
    /// Software distribution version of the service.
    pub software_version: String,
    /// Supported protocol version range.
    pub protocol_range: ProtocolVersionRange,
    /// Capabilities advertised by this service instance.
    pub capabilities: BTreeSet<ServiceCapability>,
    /// User-private 32-byte hex secret used for mutual HMAC-SHA256 handshake authentication.
    pub shared_secret_hex: String,
    /// Public-only ML-DSA-87 service identity key.
    pub service_public_key: ActorKeyPair,
    /// Service start timestamp in Unix seconds.
    pub started_at_unix: u64,
}

impl fmt::Debug for ServiceEndpointDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceEndpointDescriptor")
            .field("schema_version", &self.schema_version)
            .field("service_id", &self.service_id)
            .field("service_epoch", &self.service_epoch)
            .field("addr", &self.addr)
            .field("pid", &self.pid)
            .field("software_version", &self.software_version)
            .field("protocol_range", &self.protocol_range)
            .field("capabilities", &self.capabilities)
            .field("shared_secret_hex", &"<redacted>")
            .field("service_public_key_actor", &self.service_public_key.actor_id)
            .field("started_at_unix", &self.started_at_unix)
            .finish()
    }
}

impl ServiceEndpointDescriptor {
    /// Validate structural, cryptographic, and loopback invariants on this descriptor.
    pub fn validate(&self) -> WorkspaceResult<SocketAddr> {
        if self.schema_version != SERVICE_DESCRIPTOR_SCHEMA_VERSION {
            return Err(WorkspaceError::integrity_error(format!(
                "Unsupported service descriptor schemaVersion {}",
                self.schema_version
            )));
        }
        if self.service_id.trim().is_empty()
            || self.service_id.len() > 128
            || self.service_id.chars().any(char::is_control)
        {
            return Err(WorkspaceError::integrity_error(
                "Invalid serviceId in service descriptor",
            ));
        }
        if self.service_epoch == 0 {
            return Err(WorkspaceError::integrity_error(
                "Service descriptor serviceEpoch must be >= 1",
            ));
        }
        let socket = validate_loopback_origin(&self.addr)?;
        self.protocol_range.validate()?;
        let _ = validate_hex_token("sharedSecretHex", &self.shared_secret_hex, 32)?;
        if self.service_public_key.private_key_b64.is_some() {
            return Err(WorkspaceError::integrity_error(
                "Service descriptor must never contain private key material",
            ));
        }
        self.service_public_key
            .validate_public()
            .map_err(|e| WorkspaceError::integrity_error(format!("Invalid service public key: {e}")))?;
        Ok(socket)
    }

    /// Decode the 32-byte user-private shared secret.
    pub fn shared_secret_bytes(&self) -> WorkspaceResult<[u8; 32]> {
        let raw = validate_hex_token("sharedSecretHex", &self.shared_secret_hex, 32)?;
        raw.try_into()
            .map_err(|_| WorkspaceError::integrity_error("Invalid shared secret length"))
    }
}

/// Live service-side cryptographic identity (private key stays strictly in-memory on the service).
pub struct ServiceIdentity {
    descriptor: ServiceEndpointDescriptor,
    secret_bytes: [u8; 32],
    signing_keypair: ActorKeyPair,
}

impl fmt::Debug for ServiceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceIdentity")
            .field("descriptor", &self.descriptor)
            .finish_non_exhaustive()
    }
}

impl ServiceIdentity {
    /// Generate a fresh per-instance cryptographic identity for a service listener.
    pub fn generate(
        addr: String,
        service_epoch: u64,
        offer: &NegotiationOffer,
        started_at_unix: u64,
    ) -> WorkspaceResult<Self> {
        let service_id = format!("svc_{}", random_hex(16)?);
        Self::generate_with_id(service_id, addr, service_epoch, offer, started_at_unix)
    }

    /// Generate a per-instance cryptographic identity bound to a pre-allocated `service_id`.
    pub fn generate_with_id(
        service_id: String,
        addr: String,
        service_epoch: u64,
        offer: &NegotiationOffer,
        started_at_unix: u64,
    ) -> WorkspaceResult<Self> {
        offer.validate()?;
        let _ = validate_loopback_origin(&addr)?;
        if service_epoch == 0 {
            return Err(WorkspaceError::invalid_invocation(
                "service_epoch must be >= 1",
            ));
        }
        if service_id.trim().is_empty()
            || service_id.len() > 128
            || service_id.chars().any(char::is_control)
        {
            return Err(WorkspaceError::invalid_invocation(
                "service_id must be 1..=128 printable characters",
            ));
        }
        let shared_secret_hex = random_hex(32)?;
        let secret_bytes: [u8; 32] = validate_hex_token("shared_secret", &shared_secret_hex, 32)?
            .try_into()
            .map_err(|_| WorkspaceError::integrity_error("Invalid generated secret length"))?;
        let signing_keypair = ActorKeyPair::generate(&service_id).map_err(|e| {
            WorkspaceError::general(format!("Failed to generate service ML-DSA-87 identity: {e}"))
        })?;
        let descriptor = ServiceEndpointDescriptor {
            schema_version: SERVICE_DESCRIPTOR_SCHEMA_VERSION,
            service_id,
            service_epoch,
            addr,
            pid: std::process::id(),
            software_version: offer.software_version.clone(),
            protocol_range: offer.protocol_range,
            capabilities: offer.all_capabilities(),
            shared_secret_hex,
            service_public_key: signing_keypair.public_only(),
            started_at_unix,
        };
        descriptor.validate()?;
        Ok(Self {
            descriptor,
            secret_bytes,
            signing_keypair,
        })
    }

    /// Borrow the publishable endpoint descriptor (never contains private signing keys).
    pub const fn descriptor(&self) -> &ServiceEndpointDescriptor {
        &self.descriptor
    }

    /// Return the unique per-instance service identifier.
    pub fn service_id(&self) -> &str {
        &self.descriptor.service_id
    }

    /// Return the monotonic fencing epoch for this service instance.
    pub const fn service_epoch(&self) -> u64 {
        self.descriptor.service_epoch
    }

    /// Return the 32-byte shared secret bytes for internal HMAC verification and HKDF derivation.
    pub const fn shared_secret_bytes(&self) -> &[u8; 32] {
        &self.secret_bytes
    }

    /// Sign a domain-separated byte payload with this service instance's ML-DSA-87 private key.
    pub fn sign_service_bytes(&self, payload: &[u8]) -> WorkspaceResult<String> {
        self.signing_keypair
            .sign_bytes(payload)
            .map_err(|e| WorkspaceError::general(format!("Service ML-DSA-87 signing failed: {e}")))
    }
}

/// Active descriptor registration holding an OS advisory lock so stale descriptors fail closed.
#[derive(Debug)]
pub struct ServiceDescriptorRegistration {
    descriptor_path: PathBuf,
    _lock: File,
}

fn refuse_symlink(path: &Path) -> WorkspaceResult<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_symlink() => Err(WorkspaceError::integrity_error(format!(
            "Refusing to access symlinked service IPC file {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WorkspaceError::from_io_error("Stat service IPC path", &e)),
    }
}

fn open_descriptor_lock(state_dir: &Path) -> WorkspaceResult<File> {
    refuse_symlink(state_dir)?;
    ensure_directory(state_dir).map_err(WorkspaceError::from_legacy_message)?;
    let lock_path = state_dir.join(SERVICE_DESCRIPTOR_LOCK_FILE);
    refuse_symlink(&lock_path)?;
    File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| WorkspaceError::from_io_error("Open service.lock", &e))
}

impl ServiceDescriptorRegistration {
    /// Atomically publish `descriptor` under `state_dir/service.json` while holding `service.lock`.
    ///
    /// Fails closed with `E_CONFLICT` if another live service instance already holds `service.lock`.
    pub fn publish(
        state_dir: &Path,
        descriptor: &ServiceEndpointDescriptor,
    ) -> WorkspaceResult<Self> {
        descriptor.validate()?;
        let lock = open_descriptor_lock(state_dir)?;
        let lock_deadline = std::time::Instant::now() + Duration::from_millis(150);
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(TryLockError::WouldBlock)
                    if std::time::Instant::now() < lock_deadline =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(WorkspaceError::conflict(
                        "Another per-user service instance already holds service.lock",
                    )
                    .with_next_step("Run `ket service status` to inspect the active service instance.")
                    .with_details(json!({
                        "kind": "competing_service_owner",
                        "stateDir": state_dir,
                    })));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(WorkspaceError::from_io_error("Lock service.lock", &e));
                }
            }
        }
        let descriptor_path = state_dir.join(SERVICE_DESCRIPTOR_FILE);
        refuse_symlink(&descriptor_path)?;
        let encoded = serde_json::to_vec_pretty(descriptor)
            .map_err(|e| WorkspaceError::general(format!("Encode service.json: {e}")))?;
        write_private(&descriptor_path, &encoded, true)
            .map_err(WorkspaceError::from_legacy_message)?;
        Ok(Self {
            descriptor_path,
            _lock: lock,
        })
    }

    /// Return the path to the published `service.json` file.
    pub fn descriptor_path(&self) -> &Path {
        &self.descriptor_path
    }
}

impl Drop for ServiceDescriptorRegistration {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.descriptor_path);
    }
}

/// Outcome of inspecting `state_dir` for a live per-user service descriptor.
#[derive(Debug, Clone)]
pub enum DescriptorDiscovery {
    /// No descriptor and no active service lock present.
    Absent,
    /// Descriptor file exists on disk, but `service.lock` is NOT held (crashed/stale endpoint).
    Stale {
        /// Path to the stale descriptor file.
        descriptor_path: PathBuf,
    },
    /// Active service holds `service.lock` and published a validated descriptor.
    Live(Box<ServiceEndpointDescriptor>),
}

/// Discover and validate the per-user service descriptor in `state_dir`.
///
/// Uses the held OS advisory lock (`service.lock`) to distinguish a live service from a
/// stale descriptor left behind after a crash.
pub fn discover_service_descriptor(state_dir: &Path) -> WorkspaceResult<DescriptorDiscovery> {
    refuse_symlink(state_dir)?;
    let lock_path = state_dir.join(SERVICE_DESCRIPTOR_LOCK_FILE);
    let descriptor_path = state_dir.join(SERVICE_DESCRIPTOR_FILE);
    refuse_symlink(&lock_path)?;
    refuse_symlink(&descriptor_path)?;

    let lock = match File::open(&lock_path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if descriptor_path.exists() {
                return Ok(DescriptorDiscovery::Stale { descriptor_path });
            }
            return Ok(DescriptorDiscovery::Absent);
        }
        Err(e) => return Err(WorkspaceError::from_io_error("Open service.lock", &e)),
    };

    match lock.try_lock_shared() {
        Ok(()) => {
            drop(lock);
            if descriptor_path.exists() {
                return Ok(DescriptorDiscovery::Stale { descriptor_path });
            }
            return Ok(DescriptorDiscovery::Absent);
        }
        Err(TryLockError::WouldBlock) => {}
        Err(TryLockError::Error(e)) => {
            return Err(WorkspaceError::service_unavailable(format!(
                "Inspect service.lock: {e}"
            )));
        }
    }

    let deadline = std::time::Instant::now() + Duration::from_millis(250);
    let bytes = loop {
        match fs::read(&descriptor_path) {
            Ok(bytes) => break bytes,
            Err(e) if e.kind() == ErrorKind::NotFound && std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if matches!(lock.try_lock_shared(), Ok(())) {
                    drop(lock);
                    return Ok(DescriptorDiscovery::Absent);
                }
                return Err(WorkspaceError::service_unavailable(format!(
                    "Active service holds service.lock but service.json is unreadable: {e}"
                ))
                .with_next_step("Wait briefly and retry, or inspect `ket service status`."));
            }
            Err(e) => {
                return Err(WorkspaceError::service_unavailable(format!(
                    "Active service holds service.lock but service.json is unreadable: {e}"
                ))
                .with_next_step("Wait briefly and retry, or inspect `ket service status`."));
            }
        }
    };

    let descriptor: ServiceEndpointDescriptor = serde_json::from_slice(&bytes).map_err(|e| {
        WorkspaceError::integrity_error(format!("Malformed service.json descriptor: {e}"))
    })?;
    descriptor.validate()?;
    Ok(DescriptorDiscovery::Live(Box::new(descriptor)))
}

/// Bounded anti-replay window tracking recently accepted `(scope, nonce)` pairs.
#[derive(Debug)]
pub struct NonceReplayWindow {
    max_entries: usize,
    skew_secs: u64,
    state: Mutex<NonceWindowState>,
}

#[derive(Debug, Default)]
struct NonceWindowState {
    entries: HashMap<String, u64>,
    order: VecDeque<(String, u64)>,
}

impl NonceReplayWindow {
    /// Create a replay window with explicit maximum capacity and allowed timestamp skew.
    pub fn new(max_entries: usize, skew_secs: u64) -> Self {
        Self {
            max_entries: max_entries.max(16),
            skew_secs: skew_secs.max(1),
            state: Mutex::new(NonceWindowState::default()),
        }
    }

    /// Create a replay window using Ket's default capacity and 60-second skew window.
    pub fn default_window() -> Self {
        Self::new(DEFAULT_NONCE_WINDOW_CAPACITY, DEFAULT_REPLAY_WINDOW_SECS)
    }

    /// Verify timestamp freshness against `clock` and atomically record `scope:nonce`.
    ///
    /// Fails closed with `E_PERMISSION_DENIED` on expired/future timestamps or replayed nonces.
    pub fn check_and_record(
        &self,
        scope: &str,
        nonce: &str,
        timestamp_unix: u64,
        clock: &dyn LifecycleClock,
    ) -> WorkspaceResult<()> {
        if nonce.trim().is_empty()
            || nonce.len() > 128
            || nonce.chars().any(char::is_control)
            || nonce.trim() != nonce
        {
            return Err(WorkspaceError::permission_denied("Malformed anti-replay nonce"));
        }
        let now = clock.now_unix_secs();
        let diff = now.abs_diff(timestamp_unix);
        if diff > self.skew_secs {
            return Err(WorkspaceError::permission_denied(format!(
                "Request timestamp {timestamp_unix} outside replay window (±{}s from {now})",
                self.skew_secs
            ))
            .with_details(json!({
                "kind": "timestamp_outside_window",
                "timestampUnix": timestamp_unix,
                "nowUnix": now,
                "skewSecs": self.skew_secs,
            })));
        }

        let key = format!("{scope}:{nonce}");
        let expiry = now.saturating_add(self.skew_secs.saturating_mul(2));
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some((_, oldest_exp)) = guard.order.front() {
            if *oldest_exp <= now {
                let Some((oldest_key, oldest_exp)) = guard.order.pop_front() else {
                    break;
                };
                if guard.entries.get(&oldest_key).copied() == Some(oldest_exp) {
                    guard.entries.remove(&oldest_key);
                }
            } else {
                break;
            }
        }
        if guard.entries.get(&key).is_some_and(|exp| *exp > now) {
            return Err(WorkspaceError::permission_denied(
                "Replayed IPC nonce rejected fail-closed",
            )
            .with_details(json!({
                "kind": "replayed_nonce",
                "scope": scope,
            })));
        }
        while guard.entries.len() >= self.max_entries {
            if let Some((evicted_key, evicted_exp)) = guard.order.pop_front() {
                if guard.entries.get(&evicted_key).copied() == Some(evicted_exp) {
                    guard.entries.remove(&evicted_key);
                }
            } else {
                break;
            }
        }
        guard.entries.insert(key.clone(), expiry);
        guard.order.push_back((key, expiry));
        Ok(())
    }
}

/// Client hello payload sent to `POST /v1/handshake`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeRequest {
    /// Expected service instance ID read from `service.json`.
    pub service_id: String,
    /// Expected fencing epoch read from `service.json`.
    pub service_epoch: u64,
    /// Client process identifier bound to this session.
    pub client_id: String,
    /// Caller / actor identity pinned to this session to prevent cross-caller relabeling.
    pub caller_id: String,
    /// Fresh 16-byte hex client challenge nonce.
    pub client_nonce: String,
    /// Client timestamp in Unix seconds.
    pub timestamp_unix: u64,
    /// Version range and capability offer.
    pub offer: NegotiationOffer,
    /// HMAC-SHA256 client proof binding descriptor identity, caller, nonce, timestamp, and offer.
    pub client_proof_hex: String,
}

/// Service hello payload returned by `POST /v1/handshake`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HandshakeResponse {
    /// Live service instance ID.
    pub service_id: String,
    /// Live service fencing epoch.
    pub service_epoch: u64,
    /// Newly minted session identifier.
    pub session_id: String,
    /// Echoed client identifier.
    pub client_id: String,
    /// Echoed pinned caller / actor identifier.
    pub caller_id: String,
    /// Echoed client challenge nonce.
    pub client_nonce: String,
    /// Fresh 16-byte hex server challenge nonce.
    pub server_nonce: String,
    /// Service timestamp in Unix seconds.
    pub timestamp_unix: u64,
    /// Mutually negotiated protocol version and capability set.
    pub contract: NegotiatedContract,
    /// HMAC-SHA256 server proof over the full handshake transcript.
    pub server_proof_hex: String,
    /// ML-DSA-87 signature produced by the service identity key over the handshake transcript.
    pub server_signature_b64: String,
}

#[allow(clippy::too_many_arguments)]
fn client_hello_transcript(
    addr: &str,
    service_id: &str,
    service_epoch: u64,
    client_id: &str,
    caller_id: &str,
    client_nonce: &str,
    timestamp_unix: u64,
    offer: &NegotiationOffer,
) -> WorkspaceResult<Vec<u8>> {
    let body = json!({
        "addr": addr,
        "serviceId": service_id,
        "serviceEpoch": service_epoch,
        "clientId": client_id,
        "callerId": caller_id,
        "clientNonce": client_nonce,
        "timestampUnix": timestamp_unix,
        "offer": offer,
    });
    canonical_domain_payload(CLIENT_HELLO_DOMAIN, &body).map_err(WorkspaceError::integrity_error)
}

#[allow(clippy::too_many_arguments)]
fn server_hello_transcript(
    addr: &str,
    service_id: &str,
    service_epoch: u64,
    session_id: &str,
    client_id: &str,
    caller_id: &str,
    client_nonce: &str,
    server_nonce: &str,
    timestamp_unix: u64,
    contract: &NegotiatedContract,
) -> WorkspaceResult<Vec<u8>> {
    let body = json!({
        "addr": addr,
        "serviceId": service_id,
        "serviceEpoch": service_epoch,
        "sessionId": session_id,
        "clientId": client_id,
        "callerId": caller_id,
        "clientNonce": client_nonce,
        "serverNonce": server_nonce,
        "timestampUnix": timestamp_unix,
        "contract": contract,
    });
    canonical_domain_payload(SERVER_HELLO_DOMAIN, &body).map_err(WorkspaceError::integrity_error)
}

/// Build an authenticated [`HandshakeRequest`] pinned to `(client_id, caller_id)` for `descriptor`.
pub fn build_handshake_request(
    descriptor: &ServiceEndpointDescriptor,
    client_id: impl Into<String>,
    caller_id: impl Into<String>,
    offer: NegotiationOffer,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<HandshakeRequest> {
    descriptor.validate()?;
    offer.validate()?;
    let client_id = client_id.into();
    let caller_id = caller_id.into();
    if client_id.trim().is_empty()
        || client_id.len() > 128
        || client_id.chars().any(char::is_control)
        || client_id.trim() != client_id
    {
        return Err(WorkspaceError::invalid_invocation(
            "Handshake clientId must be 1..=128 non-control characters without outer whitespace",
        ));
    }
    if caller_id.trim().is_empty()
        || caller_id.len() > 128
        || caller_id.chars().any(char::is_control)
        || caller_id.trim() != caller_id
    {
        return Err(WorkspaceError::invalid_invocation(
            "Handshake callerId must be 1..=128 non-control characters without outer whitespace",
        ));
    }
    let client_nonce = random_hex(16)?;
    let timestamp_unix = clock.now_unix_secs();
    let transcript = client_hello_transcript(
        &descriptor.addr,
        &descriptor.service_id,
        descriptor.service_epoch,
        &client_id,
        &caller_id,
        &client_nonce,
        timestamp_unix,
        &offer,
    )?;
    let secret = descriptor.shared_secret_bytes()?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let client_proof_hex = hex::encode(hmac::sign(&key, &transcript).as_ref());

    Ok(HandshakeRequest {
        service_id: descriptor.service_id.clone(),
        service_epoch: descriptor.service_epoch,
        client_id,
        caller_id,
        client_nonce,
        timestamp_unix,
        offer,
        client_proof_hex,
    })
}

/// Mutually authenticated session state established by a completed handshake.
#[derive(Clone)]
pub struct AuthenticatedSession {
    /// Negotiated session identifier.
    pub session_id: String,
    /// Authenticated service instance identifier.
    pub service_id: String,
    /// Authenticated service fencing epoch.
    pub service_epoch: u64,
    /// Bound client identifier.
    pub client_id: String,
    /// Pinned caller / actor identifier for this session (cannot be relabeled mid-session).
    pub caller_id: String,
    /// Negotiated protocol version and capabilities.
    pub contract: NegotiatedContract,
    /// Derived HKDF-SHA256 per-session MAC key.
    pub key: SessionAuthKey,
    /// Unix timestamp when this session was established.
    pub established_at_unix: u64,
}

impl fmt::Debug for AuthenticatedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedSession")
            .field("session_id", &self.session_id)
            .field("service_id", &self.service_id)
            .field("service_epoch", &self.service_epoch)
            .field("client_id", &self.client_id)
            .field("caller_id", &self.caller_id)
            .field("contract", &self.contract)
            .field("established_at_unix", &self.established_at_unix)
            .finish_non_exhaustive()
    }
}

/// Verify a [`HandshakeRequest`] on the service side, negotiate protocol/capabilities,
/// and emit a mutually signed [`HandshakeResponse`] + [`AuthenticatedSession`].
pub fn accept_handshake(
    identity: &ServiceIdentity,
    service_offer: &NegotiationOffer,
    request: &HandshakeRequest,
    clock: &dyn LifecycleClock,
    replay_window: &NonceReplayWindow,
) -> WorkspaceResult<(HandshakeResponse, AuthenticatedSession)> {
    service_offer.validate()?;
    request.offer.validate()?;
    let desc = identity.descriptor();
    if request.service_id != desc.service_id {
        return Err(WorkspaceError::stale_state(format!(
            "Handshake targets stale serviceId '{}' (active serviceId is '{}')",
            request.service_id, desc.service_id
        ))
        .with_next_step("Re-discover service.json and reconnect to the current service instance.")
        .with_details(json!({
            "kind": "stale_service_id",
            "requestedServiceId": request.service_id,
            "activeServiceId": desc.service_id,
        })));
    }
    if request.service_epoch != desc.service_epoch {
        return Err(WorkspaceError::stale_state(format!(
            "Handshake targets stale serviceEpoch {} (active epoch is {})",
            request.service_epoch, desc.service_epoch
        ))
        .with_next_step("Re-discover service.json and reconnect using the active fencing epoch.")
        .with_details(json!({
            "kind": "stale_service_epoch",
            "requestedEpoch": request.service_epoch,
            "activeEpoch": desc.service_epoch,
        })));
    }
    if request.client_id.trim().is_empty()
        || request.client_id.len() > 128
        || request.client_id.chars().any(char::is_control)
        || request.client_id.trim() != request.client_id
    {
        return Err(WorkspaceError::permission_denied("Malformed clientId in handshake"));
    }
    if request.caller_id.trim().is_empty()
        || request.caller_id.len() > 128
        || request.caller_id.chars().any(char::is_control)
        || request.caller_id.trim() != request.caller_id
    {
        return Err(WorkspaceError::permission_denied("Malformed callerId in handshake"));
    }
    let _ = validate_hex_token("clientNonce", &request.client_nonce, 16)?;
    let client_proof = validate_hex_token("clientProofHex", &request.client_proof_hex, 32)?;

    let transcript = client_hello_transcript(
        &desc.addr,
        &desc.service_id,
        desc.service_epoch,
        &request.client_id,
        &request.caller_id,
        &request.client_nonce,
        request.timestamp_unix,
        &request.offer,
    )?;
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, identity.shared_secret_bytes());
    hmac::verify(&hmac_key, &transcript, &client_proof).map_err(|_| {
        WorkspaceError::permission_denied(
            "Client handshake authentication failed; unauthorized local client denied",
        )
        .with_details(json!({ "kind": "client_auth_denied" }))
    })?;

    replay_window.check_and_record(
        "handshake",
        &request.client_nonce,
        request.timestamp_unix,
        clock,
    )?;

    let contract = super::protocol::negotiate_contract(&request.offer, service_offer)?;
    let session_id = format!("sess_{}", random_hex(16)?);
    let server_nonce = random_hex(16)?;
    let now = clock.now_unix_secs();

    let server_transcript = server_hello_transcript(
        &desc.addr,
        &desc.service_id,
        desc.service_epoch,
        &session_id,
        &request.client_id,
        &request.caller_id,
        &request.client_nonce,
        &server_nonce,
        now,
        &contract,
    )?;
    let server_proof_hex = hex::encode(hmac::sign(&hmac_key, &server_transcript).as_ref());
    let server_signature_b64 = identity.sign_service_bytes(&server_transcript)?;

    let key = SessionAuthKey::derive(
        identity.shared_secret_bytes(),
        &desc.service_id,
        desc.service_epoch,
        &session_id,
        &request.client_nonce,
        &server_nonce,
    )?;

    let session = AuthenticatedSession {
        session_id: session_id.clone(),
        service_id: desc.service_id.clone(),
        service_epoch: desc.service_epoch,
        client_id: request.client_id.clone(),
        caller_id: request.caller_id.clone(),
        contract: contract.clone(),
        key,
        established_at_unix: now,
    };

    let response = HandshakeResponse {
        service_id: desc.service_id.clone(),
        service_epoch: desc.service_epoch,
        session_id,
        client_id: request.client_id.clone(),
        caller_id: request.caller_id.clone(),
        client_nonce: request.client_nonce.clone(),
        server_nonce,
        timestamp_unix: now,
        contract,
        server_proof_hex,
        server_signature_b64,
    };

    Ok((response, session))
}

/// Verify a service's [`HandshakeResponse`] on the client side and derive [`AuthenticatedSession`].
///
/// Rejects spoofed endpoints, stale service instances, replayed challenges, invalid ML-DSA-87
/// signatures, and protocol/capability mismatches fail-closed.
pub fn verify_handshake_response(
    descriptor: &ServiceEndpointDescriptor,
    request: &HandshakeRequest,
    response: &HandshakeResponse,
    clock: &dyn LifecycleClock,
) -> WorkspaceResult<AuthenticatedSession> {
    descriptor.validate()?;
    if response.service_id != descriptor.service_id
        || response.service_epoch != descriptor.service_epoch
    {
        return Err(WorkspaceError::permission_denied(format!(
            "Spoofed or stale service handshake identity: expected ({}, epoch {}), got ({}, epoch {})",
            descriptor.service_id,
            descriptor.service_epoch,
            response.service_id,
            response.service_epoch
        ))
        .with_next_step("Inspect `ket service status` and verify no stale or spoofed listener occupies the port.")
        .with_details(json!({
            "kind": "spoofed_service_identity",
            "expectedServiceId": descriptor.service_id,
            "actualServiceId": response.service_id,
            "expectedEpoch": descriptor.service_epoch,
            "actualEpoch": response.service_epoch,
        })));
    }
    if response.client_id != request.client_id
        || response.caller_id != request.caller_id
        || response.client_nonce != request.client_nonce
    {
        return Err(WorkspaceError::permission_denied(
            "Service handshake response did not echo client identity, caller identity, and challenge nonce",
        )
        .with_details(json!({ "kind": "handshake_challenge_mismatch" })));
    }
    let _ = validate_hex_token("serverNonce", &response.server_nonce, 16)?;
    let now = clock.now_unix_secs();
    if now.abs_diff(response.timestamp_unix) > DEFAULT_REPLAY_WINDOW_SECS {
        return Err(WorkspaceError::permission_denied(format!(
            "Service handshake timestamp {} outside replay window (±{}s from {now})",
            response.timestamp_unix, DEFAULT_REPLAY_WINDOW_SECS
        ))
        .with_details(json!({ "kind": "stale_handshake_timestamp" })));
    }

    let server_transcript = server_hello_transcript(
        &descriptor.addr,
        &descriptor.service_id,
        descriptor.service_epoch,
        &response.session_id,
        &response.client_id,
        &response.caller_id,
        &response.client_nonce,
        &response.server_nonce,
        response.timestamp_unix,
        &response.contract,
    )?;

    let secret = descriptor.shared_secret_bytes()?;
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
    let server_proof = validate_hex_token("serverProofHex", &response.server_proof_hex, 32)?;
    hmac::verify(&hmac_key, &server_transcript, &server_proof).map_err(|_| {
        WorkspaceError::permission_denied(
            "Service handshake HMAC proof failed; refusing to trust unauthenticated endpoint",
        )
        .with_next_step("Inspect `ket service status` or restart the service (`ket service restart`).")
        .with_details(json!({ "kind": "spoofed_service_hmac" }))
    })?;

    if !descriptor
        .service_public_key
        .verify_bytes(&server_transcript, &response.server_signature_b64)
    {
        return Err(WorkspaceError::permission_denied(
            "Service handshake ML-DSA-87 signature failed; endpoint identity mismatch",
        )
        .with_next_step("Verify no spoofed local process is intercepting the service port.")
        .with_details(json!({ "kind": "spoofed_service_signature" })));
    }

    response.contract.verify_against_client_offer(&request.offer)?;

    let key = SessionAuthKey::derive(
        &secret,
        &descriptor.service_id,
        descriptor.service_epoch,
        &response.session_id,
        &request.client_nonce,
        &response.server_nonce,
    )?;

    Ok(AuthenticatedSession {
        session_id: response.session_id.clone(),
        service_id: descriptor.service_id.clone(),
        service_epoch: descriptor.service_epoch,
        client_id: request.client_id.clone(),
        caller_id: request.caller_id.clone(),
        contract: response.contract.clone(),
        key,
        established_at_unix: now,
    })
}
