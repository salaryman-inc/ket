//! Timeout-bounded HTTPS/HTTP proposal webhook dispatcher with HMAC-SHA256 signing
//! and a durable transactional outbox (`.ket/webhook_outbox.json`).

use crate::write_atomic;
use hmac::{Hmac, Mac};
use ket_core::{KetEvent, ProposalEvent, ProposalHook, RedactionRegistry};
use ket_crypto::persistence::ensure_directory;
use ket_crypto::schema;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Filename inside `.ket/` storing durable transactional webhook outbox entries.
pub(crate) const WEBHOOK_OUTBOX_FILE: &str = "webhook_outbox.json";
const WEBHOOK_OUTBOX_LOCK_FILE: &str = "webhook_outbox.lock";
const MAX_OUTBOX_DELIVERED_HISTORY: usize = 256;
const MAX_OUTBOX_TOTAL_ENTRIES: usize = 512;
const MAX_OUTBOX_BACKOFF_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_attempts: usize,
    pub initial_backoff: Duration,
    pub outbox_max_attempts: u32,
    pub outbox_base_backoff_secs: u64,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
            outbox_max_attempts: 5,
            outbox_base_backoff_secs: 2,
        }
    }
}

/// Delivery lifecycle state for a durable webhook outbox entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookOutboxStatus {
    Pending,
    Delivered,
    DeadLetter,
}

/// Durable outbound proposal webhook record persisted atomically with the workspace commit.
///
/// Signing secrets are never persisted in outbox entries; they are resolved at dispatch time
/// from in-memory configuration or `KET_WEBHOOK_SECRET`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookOutboxEntry {
    pub id: String,
    pub url: String,
    pub event_kind: String,
    pub payload_json: String,
    pub created_at_unix: u64,
    pub attempts: u32,
    pub max_attempts: u32,
    pub next_attempt_at_unix: u64,
    pub status: WebhookOutboxStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered_at_unix: Option<u64>,
}

/// Persisted durable webhook outbox stored at `.ket/webhook_outbox.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookOutbox {
    #[serde(default)]
    pub last_seq: u64,
    #[serde(default)]
    pub entries: Vec<WebhookOutboxEntry>,
}

/// Summary returned by flushing pending entries in the durable webhook outbox.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookFlushReport {
    pub attempted: usize,
    pub delivered: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub remaining_pending: usize,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn random_entry_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| format!("Failed to generate webhook outbox ID: {e}"))?;
    Ok(format!("wh_{}", hex::encode(bytes)))
}

pub(crate) struct OutboxLock {
    _file: File,
}

impl OutboxLock {
    fn acquire(ket_dir: &Path) -> Result<Self, String> {
        ensure_directory(ket_dir)?;
        let path = ket_dir.join(WEBHOOK_OUTBOX_LOCK_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("Open {}: {e}", path.display()))?;
        let start = Instant::now();
        let timeout = Duration::from_secs(10);
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(TryLockError::WouldBlock) if start.elapsed() < timeout => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(TryLockError::WouldBlock) => {
                    return Err(format!("Timed out waiting for {}", path.display()));
                }
                Err(TryLockError::Error(e)) => {
                    return Err(format!("Lock {}: {e}", path.display()));
                }
            }
        }
    }
}

fn redact_payload_json(raw: &str, redaction: &RedactionRegistry) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(mut val) => {
            redaction.redact_json_value(&mut val);
            serde_json::to_string(&val).unwrap_or_else(|_| redaction.redact_text(raw))
        }
        Err(_) => redaction.redact_text(raw),
    }
}

impl WebhookOutbox {
    /// Append one pending outbox entry per `(event, url)` pair with pattern redaction applied.
    pub fn enqueue_events(
        &mut self,
        events: &[ProposalEvent],
        urls: &[String],
        now_unix: u64,
        max_attempts: u32,
    ) -> Result<usize, String> {
        self.enqueue_events_redacted(
            events,
            urls,
            now_unix,
            max_attempts,
            &RedactionRegistry::default(),
        )
    }

    /// Append one pending outbox entry per `(event, url)` pair after sanitizing every payload
    /// field through `redaction` so plaintext secrets and `OpaqueScope` identifiers never enter
    /// `.ket/webhook_outbox.json`.
    pub fn enqueue_events_redacted(
        &mut self,
        events: &[ProposalEvent],
        urls: &[String],
        now_unix: u64,
        max_attempts: u32,
        redaction: &RedactionRegistry,
    ) -> Result<usize, String> {
        let payloads = events
            .iter()
            .map(|event| {
                serde_json::to_value(event)
                    .map(|payload| (event.kind.as_event_name(), payload))
                    .map_err(|e| format!("Serialize webhook event: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.enqueue_payloads(&payloads, urls, now_unix, max_attempts, redaction)
    }

    fn enqueue_payloads(
        &mut self,
        events: &[(&str, serde_json::Value)],
        urls: &[String],
        now_unix: u64,
        max_attempts: u32,
        redaction: &RedactionRegistry,
    ) -> Result<usize, String> {
        if events.is_empty() || urls.is_empty() {
            return Ok(0);
        }
        let mut added = 0usize;
        let max_attempts = max_attempts.max(1);
        for (kind, payload) in events {
            self.last_seq = self.last_seq.saturating_add(1);
            let seq = self.last_seq;
            let envelope =
                KetEvent::new(seq, *kind, "local", payload.clone()).with_timestamp(now_unix);
            let mut value = serde_json::to_value(&envelope)
                .map_err(|e| format!("Serialize webhook event envelope: {e}"))?;
            redaction.redact_json_value(&mut value);
            let payload_json = serde_json::to_string(&value)
                .map_err(|e| format!("Serialize redacted webhook event: {e}"))?;
            let event_kind = redaction.redact_text(&envelope.event_type);
            for url in urls {
                self.entries.push(WebhookOutboxEntry {
                    id: random_entry_id()?,
                    url: url.clone(),
                    event_kind: event_kind.clone(),
                    payload_json: payload_json.clone(),
                    created_at_unix: now_unix,
                    attempts: 0,
                    max_attempts,
                    next_attempt_at_unix: now_unix,
                    status: WebhookOutboxStatus::Pending,
                    last_error: None,
                    last_status_code: None,
                    delivered_at_unix: None,
                });
                added += 1;
            }
        }
        self.prune();
        Ok(added)
    }

    pub fn pending_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == WebhookOutboxStatus::Pending)
            .count()
    }

    pub fn delivered_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == WebhookOutboxStatus::Delivered)
            .count()
    }

    pub fn dead_letter_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|e| e.status == WebhookOutboxStatus::DeadLetter)
            .count()
    }

    /// Keep outbox size bounded while preserving all `Pending` entries first.
    pub fn prune(&mut self) {
        let mut delivered_seen = 0usize;
        let mut keep = vec![true; self.entries.len()];
        for idx in (0..self.entries.len()).rev() {
            if self.entries[idx].status == WebhookOutboxStatus::Delivered {
                delivered_seen += 1;
                if delivered_seen > MAX_OUTBOX_DELIVERED_HISTORY {
                    keep[idx] = false;
                }
            }
        }
        let mut idx = 0usize;
        self.entries.retain(|_| {
            let k = keep[idx];
            idx += 1;
            k
        });
        if self.entries.len() > MAX_OUTBOX_TOTAL_ENTRIES {
            let mut excess = self.entries.len() - MAX_OUTBOX_TOTAL_ENTRIES;
            self.entries.retain(|entry| {
                if excess > 0 && entry.status != WebhookOutboxStatus::Pending {
                    excess -= 1;
                    false
                } else {
                    true
                }
            });
            if self.entries.len() > MAX_OUTBOX_TOTAL_ENTRIES {
                let drain = self.entries.len() - MAX_OUTBOX_TOTAL_ENTRIES;
                self.entries.drain(0..drain);
            }
        }
    }
}

/// Load `.ket/webhook_outbox.json` from disk (returns empty outbox when absent).
pub fn load_webhook_outbox(ket_dir: &Path) -> Result<WebhookOutbox, String> {
    let path = ket_dir.join(WEBHOOK_OUTBOX_FILE);
    match fs::read(&path) {
        Ok(raw) => schema::decode(&raw).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(WebhookOutbox::default()),
        Err(e) => Err(format!("Read {}: {e}", path.display())),
    }
}

/// Read the current disk outbox under the outbox lock, enqueue staged events, and return
/// the held lock plus schema-encoded JSON string ready to embed into a workspace
/// [`crate::transaction::Transaction`]. The caller holds the lock across `Transaction::commit`
/// so concurrent background outbox flushes cannot race with newly committed entries.
pub(crate) fn stage_outbox_for_transaction(
    ket_dir: &Path,
    staged_events: &[ProposalEvent],
    urls: &[String],
    escalations: &[serde_json::Value],
    resolver_urls: &[String],
    config: &WebhookConfig,
    redaction: &RedactionRegistry,
) -> Result<Option<(OutboxLock, String, usize)>, String> {
    if (staged_events.is_empty() || urls.is_empty())
        && (escalations.is_empty() || resolver_urls.is_empty())
    {
        return Ok(None);
    }
    let guard = OutboxLock::acquire(ket_dir)?;
    let mut outbox = load_webhook_outbox(ket_dir)?;
    let added = outbox.enqueue_events_redacted(
        staged_events,
        urls,
        unix_now_secs(),
        config.outbox_max_attempts,
        redaction,
    )?;
    let payloads: Vec<_> = escalations
        .iter()
        .cloned()
        .map(|p| (ket_core::event_types::SUPERPOSITION_ESCALATED, p))
        .collect();
    let added = added
        + outbox.enqueue_payloads(
            &payloads,
            resolver_urls,
            unix_now_secs(),
            config.outbox_max_attempts,
            redaction,
        )?;
    if added == 0 {
        return Ok(None);
    }
    let encoded = schema::encode(&outbox)?;
    Ok(Some((guard, encoded, added)))
}

/// Deliver due pending webhook outbox entries outside the workspace lock, applying default
/// secret-pattern redaction before HTTP delivery and error persistence.
pub fn flush_webhook_outbox(
    ket_dir: &Path,
    secrets: &BTreeMap<String, String>,
    config: &WebhookConfig,
    force: bool,
) -> Result<WebhookFlushReport, String> {
    flush_webhook_outbox_redacted(
        ket_dir,
        secrets,
        config,
        force,
        &RedactionRegistry::default(),
    )
}

/// Deliver due pending webhook outbox entries outside the workspace lock, sanitizing outbound
/// payloads and persisted error diagnostics through `redaction`.
pub fn flush_webhook_outbox_redacted(
    ket_dir: &Path,
    secrets: &BTreeMap<String, String>,
    config: &WebhookConfig,
    force: bool,
    redaction: &RedactionRegistry,
) -> Result<WebhookFlushReport, String> {
    let now = unix_now_secs();
    let in_flight_lease_secs = config.request_timeout.as_secs().max(5);
    let due_entries: Vec<WebhookOutboxEntry> = {
        let _guard = OutboxLock::acquire(ket_dir)?;
        let mut outbox = load_webhook_outbox(ket_dir)?;
        let mut claimed = Vec::new();
        for entry in &mut outbox.entries {
            if entry.status == WebhookOutboxStatus::Pending
                && (force || entry.next_attempt_at_unix <= now)
            {
                entry.next_attempt_at_unix = now.saturating_add(in_flight_lease_secs);
                claimed.push(entry.clone());
            }
        }
        if !claimed.is_empty() {
            let encoded = schema::encode(&outbox)?;
            write_atomic(&ket_dir.join(WEBHOOK_OUTBOX_FILE), encoded.as_bytes())?;
        }
        claimed
    };

    if due_entries.is_empty() {
        let remaining_pending = load_webhook_outbox(ket_dir)?.pending_count();
        return Ok(WebhookFlushReport {
            remaining_pending,
            ..WebhookFlushReport::default()
        });
    }

    let fallback_secret = std::env::var("KET_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let single_attempt_cfg = WebhookConfig {
        max_attempts: 1,
        ..config.clone()
    };

    let mut outcomes: BTreeMap<String, Result<u16, String>> = BTreeMap::new();
    for entry in &due_entries {
        let secret = secrets
            .get(&entry.url)
            .cloned()
            .or_else(|| fallback_secret.clone());
        let sanitized_payload = redact_payload_json(&entry.payload_json, redaction);
        let sanitized_kind = redaction.redact_text(&entry.event_kind);
        let res = deliver_webhook_json(
            &entry.url,
            &sanitized_kind,
            sanitized_payload.as_bytes(),
            secret.as_deref(),
            &single_attempt_cfg,
        )
        .map_err(|err| redaction.redact_text(&err));
        outcomes.insert(entry.id.clone(), res);
    }

    let finished_at = unix_now_secs();
    let mut report = WebhookFlushReport {
        attempted: due_entries.len(),
        ..WebhookFlushReport::default()
    };

    {
        let _guard = OutboxLock::acquire(ket_dir)?;
        let mut outbox = load_webhook_outbox(ket_dir)?;
        for entry in &mut outbox.entries {
            let Some(outcome) = outcomes.get(&entry.id) else {
                continue;
            };
            if entry.status != WebhookOutboxStatus::Pending {
                continue;
            }
            entry.attempts = entry.attempts.saturating_add(1);
            match outcome {
                Ok(status) => {
                    entry.status = WebhookOutboxStatus::Delivered;
                    entry.last_status_code = Some(*status);
                    entry.last_error = None;
                    entry.delivered_at_unix = Some(finished_at);
                    report.delivered += 1;
                }
                Err(err) => {
                    entry.last_error = Some(redaction.redact_text(err));
                    if entry.attempts >= entry.max_attempts {
                        entry.status = WebhookOutboxStatus::DeadLetter;
                        report.dead_lettered += 1;
                    } else {
                        let shift = entry.attempts.saturating_sub(1).min(8);
                        let backoff = config
                            .outbox_base_backoff_secs
                            .saturating_mul(1u64 << shift)
                            .min(MAX_OUTBOX_BACKOFF_SECS);
                        entry.next_attempt_at_unix = finished_at.saturating_add(backoff);
                        report.retried += 1;
                    }
                }
            }
        }
        outbox.prune();
        report.remaining_pending = outbox.pending_count();
        let encoded = schema::encode(&outbox)?;
        write_atomic(&ket_dir.join(WEBHOOK_OUTBOX_FILE), encoded.as_bytes())?;
    }

    Ok(report)
}

/// Spawn a non-blocking background thread to dispatch due pending outbox entries post-commit.
pub(crate) fn spawn_outbox_flush(
    ket_dir: PathBuf,
    secrets: Arc<Mutex<BTreeMap<String, String>>>,
    config: WebhookConfig,
    redaction: Arc<Mutex<RedactionRegistry>>,
) {
    let _ = thread::Builder::new()
        .name("ket-webhook-outbox".into())
        .spawn(move || {
            let secret_snapshot = secrets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let redaction_snapshot = redaction
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let _ = flush_webhook_outbox_redacted(
                &ket_dir,
                &secret_snapshot,
                &config,
                false,
                &redaction_snapshot,
            );
        });
}

/// Compute `X-Ket-Signature` (`sha256=<hex>`) over raw JSON webhook body bytes.
pub fn compute_webhook_signature(secret: &str, body: &[u8]) -> Result<String, String> {
    if secret.is_empty() {
        return Err("Webhook signing secret cannot be empty".into());
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(|e| e.to_string())?;
    mac.update(body);
    Ok(format!("sha256={}", hex::encode(mac.finalize().into_bytes())))
}

/// Constant-time verification for an `X-Ket-Signature` (`sha256=<hex>`) header.
pub fn verify_webhook_signature(secret: &str, body: &[u8], signature_header: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(sig_hex) = signature_header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Deliver one webhook JSON payload over `https://` or `http://` with bounded timeout,
/// exponential-backoff retries on transport/5xx/429 errors, and optional HMAC-SHA256 signing.
pub fn deliver_webhook_json(
    url: &str,
    event_kind: &str,
    body: &[u8],
    secret: Option<&str>,
    config: &WebhookConfig,
) -> Result<u16, String> {
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err("Webhook URL must use https:// or http://".into());
    }
    let signature = match secret {
        Some(secret) => Some(compute_webhook_signature(secret, body)?),
        None => None,
    };
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_connect(Some(config.connect_timeout))
        .timeout_global(Some(config.request_timeout))
        .build()
        .into();

    let attempts = config.max_attempts.max(1);
    let mut last_err = String::new();
    for attempt in 0..attempts {
        let mut req = agent
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Ket-Event", event_kind);
        if let Some(ref sig) = signature {
            req = req.header("X-Ket-Signature", sig);
        }
        match req.send(body) {
            Ok(resp) => {
                let status = resp.status().as_u16();
                if (200..300).contains(&status) {
                    return Ok(status);
                }
                let retryable = status == 429 || status >= 500;
                last_err = format!("Webhook {url} returned HTTP {status}");
                if !retryable || attempt + 1 == attempts {
                    return Err(last_err);
                }
            }
            Err(err) => {
                last_err = format!("Webhook {url} delivery error: {err}");
                if attempt + 1 == attempts {
                    return Err(last_err);
                }
            }
        }
        let shift = u32::try_from(attempt).unwrap_or(10).min(10);
        let delay = config
            .initial_backoff
            .saturating_mul(1u32.checked_shl(shift).unwrap_or(1024));
        thread::sleep(delay);
    }
    Err(last_err)
}

/// Staging hook that captures proposal lifecycle events during a transaction without performing
/// any network I/O before commit succeeds.
#[derive(Debug)]
pub(crate) struct StagingProposalWebhookHook {
    pub(crate) staged: Arc<Mutex<Vec<ProposalEvent>>>,
}

impl StagingProposalWebhookHook {
    pub(crate) const fn new(staged: Arc<Mutex<Vec<ProposalEvent>>>) -> Self {
        Self { staged }
    }
}

impl ProposalHook for StagingProposalWebhookHook {
    fn on_proposal_event(&self, event: &ProposalEvent) {
        self.staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event.clone());
    }
}

/// Vendor-neutral HTTPS/HTTP Proposal Lifecycle Webhook dispatcher.
#[derive(Debug)]
pub struct HttpProposalWebhookHook {
    pub urls: Arc<Mutex<Vec<String>>>,
    pub secrets: Arc<Mutex<BTreeMap<String, String>>>,
    pub config: WebhookConfig,
    next_seq: Arc<AtomicU64>,
}

impl HttpProposalWebhookHook {
    pub fn new(
        urls: Arc<Mutex<Vec<String>>>,
        secrets: Arc<Mutex<BTreeMap<String, String>>>,
    ) -> Self {
        Self {
            urls,
            secrets,
            config: WebhookConfig::default(),
            next_seq: Arc::new(AtomicU64::new(1)),
        }
    }
}

impl ProposalHook for HttpProposalWebhookHook {
    fn on_proposal_event(&self, event: &ProposalEvent) {
        let urls = self
            .urls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if urls.is_empty() {
            return;
        }
        let secrets = self
            .secrets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let fallback_secret = std::env::var("KET_WEBHOOK_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let Ok(payload) = serde_json::to_value(event) else {
            return;
        };
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let envelope = KetEvent::new(seq, event.kind.as_event_name(), "local", payload);
        let Ok(mut val) = serde_json::to_value(&envelope) else {
            return;
        };
        let redaction = RedactionRegistry::default();
        redaction.redact_json_value(&mut val);
        let Ok(body) = serde_json::to_vec(&val) else {
            return;
        };
        let event_kind = envelope.event_type;
        let config = self.config.clone();
        let _ = thread::Builder::new()
            .name("ket-webhook".into())
            .spawn(move || {
                for url in urls {
                    let secret = secrets
                        .get(&url)
                        .cloned()
                        .or_else(|| fallback_secret.clone());
                    let _ = deliver_webhook_json(
                        &url,
                        &event_kind,
                        &body,
                        secret.as_deref(),
                        &config,
                    );
                }
            });
    }
}
