//! Timeout-bounded HTTPS/HTTP preview webhook dispatcher with retries and HMAC-SHA256 signing.
use hmac::{Hmac, Mac};
use ket_core::{PreviewDeployEvent, PreviewDeployHook};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct WebhookConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub max_attempts: usize,
    pub initial_backoff: Duration,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            max_attempts: 3,
            initial_backoff: Duration::from_millis(100),
        }
    }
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

/// Issue #9 & #52: Vendor-neutral HTTPS/HTTP Preview Deploy Webhook dispatcher.
#[derive(Debug)]
pub struct HttpPreviewWebhookHook {
    pub urls: Arc<Mutex<Vec<String>>>,
    pub secrets: Arc<Mutex<BTreeMap<String, String>>>,
    pub config: WebhookConfig,
}

impl HttpPreviewWebhookHook {
    pub fn new(
        urls: Arc<Mutex<Vec<String>>>,
        secrets: Arc<Mutex<BTreeMap<String, String>>>,
    ) -> Self {
        Self {
            urls,
            secrets,
            config: WebhookConfig::default(),
        }
    }
}

impl PreviewDeployHook for HttpPreviewWebhookHook {
    fn on_preview_event(&self, event: &PreviewDeployEvent) {
        let urls = self.urls.lock().unwrap().clone();
        if urls.is_empty() {
            return;
        }
        let secrets = self.secrets.lock().unwrap().clone();
        let fallback_secret = std::env::var("KET_WEBHOOK_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let Ok(body) = serde_json::to_vec(event) else {
            return;
        };
        let event_kind = serde_json::to_value(&event.kind)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_else(|| "preview".to_string());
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
