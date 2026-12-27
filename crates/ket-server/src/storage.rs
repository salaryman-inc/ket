//! Pluggable object and metadata storage abstractions for `ket-server`.
//!
//! Provides:
//! - [`ObjectStore`] trait with durable [`LocalFsObjectStore`] (atomic writes + file locks)
//!   and an S3-compatible HTTP adapter ([`S3ObjectStore`]) with AWS `SigV4` request signing.
//! - [`MetadataStore`] trait with durable [`LocalJsonMetadataStore`] and a relational
//!   table-oriented [`StructuredSqlMetadataStore`] adapter ([`SqlTableBackend`]) so
//!   SQLite/Postgres deployments plug in directly without changing server core logic.

use hmac::{Hmac, Mac};
use ket_core::PersistedEnvState;
use ket_crypto::persistence::{ensure_directory, write_atomic, WorkspaceLock};
use ket_crypto::{
    LmsReleaseAttestation, OrgCapabilityPolicy, ReleaseTrustRoot, RepoCapabilityOverride,
    ShortLivedCert, SignedCrl,
};
use ket_daemon::remote::{SyncHead, SyncInventory};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Storage layer error type.
#[derive(Debug, Error)]
pub enum StorageError {
    #[error("invalid storage identifier: {0}")]
    InvalidIdentifier(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("serialization error: {0}")]
    Codec(String),
    #[error("remote object store error: {0}")]
    Remote(String),
}

/// Escape character used in SQL `LIKE ... ESCAPE '\'` prefix queries.
pub const SQL_LIKE_ESCAPE_CHAR: char = '\\';

/// Escape SQL `LIKE` wildcard metacharacters (`\`, `%`, `_`) using `\` so they match literally
/// with `ESCAPE '\'`.
pub fn escape_sql_like_literal(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push(SQL_LIKE_ESCAPE_CHAR);
        }
        escaped.push(ch);
    }
    escaped
}

/// Build an escaped SQL `LIKE` prefix pattern (`<escaped>%`) for use with `ESCAPE '\'`.
pub fn sql_like_prefix_pattern(prefix: &str) -> String {
    format!("{}%", escape_sql_like_literal(prefix))
}

/// Build a SQL `LIKE` predicate clause with explicit `ESCAPE '\'`.
pub fn sql_like_prefix_clause(column: &str) -> String {
    format!("{column} LIKE ? ESCAPE '\\'")
}

/// Evaluate a SQL `LIKE` pattern with an explicit `ESCAPE` character.
pub fn matches_sql_like(value: &str, pattern: &str, escape: char) -> bool {
    #[derive(Clone, Copy)]
    enum Token {
        AnySeq,
        AnyOne,
        Lit(char),
    }
    let mut tokens = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        if c == escape {
            if let Some(escaped) = chars.next() {
                tokens.push(Token::Lit(escaped));
            } else {
                tokens.push(Token::Lit(c));
            }
        } else if c == '%' {
            if !matches!(tokens.last(), Some(Token::AnySeq)) {
                tokens.push(Token::AnySeq);
            }
        } else if c == '_' {
            tokens.push(Token::AnyOne);
        } else {
            tokens.push(Token::Lit(c));
        }
    }
    let chars_v: Vec<char> = value.chars().collect();
    let mut dp = vec![false; chars_v.len() + 1];
    dp[0] = true;
    for token in tokens {
        let mut next = vec![false; chars_v.len() + 1];
        match token {
            Token::AnySeq => {
                let mut seen = false;
                for i in 0..=chars_v.len() {
                    seen |= dp[i];
                    next[i] = seen;
                }
            }
            Token::AnyOne => {
                for i in 0..chars_v.len() {
                    if dp[i] {
                        next[i + 1] = true;
                    }
                }
            }
            Token::Lit(ch) => {
                for i in 0..chars_v.len() {
                    if dp[i] && chars_v[i] == ch {
                        next[i + 1] = true;
                    }
                }
            }
        }
        dp = next;
    }
    dp[chars_v.len()]
}

fn object_shard(key: &str) -> String {
    key[..2.min(key.len())].replace('.', "_")
}

/// Validate a single tenant/key identifier segment against path traversal,
/// cross-platform case/trailing-dot collisions, and Windows reserved device names.
pub fn validate_identifier(value: &str, label: &str) -> Result<(), StorageError> {
    if value.is_empty()
        || value.len() > 128
        || matches!(value, "." | "..")
        || value.contains("..")
        || value.starts_with('.')
        || value.ends_with('.')
        || value.ends_with(' ')
        || !value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
        || ket_core::is_windows_reserved_device_name(value)
    {
        return Err(StorageError::InvalidIdentifier(format!(
            "invalid {label} '{value}'"
        )));
    }
    Ok(())
}

/// Validate a `<org>/<repo>` namespace string.
pub fn validate_namespace(namespace: &str) -> Result<(String, String), StorageError> {
    let Some((org, repo)) = namespace.split_once('/') else {
        return Err(StorageError::InvalidIdentifier(format!(
            "expected '<org>/<repo>' namespace, got '{namespace}'"
        )));
    };
    validate_identifier(org, "org")?;
    validate_identifier(repo, "repo")?;
    Ok((org.to_string(), repo.to_string()))
}

/// Pluggable content-addressed object store for blobs, patches, checkpoints, and manifests.
pub trait ObjectStore: Send + Sync + fmt::Debug {
    /// Store `bytes` under `(namespace, key)`. Returns `true` if newly written, `false` if already present.
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError>;

    /// Retrieve raw bytes for `(namespace, key)` if present.
    fn get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError>;

    /// Check whether `(namespace, key)` exists.
    fn has_object(&self, namespace: &str, key: &str) -> Result<bool, StorageError>;

    /// List object keys matching `prefix` inside `namespace`.
    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError>;

    /// Delete `(namespace, key)` if present.
    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError>;
}

/// Durable local filesystem [`ObjectStore`] using atomic temp-file writes and workspace locking.
#[derive(Debug, Clone)]
pub struct LocalFsObjectStore {
    root: PathBuf,
}

impl LocalFsObjectStore {
    /// Open or create a local filesystem object store at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root = root.as_ref().to_path_buf();
        ensure_directory(&root).map_err(StorageError::Io)?;
        Ok(Self { root })
    }

    fn object_path(&self, namespace: &str, key: &str) -> Result<PathBuf, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_identifier(key, "object key")?;
        let shard = object_shard(key);
        Ok(self
            .root
            .join("namespaces")
            .join(org)
            .join(repo)
            .join("objects")
            .join(shard)
            .join(key))
    }

    fn namespace_objects_dir(&self, namespace: &str) -> Result<PathBuf, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        Ok(self
            .root
            .join("namespaces")
            .join(org)
            .join(repo)
            .join("objects"))
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError> {
        let path = self.object_path(namespace, key)?;
        let _lock = WorkspaceLock::acquire(&self.root).map_err(StorageError::Io)?;
        if path.try_exists().map_err(|e| StorageError::Io(e.to_string()))? {
            return Ok(false);
        }
        write_atomic(&path, bytes).map_err(StorageError::Io)?;
        Ok(true)
    }

    fn get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let path = self.object_path(namespace, key)?;
        match fs::read(&path) {
            Ok(data) => Ok(Some(data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn has_object(&self, namespace: &str, key: &str) -> Result<bool, StorageError> {
        let path = self.object_path(namespace, key)?;
        path.try_exists().map_err(|e| StorageError::Io(e.to_string()))
    }

    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError> {
        let dir = self.namespace_objects_dir(namespace)?;
        if !dir.try_exists().map_err(|e| StorageError::Io(e.to_string()))? {
            return Ok(Vec::new());
        }
        let mut keys = Vec::new();
        for shard in fs::read_dir(&dir).map_err(|e| StorageError::Io(e.to_string()))? {
            let shard = shard.map_err(|e| StorageError::Io(e.to_string()))?;
            if !shard
                .file_type()
                .map_err(|e| StorageError::Io(e.to_string()))?
                .is_dir()
            {
                continue;
            }
            for entry in fs::read_dir(shard.path()).map_err(|e| StorageError::Io(e.to_string()))? {
                let entry = entry.map_err(|e| StorageError::Io(e.to_string()))?;
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(prefix) {
                        keys.push(name.to_string());
                    }
                }
            }
        }
        keys.sort();
        Ok(keys)
    }

    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        let path = self.object_path(namespace, key)?;
        let _lock = WorkspaceLock::acquire(&self.root).map_err(StorageError::Io)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }
}

/// Configuration for an S3-compatible HTTP object store (AWS S3, `MinIO`, Cloudflare R2).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default)]
    pub prefix: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(default = "default_path_style")]
    pub path_style: bool,
}

const fn default_path_style() -> bool {
    true
}

impl fmt::Debug for S3Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("access_key_id", &self.access_key_id)
            .field("path_style", &self.path_style)
            .finish_non_exhaustive()
    }
}

/// S3-compatible HTTP [`ObjectStore`] using AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
#[derive(Debug, Clone)]
pub struct S3ObjectStore {
    config: S3Config,
    agent: ureq::Agent,
}

impl S3ObjectStore {
    /// Construct a new S3-compatible object store adapter.
    pub fn new(config: S3Config) -> Self {
        let agent_cfg = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .build();
        Self {
            config,
            agent: agent_cfg.into(),
        }
    }

    fn full_key(&self, namespace: &str, key: &str) -> Result<String, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_identifier(key, "object key")?;
        let trimmed = self.config.prefix.trim_matches('/');
        if trimmed.is_empty() {
            Ok(format!("{org}/{repo}/{key}"))
        } else {
            Ok(format!("{trimmed}/{org}/{repo}/{key}"))
        }
    }

    fn endpoint_host(&self) -> Result<String, StorageError> {
        let stripped = self
            .config
            .endpoint
            .strip_prefix("https://")
            .or_else(|| self.config.endpoint.strip_prefix("http://"))
            .ok_or_else(|| {
                StorageError::Remote(format!("Invalid S3 endpoint '{}'", self.config.endpoint))
            })?;
        Ok(stripped
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string())
    }

    fn build_url_and_uri(&self, object_key: &str) -> Result<(String, String, String), StorageError> {
        let base = self.config.endpoint.trim_end_matches('/');
        let host = self.endpoint_host()?;
        if self.config.path_style {
            let uri = format!("/{}/{}", self.config.bucket, object_key);
            Ok((format!("{base}{uri}"), uri, host))
        } else {
            let vhost = format!("{}.{host}", self.config.bucket);
            let scheme = if base.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            let uri = format!("/{object_key}");
            Ok((format!("{scheme}://{vhost}{uri}"), uri, vhost))
        }
    }

    /// Compute AWS Signature Version 4 headers for an S3 HTTP request.
    pub fn sign_sigv4_headers(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        host: &str,
        payload: &[u8],
        unix_secs: u64,
    ) -> Result<BTreeMap<String, String>, StorageError> {
        let (date_stamp, amz_date) = format_amz_timestamps(unix_secs);
        let payload_hash = hex::encode(Sha256::digest(payload));

        let mut canonical_headers_map = BTreeMap::new();
        canonical_headers_map.insert("host".to_string(), host.to_string());
        canonical_headers_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        canonical_headers_map.insert("x-amz-date".to_string(), amz_date.clone());
        if let Some(ref token) = self.config.session_token {
            canonical_headers_map.insert("x-amz-security-token".to_string(), token.clone());
        }

        let mut canonical_headers = String::new();
        let mut signed_headers_vec = Vec::new();
        for (k, v) in &canonical_headers_map {
            canonical_headers.push_str(k);
            canonical_headers.push(':');
            canonical_headers.push_str(v.trim());
            canonical_headers.push('\n');
            signed_headers_vec.push(k.as_str());
        }
        let signed_headers = signed_headers_vec.join(";");

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.config.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        )?;
        let k_region = hmac_sha256(&k_date, self.config.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"s3")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key_id
        );

        let mut out = BTreeMap::new();
        out.insert("Authorization".to_string(), authorization);
        out.insert("x-amz-date".to_string(), amz_date);
        out.insert("x-amz-content-sha256".to_string(), payload_hash);
        if let Some(ref token) = self.config.session_token {
            out.insert("x-amz-security-token".to_string(), token.clone());
        }
        Ok(out)
    }
}

impl ObjectStore for S3ObjectStore {
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError> {
        let full_key = self.full_key(namespace, key)?;
        let (url, uri, host) = self.build_url_and_uri(&full_key)?;
        let headers = self.sign_sigv4_headers("PUT", &uri, "", &host, bytes, unix_now())?;
        let mut req = self.agent.put(&url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let resp = req
            .header("Content-Type", "application/octet-stream")
            .send(bytes)
            .map_err(|e| StorageError::Remote(format!("S3 PUT {url}: {e}")))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            Ok(true)
        } else {
            Err(StorageError::Remote(format!(
                "S3 PUT {url} returned HTTP {status}"
            )))
        }
    }

    fn get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let full_key = self.full_key(namespace, key)?;
        let (url, uri, host) = self.build_url_and_uri(&full_key)?;
        let headers = self.sign_sigv4_headers("GET", &uri, "", &host, &[], unix_now())?;
        let mut req = self.agent.get(&url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let mut resp = req
            .call()
            .map_err(|e| StorageError::Remote(format!("S3 GET {url}: {e}")))?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            return Err(StorageError::Remote(format!(
                "S3 GET {url} returned HTTP {status}"
            )));
        }
        let bytes = resp
            .body_mut()
            .read_to_vec()
            .map_err(|e| StorageError::Remote(format!("S3 GET body {url}: {e}")))?;
        Ok(Some(bytes))
    }

    fn has_object(&self, namespace: &str, key: &str) -> Result<bool, StorageError> {
        let full_key = self.full_key(namespace, key)?;
        let (url, uri, host) = self.build_url_and_uri(&full_key)?;
        let headers = self.sign_sigv4_headers("HEAD", &uri, "", &host, &[], unix_now())?;
        let mut req = self.agent.head(&url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let resp = req
            .call()
            .map_err(|e| StorageError::Remote(format!("S3 HEAD {url}: {e}")))?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(false);
        }
        if (200..300).contains(&status) {
            return Ok(true);
        }
        Err(StorageError::Remote(format!(
            "S3 HEAD {url} returned HTTP {status}"
        )))
    }

    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        let trimmed = self.config.prefix.trim_matches('/');
        let full_prefix = if trimmed.is_empty() {
            format!("{org}/{repo}/{prefix}")
        } else {
            format!("{trimmed}/{org}/{repo}/{prefix}")
        };
        let encoded_prefix = percent_encode_query(&full_prefix);
        let query = format!("list-type=2&prefix={encoded_prefix}");
        let base = self.config.endpoint.trim_end_matches('/');
        let host = self.endpoint_host()?;
        let (url, uri, signed_host) = if self.config.path_style {
            let uri = format!("/{}", self.config.bucket);
            (format!("{base}{uri}?{query}"), uri, host)
        } else {
            let vhost = format!("{}.{host}", self.config.bucket);
            let scheme = if base.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            (format!("{scheme}://{vhost}/?{query}"), "/".to_string(), vhost)
        };
        let headers =
            self.sign_sigv4_headers("GET", &uri, &query, &signed_host, &[], unix_now())?;
        let mut req = self.agent.get(&url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let mut resp = req
            .call()
            .map_err(|e| StorageError::Remote(format!("S3 LIST {url}: {e}")))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(StorageError::Remote(format!(
                "S3 LIST {url} returned HTTP {status}"
            )));
        }
        let body = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| StorageError::Remote(format!("S3 LIST body: {e}")))?;
        let strip_base = if trimmed.is_empty() {
            format!("{org}/{repo}/")
        } else {
            format!("{trimmed}/{org}/{repo}/")
        };
        let mut out = Vec::new();
        let mut cursor = body.as_str();
        while let Some(start) = cursor.find("<Key>") {
            let after = &cursor[start + 5..];
            let Some(end) = after.find("</Key>") else {
                break;
            };
            let raw_key = &after[..end];
            if let Some(local) = raw_key.strip_prefix(&strip_base) {
                out.push(local.to_string());
            }
            cursor = &after[end + 6..];
        }
        out.sort();
        Ok(out)
    }

    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        let full_key = self.full_key(namespace, key)?;
        let (url, uri, host) = self.build_url_and_uri(&full_key)?;
        let headers = self.sign_sigv4_headers("DELETE", &uri, "", &host, &[], unix_now())?;
        let mut req = self.agent.delete(&url);
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let resp = req
            .call()
            .map_err(|e| StorageError::Remote(format!("S3 DELETE {url}: {e}")))?;
        let status = resp.status().as_u16();
        if status == 404 || (200..300).contains(&status) {
            Ok(())
        } else {
            Err(StorageError::Remote(format!(
                "S3 DELETE {url} returned HTTP {status}"
            )))
        }
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, StorageError> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|e| StorageError::Remote(format!("HMAC init failed: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn format_amz_timestamps(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let sod = unix_secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    (date_stamp, amz_date)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Organization metadata record stored in [`MetadataStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgRecord {
    pub org_id: String,
    pub display_name: String,
    pub policy: OrgCapabilityPolicy,
    pub created_at: u64,
}

/// Repository metadata record stored in [`MetadataStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoRecord {
    pub org: String,
    pub repo: String,
    pub repo_override: RepoCapabilityOverride,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head: Option<SyncHead>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inventory: Option<SyncInventory>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_frontier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_merkle_root: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_tip_hash: Option<String>,
    #[serde(default)]
    pub audit_entry_count: usize,
    #[serde(default)]
    pub release_trust_roots: Vec<ReleaseTrustRoot>,
    #[serde(default)]
    pub release_attestations: Vec<LmsReleaseAttestation>,
    #[serde(default)]
    pub env_state: PersistedEnvState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_repository_id: Option<String>,
    pub created_at: u64,
}

impl RepoRecord {
    /// Canonical `<org>/<repo>` namespace string.
    pub fn namespace(&self) -> String {
        format!("{}/{}", self.org, self.repo)
    }
}

/// Indexed audit log entry stored in [`MetadataStore`] for compliance queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditIndexEntry {
    pub org: String,
    pub repo: String,
    pub index: usize,
    pub patch_id: String,
    pub author: String,
    pub entry_hash: String,
    pub recorded_at: u64,
}

/// Repo-scoped bearer token record for tenant authentication alongside OIDC short-lived certs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantTokenRecord {
    pub token_sha256: String,
    #[serde(default)]
    pub token_id: String,
    pub org: String,
    pub repo: String,
    pub actor_id: String,
    pub can_write: bool,
    #[serde(default)]
    pub can_manage_policy: bool,
    pub created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
}

/// Pluggable metadata store for organizations, repositories, Frontier heads, CRLs,
/// policy hierarchies, tenant tokens, delegated certificates, and audit indices.
pub trait MetadataStore: Send + Sync + fmt::Debug {
    fn upsert_org(&self, org: OrgRecord) -> Result<(), StorageError>;
    fn get_org(&self, org_id: &str) -> Result<Option<OrgRecord>, StorageError>;
    fn list_orgs(&self) -> Result<Vec<OrgRecord>, StorageError>;

    fn upsert_repo(&self, repo: RepoRecord) -> Result<(), StorageError>;
    fn get_repo(&self, org: &str, repo: &str) -> Result<Option<RepoRecord>, StorageError>;
    fn list_repos(&self, org: &str) -> Result<Vec<RepoRecord>, StorageError>;

    fn save_crl(&self, crl: SignedCrl) -> Result<(), StorageError>;
    fn load_crl(&self) -> Result<Option<SignedCrl>, StorageError>;

    fn append_audit_entries(&self, entries: Vec<AuditIndexEntry>) -> Result<(), StorageError>;
    fn list_audit_entries(&self, org: &str, repo: &str) -> Result<Vec<AuditIndexEntry>, StorageError>;

    fn register_tenant_token(&self, token: TenantTokenRecord) -> Result<(), StorageError>;
    fn find_tenant_token(
        &self,
        token_sha256: &str,
    ) -> Result<Option<TenantTokenRecord>, StorageError>;
    fn revoke_tenant_token(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        revoked_at: u64,
    ) -> Result<bool, StorageError>;
    fn list_tenant_tokens(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<TenantTokenRecord>, StorageError>;

    fn save_delegated_cert(&self, cert: ShortLivedCert) -> Result<(), StorageError>;
    fn load_delegated_certs(&self) -> Result<Vec<ShortLivedCert>, StorageError>;
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct JsonMetadataDocument {
    orgs: BTreeMap<String, OrgRecord>,
    repos: BTreeMap<String, RepoRecord>,
    crl: Option<SignedCrl>,
    audit_index: BTreeMap<String, Vec<AuditIndexEntry>>,
    tenant_tokens: BTreeMap<String, TenantTokenRecord>,
    #[serde(default)]
    delegated_certs: BTreeMap<String, ShortLivedCert>,
}

/// Durable local JSON [`MetadataStore`] backed by atomic writes and file locking.
#[derive(Debug)]
pub struct LocalJsonMetadataStore {
    root: PathBuf,
    file: PathBuf,
    guard: Mutex<()>,
}

impl LocalJsonMetadataStore {
    /// Open or initialize a durable JSON metadata store under `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root = root.as_ref().to_path_buf();
        ensure_directory(&root).map_err(StorageError::Io)?;
        let file = root.join("metadata.json");
        Ok(Self {
            root,
            file,
            guard: Mutex::new(()),
        })
    }

    fn load_doc(&self) -> Result<JsonMetadataDocument, StorageError> {
        match fs::read(&self.file) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|e| StorageError::Codec(format!("corrupt metadata.json: {e}"))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok(JsonMetadataDocument::default())
            }
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn mutate_doc<T>(
        &self,
        f: impl FnOnce(&mut JsonMetadataDocument) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&self.root).map_err(StorageError::Io)?;
        let mut doc = self.load_doc()?;
        let res = f(&mut doc)?;
        let encoded = serde_json::to_vec_pretty(&doc).map_err(|e| StorageError::Codec(e.to_string()))?;
        write_atomic(&self.file, &encoded).map_err(StorageError::Io)?;
        Ok(res)
    }
}

impl MetadataStore for LocalJsonMetadataStore {
    fn upsert_org(&self, org: OrgRecord) -> Result<(), StorageError> {
        validate_identifier(&org.org_id, "org")?;
        self.mutate_doc(|doc| {
            doc.orgs.insert(org.org_id.clone(), org);
            Ok(())
        })
    }

    fn get_org(&self, org_id: &str) -> Result<Option<OrgRecord>, StorageError> {
        validate_identifier(org_id, "org")?;
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.load_doc()?.orgs.remove(org_id))
    }

    fn list_orgs(&self) -> Result<Vec<OrgRecord>, StorageError> {
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.load_doc()?.orgs.into_values().collect())
    }

    fn upsert_repo(&self, repo: RepoRecord) -> Result<(), StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let key = repo.namespace();
        self.mutate_doc(|doc| {
            doc.repos.insert(key, repo);
            Ok(())
        })
    }

    fn get_repo(&self, org: &str, repo: &str) -> Result<Option<RepoRecord>, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.load_doc()?.repos.remove(&format!("{org}/{repo}")))
    }

    fn list_repos(&self, org: &str) -> Result<Vec<RepoRecord>, StorageError> {
        validate_identifier(org, "org")?;
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self
            .load_doc()?
            .repos
            .into_values()
            .filter(|r| r.org == org)
            .collect())
    }

    fn save_crl(&self, crl: SignedCrl) -> Result<(), StorageError> {
        self.mutate_doc(|doc| {
            doc.crl = Some(crl);
            Ok(())
        })
    }

    fn load_crl(&self) -> Result<Option<SignedCrl>, StorageError> {
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.load_doc()?.crl)
    }

    fn append_audit_entries(&self, entries: Vec<AuditIndexEntry>) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        for entry in &entries {
            validate_identifier(&entry.org, "org")?;
            validate_identifier(&entry.repo, "repo")?;
        }
        self.mutate_doc(|doc| {
            for entry in entries {
                let key = format!("{}/{}", entry.org, entry.repo);
                let bucket = doc.audit_index.entry(key).or_default();
                if !bucket.iter().any(|existing| existing.index == entry.index) {
                    bucket.push(entry);
                }
            }
            Ok(())
        })
    }

    fn list_audit_entries(&self, org: &str, repo: &str) -> Result<Vec<AuditIndexEntry>, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut entries = self
            .load_doc()?
            .audit_index
            .remove(&format!("{org}/{repo}"))
            .unwrap_or_default();
        entries.sort_by_key(|e| e.index);
        Ok(entries)
    }

    fn register_tenant_token(&self, token: TenantTokenRecord) -> Result<(), StorageError> {
        self.mutate_doc(|doc| {
            doc.tenant_tokens
                .insert(token.token_sha256.clone(), token);
            Ok(())
        })
    }

    fn find_tenant_token(
        &self,
        token_sha256: &str,
    ) -> Result<Option<TenantTokenRecord>, StorageError> {
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.load_doc()?.tenant_tokens.remove(token_sha256))
    }

    fn revoke_tenant_token(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        revoked_at: u64,
    ) -> Result<bool, StorageError> {
        self.mutate_doc(|doc| {
            let mut found = false;
            for record in doc.tenant_tokens.values_mut() {
                if record.org == org
                    && record.repo == repo
                    && (record.token_sha256 == token_id_or_sha256
                        || (!record.token_id.is_empty() && record.token_id == token_id_or_sha256))
                {
                    record.revoked = true;
                    record.revoked_at = Some(revoked_at);
                    found = true;
                }
            }
            Ok(found)
        })
    }

    fn list_tenant_tokens(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<TenantTokenRecord>, StorageError> {
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self
            .load_doc()?
            .tenant_tokens
            .into_values()
            .filter(|t| t.org == org && t.repo == repo)
            .collect())
    }

    fn save_delegated_cert(&self, cert: ShortLivedCert) -> Result<(), StorageError> {
        self.mutate_doc(|doc| {
            doc.delegated_certs.insert(cert.cert_id.clone(), cert);
            Ok(())
        })
    }

    fn load_delegated_certs(&self) -> Result<Vec<ShortLivedCert>, StorageError> {
        let _in_proc = self
            .guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.load_doc()?.delegated_certs.into_values().collect())
    }
}

/// Relational table backend trait (SQLite / Postgres compatible key-row abstraction)
/// backing [`StructuredSqlMetadataStore`].
pub trait SqlTableBackend: Send + Sync + fmt::Debug {
    /// Upsert a JSON-serialized row into `table` keyed by primary key `pk`.
    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError>;

    /// Fetch a JSON-serialized row from `table` by primary key `pk`.
    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError>;

    /// List all JSON-serialized rows in `table` whose primary key starts with `pk_prefix`.
    ///
    /// SQL implementations MUST escape `\`, `%`, and `_` via [`sql_like_prefix_pattern`]
    /// and query with `WHERE pk LIKE ? ESCAPE '\'` (see [`sql_like_prefix_clause`]) so
    /// underscores or percent signs in tenant identifiers never act as wildcards.
    fn select_rows_by_prefix(
        &self,
        table: &str,
        pk_prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError>;
}

/// In-memory relational table backend implementing [`SqlTableBackend`] for tests and embedded deployments.
#[derive(Debug, Default)]
pub struct InMemorySqlBackend {
    tables: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
}

impl SqlTableBackend for InMemorySqlBackend {
    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError> {
        let mut guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry(table.to_string())
            .or_default()
            .insert(pk.to_string(), payload_json.to_string());
        Ok(())
    }

    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
        let guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(table).and_then(|t| t.get(pk)).cloned())
    }

    fn select_rows_by_prefix(
        &self,
        table: &str,
        pk_prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError> {
        let pattern = sql_like_prefix_pattern(pk_prefix);
        let guard = self
            .tables
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(table).map_or_default(|t| {
            t.iter()
                .filter(|(k, _)| matches_sql_like(k, &pattern, SQL_LIKE_ESCAPE_CHAR))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }))
    }
}

/// Relational / SQL-compatible [`MetadataStore`] adapter organizing records into normalized
/// tables (`orgs`, `repos`, `crl_state`, `audit_index`, `tenant_tokens`).
#[derive(Debug)]
pub struct StructuredSqlMetadataStore<B: SqlTableBackend> {
    backend: B,
}

impl<B: SqlTableBackend> StructuredSqlMetadataStore<B> {
    /// Wrap any [`SqlTableBackend`] (such as SQLite, Postgres, or [`InMemorySqlBackend`]).
    pub const fn new(backend: B) -> Self {
        Self { backend }
    }
}

impl<B: SqlTableBackend> MetadataStore for StructuredSqlMetadataStore<B> {
    fn upsert_org(&self, org: OrgRecord) -> Result<(), StorageError> {
        validate_identifier(&org.org_id, "org")?;
        let json = serde_json::to_string(&org).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("orgs", &org.org_id, &json)
    }

    fn get_org(&self, org_id: &str) -> Result<Option<OrgRecord>, StorageError> {
        validate_identifier(org_id, "org")?;
        self.backend
            .select_row("orgs", org_id)?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string())))
            .transpose()
    }

    fn list_orgs(&self) -> Result<Vec<OrgRecord>, StorageError> {
        self.backend
            .select_rows_by_prefix("orgs", "")?
            .into_iter()
            .map(|(_, raw)| {
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))
            })
            .collect()
    }

    fn upsert_repo(&self, repo: RepoRecord) -> Result<(), StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let pk = repo.namespace();
        let json = serde_json::to_string(&repo).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("repos", &pk, &json)
    }

    fn get_repo(&self, org: &str, repo: &str) -> Result<Option<RepoRecord>, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend
            .select_row("repos", &format!("{org}/{repo}"))?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string())))
            .transpose()
    }

    fn list_repos(&self, org: &str) -> Result<Vec<RepoRecord>, StorageError> {
        validate_identifier(org, "org")?;
        let prefix = format!("{org}/");
        let mut out = Vec::new();
        for (pk, raw) in self.backend.select_rows_by_prefix("repos", &prefix)? {
            if !pk.starts_with(&prefix) {
                continue;
            }
            let record: RepoRecord =
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))?;
            if record.org == org {
                out.push(record);
            }
        }
        Ok(out)
    }

    fn save_crl(&self, crl: SignedCrl) -> Result<(), StorageError> {
        let json = serde_json::to_string(&crl).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("crl_state", "latest", &json)
    }

    fn load_crl(&self) -> Result<Option<SignedCrl>, StorageError> {
        self.backend
            .select_row("crl_state", "latest")?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string())))
            .transpose()
    }

    fn append_audit_entries(&self, entries: Vec<AuditIndexEntry>) -> Result<(), StorageError> {
        for entry in entries {
            validate_identifier(&entry.org, "org")?;
            validate_identifier(&entry.repo, "repo")?;
            let pk = format!("{}/{}/{:012}", entry.org, entry.repo, entry.index);
            let json =
                serde_json::to_string(&entry).map_err(|e| StorageError::Codec(e.to_string()))?;
            self.backend.upsert_row("audit_index", &pk, &json)?;
        }
        Ok(())
    }

    fn list_audit_entries(&self, org: &str, repo: &str) -> Result<Vec<AuditIndexEntry>, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        let prefix = format!("{org}/{repo}/");
        let mut out = Vec::new();
        for (pk, raw) in self.backend.select_rows_by_prefix("audit_index", &prefix)? {
            if !pk.starts_with(&prefix) {
                continue;
            }
            let entry: AuditIndexEntry =
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))?;
            if entry.org == org && entry.repo == repo {
                out.push(entry);
            }
        }
        out.sort_by_key(|e| e.index);
        Ok(out)
    }

    fn register_tenant_token(&self, token: TenantTokenRecord) -> Result<(), StorageError> {
        let pk = token.token_sha256.clone();
        let json = serde_json::to_string(&token).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("tenant_tokens", &pk, &json)
    }

    fn find_tenant_token(
        &self,
        token_sha256: &str,
    ) -> Result<Option<TenantTokenRecord>, StorageError> {
        self.backend
            .select_row("tenant_tokens", token_sha256)?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string())))
            .transpose()
    }

    fn revoke_tenant_token(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        revoked_at: u64,
    ) -> Result<bool, StorageError> {
        let rows = self.backend.select_rows_by_prefix("tenant_tokens", "")?;
        let mut found = false;
        for (pk, raw) in rows {
            let mut record: TenantTokenRecord =
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))?;
            if record.org == org
                && record.repo == repo
                && (record.token_sha256 == token_id_or_sha256
                    || (!record.token_id.is_empty() && record.token_id == token_id_or_sha256))
            {
                record.revoked = true;
                record.revoked_at = Some(revoked_at);
                let json = serde_json::to_string(&record)
                    .map_err(|e| StorageError::Codec(e.to_string()))?;
                self.backend.upsert_row("tenant_tokens", &pk, &json)?;
                found = true;
            }
        }
        Ok(found)
    }

    fn list_tenant_tokens(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<TenantTokenRecord>, StorageError> {
        let rows = self.backend.select_rows_by_prefix("tenant_tokens", "")?;
        let mut out = Vec::new();
        for (_, raw) in rows {
            let record: TenantTokenRecord =
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))?;
            if record.org == org && record.repo == repo {
                out.push(record);
            }
        }
        Ok(out)
    }

    fn save_delegated_cert(&self, cert: ShortLivedCert) -> Result<(), StorageError> {
        let pk = cert.cert_id.clone();
        let json = serde_json::to_string(&cert).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("delegated_certs", &pk, &json)
    }

    fn load_delegated_certs(&self) -> Result<Vec<ShortLivedCert>, StorageError> {
        self.backend
            .select_rows_by_prefix("delegated_certs", "")?
            .into_iter()
            .map(|(_, raw)| {
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))
            })
            .collect()
    }
}

/// Compute `SHA-256` hex digest of a raw bearer token for safe storage and lookup.
pub fn hash_bearer_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ket_crypto::CapabilityPolicy;

    #[derive(Debug, Default)]
    struct UnescapedLikeSqlBackend {
        tables: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    }

    impl SqlTableBackend for UnescapedLikeSqlBackend {
        fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError> {
            let mut guard = self
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .entry(table.to_string())
                .or_default()
                .insert(pk.to_string(), payload_json.to_string());
            Ok(())
        }

        fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
            let guard = self
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.get(table).and_then(|t| t.get(pk)).cloned())
        }

        fn select_rows_by_prefix(
            &self,
            table: &str,
            pk_prefix: &str,
        ) -> Result<Vec<(String, String)>, StorageError> {
            let unescaped_pattern = format!("{pk_prefix}%");
            let guard = self
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.get(table).map_or_default(|t| {
                t.iter()
                    .filter(|(k, _)| matches_sql_like(k, &unescaped_pattern, '\0'))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            }))
        }
    }

    fn sample_repo(org: &str, repo: &str) -> RepoRecord {
        RepoRecord {
            org: org.to_string(),
            repo: repo.to_string(),
            repo_override: RepoCapabilityOverride::default(),
            head: None,
            inventory: None,
            latest_frontier: None,
            latest_merkle_root: None,
            audit_tip_hash: None,
            audit_entry_count: 0,
            release_trust_roots: vec![],
            release_attestations: vec![],
            env_state: PersistedEnvState::default(),
            github_repository_id: None,
            created_at: 1,
        }
    }

    #[test]
    fn validate_identifier_blocks_dots_case_trailing_dots_and_windows_devices() {
        for bad in [
            "",
            ".",
            "..",
            ".ket",
            ".git",
            "acme.",
            "acme ",
            "Acme",
            "ACME",
            "payMents",
            "a..b",
            "con",
            "prn",
            "aux",
            "nul",
            "nul.txt",
            "com1",
            "com9.json",
            "lpt1",
            "lpt9.bin",
            "a/b",
            "a\\b",
            "foo::$data",
            "org%1",
        ] {
            assert!(
                validate_identifier(bad, "id").is_err(),
                "expected identifier '{bad}' to be rejected"
            );
        }

        for good in [
            "acme",
            "a_b",
            "org-1",
            "blob1.json",
            "a.json",
            "console.json",
            "null.bin",
        ] {
            assert!(
                validate_identifier(good, "id").is_ok(),
                "expected identifier '{good}' to be accepted"
            );
        }
    }

    #[test]
    fn local_fs_object_store_handles_short_dotted_key_without_trailing_dot_shard() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalFsObjectStore::open(dir.path()).unwrap();
        assert!(store.put_object("acme/app", "a.json", b"payload").unwrap());
        assert_eq!(
            store.get_object("acme/app", "a.json").unwrap(),
            Some(b"payload".to_vec())
        );
        assert_eq!(
            store.list_objects("acme/app", "a.").unwrap(),
            vec!["a.json".to_string()]
        );
        assert!(store.put_object("acme/app", ".", b"bad").is_err());
        assert!(store.put_object("Acme/app", "ok.json", b"bad").is_err());
        assert!(store.put_object("acme./app", "ok.json", b"bad").is_err());
        assert!(store.put_object("acme/con", "ok.json", b"bad").is_err());
    }

    #[test]
    fn sql_like_escaping_and_prefix_queries_isolate_underscore_and_percent_tenants() {
        assert_eq!(escape_sql_like_literal(r"a_b%c\d"), r"a\_b\%c\\d");
        assert_eq!(sql_like_prefix_pattern("a_b/"), r"a\_b/%");
        assert_eq!(sql_like_prefix_pattern("a%b/"), r"a\%b/%");
        assert_eq!(sql_like_prefix_clause("pk"), r"pk LIKE ? ESCAPE '\'");

        let underscore_pat = sql_like_prefix_pattern("a_b/");
        assert!(matches_sql_like("a_b/repo", &underscore_pat, SQL_LIKE_ESCAPE_CHAR));
        assert!(!matches_sql_like("axb/repo", &underscore_pat, SQL_LIKE_ESCAPE_CHAR));

        let percent_pat = sql_like_prefix_pattern("a%b/");
        assert!(matches_sql_like("a%b/repo", &percent_pat, SQL_LIKE_ESCAPE_CHAR));
        assert!(!matches_sql_like("axyzb/repo", &percent_pat, SQL_LIKE_ESCAPE_CHAR));

        let backslash_pat = sql_like_prefix_pattern(r"a\b/");
        assert!(matches_sql_like(r"a\b/repo", &backslash_pat, SQL_LIKE_ESCAPE_CHAR));
        assert!(!matches_sql_like("ab/repo", &backslash_pat, SQL_LIKE_ESCAPE_CHAR));

        let in_mem_store = StructuredSqlMetadataStore::new(InMemorySqlBackend::default());
        let buggy_store = StructuredSqlMetadataStore::new(UnescapedLikeSqlBackend::default());

        for store in [&in_mem_store as &dyn MetadataStore, &buggy_store] {
            for org in ["a_b", "axb"] {
                store
                    .upsert_org(OrgRecord {
                        org_id: org.to_string(),
                        display_name: org.to_string(),
                        policy: OrgCapabilityPolicy::new(org, CapabilityPolicy::operator_full()),
                        created_at: 1,
                    })
                    .unwrap();
            }
            store.upsert_repo(sample_repo("a_b", "app_1")).unwrap();
            store.upsert_repo(sample_repo("a_b", "appx1")).unwrap();
            store.upsert_repo(sample_repo("axb", "app_1")).unwrap();

            let a_b_repos: Vec<String> = store
                .list_repos("a_b")
                .unwrap()
                .into_iter()
                .map(|r| r.namespace())
                .collect();
            assert_eq!(a_b_repos, vec!["a_b/app_1", "a_b/appx1"]);

            store
                .append_audit_entries(vec![
                    AuditIndexEntry {
                        org: "a_b".into(),
                        repo: "app_1".into(),
                        index: 0,
                        patch_id: "p1".into(),
                        author: "dev".into(),
                        entry_hash: "h1".into(),
                        recorded_at: 1,
                    },
                    AuditIndexEntry {
                        org: "a_b".into(),
                        repo: "appx1".into(),
                        index: 0,
                        patch_id: "p2".into(),
                        author: "dev".into(),
                        entry_hash: "h2".into(),
                        recorded_at: 1,
                    },
                    AuditIndexEntry {
                        org: "axb".into(),
                        repo: "app_1".into(),
                        index: 0,
                        patch_id: "p3".into(),
                        author: "dev".into(),
                        entry_hash: "h3".into(),
                        recorded_at: 1,
                    },
                ])
                .unwrap();

            let entries = store.list_audit_entries("a_b", "app_1").unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].patch_id, "p1");
        }
    }
}
