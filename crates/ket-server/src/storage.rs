//! Pluggable object and metadata storage abstractions for `ket-server`.
//!
//! Provides:
//! - [`ObjectStore`] trait with durable [`LocalFsObjectStore`] (atomic writes + file locks)
//!   and an S3-compatible HTTP adapter ([`S3ObjectStore`]) with AWS `SigV4` request signing.
//! - [`MetadataStore`] trait with durable [`LocalJsonMetadataStore`] and a relational
//!   table-oriented [`StructuredSqlMetadataStore`] adapter ([`SqlTableBackend`]) so
//!   SQLite/Postgres deployments plug in directly without changing server core logic.

use crate::outbox::{
    trim_event_vec, unix_now_secs, window_from_slice, IntakeWakeBatch, OutboxRetention,
    OutboxStoreStats, PendingRepoEvent, RepoEventWindow, RepoSseEvent,
    MAX_INTAKE_WAKE_ENTRIES_PER_REPO,
};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use ket_core::PersistedTrackState;
use ket_crypto::persistence::{ensure_directory, write_atomic, WorkspaceLock};
use ket_crypto::{
    CapabilityPolicy, LmsReleaseAttestation, OrgCapabilityPolicy, ReleaseTrustRoot,
    RepoCapabilityOverride, ShortLivedCert, ShreddedScopeRecord, SignedCrl,
};
use ket_workspace::gc::{
    GcCategory, DEFAULT_GC_GRACE_SECS, DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS,
    DEFAULT_UPLOAD_LEASE_TTL_SECS,
};
use ket_workspace::remote::{SyncHead, SyncInventory};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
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

fn validate_segment_with_max(value: &str, label: &str, max_len: usize) -> Result<(), StorageError> {
    if value.is_empty()
        || value.len() > max_len
        || matches!(value, "." | "..")
        || value.contains("..")
        || value.starts_with('.')
        || value.ends_with('.')
        || value.ends_with(' ')
        || !value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        || ket_core::is_windows_reserved_device_name(value)
    {
        return Err(StorageError::InvalidIdentifier(format!(
            "invalid {label} '{value}'"
        )));
    }
    Ok(())
}

/// Validate a single tenant/key identifier segment against path traversal,
/// cross-platform case/trailing-dot collisions, and Windows reserved device names.
pub fn validate_identifier(value: &str, label: &str) -> Result<(), StorageError> {
    validate_segment_with_max(value, label, 128)
}

/// Validate an object-store key (supports 128-char `SHA-512` chunk/manifest keys with prefixes/extensions).
pub fn validate_object_key(value: &str, label: &str) -> Result<(), StorageError> {
    validate_segment_with_max(value, label, 160)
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

/// Per-key error reported during a batch object deletion (`DeleteObjects`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchDeleteError {
    pub key: String,
    pub code: String,
    pub message: String,
}

/// Result returned by [`ObjectStore::delete_objects`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchDeleteResult {
    pub deleted: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<BatchDeleteError>,
}

/// Pluggable content-addressed object store for blobs, patches, checkpoints, and manifests.
pub trait ObjectStore: Send + Sync + fmt::Debug {
    fn s3(&self) -> Option<&S3ObjectStore> {
        None
    }

    /// Store `bytes` under `(namespace, key)`. Returns `true` if newly written, `false` if already present.
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError>;

    /// Retrieve raw bytes for `(namespace, key)` if present.
    fn get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError>;

    /// Check whether `(namespace, key)` exists.
    fn has_object(&self, namespace: &str, key: &str) -> Result<bool, StorageError>;

    /// Return stored byte size of `(namespace, key)` if present.
    fn object_size(&self, namespace: &str, key: &str) -> Result<Option<u64>, StorageError> {
        Ok(self.get_object(namespace, key)?.map(|b| b.len() as u64))
    }

    /// List object keys matching `prefix` inside `namespace`.
    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError>;

    /// List `(key, byte_len)` pairs matching `prefix` inside `namespace`.
    fn list_objects_with_sizes(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, u64)>, StorageError> {
        let mut out = Vec::new();
        for key in self.list_objects(namespace, prefix)? {
            let size = self.object_size(namespace, &key)?.unwrap_or(0);
            out.push((key, size));
        }
        Ok(out)
    }

    /// Delete `(namespace, key)` if present.
    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError>;

    /// Batch-delete multiple keys in `namespace` (uses S3 `DeleteObjects` for [`S3ObjectStore`]).
    fn delete_objects(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<BatchDeleteResult, StorageError> {
        let mut result = BatchDeleteResult::default();
        for key in keys {
            match self.delete_object(namespace, key) {
                Ok(()) => result.deleted.push(key.clone()),
                Err(err) => result.errors.push(BatchDeleteError {
                    key: key.clone(),
                    code: "DeleteFailed".to_string(),
                    message: err.to_string(),
                }),
            }
        }
        Ok(result)
    }
}

/// Durable local filesystem [`ObjectStore`] using atomic temp-file writes and per-namespace locks.
#[derive(Debug, Clone)]
pub struct LocalFsObjectStore {
    root: PathBuf,
    namespace_locks: Arc<Mutex<BTreeMap<String, Arc<Mutex<()>>>>>,
}

impl LocalFsObjectStore {
    /// Open or create a local filesystem object store at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root = root.as_ref().to_path_buf();
        ensure_directory(&root).map_err(StorageError::Io)?;
        Ok(Self {
            root,
            namespace_locks: Arc::new(Mutex::new(BTreeMap::new())),
        })
    }

    fn namespace_lock(&self, namespace: &str) -> Arc<Mutex<()>> {
        let mut guard = self
            .namespace_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry(namespace.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn namespace_dir(&self, namespace: &str) -> Result<PathBuf, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        Ok(self.root.join("namespaces").join(org).join(repo))
    }

    fn object_path(&self, namespace: &str, key: &str) -> Result<PathBuf, StorageError> {
        let ns_dir = self.namespace_dir(namespace)?;
        validate_object_key(key, "object key")?;
        let shard = object_shard(key);
        Ok(ns_dir.join("objects").join(shard).join(key))
    }

    fn namespace_objects_dir(&self, namespace: &str) -> Result<PathBuf, StorageError> {
        Ok(self.namespace_dir(namespace)?.join("objects"))
    }
}

impl ObjectStore for LocalFsObjectStore {
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError> {
        let ns_dir = self.namespace_dir(namespace)?;
        let path = self.object_path(namespace, key)?;
        let in_proc_lock = self.namespace_lock(namespace);
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&ns_dir).map_err(StorageError::Io)?;
        if path
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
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
        path.try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))
    }

    fn object_size(&self, namespace: &str, key: &str) -> Result<Option<u64>, StorageError> {
        let path = self.object_path(namespace, key)?;
        match fs::metadata(&path) {
            Ok(meta) => Ok(Some(meta.len())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError> {
        Ok(self
            .list_objects_with_sizes(namespace, prefix)?
            .into_iter()
            .map(|(k, _)| k)
            .collect())
    }

    fn list_objects_with_sizes(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, u64)>, StorageError> {
        let dir = self.namespace_objects_dir(namespace)?;
        if !dir
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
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
                    if name.starts_with('.') || validate_object_key(name, "object key").is_err() {
                        continue;
                    }
                    if name.starts_with(prefix) {
                        match entry.metadata() {
                            Ok(meta) if meta.is_file() => {
                                entries.push((name.to_string(), meta.len()));
                            }
                            Ok(_) => {}
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                            Err(e) => return Err(StorageError::Io(e.to_string())),
                        }
                    }
                }
            }
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        let ns_dir = self.namespace_dir(namespace)?;
        let path = self.object_path(namespace, key)?;
        let in_proc_lock = self.namespace_lock(namespace);
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&ns_dir).map_err(StorageError::Io)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn delete_objects(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<BatchDeleteResult, StorageError> {
        if keys.is_empty() {
            return Ok(BatchDeleteResult::default());
        }
        let ns_dir = self.namespace_dir(namespace)?;
        let mut targets = Vec::with_capacity(keys.len());
        let mut seen = BTreeSet::new();
        for key in keys {
            if seen.insert(key.as_str()) {
                targets.push((key.clone(), self.object_path(namespace, key)?));
            }
        }
        let in_proc_lock = self.namespace_lock(namespace);
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&ns_dir).map_err(StorageError::Io)?;
        let mut result = BatchDeleteResult::default();
        for (key, path) in targets {
            match fs::remove_file(&path) {
                Ok(()) => result.deleted.push(key),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => result.deleted.push(key),
                Err(e) => result.errors.push(BatchDeleteError {
                    key,
                    code: "IoError".to_string(),
                    message: e.to_string(),
                }),
            }
        }
        Ok(result)
    }
}

type InMemoryObjectMap = BTreeMap<(String, String), Vec<u8>>;

/// Thread-safe in-memory [`ObjectStore`] for deterministic testing and conformance verification.
#[derive(Debug, Default, Clone)]
pub struct InMemoryObjectStore {
    objects: Arc<Mutex<InMemoryObjectMap>>,
}

impl ObjectStore for InMemoryObjectStore {
    fn put_object(&self, namespace: &str, key: &str, bytes: &[u8]) -> Result<bool, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_object_key(key, "object key")?;
        let ns = format!("{org}/{repo}");
        let mut guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let map_key = (ns, key.to_string());
        if guard.contains_key(&map_key) {
            return Ok(false);
        }
        guard.insert(map_key, bytes.to_vec());
        Ok(true)
    }

    fn get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_object_key(key, "object key")?;
        let ns = format!("{org}/{repo}");
        let guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(&(ns, key.to_string())).cloned())
    }

    fn has_object(&self, namespace: &str, key: &str) -> Result<bool, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_object_key(key, "object key")?;
        let ns = format!("{org}/{repo}");
        let guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.contains_key(&(ns, key.to_string())))
    }

    fn object_size(&self, namespace: &str, key: &str) -> Result<Option<u64>, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_object_key(key, "object key")?;
        let ns = format!("{org}/{repo}");
        let guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(&(ns, key.to_string())).map(|v| v.len() as u64))
    }

    fn list_objects(&self, namespace: &str, prefix: &str) -> Result<Vec<String>, StorageError> {
        Ok(self
            .list_objects_with_sizes(namespace, prefix)?
            .into_iter()
            .map(|(k, _)| k)
            .collect())
    }

    fn list_objects_with_sizes(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, u64)>, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        let ns = format!("{org}/{repo}");
        let guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut entries: Vec<(String, u64)> = guard
            .iter()
            .filter(|((n, k), _)| n == &ns && k.starts_with(prefix))
            .map(|((_, k), v)| (k.clone(), v.len() as u64))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(entries)
    }

    fn delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_object_key(key, "object key")?;
        let ns = format!("{org}/{repo}");
        let mut guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&(ns, key.to_string()));
        Ok(())
    }

    fn delete_objects(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<BatchDeleteResult, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        let ns = format!("{org}/{repo}");
        for key in keys {
            validate_object_key(key, "object key")?;
        }
        let mut guard = self
            .objects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut seen = BTreeSet::new();
        let mut result = BatchDeleteResult::default();
        for key in keys {
            if seen.insert(key.as_str()) {
                guard.remove(&(ns.clone(), key.clone()));
                result.deleted.push(key.clone());
            }
        }
        Ok(result)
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
    packs: Arc<Mutex<packs::Cache>>,
    metadata: Arc<std::sync::OnceLock<std::sync::Weak<dyn MetadataStore>>>,
    direct: bool,
    agent: ureq::Agent,
}

impl S3ObjectStore {
    /// Construct a new S3-compatible object store adapter.
    pub fn new(config: S3Config) -> Self {
        let agent_cfg = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .build();
        Self {
            config,
            packs: Arc::default(),
            metadata: Arc::default(),
            direct: false,
            agent: agent_cfg.into(),
        }
    }

    fn full_key(&self, namespace: &str, key: &str) -> Result<String, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        validate_object_key(key, "object key")?;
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
        Ok(stripped.split('/').next().unwrap_or_default().to_string())
    }

    fn build_url_and_uri(
        &self,
        object_key: &str,
    ) -> Result<(String, String, String), StorageError> {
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

    fn signature(&self, date_stamp: &str, string_to_sign: &str) -> Result<String, StorageError> {
        let k_date = hmac_sha256(
            format!("AWS4{}", self.config.secret_access_key).as_bytes(),
            date_stamp.as_bytes(),
        )?;
        let k_region = hmac_sha256(&k_date, self.config.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"s3")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        Ok(hex::encode(hmac_sha256(
            &k_signing,
            string_to_sign.as_bytes(),
        )?))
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
        self.sign_sigv4_headers_with_extra(
            method,
            canonical_uri,
            canonical_query,
            host,
            payload,
            unix_secs,
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_sigv4_headers_with_extra(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        host: &str,
        payload: &[u8],
        unix_secs: u64,
        extra_headers: &[(&str, &str)],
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
        for (name, value) in extra_headers {
            canonical_headers_map.insert(name.to_ascii_lowercase(), value.trim().to_string());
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

        let signature = self.signature(&date_stamp, &string_to_sign)?;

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
        for (name, value) in extra_headers {
            out.insert((*name).to_string(), value.trim().to_string());
        }
        Ok(out)
    }
}

mod direct;
mod packs;
impl S3ObjectStore {
    fn raw_put_object(
        &self,
        namespace: &str,
        key: &str,
        bytes: &[u8],
    ) -> Result<bool, StorageError> {
        let full_key = self.full_key(namespace, key)?;
        let (url, uri, host) = self.build_url_and_uri(&full_key)?;
        let headers = self.sign_sigv4_headers_with_extra(
            "PUT",
            &uri,
            "",
            &host,
            bytes,
            unix_now(),
            &[("If-None-Match", "*")],
        )?;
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
        } else if status == 412
            || (status == 409 && self.raw_object_size(namespace, key)?.is_some())
        {
            Ok(false)
        } else {
            Err(StorageError::Remote(format!(
                "S3 PUT {url} returned HTTP {status}"
            )))
        }
    }

    fn raw_get_object(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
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
            .with_config()
            .limit(32 * 1024 * 1024)
            .read_to_vec()
            .map_err(|e| StorageError::Remote(format!("S3 GET body {url}: {e}")))?;
        Ok(Some(bytes))
    }

    fn raw_object_size(&self, namespace: &str, key: &str) -> Result<Option<u64>, StorageError> {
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
            return Ok(None);
        }
        if (200..300).contains(&status) {
            let size = resp
                .headers()
                .get("content-length")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(0);
            return Ok(Some(size));
        }
        Err(StorageError::Remote(format!(
            "S3 HEAD {url} returned HTTP {status}"
        )))
    }

    fn raw_list_objects_with_sizes(
        &self,
        namespace: &str,
        prefix: &str,
    ) -> Result<Vec<(String, u64)>, StorageError> {
        let (org, repo) = validate_namespace(namespace)?;
        let trimmed = self.config.prefix.trim_matches('/');
        let full_prefix = if trimmed.is_empty() {
            format!("{org}/{repo}/{prefix}")
        } else {
            format!("{trimmed}/{org}/{repo}/{prefix}")
        };
        let encoded_prefix = percent_encode_query(&full_prefix);
        let strip_base = if trimmed.is_empty() {
            format!("{org}/{repo}/")
        } else {
            format!("{trimmed}/{org}/{repo}/")
        };
        let base = self.config.endpoint.trim_end_matches('/');
        let host = self.endpoint_host()?;

        let mut out_map: BTreeMap<String, u64> = BTreeMap::new();
        let mut continuation_token: Option<String> = None;
        let mut seen_tokens = BTreeSet::new();

        loop {
            let query = match &continuation_token {
                Some(token) => format!(
                    "continuation-token={}&list-type=2&prefix={encoded_prefix}",
                    percent_encode_query(token)
                ),
                None => format!("list-type=2&prefix={encoded_prefix}"),
            };
            let (url, uri, signed_host) = if self.config.path_style {
                let uri = format!("/{}", self.config.bucket);
                (format!("{base}{uri}?{query}"), uri, host.clone())
            } else {
                let vhost = format!("{}.{host}", self.config.bucket);
                let scheme = if base.starts_with("https://") {
                    "https"
                } else {
                    "http"
                };
                (
                    format!("{scheme}://{vhost}/?{query}"),
                    "/".to_string(),
                    vhost,
                )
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
            let page = parse_s3_list_bucket_result(&body)?;
            for (raw_key, size) in page.items {
                if let Some(local) = raw_key.strip_prefix(&strip_base) {
                    out_map.insert(local.to_string(), size);
                }
            }
            if page.is_truncated {
                let next_token = page
                    .next_continuation_token
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        StorageError::Remote(
                            "S3 LIST response set IsTruncated=true without NextContinuationToken"
                                .into(),
                        )
                    })?;
                if !seen_tokens.insert(next_token.clone()) {
                    return Err(StorageError::Remote(
                        "S3 LIST pagination repeated NextContinuationToken".into(),
                    ));
                }
                continuation_token = Some(next_token);
            } else {
                break;
            }
        }
        Ok(out_map.into_iter().collect())
    }

    fn raw_delete_object(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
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

    fn raw_delete_objects(
        &self,
        namespace: &str,
        keys: &[String],
    ) -> Result<BatchDeleteResult, StorageError> {
        if keys.is_empty() {
            return Ok(BatchDeleteResult::default());
        }
        let (org, repo) = validate_namespace(namespace)?;
        let trimmed = self.config.prefix.trim_matches('/');
        let strip_base = if trimmed.is_empty() {
            format!("{org}/{repo}/")
        } else {
            format!("{trimmed}/{org}/{repo}/")
        };
        let mut full_keys = Vec::with_capacity(keys.len());
        let mut seen = BTreeSet::new();
        for key in keys {
            if seen.insert(key.as_str()) {
                full_keys.push(self.full_key(namespace, key)?);
            }
        }

        let base = self.config.endpoint.trim_end_matches('/');
        let host = self.endpoint_host()?;
        let (url, uri, signed_host) = if self.config.path_style {
            let uri = format!("/{}", self.config.bucket);
            (format!("{base}{uri}?delete"), uri, host)
        } else {
            let vhost = format!("{}.{host}", self.config.bucket);
            let scheme = if base.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            (
                format!("{scheme}://{vhost}/?delete"),
                "/".to_string(),
                vhost,
            )
        };

        let mut aggregated = BatchDeleteResult::default();
        for chunk in full_keys.chunks(1000) {
            let xml_body = build_s3_delete_objects_xml(chunk);
            let xml_bytes = xml_body.as_bytes();
            let content_md5 = content_md5_b64(xml_bytes);
            let headers = self.sign_sigv4_headers_with_extra(
                "POST",
                &uri,
                "delete=",
                &signed_host,
                xml_bytes,
                unix_now(),
                &[
                    ("Content-MD5", &content_md5),
                    ("Content-Type", "application/xml"),
                ],
            )?;
            let mut req = self.agent.post(&url);
            for (k, v) in &headers {
                req = req.header(k, v);
            }
            let mut resp = req
                .send(xml_bytes)
                .map_err(|e| StorageError::Remote(format!("S3 DeleteObjects {url}: {e}")))?;
            let status = resp.status().as_u16();
            let resp_body = resp
                .body_mut()
                .read_to_string()
                .map_err(|e| StorageError::Remote(format!("S3 DeleteObjects body: {e}")))?;
            if !(200..300).contains(&status) {
                return Err(StorageError::Remote(format!(
                    "S3 DeleteObjects {url} returned HTTP {status}: {resp_body}"
                )));
            }
            let parsed = parse_s3_delete_result(&resp_body)?;
            for raw_key in parsed.deleted {
                let local = raw_key
                    .strip_prefix(&strip_base)
                    .unwrap_or(&raw_key)
                    .to_string();
                aggregated.deleted.push(local);
            }
            for mut err_item in parsed.errors {
                err_item.key = err_item
                    .key
                    .strip_prefix(&strip_base)
                    .unwrap_or(&err_item.key)
                    .to_string();
                aggregated.errors.push(err_item);
            }
        }
        Ok(aggregated)
    }
}

#[derive(Debug, Default)]
struct S3ListPage {
    items: Vec<(String, u64)>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
    encoding_type_url: bool,
}

fn xml_local_name(tag_name: &str) -> &str {
    tag_name
        .rsplit_once(':')
        .map_or(tag_name, |(_, local)| local)
}

fn decode_xml_entities(input: &str) -> Result<String, StorageError> {
    if !input.contains('&') {
        return Ok(input.to_string());
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            return Err(StorageError::Remote(
                "Malformed S3 XML: unterminated character reference".into(),
            ));
        };
        let entity = &after[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with('#') => {
                let code = if let Some(hex_str) =
                    num.strip_prefix("#x").or_else(|| num.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex_str, 16)
                } else {
                    num[1..].parse::<u32>()
                }
                .map_err(|_| {
                    StorageError::Remote(format!("Malformed S3 XML numeric entity '&{entity};'"))
                })?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    StorageError::Remote(format!(
                        "Invalid S3 XML Unicode scalar value '&{entity};'"
                    ))
                })?;
                out.push(ch);
            }
            _ => {
                return Err(StorageError::Remote(format!(
                    "Unsupported S3 XML entity '&{entity};'"
                )));
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn percent_decode_s3_url(input: &str) -> Result<String, StorageError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(StorageError::Remote(
                        "Malformed percent-encoded S3 key".into(),
                    ));
                }
                let hex_str = &input[i + 1..i + 3];
                let val = u8::from_str_radix(hex_str, 16).map_err(|_| {
                    StorageError::Remote(format!("Invalid percent escape '%{hex_str}' in S3 key"))
                })?;
                out.push(val);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|e| StorageError::Remote(format!("Invalid UTF-8 in URL-decoded S3 key: {e}")))
}

fn find_xml_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(idx),
            Some(_) | None => {}
        }
    }
    None
}

fn parse_s3_list_bucket_result(xml: &str) -> Result<S3ListPage, StorageError> {
    let mut rest = xml.trim_start_matches('\u{feff}');
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut saw_root = false;
    let mut page = S3ListPage::default();
    let mut cur_key: Option<String> = None;
    let mut cur_size: u64 = 0;

    while !rest.is_empty() {
        if let Some(lt) = rest.find('<') {
            if lt > 0 {
                let decoded = decode_xml_entities(&rest[..lt])?;
                if !stack.is_empty() {
                    text_buf.push_str(&decoded);
                }
                rest = &rest[lt..];
            }
        } else {
            let trailing = rest.trim();
            if !trailing.is_empty() && !stack.is_empty() {
                text_buf.push_str(&decode_xml_entities(trailing)?);
            }
            break;
        }

        if let Some(after) = rest.strip_prefix("<!--") {
            let Some(end) = after.find("-->") else {
                return Err(StorageError::Remote(
                    "Malformed S3 XML: unterminated comment".into(),
                ));
            };
            rest = &after[end + 3..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<![CDATA[") {
            let Some(end) = after.find("]]>") else {
                return Err(StorageError::Remote(
                    "Malformed S3 XML: unterminated CDATA section".into(),
                ));
            };
            if !stack.is_empty() {
                text_buf.push_str(&after[..end]);
            }
            rest = &after[end + 3..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                return Err(StorageError::Remote(
                    "Malformed S3 XML: unterminated processing instruction".into(),
                ));
            };
            rest = &after[end + 2..];
            continue;
        }
        if rest.starts_with("<!") {
            let Some(end) = find_xml_tag_end(&rest[2..]) else {
                return Err(StorageError::Remote(
                    "Malformed S3 XML: unterminated declaration".into(),
                ));
            };
            rest = &rest[2 + end + 1..];
            continue;
        }

        let Some(gt) = find_xml_tag_end(&rest[1..]) else {
            return Err(StorageError::Remote(
                "Malformed S3 XML: unterminated tag".into(),
            ));
        };
        let raw_tag = rest[1..=gt].trim();
        rest = &rest[gt + 2..];

        if let Some(closing) = raw_tag.strip_prefix('/') {
            let local = xml_local_name(closing.trim());
            let Some(open) = stack.last() else {
                return Err(StorageError::Remote(format!(
                    "Malformed S3 XML: unexpected closing tag '</{local}>'"
                )));
            };
            if open != local {
                return Err(StorageError::Remote(format!(
                    "Malformed S3 XML: mismatched closing tag '</{local}>' for '<{open}>'"
                )));
            }
            let path: Vec<&str> = stack.iter().map(String::as_str).collect();
            match path.as_slice() {
                ["ListBucketResult", "Contents", "Key"] => {
                    cur_key = Some(std::mem::take(&mut text_buf));
                }
                ["ListBucketResult", "Contents", "Size"] => {
                    cur_size = text_buf.trim().parse::<u64>().unwrap_or(0);
                    text_buf.clear();
                }
                ["ListBucketResult", "Contents"] => {
                    if let Some(k) = cur_key.take() {
                        page.items.push((k, cur_size));
                    }
                    cur_size = 0;
                    text_buf.clear();
                }
                ["ListBucketResult", "IsTruncated"] => {
                    let val = text_buf.trim();
                    if val.eq_ignore_ascii_case("true") {
                        page.is_truncated = true;
                    } else if val.eq_ignore_ascii_case("false") {
                        page.is_truncated = false;
                    } else {
                        return Err(StorageError::Remote(format!(
                            "Malformed S3 XML: invalid IsTruncated value '{val}'"
                        )));
                    }
                    text_buf.clear();
                }
                ["ListBucketResult", "NextContinuationToken"] => {
                    let token = std::mem::take(&mut text_buf);
                    if !token.is_empty() {
                        page.next_continuation_token = Some(token);
                    }
                }
                ["ListBucketResult", "EncodingType"] => {
                    if text_buf.trim().eq_ignore_ascii_case("url") {
                        page.encoding_type_url = true;
                    }
                    text_buf.clear();
                }
                _ => {
                    text_buf.clear();
                }
            }
            stack.pop();
        } else {
            let (tag_body, self_closing) = match raw_tag.strip_suffix('/') {
                Some(body) => (body.trim(), true),
                None => (raw_tag, false),
            };
            let name = tag_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or_default();
            if name.is_empty() {
                return Err(StorageError::Remote(
                    "Malformed S3 XML: empty element tag name".into(),
                ));
            }
            let local = xml_local_name(name).to_string();
            if stack.is_empty() && local == "ListBucketResult" {
                saw_root = true;
            }
            if stack.len() == 1 && stack[0] == "ListBucketResult" && local == "Contents" {
                cur_key = None;
                cur_size = 0;
            }
            text_buf.clear();
            if !self_closing {
                stack.push(local);
            }
        }
    }

    if !saw_root {
        return Err(StorageError::Remote(
            "Malformed S3 XML: missing ListBucketResult root element".into(),
        ));
    }
    if !stack.is_empty() {
        return Err(StorageError::Remote(format!(
            "Malformed S3 XML: unclosed element '<{}>'",
            stack.last().map_or("", String::as_str)
        )));
    }
    if page.encoding_type_url {
        for (key, _) in &mut page.items {
            *key = percent_decode_s3_url(key)?;
        }
    }
    Ok(page)
}

fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Build an AWS S3 `DeleteObjects` XML request payload for `full_keys`.
pub fn build_s3_delete_objects_xml(full_keys: &[String]) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
    );
    for key in full_keys {
        xml.push_str("<Object><Key>");
        xml.push_str(&escape_xml_text(key));
        xml.push_str("</Key></Object>");
    }
    xml.push_str("</Delete>");
    xml
}

/// Pure-Rust RFC 1321 MD5 digest used strictly for S3 `DeleteObjects` `Content-MD5` integrity headers.
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const TABLE: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((input.len() + 8) / 64 + 1) * 64);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xefcd_ab89;
    let mut c0: u32 = 0x98ba_dcfe;
    let mut d0: u32 = 0x1032_5476;

    for block in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (idx, word) in words.iter_mut().enumerate() {
            let off = idx * 4;
            *word =
                u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
        }
        let mut reg_a = a0;
        let mut reg_b = b0;
        let mut reg_c = c0;
        let mut reg_d = d0;
        for round in 0..64 {
            let (func_val, word_idx) = match round {
                0..=15 => ((reg_b & reg_c) | ((!reg_b) & reg_d), round),
                16..=31 => ((reg_d & reg_b) | ((!reg_d) & reg_c), (5 * round + 1) % 16),
                32..=47 => (reg_b ^ reg_c ^ reg_d, (3 * round + 5) % 16),
                _ => (reg_c ^ (reg_b | (!reg_d)), (7 * round) % 16),
            };
            let next_a = reg_d;
            let sum = reg_a
                .wrapping_add(func_val)
                .wrapping_add(TABLE[round])
                .wrapping_add(words[word_idx]);
            reg_d = reg_c;
            reg_c = reg_b;
            reg_b = reg_b.wrapping_add(sum.rotate_left(SHIFTS[round]));
            reg_a = next_a;
        }
        a0 = a0.wrapping_add(reg_a);
        b0 = b0.wrapping_add(reg_b);
        c0 = c0.wrapping_add(reg_c);
        d0 = d0.wrapping_add(reg_d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Compute the Base64-encoded RFC 1864 `Content-MD5` header value for S3 `DeleteObjects`.
pub fn content_md5_b64(input: &[u8]) -> String {
    B64.encode(md5_digest(input))
}

fn parse_s3_delete_result(xml: &str) -> Result<BatchDeleteResult, StorageError> {
    let mut rest = xml.trim_start_matches('\u{feff}');
    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut saw_root = false;
    let mut result = BatchDeleteResult::default();
    let mut err_key = String::new();
    let mut err_code = String::new();
    let mut err_message = String::new();

    while !rest.is_empty() {
        if let Some(lt) = rest.find('<') {
            if lt > 0 {
                let decoded = decode_xml_entities(&rest[..lt])?;
                if !stack.is_empty() {
                    text_buf.push_str(&decoded);
                }
                rest = &rest[lt..];
            }
        } else {
            break;
        }
        if let Some(after) = rest.strip_prefix("<!--") {
            let Some(end) = after.find("-->") else {
                return Err(StorageError::Remote(
                    "Malformed S3 DeleteResult XML: unterminated comment".into(),
                ));
            };
            rest = &after[end + 3..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                return Err(StorageError::Remote(
                    "Malformed S3 DeleteResult XML: unterminated processing instruction".into(),
                ));
            };
            rest = &after[end + 2..];
            continue;
        }
        let Some(gt) = find_xml_tag_end(&rest[1..]) else {
            return Err(StorageError::Remote(
                "Malformed S3 DeleteResult XML: unterminated tag".into(),
            ));
        };
        let raw_tag = rest[1..=gt].trim();
        rest = &rest[gt + 2..];

        if let Some(closing) = raw_tag.strip_prefix('/') {
            let local = xml_local_name(closing.trim());
            let Some(open) = stack.last() else {
                return Err(StorageError::Remote(format!(
                    "Malformed S3 DeleteResult XML: unexpected closing tag '</{local}>'"
                )));
            };
            if open != local {
                return Err(StorageError::Remote(format!(
                    "Malformed S3 DeleteResult XML: mismatched closing tag '</{local}>'"
                )));
            }
            let path: Vec<&str> = stack.iter().map(String::as_str).collect();
            match path.as_slice() {
                ["DeleteResult", "Deleted", "Key"] => {
                    result.deleted.push(std::mem::take(&mut text_buf));
                }
                ["DeleteResult", "Error", "Key"] => {
                    err_key = std::mem::take(&mut text_buf);
                }
                ["DeleteResult", "Error", "Code"] => {
                    err_code = std::mem::take(&mut text_buf);
                }
                ["DeleteResult", "Error", "Message"] => {
                    err_message = std::mem::take(&mut text_buf);
                }
                ["DeleteResult", "Error"] => {
                    result.errors.push(BatchDeleteError {
                        key: std::mem::take(&mut err_key),
                        code: std::mem::take(&mut err_code),
                        message: std::mem::take(&mut err_message),
                    });
                    text_buf.clear();
                }
                _ => {
                    text_buf.clear();
                }
            }
            stack.pop();
        } else {
            let (tag_body, self_closing) = match raw_tag.strip_suffix('/') {
                Some(body) => (body.trim(), true),
                None => (raw_tag, false),
            };
            let name = tag_body
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or_default();
            if name.is_empty() {
                return Err(StorageError::Remote(
                    "Malformed S3 DeleteResult XML: empty element tag".into(),
                ));
            }
            let local = xml_local_name(name).to_string();
            if stack.is_empty() && local == "DeleteResult" {
                saw_root = true;
            }
            if stack.len() == 1 && stack[0] == "DeleteResult" && local == "Error" {
                err_key.clear();
                err_code.clear();
                err_message.clear();
            }
            text_buf.clear();
            if !self_closing {
                stack.push(local);
            }
        }
    }
    if !saw_root {
        return Err(StorageError::Remote(
            "Malformed S3 DeleteResult XML: missing DeleteResult root element".into(),
        ));
    }
    if !stack.is_empty() {
        return Err(StorageError::Remote(
            "Malformed S3 DeleteResult XML: unclosed element".into(),
        ));
    }
    Ok(result)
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

const fn default_abandoned_upload_ttl_secs() -> u64 {
    DEFAULT_UPLOAD_LEASE_TTL_SECS
}

const fn default_gc_grace_secs() -> u64 {
    DEFAULT_GC_GRACE_SECS
}

const fn default_retired_proposal_retention_secs() -> u64 {
    DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS
}

/// Organization-wide or effective repository retention and storage quota policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetentionQuotaPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
    #[serde(default = "default_abandoned_upload_ttl_secs")]
    pub abandoned_upload_ttl_secs: u64,
    #[serde(default = "default_gc_grace_secs")]
    pub gc_grace_secs: u64,
    #[serde(default = "default_retired_proposal_retention_secs")]
    pub retired_proposal_retention_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_audit_entries: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_compaction_interval_secs: Option<u64>,
}

impl Default for RetentionQuotaPolicy {
    fn default() -> Self {
        Self {
            max_storage_bytes: None,
            abandoned_upload_ttl_secs: DEFAULT_UPLOAD_LEASE_TTL_SECS,
            gc_grace_secs: DEFAULT_GC_GRACE_SECS,
            retired_proposal_retention_secs: DEFAULT_RETIRED_PROPOSAL_RETENTION_SECS,
            retained_audit_entries: None,
            checkpoint_compaction_interval_secs: None,
        }
    }
}

/// Per-repository overrides to an organization's [`RetentionQuotaPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoRetentionQuotaOverride {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_storage_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abandoned_upload_ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gc_grace_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_proposal_retention_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retained_audit_entries: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_compaction_interval_secs: Option<u64>,
}

impl RepoRetentionQuotaOverride {
    /// Merge this repository override with `org_policy`, failing closed if the repository attempts
    /// to exceed the organization's `max_storage_bytes` ceiling.
    pub fn merge_with_org(
        &self,
        org_policy: &RetentionQuotaPolicy,
    ) -> Result<RetentionQuotaPolicy, String> {
        let max_storage_bytes = match (org_policy.max_storage_bytes, self.max_storage_bytes) {
            (Some(org_cap), Some(repo_cap)) if repo_cap > org_cap => {
                return Err(format!(
                    "repo maxStorageBytes ({repo_cap}) cannot exceed org maxStorageBytes ceiling ({org_cap})"
                ));
            }
            (Some(org_cap), None) => Some(org_cap),
            (_, Some(repo_cap)) => Some(repo_cap),
            (None, None) => None,
        };
        Ok(RetentionQuotaPolicy {
            max_storage_bytes,
            abandoned_upload_ttl_secs: self
                .abandoned_upload_ttl_secs
                .unwrap_or(org_policy.abandoned_upload_ttl_secs),
            gc_grace_secs: self.gc_grace_secs.unwrap_or(org_policy.gc_grace_secs),
            retired_proposal_retention_secs: self
                .retired_proposal_retention_secs
                .unwrap_or(org_policy.retired_proposal_retention_secs),
            retained_audit_entries: self
                .retained_audit_entries
                .or(org_policy.retained_audit_entries),
            checkpoint_compaction_interval_secs: self
                .checkpoint_compaction_interval_secs
                .or(org_policy.checkpoint_compaction_interval_secs),
        })
    }
}

/// Persisted mark entry for an unreachable object awaiting GC grace-window expiration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerGcMarkEntry {
    pub marked_at_unix: u64,
    pub category: GcCategory,
    pub byte_len: u64,
}

/// Persisted upload-in-progress lease pinning uploaded keys against concurrent server GC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerUploadLease {
    pub lease_id: String,
    pub owner: String,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub keys: BTreeSet<String>,
}

/// Retired proposal record retained until `retired_proposal_retention_secs` expires.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRetiredProposal {
    pub slug: String,
    pub retired_at_unix: u64,
    #[serde(default)]
    pub patch_ids: Vec<String>,
    #[serde(default)]
    pub keys: BTreeSet<String>,
}

/// Persisted per-repository GC marks, active upload leases, retired proposals, and shredded scopes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoGcState {
    #[serde(default)]
    pub marks: BTreeMap<String, ServerGcMarkEntry>,
    #[serde(default)]
    pub upload_leases: BTreeMap<String, ServerUploadLease>,
    #[serde(default)]
    pub retired_proposals: Vec<ServerRetiredProposal>,
    #[serde(default)]
    pub shredded_scopes: BTreeMap<String, ShreddedScopeRecord>,
    #[serde(default)]
    pub scope_object_keys: BTreeMap<String, BTreeSet<String>>,
}

/// Organization metadata record stored in [`MetadataStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgRecord {
    pub org_id: String,
    pub display_name: String,
    #[serde(default)]
    pub version: u64,
    pub policy: OrgCapabilityPolicy,
    #[serde(default)]
    pub retention_policy: RetentionQuotaPolicy,
    pub created_at: u64,
}

/// Compact verified tip metadata persisted in [`RepoRecord`] so fast-forward pushes
/// can verify strictly `O(new_entries)` without replaying from genesis.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoTipVerificationState {
    pub tip_entry_count: usize,
    pub tip_entry_hash: String,
    pub tip_frontier_index: usize,
    pub tip_checkpoint_hash: String,
    pub tip_merkle_root: String,
    #[serde(default)]
    pub actor_max_recorded_at: BTreeMap<String, u64>,
    #[serde(default)]
    pub non_excised_actors: std::collections::BTreeSet<String>,
}

/// Repository metadata record stored in [`MetadataStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoRecord {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub advisory_leases: BTreeMap<String, ket_workspace::advisory::Lease>,
    #[serde(default)]
    pub(crate) intake: crate::tenant::intake::Intake,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) private_lenses: BTreeMap<String, ket_workspace::workspace::private_lens::PrivateLens>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub(crate) retired_lenses: std::collections::BTreeSet<String>,
    #[serde(default)]
    pub verifier: crate::tenant::verifier::Queue,
    #[serde(default)]
    pub restrictions: ket_workspace::security::Restrictions,
    pub org: String,
    pub repo: String,
    #[serde(default)]
    pub version: u64,
    pub repo_override: RepoCapabilityOverride,
    #[serde(default)]
    pub retention_override: RepoRetentionQuotaOverride,
    #[serde(default)]
    pub gc_state: RepoGcState,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tip_state: Option<RepoTipVerificationState>,
    #[serde(default)]
    pub release_trust_roots: Vec<ReleaseTrustRoot>,
    #[serde(default)]
    pub release_attestations: Vec<LmsReleaseAttestation>,
    #[serde(default)]
    pub track_state: PersistedTrackState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_repository_id: Option<String>,
    #[serde(default)]
    pub enrolled_keys: BTreeMap<String, String>,
    #[serde(default)]
    pub enrolled_policies: BTreeMap<String, CapabilityPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format_activation: Option<ket_crypto::change_set::FormatActivationRecord>,
    #[serde(default)]
    pub partial_sync_policy: ket_workspace::remote::change_set::PartialSyncDisclosurePolicy,
    pub created_at: u64,
}

/// Atomic sync publication payload committed as a single transaction/CAS unit.
#[derive(Debug, Clone)]
pub struct SyncCommit {
    pub expected_version: u64,
    pub expected_head_manifest: Option<String>,
    pub updated_repo: RepoRecord,
    pub new_audit_entries: Vec<AuditIndexEntry>,
}

fn audit_entry_content_matches(a: &AuditIndexEntry, b: &AuditIndexEntry) -> bool {
    a.org == b.org
        && a.repo == b.repo
        && a.index == b.index
        && a.patch_id == b.patch_id
        && a.author == b.author
        && a.entry_hash == b.entry_hash
}

fn deduplicate_and_validate_audit_batch(
    org: &str,
    repo: &str,
    entries: &[AuditIndexEntry],
) -> Result<Vec<AuditIndexEntry>, StorageError> {
    let mut by_index: BTreeMap<usize, AuditIndexEntry> = BTreeMap::new();
    for entry in entries {
        validate_identifier(&entry.org, "org")?;
        validate_identifier(&entry.repo, "repo")?;
        if entry.org != org || entry.repo != repo {
            return Err(StorageError::Conflict(format!(
                "audit entry for '{}/{}' does not match target repository '{org}/{repo}'",
                entry.org, entry.repo
            )));
        }
        if let Some(prev) = by_index.get(&entry.index) {
            if !audit_entry_content_matches(prev, entry) {
                return Err(StorageError::Conflict(format!(
                    "conflicting audit entry at index {} for '{org}/{repo}'",
                    entry.index
                )));
            }
        } else {
            by_index.insert(entry.index, entry.clone());
        }
    }
    Ok(by_index.into_values().collect())
}

fn merge_audit_entries_checked(
    existing: &mut Vec<AuditIndexEntry>,
    incoming: Vec<AuditIndexEntry>,
) -> Result<(), StorageError> {
    for entry in incoming {
        if let Some(prev) = existing.iter().find(|e| e.index == entry.index) {
            if !audit_entry_content_matches(prev, &entry) {
                return Err(StorageError::Conflict(format!(
                    "conflicting audit entry at index {} for '{}/{}' (existing hash '{}', new hash '{}')",
                    entry.index, entry.org, entry.repo, prev.entry_hash, entry.entry_hash
                )));
            }
        } else {
            existing.push(entry);
        }
    }
    existing.sort_by_key(|e| e.index);
    Ok(())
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
    fn coordination(&self) -> Option<&dyn crate::coordination::Coordination> {
        None
    }
    /// Whether `read_repo_events_after` uses an indexed query suitable for cross-replica
    /// background outbox polling when only intake streams are active.
    fn supports_fast_outbox_poll(&self) -> bool {
        false
    }

    fn upsert_org(&self, org: OrgRecord) -> Result<(), StorageError>;
    fn create_org_if_absent(&self, org: OrgRecord) -> Result<bool, StorageError>;
    fn upsert_org_with_events(
        &self,
        org: OrgRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.upsert_org(org)?;
        self.append_repo_events(events, retention)
    }
    fn compare_and_swap_org(
        &self,
        expected_version: u64,
        updated: OrgRecord,
    ) -> Result<OrgRecord, StorageError> {
        self.compare_and_swap_org_with_events(
            expected_version,
            updated,
            Vec::new(),
            OutboxRetention::default(),
        )
        .map(|(org, _)| org)
    }
    fn compare_and_swap_org_with_events(
        &self,
        expected_version: u64,
        updated: OrgRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OrgRecord, Vec<RepoSseEvent>), StorageError>;
    fn compare_and_swap_org_with_repo_checks_and_events(
        &self,
        expected_version: u64,
        updated: OrgRecord,
        _expected_repo_versions: &[(String, u64)],
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OrgRecord, Vec<RepoSseEvent>), StorageError> {
        self.compare_and_swap_org_with_events(expected_version, updated, events, retention)
    }
    fn get_org(&self, org_id: &str) -> Result<Option<OrgRecord>, StorageError>;
    fn list_orgs(&self) -> Result<Vec<OrgRecord>, StorageError>;

    fn upsert_repo(&self, repo: RepoRecord) -> Result<(), StorageError>;
    fn create_repo_if_absent(&self, repo: RepoRecord) -> Result<bool, StorageError>;
    fn create_repo_if_absent_with_org_cas(
        &self,
        expected_org_version: u64,
        repo: RepoRecord,
    ) -> Result<bool, StorageError>;
    fn compare_and_swap_repo(
        &self,
        expected_version: u64,
        updated: RepoRecord,
    ) -> Result<RepoRecord, StorageError> {
        self.compare_and_swap_repo_with_events(
            expected_version,
            updated,
            Vec::new(),
            OutboxRetention::default(),
        )
        .map(|(repo, _)| repo)
    }
    fn compare_and_swap_repo_with_events(
        &self,
        expected_version: u64,
        updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError>;
    fn compare_and_swap_repo_with_org_check_and_events(
        &self,
        expected_version: u64,
        _expected_org_version: u64,
        updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        self.compare_and_swap_repo_with_events(expected_version, updated, events, retention)
    }
    fn compare_and_swap_repo_with_events_and_intake_wakes(
        &self,
        expected_version: u64,
        updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
        _intake_wake_slugs: Vec<String>,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        self.compare_and_swap_repo_with_events(expected_version, updated, events, retention)
    }
    fn commit_sync_atomic(&self, commit: SyncCommit) -> Result<RepoRecord, StorageError> {
        self.commit_sync_atomic_with_events(commit, Vec::new(), OutboxRetention::default())
            .map(|(repo, _)| repo)
    }
    fn commit_sync_atomic_with_events(
        &self,
        commit: SyncCommit,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError>;
    fn commit_sync_atomic_with_events_and_intake_wakes(
        &self,
        commit: SyncCommit,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
        _intake_wake_slugs: Vec<String>,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        self.commit_sync_atomic_with_events(commit, events, retention)
    }
    fn latest_intake_wake_seq(&self, _org: &str, _repo: &str) -> Result<u64, StorageError> {
        Ok(0)
    }
    fn read_intake_wakes_after(
        &self,
        _org: &str,
        _repo: &str,
        _after_seq: u64,
    ) -> Result<IntakeWakeBatch, StorageError> {
        Ok(IntakeWakeBatch::default())
    }
    fn get_repo(&self, org: &str, repo: &str) -> Result<Option<RepoRecord>, StorageError>;
    fn get_repo_with_event_window(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Option<(RepoRecord, RepoEventWindow)>, StorageError>;
    fn list_repos(&self, org: &str) -> Result<Vec<RepoRecord>, StorageError>;

    fn save_crl(&self, crl: SignedCrl) -> Result<(), StorageError>;
    fn save_crl_with_events(
        &self,
        crl: SignedCrl,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.save_crl(crl)?;
        self.append_repo_events(events, retention)
    }
    fn compare_and_swap_crl_with_events(
        &self,
        expected_sequence: u64,
        expected_signature: Option<&str>,
        crl: SignedCrl,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError>;
    fn load_crl(&self) -> Result<Option<SignedCrl>, StorageError>;

    fn append_audit_entries(&self, entries: Vec<AuditIndexEntry>) -> Result<(), StorageError>;
    fn list_audit_entries(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<AuditIndexEntry>, StorageError>;

    fn register_tenant_token(&self, token: TenantTokenRecord) -> Result<(), StorageError>;
    fn register_tenant_token_with_events(
        &self,
        token: TenantTokenRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.register_tenant_token(token)?;
        self.append_repo_events(events, retention)
    }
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
    ) -> Result<bool, StorageError> {
        self.revoke_tenant_token_with_events(
            org,
            repo,
            token_id_or_sha256,
            revoked_at,
            Vec::new(),
            OutboxRetention::default(),
        )
        .map(|(revoked, _)| revoked)
    }
    fn revoke_tenant_token_with_events(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        revoked_at: u64,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(bool, Vec<RepoSseEvent>), StorageError> {
        self.revoke_tenant_token_if_current(
            org, repo, token_id_or_sha256, None, revoked_at, events, retention,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn revoke_tenant_token_if_current(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        expected: Option<&TenantTokenRecord>,
        revoked_at: u64,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(bool, Vec<RepoSseEvent>), StorageError>;
    fn list_tenant_tokens(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<TenantTokenRecord>, StorageError>;

    fn save_delegated_cert(&self, cert: ShortLivedCert) -> Result<(), StorageError>;
    fn save_delegated_cert_with_events(
        &self,
        cert: ShortLivedCert,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.save_delegated_cert(cert)?;
        self.append_repo_events(events, retention)
    }
    fn load_delegated_certs(&self) -> Result<Vec<ShortLivedCert>, StorageError>;

    fn append_repo_events(
        &self,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError>;
    fn read_repo_events_after(
        &self,
        org: &str,
        repo: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError>;
    fn prune_repo_events(
        &self,
        org: &str,
        repo: &str,
        retention: OutboxRetention,
        now_unix: u64,
    ) -> Result<usize, StorageError>;
    fn event_outbox_stats(&self) -> Result<OutboxStoreStats, StorageError>;
    fn restore_repo_events(
        &self,
        org: &str,
        repo: &str,
        latest_seq: u64,
        events: Vec<RepoSseEvent>,
    ) -> Result<(), StorageError>;
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacyJsonMetadataDocument {
    orgs: BTreeMap<String, OrgRecord>,
    repos: BTreeMap<String, RepoRecord>,
    crl: Option<SignedCrl>,
    audit_index: BTreeMap<String, Vec<AuditIndexEntry>>,
    tenant_tokens: BTreeMap<String, TenantTokenRecord>,
    #[serde(default)]
    delegated_certs: BTreeMap<String, ShortLivedCert>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RepoShardDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repo: Option<RepoRecord>,
    #[serde(default)]
    audit_entries: Vec<AuditIndexEntry>,
    #[serde(default)]
    latest_event_seq: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    events: Vec<RepoSseEvent>,
}

/// Durable sharded local JSON [`MetadataStore`] backed by per-tenant atomic writes and locks.
#[derive(Debug)]
pub struct LocalJsonMetadataStore {
    root: PathBuf,
    shard_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
}

impl LocalJsonMetadataStore {
    /// Open or initialize a durable sharded JSON metadata store under `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, StorageError> {
        let root = root.as_ref().to_path_buf();
        ensure_directory(&root).map_err(StorageError::Io)?;
        let store = Self {
            root,
            shard_locks: Mutex::new(BTreeMap::new()),
        };
        store.migrate_legacy_metadata_if_present()?;
        Ok(store)
    }

    fn shard_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut guard = self
            .shard_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn orgs_dir(&self) -> PathBuf {
        self.root.join("orgs")
    }

    fn org_file(&self, org_id: &str) -> Result<PathBuf, StorageError> {
        validate_identifier(org_id, "org")?;
        Ok(self.orgs_dir().join(format!("{org_id}.json")))
    }

    fn repo_dir(&self, org: &str, repo: &str) -> Result<PathBuf, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        Ok(self.root.join("repos").join(org).join(repo))
    }

    fn repo_state_file(&self, org: &str, repo: &str) -> Result<PathBuf, StorageError> {
        Ok(self.repo_dir(org, repo)?.join("state.json"))
    }

    fn crl_dir(&self) -> PathBuf {
        self.root.join("crl")
    }

    fn crl_file(&self) -> PathBuf {
        self.crl_dir().join("state.json")
    }

    fn tokens_dir(&self) -> PathBuf {
        self.root.join("tokens")
    }

    fn token_file(&self, token_sha256: &str) -> Option<PathBuf> {
        if token_sha256.is_empty()
            || token_sha256.len() > 128
            || !token_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        Some(self.tokens_dir().join(format!("{token_sha256}.json")))
    }

    fn certs_dir(&self) -> PathBuf {
        self.root.join("certs")
    }

    fn certs_file(&self) -> PathBuf {
        self.certs_dir().join("state.json")
    }

    fn read_json_optional<T: serde::de::DeserializeOwned>(
        path: &Path,
    ) -> Result<Option<T>, StorageError> {
        match fs::read(path) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map(Some)
                .map_err(|e| StorageError::Codec(format!("corrupt {}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), StorageError> {
        let encoded =
            serde_json::to_vec_pretty(value).map_err(|e| StorageError::Codec(e.to_string()))?;
        write_atomic(path, &encoded).map_err(StorageError::Io)
    }

    fn load_repo_shard(&self, org: &str, repo: &str) -> Result<RepoShardDocument, StorageError> {
        let path = self.repo_state_file(org, repo)?;
        Ok(Self::read_json_optional(&path)?.unwrap_or_default())
    }

    fn mutate_repo_shard<T>(
        &self,
        org: &str,
        repo: &str,
        f: impl FnOnce(&mut RepoShardDocument) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let dir = self.repo_dir(org, repo)?;
        let path = dir.join("state.json");
        let lock_key = format!("repo:{org}/{repo}");
        let in_proc_lock = self.shard_lock(&lock_key);
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        let mut shard: RepoShardDocument = Self::read_json_optional(&path)?.unwrap_or_default();
        let res = f(&mut shard)?;
        Self::write_json_atomic(&path, &shard)?;
        Ok(res)
    }

    fn migrate_legacy_metadata_if_present(&self) -> Result<(), StorageError> {
        let legacy_path = self.root.join("metadata.json");
        if !legacy_path
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok(());
        }
        let in_proc_lock = self.shard_lock("legacy-migration");
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&self.root).map_err(StorageError::Io)?;
        let raw = match fs::read(&legacy_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(StorageError::Io(e.to_string())),
        };
        let mut doc: LegacyJsonMetadataDocument = serde_json::from_slice(&raw)
            .map_err(|e| StorageError::Codec(format!("corrupt metadata.json: {e}")))?;

        for org in doc.orgs.into_values() {
            let path = self.org_file(&org.org_id)?;
            if !path
                .try_exists()
                .map_err(|e| StorageError::Io(e.to_string()))?
            {
                Self::write_json_atomic(&path, &org)?;
            }
        }
        for (ns, repo) in doc.repos {
            let path = self.repo_state_file(&repo.org, &repo.repo)?;
            if !path
                .try_exists()
                .map_err(|e| StorageError::Io(e.to_string()))?
            {
                let mut audit_entries = doc.audit_index.remove(&ns).unwrap_or_default();
                audit_entries.sort_by_key(|e| e.index);
                let shard = RepoShardDocument {
                    repo: Some(repo),
                    audit_entries,
                    latest_event_seq: 0,
                    events: Vec::new(),
                };
                Self::write_json_atomic(&path, &shard)?;
            }
        }
        for (ns, mut entries) in doc.audit_index {
            if let Ok((org, repo)) = validate_namespace(&ns) {
                let path = self.repo_state_file(&org, &repo)?;
                if !path
                    .try_exists()
                    .map_err(|e| StorageError::Io(e.to_string()))?
                {
                    entries.sort_by_key(|e| e.index);
                    let shard = RepoShardDocument {
                        repo: None,
                        audit_entries: entries,
                        latest_event_seq: 0,
                        events: Vec::new(),
                    };
                    Self::write_json_atomic(&path, &shard)?;
                }
            }
        }
        if let Some(crl) = doc.crl {
            let path = self.crl_file();
            if !path
                .try_exists()
                .map_err(|e| StorageError::Io(e.to_string()))?
            {
                Self::write_json_atomic(&path, &crl)?;
            }
        }
        for token in doc.tenant_tokens.into_values() {
            if let Some(path) = self.token_file(&token.token_sha256) {
                if !path
                    .try_exists()
                    .map_err(|e| StorageError::Io(e.to_string()))?
                {
                    Self::write_json_atomic(&path, &token)?;
                }
            }
        }
        if !doc.delegated_certs.is_empty() {
            let path = self.certs_file();
            if !path
                .try_exists()
                .map_err(|e| StorageError::Io(e.to_string()))?
            {
                Self::write_json_atomic(&path, &doc.delegated_certs)?;
            }
        }
        let _ = fs::remove_file(&legacy_path);
        Ok(())
    }
}

impl MetadataStore for LocalJsonMetadataStore {
    fn upsert_org(&self, mut org: OrgRecord) -> Result<(), StorageError> {
        validate_identifier(&org.org_id, "org")?;
        let path = self.org_file(&org.org_id)?;
        let dir = self.orgs_dir();
        let in_proc_lock = self.shard_lock(&format!("org:{}", org.org_id));
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        if let Some(existing) = Self::read_json_optional::<OrgRecord>(&path)? {
            org.version = existing.version.saturating_add(1);
        }
        Self::write_json_atomic(&path, &org)
    }

    fn create_org_if_absent(&self, org: OrgRecord) -> Result<bool, StorageError> {
        validate_identifier(&org.org_id, "org")?;
        let path = self.org_file(&org.org_id)?;
        let dir = self.orgs_dir();
        let in_proc_lock = self.shard_lock(&format!("org:{}", org.org_id));
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        if Self::read_json_optional::<OrgRecord>(&path)?.is_some() {
            return Ok(false);
        }
        Self::write_json_atomic(&path, &org)?;
        Ok(true)
    }

    fn compare_and_swap_org_with_events(
        &self,
        expected_version: u64,
        updated: OrgRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OrgRecord, Vec<RepoSseEvent>), StorageError> {
        self.compare_and_swap_org_with_repo_checks_and_events(
            expected_version,
            updated,
            &[],
            events,
            retention,
        )
    }

    fn compare_and_swap_org_with_repo_checks_and_events(
        &self,
        expected_version: u64,
        mut updated: OrgRecord,
        expected_repo_versions: &[(String, u64)],
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OrgRecord, Vec<RepoSseEvent>), StorageError> {
        validate_identifier(&updated.org_id, "org")?;
        for ev in &events {
            let (ev_org, _) = validate_namespace(&ev.tenant)?;
            if ev_org != updated.org_id {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target organization '{}'",
                    ev.tenant, updated.org_id
                )));
            }
        }
        let path = self.org_file(&updated.org_id)?;
        let dir = self.orgs_dir();
        let in_proc_lock = self.shard_lock(&format!("org:{}", updated.org_id));
        let in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        let Some(existing) = Self::read_json_optional::<OrgRecord>(&path)? else {
            return Err(StorageError::NotFound(format!(
                "org '{}' not found",
                updated.org_id
            )));
        };
        if existing.version != expected_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on org '{}': expected version {expected_version}, found {}",
                updated.org_id, existing.version
            )));
        }
        for (repo_name, expected_repo_version) in expected_repo_versions {
            validate_identifier(repo_name, "repo")?;
            let shard = self.load_repo_shard(&updated.org_id, repo_name)?;
            let Some(repo) = shard.repo else {
                return Err(StorageError::Conflict(format!(
                    "concurrent repository removal on '{}/{}'",
                    updated.org_id, repo_name
                )));
            };
            if repo.version != *expected_repo_version {
                return Err(StorageError::Conflict(format!(
                    "concurrent metadata update on '{}/{}': expected version {expected_repo_version}, found {}",
                    updated.org_id, repo_name, repo.version
                )));
            }
        }
        updated.version = expected_version.saturating_add(1);
        Self::write_json_atomic(&path, &updated)?;
        drop(lock);
        drop(in_proc);
        let committed_events = self.append_repo_events(events, retention)?;
        Ok((updated, committed_events))
    }

    fn get_org(&self, org_id: &str) -> Result<Option<OrgRecord>, StorageError> {
        let path = self.org_file(org_id)?;
        Self::read_json_optional(&path)
    }

    fn list_orgs(&self) -> Result<Vec<OrgRecord>, StorageError> {
        let dir = self.orgs_dir();
        if !dir
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok(Vec::new());
        }
        let mut orgs = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| StorageError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| StorageError::Io(e.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Some(org) = Self::read_json_optional::<OrgRecord>(&path)? {
                orgs.push(org);
            }
        }
        orgs.sort_by(|a, b| a.org_id.cmp(&b.org_id));
        Ok(orgs)
    }

    fn upsert_repo(&self, mut repo: RepoRecord) -> Result<(), StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let org = repo.org.clone();
        let repo_name = repo.repo.clone();
        self.mutate_repo_shard(&org, &repo_name, |shard| {
            if let Some(ref existing) = shard.repo {
                repo.version = existing.version.saturating_add(1);
            }
            shard.repo = Some(repo);
            Ok(())
        })
    }

    fn create_repo_if_absent(&self, repo: RepoRecord) -> Result<bool, StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let org = repo.org.clone();
        let repo_name = repo.repo.clone();
        let dir = self.repo_dir(&org, &repo_name)?;
        let path = dir.join("state.json");
        let in_proc_lock = self.shard_lock(&format!("repo:{org}/{repo_name}"));
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        let mut shard: RepoShardDocument = Self::read_json_optional(&path)?.unwrap_or_default();
        if shard.repo.is_some() {
            return Ok(false);
        }
        shard.repo = Some(repo);
        Self::write_json_atomic(&path, &shard)?;
        Ok(true)
    }

    fn create_repo_if_absent_with_org_cas(
        &self,
        expected_org_version: u64,
        repo: RepoRecord,
    ) -> Result<bool, StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let org_name = repo.org.clone();
        let repo_name = repo.repo.clone();
        let org_dir = self.orgs_dir();
        let org_path = self.org_file(&org_name)?;
        let org_in_proc_lock = self.shard_lock(&format!("org:{org_name}"));
        let _org_in_proc = org_in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _org_lock = WorkspaceLock::acquire(&org_dir).map_err(StorageError::Io)?;
        let Some(mut existing_org) = Self::read_json_optional::<OrgRecord>(&org_path)? else {
            return Err(StorageError::NotFound(format!(
                "org '{org_name}' not found"
            )));
        };
        if existing_org.version != expected_org_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on org '{org_name}': expected version {expected_org_version}, found {}",
                existing_org.version
            )));
        }

        let repo_dir = self.repo_dir(&org_name, &repo_name)?;
        let repo_path = repo_dir.join("state.json");
        let repo_in_proc_lock = self.shard_lock(&format!("repo:{org_name}/{repo_name}"));
        let _repo_in_proc = repo_in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _repo_lock = WorkspaceLock::acquire(&repo_dir).map_err(StorageError::Io)?;
        let mut shard: RepoShardDocument =
            Self::read_json_optional(&repo_path)?.unwrap_or_default();
        if shard.repo.is_some() {
            return Ok(false);
        }
        existing_org.version = expected_org_version.saturating_add(1);
        shard.repo = Some(repo);
        Self::write_json_atomic(&repo_path, &shard)?;
        Self::write_json_atomic(&org_path, &existing_org)?;
        Ok(true)
    }

    fn compare_and_swap_repo_with_events(
        &self,
        expected_version: u64,
        mut updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        validate_identifier(&updated.org, "org")?;
        validate_identifier(&updated.repo, "repo")?;
        let org = updated.org.clone();
        let repo_name = updated.repo.clone();
        let expected_ns = format!("{org}/{repo_name}");
        for ev in &events {
            if ev.tenant != expected_ns {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target repository '{expected_ns}'",
                    ev.tenant
                )));
            }
        }
        let now_unix = unix_now_secs();
        self.mutate_repo_shard(&org, &repo_name, |shard| {
            let Some(ref existing) = shard.repo else {
                return Err(StorageError::NotFound(format!(
                    "repo '{org}/{repo_name}' not found"
                )));
            };
            if existing.version != expected_version {
                return Err(StorageError::Conflict(format!(
                    "concurrent metadata update on '{org}/{repo_name}': expected version {expected_version}, found {}",
                    existing.version
                )));
            }
            updated.version = expected_version.saturating_add(1);
            let mut committed_events = Vec::with_capacity(events.len());
            for pending in events {
                shard.latest_event_seq = shard.latest_event_seq.saturating_add(1);
                let ev = pending.into_sse_event(shard.latest_event_seq);
                shard.events.push(ev.clone());
                committed_events.push(ev);
            }
            if !committed_events.is_empty() {
                trim_event_vec(&mut shard.events, shard.latest_event_seq, retention, now_unix);
            }
            shard.repo = Some(updated.clone());
            Ok((updated, committed_events))
        })
    }

    fn compare_and_swap_repo_with_org_check_and_events(
        &self,
        expected_version: u64,
        expected_org_version: u64,
        updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        validate_identifier(&updated.org, "org")?;
        validate_identifier(&updated.repo, "repo")?;
        let org_path = self.org_file(&updated.org)?;
        let org_dir = self.orgs_dir();
        let org_in_proc = self.shard_lock(&format!("org:{}", updated.org));
        let _org_in_proc_guard = org_in_proc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _org_lock = WorkspaceLock::acquire(&org_dir).map_err(StorageError::Io)?;
        let Some(existing_org) = Self::read_json_optional::<OrgRecord>(&org_path)? else {
            return Err(StorageError::NotFound(format!(
                "org '{}' not found",
                updated.org
            )));
        };
        if existing_org.version != expected_org_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on org '{}': expected version {expected_org_version}, found {}",
                updated.org, existing_org.version
            )));
        }
        self.compare_and_swap_repo_with_events(expected_version, updated, events, retention)
    }

    fn commit_sync_atomic_with_events(
        &self,
        commit: SyncCommit,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        let org = commit.updated_repo.org.clone();
        let repo_name = commit.updated_repo.repo.clone();
        validate_identifier(&org, "org")?;
        validate_identifier(&repo_name, "repo")?;
        let expected_ns = format!("{org}/{repo_name}");
        for ev in &events {
            if ev.tenant != expected_ns {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target repository '{expected_ns}'",
                    ev.tenant
                )));
            }
        }
        let validated_audit =
            deduplicate_and_validate_audit_batch(&org, &repo_name, &commit.new_audit_entries)?;
        let expected_version = commit.expected_version;
        let expected_head_manifest = commit.expected_head_manifest;
        let mut updated_repo = commit.updated_repo;
        let now_unix = unix_now_secs();

        self.mutate_repo_shard(&org, &repo_name, |shard| {
            let Some(ref existing) = shard.repo else {
                return Err(StorageError::NotFound(format!(
                    "repo '{org}/{repo_name}' not found"
                )));
            };
            if existing.version != expected_version {
                return Err(StorageError::Conflict(format!(
                    "concurrent sync/metadata update on '{org}/{repo_name}': expected version {expected_version}, found {}",
                    existing.version
                )));
            }
            let current_manifest = existing.head.as_ref().map(|h| h.manifest.as_str());
            if current_manifest != expected_head_manifest.as_deref() {
                return Err(StorageError::Conflict(format!(
                    "concurrent HEAD change on '{org}/{repo_name}'"
                )));
            }
            let mut staged_audit = shard.audit_entries.clone();
            merge_audit_entries_checked(&mut staged_audit, validated_audit)?;
            updated_repo.version = expected_version.saturating_add(1);
            let mut committed_events = Vec::with_capacity(events.len());
            for pending in events {
                shard.latest_event_seq = shard.latest_event_seq.saturating_add(1);
                let ev = pending.into_sse_event(shard.latest_event_seq);
                shard.events.push(ev.clone());
                committed_events.push(ev);
            }
            if !committed_events.is_empty() {
                trim_event_vec(&mut shard.events, shard.latest_event_seq, retention, now_unix);
            }
            shard.audit_entries = staged_audit;
            shard.repo = Some(updated_repo.clone());
            Ok((updated_repo, committed_events))
        })
    }

    fn get_repo(&self, org: &str, repo: &str) -> Result<Option<RepoRecord>, StorageError> {
        Ok(self.load_repo_shard(org, repo)?.repo)
    }

    fn get_repo_with_event_window(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Option<(RepoRecord, RepoEventWindow)>, StorageError> {
        let shard = self.load_repo_shard(org, repo)?;
        let Some(record) = shard.repo else {
            return Ok(None);
        };
        let window = window_from_slice(shard.latest_event_seq, &shard.events);
        Ok(Some((record, window)))
    }

    fn list_repos(&self, org: &str) -> Result<Vec<RepoRecord>, StorageError> {
        validate_identifier(org, "org")?;
        let dir = self.root.join("repos").join(org);
        if !dir
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok(Vec::new());
        }
        let mut repos = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| StorageError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| StorageError::Io(e.to_string()))?;
            if !entry
                .file_type()
                .map_err(|e| StorageError::Io(e.to_string()))?
                .is_dir()
            {
                continue;
            }
            let state_path = entry.path().join("state.json");
            if let Some(shard) = Self::read_json_optional::<RepoShardDocument>(&state_path)? {
                if let Some(record) = shard.repo {
                    if record.org == org {
                        repos.push(record);
                    }
                }
            }
        }
        repos.sort_by(|a, b| a.repo.cmp(&b.repo));
        Ok(repos)
    }

    fn save_crl(&self, crl: SignedCrl) -> Result<(), StorageError> {
        let dir = self.crl_dir();
        let path = self.crl_file();
        let in_proc_lock = self.shard_lock("crl");
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        Self::write_json_atomic(&path, &crl)
    }

    fn compare_and_swap_crl_with_events(
        &self,
        expected_sequence: u64,
        expected_signature: Option<&str>,
        crl: SignedCrl,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        let dir = self.crl_dir();
        let path = self.crl_file();
        let in_proc_lock = self.shard_lock("crl");
        let in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        let existing: Option<SignedCrl> = Self::read_json_optional(&path)?;
        match existing {
            Some(ref current) => {
                if current.sequence != expected_sequence
                    || current.issuer_signature.as_deref() != expected_signature
                {
                    return Err(StorageError::Conflict(format!(
                        "concurrent CRL update: expected sequence {expected_sequence}, found {}",
                        current.sequence
                    )));
                }
            }
            None => {
                if expected_sequence != 0 || expected_signature.is_some() {
                    return Err(StorageError::Conflict(format!(
                        "concurrent CRL update: expected sequence {expected_sequence}, found none"
                    )));
                }
            }
        }
        Self::write_json_atomic(&path, &crl)?;
        drop(lock);
        drop(in_proc);
        self.append_repo_events(events, retention)
    }

    fn load_crl(&self) -> Result<Option<SignedCrl>, StorageError> {
        let path = self.crl_file();
        Self::read_json_optional(&path)
    }

    fn append_audit_entries(&self, entries: Vec<AuditIndexEntry>) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut grouped: BTreeMap<(String, String), Vec<AuditIndexEntry>> = BTreeMap::new();
        for entry in entries {
            validate_identifier(&entry.org, "org")?;
            validate_identifier(&entry.repo, "repo")?;
            grouped
                .entry((entry.org.clone(), entry.repo.clone()))
                .or_default()
                .push(entry);
        }
        for ((org, repo), batch) in grouped {
            let validated = deduplicate_and_validate_audit_batch(&org, &repo, &batch)?;
            self.mutate_repo_shard(&org, &repo, |shard| {
                let mut staged = shard.audit_entries.clone();
                merge_audit_entries_checked(&mut staged, validated)?;
                shard.audit_entries = staged;
                Ok(())
            })?;
        }
        Ok(())
    }

    fn list_audit_entries(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<AuditIndexEntry>, StorageError> {
        let mut entries = self.load_repo_shard(org, repo)?.audit_entries;
        entries.sort_by_key(|e| e.index);
        Ok(entries)
    }

    fn register_tenant_token(&self, token: TenantTokenRecord) -> Result<(), StorageError> {
        let Some(path) = self.token_file(&token.token_sha256) else {
            return Err(StorageError::InvalidIdentifier(
                "invalid tenant token digest".into(),
            ));
        };
        let dir = self.tokens_dir();
        let in_proc_lock = self.shard_lock(&format!("token:{}", token.token_sha256));
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        Self::write_json_atomic(&path, &token)
    }

    fn find_tenant_token(
        &self,
        token_sha256: &str,
    ) -> Result<Option<TenantTokenRecord>, StorageError> {
        let Some(path) = self.token_file(token_sha256) else {
            return Ok(None);
        };
        Self::read_json_optional(&path)
    }

    #[allow(clippy::too_many_arguments)]
    fn revoke_tenant_token_if_current(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        expected: Option<&TenantTokenRecord>,
        revoked_at: u64,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(bool, Vec<RepoSseEvent>), StorageError> {
        let dir = self.tokens_dir();
        if !dir
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok((false, Vec::new()));
        }
        let in_proc_lock = self.shard_lock("tokens-scan");
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        let mut found = false;
        for entry in fs::read_dir(&dir).map_err(|e| StorageError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| StorageError::Io(e.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(mut record) = Self::read_json_optional::<TenantTokenRecord>(&path)? else {
                continue;
            };
            if record.org == org
                && record.repo == repo
                && (record.token_sha256 == token_id_or_sha256
                    || (!record.token_id.is_empty() && record.token_id == token_id_or_sha256))
            {
                if expected.is_some_and(|snapshot| snapshot != &record) {
                    return Err(StorageError::Conflict("tenant token changed since preview".into()));
                }
                record.revoked = true;
                record.revoked_at = Some(revoked_at);
                Self::write_json_atomic(&path, &record)?;
                found = true;
            }
        }
        if !found {
            return Ok((false, Vec::new()));
        }
        let committed = self.append_repo_events(events, retention)?;
        Ok((true, committed))
    }

    fn list_tenant_tokens(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<TenantTokenRecord>, StorageError> {
        let dir = self.tokens_dir();
        if !dir
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| StorageError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| StorageError::Io(e.to_string()))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Some(record) = Self::read_json_optional::<TenantTokenRecord>(&path)? {
                if record.org == org && record.repo == repo {
                    out.push(record);
                }
            }
        }
        Ok(out)
    }

    fn save_delegated_cert(&self, cert: ShortLivedCert) -> Result<(), StorageError> {
        let dir = self.certs_dir();
        let path = self.certs_file();
        let in_proc_lock = self.shard_lock("certs");
        let _in_proc = in_proc_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = WorkspaceLock::acquire(&dir).map_err(StorageError::Io)?;
        let mut map: BTreeMap<String, ShortLivedCert> =
            Self::read_json_optional(&path)?.unwrap_or_default();
        map.insert(cert.cert_id.clone(), cert);
        Self::write_json_atomic(&path, &map)
    }

    fn load_delegated_certs(&self) -> Result<Vec<ShortLivedCert>, StorageError> {
        let path = self.certs_file();
        let map: BTreeMap<String, ShortLivedCert> =
            Self::read_json_optional(&path)?.unwrap_or_default();
        Ok(map.into_values().collect())
    }

    fn append_repo_events(
        &self,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        let now_unix = unix_now_secs();
        let mut grouped: BTreeMap<(String, String), Vec<(usize, PendingRepoEvent)>> =
            BTreeMap::new();
        for (idx, ev) in events.into_iter().enumerate() {
            let (org, repo) = validate_namespace(&ev.tenant)?;
            grouped.entry((org, repo)).or_default().push((idx, ev));
        }
        let mut ordered: Vec<(usize, RepoSseEvent)> = Vec::new();
        for ((org, repo), batch) in grouped {
            let committed = self.mutate_repo_shard(&org, &repo, |shard| {
                let mut out = Vec::with_capacity(batch.len());
                for (idx, pending) in batch {
                    shard.latest_event_seq = shard.latest_event_seq.saturating_add(1);
                    let ev = pending.into_sse_event(shard.latest_event_seq);
                    shard.events.push(ev.clone());
                    out.push((idx, ev));
                }
                trim_event_vec(
                    &mut shard.events,
                    shard.latest_event_seq,
                    retention,
                    now_unix,
                );
                Ok(out)
            })?;
            ordered.extend(committed);
        }
        ordered.sort_by_key(|(idx, _)| *idx);
        Ok(ordered.into_iter().map(|(_, ev)| ev).collect())
    }

    fn read_repo_events_after(
        &self,
        org: &str,
        repo: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError> {
        let shard = self.load_repo_shard(org, repo)?;
        let window = window_from_slice(shard.latest_event_seq, &shard.events);
        let cap = limit.max(1);
        let events = shard
            .events
            .into_iter()
            .filter(|ev| ev.event.seq > after_seq)
            .take(cap)
            .collect();
        Ok((window, events))
    }

    fn prune_repo_events(
        &self,
        org: &str,
        repo: &str,
        retention: OutboxRetention,
        now_unix: u64,
    ) -> Result<usize, StorageError> {
        self.mutate_repo_shard(org, repo, |shard| {
            Ok(trim_event_vec(
                &mut shard.events,
                shard.latest_event_seq,
                retention,
                now_unix,
            ))
        })
    }

    fn event_outbox_stats(&self) -> Result<OutboxStoreStats, StorageError> {
        let mut stats = OutboxStoreStats::default();
        let repos_root = self.root.join("repos");
        if !repos_root
            .try_exists()
            .map_err(|e| StorageError::Io(e.to_string()))?
        {
            return Ok(stats);
        }
        for org_entry in fs::read_dir(&repos_root).map_err(|e| StorageError::Io(e.to_string()))? {
            let org_entry = org_entry.map_err(|e| StorageError::Io(e.to_string()))?;
            if !org_entry
                .file_type()
                .map_err(|e| StorageError::Io(e.to_string()))?
                .is_dir()
            {
                continue;
            }
            let org_name = org_entry.file_name().to_string_lossy().to_string();
            for repo_entry in
                fs::read_dir(org_entry.path()).map_err(|e| StorageError::Io(e.to_string()))?
            {
                let repo_entry = repo_entry.map_err(|e| StorageError::Io(e.to_string()))?;
                if !repo_entry
                    .file_type()
                    .map_err(|e| StorageError::Io(e.to_string()))?
                    .is_dir()
                {
                    continue;
                }
                let repo_name = repo_entry.file_name().to_string_lossy().to_string();
                let state_path = repo_entry.path().join("state.json");
                let Some(shard) = Self::read_json_optional::<RepoShardDocument>(&state_path)?
                else {
                    continue;
                };
                if shard.latest_event_seq > 0 || !shard.events.is_empty() {
                    stats.repositories_with_events += 1;
                    stats.retained_events += shard.events.len() as u64;
                    stats
                        .latest_seq_by_repo
                        .insert(format!("{org_name}/{repo_name}"), shard.latest_event_seq);
                    for ev in &shard.events {
                        let ts = ev.event.timestamp_unix_secs;
                        stats.oldest_event_timestamp_unix = Some(
                            stats
                                .oldest_event_timestamp_unix
                                .map_or(ts, |prev| prev.min(ts)),
                        );
                    }
                }
            }
        }
        Ok(stats)
    }

    fn restore_repo_events(
        &self,
        org: &str,
        repo: &str,
        latest_seq: u64,
        mut events: Vec<RepoSseEvent>,
    ) -> Result<(), StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        events.sort_by_key(|ev| ev.event.seq);
        self.mutate_repo_shard(org, repo, |shard| {
            let max_in_batch = events.last().map_or(0, |ev| ev.event.seq);
            shard.latest_event_seq = shard.latest_event_seq.max(latest_seq).max(max_in_batch);
            let mut by_seq: BTreeMap<u64, RepoSseEvent> = shard
                .events
                .drain(..)
                .map(|ev| (ev.event.seq, ev))
                .collect();
            for ev in events {
                by_seq.entry(ev.event.seq).or_insert(ev);
            }
            shard.events = by_seq.into_values().collect();
            Ok(())
        })
    }
}

/// Atomic transactional write operation executed by a [`SqlTableBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlWriteOp {
    InsertIfAbsent {
        table: String,
        pk: String,
        payload_json: String,
    },
    CompareAndSwap {
        table: String,
        pk: String,
        expected_payload_json: Option<String>,
        new_payload_json: String,
    },
    Upsert {
        table: String,
        pk: String,
        payload_json: String,
    },
}

/// Relational table backend trait (SQLite / Postgres compatible key-row abstraction)
/// backing [`StructuredSqlMetadataStore`].
pub trait SqlTableBackend: Send + Sync + fmt::Debug {
    fn coordination(&self) -> Option<&dyn crate::coordination::Coordination> {
        None
    }
    /// Whether `read_repo_events_after` uses an indexed query suitable for cross-replica
    /// background outbox polling when only intake streams are active.
    fn supports_fast_outbox_poll(&self) -> bool {
        false
    }

    /// Upsert a JSON-serialized row into `table` keyed by primary key `pk`.
    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError>;

    /// Execute a batch of conditional/unconditional row writes as a single atomic transaction.
    ///
    /// Either every operation's precondition succeeds and all writes commit together, or
    /// the transaction rolls back with zero visible mutations and returns `Err(StorageError::Conflict(_))`.
    fn execute_transaction(&self, ops: &[SqlWriteOp]) -> Result<(), StorageError> {
        self.execute_transaction_with_events(ops, &[], OutboxRetention::default())
            .map(|_| ())
    }

    /// Execute a batch of row writes together with durable outbox event appends and retention
    /// trimming as a single atomic transaction.
    fn execute_transaction_with_events(
        &self,
        ops: &[SqlWriteOp],
        events: &[PendingRepoEvent],
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError>;

    /// Execute a batch of row writes together with durable outbox event appends and scoped
    /// intake wake sequence updates as a single atomic transaction.
    fn execute_transaction_with_events_and_intake_wakes(
        &self,
        ops: &[SqlWriteOp],
        events: &[PendingRepoEvent],
        retention: OutboxRetention,
        _intake_wakes: &[(String, String)],
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.execute_transaction_with_events(ops, events, retention)
    }

    /// Return the latest committed intake wake sequence for repository namespace `ns`.
    fn latest_intake_wake_seq(&self, _ns: &str) -> Result<u64, StorageError> {
        Ok(0)
    }

    /// Read scoped intake wake slugs committed strictly after `after_seq` for `ns`.
    fn read_intake_wakes_after(
        &self,
        _ns: &str,
        _after_seq: u64,
    ) -> Result<IntakeWakeBatch, StorageError> {
        Ok(IntakeWakeBatch::default())
    }

    /// Fetch a JSON-serialized row from `table` by primary key `pk`.
    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError>;

    /// Atomically read a JSON-serialized row together with the consistent outbox cursor window
    /// for repository namespace `ns`.
    fn select_row_with_event_window(
        &self,
        table: &str,
        pk: &str,
        ns: &str,
    ) -> Result<(Option<String>, RepoEventWindow), StorageError>;

    /// Read up to `limit` committed outbox events strictly after `after_seq` for `ns`,
    /// together with the consistent [`RepoEventWindow`].
    fn read_outbox_after(
        &self,
        ns: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError>;

    /// Prune expired or over-capacity outbox rows for `ns` under `retention` at `now_unix`.
    fn prune_outbox(
        &self,
        ns: &str,
        retention: OutboxRetention,
        now_unix: u64,
    ) -> Result<usize, StorageError>;

    /// Return aggregate retention and head statistics across all repository outboxes.
    fn outbox_stats(&self) -> Result<OutboxStoreStats, StorageError>;

    /// Idempotently import pre-sequenced outbox history and head cursor for `ns` during migration.
    fn restore_outbox(
        &self,
        ns: &str,
        latest_seq: u64,
        events: &[RepoSseEvent],
    ) -> Result<(), StorageError>;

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

impl<B: SqlTableBackend + ?Sized> SqlTableBackend for Arc<B> {
    fn coordination(&self) -> Option<&dyn crate::coordination::Coordination> {
        (**self).coordination()
    }

    fn supports_fast_outbox_poll(&self) -> bool {
        (**self).supports_fast_outbox_poll()
    }

    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError> {
        (**self).upsert_row(table, pk, payload_json)
    }

    fn execute_transaction(&self, ops: &[SqlWriteOp]) -> Result<(), StorageError> {
        (**self).execute_transaction(ops)
    }

    fn execute_transaction_with_events(
        &self,
        ops: &[SqlWriteOp],
        events: &[PendingRepoEvent],
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        (**self).execute_transaction_with_events(ops, events, retention)
    }

    fn execute_transaction_with_events_and_intake_wakes(
        &self,
        ops: &[SqlWriteOp],
        events: &[PendingRepoEvent],
        retention: OutboxRetention,
        intake_wakes: &[(String, String)],
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        (**self).execute_transaction_with_events_and_intake_wakes(
            ops,
            events,
            retention,
            intake_wakes,
        )
    }

    fn latest_intake_wake_seq(&self, ns: &str) -> Result<u64, StorageError> {
        (**self).latest_intake_wake_seq(ns)
    }

    fn read_intake_wakes_after(
        &self,
        ns: &str,
        after_seq: u64,
    ) -> Result<IntakeWakeBatch, StorageError> {
        (**self).read_intake_wakes_after(ns, after_seq)
    }

    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
        (**self).select_row(table, pk)
    }

    fn select_row_with_event_window(
        &self,
        table: &str,
        pk: &str,
        ns: &str,
    ) -> Result<(Option<String>, RepoEventWindow), StorageError> {
        (**self).select_row_with_event_window(table, pk, ns)
    }

    fn read_outbox_after(
        &self,
        ns: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError> {
        (**self).read_outbox_after(ns, after_seq, limit)
    }

    fn prune_outbox(
        &self,
        ns: &str,
        retention: OutboxRetention,
        now_unix: u64,
    ) -> Result<usize, StorageError> {
        (**self).prune_outbox(ns, retention, now_unix)
    }

    fn outbox_stats(&self) -> Result<OutboxStoreStats, StorageError> {
        (**self).outbox_stats()
    }

    fn restore_outbox(
        &self,
        ns: &str,
        latest_seq: u64,
        events: &[RepoSseEvent],
    ) -> Result<(), StorageError> {
        (**self).restore_outbox(ns, latest_seq, events)
    }

    fn select_rows_by_prefix(
        &self,
        table: &str,
        pk_prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError> {
        (**self).select_rows_by_prefix(table, pk_prefix)
    }
}

fn apply_in_memory_sql_transaction(
    tables: &mut BTreeMap<String, BTreeMap<String, String>>,
    ops: &[SqlWriteOp],
) -> Result<(), StorageError> {
    let mut staged: BTreeMap<(String, String), String> = BTreeMap::new();
    for op in ops {
        match op {
            SqlWriteOp::InsertIfAbsent {
                table,
                pk,
                payload_json,
            } => {
                let key = (table.clone(), pk.clone());
                let exists = staged.contains_key(&key)
                    || tables.get(table).is_some_and(|t| t.contains_key(pk));
                if exists {
                    return Err(StorageError::Conflict(format!(
                        "row '{pk}' already exists in table '{table}'"
                    )));
                }
                staged.insert(key, payload_json.clone());
            }
            SqlWriteOp::CompareAndSwap {
                table,
                pk,
                expected_payload_json,
                new_payload_json,
            } => {
                let key = (table.clone(), pk.clone());
                let current = staged.get(&key).map(String::as_str).or_else(|| {
                    tables
                        .get(table)
                        .and_then(|t| t.get(pk))
                        .map(String::as_str)
                });
                if current != expected_payload_json.as_deref() {
                    return Err(StorageError::Conflict(format!(
                        "compare-and-swap conflict on '{table}.{pk}'"
                    )));
                }
                staged.insert(key, new_payload_json.clone());
            }
            SqlWriteOp::Upsert {
                table,
                pk,
                payload_json,
            } => {
                staged.insert((table.clone(), pk.clone()), payload_json.clone());
            }
        }
    }
    for ((table, pk), payload_json) in staged {
        tables.entry(table).or_default().insert(pk, payload_json);
    }
    Ok(())
}

#[derive(Debug, Default)]
struct InMemorySqlState {
    tables: BTreeMap<String, BTreeMap<String, String>>,
    event_heads: BTreeMap<String, u64>,
    event_outbox: BTreeMap<String, Vec<RepoSseEvent>>,
    intake_wake_heads: BTreeMap<String, u64>,
    intake_wakes: BTreeMap<String, BTreeMap<String, u64>>,
}

/// In-memory relational table backend implementing [`SqlTableBackend`] for tests and embedded deployments.
#[derive(Debug, Default)]
pub struct InMemorySqlBackend {
    state: Mutex<InMemorySqlState>,
}

impl SqlTableBackend for InMemorySqlBackend {
    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .tables
            .entry(table.to_string())
            .or_default()
            .insert(pk.to_string(), payload_json.to_string());
        Ok(())
    }

    fn execute_transaction_with_events(
        &self,
        ops: &[SqlWriteOp],
        events: &[PendingRepoEvent],
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.execute_transaction_with_events_and_intake_wakes(ops, events, retention, &[])
    }

    fn execute_transaction_with_events_and_intake_wakes(
        &self,
        ops: &[SqlWriteOp],
        events: &[PendingRepoEvent],
        retention: OutboxRetention,
        intake_wakes: &[(String, String)],
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        let now_unix = unix_now_secs();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        apply_in_memory_sql_transaction(&mut guard.tables, ops)?;
        let mut committed = Vec::with_capacity(events.len());
        let mut touched = BTreeSet::new();
        for pending in events {
            let head = guard.event_heads.entry(pending.tenant.clone()).or_insert(0);
            *head = head.saturating_add(1);
            let seq = *head;
            let ev = pending.clone().into_sse_event(seq);
            guard
                .event_outbox
                .entry(pending.tenant.clone())
                .or_default()
                .push(ev.clone());
            touched.insert(pending.tenant.clone());
            committed.push(ev);
        }
        for ns in touched {
            let latest_seq = guard.event_heads.get(&ns).copied().unwrap_or(0);
            if let Some(vec) = guard.event_outbox.get_mut(&ns) {
                trim_event_vec(vec, latest_seq, retention, now_unix);
            }
        }
        let mut seen_wakes = BTreeSet::new();
        let mut touched_wake_ns = BTreeSet::new();
        for (ns, slug) in intake_wakes {
            if slug.is_empty() || !seen_wakes.insert((ns.as_str(), slug.as_str())) {
                continue;
            }
            let head = guard.intake_wake_heads.entry(ns.clone()).or_insert(0);
            *head = head.saturating_add(1);
            let seq = *head;
            guard
                .intake_wakes
                .entry(ns.clone())
                .or_default()
                .insert(slug.clone(), seq);
            touched_wake_ns.insert(ns.clone());
        }
        let max_keep = MAX_INTAKE_WAKE_ENTRIES_PER_REPO as u64;
        for ns in touched_wake_ns {
            let latest = guard.intake_wake_heads.get(&ns).copied().unwrap_or(0);
            let cutoff = latest.saturating_sub(max_keep);
            if cutoff > 0 {
                if let Some(map) = guard.intake_wakes.get_mut(&ns) {
                    map.retain(|_, seq| *seq > cutoff);
                }
            }
        }
        Ok(committed)
    }

    fn latest_intake_wake_seq(&self, ns: &str) -> Result<u64, StorageError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.intake_wake_heads.get(ns).copied().unwrap_or(0))
    }

    fn read_intake_wakes_after(
        &self,
        ns: &str,
        after_seq: u64,
    ) -> Result<IntakeWakeBatch, StorageError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let latest_seq = guard.intake_wake_heads.get(ns).copied().unwrap_or(0);
        if latest_seq == after_seq {
            return Ok(IntakeWakeBatch {
                latest_seq,
                slugs: Vec::new(),
                overflowed: false,
            });
        }
        if after_seq > latest_seq
            || latest_seq.saturating_sub(after_seq) > MAX_INTAKE_WAKE_ENTRIES_PER_REPO as u64
        {
            return Ok(IntakeWakeBatch {
                latest_seq,
                slugs: Vec::new(),
                overflowed: true,
            });
        }
        let mut pairs: Vec<(u64, String)> = guard
            .intake_wakes
            .get(ns)
            .map_or_else(Vec::new, |map| {
                map.iter()
                    .filter(|(_, &seq)| seq > after_seq)
                    .map(|(slug, &seq)| (seq, slug.clone()))
                    .collect()
            });
        pairs.sort_by_key(|(seq, _)| *seq);
        Ok(IntakeWakeBatch {
            latest_seq,
            slugs: pairs.into_iter().map(|(_, slug)| slug).collect(),
            overflowed: false,
        })
    }

    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.tables.get(table).and_then(|t| t.get(pk)).cloned())
    }

    fn select_row_with_event_window(
        &self,
        table: &str,
        pk: &str,
        ns: &str,
    ) -> Result<(Option<String>, RepoEventWindow), StorageError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let row = guard.tables.get(table).and_then(|t| t.get(pk)).cloned();
        let latest = guard.event_heads.get(ns).copied().unwrap_or(0);
        let events = guard.event_outbox.get(ns).map_or(&[][..], Vec::as_slice);
        Ok((row, window_from_slice(latest, events)))
    }

    fn read_outbox_after(
        &self,
        ns: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let latest = guard.event_heads.get(ns).copied().unwrap_or(0);
        let slice = guard.event_outbox.get(ns).map_or(&[][..], Vec::as_slice);
        let window = window_from_slice(latest, slice);
        let events = slice
            .iter()
            .filter(|ev| ev.event.seq > after_seq)
            .take(limit.max(1))
            .cloned()
            .collect();
        Ok((window, events))
    }

    fn prune_outbox(
        &self,
        ns: &str,
        retention: OutboxRetention,
        now_unix: u64,
    ) -> Result<usize, StorageError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let latest = guard.event_heads.get(ns).copied().unwrap_or(0);
        let Some(vec) = guard.event_outbox.get_mut(ns) else {
            return Ok(0);
        };
        Ok(trim_event_vec(vec, latest, retention, now_unix))
    }

    fn outbox_stats(&self) -> Result<OutboxStoreStats, StorageError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut stats = OutboxStoreStats::default();
        for (ns, &latest) in &guard.event_heads {
            let slice = guard.event_outbox.get(ns).map_or(&[][..], Vec::as_slice);
            if latest > 0 || !slice.is_empty() {
                stats.repositories_with_events += 1;
                stats.retained_events += slice.len() as u64;
                stats.latest_seq_by_repo.insert(ns.clone(), latest);
                for ev in slice {
                    let ts = ev.event.timestamp_unix_secs;
                    stats.oldest_event_timestamp_unix = Some(
                        stats
                            .oldest_event_timestamp_unix
                            .map_or(ts, |prev| prev.min(ts)),
                    );
                }
            }
        }
        Ok(stats)
    }

    fn restore_outbox(
        &self,
        ns: &str,
        latest_seq: u64,
        events: &[RepoSseEvent],
    ) -> Result<(), StorageError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max_in_batch = events.iter().map(|e| e.event.seq).max().unwrap_or(0);
        let head = guard.event_heads.entry(ns.to_string()).or_insert(0);
        *head = (*head).max(latest_seq).max(max_in_batch);
        let entry = guard.event_outbox.entry(ns.to_string()).or_default();
        let mut by_seq: BTreeMap<u64, RepoSseEvent> =
            entry.drain(..).map(|ev| (ev.event.seq, ev)).collect();
        for ev in events {
            by_seq.entry(ev.event.seq).or_insert_with(|| ev.clone());
        }
        *entry = by_seq.into_values().collect();
        Ok(())
    }

    fn select_rows_by_prefix(
        &self,
        table: &str,
        pk_prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError> {
        let pattern = sql_like_prefix_pattern(pk_prefix);
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.tables.get(table).map_or_default(|t| {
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
    fn coordination(&self) -> Option<&dyn crate::coordination::Coordination> {
        self.backend.coordination()
    }

    fn supports_fast_outbox_poll(&self) -> bool {
        true
    }

    fn upsert_org(&self, mut org: OrgRecord) -> Result<(), StorageError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct OrgVersionOnly {
            #[serde(default)]
            version: u64,
        }
        validate_identifier(&org.org_id, "org")?;
        if let Some(existing_raw) = self.backend.select_row("orgs", &org.org_id)? {
            let existing: OrgVersionOnly = serde_json::from_str(&existing_raw)
                .map_err(|e| StorageError::Codec(e.to_string()))?;
            org.version = existing.version.saturating_add(1);
        }
        let json = serde_json::to_string(&org).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("orgs", &org.org_id, &json)
    }

    fn create_org_if_absent(&self, org: OrgRecord) -> Result<bool, StorageError> {
        validate_identifier(&org.org_id, "org")?;
        let json = serde_json::to_string(&org).map_err(|e| StorageError::Codec(e.to_string()))?;
        match self
            .backend
            .execute_transaction(&[SqlWriteOp::InsertIfAbsent {
                table: "orgs".to_string(),
                pk: org.org_id,
                payload_json: json,
            }]) {
            Ok(()) => Ok(true),
            Err(StorageError::Conflict(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn upsert_org_with_events(
        &self,
        mut org: OrgRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct OrgVersionOnly {
            #[serde(default)]
            version: u64,
        }
        validate_identifier(&org.org_id, "org")?;
        if let Some(existing_raw) = self.backend.select_row("orgs", &org.org_id)? {
            let existing: OrgVersionOnly = serde_json::from_str(&existing_raw)
                .map_err(|e| StorageError::Codec(e.to_string()))?;
            org.version = existing.version.saturating_add(1);
        }
        let json = serde_json::to_string(&org).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.execute_transaction_with_events(
            &[SqlWriteOp::Upsert {
                table: "orgs".to_string(),
                pk: org.org_id,
                payload_json: json,
            }],
            &events,
            retention,
        )
    }

    fn compare_and_swap_org_with_events(
        &self,
        expected_version: u64,
        updated: OrgRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OrgRecord, Vec<RepoSseEvent>), StorageError> {
        self.compare_and_swap_org_with_repo_checks_and_events(
            expected_version,
            updated,
            &[],
            events,
            retention,
        )
    }

    fn compare_and_swap_org_with_repo_checks_and_events(
        &self,
        expected_version: u64,
        mut updated: OrgRecord,
        expected_repo_versions: &[(String, u64)],
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(OrgRecord, Vec<RepoSseEvent>), StorageError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct VersionOnly {
            #[serde(default)]
            version: u64,
        }
        validate_identifier(&updated.org_id, "org")?;
        for ev in &events {
            let (ev_org, _) = validate_namespace(&ev.tenant)?;
            if ev_org != updated.org_id {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target organization '{}'",
                    ev.tenant, updated.org_id
                )));
            }
        }
        let Some(existing_raw) = self.backend.select_row("orgs", &updated.org_id)? else {
            return Err(StorageError::NotFound(format!(
                "org '{}' not found",
                updated.org_id
            )));
        };
        let existing: VersionOnly =
            serde_json::from_str(&existing_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        if existing.version != expected_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on org '{}': expected version {expected_version}, found {}",
                updated.org_id, existing.version
            )));
        }
        updated.version = expected_version.saturating_add(1);
        let new_json =
            serde_json::to_string(&updated).map_err(|e| StorageError::Codec(e.to_string()))?;
        let mut ops = Vec::with_capacity(expected_repo_versions.len() + 1);
        ops.push(SqlWriteOp::CompareAndSwap {
            table: "orgs".to_string(),
            pk: updated.org_id.clone(),
            expected_payload_json: Some(existing_raw),
            new_payload_json: new_json,
        });
        let mut sorted_repos: Vec<(&str, u64)> = expected_repo_versions
            .iter()
            .map(|(name, ver)| (name.as_str(), *ver))
            .collect();
        sorted_repos.sort_by(|a, b| a.0.cmp(b.0));
        for (repo_name, expected_repo_ver) in sorted_repos {
            validate_identifier(repo_name, "repo")?;
            let pk = format!("{}/{repo_name}", updated.org_id);
            let Some(repo_raw) = self.backend.select_row("repos", &pk)? else {
                return Err(StorageError::Conflict(format!(
                    "concurrent repository removal on '{pk}'"
                )));
            };
            let existing_repo: VersionOnly =
                serde_json::from_str(&repo_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
            if existing_repo.version != expected_repo_ver {
                return Err(StorageError::Conflict(format!(
                    "concurrent metadata update on '{pk}': expected version {expected_repo_ver}, found {}",
                    existing_repo.version
                )));
            }
            ops.push(SqlWriteOp::CompareAndSwap {
                table: "repos".to_string(),
                pk,
                expected_payload_json: Some(repo_raw.clone()),
                new_payload_json: repo_raw,
            });
        }
        let committed_events =
            self.backend
                .execute_transaction_with_events(&ops, &events, retention)?;
        Ok((updated, committed_events))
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

    fn upsert_repo(&self, mut repo: RepoRecord) -> Result<(), StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let pk = repo.namespace();
        if let Some(existing_raw) = self.backend.select_row("repos", &pk)? {
            let existing: RepoRecord = serde_json::from_str(&existing_raw)
                .map_err(|e| StorageError::Codec(e.to_string()))?;
            repo.version = existing.version.saturating_add(1);
        }
        let json = serde_json::to_string(&repo).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.upsert_row("repos", &pk, &json)
    }

    fn create_repo_if_absent(&self, repo: RepoRecord) -> Result<bool, StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let pk = repo.namespace();
        let json = serde_json::to_string(&repo).map_err(|e| StorageError::Codec(e.to_string()))?;
        match self
            .backend
            .execute_transaction(&[SqlWriteOp::InsertIfAbsent {
                table: "repos".to_string(),
                pk,
                payload_json: json,
            }]) {
            Ok(()) => Ok(true),
            Err(StorageError::Conflict(_)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    fn create_repo_if_absent_with_org_cas(
        &self,
        expected_org_version: u64,
        repo: RepoRecord,
    ) -> Result<bool, StorageError> {
        validate_identifier(&repo.org, "org")?;
        validate_identifier(&repo.repo, "repo")?;
        let pk = repo.namespace();
        let Some(org_raw) = self.backend.select_row("orgs", &repo.org)? else {
            return Err(StorageError::NotFound(format!(
                "org '{}' not found",
                repo.org
            )));
        };
        let mut org: OrgRecord =
            serde_json::from_str(&org_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        if org.version != expected_org_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on org '{}': expected version {expected_org_version}, found {}",
                repo.org, org.version
            )));
        }
        if self.backend.select_row("repos", &pk)?.is_some() {
            return Ok(false);
        }
        org.version = expected_org_version.saturating_add(1);
        let updated_org_json =
            serde_json::to_string(&org).map_err(|e| StorageError::Codec(e.to_string()))?;
        let repo_json =
            serde_json::to_string(&repo).map_err(|e| StorageError::Codec(e.to_string()))?;
        let ops = [
            SqlWriteOp::CompareAndSwap {
                table: "orgs".to_string(),
                pk: repo.org,
                expected_payload_json: Some(org_raw),
                new_payload_json: updated_org_json,
            },
            SqlWriteOp::InsertIfAbsent {
                table: "repos".to_string(),
                pk: pk.clone(),
                payload_json: repo_json,
            },
        ];
        match self.backend.execute_transaction(&ops) {
            Ok(()) => Ok(true),
            Err(StorageError::Conflict(msg)) => {
                if self.backend.select_row("repos", &pk)?.is_some() {
                    Ok(false)
                } else {
                    Err(StorageError::Conflict(msg))
                }
            }
            Err(err) => Err(err),
        }
    }

    fn compare_and_swap_repo_with_events(
        &self,
        expected_version: u64,
        updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        self.compare_and_swap_repo_with_events_and_intake_wakes(
            expected_version,
            updated,
            events,
            retention,
            Vec::new(),
        )
    }

    fn compare_and_swap_repo_with_org_check_and_events(
        &self,
        expected_version: u64,
        expected_org_version: u64,
        mut updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct VersionOnly {
            #[serde(default)]
            version: u64,
        }
        validate_identifier(&updated.org, "org")?;
        validate_identifier(&updated.repo, "repo")?;
        let pk = updated.namespace();
        for ev in &events {
            if ev.tenant != pk {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target repository '{pk}'",
                    ev.tenant
                )));
            }
        }
        let Some(org_raw) = self.backend.select_row("orgs", &updated.org)? else {
            return Err(StorageError::NotFound(format!(
                "org '{}' not found",
                updated.org
            )));
        };
        let existing_org: VersionOnly =
            serde_json::from_str(&org_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        if existing_org.version != expected_org_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on org '{}': expected version {expected_org_version}, found {}",
                updated.org, existing_org.version
            )));
        }
        let Some(existing_raw) = self.backend.select_row("repos", &pk)? else {
            return Err(StorageError::NotFound(format!("repo '{pk}' not found")));
        };
        let existing: VersionOnly =
            serde_json::from_str(&existing_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        if existing.version != expected_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on '{pk}': expected version {expected_version}, found {}",
                existing.version
            )));
        }
        updated.version = expected_version.saturating_add(1);
        let new_json =
            serde_json::to_string(&updated).map_err(|e| StorageError::Codec(e.to_string()))?;
        let committed_events = self.backend.execute_transaction_with_events(
            &[
                SqlWriteOp::CompareAndSwap {
                    table: "orgs".to_string(),
                    pk: updated.org.clone(),
                    expected_payload_json: Some(org_raw.clone()),
                    new_payload_json: org_raw,
                },
                SqlWriteOp::CompareAndSwap {
                    table: "repos".to_string(),
                    pk,
                    expected_payload_json: Some(existing_raw),
                    new_payload_json: new_json,
                },
            ],
            &events,
            retention,
        )?;
        Ok((updated, committed_events))
    }

    fn compare_and_swap_repo_with_events_and_intake_wakes(
        &self,
        expected_version: u64,
        mut updated: RepoRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
        intake_wake_slugs: Vec<String>,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RepoVersionOnly {
            #[serde(default)]
            version: u64,
        }
        validate_identifier(&updated.org, "org")?;
        validate_identifier(&updated.repo, "repo")?;
        let pk = updated.namespace();
        for ev in &events {
            if ev.tenant != pk {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target repository '{pk}'",
                    ev.tenant
                )));
            }
        }
        let Some(existing_raw) = self.backend.select_row("repos", &pk)? else {
            return Err(StorageError::NotFound(format!("repo '{pk}' not found")));
        };
        let existing: RepoVersionOnly =
            serde_json::from_str(&existing_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        if existing.version != expected_version {
            return Err(StorageError::Conflict(format!(
                "concurrent metadata update on '{pk}': expected version {expected_version}, found {}",
                existing.version
            )));
        }
        updated.version = expected_version.saturating_add(1);
        let new_json =
            serde_json::to_string(&updated).map_err(|e| StorageError::Codec(e.to_string()))?;
        let wakes: Vec<(String, String)> = intake_wake_slugs
            .into_iter()
            .filter(|slug| !slug.is_empty())
            .map(|slug| (pk.clone(), slug))
            .collect();
        let committed_events = self
            .backend
            .execute_transaction_with_events_and_intake_wakes(
                &[SqlWriteOp::CompareAndSwap {
                    table: "repos".to_string(),
                    pk,
                    expected_payload_json: Some(existing_raw),
                    new_payload_json: new_json,
                }],
                &events,
                retention,
                &wakes,
            )?;
        Ok((updated, committed_events))
    }

    fn commit_sync_atomic_with_events(
        &self,
        commit: SyncCommit,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        self.commit_sync_atomic_with_events_and_intake_wakes(commit, events, retention, Vec::new())
    }

    fn commit_sync_atomic_with_events_and_intake_wakes(
        &self,
        commit: SyncCommit,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
        intake_wake_slugs: Vec<String>,
    ) -> Result<(RepoRecord, Vec<RepoSseEvent>), StorageError> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct RepoVersionHead {
            #[serde(default)]
            version: u64,
            #[serde(default)]
            head: Option<SyncHead>,
        }
        let org = commit.updated_repo.org.clone();
        let repo_name = commit.updated_repo.repo.clone();
        validate_identifier(&org, "org")?;
        validate_identifier(&repo_name, "repo")?;
        let pk = format!("{org}/{repo_name}");
        for ev in &events {
            if ev.tenant != pk {
                return Err(StorageError::Conflict(format!(
                    "event tenant '{}' does not match target repository '{pk}'",
                    ev.tenant
                )));
            }
        }
        let validated_audit =
            deduplicate_and_validate_audit_batch(&org, &repo_name, &commit.new_audit_entries)?;
        let Some(existing_raw) = self.backend.select_row("repos", &pk)? else {
            return Err(StorageError::NotFound(format!("repo '{pk}' not found")));
        };
        let existing: RepoVersionHead =
            serde_json::from_str(&existing_raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        if existing.version != commit.expected_version {
            return Err(StorageError::Conflict(format!(
                "concurrent sync/metadata update on '{pk}': expected version {}, found {}",
                commit.expected_version, existing.version
            )));
        }
        let current_manifest = existing.head.as_ref().map(|h| h.manifest.as_str());
        if current_manifest != commit.expected_head_manifest.as_deref() {
            return Err(StorageError::Conflict(format!(
                "concurrent HEAD change on '{pk}'"
            )));
        }

        let mut ops = Vec::with_capacity(validated_audit.len() + 1);
        for entry in validated_audit {
            let entry_pk = format!("{}/{}/{:012}", entry.org, entry.repo, entry.index);
            if let Some(existing_entry_raw) = self.backend.select_row("audit_index", &entry_pk)? {
                let existing_entry: AuditIndexEntry = serde_json::from_str(&existing_entry_raw)
                    .map_err(|e| StorageError::Codec(e.to_string()))?;
                if !audit_entry_content_matches(&existing_entry, &entry) {
                    return Err(StorageError::Conflict(format!(
                        "conflicting audit entry at index {} for '{pk}' (existing hash '{}', new hash '{}')",
                        entry.index, existing_entry.entry_hash, entry.entry_hash
                    )));
                }
                ops.push(SqlWriteOp::CompareAndSwap {
                    table: "audit_index".to_string(),
                    pk: entry_pk,
                    expected_payload_json: Some(existing_entry_raw.clone()),
                    new_payload_json: existing_entry_raw,
                });
            } else {
                let entry_json = serde_json::to_string(&entry)
                    .map_err(|e| StorageError::Codec(e.to_string()))?;
                ops.push(SqlWriteOp::InsertIfAbsent {
                    table: "audit_index".to_string(),
                    pk: entry_pk,
                    payload_json: entry_json,
                });
            }
        }

        let mut updated_repo = commit.updated_repo;
        updated_repo.version = commit.expected_version.saturating_add(1);
        let updated_json =
            serde_json::to_string(&updated_repo).map_err(|e| StorageError::Codec(e.to_string()))?;
        let wakes: Vec<(String, String)> = intake_wake_slugs
            .into_iter()
            .filter(|slug| !slug.is_empty())
            .map(|slug| (pk.clone(), slug))
            .collect();
        ops.push(SqlWriteOp::CompareAndSwap {
            table: "repos".to_string(),
            pk,
            expected_payload_json: Some(existing_raw),
            new_payload_json: updated_json,
        });

        let committed_events = self
            .backend
            .execute_transaction_with_events_and_intake_wakes(&ops, &events, retention, &wakes)?;
        Ok((updated_repo, committed_events))
    }

    fn latest_intake_wake_seq(&self, org: &str, repo: &str) -> Result<u64, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend.latest_intake_wake_seq(&format!("{org}/{repo}"))
    }

    fn read_intake_wakes_after(
        &self,
        org: &str,
        repo: &str,
        after_seq: u64,
    ) -> Result<IntakeWakeBatch, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend
            .read_intake_wakes_after(&format!("{org}/{repo}"), after_seq)
    }

    fn get_repo(&self, org: &str, repo: &str) -> Result<Option<RepoRecord>, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend
            .select_row("repos", &format!("{org}/{repo}"))?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string())))
            .transpose()
    }

    fn get_repo_with_event_window(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Option<(RepoRecord, RepoEventWindow)>, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        let ns = format!("{org}/{repo}");
        let (raw, window) = self
            .backend
            .select_row_with_event_window("repos", &ns, &ns)?;
        let Some(raw) = raw else {
            return Ok(None);
        };
        let record: RepoRecord =
            serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))?;
        Ok(Some((record, window)))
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

    fn save_crl_with_events(
        &self,
        crl: SignedCrl,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        let json = serde_json::to_string(&crl).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.execute_transaction_with_events(
            &[SqlWriteOp::Upsert {
                table: "crl_state".to_string(),
                pk: "latest".to_string(),
                payload_json: json,
            }],
            &events,
            retention,
        )
    }

    fn compare_and_swap_crl_with_events(
        &self,
        expected_sequence: u64,
        expected_signature: Option<&str>,
        crl: SignedCrl,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        let existing_raw = self.backend.select_row("crl_state", "latest")?;
        match existing_raw {
            Some(ref raw) => {
                let current: SignedCrl =
                    serde_json::from_str(raw).map_err(|e| StorageError::Codec(e.to_string()))?;
                if current.sequence != expected_sequence
                    || current.issuer_signature.as_deref() != expected_signature
                {
                    return Err(StorageError::Conflict(format!(
                        "concurrent CRL update: expected sequence {expected_sequence}, found {}",
                        current.sequence
                    )));
                }
            }
            None => {
                if expected_sequence != 0 || expected_signature.is_some() {
                    return Err(StorageError::Conflict(format!(
                        "concurrent CRL update: expected sequence {expected_sequence}, found none"
                    )));
                }
            }
        }
        let json = serde_json::to_string(&crl).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.execute_transaction_with_events(
            &[SqlWriteOp::CompareAndSwap {
                table: "crl_state".to_string(),
                pk: "latest".to_string(),
                expected_payload_json: existing_raw,
                new_payload_json: json,
            }],
            &events,
            retention,
        )
    }

    fn load_crl(&self) -> Result<Option<SignedCrl>, StorageError> {
        self.backend
            .select_row("crl_state", "latest")?
            .map(|raw| serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string())))
            .transpose()
    }

    fn append_audit_entries(&self, entries: Vec<AuditIndexEntry>) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut grouped: BTreeMap<(String, String), Vec<AuditIndexEntry>> = BTreeMap::new();
        for entry in entries {
            validate_identifier(&entry.org, "org")?;
            validate_identifier(&entry.repo, "repo")?;
            grouped
                .entry((entry.org.clone(), entry.repo.clone()))
                .or_default()
                .push(entry);
        }
        let mut ops = Vec::new();
        for ((org, repo), batch) in grouped {
            let validated = deduplicate_and_validate_audit_batch(&org, &repo, &batch)?;
            for entry in validated {
                let pk = format!("{}/{}/{:012}", entry.org, entry.repo, entry.index);
                if let Some(existing_raw) = self.backend.select_row("audit_index", &pk)? {
                    let existing: AuditIndexEntry = serde_json::from_str(&existing_raw)
                        .map_err(|e| StorageError::Codec(e.to_string()))?;
                    if !audit_entry_content_matches(&existing, &entry) {
                        return Err(StorageError::Conflict(format!(
                            "conflicting audit entry at index {} for '{org}/{repo}'",
                            entry.index
                        )));
                    }
                    ops.push(SqlWriteOp::CompareAndSwap {
                        table: "audit_index".to_string(),
                        pk,
                        expected_payload_json: Some(existing_raw.clone()),
                        new_payload_json: existing_raw,
                    });
                } else {
                    let json = serde_json::to_string(&entry)
                        .map_err(|e| StorageError::Codec(e.to_string()))?;
                    ops.push(SqlWriteOp::InsertIfAbsent {
                        table: "audit_index".to_string(),
                        pk,
                        payload_json: json,
                    });
                }
            }
        }
        self.backend.execute_transaction(&ops)
    }

    fn list_audit_entries(
        &self,
        org: &str,
        repo: &str,
    ) -> Result<Vec<AuditIndexEntry>, StorageError> {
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

    fn register_tenant_token_with_events(
        &self,
        token: TenantTokenRecord,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        let pk = token.token_sha256.clone();
        let json = serde_json::to_string(&token).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.execute_transaction_with_events(
            &[SqlWriteOp::Upsert {
                table: "tenant_tokens".to_string(),
                pk,
                payload_json: json,
            }],
            &events,
            retention,
        )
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

    #[allow(clippy::too_many_arguments)]
    fn revoke_tenant_token_if_current(
        &self,
        org: &str,
        repo: &str,
        token_id_or_sha256: &str,
        expected: Option<&TenantTokenRecord>,
        revoked_at: u64,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<(bool, Vec<RepoSseEvent>), StorageError> {
        let rows = self.backend.select_rows_by_prefix("tenant_tokens", "")?;
        let mut ops = Vec::new();
        for (pk, raw) in rows {
            let mut record: TenantTokenRecord =
                serde_json::from_str(&raw).map_err(|e| StorageError::Codec(e.to_string()))?;
            if record.org == org
                && record.repo == repo
                && (record.token_sha256 == token_id_or_sha256
                    || (!record.token_id.is_empty() && record.token_id == token_id_or_sha256))
            {
                if expected.is_some_and(|snapshot| snapshot != &record) {
                    return Err(StorageError::Conflict("tenant token changed since preview".into()));
                }
                record.revoked = true;
                record.revoked_at = Some(revoked_at);
                let json = serde_json::to_string(&record)
                    .map_err(|e| StorageError::Codec(e.to_string()))?;
                ops.push(SqlWriteOp::CompareAndSwap {
                    table: "tenant_tokens".to_string(),
                    pk,
                    expected_payload_json: Some(raw),
                    new_payload_json: json,
                });
            }
        }
        if ops.is_empty() {
            return Ok((false, Vec::new()));
        }
        let committed = self
            .backend
            .execute_transaction_with_events(&ops, &events, retention)?;
        Ok((true, committed))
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

    fn save_delegated_cert_with_events(
        &self,
        cert: ShortLivedCert,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        let pk = cert.cert_id.clone();
        let json = serde_json::to_string(&cert).map_err(|e| StorageError::Codec(e.to_string()))?;
        self.backend.execute_transaction_with_events(
            &[SqlWriteOp::Upsert {
                table: "delegated_certs".to_string(),
                pk,
                payload_json: json,
            }],
            &events,
            retention,
        )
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

    fn append_repo_events(
        &self,
        events: Vec<PendingRepoEvent>,
        retention: OutboxRetention,
    ) -> Result<Vec<RepoSseEvent>, StorageError> {
        if events.is_empty() {
            return Ok(Vec::new());
        }
        for ev in &events {
            validate_namespace(&ev.tenant)?;
        }
        self.backend
            .execute_transaction_with_events(&[], &events, retention)
    }

    fn read_repo_events_after(
        &self,
        org: &str,
        repo: &str,
        after_seq: u64,
        limit: usize,
    ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend
            .read_outbox_after(&format!("{org}/{repo}"), after_seq, limit)
    }

    fn prune_repo_events(
        &self,
        org: &str,
        repo: &str,
        retention: OutboxRetention,
        now_unix: u64,
    ) -> Result<usize, StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend
            .prune_outbox(&format!("{org}/{repo}"), retention, now_unix)
    }

    fn event_outbox_stats(&self) -> Result<OutboxStoreStats, StorageError> {
        self.backend.outbox_stats()
    }

    fn restore_repo_events(
        &self,
        org: &str,
        repo: &str,
        latest_seq: u64,
        events: Vec<RepoSseEvent>,
    ) -> Result<(), StorageError> {
        validate_identifier(org, "org")?;
        validate_identifier(repo, "repo")?;
        self.backend
            .restore_outbox(&format!("{org}/{repo}"), latest_seq, &events)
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
        fn upsert_row(
            &self,
            table: &str,
            pk: &str,
            payload_json: &str,
        ) -> Result<(), StorageError> {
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

        fn execute_transaction_with_events(
            &self,
            ops: &[SqlWriteOp],
            _events: &[PendingRepoEvent],
            _retention: OutboxRetention,
        ) -> Result<Vec<RepoSseEvent>, StorageError> {
            let mut guard = self
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            apply_in_memory_sql_transaction(&mut guard, ops)?;
            Ok(Vec::new())
        }

        fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
            let guard = self
                .tables
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok(guard.get(table).and_then(|t| t.get(pk)).cloned())
        }

        fn select_row_with_event_window(
            &self,
            table: &str,
            pk: &str,
            _ns: &str,
        ) -> Result<(Option<String>, RepoEventWindow), StorageError> {
            Ok((self.select_row(table, pk)?, RepoEventWindow::default()))
        }

        fn read_outbox_after(
            &self,
            _ns: &str,
            _after_seq: u64,
            _limit: usize,
        ) -> Result<(RepoEventWindow, Vec<RepoSseEvent>), StorageError> {
            Ok((RepoEventWindow::default(), Vec::new()))
        }

        fn prune_outbox(
            &self,
            _ns: &str,
            _retention: OutboxRetention,
            _now_unix: u64,
        ) -> Result<usize, StorageError> {
            Ok(0)
        }

        fn outbox_stats(&self) -> Result<OutboxStoreStats, StorageError> {
            Ok(OutboxStoreStats::default())
        }

        fn restore_outbox(
            &self,
            _ns: &str,
            _latest_seq: u64,
            _events: &[RepoSseEvent],
        ) -> Result<(), StorageError> {
            Ok(())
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
            intake: crate::tenant::intake::Intake::default(),
            private_lenses: BTreeMap::new(),
            retired_lenses: std::collections::BTreeSet::new(),
            restrictions: ket_workspace::security::Restrictions::default(),
            org: org.to_string(),
            repo: repo.to_string(),
            version: 0,
            advisory_leases: BTreeMap::new(),
            repo_override: RepoCapabilityOverride::default(),
            retention_override: RepoRetentionQuotaOverride::default(),
            gc_state: RepoGcState::default(),
            head: None,
            inventory: None,
            latest_frontier: None,
            latest_merkle_root: None,
            audit_tip_hash: None,
            audit_entry_count: 0,
            tip_state: None,
            release_trust_roots: vec![],
            release_attestations: vec![],
            track_state: PersistedTrackState::default(),
            github_repository_id: None,
            enrolled_keys: BTreeMap::new(),
            enrolled_policies: BTreeMap::new(),
            format_activation: None,
            partial_sync_policy: ket_workspace::remote::change_set::PartialSyncDisclosurePolicy::default(),
            verifier: crate::tenant::verifier::Queue::default(),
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
        assert!(matches_sql_like(
            "a_b/repo",
            &underscore_pat,
            SQL_LIKE_ESCAPE_CHAR
        ));
        assert!(!matches_sql_like(
            "axb/repo",
            &underscore_pat,
            SQL_LIKE_ESCAPE_CHAR
        ));

        let percent_pat = sql_like_prefix_pattern("a%b/");
        assert!(matches_sql_like(
            "a%b/repo",
            &percent_pat,
            SQL_LIKE_ESCAPE_CHAR
        ));
        assert!(!matches_sql_like(
            "axyzb/repo",
            &percent_pat,
            SQL_LIKE_ESCAPE_CHAR
        ));

        let backslash_pat = sql_like_prefix_pattern(r"a\b/");
        assert!(matches_sql_like(
            r"a\b/repo",
            &backslash_pat,
            SQL_LIKE_ESCAPE_CHAR
        ));
        assert!(!matches_sql_like(
            "ab/repo",
            &backslash_pat,
            SQL_LIKE_ESCAPE_CHAR
        ));

        let in_mem_store = StructuredSqlMetadataStore::new(InMemorySqlBackend::default());
        let buggy_store = StructuredSqlMetadataStore::new(UnescapedLikeSqlBackend::default());

        for store in [&in_mem_store as &dyn MetadataStore, &buggy_store] {
            for org in ["a_b", "axb"] {
                store
                    .upsert_org(OrgRecord {
                        org_id: org.to_string(),
                        display_name: org.to_string(),
                        version: 0,
                        policy: OrgCapabilityPolicy::new(org, CapabilityPolicy::operator_full()),
                        retention_policy: RetentionQuotaPolicy::default(),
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

    fn run_object_store_conformance_suite(store: &dyn ObjectStore) {
        assert!(!store.has_object("acme/app", "k1.json").unwrap());
        assert_eq!(store.get_object("acme/app", "k1.json").unwrap(), None);

        assert!(
            store
                .put_object("acme/app", "k1.json", b"payload-1")
                .unwrap(),
            "first put_object must return true"
        );
        assert!(
            !store
                .put_object("acme/app", "k1.json", b"payload-overwrite")
                .unwrap(),
            "duplicate put_object must return false without overwriting"
        );
        assert!(store.has_object("acme/app", "k1.json").unwrap());
        assert_eq!(
            store.get_object("acme/app", "k1.json").unwrap(),
            Some(b"payload-1".to_vec())
        );

        assert_eq!(store.get_object("acme/other", "k1.json").unwrap(), None);

        for idx in 0..5 {
            let key = format!("page-{idx}.json");
            assert!(store
                .put_object("acme/app", &key, format!("v{idx}").as_bytes())
                .unwrap());
        }
        assert!(store
            .put_object("acme/app", "other-0.json", b"other")
            .unwrap());

        let listed = store.list_objects("acme/app", "page-").unwrap();
        assert_eq!(
            listed,
            vec![
                "page-0.json".to_string(),
                "page-1.json".to_string(),
                "page-2.json".to_string(),
                "page-3.json".to_string(),
                "page-4.json".to_string(),
            ]
        );

        store.delete_object("acme/app", "k1.json").unwrap();
        assert!(!store.has_object("acme/app", "k1.json").unwrap());
        assert_eq!(store.get_object("acme/app", "k1.json").unwrap(), None);
        store.delete_object("acme/app", "k1.json").unwrap();
        assert!(
            store
                .put_object("acme/app", "k1.json", b"recreated")
                .unwrap(),
            "put_object after delete must return true"
        );
        assert_eq!(
            store.get_object("acme/app", "k1.json").unwrap(),
            Some(b"recreated".to_vec())
        );
    }

    fn xml_escape(input: &str) -> String {
        input
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    fn parse_query_param(query: &str, name: &str) -> Option<String> {
        query.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k == name {
                percent_decode_s3_url(v).ok()
            } else {
                None
            }
        })
    }

    #[test]
    fn object_store_conformance_local_memory_and_s3_conditional_put_and_pagination() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalFsObjectStore::open(dir.path()).unwrap();
        run_object_store_conformance_suite(&local);

        let memory = InMemoryObjectStore::default();
        run_object_store_conformance_suite(&memory);

        let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let saw_if_none_match = Arc::new(Mutex::new(0usize));
        let saw_signed_if_none_match = Arc::new(Mutex::new(0usize));
        let list_pages_served = Arc::new(Mutex::new(0usize));
        let saw_sorted_paginated_query = Arc::new(Mutex::new(false));

        let obj_clone = objects;
        let inm_clone = saw_if_none_match.clone();
        let signed_inm_clone = saw_signed_if_none_match.clone();
        let pages_clone = list_pages_served.clone();
        let sorted_q_clone = saw_sorted_paginated_query.clone();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            use std::fmt::Write as _;
            use std::io::{Read, Write};
            for stream in listener.incoming().flatten() {
                let mut s = stream;
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos);
                            let head = String::from_utf8_lossy(&raw[..pos]);
                            content_len = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                        }
                    }
                    if let Some(end) = header_end {
                        if raw.len() >= end + 4 + content_len {
                            break;
                        }
                    }
                }
                let Some(end) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&raw[..end]).to_string();
                let body = raw[end + 4..].to_vec();
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path_and_q = parts.next().unwrap_or("/");
                let (path, query) = path_and_q.split_once('?').unwrap_or((path_and_q, ""));

                let if_none_match_star = head.lines().any(|l| {
                    let Some((k, v)) = l.split_once(':') else {
                        return false;
                    };
                    k.eq_ignore_ascii_case("if-none-match") && v.trim() == "*"
                });
                let auth_signs_inm = head.lines().any(|l| {
                    let Some((k, v)) = l.split_once(':') else {
                        return false;
                    };
                    k.eq_ignore_ascii_case("authorization")
                        && v.contains("SignedHeaders=")
                        && v.contains("if-none-match")
                });

                let key = path.trim_start_matches("/ket-bucket/").to_string();
                let (status, resp_body) = match method {
                    "PUT" => {
                        if if_none_match_star {
                            *inm_clone.lock().unwrap() += 1;
                        }
                        if auth_signs_inm {
                            *signed_inm_clone.lock().unwrap() += 1;
                        }
                        let mut guard = obj_clone.lock().unwrap();
                        if if_none_match_star && guard.contains_key(&key) {
                            ("412 Precondition Failed", Vec::new())
                        } else {
                            guard.insert(key, body);
                            ("200 OK", Vec::new())
                        }
                    }
                    "GET" if query.contains("list-type=2") => {
                        *pages_clone.lock().unwrap() += 1;
                        let prefix = parse_query_param(query, "prefix").unwrap_or_default();
                        let start_idx = parse_query_param(query, "continuation-token")
                            .and_then(|t| {
                                if query.starts_with("continuation-token=") {
                                    *sorted_q_clone.lock().unwrap() = true;
                                }
                                t.strip_prefix("tok:").and_then(|n| n.parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        let all_matching: Vec<String> = obj_clone
                            .lock()
                            .unwrap()
                            .keys()
                            .filter(|k| k.starts_with(&prefix))
                            .cloned()
                            .collect();
                        let page_size = 2usize;
                        let end_idx = (start_idx + page_size).min(all_matching.len());
                        let is_truncated = end_idx < all_matching.len();
                        let mut xml = String::from(
                            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
                             <!-- paginated list --><s3:ListBucketResult xmlns:s3=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
                        );
                        xml.push_str("<s3:CommonPrefixes><s3:Prefix>ignored/</s3:Prefix></s3:CommonPrefixes>");
                        for k in &all_matching[start_idx..end_idx] {
                            xml.push_str("<s3:Contents><s3:Key>");
                            xml.push_str(&xml_escape(k));
                            xml.push_str("</s3:Key></s3:Contents>");
                        }
                        let _ = write!(
                            xml,
                            "<s3:IsTruncated>{}</s3:IsTruncated>",
                            if is_truncated { "true" } else { "false" }
                        );
                        if is_truncated {
                            let _ = write!(
                                xml,
                                "<s3:NextContinuationToken>tok:{end_idx}</s3:NextContinuationToken>"
                            );
                        }
                        xml.push_str("</s3:ListBucketResult>");
                        ("200 OK", xml.into_bytes())
                    }
                    "GET" => {
                        let found = obj_clone.lock().unwrap().get(&key).cloned();
                        match found {
                            Some(data) => ("200 OK", data),
                            None => ("404 Not Found", Vec::new()),
                        }
                    }
                    "HEAD" => {
                        if obj_clone.lock().unwrap().contains_key(&key) {
                            ("200 OK", Vec::new())
                        } else {
                            ("404 Not Found", Vec::new())
                        }
                    }
                    "DELETE" => {
                        obj_clone.lock().unwrap().remove(&key);
                        ("204 No Content", Vec::new())
                    }
                    _ => ("405 Method Not Allowed", Vec::new()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.write_all(&resp_body);
            }
        });

        let s3 = S3ObjectStore::new(S3Config {
            endpoint: format!("http://{addr}"),
            region: "us-east-1".to_string(),
            bucket: "ket-bucket".to_string(),
            prefix: "prod".to_string(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
            path_style: true,
        });

        run_object_store_conformance_suite(&s3);
        assert!(*saw_if_none_match.lock().unwrap() >= 8);
        assert!(*saw_signed_if_none_match.lock().unwrap() >= 8);
        assert!(
            *list_pages_served.lock().unwrap() >= 3,
            "expected multi-page S3 listing across 5 items with page size 2"
        );
        assert!(
            *saw_sorted_paginated_query.lock().unwrap(),
            "expected continuation-token sorted before list-type in SigV4 canonical query"
        );
    }

    #[test]
    fn s3_xml_parser_handles_entities_namespaces_url_encoding_and_rejects_malformed() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
            <IsTruncated>true</IsTruncated>
            <NextContinuationToken>next&amp;tok=1</NextContinuationToken>
            <CommonPrefixes><Key>must/not/be/collected</Key></CommonPrefixes>
            <Contents><Key>acme/app/a&amp;b&lt;c&gt;&quot;d&apos;&#x2E;json</Key><Size>128</Size></Contents>
            <Contents><Key><![CDATA[acme/app/raw&key.bin]]></Key><Size>256</Size></Contents>
        </ListBucketResult>"#;
        let page = parse_s3_list_bucket_result(xml).unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.next_continuation_token.as_deref(), Some("next&tok=1"));
        assert_eq!(
            page.items,
            vec![
                ("acme/app/a&b<c>\"d'.json".to_string(), 128),
                ("acme/app/raw&key.bin".to_string(), 256),
            ]
        );

        let url_encoded_xml = r"<ListBucketResult>
            <EncodingType>url</EncodingType>
            <Contents><Key>acme/app/hello%20world+1.json</Key><Size>42</Size></Contents>
        </ListBucketResult>";
        let url_page = parse_s3_list_bucket_result(url_encoded_xml).unwrap();
        assert_eq!(
            url_page.items,
            vec![("acme/app/hello world 1.json".to_string(), 42)]
        );

        assert!(parse_s3_list_bucket_result("<ListBucketResult><Contents><Key>unclosed").is_err());
        assert!(parse_s3_list_bucket_result("<Error><Message>denied</Message></Error>").is_err());
        assert!(parse_s3_list_bucket_result(
            "<ListBucketResult><Contents><Key>a</Wrong></Contents></ListBucketResult>"
        )
        .is_err());
    }

    fn run_metadata_atomicity_and_cas_suite(store: &dyn MetadataStore) {
        let initial_org = OrgRecord {
            org_id: "acme".into(),
            display_name: "Acme".into(),
            version: 0,
            policy: OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
            retention_policy: RetentionQuotaPolicy::default(),
            created_at: 10,
        };
        assert!(store.create_org_if_absent(initial_org.clone()).unwrap());
        assert!(!store.create_org_if_absent(initial_org).unwrap());
        let loaded_org = store.get_org("acme").unwrap().unwrap();
        assert_eq!(loaded_org.version, 0);

        let mut org_update_a = loaded_org.clone();
        org_update_a.display_name = "Acme V1".into();
        let org_after_a = store.compare_and_swap_org(0, org_update_a).unwrap();
        assert_eq!(org_after_a.version, 1);

        let mut org_stale_b = loaded_org;
        org_stale_b.display_name = "Acme Stale".into();
        assert!(matches!(
            store.compare_and_swap_org(0, org_stale_b),
            Err(StorageError::Conflict(_))
        ));
        assert_eq!(
            store.get_org("acme").unwrap().unwrap().display_name,
            "Acme V1"
        );

        let initial = sample_repo("acme", "atomic");
        assert!(matches!(
            store.create_repo_if_absent_with_org_cas(0, initial.clone()),
            Err(StorageError::Conflict(_))
        ));
        assert!(store.get_repo("acme", "atomic").unwrap().is_none());
        assert_eq!(store.get_org("acme").unwrap().unwrap().version, 1);

        assert!(store
            .create_repo_if_absent_with_org_cas(1, initial.clone())
            .unwrap());
        assert_eq!(store.get_org("acme").unwrap().unwrap().version, 2);
        assert!(!store
            .create_repo_if_absent_with_org_cas(2, initial.clone())
            .unwrap());
        assert_eq!(store.get_org("acme").unwrap().unwrap().version, 2);
        assert!(!store.create_repo_if_absent(initial).unwrap());

        assert!(matches!(
            store.compare_and_swap_org_with_repo_checks_and_events(
                1,
                org_after_a.clone(),
                &[],
                Vec::new(),
                OutboxRetention::default(),
            ),
            Err(StorageError::Conflict(_))
        ));

        let loaded = store.get_repo("acme", "atomic").unwrap().unwrap();
        assert_eq!(loaded.version, 0);

        assert!(matches!(
            store.compare_and_swap_repo_with_org_check_and_events(
                0,
                1,
                loaded.clone(),
                Vec::new(),
                OutboxRetention::default(),
            ),
            Err(StorageError::Conflict(_))
        ));
        assert!(matches!(
            store.compare_and_swap_org_with_repo_checks_and_events(
                2,
                org_after_a.clone(),
                &[("atomic".to_string(), 99)],
                Vec::new(),
                OutboxRetention::default(),
            ),
            Err(StorageError::Conflict(_))
        ));
        let (org_after_b, _) = store
            .compare_and_swap_org_with_repo_checks_and_events(
                2,
                org_after_a,
                &[("atomic".to_string(), 0)],
                Vec::new(),
                OutboxRetention::default(),
            )
            .unwrap();
        assert_eq!(org_after_b.version, 3);

        let mut update_a = loaded.clone();
        update_a.latest_frontier = Some("F1".to_string());
        let (after_a, _) = store
            .compare_and_swap_repo_with_org_check_and_events(
                0,
                3,
                update_a,
                Vec::new(),
                OutboxRetention::default(),
            )
            .unwrap();
        assert_eq!(after_a.version, 1);

        let ca_keys = ket_crypto::ActorKeyPair::generate("cas-suite-ca").unwrap();
        let crl_v1 = ket_crypto::sign_crl(
            &ca_keys,
            SignedCrl {
                version: 1,
                issuer_id: ca_keys.actor_id.clone(),
                sequence: 1,
                issued_at: 100,
                next_update: 200,
                entries: Vec::new(),
                issuer_signature: None,
            },
        )
        .unwrap();
        store
            .compare_and_swap_crl_with_events(
                0,
                None,
                crl_v1.clone(),
                Vec::new(),
                OutboxRetention::default(),
            )
            .unwrap();
        let crl_v2 = ket_crypto::sign_crl(
            &ca_keys,
            SignedCrl {
                version: 1,
                issuer_id: ca_keys.actor_id.clone(),
                sequence: 2,
                issued_at: 101,
                next_update: 201,
                entries: Vec::new(),
                issuer_signature: None,
            },
        )
        .unwrap();
        assert!(matches!(
            store.compare_and_swap_crl_with_events(
                0,
                None,
                crl_v2.clone(),
                Vec::new(),
                OutboxRetention::default(),
            ),
            Err(StorageError::Conflict(_))
        ));
        store
            .compare_and_swap_crl_with_events(
                1,
                crl_v1.issuer_signature.as_deref(),
                crl_v2,
                Vec::new(),
                OutboxRetention::default(),
            )
            .unwrap();
        assert_eq!(store.load_crl().unwrap().unwrap().sequence, 2);

        let mut stale_b = loaded;
        stale_b.latest_frontier = Some("F99".to_string());
        assert!(matches!(
            store.compare_and_swap_repo(0, stale_b),
            Err(StorageError::Conflict(_))
        ));
        assert_eq!(
            store
                .get_repo("acme", "atomic")
                .unwrap()
                .unwrap()
                .latest_frontier
                .as_deref(),
            Some("F1")
        );

        let entry_0 = AuditIndexEntry {
            org: "acme".into(),
            repo: "atomic".into(),
            index: 0,
            patch_id: "p0".into(),
            author: "alice".into(),
            entry_hash: "h0".into(),
            recorded_at: 10,
        };
        let mut stale_sync_repo = after_a.clone();
        stale_sync_repo.latest_frontier = Some("F2-stale".into());
        assert!(matches!(
            store.commit_sync_atomic(SyncCommit {
                expected_version: 0,
                expected_head_manifest: None,
                updated_repo: stale_sync_repo,
                new_audit_entries: vec![entry_0.clone()],
            }),
            Err(StorageError::Conflict(_))
        ));
        assert!(
            store
                .list_audit_entries("acme", "atomic")
                .unwrap()
                .is_empty(),
            "failed atomic sync commit must leave zero orphaned audit rows"
        );

        let mut sync_repo_1 = after_a;
        sync_repo_1.latest_frontier = Some("F2".into());
        sync_repo_1.audit_entry_count = 1;
        let committed_1 = store
            .commit_sync_atomic(SyncCommit {
                expected_version: 1,
                expected_head_manifest: None,
                updated_repo: sync_repo_1,
                new_audit_entries: vec![entry_0.clone()],
            })
            .unwrap();
        assert_eq!(committed_1.version, 2);
        assert_eq!(store.list_audit_entries("acme", "atomic").unwrap().len(), 1);

        let conflicting_entry_0 = AuditIndexEntry {
            org: "acme".into(),
            repo: "atomic".into(),
            index: 0,
            patch_id: "p0-tampered".into(),
            author: "mallory".into(),
            entry_hash: "h0-tampered".into(),
            recorded_at: 20,
        };
        let mut sync_repo_conflict = committed_1;
        sync_repo_conflict.latest_frontier = Some("F3-bad".into());
        assert!(matches!(
            store.commit_sync_atomic(SyncCommit {
                expected_version: 2,
                expected_head_manifest: None,
                updated_repo: sync_repo_conflict,
                new_audit_entries: vec![conflicting_entry_0],
            }),
            Err(StorageError::Conflict(_))
        ));
        let unchanged = store.get_repo("acme", "atomic").unwrap().unwrap();
        assert_eq!(unchanged.version, 2);
        assert_eq!(unchanged.latest_frontier.as_deref(), Some("F2"));
        assert_eq!(
            store.list_audit_entries("acme", "atomic").unwrap()[0].patch_id,
            "p0"
        );

        let entry_1 = AuditIndexEntry {
            org: "acme".into(),
            repo: "atomic".into(),
            index: 1,
            patch_id: "p1".into(),
            author: "bob".into(),
            entry_hash: "h1".into(),
            recorded_at: 30,
        };
        let mut sync_repo_2 = unchanged;
        sync_repo_2.latest_frontier = Some("F3".into());
        sync_repo_2.audit_entry_count = 2;
        let committed_2 = store
            .commit_sync_atomic(SyncCommit {
                expected_version: 2,
                expected_head_manifest: None,
                updated_repo: sync_repo_2,
                new_audit_entries: vec![entry_0, entry_1],
            })
            .unwrap();
        assert_eq!(committed_2.version, 3);
        assert_eq!(store.list_audit_entries("acme", "atomic").unwrap().len(), 2);
    }

    #[test]
    fn metadata_stores_enforce_atomic_sync_commits_and_cas() {
        let dir = tempfile::tempdir().unwrap();
        let local = LocalJsonMetadataStore::open(dir.path()).unwrap();
        run_metadata_atomicity_and_cas_suite(&local);
        assert!(dir.path().join("repos/acme/atomic/state.json").is_file());
        assert!(!dir.path().join("metadata.json").exists());

        let sql = StructuredSqlMetadataStore::new(InMemorySqlBackend::default());
        run_metadata_atomicity_and_cas_suite(&sql);
    }

    #[test]
    fn local_json_metadata_store_migrates_legacy_monolithic_metadata_json() {
        let dir = tempfile::tempdir().unwrap();
        let mut legacy = LegacyJsonMetadataDocument::default();
        legacy.orgs.insert(
            "legacyorg".into(),
            OrgRecord {
                org_id: "legacyorg".into(),
                display_name: "Legacy Org".into(),
                version: 0,
                policy: OrgCapabilityPolicy::new("legacyorg", CapabilityPolicy::operator_full()),
                retention_policy: RetentionQuotaPolicy::default(),
                created_at: 42,
            },
        );
        legacy
            .repos
            .insert("legacyorg/app".into(), sample_repo("legacyorg", "app"));
        legacy.audit_index.insert(
            "legacyorg/app".into(),
            vec![AuditIndexEntry {
                org: "legacyorg".into(),
                repo: "app".into(),
                index: 0,
                patch_id: "p-legacy".into(),
                author: "dev".into(),
                entry_hash: "h-legacy".into(),
                recorded_at: 42,
            }],
        );
        let tok_sha = hash_bearer_token("ket_tok_legacy_1");
        legacy.tenant_tokens.insert(
            tok_sha.clone(),
            TenantTokenRecord {
                token_sha256: tok_sha.clone(),
                token_id: "tok_legacy".into(),
                org: "legacyorg".into(),
                repo: "app".into(),
                actor_id: "dev".into(),
                can_write: true,
                can_manage_policy: false,
                created_at: 42,
                expires_at: None,
                revoked: false,
                revoked_at: None,
            },
        );
        fs::write(
            dir.path().join("metadata.json"),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();

        let store = LocalJsonMetadataStore::open(dir.path()).unwrap();
        assert!(!dir.path().join("metadata.json").exists());
        assert_eq!(store.get_org("legacyorg").unwrap().unwrap().created_at, 42);
        assert!(store.get_repo("legacyorg", "app").unwrap().is_some());
        assert_eq!(
            store.list_audit_entries("legacyorg", "app").unwrap()[0].patch_id,
            "p-legacy"
        );
        assert_eq!(
            store.find_tenant_token(&tok_sha).unwrap().unwrap().token_id,
            "tok_legacy"
        );
    }

    #[test]
    fn legacy_unversioned_org_records_deserialize_at_version_zero_and_support_cas() {
        let legacy_json = serde_json::json!({
            "orgId": "legacy",
            "displayName": "Legacy Corp",
            "policy": OrgCapabilityPolicy::new("legacy", CapabilityPolicy::operator_full()),
            "createdAt": 77
        })
        .to_string();

        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("orgs")).unwrap();
        fs::write(dir.path().join("orgs/legacy.json"), &legacy_json).unwrap();
        let json_store = LocalJsonMetadataStore::open(dir.path()).unwrap();
        let loaded_json = json_store.get_org("legacy").unwrap().unwrap();
        assert_eq!(loaded_json.version, 0);
        let mut updated_json = loaded_json.clone();
        updated_json.display_name = "Legacy Corp v1".into();
        let swapped_json = json_store.compare_and_swap_org(0, updated_json).unwrap();
        assert_eq!(swapped_json.version, 1);
        assert!(matches!(
            json_store.compare_and_swap_org(0, loaded_json),
            Err(StorageError::Conflict(_))
        ));

        let mem_backend = InMemorySqlBackend::default();
        mem_backend.upsert_row("orgs", "legacy", &legacy_json).unwrap();
        let sql_store = StructuredSqlMetadataStore::new(mem_backend);
        let loaded_sql = sql_store.get_org("legacy").unwrap().unwrap();
        assert_eq!(loaded_sql.version, 0);
        let mut updated_sql = loaded_sql.clone();
        updated_sql.display_name = "Legacy Corp SQL v1".into();
        let swapped_sql = sql_store.compare_and_swap_org(0, updated_sql).unwrap();
        assert_eq!(swapped_sql.version, 1);
        assert!(matches!(
            sql_store.compare_and_swap_org(0, loaded_sql),
            Err(StorageError::Conflict(_))
        ));
    }
}
