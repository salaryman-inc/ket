//! Explicit, fail-closed inspection and re-approval for trust-anchored workspace configuration
//! (`remotes` and `externalPlugins`) after a clean-machine restore or host trust-anchor change.

use crate::log_pack::{open_optional_log_pack, reconcile_tail_entries_with_sealed};
use crate::remote::{is_http_remote, remote_config};
use crate::transaction::{file_digest, has_pending_journal, JournalFileUpdate, Transaction};
use crate::workspace::{identity, PersistedKetConfig, WorkspaceState};
use crate::write_atomic;
use ket_core::REDACTED_SECRET_MARKER;
use ket_crypto::{
    persistence::{ensure_directory, sync_directory, write_private, WorkspaceLock},
    schema, ActorKeyPair, KeyRegistry, LogEntry, PatchLogStore,
};
use ket_lang::ExternalLanguagePluginPin;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

const SIGNER_KEY_FILE: &str = "signer-key.json";
const LEGACY_KEY_FILE: &str = "human-key.json";
const TRUST_PLAN_DOMAIN: &[u8] = b"ket-trust-reapproval-plan-v1\0";

/// Verification status of the workspace trust anchor on the current host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustAnchorStatus {
    /// Local `trust-anchor.key` exists and authenticates `.ket/config.json` (and `.ket/state.json`).
    Verified,
    /// No local `trust-anchor.key` exists on this host (typical clean-machine restore).
    MissingLocalTrustAnchor,
    /// A local `trust-anchor.key` exists, but the config or state HMAC seal failed verification.
    InvalidTrustAnchor,
}

impl TrustAnchorStatus {
    /// Canonical `snake_case` status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::MissingLocalTrustAnchor => "missing_local_trust_anchor",
            Self::InvalidTrustAnchor => "invalid_trust_anchor",
        }
    }
}

/// Redacted, auditable inspection summary of one configured remote entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteTrustEntry {
    pub name: String,
    pub url: String,
    pub url_sha256: String,
    pub url_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_error: Option<String>,
}

/// Read-only inspection summary of one configured Tier-2 external language plugin pin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalPluginTrustEntry {
    pub id: String,
    pub extensions: Vec<String>,
    pub entry_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_entry_path: Option<String>,
    pub expected_sha512: String,
    pub entry_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_sha512: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_matches: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_error: Option<String>,
}

/// Read-only inspection report for workspace trust-anchor status, remotes, and external plugins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustInspectionReport {
    pub store_root: String,
    pub trust_anchor_status: TrustAnchorStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_anchor_error: Option<String>,
    pub requires_reapproval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub config_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_digest: Option<String>,
    pub remotes: Vec<RemoteTrustEntry>,
    pub external_plugins: Vec<ExternalPluginTrustEntry>,
}

/// Explicit operator keep/drop selections, optional plugin path remappings, and optional signing
/// key reconnection for trust re-anchoring.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustReapprovalSelection {
    pub approve_remotes: BTreeSet<String>,
    pub drop_remotes: BTreeSet<String>,
    pub approve_all_remotes: bool,
    pub drop_all_remotes: bool,
    pub approve_plugins: BTreeSet<String>,
    pub drop_plugins: BTreeSet<String>,
    pub approve_all_plugins: bool,
    pub drop_all_plugins: bool,
    pub remap_plugins: BTreeMap<String, PathBuf>,
    pub key_path: Option<PathBuf>,
    pub reconnect_from_ket_home: bool,
    pub key_home_override: Option<PathBuf>,
}

/// Result of read-only preflight validation of pre-supplied trust re-approval selections,
/// listing any configured remotes or external plugins still awaiting an explicit decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustSelectionPreflight {
    pub inspection: TrustInspectionReport,
    pub undecided_remotes: Vec<String>,
    pub undecided_plugins: Vec<String>,
}

/// Deterministic reviewed plan bound cryptographically to exact live configuration and selections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustReapprovalPlan {
    pub plan_id: String,
    pub inspection: TrustInspectionReport,
    pub kept_remotes: Vec<RemoteTrustEntry>,
    pub dropped_remotes: Vec<RemoteTrustEntry>,
    pub kept_plugins: Vec<ExternalPluginTrustEntry>,
    pub dropped_plugins: Vec<ExternalPluginTrustEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnected_actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnected_key_public_fingerprint: Option<String>,
}

/// Result returned after atomically re-sealing `.ket/config.json` and `.ket/state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustReapprovalReport {
    pub plan_id: String,
    pub store_root: String,
    pub kept_remotes: Vec<RemoteTrustEntry>,
    pub dropped_remotes: Vec<RemoteTrustEntry>,
    pub kept_plugins: Vec<ExternalPluginTrustEntry>,
    pub dropped_plugins: Vec<ExternalPluginTrustEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnected_actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconnected_key_path: Option<String>,
    pub sealed_config: bool,
    pub sealed_state: bool,
    pub trust_anchor_verified: bool,
}

struct LoadedConfigAndState {
    config: PersistedKetConfig,
    config_digest: String,
    state: Option<WorkspaceState>,
    state_digest: Option<String>,
}

struct ResolvedKeyCandidate {
    canonical_path: PathBuf,
    key: ActorKeyPair,
    public_fingerprint: String,
}

struct ResolvedSelection {
    plan: TrustReapprovalPlan,
    loaded: LoadedConfigAndState,
    kept_remote_names: BTreeSet<String>,
    kept_plugin_ids: BTreeSet<String>,
    remapped_plugin_paths: BTreeMap<String, String>,
    key_candidate: Option<ResolvedKeyCandidate>,
}

/// Redact embedded credentials, query parameters, or fragments from a remote URL for display.
pub fn redact_remote_url(raw: &str) -> String {
    let mut sanitized = raw.to_owned();
    if let Some(scheme_end) = sanitized.find("://") {
        let authority_start = scheme_end + 3;
        let authority_end = sanitized[authority_start..]
            .find(['/', '?', '#'])
            .map_or(sanitized.len(), |offset| authority_start + offset);
        if let Some(at_rel) = sanitized[authority_start..authority_end].rfind('@') {
            let at_pos = authority_start + at_rel;
            sanitized.replace_range(authority_start..at_pos, REDACTED_SECRET_MARKER);
        }
    } else if is_http_remote(&sanitized) {
        if let Some(at_pos) = sanitized.find('@') {
            if let Some(colon_pos) = sanitized.find(':') {
                if colon_pos < at_pos {
                    sanitized.replace_range((colon_pos + 1)..at_pos, REDACTED_SECRET_MARKER);
                }
            }
        }
    }
    if let Some(query_pos) = sanitized.find('?') {
        let query_end = sanitized[query_pos..]
            .find('#')
            .map_or(sanitized.len(), |offset| query_pos + offset);
        sanitized.replace_range((query_pos + 1)..query_end, REDACTED_SECRET_MARKER);
    }
    if let Some(frag_pos) = sanitized.find('#') {
        sanitized.replace_range((frag_pos + 1).., REDACTED_SECRET_MARKER);
    }
    sanitized
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn streaming_sha512_regular_file(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot stat plugin entry {}: {e}", path.display()))?;
    if meta.is_symlink() {
        return Err(format!(
            "Refusing symlink plugin entry at {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "Plugin entry is not a regular file: {}",
            path.display()
        ));
    }
    let mut file = File::open(path)
        .map_err(|e| format!("Cannot read plugin entry {}: {e}", path.display()))?;
    let mut hasher = Sha512::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Cannot read plugin entry {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn load_config_and_state(root: &Path) -> Result<LoadedConfigAndState, String> {
    let ket_dir = root.join(".ket");
    let config_path = ket_dir.join("config.json");
    let config_bytes = fs::read(&config_path).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            "Run ket init first".to_owned()
        } else {
            format!("{}: {e}", config_path.display())
        }
    })?;
    let config: PersistedKetConfig =
        schema::decode(&config_bytes).map_err(|e| format!("{}: {e}", config_path.display()))?;
    config.validate_version()?;
    if let Some(ref id) = config.key_id {
        if !identity::is_valid_key_id(id) {
            return Err("Invalid keyId in .ket/config.json".into());
        }
    }
    let config_digest = sha256_hex(&config_bytes);

    let state_path = ket_dir.join("state.json");
    let (state, state_digest) = match fs::read(&state_path) {
        Ok(bytes) => {
            let st: WorkspaceState = serde_json::from_slice(&bytes)
                .map_err(|e| format!("{}: {e}", state_path.display()))?;
            (Some(st), Some(sha256_hex(&bytes)))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (None, None),
        Err(e) => return Err(format!("{}: {e}", state_path.display())),
    };

    Ok(LoadedConfigAndState {
        config,
        config_digest,
        state,
        state_digest,
    })
}

fn inspect_remote(name: &str, raw_url: &str) -> RemoteTrustEntry {
    let url_sha256 = sha256_hex(raw_url.as_bytes());
    let redacted = redact_remote_url(raw_url);
    match remote_config(raw_url.to_owned()) {
        Ok(_) => RemoteTrustEntry {
            name: name.to_owned(),
            url: redacted,
            url_sha256,
            url_valid: true,
            url_error: None,
        },
        Err(err) => RemoteTrustEntry {
            name: name.to_owned(),
            url: redacted,
            url_sha256,
            url_valid: false,
            url_error: Some(err),
        },
    }
}

fn inspect_external_plugin(pin: &ExternalLanguagePluginPin) -> ExternalPluginTrustEntry {
    inspect_external_plugin_at_path(pin, Path::new(&pin.entry_path), false)
}

fn inspect_external_plugin_at_path(
    pin: &ExternalLanguagePluginPin,
    path: &Path,
    is_remap: bool,
) -> ExternalPluginTrustEntry {
    let expected_valid = pin.expected_sha512.len() == 128
        && pin
            .expected_sha512
            .bytes()
            .all(|b| b.is_ascii_hexdigit());
    let display_path = if is_remap {
        path.display().to_string()
    } else {
        pin.entry_path.clone()
    };
    let fallback_previous = if is_remap && display_path != pin.entry_path {
        Some(pin.entry_path.clone())
    } else {
        None
    };

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return ExternalPluginTrustEntry {
                id: pin.id.clone(),
                extensions: pin.extensions.clone(),
                entry_path: display_path,
                previous_entry_path: fallback_previous,
                expected_sha512: pin.expected_sha512.clone(),
                entry_exists: false,
                actual_sha512: None,
                digest_matches: None,
                entry_error: Some(format!("Plugin entry not found: {}", path.display())),
            };
        }
        Err(e) => {
            return ExternalPluginTrustEntry {
                id: pin.id.clone(),
                extensions: pin.extensions.clone(),
                entry_path: display_path,
                previous_entry_path: fallback_previous,
                expected_sha512: pin.expected_sha512.clone(),
                entry_exists: false,
                actual_sha512: None,
                digest_matches: None,
                entry_error: Some(format!("Cannot stat plugin entry {}: {e}", path.display())),
            };
        }
    };

    if meta.is_symlink() {
        return ExternalPluginTrustEntry {
            id: pin.id.clone(),
            extensions: pin.extensions.clone(),
            entry_path: display_path,
            previous_entry_path: fallback_previous,
            expected_sha512: pin.expected_sha512.clone(),
            entry_exists: false,
            actual_sha512: None,
            digest_matches: None,
            entry_error: Some(format!(
                "Refusing symlink plugin entry at {}",
                path.display()
            )),
        };
    }

    if !meta.is_file() {
        return ExternalPluginTrustEntry {
            id: pin.id.clone(),
            extensions: pin.extensions.clone(),
            entry_path: display_path,
            previous_entry_path: fallback_previous,
            expected_sha512: pin.expected_sha512.clone(),
            entry_exists: false,
            actual_sha512: None,
            digest_matches: None,
            entry_error: Some(format!(
                "Plugin entry is not a regular file: {}",
                path.display()
            )),
        };
    }

    let (hash_path, effective_entry_path) = if is_remap {
        match path.canonicalize() {
            Ok(canonical) => match canonical.to_str() {
                Some(text) => (canonical.clone(), text.to_owned()),
                None => {
                    return ExternalPluginTrustEntry {
                        id: pin.id.clone(),
                        extensions: pin.extensions.clone(),
                        entry_path: display_path,
                        previous_entry_path: fallback_previous,
                        expected_sha512: pin.expected_sha512.clone(),
                        entry_exists: false,
                        actual_sha512: None,
                        digest_matches: None,
                        entry_error: Some(format!(
                            "Plugin entry path is not valid UTF-8: {}",
                            canonical.display()
                        )),
                    };
                }
            },
            Err(e) => {
                return ExternalPluginTrustEntry {
                    id: pin.id.clone(),
                    extensions: pin.extensions.clone(),
                    entry_path: display_path,
                    previous_entry_path: fallback_previous,
                    expected_sha512: pin.expected_sha512.clone(),
                    entry_exists: false,
                    actual_sha512: None,
                    digest_matches: None,
                    entry_error: Some(format!(
                        "Cannot resolve plugin entry {}: {e}",
                        path.display()
                    )),
                };
            }
        }
    } else {
        (path.to_path_buf(), pin.entry_path.clone())
    };

    let previous_entry_path = if is_remap && effective_entry_path != pin.entry_path {
        Some(pin.entry_path.clone())
    } else {
        None
    };

    match streaming_sha512_regular_file(&hash_path) {
        Ok(actual) => {
            if expected_valid {
                let matches = actual.eq_ignore_ascii_case(&pin.expected_sha512);
                let entry_error = if matches {
                    None
                } else {
                    Some(format!(
                        "Plugin \"{}\" SHA-512 mismatch (possible tampering)",
                        pin.id
                    ))
                };
                ExternalPluginTrustEntry {
                    id: pin.id.clone(),
                    extensions: pin.extensions.clone(),
                    entry_path: effective_entry_path,
                    previous_entry_path,
                    expected_sha512: pin.expected_sha512.clone(),
                    entry_exists: true,
                    actual_sha512: Some(actual),
                    digest_matches: Some(matches),
                    entry_error,
                }
            } else {
                ExternalPluginTrustEntry {
                    id: pin.id.clone(),
                    extensions: pin.extensions.clone(),
                    entry_path: effective_entry_path,
                    previous_entry_path,
                    expected_sha512: pin.expected_sha512.clone(),
                    entry_exists: true,
                    actual_sha512: Some(actual),
                    digest_matches: Some(false),
                    entry_error: Some(format!(
                        "Plugin \"{}\" has missing or malformed SHA-512 pin (expected 128 hex chars)",
                        pin.id
                    )),
                }
            }
        }
        Err(err) => ExternalPluginTrustEntry {
            id: pin.id.clone(),
            extensions: pin.extensions.clone(),
            entry_path: effective_entry_path,
            previous_entry_path,
            expected_sha512: pin.expected_sha512.clone(),
            entry_exists: false,
            actual_sha512: None,
            digest_matches: None,
            entry_error: Some(err),
        },
    }
}

/// Verify a candidate replacement file path for an existing external plugin pin without executing
/// the file or mutating workspace configuration, retaining the original expected SHA-512.
pub fn verify_plugin_remap_candidate(
    existing: &ExternalPluginTrustEntry,
    new_path: &Path,
) -> Result<ExternalPluginTrustEntry, String> {
    if existing.id.trim().is_empty() || existing.extensions.is_empty() {
        return Err(format!(
            "Cannot remap malformed external plugin '{}'. Drop it explicitly instead.",
            existing.id
        ));
    }
    if new_path.as_os_str().is_empty() {
        return Err(format!(
            "Replacement path for external plugin '{}' must not be empty",
            existing.id
        ));
    }
    let pin = ExternalLanguagePluginPin {
        id: existing.id.clone(),
        extensions: existing.extensions.clone(),
        entry_path: existing.entry_path.clone(),
        expected_sha512: existing.expected_sha512.clone(),
    };
    let entry = inspect_external_plugin_at_path(&pin, new_path, true);
    if !entry.entry_exists || entry.digest_matches != Some(true) {
        let reason = entry
            .entry_error
            .as_deref()
            .unwrap_or("plugin binary is missing or SHA-512 does not match pin");
        return Err(format!(
            "Cannot remap external plugin '{}' to {}: {reason}",
            existing.id,
            new_path.display()
        ));
    }
    Ok(entry)
}

fn build_inspection_report(
    root: &Path,
    key_home: Option<&Path>,
    loaded: &LoadedConfigAndState,
) -> TrustInspectionReport {
    let (trust_anchor_status, trust_anchor_error) = match identity::verify_trust_anchors(
        root,
        key_home,
        &loaded.config,
        loaded.state.as_ref(),
    ) {
        Ok(true) => (TrustAnchorStatus::Verified, None),
        Ok(false) => (TrustAnchorStatus::MissingLocalTrustAnchor, None),
        Err(err) => (TrustAnchorStatus::InvalidTrustAnchor, Some(err)),
    };

    let remotes: Vec<RemoteTrustEntry> = loaded
        .config
        .remotes
        .iter()
        .map(|(name, rc)| inspect_remote(name, &rc.url))
        .collect();
    let external_plugins: Vec<ExternalPluginTrustEntry> = loaded
        .config
        .external_plugins
        .iter()
        .map(inspect_external_plugin)
        .collect();

    let requires_reapproval = match trust_anchor_status {
        TrustAnchorStatus::Verified => false,
        TrustAnchorStatus::MissingLocalTrustAnchor => {
            !remotes.is_empty() || !external_plugins.is_empty()
        }
        TrustAnchorStatus::InvalidTrustAnchor => true,
    };

    TrustInspectionReport {
        store_root: root.display().to_string(),
        trust_anchor_status,
        trust_anchor_error,
        requires_reapproval,
        key_id: loaded.config.key_id.clone(),
        config_digest: loaded.config_digest.clone(),
        state_digest: loaded.state_digest.clone(),
        remotes,
        external_plugins,
    }
}

/// Inspect workspace trust-anchor status, configured `remotes`, and `externalPlugins` read-only.
///
/// Never creates `trust-anchor.key`, never modifies `.ket/`, and never executes external plugins.
pub fn inspect_workspace_trust(
    root: &Path,
    key_home: Option<&Path>,
) -> Result<TrustInspectionReport, String> {
    let loaded = load_config_and_state(root)?;
    Ok(build_inspection_report(root, key_home, &loaded))
}

fn resolve_keys_root(root: &Path, key_home: Option<&Path>, create: bool) -> Result<(PathBuf, PathBuf), String> {
    let home = key_home
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("KET_HOME").map(PathBuf::from))
        .or_else(|| env::home_dir().map(|dir| dir.join(".ket")))
        .filter(|p| p.is_absolute())
        .ok_or("Set KET_HOME to an absolute directory outside the workspace")?;
    let dir = home.join("keys");
    if create {
        ensure_directory(&dir)?;
    } else if !dir.try_exists().map_err(|e| e.to_string())? {
        let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
        return Ok((dir, canonical_root));
    }
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
    if dir.starts_with(&canonical_root) {
        return Err("Key storage must be outside the workspace. Set KET_HOME".into());
    }
    Ok((dir, canonical_root))
}

fn public_key_bucket_id(key: &ActorKeyPair) -> String {
    sha256_hex(key.public_key_b64.as_bytes())
}

fn bucket_id_if_managed(keys_dir: &Path, canonical_key: &Path) -> Option<String> {
    let fname = canonical_key.file_name().and_then(|n| n.to_str())?;
    if fname != SIGNER_KEY_FILE && fname != LEGACY_KEY_FILE {
        return None;
    }
    let parent = canonical_key.parent()?;
    if parent.parent() != Some(keys_dir) {
        return None;
    }
    let id = parent.file_name()?.to_str()?;
    identity::is_valid_key_id(id).then(|| id.to_owned())
}

fn verify_enrolled_signing_key(
    path: &Path,
    cfg: &PersistedKetConfig,
) -> Result<ActorKeyPair, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Cannot locate key {}: {e}", path.display()))?;
    if meta.is_symlink() || !meta.is_file() {
        return Err(format!("Unsafe signing key file at {}", path.display()));
    }
    let raw = fs::read(path)
        .map_err(|e| format!("Cannot read local signing key at {}: {e}", path.display()))?;
    let key: ActorKeyPair = schema::decode(&raw)?;
    if key.private_key_b64.is_none() {
        return Err("Key file does not contain a private signing key".into());
    }
    if cfg.access.revoked_actors.contains_key(&key.actor_id) {
        return Err(format!("Actor '{}' is revoked", key.actor_id));
    }
    if !cfg.policies.contains_key(&key.actor_id)
        || cfg
            .public_keys
            .get(&key.actor_id)
            .is_none_or(|registered| registered != &key.public_key_b64)
    {
        return Err("Local key does not match an active enrolled principal".into());
    }
    key.validate_public()?;
    let probe = b"ket-key-identity-check";
    let sig = key.sign_bytes(probe)?;
    if !key.verify_bytes(probe, &sig) {
        return Err("Private signing key failed cryptographic self-check".into());
    }
    Ok(key)
}

fn public_key_fingerprint(key: &ActorKeyPair) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.actor_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.public_key_b64.as_bytes());
    hex::encode(hasher.finalize())
}

fn resolve_key_candidate_readonly(
    root: &Path,
    cfg: &PersistedKetConfig,
    selection: &TrustReapprovalSelection,
) -> Result<Option<ResolvedKeyCandidate>, String> {
    if selection.key_path.is_none() && !selection.reconnect_from_ket_home {
        return Ok(None);
    }
    let (keys_dir, canonical_root) =
        resolve_keys_root(root, selection.key_home_override.as_deref(), false)?;

    let (canonical_path, key) = if let Some(ref explicit) = selection.key_path {
        let canonical = explicit
            .canonicalize()
            .map_err(|e| format!("Cannot locate key {}: {e}", explicit.display()))?;
        if canonical.starts_with(&canonical_root) {
            return Err("Key storage must be outside the workspace".into());
        }
        let key = verify_enrolled_signing_key(&canonical, cfg)?;
        (canonical, key)
    } else {
        if !keys_dir.try_exists().map_err(|e| e.to_string())? {
            return Err(format!(
                "No matching enrolled signing key found under {}. Pass --key <path> to reconnect an explicit key file.",
                keys_dir.display()
            ));
        }
        let mut matches = Vec::new();
        for entry in fs::read_dir(&keys_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let bucket = entry.path();
            let Ok(meta) = fs::symlink_metadata(&bucket) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            for name in [SIGNER_KEY_FILE, LEGACY_KEY_FILE] {
                let candidate = bucket.join(name);
                if let Ok(key) = verify_enrolled_signing_key(&candidate, cfg) {
                    if let Ok(canonical) = candidate.canonicalize() {
                        matches.push((canonical, key));
                    }
                }
            }
        }
        match matches.len() {
            0 => {
                return Err(format!(
                    "No matching enrolled signing key found under {}. Pass --key <path> to reconnect an explicit key file.",
                    keys_dir.display()
                ));
            }
            1 => matches.pop().unwrap(),
            _ => {
                let paths = matches
                    .iter()
                    .map(|(p, k)| format!("{} ({})", p.display(), k.actor_id))
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(format!(
                    "Multiple matching enrolled signing keys found ({paths}). Pass --key <path> to select one."
                ));
            }
        }
    };

    let public_fingerprint = public_key_fingerprint(&key);
    Ok(Some(ResolvedKeyCandidate {
        canonical_path,
        key,
        public_fingerprint,
    }))
}

enum EvaluatedSelection {
    Preflight(Box<TrustSelectionPreflight>),
    Resolved(Box<ResolvedSelection>),
}

fn evaluate_selection(
    root: &Path,
    selection: &TrustReapprovalSelection,
    allow_undecided: bool,
) -> Result<EvaluatedSelection, String> {
    if has_pending_journal(&root.join(".ket")) {
        return Err(
            "Pending .ket/transaction.json found; recover the workspace transaction before re-anchoring trust"
                .into(),
        );
    }
    if selection.approve_all_remotes && selection.drop_all_remotes {
        return Err("Cannot combine --approve-all-remotes with --drop-all-remotes".into());
    }
    if selection.approve_all_plugins && selection.drop_all_plugins {
        return Err("Cannot combine --approve-all-plugins with --drop-all-plugins".into());
    }
    for name in &selection.approve_remotes {
        if selection.drop_remotes.contains(name) {
            return Err(format!(
                "Conflicting selection for remote '{name}': cannot both approve and drop"
            ));
        }
    }
    for id in &selection.approve_plugins {
        if selection.drop_plugins.contains(id) {
            return Err(format!(
                "Conflicting selection for external plugin '{id}': cannot both approve and drop"
            ));
        }
    }
    for (id, new_path) in &selection.remap_plugins {
        if id.trim().is_empty() || new_path.as_os_str().is_empty() {
            return Err(format!(
                "Invalid remap selection for external plugin '{id}': plugin ID and replacement path must be non-empty"
            ));
        }
        if selection.drop_all_plugins || selection.drop_plugins.contains(id) {
            return Err(format!(
                "Conflicting selection for external plugin '{id}': cannot both remap and drop"
            ));
        }
    }

    let loaded = load_config_and_state(root)?;
    let inspection =
        build_inspection_report(root, selection.key_home_override.as_deref(), &loaded);

    let configured_remotes: BTreeSet<&str> =
        loaded.config.remotes.keys().map(String::as_str).collect();
    for name in selection
        .approve_remotes
        .iter()
        .chain(selection.drop_remotes.iter())
    {
        if !configured_remotes.contains(name.as_str()) {
            return Err(format!(
                "Unknown remote '{name}' in trust re-approval selection"
            ));
        }
    }

    let configured_plugins: BTreeSet<&str> = loaded
        .config
        .external_plugins
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    for id in selection
        .approve_plugins
        .iter()
        .chain(selection.drop_plugins.iter())
        .chain(selection.remap_plugins.keys())
    {
        if !configured_plugins.contains(id.as_str()) {
            return Err(format!(
                "Unknown external plugin '{id}' in trust re-approval selection"
            ));
        }
    }

    let mut kept_remotes = Vec::new();
    let mut dropped_remotes = Vec::new();
    let mut kept_remote_names = BTreeSet::new();
    let mut undecided_remotes = Vec::new();
    let mut canonical_kept_remotes = Vec::new();
    let mut canonical_dropped_remotes = Vec::new();

    for entry in &inspection.remotes {
        let approved =
            selection.approve_all_remotes || selection.approve_remotes.contains(&entry.name);
        let dropped = selection.drop_all_remotes || selection.drop_remotes.contains(&entry.name);
        if approved && dropped {
            return Err(format!(
                "Conflicting selection for remote '{}': cannot both approve and drop",
                entry.name
            ));
        }
        let raw_url = loaded
            .config
            .remotes
            .get(&entry.name)
            .map_or_default(|r| r.url.as_str());
        if approved {
            if !entry.url_valid {
                return Err(format!(
                    "Cannot approve invalid remote '{}': {}. Drop it explicitly with --drop-remote {}.",
                    entry.name,
                    entry
                        .url_error
                        .as_deref()
                        .unwrap_or("invalid remote URL"),
                    entry.name
                ));
            }
            kept_remote_names.insert(entry.name.clone());
            kept_remotes.push(entry.clone());
            canonical_kept_remotes.push(json!({
                "name": &entry.name,
                "url": raw_url,
            }));
        } else if dropped {
            dropped_remotes.push(entry.clone());
            canonical_dropped_remotes.push(json!({
                "name": &entry.name,
                "url": raw_url,
            }));
        } else {
            undecided_remotes.push(entry.name.clone());
        }
    }

    let mut kept_plugins = Vec::new();
    let mut dropped_plugins = Vec::new();
    let mut kept_plugin_ids = BTreeSet::new();
    let mut remapped_plugin_paths = BTreeMap::new();
    let mut undecided_plugins = Vec::new();
    let mut canonical_kept_plugins = Vec::new();
    let mut canonical_dropped_plugins = Vec::new();

    for (idx, entry) in inspection.external_plugins.iter().enumerate() {
        let remapped_path = selection.remap_plugins.get(&entry.id);
        let approved = selection.approve_all_plugins
            || selection.approve_plugins.contains(&entry.id)
            || remapped_path.is_some();
        let dropped = selection.drop_all_plugins || selection.drop_plugins.contains(&entry.id);
        if remapped_path.is_some() && dropped {
            return Err(format!(
                "Conflicting selection for external plugin '{}': cannot both remap and drop",
                entry.id
            ));
        }
        if approved && dropped {
            return Err(format!(
                "Conflicting selection for external plugin '{}': cannot both approve and drop",
                entry.id
            ));
        }
        if approved {
            if entry.id.trim().is_empty() || entry.extensions.is_empty() {
                return Err(format!(
                    "Cannot approve malformed external plugin '{}'. Drop it explicitly with --drop-plugin {}.",
                    entry.id, entry.id
                ));
            }
            let effective_entry = if let Some(new_path) = remapped_path {
                inspect_external_plugin_at_path(
                    &loaded.config.external_plugins[idx],
                    new_path,
                    true,
                )
            } else {
                entry.clone()
            };
            if !effective_entry.entry_exists || effective_entry.digest_matches != Some(true) {
                let reason = effective_entry
                    .entry_error
                    .as_deref()
                    .unwrap_or("plugin binary is missing or SHA-512 does not match pin");
                return Err(format!(
                    "Cannot approve external plugin '{}': {reason}. Install or remap the matching pinned binary with --remap-plugin {}=<new-path>, or drop it with --drop-plugin {}.",
                    entry.id, entry.id, entry.id
                ));
            }
            kept_plugin_ids.insert(entry.id.clone());
            if remapped_path.is_some() {
                remapped_plugin_paths
                    .insert(entry.id.clone(), effective_entry.entry_path.clone());
            }
            let mut canonical_plugin = json!({
                "id": &effective_entry.id,
                "extensions": &effective_entry.extensions,
                "entryPath": &effective_entry.entry_path,
                "expectedSha512": &effective_entry.expected_sha512,
            });
            if let Some(ref prev) = effective_entry.previous_entry_path {
                canonical_plugin["previousEntryPath"] = json!(prev);
            }
            kept_plugins.push(effective_entry);
            canonical_kept_plugins.push(canonical_plugin);
        } else if dropped {
            dropped_plugins.push(entry.clone());
            canonical_dropped_plugins.push(json!({
                "id": &entry.id,
                "extensions": &entry.extensions,
                "entryPath": &entry.entry_path,
                "expectedSha512": &entry.expected_sha512,
            }));
        } else {
            undecided_plugins.push(entry.id.clone());
        }
    }

    let key_candidate = resolve_key_candidate_readonly(root, &loaded.config, selection)?;

    if allow_undecided {
        return Ok(EvaluatedSelection::Preflight(Box::new(
            TrustSelectionPreflight {
                inspection,
                undecided_remotes,
                undecided_plugins,
            },
        )));
    }

    if !undecided_remotes.is_empty() || !undecided_plugins.is_empty() {
        let mut parts = Vec::new();
        if !undecided_remotes.is_empty() {
            parts.push(format!("remotes [{}]", undecided_remotes.join(", ")));
        }
        if !undecided_plugins.is_empty() {
            parts.push(format!(
                "externalPlugins [{}]",
                undecided_plugins.join(", ")
            ));
        }
        return Err(format!(
            "Refusing to re-anchor trust with undecided {}. Explicitly approve or drop every configured remote and external plugin.",
            parts.join(" and ")
        ));
    }

    let reconnected_actor = key_candidate.as_ref().map(|c| c.key.actor_id.clone());
    let reconnected_key_public_fingerprint =
        key_candidate.as_ref().map(|c| c.public_fingerprint.clone());

    let canonical_payload = json!({
        "configDigest": &loaded.config_digest,
        "stateDigest": &loaded.state_digest,
        "trustAnchorStatus": inspection.trust_anchor_status.as_str(),
        "keptRemotes": canonical_kept_remotes,
        "droppedRemotes": canonical_dropped_remotes,
        "keptPlugins": canonical_kept_plugins,
        "droppedPlugins": canonical_dropped_plugins,
        "reconnectedActor": &reconnected_actor,
        "reconnectedKeyPublicFingerprint": &reconnected_key_public_fingerprint,
    });
    let mut hasher = Sha256::new();
    hasher.update(TRUST_PLAN_DOMAIN);
    let encoded = serde_json::to_vec(&canonical_payload).map_err(|e| e.to_string())?;
    hasher.update(&encoded);
    let full = hex::encode(hasher.finalize());
    let plan_id = format!("plan:{}", &full[..24]);

    let plan = TrustReapprovalPlan {
        plan_id,
        inspection,
        kept_remotes,
        dropped_remotes,
        kept_plugins,
        dropped_plugins,
        reconnected_actor,
        reconnected_key_public_fingerprint,
    };

    Ok(EvaluatedSelection::Resolved(Box::new(ResolvedSelection {
        plan,
        loaded,
        kept_remote_names,
        kept_plugin_ids,
        remapped_plugin_paths,
        key_candidate,
    })))
}

fn validate_and_resolve_selection(
    root: &Path,
    selection: &TrustReapprovalSelection,
) -> Result<ResolvedSelection, String> {
    match evaluate_selection(root, selection, false)? {
        EvaluatedSelection::Resolved(resolved) => Ok(*resolved),
        EvaluatedSelection::Preflight(_) => {
            Err("Internal error: expected resolved trust selection".into())
        }
    }
}

/// Validate pre-supplied trust re-approval flags, remapped plugin paths, and optional signing
/// key read-only, reporting which remotes or external plugins still await an explicit decision.
pub fn preflight_trust_reapproval(
    root: &Path,
    selection: &TrustReapprovalSelection,
) -> Result<TrustSelectionPreflight, String> {
    match evaluate_selection(root, selection, true)? {
        EvaluatedSelection::Preflight(preflight) => Ok(*preflight),
        EvaluatedSelection::Resolved(_) => {
            Err("Internal error: expected preflight trust selection".into())
        }
    }
}

/// Preview a trust re-approval operation read-only and compute a deterministic `planId`
/// bound to the exact live `.ket/config.json`, `.ket/state.json`, keep/drop decisions,
/// and optional signing key identity.
pub fn plan_trust_reapproval(
    root: &Path,
    selection: &TrustReapprovalSelection,
) -> Result<TrustReapprovalPlan, String> {
    Ok(validate_and_resolve_selection(root, selection)?.plan)
}

fn verify_offline_log_and_state_integrity(
    ket_dir: &Path,
    cfg: &PersistedKetConfig,
    state: &WorkspaceState,
) -> Result<(), String> {
    let mut keys = KeyRegistry::default();
    for (actor, pk) in &cfg.public_keys {
        keys.register_public_key(actor, pk);
    }
    let log_path = ket_dir.join("log.jsonl");
    let mut tail_entries = Vec::new();
    if log_path.is_file() {
        let raw = fs::read_to_string(&log_path)
            .map_err(|e| format!("{}: {e}", log_path.display()))?;
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            schema::current(line.as_bytes()).map_err(|e| e.to_string())?;
            let entry: LogEntry = schema::decode(line.as_bytes())
                .map_err(|e| format!("{}: {e}", log_path.display()))?;
            tail_entries.push(entry);
        }
    }
    let entries = if let Some(pack) = open_optional_log_pack(ket_dir)? {
        let reconciled = reconcile_tail_entries_with_sealed(&pack, tail_entries)?;
        let mut combined = pack.read_all_entries()?;
        combined.extend(reconciled);
        combined
    } else {
        tail_entries
    };
    let log = PatchLogStore::from_entries(log_path, entries);
    let integrity = log.verify_integrity(Some(&keys));
    if !integrity.ok {
        return Err(format!(
            "Refusing trust re-anchor: log integrity check failed: {}",
            integrity.errors.join(", ")
        ));
    }
    if state.log_entry_count != log.entries.len() {
        return Err(format!(
            "Refusing trust re-anchor: state.json log entry count ({}) does not match signed log ({})",
            state.log_entry_count,
            log.entries.len()
        ));
    }
    if let Some(ref tip) = state.log_tip {
        let actual = log.entry_hash_at(state.log_entry_count)?;
        if actual.as_deref() != Some(tip.as_str()) {
            return Err("Refusing trust re-anchor: state.json log tip mismatch".into());
        }
    } else if state.log_entry_count != 0 {
        return Err("Refusing trust re-anchor: state.json missing log tip".into());
    }
    Ok(())
}

fn empty_append_update_for_file(path: &Path) -> Result<JournalFileUpdate, String> {
    let (prev_len, prev_sha512) = match file_digest(path)? {
        Some((len, digest)) => (len as u64, hex::encode(digest)),
        None => (0, hex::encode(Sha512::digest(b""))),
    };
    Ok(JournalFileUpdate::Append {
        prev_len,
        prev_sha512: prev_sha512.clone(),
        new_sha512: Some(prev_sha512),
        appended_suffix: String::new(),
    })
}

fn install_signing_key_if_needed(
    root: &Path,
    key_home: Option<&Path>,
    candidate: &ResolvedKeyCandidate,
    cfg: &PersistedKetConfig,
) -> Result<(String, PathBuf), String> {
    let (keys_dir, _canonical_root) = resolve_keys_root(root, key_home, true)?;
    if let Some(existing_id) = bucket_id_if_managed(&keys_dir, &candidate.canonical_path) {
        return Ok((existing_id, candidate.canonical_path.clone()));
    }
    let id = public_key_bucket_id(&candidate.key);
    let bucket = identity::key_dir(root, Some(&id), key_home, true)?;
    let dest = bucket.join(SIGNER_KEY_FILE);
    if dest.try_exists().map_err(|e| e.to_string())? {
        let existing = verify_enrolled_signing_key(&dest, cfg)?;
        if existing.actor_id != candidate.key.actor_id
            || existing.public_key_b64 != candidate.key.public_key_b64
        {
            return Err(format!(
                "Refusing to overwrite unrelated key at {}",
                dest.display()
            ));
        }
    } else {
        write_private(
            &dest,
            schema::encode(&candidate.key)?.as_bytes(),
            false,
        )?;
    }
    Ok((id, dest))
}

/// Atomically apply an operator-reviewed trust re-approval plan under `.ket/lock`.
///
/// Re-validates the exact live `.ket/config.json`, `.ket/state.json`, kept plugin digests,
/// and `expected_plan_id` after acquiring `.ket/lock` so any concurrent or post-review
/// configuration drift fails closed without mutating `.ket/` or `KET_HOME`.
pub fn apply_trust_reapproval(
    root: &Path,
    selection: &TrustReapprovalSelection,
    expected_plan_id: &str,
) -> Result<TrustReapprovalReport, String> {
    let ket_dir = root.join(".ket");
    if !ket_dir.is_dir() {
        return Err("Run ket init first".into());
    }
    let _lock = WorkspaceLock::acquire(&ket_dir)?;

    let resolved = validate_and_resolve_selection(root, selection)?;
    if expected_plan_id.trim() != resolved.plan.plan_id {
        return Err(format!(
            "Stale trust re-approval plan '{}': live configuration plan is '{}'",
            expected_plan_id.trim(),
            resolved.plan.plan_id
        ));
    }

    let mut cfg = resolved.loaded.config;
    let mut state = resolved.loaded.state;
    if let Some(ref st) = state {
        verify_offline_log_and_state_integrity(&ket_dir, &cfg, st)?;
    }

    let key_home = selection.key_home_override.as_deref();
    let (reconnected_actor, reconnected_key_path) =
        if let Some(ref candidate) = resolved.key_candidate {
            let (bucket_id, connected_path) =
                install_signing_key_if_needed(root, key_home, candidate, &cfg)?;
            cfg.key_id = Some(bucket_id);
            (
                Some(candidate.key.actor_id.clone()),
                Some(connected_path.display().to_string()),
            )
        } else {
            (None, None)
        };

    cfg.remotes
        .retain(|name, _| resolved.kept_remote_names.contains(name));
    cfg.external_plugins
        .retain(|pin| resolved.kept_plugin_ids.contains(&pin.id));
    for pin in &mut cfg.external_plugins {
        if let Some(remapped_path) = resolved.remapped_plugin_paths.get(&pin.id) {
            pin.entry_path = remapped_path.clone();
        }
    }

    let trust_key = identity::ensure_trust_anchor_key(root, cfg.key_id.as_deref(), key_home)?;
    cfg.trust_anchor_mac = None;
    let cfg_mac = identity::compute_config_trust_anchor_mac(&trust_key, &cfg)?;
    cfg.trust_anchor_mac = Some(cfg_mac.clone());

    let sealed_state = if let Some(ref mut st) = state {
        st.trust_anchor_mac = None;
        let state_mac = identity::compute_state_trust_anchor_mac(&trust_key, &cfg_mac, st)?;
        st.trust_anchor_mac = Some(state_mac);

        let tx = Transaction {
            config: schema::encode(&cfg)?,
            state: schema::encode(st)?,
            log: empty_append_update_for_file(&ket_dir.join("log.jsonl"))?,
            metrics: empty_append_update_for_file(&ket_dir.join("metrics.jsonl"))?,
            migrations: None,
            webhook_outbox: None,
            plugin_lock: None,
        };
        tx.commit(&ket_dir)?;
        true
    } else {
        write_atomic(&ket_dir.join("config.json"), schema::encode(&cfg)?.as_bytes())?;
        sync_directory(&ket_dir)?;
        false
    };

    let verified = identity::verify_trust_anchors(root, key_home, &cfg, state.as_ref())?;
    if !verified {
        return Err("Internal error: newly sealed trust anchor failed verification".into());
    }

    Ok(TrustReapprovalReport {
        plan_id: resolved.plan.plan_id,
        store_root: root.display().to_string(),
        kept_remotes: resolved.plan.kept_remotes,
        dropped_remotes: resolved.plan.dropped_remotes,
        kept_plugins: resolved.plan.kept_plugins,
        dropped_plugins: resolved.plan.dropped_plugins,
        reconnected_actor,
        reconnected_key_path,
        sealed_config: true,
        sealed_state,
        trust_anchor_verified: verified,
    })
}
