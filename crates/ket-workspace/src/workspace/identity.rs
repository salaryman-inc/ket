//! Only local CLI operations resolve private keys. No path comes from a repo config.
use super::{KetWorkspaceServer, PersistedKetConfig, WorkspaceState};
use hmac::{Hmac, Mac};
use ket_crypto::{
    persistence::{ensure_directory, write_private},
    ActorKeyPair,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Default)]
pub enum InitKeyMode {
    #[default]
    Default,
    NewIdentity,
    Login(Box<ActorKeyPair>),
    RecoverKey(PathBuf),
}

pub(crate) fn is_valid_key_id(id: &str) -> bool {
    (16..=64).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn keys_root(root: &Path, key_home: Option<&Path>) -> Result<(PathBuf, PathBuf), String> {
    let home = key_home
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("KET_HOME").map(PathBuf::from))
        .or_else(|| env::home_dir().map(|dir| dir.join(".ket")))
        .filter(|p| p.is_absolute())
        .ok_or("Set KET_HOME to an absolute directory outside the workspace")?;
    let dir = home.join("keys");
    ensure_directory(&dir)?;
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    if dir.starts_with(&root) {
        return Err("Key storage must be outside the workspace. Set KET_HOME".into());
    }
    Ok((dir, root))
}

fn path_bucket_id(canonical_root: &Path) -> String {
    hex::encode(Sha256::digest(canonical_root.as_os_str().as_encoded_bytes()))
}

fn public_key_bucket_id(key: &ActorKeyPair) -> String {
    hex::encode(Sha256::digest(key.public_key_b64.as_bytes()))
}

fn bucket_dir(
    dir: &Path,
    canonical_root: &Path,
    bucket_id: &str,
    create: bool,
) -> Result<PathBuf, String> {
    if !is_valid_key_id(bucket_id) {
        return Err("Invalid workspace keyId in .ket/config.json".into());
    }
    let bucket = dir.join(bucket_id);
    if create {
        ensure_directory(&bucket)?;
    } else if !bucket.try_exists().map_err(|e| e.to_string())? {
        return Ok(bucket);
    }
    let bucket = bucket.canonicalize().map_err(|e| e.to_string())?;
    if bucket.parent() != Some(dir) || bucket.starts_with(canonical_root) {
        return Err("Unsafe key directory link".into());
    }
    #[cfg(unix)]
    if create {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bucket, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(bucket)
}

/// Bind automatic key selection to this checkout. Actor IDs never supply path components.
pub(super) fn key_dir(
    root: &Path,
    key_id: Option<&str>,
    key_home: Option<&Path>,
    create: bool,
) -> Result<PathBuf, String> {
    let (dir, canonical_root) = keys_root(root, key_home)?;
    let id = match key_id {
        Some(id) => id.to_string(),
        None => path_bucket_id(&canonical_root),
    };
    bucket_dir(&dir, &canonical_root, &id, create)
}

const SIGNER_KEY_FILE: &str = "signer-key.json";
const LEGACY_KEY_FILE: &str = "human-key.json";
const TRUST_ANCHOR_KEY_FILE: &str = "trust-anchor.key";

fn read_trust_anchor_key_file(path: &Path) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read as _;
    const MAX_TRUST_KEY_BYTES: u64 = 1024;
    let (file, meta) = match ket_lang::filesystem::open_regular_file_nonblocking_nofollow(path) {
        Ok(pair) => pair,
        Err(err) if err.kind == ket_lang::MaterializationErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(format!(
                "Unsafe or unreadable trust-anchor key file at {}: {err}",
                path.display()
            ));
        }
    };
    if meta.len() > MAX_TRUST_KEY_BYTES {
        return Err(format!(
            "Trust-anchor key file exceeds maximum allowed size ({MAX_TRUST_KEY_BYTES} B) at {}",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_TRUST_KEY_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("Read trust-anchor key {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_TRUST_KEY_BYTES {
        return Err(format!(
            "Trust-anchor key file exceeds maximum allowed size ({MAX_TRUST_KEY_BYTES} B) at {}",
            path.display()
        ));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| format!("Invalid UTF-8 in trust-anchor key {}: {e}", path.display()))?;
    let bytes = hex::decode(raw.trim())
        .map_err(|e| format!("Invalid trust-anchor key encoding at {}: {e}", path.display()))?;
    if bytes.len() != 32 {
        return Err(format!(
            "Invalid trust-anchor key length at {}",
            path.display()
        ));
    }
    Ok(Some(bytes))
}

fn ensure_trust_anchor_key_in_bucket(bucket: &Path) -> Result<Vec<u8>, String> {
    let path = bucket.join(TRUST_ANCHOR_KEY_FILE);
    if let Some(existing) = read_trust_anchor_key_file(&path)? {
        return Ok(existing);
    }
    let mut raw = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut raw)
        .map_err(|e| format!("Failed to generate trust-anchor key: {e}"))?;
    let encoded = format!("{}\n", hex::encode(raw));
    write_private(&path, encoded.as_bytes(), false)?;
    Ok(raw.to_vec())
}

pub(crate) fn ensure_trust_anchor_key(
    root: &Path,
    key_id: Option<&str>,
    key_home: Option<&Path>,
) -> Result<Vec<u8>, String> {
    let bucket = key_dir(root, key_id, key_home, true)?;
    ensure_trust_anchor_key_in_bucket(&bucket)
}

pub(crate) fn load_trust_anchor_key(
    root: &Path,
    key_id: Option<&str>,
    key_home: Option<&Path>,
) -> Result<Option<Vec<u8>>, String> {
    let home = key_home
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("KET_HOME").map(PathBuf::from))
        .or_else(|| env::home_dir().map(|dir| dir.join(".ket")))
        .filter(|p| p.is_absolute());
    let Some(home) = home else {
        return Ok(None);
    };
    let dir = home.join("keys");
    if !dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(None);
    }
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    let canonical_root = root.canonicalize().map_err(|e| e.to_string())?;
    if dir.starts_with(&canonical_root) {
        return Ok(None);
    }
    let mut candidate_ids = Vec::new();
    if let Some(id) = key_id {
        candidate_ids.push(id.to_string());
    }
    let path_id = path_bucket_id(&canonical_root);
    if !candidate_ids.contains(&path_id) {
        candidate_ids.push(path_id);
    }
    for id in candidate_ids {
        let bucket = bucket_dir(&dir, &canonical_root, &id, false)?;
        if !bucket.try_exists().map_err(|e| e.to_string())? {
            continue;
        }
        if let Some(key) = read_trust_anchor_key_file(&bucket.join(TRUST_ANCHOR_KEY_FILE))? {
            return Ok(Some(key));
        }
    }
    Ok(None)
}

fn hmac_sha512_hex(key: &[u8], domain: &[u8], payload: &[u8]) -> Result<String, String> {
    let mut mac = Hmac::<Sha512>::new_from_slice(key)
        .map_err(|e| format!("Initialize trust-anchor HMAC: {e}"))?;
    mac.update(domain);
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub(crate) fn compute_config_trust_anchor_mac(
    key: &[u8],
    cfg: &PersistedKetConfig,
) -> Result<String, String> {
    let mut canonical = serde_json::json!({
        "version": cfg.version,
        "policies": &cfg.policies,
        "publicKeys": &cfg.public_keys,
        "humanActors": &cfg.human_actors,
        "access": &cfg.access,
        "trustedCaKeys": &cfg.trusted_ca_keys,
        "revokedCertIds": &cfg.revoked_cert_ids,
        "signedCrls": &cfg.signed_crls,
        "releaseTrustRoots": &cfg.release_trust_roots,
        "externalPlugins": &cfg.external_plugins,
    });
    if cfg.require_explicit_goals {
        canonical["requireExplicitGoals"] = serde_json::json!(true);
    }
    if !cfg.remotes.is_empty() {
        canonical["remotes"] = serde_json::json!(&cfg.remotes);
    }
    if cfg.superposition != super::SuperpositionPolicy::default() {
        canonical["superposition"] = serde_json::json!(&cfg.superposition);
    }
    if cfg.git_export != ket_core::GitExportPolicy::default() {
        canonical["gitExport"] = serde_json::json!(&cfg.git_export);
    }
    if cfg.canonical_projection.is_some() {
        canonical["canonicalProjection"] = serde_json::json!(&cfg.canonical_projection);
    }
    if cfg.tracks.is_some() {
        canonical["tracks"] = serde_json::json!(&cfg.tracks);
    }
    if cfg.format_activation.is_some() {
        canonical["formatActivation"] = serde_json::json!(&cfg.format_activation);
    }
    let payload = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
    hmac_sha512_hex(key, b"ket-trust-anchor-config-v1:", &payload)
}

pub(crate) fn compute_state_trust_anchor_mac(
    key: &[u8],
    config_mac: &str,
    state: &WorkspaceState,
) -> Result<String, String> {
    let mut canonical = serde_json::json!({
        "configMac": config_mac,
        "logEntryCount": state.log_entry_count,
        "logTip": &state.log_tip,
        "excisedPatchIds": &state.track.excised_patch_ids,
        "tracks": &state.track.tracks,
        "proposals": &state.track.proposals,
        "pending": &state.pending,
        "pendingCerts": &state.pending_certs,
        "pendingCosignerCerts": &state.pending_cosigner_certs,
        "quarantinedPatches": &state.quarantined_patches,
        "consumedActionNonces": &state.consumed_action_nonces,
    });
    if state.restrictions != crate::security::Restrictions::default() {
        canonical["restrictions"] = serde_json::json!(&state.restrictions);
    }
    if !state.goals.is_empty() {
        canonical["goals"] = serde_json::json!(&state.goals);
    }
    if !state.proposal_journal.is_empty() {
        canonical["proposalJournal"] = serde_json::json!(&state.proposal_journal);
    }
    if state.superpositions.iter().any(|s| s.resolution.is_some()) {
        canonical["superpositions"] = serde_json::json!(&state.superpositions);
    }
    if !state.excision_records.is_empty() {
        canonical["excisionRecords"] = serde_json::json!(&state.excision_records);
    }
    if !state.releases.is_empty() {
        canonical["releases"] = serde_json::json!(&state.releases);
    }
    if !state.remote_sync_anchors.is_empty() {
        canonical["remoteSyncAnchors"] = serde_json::json!(&state.remote_sync_anchors);
    }
    if state.format_activation.is_some() {
        canonical["formatActivation"] = serde_json::json!(&state.format_activation);
    }
    if !state.pending_change_sets.is_empty() {
        canonical["pendingChangeSets"] = serde_json::json!(&state.pending_change_sets);
    }
    if !state.superposition_change_sets.is_empty() {
        canonical["superpositionChangeSets"] = serde_json::json!(&state.superposition_change_sets);
    }
    let payload = serde_json::to_vec(&canonical).map_err(|e| e.to_string())?;
    hmac_sha512_hex(key, b"ket-trust-anchor-state-v1:", &payload)
}

pub(crate) fn verify_trust_anchors(
    root: &Path,
    key_home: Option<&Path>,
    cfg: &PersistedKetConfig,
    state: Option<&WorkspaceState>,
) -> Result<bool, String> {
    let Some(key) = load_trust_anchor_key(root, cfg.key_id.as_deref(), key_home)? else {
        return Ok(false);
    };
    let expected_cfg_mac = compute_config_trust_anchor_mac(&key, cfg)?;
    let cfg_ok = cfg
        .trust_anchor_mac
        .as_deref()
        .is_some_and(|actual| bool::from(actual.as_bytes().ct_eq(expected_cfg_mac.as_bytes())));
    if !cfg_ok {
        return Err(
            "Trust anchor authentication failed for .ket/config.json: missing or invalid HMAC seal"
                .into(),
        );
    }
    if let Some(st) = state {
        let expected_state_mac = compute_state_trust_anchor_mac(&key, &expected_cfg_mac, st)?;
        let state_ok = st.trust_anchor_mac.as_deref().is_some_and(|actual| {
            bool::from(actual.as_bytes().ct_eq(expected_state_mac.as_bytes()))
        });
        if !state_ok {
            return Err(
                "Trust anchor authentication failed for .ket/state.json: missing or invalid HMAC seal"
                    .into(),
            );
        }
    }
    Ok(true)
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
    is_valid_key_id(id).then(|| id.to_string())
}

fn find_bucket_key(bucket: &Path) -> Result<Option<PathBuf>, String> {
    for name in [SIGNER_KEY_FILE, LEGACY_KEY_FILE] {
        let p = bucket.join(name);
        if p.try_exists().map_err(|e| e.to_string())? {
            return Ok(Some(p));
        }
    }
    Ok(None)
}

fn verify_private_key(key: &ActorKeyPair) -> Result<(), String> {
    if key.private_key_b64.is_none() {
        return Err("Key file does not contain a private signing key".into());
    }
    key.validate_public()?;
    let probe = b"ket-key-identity-check";
    let sig = key.sign_bytes(probe)?;
    if !key.verify_bytes(probe, &sig) {
        return Err("Private signing key failed cryptographic self-check".into());
    }
    Ok(())
}

pub(super) fn init_signer(
    root: &Path,
    actor_id: Option<&str>,
    key_home: Option<&Path>,
    mode: &InitKeyMode,
) -> Result<(PathBuf, Option<String>, ActorKeyPair), String> {
    for legacy_name in [SIGNER_KEY_FILE, LEGACY_KEY_FILE] {
        let legacy = root.join(".ket").join(legacy_name);
        if legacy.try_exists().map_err(|e| e.to_string())? {
            return Err(
                "Found an existing signing key without a config. Restore the config before continuing"
                    .into(),
            );
        }
    }
    let (dir, canonical_root) = keys_root(root, key_home)?;
    match mode {
        InitKeyMode::Default => {
            let actor = actor_id.unwrap_or("operator-local");
            if actor.trim().is_empty() {
                return Err("Expected a nonempty actor ID".into());
            }
            let bucket_id = path_bucket_id(&canonical_root);
            if let Some(existing) = find_bucket_key(&dir.join(&bucket_id))? {
                let found_actor = fs::read(&existing)
                    .ok()
                    .and_then(|raw| ket_crypto::schema::decode::<ActorKeyPair>(&raw).ok())
                    .map_or_else(|| "unknown".to_string(), |k| k.actor_id);
                return Err(format!(
                    "Existing local signing key found at {} (actor: {found_actor}). Refusing to overwrite or silently reuse it.\n\
                     - Recover an interrupted init with this key: ket init --recover-key \"{}\" --actor {found_actor}\n\
                     - Initialize a distinct project at this path: ket init --new-identity --actor {actor}\n\
                     - Reconnect a moved checkout from its new path: ket actor reconnect-key --key \"{}\"",
                    existing.display(),
                    existing.display(),
                    existing.display(),
                ));
            }
            let key = ActorKeyPair::generate(actor)?;
            let bucket = bucket_dir(&dir, &canonical_root, &bucket_id, true)?;
            let path = bucket.join(SIGNER_KEY_FILE);
            write_private(
                &path,
                ket_crypto::schema::encode(&key)?.as_bytes(),
                false,
            )?;
            let _ = ensure_trust_anchor_key_in_bucket(&bucket)?;
            Ok((path, Some(bucket_id), key))
        }
        InitKeyMode::Login(key) => {
            verify_private_key(key)?;
            let bucket_id = public_key_bucket_id(key);
            let bucket = bucket_dir(&dir, &canonical_root, &bucket_id, true)?;
            let path = bucket.join(SIGNER_KEY_FILE);
            if path.try_exists().map_err(|e| e.to_string())? {
                if path.is_symlink() {
                    return Err("Unsafe managed signing key link".into());
                }
                let existing: ActorKeyPair = ket_crypto::schema::read(&path)?;
                verify_private_key(&existing)?;
                if existing.actor_id != key.actor_id || existing.public_key_b64 != key.public_key_b64 {
                    return Err("Managed signing key mismatch".into());
                }
            } else {
                write_private(&path, ket_crypto::schema::encode(key.as_ref())?.as_bytes(), false)?;
            }
            let _ = ensure_trust_anchor_key_in_bucket(&bucket)?;
            Ok((path, Some(bucket_id), *key.clone()))
        }
        InitKeyMode::NewIdentity => {
            let actor = actor_id.unwrap_or("operator-local");
            if actor.trim().is_empty() {
                return Err("Expected a nonempty actor ID".into());
            }
            let key = ActorKeyPair::generate(actor)?;
            let bucket_id = public_key_bucket_id(&key);
            let bucket = bucket_dir(&dir, &canonical_root, &bucket_id, true)?;
            let path = bucket.join(SIGNER_KEY_FILE);
            write_private(
                &path,
                ket_crypto::schema::encode(&key)?.as_bytes(),
                false,
            )?;
            let _ = ensure_trust_anchor_key_in_bucket(&bucket)?;
            Ok((path, Some(bucket_id), key))
        }
        InitKeyMode::RecoverKey(ref key_path) => {
            let canonical_key = key_path
                .canonicalize()
                .map_err(|e| format!("Cannot locate recovery key {}: {e}", key_path.display()))?;
            if canonical_key.starts_with(&canonical_root) {
                return Err("Key storage must be outside the workspace. Move the key outside the project first.".into());
            }
            let raw = fs::read(&canonical_key)
                .map_err(|e| format!("Cannot read recovery key {}: {e}", canonical_key.display()))?;
            let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
            verify_private_key(&key)?;
            if key.actor_id.trim().is_empty() {
                return Err("Recovery key has an empty actor ID".into());
            }
            if let Some(requested) = actor_id {
                if requested.trim().is_empty() {
                    return Err("Expected a nonempty actor ID".into());
                }
                if requested != key.actor_id {
                    return Err(format!(
                        "Identity mismatch: key at {} belongs to actor '{}', not '{}'",
                        canonical_key.display(),
                        key.actor_id,
                        requested
                    ));
                }
            }
            let key_id = bucket_id_if_managed(&dir, &canonical_key);
            let seal_bucket_id = key_id
                .clone()
                .unwrap_or_else(|| path_bucket_id(&canonical_root));
            let seal_bucket = bucket_dir(&dir, &canonical_root, &seal_bucket_id, true)?;
            let _ = ensure_trust_anchor_key_in_bucket(&seal_bucket)?;
            Ok((canonical_key, key_id, key))
        }
    }
}

/// Resolve and validate the local ML-DSA-87 signing key for a workspace without
/// constructing a full [`KetWorkspaceServer`].
pub fn resolve_local_signer(
    store_root: &Path,
    key_id: Option<&str>,
    key_home: Option<&Path>,
    revoked_actors: &BTreeSet<String>,
    enrolled_actors: &BTreeSet<String>,
    public_keys: &BTreeMap<String, String>,
) -> Result<ActorKeyPair, String> {
    let path = if let Some(home) = key_home {
        let dir = key_dir(store_root, key_id, Some(home), false)?;
        if let Some(found) = find_bucket_key(&dir)? {
            found
        } else if let Some(legacy) = find_bucket_key(&store_root.join(".ket"))? {
            legacy
        } else {
            dir.join(SIGNER_KEY_FILE)
        }
    } else if let Some(path) = env::var_os("KET_SIGNING_KEY") {
        PathBuf::from(path)
    } else {
        let dir = key_dir(store_root, key_id, None, false)?;
        if let Some(found) = find_bucket_key(&dir)? {
            found
        } else if let Some(legacy) = find_bucket_key(&store_root.join(".ket"))? {
            legacy
        } else {
            dir.join(SIGNER_KEY_FILE)
        }
    };
    let raw = fs::read(&path).map_err(|e| {
        format!(
            "Cannot read local signing key at {}. If this checkout was moved, run `ket actor reconnect-key` or set KET_SIGNING_KEY: {e}",
            path.display()
        )
    })?;
    let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
    if revoked_actors.contains(&key.actor_id)
        || !enrolled_actors.contains(&key.actor_id)
        || key.private_key_b64.is_none()
        || public_keys
            .get(&key.actor_id)
            .is_none_or(|registered| registered != &key.public_key_b64)
    {
        return Err("Local key does not match an active enrolled principal".into());
    }
    Ok(key)
}

impl KetWorkspaceServer {
    pub(crate) fn inventory_key(&self) -> Result<Vec<u8>, String> {
        load_trust_anchor_key(
            &self.store_root,
            self.key_id.as_deref(),
            self.key_home_override.as_deref(),
        )?
        .ok_or_else(|| "Missing local trust anchor".into())
    }

    pub fn local_signer(&self) -> Result<ActorKeyPair, String> {
        if self.hosted_mode {
            return Err("Caller signing keys are not available in hosted workspace mode".into());
        }
        let path = if let Some(home) = self.key_home_override.as_deref() {
            let dir = key_dir(&self.store_root, self.key_id.as_deref(), Some(home), false)?;
            if let Some(found) = find_bucket_key(&dir)? {
                found
            } else if let Some(legacy) = find_bucket_key(&self.store_root.join(".ket"))? {
                legacy
            } else {
                dir.join(SIGNER_KEY_FILE)
            }
        } else if let Some(path) = env::var_os("KET_SIGNING_KEY") {
            PathBuf::from(path)
        } else {
            let dir = key_dir(&self.store_root, self.key_id.as_deref(), None, false)?;
            if let Some(found) = find_bucket_key(&dir)? {
                found
            } else if let Some(legacy) = find_bucket_key(&self.store_root.join(".ket"))? {
                legacy
            } else {
                dir.join(SIGNER_KEY_FILE)
            }
        };
        self.signer_at(&path)
    }

    pub fn signer_at(&self, path: &Path) -> Result<ActorKeyPair, String> {
        if self.hosted_mode {
            return Err("Caller signing keys are not available in hosted workspace mode".into());
        }
        let raw = fs::read(path).map_err(|e| {
            format!(
                "Cannot read local signing key at {}. If this checkout was moved, run `ket actor reconnect-key` or set KET_SIGNING_KEY: {e}",
                path.display()
            )
        })?;
        let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
        if self.access.revoked_actors.contains_key(&key.actor_id)
            || !self.policies.contains_key(&key.actor_id)
            || key.private_key_b64.is_none()
            || self
                .keys
                .get(&key.actor_id)
                .is_none_or(|registered| registered.public_key_b64 != key.public_key_b64)
        {
            return Err("Local key does not match an active enrolled principal".into());
        }
        Ok(key)
    }

    /// Verify and reconnect a moved checkout to an active enrolled signing key without overwriting secrets.
    pub fn reconnect_local_key(&mut self, key_path: Option<&Path>) -> Result<(String, PathBuf), String> {
        self.mutate(true, |ws| {
            let (dir, canonical_root) = keys_root(&ws.store_root, ws.key_home_override.as_deref())?;
            let (canonical_key, key) = if let Some(explicit) = key_path {
                let canonical = explicit
                    .canonicalize()
                    .map_err(|e| format!("Cannot locate key {}: {e}", explicit.display()))?;
                if canonical.starts_with(&canonical_root) {
                    return Err("Key storage must be outside the workspace".into());
                }
                let key = ws.signer_at(&canonical)?;
                if ws.access.revoked_actors.contains_key(&key.actor_id) {
                    return Err(format!("Actor '{}' is revoked", key.actor_id));
                }
                verify_private_key(&key)?;
                (canonical, key)
            } else {
                let mut matches = Vec::new();
                for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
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
                        let Ok(cmeta) = fs::symlink_metadata(&candidate) else {
                            continue;
                        };
                        if !cmeta.is_file() {
                            continue;
                        }
                        if let Ok(key) = ws.signer_at(&candidate) {
                            if !ws.access.revoked_actors.contains_key(&key.actor_id)
                                && verify_private_key(&key).is_ok()
                            {
                                if let Ok(canonical) = candidate.canonicalize() {
                                    matches.push((canonical, key));
                                }
                            }
                        }
                    }
                }
                match matches.len() {
                    0 => {
                        return Err(format!(
                            "No matching enrolled signing key found under {}. Pass --key <path> to reconnect an explicit key file.",
                            dir.display()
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

            let (bucket_id, connected_path) = if let Some(id) = bucket_id_if_managed(&dir, &canonical_key) {
                (id, canonical_key)
            } else {
                let id = public_key_bucket_id(&key);
                let dest = bucket_dir(&dir, &canonical_root, &id, true)?.join(SIGNER_KEY_FILE);
                if dest.try_exists().map_err(|e| e.to_string())? {
                    let existing = ws.signer_at(&dest)?;
                    if existing.actor_id != key.actor_id
                        || existing.public_key_b64 != key.public_key_b64
                    {
                        return Err(format!(
                            "Refusing to overwrite unrelated key at {}",
                            dest.display()
                        ));
                    }
                } else {
                    write_private(
                        &dest,
                        ket_crypto::schema::encode(&key)?.as_bytes(),
                        false,
                    )?;
                }
                (id, dest)
            };

            let connected_bucket = bucket_dir(&dir, &canonical_root, &bucket_id, true)?;
            let _ = ensure_trust_anchor_key_in_bucket(&connected_bucket)?;
            ws.key_id = Some(bucket_id);
            Ok((key.actor_id, connected_path))
        })
    }

    pub fn release_key_path(&self) -> Result<PathBuf, String> {
        let legacy = self.store_root.join(".ket/lms-release-key.json");
        if legacy.try_exists().map_err(|e| e.to_string())? {
            return Err("Found legacy LMS state. Move it outside the workspace and pass --key-file, or specify its existing path explicitly".into());
        }
        Ok(key_dir(
            &self.store_root,
            self.key_id.as_deref(),
            self.key_home_override.as_deref(),
            true,
        )?
        .join("lms-release-key.json"))
    }
}
