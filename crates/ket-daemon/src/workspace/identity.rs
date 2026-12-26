//! Only local CLI operations resolve private keys. No path comes from a repo config.
use super::KetWorkspaceServer;
use ket_crypto::{
    persistence::{ensure_directory, write_private},
    ActorKeyPair,
};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

/// Bind automatic key selection to this checkout. Actor IDs never supply path components.
fn key_dir(root: &Path, key_home: Option<&Path>) -> Result<PathBuf, String> {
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
    let id = hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()));
    let bucket = dir.join(id);
    ensure_directory(&bucket)?;
    let bucket = bucket.canonicalize().map_err(|e| e.to_string())?;
    if bucket.parent() != Some(dir.as_path()) || bucket.starts_with(&root) {
        return Err("Unsafe key directory link".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&bucket, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(bucket)
}

pub(super) fn init_signer(
    root: &Path,
    actor_id: &str,
    key_home: Option<&Path>,
) -> Result<(PathBuf, ActorKeyPair), String> {
    if actor_id.trim().is_empty() {
        return Err("Expected a nonempty actor ID".into());
    }
    let legacy = root.join(".ket/human-key.json");
    if legacy.try_exists().map_err(|e| e.to_string())? {
        return Err(
            "Found an existing human key without a config. Restore the config before continuing"
                .into(),
        );
    }
    let key = ActorKeyPair::generate(actor_id)?;
    let path = key_dir(root, key_home)?.join("human-key.json");
    write_private(
        &path,
        ket_crypto::schema::encode(&key)?.as_bytes(),
        false,
    )?;
    Ok((path, key))
}

impl KetWorkspaceServer {
    pub fn local_signer(&self) -> Result<ActorKeyPair, String> {
        let path = if let Some(home) = self.key_home_override.as_deref() {
            let path = key_dir(&self.store_root, Some(home))?.join("human-key.json");
            if path.try_exists().map_err(|e| e.to_string())? {
                path
            } else {
                self.store_root.join(".ket/human-key.json")
            }
        } else if let Some(path) = env::var_os("KET_SIGNING_KEY") {
            PathBuf::from(path)
        } else {
            let path = key_dir(&self.store_root, None)?.join("human-key.json");
            if path.try_exists().map_err(|e| e.to_string())? {
                path
            } else {
                self.store_root.join(".ket/human-key.json")
            }
        };
        self.signer_at(&path)
    }

    pub fn signer_at(&self, path: &Path) -> Result<ActorKeyPair, String> {
        let raw = fs::read(path)
            .map_err(|e| format!("Cannot read local human key. Set KET_SIGNING_KEY: {e}"))?;
        let key: ActorKeyPair = ket_crypto::schema::decode(&raw)?;
        if !self.human_actors.contains(&key.actor_id)
            || key.private_key_b64.is_none()
            || self
                .keys
                .get(&key.actor_id)
                .is_none_or(|registered| registered.public_key_b64 != key.public_key_b64)
        {
            return Err("Local key does not match an enrolled human".into());
        }
        Ok(key)
    }

    pub fn release_key_path(&self) -> Result<PathBuf, String> {
        let legacy = self.store_root.join(".ket/lms-release-key.json");
        if legacy.try_exists().map_err(|e| e.to_string())? {
            return Err("Found legacy LMS state. Move it outside the workspace and pass --key-file, or specify its existing path explicitly".into());
        }
        Ok(key_dir(&self.store_root, self.key_home_override.as_deref())?
            .join("lms-release-key.json"))
    }
}
