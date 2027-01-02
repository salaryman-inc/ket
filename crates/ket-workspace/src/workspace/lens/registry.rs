use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};

const LENS_REGISTRY_FILE: &str = "lenses.json";
const LENS_REGISTRY_LOCK: &str = "lenses.lock";

/// Persistent record of an active or opened lens registered against a backing `.ket/` store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensRegistryEntry {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", alias = "allowedEnvs")]
    pub allowed_tracks: Vec<String>,
    #[serde(default)]
    pub created_at: u64,
}

/// Active lens registry persisted in `.ket/lenses.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensRegistry {
    #[serde(default)]
    pub lenses: Vec<LensRegistryEntry>,
}

fn acquire_registry_lock(store_root: &Path) -> Result<File, String> {
    let ket_dir = store_root.join(".ket");
    fs::create_dir_all(&ket_dir).map_err(|e| format!("Create {}: {e}", ket_dir.display()))?;
    let lock_path = ket_dir.join(LENS_REGISTRY_LOCK);
    let file = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(|e| format!("Open {}: {e}", lock_path.display()))?;
    file.lock()
        .map_err(|e| format!("Lock {}: {e}", lock_path.display()))?;
    Ok(file)
}

fn registry_path(store_root: &Path) -> PathBuf {
    store_root.join(".ket").join(LENS_REGISTRY_FILE)
}

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    let normalized = normalize_lexical_path(path);
    let mut suffix = Vec::new();
    let mut cur = normalized.as_path();
    while let Some(name) = cur.file_name() {
        suffix.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(canon_parent) = parent.canonicalize() {
            let mut result = canon_parent;
            for part in suffix.into_iter().rev() {
                result.push(part);
            }
            return result;
        }
        cur = parent;
    }
    normalized
}

fn paths_match(a: &Path, b: &Path) -> bool {
    a == b || canonicalize_best_effort(a) == canonicalize_best_effort(b)
}

/// Load the active lens registry from `<store_root>/.ket/lenses.json`, returning an empty
/// registry if the file has not yet been created.
pub fn load_lens_registry(store_root: &Path) -> Result<LensRegistry, String> {
    let path = registry_path(store_root);
    if !path.try_exists().map_err(|e| e.to_string())? {
        return Ok(LensRegistry::default());
    }
    ket_crypto::schema::read(&path)
}

fn save_lens_registry_locked(store_root: &Path, registry: &LensRegistry) -> Result<(), String> {
    let path = registry_path(store_root);
    let encoded = ket_crypto::schema::encode(registry)?;
    crate::write_atomic(&path, encoded.as_bytes())
}

/// Insert or update a lens entry in `<store_root>/.ket/lenses.json`.
pub fn register_lens(store_root: &Path, mut entry: LensRegistryEntry) -> Result<(), String> {
    let _lock = acquire_registry_lock(store_root)?;
    entry.path = canonicalize_best_effort(&entry.path);
    let mut registry = load_lens_registry(store_root)?;
    registry
        .lenses
        .retain(|e| !paths_match(&e.path, &entry.path));
    registry.lenses.push(entry);
    save_lens_registry_locked(store_root, &registry)
}

/// Remove a lens entry from `<store_root>/.ket/lenses.json`, returning the removed entry if found.
pub fn unregister_lens(
    store_root: &Path,
    lens_path: &Path,
) -> Result<Option<LensRegistryEntry>, String> {
    let _lock = acquire_registry_lock(store_root)?;
    let mut registry = load_lens_registry(store_root)?;
    let mut removed = None;
    registry.lenses.retain(|entry| {
        if removed.is_none() && paths_match(&entry.path, lens_path) {
            removed = Some(entry.clone());
            false
        } else {
            true
        }
    });
    if removed.is_some() {
        save_lens_registry_locked(store_root, &registry)?;
    }
    crate::workspace::deps::unregister_lens_dependency_state(store_root, lens_path);
    Ok(removed)
}

/// Validate that a lens `keyFile` path is absolute and resolves strictly outside the lens
/// directory and any provided workspace/store roots. Fails closed on symlinks or containment.
pub fn validate_external_key_path(
    key_path: &Path,
    lens_root: &Path,
    extra_forbidden_roots: &[&Path],
) -> Result<PathBuf, String> {
    if !key_path.is_absolute() {
        return Err(format!(
            "Lens keyFile '{}' must be an absolute path strictly outside the lens and workspace",
            key_path.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(key_path) {
        if meta.is_symlink() {
            return Err(format!(
                "Refusing to use symlinked keyFile '{}'",
                key_path.display()
            ));
        }
    }
    let lexical_key = normalize_lexical_path(key_path);
    let canonical_key = canonicalize_best_effort(key_path);

    let mut forbidden: Vec<(&str, &Path)> = vec![("lens directory", lens_root)];
    for root in extra_forbidden_roots {
        forbidden.push(("workspace root", root));
    }
    for (label, root) in forbidden {
        let lexical_root = normalize_lexical_path(root);
        let canonical_root = canonicalize_best_effort(root);
        if lexical_key.starts_with(&lexical_root) || canonical_key.starts_with(&canonical_root) {
            return Err(format!(
                "Refusing to use keyFile '{}' inside {label} '{}': private keys must stay strictly outside the lens and workspace",
                key_path.display(),
                root.display()
            ));
        }
    }
    Ok(canonical_key)
}
