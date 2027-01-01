//! Canonical store identity, lightweight stat fingerprinting, and strict
//! non-scanning lazy discovery for local `.ket/` stores and hosted tenants.

use crate::error::HostError;
use ket_workspace::{read_genesis_workspace_id, LocalLensManifest};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_HOSTED_IDENTIFIER_LEN: usize = 128;

/// Kind of repository store managed by a workspace host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    /// Local filesystem `.ket/` store managed by a local service or embedded host.
    Local,
    /// Hosted multi-tenant `<org>/<repo>` repository managed by `ket-server`.
    Hosted,
}

/// Canonical, transport-independent store identifier shared across local services
/// (`#408`) and hosted multi-tenant servers (`ket-server`).
///
/// Local aliases (symlinks, relative paths, nested subdirectories, `.ket/` subpaths,
/// and detached `.ket-lens/` directories) normalize to one [`CanonicalStoreId::Local`]
/// rooted at the canonicalized `.ket/` parent directory. Hosted tenants normalize to
/// one [`CanonicalStoreId::Hosted`] matching `ket-tenant-v1:<org>/<repo>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanonicalStoreId {
    /// Local filesystem `.ket/` store identified by its canonicalized root directory.
    Local { canonical_root: PathBuf },
    /// Hosted multi-tenant repository identified by validated `<org>/<repo>`.
    Hosted { org: String, repo: String },
}

impl CanonicalStoreId {
    /// Construct a canonical local store identifier from an already-canonicalized root.
    pub fn local(canonical_root: impl Into<PathBuf>) -> Self {
        Self::Local {
            canonical_root: canonical_root.into(),
        }
    }

    /// Construct and validate a canonical hosted store identifier for `<org>/<repo>`.
    pub fn hosted(org: impl AsRef<str>, repo: impl AsRef<str>) -> Result<Self, HostError> {
        let org = org.as_ref().trim();
        let repo = repo.as_ref().trim();
        validate_hosted_segment(org, "org")?;
        validate_hosted_segment(repo, "repo")?;
        Ok(Self::Hosted {
            org: org.to_owned(),
            repo: repo.to_owned(),
        })
    }

    /// Return the store kind (`Local` or `Hosted`).
    pub const fn kind(&self) -> StoreKind {
        match self {
            Self::Local { .. } => StoreKind::Local,
            Self::Hosted { .. } => StoreKind::Hosted,
        }
    }

    /// Return `true` for a local filesystem store.
    pub const fn is_local(&self) -> bool {
        matches!(self, Self::Local { .. })
    }

    /// Return `true` for a hosted multi-tenant store.
    pub const fn is_hosted(&self) -> bool {
        matches!(self, Self::Hosted { .. })
    }

    /// Return the canonical root path when this is a local store.
    pub fn local_root(&self) -> Option<&Path> {
        match self {
            Self::Local { canonical_root } => Some(canonical_root.as_path()),
            Self::Hosted { .. } => None,
        }
    }

    /// Return `(org, repo)` coordinates when this is a hosted store.
    pub const fn hosted_coords(&self) -> Option<(&str, &str)> {
        match self {
            Self::Hosted { org, repo } => Some((org.as_str(), repo.as_str())),
            Self::Local { .. } => None,
        }
    }

    /// Canonical string key used in registries, telemetry, and routing tables.
    ///
    /// For hosted repositories this matches `ket-server`'s `hosted_workspace_id(org, repo)`
    /// (`ket-tenant-v1:<org>/<repo>`).
    pub fn as_key(&self) -> String {
        match self {
            Self::Local { canonical_root } => {
                format!("local:{}", normalize_path_key(canonical_root))
            }
            Self::Hosted { org, repo } => hosted_store_id_string(org, repo),
        }
    }
}

impl std::fmt::Display for CanonicalStoreId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_key())
    }
}

/// Canonical hosted workspace identifier string (`ket-tenant-v1:<org>/<repo>`).
pub fn hosted_store_id_string(org: &str, repo: &str) -> String {
    format!("ket-tenant-v1:{org}/{repo}")
}

fn validate_hosted_segment(value: &str, label: &str) -> Result<(), HostError> {
    if value.is_empty() || value.len() > MAX_HOSTED_IDENTIFIER_LEN {
        return Err(HostError::InvalidStoreIdentity(format!(
            "hosted {label} must be 1..={MAX_HOSTED_IDENTIFIER_LEN} characters"
        )));
    }
    if value == "." || value == ".." || value.contains("..") {
        return Err(HostError::InvalidStoreIdentity(format!(
            "hosted {label} '{value}' must not contain path traversal segments"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HostError::InvalidStoreIdentity(format!(
            "hosted {label} '{value}' contains invalid characters"
        )));
    }
    Ok(())
}

fn normalize_path_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        raw.replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        raw.into_owned()
    }
}

/// How a repository was lazily discovered and registered in the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryTrigger {
    /// Discovered automatically on first operation against any path or alias.
    FirstAccess,
    /// Registered automatically upon completing a local repository clone.
    Clone,
    /// Discovered on demand by a hosted multi-tenant request (`ket-server`).
    HostedRequest,
    /// Explicitly registered by a caller or test harness.
    ExplicitRegister,
}

/// Lightweight, lock-free on-disk fingerprint of a local `.ket/` store used to detect
/// moves, deletions, disconnected volumes, and directory replacements without loading
/// a semantic graph or mutating `.ket/`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoreFingerprint {
    pub root_exists: bool,
    pub ket_dir_exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_dev: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_ino: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
}

impl StoreFingerprint {
    /// Return `true` when both the root directory and a valid `.ket/` store marker exist.
    pub const fn is_available(&self) -> bool {
        self.root_exists && self.ket_dir_exists
    }

    /// Detect whether `other` represents a replaced repository at the same filesystem path.
    pub fn indicates_replacement(&self, other: &Self) -> bool {
        if let (Some(a), Some(b)) = (&self.workspace_id, &other.workspace_id) {
            if a != b {
                return true;
            }
        }
        if let (Some(dev_a), Some(ino_a), Some(dev_b), Some(ino_b)) = (
            self.store_dev,
            self.store_ino,
            other.store_dev,
            other.store_ino,
        ) {
            if dev_a != dev_b || ino_a != ino_b {
                return true;
            }
        }
        false
    }
}

/// Result of resolving an arbitrary local path, alias, subdirectory, or lens to one
/// canonical store identity without scanning directories, drives, or mounts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryResolution {
    pub store_id: CanonicalStoreId,
    pub store_root: PathBuf,
    pub source_dir: PathBuf,
    pub lens_root: Option<PathBuf>,
    pub workspace_id: Option<String>,
    pub fingerprint: StoreFingerprint,
    pub requested_path: PathBuf,
    pub resolved_from_alias: bool,
}

/// Return `true` when `dir/.ket` contains at least one recognized Ket store marker.
pub fn is_ket_store_dir(dir: &Path) -> bool {
    let ket_dir = dir.join(".ket");
    if !ket_dir.is_dir() {
        return false;
    }
    ["config.json", "state.json", "transaction.json"]
        .iter()
        .any(|marker| ket_dir.join(marker).is_file())
        || ket_dir.join("checkpoints").join("genesis.json").is_file()
}

/// Probe a local `.ket/` store root strictly read-only without acquiring `.ket/lock`
/// or loading any graph nodes.
pub fn probe_local_store_fingerprint(store_root: &Path) -> StoreFingerprint {
    let root_exists = store_root.is_dir();
    if !root_exists {
        return StoreFingerprint::default();
    }
    let ket_dir = store_root.join(".ket");
    let ket_dir_exists = is_ket_store_dir(store_root);
    if !ket_dir_exists {
        return StoreFingerprint {
            root_exists,
            ket_dir_exists: false,
            store_dev: None,
            store_ino: None,
            workspace_id: None,
        };
    }
    let (store_dev, store_ino) = read_dir_dev_ino(&ket_dir);
    let workspace_id = read_genesis_workspace_id(store_root).ok().flatten();
    StoreFingerprint {
        root_exists,
        ket_dir_exists,
        store_dev,
        store_ino,
        workspace_id,
    }
}

#[cfg(unix)]
fn read_dir_dev_ino(path: &Path) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).map_or((None, None), |meta| (Some(meta.dev()), Some(meta.ino())))
}

#[cfg(not(unix))]
const fn read_dir_dev_ino(_path: &Path) -> (Option<u64>, Option<u64>) {
    (None, None)
}

fn absolutize_without_resolving_symlinks(path: &Path) -> Result<PathBuf, HostError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        let cwd = std::env::current_dir().map_err(|err| HostError::StoreUnavailable {
            target: path.display().to_string(),
            reason: format!("cannot read current working directory: {err}"),
        })?;
        Ok(cwd.join(path))
    }
}

fn canonicalize_existing(path: &Path) -> Result<PathBuf, HostError> {
    fs::canonicalize(path).map_err(|err| {
        let reason = if fs::symlink_metadata(path).is_ok() {
            format!("dangling symlink or inaccessible target ({err})")
        } else {
            format!("missing path or disconnected volume ({err})")
        };
        HostError::StoreUnavailable {
            target: path.display().to_string(),
            reason,
        }
    })
}

/// Lazily discover a local Ket repository strictly by walking upward from `path`
/// (and following an enclosing `.ket-lens/manifest.json` binding if present).
///
/// Guarantees:
/// - Never calls `read_dir` and never scans drives, mounts, parent siblings, or child trees.
/// - Never acquires `.ket/lock`, never mutates `.ket/`, never spawns threads or processes.
/// - Resolves symlinks, relative paths, nested paths, `.ket/` subpaths, and detached lenses
///   to one canonical [`CanonicalStoreId::Local`].
pub fn discover_local_store(path: &Path) -> Result<DiscoveryResolution, HostError> {
    let requested_path = absolutize_without_resolving_symlinks(path)?;
    let canonical_target = canonicalize_existing(&requested_path)?;
    let anchor = if canonical_target.is_file() {
        canonical_target
            .parent()
            .map_or_else(|| canonical_target.clone(), Path::to_path_buf)
    } else {
        canonical_target.clone()
    };

    for ancestor in anchor.ancestors() {
        if ancestor.join(".ket-lens").join("manifest.json").is_file() {
            let manifest = LocalLensManifest::load(ancestor).map_err(|err| {
                HostError::StoreUnavailable {
                    target: ancestor.display().to_string(),
                    reason: format!("cannot load lens manifest: {err}"),
                }
            })?;
            let bound = manifest
                .store_root
                .clone()
                .or_else(|| manifest.source_dir.clone());
            let store_root = if let Some(bound_path) = bound {
                let canonical_store = canonicalize_existing(&bound_path)?;
                if !is_ket_store_dir(&canonical_store) {
                    return Err(HostError::StoreUnavailable {
                        target: canonical_store.display().to_string(),
                        reason: "lens bound store directory is missing .ket/ metadata (moved or disconnected volume)".to_owned(),
                    });
                }
                canonical_store
            } else {
                find_enclosing_store_root(ancestor).ok_or_else(|| HostError::StoreUnavailable {
                    target: ancestor.display().to_string(),
                    reason: "lens manifest has no bound storeRoot and no enclosing .ket/ store"
                        .to_owned(),
                })?
            };
            let source_dir = match manifest.source_dir {
                Some(ref src) if src.is_dir() => {
                    canonicalize_existing(src).unwrap_or_else(|_| store_root.clone())
                }
                _ => store_root.clone(),
            };
            let fingerprint = probe_local_store_fingerprint(&store_root);
            let lens_root = canonicalize_existing(ancestor)?;
            let resolved_from_alias = requested_path != store_root;
            return Ok(DiscoveryResolution {
                store_id: CanonicalStoreId::local(store_root.clone()),
                workspace_id: fingerprint.workspace_id.clone(),
                store_root,
                source_dir,
                lens_root: Some(lens_root),
                fingerprint,
                requested_path,
                resolved_from_alias,
            });
        }

        if is_ket_store_dir(ancestor) {
            let store_root = canonicalize_existing(ancestor)?;
            let fingerprint = probe_local_store_fingerprint(&store_root);
            let resolved_from_alias = requested_path != store_root;
            return Ok(DiscoveryResolution {
                store_id: CanonicalStoreId::local(store_root.clone()),
                workspace_id: fingerprint.workspace_id.clone(),
                source_dir: store_root.clone(),
                store_root,
                lens_root: None,
                fingerprint,
                requested_path,
                resolved_from_alias,
            });
        }
    }

    Err(HostError::NotARepository {
        path: canonical_target,
    })
}

fn find_enclosing_store_root(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .find(|candidate| is_ket_store_dir(candidate))
        .and_then(|found| fs::canonicalize(found).ok())
}
