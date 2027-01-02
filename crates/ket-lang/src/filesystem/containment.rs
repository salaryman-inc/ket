//! Cross-platform path containment, symlink/reparse-point blocking, volume identity,
//! permission/confidentiality enforcement, and protected-immutability verification.

#[cfg(unix)]
use super::types::ImmutabilityMechanism;
use super::types::{
    FallbackReason, FileConfidentiality, MaterializationError, MaterializationErrorKind,
    PermissionPolicy, SourceImmutabilityProof, VolumeRelationship,
};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};

#[allow(clippy::missing_const_for_fn)]
pub(crate) fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

/// Returns `true` if `meta` describes a symlink or (on Windows) any reparse point
/// such as an NTFS junction, mount point, or `AppExecLink`.
pub fn is_meta_link_or_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// Inspect `path` without following links and report whether it is a symlink or reparse point.
pub fn is_symlink_or_reparse_point(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(is_meta_link_or_reparse(&meta)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// Validate that `root` exists, is a real directory (not a symlink or reparse point),
/// and return its canonical path.
pub fn canonicalize_safe_root(
    root: &Path,
    operation: &str,
) -> Result<PathBuf, MaterializationError> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| MaterializationError::from_io(operation, Some(root), &e))?;
    if is_meta_link_or_reparse(&meta) {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            operation,
            "refusing symlink or reparse-point root directory",
        )
        .with_path(root));
    }
    if !meta.is_dir() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::InvalidPath,
            operation,
            "root path is not a directory",
        )
        .with_path(root));
    }
    let canon = fs::canonicalize(root)
        .map_err(|e| MaterializationError::from_io(operation, Some(root), &e))?;
    Ok(strip_verbatim(canon))
}

/// Validated destination path guaranteed to stay inside an authorized root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDestination {
    pub canon_root: PathBuf,
    pub target_path: PathBuf,
    pub parent_dir: PathBuf,
    pub target_exists: bool,
}

/// Validate `relative` and resolve it safely under `root`.
///
/// Enforces cross-platform and Windows NTFS path safety, walks every component under `root`
/// rejecting symlinks and reparse points, optionally creates missing parent directories one
/// component at a time, and verifies canonical containment.
pub fn validate_and_prepare_destination(
    root: &Path,
    relative: &str,
    create_parents: bool,
) -> Result<ValidatedDestination, MaterializationError> {
    ket_core::validate_relative_path(relative).map_err(|reason| {
        MaterializationError::new(
            MaterializationErrorKind::InvalidPath,
            "validate_destination_path",
            reason,
        )
        .with_path(Path::new(relative))
    })?;

    let canon_root = canonicalize_safe_root(root, "validate_destination_root")?;
    let rel_path = Path::new(relative);
    let components: Vec<&std::ffi::OsStr> = rel_path
        .components()
        .map(|c| match c {
            Component::Normal(name) => Ok(name),
            _ => Err(MaterializationError::new(
                MaterializationErrorKind::InvalidPath,
                "validate_destination_path",
                format!("non-normal path component in '{relative}'"),
            )
            .with_path(rel_path)),
        })
        .collect::<Result<Vec<_>, _>>()?;

    if components.is_empty() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::InvalidPath,
            "validate_destination_path",
            "empty destination relative path",
        ));
    }

    let mut current = root.to_path_buf();
    let last_idx = components.len() - 1;
    for (idx, comp) in components.iter().enumerate() {
        current.push(comp);
        if idx < last_idx {
            match fs::symlink_metadata(&current) {
                Ok(meta) => {
                    if is_meta_link_or_reparse(&meta) {
                        return Err(MaterializationError::new(
                            MaterializationErrorKind::ContainmentViolation,
                            "validate_destination_parent",
                            "refusing symlink or reparse point in destination directory chain",
                        )
                        .with_path(&current));
                    }
                    if !meta.is_dir() {
                        return Err(MaterializationError::new(
                            MaterializationErrorKind::InvalidPath,
                            "validate_destination_parent",
                            "intermediate destination component is not a directory",
                        )
                        .with_path(&current));
                    }
                    verify_canonical_within(&canon_root, &current, "validate_destination_parent")?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if create_parents {
                        match fs::create_dir(&current) {
                            Ok(()) => {}
                            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                                let meta = fs::symlink_metadata(&current).map_err(|me| {
                                    MaterializationError::from_io(
                                        "validate_destination_parent",
                                        Some(&current),
                                        &me,
                                    )
                                })?;
                                if is_meta_link_or_reparse(&meta) {
                                    return Err(MaterializationError::new(
                                        MaterializationErrorKind::ContainmentViolation,
                                        "validate_destination_parent",
                                        "symlink or reparse point appeared in destination chain",
                                    )
                                    .with_path(&current));
                                }
                                if !meta.is_dir() {
                                    return Err(MaterializationError::new(
                                        MaterializationErrorKind::InvalidPath,
                                        "validate_destination_parent",
                                        "intermediate destination component is not a directory",
                                    )
                                    .with_path(&current));
                                }
                            }
                            Err(ce) => {
                                return Err(MaterializationError::from_io(
                                    "create_destination_parent",
                                    Some(&current),
                                    &ce,
                                ));
                            }
                        }
                        verify_canonical_within(
                            &canon_root,
                            &current,
                            "validate_destination_parent",
                        )?;
                    }
                }
                Err(e) => {
                    return Err(MaterializationError::from_io(
                        "validate_destination_parent",
                        Some(&current),
                        &e,
                    ));
                }
            }
        }
    }

    let parent_dir = current
        .parent()
        .ok_or_else(|| {
            MaterializationError::new(
                MaterializationErrorKind::InvalidPath,
                "validate_destination_path",
                "destination has no parent directory",
            )
            .with_path(&current)
        })?
        .to_path_buf();

    if parent_dir.exists() {
        let parent_meta = fs::symlink_metadata(&parent_dir).map_err(|e| {
            MaterializationError::from_io("validate_destination_parent", Some(&parent_dir), &e)
        })?;
        if is_meta_link_or_reparse(&parent_meta) {
            return Err(MaterializationError::new(
                MaterializationErrorKind::ContainmentViolation,
                "validate_destination_parent",
                "destination parent is a symlink or reparse point",
            )
            .with_path(&parent_dir));
        }
        verify_canonical_within(&canon_root, &parent_dir, "validate_destination_parent")?;
    }

    let target_exists = match fs::symlink_metadata(&current) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::ContainmentViolation,
                    "validate_destination_leaf",
                    "refusing to follow or overwrite symlink or reparse point at destination",
                )
                .with_path(&current));
            }
            if meta.is_dir() {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::InvalidPath,
                    "validate_destination_leaf",
                    "destination path is a directory",
                )
                .with_path(&current));
            }
            if !meta.file_type().is_file() {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::ContainmentViolation,
                    "validate_destination_leaf",
                    "destination path is not a regular file",
                )
                .with_path(&current));
            }
            verify_canonical_within(&canon_root, &current, "validate_destination_leaf")?;
            true
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => {
            return Err(MaterializationError::from_io(
                "validate_destination_leaf",
                Some(&current),
                &e,
            ));
        }
    };

    Ok(ValidatedDestination {
        canon_root,
        target_path: current,
        parent_dir,
        target_exists,
    })
}

/// Re-verify right before atomic publication or removal that neither `target`'s parent
/// nor `target` itself has been replaced by a symlink, reparse point, or root escape.
pub fn reverify_destination_before_publish(
    canon_root: &Path,
    target: &Path,
) -> Result<(), MaterializationError> {
    let parent = target.parent().ok_or_else(|| {
        MaterializationError::new(
            MaterializationErrorKind::InvalidPath,
            "reverify_destination",
            "destination has no parent directory",
        )
        .with_path(target)
    })?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| MaterializationError::from_io("reverify_destination", Some(parent), &e))?;
    if is_meta_link_or_reparse(&parent_meta) || !parent_meta.is_dir() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "reverify_destination",
            "destination parent is not a real directory",
        )
        .with_path(parent));
    }
    verify_canonical_within(canon_root, parent, "reverify_destination")?;

    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if is_meta_link_or_reparse(&meta) {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::ContainmentViolation,
                    "reverify_destination",
                    "refusing symlink or reparse point at destination",
                )
                .with_path(target));
            }
            if !meta.file_type().is_file() {
                return Err(MaterializationError::new(
                    MaterializationErrorKind::ContainmentViolation,
                    "reverify_destination",
                    "destination is not a regular file",
                )
                .with_path(target));
            }
            verify_canonical_within(canon_root, target, "reverify_destination")?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(MaterializationError::from_io(
                "reverify_destination",
                Some(target),
                &e,
            ));
        }
    }
    Ok(())
}

fn verify_canonical_within(
    canon_root: &Path,
    candidate: &Path,
    operation: &str,
) -> Result<PathBuf, MaterializationError> {
    let canon = strip_verbatim(
        fs::canonicalize(candidate)
            .map_err(|e| MaterializationError::from_io(operation, Some(candidate), &e))?,
    );
    if !canon.starts_with(canon_root) {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            operation,
            format!(
                "path escapes authorized root {}",
                canon_root.display()
            ),
        )
        .with_path(candidate));
    }
    Ok(canon)
}

/// Metadata extracted from a validated regular source file.
#[derive(Debug, Clone)]
pub struct ValidatedSource {
    pub canon_path: PathBuf,
    pub len: u64,
    pub unix_mode: Option<u32>,
    pub unix_dev: Option<u64>,
    pub unix_ino: Option<u64>,
    pub is_private_mode: bool,
}

/// Validate that `source` is a regular file (never a symlink or reparse point) and, when
/// `authorized_root` is provided, stays strictly within `authorized_root` with no link traversal.
pub fn validate_source_file(
    source: &Path,
    authorized_root: Option<&Path>,
) -> Result<ValidatedSource, MaterializationError> {
    let meta = fs::symlink_metadata(source)
        .map_err(|e| MaterializationError::from_io("validate_source_file", Some(source), &e))?;
    if is_meta_link_or_reparse(&meta) {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "validate_source_file",
            "refusing symlink or reparse point as materialization source",
        )
        .with_path(source));
    }
    if !meta.file_type().is_file() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "validate_source_file",
            "materialization source must be a regular file",
        )
        .with_path(source));
    }

    let canon_source = strip_verbatim(
        fs::canonicalize(source)
            .map_err(|e| MaterializationError::from_io("validate_source_file", Some(source), &e))?,
    );

    if let Some(root) = authorized_root {
        let canon_root = canonicalize_safe_root(root, "validate_source_root")?;
        if !canon_source.starts_with(&canon_root) || canon_source == canon_root {
            return Err(MaterializationError::new(
                MaterializationErrorKind::ContainmentViolation,
                "validate_source_file",
                format!(
                    "source escapes authorized root {}",
                    canon_root.display()
                ),
            )
            .with_path(source));
        }

        if let Ok(rel_from_raw_root) = source.strip_prefix(root) {
            let mut walk = root.to_path_buf();
            for comp in rel_from_raw_root.components() {
                let Component::Normal(name) = comp else {
                    return Err(MaterializationError::new(
                        MaterializationErrorKind::ContainmentViolation,
                        "validate_source_file",
                        "source path contains traversal component inside authorized root",
                    )
                    .with_path(source));
                };
                walk.push(name);
                let walk_meta = fs::symlink_metadata(&walk).map_err(|e| {
                    MaterializationError::from_io("validate_source_file", Some(&walk), &e)
                })?;
                if is_meta_link_or_reparse(&walk_meta) {
                    return Err(MaterializationError::new(
                        MaterializationErrorKind::ContainmentViolation,
                        "validate_source_file",
                        "refusing symlink or reparse point in source directory chain",
                    )
                    .with_path(&walk));
                }
            }
        } else if let Ok(rel_from_canon) = canon_source.strip_prefix(&canon_root) {
            let mut walk = canon_root;
            for comp in rel_from_canon.components() {
                if let Component::Normal(name) = comp {
                    walk.push(name);
                    let walk_meta = fs::symlink_metadata(&walk).map_err(|e| {
                        MaterializationError::from_io("validate_source_file", Some(&walk), &e)
                    })?;
                    if is_meta_link_or_reparse(&walk_meta) {
                        return Err(MaterializationError::new(
                            MaterializationErrorKind::ContainmentViolation,
                            "validate_source_file",
                            "refusing symlink or reparse point in canonical source chain",
                        )
                        .with_path(&walk));
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    let (unix_mode, unix_dev, unix_ino, is_private_mode) = {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        (
            Some(mode),
            Some(meta.dev()),
            Some(meta.ino()),
            mode.trailing_zeros() >= 6,
        )
    };

    #[cfg(not(unix))]
    let (unix_mode, unix_dev, unix_ino, is_private_mode) = (None, None, None, false);

    Ok(ValidatedSource {
        canon_path: canon_source,
        len: meta.len(),
        unix_mode,
        unix_dev,
        unix_ino,
        is_private_mode,
    })
}

/// Open a validated regular source file without following symlinks on Unix (`O_NOFOLLOW`).
pub fn open_source_nofollow(path: &Path) -> Result<File, MaterializationError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    let file = opts
        .open(path)
        .map_err(|e| MaterializationError::from_io("open_source_file", Some(path), &e))?;
    let meta = file
        .metadata()
        .map_err(|e| MaterializationError::from_io("stat_source_file", Some(path), &e))?;
    if !meta.file_type().is_file() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "open_source_file",
            "opened source is not a regular file",
        )
        .with_path(path));
    }
    Ok(file)
}

fn open_regular_file_internal(
    path: &Path,
    write: bool,
) -> Result<(File, Metadata), MaterializationError> {
    let pre_meta = fs::symlink_metadata(path)
        .map_err(|e| MaterializationError::from_io("open_regular_file", Some(path), &e))?;
    if is_meta_link_or_reparse(&pre_meta) {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "open_regular_file",
            "refusing symlink or reparse point",
        )
        .with_path(path));
    }
    if !pre_meta.is_file() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "open_regular_file",
            "refusing non-regular file (FIFO, socket, device, or directory)",
        )
        .with_path(path));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(write);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(
            (nix::fcntl::OFlag::O_NOFOLLOW | nix::fcntl::OFlag::O_NONBLOCK).bits(),
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts
        .open(path)
        .map_err(|e| MaterializationError::from_io("open_regular_file", Some(path), &e))?;
    let fd_meta = file
        .metadata()
        .map_err(|e| MaterializationError::from_io("stat_regular_file", Some(path), &e))?;
    if is_meta_link_or_reparse(&fd_meta) || !fd_meta.file_type().is_file() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::ContainmentViolation,
            "open_regular_file",
            "opened descriptor is not a regular file",
        )
        .with_path(path));
    }
    Ok((file, fd_meta))
}

/// Open an existing regular file strictly read-only without following symlinks/reparse points and
/// without blocking on FIFOs or special device files.
pub fn open_regular_file_nonblocking_nofollow(
    path: &Path,
) -> Result<(File, Metadata), MaterializationError> {
    open_regular_file_internal(path, false)
}

/// Open an existing regular file read-write without creating it, without following
/// symlinks/reparse points, and without blocking on FIFOs or special device files.
pub fn open_regular_file_rw_nonblocking_nofollow(
    path: &Path,
) -> Result<(File, Metadata), MaterializationError> {
    open_regular_file_internal(path, true)
}

/// Returns `true` if `a` and `b` refer to the same underlying file (same device + inode on Unix,
/// or same canonical path on Windows).
pub fn is_same_file(a: &Path, b: &Path) -> bool {
    let (Ok(ma), Ok(mb)) = (fs::symlink_metadata(a), fs::symlink_metadata(b)) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ma.dev() == mb.dev() && ma.ino() == mb.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (ma, mb);
        match (fs::canonicalize(a), fs::canonicalize(b)) {
            (Ok(ca), Ok(cb)) => strip_verbatim(ca) == strip_verbatim(cb),
            _ => false,
        }
    }
}

/// Directory identity snapshot used to keep capability cache entries valid only while
/// the underlying directory, volume, and permission mode remain unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirIdentity {
    /// Distinguish recycled inode numbers on filesystems that expose birth time.
    pub created: Option<std::time::SystemTime>,
    pub canon_path: PathBuf,
    #[cfg(unix)]
    pub dev: u64,
    #[cfg(unix)]
    pub ino: u64,
    #[cfg(unix)]
    pub mode: u32,
    #[cfg(unix)]
    pub uid: u32,
    #[cfg(not(unix))]
    pub readonly: bool,
    #[cfg(windows)]
    pub file_attributes: u32,
}

/// Capture the current identity of a non-symlink directory for cache validity checks.
pub fn capture_dir_identity(dir: &Path) -> Result<DirIdentity, MaterializationError> {
    let canon_path = canonicalize_safe_root(dir, "capture_dir_identity")?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| MaterializationError::from_io("capture_dir_identity", Some(dir), &e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        Ok(DirIdentity {
            created: meta.created().ok(),
            canon_path,
            dev: meta.dev(),
            ino: meta.ino(),
            mode: meta.permissions().mode(),
            uid: meta.uid(),
        })
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        Ok(DirIdentity {
            created: meta.created().ok(),
            canon_path,
            readonly: meta.permissions().readonly(),
            file_attributes: meta.file_attributes(),
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        Ok(DirIdentity {
            created: meta.created().ok(),
            canon_path,
            readonly: meta.permissions().readonly(),
        })
    }
}

/// Abstraction for detecting volume boundaries between a cache directory and a destination directory.
///
/// The default [`OsVolumeDetector`] inspects real OS device IDs / volume prefixes without
/// elevated privileges; tests may inject custom detectors to exercise cross-volume behavior
/// deterministically on single-volume hosts.
pub trait VolumeDetector: Send + Sync + fmt::Debug {
    /// Classify the volume relationship between `cache_dir` and `dest_dir`.
    fn detect_volume_relationship(&self, cache_dir: &Path, dest_dir: &Path) -> VolumeRelationship;
}

/// Real OS volume boundary detector using Unix `st_dev` and Windows canonical path prefixes.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsVolumeDetector;

impl VolumeDetector for OsVolumeDetector {
    fn detect_volume_relationship(&self, cache_dir: &Path, dest_dir: &Path) -> VolumeRelationship {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let (Ok(cm), Ok(dm)) = (fs::symlink_metadata(cache_dir), fs::symlink_metadata(dest_dir))
            else {
                return VolumeRelationship::Indeterminate;
            };
            if cm.dev() == dm.dev() {
                VolumeRelationship::SameVolume
            } else {
                VolumeRelationship::CrossVolume
            }
        }
        #[cfg(windows)]
        {
            let (Ok(cc), Ok(dc)) = (fs::canonicalize(cache_dir), fs::canonicalize(dest_dir)) else {
                return VolumeRelationship::Indeterminate;
            };
            match (windows_volume_prefix(&cc), windows_volume_prefix(&dc)) {
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(&b) => VolumeRelationship::Indeterminate,
                (Some(_), Some(_)) => VolumeRelationship::CrossVolume,
                _ => VolumeRelationship::Indeterminate,
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (cache_dir, dest_dir);
            VolumeRelationship::Indeterminate
        }
    }
}

#[cfg(windows)]
fn windows_volume_prefix(path: &Path) -> Option<String> {
    use std::path::Prefix;
    match path.components().next()? {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                Some(format!("disk:{}", char::from(drive).to_ascii_uppercase()))
            }
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => Some(format!(
                "unc:{}:{}",
                server.to_string_lossy().to_ascii_lowercase(),
                share.to_string_lossy().to_ascii_lowercase()
            )),
            Prefix::Verbatim(name) | Prefix::DeviceNS(name) => {
                Some(format!("ns:{}", name.to_string_lossy().to_ascii_lowercase()))
            }
        },
        _ => None,
    }
}

/// Compute the target Unix mode and effective executable flag for a materialized file.
///
/// Always strips special bits (`setuid`, `setgid`, `sticky`), ensures owner read/write access
/// for editable private copies, preserves executable bits when configured, and enforces
/// `0o600`/`0o700` for [`FileConfidentiality::Private`].
pub fn compute_target_unix_mode(
    source_mode: Option<u32>,
    policy: PermissionPolicy,
) -> (u32, bool) {
    let executable = policy.explicit_executable.unwrap_or_else(|| {
        policy.preserve_executable && source_mode.is_some_and(|m| (m & 0o111) != 0)
    });

    if policy.confidentiality == FileConfidentiality::Private {
        let mode = if executable { 0o700 } else { 0o600 };
        return (mode, executable);
    }

    let base = source_mode.map_or(if executable { 0o755 } else { 0o644 }, |m| m & 0o777);
    let writable_base = base | 0o600;
    let final_mode = if executable {
        writable_base | 0o100
    } else {
        writable_base & !0o111
    };
    (final_mode, executable)
}

/// Apply destination file permissions (executable bit, owner writability, special-bit stripping,
/// and confidentiality restrictions) to an already-open staged file descriptor.
pub fn apply_staged_file_permissions(
    file: &File,
    path: &Path,
    source_mode: Option<u32>,
    policy: PermissionPolicy,
) -> Result<bool, MaterializationError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = path;
        let (mode, executable) = compute_target_unix_mode(source_mode, policy);
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| MaterializationError::from_io("set_staged_permissions", Some(path), &e))?;
        Ok(executable)
    }
    #[cfg(windows)]
    {
        let _ = source_mode;
        let executable = policy.explicit_executable.unwrap_or(false);
        let mut perms = file
            .metadata()
            .map_err(|e| MaterializationError::from_io("stat_staged_file", Some(path), &e))?
            .permissions();
        if perms.readonly() {
            clear_readonly_attribute(&mut perms);
            file.set_permissions(perms).map_err(|e| {
                MaterializationError::from_io("clear_staged_readonly", Some(path), &e)
            })?;
        }
        if policy.confidentiality == FileConfidentiality::Private {
            restrict_windows_private_acl(path)?;
        }
        Ok(executable)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (file, path, source_mode);
        Ok(policy.explicit_executable.unwrap_or(false))
    }
}

/// Apply destination permissions to a staged file path (used after [`CloneBackend::clone_file`]).
pub fn apply_staged_path_permissions(
    path: &Path,
    source_mode: Option<u32>,
    policy: PermissionPolicy,
) -> Result<bool, MaterializationError> {
    #[cfg(unix)]
    {
        let file = open_source_nofollow(path)?;
        apply_staged_file_permissions(&file, path, source_mode, policy)
    }
    #[cfg(windows)]
    {
        let _ = source_mode;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| MaterializationError::from_io("stat_staged_file", Some(path), &e))?;
        if is_meta_link_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(MaterializationError::new(
                MaterializationErrorKind::ContainmentViolation,
                "set_staged_permissions",
                "staged file is not a regular file",
            )
            .with_path(path));
        }
        let mut perms = meta.permissions();
        if perms.readonly() {
            clear_readonly_attribute(&mut perms);
            fs::set_permissions(path, perms).map_err(|e| {
                MaterializationError::from_io("clear_staged_readonly", Some(path), &e)
            })?;
        }
        if policy.confidentiality == FileConfidentiality::Private {
            restrict_windows_private_acl(path)?;
        }
        Ok(policy.explicit_executable.unwrap_or(false))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, source_mode);
        Ok(policy.explicit_executable.unwrap_or(false))
    }
}

#[cfg(windows)]
pub(crate) fn restrict_windows_private_acl(path: &Path) -> Result<(), MaterializationError> {
    use std::process::Command;
    use std::sync::OnceLock;
    static SID: OnceLock<String> = OnceLock::new();

    let system = PathBuf::from(std::env::var_os("SystemRoot").ok_or_else(|| {
        MaterializationError::new(
            MaterializationErrorKind::PermissionDenied,
            "restrict_private_acl",
            "SystemRoot environment variable is missing",
        )
        .with_path(path)
    })?)
    .join("System32");

    let sid = if let Some(cached) = SID.get() {
        cached.as_str()
    } else {
        let owner = Command::new(system.join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()
            .map_err(|e| MaterializationError::from_io("whoami_windows_sid", Some(path), &e))?;
        let csv = String::from_utf8_lossy(&owner.stdout);
        let parsed = csv
            .trim()
            .rsplit(',')
            .next()
            .unwrap_or_default()
            .trim_matches('"');
        if !owner.status.success() || !parsed.starts_with("S-1-") {
            return Err(MaterializationError::new(
                MaterializationErrorKind::PermissionDenied,
                "restrict_private_acl",
                "cannot identify current Windows user SID",
            )
            .with_path(path));
        }
        let _ = SID.set(parsed.to_owned());
        SID.get().map_or("", String::as_str)
    };

    let result = Command::new(system.join("icacls.exe"))
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
        .output()
        .map_err(|e| MaterializationError::from_io("icacls_private_acl", Some(path), &e))?;
    if !result.status.success() {
        return Err(MaterializationError::new(
            MaterializationErrorKind::PermissionDenied,
            "restrict_private_acl",
            format!(
                "icacls failed: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            ),
        )
        .with_path(path));
    }
    Ok(())
}

/// Verify on disk that `source_path` satisfies a demonstrably protected immutability boundary
/// sufficient for safe read-only hardlinking.
///
/// Read-only mode bits alone (`0o444` owned by the same user) are explicitly rejected.
pub fn verify_source_protected_immutable(
    source_path: &Path,
    current_user_anchor_file: Option<&Path>,
    proof: SourceImmutabilityProof,
) -> Result<(), FallbackReason> {
    let mechanism = match proof {
        SourceImmutabilityProof::Mutable | SourceImmutabilityProof::ReadOnlyBitsOnly => {
            return Err(FallbackReason::SourceNotProtectedImmutable);
        }
        SourceImmutabilityProof::ProtectedImmutable { mechanism } => mechanism,
    };

    let Ok(meta) = fs::symlink_metadata(source_path) else {
        return Err(FallbackReason::SourceUnavailable);
    };
    if is_meta_link_or_reparse(&meta) || !meta.file_type().is_file() {
        return Err(FallbackReason::SourceNotProtectedImmutable);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        match mechanism {
            ImmutabilityMechanism::ReadOnlyMount => {
                let Ok(vfs) = nix::sys::statvfs::statvfs(source_path) else {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                };
                if vfs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY) {
                    Ok(())
                } else {
                    Err(FallbackReason::SourceNotProtectedImmutable)
                }
            }
            ImmutabilityMechanism::DistinctOwnerReadOnly => {
                let Some(anchor) = current_user_anchor_file else {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                };
                let Ok(anchor_meta) = fs::symlink_metadata(anchor) else {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                };
                let current_uid = anchor_meta.uid();
                if meta.uid() == current_uid {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                }
                if (meta.permissions().mode() & 0o022) != 0 {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                }
                let Some(parent) = source_path.parent() else {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                };
                let Ok(parent_meta) = fs::symlink_metadata(parent) else {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                };
                if parent_meta.uid() == current_uid
                    || (parent_meta.permissions().mode() & 0o022) != 0
                {
                    return Err(FallbackReason::SourceNotProtectedImmutable);
                }
                match OpenOptions::new().write(true).open(source_path) {
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
                        ) =>
                    {
                        Ok(())
                    }
                    Ok(_) | Err(_) => Err(FallbackReason::SourceNotProtectedImmutable),
                }
            }
            ImmutabilityMechanism::OsSystemImmutableFlag => {
                #[cfg(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                ))]
                {
                    const SF_IMMUTABLE: u32 = 0x0002_0000;
                    let Ok(st) = nix::sys::stat::stat(source_path) else {
                        return Err(FallbackReason::SourceNotProtectedImmutable);
                    };
                    if (st.st_flags & SF_IMMUTABLE) != 0 {
                        Ok(())
                    } else {
                        Err(FallbackReason::SourceNotProtectedImmutable)
                    }
                }
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "netbsd",
                    target_os = "dragonfly"
                )))]
                {
                    Err(FallbackReason::SourceNotProtectedImmutable)
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (mechanism, current_user_anchor_file);
        Err(FallbackReason::SourceNotProtectedImmutable)
    }
}

/// Clear the Windows read-only attribute without changing ACLs. Unix uses explicit mode bits.
#[cfg(windows)]
pub(super) fn clear_readonly_attribute(perms: &mut fs::Permissions) {
    perms.set_readonly(false);
}

/// Sync a directory to durable storage on Unix platforms.
#[cfg(unix)]
pub(crate) fn sync_directory(dir: &Path) -> Result<(), MaterializationError> {
    let file = File::open(dir)
        .map_err(|e| MaterializationError::from_io("sync_directory", Some(dir), &e))?;
    #[cfg(target_os = "macos")]
    {
        nix::unistd::fsync(&file)
            .map_err(io::Error::from)
            .map_err(|e| MaterializationError::from_io("sync_directory", Some(dir), &e))
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
            .map_err(|e| MaterializationError::from_io("sync_directory", Some(dir), &e))
    }
}

/// Sync a file handle to durable storage.
pub(crate) fn sync_file(file: &File, path: &Path) -> Result<(), MaterializationError> {
    #[cfg(target_os = "macos")]
    {
        nix::unistd::fsync(file)
            .map_err(io::Error::from)
            .map_err(|e| MaterializationError::from_io("sync_file", Some(path), &e))
    }
    #[cfg(not(target_os = "macos"))]
    {
        file.sync_all()
            .map_err(|e| MaterializationError::from_io("sync_file", Some(path), &e))
    }
}

/// Non-mutating filesystem capacity snapshot for a mounted volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilesystemSpaceInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub free_bytes: u64,
    pub read_only_mount: bool,
}

#[cfg(unix)]
fn block_bytes(count: impl Into<u64>, unit: u64) -> u64 {
    count.into().saturating_mul(unit)
}

#[cfg(unix)]
fn stat_unit_bytes(raw: impl Into<u64>) -> u64 {
    raw.into().max(1)
}

/// Query filesystem capacity for `path` without writing or creating files.
///
/// Returns `Ok(None)` when the current platform does not expose safe unprivileged capacity
/// telemetry through the workspace's dependencies.
pub fn probe_filesystem_space(path: &Path) -> io::Result<Option<FilesystemSpaceInfo>> {
    #[cfg(unix)]
    {
        let stat = nix::sys::statvfs::statvfs(path).map_err(io::Error::from)?;
        let unit = stat_unit_bytes(stat.fragment_size());
        let total_bytes = block_bytes(stat.blocks(), unit);
        let available_bytes = block_bytes(stat.blocks_available(), unit);
        let free_bytes = block_bytes(stat.blocks_free(), unit);
        let read_only_mount = stat
            .flags()
            .contains(nix::sys::statvfs::FsFlags::ST_RDONLY);
        Ok(Some(FilesystemSpaceInfo {
            total_bytes,
            available_bytes,
            free_bytes,
            read_only_mount,
        }))
    }
    #[cfg(not(unix))]
    {
        let _ = fs::metadata(path)?;
        Ok(None)
    }
}
