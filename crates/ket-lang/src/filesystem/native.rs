//! Native copy-on-write file cloning backends for macOS `APFS`, Linux `FICLONE`,
//! and Windows `ReFS` (including compatible `Dev Drive` volumes).
//!
//! All implementations operate strictly without `unsafe` code in Ket crates,
//! validate regular non-link source files, never fall back silently to byte copies,
//! and remove any partial staging file created at `dst` on failure.

use super::backend::{CloneBackend, CloneFailure, CloneFailureKind, CloneOutcome};
use super::types::FallbackReason;
use std::io;
use std::path::Path;

/// Stable machine-readable identifier for the macOS `APFS` `fclonefileat` backend.
pub const APFS_BACKEND_ID: &str = "apfs-clonefile";

/// Stable machine-readable identifier for the Linux `FICLONE` (`Btrfs`, reflink `XFS`, etc.) backend.
pub const LINUX_FICLONE_BACKEND_ID: &str = "linux-ficlone";

/// Stable machine-readable identifier for the Windows `ReFS` (`FSCTL_DUPLICATE_EXTENTS_TO_FILE`) backend.
pub const WINDOWS_REFS_BACKEND_ID: &str = "windows-refs-block-clone";

/// Native macOS `APFS` copy-on-write backend backed by `fclonefileat(..., CLONE_NOOWNERCOPY)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ApfsCloneBackend;

/// Native Linux copy-on-write backend backed by `ioctl(..., FICLONE, src_fd)`
/// (supports `Btrfs`, reflink-enabled `XFS`, `bcachefs`, `OCFS2`, and compatible mounts).
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxFicloneBackend;

/// Native Windows `ReFS` block-cloning backend backed by `FSCTL_DUPLICATE_EXTENTS_TO_FILE`
/// (supports `ReFS` volumes including compatible Windows `Dev Drive` mounts).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsRefsCloneBackend;

/// Classify a Darwin `fclonefileat` errno code into a structured [`CloneFailure`].
pub fn classify_apfs_errno(errno: i32, detail: impl Into<String>) -> CloneFailure {
    const DARWIN_EPERM: i32 = 1;
    const DARWIN_EIO: i32 = 5;
    const DARWIN_EACCES: i32 = 13;
    const DARWIN_EXDEV: i32 = 18;
    const DARWIN_EINVAL: i32 = 22;
    const DARWIN_ENOSPC: i32 = 28;
    const DARWIN_EROFS: i32 = 30;
    const DARWIN_EMLINK: i32 = 31;
    const DARWIN_ENOTSUP: i32 = 45;
    const DARWIN_EDQUOT: i32 = 69;
    const DARWIN_ENOSYS: i32 = 78;
    const DARWIN_EOPNOTSUPP: i32 = 102;

    let detail = detail.into();
    match errno {
        DARWIN_EXDEV => CloneFailure {
            kind: CloneFailureKind::CrossVolume,
            reason: FallbackReason::CrossVolumeBoundary,
            detail,
            raw_os_error: Some(errno),
        },
        DARWIN_ENOTSUP | DARWIN_EOPNOTSUPP | DARWIN_ENOSYS | DARWIN_EINVAL | DARWIN_EMLINK => {
            CloneFailure {
                kind: CloneFailureKind::Unsupported,
                reason: FallbackReason::CloneUnsupportedByFilesystem,
                detail,
                raw_os_error: Some(errno),
            }
        }
        DARWIN_EACCES | DARWIN_EPERM => CloneFailure::permission_denied(detail, Some(errno)),
        DARWIN_ENOSPC | DARWIN_EDQUOT | DARWIN_EROFS | DARWIN_EIO => {
            CloneFailure::storage_failure(detail, Some(errno))
        }
        _ => CloneFailure {
            kind: CloneFailureKind::Io,
            reason: FallbackReason::CloneBackendRuntimeFailure,
            detail,
            raw_os_error: Some(errno),
        },
    }
}

/// Classify a Linux `ioctl_ficlone` errno code into a structured [`CloneFailure`].
pub fn classify_linux_ficlone_errno(errno: i32, detail: impl Into<String>) -> CloneFailure {
    const LINUX_EPERM: i32 = 1;
    const LINUX_EIO: i32 = 5;
    const LINUX_EACCES: i32 = 13;
    const LINUX_EXDEV: i32 = 18;
    const LINUX_EISDIR: i32 = 21;
    const LINUX_EINVAL: i32 = 22;
    const LINUX_ENOTTY: i32 = 25;
    const LINUX_ETXTBSY: i32 = 26;
    const LINUX_ENOSPC: i32 = 28;
    const LINUX_EROFS: i32 = 30;
    const LINUX_ENOSYS: i32 = 38;
    const LINUX_EOPNOTSUPP: i32 = 95;
    const LINUX_EDQUOT: i32 = 122;

    let detail = detail.into();
    match errno {
        LINUX_EXDEV => CloneFailure {
            kind: CloneFailureKind::CrossVolume,
            reason: FallbackReason::CrossVolumeBoundary,
            detail,
            raw_os_error: Some(errno),
        },
        LINUX_EOPNOTSUPP
        | LINUX_ENOSYS
        | LINUX_ENOTTY
        | LINUX_EINVAL
        | LINUX_ETXTBSY
        | LINUX_EISDIR => CloneFailure {
            kind: CloneFailureKind::Unsupported,
            reason: FallbackReason::CloneUnsupportedByFilesystem,
            detail,
            raw_os_error: Some(errno),
        },
        LINUX_EACCES | LINUX_EPERM => CloneFailure::permission_denied(detail, Some(errno)),
        LINUX_ENOSPC | LINUX_EDQUOT | LINUX_EROFS | LINUX_EIO => {
            CloneFailure::storage_failure(detail, Some(errno))
        }
        _ => CloneFailure {
            kind: CloneFailureKind::Io,
            reason: FallbackReason::CloneBackendRuntimeFailure,
            detail,
            raw_os_error: Some(errno),
        },
    }
}

/// Classify a Windows `ReFS` block-cloning error (`ErrorKind` and optional Win32 error code)
/// into a structured [`CloneFailure`].
pub fn classify_windows_refs_error(
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
    detail: impl Into<String>,
) -> CloneFailure {
    const ERROR_INVALID_FUNCTION: i32 = 1;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_NOT_SAME_DEVICE: i32 = 17;
    const ERROR_WRITE_PROTECT: i32 = 19;
    const ERROR_HANDLE_DISK_FULL: i32 = 39;
    const ERROR_NOT_SUPPORTED: i32 = 50;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_DISK_FULL: i32 = 112;
    const ERROR_BLOCK_TOO_MANY_REFERENCES: i32 = 344;
    const ERROR_FILE_SYSTEM_LIMITATION: i32 = 665;
    const ERROR_PRIVILEGE_NOT_HELD: i32 = 1314;

    let detail = detail.into();
    if kind == io::ErrorKind::CrossesDevices || raw_os_error == Some(ERROR_NOT_SAME_DEVICE) {
        return CloneFailure {
            kind: CloneFailureKind::CrossVolume,
            reason: FallbackReason::CrossVolumeBoundary,
            detail,
            raw_os_error,
        };
    }
    if kind == io::ErrorKind::Unsupported
        || matches!(
            raw_os_error,
            Some(
                ERROR_INVALID_FUNCTION
                    | ERROR_NOT_SUPPORTED
                    | ERROR_INVALID_PARAMETER
                    | ERROR_BLOCK_TOO_MANY_REFERENCES
                    | ERROR_FILE_SYSTEM_LIMITATION
            )
        )
        || (kind == io::ErrorKind::Other
            && raw_os_error.is_none()
            && detail.contains("Cluster size"))
    {
        return CloneFailure {
            kind: CloneFailureKind::Unsupported,
            reason: FallbackReason::CloneUnsupportedByFilesystem,
            detail,
            raw_os_error,
        };
    }
    if kind == io::ErrorKind::PermissionDenied
        || matches!(
            raw_os_error,
            Some(ERROR_ACCESS_DENIED | ERROR_PRIVILEGE_NOT_HELD)
        )
    {
        return CloneFailure::permission_denied(detail, raw_os_error);
    }
    if matches!(
        kind,
        io::ErrorKind::StorageFull | io::ErrorKind::ReadOnlyFilesystem
    ) || matches!(
        raw_os_error,
        Some(ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL | ERROR_WRITE_PROTECT)
    ) {
        return CloneFailure::storage_failure(detail, raw_os_error);
    }
    CloneFailure {
        kind: CloneFailureKind::Io,
        reason: FallbackReason::CloneBackendRuntimeFailure,
        detail,
        raw_os_error,
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
struct NativeDestGuard<'a> {
    file: Option<std::fs::File>,
    path: &'a Path,
    armed: bool,
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl<'a> NativeDestGuard<'a> {
    const fn new(file: std::fs::File, path: &'a Path) -> Self {
        Self {
            file: Some(file),
            path,
            armed: true,
        }
    }

    const fn file(&self) -> &std::fs::File {
        self.file
            .as_ref()
            .expect("NativeDestGuard file must remain open until disarm or drop")
    }

    fn disarm(mut self) {
        self.armed = false;
        drop(self.file.take());
    }
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl Drop for NativeDestGuard<'_> {
    fn drop(&mut self) {
        drop(self.file.take());
        if self.armed {
            #[cfg(windows)]
            if let Ok(meta) = std::fs::symlink_metadata(self.path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    super::containment::clear_readonly_attribute(&mut perms);
                    let _ = std::fs::set_permissions(self.path, perms);
                }
            }
            let _ = std::fs::remove_file(self.path);
        }
    }
}

impl CloneBackend for ApfsCloneBackend {
    fn id(&self) -> &'static str {
        APFS_BACKEND_ID
    }

    fn is_available_on_platform(&self) -> bool {
        cfg!(target_os = "macos")
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        #[cfg(target_os = "macos")]
        {
            apfs_clone_file(src, dst)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (src, dst);
            Err(CloneFailure::unsupported(
                FallbackReason::NoNativeCloneBackend,
                "APFS clonefile backend is only available on macOS",
            ))
        }
    }
}

impl CloneBackend for LinuxFicloneBackend {
    fn id(&self) -> &'static str {
        LINUX_FICLONE_BACKEND_ID
    }

    fn is_available_on_platform(&self) -> bool {
        cfg!(target_os = "linux")
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        #[cfg(target_os = "linux")]
        {
            linux_ficlone_file(src, dst)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (src, dst);
            Err(CloneFailure::unsupported(
                FallbackReason::NoNativeCloneBackend,
                "Linux FICLONE backend is only available on Linux",
            ))
        }
    }
}

impl CloneBackend for WindowsRefsCloneBackend {
    fn id(&self) -> &'static str {
        WINDOWS_REFS_BACKEND_ID
    }

    fn is_available_on_platform(&self) -> bool {
        cfg!(target_os = "windows")
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        #[cfg(target_os = "windows")]
        {
            windows_refs_clone_file(src, dst)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (src, dst);
            Err(CloneFailure::unsupported(
                FallbackReason::NoNativeCloneBackend,
                "Windows ReFS block-cloning backend is only available on Windows",
            ))
        }
    }
}

#[cfg(target_os = "macos")]
fn apfs_clone_file(src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
    use super::containment::is_meta_link_or_reparse;
    use std::fs::{self, OpenOptions};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Component;

    const UF_IMMUTABLE: u32 = 0x0000_0002;
    const UF_APPEND: u32 = 0x0000_0004;
    const SF_IMMUTABLE: u32 = 0x0002_0000;
    const SF_APPEND: u32 = 0x0004_0000;

    let src_file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(src)
        .map_err(|e| CloneFailure::from_io(&e))?;
    let src_meta = src_file.metadata().map_err(|e| CloneFailure::from_io(&e))?;
    if !src_meta.file_type().is_file() {
        return Err(CloneFailure::integrity(
            "APFS clone source is not a regular file",
        ));
    }
    let src_len = src_meta.len();
    let src_dev = src_meta.dev();
    let src_ino = src_meta.ino();

    let src_stat = nix::sys::stat::fstat(&src_file)
        .map_err(io::Error::from)
        .map_err(|e| CloneFailure::from_io(&e))?;
    if (src_stat.st_flags & (UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND)) != 0 {
        return Err(CloneFailure::unsupported(
            FallbackReason::CloneUnsupportedByFilesystem,
            "source carries BSD immutable or append-only flags; falling back to editable private copy",
        ));
    }

    let dst_parent = dst.parent().ok_or_else(|| {
        CloneFailure::integrity("APFS clone destination has no parent directory")
    })?;
    let dst_name = dst
        .file_name()
        .ok_or_else(|| CloneFailure::integrity("APFS clone destination has no file name"))?;
    let mut name_components = Path::new(dst_name).components();
    match (name_components.next(), name_components.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(CloneFailure::integrity(
                "APFS clone destination leaf is not a single normal path component",
            ));
        }
    }

    let dst_dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(
            nix::fcntl::OFlag::O_DIRECTORY.bits() | nix::fcntl::OFlag::O_NOFOLLOW.bits(),
        )
        .open(dst_parent)
        .map_err(|e| CloneFailure::from_io(&e))?;

    if let Err(errno) = rustix::fs::fclonefileat(
        &src_file,
        &dst_dir_file,
        dst_name,
        rustix::fs::CloneFlags::NOOWNERCOPY,
    ) {
        let io_err = io::Error::from(errno);
        return Err(classify_apfs_errno(errno.raw_os_error(), io_err.to_string()));
    }

    let dst_meta = match fs::symlink_metadata(dst) {
        Ok(meta) => meta,
        Err(err) => {
            let _ = fs::remove_file(dst);
            return Err(CloneFailure::from_io(&err));
        }
    };
    if is_meta_link_or_reparse(&dst_meta) || !dst_meta.file_type().is_file() {
        let _ = fs::remove_file(dst);
        return Err(CloneFailure::integrity(
            "APFS fclonefileat produced a symlink or non-regular file",
        ));
    }
    if dst_meta.dev() == src_dev && dst_meta.ino() == src_ino {
        let _ = fs::remove_file(dst);
        return Err(CloneFailure::integrity(
            "APFS fclonefileat shared the source inode",
        ));
    }
    if dst_meta.nlink() != 1 {
        let _ = fs::remove_file(dst);
        return Err(CloneFailure::integrity(format!(
            "APFS fclonefileat produced unexpected link count {}",
            dst_meta.nlink()
        )));
    }
    if dst_meta.len() != src_len {
        let _ = fs::remove_file(dst);
        return Err(CloneFailure::integrity(format!(
            "APFS fclonefileat length {} does not match source length {src_len}",
            dst_meta.len()
        )));
    }

    Ok(CloneOutcome {
        backend_id: APFS_BACKEND_ID.to_string(),
        bytes_cloned: src_len,
        preserved_permissions: true,
    })
}

#[cfg(target_os = "linux")]
fn linux_ficlone_file(src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let src_file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
        .open(src)
        .map_err(|e| CloneFailure::from_io(&e))?;
    let src_meta = src_file.metadata().map_err(|e| CloneFailure::from_io(&e))?;
    if !src_meta.file_type().is_file() {
        return Err(CloneFailure::integrity(
            "Linux FICLONE source is not a regular file",
        ));
    }
    let src_len = src_meta.len();
    let src_dev = src_meta.dev();
    let src_ino = src_meta.ino();

    let dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| CloneFailure::from_io(&e))?;
    let dst_guard = NativeDestGuard::new(dst_file, dst);

    if let Err(errno) = rustix::fs::ioctl_ficlone(dst_guard.file(), &src_file) {
        let io_err = io::Error::from(errno);
        return Err(classify_linux_ficlone_errno(
            errno.raw_os_error(),
            io_err.to_string(),
        ));
    }

    let dst_meta = dst_guard
        .file()
        .metadata()
        .map_err(|e| CloneFailure::from_io(&e))?;
    if !dst_meta.file_type().is_file() {
        return Err(CloneFailure::integrity(
            "Linux FICLONE destination is not a regular file",
        ));
    }
    if dst_meta.dev() == src_dev && dst_meta.ino() == src_ino {
        return Err(CloneFailure::integrity(
            "Linux FICLONE destination shared the source inode",
        ));
    }
    if dst_meta.nlink() != 1 {
        return Err(CloneFailure::integrity(format!(
            "Linux FICLONE produced unexpected link count {}",
            dst_meta.nlink()
        )));
    }
    if dst_meta.len() != src_len {
        return Err(CloneFailure::integrity(format!(
            "Linux FICLONE length {} does not match source length {src_len}",
            dst_meta.len()
        )));
    }

    dst_guard.disarm();
    Ok(CloneOutcome {
        backend_id: LINUX_FICLONE_BACKEND_ID.to_string(),
        bytes_cloned: src_len,
        preserved_permissions: false,
    })
}

#[cfg(target_os = "windows")]
fn windows_refs_clone_file(src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
    use super::containment::is_meta_link_or_reparse;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    let path_metadata = fs::symlink_metadata(src).map_err(|e| CloneFailure::from_io(&e))?;
    if is_meta_link_or_reparse(&path_metadata) || !path_metadata.file_type().is_file() {
        return Err(CloneFailure::integrity(
            "Windows ReFS clone source is a reparse point or non-regular file",
        ));
    }

    let src_file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(src)
        .map_err(|e| CloneFailure::from_io(&e))?;
    let handle_metadata = src_file.metadata().map_err(|e| CloneFailure::from_io(&e))?;
    if is_meta_link_or_reparse(&handle_metadata) || !handle_metadata.file_type().is_file() {
        return Err(CloneFailure::integrity(
            "Windows ReFS clone source handle is a reparse point or non-regular file",
        ));
    }
    let src_len = handle_metadata.len();

    let dst_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| CloneFailure::from_io(&e))?;
    let dst_guard = NativeDestGuard::new(dst_file, dst);

    if let Err(err) = reflink_copy::reflink_file(&src_file, dst_guard.file()) {
        return Err(classify_windows_refs_error(
            err.kind(),
            err.raw_os_error(),
            err.to_string(),
        ));
    }

    let dst_meta = dst_guard
        .file()
        .metadata()
        .map_err(|e| CloneFailure::from_io(&e))?;
    if is_meta_link_or_reparse(&dst_meta) || !dst_meta.file_type().is_file() {
        return Err(CloneFailure::integrity(
            "Windows ReFS clone destination is a reparse point or non-regular file",
        ));
    }
    if dst_meta.len() != src_len {
        return Err(CloneFailure::integrity(format!(
            "Windows ReFS clone length {} does not match source length {src_len}",
            dst_meta.len()
        )));
    }

    dst_guard.disarm();
    Ok(CloneOutcome {
        backend_id: WINDOWS_REFS_BACKEND_ID.to_string(),
        bytes_cloned: src_len,
        preserved_permissions: false,
    })
}
