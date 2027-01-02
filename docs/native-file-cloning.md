# Native File Cloning (`APFS`, Linux Reflink, and Windows `ReFS`)

Ket implements native copy-on-write (`CoW`) file cloning behind the shared `#352` filesystem API (`crates/ket-lang/src/filesystem/`) while preserving workspace-wide `#![forbid(unsafe_code)]`, unprivileged operation, strict path containment, and automatic fallback to private copies.

## Backends and Selection

Selection is always driven by **demonstrated capability on the actual `(cache_dir, destination_dir)` path pair** via disposable write-isolation probing—never assumed from an OS name alone.

| Platform | Backend ID | Native Primitive | Supported Filesystems | Safe Fallback Targets |
| --- | --- | --- | --- | --- |
| macOS | `apfs-clonefile` | `fclonefileat(..., CLONE_NOOWNERCOPY)` via `rustix` | `APFS` | `HFS+`, `ExFAT`, `FAT32`, network mounts, cross-volume paths, BSD immutable/append-only sources |
| Linux | `linux-ficlone` | `ioctl(..., FICLONE, src_fd)` via `rustix` | `Btrfs`, reflink-enabled `XFS` (`mkfs.xfs -m reflink=1`), `bcachefs`, `OCFS2`, `NFSv4.2` | `ext4`, `tmpfs`, `overlayfs` without reflink, `vfat`, `FUSE`, cross-volume mounts |
| Windows | `windows-refs-block-clone` | `FSCTL_DUPLICATE_EXTENTS_TO_FILE` via `reflink-copy` | `ReFS` volumes and compatible Windows `Dev Drive` mounts (4 KiB and 64 KiB clusters) | `NTFS`, `FAT32`, `ExFAT`, unsupported network shares, cross-volume paths |

### Safety & Edge-Case Invariants

- **Zero `unsafe` in Ket crates:** Native syscalls are invoked through audited safe wrappers (`rustix::fs::fclonefileat`, `rustix::fs::ioctl_ficlone`, and `reflink_copy::reflink_file`) with `#![forbid(unsafe_code)]` preserved across the entire workspace.
- **No symlink or reparse-point traversal:** Sources are opened with `O_NOFOLLOW` on Unix and `FILE_FLAG_OPEN_REPARSE_POINT` on Windows and re-verified as regular files. On macOS, destination parent directories are opened with `O_DIRECTORY | O_NOFOLLOW` and cloned strictly by single leaf component.
- **Ownership and isolation:** macOS passes `CLONE_NOOWNERCOPY` so unprivileged clones always belong to the caller; Linux stages with `0o600` before applying `PermissionPolicy`; Windows verifies `FILE_SUPPORTS_BLOCK_REFCOUNTING`, flushes source views before extent duplication, and clears `READONLY` on editable copies. Probe verification performs a live in-place write on a disposable clone and checks that source bytes remain identical.
- **Empty files, unaligned tails, sparse files, and metadata:**
  - Empty files (`0` bytes) still pass through volume/filesystem capability validation (never falsely reported as native `CoW` on `ext4` or `NTFS`).
  - Unaligned tails crossing 4 KiB and 64 KiB cluster boundaries preserve exact logical lengths and digests (`ReFS` rounds extent duplication up to cluster size while keeping exact EOF).
  - Sparse files preserve holes (`FSCTL_SET_SPARSE` / unset-sparse on Windows, native extent/hole preservation on `APFS`/`Btrfs`/`XFS`).
  - Special Unix bits (`setuid`/`setgid`/`sticky`) are stripped, executable bits are preserved per `PermissionPolicy`, and `FileConfidentiality::Private` forces owner-only creation (`0o600`/`0o700` or restricted Windows ACL) and falls back to `PrivateCopy` when cloning a non-private source.
- **Partial failure cleanup & no silent byte copy:** Native backends never silently fall back to byte-for-byte copying. Every failed clone closes its destination handle and deletes any partial staging file before returning a typed `CloneFailure`, leaving `FilesystemMaterializer` in charge of fallback execution and accurate telemetry.
- **Embedded vs. per-user service parity:** Both embedded standalone `KetWorkspaceServer` (`#399`, starting zero background services) and the enabled per-user service (`#411`, via `workspace.filesystem.probe` and `workspace.filesystem.materialize`) share identical path-ownership validation, source isolation, native selection, and forced-copy fallback (`KET_LENS_FS_FORCE_COPY=1` or `MaterializerPolicy::ForceCopy`).

## Automated Coverage vs. Manual / Dedicated-Runner Checks

Tests record every native backend invocation through `RecordingCloneBackend` and assert exact `MaterializationStrategy` and `backend_id` fields so a fallback pass (`PrivateCopy`) **never** counts as native `CoW` coverage.

- **Hosted CI (`macos-latest`):** Runs on native `APFS` and verifies `apfs-clonefile` succeeds natively (`NativeCopyOnWrite`, `RecordingCloneBackend::native_success_count() > 0`) on empty, unaligned, sparse, executable, and isolated multi-lens fixtures, plus embedded and per-user service parity.
- **Hosted CI (`ubuntu-latest` / `windows-latest`):** Default runner temporary volumes use `ext4` (Linux) and `NTFS` (Windows). Automated tests deterministically verify:
  1. The real native backend (`linux-ficlone` / `windows-refs-block-clone`) executes against the actual path pair and returns a typed fallback-eligible error (`CloneUnsupportedByFilesystem` / `CrossVolumeBoundary`), with `native_success_count() == 0`.
  2. All platform error-code mappings (`APFS`, Linux `FICLONE`, Windows `ReFS`), partial-failure cleanup, symlink/reparse rejection, forced-copy overrides, and embedded/service parity pass deterministically without privileges.
  3. Setting `KET_TEST_REQUIRE_NATIVE_CLONE=1` fails closed whenever native `CoW` does not run.

### Manual / Dedicated-Runner Native Verification

Use `KET_TEST_NATIVE_CLONE_DIR` to point the integration suites at a compatible volume and set `KET_TEST_REQUIRE_NATIVE_CLONE=1` to enforce that native cloning (not fallback) actually executes:

#### 1. Linux `Btrfs` (dedicated runner or loopback image)

```bash
# On a host or dedicated runner with a writable Btrfs directory (e.g. /mnt/btrfs/ket-test):
KET_TEST_NATIVE_CLONE_DIR=/mnt/btrfs/ket-test \
KET_TEST_REQUIRE_NATIVE_CLONE=1 \
cargo test --locked -p ket-lang --test filesystem native_clone_handles_empty_unaligned_sparse_metadata_and_records_actual_operations

KET_TEST_NATIVE_CLONE_DIR=/mnt/btrfs/ket-test \
KET_TEST_REQUIRE_NATIVE_CLONE=1 \
cargo test --locked -p ket-daemon --test native_clone_parity
```

If creating a temporary loopback `Btrfs` volume on a Linux workstation (requires root only to mount the test volume; tests themselves run unprivileged as your normal user):

```bash
truncate -s 512M /var/tmp/ket-btrfs.img
mkfs.btrfs -q /var/tmp/ket-btrfs.img
sudo mkdir -p /mnt/ket-btrfs
sudo mount -o loop /var/tmp/ket-btrfs.img /mnt/ket-btrfs
sudo chown "$USER:$USER" /mnt/ket-btrfs
# Run the unprivileged cargo test commands above with KET_TEST_NATIVE_CLONE_DIR=/mnt/ket-btrfs
# Optional extent-sharing spot check: filefrag -v <src> <dst>
sudo umount /mnt/ket-btrfs && rm -f /var/tmp/ket-btrfs.img
```

#### 2. Linux Reflink-Enabled `XFS` (`mkfs.xfs -m reflink=1`)

```bash
truncate -s 512M /var/tmp/ket-xfs.img
mkfs.xfs -m reflink=1,crc=1 -q /var/tmp/ket-xfs.img
sudo mkdir -p /mnt/ket-xfs
sudo mount -o loop /var/tmp/ket-xfs.img /mnt/ket-xfs
sudo chown "$USER:$USER" /mnt/ket-xfs

KET_TEST_NATIVE_CLONE_DIR=/mnt/ket-xfs \
KET_TEST_REQUIRE_NATIVE_CLONE=1 \
cargo test --locked -p ket-lang --test filesystem native_clone_handles_empty_unaligned_sparse_metadata_and_records_actual_operations

KET_TEST_NATIVE_CLONE_DIR=/mnt/ket-xfs \
KET_TEST_REQUIRE_NATIVE_CLONE=1 \
cargo test --locked -p ket-daemon --test native_clone_parity

# Verify non-reflink XFS (-m reflink=0) falls back cleanly to PrivateCopy without KET_TEST_REQUIRE_NATIVE_CLONE
sudo umount /mnt/ket-xfs && rm -f /var/tmp/ket-xfs.img
```

#### 3. macOS `APFS` (and non-`APFS` fallback spot check)

```bash
# Runs natively on any APFS volume (including default macOS $TMPDIR):
KET_TEST_REQUIRE_NATIVE_CLONE=1 \
cargo test --locked -p ket-lang --test filesystem

KET_TEST_REQUIRE_NATIVE_CLONE=1 \
cargo test --locked -p ket-daemon --test native_clone_parity

# Optional HFS+ / ExFAT fallback verification:
hdiutil create -size 128m -fs ExFAT -volname KetExFAT /tmp/ket-exfat.dmg
hdiutil attach /tmp/ket-exfat.dmg
KET_TEST_NATIVE_CLONE_DIR=/Volumes/KetExFAT \
KET_TEST_ALLOW_NON_APFS=1 \
cargo test --locked -p ket-lang --test filesystem native_clone_handles_empty_unaligned_sparse_metadata_and_records_actual_operations
hdiutil detach /Volumes/KetExFAT && rm -f /tmp/ket-exfat.dmg
```

#### 4. Windows `ReFS` / Windows 11 `Dev Drive` (and `NTFS` fallback)

On Windows 11 with a mounted `Dev Drive` (for example `D:\`, formatted as `ReFS` with 4 KiB or 64 KiB clusters) or Windows Server `ReFS`:

```powershell
$env:KET_TEST_NATIVE_CLONE_DIR = "D:\ket-native-clone-test"
$env:KET_TEST_REQUIRE_NATIVE_CLONE = "1"
cargo test --locked -p ket-lang --test filesystem native_clone_handles_empty_unaligned_sparse_metadata_and_records_actual_operations
cargo test --locked -p ket-daemon --test native_clone_parity

# Optional LCN extent-sharing spot check on ReFS:
# fsutil file queryextents D:\ket-native-clone-test\src.bin
# fsutil file queryextents D:\ket-native-clone-test\dst.bin

# Verify NTFS fallback cleanly reports CloneUnsupportedByFilesystem:
Remove-Item Env:KET_TEST_REQUIRE_NATIVE_CLONE
$env:KET_TEST_NATIVE_CLONE_DIR = "C:\Temp\ket-ntfs-fallback-test"
cargo test --locked -p ket-lang --test filesystem native_clone_handles_empty_unaligned_sparse_metadata_and_records_actual_operations
```
