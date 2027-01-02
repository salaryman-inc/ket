//! Embedded (`#399` standalone) vs enabled per-user service (`#411`) parity tests for
//! native file cloning (`#353`): verifies path ownership, source isolation, empty/unaligned/
//! sparse/metadata handling, forced-copy fallback parity, and exact native-vs-fallback
//! operation recording across both execution paths.

use ket_crypto::ActorKeyPair;
use ket_daemon::server::ManualClock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner,
    UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    SERVICE_CONTROL_FILE, SERVICE_REGISTRY_FILE,
};
use ket_daemon::{
    init_ket_workspace_in, KetWorkspaceServer, McpProfile, WorkspaceErrorCode,
    WorkspaceFilesystemMaterializeRequest, WorkspaceFilesystemProbeRequest,
};
use ket_lang::{
    native_clone_backend, CapabilityStatus, FallbackReason, FileConfidentiality,
    MaterializationErrorKind, MaterializationStrategy, MaterializerPolicy, PermissionPolicy,
    RecordingCloneBackend, VolumeRelationship, APFS_BACKEND_ID, LINUX_FICLONE_BACKEND_ID,
    PROBE_FILE_PREFIX, STAGING_FILE_PREFIX, WINDOWS_REFS_BACKEND_ID,
};
use sha2::{Digest, Sha512};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const fn expected_platform_backend_id() -> &'static str {
    if cfg!(target_os = "macos") {
        APFS_BACKEND_ID
    } else if cfg!(target_os = "linux") {
        LINUX_FICLONE_BACKEND_ID
    } else if cfg!(target_os = "windows") {
        WINDOWS_REFS_BACKEND_ID
    } else {
        "none"
    }
}

fn require_native_clone_env() -> bool {
    std::env::var_os("KET_TEST_REQUIRE_NATIVE_CLONE").is_some_and(|v| {
        let s = v.to_string_lossy();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
}

fn test_tempdir() -> tempfile::TempDir {
    if let Some(dir) = std::env::var_os("KET_TEST_NATIVE_CLONE_DIR") {
        let base = PathBuf::from(dir);
        fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(&base).unwrap()
    } else {
        tempfile::tempdir().unwrap()
    }
}

fn sha512_hex(bytes: &[u8]) -> String {
    hex::encode(Sha512::digest(bytes))
}

fn count_transient_files(root: &Path) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(STAGING_FILE_PREFIX) || name.starts_with(PROBE_FILE_PREFIX) {
                    count += 1;
                }
            }
        }
    }
    count
}

fn create_sparse_fixture(path: &Path) -> Vec<u8> {
    const TOTAL_LEN: usize = 256 * 1024;
    const HOLE_END: usize = 256 * 1024 - 19;
    let head = b"SPARSE-HEAD-KET-353";
    let tail = b"SPARSE-TAIL-KET-353";

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .unwrap();
    file.write_all(head).unwrap();
    file.seek(SeekFrom::Start(HOLE_END as u64)).unwrap();
    file.write_all(tail).unwrap();
    file.flush().unwrap();
    drop(file);

    let mut expected = vec![0u8; TOTAL_LEN];
    expected[..head.len()].copy_from_slice(head);
    expected[HOLE_END..HOLE_END + tail.len()].copy_from_slice(tail);
    assert_eq!(fs::read(path).unwrap(), expected);
    expected
}

struct WorkspaceFixture {
    tmp: tempfile::TempDir,
    repo_root: PathBuf,
    key_home: PathBuf,
    state_dir: PathBuf,
    human_key: ActorKeyPair,
    store_id: CanonicalStoreIdentity,
    unaligned_bytes: Vec<u8>,
    sparse_bytes: Vec<u8>,
    script_bytes: Vec<u8>,
    secret_bytes: Vec<u8>,
}

impl WorkspaceFixture {
    fn create() -> Self {
        let tmp = test_tempdir();
        let repo_root = tmp.path().join("repo");
        let key_home = tmp.path().join("key-home");
        let state_dir = tmp.path().join("user-state");
        fs::create_dir_all(&repo_root).unwrap();
        fs::create_dir_all(&key_home).unwrap();
        fs::create_dir_all(&state_dir).unwrap();

        fs::write(repo_root.join("notes.txt"), "ket native cloning parity fixture\n").unwrap();
        fs::write(repo_root.join("empty.dat"), b"").unwrap();

        let unaligned_bytes: Vec<u8> = (0..65_549usize).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        fs::write(repo_root.join("unaligned.bin"), &unaligned_bytes).unwrap();

        let sparse_bytes = create_sparse_fixture(&repo_root.join("sparse.bin"));

        let script_bytes = b"#!/bin/sh\necho ket-native-clone\n".to_vec();
        let script_path = repo_root.join("run.sh");
        fs::write(&script_path, &script_bytes).unwrap();

        let secret_bytes = b"TOKEN=super-secret-value\n".to_vec();
        let secret_path = repo_root.join("private.env");
        fs::write(&secret_path, &secret_bytes).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let (_, _, human_key) = init_ket_workspace_in(&repo_root, "alice", Some(&key_home)).unwrap();
        let store_id = resolve_local_store_identity(&repo_root).unwrap();

        Self {
            tmp,
            repo_root,
            key_home,
            state_dir,
            human_key,
            store_id,
            unaligned_bytes,
            sparse_bytes,
            script_bytes,
            secret_bytes,
        }
    }

    fn open_embedded(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new_with_key_home(
            &self.repo_root,
            None,
            McpProfile::Full,
            Some(self.key_home.clone()),
        )
        .unwrap()
    }

    fn assert_no_service_started(&self) {
        for name in ["daemon.json", "daemon.lock", "daemon.start.lock", "daemon.log"] {
            assert!(
                !self.repo_root.join(".ket").join(name).exists(),
                "standalone embedded request must not create .ket/{name}"
            );
        }
        assert!(
            !self.state_dir.join(SERVICE_CONTROL_FILE).exists(),
            "standalone embedded request must not start per-user service"
        );
        assert!(
            !self.state_dir.join(SERVICE_REGISTRY_FILE).exists(),
            "standalone embedded request must not populate per-user service registry"
        );
    }
}

fn connect_service_client(
    state_dir: &Path,
    client_id: &str,
    caller_id: &str,
    clock: &ManualClock,
) -> UserServiceClient {
    match connect_or_select_user_service(
        state_dir,
        ServiceModePolicy::Enabled,
        client_id,
        caller_id,
        &NegotiationOffer::default_v1(),
        clock,
        BoundedWaitPolicy {
            readiness_timeout_ms: 30_000,
            ..BoundedWaitPolicy::default()
        },
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(client) => *client,
        UserServiceBackend::Embedded => panic!("expected per-user service backend when enabled"),
    }
}

#[test]
fn embedded_standalone_native_cloning_starts_no_service_and_isolates_source() {
    let fixture = WorkspaceFixture::create();
    let ws = fixture.open_embedded();
    let lens_a = fixture.tmp.path().join("embedded-lens-a");
    let lens_b = fixture.tmp.path().join("embedded-lens-b");
    fs::create_dir_all(&lens_a).unwrap();
    fs::create_dir_all(&lens_b).unwrap();

    let recorder = Arc::new(RecordingCloneBackend::new(native_clone_backend()));
    let probe_req = WorkspaceFilesystemProbeRequest {
        destination_dir: lens_a.clone(),
        policy: MaterializerPolicy::PreferCopyOnWrite,
        probe_symlinks: false,
    };
    let report = ws
        .probe_workspace_filesystem_with_backend(&probe_req, recorder.clone())
        .unwrap();
    assert_eq!(report.volume_relationship, VolumeRelationship::SameVolume);
    assert_eq!(
        report.clone_capability.backend_id.as_deref(),
        Some(expected_platform_backend_id())
    );

    let native_verified = report.clone_capability.status == CapabilityStatus::Verified;
    if require_native_clone_env() {
        assert!(
            native_verified,
            "KET_TEST_REQUIRE_NATIVE_CLONE=1 set, but probe did not verify native cloning: {report:?}"
        );
    }

    let cases: &[(&str, &str, &[u8], PermissionPolicy)] = &[
        ("empty.dat", "out/empty.dat", b"", PermissionPolicy::standard()),
        (
            "unaligned.bin",
            "out/unaligned.bin",
            &fixture.unaligned_bytes,
            PermissionPolicy::standard(),
        ),
        (
            "sparse.bin",
            "out/sparse.bin",
            &fixture.sparse_bytes,
            PermissionPolicy::standard(),
        ),
        (
            "run.sh",
            "bin/run.sh",
            &fixture.script_bytes,
            PermissionPolicy::standard(),
        ),
        (
            "private.env",
            "secrets/private.env",
            &fixture.secret_bytes,
            PermissionPolicy::private(),
        ),
    ];

    for (src_rel, dst_rel, expected_bytes, perms) in cases {
        for lens in [&lens_a, &lens_b] {
            let expected_hash = sha512_hex(expected_bytes);
            let out = ws
                .materialize_workspace_file_with_backend(
                    &WorkspaceFilesystemMaterializeRequest {
                        source_relative_path: (*src_rel).to_string(),
                        destination_root: lens.clone(),
                        destination_relative_path: (*dst_rel).to_string(),
                        expected_sha512: Some(expected_hash),
                        policy: MaterializerPolicy::PreferCopyOnWrite,
                        permissions: *perms,
                        overwrite: true,
                    },
                    recorder.clone(),
                )
                .unwrap();
            assert_eq!(out.bytes_written, expected_bytes.len() as u64);
            assert_eq!(fs::read(&out.destination).unwrap(), *expected_bytes);

            if perms.confidentiality == FileConfidentiality::Private {
                assert_eq!(out.strategy, MaterializationStrategy::PrivateCopy);
                assert!(out
                    .fallback_reasons
                    .contains(&FallbackReason::ConfidentialityRequiresPrivateCopy));
            } else if native_verified {
                assert_eq!(out.strategy, MaterializationStrategy::NativeCopyOnWrite);
                assert_eq!(out.backend_id.as_deref(), Some(expected_platform_backend_id()));
            } else {
                assert_eq!(out.strategy, MaterializationStrategy::PrivateCopy);
                assert_eq!(out.backend_id, None);
            }
        }
    }

    if native_verified {
        assert!(
            recorder.native_success_count() >= 9,
            "expected native clone successes for probe + 8 non-private files, got {}",
            recorder.native_success_count()
        );
    } else {
        assert_eq!(recorder.native_success_count(), 0);
        assert!(
            recorder.fallback_eligible_count() >= 1,
            "expected real native backend attempt returning fallback-eligible error"
        );
    }

    fs::write(lens_a.join("out/unaligned.bin"), b"mutated-in-lens-a").unwrap();
    fs::write(lens_a.join("out/sparse.bin"), b"mutated-sparse-a").unwrap();
    fs::write(lens_a.join("out/empty.dat"), b"no-longer-empty").unwrap();
    assert_eq!(
        fs::read(lens_b.join("out/unaligned.bin")).unwrap(),
        fixture.unaligned_bytes
    );
    assert_eq!(
        fs::read(lens_b.join("out/sparse.bin")).unwrap(),
        fixture.sparse_bytes
    );
    assert_eq!(fs::read(lens_b.join("out/empty.dat")).unwrap(), b"");
    assert_eq!(
        fs::read(fixture.repo_root.join("unaligned.bin")).unwrap(),
        fixture.unaligned_bytes
    );
    assert_eq!(
        fs::read(fixture.repo_root.join("sparse.bin")).unwrap(),
        fixture.sparse_bytes
    );
    assert_eq!(fs::read(fixture.repo_root.join("empty.dat")).unwrap(), b"");

    let overlap_err = ws
        .materialize_workspace_file(&WorkspaceFilesystemMaterializeRequest {
            source_relative_path: "unaligned.bin".to_string(),
            destination_root: fixture.repo_root.clone(),
            destination_relative_path: "copy.bin".to_string(),
            expected_sha512: None,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            permissions: PermissionPolicy::standard(),
            overwrite: true,
        })
        .unwrap_err();
    assert_eq!(
        overlap_err.kind,
        MaterializationErrorKind::ContainmentViolation
    );

    let ket_internal_err = ws
        .materialize_workspace_file(&WorkspaceFilesystemMaterializeRequest {
            source_relative_path: ".ket/config.json".to_string(),
            destination_root: lens_a.clone(),
            destination_relative_path: "leaked.json".to_string(),
            expected_sha512: None,
            policy: MaterializerPolicy::PreferCopyOnWrite,
            permissions: PermissionPolicy::standard(),
            overwrite: true,
        })
        .unwrap_err();
    assert_eq!(ket_internal_err.kind, MaterializationErrorKind::InvalidPath);

    assert_eq!(count_transient_files(&fixture.repo_root), 0);
    assert_eq!(count_transient_files(&lens_a), 0);
    assert_eq!(count_transient_files(&lens_b), 0);
    fixture.assert_no_service_started();
}

#[test]
fn enabled_per_user_service_matches_embedded_probe_clone_ownership_and_fallback_parity() {
    let fixture = WorkspaceFixture::create();
    let clock = Arc::new(ManualClock::new(1_760_000_000));
    let mut cfg = UserServiceConfig::new(&fixture.state_dir);
    cfg.clock = clock.clone();
    let service = UserServiceServer::start(cfg).unwrap();

    let client = connect_service_client(&fixture.state_dir, "cli-parity", "alice", &clock);
    let signer = CallerSigner::human(fixture.human_key.clone()).unwrap();
    let embedded_ws = fixture.open_embedded();

    let embedded_lens = fixture.tmp.path().join("parity-embedded");
    let service_lens = fixture.tmp.path().join("parity-service");
    let forced_embedded_lens = fixture.tmp.path().join("parity-forced-embedded");
    let forced_service_lens = fixture.tmp.path().join("parity-forced-service");
    for dir in [
        &embedded_lens,
        &service_lens,
        &forced_embedded_lens,
        &forced_service_lens,
    ] {
        fs::create_dir_all(dir).unwrap();
    }

    for (policy, emb_dir, svc_dir) in [
        (
            MaterializerPolicy::PreferCopyOnWrite,
            &embedded_lens,
            &service_lens,
        ),
        (
            MaterializerPolicy::ForceCopy,
            &forced_embedded_lens,
            &forced_service_lens,
        ),
    ] {
        let emb_report = embedded_ws
            .probe_workspace_filesystem(&WorkspaceFilesystemProbeRequest {
                destination_dir: emb_dir.clone(),
                policy,
                probe_symlinks: false,
            })
            .unwrap();
        let svc_report = client
            .probe_workspace_filesystem(
                &fixture.store_id,
                &signer,
                &WorkspaceFilesystemProbeRequest {
                    destination_dir: svc_dir.clone(),
                    policy,
                    probe_symlinks: false,
                },
                &*clock,
            )
            .unwrap();

        assert_eq!(emb_report.volume_relationship, svc_report.volume_relationship);
        assert_eq!(emb_report.cache_access, svc_report.cache_access);
        assert_eq!(emb_report.destination_access, svc_report.destination_access);
        assert_eq!(
            emb_report.clone_capability.status,
            svc_report.clone_capability.status
        );
        assert_eq!(
            emb_report.clone_capability.backend_id,
            svc_report.clone_capability.backend_id
        );
        assert_eq!(
            emb_report.clone_capability.reason,
            svc_report.clone_capability.reason
        );
        assert_eq!(
            emb_report.strategies.source.strategy,
            svc_report.strategies.source.strategy
        );
        assert_eq!(emb_report.fallback_reasons, svc_report.fallback_reasons);

        if policy == MaterializerPolicy::PreferCopyOnWrite && require_native_clone_env() {
            assert_eq!(
                svc_report.clone_capability.status,
                CapabilityStatus::Verified,
                "KET_TEST_REQUIRE_NATIVE_CLONE=1 set, but service probe did not verify native cloning: {svc_report:?}"
            );
        }

        for (src_rel, dst_rel, expected_bytes, perms) in [
            ("empty.dat", "data/empty.dat", &b""[..], PermissionPolicy::standard()),
            (
                "unaligned.bin",
                "data/unaligned.bin",
                fixture.unaligned_bytes.as_slice(),
                PermissionPolicy::standard(),
            ),
            (
                "sparse.bin",
                "data/sparse.bin",
                fixture.sparse_bytes.as_slice(),
                PermissionPolicy::standard(),
            ),
            (
                "run.sh",
                "bin/run.sh",
                fixture.script_bytes.as_slice(),
                PermissionPolicy::standard(),
            ),
            (
                "private.env",
                "secrets/private.env",
                fixture.secret_bytes.as_slice(),
                PermissionPolicy::private(),
            ),
        ] {
            let expected_hash = sha512_hex(expected_bytes);
            let emb_out = embedded_ws
                .materialize_workspace_file(&WorkspaceFilesystemMaterializeRequest {
                    source_relative_path: src_rel.to_string(),
                    destination_root: emb_dir.clone(),
                    destination_relative_path: dst_rel.to_string(),
                    expected_sha512: Some(expected_hash.clone()),
                    policy,
                    permissions: perms,
                    overwrite: true,
                })
                .unwrap();
            let svc_out = client
                .materialize_workspace_file(
                    &fixture.store_id,
                    &signer,
                    &WorkspaceFilesystemMaterializeRequest {
                        source_relative_path: src_rel.to_string(),
                        destination_root: svc_dir.clone(),
                        destination_relative_path: dst_rel.to_string(),
                        expected_sha512: Some(expected_hash),
                        policy,
                        permissions: perms,
                        overwrite: true,
                    },
                    &*clock,
                )
                .unwrap();

            assert_eq!(emb_out.strategy, svc_out.strategy);
            assert_eq!(emb_out.backend_id, svc_out.backend_id);
            assert_eq!(emb_out.bytes_written, svc_out.bytes_written);
            assert_eq!(emb_out.sha512, svc_out.sha512);
            assert_eq!(emb_out.executable, svc_out.executable);
            assert_eq!(emb_out.confidentiality, svc_out.confidentiality);
            assert_eq!(emb_out.fallback_reasons, svc_out.fallback_reasons);
            assert_eq!(fs::read(&emb_out.destination).unwrap(), expected_bytes);
            assert_eq!(fs::read(&svc_out.destination).unwrap(), expected_bytes);

            if policy == MaterializerPolicy::ForceCopy {
                assert_eq!(svc_out.strategy, MaterializationStrategy::PrivateCopy);
                assert_eq!(svc_out.backend_id, None);
                assert!(svc_out
                    .fallback_reasons
                    .contains(&FallbackReason::ForcedCopyPolicy));
            }
        }
    }

    fs::write(service_lens.join("data/unaligned.bin"), b"service-lens-edit").unwrap();
    assert_eq!(
        fs::read(embedded_lens.join("data/unaligned.bin")).unwrap(),
        fixture.unaligned_bytes
    );
    assert_eq!(
        fs::read(fixture.repo_root.join("unaligned.bin")).unwrap(),
        fixture.unaligned_bytes
    );

    let svc_overlap_err = client
        .materialize_workspace_file(
            &fixture.store_id,
            &signer,
            &WorkspaceFilesystemMaterializeRequest {
                source_relative_path: "unaligned.bin".to_string(),
                destination_root: fixture.repo_root.clone(),
                destination_relative_path: "overlap.bin".to_string(),
                expected_sha512: None,
                policy: MaterializerPolicy::PreferCopyOnWrite,
                permissions: PermissionPolicy::standard(),
                overwrite: true,
            },
            &*clock,
        )
        .unwrap_err();
    assert_eq!(svc_overlap_err.code, WorkspaceErrorCode::InvalidInvocation);

    let svc_escape_err = client
        .materialize_workspace_file(
            &fixture.store_id,
            &signer,
            &WorkspaceFilesystemMaterializeRequest {
                source_relative_path: "../outside.txt".to_string(),
                destination_root: service_lens.clone(),
                destination_relative_path: "escape.txt".to_string(),
                expected_sha512: None,
                policy: MaterializerPolicy::PreferCopyOnWrite,
                permissions: PermissionPolicy::standard(),
                overwrite: true,
            },
            &*clock,
        )
        .unwrap_err();
    assert_eq!(svc_escape_err.code, WorkspaceErrorCode::InvalidInvocation);

    let svc_store_secret_err = client
        .materialize_workspace_file(
            &fixture.store_id,
            &signer,
            &WorkspaceFilesystemMaterializeRequest {
                source_relative_path: ".ket/config.json".to_string(),
                destination_root: service_lens.clone(),
                destination_relative_path: "leaked.json".to_string(),
                expected_sha512: None,
                policy: MaterializerPolicy::PreferCopyOnWrite,
                permissions: PermissionPolicy::standard(),
                overwrite: true,
            },
            &*clock,
        )
        .unwrap_err();
    assert_eq!(
        svc_store_secret_err.code,
        WorkspaceErrorCode::InvalidInvocation
    );

    for dir in [
        &fixture.repo_root,
        &embedded_lens,
        &service_lens,
        &forced_embedded_lens,
        &forced_service_lens,
    ] {
        assert_eq!(count_transient_files(dir), 0);
    }

    drop(service);
}
