//! End-to-end acceptance tests for `#355`: copy-on-write and selective materialization
//! for source and asset files in agent and human lenses.
//!
//! Covers:
//! - Concurrent lens spawn/open against one pinned frontier (`#405`) and stability until
//!   explicit sync (`#404`)
//! - Exact authorized rendered-byte reuse only (frontier, formatting, personal projection,
//!   redactions, stubs, confidential scopes) — never dirty `source_dir` or dirty sibling lenses
//! - Distinct colliding module paths (`#583`)
//! - Default full-tree preservation (`Eager`) alongside `Lazy` and `Selective` hydration
//! - Logical vs incremental physical usage comparison for source and large binary `BlobRef` assets
//! - Isolated in-place edits, dirty-file preservation across sync, land, close, and interrupted
//!   staging/probe cleanup with both native and forced-copy backends
//! - Standalone (`#399` zero service startup) and enabled per-user service (`#411`) parity

use ket_core::{ConfidentialityMode, SecretValueKind, SemanticGraph, Witness};
use ket_crypto::{
    sign_cert, ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, CertScope, ShortLivedCert,
};
use ket_daemon::server::ManualClock;
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, CanonicalStoreIdentity, NegotiationOffer, ServiceModePolicy,
};
use ket_daemon::user_service::{
    connect_or_select_user_service, resolve_local_store_identity, CallerSigner, LensCloseRequest,
    LensOpenRequest, UserServiceBackend, UserServiceClient, UserServiceConfig, UserServiceServer,
    SERVICE_CONTROL_FILE, SERVICE_REGISTRY_FILE,
};
use ket_daemon::{
    capture_lens_projection_snapshot, capture_lens_projection_snapshot_for_actor_id,
    human_lens_status, hydrate_lens_asset_with_options, hydrate_lens_cone_with_options,
    init_ket_workspace_in, land_human_lens, open_human_lens_with_options,
    open_lens_for_actor_with_options, sync_human_lens_with_options, DaemonLensSpawnRequest,
    DaemonSyncWorktreeRequest, KetWorkspaceServer, LensBinding, LensMaterializationMode,
    LensMaterializeOptions, LensProjectionMode, LocalLensManifest, McpProfile, SetSecretRequest,
    LENS_BACKING_CACHE_REL,
};
use ket_lang::{
    native_clone_backend, CloneBackend, CloneFailure, CloneOutcome, FallbackReason,
    MaterializerPolicy, RecordingCloneBackend, PROBE_FILE_PREFIX, STAGING_FILE_PREFIX,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let b = s.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    buf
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

fn require_native_clone_env() -> bool {
    std::env::var_os("KET_TEST_REQUIRE_NATIVE_CLONE").is_some_and(|v| {
        let s = v.to_string_lossy();
        s == "1" || s.eq_ignore_ascii_case("true") || s.eq_ignore_ascii_case("yes")
    })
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

fn physical_dir_bytes(root: &Path) -> u64 {
    let mut total = 0u64;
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
                if entry.file_name() == ".ket-lens" || entry.file_name() == ".ket" {
                    continue;
                }
                stack.push(path);
            } else if meta.file_type().is_file() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    total = total.saturating_add(meta.blocks().saturating_mul(512));
                }
                #[cfg(not(unix))]
                {
                    total = total.saturating_add(meta.len());
                }
            }
        }
    }
    total
}

fn collect_backing_cache_files(store_root: &Path) -> Vec<PathBuf> {
    let cache_root = store_root.join(LENS_BACKING_CACHE_REL);
    let mut out = Vec::new();
    let mut stack = vec![cache_root];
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
            } else if meta.file_type().is_file() {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[derive(Debug)]
struct SimulatedCowBackend {
    id: &'static str,
    calls: AtomicUsize,
}

impl SimulatedCowBackend {
    const fn new(id: &'static str) -> Self {
        Self {
            id,
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::Relaxed)
    }
}

impl CloneBackend for SimulatedCowBackend {
    fn id(&self) -> &'static str {
        self.id
    }

    fn is_available_on_platform(&self) -> bool {
        true
    }

    fn clone_file(&self, src: &Path, dst: &Path) -> Result<CloneOutcome, CloneFailure> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let bytes = fs::copy(src, dst).map_err(|e| CloneFailure::from_io(&e))?;
        Ok(CloneOutcome {
            backend_id: self.id.to_string(),
            bytes_cloned: bytes,
            preserved_permissions: true,
        })
    }
}

type CustomVerifier =
    Arc<dyn Fn(&SemanticGraph, &[Witness]) -> ket_core::VerificationResult + Send + Sync>;

fn ok_verifier() -> CustomVerifier {
    Arc::new(|_, _| ket_core::VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: ket_core::VerificationTimings::default(),
        sandbox: None,
    })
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
        UserServiceBackend::Embedded => panic!("expected enabled per-user service backend"),
    }
}

fn sign_agent_spawn_cert(
    issuer: &ActorKeyPair,
    actor_id: &str,
    allowed_modules: Vec<String>,
    allowed_tracks: Vec<String>,
    now: u64,
) -> (ActorKeyPair, ShortLivedCert) {
    let subject = ActorKeyPair::generate(actor_id).unwrap();
    let cert = sign_cert(
        issuer,
        ShortLivedCert {
            cert_id: issuer.new_cert_id().unwrap(),
            actor_id: actor_id.to_owned(),
            issuer_id: issuer.actor_id.clone(),
            not_before: now,
            not_after: now + 3600,
            subject_public_key_b64: subject.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_owned()],
            scope: Some(CertScope {
                allowed_modules,
                allowed_read_modules: vec!["*".to_owned()],
                allowed_tracks,
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    (subject, cert)
}

#[test]
fn concurrent_spawn_against_pinned_frontier_reuses_cow_backing_and_stays_stable_until_explicit_sync()
{
    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("nested")).unwrap();
    fs::create_dir_all(repo.join("assets")).unwrap();
    fs::create_dir_all(repo.join("bin")).unwrap();

    let billing_v0 = "def invoice_total(x):\n    return x + 1\n";
    let shipping_v0 = "def shipping_fee(w):\n    return w * 2\n";
    let helper_v0 = "def helper(v):\n    return v + 10\n";
    let script_v0 = b"#!/bin/sh\necho ket-355-ok\n";
    let first_asset_v0 = pseudo_random(256 * 1024, 101);
    let second_asset_v0 = pseudo_random(256 * 1024, 202);

    fs::write(repo.join("billing.py"), billing_v0).unwrap();
    fs::write(repo.join("shipping.py"), shipping_v0).unwrap();
    fs::write(repo.join("nested/helper.py"), helper_v0).unwrap();
    fs::write(repo.join("bin/run.sh"), script_v0).unwrap();
    fs::write(repo.join("assets/model_a.bin"), &first_asset_v0).unwrap();
    fs::write(repo.join("assets/model_b.bin"), &second_asset_v0).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(repo.join("bin/run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
    }

    init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    ws.set_custom_verifier(Some(ok_verifier()));

    let pinned_f0 = capture_lens_projection_snapshot(&mut ws, None, "stale").unwrap();
    assert_eq!(pinned_f0.frontier, "F0");

    let editor_lens = tmp.path().join("editor-lens");
    let (_, _) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &editor_lens,
        "F0",
        &LensMaterializationMode::Eager,
        &LensMaterializeOptions::from_env(),
    )
    .unwrap();
    let billing_v1 = "def invoice_total(x):\n    return x + 99\n";
    fs::write(editor_lens.join("billing.py"), billing_v1).unwrap();
    let (landed, _, _) = land_human_lens(&editor_lens, &mut ws, "alice", "advance to F1").unwrap();
    assert_eq!(landed.len(), 1);
    assert_eq!(ws.repo.frontier_id(), "F1");

    let sim_cow = Arc::new(SimulatedCowBackend::new("sim-cow-355"));
    let recorder = Arc::new(RecordingCloneBackend::new(sim_cow.clone()));
    let barrier = Arc::new(Barrier::new(4));

    let lens_dirs: Vec<PathBuf> = (0..4)
        .map(|i| tmp.path().join(format!("concurrent-lens-{i}")))
        .collect();

    let results: Vec<_> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for (idx, dir) in lens_dirs.iter().enumerate() {
            let snap = pinned_f0.clone();
            let rec = recorder.clone();
            let bar = barrier.clone();
            let lens_dir = dir.clone();
            handles.push(scope.spawn(move || {
                bar.wait();
                let opts = LensMaterializeOptions::from_env()
                    .with_policy(MaterializerPolicy::PreferCopyOnWrite)
                    .with_backend(rec);
                let binding = LensBinding {
                    store_root: Some(snap.store_root.clone()),
                    source_dir: Some(snap.source_dir.clone()),
                    actor_id: Some(format!("agent-{idx}")),
                    ..LensBinding::default()
                };
                snap.materialize_lens_with_options(
                    &lens_dir,
                    Some(binding),
                    &LensMaterializationMode::Eager,
                    &opts,
                )
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap().unwrap())
            .collect()
    });

    for (idx, ((manifest, summary), dir)) in results.iter().zip(&lens_dirs).enumerate() {
        assert_eq!(
            manifest.base_frontier, "F0",
            "lens {idx} must remain pinned to F0"
        );
        assert_eq!(
            manifest.actor_id.as_deref(),
            Some(format!("agent-{idx}").as_str())
        );
        assert_eq!(fs::read_to_string(dir.join("billing.py")).unwrap(), billing_v0);
        assert_eq!(fs::read_to_string(dir.join("shipping.py")).unwrap(), shipping_v0);
        assert_eq!(fs::read(dir.join("assets/model_a.bin")).unwrap(), first_asset_v0);
        assert_eq!(fs::read(dir.join("assets/model_b.bin")).unwrap(), second_asset_v0);
        assert!(
            summary.native_copy_on_write_files >= 6,
            "lens {idx} should reuse verified CoW copies: {summary:?}"
        );
        assert_eq!(
            summary.copied_bytes, 0,
            "lens {idx} should write 0 copied bytes when all files match verified backing copies: {summary:?}"
        );
        assert!(summary.native_cloned_bytes >= 512 * 1024);
        assert_eq!(count_transient_files(dir), 0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("bin/run.sh")).unwrap().permissions().mode() & 0o111;
            assert_ne!(mode, 0, "lens {idx} must preserve executable bit on bin/run.sh");
        }
    }
    assert!(sim_cow.call_count() >= 24);
    assert!(recorder.native_success_count() >= 24);

    let local_dirty_shipping = "def shipping_fee(w):\n    return w * 777\n";
    let local_dirty_asset = pseudo_random(256 * 1024, 999);
    fs::write(lens_dirs[0].join("shipping.py"), local_dirty_shipping).unwrap();
    fs::write(lens_dirs[0].join("assets/model_a.bin"), &local_dirty_asset).unwrap();

    for other in &lens_dirs[1..] {
        assert_eq!(
            fs::read_to_string(other.join("shipping.py")).unwrap(),
            shipping_v0,
            "in-place edit in lens 0 must not leak into sibling lens"
        );
        assert_eq!(
            fs::read(other.join("assets/model_a.bin")).unwrap(),
            first_asset_v0,
            "in-place binary edit in lens 0 must not leak into sibling lens"
        );
    }
    assert_eq!(
        fs::read_to_string(repo.join("shipping.py")).unwrap(),
        shipping_v0,
        "in-place edit in lens 0 must not mutate backing source_dir"
    );
    assert_eq!(
        fs::read(repo.join("assets/model_a.bin")).unwrap(),
        first_asset_v0,
        "in-place binary edit in lens 0 must not mutate backing source_dir"
    );

    assert_eq!(
        fs::read_to_string(lens_dirs[0].join("billing.py")).unwrap(),
        billing_v0,
        "lens 0 must stay stable at F0 until explicit sync"
    );

    let sync_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::PreferCopyOnWrite)
        .with_backend(recorder);
    let (updated, preserved, sync_summary) = sync_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens_dirs[0],
        &ws.repo.frontier_id(),
        &LensMaterializationMode::Eager,
        &sync_opts,
    )
    .unwrap();
    assert!(updated.contains(&"billing.py".to_owned()), "{updated:?}");
    assert!(preserved.contains(&"shipping.py".to_owned()), "{preserved:?}");
    assert!(
        preserved.contains(&"assets/model_a.bin".to_owned()),
        "{preserved:?}"
    );
    assert_eq!(
        fs::read_to_string(lens_dirs[0].join("billing.py")).unwrap(),
        billing_v1
    );
    assert_eq!(
        fs::read_to_string(lens_dirs[0].join("shipping.py")).unwrap(),
        local_dirty_shipping
    );
    assert_eq!(
        fs::read(lens_dirs[0].join("assets/model_a.bin")).unwrap(),
        local_dirty_asset
    );
    assert!(
        sync_summary.skipped_unchanged_files >= 3,
        "sync must skip unchanged files: {sync_summary:?}"
    );

    let (landed_dirty, _, _) =
        land_human_lens(&lens_dirs[0], &mut ws, "alice", "land dirty edits from lens 0").unwrap();
    assert_eq!(landed_dirty.len(), 2);
    assert_eq!(ws.repo.frontier_id(), "F3");

    let (updated_b, preserved_b, _) = sync_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens_dirs[1],
        &ws.repo.frontier_id(),
        &LensMaterializationMode::Eager,
        &LensMaterializeOptions::from_env(),
    )
    .unwrap();
    assert!(updated_b.contains(&"billing.py".to_owned()));
    assert!(updated_b.contains(&"shipping.py".to_owned()));
    assert!(updated_b.contains(&"assets/model_a.bin".to_owned()));
    assert!(preserved_b.is_empty());
    assert_eq!(
        fs::read(lens_dirs[1].join("assets/model_a.bin")).unwrap(),
        local_dirty_asset
    );
}

#[test]
fn dirty_source_and_dirty_sibling_lens_never_cloned_and_backing_cache_deduplicates_large_assets() {
    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("assets")).unwrap();

    let clean_py = "def calc(x):\n    return x * 3\n";
    let clean_bin = pseudo_random(300 * 1024, 303);
    fs::write(repo.join("calc.py"), clean_py).unwrap();
    fs::write(repo.join("assets/blob.bin"), &clean_bin).unwrap();

    init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();

    let dirty_sibling = tmp.path().join("dirty-sibling");
    open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &dirty_sibling,
        "F0",
        &LensMaterializationMode::Eager,
        &LensMaterializeOptions::from_env(),
    )
    .unwrap();
    fs::write(
        dirty_sibling.join("calc.py"),
        "def calc(x):\n    return x * 9999\n",
    )
    .unwrap();
    fs::write(
        dirty_sibling.join("assets/blob.bin"),
        pseudo_random(300 * 1024, 888),
    )
    .unwrap();

    fs::write(repo.join("calc.py"), "def calc(x):\n    return x * 5555\n").unwrap();
    fs::write(
        repo.join("assets/blob.bin"),
        pseudo_random(300 * 1024, 777),
    )
    .unwrap();

    let sim_cow = Arc::new(SimulatedCowBackend::new("sim-cow-backing"));
    let recorder = Arc::new(RecordingCloneBackend::new(sim_cow));
    let cow_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::PreferCopyOnWrite)
        .with_backend(recorder);

    let lens_a = tmp.path().join("lens-a");
    let (_, sum_a) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens_a,
        "F0",
        &LensMaterializationMode::Eager,
        &cow_opts,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(lens_a.join("calc.py")).unwrap(), clean_py);
    assert_eq!(fs::read(lens_a.join("assets/blob.bin")).unwrap(), clean_bin);
    assert_eq!(
        sum_a.reused_from_source_dir_files, 0,
        "dirty source_dir files must never be reused: {sum_a:?}"
    );
    assert_eq!(
        sum_a.reused_from_backing_cache_files, 2,
        "verified backing cache must serve both clean source and large blob: {sum_a:?}"
    );
    assert_eq!(sum_a.native_copy_on_write_files, 2);

    let lens_b = tmp.path().join("lens-b");
    let (_, sum_b) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens_b,
        "F0",
        &LensMaterializationMode::Eager,
        &cow_opts,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(lens_b.join("calc.py")).unwrap(), clean_py);
    assert_eq!(fs::read(lens_b.join("assets/blob.bin")).unwrap(), clean_bin);
    assert_eq!(sum_b.reused_from_backing_cache_files, 2);
    assert_eq!(sum_b.native_copy_on_write_files, 2);
    assert_eq!(sum_b.copied_bytes, 0);
    assert!(sum_b.native_cloned_bytes >= 300 * 1024);

    let cache_files = collect_backing_cache_files(&repo);
    assert_eq!(cache_files.len(), 2);
    for cache_file in &cache_files {
        fs::write(cache_file, b"tampered-corrupt-backing-bytes").unwrap();
    }

    let lens_c = tmp.path().join("lens-c");
    let (_, sum_c) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens_c,
        "F0",
        &LensMaterializationMode::Eager,
        &cow_opts,
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(lens_c.join("calc.py")).unwrap(),
        clean_py,
        "tampered backing cache entry must be rejected and replaced"
    );
    assert_eq!(
        fs::read(lens_c.join("assets/blob.bin")).unwrap(),
        clean_bin,
        "tampered backing cache asset must be rejected and replaced"
    );
    assert_eq!(sum_c.native_copy_on_write_files, 2);

    let repo_force = tmp.path().join("repo-force");
    let key_home_force = tmp.path().join("key-home-force");
    fs::create_dir_all(repo_force.join("assets")).unwrap();
    fs::write(repo_force.join("calc.py"), clean_py).unwrap();
    fs::write(repo_force.join("assets/blob.bin"), &clean_bin).unwrap();
    init_ket_workspace_in(&repo_force, "alice", Some(&key_home_force)).unwrap();
    let ws_force = KetWorkspaceServer::new_with_key_home(
        &repo_force,
        None,
        McpProfile::Full,
        Some(key_home_force),
    )
    .unwrap();
    fs::write(
        repo_force.join("calc.py"),
        "def calc(x):\n    return x * 1234\n",
    )
    .unwrap();

    let force_recorder = Arc::new(RecordingCloneBackend::new(Arc::new(
        SimulatedCowBackend::new("sim-cow-unused-under-force"),
    )));
    let force_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::ForceCopy)
        .with_backend(force_recorder.clone());
    let lens_force = tmp.path().join("lens-force");
    let (_, sum_force) = open_human_lens_with_options(
        &ws_force.registry,
        &ws_force.repo.graph,
        &lens_force,
        "F0",
        &LensMaterializationMode::Eager,
        &force_opts,
    )
    .unwrap();
    assert_eq!(sum_force.native_copy_on_write_files, 0);
    assert_eq!(force_recorder.native_success_count(), 0);
    assert!(sum_force
        .fallback_reasons
        .contains(&FallbackReason::ForcedCopyPolicy));
    assert!(
        !repo_force.join(LENS_BACKING_CACHE_REL).exists(),
        "ForceCopy must not populate .ket/cache/lens-backing"
    );
    assert_eq!(fs::read_to_string(lens_force.join("calc.py")).unwrap(), clean_py);
    assert_eq!(fs::read(lens_force.join("assets/blob.bin")).unwrap(), clean_bin);
}

#[test]
fn confidential_decrypted_redacted_stubbed_personal_and_symlink_safety_are_enforced() {
    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("src")).unwrap();

    let ts_secret_src = "export function secretPrice(base: number): number {\n  return base + 99991;\n}\n";
    let ts_caller_src = "import { secretPrice } from \"./secret_ts\";\nexport function quote(v: number): number {\n  return secretPrice(v);\n}\n";
    let ts_opaque_src = "export function opaqueVault(): string {\n  return \"VAULT_SECRET_355\";\n}\n";
    let rs_secret_src = "pub fn secret_calc(x: i32) -> i32 {\n    x + 77773\n}\n";

    fs::write(repo.join("secret_ts.ts"), ts_secret_src).unwrap();
    fs::write(repo.join("caller_ts.ts"), ts_caller_src).unwrap();
    fs::write(repo.join("opaque_ts.ts"), ts_opaque_src).unwrap();
    fs::write(repo.join("src/secret_rs.rs"), rs_secret_src).unwrap();
    fs::write(
        repo.join(".env"),
        "API_KEY=SUPER_SECRET_ENV_VALUE_355\nPUBLIC_MODE=staging\n",
    )
    .unwrap();

    let (_, _, alice_kp) = init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    ws.set_custom_verifier(Some(ok_verifier()));

    let alice_enc = ActorEncryptionKeyPair::generate_bound(&alice_kp).unwrap();
    let guest_kp = ActorKeyPair::generate("guest").unwrap();
    ws.register_public_key_agent(
        "guest",
        &guest_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["*".to_owned()],
            allowed_secret_scopes: vec![],
            ..CapabilityPolicy::default()
        },
    );

    ws.set_secret(
        SetSecretRequest {
            scope_id: "env/prod".to_owned(),
            env_name: "prod".to_owned(),
            key_name: "API_KEY".to_owned(),
            value_kind: SecretValueKind::Secret,
            required_envs: vec!["prod".to_owned()],
            rotation_ttl_secs: None,
            default_value: None,
            client_exposed: false,
            plaintext_value: b"SUPER_SECRET_ENV_VALUE_355".to_vec(),
            description: Some("prod api key".to_owned()),
        },
        Some(&alice_kp),
        Some(&alice_enc),
    )
    .unwrap();

    ws.set_module_confidentiality(
        "code/ts-body",
        "secret_ts",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_module_confidentiality(
        "code/rs-body",
        "secret_rs",
        ConfidentialityMode::BodyOnly,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();
    ws.set_module_confidentiality(
        "code/ts-opaque",
        "opaque_ts",
        ConfidentialityMode::OpaqueScope,
        Some(&alice_kp),
        Some(&alice_enc),
        None,
    )
    .unwrap();

    let sim_cow = Arc::new(SimulatedCowBackend::new("sim-cow-conf"));
    let cow_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::PreferCopyOnWrite)
        .with_backend(sim_cow.clone());

    let guest_lens = tmp.path().join("guest-lens");
    let guest_policy = ws.effective_actor_policy("guest").unwrap();
    open_lens_for_actor_with_options(
        &ws,
        &guest_lens,
        &guest_policy,
        None,
        &LensMaterializationMode::Eager,
        &cow_opts,
    )
    .unwrap();

    assert!(!guest_lens.join("secret_ts.ts").exists());
    let ts_stub = fs::read_to_string(guest_lens.join("secret_ts.d.ts")).unwrap();
    assert!(ts_stub.contains("secretPrice") && !ts_stub.contains("99991"));
    let rs_stub = fs::read_to_string(guest_lens.join("src/secret_rs.rs")).unwrap();
    assert!(rs_stub.contains("unimplemented!") && !rs_stub.contains("77773"));
    assert!(!guest_lens.join("opaque_ts.ts").exists());
    let guest_env = fs::read_to_string(guest_lens.join(".env")).unwrap();
    assert!(guest_env.contains("<REDACTED:") && !guest_env.contains("SUPER_SECRET_ENV_VALUE_355"));

    let auth_lens = tmp.path().join("auth-lens");
    let alice_policy = ws.effective_actor_policy("alice").unwrap();
    let (_, auth_summary) = open_lens_for_actor_with_options(
        &ws,
        &auth_lens,
        &alice_policy,
        Some(&alice_enc),
        &LensMaterializationMode::Eager,
        &cow_opts,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(auth_lens.join("secret_ts.ts")).unwrap(), ts_secret_src);
    assert_eq!(fs::read_to_string(auth_lens.join("opaque_ts.ts")).unwrap(), ts_opaque_src);
    assert_eq!(fs::read_to_string(auth_lens.join("src/secret_rs.rs")).unwrap(), rs_secret_src);
    assert!(
        auth_summary.private_copy_files >= 3,
        "decrypted confidential files must be written as private copies: {auth_summary:?}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for rel in ["secret_ts.ts", "opaque_ts.ts", "src/secret_rs.rs"] {
            let mode = fs::metadata(auth_lens.join(rel))
                .unwrap()
                .permissions()
                .mode()
                & 0o077;
            assert_eq!(
                mode, 0,
                "decrypted confidential file {rel} must have owner-only 0600 permissions"
            );
        }
    }

    for cache_file in collect_backing_cache_files(&repo) {
        let content = fs::read_to_string(&cache_file).unwrap_or_default();
        for secret in [
            "99991",
            "77773",
            "VAULT_SECRET_355",
            "SUPER_SECRET_ENV_VALUE_355",
        ] {
            assert!(
                !content.contains(secret),
                "confidential plaintext '{secret}' must never enter shared backing cache {}",
                cache_file.display()
            );
        }
    }

    let personal_repo = tmp.path().join("personal-repo");
    let personal_key_home = tmp.path().join("personal-keys");
    fs::create_dir_all(&personal_repo).unwrap();
    fs::write(personal_repo.join("mod_p.py"), "def p():\n    return 1\n").unwrap();
    init_ket_workspace_in(&personal_repo, "alice", Some(&personal_key_home)).unwrap();
    let ws_personal = KetWorkspaceServer::new_with_key_home(
        &personal_repo,
        None,
        McpProfile::Full,
        Some(personal_key_home),
    )
    .unwrap();
    fs::write(personal_repo.join("mod_p.py"), "def p():\n    return 2\n").unwrap();
    let mut personal_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::PreferCopyOnWrite)
        .with_backend(sim_cow);
    personal_opts.projection_mode = LensProjectionMode::Personal;
    let personal_lens = tmp.path().join("personal-lens");
    let (_, personal_summary) = open_human_lens_with_options(
        &ws_personal.registry,
        &ws_personal.repo.graph,
        &personal_lens,
        "F0",
        &LensMaterializationMode::Eager,
        &personal_opts,
    )
    .unwrap();
    assert_eq!(personal_summary.reused_from_backing_cache_files, 0);
    assert!(
        !personal_repo.join(LENS_BACKING_CACHE_REL).exists(),
        "Personal projection must never populate shared .ket/cache/lens-backing"
    );

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside-victim.py");
        fs::write(&outside, "ORIGINAL_OUTSIDE\n").unwrap();
        let symlink_lens = tmp.path().join("symlink-lens");
        fs::create_dir_all(&symlink_lens).unwrap();
        std::os::unix::fs::symlink(&outside, symlink_lens.join("mod_p.py")).unwrap();
        let _ = open_human_lens_with_options(
            &ws_personal.registry,
            &ws_personal.repo.graph,
            &symlink_lens,
            "F0",
            &LensMaterializationMode::Eager,
            &LensMaterializeOptions::from_env(),
        );
        assert_eq!(
            fs::read_to_string(&outside).unwrap(),
            "ORIGINAL_OUTSIDE\n",
            "symlink leaf inside lens must never be written through"
        );

        let real_target = tmp.path().join("real-lens-root");
        fs::create_dir_all(&real_target).unwrap();
        let symlink_root = tmp.path().join("symlink-lens-root");
        std::os::unix::fs::symlink(&real_target, &symlink_root).unwrap();
        let err = open_human_lens_with_options(
            &ws_personal.registry,
            &ws_personal.repo.graph,
            &symlink_root,
            "F0",
            &LensMaterializationMode::Eager,
            &LensMaterializeOptions::from_env(),
        )
        .unwrap_err();
        assert!(
            err.contains("containment_violation") || err.contains("symlink"),
            "expected symlink root containment rejection, got: {err}"
        );
    }
}

#[test]
fn colliding_module_paths_stay_distinct_and_isolated_under_cow_and_forced_copy() {
    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("pkg_a")).unwrap();
    fs::create_dir_all(repo.join("pkg_b")).unwrap();
    fs::create_dir_all(repo.join("dup_a")).unwrap();
    fs::create_dir_all(repo.join("dup_b")).unwrap();
    fs::create_dir_all(repo.join("crates/a/src")).unwrap();
    fs::create_dir_all(repo.join("crates/b/src")).unwrap();

    let util_a = "def value():\n    return 101\n";
    let util_b = "def value():\n    return 202\n";
    let shared_src = "def shared():\n    return 42\n";
    let lib_a = "pub fn crate_id() -> u32 {\n    1\n}\n";
    let lib_b = "pub fn crate_id() -> u32 {\n    2\n}\n";

    fs::write(repo.join("pkg_a/util.py"), util_a).unwrap();
    fs::write(repo.join("pkg_b/util.py"), util_b).unwrap();
    fs::write(repo.join("dup_a/shared.py"), shared_src).unwrap();
    fs::write(repo.join("dup_b/shared.py"), shared_src).unwrap();
    fs::write(repo.join("crates/a/src/lib.rs"), lib_a).unwrap();
    fs::write(repo.join("crates/b/src/lib.rs"), lib_b).unwrap();

    init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    ws.set_custom_verifier(Some(ok_verifier()));

    for (label, opts) in [
        (
            "cow",
            LensMaterializeOptions::from_env()
                .with_policy(MaterializerPolicy::PreferCopyOnWrite)
                .with_backend(Arc::new(SimulatedCowBackend::new("sim-cow-collide"))),
        ),
        (
            "force",
            LensMaterializeOptions::from_env().with_policy(MaterializerPolicy::ForceCopy),
        ),
    ] {
        let lens = tmp.path().join(format!("lens-{label}"));
        open_human_lens_with_options(
            &ws.registry,
            &ws.repo.graph,
            &lens,
            &ws.repo.frontier_id(),
            &LensMaterializationMode::Eager,
            &opts,
        )
        .unwrap();
        assert_eq!(fs::read_to_string(lens.join("pkg_a/util.py")).unwrap(), util_a);
        assert_eq!(fs::read_to_string(lens.join("pkg_b/util.py")).unwrap(), util_b);
        assert_eq!(fs::read_to_string(lens.join("dup_a/shared.py")).unwrap(), shared_src);
        assert_eq!(fs::read_to_string(lens.join("dup_b/shared.py")).unwrap(), shared_src);
        assert_eq!(fs::read_to_string(lens.join("crates/a/src/lib.rs")).unwrap(), lib_a);
        assert_eq!(fs::read_to_string(lens.join("crates/b/src/lib.rs")).unwrap(), lib_b);

        fs::write(lens.join("dup_a/shared.py"), "def shared():\n    return 999\n").unwrap();
        assert_eq!(
            fs::read_to_string(lens.join("dup_b/shared.py")).unwrap(),
            shared_src,
            "{label}: editing dup_a/shared.py must not affect colliding dup_b/shared.py"
        );
        assert_eq!(fs::read_to_string(repo.join("dup_a/shared.py")).unwrap(), shared_src);
    }

    let edit_lens = tmp.path().join("lens-edit-collide");
    let watch_lens = tmp.path().join("lens-watch-collide");
    for d in [&edit_lens, &watch_lens] {
        open_human_lens_with_options(
            &ws.registry,
            &ws.repo.graph,
            d,
            "F0",
            &LensMaterializationMode::Eager,
            &LensMaterializeOptions::from_env(),
        )
        .unwrap();
    }
    let util_a_v1 = "def value():\n    return 1001\n";
    fs::write(edit_lens.join("pkg_a/util.py"), util_a_v1).unwrap();
    let (landed, _, _) = land_human_lens(&edit_lens, &mut ws, "alice", "update pkg_a/util.py").unwrap();
    assert_eq!(landed.len(), 1);

    let (updated, preserved, _) = sync_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &watch_lens,
        &ws.repo.frontier_id(),
        &LensMaterializationMode::Eager,
        &LensMaterializeOptions::from_env(),
    )
    .unwrap();
    assert_eq!(updated, vec!["pkg_a/util.py".to_owned()]);
    assert!(preserved.is_empty());
    assert_eq!(fs::read_to_string(watch_lens.join("pkg_a/util.py")).unwrap(), util_a_v1);
    assert_eq!(fs::read_to_string(watch_lens.join("pkg_b/util.py")).unwrap(), util_b);
}

#[test]
fn selective_lazy_and_eager_modes_compare_logical_vs_incremental_physical_usage() {
    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("assets")).unwrap();

    let src_py = "def score(x):\n    return x + 5\n";
    let asset_a = pseudo_random(512 * 1024, 404);
    let asset_b = pseudo_random(512 * 1024, 505);
    fs::write(repo.join("score.py"), src_py).unwrap();
    fs::write(repo.join("assets/weights_a.bin"), &asset_a).unwrap();
    fs::write(repo.join("assets/weights_b.bin"), &asset_b).unwrap();

    init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    let node_b_id = ws
        .repo
        .graph
        .find_asset_by_path("assets/weights_b.bin")
        .unwrap()
        .id
        .clone();

    let native_rec = Arc::new(RecordingCloneBackend::new(native_clone_backend()));
    let native_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::PreferCopyOnWrite)
        .with_backend(native_rec.clone());

    let eager_lens = tmp.path().join("lens-eager");
    let (eager_manifest, eager_sum) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &eager_lens,
        "F0",
        &LensMaterializationMode::Eager,
        &native_opts,
    )
    .unwrap();
    assert!(eager_manifest.lazy_assets.is_empty());
    assert!(eager_lens.join("score.py").is_file());
    assert!(eager_lens.join("assets/weights_a.bin").is_file());
    assert!(eager_lens.join("assets/weights_b.bin").is_file());
    assert_eq!(eager_sum.dehydrated_assets, 0);
    assert_eq!(eager_sum.materialized_bytes, eager_sum.logical_bytes);
    if require_native_clone_env() {
        assert!(
            eager_sum.native_copy_on_write_files >= 3 && native_rec.native_success_count() >= 3,
            "KET_TEST_REQUIRE_NATIVE_CLONE=1 set, expected native CoW: {eager_sum:?}"
        );
        assert_eq!(eager_sum.copied_bytes, 0);
    }

    let lazy_lens = tmp.path().join("lens-lazy");
    let (lazy_manifest, lazy_sum) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lazy_lens,
        "F0",
        &LensMaterializationMode::Lazy,
        &native_opts,
    )
    .unwrap();
    assert_eq!(lazy_manifest.lazy_assets.len(), 2);
    assert!(lazy_lens.join("score.py").is_file());
    assert!(!lazy_lens.join("assets/weights_a.bin").exists());
    assert!(!lazy_lens.join("assets/weights_b.bin").exists());
    assert_eq!(lazy_sum.dehydrated_assets, 2);
    assert_eq!(lazy_sum.dehydrated_asset_bytes, 1024 * 1024);
    assert_eq!(lazy_sum.logical_bytes, eager_sum.logical_bytes);
    assert!(lazy_sum.materialized_bytes < 4096);

    let eager_phys = physical_dir_bytes(&eager_lens);
    let lazy_phys = physical_dir_bytes(&lazy_lens);
    assert!(
        lazy_phys < eager_phys / 4,
        "Lazy lens physical bytes ({lazy_phys}) must be far below Eager physical bytes ({eager_phys})"
    );

    let selective_lens = tmp.path().join("lens-selective");
    let (sel_manifest, sel_sum) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &selective_lens,
        "F0",
        &LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths: BTreeSet::from(["assets/weights_a.bin".to_owned()]),
        },
        &native_opts,
    )
    .unwrap();
    assert_eq!(sel_manifest.lazy_assets.len(), 1);
    assert!(selective_lens.join("assets/weights_a.bin").is_file());
    assert!(!selective_lens.join("assets/weights_b.bin").exists());
    assert_eq!(sel_sum.dehydrated_assets, 1);
    assert_eq!(sel_sum.dehydrated_asset_bytes, 512 * 1024);
    let sel_phys = physical_dir_bytes(&selective_lens);
    assert!(sel_phys > lazy_phys && sel_phys < eager_phys);

    let sim_cow = Arc::new(SimulatedCowBackend::new("sim-cow-hydrate"));
    let mut hydrate_opts = LensMaterializeOptions::from_env()
        .with_policy(MaterializerPolicy::PreferCopyOnWrite)
        .with_backend(sim_cow);
    hydrate_opts.source_dir = Some(repo.clone());

    let (hydrated_a, hyd_sum_a) = hydrate_lens_asset_with_options(
        &lazy_lens,
        &repo,
        "assets/weights_a.bin",
        &hydrate_opts,
    )
    .unwrap();
    assert!(hydrated_a);
    assert_eq!(hyd_sum_a.native_copy_on_write_files, 1);
    assert_eq!(hyd_sum_a.native_cloned_bytes, 512 * 1024);
    assert_eq!(hyd_sum_a.copied_bytes, 0);
    assert_eq!(fs::read(lazy_lens.join("assets/weights_a.bin")).unwrap(), asset_a);

    let (hydrated_cone, hyd_sum_cone) = hydrate_lens_cone_with_options(
        &ws.repo.graph,
        &lazy_lens,
        &repo,
        &BTreeSet::from([node_b_id]),
        &hydrate_opts,
    )
    .unwrap();
    assert_eq!(hydrated_cone, vec!["assets/weights_b.bin".to_owned()]);
    assert_eq!(hyd_sum_cone.native_copy_on_write_files, 1);
    assert_eq!(hyd_sum_cone.copied_bytes, 0);
    assert_eq!(fs::read(lazy_lens.join("assets/weights_b.bin")).unwrap(), asset_b);
}

#[test]
fn interrupted_staging_and_probe_artifacts_protect_lookalikes_active_and_unscoped_while_sweeping_stale()
{
    use std::fs::OpenOptions;
    use std::time::{Duration, SystemTime};

    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("nested")).unwrap();
    fs::write(repo.join("nested/mod_a.py"), "def a():\n    return 1\n").unwrap();
    fs::write(repo.join(".gitignore"), "ignored_dir/\n").unwrap();

    init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();

    let lens = tmp.path().join("lens-interrupted");
    open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens,
        "F0",
        &LensMaterializationMode::Eager,
        &LensMaterializeOptions::from_env(),
    )
    .unwrap();

    let backdate = |path: &Path, age: Duration| {
        let f = OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() - age).unwrap();
    };

    let dead_pid = 2_097_143u32;
    let stale_stage = lens.join(format!("{STAGING_FILE_PREFIX}{dead_pid}-1-deadbeefcafebabe.tmp"));
    let stale_probe = lens.join(format!(
        "nested/{PROBE_FILE_PREFIX}access-{dead_pid}-2-cafebabe1234.tmp"
    ));
    let fresh_stage = lens.join(format!(
        "{STAGING_FILE_PREFIX}{}-3-0123456789abcdef.tmp",
        std::process::id()
    ));
    let lookalike_stage = lens.join(".ket-fs-stage-notes.tmp");
    let lookalike_probe = lens.join("nested/.ket-fs-probe-report.tmp");
    let user_note = lens.join("user_note.txt");

    fs::create_dir_all(lens.join("ignored_dir")).unwrap();
    fs::create_dir_all(lens.join("private_untracked")).unwrap();
    let ignored_stale = lens.join(format!(
        "ignored_dir/{STAGING_FILE_PREFIX}{dead_pid}-4-deadbeefcafebabe.tmp"
    ));
    let private_stale = lens.join(format!(
        "private_untracked/{STAGING_FILE_PREFIX}{dead_pid}-5-deadbeefcafebabe.tmp"
    ));

    fs::write(&stale_stage, b"genuine-stale-stage").unwrap();
    fs::write(&stale_probe, b"genuine-stale-probe").unwrap();
    fs::write(&fresh_stage, b"live-active-stage").unwrap();
    fs::write(&lookalike_stage, b"user-lookalike-stage-data").unwrap();
    fs::write(&lookalike_probe, b"user-lookalike-probe-data").unwrap();
    fs::write(&user_note, b"keep-me").unwrap();
    fs::write(&ignored_stale, b"ignored-tree-file").unwrap();
    fs::write(&private_stale, b"private-tree-file").unwrap();

    for old_path in [
        &stale_stage,
        &stale_probe,
        &lookalike_stage,
        &lookalike_probe,
        &ignored_stale,
        &private_stale,
    ] {
        backdate(old_path, Duration::from_mins(20));
    }

    #[cfg(unix)]
    let outside_target = {
        let outside = tmp.path().join("outside-keep.tmp");
        fs::write(&outside, b"do-not-delete").unwrap();
        std::os::unix::fs::symlink(
            &outside,
            lens.join(format!("{STAGING_FILE_PREFIX}{dead_pid}-9-deadbeefcafebabe.tmp")),
        )
        .unwrap();
        outside
    };

    let (base, dirty) = human_lens_status(&lens).unwrap();
    assert_eq!(base, "F0");
    assert!(
        dirty.contains_key(".ket-fs-stage-notes.tmp"),
        "user lookalike .ket-fs-stage-notes.tmp must remain visible in status: {dirty:?}"
    );
    assert!(
        dirty.contains_key("nested/.ket-fs-probe-report.tmp"),
        "user lookalike nested/.ket-fs-probe-report.tmp must remain visible in status: {dirty:?}"
    );
    assert!(dirty.contains_key("user_note.txt"));
    assert!(
        !dirty
            .keys()
            .any(|k| k.contains(&format!("{dead_pid}-1-deadbeefcafebabe"))),
        "generated staging artifact must not pollute status: {dirty:?}"
    );
    assert!(
        !dirty
            .keys()
            .any(|k| k.contains(&format!("{dead_pid}-2-cafebabe1234"))),
        "generated probe artifact must not pollute status: {dirty:?}"
    );

    let (_, _, sync_summary) = sync_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens,
        "F0",
        &LensMaterializationMode::Eager,
        &LensMaterializeOptions::from_env(),
    )
    .unwrap();
    assert_eq!(
        sync_summary.swept_transient_files, 2,
        "refresh must sweep only the 2 genuine stale generated artifacts in tracked dirs: {sync_summary:?}"
    );
    assert!(!stale_stage.exists());
    assert!(!stale_probe.exists());
    assert!(
        fresh_stage.exists(),
        "live active staging file must never be deleted by automatic sweep"
    );
    assert_eq!(
        fs::read(&lookalike_stage).unwrap(),
        b"user-lookalike-stage-data"
    );
    assert_eq!(
        fs::read(&lookalike_probe).unwrap(),
        b"user-lookalike-probe-data"
    );
    assert_eq!(fs::read(&user_note).unwrap(), b"keep-me");
    assert_eq!(
        fs::read(&ignored_stale).unwrap(),
        b"ignored-tree-file",
        "ignored subdirectory must never be scanned or deleted"
    );
    assert_eq!(
        fs::read(&private_stale).unwrap(),
        b"private-tree-file",
        "unrelated private subdirectory must never be scanned or deleted"
    );
    #[cfg(unix)]
    assert_eq!(fs::read(&outside_target).unwrap(), b"do-not-delete");
}

#[test]
fn concurrent_spawns_against_same_backing_cache_preserve_valid_entries_and_live_staging_files() {
    use std::fs::OpenOptions;
    use std::time::{Duration, SystemTime};

    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    fs::create_dir_all(repo.join("assets")).unwrap();

    let clean_py = "def shared_calc(x):\n    return x * 17\n";
    let clean_bin = pseudo_random(256 * 1024, 919);
    fs::write(repo.join("shared_calc.py"), clean_py).unwrap();
    fs::write(repo.join("assets/shared.bin"), &clean_bin).unwrap();

    init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let mut ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();

    fs::write(
        repo.join("shared_calc.py"),
        "def shared_calc(x):\n    return x * 9999\n",
    )
    .unwrap();
    fs::write(
        repo.join("assets/shared.bin"),
        pseudo_random(256 * 1024, 920),
    )
    .unwrap();

    let snap = capture_lens_projection_snapshot(&mut ws, None, "stale").unwrap();
    let sim_cow = Arc::new(SimulatedCowBackend::new("sim-cow-concurrent-cache"));

    let cold_barrier = Arc::new(Barrier::new(6));
    let cold_dirs: Vec<PathBuf> = (0..6)
        .map(|i| tmp.path().join(format!("cold-cache-lens-{i}")))
        .collect();
    let cold_results: Vec<_> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for dir in &cold_dirs {
            let s = snap.clone();
            let b = cold_barrier.clone();
            let cow = sim_cow.clone();
            let lens_dir = dir.clone();
            handles.push(scope.spawn(move || {
                b.wait();
                let opts = LensMaterializeOptions::from_env()
                    .with_policy(MaterializerPolicy::PreferCopyOnWrite)
                    .with_backend(cow);
                s.materialize_lens_with_options(
                    &lens_dir,
                    None,
                    &LensMaterializationMode::Eager,
                    &opts,
                )
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap().unwrap())
            .collect()
    });

    for ((_, sum), dir) in cold_results.iter().zip(&cold_dirs) {
        assert_eq!(fs::read_to_string(dir.join("shared_calc.py")).unwrap(), clean_py);
        assert_eq!(fs::read(dir.join("assets/shared.bin")).unwrap(), clean_bin);
        assert_eq!(sum.reused_from_source_dir_files, 0);
        assert_eq!(sum.reused_from_backing_cache_files, 2);
        assert_eq!(sum.native_copy_on_write_files, 2);
    }

    let cache_files = collect_backing_cache_files(&repo);
    assert_eq!(cache_files.len(), 2);

    let first_shard_dir = cache_files[0].parent().unwrap().to_path_buf();
    let live_cache_stage = first_shard_dir.join(format!(
        "{STAGING_FILE_PREFIX}{}-77-0123456789abcdef.tmp",
        std::process::id()
    ));
    let stale_cache_stage = first_shard_dir.join(format!(
        "{STAGING_FILE_PREFIX}2097143-78-deadbeefcafebabe.tmp"
    ));
    fs::write(&live_cache_stage, b"in-flight-cache-stage").unwrap();
    fs::write(&stale_cache_stage, b"old-crashed-cache-stage").unwrap();
    {
        let f = OpenOptions::new().write(true).open(&stale_cache_stage).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_mins(20))
            .unwrap();
    }

    for cache_file in &cache_files {
        fs::write(cache_file, b"corrupt-cache-payload").unwrap();
    }

    let heal_barrier = Arc::new(Barrier::new(4));
    let heal_dirs: Vec<PathBuf> = (0..4)
        .map(|i| tmp.path().join(format!("heal-cache-lens-{i}")))
        .collect();
    let heal_results: Vec<_> = thread::scope(|scope| {
        let mut handles = Vec::new();
        for dir in &heal_dirs {
            let s = snap.clone();
            let b = heal_barrier.clone();
            let cow = sim_cow.clone();
            let lens_dir = dir.clone();
            handles.push(scope.spawn(move || {
                b.wait();
                let opts = LensMaterializeOptions::from_env()
                    .with_policy(MaterializerPolicy::PreferCopyOnWrite)
                    .with_backend(cow);
                s.materialize_lens_with_options(
                    &lens_dir,
                    None,
                    &LensMaterializationMode::Eager,
                    &opts,
                )
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap().unwrap())
            .collect()
    });

    for (_, dir) in heal_results.iter().zip(&heal_dirs) {
        assert_eq!(fs::read_to_string(dir.join("shared_calc.py")).unwrap(), clean_py);
        assert_eq!(fs::read(dir.join("assets/shared.bin")).unwrap(), clean_bin);
    }
    assert!(
        live_cache_stage.exists(),
        "concurrent live staging file in shared backing cache must never be deleted"
    );
    assert!(
        !stale_cache_stage.exists(),
        "genuine stale dead-PID staging file in touched cache shard must be cleaned up"
    );
    let healed_cache_files = collect_backing_cache_files(&repo);
    assert!(
        healed_cache_files.iter().any(|p| fs::read(p).unwrap() == clean_bin)
            && healed_cache_files
                .iter()
                .any(|p| fs::read(p).unwrap() == clean_py.as_bytes()),
        "corrupt backing cache entries must be atomically replaced with verified bytes"
    );
}

#[test]
fn standalone_and_enabled_per_user_service_parity_for_spawn_open_sync_close_and_forced_copy() {
    let tmp = test_tempdir();
    let repo = tmp.path().join("repo");
    let key_home = tmp.path().join("key-home");
    let state_dir = tmp.path().join("user-state");
    fs::create_dir_all(repo.join("assets")).unwrap();
    fs::create_dir_all(&key_home).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let billing_v0 = "def invoice(x):\n    return x + 1\n";
    let asset_a = pseudo_random(192 * 1024, 606);
    let asset_b = pseudo_random(192 * 1024, 707);
    fs::write(repo.join("billing.py"), billing_v0).unwrap();
    fs::write(repo.join("assets/a.bin"), &asset_a).unwrap();
    fs::write(repo.join("assets/b.bin"), &asset_b).unwrap();

    let (_, _, alice_key) = init_ket_workspace_in(&repo, "alice", Some(&key_home)).unwrap();
    let store_id: CanonicalStoreIdentity = resolve_local_store_identity(&repo).unwrap();

    let mut embedded_ws = KetWorkspaceServer::new_with_key_home(
        &repo,
        None,
        McpProfile::Full,
        Some(key_home),
    )
    .unwrap();
    embedded_ws.set_custom_verifier(Some(ok_verifier()));

    let emb_open_eager = tmp.path().join("emb-open-eager");
    let emb_open_sel = tmp.path().join("emb-open-selective");
    let emb_spawn_force = tmp.path().join("emb-spawn-force");

    let snap_emb = capture_lens_projection_snapshot(&mut embedded_ws, None, "").unwrap();
    let (_, emb_eager_sum) = snap_emb
        .materialize_lens_with_options(
            &emb_open_eager,
            Some(LensBinding {
                store_root: Some(snap_emb.store_root.clone()),
                source_dir: Some(snap_emb.source_dir.clone()),
                ..LensBinding::default()
            }),
            &LensMaterializationMode::Eager,
            &LensMaterializeOptions::from_env().with_policy(MaterializerPolicy::PreferCopyOnWrite),
        )
        .unwrap();

    let sel_mode = LensMaterializationMode::Selective {
        hydrate_node_ids: BTreeSet::new(),
        hydrate_paths: BTreeSet::from(["assets/a.bin".to_owned()]),
    };
    let (emb_sel_manifest, emb_sel_sum) = snap_emb
        .materialize_lens_with_options(
            &emb_open_sel,
            Some(LensBinding {
                store_root: Some(snap_emb.store_root.clone()),
                source_dir: Some(snap_emb.source_dir.clone()),
                ..LensBinding::default()
            }),
            &sel_mode,
            &LensMaterializeOptions::from_env().with_policy(MaterializerPolicy::PreferCopyOnWrite),
        )
        .unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (emb_agent_key, emb_agent_cert) = sign_agent_spawn_cert(
        &alice_key,
        "agent-emb",
        vec!["*".to_owned()],
        vec![embedded_ws.default_landing_track()],
        now,
    );
    embedded_ws
        .register_signed_cert(
            &alice_key.public_only(),
            None,
            &emb_agent_key.public_only(),
            &emb_agent_cert,
            3600,
        )
        .unwrap();
    let emb_spawn_snap =
        capture_lens_projection_snapshot_for_actor_id(&mut embedded_ws, "agent-emb", None).unwrap();
    let (_, emb_spawn_force_sum) = emb_spawn_snap
        .materialize_lens_with_options(
            &emb_spawn_force,
            Some(LensBinding {
                store_root: Some(emb_spawn_snap.store_root.clone()),
                source_dir: Some(emb_spawn_snap.source_dir.clone()),
                actor_id: Some("agent-emb".to_owned()),
                ..LensBinding::default()
            }),
            &LensMaterializationMode::Eager,
            &LensMaterializeOptions::from_env().with_policy(MaterializerPolicy::ForceCopy),
        )
        .unwrap();

    for name in ["daemon.json", "daemon.lock", "daemon.start.lock", "daemon.log"] {
        assert!(
            !repo.join(".ket").join(name).exists(),
            "standalone mode must not create .ket/{name}"
        );
    }
    assert!(!state_dir.join(SERVICE_CONTROL_FILE).exists());
    assert!(!state_dir.join(SERVICE_REGISTRY_FILE).exists());

    drop(embedded_ws);

    let clock = Arc::new(ManualClock::new(now));
    let mut cfg = UserServiceConfig::new(&state_dir);
    cfg.clock = clock.clone();
    let service = UserServiceServer::start(cfg).unwrap();
    let client = connect_service_client(&state_dir, "cli-355", "alice", &clock);
    let signer = CallerSigner::human(alice_key.clone()).unwrap();

    let svc_open_eager = tmp.path().join("svc-open-eager");
    let svc_open_sel = tmp.path().join("svc-open-selective");
    let svc_spawn_force = tmp.path().join("svc-spawn-force");

    let svc_eager_resp = client
        .open_lens(
            &store_id,
            &signer,
            &LensOpenRequest {
                work_dir: svc_open_eager.clone(),
                materialization_mode: LensMaterializationMode::Eager,
                filesystem_policy: MaterializerPolicy::PreferCopyOnWrite,
            },
            &*clock,
        )
        .unwrap();
    let svc_eager_sum: ket_daemon::LensMaterializationSummary =
        serde_json::from_value(svc_eager_resp["materialization"].clone()).unwrap();

    let svc_sel_resp = client
        .open_lens(
            &store_id,
            &signer,
            &LensOpenRequest {
                work_dir: svc_open_sel.clone(),
                materialization_mode: sel_mode,
                filesystem_policy: MaterializerPolicy::PreferCopyOnWrite,
            },
            &*clock,
        )
        .unwrap();
    let svc_sel_sum: ket_daemon::LensMaterializationSummary =
        serde_json::from_value(svc_sel_resp["materialization"].clone()).unwrap();

    let (svc_agent_key, svc_agent_cert) = sign_agent_spawn_cert(
        &alice_key,
        "agent-svc",
        vec!["*".to_owned()],
        vec!["dev".to_owned()],
        now,
    );
    let svc_spawn_resp = client
        .spawn_lens(
            &store_id,
            &signer,
            None,
            &DaemonLensSpawnRequest {
                work_dir: svc_spawn_force.clone(),
                cert: svc_agent_cert,
                issuer_public_key: alice_key.public_only(),
                issuer_cert: None,
                subject_public_key: svc_agent_key.public_only(),
                ttl: 3600,
                binding: LensBinding {
                    store_root: Some(repo.canonicalize().unwrap()),
                    source_dir: Some(repo.canonicalize().unwrap()),
                    actor_id: Some("agent-svc".to_owned()),
                    metadata: BTreeMap::new(),
                    ..LensBinding::default()
                },
                materialization_mode: LensMaterializationMode::Eager,
                filesystem_policy: MaterializerPolicy::ForceCopy,
            },
            &*clock,
        )
        .unwrap();
    let svc_spawn_force_sum = svc_spawn_resp.materialization.unwrap();

    assert_eq!(svc_eager_sum.logical_bytes, emb_eager_sum.logical_bytes);
    assert_eq!(
        svc_eager_sum.native_copy_on_write_files,
        emb_eager_sum.native_copy_on_write_files
    );
    assert_eq!(
        svc_eager_sum.private_copy_files,
        emb_eager_sum.private_copy_files
    );
    assert_eq!(svc_eager_sum.dehydrated_assets, 0);
    assert_eq!(
        fs::read(svc_open_eager.join("assets/a.bin")).unwrap(),
        fs::read(emb_open_eager.join("assets/a.bin")).unwrap()
    );
    assert_eq!(
        fs::read(svc_open_eager.join("assets/b.bin")).unwrap(),
        fs::read(emb_open_eager.join("assets/b.bin")).unwrap()
    );

    assert_eq!(svc_sel_sum.dehydrated_assets, emb_sel_sum.dehydrated_assets);
    assert_eq!(
        svc_sel_sum.dehydrated_asset_bytes,
        emb_sel_sum.dehydrated_asset_bytes
    );
    let svc_sel_manifest = LocalLensManifest::load(&svc_open_sel).unwrap();
    assert_eq!(svc_sel_manifest.lazy_assets.len(), emb_sel_manifest.lazy_assets.len());
    assert!(svc_open_sel.join("assets/a.bin").is_file());
    assert!(!svc_open_sel.join("assets/b.bin").exists());

    assert_eq!(emb_spawn_force_sum.native_copy_on_write_files, 0);
    assert_eq!(svc_spawn_force_sum.native_copy_on_write_files, 0);
    assert!(emb_spawn_force_sum
        .fallback_reasons
        .contains(&FallbackReason::ForcedCopyPolicy));
    assert!(svc_spawn_force_sum
        .fallback_reasons
        .contains(&FallbackReason::ForcedCopyPolicy));

    fs::write(
        svc_open_eager.join("billing.py"),
        "def invoice(x):\n    return x + 55\n",
    )
    .unwrap();
    let dirty_close = client.close_lens(
        &store_id,
        &signer,
        &LensCloseRequest {
            dir: svc_open_eager.clone(),
            dry_run: false,
            plan: None,
            force: false,
            revoke: false,
        },
        &*clock,
    );
    assert!(
        dirty_close.is_err(),
        "service close_lens must refuse dirty lens without force"
    );

    let sync_resp = client
        .sync_worktree(
            &store_id,
            &signer,
            &DaemonSyncWorktreeRequest {
                work_dir: svc_open_eager.clone(),
                expected_revision: None,
                only_if_behind: false,
                refresh_conflicts: false,
                ensure_in_place: false,
                filesystem_policy: MaterializerPolicy::ForceCopy,
            },
            &*clock,
        )
        .unwrap();
    assert!(sync_resp.synced);
    assert!(sync_resp.materialization.is_some());
    assert!(
        fs::read_to_string(svc_open_eager.join("billing.py"))
            .unwrap()
            .contains("return x + 55"),
        "service sync must preserve dirty file"
    );

    let closed = client
        .close_lens(
            &store_id,
            &signer,
            &LensCloseRequest {
                dir: svc_open_eager.clone(),
                dry_run: false,
                plan: None,
                force: true,
                revoke: false,
            },
            &*clock,
        )
        .unwrap();
    assert_eq!(closed["removed"], true);
    assert!(!svc_open_eager.exists());
    assert_eq!(fs::read_to_string(repo.join("billing.py")).unwrap(), billing_v0);
    assert_eq!(fs::read(svc_spawn_force.join("assets/a.bin")).unwrap(), asset_a);

    drop(service);
}
