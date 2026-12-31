use ket_crypto::{issue_signed_cert, ActorKeyPair};
use ket_daemon::gc::{list_upload_leases, run_local_gc, GcOptions};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    compute_lens_submission_fingerprint, init_ket_workspace_in, land_human_lens_detailed,
    land_human_lens_with_options, open_human_lens, reconcile_lens_submission, register_lens,
    save_pending_lens_submission, sync_human_lens, write_atomic, CommitRetryPolicy, KetHttpDaemon,
    KetWorkspaceServer, LensLandOptions, LensLandStatus, LensRegistryEntry, LocalLensManifest,
    McpProfile, PendingLensBatch, PendingLensSubmission, SubmissionState,
};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    home: PathBuf,
}

impl Fixture {
    fn new(files: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let home = tmp.path().join("ket-home");
        fs::create_dir_all(&root).unwrap();
        for (rel, body) in files {
            let path = root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, body).unwrap();
        }
        init_ket_workspace_in(&root, "human-local", Some(&home)).unwrap();
        Self {
            _tmp: tmp,
            root,
            home,
        }
    }

    fn open(&self) -> Result<KetWorkspaceServer, String> {
        KetWorkspaceServer::new_with_key_home(
            &self.root,
            None,
            McpProfile::Full,
            Some(self.home.clone()),
        )
    }

    fn ket_cmd(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
        cmd.env("KET_HOME", &self.home)
            .env("KET_STANDALONE", "1")
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN");
        cmd
    }
}

fn lock_file(root: &Path) -> File {
    File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(root.join(".ket/lock"))
        .unwrap()
}

fn wait_lock_free(root: &Path) {
    let f = lock_file(root);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match f.try_lock() {
            Ok(()) => {
                f.unlock().unwrap();
                return;
            }
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => panic!("expected .ket/lock to become free: {err:?}"),
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[test]
fn standalone_two_process_disjoint_lands_verify_concurrently_without_daemon_or_lost_updates() {
    let fx = Fixture::new(&[
        ("left.py", "def left():\n    return 0\n"),
        ("right.py", "def right():\n    return 0\n"),
        ("third.py", "def third():\n    return 0\n"),
        ("fourth.py", "def fourth():\n    return 0\n"),
    ]);
    let ws = fx.open().unwrap();

    let lens_a = tempfile::tempdir().unwrap();
    let lens_b = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), "F0").unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), "F0").unwrap();
    fs::write(lens_a.path().join("left.py"), "def left():\n    return 11\n").unwrap();
    fs::write(
        lens_b.path().join("right.py"),
        "def right():\n    return 22\n",
    )
    .unwrap();

    let barrier_lock = lock_file(&fx.root);
    barrier_lock.lock().unwrap();

    let child_a = fx
        .ket_cmd()
        .args(["land", "--standalone", "--json"])
        .arg(lens_a.path())
        .arg("--src")
        .arg(&fx.root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let child_b = fx
        .ket_cmd()
        .args(["land", "--standalone", "--json"])
        .arg(lens_b.path())
        .arg("--src")
        .arg(&fx.root)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    thread::sleep(Duration::from_millis(60));
    barrier_lock.unlock().unwrap();
    drop(barrier_lock);

    let out_a = child_a.wait_with_output().unwrap();
    let out_b = child_b.wait_with_output().unwrap();
    assert!(out_a.status.success(), "lens A failed: {out_a:?}");
    assert!(out_b.status.success(), "lens B failed: {out_b:?}");
    let json_a: Value = serde_json::from_slice(&out_a.stdout).unwrap();
    let json_b: Value = serde_json::from_slice(&out_b.stdout).unwrap();
    assert_eq!(json_a["ok"], true, "{json_a}");
    assert_eq!(json_b["ok"], true, "{json_b}");
    assert!(
        !fx.root.join(".ket/daemon.json").exists(),
        "standalone CLI land must not auto-promote a daemon"
    );

    let lens_c = tempfile::tempdir().unwrap();
    let lens_d = tempfile::tempdir().unwrap();
    let ws2 = fx.open().unwrap();
    assert_eq!(ws2.repo.frontier_id(), "F2");
    open_human_lens(&ws2.registry, &ws2.repo.graph, lens_c.path(), "F2").unwrap();
    open_human_lens(&ws2.registry, &ws2.repo.graph, lens_d.path(), "F2").unwrap();
    fs::write(
        lens_c.path().join("third.py"),
        "def third():\n    return 33\n",
    )
    .unwrap();
    fs::write(
        lens_d.path().join("fourth.py"),
        "def fourth():\n    return 44\n",
    )
    .unwrap();

    let overlap_barrier = Arc::new(Barrier::new(2));
    let probe_barrier = Arc::new(Barrier::new(2));
    let concurrent_verifications = Arc::new(AtomicUsize::new(0));
    let max_concurrent = Arc::new(AtomicUsize::new(0));
    let both_entered = Arc::new(AtomicBool::new(false));
    let root_c = fx.root.clone();
    let root_d = fx.root.clone();
    let home_c = fx.home.clone();
    let home_d = fx.home.clone();
    let path_c = lens_c.path().to_path_buf();
    let path_d = lens_d.path().to_path_buf();

    let make_verifier = |root: PathBuf,
                         check_lock: bool,
                         barrier: Arc<Barrier>,
                         done_probe: Arc<Barrier>,
                         active: Arc<AtomicUsize>,
                         peak: Arc<AtomicUsize>,
                         entered: Arc<AtomicBool>| {
        let first_pass = Arc::new(AtomicBool::new(true));
        Arc::new(
            move |graph: &ket_core::SemanticGraph, witnesses: &[ket_core::Witness]| {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                if first_pass.swap(false, Ordering::SeqCst) {
                    barrier.wait();
                    if check_lock {
                        let probe = lock_file(&root);
                        probe
                            .try_lock()
                            .expect("exclusive .ket/lock must NOT be held during verification");
                        probe.unlock().unwrap();
                    }
                    done_probe.wait();
                    entered.store(true, Ordering::SeqCst);
                }
                let res = ket_lang::create_default_language_registry()
                    .verify_polyglot_graph(graph, witnesses)
                    .unwrap();
                active.fetch_sub(1, Ordering::SeqCst);
                res
            },
        )
    };

    let b1 = Arc::clone(&overlap_barrier);
    let pb1 = Arc::clone(&probe_barrier);
    let a1 = Arc::clone(&concurrent_verifications);
    let p1 = Arc::clone(&max_concurrent);
    let e1 = Arc::clone(&both_entered);
    let t1 = thread::spawn(move || {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root_c, None, McpProfile::Full, Some(home_c))
                .unwrap();
        ws.set_custom_verifier(Some(make_verifier(root_c, true, b1, pb1, a1, p1, e1)));
        land_human_lens_detailed(&path_c, &mut ws, "human-local", "third edit").unwrap()
    });

    let b2 = Arc::clone(&overlap_barrier);
    let pb2 = Arc::clone(&probe_barrier);
    let a2 = Arc::clone(&concurrent_verifications);
    let p2 = Arc::clone(&max_concurrent);
    let e2 = Arc::clone(&both_entered);
    let t2 = thread::spawn(move || {
        let mut ws =
            KetWorkspaceServer::new_with_key_home(&root_d, None, McpProfile::Full, Some(home_d))
                .unwrap();
        ws.set_custom_verifier(Some(make_verifier(root_d, false, b2, pb2, a2, p2, e2)));
        land_human_lens_detailed(&path_d, &mut ws, "human-local", "fourth edit").unwrap()
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert!(r1.ok, "{r1:?}");
    assert!(r2.ok, "{r2:?}");
    assert!(both_entered.load(Ordering::SeqCst));
    assert!(
        max_concurrent.load(Ordering::SeqCst) >= 2,
        "two standalone lenses must verify concurrently outside .ket/lock"
    );
    assert!(
        r1.attempts >= 2 || r2.attempts >= 2,
        "second writer must have detected stale snapshot and retried: r1={} r2={}",
        r1.attempts,
        r2.attempts
    );

    wait_lock_free(&fx.root);
    let reopened = fx.open().unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F4");
    assert_eq!(reopened.log.entries.len(), 4);
    assert!(reopened.log.verify_integrity(Some(&reopened.keys)).ok);
    for (name, expected) in [("left", "11"), ("right", "22"), ("third", "33"), ("fourth", "44")] {
        let node = reopened
            .repo
            .graph
            .find_by_module_and_name(name, name)
            .unwrap();
        assert!(node.body.contains(expected), "{name}: {}", node.body);
    }
    fsck(&fx.root, false, None).unwrap();
}

#[test]
fn standalone_concurrent_incompatible_updates_surface_superposition_causal_and_structural_conflicts()
{
    {
        let fx = Fixture::new(&[("shared.py", "def calc():\n    return 1\n")]);
        let ws = fx.open().unwrap();
        let lens_a = tempfile::tempdir().unwrap();
        let lens_b = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), "F0").unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), "F0").unwrap();
        fs::write(
            lens_a.path().join("shared.py"),
            "def calc():\n    return 100\n",
        )
        .unwrap();
        fs::write(
            lens_b.path().join("shared.py"),
            "def calc():\n    return 200\n",
        )
        .unwrap();

        let barrier = lock_file(&fx.root);
        barrier.lock().unwrap();
        let ca = fx
            .ket_cmd()
            .args(["land", "--standalone", "--json"])
            .arg(lens_a.path())
            .arg("--src")
            .arg(&fx.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let cb = fx
            .ket_cmd()
            .args(["land", "--standalone", "--json"])
            .arg(lens_b.path())
            .arg("--src")
            .arg(&fx.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(60));
        barrier.unlock().unwrap();
        drop(barrier);

        let oa = ca.wait_with_output().unwrap();
        let ob = cb.wait_with_output().unwrap();
        let ja: Value = serde_json::from_slice(&oa.stdout).unwrap();
        let jb: Value = serde_json::from_slice(&ob.stdout).unwrap();
        let statuses = [
            ja["status"].as_str().unwrap_or_default(),
            jb["status"].as_str().unwrap_or_default(),
        ];
        assert!(
            statuses.contains(&"landed") && statuses.contains(&"superposition"),
            "expected one landed and one superposition, got: a={ja} b={jb}"
        );

        let reopened = fx.open().unwrap();
        assert_eq!(reopened.repo.active_superpositions.len(), 1);
        assert_eq!(reopened.repo.active_superpositions[0].variants.len(), 2);
        fsck(&fx.root, false, None).unwrap();
    }

    {
        let fx = Fixture::new(&[
            ("callee.py", "def rate(x: int) -> int:\n    return x\n"),
            (
                "caller.py",
                "from callee import rate\n\ndef total() -> int:\n    return rate(1)\n",
            ),
        ]);
        let mut ws = fx.open().unwrap();
        let lens_a = tempfile::tempdir().unwrap();
        let lens_b = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), "F0").unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), "F0").unwrap();

        fs::write(
            lens_a.path().join("callee.py"),
            "def rate(x: int, factor: int) -> int:\n    return x * factor\n",
        )
        .unwrap();
        let r_a = land_human_lens_detailed(lens_a.path(), &mut ws, "human-local", "change contract")
            .unwrap();
        assert!(r_a.ok, "{r_a:?}");

        fs::write(
            lens_b.path().join("caller.py"),
            "from callee import rate\n\ndef total() -> int:\n    return rate(2)\n",
        )
        .unwrap();
        let mut ws_b = fx.open().unwrap();
        let r_b =
            land_human_lens_detailed(lens_b.path(), &mut ws_b, "human-local", "stale caller edit")
                .unwrap();
        assert!(!r_b.ok, "{r_b:?}");
        assert_eq!(r_b.status, LensLandStatus::CausalConflict, "{r_b:?}");
        assert!(!r_b.causal_conflicts.is_empty(), "{r_b:?}");
    }

    {
        let fx = Fixture::new(&[
            ("target.py", "def target():\n    return 1\n"),
            ("keep.py", "def keep():\n    return 2\n"),
        ]);
        let mut ws = fx.open().unwrap();
        let lens_a = tempfile::tempdir().unwrap();
        let lens_b = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), "F0").unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), "F0").unwrap();

        fs::remove_file(lens_a.path().join("target.py")).unwrap();
        let r_a = land_human_lens_detailed(lens_a.path(), &mut ws, "human-local", "delete target")
            .unwrap();
        assert!(r_a.ok, "{r_a:?}");

        fs::write(
            lens_b.path().join("target.py"),
            "def target():\n    return 99\n",
        )
        .unwrap();
        let mut ws_b = fx.open().unwrap();
        let r_b =
            land_human_lens_detailed(lens_b.path(), &mut ws_b, "human-local", "modify deleted")
                .unwrap();
        assert!(!r_b.ok, "{r_b:?}");
        assert_eq!(r_b.status, LensLandStatus::StructuralConflict, "{r_b:?}");
        assert!(!r_b.structural_conflicts.is_empty(), "{r_b:?}");
    }
}

#[test]
fn stale_check_rejected_bounded_retries_surface_contention_and_authority_rechecked_under_lock() {
    {
        let fx = Fixture::new(&[
            ("alpha.py", "def alpha():\n    return 1\n"),
            ("beta.py", "def beta():\n    return 1\n"),
        ]);
        let mut ws_a = fx.open().unwrap();
        let lens_a = tempfile::tempdir().unwrap();
        let lens_b = tempfile::tempdir().unwrap();
        open_human_lens(&ws_a.registry, &ws_a.repo.graph, lens_a.path(), "F0").unwrap();
        open_human_lens(&ws_a.registry, &ws_a.repo.graph, lens_b.path(), "F0").unwrap();
        fs::write(
            lens_a.path().join("alpha.py"),
            "def alpha():\n    return 10\n",
        )
        .unwrap();
        fs::write(
            lens_b.path().join("beta.py"),
            "def beta():\n    return 20\n",
        )
        .unwrap();

        let root_clone = fx.root.clone();
        let home_clone = fx.home.clone();
        let lens_b_path = lens_b.path().to_path_buf();
        let injected = Arc::new(AtomicBool::new(false));
        let injected_flag = Arc::clone(&injected);

        ws_a.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
            if !injected_flag.swap(true, Ordering::SeqCst) {
                let mut ws_b = KetWorkspaceServer::new_with_key_home(
                    &root_clone,
                    None,
                    McpProfile::Full,
                    Some(home_clone.clone()),
                )
                .unwrap();
                let r_b = land_human_lens_detailed(&lens_b_path, &mut ws_b, "human-local", "race")
                    .unwrap();
                assert!(r_b.ok, "{r_b:?}");
                assert_eq!(r_b.frontier, "F1");
            }
            ket_lang::create_default_language_registry()
                .verify_polyglot_graph(graph, witnesses)
                .unwrap()
        })));

        let report = land_human_lens_with_options(
            lens_a.path(),
            &mut ws_a,
            "human-local",
            "alpha edit",
            None,
            &LensLandOptions {
                retry_policy: Some(CommitRetryPolicy {
                    max_retries: 0,
                    ..CommitRetryPolicy::default()
                }),
                ..LensLandOptions::default()
            },
        )
        .unwrap();
        assert!(!report.ok, "{report:?}");
        assert_eq!(report.status, LensLandStatus::Contention, "{report:?}");
        let contention = report
            .contention
            .as_ref()
            .expect("contention detail must be populated");
        assert_eq!(contention.attempts, 1);
        assert_eq!(contention.retries_exhausted, 0);
        assert_eq!(contention.initial_frontier, "F0");
        assert_eq!(contention.latest_frontier, "F1");
        assert!(report.format_human().contains("contention"));

        let reopened = fx.open().unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F1");
        assert!(reopened
            .repo
            .graph
            .find_by_module_and_name("alpha", "alpha")
            .unwrap()
            .body
            .contains("return 1"));
    }

    {
        let fx = Fixture::new(&[("sec.py", "def sec():\n    return 1\n")]);
        let mut ws = fx.open().unwrap();
        let ca = ActorKeyPair::generate("ca-root").unwrap();
        ws.add_trusted_ca(&ca);
        let agent_kp = ActorKeyPair::generate("ephemeral-agent").unwrap();
        let pol = ket_crypto::CapabilityPolicy {
            can_land_lens: true,
            ..Default::default()
        };
        ws.register_human_public_key("ephemeral-agent", &agent_kp.public_key_b64, pol);
        ws.persist_all().unwrap();

        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
        fs::write(lens.path().join("sec.py"), "def sec():\n    return 999\n").unwrap();

        let now = now_unix_secs();
        let expires_at = now + 5;
        let cert = issue_signed_cert(
            &ca,
            "cert-expiring-001",
            "ephemeral-agent",
            &agent_kp.public_key_b64,
            now.saturating_sub(5),
            expires_at,
            vec!["*".to_owned()],
        )
        .unwrap();

        let entered_phase2 = Arc::new(AtomicBool::new(false));
        let entered_flag = Arc::clone(&entered_phase2);
        ws.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
            entered_flag.store(true, Ordering::SeqCst);
            while now_unix_secs() <= expires_at {
                thread::sleep(Duration::from_millis(100));
            }
            ket_lang::create_default_language_registry()
                .verify_polyglot_graph(graph, witnesses)
                .unwrap()
        })));

        let err = land_human_lens_with_options(
            lens.path(),
            &mut ws,
            "ephemeral-agent",
            "expiring cert edit",
            None,
            &LensLandOptions {
                signer: Some(agent_kp),
                cert: Some(cert),
                retry_policy: Some(CommitRetryPolicy {
                    max_retries: 0,
                    ..CommitRetryPolicy::default()
                }),
                ..LensLandOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            entered_phase2.load(Ordering::SeqCst),
            "expected Phase 1 to accept valid cert before Phase 3 rejected expiry"
        );
        assert!(
            err.to_ascii_lowercase().contains("expired")
                || err.to_ascii_lowercase().contains("certificate"),
            "expected expired certificate rejection under commit lock, got: {err}"
        );
        let reopened = fx.open().unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F0");
    }

    {
        let fx = Fixture::new(&[("rev.py", "def rev():\n    return 1\n")]);
        let mut ws = fx.open().unwrap();
        let agent_kp = ActorKeyPair::generate("bot-rev").unwrap();
        let pol = ket_crypto::CapabilityPolicy {
            can_land_lens: true,
            ..Default::default()
        };
        ws.register_human_public_key("bot-rev", &agent_kp.public_key_b64, pol);
        ws.persist_all().unwrap();

        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
        fs::write(lens.path().join("rev.py"), "def rev():\n    return 42\n").unwrap();

        let root_clone = fx.root.clone();
        let home_clone = fx.home.clone();
        let revoked_once = Arc::new(AtomicBool::new(false));
        ws.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
            if !revoked_once.swap(true, Ordering::SeqCst) {
                let mut admin = KetWorkspaceServer::new_with_key_home(
                    &root_clone,
                    None,
                    McpProfile::Full,
                    Some(home_clone.clone()),
                )
                .unwrap();
                admin.revoke_actor("bot-rev").unwrap();
                admin.persist_all().unwrap();
            }
            ket_lang::create_default_language_registry()
                .verify_polyglot_graph(graph, witnesses)
                .unwrap()
        })));

        let err = land_human_lens_with_options(
            lens.path(),
            &mut ws,
            "bot-rev",
            "revoked mid-verify",
            None,
            &LensLandOptions {
                signer: Some(agent_kp),
                ..LensLandOptions::default()
            },
        )
        .unwrap_err();
        assert!(
            err.to_ascii_lowercase().contains("revoked"),
            "expected revoked actor rejection, got: {err}"
        );
        let reopened = fx.open().unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F0");
    }
}

#[test]
fn gc_and_sync_prevent_lost_updates_during_concurrent_standalone_lands() {
    {
        let fx = Fixture::new(&[("code.py", "def code():\n    return 1\n")]);
        let mut ws = fx.open().unwrap();
        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
        register_lens(
            &fx.root,
            LensRegistryEntry {
                path: lens.path().to_path_buf(),
                actor_id: Some("human-local".to_owned()),
                goal_id: None,
                cert_id: None,
                cert_file: None,
                key_file: None,
                allowed_modules: vec![],
                allowed_tracks: vec![],
                created_at: now_unix_secs(),
            },
        )
        .unwrap();

        let mut payload = vec![0u8; 96 * 1024];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 31 + 7) % 251) as u8;
        }
        fs::write(lens.path().join("blob.bin"), &payload).unwrap();

        let root_for_gc = fx.root.clone();
        let gc_saw_lease = Arc::new(AtomicBool::new(false));
        let gc_flag = Arc::clone(&gc_saw_lease);
        ws.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
            let leases = list_upload_leases(&root_for_gc).unwrap();
            assert!(
                !leases.is_empty(),
                "expected active upload lease pinning staged BlobRef chunks during verification"
            );
            let gc_report = run_local_gc(
                &root_for_gc,
                &GcOptions {
                    dry_run: false,
                    grace_secs: 0,
                    ..GcOptions::default()
                },
            )
            .unwrap();
            assert!(gc_report.active_leases >= 1, "{gc_report:?}");
            assert_eq!(
                gc_report.swept_objects, 0,
                "GC must not sweep leased binary chunks: {gc_report:?}"
            );
            gc_flag.store(true, Ordering::SeqCst);
            ket_lang::create_default_language_registry()
                .verify_polyglot_graph(graph, witnesses)
                .unwrap()
        })));

        let report =
            land_human_lens_detailed(lens.path(), &mut ws, "human-local", "add binary blob")
                .unwrap();
        assert!(report.ok, "{report:?}");
        assert!(gc_saw_lease.load(Ordering::SeqCst));
        assert!(
            list_upload_leases(&fx.root).unwrap().is_empty(),
            "upload lease must be released after land completes"
        );

        let reopened = fx.open().unwrap();
        let asset = reopened.repo.graph.find_asset_by_path("blob.bin").unwrap();
        assert_eq!(reopened.read_asset_bytes(asset).unwrap(), payload);
        fsck(&fx.root, false, None).unwrap();
    }

    {
        let fx = Fixture::new(&[("item.py", "def item():\n    return 1\n")]);
        let mut ws = fx.open().unwrap();
        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
        fs::write(lens.path().join("item.py"), "def item():\n    return 77\n").unwrap();
        let r = land_human_lens_detailed(lens.path(), &mut ws, "human-local", "edit item").unwrap();
        assert!(r.ok);
        drop(ws);

        let ket_dir = fx.root.join(".ket");
        let tx = json!({
            "config": fs::read_to_string(ket_dir.join("config.json")).unwrap(),
            "log": fs::read_to_string(ket_dir.join("log.jsonl")).unwrap(),
            "state": fs::read_to_string(ket_dir.join("state.json")).unwrap(),
            "metrics": fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap(),
        });
        write_atomic(
            &ket_dir.join("transaction.json"),
            &serde_json::to_vec(&tx).unwrap(),
        )
        .unwrap();
        fs::remove_file(ket_dir.join("state.json")).unwrap();

        let dry_err = run_local_gc(
            &fx.root,
            &GcOptions {
                dry_run: true,
                grace_secs: 0,
                ..GcOptions::default()
            },
        )
        .unwrap_err();
        assert!(dry_err.contains("Pending transaction"), "{dry_err}");

        let gc_res = run_local_gc(
            &fx.root,
            &GcOptions {
                dry_run: false,
                grace_secs: 0,
                ..GcOptions::default()
            },
        )
        .unwrap();
        assert!(!ket_dir.join("transaction.json").exists());
        assert!(ket_dir.join("state.json").is_file());
        assert_eq!(gc_res.swept_objects, 0);
        let reopened = fx.open().unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F1");
        fsck(&fx.root, false, None).unwrap();
    }

    {
        let fx = Fixture::new(&[
            ("s1.py", "def s1():\n    return 1\n"),
            ("s2.py", "def s2():\n    return 1\n"),
        ]);
        let remote_dir = tempfile::tempdir().unwrap();
        let mut ws_sync = fx.open().unwrap();
        let mut ws_land = fx.open().unwrap();
        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws_land.registry, &ws_land.repo.graph, lens.path(), "F0").unwrap();
        fs::write(lens.path().join("s1.py"), "def s1():\n    return 10\n").unwrap();
        assert!(land_human_lens_detailed(lens.path(), &mut ws_land, "human-local", "s1").unwrap().ok);

        let transfer = ket_daemon::remote::sync(&mut ws_sync, remote_dir.path()).unwrap();
        assert_eq!(transfer.frontier, "F1");
        assert_eq!(transfer.pushed_entries, 1);

        fs::write(lens.path().join("s2.py"), "def s2():\n    return 20\n").unwrap();
        assert!(land_human_lens_detailed(lens.path(), &mut ws_land, "human-local", "s2").unwrap().ok);
        let transfer2 = ket_daemon::remote::sync(&mut ws_sync, remote_dir.path()).unwrap();
        assert_eq!(transfer2.frontier, "F2");
        assert_eq!(transfer2.pushed_entries, 1);
    }

    {
        let fx = Fixture::new(&[
            ("a.py", "def a():\n    return 1\n"),
            ("b.py", "def b():\n    return 1\n"),
        ]);
        let mut ws_other = fx.open().unwrap();
        let lens_other = tempfile::tempdir().unwrap();
        let lens_shared = tempfile::tempdir().unwrap();
        open_human_lens(&ws_other.registry, &ws_other.repo.graph, lens_other.path(), "F0").unwrap();
        open_human_lens(&ws_other.registry, &ws_other.repo.graph, lens_shared.path(), "F0")
            .unwrap();

        fs::write(lens_other.path().join("a.py"), "def a():\n    return 5\n").unwrap();
        assert!(
            land_human_lens_detailed(lens_other.path(), &mut ws_other, "human-local", "a=5")
                .unwrap()
                .ok
        );

        fs::write(lens_shared.path().join("b.py"), "def b():\n    return 6\n").unwrap();
        let c_land = fx
            .ket_cmd()
            .args(["land", "--standalone", "--json"])
            .arg(lens_shared.path())
            .arg("--src")
            .arg(&fx.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let c_sync = fx
            .ket_cmd()
            .args(["sync", "--standalone", "--local"])
            .arg(&fx.root)
            .arg(lens_shared.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out_land = c_land.wait_with_output().unwrap();
        let out_sync = c_sync.wait_with_output().unwrap();
        assert!(out_land.status.success(), "land failed: {out_land:?}");
        assert!(out_sync.status.success(), "sync failed: {out_sync:?}");

        let reopened = fx.open().unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F2");
        sync_human_lens(
            &reopened.registry,
            &reopened.repo.graph,
            lens_shared.path(),
            &reopened.repo.frontier_id(),
        )
        .unwrap();
        assert!(fs::read_to_string(lens_shared.path().join("a.py"))
            .unwrap()
            .contains("return 5"));
        assert!(fs::read_to_string(lens_shared.path().join("b.py"))
            .unwrap()
            .contains("return 6"));
        fsck(&fx.root, false, None).unwrap();
    }
}

#[test]
fn uncertain_submissions_identifiable_and_idempotent_across_crash_before_during_and_after_publication(
) {
    {
        let fx = Fixture::new(&[("k.py", "def k():\n    return 1\n")]);
        let ws = fx.open().unwrap();
        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
        fs::write(lens.path().join("k.py"), "def k():\n    return 9\n").unwrap();

        let hold = lock_file(&fx.root);
        hold.lock().unwrap();
        let mut child = fx
            .ket_cmd()
            .args([
                "land",
                "--standalone",
                "--operation-id",
                "op-killed-before-pub",
                "--json",
            ])
            .arg(lens.path())
            .arg("--src")
            .arg(&fx.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        thread::sleep(Duration::from_millis(200));
        let _ = child.kill();
        let status = child.wait().unwrap();
        assert!(!status.success(), "killed child must not report success");
        hold.unlock().unwrap();
        drop(hold);

        let mut ws_check = fx.open().unwrap();
        assert_eq!(ws_check.repo.frontier_id(), "F0");
        let state = ws_check
            .inspect_submission("human-local", "op-killed-before-pub", None)
            .unwrap();
        assert!(matches!(state, SubmissionState::NotFound { .. }), "{state:?}");

        let retry = fx
            .ket_cmd()
            .args([
                "land",
                "--standalone",
                "--operation-id",
                "op-killed-before-pub",
                "--json",
            ])
            .arg(lens.path())
            .arg("--src")
            .arg(&fx.root)
            .output()
            .unwrap();
        assert!(retry.status.success(), "{retry:?}");
        let j: Value = serde_json::from_slice(&retry.stdout).unwrap();
        assert_eq!(j["ok"], true, "{j}");
        assert_eq!(j["operationId"], "op-killed-before-pub");
        assert_eq!(fx.open().unwrap().log.entries.len(), 1);
    }

    {
        let fx = Fixture::new(&[("m.py", "def m():\n    return 1\n")]);
        let ws = fx.open().unwrap();
        let lens = tempfile::tempdir().unwrap();
        open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
        drop(ws);
        fs::write(lens.path().join("m.py"), "def m():\n    return 55\n").unwrap();

        let pre_land_manifest_bytes =
            fs::read(lens.path().join(".ket-lens/manifest.json")).unwrap();
        let pre_manifest = LocalLensManifest::load(lens.path()).unwrap();
        let changed = pre_manifest.changed_paths(lens.path()).unwrap();
        let fp = compute_lens_submission_fingerprint(
            "human-local",
            "F0",
            "Local lens edit",
            None,
            None,
            &changed,
        );

        let first = fx
            .ket_cmd()
            .args([
                "land",
                "--standalone",
                "--operation-id",
                "op-after-pub-001",
                "--json",
            ])
            .arg(lens.path())
            .arg("--src")
            .arg(&fx.root)
            .output()
            .unwrap();
        assert!(first.status.success(), "{first:?}");
        let first_json: Value = serde_json::from_slice(&first.stdout).unwrap();
        assert_eq!(first_json["ok"], true, "{first_json}");
        let landed_patch_id = first_json["landedPatches"][0].as_str().unwrap().to_owned();

        let ket_dir = fx.root.join(".ket");
        let tx = json!({
            "config": fs::read_to_string(ket_dir.join("config.json")).unwrap(),
            "log": fs::read_to_string(ket_dir.join("log.jsonl")).unwrap(),
            "state": fs::read_to_string(ket_dir.join("state.json")).unwrap(),
            "metrics": fs::read_to_string(ket_dir.join("metrics.jsonl")).unwrap(),
        });
        write_atomic(
            &ket_dir.join("transaction.json"),
            &serde_json::to_vec(&tx).unwrap(),
        )
        .unwrap();
        fs::remove_file(ket_dir.join("state.json")).unwrap();
        OpenOptions::new()
            .append(true)
            .open(ket_dir.join("log.jsonl"))
            .unwrap()
            .write_all(b"{\"index\":999,\"torn")
            .unwrap();

        write_atomic(
            &lens.path().join(".ket-lens/manifest.json"),
            &pre_land_manifest_bytes,
        )
        .unwrap();
        save_pending_lens_submission(
            lens.path(),
            &PendingLensSubmission {
                operation_id: "op-after-pub-001".to_owned(),
                actor_id: "human-local".to_owned(),
                base_frontier: "F0".to_owned(),
                input_fingerprint: fp.clone(),
                created_at_unix: now_unix_secs(),
                batches: vec![PendingLensBatch {
                    batch_index: 0,
                    operation_id: "op-after-pub-001".to_owned(),
                    patch_id: None,
                    patch_digest_sha512: None,
                    node_ids: vec![],
                }],
            },
        )
        .unwrap();

        let recovered_retry = fx
            .ket_cmd()
            .args(["land", "--standalone", "--json"])
            .arg(lens.path())
            .arg("--src")
            .arg(&fx.root)
            .output()
            .unwrap();
        assert!(recovered_retry.status.success(), "{recovered_retry:?}");
        let rec_json: Value = serde_json::from_slice(&recovered_retry.stdout).unwrap();
        assert_eq!(rec_json["ok"], true, "{rec_json}");
        assert_eq!(rec_json["reconciled"], true, "{rec_json}");
        assert_eq!(rec_json["landedPatches"][0], landed_patch_id);
        assert!(
            !lens.path().join(".ket-lens/pending-submission.json").exists(),
            "pending-submission.json must be retired after reconciliation"
        );
        let reopened = fx.open().unwrap();
        assert_eq!(reopened.log.entries.len(), 1, "zero duplicate log entries");
        assert!(
            reopened.repo.active_superpositions.is_empty(),
            "must never create self-superposition on retry"
        );

        let compact_report = run_local_gc(
            &fx.root,
            &GcOptions {
                dry_run: false,
                grace_secs: 0,
                compact: true,
                ..GcOptions::default()
            },
        )
        .unwrap();
        assert!(compact_report.sealed_log_entries >= 1, "{compact_report:?}");

        write_atomic(
            &lens.path().join(".ket-lens/manifest.json"),
            &pre_land_manifest_bytes,
        )
        .unwrap();
        save_pending_lens_submission(
            lens.path(),
            &PendingLensSubmission {
                operation_id: "op-after-pub-001".to_owned(),
                actor_id: "human-local".to_owned(),
                base_frontier: "F0".to_owned(),
                input_fingerprint: fp,
                created_at_unix: now_unix_secs(),
                batches: vec![],
            },
        )
        .unwrap();

        let mut ws_after_compact = fx.open().unwrap();
        let inspected =
            reconcile_lens_submission(lens.path(), &mut ws_after_compact, None, None).unwrap();
        assert!(
            matches!(inspected, SubmissionState::Committed { ref patch_id, .. } if patch_id == &landed_patch_id),
            "expected Committed from sealed log.klog, got {inspected:?}"
        );

        let after_compact_retry = fx
            .ket_cmd()
            .args(["land", "--standalone", "--json"])
            .arg(lens.path())
            .arg("--src")
            .arg(&fx.root)
            .output()
            .unwrap();
        assert!(after_compact_retry.status.success(), "{after_compact_retry:?}");
        let compact_json: Value = serde_json::from_slice(&after_compact_retry.stdout).unwrap();
        assert_eq!(compact_json["ok"], true, "{compact_json}");
        assert_eq!(compact_json["reconciled"], true, "{compact_json}");
        assert_eq!(fx.open().unwrap().log.entries.len(), 1);

        fs::write(lens.path().join("m.py"), "def m():\n    return 999\n").unwrap();
        let conflict = fx
            .ket_cmd()
            .args([
                "land",
                "--standalone",
                "--operation-id",
                "op-after-pub-001",
                "--json",
            ])
            .arg(lens.path())
            .arg("--src")
            .arg(&fx.root)
            .output()
            .unwrap();
        assert!(
            !conflict.status.success(),
            "conflicting operationId reuse must fail closed: {conflict:?}"
        );
        let conflict_out = format!(
            "{}{}",
            String::from_utf8_lossy(&conflict.stdout),
            String::from_utf8_lossy(&conflict.stderr)
        );
        assert!(
            conflict_out.contains("operation_id_conflict"),
            "expected operation_id_conflict, got: {conflict_out}"
        );

        let final_ws = fx.open().unwrap();
        assert_eq!(final_ws.log.entries.len(), 1);
        assert!(final_ws.log.verify_integrity(Some(&final_ws.keys)).ok);
        let _ = final_ws.snapshot_token().unwrap();
        fsck(&fx.root, false, None).unwrap();
    }
}

#[test]
fn standalone_call_tool_ket_land_surfaces_contention_when_retries_exhausted() {
    let fx = Fixture::new(&[
        ("x.py", "def x():\n    return 1\n"),
        ("y.py", "def y():\n    return 1\n"),
    ]);
    let mut ws = fx.open().unwrap();
    ws.ensure_agent("bot").unwrap();
    ws.persist_all().unwrap();
    let bot = ws.keys.get("bot").unwrap().clone();

    let mut req = json!({
        "actorId": "bot",
        "module": "x",
        "symbol": "x",
        "language": "py",
        "code": "def x():\n    return 100\n",
        "operationId": "op-tool-contention-1",
        "prepareOnly": true,
    });
    let prep = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    assert_eq!(
        patch.metadata.get("ket.operationId").map(String::as_str),
        Some("op-tool-contention-1")
    );
    req["prepareOnly"] = json!(false);
    req["clientSignature"] = json!(ket_crypto::sign_patch(&mut patch, &bot).unwrap());

    ws.set_commit_retry_policy(CommitRetryPolicy {
        max_retries: 0,
        ..CommitRetryPolicy::default()
    });
    let root_clone = fx.root.clone();
    let home_clone = fx.home;
    let raced = Arc::new(AtomicBool::new(false));
    ws.set_custom_verifier(Some(Arc::new(move |graph, witnesses| {
        if !raced.swap(true, Ordering::SeqCst) {
            let mut other = KetWorkspaceServer::new_with_key_home(
                &root_clone,
                None,
                McpProfile::Full,
                Some(home_clone.clone()),
            )
            .unwrap();
            let lens = tempfile::tempdir().unwrap();
            open_human_lens(&other.registry, &other.repo.graph, lens.path(), "F0").unwrap();
            fs::write(lens.path().join("y.py"), "def y():\n    return 200\n").unwrap();
            assert!(
                land_human_lens_detailed(lens.path(), &mut other, "human-local", "race y")
                    .unwrap()
                    .ok
            );
        }
        ket_lang::create_default_language_registry()
            .verify_polyglot_graph(graph, witnesses)
            .unwrap()
    })));

    let res = ws.call_tool("ket_land", &req).unwrap();
    assert_eq!(res["ok"], false, "{res}");
    assert_eq!(res["status"], "contention", "{res}");
    assert_eq!(res["reason"], "commit_contention", "{res}");
    assert_eq!(res["contention"]["initialFrontier"], "F0", "{res}");
    assert_eq!(res["contention"]["latestFrontier"], "F1", "{res}");
}

#[test]
fn standalone_flag_respects_active_daemon_owner_and_fails_closed_on_owner_transitions() {
    let fx = Fixture::new(&[("owned.py", "def owned():\n    return 1\n")]);
    let ws = fx.open().unwrap();
    let lens_a = tempfile::tempdir().unwrap();
    let lens_b = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens_a.path(), "F0").unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), "F0").unwrap();

    let shared = Arc::new(Mutex::new(ws));
    let mut daemon = KetHttpDaemon::start(Arc::clone(&shared), 0).unwrap();

    fs::write(
        lens_a.path().join("owned.py"),
        "def owned():\n    return 10\n",
    )
    .unwrap();
    let land_out = fx
        .ket_cmd()
        .args(["land", "--standalone", "--json"])
        .arg(lens_a.path())
        .arg("--src")
        .arg(&fx.root)
        .output()
        .unwrap();
    assert!(land_out.status.success(), "land failed: {land_out:?}");
    let land_json: Value = serde_json::from_slice(&land_out.stdout).unwrap();
    assert_eq!(land_json["ok"], true, "{land_json}");
    assert_eq!(land_json["frontier"], "F1", "{land_json}");
    assert_eq!(
        shared.lock().unwrap().repo.frontier_id(),
        "F1",
        "active daemon owner must have processed the land rather than being bypassed"
    );

    let sync_out = fx
        .ket_cmd()
        .args(["sync", "--standalone", "--local", "--json"])
        .arg(&fx.root)
        .arg(lens_b.path())
        .output()
        .unwrap();
    assert!(sync_out.status.success(), "sync failed: {sync_out:?}");
    let sync_json: Value = serde_json::from_slice(&sync_out.stdout).unwrap();
    assert_eq!(sync_json["ok"], true, "{sync_json}");
    assert_eq!(sync_json["frontier"], "F1", "{sync_json}");
    assert!(fs::read_to_string(lens_b.path().join("owned.py"))
        .unwrap()
        .contains("return 10"));

    let remote_dir = tempfile::tempdir().unwrap();
    let remote_sync_out = fx
        .ket_cmd()
        .args(["sync", "--standalone", "--json", "--remote"])
        .arg(remote_dir.path())
        .arg(&fx.root)
        .output()
        .unwrap();
    assert!(
        remote_sync_out.status.success(),
        "remote sync failed: {remote_sync_out:?}"
    );
    let remote_json: Value = serde_json::from_slice(&remote_sync_out.stdout).unwrap();
    assert_eq!(remote_json["frontier"], "F1", "{remote_json}");
    assert_eq!(remote_json["pushed_entries"], 1, "{remote_json}");

    daemon.stop();
    drop(daemon);
    drop(shared);

    fs::write(
        lens_a.path().join("owned.py"),
        "def owned():\n    return 20\n",
    )
    .unwrap();
    let daemon_lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(fx.root.join(".ket/daemon.lock"))
        .unwrap();
    daemon_lock.lock().unwrap();
    let _ = fs::remove_file(fx.root.join(".ket/daemon.json"));

    let blocked_land = fx
        .ket_cmd()
        .args(["land", "--standalone", "--json"])
        .arg(lens_a.path())
        .arg("--src")
        .arg(&fx.root)
        .output()
        .unwrap();
    assert_eq!(
        blocked_land.status.code(),
        Some(7),
        "broken active daemon.lock must fail closed with E_SERVICE_UNAVAILABLE: {blocked_land:?}"
    );

    let blocked_sync = fx
        .ket_cmd()
        .args(["sync", "--standalone", "--local", "--json"])
        .arg(&fx.root)
        .arg(lens_b.path())
        .output()
        .unwrap();
    assert_eq!(
        blocked_sync.status.code(),
        Some(7),
        "broken active daemon.lock must block sync with E_SERVICE_UNAVAILABLE: {blocked_sync:?}"
    );
    daemon_lock.unlock().unwrap();
    drop(daemon_lock);

    let start_lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(fx.root.join(".ket/daemon.start.lock"))
        .unwrap();
    start_lock.lock().unwrap();
    let starting_land = fx
        .ket_cmd()
        .args(["land", "--standalone", "--json"])
        .arg(lens_a.path())
        .arg("--src")
        .arg(&fx.root)
        .output()
        .unwrap();
    assert_eq!(
        starting_land.status.code(),
        Some(7),
        "active daemon.start.lock must fail closed with E_SERVICE_UNAVAILABLE: {starting_land:?}"
    );
    start_lock.unlock().unwrap();
    drop(start_lock);

    let reopened = fx.open().unwrap();
    assert_eq!(
        reopened.repo.frontier_id(),
        "F1",
        "failed owner transitions must not mutate store"
    );
    assert_eq!(reopened.log.entries.len(), 1);
    fsck(&fx.root, false, None).unwrap();
}
