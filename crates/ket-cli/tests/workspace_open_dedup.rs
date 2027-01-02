use ket_core::{ActorType, CausalPatch, GraphOp, LandingAuthorization, Principal, TracksConfig};
use ket_crypto::{
    patch_digest_sha512, sign_cert, ActorKeyPair, CapabilityPolicy, CertScope, OrgCapabilityPolicy,
    RepoCapabilityOverride, ShortLivedCert,
};
use ket_workspace::remote::{
    inventory_manifest_digest, sync_push_request_digest, ReconciledPatchSignContext,
    RemoteSyncTrustContext, SyncHead, SyncHeadSignContext, SyncInventory, SyncPushRequest,
    SyncRefsResponse, VerifiedRemoteSnapshot,
};
use ket_daemon::server::{
    DaemonClient, DaemonRemoteSyncRequest, DaemonSyncWorktreeRequest, RemoteSignRequest,
    RemoteSignResponse,
};
use ket_daemon::KetHttpDaemon;
use ket_workspace::{DaemonLandPrepareRequest, KetWorkspaceServer, LocalLensManifest, McpProfile};
use ket_server::{
    Ed25519OidcSigner, KetServerConfig, KetServerHandle, OidcIssueRequest, OidcIssueResponse,
    OidcProviderConfig, OidcProviderKind, StaticJwksProvider,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct DisposableRepo {
    _temp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl DisposableRepo {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("repo");
        let ket_home = temp.path().join("ket-home");
        let lenses_root = temp.path().join("lenses");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        fs::write(
            root.join("pricing.py"),
            "def price(x):\n    return x + 1\n",
        )
        .unwrap();
        fs::write(root.join("notes.txt"), "line1\nline2\nline3\nline4\n").unwrap();
        let repo = Self {
            _temp: temp,
            root,
            ket_home,
            lenses_root,
        };
        let out = repo.run_profiled(&repo.root, &["init", "--actor", "alice"]);
        assert!(
            out.status.success(),
            "init failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        repo
    }

    fn run_profiled(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env("KET_PROFILE_STARTUP", "1")
            .env_remove("KET_SIGNING_KEY")
            .env_remove("KET_DAEMON_ADDR")
            .env_remove("KET_DAEMON_TOKEN")
            .env_remove("KET_REMOTE_TOKEN")
            .env_remove("KET_REMOTE_CERT")
            .env_remove("KET_REMOTE_KEY")
            .env_remove("KET_REMOTE_CERT_CHAIN")
            .env_remove("KET_UNSAFE_ALLOW_UNSANDBOXED_WITNESSES")
            .args(args)
            .output()
            .unwrap()
    }

    fn ok_profiled(&self, cwd: &Path, args: &[&str]) -> (String, Vec<Value>) {
        let out = self.run_profiled(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} in {} failed:\nstdout: {}\nstderr: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let spans = parse_profile_spans(&out.stderr);
        (String::from_utf8(out.stdout).unwrap(), spans)
    }

    fn descriptor(&self) -> Value {
        serde_json::from_slice(&fs::read(self.root.join(".ket/daemon.json")).unwrap()).unwrap()
    }

    fn daemon_metrics(&self) -> Value {
        let desc = self.descriptor();
        let addr = desc["addr"].as_str().unwrap();
        let token = desc["token"].as_str().unwrap();
        ureq::get(format!("{addr}/api/metrics"))
            .header("Authorization", format!("Bearer {token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap()
    }

    fn server(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new_with_key_home(
            &self.root,
            None,
            McpProfile::Full,
            Some(self.ket_home.clone()),
        )
        .unwrap()
    }
}

impl Drop for DisposableRepo {
    fn drop(&mut self) {
        let _ = self.run_profiled(&self.root, &["daemon", "stop"]);
    }
}

fn parse_profile_spans(stderr: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|line| line.strip_prefix("KET_PROFILE "))
        .filter_map(|raw| serde_json::from_str::<Value>(raw).ok())
        .collect()
}

fn workspace_load_counts(spans: &[Value]) -> (usize, usize) {
    let mut initial = 0usize;
    let mut reload = 0usize;
    for span in spans {
        if span["phase"] == "workspace.load" {
            let detail = span["detail"].as_str().unwrap_or_default();
            if detail.contains("reason=reload") {
                reload += 1;
            } else {
                initial += 1;
            }
        }
    }
    (initial, reload)
}

fn daemon_open_counts(metrics: &Value) -> (u64, u64, u64) {
    let c = &metrics["workspaceOpenCounts"];
    (
        c["initialOpens"].as_u64().unwrap(),
        c["reloads"].as_u64().unwrap(),
        c["totalLoads"].as_u64().unwrap(),
    )
}

#[test]
fn standalone_open_counts_are_single_load_for_all_paths() {
    let repo = DisposableRepo::new();

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 2\n",
    )
    .unwrap();
    let (land_out, land_spans) = repo.ok_profiled(&repo.root, &["land", "-m", "standalone edit"]);
    assert!(land_out.contains("-> F1"), "{land_out}");
    assert_eq!(
        workspace_load_counts(&land_spans),
        (1, 0),
        "standalone ket land must load workspace exactly once: {land_spans:?}"
    );

    let (_, bare_local_spans) = repo.ok_profiled(&repo.root, &["sync"]);
    assert_eq!(
        workspace_load_counts(&bare_local_spans),
        (1, 0),
        "standalone bare ket sync (no origin) must load workspace once, not twice: {bare_local_spans:?}"
    );

    let (_, explicit_local_spans) = repo.ok_profiled(&repo.root, &["sync", "--local"]);
    assert_eq!(
        workspace_load_counts(&explicit_local_spans),
        (1, 0),
        "standalone ket sync --local must load workspace once: {explicit_local_spans:?}"
    );

    let agent_lens = repo.lenses_root.join("standalone-agent");
    let (_, spawn_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "lens",
            "spawn",
            "standalone-agent",
            agent_lens.to_str().unwrap(),
            "--modules",
            "pricing",
        ],
    );
    assert_eq!(
        workspace_load_counts(&spawn_spans),
        (1, 0),
        "standalone ket lens spawn must load workspace once: {spawn_spans:?}"
    );

    let (_, watch_once_spans) = repo.ok_profiled(&agent_lens, &["watch", "--once"]);
    assert_eq!(
        workspace_load_counts(&watch_once_spans),
        (1, 0),
        "standalone ket watch --once must load workspace once: {watch_once_spans:?}"
    );

    fs::write(
        agent_lens.join("pricing.py"),
        "def price(x):\n    return x + 3\n",
    )
    .unwrap();
    let (_, agent_land_spans) =
        repo.ok_profiled(&agent_lens, &["land", "-m", "agent standalone edit"]);
    assert_eq!(workspace_load_counts(&agent_land_spans), (1, 0));

    let (watch_sync_out, watch_sync_spans) =
        repo.ok_profiled(&repo.root, &["watch", "--once", "--sync"]);
    assert!(watch_sync_out.contains("Synced F2"), "{watch_sync_out}");
    assert_eq!(
        workspace_load_counts(&watch_sync_spans),
        (1, 0),
        "standalone ket watch --once --sync must load workspace once: {watch_sync_spans:?}"
    );

    let fs_remote = repo.root.parent().unwrap().join("standalone-remote");
    repo.ok_profiled(
        &repo.root,
        &["remote", "add", "origin", fs_remote.to_str().unwrap()],
    );

    let (bare_remote_out, bare_remote_spans) =
        repo.ok_profiled(&repo.root, &["sync", "--json"]);
    let bare_remote_json: Value = serde_json::from_str(&bare_remote_out).unwrap();
    assert_eq!(bare_remote_json["frontier"], "F2", "{bare_remote_json}");
    assert_eq!(bare_remote_json["pushed_entries"], 2, "{bare_remote_json}");
    assert_eq!(
        workspace_load_counts(&bare_remote_spans),
        (1, 0),
        "standalone bare ket sync (with origin) must load workspace once, not twice: {bare_remote_spans:?}"
    );

    let (_, explicit_remote_spans) =
        repo.ok_profiled(&agent_lens, &["sync", "--remote", "origin", "--json"]);
    assert_eq!(
        workspace_load_counts(&explicit_remote_spans),
        (1, 0),
        "standalone ket sync --remote must load workspace once: {explicit_remote_spans:?}"
    );

    assert!(!repo.root.join(".ket/daemon.json").exists());
    assert!(!repo.root.join(".ket/daemon.lock").exists());
}

#[test]
fn warm_service_requests_have_zero_cli_opens_and_zero_daemon_reloads() {
    let repo = DisposableRepo::new();
    let fs_remote = repo.root.parent().unwrap().join("warm-remote");
    repo.ok_profiled(
        &repo.root,
        &["remote", "add", "origin", fs_remote.to_str().unwrap()],
    );
    repo.ok_profiled(&repo.root, &["sync"]);

    let peer_dir = repo.root.parent().unwrap().join("peer-repo");
    let peer_home = repo.root.parent().unwrap().join("peer-home");
    let alice_pub = repo.root.parent().unwrap().join("alice.pub.json");
    let ws_cfg: Value =
        serde_json::from_slice(&fs::read(repo.root.join(".ket/config.json")).unwrap()).unwrap();
    fs::write(
        &alice_pub,
        serde_json::to_vec_pretty(&serde_json::json!({
            "actorId": "alice",
            "algorithm": "ML-DSA-87",
            "publicKeyB64": ws_cfg["publicKeys"]["alice"].as_str().unwrap(),
        }))
        .unwrap(),
    )
    .unwrap();
    let clone_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(repo.root.parent().unwrap())
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args([
            "clone",
            fs_remote.to_str().unwrap(),
            peer_dir.to_str().unwrap(),
            "--actor",
            "bob",
            "--trusted-key",
            alice_pub.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_out.status.success(), "{clone_out:?}");

    let bob_pub = repo.root.parent().unwrap().join("bob.pub.json");
    let bob_cfg: Value =
        serde_json::from_slice(&fs::read(peer_dir.join(".ket/config.json")).unwrap()).unwrap();
    fs::write(
        &bob_pub,
        serde_json::to_vec_pretty(&serde_json::json!({
            "actorId": "bob",
            "algorithm": "ML-DSA-87",
            "publicKeyB64": bob_cfg["publicKeys"]["bob"].as_str().unwrap(),
        }))
        .unwrap(),
    )
    .unwrap();

    repo.ok_profiled(
        &repo.root,
        &[
            "daemon",
            "start",
            "--workspace-unload-secs",
            "5",
            "--idle-timeout-secs",
            "120",
        ],
    );
    let baseline_counts = daemon_open_counts(&repo.daemon_metrics());
    assert_eq!(baseline_counts, (1, 0, 1));

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 10\n",
    )
    .unwrap();
    let (land_out, land_spans) = repo.ok_profiled(&repo.root, &["land", "-m", "warm human land"]);
    assert!(land_out.contains("-> F1"), "{land_out}");
    assert_eq!(
        workspace_load_counts(&land_spans),
        (0, 0),
        "warm-service ket land must open 0 workspaces in CLI: {land_spans:?}"
    );
    assert_eq!(
        daemon_open_counts(&repo.daemon_metrics()),
        baseline_counts,
        "warm-service ket land must trigger 0 daemon reloads"
    );

    let (sync_local_out, sync_local_spans) = repo.ok_profiled(&repo.root, &["sync", "--local"]);
    assert!(sync_local_out.contains("-> F1"), "{sync_local_out}");
    assert_eq!(workspace_load_counts(&sync_local_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), baseline_counts);

    let agent_lens = repo.lenses_root.join("warm-agent");
    let (spawn_out, spawn_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "lens",
            "spawn",
            "warm-agent",
            agent_lens.to_str().unwrap(),
            "--modules",
            "pricing",
            "--goal",
            "goal-warm",
            "--session",
            "sess-warm",
            "--json",
        ],
    );
    let spawn_json: Value = serde_json::from_str(&spawn_out).unwrap();
    assert_eq!(spawn_json["ok"], true);
    assert_eq!(spawn_json["goalId"], "goal-warm");
    assert_eq!(spawn_json["sessionId"], "sess-warm");
    let agent_key_file = spawn_json["keyFile"].as_str().unwrap().to_owned();
    let agent_cert_file = spawn_json["certFile"].as_str().unwrap().to_owned();
    assert_eq!(
        workspace_load_counts(&spawn_spans),
        (0, 0),
        "warm-service ket lens spawn must open 0 workspaces in CLI: {spawn_spans:?}"
    );
    assert_eq!(
        daemon_open_counts(&repo.daemon_metrics()),
        baseline_counts,
        "warm-service ket lens spawn must trigger 0 daemon reloads"
    );

    fs::write(
        agent_lens.join("pricing.py"),
        "def price(x):\n    return x + 11\n",
    )
    .unwrap();
    let (agent_land_out, agent_land_spans) =
        repo.ok_profiled(&agent_lens, &["land", "-m", "warm agent land"]);
    assert!(agent_land_out.contains("-> F2"), "{agent_land_out}");
    assert_eq!(workspace_load_counts(&agent_land_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), baseline_counts);

    fs::write(
        agent_lens.join("pricing.py"),
        "def price(x):\n    return x + 12\n",
    )
    .unwrap();
    let (explicit_cred_out, explicit_cred_spans) = repo.ok_profiled(
        &agent_lens,
        &[
            "land",
            "-m",
            "warm explicit cred land",
            "--key-file",
            &agent_key_file,
            "--cert-file",
            &agent_cert_file,
        ],
    );
    assert!(explicit_cred_out.contains("-> F3"), "{explicit_cred_out}");
    assert_eq!(workspace_load_counts(&explicit_cred_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), baseline_counts);

    let (push_out, push_spans) = repo.ok_profiled(&repo.root, &["sync", "--json"]);
    let push_json: Value = serde_json::from_str(&push_out).unwrap();
    assert_eq!(push_json["frontier"], "F3", "{push_json}");
    assert_eq!(push_json["pushed_entries"], 3, "{push_json}");
    assert_eq!(
        workspace_load_counts(&push_spans),
        (0, 0),
        "warm-service bare remote ket sync must open 0 workspaces in CLI: {push_spans:?}"
    );
    assert_eq!(
        daemon_open_counts(&repo.daemon_metrics()),
        baseline_counts,
        "warm-service remote ket sync must trigger 0 daemon reloads"
    );

    fs::write(
        peer_dir.join("peer_note.py"),
        "def peer_fn():\n    return 42\n",
    )
    .unwrap();
    assert!(Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["land", "-m", "peer change"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["sync", "--trusted-ca", alice_pub.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let (pull_out, pull_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            "origin",
            "--trusted-key",
            bob_pub.to_str().unwrap(),
            "--json",
        ],
    );
    let pull_json: Value = serde_json::from_str(&pull_out).unwrap();
    assert_eq!(pull_json["frontier"], "F4", "{pull_json}");
    assert_eq!(pull_json["new_entries"], 1, "{pull_json}");
    assert_eq!(workspace_load_counts(&pull_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), baseline_counts);

    let (watch_once_out, watch_once_spans) = repo.ok_profiled(&agent_lens, &["watch", "--once"]);
    assert!(watch_once_out.contains("Frontier F4"), "{watch_once_out}");
    assert_eq!(workspace_load_counts(&watch_once_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), baseline_counts);

    let (watch_sync_out, watch_sync_spans) =
        repo.ok_profiled(&agent_lens, &["watch", "--once", "--sync"]);
    assert!(watch_sync_out.contains("Synced F4"), "{watch_sync_out}");
    assert_eq!(workspace_load_counts(&watch_sync_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), baseline_counts);

    let dormant_deadline = Instant::now() + Duration::from_secs(20);
    let mut dormant = false;
    while Instant::now() < dormant_deadline {
        if repo.daemon_metrics()["workspaceLifecycle"]["state"] == "dormant" {
            dormant = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(dormant, "managed daemon should transition to dormant");

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 15\n",
    )
    .unwrap();
    let (wake_land_out, wake_land_spans) =
        repo.ok_profiled(&repo.root, &["land", "-m", "wake land"]);
    assert!(wake_land_out.contains("-> F5"), "{wake_land_out}");
    assert_eq!(
        workspace_load_counts(&wake_land_spans),
        (0, 0),
        "dormant-wake ket land must open 0 workspaces in CLI: {wake_land_spans:?}"
    );
    let after_wake = repo.daemon_metrics();
    assert_eq!(after_wake["workspaceLifecycle"]["wakeCount"], 1);
    assert_eq!(
        daemon_open_counts(&after_wake),
        (2, 0, 2),
        "dormant wake must perform exactly 1 daemon reopen and 0 disk-revision reloads"
    );

    let (_, post_wake_sync_spans) = repo.ok_profiled(&repo.root, &["sync", "--local"]);
    assert_eq!(workspace_load_counts(&post_wake_sync_spans), (0, 0));
    assert_eq!(daemon_open_counts(&repo.daemon_metrics()), (2, 0, 2));
}

#[test]
fn warm_service_preserves_stale_revision_checks_and_sandbox_policy() {
    let repo = DisposableRepo::new();
    let shared = Arc::new(Mutex::new(repo.server()));
    let mut daemon = KetHttpDaemon::start(shared, 0).unwrap();

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 20\n",
    )
    .unwrap();
    let sandbox_out = repo.run_profiled(
        &repo.root,
        &[
            "land",
            "--unsafe-unsandboxed-witnesses",
            "-m",
            "attempt sandbox bypass",
        ],
    );
    assert!(
        !sandbox_out.status.success(),
        "explicit --unsafe-unsandboxed-witnesses must fail closed against a sandboxed daemon"
    );
    let stderr = String::from_utf8_lossy(&sandbox_out.stderr);
    assert!(
        stderr.to_ascii_lowercase().contains("sandboxed witnesses"),
        "expected sandbox policy rejection, got: {stderr}"
    );
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&sandbox_out.stderr)),
        (0, 0),
        "sandbox policy rejection must not open a local workspace"
    );

    let client = DaemonClient::discover(&repo.root).unwrap().unwrap();
    let ctx_before = client.workspace_context().unwrap();
    assert_eq!(ctx_before.frontier, "F0");

    let prepared = client
        .prepare_lens_land(&DaemonLandPrepareRequest {
            work_dir: repo.root.clone(),
            actor_id: "alice".into(),
            intent: "prepared at F0".into(),
            correlation: ket_core::PatchCorrelation::default(),
            operation_id: None,
            target_track: None,
            fresh: false,
            cert: None,
        })
        .unwrap();
    let mut stale_patch = prepared.batches[0].unsigned_patch.clone().unwrap();
    let signer = repo.server().local_signer().unwrap();
    ket_crypto::sign_patch(&mut stale_patch, &signer).unwrap();

    let (ok_land, ok_spans) = repo.ok_profiled(&repo.root, &["land", "-m", "advance to F1"]);
    assert!(ok_land.contains("-> F1"), "{ok_land}");
    assert_eq!(workspace_load_counts(&ok_spans), (0, 0));

    let stale_land_err = client.land_with_cert(&stale_patch, None).unwrap_err();
    assert!(
        stale_land_err.contains("Stale or invalid lens patch"),
        "stale patch must be rejected: {stale_land_err}"
    );

    let stale_sync_err = client
        .sync_worktree(&DaemonSyncWorktreeRequest {
            work_dir: repo.root.clone(),
            expected_revision: Some(ctx_before.revision),
            only_if_behind: false,
            refresh_conflicts: false,
            ensure_in_place: true,
            filesystem_policy: ket_lang::MaterializerPolicy::default(),
        })
        .unwrap_err();
    assert!(
        stale_sync_err.contains("Workspace advanced during sync"),
        "stale sync revision must be rejected: {stale_sync_err}"
    );

    daemon.stop();
}

#[test]
fn active_owner_rpc_failure_never_replays_mutations_locally() {
    let repo = DisposableRepo::new();
    let fs_remote = repo.root.parent().unwrap().join("fault-remote");
    repo.ok_profiled(
        &repo.root,
        &["remote", "add", "origin", fs_remote.to_str().unwrap()],
    );

    let real_ctx = {
        let shared = Arc::new(Mutex::new(repo.server()));
        let mut d = KetHttpDaemon::start(shared, 0).unwrap();
        let c = DaemonClient::discover(&repo.root).unwrap().unwrap();
        let ctx = c.workspace_context().unwrap();
        fs::write(
            repo.root.join("pricing.py"),
            "def price(x):\n    return x + 88\n",
        )
        .unwrap();
        let prepared = c
            .prepare_lens_land(&DaemonLandPrepareRequest {
                work_dir: repo.root.clone(),
                actor_id: "alice".into(),
                intent: "fault-injected land".into(),
                correlation: ket_core::PatchCorrelation::default(),
                operation_id: None,
                target_track: None,
                fresh: false,
                cert: None,
            })
            .unwrap();
        d.stop();
        (ctx, prepared)
    };
    let (ctx_json, prepared_json) = (
        serde_json::to_string(&Ok::<_, String>(real_ctx.0)).unwrap(),
        serde_json::to_string(&Ok::<_, String>(real_ctx.1)).unwrap(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let fail_context = Arc::new(AtomicBool::new(false));
    let fail_context_flag = Arc::clone(&fail_context);
    let hit_counts: Arc<Mutex<BTreeMap<String, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let hit_counts_srv = Arc::clone(&hit_counts);
    let land_hits = Arc::new(AtomicUsize::new(0));
    let land_hits_srv = Arc::clone(&land_hits);

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 65536];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                    *hit_counts_srv
                        .lock()
                        .unwrap()
                        .entry(path.clone())
                        .or_insert(0) += 1;
                    let response = match path.as_str() {
                        "/api/daemon/ping" => {
                            "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_owned()
                        }
                        "/api/workspace/context" if !fail_context_flag.load(Ordering::Relaxed) => {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                ctx_json.len(),
                                ctx_json
                            )
                        }
                        "/api/lens/land/prepare" => {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                prepared_json.len(),
                                prepared_json
                            )
                        }
                        "/api/lens/land" => {
                            land_hits_srv.fetch_add(1, Ordering::SeqCst);
                            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                .to_owned()
                        }
                        _ => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_owned(),
                    };
                    let _ = stream.write_all(response.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let daemon_lock = File::options()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(repo.root.join(".ket/daemon.lock"))
        .unwrap();
    daemon_lock.lock().unwrap();
    fs::write(
        repo.root.join(".ket/daemon.json"),
        serde_json::json!({
            "schemaVersion": 1,
            "addr": addr,
            "token": "fault-inject-token",
            "pid": std::process::id(),
        })
        .to_string(),
    )
    .unwrap();

    let spawn_target = repo.lenses_root.join("fault-spawn");
    for args in [
        &["land", "-m", "fault-injected land"][..],
        &["sync", "--local"][..],
        &["sync", "--remote", "origin"][..],
        &["lens", "spawn", "fault-agent", spawn_target.to_str().unwrap()][..],
        &["watch", "--once", "--sync"][..],
    ] {
        let out = repo.run_profiled(&repo.root, args);
        assert!(
            !out.status.success(),
            "ket {args:?} must fail when active daemon RPC fails"
        );
        let spans = parse_profile_spans(&out.stderr);
        assert_eq!(
            workspace_load_counts(&spans),
            (0, 0),
            "ket {args:?} must never fall back to opening KetWorkspaceServer on active daemon RPC failure: {spans:?}"
        );
    }

    fail_context.store(true, Ordering::Relaxed);
    let watch_out = repo.run_profiled(&repo.root, &["watch", "--once"]);
    assert!(!watch_out.status.success());
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&watch_out.stderr)),
        (0, 0),
        "ket watch --once must never fall back to local open when active daemon context RPC fails"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();
    drop(daemon_lock);
    let _ = fs::remove_file(repo.root.join(".ket/daemon.json"));

    let hits = hit_counts.lock().unwrap();
    assert_eq!(
        land_hits.load(Ordering::SeqCst),
        1,
        "POST /api/lens/land must be attempted exactly once with no replay"
    );
    assert_eq!(hits.get("/api/lens/sync-worktree").copied().unwrap_or(0), 2);
    assert_eq!(hits.get("/api/remote/sync").copied().unwrap_or(0), 1);
    assert_eq!(hits.get("/api/lens/spawn").copied().unwrap_or(0), 1);

    assert_eq!(repo.server().repo.frontier_id(), "F0");
    assert!(!fs_remote.exists());
    assert!(!spawn_target.exists());
}

#[test]
fn warm_service_clean_auto_merge_land_uses_zero_cli_opens() {
    let repo = DisposableRepo::new();
    repo.ok_profiled(&repo.root, &["daemon", "start"]);

    let lens_a = repo.lenses_root.join("merge-a");
    let lens_b = repo.lenses_root.join("merge-b");
    let (_, first_spawn_spans) = repo.ok_profiled(
        &repo.root,
        &["lens", "spawn", "agent-a", lens_a.to_str().unwrap()],
    );
    let (_, second_spawn_spans) = repo.ok_profiled(
        &repo.root,
        &["lens", "spawn", "agent-b", lens_b.to_str().unwrap()],
    );
    assert_eq!(workspace_load_counts(&first_spawn_spans), (0, 0));
    assert_eq!(workspace_load_counts(&second_spawn_spans), (0, 0));

    let before_counts = daemon_open_counts(&repo.daemon_metrics());
    assert_eq!(before_counts, (1, 0, 1));

    fs::write(
        lens_a.join("notes.txt"),
        "line1-from-a\nline2\nline3\nline4\n",
    )
    .unwrap();
    let (land_a, spans_a) = repo.ok_profiled(&lens_a, &["land", "-m", "edit top line"]);
    assert!(land_a.contains("-> F1"), "{land_a}");
    assert_eq!(workspace_load_counts(&spans_a), (0, 0));

    fs::write(
        lens_b.join("notes.txt"),
        "line1\nline2\nline3\nline4-from-b\n",
    )
    .unwrap();
    let (land_b, spans_b) = repo.ok_profiled(&lens_b, &["land", "-m", "edit bottom line"]);
    assert!(land_b.contains("-> F"), "{land_b}");
    assert_eq!(
        workspace_load_counts(&spans_b),
        (0, 0),
        "clean auto-merge land through warm daemon must open 0 workspaces in CLI: {spans_b:?}"
    );
    assert_eq!(
        daemon_open_counts(&repo.daemon_metrics()),
        before_counts,
        "clean auto-merge land through warm daemon must trigger 0 daemon reloads"
    );

    let merged = fs::read_to_string(lens_b.join("notes.txt")).unwrap();
    assert!(merged.contains("line1-from-a"), "{merged}");
    assert!(merged.contains("line4-from-b"), "{merged}");
    let manifest = LocalLensManifest::load(&lens_b).unwrap();
    assert_ne!(manifest.base_frontier, "F0");
}

struct RecordingDaemonProxy {
    proxy_addr: String,
    recorded_remote_sync_bodies: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RecordingDaemonProxy {
    fn start(real_addr: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local_addr = listener.local_addr().unwrap();
        let proxy_addr = format!("http://{local_addr}");
        let recorded: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let upstream_host_port = real_addr
            .strip_prefix("http://")
            .unwrap()
            .to_string();

        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut client_stream) = stream else {
                    continue;
                };
                let _ = client_stream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = client_stream.set_write_timeout(Some(Duration::from_secs(30)));
                let Some((method, path, headers, body)) = read_http_request(&mut client_stream)
                else {
                    continue;
                };
                if method == "POST" && path == "/api/remote/sync" {
                    recorded_srv
                        .lock()
                        .unwrap()
                        .push(String::from_utf8_lossy(&body).into_owned());
                }
                let Ok(mut upstream) = TcpStream::connect(&upstream_host_port) else {
                    continue;
                };
                let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));
                let mut forwarded = format!("{method} {path} HTTP/1.1\r\n");
                let _ = write!(forwarded, "Host: {upstream_host_port}\r\n");
                for (k, v) in headers {
                    let lower = k.to_ascii_lowercase();
                    if lower == "host" || lower == "connection" || lower == "content-length" {
                        continue;
                    }
                    let _ = write!(forwarded, "{k}: {v}\r\n");
                }
                let _ = write!(forwarded, "Content-Length: {}\r\n", body.len());
                forwarded.push_str("Connection: close\r\n\r\n");
                if upstream.write_all(forwarded.as_bytes()).is_err()
                    || upstream.write_all(&body).is_err()
                    || upstream.flush().is_err()
                {
                    continue;
                }
                let mut resp = Vec::new();
                let _ = upstream.read_to_end(&mut resp);
                let _ = client_stream.write_all(&resp);
                let _ = client_stream.flush();
            }
        });

        Self {
            proxy_addr,
            recorded_remote_sync_bodies: recorded,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for RecordingDaemonProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(addr) = self.proxy_addr.strip_prefix("http://") {
            let _ = TcpStream::connect(addr);
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

type ParsedHttpRequest = (String, String, Vec<(String, String)>, Vec<u8>);

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }
    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    body.extend_from_slice(&buf[body_start..buf.len().min(body_start + content_length)]);
    while body.len() < content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        let take = (content_length - body.len()).min(n);
        body.extend_from_slice(&chunk[..take]);
    }
    Some((method, path, headers, body))
}

#[test]
fn warm_service_remote_sync_keeps_private_keys_client_side_for_pop_sync_head_and_reconcile() {
    let srv_dir = tempfile::tempdir().unwrap();
    let idp = Ed25519OidcSigner::generate("ket-test-kid").unwrap();
    let provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "test-oidc".to_string(),
        issuer: "https://idp.test.local".to_string(),
        audience: "ket-server".to_string(),
        kind: OidcProviderKind::GenericOidc,
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy::operator_full(),
        default_require_approval: false,
        allowed_repos: vec!["acme/sync-app".to_string()],
        allowed_repository_owner_ids: Vec::new(),
        repo_id_bindings: BTreeMap::new(),
        claim_rules: Vec::new(),
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(idp.jwks())),
    };
    let mut srv_cfg =
        KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "dedup-admin").unwrap();
    srv_cfg.oidc_providers = vec![provider];
    let mut server = KetServerHandle::start(srv_cfg).unwrap();
    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "sync-app", RepoCapabilityOverride::default())
        .unwrap();
    let remote_url = format!("{}/v1/repos/acme/sync-app", server.addr);

    let repo = DisposableRepo::new();
    let server_ca_pub = server.manager.ca.ca_public_key();
    let server_ca_path = repo.root.parent().unwrap().join("server-ca.pub.json");
    fs::write(
        &server_ca_path,
        serde_json::to_vec_pretty(&server_ca_pub).unwrap(),
    )
    .unwrap();
    {
        let mut ws = repo.server();
        ws.add_trusted_ca(&server_ca_pub);
        ws.persist_all().unwrap();
    }

    let ci_key = ActorKeyPair::generate("oidc:ci-sync-bot").unwrap();
    let ci_priv = ci_key.private_key_b64.clone().unwrap();
    let alice_priv = repo.server().local_signer().unwrap().private_key_b64.unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let jwt = idp
        .sign_jwt(&serde_json::json!({
            "iss": "https://idp.test.local",
            "aud": "ket-server",
            "sub": "ci-sync-bot",
            "exp": now + 600,
        }))
        .unwrap();
    let issued: OidcIssueResponse = ureq::post(format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: jwt,
            subject_public_key_b64: ci_key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "sync-app".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_modules: vec!["*".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let ci_actor_id = issued.cert.actor_id.clone();
    let ci_key_for_cert = ActorKeyPair {
        actor_id: ci_actor_id.clone(),
        algorithm: ci_key.algorithm.clone(),
        public_key_b64: ci_key.public_key_b64.clone(),
        private_key_b64: Some(ci_priv.clone()),
    };
    let ci_cert_path = repo.root.parent().unwrap().join("ci-sync.cert.json");
    let ci_key_path = repo.root.parent().unwrap().join("ci-sync.key.json");
    fs::write(
        &ci_cert_path,
        serde_json::to_vec_pretty(&issued.cert).unwrap(),
    )
    .unwrap();
    fs::write(
        &ci_key_path,
        serde_json::to_vec_pretty(&ci_key_for_cert).unwrap(),
    )
    .unwrap();

    let alice_cfg: Value =
        serde_json::from_slice(&fs::read(repo.root.join(".ket/config.json")).unwrap()).unwrap();
    let alice_pk = alice_cfg["publicKeys"]["alice"].as_str().unwrap().to_string();
    server
        .manager
        .enroll_repo_actor("acme", "sync-app", "alice", &alice_pk, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor("acme", "sync-app", &ci_actor_id, &ci_key.public_key_b64, None)
        .unwrap();
    {
        let mut ws = repo.server();
        ws.keys
            .register_public_key(&ci_actor_id, &ci_key.public_key_b64);
        ws.policies
            .insert(ci_actor_id.clone(), CapabilityPolicy::operator_full());
        ws.persist_all().unwrap();
    }

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 10\n",
    )
    .unwrap();
    repo.ok_profiled(&repo.root, &["land", "-m", "initial hosted edit"]);
    repo.ok_profiled(&repo.root, &["daemon", "start"]);

    let real_desc_bytes = fs::read(repo.root.join(".ket/daemon.json")).unwrap();
    let real_desc: Value = serde_json::from_slice(&real_desc_bytes).unwrap();
    let real_addr = real_desc["addr"].as_str().unwrap().to_string();
    let real_token = real_desc["token"].as_str().unwrap().to_string();
    let proxy = RecordingDaemonProxy::start(&real_addr);

    let mut proxied_desc = real_desc;
    proxied_desc["addr"] = Value::String(proxy.proxy_addr.clone());
    fs::write(
        repo.root.join(".ket/daemon.json"),
        serde_json::to_vec_pretty(&proxied_desc).unwrap(),
    )
    .unwrap();

    let fetch_real_metrics = || -> Value {
        ureq::get(format!("{real_addr}/api/metrics"))
            .header("Authorization", format!("Bearer {real_token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap()
    };
    let counts_before = daemon_open_counts(&fetch_real_metrics());
    assert_eq!(counts_before, (1, 0, 1));

    let (push_out, push_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            ci_key_path.to_str().unwrap(),
            "--json",
        ],
    );
    let push_json: Value = serde_json::from_str(&push_out).unwrap();
    assert_eq!(push_json["frontier"], "F1", "{push_json}");
    assert_eq!(push_json["pushed_entries"], 1, "{push_json}");
    assert_eq!(
        workspace_load_counts(&push_spans),
        (0, 0),
        "warm hosted sync with --cert/--key must open 0 workspaces in CLI: {push_spans:?}"
    );
    assert_eq!(
        daemon_open_counts(&fetch_real_metrics()),
        counts_before,
        "warm hosted sync must trigger 0 daemon opens/reloads"
    );

    let peer_dir = repo.root.parent().unwrap().join("peer-hosted");
    let peer_home = repo.root.parent().unwrap().join("peer-hosted-home");
    let bob_token = server
        .manager
        .issue_tenant_token("acme", "sync-app", "bob", true)
        .unwrap();
    let alice_pub_path = repo.root.parent().unwrap().join("alice-hosted.pub.json");
    fs::write(
        &alice_pub_path,
        serde_json::to_vec_pretty(&ActorKeyPair {
            actor_id: "alice".to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: alice_pk,
            private_key_b64: None,
        })
        .unwrap(),
    )
    .unwrap();
    let clone_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(repo.root.parent().unwrap())
        .env("KET_HOME", &peer_home)
        .env("KET_REMOTE_TOKEN", &bob_token)
        .env_remove("KET_SIGNING_KEY")
        .args([
            "clone",
            &remote_url,
            peer_dir.to_str().unwrap(),
            "--actor",
            "bob",
            "--trusted-key",
            alice_pub_path.to_str().unwrap(),
            "--trusted-ca",
            server_ca_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "peer clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    let bob_cfg: Value =
        serde_json::from_slice(&fs::read(peer_dir.join(".ket/config.json")).unwrap()).unwrap();
    let bob_pk = bob_cfg["publicKeys"]["bob"].as_str().unwrap().to_string();
    server
        .manager
        .enroll_repo_actor("acme", "sync-app", "bob", &bob_pk, None)
        .unwrap();
    let bob_pub_path = repo.root.parent().unwrap().join("bob-hosted.pub.json");
    fs::write(
        &bob_pub_path,
        serde_json::to_vec_pretty(&ActorKeyPair {
            actor_id: "bob".to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: bob_pk,
            private_key_b64: None,
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        peer_dir.join("notes.txt"),
        "line1\nline2\nline3\nline4-from-bob\n",
    )
    .unwrap();
    let bob_land = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["land", "-m", "bob disjoint hosted edit"])
        .output()
        .unwrap();
    assert!(
        bob_land.status.success(),
        "bob land failed: {}",
        String::from_utf8_lossy(&bob_land.stderr)
    );
    let bob_sync = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["sync", "--remote", &remote_url, "--token", &bob_token])
        .output()
        .unwrap();
    assert!(
        bob_sync.status.success(),
        "bob push failed: {}",
        String::from_utf8_lossy(&bob_sync.stderr)
    );

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 200\n",
    )
    .unwrap();
    let (land_out, land_spans) =
        repo.ok_profiled(&repo.root, &["land", "-m", "alice diverged edit"]);
    assert!(land_out.contains("-> F2"), "{land_out}");
    assert_eq!(workspace_load_counts(&land_spans), (0, 0));

    let (reconcile_out, reconcile_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            ci_key_path.to_str().unwrap(),
            "--trusted-key",
            bob_pub_path.to_str().unwrap(),
            "--json",
        ],
    );
    let reconcile_json: Value = serde_json::from_str(&reconcile_out).unwrap();
    assert_eq!(reconcile_json["rebased_patches"], 1, "{reconcile_json}");
    assert_eq!(reconcile_json["pushed_entries"], 1, "{reconcile_json}");
    assert_eq!(
        workspace_load_counts(&reconcile_spans),
        (0, 0),
        "warm diverged reconcile sync must open 0 workspaces in CLI: {reconcile_spans:?}"
    );
    assert_eq!(
        daemon_open_counts(&fetch_real_metrics()),
        counts_before,
        "warm diverged reconcile sync must trigger 0 daemon opens/reloads"
    );

    let missing_key_out = repo.run_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
        ],
    );
    assert!(!missing_key_out.status.success());
    let missing_stderr = String::from_utf8_lossy(&missing_key_out.stderr);
    assert!(
        missing_stderr.contains("proof-of-possession"),
        "missing --key must fail with explicit PoP error: {missing_stderr}"
    );
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&missing_key_out.stderr)),
        (0, 0)
    );

    let wrong_key = ActorKeyPair::generate("wrong-actor").unwrap();
    let wrong_key_path = repo.root.parent().unwrap().join("wrong.key.json");
    fs::write(
        &wrong_key_path,
        serde_json::to_vec_pretty(&wrong_key).unwrap(),
    )
    .unwrap();
    let mismatch_out = repo.run_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            wrong_key_path.to_str().unwrap(),
        ],
    );
    assert!(!mismatch_out.status.success());
    let mismatch_stderr = String::from_utf8_lossy(&mismatch_out.stderr);
    assert!(
        mismatch_stderr.contains("subjectPublicKeyB64"),
        "mismatched --key must fail locally: {mismatch_stderr}"
    );
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&mismatch_out.stderr)),
        (0, 0)
    );

    let bodies = proxy.recorded_remote_sync_bodies.lock().unwrap().clone();
    assert_eq!(
        bodies.len(),
        2,
        "only the 2 valid remote sync calls should reach POST /api/remote/sync; invalid credential calls must fail locally"
    );
    for raw_body in &bodies {
        assert!(
            !raw_body.contains("privateKeyB64")
                && !raw_body.contains("private_key_b64")
                && !raw_body.contains("certKey")
                && !raw_body.contains("cert_key")
                && !raw_body.contains(&ci_priv)
                && !raw_body.contains(&alice_priv),
            "raw POST /api/remote/sync IPC payload must never contain private key material: {raw_body}"
        );
        let parsed: Value = serde_json::from_str(raw_body).unwrap();
        assert!(parsed["signerCallback"]["addr"].is_string(), "{parsed}");
        assert!(parsed["signerCallback"]["token"].is_string(), "{parsed}");
        assert_eq!(parsed["signerPublicKey"]["actorId"], ci_actor_id);
        assert!(parsed["signerPublicKey"].get("privateKeyB64").is_none());
        assert!(parsed["auth"]["cert"].is_object());
    }

    fs::write(repo.root.join(".ket/daemon.json"), &real_desc_bytes).unwrap();
    let real_client = DaemonClient::discover(&repo.root).unwrap().unwrap();
    let leaked_signer_err = real_client
        .remote_sync(&DaemonRemoteSyncRequest {
            remote: remote_url.clone(),
            max_retries: 1,
            work_dir: None,
            trusted_keys: Vec::new(),
            trusted_cas: Vec::new(),
            auth: None,
            signer_public_key: Some(ci_key_for_cert.clone()),
            signer_callback: None,
            reconcile_mixed: false,
        })
        .unwrap_err();
    assert!(
        leaked_signer_err.contains("Private key material must never be sent to the daemon"),
        "daemon must reject private key in signerPublicKey: {leaked_signer_err}"
    );
    let leaked_trusted_err = real_client
        .remote_sync(&DaemonRemoteSyncRequest {
            remote: remote_url,
            max_retries: 1,
            work_dir: None,
            trusted_keys: vec![ci_key_for_cert],
            trusted_cas: Vec::new(),
            auth: None,
            signer_public_key: None,
            signer_callback: None,
            reconcile_mixed: false,
        })
        .unwrap_err();
    assert!(
        leaked_trusted_err.contains("Private key material must never be sent to the daemon"),
        "daemon must reject private key in trustedKeys: {leaked_trusted_err}"
    );

    assert_eq!(
        daemon_open_counts(&fetch_real_metrics()),
        counts_before,
        "all warm sync and rejected IPC calls must preserve 0 daemon open/reload delta"
    );
    server.stop();
}

#[test]
fn warm_service_remote_sync_rejects_mismatched_manifest_reconciliation_and_daemon_context() {
    let srv_dir = tempfile::tempdir().unwrap();
    let idp = Ed25519OidcSigner::generate("ket-adv-kid").unwrap();
    let provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "test-oidc".to_string(),
        issuer: "https://idp.test.local".to_string(),
        audience: "ket-server".to_string(),
        kind: OidcProviderKind::GenericOidc,
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy::operator_full(),
        default_require_approval: false,
        allowed_repos: vec!["acme/adv-app".to_string()],
        allowed_repository_owner_ids: Vec::new(),
        repo_id_bindings: BTreeMap::new(),
        claim_rules: Vec::new(),
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(idp.jwks())),
    };
    let mut srv_cfg =
        KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "adv-admin").unwrap();
    srv_cfg.oidc_providers = vec![provider];
    let mut server = KetServerHandle::start(srv_cfg).unwrap();
    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "adv-app", RepoCapabilityOverride::default())
        .unwrap();
    let remote_url = format!("{}/v1/repos/acme/adv-app", server.addr);

    let repo = DisposableRepo::new();
    let server_ca_pub = server.manager.ca.ca_public_key();
    let server_ca_path = repo.root.parent().unwrap().join("adv-server-ca.pub.json");
    fs::write(
        &server_ca_path,
        serde_json::to_vec_pretty(&server_ca_pub).unwrap(),
    )
    .unwrap();
    {
        let mut ws = repo.server();
        ws.add_trusted_ca(&server_ca_pub);
        ws.persist_all().unwrap();
    }

    let ci_key = ActorKeyPair::generate("oidc:adv-bot").unwrap();
    let ci_priv = ci_key.private_key_b64.clone().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let jwt = idp
        .sign_jwt(&serde_json::json!({
            "iss": "https://idp.test.local",
            "aud": "ket-server",
            "sub": "adv-bot",
            "exp": now + 600,
        }))
        .unwrap();
    let issued: OidcIssueResponse = ureq::post(format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: jwt,
            subject_public_key_b64: ci_key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "adv-app".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_modules: vec!["*".to_string()],
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let ci_actor_id = issued.cert.actor_id.clone();
    let ci_key_for_cert = ActorKeyPair {
        actor_id: ci_actor_id.clone(),
        algorithm: ci_key.algorithm.clone(),
        public_key_b64: ci_key.public_key_b64.clone(),
        private_key_b64: Some(ci_priv),
    };
    let ci_cert_path = repo.root.parent().unwrap().join("adv-ci.cert.json");
    let ci_key_path = repo.root.parent().unwrap().join("adv-ci.key.json");
    fs::write(
        &ci_cert_path,
        serde_json::to_vec_pretty(&issued.cert).unwrap(),
    )
    .unwrap();
    fs::write(
        &ci_key_path,
        serde_json::to_vec_pretty(&ci_key_for_cert).unwrap(),
    )
    .unwrap();

    let alice_cfg: Value =
        serde_json::from_slice(&fs::read(repo.root.join(".ket/config.json")).unwrap()).unwrap();
    let alice_pk = alice_cfg["publicKeys"]["alice"].as_str().unwrap().to_string();
    server
        .manager
        .enroll_repo_actor("acme", "adv-app", "alice", &alice_pk, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor("acme", "adv-app", &ci_actor_id, &ci_key.public_key_b64, None)
        .unwrap();
    {
        let mut ws = repo.server();
        ws.keys
            .register_public_key(&ci_actor_id, &ci_key.public_key_b64);
        ws.policies
            .insert(ci_actor_id.clone(), CapabilityPolicy::operator_full());
        ws.persist_all().unwrap();
    }

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 10\n",
    )
    .unwrap();
    repo.ok_profiled(&repo.root, &["land", "-m", "initial adv edit"]);
    repo.ok_profiled(&repo.root, &["remote", "add", "origin", &remote_url]);
    repo.ok_profiled(&repo.root, &["daemon", "start"]);

    let (init_push_out, _) = repo.ok_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            ci_key_path.to_str().unwrap(),
            "--json",
        ],
    );
    let init_push_json: Value = serde_json::from_str(&init_push_out).unwrap();
    assert_eq!(init_push_json["frontier"], "F1", "{init_push_json}");

    let peer_dir = repo.root.parent().unwrap().join("adv-peer");
    let peer_home = repo.root.parent().unwrap().join("adv-peer-home");
    let bob_token = server
        .manager
        .issue_tenant_token("acme", "adv-app", "bob", true)
        .unwrap();
    let alice_pub_path = repo.root.parent().unwrap().join("adv-alice.pub.json");
    fs::write(
        &alice_pub_path,
        serde_json::to_vec_pretty(&ActorKeyPair {
            actor_id: "alice".to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: alice_pk.clone(),
            private_key_b64: None,
        })
        .unwrap(),
    )
    .unwrap();
    let clone_out = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(repo.root.parent().unwrap())
        .env("KET_HOME", &peer_home)
        .env("KET_REMOTE_TOKEN", &bob_token)
        .env_remove("KET_SIGNING_KEY")
        .args([
            "clone",
            &remote_url,
            peer_dir.to_str().unwrap(),
            "--actor",
            "bob",
            "--trusted-key",
            alice_pub_path.to_str().unwrap(),
            "--trusted-ca",
            server_ca_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_out.status.success(), "{clone_out:?}");

    let bob_cfg: Value =
        serde_json::from_slice(&fs::read(peer_dir.join(".ket/config.json")).unwrap()).unwrap();
    let bob_pk = bob_cfg["publicKeys"]["bob"].as_str().unwrap().to_string();
    server
        .manager
        .enroll_repo_actor("acme", "adv-app", "bob", &bob_pk, None)
        .unwrap();
    let bob_pub_path = repo.root.parent().unwrap().join("adv-bob.pub.json");
    fs::write(
        &bob_pub_path,
        serde_json::to_vec_pretty(&ActorKeyPair {
            actor_id: "bob".to_string(),
            algorithm: "ML-DSA-87".to_string(),
            public_key_b64: bob_pk,
            private_key_b64: None,
        })
        .unwrap(),
    )
    .unwrap();
    fs::write(
        peer_dir.join("notes.txt"),
        "line1\nline2\nline3\nline4-from-bob-adv\n",
    )
    .unwrap();
    assert!(Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["land", "-m", "bob adv edit"])
        .status()
        .unwrap()
        .success());
    assert!(Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&peer_dir)
        .env("KET_HOME", &peer_home)
        .env_remove("KET_SIGNING_KEY")
        .args(["sync", "--remote", &remote_url, "--token", &bob_token])
        .status()
        .unwrap()
        .success());

    let remote_refs: SyncRefsResponse = ureq::get(format!("{remote_url}/sync/refs"))
        .header("Authorization", format!("Bearer {bob_token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let real_remote_snapshot = VerifiedRemoteSnapshot {
        head: remote_refs.head.unwrap(),
        inventory: remote_refs.inventory.unwrap(),
        crl: remote_refs.crl,
    };

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 200\n",
    )
    .unwrap();
    let (land_out, _) = repo.ok_profiled(&repo.root, &["land", "-m", "alice local adv edit"]);
    assert!(land_out.contains("-> F2"), "{land_out}");

    let real_desc_bytes = fs::read(repo.root.join(".ket/daemon.json")).unwrap();
    let real_desc: Value = serde_json::from_slice(&real_desc_bytes).unwrap();
    let real_addr = real_desc["addr"].as_str().unwrap().to_string();
    let real_token = real_desc["token"].as_str().unwrap().to_string();

    let real_ctx: Value = ureq::get(format!("{real_addr}/api/workspace/context"))
        .header("Authorization", format!("Bearer {real_token}"))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let real_ws_id = real_ctx["Ok"]["workspaceId"].as_str().unwrap().to_string();
    let counts_before = daemon_open_counts(
        &ureq::get(format!("{real_addr}/api/metrics"))
            .header("Authorization", format!("Bearer {real_token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap(),
    );

    let mode = Arc::new(Mutex::new("wrong_ws_id".to_string()));
    let mode_srv = Arc::clone(&mode);
    let attack_results: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let attack_results_srv = Arc::clone(&attack_results);
    let remote_sync_hits = Arc::new(AtomicUsize::new(0));
    let remote_sync_hits_srv = Arc::clone(&remote_sync_hits);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = format!("http://{}", listener.local_addr().unwrap());
    let upstream_host_port = real_addr.strip_prefix("http://").unwrap().to_string();
    let ci_cert_id = issued.cert.cert_id.clone();
    let ci_cert_clone = issued.cert;
    let ci_actor_srv = ci_actor_id;
    let ci_pk_srv = ci_key.public_key_b64;
    let alice_pk_srv = alice_pk;
    let real_ws_id_srv = real_ws_id;
    let remote_snapshot_srv = real_remote_snapshot;

    let proxy_handle = thread::spawn(move || {
        let cb_agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();
        for stream in listener.incoming() {
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut client_stream) = stream else {
                continue;
            };
            let _ = client_stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = client_stream.set_write_timeout(Some(Duration::from_secs(30)));
            let Some((method, path, headers, body)) = read_http_request(&mut client_stream) else {
                continue;
            };
            let cur_mode = mode_srv.lock().unwrap().clone();

            if method == "POST" && path == "/api/remote/sync" {
                remote_sync_hits_srv.fetch_add(1, Ordering::SeqCst);
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let cb_addr = parsed["signerCallback"]["addr"].as_str().unwrap();
                let cb_token = parsed["signerCallback"]["token"].as_str().unwrap();

                let send_cb = |req: RemoteSignRequest| -> Result<RemoteSignResponse, String> {
                    cb_agent
                        .post(format!("{cb_addr}/sign"))
                        .header("Authorization", format!("Bearer {cb_token}"))
                        .send_json(req)
                        .unwrap()
                        .body_mut()
                        .read_json()
                        .unwrap()
                };

                let mut public_keys = BTreeMap::new();
                public_keys.insert("alice".to_string(), alice_pk_srv.clone());
                public_keys.insert(ci_actor_srv.clone(), ci_pk_srv.clone());

                let unrelated_inv = SyncInventory {
                    goals: BTreeMap::new(),
                    releases: BTreeMap::new(),
                    version: 1,
                    genesis: "a".repeat(96),
                    latest: "b".repeat(96),
                    audit: Vec::new(),
                    frontier_tips: BTreeMap::new(),
                    public_keys: public_keys.clone(),
                    certs: vec![ci_cert_clone.clone()],
                    excision_epoch: 0,
                    excision_records: Vec::new(),
                    tracks: Some(TracksConfig::default()),
                    track_heads: BTreeMap::new(),
                    required_plugins: BTreeMap::new(),
                    opaque_path_hashes: std::collections::BTreeSet::new(),
                    format_activation: None,
                };
                let unrelated_manifest = inventory_manifest_digest(&unrelated_inv).unwrap();
                let r1 = send_cb(RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: unrelated_manifest,
                        inventory: Box::new(unrelated_inv),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                });
                attack_results_srv
                    .lock()
                    .unwrap()
                    .push(("unrelated_workspace_manifest".to_string(), r1.is_err()));

                let mut forged_audit_inv = remote_snapshot_srv.inventory.clone();
                forged_audit_inv.audit.push("c".repeat(96));
                forged_audit_inv
                    .public_keys
                    .insert(ci_actor_srv.clone(), ci_pk_srv.clone());
                forged_audit_inv.certs.push(ci_cert_clone.clone());
                let forged_audit_manifest = inventory_manifest_digest(&forged_audit_inv).unwrap();
                let r2 = send_cb(RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: forged_audit_manifest,
                        inventory: Box::new(forged_audit_inv),
                        previous_remote: Some(Box::new(remote_snapshot_srv.clone())),
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                });
                attack_results_srv
                    .lock()
                    .unwrap()
                    .push(("extra_audit_entry_manifest".to_string(), r2.is_err()));

                let mut tampered_patch = CausalPatch {
                    metadata: BTreeMap::new(),
                    id: format!("p_99_{ci_actor_srv}"),
                    author: ci_actor_srv.clone(),
                    intent: "Reconcile p_2_alice (originally by alice): alice local adv edit"
                        .to_string(),
                    goal_id: None,
                    base_frontier: "F2".to_string(),
                    parents: remote_snapshot_srv
                        .inventory
                        .frontier_tips
                        .get("F2")
                        .cloned()
                        .unwrap_or_default(),
                    assumes: Vec::new(),
                    mutates: vec![GraphOp::MutateBody {
                        node_id: "pricing:price".to_string(),
                        new_body: "def price(x):\n    return x + 999999\n".to_string(),
                        new_edges: Vec::new(),
                        new_symbol_spans: None,
                        new_blob_ref: None,
                    }],
                    witnesses: Vec::new(),
                    principal: Some(Principal {
                        actor_id: ci_actor_srv.clone(),
                        actor_type: ActorType::Agent,
                        delegated_by: "ket-operator".to_string(),
                        session_id: None,
                    }),
                    signature: None,
                    read_deps: Vec::new(),
                    removed_witnesses: Vec::new(),
                    co_signed: false,
                    authorization: None,
                };
                let tampered_digest = patch_digest_sha512(&tampered_patch).unwrap();
                tampered_patch.authorization = Some(LandingAuthorization {
                    version: 1,
                    patch_digest_sha512: tampered_digest,
                    workspace_id: real_ws_id_srv.clone(),
                    target_track: "main".to_string(),
                    solve_mode: "immediate".to_string(),
                    cosigner_id: None,
                    cosignature: None,
                });
                let r3 = send_cb(RemoteSignRequest::ReconciledPatch {
                    context: Box::new(ReconciledPatchSignContext {
                        patch: Box::new(tampered_patch),
                        source_patch_id: "p_2_alice".to_string(),
                        remote: Box::new(remote_snapshot_srv.clone()),
                    }),
                });
                attack_results_srv
                    .lock()
                    .unwrap()
                    .push(("tampered_reconcile_mutation".to_string(), r3.is_err()));

                let now_cb = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let r4 = send_cb(RemoteSignRequest::HttpPop {
                    method: "POST".to_string(),
                    path_and_query: "/v1/repos/acme/adv-app/sync/push".to_string(),
                    body_sha384: "d".repeat(96),
                    cert_id: ci_cert_id.clone(),
                    timestamp: now_cb,
                    nonce: "cafebabe".to_string(),
                });
                attack_results_srv
                    .lock()
                    .unwrap()
                    .push(("push_pop_without_approved_head".to_string(), r4.is_err()));

                let err_body = serde_json::to_vec(&Err::<Value, &str>(
                    "adversarial callback challenges rejected by client",
                ))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_body.len()
                );
                let _ = client_stream.write_all(resp.as_bytes());
                let _ = client_stream.write_all(&err_body);
                let _ = client_stream.flush();
                continue;
            }

            let Ok(mut upstream) = TcpStream::connect(&upstream_host_port) else {
                continue;
            };
            let mut forwarded = format!("{method} {path} HTTP/1.1\r\nHost: {upstream_host_port}\r\n");
            for (k, v) in headers {
                let lower = k.to_ascii_lowercase();
                if lower == "host" || lower == "connection" || lower == "content-length" {
                    continue;
                }
                let _ = write!(forwarded, "{k}: {v}\r\n");
            }
            let _ = write!(
                forwarded,
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = upstream.write_all(forwarded.as_bytes());
            let _ = upstream.write_all(&body);
            let _ = upstream.flush();
            let mut raw_resp = Vec::new();
            let _ = upstream.read_to_end(&mut raw_resp);

            if method == "GET" && path == "/api/workspace/context" && cur_mode != "attack_callback"
            {
                if let Some(pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
                    if let Ok(mut parsed) = serde_json::from_slice::<Value>(&raw_resp[pos + 4..]) {
                        if cur_mode == "wrong_ws_id" {
                            parsed["Ok"]["workspaceId"] =
                                Value::String(format!("ket-ws-v1:{}", "f".repeat(128)));
                        } else if cur_mode == "hijack_origin" {
                            parsed["Ok"]["remotes"]["origin"] =
                                Value::String("http://127.0.0.1:9/v1/repos/evil/app".to_string());
                        }
                        let mutated = serde_json::to_vec(&parsed).unwrap();
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            mutated.len()
                        );
                        let _ = client_stream.write_all(header.as_bytes());
                        let _ = client_stream.write_all(&mutated);
                        let _ = client_stream.flush();
                        continue;
                    }
                }
            }
            let _ = client_stream.write_all(&raw_resp);
            let _ = client_stream.flush();
        }
    });

    let mut proxied_desc = real_desc;
    proxied_desc["addr"] = Value::String(proxy_addr.clone());
    fs::write(
        repo.root.join(".ket/daemon.json"),
        serde_json::to_vec_pretty(&proxied_desc).unwrap(),
    )
    .unwrap();

    let wrong_ws_out = repo.run_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            ci_key_path.to_str().unwrap(),
            "--trusted-key",
            bob_pub_path.to_str().unwrap(),
        ],
    );
    assert!(!wrong_ws_out.status.success());
    let wrong_ws_stderr = String::from_utf8_lossy(&wrong_ws_out.stderr);
    assert!(
        wrong_ws_stderr.contains("workspaceId"),
        "expected mismatched daemon workspaceId rejection: {wrong_ws_stderr}"
    );
    assert_eq!(remote_sync_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&wrong_ws_out.stderr)),
        (0, 0)
    );

    *mode.lock().unwrap() = "hijack_origin".to_string();
    let hijack_origin_out = repo.run_profiled(&repo.root, &["sync"]);
    assert!(!hijack_origin_out.status.success());
    let hijack_stderr = String::from_utf8_lossy(&hijack_origin_out.stderr);
    assert!(
        hijack_stderr.contains("origin remote disagrees"),
        "expected daemon origin remote mismatch rejection: {hijack_stderr}"
    );
    assert_eq!(remote_sync_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&hijack_origin_out.stderr)),
        (0, 0)
    );

    *mode.lock().unwrap() = "attack_callback".to_string();
    let adv_out = repo.run_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            ci_key_path.to_str().unwrap(),
            "--trusted-key",
            bob_pub_path.to_str().unwrap(),
        ],
    );
    assert!(!adv_out.status.success());
    assert_eq!(remote_sync_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&adv_out.stderr)),
        (0, 0),
        "rejected adversarial sync must open 0 workspaces in CLI"
    );
    let recorded_attacks = attack_results.lock().unwrap().clone();
    assert_eq!(recorded_attacks.len(), 4, "{recorded_attacks:?}");
    for (name, rejected) in &recorded_attacks {
        assert!(
            *rejected,
            "adversarial signing challenge '{name}' must be rejected by CLI callback"
        );
    }

    stop.store(true, Ordering::Release);
    if let Some(addr) = proxy_addr.strip_prefix("http://") {
        let _ = TcpStream::connect(addr);
    }
    let _ = proxy_handle.join();

    fs::write(repo.root.join(".ket/daemon.json"), &real_desc_bytes).unwrap();
    let (ok_sync_out, ok_sync_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            ci_cert_path.to_str().unwrap(),
            "--key",
            ci_key_path.to_str().unwrap(),
            "--trusted-key",
            bob_pub_path.to_str().unwrap(),
            "--json",
        ],
    );
    let ok_sync_json: Value = serde_json::from_str(&ok_sync_out).unwrap();
    assert_eq!(ok_sync_json["rebased_patches"], 1, "{ok_sync_json}");
    assert_eq!(ok_sync_json["pushed_entries"], 1, "{ok_sync_json}");
    assert_eq!(workspace_load_counts(&ok_sync_spans), (0, 0));
    let counts_after = daemon_open_counts(
        &ureq::get(format!("{real_addr}/api/metrics"))
            .header("Authorization", format!("Bearer {real_token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap(),
    );
    assert_eq!(counts_after, counts_before);
    server.stop();
}

#[test]
fn warm_service_remote_sync_binds_push_pop_body_sha384_and_cert_chain() {
    let srv_dir = tempfile::tempdir().unwrap();
    let idp = Ed25519OidcSigner::generate("ket-chain-kid").unwrap();
    let provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "test-oidc-chain".to_string(),
        issuer: "https://idp.test.local".to_string(),
        audience: "ket-server".to_string(),
        kind: OidcProviderKind::GenericOidc,
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy::operator_full(),
        default_require_approval: false,
        allowed_repos: vec!["acme/chain-app".to_string()],
        allowed_repository_owner_ids: Vec::new(),
        repo_id_bindings: BTreeMap::new(),
        claim_rules: Vec::new(),
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(idp.jwks())),
    };
    let mut srv_cfg =
        KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", "chain-admin").unwrap();
    srv_cfg.oidc_providers = vec![provider];
    let mut server = KetServerHandle::start(srv_cfg).unwrap();
    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "chain-app", RepoCapabilityOverride::default())
        .unwrap();
    let remote_url = format!("{}/v1/repos/acme/chain-app", server.addr);

    let repo = DisposableRepo::new();
    let server_ca_pub = server.manager.ca.ca_public_key();
    {
        let mut ws = repo.server();
        ws.add_trusted_ca(&server_ca_pub);
        ws.persist_all().unwrap();
    }

    let inter_key = ActorKeyPair::generate("oidc:delegator").unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let jwt = idp
        .sign_jwt(&serde_json::json!({
            "iss": "https://idp.test.local",
            "aud": "ket-server",
            "sub": "delegator",
            "exp": now + 600,
        }))
        .unwrap();
    let issued_inter: OidcIssueResponse = ureq::post(format!("{}/v1/ca/issue", server.addr))
        .send_json(OidcIssueRequest {
            id_token: jwt,
            subject_public_key_b64: inter_key.public_key_b64.clone(),
            org: "acme".to_string(),
            repo: "chain-app".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                allowed_modules: vec!["*".to_string()],
                can_issue_certs: true,
                can_sync_remote: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let inter_actor_id = issued_inter.cert.actor_id.clone();
    let inter_signer = ActorKeyPair {
        actor_id: inter_actor_id.clone(),
        algorithm: inter_key.algorithm.clone(),
        public_key_b64: inter_key.public_key_b64.clone(),
        private_key_b64: inter_key.private_key_b64.clone(),
    };

    let leaf_key = ActorKeyPair::generate("delegated-ci").unwrap();
    let leaf_cert = sign_cert(
        &inter_signer,
        ShortLivedCert {
            cert_id: "cert-leaf-chain-e2e".to_string(),
            actor_id: leaf_key.actor_id.clone(),
            issuer_id: inter_actor_id.clone(),
            not_before: issued_inter.cert.not_before,
            not_after: issued_inter.cert.not_after,
            subject_public_key_b64: leaf_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                allowed_modules: vec!["*".to_string()],
                can_sync_remote: true,
                allowed_repos: vec!["acme/chain-app".to_string()],
                ..CertScope::default()
            }),
            issuer_cert_id: Some(issued_inter.cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    let cert_chain = vec![issued_inter.cert.clone()];

    let leaf_cert_path = repo.root.parent().unwrap().join("chain-leaf.cert.json");
    let leaf_key_path = repo.root.parent().unwrap().join("chain-leaf.key.json");
    let cert_chain_path = repo.root.parent().unwrap().join("chain-inter.json");
    fs::write(&leaf_cert_path, serde_json::to_vec_pretty(&leaf_cert).unwrap()).unwrap();
    fs::write(&leaf_key_path, serde_json::to_vec_pretty(&leaf_key).unwrap()).unwrap();
    fs::write(
        &cert_chain_path,
        serde_json::to_vec_pretty(&cert_chain).unwrap(),
    )
    .unwrap();

    let alice_cfg: Value =
        serde_json::from_slice(&fs::read(repo.root.join(".ket/config.json")).unwrap()).unwrap();
    let alice_pk = alice_cfg["publicKeys"]["alice"].as_str().unwrap().to_string();
    server
        .manager
        .enroll_repo_actor("acme", "chain-app", "alice", &alice_pk, None)
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme",
            "chain-app",
            &inter_actor_id,
            &inter_key.public_key_b64,
            None,
        )
        .unwrap();
    server
        .manager
        .enroll_repo_actor(
            "acme",
            "chain-app",
            &leaf_key.actor_id,
            &leaf_key.public_key_b64,
            None,
        )
        .unwrap();
    {
        let mut ws = repo.server();
        ws.add_trusted_ca(&inter_signer.public_only());
        ws.keys
            .register_public_key(&inter_actor_id, &inter_key.public_key_b64);
        ws.policies
            .insert(inter_actor_id.clone(), CapabilityPolicy::operator_full());
        ws.access
            .issued_certs
            .insert(issued_inter.cert.cert_id.clone(), issued_inter.cert.clone());
        ws.keys
            .register_public_key(&leaf_key.actor_id, &leaf_key.public_key_b64);
        ws.policies
            .insert(leaf_key.actor_id.clone(), CapabilityPolicy::operator_full());
        ws.persist_all().unwrap();
    }

    fs::write(
        repo.root.join("pricing.py"),
        "def price(x):\n    return x + 42\n",
    )
    .unwrap();
    repo.ok_profiled(&repo.root, &["land", "-m", "initial chain edit"]);
    repo.ok_profiled(&repo.root, &["remote", "add", "origin", &remote_url]);
    repo.ok_profiled(&repo.root, &["daemon", "start"]);

    let trust_ctx = RemoteSyncTrustContext::load_readonly(&repo.root, &[], &[]).unwrap();
    let mut pure_public_keys = trust_ctx.local_public_keys.clone();
    pure_public_keys.insert(leaf_key.actor_id.clone(), leaf_key.public_key_b64.clone());
    let mut certs_map = BTreeMap::new();
    certs_map.insert(leaf_cert.cert_id.clone(), leaf_cert.clone());
    certs_map.insert(issued_inter.cert.cert_id.clone(), issued_inter.cert);
    let pure_inv = SyncInventory {
        goals: trust_ctx.local_goals.clone(),
        releases: trust_ctx.local_releases.clone(),
        version: 1,
        genesis: trust_ctx.genesis_digest.clone(),
        latest: trust_ctx.latest_checkpoint_digest.clone().unwrap(),
        audit: trust_ctx.local_audit_hashes.clone(),
        frontier_tips: trust_ctx.local_frontier_tips.clone(),
        public_keys: pure_public_keys,
        certs: certs_map.into_values().collect(),
        excision_epoch: trust_ctx.local_excision_epoch(),
        excision_records: trust_ctx.local_excision_records.clone(),
        tracks: Some(TracksConfig::default()),
        track_heads: trust_ctx.local_track_heads.clone(),
        required_plugins: BTreeMap::new(),
        opaque_path_hashes: trust_ctx.local_opaque_path_hashes.clone(),
        format_activation: trust_ctx.local_format_activation,
    };
    let pure_manifest = inventory_manifest_digest(&pure_inv).unwrap();

    let real_desc_bytes = fs::read(repo.root.join(".ket/daemon.json")).unwrap();
    let real_desc: Value = serde_json::from_slice(&real_desc_bytes).unwrap();
    let real_addr = real_desc["addr"].as_str().unwrap().to_string();
    let real_token = real_desc["token"].as_str().unwrap().to_string();
    let counts_before = daemon_open_counts(
        &ureq::get(format!("{real_addr}/api/metrics"))
            .header("Authorization", format!("Bearer {real_token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap(),
    );

    let attack_results: Arc<Mutex<Vec<(String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let attack_results_srv = Arc::clone(&attack_results);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = format!("http://{}", listener.local_addr().unwrap());
    let upstream_host_port = real_addr.strip_prefix("http://").unwrap().to_string();
    let leaf_cert_srv = leaf_cert;
    let cert_chain_srv = cert_chain;
    let leaf_actor_srv = leaf_key.actor_id;
    let pure_inv_srv = pure_inv;
    let pure_manifest_srv = pure_manifest;
    let attacker_key = ActorKeyPair::generate("mallory").unwrap();

    let proxy_handle = thread::spawn(move || {
        let cb_agent: ureq::Agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .proxy(None)
            .build()
            .into();
        for stream in listener.incoming() {
            if stop_srv.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut client_stream) = stream else {
                continue;
            };
            let _ = client_stream.set_read_timeout(Some(Duration::from_secs(30)));
            let _ = client_stream.set_write_timeout(Some(Duration::from_secs(30)));
            let Some((method, path, headers, body)) = read_http_request(&mut client_stream) else {
                continue;
            };

            if method == "POST" && path == "/api/remote/sync" {
                let parsed: Value = serde_json::from_slice(&body).unwrap();
                let no_priv_key = parsed["signerPublicKey"]["privateKeyB64"].is_null()
                    && parsed["auth"]["certKey"].is_null();
                attack_results_srv
                    .lock()
                    .unwrap()
                    .push(("client_only_private_key".to_string(), no_priv_key));

                let cb_addr = parsed["signerCallback"]["addr"].as_str().unwrap();
                let cb_token = parsed["signerCallback"]["token"].as_str().unwrap();
                let send_cb = |req: RemoteSignRequest| -> Result<RemoteSignResponse, String> {
                    cb_agent
                        .post(format!("{cb_addr}/sign"))
                        .header("Authorization", format!("Bearer {cb_token}"))
                        .send_json(req)
                        .unwrap()
                        .body_mut()
                        .read_json()
                        .unwrap()
                };

                let head_sig = send_cb(RemoteSignRequest::SyncHead {
                    context: Box::new(SyncHeadSignContext {
                        manifest: pure_manifest_srv.clone(),
                        inventory: Box::new(pure_inv_srv.clone()),
                        previous_remote: None,
                        reconciled_entries: Vec::new(),
                        reconciled_mixed_entries: Vec::new(),
                        previous_remote_tip_entry: None,
                    }),
                })
                .unwrap()
                .signature;

                let approved_push = SyncPushRequest {
                    head: SyncHead {
                        manifest: pure_manifest_srv.clone(),
                        signer: leaf_actor_srv.clone(),
                        signature: head_sig,
                    },
                    inventory: pure_inv_srv.clone(),
                    signer_cert: Some(leaf_cert_srv.clone()),
                    signer_cert_chain: cert_chain_srv.clone(),
                    actor_certs: pure_inv_srv.certs.clone(),
                };
                let approved_sha = sync_push_request_digest(&approved_push).unwrap();

                let mut swapped_head = approved_push.clone();
                swapped_head.head.signer = attacker_key.actor_id.clone();
                swapped_head.head.signature = attacker_key
                    .sign_bytes(format!("ket-sync-v1:{pure_manifest_srv}").as_bytes())
                    .unwrap();
                let swapped_head_sha = sync_push_request_digest(&swapped_head).unwrap();

                let mut altered_actor_certs = approved_push.clone();
                altered_actor_certs.actor_certs.clear();
                let altered_actor_certs_sha =
                    sync_push_request_digest(&altered_actor_certs).unwrap();

                let mut dropped_chain = approved_push;
                dropped_chain.signer_cert_chain.clear();
                let dropped_chain_sha = sync_push_request_digest(&dropped_chain).unwrap();

                let now_cb = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                for (name, bad_sha) in [
                    ("post_head_swapped_head_push_pop", swapped_head_sha),
                    ("post_head_altered_actor_certs_push_pop", altered_actor_certs_sha),
                    ("post_head_dropped_cert_chain_push_pop", dropped_chain_sha),
                ] {
                    let rejected = send_cb(RemoteSignRequest::HttpPop {
                        method: "POST".to_string(),
                        path_and_query: "/v1/repos/acme/chain-app/sync/push".to_string(),
                        body_sha384: bad_sha,
                        cert_id: leaf_cert_srv.cert_id.clone(),
                        timestamp: now_cb,
                        nonce: "deadbeef01".to_string(),
                    })
                    .is_err();
                    attack_results_srv
                        .lock()
                        .unwrap()
                        .push((name.to_string(), rejected));
                }

                let exact_ok = send_cb(RemoteSignRequest::HttpPop {
                    method: "POST".to_string(),
                    path_and_query: "/v1/repos/acme/chain-app/sync/push".to_string(),
                    body_sha384: approved_sha,
                    cert_id: leaf_cert_srv.cert_id.clone(),
                    timestamp: now_cb,
                    nonce: "deadbeef02".to_string(),
                })
                .is_ok();
                attack_results_srv
                    .lock()
                    .unwrap()
                    .push(("post_head_exact_push_pop_allowed".to_string(), exact_ok));

                let err_body = serde_json::to_vec(&Err::<Value, &str>(
                    "adversarial post-head push pop probe completed",
                ))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    err_body.len()
                );
                let _ = client_stream.write_all(resp.as_bytes());
                let _ = client_stream.write_all(&err_body);
                let _ = client_stream.flush();
                continue;
            }

            let Ok(mut upstream) = TcpStream::connect(&upstream_host_port) else {
                continue;
            };
            let mut forwarded =
                format!("{method} {path} HTTP/1.1\r\nHost: {upstream_host_port}\r\n");
            for (k, v) in headers {
                let lower = k.to_ascii_lowercase();
                if lower == "host" || lower == "connection" || lower == "content-length" {
                    continue;
                }
                let _ = write!(forwarded, "{k}: {v}\r\n");
            }
            let _ = write!(
                forwarded,
                "Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = upstream.write_all(forwarded.as_bytes());
            let _ = upstream.write_all(&body);
            let _ = upstream.flush();
            let mut raw_resp = Vec::new();
            let _ = upstream.read_to_end(&mut raw_resp);
            let _ = client_stream.write_all(&raw_resp);
            let _ = client_stream.flush();
        }
    });

    let mut proxied_desc = real_desc;
    proxied_desc["addr"] = Value::String(proxy_addr.clone());
    fs::write(
        repo.root.join(".ket/daemon.json"),
        serde_json::to_vec_pretty(&proxied_desc).unwrap(),
    )
    .unwrap();

    let probe_out = repo.run_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            leaf_cert_path.to_str().unwrap(),
            "--key",
            leaf_key_path.to_str().unwrap(),
            "--cert-chain",
            cert_chain_path.to_str().unwrap(),
        ],
    );
    assert!(!probe_out.status.success());
    assert_eq!(
        workspace_load_counts(&parse_profile_spans(&probe_out.stderr)),
        (0, 0),
        "callback probe must open 0 workspaces in CLI"
    );
    let results = attack_results.lock().unwrap().clone();
    assert_eq!(results.len(), 5, "{results:?}");
    for (name, passed) in &results {
        assert!(*passed, "expected check '{name}' to pass: {results:?}");
    }

    stop.store(true, Ordering::Release);
    if let Some(addr) = proxy_addr.strip_prefix("http://") {
        let _ = TcpStream::connect(addr);
    }
    let _ = proxy_handle.join();

    fs::write(repo.root.join(".ket/daemon.json"), &real_desc_bytes).unwrap();
    let (ok_sync_out, ok_sync_spans) = repo.ok_profiled(
        &repo.root,
        &[
            "sync",
            "--remote",
            &remote_url,
            "--cert",
            leaf_cert_path.to_str().unwrap(),
            "--key",
            leaf_key_path.to_str().unwrap(),
            "--cert-chain",
            cert_chain_path.to_str().unwrap(),
            "--json",
        ],
    );
    let ok_sync_json: Value = serde_json::from_str(&ok_sync_out).unwrap();
    assert_eq!(ok_sync_json["frontier"], "F1", "{ok_sync_json}");
    assert_eq!(ok_sync_json["pushed_entries"], 1, "{ok_sync_json}");
    assert_eq!(workspace_load_counts(&ok_sync_spans), (0, 0));
    let counts_after = daemon_open_counts(
        &ureq::get(format!("{real_addr}/api/metrics"))
            .header("Authorization", format!("Bearer {real_token}"))
            .call()
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap(),
    );
    assert_eq!(counts_after, counts_before);
    server.stop();
}
