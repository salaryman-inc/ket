use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, LocalLensManifest, McpProfile};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Harness {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    ket_home: PathBuf,
    lenses_root: PathBuf,
}

impl Harness {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let ket_home = tmp.path().join("ket-home");
        let lenses_root = tmp.path().join("lenses");
        fs::create_dir_all(root.join("nested/deep")).unwrap();
        fs::create_dir_all(&lenses_root).unwrap();
        fs::write(
            root.join("billing.py"),
            "def invoice_total(x):\n    return x + 1\n",
        )
        .unwrap();
        fs::write(
            root.join("shipping.py"),
            "def shipping_fee(weight):\n    return weight * 2\n",
        )
        .unwrap();
        fs::write(root.join("nested/deep/notes.md"), "initial note\n").unwrap();
        let harness = Self {
            _tmp: tmp,
            root,
            ket_home,
            lenses_root,
        };
        harness.ket(&harness.root, &["init", "--actor", "operator"]);
        harness
    }

    fn invoke(&self, cwd: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_ket"))
            .current_dir(cwd)
            .env("KET_HOME", &self.ket_home)
            .env_remove("KET_SIGNING_KEY")
            .args(args)
            .output()
            .unwrap()
    }

    fn ket(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.invoke(cwd, args);
        assert!(
            out.status.success(),
            "ket {args:?} in {} failed:\nstdout: {}\nstderr: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    fn fails(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.invoke(cwd, args);
        assert!(
            !out.status.success(),
            "ket {args:?} in {} unexpectedly succeeded:\nstdout: {}",
            cwd.display(),
            String::from_utf8_lossy(&out.stdout)
        );
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn server(&self) -> KetWorkspaceServer {
        KetWorkspaceServer::new(&self.root, None, McpProfile::Full)
            .unwrap()
            .with_key_home(&self.ket_home)
    }
}

#[test]
fn two_spawned_agent_lenses_work_concurrently_on_live_http_daemon_with_scoped_modules() {
    let h = Harness::new();
    let shared = Arc::new(Mutex::new(h.server()));
    let daemon = KetHttpDaemon::start(shared, 0).unwrap();

    let billing_dir = h.lenses_root.join("agent-billing");
    let shipping_dir = h.lenses_root.join("agent-shipping");

    let spawn_a: Value = serde_json::from_str(&h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-billing",
            billing_dir.to_str().unwrap(),
            "--modules",
            "billing",
            "--tracks",
            "dev",
            "--goal",
            "goal-billing",
            "--session",
            "billing-session",
            "--meta",
            "ticket=123",
            "--meta",
            "run=original",
            "--ttl",
            "3600",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(spawn_a["ok"], true);
    assert_eq!(spawn_a["actorId"], "agent-billing");
    assert_eq!(spawn_a["goalId"], "goal-billing");

    let key_a = PathBuf::from(spawn_a["keyFile"].as_str().unwrap());
    assert!(key_a.starts_with(
        h.ket_home
            .canonicalize()
            .unwrap()
            .join("agents/agent-billing")
    ));
    assert!(!key_a.starts_with(billing_dir.canonicalize().unwrap()));
    assert!(!key_a.starts_with(h.root.canonicalize().unwrap()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_a).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "agent private key must be 0600");
    }

    h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-shipping",
            shipping_dir.to_str().unwrap(),
            "--modules",
            "shipping",
            "--tracks",
            "dev",
            "--goal",
            "goal-shipping",
            "--ttl",
            "3600",
        ],
    );

    let billing_subdir = billing_dir.join("nested/deep");
    assert!(billing_subdir.is_dir());

    fs::write(
        billing_dir.join("billing.py"),
        "def invoice_total(x):\n    return x + 10\n",
    )
    .unwrap();

    let status_out = h.ket(&billing_subdir, &["status"]);
    assert!(status_out.contains("M billing.py"), "{status_out}");

    let diff_out = h.ket(&billing_subdir, &["diff"]);
    assert!(diff_out.contains("return x + 10"), "{diff_out}");

    let check_out = h.ket(&billing_subdir, &["check", "--json"]);
    let check_json: Value = serde_json::from_str(&check_out).unwrap();
    assert_eq!(check_json["ok"], true, "{check_out}");
    assert_eq!(check_json["checkedAgainstFrontier"], true, "{check_out}");

    let watch_once = h.ket(&billing_subdir, &["watch", "--once"]);
    assert!(watch_once.contains("billing.py"), "{watch_once}");

    h.fails(&billing_subdir, &["land", "--meta", "invalid"]);
    h.fails(&billing_subdir, &["land", "--meta", "a=b", "--meta", "a=c"]);
    let land_a = h.ket(
        &billing_subdir,
        &["land", "-m", "Update invoice total", "--meta", "run=a=b"],
    );
    assert!(land_a.contains("Landed 1 patch(es)"), "{land_a}");
    assert!(land_a.contains("-> F1"), "{land_a}");
    for args in [&["log", "--json"][..], &["show", "F1", "--json"][..]] {
        let output: Value = serde_json::from_str(&h.ket(&h.root, args)).unwrap();
        let entry = &output["entries"][0];
        assert_eq!(entry["sessionId"], "billing-session");
        assert_eq!(entry["goalId"], "goal-billing");
        assert_eq!(entry["metadata"]["ticket"], "123");
        assert_eq!(entry["metadata"]["run"], "a=b");
        assert_eq!(entry["signatureVerified"], true);
    }

    let list_mid: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    assert_eq!(list_mid["frontier"], "F1");
    assert_eq!(list_mid["lenses"].as_array().unwrap().len(), 2);

    fs::write(
        billing_dir.join("shipping.py"),
        "def shipping_fee(weight):\n    return weight * 999\n",
    )
    .unwrap();
    let denied = h.fails(
        &billing_subdir,
        &["land", "-m", "Unauthorized shipping edit"],
    );
    assert!(
        denied.contains("module_out_of_scope"),
        "expected module_out_of_scope denial: {denied}"
    );

    let list_dirty: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    let billing_row = list_dirty["lenses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["actorId"] == "agent-billing")
        .unwrap();
    assert_eq!(billing_row["dirtyFiles"], 1);
    assert_eq!(billing_row["dirtySymbols"], 1);
    assert_eq!(billing_row["goalId"], "goal-billing");
    assert_eq!(billing_row["certStatus"], "valid");
    assert!(billing_row["certExpiresInSecs"].as_u64().unwrap() > 0);

    let shipping_subdir = shipping_dir.join("nested/deep");
    fs::write(
        shipping_dir.join("shipping.py"),
        "def shipping_fee(weight):\n    return weight * 5\n",
    )
    .unwrap();
    let land_b = h.ket(&shipping_subdir, &["land", "-m", "Update shipping fee"]);
    assert!(land_b.contains("-> F2"), "{land_b}");

    let sync_b = h.ket(&shipping_subdir, &["sync"]);
    assert!(sync_b.contains("-> F2"), "{sync_b}");
    let synced_billing = fs::read_to_string(shipping_dir.join("billing.py")).unwrap();
    assert!(
        synced_billing.contains("return x + 10"),
        "sync should pull agent-billing's change: {synced_billing}"
    );

    fs::write(
        shipping_dir.join("shipping.py"),
        "def shipping_fee(weight):\n    return weight * 6\n",
    )
    .unwrap();
    let land_b_override = h.ket(
        &shipping_subdir,
        &["land", "-m", "Override goal tag", "--goal", "goal-override"],
    );
    assert!(land_b_override.contains("-> F3"), "{land_b_override}");

    {
        let ws = h.server();
        assert_eq!(ws.repo.frontier_id(), "F3");
        assert_eq!(ws.log.entries.len(), 3);
        assert_eq!(ws.log.entries[0].patch.author, "agent-billing");
        assert_eq!(
            ws.log.entries[0].patch.goal_id.as_deref(),
            Some("goal-billing")
        );
        assert_eq!(ws.log.entries[1].patch.author, "agent-shipping");
        assert_eq!(
            ws.log.entries[1].patch.goal_id.as_deref(),
            Some("goal-shipping")
        );
        assert_eq!(
            ws.log.entries[2].patch.goal_id.as_deref(),
            Some("goal-override")
        );
        assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    }

    let manifest_after = LocalLensManifest::load(&shipping_dir).unwrap();
    assert_eq!(manifest_after.actor_id.as_deref(), Some("agent-shipping"));
    assert_eq!(manifest_after.goal_id.as_deref(), Some("goal-shipping"));

    let close_refused = h.fails(&h.root, &["lens", "close", billing_dir.to_str().unwrap()]);
    assert!(
        close_refused.contains("unlanded edit") && close_refused.contains("--force"),
        "{close_refused}"
    );
    assert!(billing_dir.exists());

    let close_ok = h.ket(
        &h.root,
        &[
            "lens",
            "close",
            billing_dir.to_str().unwrap(),
            "--force",
            "--revoke",
        ],
    );
    assert!(
        close_ok.contains("revoked credentials for agent-billing"),
        "{close_ok}"
    );
    assert!(!billing_dir.exists());

    let list_after_close: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    let remaining = list_after_close["lenses"].as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["actorId"], "agent-shipping");

    fs::write(
        shipping_dir.join("billing.py"),
        "def invoice_total(x):\n    return x + 11\n",
    )
    .unwrap();
    let revoked_land = h.fails(
        &shipping_dir,
        &[
            "land",
            "-m",
            "Attempt land with revoked agent key",
            "--key-file",
            key_a.to_str().unwrap(),
            "--cert-file",
            spawn_a["certFile"].as_str().unwrap(),
        ],
    );
    assert!(
        revoked_land.contains("revoked")
            || revoked_land.contains("Certificate rejected")
            || revoked_land.contains("denied_revoked"),
        "expected revoked rejection: {revoked_land}"
    );
    fs::write(
        shipping_dir.join("billing.py"),
        "def invoice_total(x):\n    return x + 10\n",
    )
    .unwrap();

    let list_human = h.ket(&h.root, &["lens", "list"]);
    assert!(list_human.contains("agent-shipping"), "{list_human}");
    assert!(list_human.contains("goal-shipping"), "{list_human}");

    h.ket(
        &h.root,
        &["lens", "close", shipping_dir.to_str().unwrap(), "--revoke"],
    );
    assert!(!shipping_dir.exists());
    let empty_list = h.ket(&h.root, &["lens", "list"]);
    assert!(empty_list.contains("No active lenses"), "{empty_list}");

    drop(daemon);
}

#[test]
fn spawned_lens_enforces_env_scope_resolves_superposition_and_delegates_from_orchestrator() {
    let h = Harness::new();

    let staging_dir = h.lenses_root.join("agent-staging");
    h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-staging",
            staging_dir.to_str().unwrap(),
            "--modules",
            "billing",
            "--tracks",
            "staging",
        ],
    );
    fs::write(
        staging_dir.join("billing.py"),
        "def invoice_total(x):\n    return x + 42\n",
    )
    .unwrap();
    let env_denied = h.fails(&staging_dir, &["land", "-m", "Should fail env scope"]);
    assert!(
        env_denied.contains("track_out_of_scope"),
        "expected track_out_of_scope: {env_denied}"
    );
    h.ket(
        &h.root,
        &[
            "lens",
            "close",
            staging_dir.to_str().unwrap(),
            "--force",
            "--revoke",
        ],
    );

    let lens_a = h.lenses_root.join("agent-a");
    let lens_b = h.lenses_root.join("agent-b");
    h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-a",
            lens_a.to_str().unwrap(),
            "--modules",
            "billing",
        ],
    );
    h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-b",
            lens_b.to_str().unwrap(),
            "--modules",
            "billing",
        ],
    );
    fs::write(
        lens_a.join("billing.py"),
        "def invoice_total(x):\n    return x + 100\n",
    )
    .unwrap();
    h.ket(&lens_a, &["land", "-m", "Agent A edit"]);

    fs::write(
        lens_b.join("billing.py"),
        "def invoice_total(x):\n    return x + 200\n",
    )
    .unwrap();
    let sup_err = h.fails(&lens_b, &["land", "-m", "Agent B conflicting edit"]);
    assert!(sup_err.contains("Superposition"), "{sup_err}");

    fs::write(
        lens_b.join("billing.py"),
        "def invoice_total(x):\n    return x + 300\n",
    )
    .unwrap();
    let resolve_out = h.ket(
        &lens_b.join("nested/deep"),
        &[
            "resolve",
            "invoice_total",
            "--from-lens",
            "-m",
            "Unified total",
        ],
    );
    assert!(resolve_out.contains("Resolved with"), "{resolve_out}");
    assert_eq!(h.server().repo.frontier_id(), "F2");

    let tampered_manifest_path = lens_b.join(".ket-lens/manifest.json");
    let mut raw: Value =
        serde_json::from_slice(&fs::read(&tampered_manifest_path).unwrap()).unwrap();
    raw["keyFile"] = serde_json::json!(lens_b.join("stolen-key.json"));
    fs::write(
        &tampered_manifest_path,
        serde_json::to_vec_pretty(&raw).unwrap(),
    )
    .unwrap();
    let tamper_err = h.fails(&lens_b, &["status"]);
    assert!(tamper_err.contains("strictly outside"), "{tamper_err}");

    let orch_key = h.ket_home.join("orch-key.json");
    let orch_pub = h.ket_home.join("orch-pub.json");
    let orch_cert = h.ket_home.join("orch-cert.json");
    h.ket(
        &h.root,
        &[
            "actor",
            "keygen",
            "orchestrator",
            "--key",
            orch_key.to_str().unwrap(),
            "--public-out",
            orch_pub.to_str().unwrap(),
        ],
    );
    h.ket(
        &h.root,
        &[
            "cert",
            "issue",
            "orchestrator",
            "--public-key",
            orch_pub.to_str().unwrap(),
            "--out",
            orch_cert.to_str().unwrap(),
            "--allowed-modules",
            "billing",
            "--allowed-tracks",
            "dev",
            "--can-issue-certs",
            "--can-land-lens",
            "--ttl",
            "1800",
        ],
    );

    let sub_lens = h.lenses_root.join("sub-agent");
    h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "sub-billing",
            sub_lens.to_str().unwrap(),
            "--modules",
            "billing",
            "--tracks",
            "dev",
            "--ttl",
            "900",
            "--issuer-key",
            orch_key.to_str().unwrap(),
            "--issuer-cert",
            orch_cert.to_str().unwrap(),
        ],
    );
    fs::write(
        sub_lens.join("billing.py"),
        "def invoice_total(x):\n    return x + 301\n",
    )
    .unwrap();
    let sub_land = h.ket(&sub_lens, &["land", "-m", "Sub-agent edit"]);
    assert!(sub_land.contains("-> F3"), "{sub_land}");

    let escalated_lens = h.lenses_root.join("sub-escalated");
    let esc_err = h.fails(
        &h.root,
        &[
            "lens",
            "spawn",
            "sub-shipping",
            escalated_lens.to_str().unwrap(),
            "--modules",
            "shipping",
            "--tracks",
            "dev",
            "--ttl",
            "900",
            "--issuer-key",
            orch_key.to_str().unwrap(),
            "--issuer-cert",
            orch_cert.to_str().unwrap(),
        ],
    );
    assert!(
        esc_err.contains("exceeds issuer certificate scope"),
        "expected attenuation failure: {esc_err}"
    );
    assert!(
        !h.root.join(".ket/daemon.json").exists(),
        "standalone lens spawn, land, and resolve must not implicitly start a daemon"
    );
    assert!(
        !h.root.join(".ket/daemon.lock").exists(),
        "standalone lens workflow must not create daemon.lock"
    );
}

#[test]
fn spawn_with_watch_auto_syncs_over_sse_and_close_stops_watcher_and_prunes_missing() {
    let h = Harness::new();
    let shared = Arc::new(Mutex::new(h.server()));
    let daemon = KetHttpDaemon::start(shared, 0).unwrap();

    let watched_dir = h.lenses_root.join("agent-watch");
    let writer_dir = h.lenses_root.join("agent-writer");

    let spawn_json: Value = serde_json::from_str(&h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-watch",
            watched_dir.to_str().unwrap(),
            "--modules",
            "billing",
            "--watch",
            "--json",
        ],
    ))
    .unwrap();
    let watch_pid = spawn_json["watchPid"].as_u64().unwrap();
    assert!(watch_pid > 0);
    assert!(watched_dir.join(".ket-lens/watch.pid").is_file());

    h.ket(
        &h.root,
        &[
            "lens",
            "spawn",
            "agent-writer",
            writer_dir.to_str().unwrap(),
            "--modules",
            "shipping",
        ],
    );
    fs::write(
        writer_dir.join("shipping.py"),
        "def shipping_fee(weight):\n    return weight * 77\n",
    )
    .unwrap();
    h.ket(&writer_dir, &["land", "-m", "Advance frontier for watcher"]);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut synced = false;
    while Instant::now() < deadline {
        if fs::read_to_string(watched_dir.join("shipping.py"))
            .is_ok_and(|content| content.contains("weight * 77"))
            && LocalLensManifest::load(&watched_dir).is_ok_and(|m| m.base_frontier == "F1")
        {
            synced = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(
        synced,
        "background --watch helper did not sync incoming SSE frontier update in time"
    );

    let list_watch: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    let watched_row = list_watch["lenses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["actorId"] == "agent-watch")
        .unwrap();
    assert_eq!(watched_row["watching"], true);
    assert_eq!(watched_row["watchPid"], watch_pid);

    let close_watch: Value = serde_json::from_str(&h.ket(
        &h.root,
        &[
            "lens",
            "close",
            watched_dir.to_str().unwrap(),
            "--revoke",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(close_watch["stoppedWatcher"], true);
    assert!(!watched_dir.exists());

    #[cfg(unix)]
    {
        let alive = Command::new("kill")
            .args(["-0", &watch_pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        assert!(!alive, "watcher process {watch_pid} should have exited");
    }

    fs::remove_dir_all(&writer_dir).unwrap();
    let list_missing: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    let missing_row = list_missing["lenses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["actorId"] == "agent-writer")
        .unwrap();
    assert_eq!(missing_row["status"], "missing");

    h.ket(
        &h.root,
        &["lens", "close", writer_dir.to_str().unwrap(), "--revoke"],
    );
    let list_empty: Value =
        serde_json::from_str(&h.ket(&h.root, &["lens", "list", "--json"])).unwrap();
    assert!(list_empty["lenses"].as_array().unwrap().is_empty());

    let non_lens = h.lenses_root.join("plain-dir");
    fs::create_dir_all(&non_lens).unwrap();
    let refuse_plain = h.fails(&h.root, &["lens", "close", non_lens.to_str().unwrap()]);
    assert!(refuse_plain.contains("not a ket lens"), "{refuse_plain}");
    assert!(non_lens.exists());

    drop(daemon);
}

#[test]
fn large_spawn_preserves_source_and_declaration_bases_across_dirty_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let h = Harness {
        root: tmp.path().join("repo"),
        ket_home: tmp.path().join("home"),
        lenses_root: tmp.path().join("lenses"),
        _tmp: tmp,
    };
    fs::create_dir_all(&h.root).unwrap();
    fs::create_dir_all(&h.lenses_root).unwrap();
    for i in 0..40 {
        fs::write(
            h.root.join(format!("file{i}.rs")),
            format!("pub fn value_{i}() -> usize {{ {i} }}\n"),
        )
        .unwrap();
    }
    h.ket(&h.root, &["init", "--actor", "operator"]);
    let lens = h.lenses_root.join("agent");
    h.ket(&h.root, &["lens", "spawn", "agent", lens.to_str().unwrap()]);
    let base = LocalLensManifest::load(&lens).unwrap();
    for i in 0..40 {
        let path = format!("file{i}.rs");
        assert_eq!(
            fs::read(lens.join(&path)).unwrap(),
            fs::read(h.root.join(&path)).unwrap()
        );
        assert!(base.base_declarations[&path].contains_key(&format!("value_{i}")));
    }
    let dirty = "pub fn value_39() -> usize { 100 }\n";
    fs::write(lens.join("file39.rs"), dirty).unwrap();
    h.ket(&lens, &["sync"]);
    assert_eq!(fs::read_to_string(lens.join("file39.rs")).unwrap(), dirty);
    assert_eq!(
        LocalLensManifest::load(&lens).unwrap().base_declarations,
        base.base_declarations
    );
}
