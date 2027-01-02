//! Deterministic cross-platform unit and validator tests for native per-user OS service
//! adapters (`systemd --user`, macOS `launchd` `LaunchAgent`, Windows user Scheduled Task),
//! secret log redaction, partial-registration detection, and upgrade compatibility checks.

use ket_core::REDACTED_SECRET_MARKER;
use ket_crypto::{ActorKeyPair, CapabilityPolicy};
use ket_daemon::service_ipc::{
    BoundedWaitPolicy, DrainReason, NegotiationOffer, ProtocolVersionRange, ServiceCapability,
    ServiceModePolicy,
};
use ket_daemon::user_service::native::{launchd, systemd, windows_task};
use ket_daemon::user_service::{
    connect_or_select_user_service, evaluate_registration_health, redact_service_log_text,
    resolve_local_store_identity, verify_daemon_compatibility, CallerSigner, DaemonBinaryMetadata,
    NativeManagerState, NativePlatform, RegistrationHealth, ServiceLaunchSpec,
    ServiceRegistrationRecord, UserServiceBackend, UserServiceConfig, UserServiceServer,
    SERVICE_REGISTRATION_SCHEMA_VERSION, WORKSPACE_STORAGE_SCHEMA_VERSION,
};
use ket_daemon::{init_ket_workspace_in, KetWorkspaceServer, McpProfile, SystemClock};
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

fn sample_spec(root: &std::path::Path) -> ServiceLaunchSpec {
    let daemon_binary = root.join("bin with spaces").join("ket-daemon");
    let state_dir = root.join("user state").join("service");
    let ket_home = root.join("user home").join(".ket");
    ServiceLaunchSpec {
        daemon_binary,
        state_dir: state_dir.clone(),
        ket_home: Some(ket_home),
        log_file: state_dir.join("service.log"),
        port: 0,
        workspace_unload_secs: Some(300),
        pressure_idle_secs: Some(60),
        pressure_live_bytes: Some("128MiB".to_owned()),
        max_resident: Some(8),
        no_auto_stop_legacy: false,
        unsafe_unsandboxed_witnesses: false,
    }
}

#[test]
fn systemd_unit_rendering_is_unprivileged_escaped_and_parsable() {
    let tmp = tempfile::tempdir().unwrap();
    let spec = sample_spec(tmp.path());
    let unit = systemd::render_unit_file(&spec);

    assert!(unit.contains("[Unit]"));
    assert!(unit.contains("Description=Ket Per-User Workspace Service"));
    assert!(unit.contains("After=basic.target"));
    assert!(
        !unit.contains("After=default.target"),
        "unit must not order After=default.target while WantedBy=default.target"
    );
    let after_targets: BTreeSet<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("After="))
        .flat_map(str::split_whitespace)
        .collect();
    let wanted_by_targets: BTreeSet<&str> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("WantedBy="))
        .flat_map(str::split_whitespace)
        .collect();
    assert!(
        after_targets.is_disjoint(&wanted_by_targets),
        "systemd ordering cycle between After={after_targets:?} and WantedBy={wanted_by_targets:?}"
    );
    assert!(unit.contains("[Service]"));
    assert!(unit.contains("Type=simple"));
    assert!(unit.contains("ExecStart=\""));
    assert!(unit.contains("ket-daemon\" \"run\" \"--state-dir\""));
    assert!(unit.contains("Restart=on-failure"));
    assert!(unit.contains("UMask=0077"));
    assert!(unit.contains("NoNewPrivileges=yes"));
    assert!(unit.contains("[Install]"));
    assert!(unit.contains("WantedBy=default.target"));
    assert!(!unit.contains("User=root"));

    let escaped = systemd::escape_systemd_arg(r#"a "b" $HOME %u \c"#);
    assert_eq!(escaped, r#""a \"b\" $$HOME %%u \\c""#);

    let props = systemd::parse_systemd_show_properties(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\nMainPID=4242\nExecMainStatus=0\n",
    );
    assert_eq!(props.get("LoadState").map(String::as_str), Some("loaded"));
    assert_eq!(props.get("MainPID").map(String::as_str), Some("4242"));

    #[cfg(target_os = "linux")]
    {
        if let Ok(check) = Command::new("systemd-analyze").arg("--version").output() {
            if check.status.success() {
                let unit_path = tmp.path().join("ket-daemon.service");
                fs::write(&unit_path, &unit).unwrap();
                let verify = Command::new("systemd-analyze")
                    .args(["verify", "--man=no"])
                    .arg(&unit_path)
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&verify.stderr);
                assert!(
                    !stderr.contains("Failed to parse")
                        && !stderr.to_ascii_lowercase().contains("ordering cycle"),
                    "systemd-analyze reported unit error or cycle: {stderr}"
                );
            }
        }
    }
}

#[test]
fn launchd_plist_rendering_respects_enabled_state_escapes_xml_and_validates_on_macos() {
    let tmp = tempfile::tempdir().unwrap();
    let mut spec = sample_spec(tmp.path());
    spec.state_dir = tmp.path().join("a&b <state>");
    spec.log_file = spec.state_dir.join("service.log");

    let enabled_xml = launchd::render_launch_agent_plist(&spec, true);
    assert!(enabled_xml.contains("<key>Label</key>"));
    assert!(enabled_xml.contains("<string>inc.salaryman.ket.daemon</string>"));
    assert!(enabled_xml.contains("a&amp;b &lt;state&gt;"));
    assert!(launchd::plist_has_run_at_load_true(&enabled_xml));
    assert!(enabled_xml.contains("<key>SuccessfulExit</key>"));
    assert!(enabled_xml.contains("<key>ProcessType</key>"));
    assert!(enabled_xml.contains("<integer>63</integer>"));

    let disabled_xml = launchd::render_launch_agent_plist(&spec, false);
    assert!(!launchd::plist_has_run_at_load_true(&disabled_xml));
    assert!(!disabled_xml.contains("<key>SuccessfulExit</key>"));

    let parsed = launchd::parse_launchctl_print(
        "gui/501/inc.salaryman.ket.daemon = {\n\tstate = running\n\tpid = 8192\n\tlast exit code = 0\n}\n",
    );
    assert_eq!(parsed.state.as_deref(), Some("running"));
    assert_eq!(parsed.pid, Some(8192));
    assert_eq!(parsed.last_exit_code, Some(0));

    #[cfg(target_os = "macos")]
    {
        let plist_path = tmp.path().join("inc.salaryman.ket.daemon.plist");
        fs::write(&plist_path, &enabled_xml).unwrap();
        let lint = Command::new("plutil")
            .args(["-lint"])
            .arg(&plist_path)
            .output()
            .expect("run plutil -lint");
        assert!(
            lint.status.success(),
            "plutil -lint failed: {}",
            String::from_utf8_lossy(&lint.stderr)
        );
    }
}

#[test]
fn windows_task_xml_is_least_privilege_interactive_and_parsable() {
    let tmp = tempfile::tempdir().unwrap();
    let spec = sample_spec(tmp.path());

    let enabled_xml = windows_task::render_task_xml(&spec, true);
    assert!(enabled_xml.contains("<LogonType>InteractiveToken</LogonType>"));
    assert!(enabled_xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
    assert!(enabled_xml.contains("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"));
    assert!(enabled_xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
    assert!(enabled_xml.contains("<Enabled>true</Enabled>"));
    assert!(!enabled_xml.contains("HighestAvailable"));
    assert!(!enabled_xml.contains("S-1-5-18"));

    let disabled_xml = windows_task::render_task_xml(&spec, false);
    assert!(disabled_xml.contains("<Enabled>false</Enabled>"));
    assert!(!disabled_xml.contains("<Enabled>true</Enabled>"));

    assert_eq!(
        windows_task::quote_windows_arg(r"C:\Program Files\Ket\ket-daemon.exe"),
        r#""C:\Program Files\Ket\ket-daemon.exe""#
    );
    assert_eq!(windows_task::quote_windows_arg("run"), "run");

    let parsed = windows_task::parse_schtasks_list(
        "HostName: WORKSTATION\nTaskName: \\KetPerUserService\nStatus: Ready\nScheduled Task State: Enabled\nLast Result: 0\n",
    );
    assert_eq!(parsed.get("Status").map(String::as_str), Some("Ready"));
    assert_eq!(
        parsed.get("Scheduled Task State").map(String::as_str),
        Some("Enabled")
    );

    #[cfg(windows)]
    {
        let xml_path = tmp.path().join("ket-daemon-task.xml");
        fs::write(&xml_path, &enabled_xml).unwrap();
        let ps = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("[void][xml](Get-Content -LiteralPath '{}' -Raw)", xml_path.display()),
            ])
            .output()
            .expect("validate Windows task XML with PowerShell");
        assert!(
            ps.status.success(),
            "PowerShell XML validation failed: {}",
            String::from_utf8_lossy(&ps.stderr)
        );
    }
}

#[test]
fn redacts_service_secrets_tokens_and_private_keys_from_logs() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("svc-state");
    fs::create_dir_all(&state_dir).unwrap();
    let live_shared = "a".repeat(64);
    let live_control = "b".repeat(64);
    fs::write(
        state_dir.join("service.json"),
        serde_json::json!({ "sharedSecretHex": live_shared }).to_string(),
    )
    .unwrap();
    fs::write(
        state_dir.join("control.json"),
        serde_json::json!({ "controlSecretHex": live_control }).to_string(),
    )
    .unwrap();

    let raw_log = format!(
        concat!(
            "startup ok addr=http://127.0.0.1:41234\n",
            "leaked shared={}\n",
            "leaked control={}\n",
            "Authorization: Bearer top-secret-bearer-token-999\n",
            "json {{\"controlSecretHex\":\"deadbeef01234567\",\"privateKeyB64\":\"SUPERSECRETKEYDATA\"}}\n",
            "X-Ket-Control-Mac: 0123456789abcdef0123456789abcdef\n",
            "password=hunter2 token=ghp_1234567890abcdef\n",
            "-----BEGIN PRIVATE KEY-----\n"
        ),
        live_shared, live_control
    );

    let redacted = redact_service_log_text(&raw_log, Some(&state_dir));
    assert!(redacted.contains("startup ok addr=http://127.0.0.1:41234"));
    assert!(!redacted.contains(&live_shared));
    assert!(!redacted.contains(&live_control));
    assert!(!redacted.contains("top-secret-bearer-token-999"));
    assert!(!redacted.contains("deadbeef01234567"));
    assert!(!redacted.contains("SUPERSECRETKEYDATA"));
    assert!(!redacted.contains("0123456789abcdef0123456789abcdef"));
    assert!(!redacted.contains("hunter2"));
    assert!(!redacted.contains("ghp_1234567890abcdef"));
    assert!(!redacted.contains("BEGIN PRIVATE KEY"));
    assert!(redacted.contains(REDACTED_SECRET_MARKER));
}

#[test]
fn detects_partial_registration_and_incompatible_daemon_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_bin = tmp.path().join("ket-daemon");
    fs::write(&fake_bin, b"binary").unwrap();
    let spec = ServiceLaunchSpec {
        daemon_binary: fake_bin.clone(),
        state_dir: tmp.path().join("state"),
        ket_home: None,
        log_file: tmp.path().join("state/service.log"),
        port: 0,
        workspace_unload_secs: None,
        pressure_idle_secs: None,
        pressure_live_bytes: None,
        max_resident: None,
        no_auto_stop_legacy: false,
        unsafe_unsandboxed_witnesses: false,
    };
    let rec = ServiceRegistrationRecord {
        schema_version: SERVICE_REGISTRATION_SCHEMA_VERSION,
        platform: NativePlatform::LinuxSystemd,
        service_name: systemd::SERVICE_UNIT_NAME.to_owned(),
        artifact_path: tmp.path().join("ket-daemon.service"),
        daemon_binary: fake_bin,
        daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_range: ProtocolVersionRange::current(),
        storage_schema_version: WORKSPACE_STORAGE_SCHEMA_VERSION,
        state_dir: spec.state_dir.clone(),
        log_path: spec.log_file.clone(),
        launch_spec: spec,
        enabled_at_login: true,
        registered_at_unix: 100,
        updated_at_unix: 100,
        previous_version: None,
    };

    let absent_native = NativeManagerState {
        platform: NativePlatform::LinuxSystemd,
        service_name: systemd::SERVICE_UNIT_NAME.to_owned(),
        artifact_path: tmp.path().join("ket-daemon.service"),
        artifact_exists: false,
        manager_available: true,
        manager_error: None,
        registered: false,
        enabled_at_login: false,
        running: false,
        pid: None,
        last_exit_code: None,
        raw_status: None,
    };
    assert_eq!(
        evaluate_registration_health(None, &absent_native),
        RegistrationHealth::Unregistered
    );
    assert!(matches!(
        evaluate_registration_health(Some(&rec), &absent_native),
        RegistrationHealth::Partial { .. }
    ));

    let present_native = NativeManagerState {
        artifact_exists: true,
        registered: true,
        enabled_at_login: true,
        ..absent_native
    };
    assert!(matches!(
        evaluate_registration_health(None, &present_native),
        RegistrationHealth::Partial { .. }
    ));
    assert_eq!(
        evaluate_registration_health(Some(&rec), &present_native),
        RegistrationHealth::Registered
    );

    let client_offer = NegotiationOffer::default_v1();
    let ok_meta = DaemonBinaryMetadata {
        software_version: "0.2.0".to_owned(),
        protocol_range: ProtocolVersionRange::current(),
        required_capabilities: ServiceCapability::core_v1_set(),
        optional_capabilities: BTreeSet::from([ServiceCapability::UpgradeDrain]),
        storage_schema_version: WORKSPACE_STORAGE_SCHEMA_VERSION,
        executable: Some(PathBuf::from("/usr/local/bin/ket-daemon")),
    };
    assert!(verify_daemon_compatibility(&ok_meta, &client_offer).is_ok());

    let bad_proto = DaemonBinaryMetadata {
        protocol_range: ProtocolVersionRange::new(99, 99).unwrap(),
        ..ok_meta.clone()
    };
    let proto_err = verify_daemon_compatibility(&bad_proto, &client_offer).unwrap_err();
    assert!(proto_err.message().contains("Incompatible service IPC protocol"));

    let bad_storage = DaemonBinaryMetadata {
        storage_schema_version: WORKSPACE_STORAGE_SCHEMA_VERSION + 10,
        ..ok_meta
    };
    let storage_err = verify_daemon_compatibility(&bad_storage, &client_offer).unwrap_err();
    assert!(storage_err.message().contains("Incompatible workspace storage schema"));
}

#[test]
fn upgrade_drain_fences_new_mutations_completes_in_flight_and_tracks_connected_agents() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("svc-state");
    let key_home = tmp.path().join("ket-home");
    let repo = tmp.path().join("repo-upgrade-drain");
    fs::create_dir_all(&key_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("mod_a.py"), "def val():\n    return 1\n").unwrap();

    let (_, _, human_key) = init_ket_workspace_in(&repo, "human-dev", Some(&key_home)).unwrap();
    let agent_key = ActorKeyPair::generate("active-agent").unwrap();
    {
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &repo,
            None,
            McpProfile::Full,
            Some(key_home),
        )
        .unwrap();
        ws.register_public_key_agent(
            "active-agent",
            &agent_key.public_key_b64,
            CapabilityPolicy::default(),
        );
        ws.persist_all().unwrap();
    }

    let server = UserServiceServer::start(UserServiceConfig::new(&state_dir)).unwrap();
    let clock = SystemClock::new();
    let store = resolve_local_store_identity(&repo).unwrap();
    let human_signer = CallerSigner::human(human_key.clone()).unwrap();

    let ctl = match connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        "ctl-client",
        "ket-service-ctl",
        &NegotiationOffer::default_v1(),
        &clock,
        BoundedWaitPolicy::default(),
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(c) => *c,
        UserServiceBackend::Embedded => panic!("expected service backend"),
    };
    let client = match connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        "agent-client-1",
        human_signer.actor_id(),
        &NegotiationOffer::default_v1(),
        &clock,
        BoundedWaitPolicy::default(),
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(c) => *c,
        UserServiceBackend::Embedded => panic!("expected service backend"),
    };

    let live_status = ctl.status().unwrap();
    assert!(
        live_status.connected_agents >= 1,
        "expected connected_agents >= 1, got {live_status:?}"
    );
    assert!(live_status.active_sessions >= 2);

    let prep_args = json!({
        "actorId": "human-dev",
        "symbol": "mod_a::val",
        "intent": "In-flight upgrade edit",
        "code": "def val():\n    return 42\n",
        "metadata": { ket_daemon::OPERATION_ID_METADATA_KEY: "req-upgrade-inflight-1" },
        "prepareOnly": true
    });
    let prep = client
        .call_tool(&store, &human_signer, None, "ket_land", prep_args, &clock)
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = ket_crypto::sign_patch(&mut patch, &human_key).unwrap();
    let commit_args = json!({
        "actorId": "human-dev",
        "symbol": "mod_a::val",
        "intent": "In-flight upgrade edit",
        "code": "def val():\n    return 42\n",
        "metadata": { ket_daemon::OPERATION_ID_METADATA_KEY: "req-upgrade-inflight-1" },
        "clientSignature": sig,
        "prepareOnly": false
    });

    let entered = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let entered_hook = Arc::clone(&entered);
    let release_hook = Arc::clone(&release);
    server.set_pre_mutation_hook(Some(Arc::new(move |_, _| {
        {
            let (lock, cv) = &*entered_hook;
            let mut g = lock.lock().unwrap();
            *g = true;
            cv.notify_all();
        }
        let (lock, cv) = &*release_hook;
        let mut g = lock.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
        Ok(())
    })));

    let store_in_flight = store.clone();
    let signer_in_flight = human_signer.clone();
    let state_dir_t = state_dir.clone();
    let in_flight_thread = thread::spawn(move || {
        let t_clock = SystemClock::new();
        let t_client = match connect_or_select_user_service(
            &state_dir_t,
            ServiceModePolicy::Enabled,
            "in-flight-client",
            signer_in_flight.actor_id(),
            &NegotiationOffer::default_v1(),
            &t_clock,
            BoundedWaitPolicy::default(),
            false,
        )
        .unwrap()
        {
            UserServiceBackend::Service(c) => *c,
            UserServiceBackend::Embedded => panic!("expected service"),
        };
        t_client
            .call_tool(
                &store_in_flight,
                &signer_in_flight,
                Some("req-upgrade-inflight-1".to_owned()),
                "ket_land",
                commit_args,
                &t_clock,
            )
            .unwrap()
    });

    {
        let (lock, cv) = &*entered;
        let mut g = lock.lock().unwrap();
        while !*g {
            g = cv.wait(g).unwrap();
        }
    }

    let state_dir_drain = state_dir.clone();
    let drain_thread = thread::spawn(move || {
        let d_clock = SystemClock::new();
        let d_ctl = match connect_or_select_user_service(
            &state_dir_drain,
            ServiceModePolicy::Enabled,
            "upgrade-ctl",
            "ket-service-ctl",
            &NegotiationOffer::default_v1(),
            &d_clock,
            BoundedWaitPolicy::default(),
            false,
        )
        .unwrap()
        {
            UserServiceBackend::Service(c) => *c,
            UserServiceBackend::Embedded => panic!("expected service"),
        };
        d_ctl
            .drain(
                DrainReason::Upgrade {
                    target_software_version: "0.3.0".to_owned(),
                },
                5_000,
            )
            .unwrap()
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !server.status_report().draining && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(server.status_report().draining);

    let rejected_during_drain = client.call_tool(
        &store,
        &human_signer,
        Some("req-rejected-while-draining".to_owned()),
        "ket_land",
        json!({
            "actorId": "human-dev",
            "symbol": "mod_a::val",
            "intent": "Should be fenced during upgrade drain",
            "code": "def val():\n    return 99\n",
            "prepareOnly": false
        }),
        &clock,
    );
    assert!(
        rejected_during_drain.is_err(),
        "new mutations must be fenced immediately during upgrade drain"
    );

    {
        let (lock, cv) = &*release;
        let mut g = lock.lock().unwrap();
        *g = true;
        cv.notify_all();
    }

    let in_flight_res = in_flight_thread.join().unwrap();
    assert_eq!(in_flight_res["ok"], true, "{in_flight_res}");
    let drain_res = drain_thread.join().unwrap();
    assert_eq!(drain_res.drain.remaining_in_flight, 0);

    let epoch_before = server.descriptor().service_epoch;
    let _ = server
        .stop_intentionally(BoundedWaitPolicy::default())
        .unwrap();

    let server2 = UserServiceServer::start(UserServiceConfig::new(&state_dir)).unwrap();
    assert!(server2.descriptor().service_epoch > epoch_before);
    let client2 = match connect_or_select_user_service(
        &state_dir,
        ServiceModePolicy::Enabled,
        "post-upgrade-client",
        human_signer.actor_id(),
        &NegotiationOffer::default_v1(),
        &clock,
        BoundedWaitPolicy::default(),
        false,
    )
    .unwrap()
    {
        UserServiceBackend::Service(c) => *c,
        UserServiceBackend::Embedded => panic!("expected service"),
    };
    let st_after = client2
        .workspace_status(&store, &human_signer, json!({}), &clock)
        .unwrap();
    assert_eq!(st_after["frontier"], "F1");
    let _ = server2
        .disable_and_release(BoundedWaitPolicy::default())
        .unwrap();
}
