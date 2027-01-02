//! End-to-end tests for `ket config` CLI commands, runtime enforcement,
//! secret/path redaction, and parity across standalone CLI, stdio MCP, and HTTP daemon.

use ket_daemon::KetHttpDaemon;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn ket_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ket"))
}

fn ket_cmd(home: &Path, machine_cfg: &Path) -> Command {
    let mut cmd = Command::new(ket_bin());
    cmd.env("KET_HOME", home)
        .env("KET_MACHINE_CONFIG", machine_cfg)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_WORKSPACE_CACHE_BUDGET_BYTES")
        .env_remove("KET_DAEMON_IDLE_TIMEOUT_SECS")
        .env_remove("KET_UNSAFE_UNSANDBOXED_WITNESSES")
        .env_remove("KET_TRUST_PROJECT_RUNNERS")
        .env_remove("KET_OUTPUT_FORMAT")
        .env_remove("KET_COLOR")
        .env_remove("KET_QUIET")
        .env_remove("KET_VERBOSITY")
        .env_remove("NO_COLOR");
    cmd
}

#[test]
fn cli_config_list_get_set_unset_explain_and_rejections() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine-config.json");
    let work = tmp.path().join("outside-any-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();

    let list_out = ket_cmd(&home, &machine)
        .current_dir(&work)
        .args(["config", "list", "--json"])
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let report: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(report["repositoryDetected"], false);
    assert_eq!(report["violations"], json!([]));

    let set_out = ket_cmd(&home, &machine)
        .current_dir(&work)
        .args(["config", "set", "output.format", "json", "--json"])
        .output()
        .unwrap();
    assert!(
        set_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&set_out.stderr)
    );
    let set_json: Value = serde_json::from_slice(&set_out.stdout).unwrap();
    assert_eq!(set_json["ok"], true);
    assert_eq!(set_json["setting"]["effectiveValue"], "json");
    assert_eq!(set_json["setting"]["effectiveSource"], "user");

    let get_out = ket_cmd(&home, &machine)
        .current_dir(&work)
        .args(["config", "get", "output.format"])
        .output()
        .unwrap();
    assert!(get_out.status.success());
    assert_eq!(String::from_utf8_lossy(&get_out.stdout).trim(), "json");

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "cache.totalBudgetBytes": "64MiB",
                "sandbox.requireIsolation": true
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let bad_set = ket_cmd(&home, &machine)
        .current_dir(&work)
        .args(["config", "set", "cache.totalBudgetBytes", "128MiB"])
        .output()
        .unwrap();
    assert!(!bad_set.status.success());
    let bad_stderr = String::from_utf8_lossy(&bad_set.stderr);
    assert!(bad_stderr.contains("machine_cap_exceeded"), "{bad_stderr}");

    let bad_env_get = ket_cmd(&home, &machine)
        .current_dir(&work)
        .env("KET_UNSAFE_UNSANDBOXED_WITNESSES", "1")
        .args(["config", "get", "sandbox.allowUnsandboxed"])
        .output()
        .unwrap();
    assert!(!bad_env_get.status.success());
    let env_stderr = String::from_utf8_lossy(&bad_env_get.stderr);
    assert!(
        env_stderr.contains("sandbox_restriction_violation"),
        "{env_stderr}"
    );

    let explain_out = ket_cmd(&home, &machine)
        .current_dir(&work)
        .env("KET_UNSAFE_UNSANDBOXED_WITNESSES", "1")
        .args(["config", "explain", "sandbox.allowUnsandboxed", "--json"])
        .output()
        .unwrap();
    assert!(explain_out.status.success());
    let explain: Value = serde_json::from_slice(&explain_out.stdout).unwrap();
    assert_eq!(explain["effectiveValue"], false);
    assert_eq!(explain["violations"][0]["code"], "sandbox_restriction_violation");
    assert!(!explain["constraints"].as_array().unwrap().is_empty());

    let unset_out = ket_cmd(&home, &machine)
        .current_dir(&work)
        .args(["config", "unset", "output.format", "--json"])
        .output()
        .unwrap();
    assert!(unset_out.status.success());
    let unset_json: Value = serde_json::from_slice(&unset_out.stdout).unwrap();
    assert_eq!(unset_json["changed"], true);
    assert_eq!(unset_json["setting"]["effectiveValue"], "human");
    assert_eq!(unset_json["setting"]["effectiveSource"], "default");

    let quiet_set = ket_cmd(&home, &machine)
        .current_dir(&work)
        .env("KET_QUIET", "1")
        .args(["config", "set", "output.verbosity", "compact"])
        .output()
        .unwrap();
    assert!(quiet_set.status.success());
    assert!(
        quiet_set.stdout.is_empty(),
        "output.quiet should suppress human set confirmation"
    );

    let default_json_list = ket_cmd(&home, &machine)
        .current_dir(&work)
        .env("KET_OUTPUT_FORMAT", "json")
        .args(["config", "list"])
        .output()
        .unwrap();
    assert!(default_json_list.status.success());
    let parsed_list: Value = serde_json::from_slice(&default_json_list.stdout).unwrap();
    assert!(parsed_list["settings"].is_array());
}

#[test]
fn output_preferences_flow_through_cli_contract_renderers_and_respect_flag_precedence() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine-config.json");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("notes.txt"), "output pref test\n").unwrap();

    let init = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["init", "--tracks", "main"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let set_json = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["config", "set", "output.format", "json"])
        .output()
        .unwrap();
    assert!(set_json.status.success());

    let daemon_status_json = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["daemon", "status"])
        .output()
        .unwrap();
    assert!(daemon_status_json.status.success());
    let status_val: Value = serde_json::from_slice(&daemon_status_json.stdout).unwrap();
    assert_eq!(status_val["ok"], true);
    assert_eq!(status_val["running"], false);

    let daemon_status_quiet_flag = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["--quiet", "daemon", "status"])
        .output()
        .unwrap();
    assert!(daemon_status_quiet_flag.status.success());
    assert!(
        daemon_status_quiet_flag.stdout.is_empty(),
        "per-invocation --quiet flag must override user output.format = json"
    );

    let log_jsonl = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .env("KET_OUTPUT_FORMAT", "jsonl")
        .args(["log"])
        .output()
        .unwrap();
    assert!(log_jsonl.status.success());
    for line in String::from_utf8_lossy(&log_jsonl.stdout).lines() {
        let parsed: Value = serde_json::from_str(line).unwrap();
        assert!(parsed.is_object());
    }

    let non_streaming_jsonl_fallback = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .env("KET_OUTPUT_FORMAT", "jsonl")
        .args(["daemon", "status"])
        .output()
        .unwrap();
    assert!(non_streaming_jsonl_fallback.status.success());
    let fallback_val: Value =
        serde_json::from_slice(&non_streaming_jsonl_fallback.stdout).unwrap();
    assert_eq!(fallback_val["ok"], true);
}

#[test]
fn runtime_commands_enforce_machine_caps_and_repository_checks() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine-config.json");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("notes.txt"), "config test repository\n").unwrap();

    let init = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["init", "--tracks", "dev,staging,prod"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "cache.totalBudgetBytes": "32MiB",
                "sandbox.requireIsolation": true
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let repo_set = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args([
            "config",
            "set",
            "--scope",
            "repository",
            "check.againstFrontier",
            "true",
        ])
        .output()
        .unwrap();
    assert!(
        repo_set.status.success(),
        "repo set stderr: {}",
        String::from_utf8_lossy(&repo_set.stderr)
    );

    let check_bypass = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["check", ".", "--no-against-frontier"])
        .output()
        .unwrap();
    assert!(!check_bypass.status.success());
    let bypass_err = String::from_utf8_lossy(&check_bypass.stderr);
    assert!(
        bypass_err.contains("policy_weakening_rejected"),
        "{bypass_err}"
    );

    let check_unsandboxed = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["check", ".", "--unsafe-unsandboxed-witnesses"])
        .output()
        .unwrap();
    assert!(!check_unsandboxed.status.success());
    let unsandboxed_err = String::from_utf8_lossy(&check_unsandboxed.stderr);
    assert!(
        unsandboxed_err.contains("sandbox_restriction_violation"),
        "{unsandboxed_err}"
    );

    let daemon_over_cap = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args([
            "daemon",
            "start",
            "--foreground",
            "--cache-budget-bytes",
            "128MiB",
        ])
        .output()
        .unwrap();
    assert!(!daemon_over_cap.status.success());
    let cap_err = String::from_utf8_lossy(&daemon_over_cap.stderr);
    assert!(cap_err.contains("machine_cap_exceeded"), "{cap_err}");
}

#[test]
fn effective_config_parity_across_cli_stdio_mcp_and_http_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let machine = tmp.path().join("machine-config.json");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("notes.txt"), "parity test repository\n").unwrap();

    let init = ket_cmd(&home, &machine)
        .current_dir(&repo)
        .args(["init", "--tracks", "dev,staging,prod"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    fs::write(
        &machine,
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "cache.totalBudgetBytes": "64MiB",
                "sandbox.requireIsolation": true
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        home.join("settings.json"),
        serde_json::to_vec_pretty(&json!({
            "schemaVersion": 1,
            "settings": {
                "output.format": "json",
                "cache.totalBudgetBytes": "32MiB"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let cli_out = ket_cmd(&home, &machine)
        .env("KET_DAEMON_IDLE_TIMEOUT_SECS", "300")
        .args([
            "config",
            "list",
            "--json",
            "--src",
            repo.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "cli stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_report: Value = serde_json::from_slice(&cli_out.stdout).unwrap();

    let mut serve_child = ket_cmd(&home, &machine)
        .env("KET_DAEMON_IDLE_TIMEOUT_SECS", "300")
        .args(["serve", repo.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = serve_child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "ket_config",
                    "arguments": { "action": "list" }
                }
            })
        )
        .unwrap();
        stdin.flush().unwrap();
    }
    let mut reader = BufReader::new(serve_child.stdout.take().unwrap());
    let mut line1 = String::new();
    let mut line2 = String::new();
    reader.read_line(&mut line1).unwrap();
    reader.read_line(&mut line2).unwrap();
    drop(serve_child.stdin.take());
    let _ = serve_child.wait();

    let mcp_resp: Value = serde_json::from_str(&line2).unwrap();
    let mcp_text = mcp_resp["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_report: Value = serde_json::from_str(mcp_text).unwrap();
    assert_eq!(mcp_report["ok"], true);

    let prev_home = std::env::var_os("KET_HOME");
    let prev_machine = std::env::var_os("KET_MACHINE_CONFIG");
    let prev_idle = std::env::var_os("KET_DAEMON_IDLE_TIMEOUT_SECS");
    let prev_color = std::env::var_os("NO_COLOR");
    std::env::remove_var("NO_COLOR");
    std::env::set_var("KET_HOME", &home);
    std::env::set_var("KET_MACHINE_CONFIG", &machine);
    std::env::set_var("KET_DAEMON_IDLE_TIMEOUT_SECS", "300");

    let ws = KetWorkspaceServer::new(&repo, None, McpProfile::Full).unwrap();
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let auth = format!("Bearer {}", daemon.token());

    let http_report: Value = client
        .get(&format!("{}/api/config", daemon.addr))
        .header("Authorization", &auth)
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();

    let mut init_http = client
        .post(&format!("{}/mcp", daemon.addr))
        .header("Authorization", &auth)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18" }
        }))
        .unwrap();
    let session = init_http.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let _ = init_http.body_mut().read_to_string();

    let http_mcp_resp: Value = client
        .post(&format!("{}/mcp", daemon.addr))
        .header("Authorization", &auth)
        .header("Mcp-Session-Id", &session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ket_config",
                "arguments": { "action": "list" }
            }
        }))
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    let http_mcp_text = http_mcp_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let http_mcp_report: Value = serde_json::from_str(http_mcp_text).unwrap();

    drop(daemon);
    match prev_home {
        Some(v) => std::env::set_var("KET_HOME", v),
        None => std::env::remove_var("KET_HOME"),
    }
    match prev_machine {
        Some(v) => std::env::set_var("KET_MACHINE_CONFIG", v),
        None => std::env::remove_var("KET_MACHINE_CONFIG"),
    }
    if let Some(color) = prev_color {
        std::env::set_var("NO_COLOR", color);
    }
    match prev_idle {
        Some(v) => std::env::set_var("KET_DAEMON_IDLE_TIMEOUT_SECS", v),
        None => std::env::remove_var("KET_DAEMON_IDLE_TIMEOUT_SECS"),
    }

    assert_eq!(cli_report["settings"], mcp_report["settings"]);
    assert_eq!(cli_report["settings"], http_report["settings"]);
    assert_eq!(cli_report["settings"], http_mcp_report["settings"]);
    assert_eq!(cli_report["violations"], mcp_report["violations"]);
    assert_eq!(cli_report["violations"], http_report["violations"]);
    assert_eq!(cli_report["repositoryDetected"], true);
    assert_eq!(http_report["repositoryDetected"], true);

    let all_outputs = format!("{cli_report}{mcp_report}{http_report}{http_mcp_report}");
    assert!(!all_outputs.contains(home.to_str().unwrap()));
    assert!(!all_outputs.contains(machine.to_str().unwrap()));
    assert!(!all_outputs.contains("trustAnchorMac"));
}
