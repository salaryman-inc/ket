//! Execution-mode comparison (`standalone`, `foreground_mcp`, `service`) isolating `#402`
//! verification evidence reuse independently from change-set signing savings.

use super::spec::{
    compute_log_entry_v2_hash, encode_change_set_jsonl, encode_change_set_sealed_archive,
    encode_per_patch_jsonl, encode_per_patch_sealed_archive, sign_change_set, sign_per_patch_log,
    ChangeSetLogEntry, RepositoryBinding,
};
use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, PatchLogStore};
use ket_workspace::log_pack::read_combined_log_entries_readonly;
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

/// Measured comparison for one execution mode separating `#402` verification evidence reuse
/// from change-set signing latency and storage savings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ExecutionModeReport {
    pub(super) mode: &'static str,
    pub(super) measurement_kind: &'static str,
    pub(super) data_provenance: &'static str,
    pub(super) modules_modified: usize,
    pub(super) patches_emitted_fresh_arm: usize,
    pub(super) patches_emitted_reuse_arm: usize,
    pub(super) daemon_artifacts_absent_ok: bool,
    pub(super) fsck_ok: bool,
    pub(super) projected_source_parity_ok: bool,
    pub(super) fresh_land_ms: f64,
    pub(super) check_before_land_ms: f64,
    pub(super) reused_land_ms: f64,
    pub(super) evidence_checks_executed_on_fresh: u64,
    pub(super) evidence_checks_reused_on_fresh: u64,
    pub(super) evidence_checks_executed_on_reuse_land: u64,
    pub(super) evidence_checks_reused_on_reuse_land: u64,
    pub(super) evidence_402_status: &'static str,
    pub(super) evidence_402_reuse_observed: bool,
    pub(super) reuse_402_savings_ms: f64,
    pub(super) per_patch_signing_us: f64,
    pub(super) change_set_signing_us: f64,
    pub(super) signing_savings_us: f64,
    pub(super) pre_compact_base64_per_patch_bytes: u64,
    pub(super) pre_compact_base64_change_set_bytes: u64,
    pub(super) per_patch_compacted_log_bytes: u64,
    pub(super) change_set_compacted_log_bytes: u64,
    pub(super) storage_savings_bytes: i64,
    pub(super) separation_note: &'static str,
}

fn ket_cmd(ket_bin: &Path, cwd: &Path, home: &Path) -> Command {
    let mut cmd = Command::new(ket_bin);
    cmd.current_dir(cwd)
        .env("KET_HOME", home)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET")
        .env_remove("KET_SERVICE_MODE")
        .env_remove("KET_PROXY_SERIALIZED");
    cmd
}

fn run_ket_json(ket_bin: &Path, cwd: &Path, home: &Path, args: &[&str]) -> Result<(Value, f64), String> {
    let start = Instant::now();
    let output = ket_cmd(ket_bin, cwd, home)
        .args(args)
        .output()
        .map_err(|e| format!("Spawn ket {args:?}: {e}"))?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !output.status.success() {
        return Err(format!(
            "ket {args:?} failed (status {:?}): stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(text.trim())
        .map_err(|e| format!("Parse JSON from ket {args:?}: {e}; raw={text}"))?;
    Ok((parsed, elapsed_ms))
}

fn run_ket_ok(ket_bin: &Path, cwd: &Path, home: &Path, args: &[&str]) -> Result<f64, String> {
    let start = Instant::now();
    let output = ket_cmd(ket_bin, cwd, home)
        .args(args)
        .output()
        .map_err(|e| format!("Spawn ket {args:?}: {e}"))?;
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !output.status.success() {
        return Err(format!(
            "ket {args:?} failed (status {:?}): stdout={} stderr={}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(elapsed_ms)
}

fn daemon_files_absent(root: &Path) -> bool {
    let ket_dir = root.join(".ket");
    for name in ["daemon.json", "daemon.lock", "daemon.start.lock", "daemon.log"] {
        if ket_dir.join(name).exists() {
            return false;
        }
    }
    true
}

fn write_mode_fixture(root: &Path, revision: usize) -> Result<(), String> {
    for i in 0..3 {
        let code = format!(
            "pub fn mode_fn_{i}(x: i32) -> i32 {{\n    x + {}\n}}\n",
            revision * 10 + i
        );
        fs::write(root.join(format!("m{i}.rs")), code)
            .map_err(|e| format!("Write m{i}.rs: {e}"))?;
    }
    Ok(())
}

fn read_mode_sources(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for i in 0..3 {
        let name = format!("m{i}.rs");
        let text = fs::read_to_string(root.join(&name))
            .map_err(|e| format!("Read {name}: {e}"))?;
        out.insert(name, text);
    }
    Ok(out)
}

fn extract_evidence_counts(val: &Value) -> (bool, u64, u64) {
    fn walk(node: &Value, found: &mut bool, exec: &mut u64, reused: &mut u64) {
        match node {
            Value::Object(map) => {
                if map.contains_key("checksExecuted") || map.contains_key("checksReused") {
                    *found = true;
                    *exec = exec.saturating_add(
                        map.get("checksExecuted").and_then(Value::as_u64).unwrap_or(0),
                    );
                    *reused = reused.saturating_add(
                        map.get("checksReused").and_then(Value::as_u64).unwrap_or(0),
                    );
                } else {
                    for child in map.values() {
                        walk(child, found, exec, reused);
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, found, exec, reused);
                }
            }
            _ => {}
        }
    }
    let mut found = false;
    let mut exec = 0u64;
    let mut reused = 0u64;
    walk(val, &mut found, &mut exec, &mut reused);
    (found, exec, reused)
}

const fn classify_evidence_status(found: bool, reused: u64) -> &'static str {
    if !found {
        "unreported_by_transport"
    } else if reused > 0 {
        "reused"
    } else {
        "not_reused"
    }
}

fn measure_signing_delta_on_patches(
    patches: &[CausalPatch],
) -> Result<(f64, f64, u64, u64, u64, u64), String> {
    if patches.is_empty() {
        return Err("Mode landing emitted zero patches".into());
    }
    let actor = patches[0].author.clone();
    let kp = ActorKeyPair::generate(&actor)?;
    let mut pp_prev = PatchLogStore::genesis_hash();
    let mut pp_idx = 0usize;
    let (pp_entries, pp_sign_us) = sign_per_patch_log(&kp, patches, &mut pp_prev, &mut pp_idx)?;
    let pp_jsonl_bytes = encode_per_patch_jsonl(&pp_entries)?.len() as u64;
    let (_, pp_acc, _) = encode_per_patch_sealed_archive(&pp_entries)?;

    let repository = RepositoryBinding::from_genesis_root("b2".repeat(64));
    let (env, members, cs_sign_us) = sign_change_set(
        &kp,
        &repository,
        &patches[0].base_frontier,
        vec![],
        &patches[0].intent,
        "main",
        "immediate",
        patches,
        None,
    )?;
    let cs_prev = PatchLogStore::genesis_hash();
    let entry_hash = compute_log_entry_v2_hash(&cs_prev, 0, &env, &members)?;
    let cs_entry = ChangeSetLogEntry {
        schema_version: 2,
        index: 0,
        prev_hash: cs_prev,
        entry_hash,
        envelope: env,
        members,
    };
    let cs_jsonl_bytes = encode_change_set_jsonl(std::slice::from_ref(&cs_entry))?.len() as u64;
    let (_, cs_acc, _) = encode_change_set_sealed_archive(std::slice::from_ref(&cs_entry))?;
    Ok((
        pp_sign_us,
        cs_sign_us,
        pp_jsonl_bytes,
        cs_jsonl_bytes,
        pp_acc.total_bytes,
        cs_acc.total_bytes,
    ))
}

struct DaemonStopGuard {
    ket_bin: PathBuf,
    repo_root: PathBuf,
    home: PathBuf,
}

impl Drop for DaemonStopGuard {
    fn drop(&mut self) {
        let _ = ket_cmd(&self.ket_bin, &self.repo_root, &self.home)
            .args(["daemon", "stop"])
            .output();
    }
}

fn run_cli_mode(
    ket_bin: &Path,
    mode_name: &'static str,
    use_daemon: bool,
) -> Result<(ExecutionModeReport, BTreeMap<String, String>), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let repo_fresh = tmp.path().join("repo-fresh");
    let repo_reuse = tmp.path().join("repo-reuse");
    fs::create_dir_all(&repo_fresh).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo_reuse).map_err(|e| e.to_string())?;
    write_mode_fixture(&repo_fresh, 0)?;
    write_mode_fixture(&repo_reuse, 0)?;

    run_ket_ok(ket_bin, &repo_fresh, &home, &["init", "--actor", "mode-dev"])?;
    run_ket_ok(ket_bin, &repo_reuse, &home, &["init", "--actor", "mode-dev"])?;

    let guard_fresh = if use_daemon {
        run_ket_ok(ket_bin, &repo_fresh, &home, &["daemon", "start"])?;
        Some(DaemonStopGuard {
            ket_bin: ket_bin.to_path_buf(),
            repo_root: repo_fresh.clone(),
            home: home.clone(),
        })
    } else {
        None
    };

    write_mode_fixture(&repo_fresh, 1)?;
    let (fresh_json, fresh_land_ms) = run_ket_json(
        ket_bin,
        &repo_fresh,
        &home,
        &["--json", "land", "--fresh", "-m", "Mode landing fresh"],
    )?;
    let (_, fresh_exec, fresh_reused) = extract_evidence_counts(&fresh_json);
    drop(guard_fresh);

    let guard_reuse = if use_daemon {
        run_ket_ok(ket_bin, &repo_reuse, &home, &["daemon", "start"])?;
        Some(DaemonStopGuard {
            ket_bin: ket_bin.to_path_buf(),
            repo_root: repo_reuse.clone(),
            home: home.clone(),
        })
    } else {
        None
    };

    write_mode_fixture(&repo_reuse, 1)?;
    let (_, check_ms) = run_ket_json(ket_bin, &repo_reuse, &home, &["--json", "check"])?;
    let (reuse_json, reused_land_ms) = run_ket_json(
        ket_bin,
        &repo_reuse,
        &home,
        &["--json", "land", "-m", "Mode landing reuse"],
    )?;
    let (reuse_found, reuse_exec, reuse_reused) = extract_evidence_counts(&reuse_json);
    drop(guard_reuse);

    let daemon_ok = if use_daemon {
        true
    } else {
        daemon_files_absent(&repo_fresh) && daemon_files_absent(&repo_reuse)
    };
    let fresh_entries = read_combined_log_entries_readonly(&repo_fresh.join(".ket"))?;
    let reuse_entries = read_combined_log_entries_readonly(&repo_reuse.join(".ket"))?;
    let fsck_ok =
        fsck(&repo_fresh, false, None).is_ok() && fsck(&repo_reuse, false, None).is_ok();
    let fresh_patches: Vec<CausalPatch> = fresh_entries.iter().map(|e| e.patch.clone()).collect();
    let (pp_sign_us, cs_sign_us, pp_b64_bytes, cs_b64_bytes, pp_bytes, cs_bytes) =
        measure_signing_delta_on_patches(&fresh_patches)?;

    let sources_fresh = read_mode_sources(&repo_fresh)?;
    let sources_reuse = read_mode_sources(&repo_reuse)?;
    let parity = sources_fresh == sources_reuse;

    Ok((
        ExecutionModeReport {
            mode: mode_name,
            measurement_kind: "measured",
            data_provenance: "representative_fixture",
            modules_modified: 3,
            patches_emitted_fresh_arm: fresh_entries.len(),
            patches_emitted_reuse_arm: reuse_entries.len(),
            daemon_artifacts_absent_ok: daemon_ok,
            fsck_ok,
            projected_source_parity_ok: parity,
            fresh_land_ms,
            check_before_land_ms: check_ms,
            reused_land_ms,
            evidence_checks_executed_on_fresh: fresh_exec,
            evidence_checks_reused_on_fresh: fresh_reused,
            evidence_checks_executed_on_reuse_land: reuse_exec,
            evidence_checks_reused_on_reuse_land: reuse_reused,
            evidence_402_status: classify_evidence_status(reuse_found, reuse_reused),
            evidence_402_reuse_observed: reuse_reused > 0,
            reuse_402_savings_ms: fresh_land_ms - reused_land_ms,
            per_patch_signing_us: pp_sign_us,
            change_set_signing_us: cs_sign_us,
            signing_savings_us: pp_sign_us - cs_sign_us,
            pre_compact_base64_per_patch_bytes: pp_b64_bytes,
            pre_compact_base64_change_set_bytes: cs_b64_bytes,
            per_patch_compacted_log_bytes: pp_bytes,
            change_set_compacted_log_bytes: cs_bytes,
            storage_savings_bytes: pp_bytes as i64 - cs_bytes as i64,
            separation_note: "#402 reuse delta (fresh_land_ms - reused_land_ms) is measured separately from ML-DSA-87 signing savings (per_patch_signing_us - change_set_signing_us).",
        },
        sources_fresh,
    ))
}

struct StdioMcpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    incoming: Receiver<Value>,
    next_id: u64,
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl StdioMcpClient {
    fn start(ket_bin: &Path, cwd: &Path, home: &Path) -> Result<Self, String> {
        let mut child = ket_cmd(ket_bin, cwd, home)
            .args(["serve", ".", "--profile", "full", "--backend", "embedded"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Spawn ket serve: {e}"))?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("Missing ket mcp stdout")?;
        let (tx, incoming) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&line) {
                    if tx.send(parsed).is_err() {
                        break;
                    }
                }
            }
        });
        let mut client = Self {
            child,
            stdin,
            incoming,
            next_id: 0,
        };
        let init = client.rpc(
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18",
                "clientInfo": { "name": "bench-388", "version": "1" },
                "capabilities": {}
            }),
        )?;
        if init["error"].is_object() {
            return Err(format!("MCP initialize failed: {init}"));
        }
        client.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        Ok(client)
    }

    fn send(&mut self, msg: &Value) -> Result<(), String> {
        let stdin = self.stdin.as_mut().ok_or("MCP stdin closed")?;
        writeln!(stdin, "{msg}").map_err(|e| format!("Write MCP stdin: {e}"))?;
        stdin.flush().map_err(|e| format!("Flush MCP stdin: {e}"))
    }

    fn rpc(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        }))?;
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            let msg = self
                .incoming
                .recv_timeout(rem)
                .map_err(|_| format!("Timed out waiting for MCP response id={id}"))?;
            if msg["id"].as_u64() == Some(id) {
                return Ok(msg);
            }
        }
    }

    fn call_tool(&mut self, name: &str, arguments: &Value) -> Result<Value, String> {
        let resp = self.rpc(
            "tools/call",
            &json!({
                "name": name,
                "arguments": arguments
            }),
        )?;
        if let Some(err) = resp.get("error") {
            return Err(format!("MCP tool {name} RPC error: {err}"));
        }
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .ok_or_else(|| format!("Unexpected MCP tool {name} content: {resp}"))?;
        serde_json::from_str(text).map_err(|e| format!("Parse MCP tool {name} text: {e}; {text}"))
    }
}

fn load_workspace_local_signer(repo: &Path, home: &Path) -> Result<ActorKeyPair, String> {
    let ws = KetWorkspaceServer::new_with_key_home(
        repo,
        None,
        McpProfile::Full,
        Some(home.to_path_buf()),
    )?;
    ws.local_signer()
}

fn run_foreground_mcp_mode(
    ket_bin: &Path,
) -> Result<(ExecutionModeReport, BTreeMap<String, String>), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let home = tmp.path().join("home");
    let repo_fresh = tmp.path().join("repo-mcp-fresh");
    let repo_reuse = tmp.path().join("repo-mcp-reuse");
    fs::create_dir_all(&repo_fresh).map_err(|e| e.to_string())?;
    fs::create_dir_all(&repo_reuse).map_err(|e| e.to_string())?;
    write_mode_fixture(&repo_fresh, 0)?;
    write_mode_fixture(&repo_reuse, 0)?;

    run_ket_ok(ket_bin, &repo_fresh, &home, &["init", "--actor", "mode-dev"])?;
    run_ket_ok(ket_bin, &repo_reuse, &home, &["init", "--actor", "mode-dev"])?;
    let key_fresh = load_workspace_local_signer(&repo_fresh, &home)?;
    let key_reuse = load_workspace_local_signer(&repo_reuse, &home)?;

    let changes_payload = json!([
        { "symbol": "m0::mode_fn_0", "code": "pub fn mode_fn_0(x: i32) -> i32 {\n    x + 10\n}\n" },
        { "symbol": "m1::mode_fn_1", "code": "pub fn mode_fn_1(x: i32) -> i32 {\n    x + 11\n}\n" },
        { "symbol": "m2::mode_fn_2", "code": "pub fn mode_fn_2(x: i32) -> i32 {\n    x + 12\n}\n" }
    ]);

    let (fresh_land_ms, fresh_exec, fresh_reused) = {
        let mut client = StdioMcpClient::start(ket_bin, &repo_fresh, &home)?;
        let start = Instant::now();
        let prep = client.call_tool(
            "ket_edit",
            &json!({
                "actorId": "mode-dev",
                "intent": "Foreground MCP fresh landing",
                "changes": changes_payload,
                "fresh": true,
                "prepareOnly": true
            }),
        )?;
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone())
            .map_err(|e| format!("Decode MCP fresh unsignedPatch: {e}"))?;
        let sig = sign_patch(&mut patch, &key_fresh)?;
        let res = client.call_tool(
            "ket_edit",
            &json!({
                "actorId": "mode-dev",
                "intent": "Foreground MCP fresh landing",
                "changes": changes_payload,
                "fresh": true,
                "prepareOnly": false,
                "clientSignature": sig
            }),
        )?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        if res["ok"] != true {
            return Err(format!("Foreground MCP fresh ket_edit failed: {res}"));
        }
        let (_, exec, reused) = extract_evidence_counts(&res);
        (elapsed_ms, exec, reused)
    };

    let (check_ms, reused_land_ms, reuse_found, reuse_exec, reuse_reused) = {
        let mut client = StdioMcpClient::start(ket_bin, &repo_reuse, &home)?;
        let chk_start = Instant::now();
        let chk = client.call_tool(
            "ket_check",
            &json!({
                "actorId": "mode-dev",
                "changes": changes_payload
            }),
        )?;
        let chk_ms = chk_start.elapsed().as_secs_f64() * 1000.0;
        if chk["ok"] != true {
            return Err(format!("Foreground MCP ket_check failed: {chk}"));
        }

        let land_start = Instant::now();
        let prep = client.call_tool(
            "ket_edit",
            &json!({
                "actorId": "mode-dev",
                "intent": "Foreground MCP reuse landing",
                "changes": changes_payload,
                "fresh": false,
                "prepareOnly": true
            }),
        )?;
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone())
            .map_err(|e| format!("Decode MCP reuse unsignedPatch: {e}"))?;
        let sig = sign_patch(&mut patch, &key_reuse)?;
        let res = client.call_tool(
            "ket_edit",
            &json!({
                "actorId": "mode-dev",
                "intent": "Foreground MCP reuse landing",
                "changes": changes_payload,
                "fresh": false,
                "prepareOnly": false,
                "clientSignature": sig
            }),
        )?;
        let land_ms = land_start.elapsed().as_secs_f64() * 1000.0;
        if res["ok"] != true {
            return Err(format!("Foreground MCP reuse ket_edit failed: {res}"));
        }
        let (found, exec, reused) = extract_evidence_counts(&res);
        (chk_ms, land_ms, found, exec, reused)
    };

    run_ket_ok(ket_bin, &repo_fresh, &home, &["sync", "--local"])?;
    run_ket_ok(ket_bin, &repo_reuse, &home, &["sync", "--local"])?;

    let daemon_ok = daemon_files_absent(&repo_fresh) && daemon_files_absent(&repo_reuse);
    let fresh_entries = read_combined_log_entries_readonly(&repo_fresh.join(".ket"))?;
    let reuse_entries = read_combined_log_entries_readonly(&repo_reuse.join(".ket"))?;
    let fsck_ok =
        fsck(&repo_fresh, false, None).is_ok() && fsck(&repo_reuse, false, None).is_ok();
    let fresh_patches: Vec<CausalPatch> = fresh_entries.iter().map(|e| e.patch.clone()).collect();
    let (pp_sign_us, cs_sign_us, pp_b64_bytes, cs_b64_bytes, pp_bytes, cs_bytes) =
        measure_signing_delta_on_patches(&fresh_patches)?;

    let sources_fresh = read_mode_sources(&repo_fresh)?;
    let sources_reuse = read_mode_sources(&repo_reuse)?;
    let parity = sources_fresh == sources_reuse;

    Ok((
        ExecutionModeReport {
            mode: "foreground_mcp",
            measurement_kind: "measured",
            data_provenance: "representative_fixture",
            modules_modified: 3,
            patches_emitted_fresh_arm: fresh_entries.len(),
            patches_emitted_reuse_arm: reuse_entries.len(),
            daemon_artifacts_absent_ok: daemon_ok,
            fsck_ok,
            projected_source_parity_ok: parity,
            fresh_land_ms,
            check_before_land_ms: check_ms,
            reused_land_ms,
            evidence_checks_executed_on_fresh: fresh_exec,
            evidence_checks_reused_on_fresh: fresh_reused,
            evidence_checks_executed_on_reuse_land: reuse_exec,
            evidence_checks_reused_on_reuse_land: reuse_reused,
            evidence_402_status: classify_evidence_status(reuse_found, reuse_reused),
            evidence_402_reuse_observed: reuse_reused > 0,
            reuse_402_savings_ms: fresh_land_ms - reused_land_ms,
            per_patch_signing_us: pp_sign_us,
            change_set_signing_us: cs_sign_us,
            signing_savings_us: pp_sign_us - cs_sign_us,
            pre_compact_base64_per_patch_bytes: pp_b64_bytes,
            pre_compact_base64_change_set_bytes: cs_b64_bytes,
            per_patch_compacted_log_bytes: pp_bytes,
            change_set_compacted_log_bytes: cs_bytes,
            storage_savings_bytes: pp_bytes as i64 - cs_bytes as i64,
            separation_note: "#402 reuse delta (fresh_land_ms - reused_land_ms) is measured separately from ML-DSA-87 signing savings (per_patch_signing_us - change_set_signing_us); foreground MCP batching already emits 1 patch for the 3-module changes batch.",
        },
        sources_fresh,
    ))
}

/// Compare equivalent verified landings in standalone, foreground MCP, and service modes,
/// verifying cross-mode source parity and isolating `#402` evidence reuse from signing savings.
pub(super) fn run_execution_mode_comparison() -> Result<(Vec<ExecutionModeReport>, bool), String> {
    let ket_bin = std::env::current_exe().map_err(|e| format!("Resolve current ket binary: {e}"))?;
    let (standalone, standalone_src) = run_cli_mode(&ket_bin, "standalone", false)?;
    let (foreground_mcp, mcp_src) = run_foreground_mcp_mode(&ket_bin)?;
    let (service, service_src) = run_cli_mode(&ket_bin, "service", true)?;

    let cross_mode_parity_ok = normalize_sources(&standalone_src) == normalize_sources(&mcp_src)
        && normalize_sources(&standalone_src) == normalize_sources(&service_src);

    Ok((vec![standalone, foreground_mcp, service], cross_mode_parity_ok))
}

fn normalize_sources(map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    map.iter()
        .map(|(k, v)| {
            let norm = v
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>()
                .join("\n");
            (k.clone(), norm)
        })
        .collect()
}
