use ket_core::{VerificationResult, VerificationTimings};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_daemon::{
    KetHttpDaemon, KetWorkspaceServer, McpProfile, ReadOnlyWorkspaceSnapshot,
};
use ket_lang::{ExternalLanguagePluginPin, SandboxPolicy};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn attach_fast_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|_, _| VerificationResult {
        ok: true,
        type_errors: vec![],
        witness_results: vec![],
        timings: VerificationTimings::default(),
        sandbox: None,
    })));
}

fn signed_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepare failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

fn http_mcp_session(daemon: &KetHttpDaemon) -> (ureq::Agent, String, String, String) {
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let init = client
        .post(&url)
        .header("Authorization", &auth)
        .send_json(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .unwrap();
    assert_eq!(init.status(), 200);
    let session = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    (client, url, auth, session)
}

fn http_call_tool(
    client: &ureq::Agent,
    url: &str,
    auth: &str,
    session: &str,
    id: u64,
    name: &str,
    arguments: &Value,
) -> Value {
    let resp = client
        .post(url)
        .header("Authorization", auth)
        .header("mcp-session-id", session)
        .send_json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        }))
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.into_body().read_json().unwrap();
    assert!(body.get("error").is_none(), "rpc error: {body}");
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

fn witness_ids_from_read(resp: &Value) -> BTreeSet<String> {
    resp["context"]["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap().to_string())
        .collect()
}

fn witness_ids_from_grouped(resp: &Value) -> BTreeSet<String> {
    resp["verification"]["witnessIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap().to_string())
        .collect()
}

fn index_path(root: &Path) -> std::path::PathBuf {
    root.join(".ket").join("witness-index.bin")
}

#[test]
fn persisted_witness_index_survives_reopen_missing_corrupt_stale_and_symlink_caches() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/math.rs"),
        "pub fn compute(x: i64) -> i64 { x + 1 }\n\
         pub fn aux(x: i64) -> i64 { x * 2 }\n\
         #[test]\n\
         fn test_compute() { assert_eq!(compute(2), 3); }\n",
    )
    .unwrap();

    {
        let _initial = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    }
    let idx_file = index_path(root.path());
    assert!(idx_file.is_file(), "genesis must persist .ket/witness-index.bin");
    let genesis_index_bytes = fs::read(&idx_file).unwrap();
    assert!(genesis_index_bytes.starts_with(b"KETWIDX\0"));

    {
        let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let read = reopened
            .call_tool("ket_read", &json!({ "symbol": "math::compute" }))
            .unwrap();
        assert_eq!(
            witness_ids_from_read(&read),
            BTreeSet::from(["suite:src/math.rs:test_compute".to_string()])
        );
    }

    fs::remove_file(&idx_file).unwrap();
    assert!(!idx_file.exists());
    {
        let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let read = reopened
            .call_tool("ket_read", &json!({ "symbol": "math::compute" }))
            .unwrap();
        assert_eq!(
            witness_ids_from_read(&read),
            BTreeSet::from(["suite:src/math.rs:test_compute".to_string()])
        );
    }
    assert!(idx_file.is_file(), "missing cache must be healed on contextual read");

    for corrupt in [
        b"not a valid witness index".to_vec(),
        genesis_index_bytes[..16].to_vec(),
        {
            let mut tampered = genesis_index_bytes.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 0xff;
            tampered
        },
    ] {
        fs::write(&idx_file, corrupt).unwrap();
        let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let read = reopened
            .call_tool("ket_read", &json!({ "symbol": "math::compute" }))
            .unwrap();
        assert_eq!(
            witness_ids_from_read(&read),
            BTreeSet::from(["suite:src/math.rs:test_compute".to_string()])
        );
        let healed = fs::read(&idx_file).unwrap();
        assert!(ket_lang::suites::WitnessIndex::decode_binary(&healed).is_ok());
    }

    {
        let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        attach_fast_verifier(&mut ws);
        let alice = ActorKeyPair::generate("alice").unwrap();
        ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
        let f0 = ws.repo.frontier_id();
        let land = signed_land(
            &mut ws,
            json!({
                "actorId": "alice",
                "symbol": "math::test_compute",
                "baseFrontier": f0,
                "intent": "Exercise aux too",
                "code": "fn test_compute() { assert_eq!(compute(2), 3); assert_eq!(aux(2), 4); }"
            }),
            &alice,
        );
        assert_eq!(land["ok"], true, "{land}");
        ws.persist_all().unwrap();
    }
    fs::write(&idx_file, &genesis_index_bytes).unwrap();
    {
        let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let read_aux = reopened
            .call_tool("ket_read", &json!({ "symbol": "math::aux" }))
            .unwrap();
        assert_eq!(
            witness_ids_from_read(&read_aux),
            BTreeSet::from(["suite:src/math.rs:test_compute".to_string()]),
            "stale F0 cache must incrementally catch up to F1"
        );
    }

    let other_root = tempfile::tempdir().unwrap();
    fs::create_dir_all(other_root.path().join("src")).unwrap();
    fs::write(
        other_root.path().join("src/other.rs"),
        "pub fn z() {}\n#[test]\nfn test_z() { z(); }\n",
    )
    .unwrap();
    {
        let _other = KetWorkspaceServer::new(other_root.path(), None, McpProfile::Agent).unwrap();
    }
    let foreign_bytes = fs::read(index_path(other_root.path())).unwrap();
    fs::write(&idx_file, foreign_bytes).unwrap();
    {
        let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let read_aux = reopened
            .call_tool("ket_read", &json!({ "symbol": "math::aux" }))
            .unwrap();
        assert_eq!(
            witness_ids_from_read(&read_aux),
            BTreeSet::from(["suite:src/math.rs:test_compute".to_string()])
        );
    }

    #[cfg(unix)]
    {
        let decoy_dir = tempfile::tempdir().unwrap();
        let decoy = decoy_dir.path().join("decoy.bin");
        fs::write(&decoy, b"sentinel-do-not-overwrite").unwrap();
        fs::remove_file(&idx_file).unwrap();
        std::os::unix::fs::symlink(&decoy, &idx_file).unwrap();

        let mut reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        let read_aux = reopened
            .call_tool("ket_read", &json!({ "symbol": "math::aux" }))
            .unwrap();
        assert_eq!(
            witness_ids_from_read(&read_aux),
            BTreeSet::from(["suite:src/math.rs:test_compute".to_string()])
        );
        assert_eq!(
            fs::read(&decoy).unwrap(),
            b"sentinel-do-not-overwrite",
            "symlink target must never be overwritten"
        );
        fs::remove_file(&idx_file).unwrap();
    }
}

#[test]
fn witness_index_preserves_pinned_snapshots_grouped_reads_and_acl_changes() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/math.rs"),
        "pub fn aaa_other(x: i64) -> i64 { x + 2 }\n\
         pub fn compute(x: i64) -> i64 { x + 1 }\n\
         #[test]\n\
         fn test_v0() { assert_eq!(compute(1), 2); }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/secret_mod.rs"),
        "use crate::math::compute;\n\
         #[test]\n\
         fn test_secret_compute() { assert_eq!(compute(5), 6); }\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent(
        "bob",
        &bob.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["math".to_string()],
            ..CapabilityPolicy::default()
        },
    );

    let page1 = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["math::aaa_other", "math::compute"],
                "depth": 0,
                "limit": 1,
                "pinSnapshot": true
            }),
        )
        .unwrap();
    assert_eq!(page1["ok"], true, "{page1}");
    assert_eq!(page1["frontier"], "F0");
    let cursor = page1["nextCursor"].as_str().unwrap().to_string();

    let f0 = ws.repo.frontier_id();
    let land = signed_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "math::test_v0",
            "baseFrontier": f0,
            "intent": "Switch test_v0 to aaa_other",
            "code": "fn test_v0() { assert_eq!(aaa_other(1), 3); }"
        }),
        &alice,
    );
    assert_eq!(land["ok"], true, "{land}");

    let page2 = ws
        .call_tool(
            "ket_read",
            &json!({
                "symbols": ["math::aaa_other", "math::compute"],
                "depth": 0,
                "limit": 1,
                "pinSnapshot": true,
                "cursor": cursor
            }),
        )
        .unwrap();
    assert_eq!(page2["ok"], true, "{page2}");
    assert_eq!(page2["frontier"], "F0");
    assert_eq!(page2["pinnedSnapshot"], true);
    let f0_ids = witness_ids_from_grouped(&page2);
    assert!(
        f0_ids.contains("suite:src/math.rs:test_v0"),
        "pinned F0 snapshot must still see F0 witness test_v0: {page2}"
    );

    let live_read = ws
        .call_tool("ket_read", &json!({ "symbol": "math::compute" }))
        .unwrap();
    let live_ids = witness_ids_from_read(&live_read);
    assert!(
        !live_ids.contains("suite:src/math.rs:test_v0"),
        "live F1 must not see test_v0 on compute: {live_read}"
    );
    assert!(live_ids.contains("suite:src/secret_mod.rs:test_secret_compute"));

    let bob_denied = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "symbol": "math::compute" }),
        )
        .unwrap();
    assert!(
        witness_ids_from_read(&bob_denied).is_empty(),
        "bob must not see secret_mod witness: {bob_denied}"
    );

    ws.register_public_key_agent(
        "bob",
        &bob.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["math".to_string(), "secret_mod".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    let bob_granted = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "symbol": "math::compute" }),
        )
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&bob_granted),
        BTreeSet::from(["suite:src/secret_mod.rs:test_secret_compute".to_string()]),
        "granting secret_mod must immediately expose witness to bob: {bob_granted}"
    );

    ws.register_public_key_agent(
        "bob",
        &bob.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["math".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    let bob_revoked = ws
        .call_tool(
            "ket_read",
            &json!({ "actorId": "bob", "symbol": "math::compute" }),
        )
        .unwrap();
    assert!(
        witness_ids_from_read(&bob_revoked).is_empty(),
        "revoking secret_mod must immediately hide witness from bob: {bob_revoked}"
    );

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    let (client, url, auth, session) = http_mcp_session(&daemon);
    let http_page2 = http_call_tool(
        &client,
        &url,
        &auth,
        &session,
        2,
        "ket_read",
        &json!({
            "symbols": ["math::aaa_other", "math::compute"],
            "depth": 0,
            "limit": 1,
            "pinSnapshot": true,
            "cursor": cursor
        }),
    );
    assert_eq!(http_page2["frontier"], "F0");
    assert!(
        witness_ids_from_grouped(&http_page2).contains("suite:src/math.rs:test_v0"),
        "HTTP pinned F0 snapshot must see F0 witness test_v0: {http_page2}"
    );
}

#[test]
fn witness_index_persists_and_updates_external_v2_plugin_witnesses() {
    let plugin_dir = tempfile::tempdir().unwrap();
    let plugin_path = plugin_dir.path().join("toy_witness_v2.py");
    let make_script = |prefix: &str| {
        format!(
            r#"import json, sys

for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req["params"]
    if m == "plugin/capabilities":
        res = {{
            "protocol": "ket.plugin/v2",
            "id": "toy",
            "extensions": [".toy"],
            "spanIndexed": True,
            "discoverTests": True,
            "packageContext": True
        }}
    elif m == "plugin/parse_files":
        files_out = []
        for f in p["files"]:
            path = f["filePath"]
            mod = f["module"]
            src = f["source"]
            nodes = []
            for raw in src.splitlines():
                line_s = raw.strip()
                if line_s.startswith("fn "):
                    name = line_s[3:].split("(", 1)[0].strip()
                    nodes.append({{
                        "id": f"toy_{{mod}}_{{name}}",
                        "module": mod,
                        "filePath": path,
                        "name": name,
                        "kind": "function",
                        "language": "toy",
                        "body": line_s,
                        "exported": True,
                        "isDefaultExport": False,
                        "spanIndexed": True,
                        "symbolSpans": []
                    }})
            files_out.append({{"nodes": nodes}})
        res = {{"files": files_out}}
    elif m == "plugin/discover_tests":
        nodes = p["nodes"]
        impl_ids = [n["id"] for n in nodes if not n["name"].startswith("test_")]
        cases = []
        for n in nodes:
            if n["name"].startswith("test_"):
                targets = sorted(set([n["id"]] + impl_ids))
                cases.append({{
                    "nodeId": n["id"],
                    "witness": {{
                        "id": f"toy:{prefix}{{n['name']}}",
                        "description": n["name"],
                        "code": n["body"],
                        "targetNodes": targets
                    }}
                }})
        res = {{"cases": cases}}
    else:
        res = {{}}
    print(json.dumps({{"jsonrpc": "2.0", "id": req["id"], "result": res}}), flush=True)
"#
        )
    };

    let script_v1 = make_script("v1:");
    fs::write(&plugin_path, &script_v1).unwrap();
    let pin_v1 = ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: plugin_path.display().to_string(),
        expected_sha512: ket_lang::sha512_hex(script_v1.as_bytes()),
    };

    let ws_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    fs::write(ws_dir.path().join("impl.toy"), "fn green() {}\n").unwrap();
    fs::write(ws_dir.path().join("spec.toy"), "fn test_green() {}\n").unwrap();

    ket_daemon::workspace::init_with_plugins(
        ws_dir.path(),
        Some("admin"),
        Some(key_home.path()),
        &ket_daemon::InitKeyMode::Default,
        None,
        vec![pin_v1],
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new_with_key_home(
        ws_dir.path(),
        None,
        McpProfile::Agent,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();

    let read_v1 = ws
        .call_tool("ket_read", &json!({ "symbol": "impl::green" }))
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&read_v1),
        BTreeSet::from(["toy:v1:test_green".to_string()]),
        "plugin witness v1 must be discovered: {read_v1}"
    );
    ws.persist_all().unwrap();
    drop(ws);

    let mut reopened = KetWorkspaceServer::new_with_key_home(
        ws_dir.path(),
        None,
        McpProfile::Agent,
        Some(key_home.path().to_path_buf()),
    )
    .unwrap();
    let reopened_v1 = reopened
        .call_tool("ket_read", &json!({ "symbol": "impl::green" }))
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&reopened_v1),
        BTreeSet::from(["toy:v1:test_green".to_string()]),
        "reopened workspace must serve persisted plugin witness v1: {reopened_v1}"
    );

    let mut second_test = reopened
        .repo
        .graph
        .get_node("toy_spec_test_green")
        .unwrap()
        .clone();
    second_test.id = "toy_spec_test_blue".to_string();
    second_test.name = "test_blue".to_string();
    second_test.body = "fn test_blue() {}".to_string();
    reopened.repo.graph.upsert_node(second_test);
    let after_add = reopened
        .call_tool("ket_read", &json!({ "symbol": "impl::green" }))
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&after_add),
        BTreeSet::from([
            "toy:v1:test_blue".to_string(),
            "toy:v1:test_green".to_string(),
        ]),
        "plugin witness index must update on plugin node addition: {after_add}"
    );

    let script_v2 = make_script("v2:");
    fs::write(&plugin_path, &script_v2).unwrap();
    let pin_v2 = ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: plugin_path.display().to_string(),
        expected_sha512: ket_lang::sha512_hex(script_v2.as_bytes()),
    };
    let mut reg_v2 = ket_lang::create_default_language_registry();
    reg_v2
        .register_external_plugin(pin_v2.clone(), SandboxPolicy::default())
        .unwrap();
    reopened.registry = Arc::new(reg_v2);
    reopened.external_plugins = vec![pin_v2];
    let after_upgrade = reopened
        .call_tool("ket_read", &json!({ "symbol": "impl::green" }))
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&after_upgrade),
        BTreeSet::from([
            "toy:v2:test_blue".to_string(),
            "toy:v2:test_green".to_string(),
        ]),
        "plugin pin upgrade must refresh plugin witnesses: {after_upgrade}"
    );
}

#[test]
fn witness_index_is_compatible_with_fsck_and_readonly_snapshot() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/lib.rs"),
        "pub fn f() -> i32 { 1 }\n#[test]\nfn test_f() { assert_eq!(f(), 1); }\n",
    )
    .unwrap();

    {
        let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
        ws.persist_all().unwrap();
        let _ = ws
            .call_tool("ket_read", &json!({ "symbol": "lib::f" }))
            .unwrap();
    }
    let idx = index_path(root.path());
    assert!(idx.is_file());

    let fsck_report = ket_daemon::workspace::maintenance::fsck(root.path(), false, None).unwrap();
    assert!(fsck_report.starts_with("OK."), "unexpected fsck: {fsck_report}");

    fs::remove_file(&idx).unwrap();
    let snap = ReadOnlyWorkspaceSnapshot::load(root.path()).unwrap();
    assert!(!snap.merkle_root.is_empty());
    assert!(
        !idx.exists(),
        "ReadOnlyWorkspaceSnapshot must never write .ket/witness-index.bin"
    );
}

#[test]
fn witness_index_handles_ts_import_resolution_edits_and_reopen_equivalence() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("src")).unwrap();
    fs::write(
        root.path().join("src/util.ts"),
        "export function helper(x: number): number { return x + 1; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/other.ts"),
        "export function helper(x: number): number { return x * 2; }\n",
    )
    .unwrap();
    fs::write(
        root.path().join("src/util.test.ts"),
        "import { helper } from './util';\nexport const ok = helper(1);\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Agent).unwrap();
    attach_fast_verifier(&mut ws);

    let util_read = ws
        .call_tool("ket_read", &json!({ "symbol": "src__util::helper" }))
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&util_read),
        BTreeSet::from(["suite:src/util.test.ts".to_string()]),
        "{util_read}"
    );
    let other_read = ws
        .call_tool("ket_read", &json!({ "symbol": "src__other::helper" }))
        .unwrap();
    assert!(
        witness_ids_from_read(&other_read).is_empty(),
        "bound TS import must suppress unbound collision on other::helper: {other_read}"
    );

    let util_node_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__util", "helper")
        .unwrap()
        .id
        .clone();
    ws.repo.graph.remove_node(&util_node_id);

    let after_delete = ws
        .call_tool("ket_read", &json!({ "symbol": "src__other::helper" }))
        .unwrap();
    assert_eq!(
        witness_ids_from_read(&after_delete),
        BTreeSet::from(["suite:src/util.test.ts".to_string()]),
        "deleting imported TS symbol must re-resolve bound set and fall back to other::helper: {after_delete}"
    );

    let exhaustive = ket_lang::suites::all_witnesses(&ws.registry, &ws.repo.graph).unwrap();
    let other_id = ws
        .repo
        .graph
        .find_by_module_and_name("src__other", "helper")
        .unwrap()
        .id
        .clone();
    let expected: BTreeSet<String> = exhaustive
        .iter()
        .filter(|w| w.target_nodes.iter().any(|t| t == &other_id))
        .map(|w| w.id.clone())
        .collect();
    assert_eq!(witness_ids_from_read(&after_delete), expected);
}
