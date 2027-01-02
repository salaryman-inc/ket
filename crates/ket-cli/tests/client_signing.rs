use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const CODE: &str = "export function pay(x: number): number { return x + 1; }";

fn workspace() -> (tempfile::TempDir, KetWorkspaceServer, ActorKeyPair, Value) {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("m.ts"),
        "export function pay(x: number): number { return x; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    let key = ActorKeyPair::generate("agent").unwrap();
    ws.register_public_key_agent(
        "agent",
        &key.public_key_b64,
        CapabilityPolicy {
            allowed_nodes: vec!["*".into()],
            allow_new_network_effect: false,
            allow_new_db_effect: false,
            protected_witnesses: vec![],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();
    let request = json!({"actorId":"agent","module":"m","symbol":"pay","code":CODE});
    (root, ws, key, request)
}

fn ket(root: &Path, args: &[&str]) -> String {
    let home = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn request_only_signatures_never_enter_history_or_the_queue() {
    let (root, mut ws, key, mut request) = workspace();
    let legacy = format!("ket-client-edit-v1:agent:m:{CODE}");
    request["clientSignature"] = key.sign_bytes(legacy.as_bytes()).unwrap().into();
    let state = root.path().join(".ket/state.json");
    let before = fs::read(&state).unwrap();
    for tool in ["ket_land", "ket_edit"] {
        let result = ws.call_tool(tool, &request).unwrap();
        assert_eq!(result["status"], "security_rejected", "{result}");
        assert!(result["reason"].as_str().unwrap().contains("prepareOnly"));
        assert_eq!(fs::read(&state).unwrap(), before);
        request["solve"] = false.into();
    }
    drop(ws);
    let reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F0");
    assert!(reopened.log.entries.is_empty());
    assert!(reopened.repo.pending_patches.is_empty());
}

#[test]
fn legacy_pending_edit_cannot_be_solved_after_restart_but_can_be_withdrawn() {
    let (root, mut ws, key, mut request) = workspace();
    request["prepareOnly"] = true.into();
    let proposal = ws.call_tool("ket_edit", &request).unwrap();
    let mut patch: CausalPatch = serde_json::from_value(proposal["unsignedPatch"].clone()).unwrap();
    let legacy = format!("ket-client-edit-v1:agent:m:{CODE}");
    patch.signature = Some(key.sign_bytes(legacy.as_bytes()).unwrap());
    let id = patch.id.clone();
    ws.repo.submit_patch(patch);
    ws.persist_all().unwrap();
    drop(ws);

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    let solve_prep = ws
        .call_tool("ket_solve", &json!({"actorId": "agent", "prepareOnly": true}))
        .unwrap();
    let solve_sig = key
        .sign_bytes(
            &base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                solve_prep["canonicalPayloadB64"].as_str().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let solve_res = ws
        .call_tool(
            "ket_solve",
            &json!({
                "actorId": "agent",
                "nonce": solve_prep["nonce"],
                "timestamp": solve_prep["timestamp"],
                "signature": solve_sig,
            }),
        )
        .unwrap();
    assert!(
        solve_res["report"]["advancedPatchIds"]
            .as_array()
            .unwrap()
            .is_empty(),
        "legacy pending edit must never advance frontier: {solve_res}"
    );
    let quarantined = solve_res["quarantinedPatches"].as_array().unwrap();
    assert_eq!(quarantined.len(), 1, "{solve_res}");
    assert_eq!(quarantined[0]["patchId"], id);
    assert!(
        quarantined[0]["reason"]
            .as_str()
            .is_some_and(|r| r.contains(&id) && r.contains("signature")),
        "{solve_res}"
    );
    assert!(ws.log.entries.is_empty());
    assert_eq!(ws.repo.frontier_id(), "F0");
    assert!(ws.repo.pending_patches.is_empty());
    let w_prep = ws
        .call_tool(
            "ket_withdraw",
            &json!({"patchId": id, "actorId": "agent", "prepareOnly": true}),
        )
        .unwrap();
    let w_sig = key
        .sign_bytes(
            &base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                w_prep["canonicalPayloadB64"].as_str().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    let withdraw_res = ws
        .call_tool(
            "ket_withdraw",
            &json!({
                "patchId": id,
                "actorId": "agent",
                "nonce": w_prep["nonce"],
                "timestamp": w_prep["timestamp"],
                "signature": w_sig,
            }),
        )
        .unwrap();
    assert_eq!(withdraw_res["ok"], true, "{withdraw_res}");
    assert_eq!(withdraw_res["dismissedQuarantined"], true, "{withdraw_res}");
    assert!(ws.repo.pending_patches.is_empty());
    assert!(ws.quarantined_patches.is_empty());
}

#[test]
fn full_patch_signatures_survive_restart_log_and_git_export() {
    for tool in ["ket_land", "ket_edit"] {
        let (root, mut ws, key, mut request) = workspace();
        request["solve"] = (tool == "ket_land").into();
        request["prepareOnly"] = true.into();
        let state = root.path().join(".ket/state.json");
        let before = fs::read(&state).unwrap();
        let proposal = ws.call_tool(tool, &request).unwrap();
        assert_eq!(proposal, ws.call_tool(tool, &request).unwrap());
        assert_eq!(fs::read(&state).unwrap(), before);
        assert!(ws.repo.pending_patches.is_empty());
        assert!(ws.log.entries.is_empty());
        let mut patch: CausalPatch =
            serde_json::from_value(proposal["unsignedPatch"].clone()).unwrap();
        assert!(patch.signature.is_none());
        request["prepareOnly"] = false.into();
        request["clientSignature"] = sign_patch(&mut patch, &key).unwrap().into();
        let mut altered = request.clone();
        altered["intent"] = "changed after review".into();
        let rejected = ws.call_tool(tool, &altered).unwrap();
        assert_eq!(rejected["status"], "security_rejected", "{rejected}");
        let result = ws.call_tool(tool, &request).unwrap();
        assert_eq!(result["ok"], true, "{result}");
        assert_eq!(result["patchId"], patch.id);
        let replay = ws.call_tool(tool, &request).unwrap();
        assert_eq!(replay["status"], "security_rejected", "{replay}");
        if tool == "ket_edit" {
            assert_eq!(result["status"], "queued");
            drop(ws);
            ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
            let s_prep = ws
                .call_tool("ket_solve", &json!({"actorId": "agent", "prepareOnly": true}))
                .unwrap();
            let s_sig = key
                .sign_bytes(
                    &base64::Engine::decode(
                        &base64::engine::general_purpose::STANDARD,
                        s_prep["canonicalPayloadB64"].as_str().unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
            assert_eq!(
                ws.call_tool(
                    "ket_solve",
                    &json!({
                        "actorId": "agent",
                        "nonce": s_prep["nonce"],
                        "timestamp": s_prep["timestamp"],
                        "signature": s_sig,
                    }),
                )
                .unwrap()["ok"],
                true
            );
        }
        drop(ws);
        let reopened = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
        assert_eq!(reopened.repo.frontier_id(), "F1");
        assert_eq!(reopened.log.entries.len(), 1);
        assert_eq!(reopened.log.entries[0].patch, patch);
        assert!(reopened.log.verify_integrity(Some(&reopened.keys)).ok);
        drop(reopened);
        assert!(ket(root.path(), &["log"]).contains("signature=verified"));
        ket(root.path(), &["git-export", ".", "export"]);
        let exported = fs::read_to_string(root.path().join("export/m.ts")).unwrap();
        assert!(exported.contains("return x + 1"), "{exported}");
    }
}
