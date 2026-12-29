use ket_crypto::{authorize_cosigner, CapabilityPolicy};
use ket_daemon::{workspace::init_with_plugins, InitKeyMode, KetWorkspaceServer, McpProfile};
use ket_lang::ExternalLanguagePluginPin;
use serde_json::json;
use std::fs;

fn workspace(source: &str, external: bool) -> (tempfile::TempDir, KetWorkspaceServer) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let keys = dir.path().join("keys");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("main.blood"), source).unwrap();
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/blood/blood.py");
    let pin = ExternalLanguagePluginPin {
        id: "blood".into(),
        extensions: vec![".blood".into()],
        entry_path: path.into(),
        expected_sha512: ket_lang::sha512_hex(&fs::read(path).unwrap()),
    };
    init_with_plugins(
        &root,
        Some("operator"),
        Some(&keys),
        &InitKeyMode::NewIdentity,
        None,
        if external { vec![pin] } else { vec![] },
    )
    .unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(keys)).unwrap();
    ws.ensure_agent("agent-net").unwrap();
    (dir, ws)
}

#[test]
fn policy_blocks_blood_service_escalation() {
    for external in [true, false] {
        policy_blocks_blood_service_escalation_with(external);
    }
}

fn policy_blocks_blood_service_escalation_with(external: bool) {
    let (_dir, mut ws) = workspace("namespace demo\nfn compute() -> u64 { 1 }\n", external);
    for (service, reason) in [
        ("std.sys.Net", "new_network_effect_requires_cosign"),
        ("std.sys.Fs", "new_fs_effect_requires_cosign"),
        ("sql.Db", "new_db_effect_requires_cosign"),
    ] {
        let code = format!("fn compute() -> u64 needs {{ {service} }} {{ 1 }}");
        let bound = ws
            .registry
            .get_adapter("blood")
            .unwrap()
            .bind_edit(
                &ws.repo.graph,
                &ket_lang::LanguageBindRequest {
                    module: "main".into(),
                    code: code.clone(),
                    target_node_id: None,
                    behavior_tags: vec![],
                },
            )
            .unwrap();
        let patch = serde_json::from_value(json!({
            "id":"p1","intent":"change service","baseFrontier":"F0","author":"agent-net","mutates":bound.ops
        })).unwrap();
        let approve = |who: &str, policy: &CapabilityPolicy| {
            authorize_cosigner(
                &CapabilityPolicy::default(),
                false,
                who,
                policy,
                &patch,
                "dev",
                false,
            )
        };
        assert!(approve("agent-net", &CapabilityPolicy::operator_full()).is_err());
        assert!(approve("peer", &CapabilityPolicy::default()).is_err());
        approve("peer", &CapabilityPolicy::operator_full()).unwrap();
        let result = ws
            .call_tool(
                "ket_land",
                &json!({
                    "actorId":"agent-net","module":"main","symbol":"compute","code":code
                }),
            )
            .unwrap();
        assert_eq!(result["decision"]["reason"], reason, "{result}");
    }
}

#[test]
#[ignore = "requires Blood 0.0.26 on the sandbox PATH"]
fn blood_check_and_land() {
    for external in [true, false] {
        blood_check_and_land_with(external);
    }
}

fn blood_check_and_land_with(external: bool) {
    for tool in ["ket_check", "ket_land"] {
        for (body, ok) in [("unknown()", false), ("2", false), ("1 + 0", true)] {
            let (_dir, mut ws) = workspace(
                concat!(
                    "namespace demo\nfn compute() -> u64 { 1 }\n",
                    "test \"correct\" { assert compute() == 1 }\n"
                ),
                external,
            );
            let mut args = json!({
                "actorId":"agent-net","module":"main","symbol":"compute",
                "code":format!("fn compute() -> u64 {{ {body} }}")
            });
            if tool == "ket_land" {
                args["prepareOnly"] = json!(true);
                let prep = ws.call_tool(tool, &args).unwrap();
                let mut patch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
                args["prepareOnly"] = json!(false);
                args["clientSignature"] = json!(ket_crypto::sign_patch(
                    &mut patch,
                    ws.keys.get("agent-net").unwrap()
                )
                .unwrap());
            }
            let result = ws.call_tool(tool, &args).unwrap();
            if body == "unknown()" {
                assert!(result.to_string().contains("unbound_name"), "{result}");
            }
            if body == "2" {
                assert!(result.to_string().contains("2 != 1"), "{result}");
            }
            assert_eq!(result["ok"], ok, "{result}");
        }
    }
}

#[test]
fn missing_blood_fails_closed() {
    for external in [true, false] {
        missing_blood_fails_closed_with(external);
    }
}

fn missing_blood_fails_closed_with(external: bool) {
    if std::process::Command::new("blood")
        .arg("--version")
        .output()
        .is_ok()
    {
        return;
    }
    let (_dir, mut ws) = workspace("namespace demo\nfn compute() -> u64 { 1 }\n", external);
    let result = ws.call_tool("ket_check", &json!({
        "actorId":"agent-net","module":"main","symbol":"compute","code":"fn compute() -> u64 { 2 }"
    })).unwrap();
    assert_eq!(result["ok"], false, "{result}");
    assert!(
        result
            .to_string()
            .contains("Blood verification unavailable"),
        "{result}"
    );
}

#[test]
fn native_model_probe_spec_is_protected() {
    let (_dir, ws) = workspace("namespace demo\ntest \"limit\" { assert true }\n", false);
    let tests: ket_lang::suites::TestPolicy = serde_json::from_value(json!({
        "behavioralProbes": [{"id":"demo.limit","kind":"blood-model","specFiles":["main.blood"]}]
    }))
    .unwrap();
    let case = ws
        .registry
        .get_adapter("blood")
        .unwrap()
        .discover_tests(&ws.repo.graph)
        .unwrap()
        .remove(0);
    let node = ws.repo.graph.get_node(&case.node_id).unwrap();
    let patch = serde_json::from_value(json!({
        "id":"drop","intent":"remove model","baseFrontier":"F0","author":"agent-net",
        "mutates":[{"kind":"RemoveNode","nodeId":case.node_id}]
    }))
    .unwrap();
    let decision = ket_crypto::authorize_patch_with_context(
        &CapabilityPolicy::default(),
        &patch,
        &tests.configured_spec_files(),
        std::slice::from_ref(node.file_path.as_ref().unwrap()),
    );
    assert!(matches!(
        decision,
        ket_crypto::AuthDecision::DeniedProtectedWitness { .. }
    ));
}
