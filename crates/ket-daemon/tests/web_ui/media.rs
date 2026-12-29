use super::*;
#[test]
#[ignore = "requires vector worker"]
fn signed_vector_review() {
    let dir = std::path::PathBuf::from(std::env::var_os("KET_MEDIA_TEST_ROOT").unwrap());
    let mut ws = KetWorkspaceServer::new(&dir, None, McpProfile::Full).unwrap();
    let raw = br#"<svg><symbol id="star">A</symbol></svg>"#;
    let id = ws.repo.graph.find_by_name("id:star")[0].id.clone();
    let reviewer = ActorKeyPair::generate("reviewer").unwrap();
    ws.register_public_key_agent(
        "reviewer",
        &reviewer.public_key_b64,
        CapabilityPolicy::operator_enrolled(),
    );
    let agents = ["B", "C"].map(|name| ActorKeyPair::generate(name).unwrap());
    for key in &agents {
        ws.register_public_key_agent(
            &key.actor_id,
            &key.public_key_b64,
            CapabilityPolicy::operator_enrolled(),
        );
    }
    ws.persist_all().unwrap();
    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();
    for key in &agents {
        rpc_call(
            &daemon,
            "ket_read",
            &sign_read_args(key, json!({"nodeId":id}), None).unwrap(),
        );
    }
    for (key, expected) in agents.iter().zip(["collapsed", "superposition"]) {
        let code = std::str::from_utf8(raw)
            .unwrap()
            .replace('A', &key.actor_id);
        let result = signed_rpc_call(
            &daemon,
            "ket_land",
            json!({"actorId":key.actor_id,"nodeId":id,"intent":"Edit symbol","code":code}),
            key,
        );
        assert_eq!(result["status"], expected, "{result}");
    }
    let preview: Value = agent()
        .get(format!("{}/api/ui/media/{id}/1", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(
        preview["data"],
        B64.encode(br#"<svg><symbol id="star">C</symbol></svg>"#)
    );
    let mut args =
        json!({"actorId":"reviewer","nodeId":id,"take":2,"kind":"resolve_superposition"});
    let (status, prepared) = ui_post(&daemon, "/api/ui/prepare-resolve", &args);
    assert_eq!(status, 200, "{prepared}");
    let payload = B64
        .decode(prepared["canonicalPayloadB64"].as_str().unwrap())
        .unwrap();
    assert_eq!(ui_post(&daemon, "/api/ui/submit-signed", &args).0, 403);
    args["clientSignature"] = json!(reviewer.sign_bytes(&payload).unwrap());
    let (status, result) = ui_post(&daemon, "/api/ui/submit-signed", &args);
    assert_eq!(status, 200, "{result}");
    assert_eq!(result["remainingSuperpositions"], 0);
}
