use ket_daemon::{KetHttpDaemon, KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[test]
fn streamable_http_auth_version_sessions_and_read_only_nodes() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(
        root.path().join("m.ts"),
        "export function f() { return 0; }\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    ws.ensure_agent("anonymous").unwrap();
    let shared = Arc::new(Mutex::new(ws));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();
    let client: ureq::Agent = ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let url = format!("{}/mcp", daemon.addr);
    let auth = format!("Bearer {}", daemon.token());
    let post = || client.post(&url).header("Authorization", &auth);
    let rpc = |method: &str| json!({"jsonrpc":"2.0","id":1,"method":method,"params":{"uri":"ket://node/fn_m_f"}});
    assert_eq!(client.get(&url).call().unwrap().status(), 401);
    assert_eq!(
        post()
            .header("Origin", "https://example.invalid")
            .send_json(rpc("initialize"))
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        post().send_json(rpc("resources/list")).unwrap().status(),
        400
    );
    let mut init = post().send_json(rpc("initialize")).unwrap();
    let session = init.headers()["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(!session.is_empty());
    let body: Value = init.body_mut().read_json().unwrap();
    assert_eq!(
        body["result"]["capabilities"]["resources"]["subscribe"],
        true
    );
    let request = || post().header("Mcp-Session-Id", &session);
    assert_eq!(
        request()
            .header("MCP-Protocol-Version", "bad")
            .send_json(rpc("ping"))
            .unwrap()
            .status(),
        400
    );
    let mut read = request()
        .header("Accept", "text/event-stream")
        .send_json(rpc("resources/read"))
        .unwrap();
    assert_eq!(read.headers()["content-type"], "text/event-stream");
    let data = read.body_mut().read_to_string().unwrap();
    let node: Value =
        serde_json::from_str(data.trim().strip_prefix("data:").unwrap().trim()).unwrap();
    assert!(node["result"]["contents"][0]["text"]
        .as_str()
        .unwrap()
        .contains("return 0"));
    let proposal=shared.lock().unwrap().call_tool("ket_land",&json!({
        "actorId":"anonymous","symbol":"f","code":"export function f() { return 1; }","prepareOnly":true
    })).unwrap();
    assert_eq!(proposal["unsignedPatch"]["readDeps"], json!([]));
    let mut unknown = rpc("resources/subscribe");
    unknown["params"]["uri"] = json!("ket://node/absent");
    let err: Value = request()
        .send_json(unknown)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap();
    assert_eq!(err["error"]["code"], -32002);
    assert_eq!(
        request()
            .send_json(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .unwrap()
            .status(),
        202
    );
    assert_eq!(
        client
            .delete(&url)
            .header("Authorization", &auth)
            .header("Mcp-Session-Id", &session)
            .call()
            .unwrap()
            .status(),
        204
    );
    assert_eq!(request().send_json(rpc("ping")).unwrap().status(), 404);
}
