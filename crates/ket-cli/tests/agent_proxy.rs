use ket_agent::AgentSigner;
use ket_core::{BindingContext, BINDING_CONTEXT_VERSION};
use ket_crypto::{issue_signed_cert, sign_cert, ActorKeyPair, CertScope, ShortLivedCert};
use ket_daemon::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

fn ket(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ket"));
    command
        .current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("home"))
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_WEBHOOK_SECRET");
    command
}

fn run(root: &Path, args: &[&str]) {
    let out = ket(root).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Peer {
    process: Process,
    messages: Receiver<Value>,
    updates: Vec<String>,
}

impl Peer {
    fn start(root: &Path, args: &[&str]) -> Self {
        let mut process = Process(
            ket(root)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let output = process.0.stdout.take().unwrap();
        let (sender, messages) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if sender.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut peer = Self {
            process,
            messages,
            updates: Vec::new(),
        };
        let init = peer.rpc("initialize",json!({"protocolVersion":"2025-06-18","clientInfo":{"name":"fixture","version":"1"},"capabilities":{}}));
        assert_eq!(init["capabilities"]["resources"]["subscribe"], true);
        assert_eq!(init["capabilities"]["prompts"]["listChanged"], false);
        assert_eq!(init["protocolVersion"], "2025-06-18");
        peer.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
        peer
    }
    fn send(&mut self, value: &Value) {
        let stdin = self.process.0.stdin.as_mut().unwrap();
        writeln!(stdin, "{value}").unwrap();
        stdin.flush().unwrap();
    }
    fn receive(&mut self) -> Option<Value> {
        let msg = self
            .messages
            .recv_timeout(Duration::from_secs(30))
            .expect("missing MCP response");
        if msg["method"] == "notifications/resources/updated" {
            self.updates
                .push(msg["params"]["uri"].as_str().unwrap().to_string());
            return None;
        }
        assert_eq!(msg["id"], "request", "{msg}");
        assert!(msg["error"].is_null(), "{msg}");
        Some(msg["result"].clone())
    }
    fn wait_update(&mut self, uri: &str) {
        while !self.updates.iter().any(|u| u == uri) {
            assert!(self.receive().is_none());
        }
        self.updates
            .remove(self.updates.iter().position(|u| u == uri).unwrap());
    }
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        let mut request = json!({"jsonrpc":"2.0","method":method,"id":"request"});
        request["params"] = params;
        self.send(&request);
        loop {
            if let Some(result) = self.receive() {
                return result;
            }
        }
    }
    fn rpc_raw(&mut self, method: &str, params: Value) -> Value {
        let mut request = json!({"jsonrpc":"2.0","method":method,"id":"request"});
        request["params"] = params;
        self.send(&request);
        loop {
            let msg = self
                .messages
                .recv_timeout(Duration::from_secs(30))
                .expect("missing MCP response");
            if msg["method"] == "notifications/resources/updated" {
                self.updates
                    .push(msg["params"]["uri"].as_str().unwrap().to_string());
                continue;
            }
            assert_eq!(msg["id"], "request", "{msg}");
            return msg;
        }
    }
    fn tool(&mut self, name: &str, args: &Value) -> Value {
        let result = self.rpc("tools/call", json!({"name":name,"arguments":args}));
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn read(&mut self, uri: &str) -> Value {
        let result = self.rpc("resources/read", json!({"uri":uri}));
        serde_json::from_str(result["contents"][0]["text"].as_str().unwrap()).unwrap()
    }
}

#[test]
fn two_certified_proxies_and_stdio_observe_land_conflict_and_resolution() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def price():\n    return 0\n").unwrap();
    run(&root, &["init"]);
    for actor in ["alice", "bob"] {
        run(
            &root,
            &[
                "actor",
                "keygen",
                actor,
                "--key",
                &format!("../{actor}.key"),
                "--public-out",
                &format!("../{actor}.pub"),
            ],
        );
        run(
            &root,
            &[
                "cert",
                "issue",
                actor,
                "--public-key",
                &format!("../{actor}.pub"),
                "--out",
                &format!("../{actor}.cert"),
                "--allowed-modules",
                "m",
            ],
        );
    }
    let mut daemon = Process(
        ket(&root)
            .args(["serve-http", ".", "--profile", "agent", "--port", "0"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let descriptor: Value = loop {
        if let Ok(raw) = fs::read(root.join(".ket/daemon.json")) {
            break serde_json::from_slice(&raw).unwrap();
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(20)
        );
        thread::sleep(Duration::from_millis(25));
    };
    let proxy = |actor: &str| {
        Peer::start(
            &root,
            &[
                "agent-proxy",
                "--daemon",
                descriptor["addr"].as_str().unwrap(),
                "--cert",
                &format!("../{actor}.cert"),
                "--key",
                &format!("../{actor}.key"),
            ],
        )
    };
    let mut a = proxy("alice");
    let mut b = proxy("bob");
    let mut observer = Peer::start(&root, &["serve", "."]);
    let frontier = "ket://frontier";
    let conflicts = "ket://superpositions";
    assert_eq!(
        a.rpc("resources/list", json!({}))["resources"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        b.rpc("resources/templates/list", json!({}))["resourceTemplates"][0]["uriTemplate"],
        "ket://node/{id}"
    );
    assert_eq!(a.read(frontier)["frontier"], "F0");
    assert!(a.read("ket://envs")["environments"].is_array());
    assert_eq!(
        a.rpc("tools/list", json!({}))["tools"][0]["inputSchema"]["type"],
        "object"
    );
    for peer in [&mut a, &mut observer] {
        peer.rpc("resources/subscribe", json!({"uri":frontier}));
    }
    b.rpc("resources/subscribe", json!({"uri":conflicts}));
    let read = a.tool("ket_read", &json!({"symbol":"price"}));
    assert_eq!(read["baseFrontier"], "F0");
    assert_eq!(
        b.tool("ket_read", &json!({"symbol":"price"}))["baseFrontier"],
        "F0"
    );
    let edit = |n| json!({"symbol":"price","code":format!("def price():\n    return {n}\n")});
    let (left, right) = thread::scope(|scope| {
        let left = scope.spawn(|| a.tool("ket_land", &edit(1)));
        let right = b.tool("ket_land", &edit(2));
        (left.join().unwrap(), right)
    });
    for expected in ["collapsed", "superposition"] {
        assert!(
            left["status"] == expected || right["status"] == expected,
            "{left}, {right}"
        );
    }
    a.wait_update(frontier);
    b.wait_update(conflicts);
    observer.wait_update(frontier);
    assert_eq!(
        b.read(conflicts)["activeSuperpositions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    a.rpc("resources/unsubscribe", json!({"uri":frontier}));
    let result = b.tool("ket_resolve", &edit(3));
    assert_eq!(result["ok"], true, "{result}");
    b.wait_update(conflicts);
    observer.wait_update(frontier);
    assert_eq!(observer.read(frontier)["frontier"], "F2");
    let node = a.read(&format!("ket://node/{}", read["nodeId"].as_str().unwrap()));
    assert!(node["code"].as_str().unwrap().contains("return 3"));
    assert_eq!(a.read("ket://status")["logIntegrity"]["ok"], true);
    assert!(a.updates.is_empty());
    assert!(b.updates.is_empty());
    let ws = KetWorkspaceServer::new(&root, None, McpProfile::Full).unwrap();
    assert_eq!(ws.log.entries.len(), 3);
    assert_eq!(ws.log.entries[2].patch.id, result["resolutionPatchId"]);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
    for actor in ["alice", "bob"] {
        assert!(!ws.keys.has_private_key(actor));
        assert!(ws.log.entries[..2]
            .iter()
            .any(|entry| entry.patch.author == actor));
        let raw = fs::read(fixture.path().join(format!("{actor}.key"))).unwrap();
        let key: ActorKeyPair = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            ws.keys.get(actor).unwrap().public_key_b64,
            key.public_key_b64
        );
    }
}

fn signer_fixture() -> (
    tempfile::TempDir,
    KetWorkspaceServer,
    AgentSigner,
    String,
    Value,
) {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("m.py"), "def price():\n    return 0\n").unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    let key = ActorKeyPair::generate("alice").unwrap();
    let secret = key.private_key_b64.clone().unwrap();
    let ca = ActorKeyPair::generate("issuer").unwrap();
    let cert = issue_signed_cert(
        &ca,
        "id",
        "alice",
        &key.public_key_b64,
        0,
        u64::MAX,
        vec!["*".into()],
    )
    .unwrap();
    ws.add_trusted_ca(&ca);
    let signer = AgentSigner::new(key, cert).unwrap();
    assert!(!format!("{signer:?}").contains(&secret));
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ket_land","arguments":{"symbol":"price","code":"def price():\n    return 1\n"}}});
    (root, ws, signer, secret, request)
}

#[test]
fn rejects_substituted_operations_before_signing_and_never_forwards_the_key() {
    let (_root, mut ws, signer, secret, request) = signer_fixture();
    let err = signer
        .forward(request, |req| {
            assert!(!req.to_string().contains(&secret));
            let args = &req["params"]["arguments"];
            assert_eq!(args["prepareOnly"], true);
            assert!(args["clientSignature"].is_null());
            let mut response = ws.call_tool("ket_land", args)?;
            assert_eq!(response["ok"], true, "{response}");
            response["unsignedPatch"]["mutates"][0] = json!({"kind":"RemoveNode","nodeId":"other"});
            Ok(json!({"result":{"content":[{"type":"text","text":response.to_string()}]}}))
        })
        .unwrap_err();
    assert!(err.contains("differs"), "{err}");
    assert!(ws.repo.pending_patches.is_empty());
}

#[test]
fn fresh_preparation_after_racing_writer_but_no_replay_after_transport_loss() {
    let (_root, mut ws, signer, secret, mut request) = signer_fixture();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("bob", &bob.public_key_b64, ket_crypto::CapabilityPolicy::default());
    request["params"]["arguments"]["solve"] = json!(false);
    let mut prepared = Vec::new();
    let mut signatures = Vec::new();
    let mut contexts = Vec::new();
    signer.forward(request.clone(), |req| {
        assert!(!req.to_string().contains(&secret));
        let args = &req["params"]["arguments"];
        if args["prepareOnly"] == false {
            if signatures.is_empty() {
                let mut bob_req = json!({
                    "actorId":"bob","symbol":"price","solve":false,"code":"def price():\n    return 2\n","prepareOnly":true
                });
                let bob_prep = ws.call_tool("ket_edit", &bob_req)?;
                let mut bob_patch: ket_core::CausalPatch =
                    serde_json::from_value(bob_prep["unsignedPatch"].clone()).unwrap();
                bob_req["prepareOnly"] = json!(false);
                bob_req["clientSignature"] = json!(ket_crypto::sign_patch(&mut bob_patch, &bob)?);
                let racing = ws.call_tool("ket_edit", &bob_req)?;
                assert_eq!(racing["status"],"queued","{racing}");
            }
            signatures.push(args["clientSignature"].clone());
        }
        let result = ws.call_tool("ket_land",args)?;
        if args["prepareOnly"] == true {
            prepared.push(result["unsignedPatch"]["id"].clone());
            contexts.push(
                serde_json::from_value::<BindingContext>(result["bindingContext"].clone()).unwrap(),
            );
        }
        Ok(json!({"result":{"isError":result["ok"]==false,"content":[{"type":"text","text":result.to_string()}]}}))
    }).unwrap();
    assert_eq!(prepared, [json!("p_1_alice"), json!("p_2_alice")]);
    assert_eq!(contexts.len(), 2);
    assert_eq!(contexts[0].targets.len(), 1);
    assert!(contexts[0].omitted_target_ids.is_empty());
    assert!(contexts[1].targets.is_empty());
    assert_eq!(contexts[1].omitted_target_ids.len(), 1);
    assert_eq!(signatures.len(), 2);
    assert_ne!(signatures[0], signatures[1]);
    assert_eq!(ws.repo.pending_patches.len(), 2);
    let mut calls = 0;
    let lost = signer.forward(request, |req| {
        calls += 1;
        let args = &req["params"]["arguments"];
        if args["prepareOnly"] == false {
            return Err("response lost".into());
        }
        let result = ws.call_tool("ket_land", args)?;
        Ok(json!({"result":{"content":[{"type":"text","text":result.to_string()}]}}))
    });
    assert_eq!(lost, Err("response lost".into()));
    assert_eq!(calls, 2);
}

#[test]
fn agent_signer_rejects_invalid_and_self_referencing_parents() {
    let (_root, mut ws, signer, _secret, mut request) = signer_fixture();
    request["params"]["arguments"]["parents"] = json!(["missing"]);
    let mut called = 0;
    let response = signer
        .forward(request.clone(), |req| {
            called += 1;
            let args = &req["params"]["arguments"];
            assert_eq!(args["prepareOnly"], true);
            match ws.call_tool("ket_land", args) {
                Ok(result) => Ok(json!({"result":{"isError":false,"content":[{"type":"text","text":result.to_string()}]}})),
                Err(error) => Ok(json!({"result":{"isError":true,"content":[{"type":"text","text":error}]}})),
            }
        })
        .unwrap();
    assert_eq!(called, 1);
    assert_eq!(response["result"]["isError"], true);
    assert!(ws.log.entries.is_empty());
    assert!(ws.repo.pending_patches.is_empty());

    request["params"]["arguments"].as_object_mut().unwrap().remove("parents");
    let err = signer
        .forward(request, |req| {
            let args = &req["params"]["arguments"];
            let mut prepared = ws.call_tool("ket_land", args)?;
            prepared["tips"] = json!(["p_1_alice"]);
            prepared["unsignedPatch"]["parents"] = json!(["p_1_alice"]);
            Ok(json!({"result":{"content":[{"type":"text","text":prepared.to_string()}]}}))
        })
        .unwrap_err();
    assert!(err.contains("causal parent"), "{err}");
    assert!(ws.log.entries.is_empty());
}

#[test]
fn agent_signer_rejects_altered_target_env_or_solve_mode_during_preparation() {
    let (_root, mut ws, signer, _secret, request) = signer_fixture();
    for (field, value) in [("targetEnv", "prod"), ("solveMode", "queue")] {
        let err = signer
            .forward(request.clone(), |req| {
                let args = &req["params"]["arguments"];
                let mut prepared = ws.call_tool("ket_land", args)?;
                prepared["unsignedPatch"]["authorization"][field] = json!(value);
                Ok(json!({"result":{"content":[{"type":"text","text":prepared.to_string()}]}}))
            })
            .unwrap_err();
        assert!(err.contains("differs"), "{field}: {err}");
    }
    assert!(ws.log.entries.is_empty());
}

fn restricted_multi_module_fixture(
    allowed_modules: Vec<String>,
) -> (tempfile::TempDir, KetWorkspaceServer, AgentSigner, ActorKeyPair) {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("billing.py"),
        "from shared import tax\n\ndef pay(x: int) -> int:\n    return x + tax(x)\n\ndef refund(x: int) -> int:\n    return x - tax(x)\n\ndef unused_billing() -> int:\n    return 111\n",
    )
    .unwrap();
    fs::write(
        root.path().join("shared.py"),
        "def tax(x: int) -> int:\n    secret = 'SHARED_TAX_SECRET_BODY'\n    return x * 8 // 100\n\ndef hidden_helper() -> int:\n    return 222\n",
    )
    .unwrap();
    fs::write(
        root.path().join("secrets.py"),
        "def vault_key() -> str:\n    return 'TOP_SECRET_VAULT_TOKEN'\n",
    )
    .unwrap();
    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    let ca = ActorKeyPair::generate("issuer").unwrap();
    ws.add_trusted_ca(&ca);
    let key = ActorKeyPair::generate("alice").unwrap();
    let cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "restricted-alice".into(),
            actor_id: "alice".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules,
                allowed_envs: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let signer = AgentSigner::new(key, cert).unwrap();
    (root, ws, signer, ca)
}

#[test]
fn minimal_binding_context_omits_unrelated_modules_and_dependency_bodies() {
    let (_root, mut ws, signer, _ca) = restricted_multi_module_fixture(vec!["billing".into()]);
    let edit_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "billing::pay",
                "code": "def pay(x: int) -> int:\n    return x + tax(x) + 1\n"
            }
        }
    });
    let mut prepare_payload = Value::Null;
    let res = signer
        .forward(edit_req, |req| {
            let args = &req["params"]["arguments"];
            let result = ws.call_tool("ket_land", args)?;
            if args["prepareOnly"] == true {
                prepare_payload = result.clone();
            }
            Ok(json!({
                "result": {
                    "isError": result["ok"] == false,
                    "content": [{"type": "text", "text": result.to_string()}]
                }
            }))
        })
        .unwrap();
    let landed: Value =
        serde_json::from_str(res["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(landed["status"], "collapsed", "{landed}");
    assert!(prepare_payload["bindingGraph"].is_null());
    let ctx: BindingContext =
        serde_json::from_value(prepare_payload["bindingContext"].clone()).unwrap();
    assert_eq!(ctx.version, BINDING_CONTEXT_VERSION);
    assert_eq!(ctx.frontier, "F0");
    assert_eq!(ctx.frontier_root.len(), 128);
    assert_eq!(ctx.targets.len(), 1);
    assert_eq!(ctx.targets[0].id, "py_fn_billing_pay");
    assert_eq!(ctx.stubs.len(), 1);
    assert_eq!(ctx.stubs[0].id, "py_fn_shared_tax");

    let wire = prepare_payload.to_string();
    for forbidden in [
        "vault_key",
        "TOP_SECRET_VAULT_TOKEN",
        "hidden_helper",
        "unused_billing",
        "SHARED_TAX_SECRET_BODY",
        "refund",
    ] {
        assert!(
            !wire.contains(forbidden),
            "minimal binding context leaked unrelated content `{forbidden}`: {wire}"
        );
    }

    let denied_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "secrets::vault_key",
                "code": "def vault_key() -> str:\n    return 'exfil'\n"
            }
        }
    });
    let mut denied_payload = Value::Null;
    let denied = signer
        .forward(denied_req, |req| {
            let args = &req["params"]["arguments"];
            let result = ws.call_tool("ket_land", args)?;
            denied_payload = result.clone();
            Ok(json!({
                "result": {
                    "isError": result["ok"] == false,
                    "content": [{"type": "text", "text": result.to_string()}]
                }
            }))
        })
        .unwrap();
    assert_eq!(denied["result"]["isError"], true);
    assert_eq!(denied_payload["status"], "security_rejected");
    assert_eq!(denied_payload["decision"]["reason"], "module_out_of_scope");
    assert!(denied_payload["bindingContext"].is_null());
    assert!(denied_payload["bindingGraph"].is_null());
}

#[test]
fn frontier_cache_hits_on_same_frontier_and_invalidates_on_advance_and_root_change() {
    let (_root, mut ws, signer, _ca) = restricted_multi_module_fixture(vec!["billing".into()]);
    let run_edit = |ws: &mut KetWorkspaceServer, symbol: &str, code: &str, solve: bool| {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": symbol,
                    "code": code,
                    "solve": solve
                }
            }
        });
        let mut sent_hint = Value::Null;
        let mut prepare_bytes = 0usize;
        let mut ctx_out: Option<BindingContext> = None;
        let response = signer
            .forward(req, |msg| {
                let args = &msg["params"]["arguments"];
                if args["prepareOnly"] == true {
                    sent_hint = args["bindingContextCache"].clone();
                } else {
                    assert!(args["bindingContextCache"].is_null());
                    assert!(args["includeBindingContext"].is_null());
                }
                let result = ws.call_tool("ket_land", args)?;
                if args["prepareOnly"] == true {
                    prepare_bytes = result["bindingContext"].to_string().len();
                    ctx_out = Some(
                        serde_json::from_value(result["bindingContext"].clone()).unwrap(),
                    );
                }
                Ok(json!({
                    "result": {
                        "isError": result["ok"] == false,
                        "content": [{"type": "text", "text": result.to_string()}]
                    }
                }))
            })
            .unwrap();
        assert_eq!(response["result"]["isError"], false, "{response}");
        (sent_hint, prepare_bytes, ctx_out.unwrap())
    };

    let (hint1, bytes1, ctx1) = run_edit(
        &mut ws,
        "billing::pay",
        "def pay(x: int) -> int:\n    return x + tax(x) + 1\n",
        false,
    );
    assert!(hint1.is_null());
    assert_eq!(ctx1.frontier, "F0");
    assert_eq!(ctx1.targets.len(), 1);
    assert_eq!(ctx1.stubs.len(), 1);
    assert!(ctx1.omitted_target_ids.is_empty());
    assert!(ctx1.omitted_stub_ids.is_empty());

    let (hint2, bytes2, ctx2) = run_edit(
        &mut ws,
        "billing::refund",
        "def refund(x: int) -> int:\n    return x - tax(x) - 1\n",
        false,
    );
    assert_eq!(hint2["frontier"], "F0");
    assert_eq!(ctx2.frontier, "F0");
    assert_eq!(ctx2.targets.len(), 1);
    assert_eq!(ctx2.targets[0].id, "py_fn_billing_refund");
    assert!(ctx2.stubs.is_empty());
    assert_eq!(ctx2.omitted_stub_ids, vec!["py_fn_shared_tax"]);

    let (hint3, bytes3, ctx3) = run_edit(
        &mut ws,
        "billing::pay",
        "def pay(x: int) -> int:\n    return x + tax(x) + 2\n",
        false,
    );
    assert_eq!(hint3["frontier"], "F0");
    assert!(ctx3.targets.is_empty());
    assert!(ctx3.stubs.is_empty());
    assert_eq!(ctx3.omitted_target_ids, vec!["py_fn_billing_pay"]);
    assert_eq!(ctx3.omitted_stub_ids, vec!["py_fn_shared_tax"]);
    assert!(
        bytes3 < bytes2 && bytes3 < bytes1,
        "{bytes1} {bytes2} {bytes3}"
    );

    let op = ActorKeyPair::generate("op-admin").unwrap();
    ws.register_public_key_agent(
        "op-admin",
        &op.public_key_b64,
        ket_crypto::CapabilityPolicy::operator_full(),
    );
    let w_prep = ws
        .call_tool(
            "ket_withdraw",
            &json!({"patchId": "p_3_alice", "actorId": "op-admin", "prepareOnly": true}),
        )
        .unwrap();
    let w_sig = op
        .sign_bytes(
            &base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                w_prep["canonicalPayloadB64"].as_str().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        ws.call_tool(
            "ket_withdraw",
            &json!({
                "patchId": "p_3_alice",
                "actorId": "op-admin",
                "nonce": w_prep["nonce"],
                "timestamp": w_prep["timestamp"],
                "signature": w_sig,
            }),
        )
        .unwrap()["ok"],
        true
    );
    let s_prep = ws
        .call_tool(
            "ket_solve",
            &json!({"actorId": "op-admin", "prepareOnly": true}),
        )
        .unwrap();
    let s_sig = op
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
                "actorId": "op-admin",
                "nonce": s_prep["nonce"],
                "timestamp": s_prep["timestamp"],
                "signature": s_sig,
            }),
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(ws.repo.frontier_id(), "F1");

    let (hint4, _bytes4, ctx4) = run_edit(
        &mut ws,
        "billing::pay",
        "def pay(x: int) -> int:\n    return x + tax(x) + 3\n",
        false,
    );
    assert_eq!(hint4["frontier"], "F0");
    assert_eq!(ctx4.frontier, "F1");
    assert_ne!(ctx4.frontier_root, ctx1.frontier_root);
    assert_eq!(ctx4.targets.len(), 1);
    assert_eq!(ctx4.stubs.len(), 1);
    assert!(ctx4.omitted_target_ids.is_empty());
    assert!(ctx4.omitted_stub_ids.is_empty());

    let (hint5, _bytes5, ctx5) = run_edit(
        &mut ws,
        "billing::pay",
        "def pay(x: int) -> int:\n    return x + tax(x) + 4\n",
        false,
    );
    assert_eq!(hint5["frontier"], "F1");
    assert_eq!(hint5["frontierRoot"], ctx4.frontier_root);
    assert!(ctx5.targets.is_empty());
    assert!(ctx5.stubs.is_empty());
    assert_eq!(ctx5.omitted_target_ids, vec!["py_fn_billing_pay"]);
    assert_eq!(ctx5.omitted_stub_ids, vec!["py_fn_shared_tax"]);

    let changed_root_req = json!({
        "jsonrpc": "2.0",
        "id": 9,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "billing::pay",
                "code": "def pay(x: int) -> int:\n    return x + tax(x) + 5\n",
                "solve": false
            }
        }
    });
    let err = signer
        .forward(changed_root_req, |msg| {
            let args = &msg["params"]["arguments"];
            let mut result = ws.call_tool("ket_land", args)?;
            result["bindingContext"]["frontierRoot"] = json!("0".repeat(128));
            Ok(json!({
                "result": {
                    "isError": false,
                    "content": [{"type": "text", "text": result.to_string()}]
                }
            }))
        })
        .unwrap_err();
    assert!(err.contains("Incomplete binding context"), "{err}");
    assert!(err.contains("missing for frontier"), "{err}");
}

#[test]
fn incomplete_and_inconsistent_binding_context_is_rejected_clearly() {
    type Mutator = fn(&mut Value);
    let (_root, mut ws, _signer, _ca) = restricted_multi_module_fixture(vec!["billing".into()]);
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "billing::pay",
                "code": "def pay(x: int) -> int:\n    return x + tax(x) + 1\n"
            }
        }
    });

    let cases: Vec<(&str, Mutator, &str)> = vec![
        (
            "missing bindingContext",
            |resp| {
                resp.as_object_mut().unwrap().remove("bindingContext");
            },
            "missing bindingContext",
        ),
        (
            "unsupported version",
            |resp| {
                resp["bindingContext"]["version"] = json!(99);
            },
            "Unsupported binding context version",
        ),
        (
            "frontier mismatch",
            |resp| {
                resp["bindingContext"]["frontier"] = json!("F99");
            },
            "frontier mismatch",
        ),
        (
            "invalid frontierRoot",
            |resp| {
                resp["bindingContext"]["frontierRoot"] = json!("not-a-sha256");
            },
            "frontierRoot",
        ),
        (
            "missing target node",
            |resp| {
                resp["bindingContext"]["targets"] = json!([]);
            },
            "missing edit target",
        ),
        (
            "target downgraded to stub",
            |resp| {
                let target = resp["bindingContext"]["targets"][0].clone();
                resp["bindingContext"]["targets"] = json!([]);
                resp["bindingContext"]["stubs"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({
                        "id": target["id"],
                        "module": target["module"],
                        "kind": target["kind"],
                        "name": target["name"],
                        "language": target["language"],
                        "contract": target["contract"]
                    }));
            },
            "missing full definition",
        ),
        (
            "missing referenced dependency stub",
            |resp| {
                resp["bindingContext"]["stubs"] = json!([]);
            },
            "missing referenced symbol",
        ),
        (
            "uncached omitted target",
            |resp| {
                resp["bindingContext"]["targets"] = json!([]);
                resp["bindingContext"]["omittedTargetIds"] = json!(["py_fn_billing_pay"]);
            },
            "missing for frontier",
        ),
        (
            "uncached omitted stub",
            |resp| {
                resp["bindingContext"]["stubs"] = json!([]);
                resp["bindingContext"]["omittedStubIds"] = json!(["py_fn_shared_tax"]);
            },
            "missing for frontier",
        ),
    ];

    for (label, mutate, expected_err) in cases {
        let (_tmp, mut case_ws, case_signer, _case_ca) =
            restricted_multi_module_fixture(vec!["billing".into()]);
        let err = case_signer
            .forward(request.clone(), |msg| {
                let args = &msg["params"]["arguments"];
                assert_eq!(args["prepareOnly"], true);
                let mut prepared = case_ws.call_tool("ket_land", args)?;
                mutate(&mut prepared);
                Ok(json!({
                    "result": {
                        "isError": false,
                        "content": [{"type": "text", "text": prepared.to_string()}]
                    }
                }))
            })
            .unwrap_err();
        assert!(
            err.contains(expected_err),
            "{label}: expected `{expected_err}` in `{err}`"
        );
        assert!(case_ws.log.entries.is_empty(), "{label}");
        assert!(case_ws.repo.pending_patches.is_empty(), "{label}");
    }

    let (_tmp, mut warm_ws, warm_signer, _ca) =
        restricted_multi_module_fixture(vec!["billing".into()]);
    let mut queued_req = request;
    queued_req["params"]["arguments"]["solve"] = json!(false);
    warm_signer
        .forward(queued_req.clone(), |msg| {
            let args = &msg["params"]["arguments"];
            let result = warm_ws.call_tool("ket_land", args)?;
            Ok(json!({
                "result": {
                    "isError": result["ok"] == false,
                    "content": [{"type": "text", "text": result.to_string()}]
                }
            }))
        })
        .unwrap();
    let inconsistent = warm_signer
        .forward(queued_req, |msg| {
            let args = &msg["params"]["arguments"];
            let mut prepared = warm_ws.call_tool("ket_land", args)?;
            let mut forged = warm_ws
                .repo
                .graph
                .get_node("py_fn_billing_pay")
                .unwrap()
                .clone();
            forged.body = "def @{self}(x: int) -> int:\n    return 999\n".into();
            prepared["bindingContext"]["omittedTargetIds"] = json!([]);
            prepared["bindingContext"]["targets"] = json!([forged]);
            Ok(json!({
                "result": {
                    "isError": false,
                    "content": [{"type": "text", "text": prepared.to_string()}]
                }
            }))
        })
        .unwrap_err();
    assert!(
        inconsistent.contains("Inconsistent binding context"),
        "{inconsistent}"
    );

    ws.ensure_agent("probe").unwrap();
    let version_err = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": "probe",
                "symbol": "billing::pay",
                "code": "def pay(x: int) -> int:\n    return x + tax(x) + 1\n",
                "prepareOnly": true,
                "includeBindingContext": true,
                "bindingContextVersion": 42
            }),
        )
        .unwrap_err();
    assert!(
        version_err.contains("Unsupported bindingContextVersion"),
        "{version_err}"
    );
}

#[test]
fn restricted_module_client_resolves_superposition_with_minimal_context_and_checks_supersedes() {
    let (_root, mut ws, alice, ca) = restricted_multi_module_fixture(vec!["billing".into()]);
    let bob_key = ActorKeyPair::generate("bob").unwrap();
    let bob_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "restricted-bob".into(),
            actor_id: "bob".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: bob_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["billing".into()],
                allowed_envs: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let bob = AgentSigner::new(bob_key, bob_cert).unwrap();

    for (signer, delta) in [(&alice, 1), (&bob, 2)] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ket_land",
                "arguments": {
                    "symbol": "billing::pay",
                    "code": format!("def pay(x: int) -> int:\n    return x + tax(x) + {delta}\n"),
                    "solve": false
                }
            }
        });
        signer
            .forward(req, |msg| {
                let args = &msg["params"]["arguments"];
                let result = ws.call_tool("ket_land", args)?;
                Ok(json!({
                    "result": {
                        "isError": result["ok"] == false,
                        "content": [{"type": "text", "text": result.to_string()}]
                    }
                }))
            })
            .unwrap();
    }
    let op = ActorKeyPair::generate("op-solver").unwrap();
    ws.register_public_key_agent(
        "op-solver",
        &op.public_key_b64,
        ket_crypto::CapabilityPolicy::operator_full(),
    );
    let s_prep = ws
        .call_tool(
            "ket_solve",
            &json!({"actorId": "op-solver", "prepareOnly": true}),
        )
        .unwrap();
    let s_sig = op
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
                "actorId": "op-solver",
                "nonce": s_prep["nonce"],
                "timestamp": s_prep["timestamp"],
                "signature": s_sig,
            }),
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(ws.repo.active_superpositions.len(), 1);

    let resolve_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ket_resolve",
            "arguments": {
                "symbol": "billing::pay",
                "code": "def pay(x: int) -> int:\n    return x + tax(x) + 3\n",
                "rationale": "combine billing variants"
            }
        }
    });

    let tampered = bob
        .forward(resolve_req.clone(), |msg| {
            let args = &msg["params"]["arguments"];
            let mut prepared = ws.call_tool("ket_resolve", args)?;
            prepared["unsignedPatch"]["mutates"][0]["supersedes"] = json!(["p_1_alice"]);
            Ok(json!({
                "result": {
                    "isError": false,
                    "content": [{"type": "text", "text": prepared.to_string()}]
                }
            }))
        })
        .unwrap_err();
    assert!(tampered.contains("differs"), "{tampered}");

    let mut resolve_prepare = Value::Null;
    let resolved = bob
        .forward(resolve_req, |msg| {
            let args = &msg["params"]["arguments"];
            let result = ws.call_tool("ket_resolve", args)?;
            if args["prepareOnly"] == true {
                resolve_prepare = result.clone();
            }
            Ok(json!({
                "result": {
                    "isError": result["ok"] == false,
                    "content": [{"type": "text", "text": result.to_string()}]
                }
            }))
        })
        .unwrap();
    let body: Value =
        serde_json::from_str(resolved["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(body["ok"], true, "{body}");
    assert_eq!(body["remainingSuperpositions"], 0);
    assert!(resolve_prepare["bindingGraph"].is_null());
    let wire = resolve_prepare.to_string();
    assert!(!wire.contains("TOP_SECRET_VAULT_TOKEN"));
    assert!(!wire.contains("SHARED_TAX_SECRET_BODY"));
    assert!(!wire.contains("hidden_helper"));
    let ctx: BindingContext =
        serde_json::from_value(resolve_prepare["bindingContext"].clone()).unwrap();
    assert!(ctx.targets.is_empty());
    assert!(ctx.stubs.is_empty());
    assert_eq!(ctx.omitted_target_ids, vec!["py_fn_billing_pay"]);
    assert_eq!(ctx.omitted_stub_ids, vec!["py_fn_shared_tax"]);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
}

#[test]
fn excision_invalidates_frontier_cache_via_merkle_root_and_tauri_handler_binds_minimally() {
    let (_root, mut ws, alice, ca) = restricted_multi_module_fixture(vec!["billing".into()]);
    let mallory_key = ActorKeyPair::generate("mallory").unwrap();
    let mallory_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "mallory-cert".into(),
            actor_id: "mallory".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: mallory_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["billing".into()],
                allowed_envs: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let mallory = AgentSigner::new(mallory_key, mallory_cert).unwrap();

    let bob_key = ActorKeyPair::generate("bob").unwrap();
    let bob_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "bob-cert".into(),
            actor_id: "bob".into(),
            issuer_id: ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: bob_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["billing".into()],
                allowed_envs: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let bob = AgentSigner::new(bob_key, bob_cert).unwrap();

    let submit_edit =
        |ws: &mut KetWorkspaceServer, signer: &AgentSigner, symbol: &str, code: &str, solve: bool| {
            let req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ket_land",
                    "arguments": {"symbol": symbol, "code": code, "solve": solve}
                }
            });
            let mut ctx_out: Option<BindingContext> = None;
            let response = signer
                .forward(req, |msg| {
                    let args = &msg["params"]["arguments"];
                    let result = ws.call_tool("ket_land", args)?;
                    if args["prepareOnly"] == true {
                        ctx_out = Some(
                            serde_json::from_value(result["bindingContext"].clone()).unwrap(),
                        );
                    }
                    Ok(json!({
                        "result": {
                            "isError": result["ok"] == false,
                            "content": [{"type": "text", "text": result.to_string()}]
                        }
                    }))
                })
                .unwrap();
            assert_eq!(response["result"]["isError"], false, "{response}");
            ctx_out.unwrap()
        };

    let ctx_before = submit_edit(
        &mut ws,
        &mallory,
        "billing::refund",
        "def refund(x: int) -> int:\n    return x - tax(x) - 9\n",
        true,
    );
    assert_eq!(ctx_before.frontier, "F0");
    assert_eq!(ws.repo.frontier_id(), "F1");

    let ctx_alice_f1 = submit_edit(
        &mut ws,
        &alice,
        "billing::pay",
        "def pay(x: int) -> int:\n    return x + tax(x) + 1\n",
        false,
    );
    assert_eq!(ctx_alice_f1.frontier, "F1");
    assert_eq!(ws.repo.frontier_id(), "F1");

    let op = ActorKeyPair::generate("op-exciser").unwrap();
    ws.register_public_key_agent(
        "op-exciser",
        &op.public_key_b64,
        ket_crypto::CapabilityPolicy::operator_full(),
    );
    let e_prep = ws
        .call_tool(
            "ket_excise_actor",
            &json!({"actorId": "mallory", "requesterId": "op-exciser", "prepareOnly": true}),
        )
        .unwrap();
    let e_sig = op
        .sign_bytes(
            &base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                e_prep["canonicalPayloadB64"].as_str().unwrap(),
            )
            .unwrap(),
        )
        .unwrap();
    assert_eq!(
        ws.call_tool(
            "ket_excise_actor",
            &json!({
                "actorId": "mallory",
                "requesterId": "op-exciser",
                "nonce": e_prep["nonce"],
                "timestamp": e_prep["timestamp"],
                "requesterSignature": e_sig,
            }),
        )
        .unwrap()["ok"],
        true
    );
    assert_eq!(ws.repo.frontier_id(), "F0");

    let _ = submit_edit(
        &mut ws,
        &bob,
        "billing::unused_billing",
        "def unused_billing() -> int:\n    return 222\n",
        true,
    );
    assert_eq!(ws.repo.frontier_id(), "F1");

    let ctx_after_excise = submit_edit(
        &mut ws,
        &alice,
        "billing::pay",
        "def pay(x: int) -> int:\n    return x + tax(x) + 2\n",
        true,
    );
    assert_eq!(ctx_after_excise.frontier, "F1");
    assert_ne!(ctx_after_excise.frontier_root, ctx_alice_f1.frontier_root);
    assert_eq!(ctx_after_excise.targets.len(), 1);
    assert!(ctx_after_excise.omitted_target_ids.is_empty());

    let tauri_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(tauri_dir.path().join("src-tauri/src")).unwrap();
    fs::write(
        tauri_dir.path().join("src-tauri/src/pricing.rs"),
        "pub fn compute_tax(subtotal: i64) -> i64 {\n    let _secret = \"TAX_IMPL_BODY\";\n    subtotal * 8 / 100\n}\n",
    )
    .unwrap();
    fs::write(
        tauri_dir.path().join("src-tauri/src/commands.rs"),
        "use crate::pricing::compute_tax;\n\n#[tauri::command]\npub fn quote_order(subtotal: i64) -> i64 {\n    subtotal + compute_tax(subtotal)\n}\n",
    )
    .unwrap();
    fs::write(
        tauri_dir.path().join("src-tauri/src/secrets.rs"),
        "pub fn secret_token() -> &'static str {\n    \"TAURI_SECRET_TOKEN\"\n}\n",
    )
    .unwrap();
    let mut tauri_ws =
        KetWorkspaceServer::new(tauri_dir.path(), None, McpProfile::Full).unwrap();
    let tauri_ca = ActorKeyPair::generate("tauri-ca").unwrap();
    tauri_ws.add_trusted_ca(&tauri_ca);
    let tauri_key = ActorKeyPair::generate("rs-agent").unwrap();
    let tauri_cert = sign_cert(
        &tauri_ca,
        ShortLivedCert {
            cert_id: "tauri-agent".into(),
            actor_id: "rs-agent".into(),
            issuer_id: tauri_ca.actor_id.clone(),
            not_before: 0,
            not_after: u64::MAX,
            subject_public_key_b64: tauri_key.public_key_b64.clone(),
            allowed_nodes: vec!["*".into()],
            scope: Some(CertScope {
                allowed_modules: vec!["commands".into(), "__tauri__".into()],
                allowed_envs: vec!["dev".into()],
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();
    let tauri_signer = AgentSigner::new(tauri_key, tauri_cert).unwrap();
    let tauri_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "symbol": "commands::quote_order",
                "code": "#[tauri::command]\npub fn quote_order(subtotal: i64, fee: i64) -> i64 {\n    subtotal + compute_tax(subtotal) + fee\n}",
                "solve": false
            }
        }
    });
    let mut tauri_wire = String::new();
    let res = tauri_signer
        .forward(tauri_req, |msg| {
            let args = &msg["params"]["arguments"];
            let result = tauri_ws.call_tool("ket_land", args)?;
            if args["prepareOnly"] == true {
                tauri_wire = result.to_string();
            }
            Ok(json!({
                "result": {
                    "isError": result["ok"] == false,
                    "content": [{"type": "text", "text": result.to_string()}]
                }
            }))
        })
        .unwrap();
    assert_eq!(res["result"]["isError"], false, "{res}");
    assert!(!tauri_wire.contains("TAURI_SECRET_TOKEN"));
    assert!(!tauri_wire.contains("TAX_IMPL_BODY"));
}

#[test]
fn agent_proxy_and_stdio_expose_clean_schemas_descriptions_and_prompts() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def price():\n    return 0\n").unwrap();
    run(&root, &["init"]);
    run(
        &root,
        &[
            "actor",
            "keygen",
            "alice",
            "--key",
            "../alice.key",
            "--public-out",
            "../alice.pub",
        ],
    );
    run(
        &root,
        &[
            "cert",
            "issue",
            "alice",
            "--public-key",
            "../alice.pub",
            "--out",
            "../alice.cert",
            "--allowed-modules",
            "m",
        ],
    );

    let mut daemon = Process(
        ket(&root)
            .args(["serve-http", ".", "--profile", "agent", "--port", "0"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let descriptor: Value = loop {
        if let Ok(raw) = fs::read(root.join(".ket/daemon.json")) {
            break serde_json::from_slice(&raw).unwrap();
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(20)
        );
        thread::sleep(Duration::from_millis(25));
    };

    let mut proxy = Peer::start(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            descriptor["addr"].as_str().unwrap(),
            "--cert",
            "../alice.cert",
            "--key",
            "../alice.key",
        ],
    );
    let mut stdio_agent = Peer::start(&root, &["serve", ".", "--profile", "agent"]);

    let forbidden_proxy_fields = [
        "actorId",
        "cert",
        "prepareOnly",
        "clientSignature",
        "readSignature",
        "timestamp",
        "includeBindingContext",
        "bindingContextVersion",
        "bindingContextCache",
    ];

    let proxy_tools = proxy.rpc("tools/list", json!({}))["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(proxy_tools.len(), 6);
    assert!(proxy_tools.iter().any(|t| t["name"] == "ket_search"));
    let proxy_read = proxy_tools.iter().find(|t| t["name"] == "ket_read").unwrap();
    let proxy_read_props = proxy_read["inputSchema"]["properties"].as_object().unwrap();
    for expected in ["nodeId", "symbol", "file", "module", "includeContext"] {
        assert!(proxy_read_props.contains_key(expected));
    }
    for tool in &proxy_tools {
        let name = tool["name"].as_str().unwrap();
        let desc = tool["description"].as_str().unwrap();
        assert!(
            !desc.contains("prepareOnly") && !desc.contains("clientSignature"),
            "proxy tool {name} leaked signing instructions in description: {desc}"
        );
        let schema = tool["inputSchema"].as_object().unwrap();
        assert_eq!(schema["type"], "object");
        let props = schema["properties"].as_object().unwrap();
        for forbidden in forbidden_proxy_fields {
            assert!(
                !props.contains_key(forbidden),
                "proxy tool {name} leaked internal field {forbidden} in properties"
            );
        }
        if let Some(required) = schema.get("required").and_then(Value::as_array) {
            for forbidden in forbidden_proxy_fields {
                assert!(
                    !required.iter().any(|r| r == forbidden),
                    "proxy tool {name} leaked internal field {forbidden} in required"
                );
            }
        }
    }

    let proxy_land = proxy_tools.iter().find(|t| t["name"] == "ket_land").unwrap();
    assert!(proxy_land["inputSchema"].get("required").is_none());
    let proxy_land_props = proxy_land["inputSchema"]["properties"].as_object().unwrap();
    for expected in [
        "code", "edits", "patch", "changes", "symbol", "nodeId", "file", "module", "intent",
        "goalId",
    ] {
        assert!(proxy_land_props.contains_key(expected));
    }
    assert!(proxy_land["description"]
        .as_str()
        .unwrap()
        .contains("automatically"));

    let proxy_resolve = proxy_tools
        .iter()
        .find(|t| t["name"] == "ket_resolve")
        .unwrap();
    assert_eq!(proxy_resolve["inputSchema"]["required"], json!(["code"]));
    assert!(proxy_resolve["description"]
        .as_str()
        .unwrap()
        .contains("automatically"));

    let direct_tools = stdio_agent.rpc("tools/list", json!({}))["tools"]
        .as_array()
        .unwrap()
        .clone();
    let direct_land = direct_tools
        .iter()
        .find(|t| t["name"] == "ket_land")
        .unwrap();
    assert_eq!(
        direct_land["inputSchema"]["required"],
        json!(["actorId"])
    );
    assert!(direct_land["inputSchema"]["properties"]
        .as_object()
        .unwrap()
        .contains_key("prepareOnly"));
    assert!(direct_land["inputSchema"]["properties"]
        .as_object()
        .unwrap()
        .contains_key("clientSignature"));

    for peer in [&mut proxy, &mut stdio_agent] {
        let prompts = peer.rpc("prompts/list", json!({}))["prompts"]
            .as_array()
            .unwrap()
            .clone();
        let names: Vec<&str> = prompts
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            vec!["ket-agent-workflow", "ket-resolve-superposition"]
        );

        let wf = peer.rpc(
            "prompts/get",
            json!({
                "name": "ket-agent-workflow",
                "arguments": { "goalId": "goal-186" }
            }),
        );
        let wf_text = wf["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(wf_text.contains("ket_explore"));
        assert!(wf_text.contains("goal-186"));

        let res = peer.rpc(
            "prompts/get",
            json!({
                "name": "ket-resolve-superposition",
                "arguments": { "symbol": "m::price" }
            }),
        );
        let res_text = res["messages"][0]["content"]["text"].as_str().unwrap();
        assert!(res_text.contains("m::price"));

        let unknown = peer.rpc_raw("prompts/get", json!({ "name": "missing-prompt" }));
        assert_eq!(unknown["error"]["code"], -32602);
    }

    let (_tmp, ws_full, signer, _secret, _req) = signer_fixture();
    let full_resp = signer
        .forward(
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}),
            |_req| {
                Ok(json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "tools": ws_full.get_tool_definitions() }
                }))
            },
        )
        .unwrap();
    let full_tools = full_resp["result"]["tools"].as_array().unwrap();
    assert!(full_tools.len() >= 22);
    for tool in full_tools {
        let name = tool["name"].as_str().unwrap();
        let desc = tool["description"].as_str().unwrap();
        assert!(
            !desc.contains("prepareOnly") && !desc.contains("clientSignature"),
            "full proxy tool {name} leaked signing instructions: {desc}"
        );
        let props = tool["inputSchema"]["properties"].as_object().unwrap();
        for forbidden in forbidden_proxy_fields {
            assert!(
                !props.contains_key(forbidden),
                "full proxy tool {name} leaked {forbidden} in properties"
            );
        }
        if let Some(required) = tool["inputSchema"]
            .get("required")
            .and_then(Value::as_array)
        {
            for forbidden in forbidden_proxy_fields {
                assert!(
                    !required.iter().any(|r| r == forbidden),
                    "full proxy tool {name} leaked {forbidden} in required"
                );
            }
        }
    }
}

#[test]
fn agent_proxy_filtered_explore_search_and_projected_file_read_deps() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def tax(cents: int) -> int:\n    return int(cents * 825 // 10000)\n\ndef total(cents: int) -> int:\n    return cents + tax(cents)\n",
    )
    .unwrap();
    fs::write(
        root.join("secret_ops.py"),
        "def margin_formula(cents: int) -> int:\n    return cents * 421337\n",
    )
    .unwrap();
    run(&root, &["init"]);

    for actor in ["alice", "bob"] {
        run(
            &root,
            &[
                "actor",
                "keygen",
                actor,
                "--key",
                &format!("../{actor}.key"),
                "--public-out",
                &format!("../{actor}.pub"),
            ],
        );
    }
    run(
        &root,
        &[
            "cert",
            "issue",
            "alice",
            "--public-key",
            "../alice.pub",
            "--out",
            "../alice.cert",
            "--allowed-modules",
            "*",
        ],
    );
    run(
        &root,
        &[
            "cert",
            "issue",
            "bob",
            "--public-key",
            "../bob.pub",
            "--out",
            "../bob.cert",
            "--allowed-modules",
            "pricing",
            "--allowed-read-modules",
            "pricing",
        ],
    );

    let mut daemon = Process(
        ket(&root)
            .args(["serve-http", ".", "--profile", "agent", "--port", "0"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let descriptor: Value = loop {
        if let Ok(raw) = fs::read(root.join(".ket/daemon.json")) {
            break serde_json::from_slice(&raw).unwrap();
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(20)
        );
        thread::sleep(Duration::from_millis(25));
    };

    let mut alice = Peer::start(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            descriptor["addr"].as_str().unwrap(),
            "--cert",
            "../alice.cert",
            "--key",
            "../alice.key",
        ],
    );
    let mut bob = Peer::start(
        &root,
        &[
            "agent-proxy",
            "--daemon",
            descriptor["addr"].as_str().unwrap(),
            "--cert",
            "../bob.cert",
            "--key",
            "../bob.key",
        ],
    );

    let summary = alice.tool("ket_explore", &json!({ "summaryOnly": true }));
    assert_eq!(summary["ok"], true, "{summary}");
    assert_eq!(summary["summaryOnly"], true);
    assert!(summary.get("nodes").is_none());
    assert_eq!(summary["moduleCount"], 2);

    let bob_explore = bob.tool("ket_explore", &json!({ "summaryOnly": true }));
    assert_eq!(bob_explore["ok"], true, "{bob_explore}");
    assert_eq!(bob_explore["filtered"], true);
    assert_eq!(bob_explore["moduleCount"], 1);
    assert_eq!(bob_explore["modules"][0]["module"], "pricing");

    let search_hit = alice.tool("ket_search", &json!({ "query": "825" }));
    assert_eq!(search_hit["ok"], true, "{search_hit}");
    assert_eq!(search_hit["count"], 1);
    assert_eq!(search_hit["matches"][0]["symbol"], "pricing::tax");

    let callers = alice.tool("ket_search", &json!({ "callersOf": "pricing::tax" }));
    assert_eq!(callers["ok"], true, "{callers}");
    assert!(callers["matches"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["symbol"] == "pricing::total"));

    let bob_secret_search = bob.tool("ket_search", &json!({ "query": "421337" }));
    assert_eq!(bob_secret_search["ok"], true, "{bob_secret_search}");
    assert_eq!(bob_secret_search["count"], 0);
    assert_eq!(bob_secret_search["filtered"], true);

    let bob_denied_file = bob.tool("ket_read", &json!({ "file": "secret_ops.py" }));
    assert_eq!(bob_denied_file["ok"], false, "{bob_denied_file}");
    assert_eq!(bob_denied_file["status"], "security_rejected");
    assert_eq!(bob_denied_file["reason"], "read_module_denied");

    let alice_file = alice.tool("ket_read", &json!({ "file": "pricing.py" }));
    assert_eq!(alice_file["ok"], true, "{alice_file}");
    assert_eq!(alice_file["view"], "file");
    assert_eq!(alice_file["readTracked"], true);
    assert_eq!(alice_file["trackedCount"], 2);
    assert!(alice_file["code"].as_str().unwrap().starts_with("1: "));
    assert_eq!(alice_file["symbols"].as_array().unwrap().len(), 2);

    let bob_mod = bob.tool("ket_read", &json!({ "module": "pricing" }));
    assert_eq!(bob_mod["ok"], true, "{bob_mod}");
    assert_eq!(bob_mod["view"], "module");
    assert_eq!(bob_mod["readTracked"], true);
    assert_eq!(bob_mod["trackedCount"], 2);

    let land_a = alice.tool(
        "ket_land",
        &json!({
            "symbol": "pricing::tax",
            "intent": "Adjust tax rate to 9%",
            "code": "def tax(cents: int) -> int:\n    return int(cents * 900 // 10000)\n"
        }),
    );
    assert_eq!(land_a["ok"], true, "{land_a}");

    let land_b = bob.tool(
        "ket_land",
        &json!({
            "symbol": "pricing::tax",
            "intent": "Adjust tax rate to 10%",
            "code": "def tax(cents: int) -> int:\n    return int(cents * 1000 // 10000)\n"
        }),
    );
    assert_eq!(
        land_b["status"], "superposition",
        "projected module read via proxy must track base frontier for concurrent conflict detection: {land_b}"
    );
}

#[test]
fn agent_signer_verifies_surgical_file_batch_and_rejects_tampered_daemon() {
    let root = tempfile::tempdir().unwrap();
    fs::write(
        root.path().join("pricing.py"),
        "def compute_tax(amount: int) -> int:\n    return amount * 8 // 100\n\ndef compute_shipping(amount: int) -> int:\n    return 0 if amount > 5000 else 500\n",
    )
    .unwrap();
    fs::write(
        root.path().join("orders.py"),
        "from pricing import compute_tax\n\ndef order_total(amount: int) -> int:\n    return amount + compute_tax(amount)\n",
    )
    .unwrap();

    let mut ws = KetWorkspaceServer::new(root.path(), None, McpProfile::Full).unwrap();
    let ca = ActorKeyPair::generate("issuer").unwrap();
    ws.add_trusted_ca(&ca);
    let key = ActorKeyPair::generate("alice").unwrap();
    let cert = issue_signed_cert(
        &ca,
        "id-188",
        "alice",
        &key.public_key_b64,
        0,
        u64::MAX,
        vec!["*".into()],
    )
    .unwrap();
    let signer = AgentSigner::new(key, cert).unwrap();

    let surgical_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "file": "pricing.py",
                "intent": "Surgical file edit",
                "edits": [{ "old": "8 // 100", "new": "9 // 100" }]
            }
        }
    });

    let extra_op_err = signer
        .forward(surgical_req.clone(), |req| {
            let args = &req["params"]["arguments"];
            let mut prepared = ws.call_tool("ket_land", args)?;
            assert_eq!(prepared["ok"], true, "{prepared}");
            prepared["unsignedPatch"]["mutates"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "kind": "RemoveNode", "nodeId": "py_fn_pricing_compute_shipping" }));
            Ok(json!({"result":{"content":[{"type":"text","text":prepared.to_string()}]}}))
        })
        .unwrap_err();
    assert!(extra_op_err.contains("differs"), "{extra_op_err}");
    assert!(ws.log.entries.is_empty());

    let altered_body_err = signer
        .forward(surgical_req.clone(), |req| {
            let args = &req["params"]["arguments"];
            let mut prepared = ws.call_tool("ket_land", args)?;
            prepared["unsignedPatch"]["mutates"][0]["newBody"] =
                json!("def compute_tax(amount: int) -> int:\n    return 0");
            Ok(json!({"result":{"content":[{"type":"text","text":prepared.to_string()}]}}))
        })
        .unwrap_err();
    assert!(altered_body_err.contains("differs"), "{altered_body_err}");
    assert!(ws.log.entries.is_empty());

    let ok_surgical = signer
        .forward(surgical_req, |req| {
            let args = &req["params"]["arguments"];
            let result = ws.call_tool("ket_land", args)?;
            Ok(json!({"result":{"isError":result["ok"]==false,"content":[{"type":"text","text":result.to_string()}]}}))
        })
        .unwrap();
    let landed: Value =
        serde_json::from_str(ok_surgical["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(landed["status"], "collapsed", "{landed}");
    assert_eq!(ws.log.entries.len(), 1);
    assert_eq!(ws.log.entries[0].patch.mutates.len(), 1);

    let batch_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "ket_land",
            "arguments": {
                "intent": "Atomic batch signature + caller + test",
                "changes": [
                    {
                        "symbol": "pricing::compute_tax",
                        "edits": [
                            { "old": "def compute_tax(amount: int) -> int:", "new": "def compute_tax(amount: int, rate: int) -> int:" },
                            { "old": "9 // 100", "new": "rate // 100" }
                        ]
                    },
                    {
                        "file": "orders.py",
                        "patch": "@@ -1,4 +1,4 @@\n from pricing import compute_tax\n \n def order_total(amount: int) -> int:\n-    return amount + compute_tax(amount)\n+    return amount + compute_tax(amount, 10)\n"
                    },
                    {
                        "file": "tests/test_pricing.py",
                        "code": "from orders import order_total\n\ndef test_order_total():\n    assert order_total(100) == 110\n"
                    }
                ]
            }
        }
    });

    let omitted_batch_err = signer
        .forward(batch_req.clone(), |req| {
            let args = &req["params"]["arguments"];
            let mut prepared = ws.call_tool("ket_land", args)?;
            prepared["unsignedPatch"]["mutates"]
                .as_array_mut()
                .unwrap()
                .pop();
            Ok(json!({"result":{"content":[{"type":"text","text":prepared.to_string()}]}}))
        })
        .unwrap_err();
    assert!(omitted_batch_err.contains("differs"), "{omitted_batch_err}");
    assert_eq!(ws.log.entries.len(), 1);

    let ok_batch = signer
        .forward(batch_req, |req| {
            let args = &req["params"]["arguments"];
            let result = ws.call_tool("ket_land", args)?;
            Ok(json!({"result":{"isError":result["ok"]==false,"content":[{"type":"text","text":result.to_string()}]}}))
        })
        .unwrap();
    let batch_landed: Value =
        serde_json::from_str(ok_batch["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(batch_landed["status"], "collapsed", "{batch_landed}");
    assert_eq!(ws.log.entries.len(), 2);
    assert_eq!(ws.log.entries[1].patch.mutates.len(), 3);
    assert!(ws.log.verify_integrity(Some(&ws.keys)).ok);
}

#[test]
fn agent_proxy_supports_same_file_commutation_and_atomic_red_to_green_refactor() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path().join("repo");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("pricing.py"),
        "def compute_tax(amount: int) -> int:\n    return amount * 8 // 100\n\ndef compute_shipping(amount: int) -> int:\n    return 0 if amount > 5000 else 500\n",
    )
    .unwrap();
    fs::write(
        root.join("orders.py"),
        "from pricing import compute_tax\n\ndef order_total(amount: int) -> int:\n    return amount + compute_tax(amount)\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_pricing.py"),
        "from orders import order_total\n\ndef test_base_order():\n    assert order_total(100) == 108\n",
    )
    .unwrap();
    run(&root, &["init"]);

    let cfg_path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    let runner_script = r"import importlib.util, pathlib, sys, xml.etree.ElementTree as ET
out = None
for a in sys.argv[1:]:
    if a.startswith('--junitxml='):
        out = a.split('=', 1)[1]
suite = ET.Element('testsuite', name='pytest')
failed = 0
sys.path.insert(0, '.')
for p in sorted(pathlib.Path('tests').glob('test_*.py')):
    spec = importlib.util.spec_from_file_location(p.stem, p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for name in sorted(dir(mod)):
        if name.startswith('test_'):
            tc = ET.SubElement(suite, 'testcase', classname=p.stem, name=name)
            try:
                getattr(mod, name)()
            except Exception as e:
                failed += 1
                ET.SubElement(tc, 'failure', message=str(e)).text = str(e)
if out:
    ET.ElementTree(suite).write(out, encoding='utf-8', xml_declaration=True)
sys.exit(1 if failed else 0)
";
    let python_bin = if Command::new("python3").arg("--version").output().is_ok() {
        "python3"
    } else {
        "python"
    };
    cfg["tests"] = json!({
        "runners": { "pytest": [python_bin, "-c", runner_script] },
        "redToGreen": true
    });
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

    for actor in ["alice", "bob"] {
        run(
            &root,
            &[
                "actor",
                "keygen",
                actor,
                "--key",
                &format!("../{actor}.key"),
                "--public-out",
                &format!("../{actor}.pub"),
            ],
        );
        run(
            &root,
            &[
                "cert",
                "issue",
                actor,
                "--public-key",
                &format!("../{actor}.pub"),
                "--out",
                &format!("../{actor}.cert"),
                "--allowed-modules",
                "*",
            ],
        );
    }

    let mut daemon = Process(
        ket(&root)
            .env("KET_TRUST_PROJECT_RUNNERS", "1")
            .args(["serve-http", ".", "--profile", "agent", "--port", "0"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let start = Instant::now();
    let descriptor: Value = loop {
        if let Ok(raw) = fs::read(root.join(".ket/daemon.json")) {
            break serde_json::from_slice(&raw).unwrap();
        }
        assert!(
            daemon.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(20)
        );
        thread::sleep(Duration::from_millis(25));
    };

    let proxy = |actor: &str| {
        Peer::start(
            &root,
            &[
                "agent-proxy",
                "--daemon",
                descriptor["addr"].as_str().unwrap(),
                "--cert",
                &format!("../{actor}.cert"),
                "--key",
                &format!("../{actor}.key"),
            ],
        )
    };
    let mut alice = proxy("alice");
    let mut bob = proxy("bob");

    let read_a = alice.tool("ket_read", &json!({ "file": "pricing.py" }));
    assert_eq!(read_a["baseFrontier"], "F0");
    let read_b = bob.tool("ket_read", &json!({ "file": "pricing.py" }));
    assert_eq!(read_b["baseFrontier"], "F0");

    let land_a = alice.tool(
        "ket_land",
        &json!({
            "file": "pricing.py",
            "intent": "Adjust free shipping threshold",
            "edits": [{ "old": "5000 else 500", "new": "4000 else 600" }]
        }),
    );
    assert_eq!(land_a["status"], "collapsed", "{land_a}");
    assert_eq!(land_a["frontier"], "F1");

    let land_b = bob.tool(
        "ket_land",
        &json!({
            "intent": "Add configurable tax rate, update caller, and add red-to-green regression test",
            "changes": [
                {
                    "file": "pricing.py",
                    "edits": [
                        { "old": "def compute_tax(amount: int) -> int:", "new": "def compute_tax(amount: int, rate: int = 8) -> int:" },
                        { "old": "amount * 8 // 100", "new": "amount * rate // 100" }
                    ]
                },
                {
                    "file": "orders.py",
                    "edits": [
                        { "old": "def order_total(amount: int) -> int:", "new": "def order_total(amount: int, rate: int = 8) -> int:" },
                        { "old": "compute_tax(amount)", "new": "compute_tax(amount, rate)" }
                    ]
                },
                {
                    "file": "tests/test_pricing.py",
                    "edits": [
                        {
                            "old": "def test_base_order():\n    assert order_total(100) == 108",
                            "new": "def test_base_order():\n    assert order_total(100) == 108\n\ndef test_custom_tax_rate():\n    assert order_total(100, 15) == 115"
                        }
                    ]
                }
            ]
        }),
    );
    assert_eq!(
        land_b["status"], "collapsed",
        "atomic signature+caller+redToGreen test refactor must commute with alice's disjoint same-file edit: {land_b}"
    );
    assert_eq!(land_b["frontier"], "F2");

    let final_pricing = alice.tool("ket_read", &json!({ "file": "pricing.py" }));
    let code = final_pricing["code"].as_str().unwrap();
    assert!(code.contains("4000 else 600"), "{code}");
    assert!(code.contains("rate: int = 8"), "{code}");
}
