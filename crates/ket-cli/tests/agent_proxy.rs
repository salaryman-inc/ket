use ket_agent::AgentSigner;
use ket_crypto::{issue_signed_cert, ActorKeyPair};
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
        let right = b.tool("ket_edit", &edit(2));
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
    ws.ensure_agent("bob").unwrap();
    request["params"]["arguments"]["solve"] = json!(false);
    let mut prepared = Vec::new();
    let mut signatures = Vec::new();
    signer.forward(request.clone(), |req| {
        assert!(!req.to_string().contains(&secret));
        let args = &req["params"]["arguments"];
        if args["prepareOnly"] == false {
            if signatures.is_empty() {
                let racing = ws.call_tool("ket_edit", &json!({
                    "actorId":"bob","symbol":"price","solve":false,"code":"def price():\n    return 2\n"
                }))?;
                assert_eq!(racing["status"],"queued","{racing}");
            }
            signatures.push(args["clientSignature"].clone());
        }
        let result = ws.call_tool("ket_land",args)?;
        if args["prepareOnly"] == true {
            prepared.push(result["unsignedPatch"]["id"].clone());
        }
        Ok(json!({"result":{"isError":result["ok"]==false,"content":[{"type":"text","text":result.to_string()}]}}))
    }).unwrap();
    assert_eq!(prepared, [json!("p_1_alice"), json!("p_2_alice")]);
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
