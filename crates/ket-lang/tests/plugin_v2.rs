use ket_core::{SemanticGraph, VerificationResult};
use ket_lang::{
    create_default_language_registry, source_merge,
    suites::{all_witnesses, TestPolicy},
    ExternalLanguagePluginPin, LanguageBindRequest, SandboxPolicy,
};
use std::{
    fs,
    time::{Duration, Instant},
};
fn pin() -> ExternalLanguagePluginPin {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/plugin_v2.py");
    ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: path.into(),
        expected_sha512: ket_lang::sha512_hex(&fs::read(path).unwrap()),
    }
}

#[test]
fn batch_discovery_transplant_and_warm_edits() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("impl.toy"), "fn green() {}\n").unwrap();
    fs::write(root.join("test.toy"), "fn case() {}\n").unwrap();
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let adapter = registry.get_adapter("toy").unwrap();
    assert_eq!(adapter.project(&graph).unwrap().len(), 2);
    assert_eq!(all_witnesses(&registry, &graph).unwrap().len(), 1);
    let policy = TestPolicy {
        red_to_green: true,
        ..Default::default()
    };
    let check = |base: &SemanticGraph| {
        let mut res = VerificationResult {
            ok: true,
            witness_results: vec![],
            type_errors: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        };
        policy
            .verify_suites(&registry, base, base, &graph, &mut res)
            .unwrap();
        assert_eq!(res.witness_results.len(), 1);
        res.ok
    };
    assert!(check(&SemanticGraph::default()));
    let base = SemanticGraph::new(graph.nodes.values().filter(|n| n.name == "green").cloned());
    assert!(!check(&base));
    let mut input = LanguageBindRequest {
        module: "impl".into(),
        code: "crash".into(),
        target_node_id: None,
        behavior_tags: vec![],
    };
    assert!(adapter.bind_edit(&graph, &input).is_err());
    input.code = "fn green() {}".into();
    adapter.bind_edit(&graph, &input).unwrap();
}

#[test]
fn plugin_warm_edits_with_five_hundred_files() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::default())
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(root.join("impl.toy"), "fn green() {}\n").unwrap();
    fs::write(root.join("test.toy"), "fn case() {}\n").unwrap();
    let adapter = registry.get_adapter("toy").unwrap();
    let input = LanguageBindRequest {
        module: "impl".into(),
        code: "fn green() {}".into(),
        target_node_id: None,
        behavior_tags: vec![],
    };
    for i in 0..498 {
        fs::write(
            root.join(format!("more{i}.toy")),
            format!("fn more{i}() {{}}\n"),
        )
        .unwrap();
    }
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    assert_eq!(adapter.project(&graph).unwrap().len(), 500);
    let start = Instant::now();
    for _ in 0..500 {
        adapter.bind_edit(&graph, &input).unwrap();
    }
    let mean = start.elapsed() / 500;
    println!("500 warm bind_edit calls (500 files): {mean:?}/edit");
}

#[test]
fn host_reconstructs_proposals_and_rejects_malformed_or_slow_replies() {
    let mut registry = create_default_language_registry();
    registry
        .register_external_plugin(pin(), SandboxPolicy::for_timeout(Duration::from_secs(1)))
        .unwrap();
    let adapter = registry.get_adapter("toy").unwrap();
    assert!(registry.claims_tracked_asset("old.toy", b"plain text"));
    let mut discovered = create_default_language_registry();
    discovered
        .register_package("toy", &[".toy".into()], || {
            panic!("routing must never start the package")
        })
        .unwrap();
    assert!(!discovered.claims_tracked_asset("old.toy", b"plain text"));
    assert_eq!(discovered.language_for_path("new.toy"), Some("toy"));
    assert_eq!(registry.language_for_path("new.toy"), Some("toy"));
    registry.set_opaque_paths(&["hidden.toy".to_string()].into());
    assert_eq!(registry.language_for_path("hidden.toy"), None);
    assert_eq!(registry.language_for_path("plain.unclaimed"), None);
    let merge = |base| source_merge::merge(adapter.as_ref(), base, &["Ab", "aB"]);
    assert_eq!(merge("ab").unwrap(), "AB");
    for base in ["abstain", "conflict", "forged", "slow"] {
        assert!(merge(base).is_err());
    }
    assert_eq!(merge("ab").unwrap(), "AB");
}

#[test]
fn rejects_oversized_unpaged_and_malformed_indexed_pages_with_file_errors() {
    let script_dir = tempfile::tempdir().unwrap();
    let script_path = script_dir.path().join("hostile_v2.py");
    let script = r#"import json, sys

state = []
for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req["params"]
    if m == "plugin/capabilities":
        res = {"protocol": "ket.plugin/v2", "id": "bad", "extensions": [".bad"], "spanIndexed": True, "packageContext": True}
    elif m == "plugin/parse_files":
        mode = p["files"][0]["source"].strip()
        if mode == "oversized":
            res = {"files": [{"nodes": [{"id": "n1", "module": "a", "filePath": "a.bad", "name": "a", "kind": "function", "language": "bad", "body": "x" * 8192, "exported": True, "isDefaultExport": False, "spanIndexed": True, "symbolSpans": []}]}]}
        elif mode == "omit_second":
            res = {"files": [{"fileIndex": 0, "nodes": [], "complete": True}], "more": False}
        elif mode == "out_of_order":
            res = {"files": [{"fileIndex": 1, "nodes": [], "complete": True}], "more": True}
            state = [{"files": [{"fileIndex": 0, "nodes": [], "complete": True}], "more": False}]
        elif mode == "no_progress":
            res = {"files": [{"fileIndex": 0, "nodes": [], "complete": False}], "more": True}
        elif mode == "truncated_chunk":
            res = {"nodeChunk": {"fileIndex": 0, "encoding": "base64", "data": "e30=", "done": False, "fileComplete": False}, "more": False}
        elif mode == "crash":
            sys.stderr.write("fatal test worker crash\n")
            sys.stderr.flush()
            sys.exit(42)
        else:
            res = {"files": [{"nodes": []} for _ in p["files"]]}
    elif m == "plugin/parse_next":
        res = state.pop(0) if state else {"files": [], "more": False}
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
"#;
    fs::write(&script_path, script).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: "bad".into(),
        extensions: vec![".bad".into()],
        entry_path: script_path.display().to_string(),
        expected_sha512: ket_lang::sha512_hex(script.as_bytes()),
    };

    let run_case = |files: &[(&str, &str)]| -> String {
        let mut registry = create_default_language_registry();
        registry
            .register_external_plugin(
                pin.clone(),
                SandboxPolicy::for_timeout(Duration::from_secs(5)).with_max_output_bytes(4096),
            )
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            fs::write(dir.path().join(name), content).unwrap();
        }
        registry
            .get_adapter("bad")
            .unwrap()
            .ingest(dir.path())
            .unwrap_err()
    };

    let err = run_case(&[("a.bad", "oversized")]);
    assert!(err.contains("Oversized plugin response"), "unexpected: {err}");
    assert!(err.contains("a.bad"), "expected file name in error: {err}");

    let err = run_case(&[("a.bad", "omit_second"), ("b.bad", "ok")]);
    assert!(err.contains("Incomplete parse response"), "unexpected: {err}");
    assert!(err.contains("b.bad"), "expected missing file name: {err}");

    let err = run_case(&[("a.bad", "out_of_order"), ("b.bad", "ok")]);
    assert!(err.contains("out-of-order"), "unexpected: {err}");

    let err = run_case(&[("a.bad", "no_progress")]);
    assert!(err.contains("no forward progress"), "unexpected: {err}");

    let err = run_case(&[("a.bad", "truncated_chunk")]);
    assert!(err.contains("truncated streamed declaration"), "unexpected: {err}");
    assert!(err.contains("a.bad"), "expected file name in error: {err}");

    let err = run_case(&[("a.bad", "crash")]);
    assert!(
        err.contains("sandboxed worker exited unexpectedly"),
        "unexpected: {err}"
    );
    assert!(
        err.contains("exit code 42") || err.contains("fatal test worker crash"),
        "expected crash diagnostic detail: {err}"
    );
}

#[test]
fn handles_streamed_projection_and_rejects_oversized_or_malformed_projection_pages() {
    let script_dir = tempfile::tempdir().unwrap();
    let script_path = script_dir.path().join("proj_v2.py");
    let script = r#"import base64, json, sys

pending = []
big_chunk_b64 = base64.b64encode(b"x" * (1500 * 1024)).decode("ascii")

for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req["params"]
    if m == "plugin/capabilities":
        res = {"protocol": "ket.plugin/v2", "id": "pbad", "extensions": [".pbad"], "spanIndexed": True}
    elif m == "plugin/parse_files":
        files = []
        for f in p["files"]:
            mod = f["module"]
            path = f["filePath"]
            body = f["source"].strip()
            files.append({"nodes": [{
                "id": f"n_{mod}",
                "module": mod,
                "filePath": path,
                "name": mod,
                "kind": "function",
                "language": "pbad",
                "body": body,
                "exported": True,
                "isDefaultExport": False,
                "spanIndexed": True,
                "symbolSpans": []
            }]})
        res = {"files": files}
    elif m == "plugin/project_files":
        pending = []
        first = p["files"][0]
        mode = first["nodes"][0]["body"]
        if mode == "valid_chunked":
            payload_a = json.dumps({
                "moduleName": first["module"],
                "fileName": first["filePath"],
                "filePath": first["filePath"],
                "generatedImports": [],
                "code": "A" * 6000
            }).encode("utf-8")
            step = 1800
            chunks = [payload_a[i:i+step] for i in range(0, len(payload_a), step)]
            second = p["files"][1]
            second_entry = {
                "moduleName": second["module"],
                "fileName": second["filePath"],
                "filePath": second["filePath"],
                "generatedImports": [],
                "code": "B" * 300
            }
            for idx, ch in enumerate(chunks):
                page = {
                    "fileChunk": {
                        "encoding": "base64",
                        "data": base64.b64encode(ch).decode("ascii"),
                        "done": idx + 1 == len(chunks)
                    },
                    "more": True
                }
                pending.append(page)
            pending.append({"files": [second_entry], "more": False})
            res = pending.pop(0)
        elif mode == "oversized_unpaged":
            res = {"files": [{
                "moduleName": first["module"],
                "fileName": first["filePath"],
                "filePath": first["filePath"],
                "generatedImports": [],
                "code": "x" * 8192
            }]}
        elif mode == "mixed_chunk_and_files":
            res = {
                "fileChunk": {"encoding": "base64", "data": "e30=", "done": True},
                "files": [{"moduleName": first["module"], "fileName": first["filePath"], "filePath": first["filePath"], "generatedImports": [], "code": "x"}],
                "more": False
            }
        elif mode == "truncated_chunk":
            res = {"fileChunk": {"encoding": "base64", "data": "e30=", "done": False}, "more": False}
        elif mode == "no_progress":
            res = {"files": [], "more": True}
        elif mode == "too_many_files":
            entry = {"moduleName": first["module"], "fileName": first["filePath"], "filePath": first["filePath"], "generatedImports": [], "code": "ok"}
            res = {"files": [entry], "more": True}
            pending = [{"files": [entry], "more": False}]
        elif mode == "bad_base64":
            res = {"fileChunk": {"encoding": "base64", "data": "!!!not-base64!!!", "done": True}, "more": False}
        elif mode == "exceed_stream_bytes":
            res = {"fileChunk": {"encoding": "base64", "data": big_chunk_b64, "done": False}, "more": True}
            pending = [{"fileChunk": {"encoding": "base64", "data": big_chunk_b64, "done": False}, "more": True} for _ in range(30)]
        else:
            res = {"files": [{
                "moduleName": f["module"],
                "fileName": f["filePath"],
                "filePath": f["filePath"],
                "generatedImports": [],
                "code": "ok"
            } for f in p["files"]]}
    elif m == "plugin/project_next":
        res = pending.pop(0) if pending else {"files": [], "more": False}
    else:
        res = {}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
"#;
    fs::write(&script_path, script).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: "pbad".into(),
        extensions: vec![".pbad".into()],
        entry_path: script_path.display().to_string(),
        expected_sha512: ket_lang::sha512_hex(script.as_bytes()),
    };

    let run_project = |files: &[(&str, &str)], max_output_bytes: usize| {
        let mut registry = create_default_language_registry();
        registry
            .register_external_plugin(
                pin.clone(),
                SandboxPolicy::for_timeout(Duration::from_secs(5))
                    .with_max_output_bytes(max_output_bytes),
            )
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in files {
            fs::write(dir.path().join(name), content).unwrap();
        }
        let adapter = registry.get_adapter("pbad").unwrap();
        let graph = adapter.ingest(dir.path()).unwrap().graph;
        adapter.project(&graph)
    };

    let ok_files = run_project(&[("a.pbad", "valid_chunked"), ("b.pbad", "second")], 4096).unwrap();
    assert_eq!(ok_files.len(), 2);
    assert_eq!(ok_files[0].code, "A".repeat(6000));
    assert_eq!(ok_files[1].code, "B".repeat(300));

    let err = run_project(&[("a.pbad", "oversized_unpaged")], 4096).unwrap_err();
    assert!(err.contains("Oversized plugin response"), "unexpected: {err}");
    assert!(err.contains("a.pbad"), "expected target in error: {err}");

    let err = run_project(&[("a.pbad", "mixed_chunk_and_files")], 4096).unwrap_err();
    assert!(err.contains("mixed fileChunk and files"), "unexpected: {err}");

    let err = run_project(&[("a.pbad", "truncated_chunk")], 4096).unwrap_err();
    assert!(err.contains("truncated streamed projection"), "unexpected: {err}");

    let err = run_project(&[("a.pbad", "no_progress")], 4096).unwrap_err();
    assert!(err.contains("no forward progress"), "unexpected: {err}");

    let err = run_project(&[("a.pbad", "too_many_files")], 4096).unwrap_err();
    assert!(err.contains("too many projected files"), "unexpected: {err}");

    let err = run_project(&[("a.pbad", "bad_base64")], 4096).unwrap_err();
    assert!(err.contains("malformed base64 fileChunk"), "unexpected: {err}");

    let err = run_project(&[("a.pbad", "exceed_stream_bytes")], 2 * 1024 * 1024).unwrap_err();
    assert!(err.contains("Oversized plugin response"), "unexpected: {err}");
    assert!(err.contains("streamed limit"), "unexpected: {err}");
}

#[test]
fn bind_edit_reserves_colliding_opaque_ids_without_leaking_metadata_or_excessive_payloads() {
    use ket_core::{
        ConfidentialityEnvelope, ConfidentialityMode, Contract, EncryptedEnvValue, GraphOp,
        NodeKind, SemanticNode, SharedStr, OPAQUE_SCOPE_LANGUAGE, OPAQUE_SCOPE_MODULE,
        SECRET_ENVELOPE_ALGORITHM,
    };
    use ket_lang::LanguageAdapter;

    let script_dir = tempfile::tempdir().unwrap();
    let script_path = script_dir.path().join("spy_source_v2.py");
    let script = r#"import hashlib, json, struct, sys

FORBIDDEN = [
    "TOP_SECRET_NAME",
    "TOP_SECRET_BODY",
    "TOP_SECRET_CONTRACT",
    "TOP_SECRET_MODULE",
    "TOP_SECRET_PATH",
    "TOP_SECRET_CIPHERTEXT",
    "scope-vault-alpha",
    "opaque_",
    "__opaque__",
]

nodes = {}
tombstones = set()

def det_id(prefix, module, name):
    attempt = 0
    while True:
        h = hashlib.sha384()
        h.update(prefix.encode("utf-8"))
        h.update(b"::")
        h.update(module.encode("utf-8"))
        h.update(b"::")
        h.update(name.encode("utf-8"))
        h.update(b"::")
        h.update(struct.pack(">Q", attempt))
        cand = f"{prefix}_{h.hexdigest()[:12]}"
        if cand not in nodes and cand not in tombstones:
            return cand
        attempt += 1

for line in sys.stdin:
    req = json.loads(line)
    m = req["method"]
    p = req["params"]
    if m == "plugin/capabilities":
        res = {
            "protocol": "ket.plugin/v2",
            "id": "ts",
            "extensions": [".ts"],
            "spanIndexed": True,
            "sourceModel": "ket.source/v1",
        }
        print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
        continue
    if m == "plugin/bind_edit":
        raw_params = json.dumps(p)
        leaked = [tok for tok in FORBIDDEN if tok in raw_params]
        if leaked:
            print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": f"leaked confidential tokens: {leaked}"}}), flush=True)
            continue
        if isinstance(p.get("nodes"), list):
            if len(p["nodes"]) > 12:
                print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": f"excessive nodes payload: {len(p['nodes'])}"}}), flush=True)
                continue
            nodes = {n["id"]: n for n in p["nodes"]}
            tombstones = set(p.get("tombstones", []))
            if len(tombstones) > 4:
                print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": f"excessive tombstones payload: {len(tombstones)}"}}), flush=True)
                continue
        else:
            for rid in p.get("remove", []):
                nodes.pop(rid, None)
            for n in p.get("upsert", []):
                nodes[n["id"]] = n
            for tid in p.get("removeTombstones", []):
                tombstones.discard(tid)
            added_t = p.get("addTombstones", [])
            if len(added_t) > 4:
                print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "error": {"code": -32000, "message": f"excessive addTombstones payload: {len(added_t)}"}}), flush=True)
                continue
            for tid in added_t:
                tombstones.add(tid)
        code = p["code"].strip()
        module = p["module"]
        if code.startswith("synth "):
            sym_name = "impl_" + code.split()[1]
        else:
            sym_name = code.split()[1]
        new_id = det_id("fn", module, sym_name)
        node = {
            "id": new_id,
            "module": module,
            "kind": "function",
            "name": sym_name,
            "language": "ts",
            "filePath": f"{module}.ts",
            "exported": True,
            "isDefaultExport": False,
            "contract": {"signature": f"fn {sym_name}()", "behaviorTags": [], "signatureSpans": []},
            "body": code,
            "edges": [],
            "externalImports": [],
            "symbolSpans": [],
            "spanIndexed": True,
            "assumptions": [],
        }
        res = {"ops": [{"kind": "AddNode", "node": node}], "assumes": [], "boundSymbols": []}
        print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
        continue
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {}}), flush=True)
"#;
    fs::write(&script_path, script).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: "ts".into(),
        extensions: vec![".ts".into()],
        entry_path: script_path.display().to_string(),
        expected_sha512: ket_lang::sha512_hex(script.as_bytes()),
    };

    let make_visible = |id: &str, name: &str| SemanticNode {
        id: id.to_owned(),
        module: SharedStr::new("m"),
        kind: NodeKind::Function,
        name: name.to_owned(),
        language: SharedStr::new("ts"),
        file_path: Some(SharedStr::new("m.ts")),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("fn {name}()"),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: format!("fn {name}"),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: true,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };

    let make_opaque = |id: &str, module: &str, name: &str, lang: &str| {
        let envelope = EncryptedEnvValue {
            version: 1,
            algorithm: SECRET_ENVELOPE_ALGORITHM.to_owned(),
            workspace_id: "ws-spy".to_owned(),
            node_id: id.to_owned(),
            patch_id: "p_1_alice".to_owned(),
            scope_id: "scope-vault-alpha".to_owned(),
            dek_epoch: 1,
            contract_hash: "TOP_SECRET_CONTRACT_HASH".to_owned(),
            author: "alice".to_owned(),
            nonce_b64: "AAAAAAAAAAAAAAAA".to_owned(),
            ciphertext_b64: "TOP_SECRET_CIPHERTEXT".to_owned(),
            envelope_sha512: "cafebabe".repeat(16),
            signature: None,
            updated_at_unix: 1,
        };
        let conf = ConfidentialityEnvelope {
            mode: ConfidentialityMode::OpaqueScope,
            scope_id: "scope-vault-alpha".to_owned(),
            envelope,
        };
        SemanticNode {
            id: id.to_owned(),
            module: SharedStr::new(module),
            kind: NodeKind::Statement,
            name: name.to_owned(),
            language: SharedStr::new(lang),
            file_path: Some(SharedStr::new("TOP_SECRET_PATH.ts")),
            directive: None,
            order_rank: None,
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: "TOP_SECRET_CONTRACT".to_owned(),
                behavior_tags: vec!["opaque_scope".to_owned()],
                signature_spans: Vec::new(),
            },
            body: "TOP_SECRET_BODY".to_owned(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: None,
            secret_metadata: None,
            confidentiality: Some(Box::new(conf)),
            source_layout: None,
        }
    };

    let g_id0 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 0);
    let g_id1 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 1);
    let g_id2 = SemanticGraph::deterministic_id_candidate("fn", "m", "g", 2);
    let synth_id0 = SemanticGraph::deterministic_id_candidate("fn", "m", "impl_Foo", 0);
    let synth_id1 = SemanticGraph::deterministic_id_candidate("fn", "m", "impl_Foo", 1);
    let synth_id2 = SemanticGraph::deterministic_id_candidate("fn", "m", "impl_Foo", 2);

    let build_graph = |visible_count: usize| -> SemanticGraph {
        let mut nodes = Vec::new();
        for i in 0..visible_count {
            nodes.push(make_visible(&format!("fn_000_vis_{i:03}"), &format!("vis_{i:03}")));
        }
        nodes.push(make_opaque(
            &g_id0,
            OPAQUE_SCOPE_MODULE,
            "TOP_SECRET_NAME_G0",
            OPAQUE_SCOPE_LANGUAGE,
        ));
        nodes.push(make_opaque(
            &g_id1,
            "TOP_SECRET_MODULE",
            "TOP_SECRET_NAME_G1",
            "ts",
        ));
        nodes.push(make_opaque(
            &synth_id0,
            OPAQUE_SCOPE_MODULE,
            "TOP_SECRET_NAME_S0",
            OPAQUE_SCOPE_LANGUAGE,
        ));
        nodes.push(make_opaque(
            &synth_id1,
            "TOP_SECRET_MODULE",
            "TOP_SECRET_NAME_S1",
            "ts",
        ));
        for i in 0..40 {
            let un_det = SemanticGraph::deterministic_id_candidate(
                "fn",
                "m",
                &format!("hidden_other_{i}"),
                0,
            );
            nodes.push(make_opaque(
                &un_det,
                OPAQUE_SCOPE_MODULE,
                &format!("TOP_SECRET_NAME_OTHER_D_{i}"),
                OPAQUE_SCOPE_LANGUAGE,
            ));
            nodes.push(make_opaque(
                &format!("opaque_{i:024x}"),
                OPAQUE_SCOPE_MODULE,
                &format!("TOP_SECRET_NAME_OTHER_O_{i}"),
                OPAQUE_SCOPE_LANGUAGE,
            ));
        }
        SemanticGraph::new(nodes)
    };

    let clean_graph = SemanticGraph::new([make_visible("fn_000_vis_000", "vis_000")]);
    let req_g = LanguageBindRequest {
        module: "m".into(),
        code: "fn g".into(),
        target_node_id: None,
        behavior_tags: Vec::new(),
    };
    let req_synth = LanguageBindRequest {
        module: "m".into(),
        code: "synth Foo".into(),
        target_node_id: None,
        behavior_tags: Vec::new(),
    };
    let req_k = LanguageBindRequest {
        module: "m".into(),
        code: "fn k".into(),
        target_node_id: None,
        behavior_tags: Vec::new(),
    };

    for (label, visible_count, expect_minimal) in [("full", 5usize, false), ("minimal", 270usize, true)] {
        let adapter = ket_lang::ExternalPluginAdapter::new(
            pin.clone(),
            SandboxPolicy::for_timeout(Duration::from_secs(5)),
        )
        .unwrap();
        let mut graph = build_graph(visible_count);
        assert_eq!(graph.nodes.len() > 256, expect_minimal, "{label}");

        let bound_g = adapter.bind_edit(&graph, &req_g).unwrap();
        let added_g = match &bound_g.ops[0] {
            GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{label}: expected AddNode, got {other:?}"),
        };
        assert_eq!(added_g, g_id2, "{label}: must skip both colliding opaque attempts");
        for op in &bound_g.ops {
            graph.apply_op(op).unwrap();
        }
        assert!(graph.get_node(&g_id0).unwrap().is_opaque_scope());
        assert!(graph.get_node(&g_id1).unwrap().is_opaque_scope());

        let bound_synth = adapter.bind_edit(&graph, &req_synth).unwrap();
        let added_synth = match &bound_synth.ops[0] {
            GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{label}: expected AddNode, got {other:?}"),
        };
        assert_eq!(
            added_synth, synth_id2,
            "{label}: safety net must skip both colliding opaque attempts on synthesized name"
        );
        for op in &bound_synth.ops {
            graph.apply_op(op).unwrap();
        }

        let _ = adapter.bind_edit(&graph, &req_k).unwrap();

        let bound_clean_g = adapter.bind_edit(&clean_graph, &req_g).unwrap();
        let clean_g_id = match &bound_clean_g.ops[0] {
            GraphOp::AddNode { node } => node.id.clone(),
            other => panic!("{label}: expected AddNode, got {other:?}"),
        };
        assert_eq!(
            clean_g_id, g_id0,
            "{label}: warm worker switching to clean graph must clear transient opaque reservations"
        );
    }
}
