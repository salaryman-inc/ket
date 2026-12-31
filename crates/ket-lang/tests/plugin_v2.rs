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
