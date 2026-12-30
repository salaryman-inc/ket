//! Endpoint tests use the staged v2 worker, including its OS sandbox.
use ket_core::{apply_patch_set, Assumption, CausalPatch, GraphOp, SemanticGraph};
use ket_lang::{
    create_default_language_registry, create_default_resource_registry,
    plugin::resource::{Handler, MAX_READ},
    replay_frontier_batch_on_graph, sha512_hex, ChunkStore, ExternalLanguagePluginPin,
    ExternalPluginAdapter, ResourceAdapter, ResourceRegistry, SandboxPolicy, StorageCodecRegistry,
};
use std::{fs, path::Path, sync::Arc, time::Duration};

const SOURCE: &str = include_str!("../../../plugins/resources/records.py");
const FILE: &str = "example.records";

fn load(dir: &Path, source: &str) -> Handler {
    let path = dir.join("worker.py");
    fs::write(&path, source).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: "records".into(),
        extensions: vec![".records".into()],
        entry_path: path.display().to_string(),
        expected_sha512: sha512_hex(source.as_bytes()),
    };
    let worker =
        ExternalPluginAdapter::new(pin, SandboxPolicy::for_timeout(Duration::from_secs(2)))
            .unwrap();
    Handler::new(worker, 1, 1, &["resource".into(), "codec".into()].into()).unwrap()
}
fn registry(handler: Handler) -> ResourceRegistry {
    let mut registry = create_default_resource_registry();
    let h = Arc::new(handler);
    registry.register_plugin(
        h.id().into(),
        true,
        |p, _| p.ends_with(".records"),
        move || Ok(Arc::clone(&h)),
    );
    registry
}
fn make_patch(
    id: &str,
    author: &str,
    assumes: Vec<Assumption>,
    mutates: Vec<GraphOp>,
) -> CausalPatch {
    CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: Vec::new(),
        assumes,
        mutates,
        witnesses: Vec::new(),
        principal: None,
        signature: None,
        read_deps: Vec::new(),
        removed_witnesses: Vec::new(),
        co_signed: false,
        authorization: None,
    }
}

#[test]
fn partitions_commute_and_replay_with_no_worker() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("project");
    fs::create_dir(&dir).unwrap();
    let source = "one=1\r\ntwo=2\r\njson=@data.json#price\r\ndoc=@guide.md#heading:hello\r\n";
    fs::write(dir.join(FILE), source).unwrap();
    fs::write(dir.join("data.json"), "{\"price\": 2}\n").unwrap();
    fs::write(dir.join("guide.md"), "# Hello\n\n[Data](data.json)\n").unwrap();
    let codecs = StorageCodecRegistry::default();
    let reg = registry(load(tmp.path(), SOURCE));
    let base = reg.ingest_directory(&dir, None, &codecs).unwrap();
    assert_eq!(
        base.merkle_root_hex(),
        reg.ingest_directory(&dir, None, &codecs)
            .unwrap()
            .merkle_root_hex()
    );
    let witnesses = reg.verify_resources(&base);
    assert!(witnesses.iter().any(|r| r.witness_id == "plugin/records/1:resource"));
    assert!(witnesses.iter().all(|r| r.passed));
    let patch = |id: &str, text: String| {
        let bound = reg
            .bind_edit(&base, FILE, text.as_bytes(), None, &codecs)
            .unwrap();
        assert_eq!(bound.assumes.len(), 2);
        assert_eq!(bound.ops.len(), 1);
        make_patch(id, id, bound.assumes, bound.ops)
    };
    let a = patch("a", source.replace("one=1", "one=3"));
    let b = patch("b", source.replace("two=2", "two=4"));
    let c = patch("c", source.replace("two=2", "two=5"));
    assert_eq!(
        apply_patch_set(&base, &[b.clone(), c]).superpositions.len(),
        1
    );
    let before = base.merkle_root_hex();
    for invalid in [
        source.replace("price", "missing"),
        source.replace("data.json", "../escape"),
        source.replace("two", "one"),
    ] {
        assert!(reg
            .bind_edit(&base, FILE, invalid.as_bytes(), None, &codecs)
            .is_err());
        assert_eq!(base.merkle_root_hex(), before);
    }
    let invalid = patch("d", source.replace("one=1", "one=INVALID"));
    assert!(reg
        .verify_resources(&apply_patch_set(&base, &[invalid]).graph)
        .iter()
        .any(|r| !r.passed));
    let opaque = SemanticGraph::new([ket_lang::asset_node(FILE, source.as_bytes())]);
    let edit = reg
        .bind_edit(&opaque, FILE, b"one=changed", None, &codecs)
        .unwrap();
    assert!(
        matches!(edit.ops.as_slice(),[GraphOp::MutateBody{node_id,..}] if node_id==&opaque.find_asset_by_path(FILE).unwrap().id)
    );
    drop(reg);
    fs::remove_file(tmp.path().join("worker.py")).unwrap();
    let server = create_default_language_registry();
    let (ab, _) = replay_frontier_batch_on_graph(&server, &base, &[a.clone(), b.clone()]).unwrap();
    let (ba, _) = replay_frontier_batch_on_graph(&server, &base, &[b, a]).unwrap();
    assert_eq!(ab.merkle_root_hex(), ba.merkle_root_hex());
    let offline = server.resources();
    assert_eq!(
        offline
            .project_file(&ab, FILE, None, &codecs)
            .unwrap()
            .unwrap()
            .bytes,
        source
            .replace("one=1", "one=3")
            .replace("two=2", "two=4")
            .as_bytes()
    );
    assert_eq!(
        offline.diff_summary(&base, &ab, FILE).unwrap().modified,
        [FILE]
    );
    assert!(offline.verify_resources(&ab).iter().any(|r| !r.passed));
    let other = registry(load(tmp.path(), SOURCE));
    let replaced = SemanticGraph::new(ab.nodes.values().cloned().map(|mut n| {
        if n.language == "resource:plugin/records/1" {
            n.language = "resource:plugin/records/2".into();
        }
        n
    }));
    assert!(other
        .bind_edit(&replaced, FILE, b"one=x", None, &codecs)
        .unwrap_err()
        .contains("migrate"));
}

#[test]
fn offline_chunks_and_corrupt_or_unsupported_recipes() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(tmp.path()).unwrap();
    let bytes = b"binary=\0\xff\x01\x02\x03";
    let codecs = StorageCodecRegistry::default();
    let reg = registry(load(tmp.path(), SOURCE));
    let graph = SemanticGraph::new(
        reg.ingest_file(FILE, bytes, Some(&store), &codecs)
            .unwrap()
            .nodes,
    );
    let blob = graph
        .nodes
        .values()
        .find_map(|n| n.blob_ref.as_ref())
        .unwrap();
    let hash = blob.chunk_manifest.as_ref().unwrap();
    assert_eq!(
        store.get_manifest_verified(hash).unwrap().tree.leaves.len(),
        2
    );
    drop(reg);
    fs::remove_file(tmp.path().join("worker.py")).unwrap();
    let offline = create_default_resource_registry();
    assert_eq!(
        offline
            .project_file(&graph, FILE, Some(&store), &codecs)
            .unwrap()
            .unwrap()
            .bytes,
        bytes
    );
    fs::write(store.manifest_path(hash).unwrap(), b"{}").unwrap();
    assert!(offline
        .project_file(&graph, FILE, Some(&store), &codecs)
        .is_err());
    for change in [
        "version=2",
        "version=1, decoder='unarchived'",
        "version=1, extra='x'",
    ] {
        let h = load(
            tmp.path(),
            &SOURCE.replace("version=1, ends", &format!("{change}, ends")),
        );
        let mut registry = StorageCodecRegistry::default();
        registry.register_codec(h.storage_codec().unwrap());
        let (_, manifest, _) = registry
            .encode_blob(bytes, "application/octet-stream", Some(FILE), None, None)
            .unwrap();
        assert_eq!(manifest.tree.leaves.len(), 1);
    }
    let h = load(
        tmp.path(),
        &SOURCE.replace("hashlib.sha512(data)", "hashlib.sha512(b'wrong')"),
    );
    assert!(h
        .storage_codec()
        .unwrap()
        .decompose(bytes, "application/octet-stream", None, None)
        .unwrap_err()
        .contains("SHA-512"));
}

#[test]
fn worker_cannot_escape_input_or_forge_graph_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("outside");
    let attack = format!(
        "open({:?}, 'w').write('forbidden')",
        outside.display().to_string()
    );
    let codecs = StorageCodecRegistry::default();
    for statement in [
        "return dict(read=dict(input=1,offset=0,length=1))",
        "return dict(read=dict(input=0,offset=1,length=9999))",
        "return dict(read=dict(input=0,offset=0,length=65537))",
        "return dict(read=dict(input=0,offset=0,length=1))",
        "return dict(parts=[],ops=[dict(kind='RemoveNode')])",
        "return dict(parts=[dict(key='x',end=1)])",
        "__import__('time').sleep(10)",
        &attack,
    ] {
        let source = SOURCE.replace("    data = b", &format!("    {statement}\n    data = b"));
        let reg = registry(load(tmp.path(), &source));
        let payload = if statement.contains("65537") {
            vec![0; MAX_READ + 1]
        } else {
            b"x=1".to_vec()
        };
        assert!(
            reg.ingest_file(FILE, &payload, None, &codecs).is_err(),
            "{statement}"
        );
        assert!(!outside.exists());
    }
}

#[test]
fn layouts_require_explicit_grants_and_lossless_records() {
    let tmp = tempfile::tempdir().unwrap();
    for (id, ext, body, records) in [
        (
            "structured",
            ".json",
            "{\"price\":1}",
            r#"[{"keyPath":"price","order":1,"valueType":"number","valueRaw":"2"}]"#,
        ),
        (
            "markdown",
            ".md",
            "# Title\n",
            r#"[{"key":"intro","kind":"section","signature":"intro","body":"wrong","orderRank":100}]"#,
        ),
    ] {
        let source = SOURCE
            .replace("id=\"records\"", &format!("id=\"{id}\""))
            .replace(".records", ext)
            .replace("operations=[", "operations=[\"layout\", ")
            .replace(
                "    data = b",
                &format!("    return {records}\n    data = b"),
            );
        let path = tmp.path().join(format!("{id}.py"));
        fs::write(&path, &source).unwrap();
        let pin = ExternalLanguagePluginPin {
            id: id.into(),
            extensions: vec![ext.into()],
            entry_path: path.display().to_string(),
            expected_sha512: sha512_hex(source.as_bytes()),
        };
        let worker =
            || ExternalPluginAdapter::new_resource(pin.clone(), SandboxPolicy::default()).unwrap();
        assert!(Handler::new(worker(), 1, 1, &["resource".into()].into()).is_err());
        let handler = Handler::new(
            worker(),
            1,
            1,
            &["resource".into(), "resource.layout".into()].into(),
        )
        .unwrap();
        let error = handler
            .ingest(&ket_lang::ResourceIngestInput {
                relative_path: &format!("demo{ext}"),
                bytes: body.as_bytes(),
                media_type: "",
                chunk_store: None,
                codec_registry: &StorageCodecRegistry::default(),
            })
            .unwrap_err();
        assert!(
            error.contains("changed the input") || error.contains("Invalid prose partition"),
            "{error}"
        );
    }
}

#[path = "resource_plugins/binary.rs"]
mod binary;
