use super::{
    apply_patch_set, fs, make_patch, sha512_hex, ChunkStore, Duration, ExternalLanguagePluginPin,
    ExternalPluginAdapter, Handler, Path, ResourceAdapter, SandboxPolicy, SemanticGraph,
    StorageCodecRegistry,
};
use ket_lang::{apply_resource_link_result, plugin::resource::restore, ResourceIngestInput};
use std::io::Write;

fn worker(id: &str) -> Handler {
    let path = Path::new(&std::env::var_os("KET_RESOURCE_BIN_DIR").unwrap()).join(id);
    let extensions = match id {
        "model" => vec![".onnx", ".safetensors", ".npy", ".gguf"],
        "database" => vec![".db", ".sqlite", ".sqlite3"],
        _ => vec![".parquet"],
    };
    let pin = ExternalLanguagePluginPin {
        id: id.into(),
        extensions: extensions.into_iter().map(str::to_owned).collect(),
        entry_path: path.display().to_string(),
        expected_sha512: sha512_hex(&fs::read(&path).unwrap()),
    };
    Handler::new(
        ExternalPluginAdapter::new(pin, SandboxPolicy::for_timeout(Duration::from_secs(5)))
            .unwrap(),
        1,
        1,
        &["resource".into(), "codec".into()].into(),
    )
    .unwrap()
}
fn ingest(worker: &Handler, store: &ChunkStore, path: &str, bytes: &[u8]) -> SemanticGraph {
    SemanticGraph::new(
        worker
            .ingest(&ResourceIngestInput {
                relative_path: path,
                bytes,
                media_type: "application/octet-stream",
                chunk_store: Some(store),
                codec_registry: &StorageCodecRegistry::default(),
            })
            .unwrap()
            .nodes,
    )
}
#[test]
#[ignore = "requires native binary workers"]
fn binary_schema_conflicts_and_alignment() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(tmp.path()).unwrap();
    let codecs = StorageCodecRegistry::default();
    for (id, ext, key) in [
        ("dataset", "parquet", "price"),
        ("model", "onnx", "x"),
        ("model", "safetensors", "x"),
        ("database", "sqlite", "users"),
    ] {
        let w = worker(id);
        let path = format!("sample.{ext}");
        let read = |suffix: &str| {
            fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
                "../../plugins/resources/fixtures/sample{suffix}.{ext}"
            )))
            .unwrap()
        };
        let bytes = read("");
        let changed = read("-changed");
        let mut graph = ingest(&w, &store, &path, &bytes);
        let mut consumer =
            ket_lang::asset_node("consumer.py", format!("load('{path}')['{key}']").as_bytes());
        consumer.kind = ket_core::NodeKind::Function;
        consumer.language = "python".into();
        graph.upsert_node(consumer);
        let links = w.extract_contracts(&graph).unwrap();
        assert!(!links.added_assumptions.is_empty());
        apply_resource_link_result(&mut graph, links);
        let bound = w
            .bind_edit(&graph, &path, &changed, Some(&store), &codecs)
            .unwrap();
        let change = make_patch("p", "a", bound.assumes, bound.ops);
        let mut after = apply_patch_set(&graph, std::slice::from_ref(&change)).graph;
        super::create_default_language_registry()
            .relink_incremental(
                &mut after,
                &change
                    .mutates
                    .iter()
                    .map(|op| op.target_node_id().to_string())
                    .collect(),
            )
            .unwrap();
        assert_eq!(
            after
                .collect_stale_assumption_conflicts(&[change.id])
                .is_empty(),
            id == "database"
        );
        if id == "database" {
            let pages = |g: &SemanticGraph| {
                let blob = g.nodes.values().find_map(|n| n.blob_ref.as_ref()).unwrap();
                store
                    .get_manifest_verified(blob.chunk_manifest.as_ref().unwrap())
                    .unwrap()
                    .tree
                    .leaves
            };
            let old = pages(&graph);
            let new = pages(&after);
            assert_eq!(old.len(), 7);
            assert!(old.iter().all(|p| p.byte_len == 1024));
            assert_eq!(old.iter().zip(new).filter(|(a, b)| *a != b).count(), 1);
        }
        let summary = w.diff_summary(&graph, &after, &path).unwrap();
        assert!(!summary.is_empty());
        if id == "dataset" {
            let row_edit =
                include_bytes!("../../../../plugins/resources/fixtures/row-edit.parquet");
            let edited = ingest(&w, &store, &path, row_edit);
            let rows = w.diff_summary(&graph, &edited, &path).unwrap();
            assert!(rows.modified.contains(&"@group:2".to_owned()));
            assert!(!rows.modified.contains(&"@group:1".to_owned()));
            assert_eq!(
                graph
                    .nodes
                    .values()
                    .filter(|n| n.name.starts_with("@group:"))
                    .count(),
                2
            );
        }
        let handler = w.id().to_string();
        drop(w);
        assert_eq!(
            restore(&after, &handler, &path, Some(&store), &codecs)
                .unwrap()
                .bytes,
            changed
        );
    }
}
#[test]
#[ignore = "requires native binary workers"]
fn binary_tensor_reuse_and_sparse_inspection() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(tmp.path()).unwrap();
    let codecs = StorageCodecRegistry::default();
    let path = "weights.safetensors";
    let w = worker("model");
    let sparse = fs::File::create(tmp.path().join("sparse")).unwrap();
    let n = 1_usize << 32;
    let header = format!(
        r#"{{"x":{{"dtype":"F32","shape":[{}],"data_offsets":[0,{n}]}}}}"#,
        n / 4
    );
    (&sparse)
        .write_all(&(header.len() as u64).to_le_bytes())
        .unwrap();
    (&sparse).write_all(header.as_bytes()).unwrap();
    sparse.set_len((8 + header.len() + n) as u64).unwrap();
    assert!(w
        .inspect_file(path, fs::File::open(tmp.path().join("sparse")).unwrap())
        .is_ok());
    assert!(w.inspect(path, &[255; 8]).is_err());
    let tiny = include_bytes!("../../../../plugins/resources/fixtures/sample.safetensors");
    let mut tuned = *tiny;
    tuned[tiny.len() - 1] ^= 1;
    let summary = w.summarize(path, tiny, &tuned).unwrap();
    assert!(
        summary.contains("L2=") && summary.contains("max="),
        "{summary}"
    );
    for (ty, width) in [("F16", 2), ("BF16", 2), ("F32", 4)] {
        let len = 65536 * width;
        let header = format!(
            r#"{{"x":{{"dtype":"{ty}","shape":[65536],"data_offsets":[0,{len}]}},"fixed":{{"dtype":"F32","shape":[1],"data_offsets":[{len},{}]}}}}"#,
            len + 4
        );
        let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
        bytes.extend(header.as_bytes());
        let start = bytes.len();
        bytes.extend((0..len + 4).map(|i| (i * 37) as u8));
        let g = ingest(&w, &store, path, &bytes);
        for i in (start..start + len).step_by(width) {
            bytes[i] ^= 1;
        }
        let edit = w
            .bind_edit(&g, path, &bytes, Some(&store), &codecs)
            .unwrap();
        assert_eq!(edit.ops.len(), 1);
        let after = apply_patch_set(&g, &[make_patch("p", "a", edit.assumes, edit.ops)]).graph;
        let blob = after
            .nodes
            .values()
            .find(|n| n.name == "@tensor:x")
            .unwrap()
            .blob_ref
            .as_ref()
            .unwrap();
        let mf = store
            .get_manifest_verified(blob.chunk_manifest.as_ref().unwrap())
            .unwrap();
        assert_eq!(mf.recipe.delta_chain_depth(), 1);
        let mut invalid = store.get_chunk_verified(&mf.tree.leaves[0].sha512).unwrap();
        invalid[5] = 3;
        assert!(
            ket_lang::zstd_decompress_delta(&bytes[start..start + len], &invalid, len as u64)
                .is_err()
        );
        assert!(mf.tree.leaves[0].byte_len < (len / 10) as u64);
        assert!(store
            .get_chunk_verified(&mf.tree.leaves[0].sha512)
            .unwrap()
            .starts_with(b"KETX1"));
        assert_eq!(
            restore(&after, w.id(), path, Some(&store), &codecs)
                .unwrap()
                .bytes,
            bytes
        );
    }
}
