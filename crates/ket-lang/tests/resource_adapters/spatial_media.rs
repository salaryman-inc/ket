use super::*;
use ket_lang::{
    plugin::resource::Handler, ExternalLanguagePluginPin, ExternalPluginAdapter, SandboxPolicy,
};

fn registry() -> ResourceRegistry {
    let mut reg = create_default_resource_registry();
    for (id, ext) in [
        (
            "media",
            &[
                ".png", ".webp", ".jpg", ".jpeg", ".wav", ".flac", ".mp4", ".woff2", ".mkv",
                ".tga", ".exr",
            ][..],
        ),
        ("vector", &[".svg", ".gltf"]),
    ] {
        let path = std::path::PathBuf::from(std::env::var_os("KET_RESOURCE_BIN_DIR").unwrap())
            .join(format!("{id}{}", std::env::consts::EXE_SUFFIX));
        let pin = ExternalLanguagePluginPin {
            id: id.into(),
            extensions: ext.iter().map(|s| (*s).into()).collect(),
            expected_sha512: sha512_hex(&fs::read(&path).unwrap()),
            entry_path: path.display().to_string(),
        };
        let handler = Arc::new(
            Handler::new(
                ExternalPluginAdapter::new_resource(pin, SandboxPolicy::default()).unwrap(),
                1,
                1,
                &["resource".into(), "codec".into()].into(),
            )
            .unwrap(),
        );
        reg.register_plugin(
            handler.id().into(),
            true,
            move |path, _| ext.iter().any(|e| path.ends_with(e)),
            move || Ok(handler.clone()),
        );
    }
    reg
}

#[test]
#[ignore = "requires native sandbox workers"]
fn raster() {
    let temp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(temp.path()).unwrap();
    let reg = registry();
    let codecs = StorageCodecRegistry::default();
    for (path, format) in [
        ("atlas.png", image::ImageFormat::Png),
        ("atlas.webp", image::ImageFormat::WebP),
    ] {
        let encode = |edits: &[(u32, u32)]| {
            let mut img = image::RgbaImage::from_pixel(513, 513, image::Rgba([20, 50, 100, 255]));
            for &(x, y) in edits {
                img.put_pixel(x, y, image::Rgba([0, 1, 2, 255]));
            }
            let mut data = std::io::Cursor::new(vec![]);
            img.write_to(&mut data, format).unwrap();
            data.into_inner()
        };
        let base = encode(&[]);
        let media = reg.build_storage_codec_registry(Some("plugin/media/1"));
        let blob = store
            .ingest_bytes(&base, "image/png", Some(path), None, &media)
            .unwrap();
        assert_eq!(blob.codec_id, "ket.rgba.v1");
        assert_eq!(
            store
                .reconstruct_blob_with_registry(&blob, &codecs)
                .unwrap(),
            base
        );
        let mut manifest = store
            .get_manifest_verified(blob.chunk_manifest.as_ref().unwrap())
            .unwrap();
        let changed = store
            .ingest_bytes(&encode(&[(0, 0)]), "image/png", Some(path), None, &media)
            .unwrap();
        let other = store
            .get_manifest_verified(changed.chunk_manifest.as_ref().unwrap())
            .unwrap();
        assert_eq!(manifest.tree.leaves.len(), 25);
        assert_eq!(manifest.tree.leaves[1..], other.tree.leaves[1..]);
        assert_ne!(manifest.tree.leaves[0], other.tree.leaves[0]);
        if let StorageRecipe::Custom { metadata, .. } = &mut manifest.recipe {
            metadata["height"] = serde_json::json!(0);
        }
        assert!(codecs.reconstruct_from_manifest(&manifest, &store).is_err());
        let graph = SemanticGraph::new(
            reg.ingest_file(path, &base, Some(&store), &codecs)
                .unwrap()
                .nodes,
        )
        .with_store_root(temp.path());
        let patch = |id, point| {
            let edit = reg
                .bind_edit(&graph, path, &encode(&[point]), Some(&store), &codecs)
                .unwrap();
            assert_eq!(edit.ops.len(), 1);
            make_patch(id, id, edit.assumes, edit.ops)
        };
        let a = patch("a", (0, 0));
        let b = patch("b", (512, 512));
        let c = patch("c", (1, 1));
        assert_eq!(
            apply_patch_set(&graph, &[a.clone(), c])
                .superpositions
                .len(),
            1
        );
        let merged = apply_patch_set(&graph, &[a, b]);
        assert!(merged.superpositions.is_empty());
        let restored = create_default_resource_registry()
            .project_file(&merged.graph, path, Some(&store), &codecs)
            .unwrap()
            .unwrap();
        assert_eq!(
            sha512_hex(&restored.bytes),
            sha512_hex(&encode(&[(0, 0), (512, 512)]))
        );
        let mut invalid = graph.clone();
        invalid.upsert_node(ket_lang::asset_node(
            "ket.assets",
            br#"[{"path":"atlas.*","width":512}]"#,
        ));
        assert!(reg.verify_resources(&graph).iter().all(|w| w.passed));
        assert!(reg.verify_resources(&invalid).iter().any(|w| !w.passed));
        assert!(reg
            .ingest_file(path, b"bad", Some(&store), &codecs)
            .is_err());
    }
}

#[test]
#[ignore = "requires native sandbox workers"]
fn vector() {
    let reg = registry();
    let codecs = StorageCodecRegistry::default();
    let temp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(temp.path()).unwrap();
    let path = "icons.svg";
    let svg = r#"<svg><symbol id="a">1</symbol><symbol id="b">2</symbol></svg>"#;
    let mut graph = SemanticGraph::new(
        reg.ingest_file(path, svg.as_bytes(), Some(&store), &codecs)
            .unwrap()
            .nodes,
    );
    graph.upsert_node(ket_lang::asset_node(
        "view.html",
        br#"<use href="./icons.svg#a"/>"#,
    ));
    let links = reg.extract_contracts(&graph).unwrap();
    assert_eq!(links.added_assumptions.len(), 1);
    apply_resource_link_result(&mut graph, links);
    let edit = |id, s: &str| {
        let bound = reg
            .bind_edit(&graph, path, s.as_bytes(), Some(&store), &codecs)
            .unwrap();
        make_patch(id, id, bound.assumes, bound.ops)
    };
    let merged = apply_patch_set(
        &graph,
        &[
            edit("a", &svg.replace('1', "3")),
            edit("b", &svg.replace('2', "4")),
        ],
    );
    assert!(merged.superpositions.is_empty());
    let broken = apply_patch_set(&graph, &[edit("c", "<svg/>")]);
    assert_eq!(
        broken
            .graph
            .collect_stale_assumption_conflicts(&["c".into()])
            .len(),
        1
    );
    assert!(reg
        .extract_contracts(&broken.graph)
        .unwrap_err()
        .contains("CausalConflict"));
    let bytes=br#"{"asset":{"version":"2.0"},"materials":[{"name":"x"}],"buffers":[{"uri":"data:application/octet-stream;base64,YWJj","byteLength":3}]}"#;
    let doc = reg
        .ingest_file("a.gltf", bytes, Some(&store), &codecs)
        .unwrap();
    assert!(doc
        .nodes
        .iter()
        .any(|n| n.name == "buffer:0" && n.blob_ref.is_some()));
    assert_eq!(
        create_default_resource_registry()
            .project_file(
                &SemanticGraph::new(doc.nodes),
                "a.gltf",
                Some(&store),
                &codecs
            )
            .unwrap()
            .unwrap()
            .bytes,
        bytes
    );
}

#[test]
#[ignore = "requires native sandbox workers"]
fn stream_trims() {
    let reg = registry();
    let temp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(temp.path()).unwrap();
    let codecs = StorageCodecRegistry::default();
    let wav = |frames: usize| {
        let mut data =
            include_bytes!("../../../../plugins/resources/media/fixture.wav")[..44].to_vec();
        data[4..8].copy_from_slice(&(36 + frames as u32 * 2).to_le_bytes());
        data[40..44].copy_from_slice(&(frames as u32 * 2).to_le_bytes());
        data.resize(44 + frames * 2, 0);
        data
    };
    for ext in ["mp4", "flac", "wav"] {
        let path = format!("clip.{ext}");
        let ingest = |stem: &str| {
            let bytes = if ext == "wav" {
                wav(if stem == "test" { 65536 } else { 50000 })
            } else {
                fs::read(format!(
                    "../../plugins/resources/media/fixtures/{stem}.{ext}"
                ))
                .unwrap()
            };
            let nodes = reg
                .ingest_file(&path, &bytes, Some(&store), &codecs)
                .unwrap()
                .nodes;
            let blob = nodes.iter().find_map(|n| n.blob_ref.as_ref()).unwrap();
            let manifest = store
                .get_manifest_verified(blob.chunk_manifest.as_ref().unwrap())
                .unwrap();
            let output = create_default_resource_registry()
                .project_file(&SemanticGraph::new(nodes), &path, Some(&store), &codecs)
                .unwrap()
                .unwrap();
            assert_eq!(output.bytes, bytes);
            manifest.tree.leaves
        };
        let old = ingest("test");
        let trim = ingest("trim");
        assert!(
            trim.iter().filter(|h| old.contains(h)).count() >= 2,
            "{ext}: {} vs {}",
            old.len(),
            trim.len()
        );
    }
}

#[test]
#[ignore = "requires native sandbox workers"]
fn move_and_replace() {
    let reg = registry();
    let temp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(temp.path()).unwrap();
    let codecs = StorageCodecRegistry::default();
    let png = |color: u8| {
        let mut data = std::io::Cursor::new(vec![]);
        image::RgbaImage::from_pixel(160, 100, image::Rgba([0, 0, color, 255]))
            .write_to(&mut data, image::ImageFormat::Png)
            .unwrap();
        data.into_inner()
    };
    let ingest = |path| {
        reg.ingest_file(path, &png(0), Some(&store), &codecs)
            .unwrap()
            .nodes
    };
    let nodes = ingest("old.png");
    let mut ops = nodes
        .iter()
        .map(|node| GraphOp::RemoveNode {
            node_id: node.id.clone(),
        })
        .collect::<Vec<_>>();
    ops.extend(
        ingest("new.png")
            .into_iter()
            .map(|node| GraphOp::AddNode { node }),
    );
    let mut graph = SemanticGraph::new(nodes);
    graph.upsert_node(ket_lang::asset_node(
        "ui.css",
        b"div{background:url('./old.png')}",
    ));
    let links = reg.extract_contracts(&graph).unwrap();
    apply_resource_link_result(&mut graph, links);
    let (_, moves) =
        ket_lang::plugin::resource::plan_media_moves(&graph, &ops.iter().collect::<Vec<_>>());
    let edit = reg
        .bind_edit(&graph, "old.png", &png(99), Some(&store), &codecs)
        .unwrap();
    let merged = apply_patch_set(
        &graph,
        &[
            make_patch("rename", "a", vec![], moves),
            make_patch("pixels", "b", edit.assumes, edit.ops),
        ],
    );
    assert!(merged.superpositions.is_empty());
    assert_eq!(
        merged.graph.find_asset_by_path("ui.css").unwrap().body,
        "div{background:url('./new.png')}"
    );
    assert_eq!(
        reg.project_file(&merged.graph, "new.png", Some(&store), &codecs)
            .unwrap()
            .unwrap()
            .bytes,
        png(99)
    );
    reg.bind_edit(&merged.graph, "new.png", &png(1), Some(&store), &codecs)
        .unwrap();
}

#[test]
#[ignore = "requires native sandbox workers"]
fn sparse_movie_index() {
    let reg = registry();
    let store_dir = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(store_dir.path()).unwrap();
    let sample = include_bytes!("../../../../plugins/resources/media/fixtures/test.mp4");
    let offset = sample.windows(4).position(|w| w == b"moov").unwrap() - 4;
    let padding = 2usize << 20;
    let mut data = sample[..offset].to_vec();
    data.extend((padding as u32).to_be_bytes());
    data.extend(b"free");
    data.resize(offset + padding, 0);
    data.extend(&sample[offset..]);
    let media = reg.build_storage_codec_registry(Some("plugin/media/1"));
    let blob = store
        .ingest_bytes(&data, "video/mp4", Some("large.mp4"), None, &media)
        .unwrap();
    let manifest = store
        .get_manifest_verified(blob.chunk_manifest.as_ref().unwrap())
        .unwrap();
    assert!(matches!(
        manifest.recipe,
        StorageRecipe::FastCdc { min_size: 1, .. }
    ));
    assert!(manifest.tree.leaves.len() >= 6);
    assert_eq!(
        store
            .reconstruct_blob_with_registry(&blob, &StorageCodecRegistry::default())
            .unwrap(),
        data
    );
}
