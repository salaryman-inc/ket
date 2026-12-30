//! Comprehensive integration tests for Issue #161:
//! - Lazy pluggable `ResourceRegistry` routing (media type / extension / magic bytes),
//!   optional `StorageCodec` hook, and pointer-only `BlobRef` opaque fallback (#160),
//! - Tier-1 Structured Data Adapter (JSON/YAML/TOML/CSV) key-level commutation,
//!   same-key typed superpositions, lossless formatting/comment preservation, large
//!   dataset `BlobRef` offload, and `i18n`/JSON-Schema contracts & witnesses,
//! - Tier-1 Prose & Documentation Adapter (`.md`/`.mdx`/`.txt`) lossless section trees,
//!   disjoint-section commutation, same-section superpositions, `UsesResource`/`References`
//!   graph edges, and broken/moved documentation link detection & rewriting.

use ket_core::{
    apply_patch_set, Assumption, BlobRef, CausalPatch, Contract, EdgeKind, GraphOp, NodeKind,
    SemanticGraph, SemanticNode, StructuralConflictKind,
};
use ket_lang::{
    apply_resource_link_result, bind_markdown_links_in_graph, create_default_language_registry,
    create_default_resource_registry, evaluate_resource_witnesses, markdown_block_id,
    markdown_doc_id, plan_markdown_link_updates, sha512_hex, structured_doc_id,
    structured_entry_id, verify_markdown_references, verify_structured_contracts, ChunkLeaf,
    ChunkResolver, ChunkStore, DecomposedBlob, ProjectedResource, ResourceAdapter,
    ResourceBindResult, ResourceDiffSummary, ResourceIngestInput, ResourceIngestOutput,
    ResourceRegistry, StorageCodec, StorageCodecRegistry, StorageRecipe,
    StructuredDataResourceAdapter, DOC_LINKS_WITNESS_ID, LOCALE_PARITY_WITNESS_ID,
    RESOURCE_ADAPTER_MARKDOWN, RESOURCE_ADAPTER_OPAQUE, RESOURCE_ADAPTER_STRUCTURED,
    SCHEMA_CONTRACT_WITNESS_ID,
};
use std::fs;
use std::sync::Arc;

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

#[derive(Debug)]
struct CustomXorStorageCodec;

impl StorageCodec for CustomXorStorageCodec {
    fn codec_id(&self) -> &'static str {
        "custom-magic-xor-v1"
    }

    fn matches(&self, _media_type: &str, relative_path: Option<&str>) -> bool {
        relative_path.is_some_and(|p| {
            std::path::Path::new(p)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("kbin"))
        })
    }

    fn decompose(
        &self,
        bytes: &[u8],
        _media_type: &str,
        _parent_blob_ref: Option<&BlobRef>,
        _resolver: Option<&dyn ChunkResolver>,
    ) -> Result<DecomposedBlob, String> {
        let encoded: Vec<u8> = bytes.iter().map(|b| b ^ 0x5a).collect();
        let hash = sha512_hex(&encoded);
        let leaf = ChunkLeaf {
            sha512: hash.clone(),
            byte_len: encoded.len() as u64,
        };
        let tree = ket_lang::build_chunk_tree(vec![leaf.clone()]);
        Ok(DecomposedBlob {
            codec_id: self.codec_id().to_string(),
            tree,
            recipe: StorageRecipe::Custom {
                codec_id: self.codec_id().to_string(),
                chunks: vec![leaf],
                metadata: serde_json::json!({"mask": 90}),
            },
            chunks: vec![(hash, encoded)],
        })
    }

    fn reconstruct(
        &self,
        recipe: &StorageRecipe,
        resolver: &dyn ChunkResolver,
    ) -> Result<Vec<u8>, String> {
        let StorageRecipe::Custom { chunks, .. } = recipe else {
            return Err("Expected Custom recipe".to_string());
        };
        let encoded = resolver.get_chunk(&chunks[0].sha512)?;
        Ok(encoded.into_iter().map(|b| b ^ 0x5a).collect())
    }
}

#[derive(Debug)]
struct MagicBinResourceAdapter;

impl ResourceAdapter for MagicBinResourceAdapter {
    fn id(&self) -> &'static str {
        "magic_bin"
    }

    fn media_types(&self) -> Vec<&str> {
        vec!["application/x-ket-magic"]
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".kbin"]
    }

    fn matches_magic(&self, bytes: &[u8]) -> bool {
        bytes.starts_with(b"KETMAGIC\x00")
    }

    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String> {
        let store = input
            .chunk_store
            .ok_or_else(|| "ChunkStore required for MagicBinResourceAdapter".to_string())?;
        let blob_ref = store.ingest_bytes(
            input.bytes,
            "application/x-ket-magic",
            Some(input.relative_path),
            None,
            input.codec_registry,
        )?;
        let node = SemanticNode {
            id: format!("res_magic_{}", &blob_ref.sha512[..12]),
            module: format!("__res_magic__::{}", input.relative_path).into(),
            kind: NodeKind::ResourceDocument,
            name: input.relative_path.to_string(),
            language: ket_lang::resource_language_for_adapter(self.id()).into(),
            file_path: Some(input.relative_path.into()),
            directive: Some("magic_bin".into()),
            order_rank: Some(0),
            leading_trivia: None,
            previous_names: Vec::new(),
            exported: false,
            is_default_export: false,
            contract: Contract {
                signature: format!("magic_bin:{}", input.bytes.len()),
                behavior_tags: vec!["magic_bin".to_string()],
                signature_spans: Vec::new(),
            },
            body: String::new(),
            edges: Vec::new(),
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: Vec::new(),
            span_indexed: true,
            assumptions: Vec::new(),
            blob_ref: Some(Box::new(blob_ref.clone())),
            secret_metadata: None,
            confidentiality: None,
            source_layout: None,
        };
        Ok(ResourceIngestOutput {
            adapter_id: self.id().to_string(),
            nodes: vec![node],
            edges: Vec::new(),
            contracts: ket_lang::PolyglotResourceLinkResult::default(),
            blob_ref: Some(blob_ref),
        })
    }

    fn bind_edit(
        &self,
        _graph: &SemanticGraph,
        file_path: &str,
        _new_bytes: &[u8],
        _chunk_store: Option<&ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        Ok(ResourceBindResult {
            ops: Vec::new(),
            assumes: Vec::new(),
            diff_summary: ResourceDiffSummary {
                file_path: file_path.to_string(),
                adapter_id: self.id().to_string(),
                ..ResourceDiffSummary::default()
            },
        })
    }

    fn project(
        &self,
        graph: &SemanticGraph,
        file_path: &str,
        chunk_store: Option<&ChunkStore>,
        codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        let Some(node) = graph
            .nodes
            .values()
            .find(|n| n.file_path.as_deref() == Some(file_path))
        else {
            return Ok(None);
        };
        let blob_ref = node
            .blob_ref
            .as_deref()
            .ok_or_else(|| "Missing BlobRef on magic_bin node".to_string())?;
        let store = chunk_store.ok_or_else(|| "ChunkStore required".to_string())?;
        let bytes = store.reconstruct_blob_with_registry(blob_ref, codecs)?;
        Ok(Some(ProjectedResource {
            file_path: file_path.to_string(),
            bytes,
            blob_ref: Some(blob_ref.clone()),
            media_type: blob_ref.media_type.clone(),
        }))
    }

    fn extract_contracts(
        &self,
        _graph: &SemanticGraph,
    ) -> Result<ket_lang::PolyglotResourceLinkResult, String> {
        Ok(ket_lang::PolyglotResourceLinkResult::default())
    }

    fn diff_summary(
        &self,
        _before: &SemanticGraph,
        _after: &SemanticGraph,
        file_path: &str,
    ) -> Result<ResourceDiffSummary, String> {
        Ok(ResourceDiffSummary {
            file_path: file_path.to_string(),
            adapter_id: self.id().to_string(),
            ..ResourceDiffSummary::default()
        })
    }

    fn storage_codec(&self) -> Option<Arc<dyn StorageCodec>> {
        Some(Arc::new(CustomXorStorageCodec))
    }
}

#[test]
fn lazy_resource_registry_routes_by_ext_media_magic_storage_codec_and_opaque_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(tmp.path()).unwrap();
    let codecs = StorageCodecRegistry::default();

    let mut reg = create_default_resource_registry();
    reg.register_lazy_with_magic(
        "magic_bin",
        &["application/x-ket-magic"],
        &[".kbin"],
        |bytes| bytes.starts_with(b"KETMAGIC\x00"),
        || Arc::new(MagicBinResourceAdapter),
    );

    assert!(!reg.is_loaded(RESOURCE_ADAPTER_STRUCTURED));
    assert!(!reg.is_loaded(RESOURCE_ADAPTER_MARKDOWN));
    assert!(!reg.is_loaded("magic_bin"));

    let json_bytes = b"{\"name\": \"demo\"}\n";
    let json_out = reg
        .ingest_file("package.json", json_bytes, Some(&store), &codecs)
        .unwrap();
    assert_eq!(json_out.adapter_id, RESOURCE_ADAPTER_STRUCTURED);
    assert!(reg.is_loaded(RESOURCE_ADAPTER_STRUCTURED));
    assert!(!reg.is_loaded(RESOURCE_ADAPTER_MARKDOWN));
    assert!(!reg.is_loaded("magic_bin"));

    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01";
    let png_out = reg
        .ingest_file("assets/logo.png", png_bytes, Some(&store), &codecs)
        .unwrap();
    assert_eq!(png_out.adapter_id, RESOURCE_ADAPTER_OPAQUE);
    assert!(png_out.blob_ref.is_some());
    assert!(png_out.nodes[0].body.is_empty());

    let css_bytes = b"body { color: #0b0e14; }\r\n";
    let css_out = reg
        .ingest_file("styles/app.css", css_bytes, Some(&store), &codecs)
        .unwrap();
    assert_eq!(css_out.adapter_id, RESOURCE_ADAPTER_OPAQUE);
    assert!(css_out.blob_ref.is_none());

    let magic_payload = b"KETMAGIC\x00\x01\x02\x03custom-codec-payload-bytes";
    let magic_out = reg
        .ingest_file("blobs/custom.kbin", magic_payload, Some(&store), &codecs)
        .unwrap();
    assert_eq!(magic_out.adapter_id, "magic_bin");
    assert!(reg.is_loaded("magic_bin"));
    let magic_ref = magic_out.blob_ref.as_ref().unwrap();
    assert_eq!(magic_ref.codec_id, "custom-magic-xor-v1");
    assert_eq!(magic_ref.sha512, sha512_hex(magic_payload));

    assert_eq!(
        reg.resolve_adapter_id("unknown_no_ext", "application/x-ket-magic", b"plain")
            .as_deref(),
        Some("magic_bin")
    );
    assert_eq!(
        reg.resolve_adapter_id("unknown_no_ext", "application/octet-stream", magic_payload)
            .as_deref(),
        Some("magic_bin")
    );

    let mut nodes = Vec::new();
    nodes.extend(json_out.nodes);
    nodes.extend(png_out.nodes);
    nodes.extend(css_out.nodes);
    nodes.extend(magic_out.nodes);
    let graph = SemanticGraph::new(nodes);

    let proj_png = reg
        .project_file(&graph, "assets/logo.png", Some(&store), &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(proj_png.bytes, png_bytes);

    let proj_css = reg
        .project_file(&graph, "styles/app.css", Some(&store), &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(proj_css.bytes, css_bytes);

    let proj_magic = reg
        .project_file(&graph, "blobs/custom.kbin", Some(&store), &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(proj_magic.bytes, magic_payload);

    let combined_codecs = reg.build_storage_codec_registry(None);
    assert!(combined_codecs.has_matching_custom_codec("application/x-ket-magic", Some("x.kbin")));
}

#[test]
fn structured_json_commutes_disjoint_keys_preserves_order_and_superposes_colliding_keys() {
    json_fixture(&create_default_resource_registry());
}

fn json_fixture(reg: &ResourceRegistry) {
    let codecs = StorageCodecRegistry::default();
    let original = "{\n  \"name\": \"ket-demo\",\n  \"version\": \"1.0.0\",\n  \"description\": \"initial\",\n  \"scripts\": {\n    \"build\": \"tsc\",\n    \"test\": \"vitest\"\n  },\n  \"dependencies\": {\n    \"react\": \"^19.0.0\"\n  }\n}\n";

    let out = reg
        .ingest_file("package.json", original.as_bytes(), None, &codecs)
        .unwrap();
    let base = SemanticGraph::new(out.nodes);

    let untouched = reg
        .project_file(&base, "package.json", None, &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(std::str::from_utf8(&untouched.bytes).unwrap(), original);

    let edit_a = "{\n  \"name\": \"ket-demo\",\n  \"version\": \"1.2.0\",\n  \"description\": \"initial\",\n  \"scripts\": {\n    \"build\": \"tsc\",\n    \"test\": \"vitest\",\n    \"lint\": \"eslint .\"\n  },\n  \"dependencies\": {\n    \"react\": \"^19.0.0\"\n  }\n}\n";
    let edit_b = "{\n  \"name\": \"ket-demo\",\n  \"version\": \"1.0.0\",\n  \"description\": \"updated by agent B\",\n  \"scripts\": {\n    \"build\": \"tsc\",\n    \"test\": \"vitest\"\n  },\n  \"dependencies\": {\n    \"react\": \"^19.0.0\",\n    \"zod\": \"^3.24.0\"\n  }\n}\n";

    let bound_a = reg
        .bind_edit(&base, "package.json", edit_a.as_bytes(), None, &codecs)
        .unwrap();
    let bound_b = reg
        .bind_edit(&base, "package.json", edit_b.as_bytes(), None, &codecs)
        .unwrap();
    assert_eq!(bound_a.diff_summary.added, vec!["scripts.lint"]);
    assert_eq!(bound_a.diff_summary.modified, vec!["version"]);
    assert_eq!(bound_b.diff_summary.added, vec!["dependencies.zod"]);
    assert_eq!(bound_b.diff_summary.modified, vec!["description"]);

    let patch_a = make_patch("p_a", "agent-a", bound_a.assumes, bound_a.ops);
    let patch_b = make_patch("p_b", "agent-b", bound_b.assumes, bound_b.ops);

    let ab = apply_patch_set(&base, &[patch_a.clone(), patch_b.clone()]);
    let ba = apply_patch_set(&base, &[patch_b, patch_a]);
    assert!(ab.superpositions.is_empty());
    assert!(ab.structural_conflicts.is_empty());
    assert!(ab.causal_conflicts.is_empty());

    let proj_ab = reg
        .project_file(&ab.graph, "package.json", None, &codecs)
        .unwrap()
        .unwrap();
    let proj_ba = reg
        .project_file(&ba.graph, "package.json", None, &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(proj_ab.bytes, proj_ba.bytes);

    let merged_str = std::str::from_utf8(&proj_ab.bytes).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(merged_str).unwrap();
    assert_eq!(parsed["version"], "1.2.0");
    assert_eq!(parsed["description"], "updated by agent B");
    assert_eq!(parsed["scripts"]["lint"], "eslint .");
    assert_eq!(parsed["dependencies"]["zod"], "^3.24.0");
    assert!(merged_str.find("\"name\"").unwrap() < merged_str.find("\"version\"").unwrap());
    assert!(merged_str.find("\"version\"").unwrap() < merged_str.find("\"description\"").unwrap());

    let diff = reg
        .diff_summary(&base, &ab.graph, "package.json")
        .unwrap();
    assert_eq!(diff.added, vec!["dependencies.zod", "scripts.lint"]);
    assert_eq!(diff.modified, vec!["description", "version"]);

    let edit_c1 = original.replace("1.0.0", "2.0.0");
    let edit_c2 = original.replace("1.0.0", "3.0.0");
    let bc1 = reg
        .bind_edit(&base, "package.json", edit_c1.as_bytes(), None, &codecs)
        .unwrap();
    let bc2 = reg
        .bind_edit(&base, "package.json", edit_c2.as_bytes(), None, &codecs)
        .unwrap();
    let collision = apply_patch_set(
        &base,
        &[
            make_patch("p_v2", "a", bc1.assumes, bc1.ops),
            make_patch("p_v3", "b", bc2.assumes, bc2.ops),
        ],
    );
    assert_eq!(collision.superpositions.len(), 1);
    assert_eq!(
        collision.superpositions[0].node_id,
        structured_entry_id("package.json", "version")
    );
    assert_eq!(collision.superpositions[0].variants.len(), 2);
}

#[test]
fn structured_toml_and_yaml_preserve_comments_commute_disjoint_keys_and_superpose_collisions() {
    toml_fixture(&create_default_resource_registry());
}

fn toml_fixture(reg: &ResourceRegistry) {
    let codecs = StorageCodecRegistry::default();

    let cargo_toml = "# Workspace package manifest\n[package]\nname = \"demo\" # crate name\nversion = \"0.1.0\" # release version\nedition = \"2021\"\n\n# Runtime dependencies\n[dependencies]\nserde = \"1\"\n";
    let toml_out = reg
        .ingest_file("Cargo.toml", cargo_toml.as_bytes(), None, &codecs)
        .unwrap();
    let toml_base = SemanticGraph::new(toml_out.nodes);

    let untouched_toml = reg
        .project_file(&toml_base, "Cargo.toml", None, &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(std::str::from_utf8(&untouched_toml.bytes).unwrap(), cargo_toml);

    let toml_a = cargo_toml
        .replace("\"0.1.0\"", "\"0.2.0\"")
        .replace("serde = \"1\"\n", "serde = \"1\"\nthiserror = \"2\"\n");
    let toml_b = cargo_toml
        .replace("\"2021\"", "\"2024\"")
        .replace("serde = \"1\"\n", "serde = \"1\"\ntracing = \"0.1\"\n");

    let ba = reg
        .bind_edit(&toml_base, "Cargo.toml", toml_a.as_bytes(), None, &codecs)
        .unwrap();
    let bb = reg
        .bind_edit(&toml_base, "Cargo.toml", toml_b.as_bytes(), None, &codecs)
        .unwrap();
    let merged_toml = apply_patch_set(
        &toml_base,
        &[
            make_patch("p_ta", "a", ba.assumes, ba.ops),
            make_patch("p_tb", "b", bb.assumes, bb.ops),
        ],
    );
    assert!(merged_toml.superpositions.is_empty());
    assert!(merged_toml.structural_conflicts.is_empty());
    let projected_toml = String::from_utf8(
        reg.project_file(&merged_toml.graph, "Cargo.toml", None, &codecs)
            .unwrap()
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(projected_toml.contains("# Workspace package manifest"));
    assert!(projected_toml.contains("# Runtime dependencies"));
    assert!(projected_toml.contains("version = \"0.2.0\" # release version"));
    assert!(projected_toml.contains("edition = \"2024\""));
    assert!(projected_toml.contains("thiserror = \"2\""));
    assert!(projected_toml.contains("tracing = \"0.1\""));

    let toml_c1 = cargo_toml.replace("\"0.1.0\"", "\"0.3.0\"");
    let toml_c2 = cargo_toml.replace("\"0.1.0\"", "\"0.4.0\"");
    let bc1 = reg
        .bind_edit(&toml_base, "Cargo.toml", toml_c1.as_bytes(), None, &codecs)
        .unwrap();
    let bc2 = reg
        .bind_edit(&toml_base, "Cargo.toml", toml_c2.as_bytes(), None, &codecs)
        .unwrap();
    let toml_collision = apply_patch_set(
        &toml_base,
        &[
            make_patch("p_tc1", "a", bc1.assumes, bc1.ops),
            make_patch("p_tc2", "b", bc2.assumes, bc2.ops),
        ],
    );
    assert_eq!(toml_collision.superpositions.len(), 1);
    assert_eq!(
        toml_collision.superpositions[0].node_id,
        structured_entry_id("Cargo.toml", "package.version")
    );

    let yaml = "# Service configuration\nserver:\n  host: 127.0.0.1 # loopback\n  port: 8080 # http port\nfeatures:\n  dark_mode: false\n";
    let yaml_out = reg
        .ingest_file("config.yaml", yaml.as_bytes(), None, &codecs)
        .unwrap();
    let yaml_base = SemanticGraph::new(yaml_out.nodes);
    let untouched_yaml = reg
        .project_file(&yaml_base, "config.yaml", None, &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(std::str::from_utf8(&untouched_yaml.bytes).unwrap(), yaml);

    let yaml_a = yaml.replace("8080", "9090").replace("port: 9090 # http port\n", "port: 9090 # http port\n  tls: true\n");
    let yaml_b = yaml.replace("dark_mode: false", "dark_mode: true");
    let ya = reg
        .bind_edit(&yaml_base, "config.yaml", yaml_a.as_bytes(), None, &codecs)
        .unwrap();
    let yb = reg
        .bind_edit(&yaml_base, "config.yaml", yaml_b.as_bytes(), None, &codecs)
        .unwrap();
    let merged_yaml = apply_patch_set(
        &yaml_base,
        &[
            make_patch("p_ya", "a", ya.assumes, ya.ops),
            make_patch("p_yb", "b", yb.assumes, yb.ops),
        ],
    );
    assert!(merged_yaml.superpositions.is_empty());
    let projected_yaml = String::from_utf8(
        reg.project_file(&merged_yaml.graph, "config.yaml", None, &codecs)
            .unwrap()
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(projected_yaml.contains("# Service configuration"));
    assert!(projected_yaml.contains("port: 9090 # http port"));
    assert!(projected_yaml.contains("  tls: true"));
    assert!(projected_yaml.contains("  dark_mode: true"));

    let yaml_c1 = yaml.replace("8080", "7000");
    let yaml_c2 = yaml.replace("8080", "7001");
    let yc1 = reg
        .bind_edit(&yaml_base, "config.yaml", yaml_c1.as_bytes(), None, &codecs)
        .unwrap();
    let yc2 = reg
        .bind_edit(&yaml_base, "config.yaml", yaml_c2.as_bytes(), None, &codecs)
        .unwrap();
    let yaml_collision = apply_patch_set(
        &yaml_base,
        &[
            make_patch("p_yc1", "a", yc1.assumes, yc1.ops),
            make_patch("p_yc2", "b", yc2.assumes, yc2.ops),
        ],
    );
    assert_eq!(yaml_collision.superpositions.len(), 1);
    assert_eq!(
        yaml_collision.superpositions[0].node_id,
        structured_entry_id("config.yaml", "server.port")
    );
}

#[test]
fn structured_csv_commutes_disjoint_rows_and_columns_superposes_same_cell_and_offloads_large_datasets(
) {
    csv_fixture(&create_default_resource_registry());
}

fn csv_fixture(reg: &ResourceRegistry) {
    let codecs = StorageCodecRegistry::default();
    let csv = "sku,name,price,currency\r\nsku_1,Widget,100,USD\r\nsku_2,Gadget,250,USD\r\n";

    let out = reg
        .ingest_file("data/catalog.csv", csv.as_bytes(), None, &codecs)
        .unwrap();
    let base = SemanticGraph::new(out.nodes);

    let untouched = reg
        .project_file(&base, "data/catalog.csv", None, &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(std::str::from_utf8(&untouched.bytes).unwrap(), csv);

    let edit_a = "sku,name,price,currency\r\nsku_1,Widget,120,USD\r\nsku_2,Gadget,250,USD\r\n";
    let edit_b = "sku,name,price,currency\r\nsku_1,Super Widget,100,USD\r\nsku_2,Gadget,250,USD\r\n";
    let edit_c = "sku,name,price,currency\r\nsku_1,Widget,100,USD\r\nsku_2,Gadget,275,USD\r\nsku_3,Gizmo,50,EUR\r\n";

    let ba = reg
        .bind_edit(&base, "data/catalog.csv", edit_a.as_bytes(), None, &codecs)
        .unwrap();
    let bb = reg
        .bind_edit(&base, "data/catalog.csv", edit_b.as_bytes(), None, &codecs)
        .unwrap();
    let bc = reg
        .bind_edit(&base, "data/catalog.csv", edit_c.as_bytes(), None, &codecs)
        .unwrap();

    let merged = apply_patch_set(
        &base,
        &[
            make_patch("p_ca", "a", ba.assumes, ba.ops),
            make_patch("p_cb", "b", bb.assumes, bb.ops),
            make_patch("p_cc", "c", bc.assumes, bc.ops),
        ],
    );
    assert!(merged.superpositions.is_empty());
    assert!(merged.structural_conflicts.is_empty());

    let projected = String::from_utf8(
        reg.project_file(&merged.graph, "data/catalog.csv", None, &codecs)
            .unwrap()
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert_eq!(
        projected,
        "sku,name,price,currency\r\nsku_1,Super Widget,120,USD\r\nsku_2,Gadget,275,USD\r\nsku_3,Gizmo,50,EUR\r\n"
    );

    let edit_coll_1 = "sku,name,price,currency\r\nsku_1,Widget,130,USD\r\nsku_2,Gadget,250,USD\r\n";
    let edit_coll_2 = "sku,name,price,currency\r\nsku_1,Widget,140,USD\r\nsku_2,Gadget,250,USD\r\n";
    let bc1 = reg
        .bind_edit(&base, "data/catalog.csv", edit_coll_1.as_bytes(), None, &codecs)
        .unwrap();
    let bc2 = reg
        .bind_edit(&base, "data/catalog.csv", edit_coll_2.as_bytes(), None, &codecs)
        .unwrap();
    let coll = apply_patch_set(
        &base,
        &[
            make_patch("p_c1", "a", bc1.assumes, bc1.ops),
            make_patch("p_c2", "b", bc2.assumes, bc2.ops),
        ],
    );
    assert_eq!(coll.superpositions.len(), 1);
    assert_eq!(
        coll.superpositions[0].node_id,
        structured_entry_id("data/catalog.csv", "sku_1.price")
    );

    let tmp = tempfile::tempdir().unwrap();
    let store = ChunkStore::open(tmp.path()).unwrap();
    let mut small_threshold_reg = ResourceRegistry::new();
    small_threshold_reg.register_lazy(
        RESOURCE_ADAPTER_STRUCTURED,
        &["text/csv"],
        &[".csv"],
        || Arc::new(StructuredDataResourceAdapter::with_blob_offload_threshold(64)),
    );
    let large_csv = "id,val\n1,aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";
    let offloaded = small_threshold_reg
        .ingest_file("data/big.csv", large_csv.as_bytes(), Some(&store), &codecs)
        .unwrap();
    assert!(offloaded.blob_ref.is_some());
    assert_eq!(offloaded.nodes.len(), 1);
    assert!(offloaded.nodes[0].body.is_empty());
    let off_graph = SemanticGraph::new(offloaded.nodes);
    let roundtrip = small_threshold_reg
        .project_file(&off_graph, "data/big.csv", Some(&store), &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(roundtrip.bytes, large_csv.as_bytes());
}

#[test]
fn markdown_prose_commutes_disjoint_sections_links_edges_and_detects_or_rewrites_moved_refs() {
    prose_fixture(&Arc::new(create_default_resource_registry()));
}

fn prose_fixture(res_reg: &Arc<ResourceRegistry>) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();

    fs::write(
        root.join("src/pricing.rs"),
        "/// Compute sales tax.\npub fn compute_tax(subtotal: i64) -> i64 {\n    subtotal * 8 / 100\n}\n",
    )
    .unwrap();
    let guide_md = "# Architecture\n\nSee [Setup Guide](./setup.md) and ![System Diagram](./diagram.png) for `compute_tax`.\n\n```rust\nlet tax = compute_tax(1000);\n```\n\n## Deployment\n\nDeploy via container image.\n";
    fs::write(root.join("docs/guide.md"), guide_md).unwrap();
    fs::write(root.join("docs/setup.md"), "# Setup\n\nRun cargo build.\n").unwrap();
    fs::write(root.join("docs/notes.txt"), "First paragraph.\n\nSecond paragraph.\n").unwrap();
    let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00";
    fs::write(root.join("docs/diagram.png"), png).unwrap();

    let store = ChunkStore::open(root).unwrap();
    let codecs = StorageCodecRegistry::default();
    let lang_reg = create_default_language_registry().with_resource_registry(res_reg.clone());
    let ingested = lang_reg
        .ingest_polyglot_repo_with_store(root, Some(&store), &codecs)
        .unwrap();
    let base = ingested.graph;

    assert!(base
        .nodes
        .values()
        .any(|n| n.kind == NodeKind::Heading && n.file_path.as_deref() == Some("docs/guide.md")));
    assert!(base
        .nodes
        .values()
        .any(|n| n.kind == NodeKind::Section && n.file_path.as_deref() == Some("docs/guide.md")));
    assert!(base
        .nodes
        .values()
        .any(|n| n.kind == NodeKind::CodeBlock && n.file_path.as_deref() == Some("docs/guide.md")));

    let untouched_md = res_reg
        .project_file(&base, "docs/guide.md", Some(&store), &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(std::str::from_utf8(&untouched_md.bytes).unwrap(), guide_md);
    let untouched_txt = res_reg
        .project_file(&base, "docs/notes.txt", Some(&store), &codecs)
        .unwrap()
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&untouched_txt.bytes).unwrap(),
        "First paragraph.\n\nSecond paragraph.\n"
    );

    let setup_doc = markdown_doc_id("docs/setup.md");
    let diagram_node = base.find_asset_by_path("docs/diagram.png").unwrap();
    let tax_node = base
        .nodes
        .values()
        .find(|n| n.name == "compute_tax")
        .unwrap();
    let arch_sec = base
        .get_node(&markdown_block_id("docs/guide.md", "section:architecture"))
        .unwrap();
    let code_blk = base
        .get_node(&markdown_block_id("docs/guide.md", "code:architecture:0"))
        .unwrap();

    assert!(arch_sec
        .edges
        .iter()
        .any(|e| e.to == setup_doc && e.kind == EdgeKind::UsesResource));
    assert!(arch_sec
        .edges
        .iter()
        .any(|e| e.to == diagram_node.id && e.kind == EdgeKind::UsesResource));
    assert!(arch_sec
        .edges
        .iter()
        .any(|e| e.to == tax_node.id && e.kind == EdgeKind::References));
    assert!(code_blk
        .edges
        .iter()
        .any(|e| e.to == tax_node.id && e.kind == EdgeKind::References));
    assert!(verify_markdown_references(&base).is_empty());

    let edit_a = guide_md.replace("for `compute_tax`.", "for `compute_tax` (v2).");
    let edit_b = guide_md.replace(
        "Deploy via container image.",
        "Deploy via immutable OCI container image.",
    );
    let ba = res_reg
        .bind_edit(&base, "docs/guide.md", edit_a.as_bytes(), Some(&store), &codecs)
        .unwrap();
    let bb = res_reg
        .bind_edit(&base, "docs/guide.md", edit_b.as_bytes(), Some(&store), &codecs)
        .unwrap();
    let merged = apply_patch_set(
        &base,
        &[
            make_patch("p_ma", "a", ba.assumes, ba.ops),
            make_patch("p_mb", "b", bb.assumes, bb.ops),
        ],
    );
    assert!(merged.superpositions.is_empty());
    assert!(merged.structural_conflicts.is_empty());
    let proj_merged = String::from_utf8(
        res_reg
            .project_file(&merged.graph, "docs/guide.md", Some(&store), &codecs)
            .unwrap()
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(proj_merged.contains("for `compute_tax` (v2)."));
    assert!(proj_merged.contains("Deploy via immutable OCI container image."));

    let coll_a = guide_md.replace("Deploy via container image.", "Deploy via Helm.");
    let coll_b = guide_md.replace("Deploy via container image.", "Deploy via Nomad.");
    let ca = res_reg
        .bind_edit(&base, "docs/guide.md", coll_a.as_bytes(), Some(&store), &codecs)
        .unwrap();
    let cb = res_reg
        .bind_edit(&base, "docs/guide.md", coll_b.as_bytes(), Some(&store), &codecs)
        .unwrap();
    let coll = apply_patch_set(
        &base,
        &[
            make_patch("p_mc1", "a", ca.assumes, ca.ops),
            make_patch("p_mc2", "b", cb.assumes, cb.ops),
        ],
    );
    assert_eq!(coll.superpositions.len(), 1);
    assert_eq!(
        coll.superpositions[0].node_id,
        markdown_block_id("docs/guide.md", "section:architecture/deployment")
    );

    let moved = apply_patch_set(
        &base,
        &[make_patch(
            "p_move_img",
            "designer",
            Vec::new(),
            vec![GraphOp::MoveNode {
                node_id: diagram_node.id.clone(),
                target_module: "__assets__".to_string(),
                target_file_path: Some("assets/images/diagram.png".to_string()),
            }],
        )],
    );
    assert!(moved.structural_conflicts.is_empty());
    let stale_witnesses = verify_markdown_references(&moved.graph);
    assert_eq!(stale_witnesses.len(), 1);
    assert_eq!(stale_witnesses[0].witness_id, DOC_LINKS_WITNESS_ID);
    assert!(!stale_witnesses[0].passed);
    assert!(stale_witnesses[0]
        .error
        .as_deref()
        .unwrap()
        .contains("../assets/images/diagram.png"));

    let auto_projected = String::from_utf8(
        res_reg
            .project_file(&moved.graph, "docs/guide.md", Some(&store), &codecs)
            .unwrap()
            .unwrap()
            .bytes,
    )
    .unwrap();
    assert!(auto_projected.contains("![System Diagram](../assets/images/diagram.png)"));

    let link_update_ops = plan_markdown_link_updates(&moved.graph);
    assert_eq!(link_update_ops.len(), 1);
    let updated = apply_patch_set(
        &moved.graph,
        &[make_patch("p_update_links", "bot", Vec::new(), link_update_ops)],
    );
    assert!(verify_markdown_references(&updated.graph).is_empty());

    let deleted = apply_patch_set(
        &base,
        &[make_patch(
            "p_del_setup",
            "a",
            Vec::new(),
            vec![GraphOp::RemoveNode {
                node_id: setup_doc,
            }],
        )],
    );
    assert!(deleted
        .structural_conflicts
        .iter()
        .any(|c| c.kind == StructuralConflictKind::DanglingReference));
}

#[test]
fn structured_locale_parity_and_json_schema_contracts_fail_closed_and_surface_causal_conflicts() {
    contracts_fixture(&create_default_resource_registry());
}

fn contracts_fixture(reg: &ResourceRegistry) {
    let codecs = StorageCodecRegistry::default();

    let en_json = "{\n  \"auth\": {\n    \"login\": \"Sign in\",\n    \"logout\": \"Sign out\"\n  }\n}\n";
    let ja_json = "{\n  \"auth\": {\n    \"login\": \"ログイン\",\n    \"logout\": \"ログアウト\"\n  }\n}\n";
    let schema_json = "{\n  \"type\": \"object\",\n  \"required\": [\"service\", \"port\"],\n  \"properties\": {\n    \"service\": { \"type\": \"string\" },\n    \"port\": { \"type\": \"integer\" }\n  }\n}\n";
    let config_json = "{\n  \"$schema\": \"./config.schema.json\",\n  \"service\": \"billing\",\n  \"port\": 8080\n}\n";

    let mut nodes = Vec::new();
    for (path, body) in [
        ("i18n/en.json", en_json),
        ("i18n/ja.json", ja_json),
        ("config.schema.json", schema_json),
        ("config.json", config_json),
    ] {
        nodes.extend(
            reg.ingest_file(path, body.as_bytes(), None, &codecs)
                .unwrap()
                .nodes,
        );
    }
    let mut graph = SemanticGraph::new(nodes);
    let contracts = reg.extract_contracts(&graph).unwrap();
    apply_resource_link_result(&mut graph, contracts);
    bind_markdown_links_in_graph(&mut graph);

    assert!(verify_structured_contracts(&graph).is_empty());
    assert!(evaluate_resource_witnesses(&graph).is_empty());
    let ja_doc = graph.get_node(&structured_doc_id("i18n/ja.json")).unwrap();
    assert!(!ja_doc.assumptions.is_empty());

    let en_added = "{\n  \"auth\": {\n    \"login\": \"Sign in\",\n    \"logout\": \"Sign out\"\n  },\n  \"checkout\": {\n    \"submit\": \"Pay now\"\n  }\n}\n";
    let bound_en = reg
        .bind_edit(&graph, "i18n/en.json", en_added.as_bytes(), None, &codecs)
        .unwrap();
    let patch_en = make_patch("p_en_add", "agent-i18n", bound_en.assumes, bound_en.ops);
    let mut after_en = apply_patch_set(&graph, std::slice::from_ref(&patch_en));
    let touched = patch_en
        .mutates
        .iter()
        .map(|op| op.target_node_id().to_string())
        .collect();
    let lang_reg = create_default_language_registry();
    lang_reg
        .relink_incremental(&mut after_en.graph, &touched)
        .unwrap();
    let stale_conflicts = after_en
        .graph
        .collect_stale_assumption_conflicts(&[patch_en.id]);
    assert!(
        !stale_conflicts.is_empty(),
        "Expected CausalConflict on stale i18n/ja.json when i18n/en.json adds a key"
    );

    let parity_witnesses = verify_structured_contracts(&after_en.graph);
    assert!(parity_witnesses
        .iter()
        .any(|w| w.witness_id == LOCALE_PARITY_WITNESS_ID
            && !w.passed
            && w.error
                .as_deref()
                .is_some_and(|e| e.contains("i18n/ja.json") && e.contains("checkout.submit"))));

    let broken_config = "{\n  \"$schema\": \"./config.schema.json\",\n  \"service\": \"billing\",\n  \"port\": \"not-an-int\"\n}\n";
    let bound_cfg = reg
        .bind_edit(&graph, "config.json", broken_config.as_bytes(), None, &codecs)
        .unwrap();
    let after_cfg = apply_patch_set(
        &graph,
        &[make_patch("p_bad_cfg", "agent-cfg", bound_cfg.assumes, bound_cfg.ops)],
    );
    let schema_witnesses = verify_structured_contracts(&after_cfg.graph);
    assert!(schema_witnesses
        .iter()
        .any(|w| w.witness_id == SCHEMA_CONTRACT_WITNESS_ID
            && !w.passed
            && w.error
                .as_deref()
                .is_some_and(|e| e.contains("port") && e.contains("integer"))));
}

fn external_registry(ids: &[&str]) -> ResourceRegistry {
    use ket_lang::{
        plugin::resource::Handler, ExternalLanguagePluginPin, ExternalPluginAdapter, SandboxPolicy,
    };
    use std::{env, path::Path};
    let mut registry = create_default_resource_registry();
    for &id in ids {
        let path = Path::new(&env::var_os("KET_RESOURCE_BIN_DIR").unwrap())
            .join(format!("{id}{}", env::consts::EXE_SUFFIX));
        let extensions: Vec<String> = registry
            .get_adapter(id)
            .unwrap()
            .extensions()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let pin = ExternalLanguagePluginPin {
            id: id.into(),
            extensions: extensions.clone(),
            expected_sha512: sha512_hex(&fs::read(&path).unwrap()),
            entry_path: path.display().to_string(),
        };
        let handler = Arc::new(
            Handler::new(
                ExternalPluginAdapter::new_resource(pin, SandboxPolicy::default()).unwrap(),
                1,
                1,
                &["resource".into(), "resource.layout".into()].into(),
            )
            .unwrap(),
        );
        assert_eq!(handler.id(), id);
        registry.register_plugin(
            id.into(),
            true,
            move |name, _| extensions.iter().any(|ext| name.ends_with(ext)),
            move || Ok(Arc::clone(&handler)),
        );
    }
    registry
}

#[test]
#[ignore = "requires release resource workers"]
fn official_resource_parity() {
    let reg = Arc::new(external_registry(&["structured", "markdown"]));
    json_fixture(&reg);
    toml_fixture(&reg);
    csv_fixture(&reg);
    contracts_fixture(&reg);
    prose_fixture(&reg);
    let builtin = create_default_resource_registry();
    let codecs = StorageCodecRegistry::default();
    let mut nodes = vec![];
    for (path, body) in [
        ("i18n/en.json", "{\"hello\":1}\n"),
        ("i18n/ja.json", "{\"missing\":2}\n"),
        ("data.yml", "price: 1 # note\n"),
        ("data.toml", "price = 1 # note\n"),
        ("data.csv", "id,price\r\na,1\r\n"),
        ("intro.md", "# Title\n\n[Missing](absent.md)\n"),
        ("guide.mdx", "# Demo\r\n\r\n<Thing price={1}/>\r\n"),
        ("notes.txt", "first\n\nsecond\n"),
    ] {
        let original = body.as_bytes();
        let actual = reg.ingest_file(path, original, None, &codecs).unwrap();
        let expected = builtin.ingest_file(path, original, None, &codecs).unwrap();
        assert_eq!(actual.adapter_id, expected.adapter_id);
        assert_eq!(actual.nodes, expected.nodes);
        nodes.extend(actual.nodes);
        let graph = SemanticGraph::new(nodes.clone());
        assert_eq!(
            reg.project_file(&graph, path, None, &codecs)
                .unwrap()
                .unwrap()
                .bytes,
            original
        );
    }
    let graph = SemanticGraph::new(nodes);
    let expected = builtin.verify_resources(&graph);
    assert!(!expected.is_empty());
    assert_eq!(reg.verify_resources(&graph), expected);
    let links =
        |r: &ResourceRegistry| serde_json::to_value(r.extract_contracts(&graph).unwrap()).unwrap();
    assert_eq!(links(&reg), links(&builtin));
}

#[test]
#[ignore = "release benchmark with native workers"]
fn official_resource_benchmark() {
    use std::time::Instant;
    let codecs = StorageCodecRegistry::default();
    for (id, path, body) in [
        (
            "structured",
            "data.json",
            format!(
                "{{{}}}\n",
                (0..256)
                    .map(|i| format!("\"k{i}\":{i}"))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        ),
        (
            "markdown",
            "guide.md",
            (0..128).fold(String::new(), |mut text, i| {
                use std::fmt::Write as _;
                writeln!(text, "# Title {i}\n\nBody {i}").unwrap();
                text
            }),
        ),
    ] {
        let edit = body.replace("127", "999");
        for external in [false, true] {
            let start = Instant::now();
            let reg = if external {
                external_registry(&[id])
            } else {
                create_default_resource_registry()
            };
            let graph = SemanticGraph::new(
                reg.ingest_file(path, body.as_bytes(), None, &codecs)
                    .unwrap()
                    .nodes,
            );
            let cold = start.elapsed();
            let start = Instant::now();
            for _ in 0..100 {
                std::hint::black_box(
                    reg.bind_edit(&graph, path, edit.as_bytes(), None, &codecs)
                        .unwrap(),
                );
            }
            println!(
                "{id} external={external} cold={cold:?} edit={:?}",
                start.elapsed() / 100
            );
        }
    }
}

#[path = "resource_adapters/spatial_media.rs"]
mod spatial_media;
