//! Deterministic plugin and core tests for bounded asset/resource relationship context (#379).

use ket_core::{
    build_asset_context, AllowAllAssetVisibility, AssetAccessLevel, AssetContextLimits,
    AssetContextTruncationReason, AssetNodeView, AssetVisibilityPolicy, Edge, EdgeKind,
    ResourceRelationCandidate, ResourceRelationDirection, ResourceRelationKind, SemanticGraph,
    SemanticNode, SemanticNodeMeta,
};
use ket_lang::{
    apply_resource_link_result, create_default_resource_registry, try_asset_node,
    ProjectedResource, ResourceAdapter, ResourceBindResult, ResourceDiffSummary,
    ResourceIngestInput, ResourceIngestOutput, ResourceRegistry,
    ResourceRegistryRelationshipProvider, StorageCodecRegistry,
};
use std::collections::BTreeSet;
use std::sync::Arc;

#[derive(Debug)]
struct CustomSchemaPlugin;

impl ResourceAdapter for CustomSchemaPlugin {
    fn id(&self) -> &'static str {
        "custom_dsl"
    }

    fn media_types(&self) -> Vec<&str> {
        vec!["text/x-custom-dsl"]
    }

    fn extensions(&self) -> Vec<&str> {
        vec![".dsl"]
    }

    fn ingest(&self, input: &ResourceIngestInput<'_>) -> Result<ResourceIngestOutput, String> {
        Ok(ResourceIngestOutput {
            adapter_id: self.id().to_string(),
            nodes: vec![try_asset_node(input.relative_path, input.bytes)?],
            ..Default::default()
        })
    }

    fn bind_edit(
        &self,
        _graph: &SemanticGraph,
        _file_path: &str,
        _new_bytes: &[u8],
        _chunk_store: Option<&ket_lang::ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<ResourceBindResult, String> {
        Err("unused in context test".into())
    }

    fn project(
        &self,
        _graph: &SemanticGraph,
        _file_path: &str,
        _chunk_store: Option<&ket_lang::ChunkStore>,
        _codecs: &StorageCodecRegistry,
    ) -> Result<Option<ProjectedResource>, String> {
        Ok(None)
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
            ..Default::default()
        })
    }

    fn context_relationships(
        &self,
        _graph: &SemanticGraph,
        view: &AssetNodeView<'_>,
        _max_candidates: usize,
    ) -> Vec<ResourceRelationCandidate> {
        let Some(body) = view.inline_body else {
            return Vec::new();
        };
        body.lines()
            .filter_map(|line| line.strip_prefix("uses "))
            .map(|target| ResourceRelationCandidate::FilePath {
                resolved_path: target.trim().to_string(),
                direction: ResourceRelationDirection::Outgoing,
                relation: ResourceRelationKind::SchemaReference,
                edge_kind: "uses_resource".to_string(),
                via_resource: None,
            })
            .collect()
    }
}

struct DenyPaths(BTreeSet<String>);

impl AssetVisibilityPolicy for DenyPaths {
    fn classify(&self, meta: &SemanticNodeMeta) -> AssetAccessLevel {
        let path = meta
            .effective_file_path()
            .unwrap_or_else(|| meta.name.clone());
        if self.0.contains(&path) {
            AssetAccessLevel::Denied
        } else {
            AllowAllAssetVisibility.classify(meta)
        }
    }
}

#[test]
fn markdown_plugin_supplies_links_images_cycles_and_missing_targets() {
    let guide_body = "# Guide\n\nSee [Install](./install.md), ![Arch](../images/arch.png), \
                      <img src=\"../images/logo.svg\" />, and [Missing](./missing.md).\n";
    let install_body = "# Install\n\nBack to [Guide](./guide.md) and [Deep](./deep.md).\n";
    let deep_body = "# Deep\n\nSee [TooFar](./too_far.md).\n";
    let too_far_body = "# Too Far\n";

    let nodes = vec![
        try_asset_node("docs/guide.md", guide_body.as_bytes()).unwrap(),
        try_asset_node("docs/install.md", install_body.as_bytes()).unwrap(),
        try_asset_node("docs/deep.md", deep_body.as_bytes()).unwrap(),
        try_asset_node("docs/too_far.md", too_far_body.as_bytes()).unwrap(),
        try_asset_node("images/arch.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR").unwrap(),
        try_asset_node("images/logo.svg", b"<svg viewBox=\"0 0 1 1\"/>").unwrap(),
        try_asset_node("unrelated/noise.txt", b"noise").unwrap(),
    ];
    let mut graph = SemanticGraph::new(nodes);
    let reg = create_default_resource_registry();
    let contracts = reg.extract_contracts(&graph).unwrap();
    apply_resource_link_result(&mut graph, contracts);

    let focal = graph
        .find_meta_by_module_and_name("__assets__", "docs/guide.md")
        .unwrap();
    let provider = reg.relationship_provider();
    let res = build_asset_context(
        &graph,
        &focal,
        AssetAccessLevel::Full,
        Some(guide_body),
        &AllowAllAssetVisibility,
        &provider,
        AssetContextLimits::default(),
    )
    .unwrap();

    assert_eq!(res.provider, "markdown");
    assert!(
        res.relationships.iter().any(|e| {
            e.name == "docs/install.md"
                && e.relation == ResourceRelationKind::MarkdownLink
                && e.depth == 1
        }),
        "expected markdown_link to docs/install.md: {:?}",
        res.relationships
    );
    assert!(
        res.relationships.iter().any(|e| {
            e.name == "images/arch.png"
                && e.relation == ResourceRelationKind::ImageReference
                && e.depth == 1
        }),
        "expected image_reference to images/arch.png: {:?}",
        res.relationships
    );
    assert!(
        res.relationships.iter().any(|e| {
            e.name == "images/logo.svg"
                && e.relation == ResourceRelationKind::ImageReference
                && e.depth == 1
        }),
        "expected image_reference to images/logo.svg: {:?}",
        res.relationships
    );
    assert!(
        res.relationships
            .iter()
            .any(|e| e.name == "docs/deep.md" && e.depth == 2),
        "expected transitive depth-2 link to docs/deep.md: {:?}",
        res.relationships
    );
    assert!(
        !res.relationships.iter().any(|e| e.name == "docs/too_far.md"),
        "depth-3 target must not be included at default max_depth=2"
    );
    assert!(
        !res.relationships.iter().any(|e| e.name.contains("noise")),
        "unrelated assets must never appear"
    );
    assert!(res.truncated);
    assert_eq!(
        res.truncation_reason,
        Some(AssetContextTruncationReason::MaxDepth)
    );
    assert!(res.counters.cycles_detected >= 1);

    let img_focal = graph
        .find_meta_by_module_and_name("__assets__", "images/arch.png")
        .unwrap();
    let img_res = build_asset_context(
        &graph,
        &img_focal,
        AssetAccessLevel::Full,
        None,
        &AllowAllAssetVisibility,
        &provider,
        AssetContextLimits::default(),
    )
    .unwrap();
    assert_eq!(img_res.provider, "media");
    assert!(
        img_res.relationships.iter().any(|e| {
            e.name == "docs/guide.md"
                && e.direction == ResourceRelationDirection::Incoming
                && e.relation == ResourceRelationKind::ImageReference
        }),
        "image asset must report referencing markdown doc: {:?}",
        img_res.relationships
    );
}

#[test]
fn structured_plugin_supplies_schema_references_consumers_and_locale_siblings() {
    let schema_body =
        r#"{"type":"object","required":["host"],"properties":{"host":{"type":"string"}}}"#;
    let config_body = r#"{"$schema":"./app.schema.json","host":"localhost"}"#;
    let staging_body = r#"{"$schema":"./app.schema.json","host":"staging"}"#;
    let en_body = r#"{"hello":"Hello"}"#;
    let fr_body = r#"{"hello":"Bonjour"}"#;

    let nodes = vec![
        try_asset_node("config/app.schema.json", schema_body.as_bytes()).unwrap(),
        try_asset_node("config/app.json", config_body.as_bytes()).unwrap(),
        try_asset_node("config/staging.json", staging_body.as_bytes()).unwrap(),
        try_asset_node("locales/en.json", en_body.as_bytes()).unwrap(),
        try_asset_node("locales/fr.json", fr_body.as_bytes()).unwrap(),
    ];
    let mut graph = SemanticGraph::new(nodes);
    let reg = create_default_resource_registry();
    let contracts = reg.extract_contracts(&graph).unwrap();
    apply_resource_link_result(&mut graph, contracts);

    let provider = reg.relationship_provider();

    let cfg_meta = graph
        .find_meta_by_module_and_name("__assets__", "config/app.json")
        .unwrap();
    let cfg_res = build_asset_context(
        &graph,
        &cfg_meta,
        AssetAccessLevel::Full,
        Some(config_body),
        &AllowAllAssetVisibility,
        &provider,
        AssetContextLimits::default(),
    )
    .unwrap();
    assert_eq!(cfg_res.provider, "structured");
    assert!(
        cfg_res.relationships.iter().any(|e| {
            e.name == "config/app.schema.json"
                && e.direction == ResourceRelationDirection::Outgoing
                && e.relation == ResourceRelationKind::SchemaReference
        }),
        "expected schema_reference to config/app.schema.json: {:?}",
        cfg_res.relationships
    );

    let schema_meta = graph
        .find_meta_by_module_and_name("__assets__", "config/app.schema.json")
        .unwrap();
    let schema_res = build_asset_context(
        &graph,
        &schema_meta,
        AssetAccessLevel::Full,
        Some(schema_body),
        &AllowAllAssetVisibility,
        &provider,
        AssetContextLimits::default(),
    )
    .unwrap();
    assert!(
        schema_res.relationships.iter().any(|e| {
            e.name == "config/app.json"
                && e.direction == ResourceRelationDirection::Incoming
                && e.relation == ResourceRelationKind::SchemaConsumer
        }),
        "expected schema_consumer config/app.json: {:?}",
        schema_res.relationships
    );
    assert!(
        schema_res.relationships.iter().any(|e| {
            e.name == "config/staging.json"
                && e.direction == ResourceRelationDirection::Incoming
                && e.relation == ResourceRelationKind::SchemaConsumer
        }),
        "expected schema_consumer config/staging.json: {:?}",
        schema_res.relationships
    );

    let en_meta = graph
        .find_meta_by_module_and_name("__assets__", "locales/en.json")
        .unwrap();
    let en_res = build_asset_context(
        &graph,
        &en_meta,
        AssetAccessLevel::Full,
        Some(en_body),
        &AllowAllAssetVisibility,
        &provider,
        AssetContextLimits::default(),
    )
    .unwrap();
    assert!(
        en_res.relationships.iter().any(|e| {
            e.name == "locales/fr.json" && e.relation == ResourceRelationKind::LocaleSibling
        }),
        "expected locale_sibling locales/fr.json: {:?}",
        en_res.relationships
    );
}

#[test]
fn custom_plugin_and_unsupported_fallback_respect_core_visibility() {
    let mut reg = ResourceRegistry::new();
    reg.register_lazy("custom_dsl", &["text/x-custom-dsl"], &[".dsl"], || {
        Arc::new(CustomSchemaPlugin)
    });

    let dsl_body = "uses schemas/public.json\nuses schemas/secret.json\nuses schemas/missing.json\n";
    let dsl_node = try_asset_node("rules/policy.dsl", dsl_body.as_bytes()).unwrap();
    let pub_node = try_asset_node("schemas/public.json", b"{}").unwrap();
    let sec_node = try_asset_node("schemas/secret.json", b"{}").unwrap();
    let mut opaque_bin = try_asset_node("blobs/weights.bin", &[0u8, 1, 2, 3, 4]).unwrap();
    let consumer = SemanticNode {
        edges: vec![Edge {
            to: opaque_bin.id.as_str().into(),
            kind: EdgeKind::UsesResource,
        }],
        ..try_asset_node("docs/consumer.unknownext", b"plain text").unwrap()
    };
    opaque_bin.edges.clear();

    let graph = SemanticGraph::new(vec![dsl_node, pub_node, sec_node, opaque_bin, consumer]);
    let provider = reg.relationship_provider();
    let deny = DenyPaths(BTreeSet::from(["schemas/secret.json".to_string()]));

    let dsl_meta = graph
        .find_meta_by_module_and_name("__assets__", "rules/policy.dsl")
        .unwrap();
    let res = build_asset_context(
        &graph,
        &dsl_meta,
        AssetAccessLevel::Full,
        Some(dsl_body),
        &deny,
        &provider,
        AssetContextLimits::default(),
    )
    .unwrap();
    assert_eq!(res.provider, "custom_dsl");
    assert_eq!(res.relationships.len(), 1);
    assert_eq!(res.relationships[0].name, "schemas/public.json");
    assert_eq!(
        res.relationships[0].relation,
        ResourceRelationKind::SchemaReference
    );
    assert!(!res.truncated);

    let fallback_provider = ResourceRegistryRelationshipProvider::builtin();
    let bin_meta = graph
        .find_meta_by_module_and_name("__assets__", "blobs/weights.bin")
        .unwrap();
    let bin_res = build_asset_context(
        &graph,
        &bin_meta,
        AssetAccessLevel::Full,
        None,
        &AllowAllAssetVisibility,
        &fallback_provider,
        AssetContextLimits::default(),
    )
    .unwrap();
    assert_eq!(bin_res.provider, "fallback");
    assert_eq!(bin_res.relationships.len(), 1);
    assert_eq!(bin_res.relationships[0].name, "docs/consumer.unknownext");
    assert_eq!(
        bin_res.relationships[0].direction,
        ResourceRelationDirection::Incoming
    );
    assert_eq!(
        bin_res.relationships[0].relation,
        ResourceRelationKind::Consumer
    );
}
