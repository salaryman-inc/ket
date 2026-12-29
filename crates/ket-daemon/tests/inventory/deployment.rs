use super::{apply, entry, read, BTreeMap, CapabilityPolicy, Query, TrackManager, Value};
use ket_daemon::range::inventory::scan::scan;
use serde_json::json;
use std::{fs, path::Path};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/languages/container/fixtures/trace"
);
type Rows = BTreeMap<String, Value>;

fn snapshot(root: &Path) -> Value {
    serde_json::to_value(scan(root, None)).unwrap()
}

fn rows(report: &Value) -> Rows {
    report["pages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|p| p["changes"].as_array().unwrap())
        .map(|c| (c["id"].as_str().unwrap().to_owned(), c["value"].clone()))
        .collect()
}

fn find<'a>(rows: &'a Rows, kind: &str, name: &str, namespace: &str) -> &'a str {
    rows.iter()
        .find(|(_, v)| v["kind"] == kind && v["name"] == name && v["namespace"] == namespace)
        .unwrap_or_else(|| panic!("missing {kind} {namespace}/{name}"))
        .0
}

fn edge(rows: &Rows, from: &str, relation: &str, to: &str) -> bool {
    rows.values()
        .any(|r| r["kind"] == relation && r["source"] == from && r["target"] == to)
}

#[test]
fn cross_file_trace_is_deterministic_and_namespace_scoped() {
    let root = Path::new(FIXTURE);
    let report = snapshot(root);
    assert_eq!(report, snapshot(root));
    assert!(!report.to_string().contains("PRIVATE_SENTINEL"));
    assert_eq!(report["status"], "partial");
    for format in ["container/dockerfile", "container/yaml", "kubernetes/yaml"] {
        assert!(report["formats"][format]["workerSha512"].is_string());
    }
    let r = rows(&report);
    let node = |kind, name| find(&r, kind, name, "");
    let blue = |kind, name| find(&r, kind, name, "blue");
    let build = node("Stage", "build");
    let runtime = node("Stage", "runtime");
    let api = node("ComposeService", "api");
    let image = node("Image", "registry.invalid/api:edge");
    let workload = blue("Deployment", "api");
    let service = blue("Service", "api");
    let ingress = blue("Ingress", "public");
    let template = node("Template", "api.yaml");
    let green = find(&r, "Service", "api", "green");
    for (a, kind, b) in [
        (build, "copy_from", runtime),
        (node("Image", "alpine:3"), "base_image", runtime),
        (runtime, "build_target", api),
        (api, "depends_on", node("ComposeService", "db")),
        (api, "uses_network", node("Network", "internal")),
        (api, "uses_volume", node("Volume", "cache")),
        (api, "compose_image", image),
        (image, "workload_image", workload),
        (workload, "selected_by", service),
        (blue("Pod", "canary"), "selected_by", service),
        (find(&r, "Pod", "api", "green"), "selected_by", green),
        (service, "ingress_backend", ingress),
        (workload, "references", blue("Secret", "auth")),
        (workload, "references", blue("ConfigMap", "settings")),
        (workload, "references", blue("ServiceAccount", "runner")),
        (node("Chart", "Chart.yaml"), "chart_template", template),
        (node("Values", "values.yaml"), "values_source", template),
        (template, "rendered_from", workload),
    ] {
        assert!(edge(&r, a, kind, b), "missing {kind}");
    }
    assert!(!edge(&r, green, "ingress_backend", ingress));
    assert!(!edge(&r, workload, "selected_by", green));
    assert_eq!(r[service]["unknown"], json!(["ambiguous_selector"]));
    assert_eq!(r[build]["unknown"], json!(["build_argument"]));
    assert_eq!(r[template]["unknown"], json!(["helm_value"]));
    assert_eq!(r[workload]["template"], "chart/templates/api.yaml");
    assert_eq!(r[workload]["ports"][0]["port"], 8080);
    assert_eq!(r[workload]["volumes"], json!(["config"]));
    assert_eq!(r[service]["ports"][0]["target"], "http");
    assert_eq!(r[ingress]["ports"][0]["port"], 80);
    assert_eq!(r[image]["mutable"], true);
    assert_eq!(r[image]["tag"], "edge");
}

#[test]
fn recovery_and_digest_only_delta() {
    let registry = ket_lang::create_default_language_registry();
    let root = Path::new(FIXTURE);
    let graph = registry.ingest_polyglot_repo(root).unwrap().graph;
    let out = tempfile::tempdir().unwrap();
    registry.export_polyglot_graph(&graph, out.path()).unwrap();
    for file in ket_lang::project_files(root).unwrap() {
        assert_eq!(
            fs::read(&file).unwrap(),
            fs::read(out.path().join(file.strip_prefix(root).unwrap())).unwrap()
        );
    }
    let manifest = graph
        .nodes
        .values()
        .find(|n| n.name == "rendered.yaml")
        .unwrap();
    let old = "a".repeat(64);
    let new = "b".repeat(64);
    let ops = json!([{"kind":"MutateBody","nodeId":manifest.id,"newBody":manifest.body.replace(&old,&new),"newEdges":[]}]);
    let tracks = TrackManager::new(graph);
    let entries = [
        entry("left", 0, &[], &ops),
        entry("right", 1, &[], &json!([])),
    ];
    let access = CapabilityPolicy::operator_full();
    let before = read(
        &tracks,
        &entries,
        &access,
        &Query {
            at: "F0".into(),
            ..Default::default()
        },
    )
    .unwrap();
    let mut r = Rows::new();
    apply(&mut r, &before);
    let canary = find(&r, "Pod", "canary", "blue").to_owned();
    let image = find(
        &r,
        "Image",
        &format!("registry.invalid/api@sha256:{old}"),
        "",
    )
    .to_owned();
    assert_eq!(r[&image]["mutable"], false);
    assert!(edge(&r, &image, "workload_image", &canary));
    let delta = read(
        &tracks,
        &entries,
        &access,
        &Query {
            at: "F1".into(),
            from: Some("F0".into()),
            base_pin: Some(before.pin),
            ..Default::default()
        },
    )
    .unwrap();
    apply(&mut r, &delta);
    assert!(!r.contains_key(&image));
    let replacement = find(
        &r,
        "Image",
        &format!("registry.invalid/api@sha256:{new}"),
        "",
    );
    assert_eq!(r[replacement]["digest"], format!("sha256:{new}"));
    assert!(edge(&r, replacement, "workload_image", &canary));
    assert!(!serde_json::to_string(&r)
        .unwrap()
        .contains("PRIVATE_SENTINEL"));
}

#[test]
fn unsupported_documents_leave_other_evidence_intact() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("object.yaml"),"apiVersion: v1\nkind: Unknown\nmetadata: {name: PRIVATE_SENTINEL}\n---\nkind: ServiceAccount\napiVersion: v1\nmetadata: {name: runner}\n---\nkind: [broken").unwrap();
    let report = snapshot(dir.path());
    assert_eq!(report["pages"][0]["gaps"], json!(["kubernetes_unresolved"]));
    assert!(!report.to_string().contains("PRIVATE_SENTINEL"));
    find(&rows(&report), "ServiceAccount", "runner", "default");
}

#[test]
fn restricted_history_withholds_both_workers() {
    let graph=super::SemanticGraph::new([
        ket_lang::asset_node("Dockerfile",b"FROM alpine:3"),
        ket_lang::asset_node("pod.yaml",b"apiVersion: v1\nkind: Pod\nmetadata: {name: app}\nspec: {containers: [{image: alpine:3}]}"),
        ket_lang::asset_node(".env",b"PRIVATE_SENTINEL"),
    ]);
    let page = read(
        &TrackManager::new(graph),
        &[],
        &CapabilityPolicy::operator_full(),
        &Query {
            at: "F0".into(),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(page.gaps.contains("restricted"));
    assert!(!page
        .changes
        .iter()
        .any(|c| c["value"]["type"] == "deployment"));
}

#[cfg(unix)]
#[test]
fn git_snapshot_uses_committed_context_and_default_stage() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("app")).unwrap();
    fs::write(
        root.join("app/Dockerfile.prod"),
        "FROM rust:1 AS compile\r\nFROM compile AS package\r\nCOPY --from=0 /app /bin\r\n",
    )
    .unwrap();
    let compose = root.join("docker-compose.yml");
    fs::write(&compose,"services:\n  api:\n    build: {context: ./app, dockerfile: Dockerfile.prod}\n    image: app:v1\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["add", "."],
        &["commit", "-qm", "fixture"],
    ] {
        assert!(std::process::Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "maintenance.auto=false",
                "-c",
                "gc.auto=0",
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid"
            ])
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    fs::write(compose, "services: {}").unwrap();
    let committed = || serde_json::to_value(scan(root, Some("HEAD"))).unwrap();
    let report = committed();
    assert_eq!(report, committed());
    assert_eq!(report["status"], "complete");
    let r = rows(&report);
    let compile = find(&r, "Stage", "compile", "");
    let package = find(&r, "Stage", "package", "");
    assert!(edge(&r, compile, "base_stage", package));
    assert!(edge(&r, compile, "copy_from", package));
    assert!(edge(
        &r,
        package,
        "build_target",
        find(&r, "ComposeService", "api", "")
    ));
    assert!(!snapshot(root).to_string().contains("app:v1"));
}
