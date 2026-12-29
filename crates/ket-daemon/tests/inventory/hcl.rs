use super::{
    apply, entry, read, BTreeMap, CapabilityPolicy, Query, SemanticGraph, TrackManager, Value,
};
use ket_daemon::range::inventory::scan::scan;
use serde_json::json;
use std::{fs, path::Path};

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/languages/hcl/fixtures"
);
type Rows = BTreeMap<String, Value>;

fn id<'a>(rows: &'a Rows, address: &str) -> &'a str {
    rows.iter()
        .find(|(_, v)| v["address"] == address)
        .unwrap_or_else(|| panic!("missing {address}"))
        .0
}

fn edge(rows: &Rows, from: &str, kind: &str, to: &str) {
    let (source, target) = (id(rows, from), id(rows, to));
    assert!(
        rows.values()
            .any(|r| r["kind"] == kind && r["source"] == source && r["target"] == target),
        "{from} {kind} {to}"
    );
}

#[test]
fn declared_policy_delta_keeps_workload_path() {
    let root = Path::new(FIXTURES).join("aws");
    let graph = ket_lang::create_default_language_registry()
        .ingest_polyglot_repo(&root)
        .unwrap()
        .graph;
    let policy = graph
        .nodes
        .values()
        .find(|n| n.name == "policy.tf")
        .unwrap();
    let ops = json!([{"kind":"MutateBody","nodeId":policy.id,"newBody":policy.body.replace(", \"kms:Sign\"",""),"newEdges":[]}]);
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
    let mut rows = Rows::new();
    apply(&mut rows, &before);
    let statement = "aws_iam_role_policy.sign.statement.0";
    let key = id(&rows, statement).to_owned();
    assert_eq!(rows[&key]["actions"], json!(["kms:Sign", "kms:Verify"]));
    assert_eq!(rows[&key]["effect"], "Allow");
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
    assert!(delta
        .changes
        .iter()
        .any(|c| c["op"] == "put" && c["id"] == key));
    apply(&mut rows, &delta);
    assert_eq!(rows[&key]["actions"], json!(["kms:Verify"]));
    edge(
        &rows,
        "aws_ecs_task_definition.api",
        "task_role",
        "aws_iam_role.signer",
    );
    edge(
        &rows,
        "aws_iam_role.signer",
        "has_policy",
        "aws_iam_role_policy.sign",
    );
    edge(
        &rows,
        "aws_iam_role_policy.sign",
        "has_statement",
        statement,
    );
    edge(&rows, statement, "policy_resource", "aws_kms_key.signing");
}

fn snapshot(root: &Path) -> (Value, Rows) {
    let report = serde_json::to_value(scan(root, None)).unwrap();
    let rows = report["pages"][0]["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["id"].as_str().unwrap().to_owned(), c["value"].clone()))
        .collect();
    (report, rows)
}

#[test]
fn instances_and_unavailable_expansion() {
    let (report, rows) = snapshot(&Path::new(FIXTURES).join("modules"));
    assert!(report["formats"]["tofu"]["workerSha512"].is_string());
    assert_eq!(report["status"], "partial");
    let rule = "aws_security_group_rule.web";
    edge(&rows, rule, "security_group", "module.one.output.selected");
    for instance in ["one", "two"] {
        let var = format!("module.{instance}.var.group");
        edge(
            &rows,
            &format!("module.{instance}.output.selected"),
            "references",
            &var,
        );
        edge(
            &rows,
            &var,
            "receives_input",
            &format!("module.{instance}.input.group"),
        );
    }
    edge(&rows, "module.one.input.group", "references", "local.group");
    edge(&rows, "local.group", "references", "aws_security_group.app");
    for reason in ["conditional", "dynamic", "expansion", "unresolved"] {
        assert!(rows[id(&rows, rule)]["unknown"]
            .as_array()
            .unwrap()
            .contains(&json!(reason)));
    }
    assert_eq!(
        rows[id(&rows, "module.remote")]["unknown"],
        json!(["module_unavailable"])
    );
    assert!(!report.to_string().contains("example.invalid"));
}

#[test]
fn round_trip_fallback_stability_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    let file = dir.path().join("main.hcl");
    let source = "# preserved\r\nvariable \"token\" { default = \"PRIVATE_SENTINEL\" }\r\n";
    fs::write(&file, source).unwrap();
    fs::write(dir.path().join("bad.tf"), "resource { PRIVATE_SENTINEL").unwrap();
    let registry = ket_lang::create_default_language_registry();
    let graph = registry.ingest_polyglot_repo(dir.path()).unwrap().graph;
    registry.export_polyglot_graph(&graph, out.path()).unwrap();
    for path in ["main.hcl", "bad.tf"] {
        assert_eq!(
            fs::read(dir.path().join(path)).unwrap(),
            fs::read(out.path().join(path)).unwrap()
        );
    }
    fs::write(dir.path().join("terraform.tfstate"), "PRIVATE_SENTINEL").unwrap();
    fs::write(dir.path().join("saved.tfplan"), "PRIVATE_SENTINEL").unwrap();
    let (report, rows) = snapshot(dir.path());
    assert!(!report.to_string().contains("PRIVATE_SENTINEL"));
    assert_eq!(report["skipped"]["sensitive"], 2);
    assert!(report["pages"][0]["gaps"]
        .as_array()
        .unwrap()
        .contains(&json!("hcl_unresolved")));
    let key = id(&rows, "var.token");
    let start = rows[key]["start"].as_u64().unwrap() as usize;
    assert!(source[start..].starts_with("variable"));
    fs::write(file, format!("# unrelated\n{source}")).unwrap();
    let (_, after) = snapshot(dir.path());
    assert_eq!(id(&after, "var.token"), key);
    assert_ne!(rows[key]["start"], after[key]["start"]);
    let restricted = TrackManager::new(SemanticGraph::new(
        graph
            .nodes
            .values()
            .cloned()
            .chain([ket_lang::asset_node(".env", b"SECRET")]),
    ));
    let page = read(
        &restricted,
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
        .any(|c| c["value"]["type"] == "infrastructure"));
}
