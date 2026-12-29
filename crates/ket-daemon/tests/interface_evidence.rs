use ket_core::TrackManager;
use ket_crypto::CapabilityPolicy;
use ket_daemon::range::{
    inventory::{scan::scan, Access, Query},
    History,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
};

fn scan_rows(code: &str) -> Vec<Value> {
    let tree = tempfile::tempdir().unwrap();
    fs::write(
        tree.path().join("client.ts"),
        format!("export function run() {{\n{code}\n}}"),
    )
    .unwrap();
    fs::write(
        tree.path().join(".env"),
        "SERVICE_URL=https://never-read.test",
    )
    .unwrap();
    let report = serde_json::to_value(scan(tree.path(), None)).unwrap();
    assert!(!report.to_string().contains("never-read"));
    report["pages"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|page| page["changes"].as_array().unwrap())
        .map(|c| c["value"].clone())
        .filter(|v| v["type"] == "interface")
        .collect()
}

#[test]
fn offline_origins_and_redaction() {
    let rows = scan_rows(
        r#"
fetch("https://user:password@a.test:8443/orders?X-Amz-Signature=PRIVATE#fragment");
axios.get("https://b.test/orders");
fetch(`${process.env.SERVICE_URL}/orders/${id}`, {method:"POST",body:"PAYLOAD"});
fetch(endpoint, {method:"DELETE"});
fetch("https://a.test:8443/orders");
"#,
    );
    let text = serde_json::to_string(&rows).unwrap();
    for secret in [
        "user", "password", "PRIVATE", "fragment", "PAYLOAD", "X-Amz", "endpoint",
    ] {
        assert!(!text.contains(secret), "{text}");
    }
    assert_eq!(rows.len(), 5, "{text}");
    assert!(rows
        .iter()
        .all(|v| v["status"] == "unresolved" && v["span"]["start"] != v["span"]["end"]));
    for origin in ["https://a.test:8443", "https://b.test"] {
        assert!(
            rows.iter().any(|v| v["service"] == origin
                && v["resource"] == "/orders"
                && v["method"] == "GET"),
            "{text}"
        );
    }
    assert!(
        rows.iter().any(|v| v["config"] == "SERVICE_URL"
            && v["resource"] == "/orders/{param}"
            && v["method"] == "POST"),
        "{text}"
    );
    assert!(rows.iter().any(|v| v["method"] == "DELETE"
        && v["resource"].is_null()
        && v["unresolved"] == serde_json::json!(["resource", "target"])));
}

#[test]
fn independent_trees_and_operation_directions() {
    let producer = scan_rows(r#"bus.publish("orders.created", "HIDDEN");"#);
    let consumer = scan_rows(
        r#"
bus.subscribe("orders.created", handler);
db.query("SELECT id FROM invoices WHERE id = 'HIDDEN'");
db.execute("INSERT INTO invoices VALUES ('HIDDEN')");
const q = gql`query GetInvoice { invoice(id:"HIDDEN") { id } }`;
grpc.unary("/billing.Invoices/Get", "HIDDEN");
storage.getObject("receipts","HIDDEN");
storage.putObject({Bucket:"receipts", Key:"HIDDEN", Body:"HIDDEN"});
"#,
    );
    assert!(consumer.iter().any(|v| v["rootField"] == "invoice"));
    assert_eq!(producer[0]["direction"], "publish");
    assert_eq!(producer[0]["resource"], "orders.created");
    for (protocol, direction, resource) in [
        ("message", "subscribe", "orders.created"),
        ("sql", "read", "invoices"),
        ("sql", "write", "invoices"),
        ("graphql", "call", "GetInvoice"),
        ("grpc", "call", "/billing.Invoices/Get"),
        ("storage", "read", "receipts"),
        ("storage", "write", "receipts"),
    ] {
        assert!(
            consumer.iter().any(|v| v["protocol"] == protocol
                && v["direction"] == direction
                && v["resource"] == resource),
            "{consumer:?}"
        );
    }
    assert!(!format!("{producer:?}{consumer:?}").contains("HIDDEN"));
}

#[test]
fn local_candidates_are_advisory_and_restricted_history_withholds_observations() {
    let tree = tempfile::tempdir().unwrap();
    fs::write(
        tree.path().join("app.ts"),
        r#"
export function first(){ app.get("/orders", handler); }
export function second(){ router.get("/orders", handler); }
export function run(){ fetch("/local"); fetch("/orders"); fetch("https://remote.test/orders"); }
"#,
    )
    .unwrap();
    fs::write(tree.path().join("openapi.json"),r#"{"openapi":"3.0.0","paths":{"/local":{"get":{"operationId":"local","responses":{"200":{"description":"OK"}}}}}}"#).unwrap();
    let registry = ket_lang::create_default_language_registry();
    let graph = registry.ingest_polyglot_repo(tree.path()).unwrap().graph;
    let caller = graph.nodes.values().find(|n| n.name == "run").unwrap();
    assert!(!graph.node_assumptions(&caller.id).is_empty());
    let tracks = TrackManager::new(graph.clone());
    let history = History {
        registry: &registry,
        tracks: &tracks,
        genesis: &graph,
        entries: &[],
        tips: &BTreeMap::new(),
        latest: 0,
        excised: &BTreeSet::new(),
    };
    let read = |opaque: &dyn Fn(&str) -> bool| {
        history
            .inventory(
                &Query {
                    at: "F0".to_owned(),
                    ..Query::default()
                },
                &BTreeMap::new(),
                &Access {
                    key: b"test",
                    namespace: "app",
                    actor: "reader",
                    policy: &CapabilityPolicy::default(),
                    current: &graph,
                    opaque,
                },
            )
            .unwrap()
    };
    let page = read(&|_| false);
    assert!(
        page.changes
            .iter()
            .any(|c| c["value"]["status"] == "local" && c["value"]["resource"] == "/local"),
        "{page:?}"
    );
    assert!(
        page.changes
            .iter()
            .any(|c| c["value"]["status"] == "ambiguous"
                && c["value"]["candidates"].as_array().unwrap().len() == 2),
        "{page:?}"
    );
    assert!(page
        .changes
        .iter()
        .any(|c| c["value"]["service"] == "https://remote.test"
            && c["value"]["status"] == "unresolved"));
    assert!(graph.collect_stale_assumption_conflicts(&[]).is_empty());
    let restricted = read(&|p| p == "app.ts");
    assert!(restricted.gaps.contains("restricted"));
    assert!(!format!("{restricted:?}").contains("remote.test"));
    assert!(restricted
        .changes
        .iter()
        .all(|c| c["value"]["type"] != "interface" && c["value"]["file"] != "app.ts"));
}
