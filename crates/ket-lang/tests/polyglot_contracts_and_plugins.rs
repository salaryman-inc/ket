use ket_core::{
    apply_patch_set, CausalPatch, EdgeKind, GraphOp, NodeKind, Witness,
};
use ket_lang::{
    create_default_language_registry, ExternalLanguagePluginPin, ExternalPluginAdapter,
    LanguageAdapter, LanguageBindRequest, SandboxPolicy, PLUGIN_PROTOCOL_VERSION,
};
use sha2::{Digest, Sha512};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

fn make_patch(id: &str, author: &str, mutates: Vec<GraphOp>) -> CausalPatch {
    CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes: vec![],
        mutates,
        witnesses: vec![],
        principal: None,
        signature: None,
        read_deps: vec![],
        removed_witnesses: vec![],
        co_signed: false,
        authorization: None,
    }
}

fn sha512_file(path: &Path) -> String {
    let bytes = fs::read(path).unwrap();
    hex::encode(Sha512::digest(&bytes))
}

const SAMPLE_TOY_PLUGIN_PY: &str = r#"import json
import re
import sys

PROTOCOL = "ket.plugin/v1"

def parse_toy_source(module, file_path, source):
    nodes = []
    fn_pat = re.compile(r"fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*->\s*([A-Za-z0-9_]+)\s*\{([^}]*)\}", re.M | re.S)
    matches = list(fn_pat.finditer(source))
    known = {}
    for m in matches:
        name = m.group(1)
        known[name] = f"toy_fn_{module}_{name}"

    for idx, m in enumerate(matches):
        name = m.group(1)
        params = m.group(2).strip()
        ret = m.group(3).strip()
        body_text = m.group(0)
        node_id = known[name]
        name_start = m.start(1) - m.start(0)
        name_end = m.end(1) - m.start(0)
        spans = [{
            "start": name_start,
            "end": name_end,
            "target": {"kind": "self_decl"},
            "kind": "declaration",
            "bindingMode": "direct",
        }]
        edges = []
        seen_edges = set()
        inner_offset = m.start(4) - m.start(0)
        inner = m.group(4)
        for id_m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", inner):
            ident = id_m.group(1)
            if ident in known and ident != name:
                target_id = known[ident]
                spans.append({
                    "start": inner_offset + id_m.start(1),
                    "end": inner_offset + id_m.end(1),
                    "target": {"kind": "node", "nodeId": target_id},
                    "kind": "reference",
                    "bindingMode": "direct",
                })
                if target_id not in seen_edges:
                    seen_edges.add(target_id)
                    edges.append({"to": target_id, "kind": "calls"})
        nodes.append({
            "id": node_id,
            "module": module,
            "kind": "function",
            "name": name,
            "language": "toy",
            "filePath": file_path,
            "orderRank": (idx + 1) * 100,
            "exported": True,
            "isDefaultExport": False,
            "contract": {
                "signature": f"fn {name}({params}) -> {ret}",
                "behaviorTags": ["toy_fn"],
                "signatureSpans": [{
                    "start": 3,
                    "end": 3 + len(name),
                    "target": {"kind": "self_decl"},
                    "kind": "declaration",
                    "bindingMode": "direct",
                }],
            },
            "body": body_text,
            "edges": edges,
            "externalImports": [],
            "symbolSpans": spans,
            "spanIndexed": True,
            "assumptions": [],
        })
    return nodes

def handle(req):
    method = req.get("method")
    params = req.get("params") or {}
    if method == "plugin/capabilities":
        return {
            "protocol": PROTOCOL,
            "id": "toy",
            "extensions": [".toy"],
            "spanIndexed": True,
            "supportsVerify": True,
            "supportsResources": True,
        }
    if method == "plugin/parse_file":
        nodes = parse_toy_source(params["module"], params["filePath"], params["source"])
        return {"nodes": nodes}
    if method == "plugin/bind_edit":
        module = params["module"]
        code = params["code"]
        target_id = params.get("targetNodeId")
        existing = {n["id"]: n for n in params.get("nodes", [])}
        parsed = parse_toy_source(module, f"{module}.toy", code)
        ops = []
        for item in parsed:
            ex = existing.get(target_id) if target_id else None
            if ex is None:
                for cand in existing.values():
                    if cand.get("module") == module and cand.get("name") == item["name"]:
                        ex = cand
                        break
            if ex is not None:
                if ex["name"] != item["name"]:
                    ops.append({
                        "kind": "RenameSymbol",
                        "nodeId": ex["id"],
                        "newName": item["name"],
                    })
                ops.append({
                    "kind": "ChangeContract",
                    "nodeId": ex["id"],
                    "newContract": item["contract"],
                    "newBody": item["body"],
                    "newEdges": item["edges"],
                    "newSymbolSpans": item["symbolSpans"],
                })
            else:
                ops.append({"kind": "AddNode", "node": item})
        return {"ops": ops, "assumes": [], "boundSymbols": []}
    if method == "plugin/project_file":
        module = params["module"]
        file_path = params["filePath"]
        rendered = params.get("renderedBodies", {})
        parts = []
        for n in params.get("nodes", []):
            parts.append(rendered.get(n["id"], n["body"]))
        return {
            "moduleName": module,
            "fileName": f"{module}.toy",
            "filePath": file_path,
            "generatedImports": [],
            "code": "\n\n".join(parts) + "\n",
        }
    if method == "plugin/verify":
        files = params.get("files", [])
        witnesses = params.get("witnesses", [])
        type_errors = []
        all_code = "\n".join(f.get("code", "") for f in files)
        for f in files:
            code = f.get("code", "")
            if "TYPE_ERROR" in code:
                type_errors.append(f"toy type error in {f.get('filePath')}")
            if code.count("{") != code.count("}"):
                type_errors.append(f"unbalanced braces in {f.get('filePath')}")
        w_results = []
        for w in witnesses:
            needle = w.get("code", "")
            passed = needle in all_code
            w_results.append({
                "witnessId": w["id"],
                "description": w.get("description", ""),
                "passed": passed,
                "error": None if passed else f"expected pattern not found: {needle}",
            })
        return {
            "ok": len(type_errors) == 0 and all(r["passed"] for r in w_results),
            "typeErrors": type_errors,
            "witnessResults": w_results,
        }
    if method == "plugin/extract_resources":
        added_nodes = []
        added_edges = []
        for n in params.get("nodes", []):
            if n.get("language") == "toy" and "@route(" in n.get("body", ""):
                m = re.search(r'@route\("([^"]+)"\)', n["body"])
                if m:
                    path = m.group(1)
                    rid = "http_route_toy_" + re.sub(r"[^a-z0-9]+", "_", path.lower()).strip("_")
                    added_nodes.append({
                        "id": rid,
                        "module": "__toy_routes__",
                        "kind": "http_route",
                        "name": f"GET {path}",
                        "language": "toy",
                        "exported": True,
                        "isDefaultExport": False,
                        "contract": {"signature": f"toy::route GET {path}", "behaviorTags": ["toy_route"]},
                        "body": f"toy route {path}",
                        "edges": [],
                        "externalImports": [],
                        "symbolSpans": [],
                        "spanIndexed": True,
                        "assumptions": [],
                    })
                    added_edges.append({"from": n["id"], "edge": {"to": rid, "kind": "implements"}})
        return {"addedNodes": added_nodes, "addedEdges": added_edges, "addedAssumptions": []}
    raise RuntimeError(f"Unsupported method: {method}")

def main():
    raw = sys.stdin.read().strip()
    req = json.loads(raw)
    try:
        res = handle(req)
        out = {"jsonrpc": "2.0", "id": req.get("id", 1), "result": res}
    except Exception as exc:
        out = {"jsonrpc": "2.0", "id": req.get("id", 1), "error": {"code": -32000, "message": str(exc)}}
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()

if __name__ == "__main__":
    main()
"#;

#[test]
fn external_tier2_plugin_ingests_edits_projects_verifies_and_fails_closed_on_tampering() {
    let plugin_dir = tempfile::tempdir().unwrap();
    let plugin_path = plugin_dir.path().join("toy_plugin.py");
    fs::write(&plugin_path, SAMPLE_TOY_PLUGIN_PY).unwrap();
    let expected_sha512 = sha512_file(&plugin_path);

    let bad_pin = ExternalLanguagePluginPin {
        id: "toy".to_string(),
        extensions: vec![".toy".to_string()],
        entry_path: plugin_path.to_string_lossy().into_owned(),
        expected_sha512: "not-a-valid-sha512".to_string(),
    };
    assert!(
        ExternalPluginAdapter::new(bad_pin, SandboxPolicy::default()).is_err(),
        "malformed SHA-512 pin must fail closed"
    );

    let pin = ExternalLanguagePluginPin {
        id: "toy".to_string(),
        extensions: vec![".toy".to_string()],
        entry_path: plugin_path.to_string_lossy().into_owned(),
        expected_sha512,
    };

    let policy = SandboxPolicy::default();
    let mut reg = create_default_language_registry();
    reg.register_external_plugin(pin.clone(), policy.clone())
        .unwrap();

    let repo_dir = tempfile::tempdir().unwrap();
    fs::write(
        repo_dir.path().join("billing.toy"),
        "fn base_fee(x: int) -> int { return x + 5; }\n\nfn total_price(x: int) -> int { return base_fee(x) * 2; }\n",
    )
    .unwrap();

    let adapter = ExternalPluginAdapter::new(pin, policy).unwrap();
    let caps = adapter.capabilities().unwrap();
    assert_eq!(caps.protocol, PLUGIN_PROTOCOL_VERSION);
    assert!(adapter
        .propose_merge("ab", &["Ab", "aB"])
        .unwrap()
        .is_none());
    assert_eq!(caps.id, "toy");
    assert!(caps.span_indexed);

    let ingested = reg.ingest_polyglot_repo(repo_dir.path()).unwrap();
    assert_eq!(ingested.languages_detected, vec!["toy"]);
    assert_eq!(ingested.files_ingested, 1);
    let base_fee = ingested
        .graph
        .find_by_module_and_name("billing", "base_fee")
        .unwrap();
    let total_price = ingested
        .graph
        .find_by_module_and_name("billing", "total_price")
        .unwrap();
    assert!(total_price
        .edges
        .iter()
        .any(|e| e.to == base_fee.id && e.kind == EdgeKind::Calls));

    let bound = adapter
        .bind_edit(
            &ingested.graph,
            &LanguageBindRequest {
                module: "billing".to_string(),
                code: "fn platform_fee(x: int) -> int { return x + 10; }".to_string(),
                target_node_id: Some(base_fee.id.clone()),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let applied = apply_patch_set(
        &ingested.graph,
        &[make_patch("p_toy_rename", "agent-toy", bound.ops)],
    );
    assert!(applied.structural_conflicts.is_empty());

    let projected = adapter.project(&applied.graph).unwrap();
    assert_eq!(projected.len(), 1);
    assert!(
        projected[0].code.contains("fn platform_fee(x: int) -> int { return x + 10; }"),
        "expected renamed declaration in:\n{}",
        projected[0].code
    );
    assert!(
        projected[0].code.contains("return platform_fee(x) * 2;"),
        "expected span-indexed rename propagation in caller:\n{}",
        projected[0].code
    );

    let ver_ok = reg
        .verify_polyglot_graph(
            &applied.graph,
            &[Witness {
                id: "w_toy_renamed".to_string(),
                description: "projected code references platform_fee".to_string(),
                code: "platform_fee(x)".to_string(),
                target_nodes: vec![total_price.id.clone()],
            }],
        )
        .unwrap();
    assert!(ver_ok.ok, "expected sandboxed plugin verification pass: {ver_ok:?}");
    assert!(ver_ok.sandbox.is_some());

    let broken = apply_patch_set(
        &applied.graph,
        &[make_patch(
            "p_toy_bad",
            "agent-toy",
            vec![GraphOp::MutateBody {
                node_id: base_fee.id.clone(),
                new_body: "fn platform_fee(x: int) -> int { TYPE_ERROR }".to_string(),
                new_edges: vec![],
                new_symbol_spans: Some(vec![]),
                new_blob_ref: None,
            }],
        )],
    );
    let ver_fail = reg.verify_polyglot_graph(&broken.graph, &[]).unwrap();
    assert!(!ver_fail.ok);
    assert!(!ver_fail.type_errors.is_empty());

    fs::write(
        &plugin_path,
        format!("{SAMPLE_TOY_PLUGIN_PY}\n# tampered byte\n"),
    )
    .unwrap();
    let tampered_err = adapter
        .project(&applied.graph)
        .expect_err("tampered plugin must fail closed on SHA-512 mismatch");
    assert!(
        tampered_err.contains("SHA-512 mismatch"),
        "unexpected error: {tampered_err}"
    );
}

#[test]
fn openapi_prisma_sql_and_graphql_linkers_wire_assumptions_and_flag_stale_consumers_on_relink() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    fs::write(
        root.join("openapi.json"),
        r#"{
  "openapi": "3.0.0",
  "paths": {
    "/api/orders/{id}": {
      "get": {
        "operationId": "getOrder",
        "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
        "responses": {
          "200": {
            "content": {
              "application/json": {
                "schema": {
                  "type": "object",
                  "required": ["id", "totalCents"],
                  "properties": {
                    "id": { "type": "string" },
                    "totalCents": { "type": "integer" }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}"#,
    )
    .unwrap();

    fs::write(
        root.join("schema.prisma"),
        "model Order {\n  id String @id\n  totalCents Int\n}\n",
    )
    .unwrap();

    fs::write(
        root.join("schema.sql"),
        "CREATE TABLE invoices (\n  id TEXT PRIMARY KEY,\n  amount_cents INTEGER NOT NULL\n);\n",
    )
    .unwrap();

    fs::write(
        root.join("schema.graphql"),
        "type OrderSummary {\n  id: ID!\n  totalCents: Int!\n}\n\ntype Query {\n  orderSummary(id: ID!): OrderSummary!\n}\n",
    )
    .unwrap();

    fs::write(
        root.join("client.ts"),
        r#"export async function loadOrder(id: string) {
  return fetch(`/api/orders/${id}`);
}

export async function listOrders(prisma: any) {
  return prisma.order.findMany({ select: { id: true, totalCents: true } });
}

export async function fetchOrderGql(client: any) {
  const q = gql`query GetOrder { orderSummary(id: "1") { id totalCents } }`;
  return client.query(q);
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("billing.py"),
        "def fetch_invoices(conn):\n    return conn.execute(\"SELECT id, amount_cents FROM invoices\")\n",
    )
    .unwrap();

    let reg = create_default_language_registry();
    let ingested = reg.ingest_polyglot_repo(root).unwrap();
    let mut graph = ingested.graph;

    let route_node = graph.get_node("http_route_get_api_orders_param").unwrap();
    assert_eq!(route_node.kind, NodeKind::HttpRoute);
    assert!(graph.get_node("db_table_order").is_some());
    assert!(graph.get_node("db_col_order_totalcents").is_some());
    assert!(graph.get_node("db_table_invoices").is_some());
    assert!(graph.get_node("db_col_invoices_amount_cents").is_some());
    assert!(graph.get_node("gql_op_query_ordersummary").is_some());
    assert!(graph.get_node("gql_type_ordersummary").is_some());

    let load_order_id = graph
        .find_by_module_and_name("client", "loadOrder")
        .unwrap()
        .id
        .clone();
    let list_orders_id = graph
        .find_by_module_and_name("client", "listOrders")
        .unwrap()
        .id
        .clone();
    let fetch_gql_id = graph
        .find_by_module_and_name("client", "fetchOrderGql")
        .unwrap()
        .id
        .clone();
    let fetch_invoices_id = graph
        .find_by_module_and_name("billing", "fetch_invoices")
        .unwrap()
        .id
        .clone();

    assert!(
        !graph.node_assumptions(&load_order_id).is_empty(),
        "OpenAPI consumer must store Contract assumption"
    );
    assert!(
        !graph.node_assumptions(&list_orders_id).is_empty(),
        "Prisma consumer must store Contract assumption"
    );
    assert!(
        !graph.node_assumptions(&fetch_gql_id).is_empty(),
        "GraphQL consumer must store Contract assumption"
    );
    assert!(
        !graph.node_assumptions(&fetch_invoices_id).is_empty(),
        "SQL consumer must store Contract assumption"
    );
    assert!(graph.collect_stale_assumption_conflicts(&[]).is_empty());

    let openapi_asset_id = graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.name == "openapi.json")
        .unwrap()
        .id
        .clone();
    let prisma_asset_id = graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.name == "schema.prisma")
        .unwrap()
        .id
        .clone();
    let gql_asset_id = graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.name == "schema.graphql")
        .unwrap()
        .id
        .clone();
    let sql_asset_id = graph
        .nodes
        .values()
        .find(|n| n.kind == NodeKind::Asset && n.name == "schema.sql")
        .unwrap()
        .id
        .clone();

    let mut oa = graph.get_node(&openapi_asset_id).unwrap().clone();
    oa.body = oa.body.replace("totalCents", "totalMinorUnits");
    graph.upsert_node(oa);

    let mut pr = graph.get_node(&prisma_asset_id).unwrap().clone();
    pr.body = "model Order {\n  id String @id\n  totalCents BigInt\n}\n".to_string();
    graph.upsert_node(pr);

    let mut gql = graph.get_node(&gql_asset_id).unwrap().clone();
    gql.body = "type OrderSummary {\n  id: ID!\n  totalCents: Int!\n}\n\ntype Query {\n  orderSummary(id: ID!, currency: String!): OrderSummary!\n}\n".to_string();
    graph.upsert_node(gql);

    let mut sql = graph.get_node(&sql_asset_id).unwrap().clone();
    sql.body = "CREATE TABLE invoices (\n  id TEXT PRIMARY KEY,\n  amount_cents BIGINT NOT NULL\n);\n".to_string();
    graph.upsert_node(sql);

    let touched: BTreeSet<String> = [
        openapi_asset_id,
        prisma_asset_id,
        gql_asset_id,
        sql_asset_id,
    ]
    .into_iter()
    .collect();
    let relink = reg.relink_incremental(&mut graph, &touched).unwrap();
    assert!(
        relink.updated_resource_ids.len() >= 4,
        "expected OpenAPI, Prisma, SQL, and GraphQL resources updated: {relink:?}"
    );

    let conflicts = graph.collect_stale_assumption_conflicts(&["p_schema_break".to_string()]);
    assert!(
        conflicts.iter().any(|c| c.patch_id.contains(&load_order_id)),
        "expected OpenAPI consumer flagged: {conflicts:?}"
    );
    assert!(
        conflicts.iter().any(|c| c.patch_id.contains(&list_orders_id)),
        "expected Prisma consumer flagged: {conflicts:?}"
    );
    assert!(
        conflicts.iter().any(|c| c.patch_id.contains(&fetch_gql_id)),
        "expected GraphQL consumer flagged: {conflicts:?}"
    );
    assert!(
        conflicts
            .iter()
            .any(|c| c.patch_id.contains(&fetch_invoices_id)),
        "expected SQL consumer flagged: {conflicts:?}"
    );

    let consumer_ids: BTreeSet<String> = [
        load_order_id,
        list_orders_id,
        fetch_gql_id,
        fetch_invoices_id,
    ]
    .into_iter()
    .collect();
    reg.relink_incremental(&mut graph, &consumer_ids).unwrap();
    assert!(
        graph.collect_stale_assumption_conflicts(&[]).is_empty(),
        "updating consumers must clear all stale schema assumption conflicts"
    );
}

#[test]
fn openapi_extractors_and_linker_handle_multibyte_utf8_across_window_boundaries() {
    for pad in 0..8 {
        let prefix_pad = "a".repeat(pad);
        let client_code = format!(
            "// 注文処理 🚀 café\n\
             const label = \"\\é 注文 🚀\";\n\
             const msg = \"日本語テスト🚀{prefix_pad}12345678901234\"; axios.post(\"/api/orders\");\n\
             const cjk = \"漢字データ🎉{prefix_pad}1234567890123\"; client.delete(\"/api/orders/42\");\n\
             fetch(\"/api/orders\", {{ /* {}{} */ method: \"PATCH\" }});\n\
             fetch(`/api/items/${{id}}`, {{ /* {}{} */ method: \"POST\" }});\n",
            "a".repeat(180 + pad),
            "🚀注文é".repeat(10),
            "b".repeat(190 + pad),
            "漢".repeat(10),
        );
        let calls = ket_lang::extract_http_client_calls(&client_code);
        assert!(
            calls.contains(&("POST".to_string(), "/api/orders".to_string())),
            "missing axios.post call for pad={pad}: {calls:?}"
        );
        assert!(
            calls.contains(&("DELETE".to_string(), "/api/orders/42".to_string())),
            "missing client.delete call for pad={pad}: {calls:?}"
        );
        assert!(
            calls.iter().any(|(_, p)| p == "/api/items/{param}"),
            "missing fetch template call for pad={pad}: {calls:?}"
        );

        let fetch_in_window = format!(
            "fetch(\"/api/checkout\", {{ /* {} */ method: \"POST\", note: \"{}注文🚀\" }});",
            "🚀".repeat(10),
            "x".repeat(130 + pad),
        );
        let window_calls = ket_lang::extract_http_client_calls(&fetch_in_window);
        assert_eq!(
            window_calls,
            vec![("POST".to_string(), "/api/checkout".to_string())],
            "failed to detect POST inside UTF-8 fetch window for pad={pad}"
        );

        let handler_node = ket_core::SemanticNode {
            id: "test_handler".to_string(),
            module: "routes".into(),
            kind: NodeKind::Function,
            name: "create_order".to_string(),
            language: "py".into(),
            file_path: Some("routes.py".into()),
            directive: None,
            order_rank: Some(100),
            leading_trivia: Some(format!("# 注文作成 🚀 café {prefix_pad}123456789012345")),
            previous_names: vec![],
            exported: true,
            is_default_export: false,
            contract: ket_core::Contract {
                signature: "def create_order():".to_string(),
                behavior_tags: vec![],
                signature_spans: vec![],
            },
            body: format!(
                "# 日本語コメント🚀{prefix_pad}123456789012345\n\
                 @router.post(\"/api/orders\")\n\
                 def create_order():\n\
                     return app.route(\"/api/health\", /* {}注文🚀 */ get(health))\n",
                "x".repeat(32 + pad),
            ),
            edges: vec![],
            external_imports: ket_core::SharedExternalImports::default(),
            symbol_spans: vec![],
            span_indexed: true,
            assumptions: vec![],
            blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
        };
        let routes = ket_lang::extract_http_route_handlers(&handler_node);
        assert!(
            routes.contains(&("POST".to_string(), "/api/orders".to_string())),
            "missing @router.post route for pad={pad}: {routes:?}"
        );
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("openapi.json"),
        r#"{
  "openapi": "3.0.0",
  "paths": {
    "/api/orders": {
      "post": {
        "operationId": "createOrder",
        "responses": { "201": { "description": "作成完了 🚀" } }
      }
    }
  }
}"#,
    )
    .unwrap();
    fs::write(
        root.join("client.ts"),
        "// 注文クライアント 🚀 café\n\
         export async function submitOrder(payload: unknown) {\n\
           const note = \"日本語の注文データ 🚀 — très bien\";\n\
           return fetch(\"/api/orders\", { method: \"POST\", body: JSON.stringify({ note, payload }) });\n\
         }\n",
    )
    .unwrap();
    fs::write(
        root.join("server.py"),
        "# サーバーハンドラ 🚀\n\
         @router.post(\"/api/orders\")\n\
         def handle_create_order():\n\
             return {\"message\": \"注文を受け付けました 🎉\"}\n",
    )
    .unwrap();

    let reg = create_default_language_registry();
    let ingested = reg.ingest_polyglot_repo(root).unwrap();
    let graph = ingested.graph;

    assert!(
        graph.get_node("http_route_post_api_orders").is_some(),
        "expected OpenAPI POST /api/orders route node"
    );
    let ts_consumer = graph
        .find_by_module_and_name("client", "submitOrder")
        .unwrap();
    assert!(
        ts_consumer
            .edges
            .iter()
            .any(|e| e.to == "http_route_post_api_orders" && e.kind == EdgeKind::UsesResource),
        "expected TS consumer UsesResource edge: {:?}",
        ts_consumer.edges
    );
    let py_handler = graph
        .find_by_module_and_name("server", "handle_create_order")
        .unwrap();
    assert!(
        py_handler
            .edges
            .iter()
            .any(|e| e.to == "http_route_post_api_orders" && e.kind == EdgeKind::Implements),
        "expected Python handler Implements edge: {:?}",
        py_handler.edges
    );
}

#[derive(Debug)]
struct RawSilentFailAdapter;

#[test]
fn failing_merge_hook_cannot_fall_back_to_clean_lines() {
    let (base, a, b) = ("a\nb\nc", "A\nb\nc", "a\nb\nC");
    assert!(
        ket_lang::text_merge::merge(base.as_bytes(), a.as_bytes(), b.as_bytes())
            .unwrap()
            .conflicts
            .is_empty()
    );
    assert_eq!(
        ket_lang::source_merge::merge(&RawSilentFailAdapter, base, &[a, b]).unwrap_err(),
        "plugin failed"
    );
}

impl LanguageAdapter for RawSilentFailAdapter {
    fn merge_units(&self, source: &str) -> Result<ket_lang::source_merge::Units, String> {
        if source.starts_with('A') {
            return Err("plugin failed".into());
        }
        Ok(ket_lang::source_merge::Units::Lines)
    }

    #[allow(clippy::unnecessary_literal_bound)]
    fn id(&self) -> &str {
        "rawfail"
    }
    fn extensions(&self) -> Vec<&str> {
        vec![".rf"]
    }
    fn ingest(&self, _source_dir: &Path) -> Result<ket_lang::LanguageIngestOutput, String> {
        unreachable!()
    }
    fn bind_edit(
        &self,
        _graph: &ket_core::SemanticGraph,
        _input: &LanguageBindRequest,
    ) -> Result<ket_lang::LanguageBindResult, String> {
        unreachable!()
    }
    fn project(
        &self,
        _graph: &ket_core::SemanticGraph,
    ) -> Result<Vec<ket_core::ProjectedModule>, String> {
        Ok(vec![])
    }
    fn export_to_dir(
        &self,
        _graph: &ket_core::SemanticGraph,
        _out_dir: &Path,
    ) -> Result<Vec<String>, String> {
        Ok(vec![])
    }
    fn verify(
        &self,
        _graph: &ket_core::SemanticGraph,
        _witnesses: &[Witness],
    ) -> Result<ket_core::VerificationResult, String> {
        Ok(ket_core::VerificationResult {
            ok: false,
            type_errors: vec![],
            witness_results: vec![],
            timings: ket_core::VerificationTimings::default(),
            sandbox: None,
        })
    }
}

#[test]
fn plugin_ok_false_without_diagnostics_missing_adapters_and_extract_resources_fail_closed() {
    use ket_core::{Contract, SemanticGraph, SemanticNode};
    use ket_lang::{
        cache::{
            verifier_fingerprint_for_adapter_checked, CachedVerificationPayload, DeterminismTier,
            VerificationCache, VerificationCacheConfig,
        },
        LanguageRegistry, PolyglotResourceLinkResult, WarmVerificationPool,
    };
    use std::sync::Arc;

    let plugin_dir = tempfile::tempdir().unwrap();
    let silent_fail_plugin = SAMPLE_TOY_PLUGIN_PY.replace(
        "\"ok\": len(type_errors) == 0 and all(r[\"passed\"] for r in w_results),",
        "\"ok\": False,",
    );
    let silent_path = plugin_dir.path().join("silent_fail.py");
    fs::write(&silent_path, &silent_fail_plugin).unwrap();
    let silent_pin = ExternalLanguagePluginPin {
        id: "toy".to_string(),
        extensions: vec![".toy".to_string()],
        entry_path: silent_path.to_string_lossy().into_owned(),
        expected_sha512: sha512_file(&silent_path),
    };

    let mut reg = create_default_language_registry();
    reg.register_external_plugin(silent_pin, SandboxPolicy::default())
        .unwrap();

    let repo_dir = tempfile::tempdir().unwrap();
    fs::write(
        repo_dir.path().join("app.toy"),
        "fn ping(x: int) -> int { @route(\"/ping\") return x; }\n",
    )
    .unwrap();
    let ingested = reg.ingest_polyglot_repo(repo_dir.path()).unwrap();
    assert!(
        ingested.graph.get_node("http_route_toy_ping").is_some(),
        "expected toy plugin resource extracted during ingest"
    );

    let cold = reg.verify_polyglot_graph(&ingested.graph, &[]).unwrap();
    assert!(!cold.ok, "cold verify must preserve explicit plugin ok: false");
    assert!(
        !cold.type_errors.is_empty(),
        "cold verify must synthesize diagnostic when plugin returns ok: false without errors"
    );

    let pool = WarmVerificationPool::new();
    let warm = reg
        .verify_polyglot_graph_warm(&pool, "toy-silent", &ingested.graph, &[])
        .unwrap();
    assert!(!warm.ok, "warm verify must preserve explicit plugin ok: false");
    assert!(!warm.type_errors.is_empty());

    let cache = VerificationCache::in_memory(VerificationCacheConfig::default());
    let cached_miss = reg
        .verify_polyglot_graph_cached(
            &pool,
            "toy-cached",
            None,
            false,
            &ingested.graph,
            &[],
            &cache,
        )
        .unwrap();
    assert!(!cached_miss.ok, "cached miss must preserve ok: false");
    assert_eq!(cached_miss.timings.cache_misses, 1);

    let cached_hit = reg
        .verify_polyglot_graph_cached(
            &pool,
            "toy-cached",
            None,
            false,
            &ingested.graph,
            &[],
            &cache,
        )
        .unwrap();
    assert!(
        !cached_hit.ok,
        "cached HIT must preserve ok: false and never turn failure into pass"
    );
    assert_eq!(cached_hit.timings.cache_hits, 1);
    assert!(!cached_hit.type_errors.is_empty());

    let raw_node = SemanticNode {
        id: "rf_fn".into(),
        module: "m".into(),
        kind: NodeKind::Function,
        name: "f".into(),
        language: "rawfail".into(),
        file_path: Some("m.rf".into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: "fn f()".into(),
            behavior_tags: vec![],
            signature_spans: vec![],
        },
        body: "fn f() {}".into(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };
    let raw_graph = SemanticGraph::new([raw_node]);
    let mut raw_reg = LanguageRegistry::new();
    raw_reg.register_lazy("rawfail", &[".rf"], || Arc::new(RawSilentFailAdapter));
    let raw_cold = raw_reg.verify_polyglot_graph(&raw_graph, &[]).unwrap();
    assert!(!raw_cold.ok && !raw_cold.type_errors.is_empty());
    let raw_warm = raw_reg
        .verify_polyglot_graph_warm(&pool, "raw", &raw_graph, &[])
        .unwrap();
    assert!(!raw_warm.ok && !raw_warm.type_errors.is_empty());
    let raw_cache = VerificationCache::in_memory(VerificationCacheConfig::default());
    let raw_c1 = raw_reg
        .verify_polyglot_graph_cached(&pool, "raw-c", None, false, &raw_graph, &[], &raw_cache)
        .unwrap();
    let raw_c2 = raw_reg
        .verify_polyglot_graph_cached(&pool, "raw-c", None, false, &raw_graph, &[], &raw_cache)
        .unwrap();
    assert!(!raw_c1.ok && !raw_c2.ok && raw_c2.timings.cache_hits == 1);

    let raw_cache_pre = VerificationCache::in_memory(VerificationCacheConfig::default());
    let raw_adapter = raw_reg.get_adapter("rawfail").unwrap();
    let (sub_digest, _) =
        ket_lang::cache::full_language_subgraph_digest(&raw_graph, "rawfail", &["rawfail"]);
    let pre_key = ket_lang::VerificationCacheKey {
        verifier_fingerprint: verifier_fingerprint_for_adapter_checked(
            "adapter",
            raw_adapter.as_ref(),
            &raw_graph,
            DeterminismTier::DeterministicUnit,
            None,
            &ket_lang::SandboxPolicy::default(),
        )
        .unwrap(),
        witness_or_suite_hash: ket_lang::cache::hash_witness_batch("rawfail", &[]),
        transitive_subgraph_digest: sub_digest,
        config_and_asset_digest: ket_lang::cache::config_and_asset_digest_checked(&raw_graph, &[], None)
            .unwrap(),
    };
    raw_cache_pre.put(
        &pre_key,
        DeterminismTier::DeterministicUnit,
        CachedVerificationPayload::FullVerification {
            ok: false,
            type_errors: vec![],
            witness_results: vec![],
            sandbox: None,
        },
    );
    let raw_pre_hit = raw_reg
        .verify_polyglot_graph_cached(&pool, "raw-pre", None, false, &raw_graph, &[], &raw_cache_pre)
        .unwrap();
    assert!(
        !raw_pre_hit.ok && !raw_pre_hit.type_errors.is_empty(),
        "cached FullVerification {{ ok: false, type_errors: [] }} must fail closed: {raw_pre_hit:?}"
    );

    let mut zig_node = raw_graph.get_node("rf_fn").unwrap().clone();
    zig_node.id = "zig_fn".into();
    zig_node.language = "zig".into();
    zig_node.file_path = Some("main.zig".into());
    let missing_graph = SemanticGraph::new([zig_node]);

    let default_reg = create_default_language_registry();
    let m_cold = default_reg
        .verify_polyglot_graph(&missing_graph, &[])
        .unwrap();
    assert!(
        !m_cold.ok && m_cold.type_errors.iter().any(|e| e.contains("zig")),
        "cold verify must fail closed on missing adapter: {m_cold:?}"
    );
    let m_warm = default_reg
        .verify_polyglot_graph_warm(&pool, "missing", &missing_graph, &[])
        .unwrap();
    assert!(
        !m_warm.ok && m_warm.type_errors.iter().any(|e| e.contains("zig")),
        "warm verify must fail closed on missing adapter: {m_warm:?}"
    );
    let m_cache = VerificationCache::in_memory(VerificationCacheConfig::default());
    let m_cached = default_reg
        .verify_polyglot_graph_cached(
            &pool,
            "missing-c",
            None,
            false,
            &missing_graph,
            &[],
            &m_cache,
        )
        .unwrap();
    assert!(
        !m_cached.ok && m_cached.type_errors.iter().any(|e| e.contains("zig")),
        "cached verify must fail closed on missing adapter: {m_cached:?}"
    );

    let mut graph_with_res = ingested.graph.clone();
    assert!(graph_with_res.get_node("http_route_toy_ping").is_some());
    fs::write(&silent_path, format!("{silent_fail_plugin}\n# corrupted\n")).unwrap();
    let touched: BTreeSet<String> = graph_with_res
        .nodes
        .values()
        .take(1)
        .map(|n| n.id.clone())
        .collect();
    let relink_err = reg
        .relink_incremental(&mut graph_with_res, &touched)
        .expect_err("extract_resources failure must abort relink_incremental with Err");
    assert!(
        relink_err.contains("SHA-512 mismatch"),
        "unexpected error: {relink_err}"
    );
    assert!(
        graph_with_res.get_node("http_route_toy_ping").is_some(),
        "failed extract_resources must NEVER delete existing polyglot resources!"
    );

    let rpc_err_plugin = SAMPLE_TOY_PLUGIN_PY.replace(
        "if method == \"plugin/extract_resources\":",
        "if method == \"plugin/extract_resources\":\n        raise RuntimeError(\"db schema offline\")\n    if False:",
    );
    let rpc_err_path = plugin_dir.path().join("rpc_err_plugin.py");
    fs::write(&rpc_err_path, &rpc_err_plugin).unwrap();
    let rpc_err_pin = ExternalLanguagePluginPin {
        id: "toy".to_string(),
        extensions: vec![".toy".to_string()],
        entry_path: rpc_err_path.to_string_lossy().into_owned(),
        expected_sha512: sha512_file(&rpc_err_path),
    };
    let mut rpc_err_reg = create_default_language_registry();
    rpc_err_reg
        .register_external_plugin(rpc_err_pin, SandboxPolicy::default())
        .unwrap();
    let mut graph_res_copy = ingested.graph.clone();
    let err2 = rpc_err_reg
        .relink_incremental(&mut graph_res_copy, &touched)
        .expect_err("RPC error in plugin/extract_resources must abort relink_incremental");
    assert!(err2.contains("db schema offline"), "{err2}");
    assert!(
        graph_res_copy.get_node("http_route_toy_ping").is_some(),
        "RPC error must preserve existing resources"
    );

    let p1_path = plugin_dir.path().join("v1.py");
    let p2_path = plugin_dir.path().join("v2.py");
    fs::write(&p1_path, SAMPLE_TOY_PLUGIN_PY).unwrap();
    fs::write(&p2_path, format!("{SAMPLE_TOY_PLUGIN_PY}\n# v2\n")).unwrap();
    let pin_v1 = ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: p1_path.to_string_lossy().into_owned(),
        expected_sha512: sha512_file(&p1_path),
    };
    let pin_v2 = ExternalLanguagePluginPin {
        id: "toy".into(),
        extensions: vec![".toy".into()],
        entry_path: p2_path.to_string_lossy().into_owned(),
        expected_sha512: sha512_file(&p2_path),
    };
    let a_v1 = ExternalPluginAdapter::new(pin_v1.clone(), SandboxPolicy::default()).unwrap();
    let a_v2 = ExternalPluginAdapter::new(pin_v2.clone(), SandboxPolicy::default()).unwrap();
    let a_rt_a = ExternalPluginAdapter::new(pin_v1.clone(), SandboxPolicy::default())
        .unwrap()
        .with_runtime("python3", vec!["-I".into()]);
    let a_rt_b = ExternalPluginAdapter::new(pin_v1.clone(), SandboxPolicy::default())
        .unwrap()
        .with_runtime("python3", vec!["-I".into(), "-O".into()]);
    let a_rt_c = ExternalPluginAdapter::new(pin_v1, SandboxPolicy::default())
        .unwrap()
        .with_runtime("node", vec![]);

    let tier = DeterminismTier::DeterministicUnit;
    let fp_v1 = ket_lang::cache::verifier_fingerprint_for_adapter_checked("adapter", &a_v1, &ingested.graph, tier, None, &SandboxPolicy::default()).unwrap();
    let fp_v2 = ket_lang::cache::verifier_fingerprint_for_adapter_checked("adapter", &a_v2, &ingested.graph, tier, None, &SandboxPolicy::default()).unwrap();
    let fp_rt_a = ket_lang::cache::verifier_fingerprint_for_adapter_checked("adapter", &a_rt_a, &ingested.graph, tier, None, &SandboxPolicy::default()).unwrap();
    let fp_rt_b = ket_lang::cache::verifier_fingerprint_for_adapter_checked("adapter", &a_rt_b, &ingested.graph, tier, None, &SandboxPolicy::default()).unwrap();
    let fp_rt_c = ket_lang::cache::verifier_fingerprint_for_adapter_checked("adapter", &a_rt_c, &ingested.graph, tier, None, &SandboxPolicy::default()).unwrap();
    assert_ne!(fp_v1, fp_v2, "different plugin SHA-512 must produce distinct fingerprint");
    assert_ne!(fp_rt_a, fp_rt_b, "different runtime args must produce distinct fingerprint");
    assert_ne!(fp_rt_a, fp_rt_c, "different runtime executable must produce distinct fingerprint");

    let mut reg_v1 = create_default_language_registry();
    reg_v1
        .register_external_plugin(
            ExternalLanguagePluginPin {
                id: "toy".into(),
                extensions: vec![".toy".into()],
                entry_path: p1_path.to_string_lossy().into_owned(),
                expected_sha512: sha512_file(&p1_path),
            },
            SandboxPolicy::default(),
        )
        .unwrap();
    let mut reg_v2 = create_default_language_registry();
    reg_v2
        .register_external_plugin(pin_v2, SandboxPolicy::default())
        .unwrap();
    let shared_cache = VerificationCache::in_memory(VerificationCacheConfig::default());
    let r_v1 = reg_v1
        .verify_polyglot_graph_cached(
            &pool,
            "plug-upgrade",
            None,
            false,
            &ingested.graph,
            &[],
            &shared_cache,
        )
        .unwrap();
    assert!(r_v1.ok && r_v1.timings.cache_misses == 1);
    let r_v2 = reg_v2
        .verify_polyglot_graph_cached(
            &pool,
            "plug-upgrade",
            None,
            false,
            &ingested.graph,
            &[],
            &shared_cache,
        )
        .unwrap();
    assert!(
        r_v2.ok && r_v2.timings.cache_misses == 1 && r_v2.timings.cache_hits == 0,
        "upgrading plugin digest must miss cache: {r_v2:?}"
    );
    let _ = PolyglotResourceLinkResult::default();
}
