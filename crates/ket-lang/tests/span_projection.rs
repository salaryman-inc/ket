//! Comprehensive Issue #39 tests verifying lossless span-indexed CST/AST projection,
//! literal `@{...}` preservation, complex language constructs, and uniform capture-avoiding
//! alpha-renaming across all four Tier-1 adapters (TypeScript/TSX, Svelte, Rust, Python).

use ket_core::{
    apply_patch_set, Assumption, CausalPatch, GraphOp, SymbolRefTarget, Witness,
};
use ket_lang::{
    LanguageAdapter, LanguageBindRequest, PythonLanguageAdapter, RustLanguageAdapter,
    SvelteLanguageAdapter, TypeScriptLanguageAdapter,
};
use std::fs;

fn make_patch(
    id: &str,
    author: &str,
    assumes: Vec<Assumption>,
    mutates: Vec<GraphOp>,
) -> CausalPatch {
    CausalPatch {
        id: id.to_string(),
        author: author.to_string(),
        intent: id.to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes,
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

#[test]
fn ts_lossless_roundtrip_overloads_declaration_merging_namespaces_comments_and_literal_at_braces() {
    let dir = tempfile::tempdir().unwrap();
    let src = r#"export interface Config {
  /* inline field comment */
  host: string;
}
export interface Config {
  port: number; // trailing inline comment
}

export function formatValue(v: string): string;
export function formatValue(v: number): string;
export function formatValue(v: string | number): string {
  /* keep literal @{self} and @{fn_mod_formatValue} verbatim */
  const pattern = /@\{[a-z]+\}/;
  return `${pattern.source}:@{self}:${String(v)}`;
}

export namespace Billing {
  export const label = "@{literal_in_ns}";
  export function describe(cfg: Config): string {
    return `${cfg.host}:${cfg.port}:${formatValue(cfg.port)}`;
  }
}

export function makePair(): { a: number; b: number } {
  return { a: 1, b: 2 };
}

export const { a, b } = makePair();
export { formatValue as publicFormatter };
"#;
    fs::write(dir.path().join("mod.ts"), src).unwrap();

    let adapter = TypeScriptLanguageAdapter;
    let graph = adapter.ingest(dir.path()).unwrap().graph;

    let cfg_node = graph.find_by_module_and_name("mod", "Config").unwrap();
    let fmt_node = graph.find_by_module_and_name("mod", "formatValue").unwrap();
    let ns_node = graph.find_by_module_and_name("mod", "Billing").unwrap();

    assert!(cfg_node.is_span_indexed());
    assert!(fmt_node.is_span_indexed());
    assert!(ns_node.is_span_indexed());
    assert!(!fmt_node.body.contains("@@{"));
    assert!(fmt_node.body.contains("@{self}"));
    assert!(fmt_node.body.contains("/@\\{[a-z]+\\}/"));
    assert_eq!(
        cfg_node
            .symbol_spans
            .iter()
            .filter(|s| s.target == SymbolRefTarget::SelfDecl)
            .count(),
        2
    );
    assert_eq!(
        fmt_node
            .symbol_spans
            .iter()
            .filter(|s| s.target == SymbolRefTarget::SelfDecl)
            .count(),
        3
    );

    let untouched = adapter.project(&graph).unwrap()[0].code.clone();
    assert!(untouched.contains("/* inline field comment */"));
    assert!(untouched.contains("// trailing inline comment"));
    assert!(untouched.contains("/* keep literal @{self} and @{fn_mod_formatValue} verbatim */"));
    assert!(untouched.contains("const pattern = /@\\{[a-z]+\\}/;"));
    assert!(untouched.contains("return `${pattern.source}:@{self}:${String(v)}`;"));
    assert!(untouched.contains("export const label = \"@{literal_in_ns}\";"));
    assert!(untouched.contains("export const { a, b } = makePair();"));
    assert!(untouched.contains("export { formatValue as publicFormatter };"));

    let renamed = apply_patch_set(
        &graph,
        &[make_patch(
            "p_ts_ren",
            "agent-ts",
            vec![],
            vec![
                GraphOp::RenameSymbol {
                    node_id: cfg_node.id.clone(),
                    new_name: "ServiceConfig".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: fmt_node.id.clone(),
                    new_name: "renderValue".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: ns_node.id.clone(),
                    new_name: "Invoicing".to_string(),
                },
            ],
        )],
    );
    assert!(renamed.structural_conflicts.is_empty());

    let projected = adapter.project(&renamed.graph).unwrap()[0].code.clone();
    assert_eq!(projected.matches("export interface ServiceConfig").count(), 2);
    assert_eq!(projected.matches("export function renderValue(").count(), 3);
    assert!(projected.contains("export namespace Invoicing"));
    assert!(projected.contains("describe(cfg: ServiceConfig): string"));
    assert!(projected.contains("renderValue(cfg.port)"));
    assert!(projected.contains("export { renderValue as publicFormatter };"));
    assert!(projected.contains("/* keep literal @{self} and @{fn_mod_formatValue} verbatim */"));
    assert!(projected.contains("return `${pattern.source}:@{self}:${String(v)}`;"));
}

#[test]
fn ts_capture_avoiding_rename_and_concurrent_edit_preserves_lexical_identity() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pricing.ts"),
        "export const baseTax = 10;\nexport function quote(amount: number): number {\n  return amount + baseTax;\n}\n",
    )
    .unwrap();
    let adapter = TypeScriptLanguageAdapter;
    let base = adapter.ingest(dir.path()).unwrap().graph;

    let tax_id = base.find_by_module_and_name("pricing", "baseTax").unwrap().id.clone();
    let quote_id = base.find_by_module_and_name("pricing", "quote").unwrap().id.clone();

    let edit = adapter
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "pricing".to_string(),
                target_node_id: Some(quote_id),
                code: "export function quote(fee: number): number {\n  /* inline comment */\n  return fee + baseTax;\n}"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();

    let merged = apply_patch_set(
        &base,
        &[
            make_patch(
                "p_ren",
                "agent-a",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: tax_id,
                    new_name: "fee".to_string(),
                }],
            ),
            make_patch("p_edit", "agent-b", edit.assumes, edit.ops),
        ],
    );
    assert!(merged.structural_conflicts.is_empty());
    assert!(merged.causal_conflicts.is_empty());
    assert!(merged.superpositions.is_empty());

    let code = adapter.project(&merged.graph).unwrap()[0].code.clone();
    assert!(code.contains("/* inline comment */"), "{code}");
    assert!(
        code.contains("export function quote(fee_1: number): number")
            && code.contains("return fee_1 + fee;"),
        "Expected capture-avoiding alpha-rename of local `fee` to `fee_1`, got:\n{code}"
    );

    let ver = ket_lang::verify_ts_syntax_and_witnesses(
        &merged.graph,
        &[Witness {
            id: "w_ts_capture".to_string(),
            description: "quote(5) equals 15 (local 5 + module 10)".to_string(),
            target_nodes: vec![],
            code: "if (quote(5) !== 15) { throw new Error('captured! got ' + quote(5)); }".to_string(),
        }],
    )
    .unwrap();
    assert!(ver.ok, "{ver:?}");
}

#[test]
fn svelte_lossless_markup_style_comments_literal_at_braces_and_capture_avoiding_rename() {
    let dir = tempfile::tempdir().unwrap();
    let svelte_src = r#"<script lang="ts">
export const baseTax = 7;

export function price(fee: number): number {
  /* inline @{self} comment */
  return baseTax + fee;
}

export function badge(): string {
  return "@{literal_svelte}";
}
</script>

<!-- @{comment_stays_verbatim} -->
<div class="baseTax price">
  <span>{price(3)}</span>
  <span>{badge()}</span>
  {#each [1, 2] as baseTax}
    <em>{baseTax}</em>
  {/each}
</div>

<style>
  /* @{style_comment_verbatim} */
  .baseTax { color: #58a6ff; }
</style>
"#;
    fs::write(dir.path().join("Card.svelte"), svelte_src).unwrap();

    let adapter = SvelteLanguageAdapter;
    let graph = adapter.ingest(dir.path()).unwrap().graph;

    for n in graph.nodes.values() {
        assert!(n.is_span_indexed(), "Expected span-indexed node {}", n.id);
        assert!(!n.body.contains("@@{"), "Unexpected legacy escape in {}", n.id);
    }

    let base_tax = graph.nodes.values().find(|n| n.name == "baseTax").unwrap().id.clone();
    let price_id = graph.nodes.values().find(|n| n.name == "price").unwrap().id.clone();

    let renamed = apply_patch_set(
        &graph,
        &[make_patch(
            "p_sv_ren",
            "agent-ui",
            vec![],
            vec![
                GraphOp::RenameSymbol {
                    node_id: base_tax,
                    new_name: "fee".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: price_id,
                    new_name: "computePrice".to_string(),
                },
            ],
        )],
    );
    assert!(renamed.structural_conflicts.is_empty());

    let out = adapter.project(&renamed.graph).unwrap()[0].code.clone();
    assert!(out.contains("/* inline @{self} comment */"), "{out}");
    assert!(out.contains("return \"@{literal_svelte}\";"), "{out}");
    assert!(
        out.contains("export function computePrice(fee_1: number): number")
            && out.contains("return fee + fee_1;"),
        "Expected capture-avoiding alpha-rename in Svelte <script>, got:\n{out}"
    );
    assert!(out.contains("<!-- @{comment_stays_verbatim} -->"), "{out}");
    assert!(out.contains("<div class=\"baseTax price\">"), "{out}");
    assert!(out.contains("<span>{computePrice(3)}</span>"), "{out}");
    assert!(out.contains("{#each [1, 2] as baseTax}\n    <em>{baseTax}</em>"), "{out}");
    assert!(out.contains("/* @{style_comment_verbatim} */"), "{out}");
    assert!(out.contains(".baseTax { color: #58a6ff; }"), "{out}");
}

#[test]
fn rust_lossless_macros_proc_attrs_trait_impls_qualified_paths_comments_and_literal_at_braces() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();

    fs::write(
        dir.path().join("src/pricing.rs"),
        r#"/// Macro with literal @{self} and token patterns.
macro_rules! scale_cents {
    ($v:expr) => {{
        let _tag = "@{macro_literal}";
        ($v) * 2
    }};
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    pub subtotal: i64, // inline field comment
}

pub trait Summarizer {
    fn summarize(&self) -> String;
}

impl Invoice {
    pub fn new(subtotal: i64) -> Self {
        /* block inline comment */
        Self { subtotal }
    }
}

impl Summarizer for Invoice {
    fn summarize(&self) -> String {
        let tag = "@{self}";
        format!("{tag}:{}", scale_cents!(self.subtotal))
    }
}

pub fn compute_tax(inv: &Invoice) -> i64 {
    inv.subtotal * 8 / 100
}
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("src/checkout.rs"),
        r"pub fn quote_total(subtotal: i64) -> i64 {
    let inv = crate::pricing::Invoice::new(subtotal);
    subtotal + crate::pricing::compute_tax(&inv)
}
",
    )
    .unwrap();

    let adapter = RustLanguageAdapter;
    let graph = adapter.ingest(&dir.path().join("src")).unwrap().graph;

    for n in graph.nodes.values() {
        assert!(n.is_span_indexed(), "Expected span-indexed node {}", n.id);
        assert!(!n.body.contains("@@{"), "Unexpected legacy escape in {}", n.id);
    }

    let invoice_node = graph.find_by_module_and_name("pricing", "Invoice").unwrap();
    let trait_node = graph.find_by_module_and_name("pricing", "Summarizer").unwrap();
    let macro_node = graph.find_by_module_and_name("pricing", "scale_cents").unwrap();
    let tax_node = graph.find_by_module_and_name("pricing", "compute_tax").unwrap();

    assert!(macro_node.body.contains("let _tag = \"@{macro_literal}\";"));

    let untouched = adapter.project(&graph).unwrap();
    let pricing_code = &untouched
        .iter()
        .find(|m| m.module_name == "pricing")
        .unwrap()
        .code;
    assert!(pricing_code.contains("#[derive(Debug, Clone, PartialEq, Eq)]"));
    assert!(pricing_code.contains("// inline field comment"));
    assert!(pricing_code.contains("/* block inline comment */"));
    assert!(pricing_code.contains("let _tag = \"@{macro_literal}\";"));
    assert!(pricing_code.contains("let tag = \"@{self}\";"));

    let renamed = apply_patch_set(
        &graph,
        &[make_patch(
            "p_rs_ren",
            "agent-rs",
            vec![],
            vec![
                GraphOp::RenameSymbol {
                    node_id: invoice_node.id.clone(),
                    new_name: "OrderInvoice".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: trait_node.id.clone(),
                    new_name: "SummaryFmt".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: macro_node.id.clone(),
                    new_name: "double_cents".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: tax_node.id.clone(),
                    new_name: "calc_sales_tax".to_string(),
                },
            ],
        )],
    );
    assert!(renamed.structural_conflicts.is_empty());

    let proj = adapter.project(&renamed.graph).unwrap();
    let p_pricing = &proj.iter().find(|m| m.module_name == "pricing").unwrap().code;
    let p_checkout = &proj.iter().find(|m| m.module_name == "checkout").unwrap().code;

    assert!(p_pricing.contains("macro_rules! double_cents"), "{p_pricing}");
    assert!(p_pricing.contains("pub struct OrderInvoice"), "{p_pricing}");
    assert!(p_pricing.contains("pub trait SummaryFmt"), "{p_pricing}");
    assert!(p_pricing.contains("impl OrderInvoice"), "{p_pricing}");
    assert!(p_pricing.contains("impl SummaryFmt for OrderInvoice"), "{p_pricing}");
    assert!(p_pricing.contains("double_cents!(self.subtotal)"), "{p_pricing}");
    assert!(p_pricing.contains("pub fn calc_sales_tax(inv: &OrderInvoice) -> i64"), "{p_pricing}");
    assert!(p_pricing.contains("let _tag = \"@{macro_literal}\";"), "{p_pricing}");
    assert!(p_checkout.contains("crate::pricing::OrderInvoice::new(subtotal)"), "{p_checkout}");
    assert!(p_checkout.contains("crate::pricing::calc_sales_tax(&inv)"), "{p_checkout}");

    let ver = adapter
        .verify(
            &renamed.graph,
            &[Witness {
                id: "w_rs_roundtrip".to_string(),
                description: "renamed Rust traits, macros, and qualified paths compile and run".to_string(),
                target_nodes: vec![],
                code: "assert_eq!(quote_total(1000), 1080);\nlet inv = OrderInvoice::new(25);\nassert_eq!(inv.summarize(), concat!(\"@\", \"{self}:50\"));".to_string(),
            }],
        )
        .unwrap();
    assert!(ver.ok, "{ver:?}");
}

#[test]
fn rust_capture_avoiding_rename_and_concurrent_edit_verifies_with_rustc() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pricing.rs"),
        "pub const BASE_TAX: i64 = 10;\n\npub fn quote(amount: i64) -> i64 {\n    amount + BASE_TAX\n}\n",
    )
    .unwrap();

    let adapter = RustLanguageAdapter;
    let base = adapter.ingest(dir.path()).unwrap().graph;
    let tax_id = base.find_by_module_and_name("pricing", "BASE_TAX").unwrap().id.clone();
    let quote_id = base.find_by_module_and_name("pricing", "quote").unwrap().id.clone();

    let edit = adapter
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "pricing".to_string(),
                target_node_id: Some(quote_id),
                code: "pub fn quote(fee: i64) -> i64 {\n    /* keep comment */\n    fee + BASE_TAX\n}"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();

    let merged = apply_patch_set(
        &base,
        &[
            make_patch(
                "p_rs_ren",
                "agent-a",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: tax_id,
                    new_name: "fee".to_string(),
                }],
            ),
            make_patch("p_rs_edit", "agent-b", edit.assumes, edit.ops),
        ],
    );
    assert!(merged.structural_conflicts.is_empty());
    assert!(merged.causal_conflicts.is_empty());

    let projected = adapter.project(&merged.graph).unwrap()[0].code.clone();
    assert!(projected.contains("/* keep comment */"), "{projected}");
    assert!(
        projected.contains("pub fn quote(fee_1: i64) -> i64")
            && projected.contains("fee_1 + fee"),
        "Expected Rust capture-avoiding alpha-rename of local `fee` to `fee_1`, got:\n{projected}"
    );

    let ver = adapter
        .verify(
            &merged.graph,
            &[Witness {
                id: "w_rs_capture".to_string(),
                description: "quote(5) returns 15 without variable capture".to_string(),
                target_nodes: vec![],
                code: "assert_eq!(quote(5), 15);".to_string(),
            }],
        )
        .unwrap();
    assert!(ver.ok, "{ver:?}");
}

#[test]
fn python_lossless_decorators_comprehensions_dynamic_scopes_relative_reexports_and_literal_at_braces() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("pkg")).unwrap();

    fs::write(
        dir.path().join("pkg/sub.py"),
        r#"RATE = 8  # inline rate comment

def trace_calls(fn):
    def wrapped(*args, **kwargs):
        return fn(*args, **kwargs)
    return wrapped

@trace_calls
def helper(items: list[int]) -> int:
    global RATE
    tag = "@{self}:@{py_fn_pkg__sub_helper}"
    scaled = [x * RATE for x in items]  # comprehension using global RATE
    shadowed = [RATE for RATE in [1, 2]]  # comprehension shadowing RATE
    lam = (lambda RATE: RATE + 1)(10)
    return sum(scaled) + sum(shadowed) + lam + len(tag) - len(tag)
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("pkg/__init__.py"),
        "from .sub import helper\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("app.py"),
        r"from pkg import helper

def run() -> int:
    # inline call comment
    return helper([1, 2])
",
    )
    .unwrap();

    let adapter = PythonLanguageAdapter;
    let graph = adapter.ingest(dir.path()).unwrap().graph;

    for n in graph.nodes.values() {
        assert!(n.is_span_indexed(), "Expected span-indexed node {}", n.id);
        assert!(!n.body.contains("@@{"), "Unexpected legacy escape in {}", n.id);
    }

    let rate_id = graph.find_by_module_and_name("pkg__sub", "RATE").unwrap().id.clone();
    let dec_id = graph.find_by_module_and_name("pkg__sub", "trace_calls").unwrap().id.clone();
    let helper_id = graph.find_by_module_and_name("pkg__sub", "helper").unwrap().id.clone();

    let renamed = apply_patch_set(
        &graph,
        &[make_patch(
            "p_py_ren",
            "agent-py",
            vec![],
            vec![
                GraphOp::RenameSymbol {
                    node_id: rate_id,
                    new_name: "TAX_RATE".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: dec_id,
                    new_name: "audit_calls".to_string(),
                },
                GraphOp::RenameSymbol {
                    node_id: helper_id,
                    new_name: "compute_total".to_string(),
                },
            ],
        )],
    );
    assert!(renamed.structural_conflicts.is_empty());

    let proj = adapter.project(&renamed.graph).unwrap();
    let sub_code = &proj.iter().find(|m| m.module_name == "pkg__sub").unwrap().code;
    let init_code = &proj.iter().find(|m| m.module_name == "pkg____init__").unwrap().code;
    let app_code = &proj.iter().find(|m| m.module_name == "app").unwrap().code;

    assert!(sub_code.contains("TAX_RATE = 8  # inline rate comment"), "{sub_code}");
    assert!(sub_code.contains("@audit_calls\ndef compute_total("), "{sub_code}");
    assert!(sub_code.contains("global TAX_RATE"), "{sub_code}");
    assert!(sub_code.contains("tag = \"@{self}:@{py_fn_pkg__sub_helper}\""), "{sub_code}");
    assert!(sub_code.contains("scaled = [x * TAX_RATE for x in items]"), "{sub_code}");
    assert!(sub_code.contains("shadowed = [RATE for RATE in [1, 2]]"), "{sub_code}");
    assert!(sub_code.contains("lam = (lambda RATE: RATE + 1)(10)"), "{sub_code}");
    assert!(init_code.contains("from .sub import compute_total"), "{init_code}");
    assert!(app_code.contains("return compute_total([1, 2])"), "{app_code}");
    assert!(app_code.contains("# inline call comment"), "{app_code}");

    let ver = adapter
        .verify(
            &renamed.graph,
            &[Witness {
                id: "w_py_lossless".to_string(),
                description: "renamed Python decorator, global, comprehension, and relative re-export execute cleanly".to_string(),
                target_nodes: vec![],
                code: "assert run() == (8 + 16 + 3 + 11)".to_string(),
            }],
        )
        .unwrap();
    assert!(ver.ok, "{ver:?}");
}

#[test]
fn python_capture_avoiding_rename_and_concurrent_edit_verifies_with_python() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("pricing.py"),
        "def base_tax() -> int:\n    return 10\n\ndef quote(amount: int) -> int:\n    return amount + base_tax()\n",
    )
    .unwrap();

    let adapter = PythonLanguageAdapter;
    let base = adapter.ingest(dir.path()).unwrap().graph;
    let tax_id = base.find_by_module_and_name("pricing", "base_tax").unwrap().id.clone();
    let quote_id = base.find_by_module_and_name("pricing", "quote").unwrap().id.clone();

    let edit = adapter
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "pricing".to_string(),
                target_node_id: Some(quote_id),
                code: "def quote(fee: int) -> int:\n    # preserve inline comment\n    return fee + base_tax()\n"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();

    let merged = apply_patch_set(
        &base,
        &[
            make_patch(
                "p_py_ren",
                "agent-a",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: tax_id,
                    new_name: "fee".to_string(),
                }],
            ),
            make_patch("p_py_edit", "agent-b", edit.assumes, edit.ops),
        ],
    );
    assert!(merged.structural_conflicts.is_empty());
    assert!(merged.causal_conflicts.is_empty());

    let projected = adapter.project(&merged.graph).unwrap()[0].code.clone();
    assert!(projected.contains("# preserve inline comment"), "{projected}");
    assert!(
        projected.contains("def quote(fee_1: int) -> int:")
            && projected.contains("return fee_1 + fee()"),
        "Expected Python capture-avoiding alpha-rename of local `fee` to `fee_1`, got:\n{projected}"
    );

    let ver = adapter
        .verify(
            &merged.graph,
            &[Witness {
                id: "w_py_capture".to_string(),
                description: "quote(5) equals 15 without variable capture".to_string(),
                target_nodes: vec![],
                code: "assert quote(5) == 15".to_string(),
            }],
        )
        .unwrap();
    assert!(ver.ok, "{ver:?}");
}
