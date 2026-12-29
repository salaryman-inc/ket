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
        metadata: std::collections::BTreeMap::new(),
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

#[test]
fn python_lossless_roundtrip_preserves_top_level_statements_init_blocks_and_main_guard() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("utils.py"),
        "def format_banner(msg: str) -> str:\n    return f\"[banner] {msg}\"\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("cli.py"),
        r#""""CLI entrypoint.
Supports UTF-8: 日本語 🚀
"""

import logging
from utils import format_banner

EVENTS: list[str] = []

# Boot initialization call
logging.basicConfig(level=logging.INFO)

EVENTS.extend([
    "boot",
    "ready",
])

try:
    STATUS = "ok"
except RuntimeError:
    STATUS = "err"
finally:
    EVENTS.append(STATUS)

def run_task(name: str) -> str:
    return format_banner(name)

def match(val: str) -> str:
    return val.upper()

EVENTS.append(match("ping"))

if len(EVENTS) > 10:
    EVENTS.append("many")
elif len(EVENTS) > 0:
    EVENTS.append("some")
else:
    EVENTS.append("none")

if __name__ == "__main__":
    print(run_task("world"))
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("script_only.py"),
        "import math\n\nprint(math.floor(3.9))\n",
    )
    .unwrap();

    let adapter = PythonLanguageAdapter;
    let ingested = adapter.ingest(dir.path()).unwrap();
    let graph = ingested.graph;

    let projected = adapter.project(&graph).unwrap();
    let cli_code = &projected
        .iter()
        .find(|m| m.module_name == "cli")
        .unwrap()
        .code;
    for expected in [
        "\"\"\"CLI entrypoint.\nSupports UTF-8: 日本語 🚀\n\"\"\"",
        "import logging",
        "from utils import format_banner",
        "# Boot initialization call\nlogging.basicConfig(level=logging.INFO)",
        "EVENTS.extend([\n    \"boot\",\n    \"ready\",\n])",
        "try:\n    STATUS = \"ok\"\nexcept RuntimeError:\n    STATUS = \"err\"\nfinally:\n    EVENTS.append(STATUS)",
        "EVENTS.append(match(\"ping\"))",
        "if len(EVENTS) > 10:\n    EVENTS.append(\"many\")\nelif len(EVENTS) > 0:\n    EVENTS.append(\"some\")\nelse:\n    EVENTS.append(\"none\")",
        "if __name__ == \"__main__\":\n    print(run_task(\"world\"))",
    ] {
        assert!(
            cli_code.contains(expected),
            "missing top-level Python construct `{expected}` in:\n{cli_code}"
        );
    }

    let init_pos = cli_code.find("logging.basicConfig").unwrap();
    let def_pos = cli_code.find("def run_task(").unwrap();
    let main_pos = cli_code.find("if __name__ == \"__main__\":").unwrap();
    assert!(init_pos < def_pos && def_pos < main_pos, "{cli_code}");

    let script_only_code = &projected
        .iter()
        .find(|m| m.module_name == "script_only")
        .unwrap()
        .code;
    assert!(script_only_code.contains("import math"), "{script_only_code}");
    assert!(
        script_only_code.contains("print(math.floor(3.9))"),
        "{script_only_code}"
    );

    let run_task_id = graph
        .find_by_module_and_name("cli", "run_task")
        .unwrap()
        .id
        .clone();
    let edit = adapter
        .bind_edit(
            &graph,
            &LanguageBindRequest {
                module: "cli".to_string(),
                target_node_id: Some(run_task_id.clone()),
                code: "def run_task(name: str) -> str:\n    return format_banner(f\"hi:{name}\")\n"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let mutated = apply_patch_set(
        &graph,
        &[
            make_patch("p_py_edit_decl", "agent-a", edit.assumes, edit.ops),
            make_patch(
                "p_py_ren_decl",
                "agent-b",
                vec![],
                vec![GraphOp::RenameSymbol {
                    node_id: run_task_id,
                    new_name: "execute_task".to_string(),
                }],
            ),
        ],
    );
    assert!(mutated.structural_conflicts.is_empty());
    assert!(mutated.causal_conflicts.is_empty());

    let after_proj = adapter.project(&mutated.graph).unwrap();
    let cli_after = &after_proj
        .iter()
        .find(|m| m.module_name == "cli")
        .unwrap()
        .code;
    assert!(
        cli_after.contains("def execute_task(name: str) -> str:"),
        "{cli_after}"
    );
    assert!(
        cli_after.contains("if __name__ == \"__main__\":\n    print(execute_task(\"world\"))"),
        "expected rename propagation into __main__ guard:\n{cli_after}"
    );
    assert!(
        cli_after.contains("logging.basicConfig(level=logging.INFO)"),
        "{cli_after}"
    );

    let ver = adapter
        .verify(
            &mutated.graph,
            &[Witness {
                id: "w_py_top_level_stmts".to_string(),
                description: "top-level statements and renamed declaration execute cleanly"
                    .to_string(),
                target_nodes: vec![],
                code: "assert execute_task('ket') == '[banner] hi:ket'\nassert EVENTS == ['boot', 'ready', 'ok', 'PING', 'some']".to_string(),
            }],
        )
        .unwrap();
    assert!(ver.ok, "{ver:?}");
}

#[test]
fn svelte_preserves_import_only_script_blocks_and_script_attributes_across_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("Layout.svelte"),
        r#"<script>
import Header from "./Header.svelte";
import { Footer } from "$lib/components";
</script>

<Header />
<main><slot /></main>
<Footer />

<style>
  main { padding: 1rem; }
</style>
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("TypedPage.svelte"),
        r#"<script lang="ts">
import Child from "./Child.svelte";
import type { PageData } from "./types";
import { badge as StatusBadge } from "./ui";
import * as Icons from "lucide-svelte";
</script>

<Child />
<StatusBadge />
"#,
    )
    .unwrap();
    fs::write(
        dir.path().join("ScriptOnly.svelte"),
        "<script lang=\"ts\">\nimport Boot from \"./Boot.svelte\";\n</script>\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("MarkupOnly.svelte"),
        "<div class=\"static\">Hello</div>\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("RemovableDecl.svelte"),
        r#"<script lang="ts">
import Child from "./Child.svelte";

export function helper(): number {
  return 1;
}
</script>

<Child />
"#,
    )
    .unwrap();

    let adapter = SvelteLanguageAdapter;
    let ingested = adapter.ingest(dir.path()).unwrap();
    let projected = adapter.project(&ingested.graph).unwrap();

    let layout = projected
        .iter()
        .find(|m| m.file_path.as_deref() == Some("Layout.svelte"))
        .unwrap();
    assert!(layout.code.starts_with("<script>\n"), "{}", layout.code);
    assert!(
        layout
            .code
            .contains("import Header from \"./Header.svelte\";"),
        "{}",
        layout.code
    );
    assert!(
        layout
            .code
            .contains("import { Footer } from \"$lib/components\";"),
        "{}",
        layout.code
    );
    assert!(layout.code.contains("</script>"), "{}", layout.code);
    assert!(layout.code.contains("<Header />"), "{}", layout.code);
    assert!(layout.code.contains("<style>"), "{}", layout.code);

    let typed = projected
        .iter()
        .find(|m| m.file_path.as_deref() == Some("TypedPage.svelte"))
        .unwrap();
    assert!(
        typed.code.starts_with("<script lang=\"ts\">\n"),
        "{}",
        typed.code
    );
    assert!(
        typed
            .code
            .contains("import Child from \"./Child.svelte\";"),
        "{}",
        typed.code
    );
    assert!(
        typed
            .code
            .contains("import type { PageData } from \"./types\";"),
        "{}",
        typed.code
    );
    assert!(
        typed
            .code
            .contains("import { badge as StatusBadge } from \"./ui\";"),
        "{}",
        typed.code
    );
    assert!(
        typed
            .code
            .contains("import * as Icons from \"lucide-svelte\";"),
        "{}",
        typed.code
    );
    assert!(typed.code.contains("<Child />"), "{}", typed.code);

    let script_only = projected
        .iter()
        .find(|m| m.file_path.as_deref() == Some("ScriptOnly.svelte"))
        .unwrap();
    assert!(
        script_only.code.starts_with("<script lang=\"ts\">\n"),
        "{}",
        script_only.code
    );
    assert!(
        script_only
            .code
            .contains("import Boot from \"./Boot.svelte\";"),
        "{}",
        script_only.code
    );

    let markup_only = projected
        .iter()
        .find(|m| m.file_path.as_deref() == Some("MarkupOnly.svelte"))
        .unwrap();
    assert!(
        !markup_only.code.contains("<script"),
        "markup-only Svelte component must not emit empty <script>:\n{}",
        markup_only.code
    );
    assert!(
        markup_only.code.contains("<div class=\"static\">Hello</div>"),
        "{}",
        markup_only.code
    );

    let helper_id = ingested
        .graph
        .nodes
        .values()
        .find(|n| n.language == "svelte" && n.name == "helper")
        .unwrap()
        .id
        .clone();
    let after_remove = apply_patch_set(
        &ingested.graph,
        &[make_patch(
            "p_rm_sv_decl",
            "agent-ui",
            vec![],
            vec![GraphOp::RemoveNode { node_id: helper_id }],
        )],
    );
    let removable_proj = adapter
        .project(&after_remove.graph)
        .unwrap()
        .into_iter()
        .find(|m| m.file_path.as_deref() == Some("RemovableDecl.svelte"))
        .unwrap();
    assert!(
        removable_proj.code.starts_with("<script lang=\"ts\">\n")
            && removable_proj
                .code
                .contains("import Child from \"./Child.svelte\";")
            && removable_proj.code.contains("<Child />"),
        "removing declarations must preserve module-level Svelte imports:\n{}",
        removable_proj.code
    );

    let exported = tempfile::tempdir().unwrap();
    adapter
        .export_to_dir(&ingested.graph, exported.path())
        .unwrap();
    let reingested = adapter.ingest(exported.path()).unwrap();
    let reprojected = adapter.project(&reingested.graph).unwrap();
    for orig in &projected {
        let again = reprojected
            .iter()
            .find(|m| m.file_path == orig.file_path)
            .unwrap();
        assert_eq!(
            again.code, orig.code,
            "Svelte round-trip mismatch for {:?}",
            orig.file_path
        );
    }
}

#[test]
fn ts_and_rust_unchanged_roundtrip_preserves_exact_bytes_without_live_source() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("ts")).unwrap();
    fs::create_dir_all(root.join("rs/src")).unwrap();

    let ts_util = "/* Copyright header */\n\nexport const BASE = 10;\n\nexport function helper(n: number): number {\n  return n + BASE;\n}\n\nexport function unusedExport(): number {\n  return 0;\n}\n";
    let ts_main = "/*\n * License header before imports\n */\n\nimport {\n  helper as runHelper,\n  unusedExport,\n} from './util';\nimport type { ExternalType } from '@acme/pkg';\n\nexport const Token = { id: 1 } as const;\n\nconst lazyRef = () => lateConst;\nconst lateConst = 42;\n\nexport type Token = typeof Token;\n\n/** Doc comment */\nexport function compute(v: number): number {\n  return runHelper(v) + lazyRef();\n}\n/* trailing EOF comment */\n";
    let ts_crlf = "import { helper } from './util';\r\n\r\nexport function crlfFn(x: number): number {\r\n  return helper(x);\r\n}\r\n";
    let ts_no_nl = "export const NO_NEWLINE = 7;";
    let ts_comments_only = "/* only comments and imports */\nimport type { Missing } from '@acme/empty';\n";

    let rs_lib = "// Leading comment before inner attr\n#![allow(dead_code)]\n//! Module doc line 1\n//!\n//! Module doc line 2\n\nmod sub;\n\npub use sub::compute;\n";
    let rs_sub = "use std::fmt;\n\n#[cfg(not(test))]\nuse std::collections::BTreeMap;\n\nuse crate::util::{\n    add_base as plus_base,\n    unused_helper,\n};\nuse crate::missing_mod::ExternalStub;\n\npub struct Boxed(pub i64);\n\nimpl Boxed {\n    #![allow(unused)]\n    pub fn value(&self) -> i64 {\n        self.0\n    }\n}\n\npub fn compute(x: i64) -> i64 {\n    plus_base(x)\n}\n/* trailing rust EOF comment */\n";
    let rs_util = "pub const BASE: i64 = 5;\r\n\r\npub fn add_base(x: i64) -> i64 {\r\n    x + BASE\r\n}\r\n\r\npub fn unused_helper() -> i64 {\r\n    0\r\n}";

    let expected: Vec<(&str, Vec<u8>)> = vec![
        ("ts/util.ts", ts_util.as_bytes().to_vec()),
        ("ts/main.ts", ts_main.as_bytes().to_vec()),
        ("ts/crlf.ts", ts_crlf.as_bytes().to_vec()),
        ("ts/no_nl.ts", ts_no_nl.as_bytes().to_vec()),
        ("ts/comments_only.ts", ts_comments_only.as_bytes().to_vec()),
        ("rs/src/lib.rs", rs_lib.as_bytes().to_vec()),
        ("rs/src/sub.rs", rs_sub.as_bytes().to_vec()),
        ("rs/src/util.rs", rs_util.as_bytes().to_vec()),
    ];
    for (rel, bytes) in &expected {
        fs::write(root.join(rel), bytes).unwrap();
    }

    let reg = ket_lang::create_default_language_registry();
    let ingested = reg.ingest_polyglot_repo(root).unwrap();
    let serialized = serde_json::to_string(&ingested.graph).unwrap();
    drop(dir);

    let persisted_graph: ket_core::SemanticGraph = serde_json::from_str(&serialized).unwrap();
    assert_eq!(
        persisted_graph.merkle_root_hex(),
        ingested.graph.merkle_root_hex()
    );

    let out = tempfile::tempdir().unwrap();
    reg.export_polyglot_graph(&persisted_graph, out.path())
        .unwrap();

    for (rel, bytes) in &expected {
        let actual = fs::read(out.path().join(rel)).unwrap();
        assert_eq!(
            actual,
            *bytes,
            "byte-for-byte mismatch for {rel}:\nexpected:\n{}\nactual:\n{}",
            String::from_utf8_lossy(bytes),
            String::from_utf8_lossy(&actual)
        );
    }
}

#[test]
fn ts_and_rust_edits_and_dependency_changes_project_without_stale_source() {
    let ts_dir = tempfile::tempdir().unwrap();
    fs::write(
        ts_dir.path().join("util.ts"),
        "export function helper(n: number): number {\n  return n + 1;\n}\nexport function unusedDep(): number {\n  return 0;\n}\n",
    )
    .unwrap();
    fs::write(
        ts_dir.path().join("extra.ts"),
        "export function extra(n: number): number {\n  return n * 2;\n}\n",
    )
    .unwrap();
    fs::write(
        ts_dir.path().join("app.ts"),
        "/* header */\n\nimport { helper, unusedDep } from './util';\n\nexport function run(x: number): number {\n  return helper(x);\n}\n",
    )
    .unwrap();

    let ts = TypeScriptLanguageAdapter;
    let base_ts = ts.ingest(ts_dir.path()).unwrap().graph;
    let run_id = base_ts.find_by_module_and_name("app", "run").unwrap().id.clone();
    let helper_id = base_ts
        .find_by_module_and_name("util", "helper")
        .unwrap()
        .id
        .clone();
    let unused_id = base_ts
        .find_by_module_and_name("util", "unusedDep")
        .unwrap()
        .id
        .clone();

    let in_place = ts
        .bind_edit(
            &base_ts,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: Some(run_id.clone()),
                code: "export function run(x: number): number {\n  return helper(x) + 10;\n}"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let edited_ts = apply_patch_set(
        &base_ts,
        &[make_patch("p_ts_body", "agent", in_place.assumes, in_place.ops)],
    )
    .graph;
    let app_after_body = ts
        .project(&edited_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_after_body,
        "/* header */\n\nimport { helper, unusedDep } from './util';\n\nexport function run(x: number): number {\n  return helper(x) + 10;\n}\n"
    );

    let add_dep = ts
        .bind_edit(
            &base_ts,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: Some(run_id.clone()),
                code: "export function run(x: number): number {\n  return helper(x) + extra(x);\n}"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let added_dep_ts = apply_patch_set(
        &base_ts,
        &[make_patch("p_ts_add_dep", "agent", add_dep.assumes, add_dep.ops)],
    )
    .graph;
    let app_after_add_dep = ts
        .project(&added_dep_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        app_after_add_dep.contains("import { extra } from \"./extra.ts\";")
            && app_after_add_dep.contains("import { helper } from \"./util.ts\";")
            && app_after_add_dep.contains("return helper(x) + extra(x);"),
        "expected new cross-module import after edit:\n{app_after_add_dep}"
    );

    let remove_dep = ts
        .bind_edit(
            &base_ts,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: Some(run_id.clone()),
                code: "export function run(x: number): number {\n  return x + 1;\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let removed_dep_ts = apply_patch_set(
        &base_ts,
        &[make_patch(
            "p_ts_rm_dep",
            "agent",
            remove_dep.assumes,
            remove_dep.ops,
        )],
    )
    .graph;
    let app_after_rm_dep = ts
        .project(&removed_dep_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        !app_after_rm_dep.contains("helper") && app_after_rm_dep.contains("return x + 1;"),
        "expected stale import dropped after removing dependency:\n{app_after_rm_dep}"
    );

    let renamed_dep_ts = apply_patch_set(
        &base_ts,
        &[make_patch(
            "p_ts_ren_dep",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: helper_id.clone(),
                new_name: "computeHelper".to_string(),
            }],
        )],
    )
    .graph;
    let app_after_ren_dep = ts
        .project(&renamed_dep_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        app_after_ren_dep.contains("import { computeHelper } from \"./util.ts\";")
            && app_after_ren_dep.contains("return computeHelper(x);")
            && !app_after_ren_dep.contains("import { helper"),
        "expected caller import updated after target rename:\n{app_after_ren_dep}"
    );

    let moved_dep_ts = apply_patch_set(
        &base_ts,
        &[make_patch(
            "p_ts_mv_dep",
            "agent",
            vec![],
            vec![GraphOp::MoveNode {
                node_id: helper_id,
                target_module: "extra".to_string(),
                target_file_path: Some("extra.ts".to_string()),
            }],
        )],
    )
    .graph;
    let app_after_mv_dep = ts
        .project(&moved_dep_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        app_after_mv_dep.contains("import { helper } from \"./extra.ts\";")
            && !app_after_mv_dep.contains("./util"),
        "expected caller import updated after target move:\n{app_after_mv_dep}"
    );

    let removed_unused_ts = apply_patch_set(
        &base_ts,
        &[make_patch(
            "p_ts_rm_unused",
            "agent",
            vec![],
            vec![GraphOp::RemoveNode { node_id: unused_id }],
        )],
    )
    .graph;
    let app_after_rm_unused = ts
        .project(&removed_unused_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        !app_after_rm_unused.contains("unusedDep"),
        "expected deleted unused import invalidated:\n{app_after_rm_unused}"
    );

    let mut new_proj = base_ts.get_node(&run_id).unwrap().projection();
    new_proj.leading_trivia = Some("/* updated trivia */".to_string());
    let set_proj_ts = apply_patch_set(
        &base_ts,
        &[make_patch(
            "p_ts_proj",
            "agent",
            vec![],
            vec![GraphOp::SetProjection {
                node_id: run_id,
                projection: new_proj,
            }],
        )],
    )
    .graph;
    let app_after_proj = ts
        .project(&set_proj_ts)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        app_after_proj.contains("/* updated trivia */"),
        "expected SetProjection metadata update to project:\n{app_after_proj}"
    );

    let rs_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(rs_dir.path().join("src")).unwrap();
    fs::write(
        rs_dir.path().join("src/util.rs"),
        "pub fn helper(n: i64) -> i64 {\n    n + 1\n}\n",
    )
    .unwrap();
    fs::write(
        rs_dir.path().join("src/extra.rs"),
        "pub fn extra(n: i64) -> i64 {\n    n * 2\n}\n",
    )
    .unwrap();
    fs::write(
        rs_dir.path().join("src/app.rs"),
        "// Rust file header\n\nuse crate::util::helper;\n\npub fn run(x: i64) -> i64 {\n    helper(x)\n}\n",
    )
    .unwrap();

    let rs = RustLanguageAdapter;
    let rust_base = rs.ingest(&rs_dir.path().join("src")).unwrap().graph;
    let rs_run_id = rust_base
        .find_by_module_and_name("app", "run")
        .unwrap()
        .id
        .clone();
    let rs_helper_id = rust_base
        .find_by_module_and_name("util", "helper")
        .unwrap()
        .id
        .clone();

    let rs_edit = rs
        .bind_edit(
            &rust_base,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: Some(rs_run_id.clone()),
                code: "pub fn run(x: i64) -> i64 {\n    helper(x) + 10\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let rust_edited = apply_patch_set(
        &rust_base,
        &[make_patch("p_rs_body", "agent", rs_edit.assumes, rs_edit.ops)],
    )
    .graph;
    let rs_app_body = rs
        .project(&rust_edited)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        rs_app_body,
        "// Rust file header\n\nuse crate::util::helper;\n\npub fn run(x: i64) -> i64 {\n    helper(x) + 10\n}\n"
    );

    let rs_add_dep = rs
        .bind_edit(
            &rust_base,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: Some(rs_run_id),
                code: "pub fn run(x: i64) -> i64 {\n    helper(x) + extra(x)\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let rust_added_dep = apply_patch_set(
        &rust_base,
        &[make_patch(
            "p_rs_add_dep",
            "agent",
            rs_add_dep.assumes,
            rs_add_dep.ops,
        )],
    )
    .graph;
    let rs_app_add_dep = rs
        .project(&rust_added_dep)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        rs_app_add_dep.contains("use crate::extra::extra;")
            && rs_app_add_dep.contains("use crate::util::helper;")
            && rs_app_add_dep.contains("helper(x) + extra(x)"),
        "expected Rust new dependency import to project:\n{rs_app_add_dep}"
    );

    let rust_renamed_dep = apply_patch_set(
        &rust_base,
        &[make_patch(
            "p_rs_ren_dep",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: rs_helper_id,
                new_name: "compute_helper".to_string(),
            }],
        )],
    )
    .graph;
    let rs_app_ren_dep = rs
        .project(&rust_renamed_dep)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        rs_app_ren_dep.contains("use crate::util::compute_helper;")
            && rs_app_ren_dep.contains("compute_helper(x)")
            && !rs_app_ren_dep.contains("use crate::util::helper;"),
        "expected Rust caller import updated after target rename:\n{rs_app_ren_dep}"
    );
}
