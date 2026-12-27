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

    // Ordering must be preserved: init call before def run_task before if __name__ == "__main__"
    let init_pos = cli_code.find("logging.basicConfig").unwrap();
    let def_pos = cli_code.find("def run_task(").unwrap();
    let main_pos = cli_code.find("if __name__ == \"__main__\":").unwrap();
    assert!(init_pos < def_pos && def_pos < main_pos, "{cli_code}");

    // Statement-only Python file must also round-trip with its imports intact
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

    // Semantic editing and renaming of declarations must preserve surrounding top-level statements
    // AND propagate renames into `if __name__ == "__main__":`.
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

    // Verify syntax and runtime behavior with Python interpreter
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

    // Removing the only declaration in a Svelte component must still preserve its script imports.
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

    // Round-trip stability: export -> re-ingest -> re-project must be identical.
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
