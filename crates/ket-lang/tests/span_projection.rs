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
use std::collections::{BTreeMap, BTreeSet};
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
    assert_eq!(
        app_after_add_dep,
        "/* header */\n\nimport { helper, unusedDep } from './util';\nimport { extra } from './extra';\n\nexport function run(x: number): number {\n  return helper(x) + extra(x);\n}\n"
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
    assert_eq!(
        app_after_rm_dep,
        "/* header */\n\nimport { unusedDep } from './util';\n\nexport function run(x: number): number {\n  return x + 1;\n}\n"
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
    assert_eq!(
        app_after_ren_dep,
        "/* header */\n\nimport { computeHelper, unusedDep } from './util';\n\nexport function run(x: number): number {\n  return computeHelper(x);\n}\n"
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
    assert_eq!(
        app_after_mv_dep,
        "/* header */\n\nimport { unusedDep } from './util';\nimport { helper } from './extra';\n\nexport function run(x: number): number {\n  return helper(x);\n}\n"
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
    assert_eq!(
        app_after_rm_unused,
        "/* header */\n\nimport { helper } from './util';\n\nexport function run(x: number): number {\n  return helper(x);\n}\n"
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
    assert_eq!(
        rs_app_add_dep,
        "// Rust file header\n\nuse crate::util::helper;\nuse crate::extra::extra;\n\npub fn run(x: i64) -> i64 {\n    helper(x) + extra(x)\n}\n"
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
    assert_eq!(
        rs_app_ren_dep,
        "// Rust file header\n\nuse crate::util::compute_helper;\n\npub fn run(x: i64) -> i64 {\n    compute_helper(x)\n}\n"
    );
}

#[test]
fn rust_incremental_projection_exact_bytes_add_remove_first_rename_move_crlf_and_verify() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();

    let util_src = "// Utility header\r\n\r\npub const BASE: i64 = 5;\r\n\r\n/// Adds base offset\r\npub fn add_base(x: i64) -> i64 {\r\n    x   +   BASE\r\n}\r\n\r\npub fn scale_up(x: i64) -> i64 {\r\n    x * 3\r\n}\r\n";
    let extra_src = "// Extra helpers\n\npub fn bonus(x: i64) -> i64 {\n    x + 10\n}\n/* extra EOF */\n";
    let app_src = "// App copyright header\n#![allow(dead_code)]\n//! App module docs\n\nuse crate::util::{\n    add_base as plus_base,\n    scale_up,\n};\n\n/// First function doc\n#[inline]\npub fn first(x: i64) -> i64 {\n    plus_base(x)\n}\n\n/// Second function doc\npub fn second(x: i64) -> i64 {\n    scale_up(x)\n}\n/* app EOF */\n";
    let qual_src = "// Qualified caller\n\npub fn run_qual(x: i64) -> i64 {\n    crate::util::scale_up(x)\n}\n";

    fs::write(dir.path().join("src/util.rs"), util_src).unwrap();
    fs::write(dir.path().join("src/extra.rs"), extra_src).unwrap();
    fs::write(dir.path().join("src/app.rs"), app_src).unwrap();
    fs::write(dir.path().join("src/qual.rs"), qual_src).unwrap();

    let rs = RustLanguageAdapter;
    let base = rs.ingest(&dir.path().join("src")).unwrap().graph;

    let add_fn = rs
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: None,
                code: "/// Newly added\npub fn third(x: i64) -> i64 {\n    x + 1\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let with_added = apply_patch_set(
        &base,
        &[make_patch("p_rs_add_fn", "agent", add_fn.assumes, add_fn.ops)],
    )
    .graph;
    let app_after_add = rs
        .project(&with_added)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_after_add,
        "// App copyright header\n#![allow(dead_code)]\n//! App module docs\n\nuse crate::util::{\n    add_base as plus_base,\n    scale_up,\n};\n\n/// First function doc\n#[inline]\npub fn first(x: i64) -> i64 {\n    plus_base(x)\n}\n\n/// Second function doc\npub fn second(x: i64) -> i64 {\n    scale_up(x)\n}\n\n/// Newly added\npub fn third(x: i64) -> i64 {\n    x + 1\n}\n/* app EOF */\n"
    );

    let first_id = with_added
        .find_by_module_and_name("app", "first")
        .unwrap()
        .id
        .clone();
    let after_rm_first = apply_patch_set(
        &with_added,
        &[make_patch(
            "p_rs_rm_first",
            "agent",
            vec![],
            vec![GraphOp::RemoveNode { node_id: first_id }],
        )],
    )
    .graph;
    let app_after_rm_first = rs
        .project(&after_rm_first)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_after_rm_first,
        "// App copyright header\n#![allow(dead_code)]\n//! App module docs\n\nuse crate::util::{\n    scale_up,\n};\n\n/// Second function doc\npub fn second(x: i64) -> i64 {\n    scale_up(x)\n}\n\n/// Newly added\npub fn third(x: i64) -> i64 {\n    x + 1\n}\n/* app EOF */\n"
    );

    let add_base_id = base
        .find_by_module_and_name("util", "add_base")
        .unwrap()
        .id
        .clone();
    let scale_up_id = base
        .find_by_module_and_name("util", "scale_up")
        .unwrap()
        .id
        .clone();

    let renamed_alias = apply_patch_set(
        &base,
        &[make_patch(
            "p_rs_ren_alias",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: add_base_id,
                new_name: "sum_base".to_string(),
            }],
        )],
    )
    .graph;
    let proj_ren = rs.project(&renamed_alias).unwrap();
    let app_after_alias_ren = &proj_ren
        .iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_after_alias_ren,
        "// App copyright header\n#![allow(dead_code)]\n//! App module docs\n\nuse crate::util::{\n    sum_base as plus_base,\n    scale_up,\n};\n\n/// First function doc\n#[inline]\npub fn first(x: i64) -> i64 {\n    plus_base(x)\n}\n\n/// Second function doc\npub fn second(x: i64) -> i64 {\n    scale_up(x)\n}\n/* app EOF */\n"
    );
    let util_after_ren = &proj_ren
        .iter()
        .find(|m| m.module_name == "util")
        .unwrap()
        .code;
    assert_eq!(
        util_after_ren,
        "// Utility header\r\n\r\npub const BASE: i64 = 5;\r\n\r\n/// Adds base offset\r\npub fn sum_base(x: i64) -> i64 {\r\n    x   +   BASE\r\n}\r\n\r\npub fn scale_up(x: i64) -> i64 {\r\n    x * 3\r\n}\r\n"
    );

    let moved_and_renamed = apply_patch_set(
        &renamed_alias,
        &[make_patch(
            "p_rs_move_scale",
            "agent",
            vec![],
            vec![
                GraphOp::MoveNode {
                    node_id: scale_up_id.clone(),
                    target_module: "extra".to_string(),
                    target_file_path: Some("extra.rs".to_string()),
                },
                GraphOp::RenameSymbol {
                    node_id: scale_up_id,
                    new_name: "triple_val".to_string(),
                },
            ],
        )],
    )
    .graph;
    let proj_mv = rs.project(&moved_and_renamed).unwrap();
    let util_after_mv = &proj_mv.iter().find(|m| m.module_name == "util").unwrap().code;
    let extra_after_mv = &proj_mv.iter().find(|m| m.module_name == "extra").unwrap().code;
    let app_after_mv = &proj_mv.iter().find(|m| m.module_name == "app").unwrap().code;
    let qual_after_mv = &proj_mv.iter().find(|m| m.module_name == "qual").unwrap().code;

    assert_eq!(
        util_after_mv,
        "// Utility header\r\n\r\npub const BASE: i64 = 5;\r\n\r\n/// Adds base offset\r\npub fn sum_base(x: i64) -> i64 {\r\n    x   +   BASE\r\n}\r\n"
    );
    assert_eq!(
        extra_after_mv,
        "// Extra helpers\n\npub fn bonus(x: i64) -> i64 {\n    x + 10\n}\n\npub fn triple_val(x: i64) -> i64 {\n    x * 3\n}\n/* extra EOF */\n"
    );
    assert_eq!(
        app_after_mv,
        "// App copyright header\n#![allow(dead_code)]\n//! App module docs\n\nuse crate::util::{\n    sum_base as plus_base,\n};\nuse crate::extra::triple_val;\n\n/// First function doc\n#[inline]\npub fn first(x: i64) -> i64 {\n    plus_base(x)\n}\n\n/// Second function doc\npub fn second(x: i64) -> i64 {\n    triple_val(x)\n}\n/* app EOF */\n"
    );
    assert_eq!(
        qual_after_mv,
        "// Qualified caller\n\npub fn run_qual(x: i64) -> i64 {\n    crate::extra::triple_val(x)\n}\n"
    );

    let add_crlf_fn = rs
        .bind_edit(
            &moved_and_renamed,
            &LanguageBindRequest {
                module: "util".to_string(),
                target_node_id: None,
                code: "pub fn minus_base(x: i64) -> i64 {\n    x - BASE\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let with_crlf_fn = apply_patch_set(
        &moved_and_renamed,
        &[make_patch(
            "p_rs_add_crlf",
            "agent",
            add_crlf_fn.assumes,
            add_crlf_fn.ops,
        )],
    )
    .graph;
    let util_with_crlf_fn = rs
        .project(&with_crlf_fn)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "util")
        .unwrap()
        .code;
    assert_eq!(
        util_with_crlf_fn,
        "// Utility header\r\n\r\npub const BASE: i64 = 5;\r\n\r\n/// Adds base offset\r\npub fn sum_base(x: i64) -> i64 {\r\n    x   +   BASE\r\n}\r\n\r\npub fn minus_base(x: i64) -> i64 {\r\n    x - BASE\r\n}\r\n"
    );

    let collision_rename = apply_patch_set(
        &base,
        &[make_patch(
            "p_rs_collide",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: base
                    .find_by_module_and_name("util", "scale_up")
                    .unwrap()
                    .id
                    .clone(),
                new_name: "second".to_string(),
            }],
        )],
    )
    .graph;
    let app_collide = rs
        .project(&collision_rename)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_collide,
        "// App copyright header\n#![allow(dead_code)]\n//! App module docs\n\nuse crate::util::{\n    add_base as plus_base,\n    second as scale_up,\n};\n\n/// First function doc\n#[inline]\npub fn first(x: i64) -> i64 {\n    plus_base(x)\n}\n\n/// Second function doc\npub fn second(x: i64) -> i64 {\n    scale_up(x)\n}\n/* app EOF */\n"
    );

    let ver = rs
        .verify(
            &with_crlf_fn,
            &[Witness {
                id: "w_rs_inc".to_string(),
                description: "incrementally projected Rust crate compiles and passes witnesses"
                    .to_string(),
                target_nodes: vec![],
                code: "assert_eq!(first(10), 15);\nassert_eq!(second(4), 12);\nassert_eq!(run_qual(4), 12);\nassert_eq!(minus_base(9), 4);"
                    .to_string(),
            }],
        )
        .unwrap();
    assert!(ver.ok, "{ver:?}");

    let ver_collide = rs
        .verify(
            &collision_rename,
            &[Witness {
                id: "w_rs_collide".to_string(),
                description: "collision-avoiding import alias compiles and runs".to_string(),
                target_nodes: vec![],
                code: "assert_eq!(crate::app::second(4), 12);".to_string(),
            }],
        )
        .unwrap();
    assert!(ver_collide.ok, "{ver_collide:?}");
}

#[test]
fn ts_incremental_projection_exact_bytes_add_remove_first_rename_move_crlf_and_verify() {
    let dir = tempfile::tempdir().unwrap();

    let util_src = "/* Util copyright */\r\n\r\nexport function helper(n: number): number {\r\n  return   n + 1;\r\n}\r\n\r\nexport function formatVal(n: number): string {\r\n  return `#${n}`;\r\n}\r\n\r\nexport function extraUtil(n: number): number {\r\n  return n * 4;\r\n}\r\n";
    let extra_src = "/* Extra header */\n\nexport function bonus(n: number): number {\n  return n + 10;\n}\n/* extra EOF */\n";
    let polyfill_src = "export const POLYFILLED = true;\n";
    let app_src = "/* App license */\n\"use client\";\n\nimport {\n  helper as runHelper,\n  formatVal,\n} from './util.ts';\nimport './polyfill.ts';\n\n/** First export doc */\nexport function first(x: number): number {\n  return runHelper(x);\n}\n\n/** Second export doc */\nexport function second(x: number): string {\n  return formatVal(x);\n}\n/* app EOF */\n";

    fs::write(dir.path().join("util.ts"), util_src).unwrap();
    fs::write(dir.path().join("extra.ts"), extra_src).unwrap();
    fs::write(dir.path().join("polyfill.ts"), polyfill_src).unwrap();
    fs::write(dir.path().join("app.ts"), app_src).unwrap();

    let ts = TypeScriptLanguageAdapter;
    let base = ts.ingest(dir.path()).unwrap().graph;

    let add_fn = ts
        .bind_edit(
            &base,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: None,
                code: "/** Third export */\nexport function third(x: number): number {\n  return extraUtil(x);\n}"
                    .to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let with_added = apply_patch_set(
        &base,
        &[make_patch("p_ts_add_fn", "agent", add_fn.assumes, add_fn.ops)],
    )
    .graph;
    let app_after_add = ts
        .project(&with_added)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_after_add,
        "/* App license */\n\"use client\";\n\nimport {\n  helper as runHelper,\n  formatVal,\n  extraUtil,\n} from './util.ts';\nimport './polyfill.ts';\n\n/** First export doc */\nexport function first(x: number): number {\n  return runHelper(x);\n}\n\n/** Second export doc */\nexport function second(x: number): string {\n  return formatVal(x);\n}\n\n/** Third export */\nexport function third(x: number): number {\n  return extraUtil(x);\n}\n/* app EOF */\n"
    );

    let first_id = with_added
        .find_by_module_and_name("app", "first")
        .unwrap()
        .id
        .clone();
    let after_rm_first = apply_patch_set(
        &with_added,
        &[make_patch(
            "p_ts_rm_first",
            "agent",
            vec![],
            vec![GraphOp::RemoveNode { node_id: first_id }],
        )],
    )
    .graph;
    let app_after_rm_first = ts
        .project(&after_rm_first)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_after_rm_first,
        "/* App license */\n\"use client\";\n\nimport {\n  formatVal,\n  extraUtil,\n} from './util.ts';\nimport './polyfill.ts';\n\n/** Second export doc */\nexport function second(x: number): string {\n  return formatVal(x);\n}\n\n/** Third export */\nexport function third(x: number): number {\n  return extraUtil(x);\n}\n/* app EOF */\n"
    );

    let helper_id = base
        .find_by_module_and_name("util", "helper")
        .unwrap()
        .id
        .clone();
    let fmt_id = base
        .find_by_module_and_name("util", "formatVal")
        .unwrap()
        .id
        .clone();

    let renamed_alias = apply_patch_set(
        &base,
        &[make_patch(
            "p_ts_ren_alias",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: helper_id,
                new_name: "computeHelper".to_string(),
            }],
        )],
    )
    .graph;
    let proj_ren = ts.project(&renamed_alias).unwrap();
    assert_eq!(
        proj_ren.iter().find(|m| m.module_name == "app").unwrap().code,
        "/* App license */\n\"use client\";\n\nimport {\n  computeHelper as runHelper,\n  formatVal,\n} from './util.ts';\nimport './polyfill.ts';\n\n/** First export doc */\nexport function first(x: number): number {\n  return runHelper(x);\n}\n\n/** Second export doc */\nexport function second(x: number): string {\n  return formatVal(x);\n}\n/* app EOF */\n"
    );
    assert_eq!(
        proj_ren.iter().find(|m| m.module_name == "util").unwrap().code,
        "/* Util copyright */\r\n\r\nexport function computeHelper(n: number): number {\r\n  return   n + 1;\r\n}\r\n\r\nexport function formatVal(n: number): string {\r\n  return `#${n}`;\r\n}\r\n\r\nexport function extraUtil(n: number): number {\r\n  return n * 4;\r\n}\r\n"
    );

    let moved_and_renamed = apply_patch_set(
        &renamed_alias,
        &[make_patch(
            "p_ts_mv_fmt",
            "agent",
            vec![],
            vec![
                GraphOp::MoveNode {
                    node_id: fmt_id.clone(),
                    target_module: "extra".to_string(),
                    target_file_path: Some("extra.ts".to_string()),
                },
                GraphOp::RenameSymbol {
                    node_id: fmt_id,
                    new_name: "renderTag".to_string(),
                },
            ],
        )],
    )
    .graph;
    let proj_mv = ts.project(&moved_and_renamed).unwrap();
    assert_eq!(
        proj_mv.iter().find(|m| m.module_name == "util").unwrap().code,
        "/* Util copyright */\r\n\r\nexport function computeHelper(n: number): number {\r\n  return   n + 1;\r\n}\r\n\r\nexport function extraUtil(n: number): number {\r\n  return n * 4;\r\n}\r\n"
    );
    assert_eq!(
        proj_mv.iter().find(|m| m.module_name == "extra").unwrap().code,
        "/* Extra header */\n\nexport function bonus(n: number): number {\n  return n + 10;\n}\n\nexport function renderTag(n: number): string {\n  return `#${n}`;\n}\n/* extra EOF */\n"
    );
    assert_eq!(
        proj_mv.iter().find(|m| m.module_name == "app").unwrap().code,
        "/* App license */\n\"use client\";\n\nimport {\n  computeHelper as runHelper,\n} from './util.ts';\nimport { renderTag } from './extra.ts';\nimport './polyfill.ts';\n\n/** First export doc */\nexport function first(x: number): number {\n  return runHelper(x);\n}\n\n/** Second export doc */\nexport function second(x: number): string {\n  return renderTag(x);\n}\n/* app EOF */\n"
    );

    let collision_rename = apply_patch_set(
        &base,
        &[make_patch(
            "p_ts_collide",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: base
                    .find_by_module_and_name("util", "formatVal")
                    .unwrap()
                    .id
                    .clone(),
                new_name: "second".to_string(),
            }],
        )],
    )
    .graph;
    let app_collide = ts
        .project(&collision_rename)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        app_collide,
        "/* App license */\n\"use client\";\n\nimport {\n  helper as runHelper,\n  second as formatVal,\n} from './util.ts';\nimport './polyfill.ts';\n\n/** First export doc */\nexport function first(x: number): number {\n  return runHelper(x);\n}\n\n/** Second export doc */\nexport function second(x: number): string {\n  return formatVal(x);\n}\n/* app EOF */\n"
    );

    let ver = ket_lang::verify_ts_syntax_and_witnesses(
        &moved_and_renamed,
        &[Witness {
            id: "w_ts_inc".to_string(),
            description: "incrementally projected TypeScript modules parse and run".to_string(),
            target_nodes: vec![],
            code: "if (first(5) !== 6 || second(7) !== '#7') { throw new Error('unexpected result'); }"
                .to_string(),
        }],
    )
    .unwrap();
    assert!(ver.ok, "{ver:?}");

    let ver_collide = ket_lang::verify_ts_syntax_and_witnesses(
        &collision_rename,
        &[Witness {
            id: "w_ts_collide".to_string(),
            description: "collision-avoiding TS import alias parses and runs".to_string(),
            target_nodes: vec![],
            code: "if (second(9) !== '#9') { throw new Error('unexpected collide result'); }"
                .to_string(),
        }],
    )
    .unwrap();
    assert!(ver_collide.ok, "{ver_collide:?}");
}

#[test]
fn ts_and_rust_incremental_legacy_fallback_and_repeated_projection_invariants() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();

    fs::write(
        dir.path().join("util.ts"),
        "export function helper(n: number): number {\n  return n + 1;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("app.ts"),
        "/* header */\nimport { helper } from './util.ts';\n\nexport function first(x: number): number {\n  return helper(x);\n}\n\nexport function second(x: number): number {\n  return x * 2;\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/util.rs"),
        "pub fn helper(n: i64) -> i64 {\n    n + 1\n}\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("src/app.rs"),
        "// header\nuse crate::util::helper;\n\npub fn first(x: i64) -> i64 {\n    helper(x)\n}\n\npub fn second(x: i64) -> i64 {\n    x * 2\n}\n",
    )
    .unwrap();

    let ts = TypeScriptLanguageAdapter;
    let rs = RustLanguageAdapter;
    let ts_base = ts.ingest(dir.path()).unwrap().graph;
    let rs_base = rs.ingest(&dir.path().join("src")).unwrap().graph;

    let ts_add = ts
        .bind_edit(
            &ts_base,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: None,
                code: "export function third(x: number): number {\n  return x + 3;\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let ts_mut = apply_patch_set(
        &ts_base,
        &[make_patch("p_ts_rep", "agent", ts_add.assumes, ts_add.ops)],
    )
    .graph;

    let ts_proj_1 = ts.project(&ts_mut).unwrap();
    let ts_proj_2 = ts.project(&ts_mut).unwrap();
    assert_eq!(ts_proj_1, ts_proj_2);

    let reexport_ts = tempfile::tempdir().unwrap();
    ts.export_to_dir(&ts_mut, reexport_ts.path()).unwrap();
    let reingested_ts = ts.ingest(reexport_ts.path()).unwrap().graph;
    let ts_proj_after_reingest = ts.project(&reingested_ts).unwrap();
    for orig in &ts_proj_1 {
        let again = ts_proj_after_reingest
            .iter()
            .find(|m| m.module_name == orig.module_name)
            .unwrap();
        assert_eq!(again.code, orig.code);
    }

    let rs_add = rs
        .bind_edit(
            &rs_base,
            &LanguageBindRequest {
                module: "app".to_string(),
                target_node_id: None,
                code: "pub fn third(x: i64) -> i64 {\n    x + 3\n}".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let rs_mut = apply_patch_set(
        &rs_base,
        &[make_patch("p_rs_rep", "agent", rs_add.assumes, rs_add.ops)],
    )
    .graph;
    let rs_proj_1 = rs.project(&rs_mut).unwrap();
    let rs_proj_2 = rs.project(&rs_mut).unwrap();
    assert_eq!(rs_proj_1, rs_proj_2);

    let rust_export_dir = tempfile::tempdir().unwrap();
    rs.export_to_dir(&rs_mut, rust_export_dir.path()).unwrap();
    let rust_reingested = rs.ingest(rust_export_dir.path()).unwrap().graph;
    let rs_proj_after_reingest = rs.project(&rust_reingested).unwrap();
    for orig in &rs_proj_1 {
        let again = rs_proj_after_reingest
            .iter()
            .find(|m| m.module_name == orig.module_name)
            .unwrap();
        assert_eq!(again.code, orig.code);
    }

    let mut legacy_no_layout_nodes: Vec<ket_core::SemanticNode> =
        ts_mut.nodes.values().cloned().collect();
    for n in &mut legacy_no_layout_nodes {
        n.source_layout = None;
    }
    let legacy_ts_graph = ket_core::SemanticGraph::new(legacy_no_layout_nodes);
    let legacy_ts_code = ts
        .project(&legacy_ts_graph)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        legacy_ts_code.contains("import { helper } from \"./util.ts\";")
            && legacy_ts_code.contains("export function third("),
        "expected legacy no-layout fallback to project validly:\n{legacy_ts_code}"
    );

    let mut legacy_pr321_nodes: Vec<ket_core::SemanticNode> =
        rs_base.nodes.values().cloned().collect();
    for n in &mut legacy_pr321_nodes {
        if let Some(ref mut layout) = n.source_layout {
            if let Some(hdr) = layout.file_header.take() {
                layout.prefix = format!("{hdr}{}", layout.prefix);
            }
            layout.header_sep = None;
            if let Some(suf) = layout.file_suffix.take() {
                layout.suffix = suf.to_string();
            }
            layout.node_projection_digest = None;
            for dep in &mut layout.import_deps {
                dep.local_name = None;
                dep.specifier = None;
            }
        }
    }
    if let Some(last_id) = rs_base
        .get_nodes_by_module("app")
        .into_iter()
        .max_by_key(|n| n.order_rank.unwrap_or(0))
        .map(|n| n.id.clone())
    {
        if let Some(first_suf) = legacy_pr321_nodes
            .iter_mut()
            .find(|n| n.module == "app" && n.source_layout.as_ref().is_some_and(|l| !l.suffix.is_empty()))
            .and_then(|n| n.source_layout.as_mut())
            .map(|l| std::mem::take(&mut l.suffix))
        {
            if let Some(last_node) = legacy_pr321_nodes.iter_mut().find(|n| n.id == last_id) {
                if let Some(ref mut l) = last_node.source_layout {
                    l.suffix = first_suf;
                }
            }
        }
    }
    let legacy_pr321_graph = ket_core::SemanticGraph::new(legacy_pr321_nodes);
    let legacy_pr321_unchanged = rs
        .project(&legacy_pr321_graph)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert_eq!(
        legacy_pr321_unchanged,
        "// header\nuse crate::util::helper;\n\npub fn first(x: i64) -> i64 {\n    helper(x)\n}\n\npub fn second(x: i64) -> i64 {\n    x * 2\n}\n"
    );

    let legacy_pr321_changed = apply_patch_set(
        &legacy_pr321_graph,
        &[make_patch(
            "p_rs_legacy_ren",
            "agent",
            vec![],
            vec![GraphOp::RenameSymbol {
                node_id: rs_base
                    .find_by_module_and_name("util", "helper")
                    .unwrap()
                    .id
                    .clone(),
                new_name: "calc".to_string(),
            }],
        )],
    )
    .graph;
    let legacy_pr321_fallback = rs
        .project(&legacy_pr321_changed)
        .unwrap()
        .into_iter()
        .find(|m| m.module_name == "app")
        .unwrap()
        .code;
    assert!(
        legacy_pr321_fallback.contains("use crate::util::calc;")
            && legacy_pr321_fallback.contains("calc(x)"),
        "expected legacy PR #321 layout to fall back cleanly on import change:\n{legacy_pr321_fallback}"
    );

    let tdz_dir = tempfile::tempdir().unwrap();
    fs::write(
        tdz_dir.path().join("tdz.ts"),
        "/* TDZ fixture */\n\nexport const SEED = 1;\n\nexport const DERIVED = SEED + 1;\n",
    )
    .unwrap();
    let tdz_base = ts.ingest(tdz_dir.path()).unwrap().graph;
    let seed_id = tdz_base
        .find_by_module_and_name("tdz", "SEED")
        .unwrap()
        .id
        .clone();
    let add_const = ts
        .bind_edit(
            &tdz_base,
            &LanguageBindRequest {
                module: "tdz".to_string(),
                target_node_id: None,
                code: "export const OFFSET = 10;".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let with_offset = apply_patch_set(
        &tdz_base,
        &[make_patch("p_ts_tdz_add", "agent", add_const.assumes, add_const.ops)],
    )
    .graph;
    let edit_seed = ts
        .bind_edit(
            &with_offset,
            &LanguageBindRequest {
                module: "tdz".to_string(),
                target_node_id: Some(seed_id),
                code: "export const SEED = OFFSET + 1;".to_string(),
                behavior_tags: vec![],
            },
        )
        .unwrap();
    let tdz_final = apply_patch_set(
        &with_offset,
        &[make_patch("p_ts_tdz_edit", "agent", edit_seed.assumes, edit_seed.ops)],
    )
    .graph;
    let tdz_code = ts.project(&tdz_final).unwrap()[0].code.clone();
    let offset_pos = tdz_code.find("export const OFFSET = 10;").unwrap();
    let seed_pos = tdz_code.find("export const SEED = OFFSET + 1;").unwrap();
    assert!(
        offset_pos < seed_pos,
        "TDZ-dependent const must fall back to topological ordering before consumer:\n{tdz_code}"
    );
}

#[test]
fn colliding_derived_module_names_preserve_distinct_paths_across_language_adapters() {
    let rs_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(rs_dir.path().join("src")).unwrap();
    fs::write(
        rs_dir.path().join("src/foo.rs"),
        "pub fn shared() -> i32 { 1 }\npub fn from_src() -> i32 { 10 }\n",
    )
    .unwrap();
    fs::write(
        rs_dir.path().join("foo.rs"),
        "pub fn shared() -> i32 { 2 }\npub fn from_root() -> i32 { 20 }\n",
    )
    .unwrap();
    fs::write(
        rs_dir.path().join("src/a-b.rs"),
        "pub fn dashed() -> i32 { 3 }\n",
    )
    .unwrap();
    fs::write(
        rs_dir.path().join("src/a_b.rs"),
        "pub fn underscored() -> i32 { 4 }\n",
    )
    .unwrap();

    let rs = RustLanguageAdapter;
    let rs_graph = rs.ingest(rs_dir.path()).unwrap().graph;
    let rs_projected = rs.project(&rs_graph).unwrap();
    let rs_by_path: BTreeMap<String, String> = rs_projected
        .iter()
        .map(|m| (m.file_path.clone().unwrap(), m.code.clone()))
        .collect();
    assert_eq!(rs_by_path.len(), 4, "{rs_by_path:?}");
    assert!(rs_by_path["src/foo.rs"].contains("from_src") && !rs_by_path["src/foo.rs"].contains("from_root"));
    assert!(rs_by_path["foo.rs"].contains("from_root") && !rs_by_path["foo.rs"].contains("from_src"));
    assert!(rs_by_path["src/a-b.rs"].contains("dashed") && !rs_by_path["src/a-b.rs"].contains("underscored"));
    assert!(rs_by_path["src/a_b.rs"].contains("underscored") && !rs_by_path["src/a_b.rs"].contains("dashed"));
    assert!(rs.verify(&rs_graph, &[]).unwrap().ok);

    let root_shared_id = rs_graph
        .nodes
        .values()
        .find(|n| n.file_path.as_deref() == Some("foo.rs") && n.name == "shared")
        .unwrap()
        .id
        .clone();
    let bound_root = rs
        .bind_edit_for_path(
            &rs_graph,
            &LanguageBindRequest {
                module: "foo".to_string(),
                code: "pub fn shared() -> i32 { 99 }\npub fn from_root() -> i32 { 20 }\n".to_string(),
                target_node_id: None,
                behavior_tags: vec![],
            },
            Some("foo.rs"),
        )
        .unwrap();
    assert!(
        bound_root.ops.iter().any(|op| op.target_node_id() == root_shared_id),
        "bind_edit_for_path must target foo.rs's shared node ({root_shared_id}): {:?}",
        bound_root.ops
    );

    let ts_dir = tempfile::tempdir().unwrap();
    fs::write(ts_dir.path().join("foo.ts"), "export function fromPlainTs(): number { return 1; }\n").unwrap();
    fs::write(ts_dir.path().join("foo.tsx"), "export function fromTsx(): number { return 2; }\n").unwrap();
    fs::write(ts_dir.path().join("a.b.ts"), "export function fromDot(): number { return 3; }\n").unwrap();
    fs::write(ts_dir.path().join("a_b.ts"), "export function fromUnder(): number { return 4; }\n").unwrap();

    let ts = TypeScriptLanguageAdapter;
    let ts_graph = ts.ingest(ts_dir.path()).unwrap().graph;
    let ts_by_path: BTreeMap<String, String> = ts
        .project(&ts_graph)
        .unwrap()
        .into_iter()
        .map(|m| (m.file_path.unwrap(), m.code))
        .collect();
    assert_eq!(ts_by_path.len(), 4, "{ts_by_path:?}");
    assert!(ts_by_path["foo.ts"].contains("fromPlainTs") && !ts_by_path["foo.ts"].contains("fromTsx"));
    assert!(ts_by_path["foo.tsx"].contains("fromTsx") && !ts_by_path["foo.tsx"].contains("fromPlainTs"));
    assert!(ts_by_path["a.b.ts"].contains("fromDot") && !ts_by_path["a.b.ts"].contains("fromUnder"));
    assert!(ts_by_path["a_b.ts"].contains("fromUnder") && !ts_by_path["a_b.ts"].contains("fromDot"));
    let ts_stubs = ket_lang::project_contract_stub_modules(&ts_graph, "a_b", "ts").unwrap();
    let ts_stub_paths: BTreeSet<String> = ts_stubs.into_iter().filter_map(|m| m.file_path).collect();
    assert_eq!(
        ts_stub_paths,
        BTreeSet::from(["a.b.d.ts".to_string(), "a_b.d.ts".to_string()])
    );

    let py_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(py_dir.path().join("a")).unwrap();
    fs::write(py_dir.path().join("a/b.py"), "def from_nested():\n    return 1\n").unwrap();
    fs::write(py_dir.path().join("a__b.py"), "def from_flat():\n    return 2\n").unwrap();

    let py = PythonLanguageAdapter;
    let py_graph = py.ingest(py_dir.path()).unwrap().graph;
    let py_by_path: BTreeMap<String, String> = py
        .project(&py_graph)
        .unwrap()
        .into_iter()
        .map(|m| (m.file_path.unwrap(), m.code))
        .collect();
    assert_eq!(py_by_path.len(), 2, "{py_by_path:?}");
    assert!(py_by_path["a/b.py"].contains("from_nested") && !py_by_path["a/b.py"].contains("from_flat"));
    assert!(py_by_path["a__b.py"].contains("from_flat") && !py_by_path["a__b.py"].contains("from_nested"));

    let sv_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(sv_dir.path().join("a")).unwrap();
    fs::write(
        sv_dir.path().join("a/b.svelte"),
        "<script lang=\"ts\">\nexport function nestedFn() { return 1; }\n</script>\n<p>nested</p>\n",
    )
    .unwrap();
    fs::write(
        sv_dir.path().join("a__b.svelte"),
        "<script lang=\"ts\">\nexport function flatFn() { return 2; }\n</script>\n<p>flat</p>\n",
    )
    .unwrap();

    let sv = SvelteLanguageAdapter;
    let sv_graph = sv.ingest(sv_dir.path()).unwrap().graph;
    let sv_by_path: BTreeMap<String, String> = sv
        .project(&sv_graph)
        .unwrap()
        .into_iter()
        .map(|m| (m.file_path.unwrap(), m.code))
        .collect();
    assert_eq!(sv_by_path.len(), 2, "{sv_by_path:?}");
    assert!(sv_by_path["a/b.svelte"].contains("nestedFn") && !sv_by_path["a/b.svelte"].contains("flatFn"));
    assert!(sv_by_path["a__b.svelte"].contains("flatFn") && !sv_by_path["a__b.svelte"].contains("nestedFn"));

    let blood = ket_lang::BloodLanguageAdapter;
    let blood_dir_a = tempfile::tempdir().unwrap();
    fs::create_dir_all(blood_dir_a.path().join("src")).unwrap();
    fs::write(
        blood_dir_a.path().join("src/demo.blood"),
        "namespace demo_a\nfn first() -> u64 { 1 }\n",
    )
    .unwrap();
    let blood_dir_b = tempfile::tempdir().unwrap();
    fs::write(
        blood_dir_b.path().join("demo.blood"),
        "namespace demo_b\nfn second() -> u64 { 2 }\n",
    )
    .unwrap();
    let mut blood_graph = blood.ingest(blood_dir_a.path()).unwrap().graph;
    for node in blood.ingest(blood_dir_b.path()).unwrap().graph.nodes.values() {
        let mut node = node.clone();
        node.id = format!("{}_b", node.id);
        if let Some(ref dir_id) = node.directive {
            node.directive = Some(ket_core::SharedStr::from(format!("{dir_id}_b")));
        }
        blood_graph.upsert_node(node);
    }
    let blood_by_path: BTreeMap<String, String> = blood
        .project(&blood_graph)
        .unwrap()
        .into_iter()
        .map(|m| (m.file_path.unwrap(), m.code))
        .collect();
    assert_eq!(blood_by_path.len(), 2, "{blood_by_path:?}");
    assert!(blood_by_path["src/demo.blood"].contains("first") && !blood_by_path["src/demo.blood"].contains("second"));
    assert!(blood_by_path["demo.blood"].contains("second") && !blood_by_path["demo.blood"].contains("first"));
}
