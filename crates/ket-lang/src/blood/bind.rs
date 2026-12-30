//! Render individual witness and surgical edit bodies against the host graph.
use super::syntax::{ident, lex, word, Token};
use ket_core::{EdgeKind, NodeKind, SemanticGraph, SemanticNode, SpanBindingMode, SymbolSpanKind};
pub fn namespace(n: &SemanticNode) -> bool {
    n.directive.as_deref() == Some(n.id.as_str())
}
pub fn moved(n: &SemanticNode) -> bool {
    !n.id.starts_with(&format!("blood:{}:", n.module))
}

pub fn scope<'a>(g: &'a SemanticGraph, n: &SemanticNode) -> Result<&'a str, String> {
    if moved(n) {
        return g
            .get_nodes_by_module(&n.module)
            .into_iter()
            .filter(|x| x.language == "blood" && namespace(x))
            .max_by_key(|x| x.order_rank)
            .map(|x| x.name.as_str())
            .ok_or_else(|| format!("Move requires a destination namespace in {}", n.module));
    }
    n.directive.as_deref().map_or(Ok(""), |id| {
        g.get_node(id)
            .map(|x| x.name.as_str())
            .ok_or_else(|| format!("Missing namespace {id}"))
    })
}

pub fn qualify(ns: &str, name: &str) -> String {
    if ns.is_empty() {
        name.into()
    } else {
        format!("{ns}.{name}")
    }
}

pub fn binding(t: &[Token<'_>], i: usize) -> bool {
    let prev = word(t, i.wrapping_sub(1));
    let next = word(t, i + 1);
    matches!(prev, "let" | "for")
        || matches!(next, ":" | "=>")
        || (prev == "<" && matches!(next, ">" | ","))
}

pub fn render(g: &SemanticGraph, n: &SemanticNode) -> Result<String, String> {
    let ns = scope(g, n)?;
    let mut out = String::new();
    let mut cursor = 0;
    let t = lex(&n.body)?;
    for (position, span) in n.symbol_spans.iter().enumerate() {
        let target = match span.target_node_id() {
            Some(id) => g
                .get_node(id)
                .ok_or_else(|| format!("missing Blood target {id}"))?,
            None => n,
        };
        let other = scope(g, target)?;
        let old = n
            .body
            .get(span.start..span.end)
            .ok_or("Invalid Blood span")?;
        let mut name = target.name.clone();
        if target.kind == NodeKind::Function {
            if let Some((owner, method)) = target.name.rsplit_once('.') {
                if let Some(ty) = target
                    .edges
                    .iter()
                    .filter(|e| e.kind == EdgeKind::UsesType)
                    .filter_map(|e| g.get_node(&e.to))
                    .find(|v| v.previous_names.iter().any(|old| old == owner))
                {
                    name = format!("{}.{method}", ty.name);
                }
            }
        }
        let decl = span.kind == SymbolSpanKind::Declaration;
        let qualified = span.binding_mode == SpanBindingMode::QualifiedSegment;
        if qualified && namespace(target) {
            let member = n
                .symbol_spans
                .get(position + 1)
                .ok_or("Incomplete Blood path")?;
            let owner = member
                .target_node_id()
                .map_or(Some(n), |id| g.get_node(id))
                .ok_or("Missing qualified Blood member")?;
            scope(g, owner)?.clone_into(&mut name);
        } else if !decl && ns != other {
            if !target.exported {
                return Err(format!("Move would expose private {}", target.name));
            }
            if !qualified {
                name = qualify(other, &name);
            }
        }
        if !name.split('.').all(ident) {
            return Err(format!("Invalid Blood identifier {name}"));
        }
        let original = lex(old)?.iter().map(|x| x.text).collect::<String>();
        if name != original || (decl && moved(n)) {
            if !decl
                && (!qualified || namespace(target))
                && t.iter()
                    .enumerate()
                    .any(|(i, x)| Some(x.text) == name.split('.').next() && binding(&t, i))
            {
                return Err(format!("Blood capture of {name} in {}", n.name));
            }
            if decl
                && !namespace(n)
                && g.find_by_name(&name)
                    .iter()
                    .any(|v| v.id != n.id && v.language == "blood" && scope(g, v) == Ok(ns))
            {
                return Err(format!("Blood declaration collision: {name}"));
            }
            out.push_str(
                n.body
                    .get(cursor..span.start)
                    .ok_or("Overlapping Blood spans")?,
            );
            out.push_str(&name);
            cursor = span.end;
        }
    }
    out.push_str(&n.body[cursor..]);
    Ok(out)
}
