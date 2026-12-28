//! Lossless declaration reconciliation. Adapters identify units, the host copies only input bytes.
use crate::{text_merge, LanguageAdapter, LanguageBindRequest, LanguageBindResult};
use ket_core::{GraphOp, SemanticGraph, SemanticNode};
use std::ops::Range;

#[derive(Debug)]
pub enum Units {
    Structural(Vec<Range<usize>>),
    Lines,
}

fn partition<'a>(source: &'a str, units: &Units) -> Result<Option<Vec<&'a str>>, String> {
    let Units::Structural(spans) = units else {
        return Ok(None);
    };
    let mut parts = Vec::new();
    let mut cursor = 0;
    for span in spans {
        parts.push(
            source
                .get(cursor..span.start)
                .ok_or("Invalid unit boundary")?,
        );
        parts.push(
            source
                .get(span.clone())
                .filter(|s| !s.is_empty())
                .ok_or("Invalid unit")?,
        );
        cursor = span.end;
    }
    parts.push(&source[cursor..]);
    Ok(Some(parts))
}

pub fn merge(
    adapter: &dyn LanguageAdapter,
    base: &str,
    variants: &[&str],
) -> Result<String, String> {
    if !(2..=8).contains(&variants.len()) {
        return Err("Expected two to eight source writers".into());
    }
    let mut writers = variants.to_vec();
    writers.sort_unstable();
    let parts = std::iter::once(base)
        .chain(writers.iter().copied())
        .map(|source| {
            text_merge::validate(source.as_bytes())?;
            partition(source, &adapter.merge_units(source)?)
        })
        .collect::<Result<Vec<_>, String>>()?;
    if let Some(original) = &parts[0] {
        let mut selected = original.clone();
        let mut complete = true;
        for writer in &parts[1..] {
            let Some(writer) = writer.as_ref().filter(|p| p.len() == original.len()) else {
                complete = false;
                continue;
            };
            let mut offset = 0;
            for ((slot, before), edit) in selected.iter_mut().zip(original).zip(writer) {
                if edit != before {
                    if slot != before && slot != edit {
                        return Err(format!("Incompatible source edits at byte {offset}"));
                    }
                    *slot = edit;
                }
                offset += before.len();
            }
        }
        if complete {
            let candidate = selected.concat();
            text_merge::validate(candidate.as_bytes())?;
            let rebound = partition(&candidate, &adapter.merge_units(&candidate)?)?;
            if rebound.as_deref() != Some(selected.as_slice()) {
                return Err("Source merge changed structural boundaries".into());
            }
            return Ok(candidate);
        }
    }
    let candidate = {
        let mut out = writers[0].to_owned();
        for next in &writers[1..] {
            let plan = text_merge::merge(base.as_bytes(), out.as_bytes(), next.as_bytes())?;
            if !plan.conflicts.is_empty() {
                return Err(format!(
                    "Overlapping source edits at base lines {:?}",
                    plan.conflicts
                        .iter()
                        .map(|c| c.base_start)
                        .collect::<Vec<_>>()
                ));
            }
            out = plan.resolve(&[])?;
        }
        out
    };
    text_merge::validate(candidate.as_bytes())?;
    adapter.merge_units(&candidate)?;
    Ok(candidate)
}

pub fn bind(
    adapter: &dyn LanguageAdapter,
    graph: &SemanticGraph,
    node: &SemanticNode,
    code: &str,
) -> Result<LanguageBindResult, String> {
    let declaration = adapter.bind_edit(
        &SemanticGraph::default(),
        &LanguageBindRequest {
            module: node.module.clone(),
            code: code.to_owned(),
            target_node_id: None,
            behavior_tags: vec![],
        },
    )?;
    if adapter.id() != node.language
        || !matches!(declaration.ops.as_slice(), [GraphOp::AddNode { node: parsed }]
        if parsed.kind == node.kind && parsed.name == node.name && parsed.exported == node.exported
            && parsed.is_default_export == node.is_default_export)
    {
        return Err("Source declaration or export shape changed".into());
    }
    let bound = adapter.bind_edit(
        graph,
        &LanguageBindRequest {
            module: node.module.clone(),
            code: code.to_owned(),
            target_node_id: Some(node.id.clone()),
            behavior_tags: vec![],
        },
    )?;
    if !matches!(bound.ops.as_slice(), [GraphOp::MutateBody { node_id, new_body, new_blob_ref: None, new_symbol_spans: Some(_), .. }] if node_id == &node.id && new_body == code)
    {
        return Err("Merge changed identity, contract or lossless source".into());
    }
    Ok(bound)
}
