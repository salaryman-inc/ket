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

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "status", rename_all = "camelCase", deny_unknown_fields)]
pub enum Proposal {
    Candidate {
        code: String,
        units: Vec<Vec<Range<usize>>>,
    },
    Abstain,
    Incompatible,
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
    for input in std::iter::once(base).chain(writers.iter().copied()) {
        text_merge::validate(input.as_bytes())?;
    }
    let proposal = adapter.propose_merge(base, &writers)?;
    reconstruct(base, &writers, proposal, |source| {
        adapter.merge_units(source)
    })
}

/// Construct a v2 proposal using the same lossless partitioner as the host.
/// Empty partitions request independent bounded line reconstruction on the host.
pub fn propose(
    base: &str,
    writers: &[&str],
    parse: impl Fn(&str) -> Result<Units, String>,
) -> Result<Proposal, String> {
    if !(2..=8).contains(&writers.len()) {
        return Err("Invalid writer count".into());
    }
    let code = reconstruct(base, writers, None, &parse)?;
    let mut units = Vec::new();
    for text in std::iter::once(base)
        .chain(writers.iter().copied())
        .chain(std::iter::once(code.as_str()))
    {
        let Units::Structural(ranges) = parse(text)? else {
            units.clear();
            break;
        };
        if units
            .first()
            .is_some_and(|r: &Vec<Range<usize>>| r.len() != ranges.len())
        {
            units.clear();
            break;
        }
        units.push(ranges);
    }
    if units.is_empty() {
        units.resize_with(writers.len() + 2, Vec::new);
    }
    Ok(Proposal::Candidate { code, units })
}

fn reconstruct(
    base: &str,
    writers: &[&str],
    proposal: Option<Proposal>,
    parse: impl Fn(&str) -> Result<Units, String>,
) -> Result<String, String> {
    let (expected, ranges) = match proposal {
        Some(Proposal::Candidate { code, units }) if units.len() == writers.len() + 2 => {
            (Some(code), units)
        }
        Some(Proposal::Candidate { .. }) => return Err("Malformed merge proposal".into()),
        Some(Proposal::Abstain) => return Err("Adapter abstained".into()),
        Some(Proposal::Incompatible) => return Err("Incompatible source variants".into()),
        None => (None, vec![]),
    };
    let units = |i: usize, source: &str| match ranges.get(i) {
        Some(spans) => Ok(Units::Structural(spans.clone())),
        None => parse(source),
    };
    if !ranges.is_empty() && ranges.iter().all(Vec::is_empty) {
        let candidate = lines(base, writers)?;
        if expected.as_deref() != Some(&candidate) {
            return Err("Invalid line proposal".into());
        }
        return Ok(candidate);
    }
    let parts = std::iter::once(base)
        .chain(writers.iter().copied())
        .enumerate()
        .map(|(i, source)| partition(source, &units(i, source)?))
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
            if expected.as_ref().is_some_and(|code| code != &candidate) {
                return Err("Proposal differs from host reconstruction".into());
            }
            let rebound = partition(&candidate, &units(parts.len(), &candidate)?)?;
            if rebound.as_deref() != Some(selected.as_slice()) {
                return Err("Source merge changed structural boundaries".into());
            }
            return Ok(candidate);
        }
    }
    if expected.is_some() {
        return Err("Inconsistent proposal boundaries".into());
    }
    let candidate = lines(base, writers)?;
    parse(&candidate)?;
    Ok(candidate)
}

fn lines(base: &str, writers: &[&str]) -> Result<String, String> {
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
            module: node.module.as_str().to_owned(),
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
            module: node.module.as_str().to_owned(),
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
