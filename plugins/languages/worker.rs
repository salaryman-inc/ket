use ket_core::{ProjectedModule, SemanticGraph};
use ket_lang::{
    source_merge::Units, LanguageBindRequest, LanguageBindResult, LanguageIngestOutput,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

type Sources<'a> = std::collections::BTreeMap<PathBuf, &'a str>;

trait Adapter {
    fn id(&self) -> &str;
    fn extensions(&self) -> Vec<&str>;
    fn ingest_files(
        &self,
        root: &Path,
        files: &[PathBuf],
        sources: &Sources<'_>,
    ) -> Result<LanguageIngestOutput, String>;
    fn bind_edit(
        &self,
        graph: &SemanticGraph,
        input: &LanguageBindRequest,
    ) -> Result<LanguageBindResult, String>;
    fn project_modules(
        &self,
        graph: &SemanticGraph,
        modules: &BTreeSet<String>,
    ) -> Result<Vec<ProjectedModule>, String>;
    fn merge_units(&self, source: &str) -> Result<Units, String>;
}
fn decode<T: serde::de::DeserializeOwned>(v: &Value) -> Result<T, String> {
    serde_json::from_value(v.clone()).map_err(|e| e.to_string())
}
fn parse_page(pending: &mut std::collections::VecDeque<Value>) -> Value {
    let mut page = Vec::new();
    let mut bytes = 0;
    while let Some(file) = pending.front() {
        bytes += file.to_string().len();
        if !page.is_empty() && bytes > 1024 * 1024 {
            break;
        }
        page.push(pending.pop_front().expect("front exists"));
    }
    json!({"files":page, "more":!pending.is_empty()})
}

fn dispatch(
    adapter: &dyn Adapter,
    method: &str,
    p: &Value,
    context: &mut Option<SemanticGraph>,
    pending: &mut std::collections::VecDeque<Value>,
) -> Result<Value, String> {
    match method {
        "plugin/capabilities" => Ok(
            json!({"fixture":include_str!(concat!(env!("CARGO_MANIFEST_DIR"),"/fixture")),"protocol":"ket.plugin/v2","id":adapter.id(),"extensions":adapter.extensions(),"spanIndexed":true,"packageContext":true,"sourceModel":"ket.source/v1","structuralMerge":"ket.merge/v1"}),
        ),
        "plugin/analyze" => analyze(p),
        "plugin/discover_tests" if p["kind"] == "cases" => analyze(p),
        "plugin/merge" if p["protocol"] == "ket.merge/v1" => {
            let writers: Vec<String> = decode(&p["variants"])?;
            let refs = writers.iter().map(String::as_str).collect::<Vec<_>>();
            Ok(json!(ket_lang::source_merge::propose(
                p["base"].as_str().ok_or("Missing base")?,
                &refs,
                |source| adapter.merge_units(source)
            )?))
        }
        "plugin/parse_next" if !pending.is_empty() => Ok(parse_page(pending)),
        "plugin/parse_files" => {
            let files = p["files"].as_array().ok_or("Missing files")?;
            let mut sources = Sources::new();
            let mut root = PathBuf::new();
            if let Some(config) = p["config"]["text"].as_str() {
                sources.insert(PathBuf::from("tsconfig.json"), config);
                if let Some(prefix) = p["config"]["root"].as_str().filter(|s| !s.is_empty()) {
                    ket_core::validate_relative_path(prefix)?;
                    root.push(prefix);
                }
            }
            let mut paths = Vec::with_capacity(files.len());
            for f in files {
                let name = f["filePath"].as_str().ok_or("Missing path")?;
                ket_core::validate_relative_path(name)?;
                let path = root.join(name);
                let source = f["source"].as_str().ok_or("Missing source")?;
                if sources.insert(path.clone(), source).is_some() {
                    return Err(format!("Duplicate source path: {name}"));
                }
                paths.push(path);
            }
            let result = adapter.ingest_files(&root, &paths, &sources)?;
            let mut by_file = std::collections::BTreeMap::new();
            for n in result.graph.nodes.values() {
                by_file
                    .entry(n.file_path.as_deref().ok_or("Missing source path")?)
                    .or_insert_with(Vec::new)
                    .push(n);
            }
            *pending = files
                .iter()
                .map(|file| {
                    let path = file["filePath"].as_str().unwrap_or_default();
                    json!({"nodes":by_file.remove(path).unwrap_or_default()})
                })
                .collect();
            Ok(parse_page(pending))
        }
        "plugin/bind_edit" => {
            if p["nodes"].is_array() {
                *context = Some(SemanticGraph::new(decode::<Vec<ket_core::SemanticNode>>(
                    &p["nodes"],
                )?));
            } else {
                let g = context.as_mut().ok_or("Missing initial bind snapshot")?;
                for id in decode::<Vec<String>>(&p["remove"])? {
                    g.remove_node(&id);
                }
                for node in decode::<Vec<ket_core::SemanticNode>>(&p["upsert"])? {
                    g.upsert_node(node);
                }
            }
            let r = adapter.bind_edit(
                context.as_ref().ok_or("Missing graph")?,
                &LanguageBindRequest {
                    module: decode(&p["module"])?,
                    code: decode(&p["code"])?,
                    target_node_id: decode(&p["targetNodeId"])?,
                    behavior_tags: decode(&p["behaviorTags"])?,
                },
            )?;
            Ok(json!({"ops":r.ops,"assumes":r.assumes,"boundSymbols":r.bound_symbols}))
        }
        "plugin/project_files" => {
            let g = SemanticGraph::new(decode::<Vec<ket_core::SemanticNode>>(&p["nodes"])?);
            let modules = decode(&p["modules"])?;
            Ok(json!({"files":adapter.project_modules(&g,&modules)?}))
        }
        _ => Err(format!("Unknown method {method}")),
    }
}
fn serve(adapter: &dyn Adapter) {
    let mut context = None;
    let mut pending = std::collections::VecDeque::new();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in std::io::stdin().lock().lines().map_while(Result::ok) {
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            break;
        };
        let mut reply = json!({"jsonrpc":"2.0","id":req["id"]});
        match dispatch(
            adapter,
            req["method"].as_str().unwrap_or_default(),
            &req["params"],
            &mut context,
            &mut pending,
        ) {
            Ok(v) => reply["result"] = v,
            Err(message) => reply["error"] = json!({"code":-32602,"message":message}),
        }
        if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
            break;
        }
    }
}
