//! Static Dockerfile and Compose declarations.
#[path = "../../evidence.rs"]
mod evidence;
use evidence::{documents, list, name, Files, Graph};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Default)]
struct Stages {
    ids: BTreeMap<String, String>,
    last: Option<String>,
}

fn docker(graph: &mut Graph, path: &str, text: &str) -> Stages {
    let mut stages = Stages::default();
    let mut index = 0;
    let normalized = text.replace("\\\r\n", " ").replace("\\\n", " ");
    for (line, raw) in normalized.lines().enumerate() {
        let mut words = raw.split_whitespace();
        let Some(op) = words.next() else { continue };
        if op.starts_with('#') {
            continue;
        }
        if raw.contains("<<") {
            graph.incomplete = true;
            return Stages::default();
        }
        if op.eq_ignore_ascii_case("from") {
            let Some(base) = words.find(|s| !s.starts_with("--")) else {
                graph.incomplete = true;
                break;
            };
            let ordinal = index.to_string();
            let alias = match words.next() {
                Some(s) if s.eq_ignore_ascii_case("as") => words.next().unwrap_or(""),
                None => &ordinal,
                _ => "",
            };
            if !name(alias) || stages.ids.contains_key(&alias.to_ascii_lowercase()) {
                graph.incomplete = true;
                return Stages::default();
            }
            let id = graph.node(path, 0, "", "Stage", alias);
            graph.rows.get_mut(&id).unwrap()["instruction"] = json!(line + 1);
            if let Some(previous) = stages.ids.get(&base.to_ascii_lowercase()) {
                graph.edge(previous, "base_stage", &id);
            } else if base != "scratch" {
                graph.image(&id, base, "base_image");
            }
            stages.ids.insert(alias.to_ascii_lowercase(), id.clone());
            stages.ids.insert(ordinal, id.clone());
            stages.last = Some(id);
            index += 1;
        } else if op.eq_ignore_ascii_case("copy") {
            for flag in words.take_while(|w| w.starts_with("--")) {
                if let Some(source) = flag.strip_prefix("--from=") {
                    if let Some(current) = &stages.last {
                        if let Some(previous) = stages.ids.get(&source.to_ascii_lowercase()) {
                            graph.edge(previous, "copy_from", current);
                        } else if source.parse::<usize>().is_ok() {
                            graph.unknown(current, "missing_stage");
                        } else {
                            graph.image(current, source, "copy_from");
                        }
                    }
                }
            }
        }
    }
    graph.incomplete |= stages.last.is_none();
    stages
}

fn build_path(file: &str, build: &Value) -> Option<String> {
    let context = build
        .as_str()
        .or_else(|| build["context"].as_str())
        .unwrap_or(".");
    let dockerfile = build["dockerfile"].as_str().unwrap_or("Dockerfile");
    if !(build.is_string() || build.is_object())
        || build.get("context").is_some_and(|v| !v.is_string())
        || build.get("dockerfile").is_some_and(|v| !v.is_string())
        || build.get("dockerfile_inline").is_some()
        || context.starts_with('/')
        || dockerfile.starts_with('/')
    {
        return None;
    }
    let mut parts: Vec<_> = file.split('/').collect();
    parts.pop();
    for part in context.split('/').chain(dockerfile.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s if name(s) => parts.push(s),
            _ => return None,
        }
    }
    Some(parts.join("/"))
}

fn compose(graph: &mut Graph, path: &str, doc: &Value, builds: &BTreeMap<&str, Stages>) {
    let Some(services) = doc["services"].as_object() else {
        graph.incomplete = true;
        return;
    };
    for (key, service) in services {
        if !name(key) {
            graph.incomplete = true;
            continue;
        }
        let id = graph.node(path, 0, "", "ComposeService", key);
        if let Some(image) = service.get("image") {
            graph.image(&id, image.as_str().unwrap_or(""), "compose_image");
        }
        if let Some(build) = service.get("build") {
            let target = build_path(path, build)
                .and_then(|p| builds.get(p.as_str()))
                .and_then(|s| match build.get("target") {
                    None => s.last.as_ref(),
                    Some(t) => s.ids.get(&t.as_str()?.to_ascii_lowercase()),
                });
            if let Some(stage) = target {
                graph.edge(stage, "build_target", &id);
            } else {
                graph.unknown(&id, "missing_stage");
            }
        }
        for (field, kind, relation) in [
            ("depends_on", "ComposeService", "depends_on"),
            ("networks", "Network", "uses_network"),
            ("volumes", "Volume", "uses_volume"),
        ] {
            let refs = &service[field];
            let keys = refs
                .as_object()
                .into_iter()
                .flat_map(|m| m.keys().map(String::as_str));
            for reference in keys.chain(list(refs).filter_map(|v| {
                if field != "volumes" {
                    return v.as_str();
                }
                if v["type"] == "volume" {
                    return v["source"].as_str();
                }
                v.as_str()?.split_once(':').map(|(source, _)| source)
            })) {
                if !name(reference) || reference == "." || reference == ".." {
                    graph.unknown(&id, "unresolved_reference");
                    continue;
                }
                if field == "depends_on" && !services.contains_key(reference) {
                    graph.unknown(&id, "unresolved_reference");
                    continue;
                }
                let dest = graph.node(path, 0, "", kind, reference);
                graph.edge(&id, relation, &dest);
            }
        }
    }
}

fn analyze(files: &Files) -> Graph {
    let mut graph = Graph::default();
    let mut builds = BTreeMap::new();
    let yaml = |p: &str| matches!(p.rsplit_once('.'), Some((_, "yaml" | "yml")));
    for (path, text) in files {
        if !yaml(path) {
            builds.insert(path.as_str(), docker(&mut graph, path, text));
        }
    }
    for (path, text) in files {
        if yaml(path) {
            for (index, doc) in documents(text).enumerate() {
                if index > 0 {
                    graph.incomplete = true;
                    break;
                }
                if let Ok(doc) = doc {
                    compose(&mut graph, path, &doc, &builds);
                } else {
                    graph.incomplete = true;
                    break;
                }
            }
        }
    }
    graph
}

fn main() -> std::io::Result<()> {
    evidence::serve("container", &[".dockerfile", ".yaml", ".yml"], analyze)
}
