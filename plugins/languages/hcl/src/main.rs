//! Offline declaration evidence over immutable HCL assets.
mod parse;

use parse::Fact;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};

type Files = BTreeMap<String, String>;
type Modules = BTreeMap<String, Vec<Fact>>;

fn local(dir: &str, source: &str) -> Option<String> {
    if !source.starts_with("./") && !source.starts_with("../") {
        return None;
    }
    let mut parts: Vec<_> = dir.split('/').filter(|s| !s.is_empty()).collect();
    for part in source.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            s => parts.push(s),
        }
    }
    Some(parts.join("/"))
}

#[derive(Default)]
struct Graph {
    nodes: BTreeMap<String, Fact>,
    ambiguous: BTreeSet<String>,
    incomplete: bool,
    budget: usize,
    visited: BTreeSet<String>,
}

fn qualify(root: &str, address: &str) -> String {
    format!("{root}::{address}")
}

impl Graph {
    fn instantiate(
        &mut self,
        modules: &Modules,
        root: &str,
        dir: &str,
        prefix: &str,
        stack: &mut Vec<String>,
    ) {
        if stack.len() >= 32 || stack.iter().any(|p| p == dir) || self.budget == 0 {
            self.incomplete = true;
            return;
        }
        self.budget -= 1;
        self.visited.insert(dir.to_owned());
        stack.push(dir.to_owned());
        for original in &modules[dir] {
            if self.budget <= original.links.len() || prefix.len() + original.address.len() > 512 {
                self.incomplete = true;
                break;
            }
            self.budget -= 1 + original.links.len();
            let mut fact = original.clone();
            fact.address.insert_str(0, prefix);
            for (_, target) in &mut fact.links {
                target.insert_str(0, prefix);
            }
            if fact.kind == "module" {
                let child = fact
                    .source
                    .as_deref()
                    .and_then(|s| local(dir, s))
                    .filter(|p| modules.contains_key(p));
                if let Some(child) = child.filter(|p| !stack.contains(p)) {
                    self.instantiate(modules, root, &child, &format!("{}.", fact.address), stack);
                } else {
                    fact.unknown.insert("module_unavailable");
                }
            }
            let name = qualify(root, &fact.address);
            if self.nodes.insert(name.clone(), fact).is_some() {
                self.ambiguous.insert(name);
            }
        }
        stack.pop();
    }

    fn export(mut self) -> Value {
        let mut rows = BTreeMap::new();
        for name in &self.ambiguous {
            self.nodes.remove(name);
            self.incomplete = true;
        }
        for (name, f) in &self.nodes {
            let root = name.split_once("::").unwrap().0;
            let id = node_id(name);
            let mut unknown = f.unknown.clone();
            for (kind, address) in &f.links {
                let dest = qualify(root, address);
                if !self.nodes.contains_key(&dest) {
                    unknown.insert("unresolved");
                    continue;
                }
                let target = node_id(&dest);
                let (source, target) = match *kind {
                    "has_policy" | "receives_input" => (&target, &id),
                    _ => (&id, &target),
                };
                let key = format!(
                    "r-{:x}",
                    Sha512::digest(format!("{source}/{kind}/{target}"))
                );
                rows.insert(
                    key,
                    json!({
                        "type":"relationship", "origin":"derived",
                        "source":source, "target":target, "kind":kind
                    }),
                );
            }
            self.incomplete |= !unknown.is_empty();
            rows.insert(
                id,
                json!({
                    "type":"infrastructure", "kind":f.kind, "address":f.address,
                    "root":root, "file":f.file, "start":f.span.start, "end":f.span.end,
                    "unknown":unknown, "actions":f.actions, "effect":f.effect,
                    "origin":"derived", "handler":"hcl", "version":env!("CARGO_PKG_VERSION")
                }),
            );
        }
        json!({"rows":rows,"incomplete":self.incomplete})
    }
}

fn node_id(name: &str) -> String {
    format!("n-{:x}", Sha512::digest(format!("ket/hcl/v1/{name}")))
}

fn analyze(files: &Files) -> Value {
    let mut modules = Modules::new();
    let mut graph = Graph {
        budget: 20000,
        ..Graph::default()
    };
    for (path, text) in files {
        let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
        if let Some(facts) = parse::file(path, text) {
            modules.entry(dir.to_owned()).or_default().extend(facts);
        } else {
            graph.incomplete = true;
        }
    }
    let children: BTreeSet<_> = modules
        .iter()
        .flat_map(|(dir, facts)| {
            facts
                .iter()
                .filter_map(move |f| local(dir, f.source.as_deref()?))
        })
        .collect();
    for dir in modules.keys().filter(|d| !children.contains(*d)) {
        graph.instantiate(&modules, dir, dir, "", &mut Vec::new());
    }
    if graph.visited.len() != modules.len() {
        graph.incomplete = true;
    }
    graph.export()
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let msg: Value = serde_json::from_str(&line?)?;
        let result = match msg["method"].as_str() {
            Some("plugin/capabilities") => {
                json!({"protocol":"ket.plugin/v2","id":"hcl","extensions":[".tf",".tofu",".hcl"]})
            }
            Some("plugin/analyze") => {
                analyze(&serde_json::from_value(msg["params"]["files"].clone())?)
            }
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        writeln!(
            out,
            "{}",
            json!({"jsonrpc":"2.0","id":msg["id"],"result":result})
        )?;
        out.flush()?;
    }
    Ok(())
}
