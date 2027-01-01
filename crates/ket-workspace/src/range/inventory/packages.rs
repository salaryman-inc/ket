//! Offline package evidence. Only the unrestricted inventory path may project whole documents.
use super::{
    external_id, json, redact_secret_patterns, safe, sha512_hex, BTreeMap, BTreeSet, Index,
    SemanticGraph, Value,
};
use ket_core::NodeKind;
use ket_lang::{ChunkStore, ResourceAdapter, StorageCodecRegistry, StructuredDataResourceAdapter};
use serde::Serialize;

mod readers;

const JS: &str = "npm";
const PY: &str = "python";
const RS: &str = "cargo";

fn key(parts: impl Serialize) -> String {
    format!(
        "p-{}",
        sha512_hex(&serde_json::to_vec(&parts).expect("package key"))
    )
}

fn dir(file: &str) -> &str {
    file.rsplit_once('/').map_or("", |(d, _)| d)
}
fn relative<'a>(path: &'a str, root: &str) -> Option<&'a str> {
    if root.is_empty() {
        Some(path)
    } else if path == root {
        Some("")
    } else {
        path.strip_prefix(root)?.strip_prefix('/')
    }
}

fn name_ok(name: &str) -> bool {
    if name.len() > 513 {
        return false;
    }
    if let Some(scope) = name.strip_prefix('@') {
        return scope.split_once('/').is_some_and(|(a, b)| {
            !a.starts_with('@') && !b.starts_with('@') && name_ok(a) && name_ok(b)
        });
    }
    safe(name) && !name.contains('/') && !name.starts_with('.')
}

fn constraint(s: &str) -> Option<String> {
    (!s.is_empty()
        && s.len() <= 512
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b" ._+-~^<>=!*,|".contains(&c))
        && redact_secret_patterns(s) == s)
        .then(|| s.to_owned())
}

#[derive(Default, Clone, PartialEq, Eq, Serialize)]
struct Source {
    source: Option<String>,
    revision: Option<String>,
}

fn source(raw: &str) -> Source {
    let (base, fragment) = raw.split_once('#').unwrap_or((raw, ""));
    let revision = (fragment.len() >= 7
        && fragment.len() <= 64
        && fragment.bytes().all(|c| c.is_ascii_hexdigit()))
    .then(|| fragment.to_owned());
    let source = if base.contains("://") {
        url::Url::parse(base).ok().and_then(|url| {
            let host = url.host_str()?;
            let port = url.port().map_or_else(String::new, |p| format!(":{p}"));
            let path = url.path();
            let result = format!("{}://{host}{port}{path}", url.scheme());
            (result.len() <= 512
                && safe(host)
                && (path.is_empty() || safe(&path.replace('@', "")))
                && redact_secret_patterns(&result) == result)
                .then_some(result)
        })
    } else if safe(base) && !base.starts_with('/') {
        Some(base.to_owned())
    } else {
        None
    };
    Source { source, revision }
}

fn normalized(eco: &str, name: &str) -> String {
    match eco {
        PY => name
            .split(['-', '_', '.'])
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("-")
            .to_ascii_lowercase(),
        RS => name.replace('-', "_"),
        _ => name.to_owned(),
    }
}

#[derive(Default, Clone)]
struct Declaration {
    scope: &'static str,
    alias: String,
    name: String,
    requested: Option<String>,
    location: Source,
    optional: bool,
    local: bool,
    inherited: Option<String>,
}

struct Locked {
    name: String,
    version: String,
    location: Source,
    slot: String,
    selectors: Vec<String>,
    children: Vec<String>,
}

#[derive(Default)]
struct Document {
    eco: &'static str,
    lock: bool,
    product: Option<String>,
    version: Option<String>,
    declarations: Vec<Declaration>,
    packages: Vec<Locked>,
    by_name: BTreeMap<String, Vec<usize>>,
    workspace: Option<Vec<Declaration>>,
    importers: BTreeMap<(String, String), String>,
    partial: bool,
}

fn documents(graph: &SemanticGraph, out: &mut Index) -> BTreeMap<String, Document> {
    let mut docs = BTreeMap::new();
    let store = graph.store_root().map(ChunkStore::open_readonly);
    let codecs = StorageCodecRegistry::default();
    for n in graph.nodes.values() {
        let Some(path) = n.file_path.as_deref() else {
            continue;
        };
        let leaf = path.rsplit('/').next().unwrap_or_default();
        if !matches!(n.kind, NodeKind::Asset | NodeKind::ResourceDocument)
            || !readers::recognized(leaf)
        {
            continue;
        }
        let Some(bytes) = (if !safe(path)
            || n.body.len() > 16 * 1024 * 1024
            || n.blob_ref
                .as_ref()
                .is_some_and(|b| b.byte_len > 16 * 1024 * 1024)
        {
            None
        } else if n.kind == NodeKind::Asset {
            ket_lang::asset_bytes_with_store(n, store.as_ref(), &codecs).ok()
        } else {
            StructuredDataResourceAdapter::default()
                .project(graph, path, store.as_ref(), &codecs)
                .ok()
                .flatten()
                .map(|r| r.bytes)
        }) else {
            out.gaps.insert("package_unavailable");
            continue;
        };
        let Some(mut doc) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| readers::parse(leaf, text))
        else {
            out.gaps.insert("package_unsupported");
            continue;
        };
        if doc.partial {
            out.gaps.insert("package_unsupported");
        }
        for (i, package) in doc.packages.iter().enumerate() {
            doc.by_name
                .entry(normalized(doc.eco, &package.name))
                .or_default()
                .push(i);
        }
        docs.insert(path.to_owned(), doc);
    }
    let workspaces: BTreeMap<_, _> = docs
        .iter_mut()
        .filter_map(|(path, doc)| doc.workspace.take().map(|deps| (path.clone(), deps)))
        .collect();
    for (path, doc) in &mut docs {
        if doc.eco != RS {
            continue;
        }
        for dep in &mut doc.declarations {
            if dep.location.source.as_deref() != Some("workspace") {
                continue;
            }
            let Some((root, template)) = workspaces
                .iter()
                .filter(|(root, _)| relative(dir(path), dir(root)).is_some())
                .max_by_key(|(root, _)| root.len())
                .and_then(|(root, deps)| {
                    deps.iter()
                        .find(|d| d.alias == dep.alias)
                        .map(|d| (root, d))
                })
            else {
                out.gaps.insert("package_unresolved");
                continue;
            };
            *dep = Declaration {
                scope: dep.scope,
                optional: dep.optional,
                inherited: Some(root.clone()),
                ..template.clone()
            };
        }
    }
    docs
}

fn nearest<'a>(
    docs: &'a BTreeMap<String, Document>,
    eco: &str,
    path: &str,
    lock: bool,
) -> Vec<(&'a String, &'a Document)> {
    let mut found = Vec::new();
    let mut depth = 0;
    for (file, doc) in docs {
        let root = dir(file);
        if doc.eco == eco
            && doc.lock == lock
            && root.len() >= depth
            && relative(dir(path), root).is_some()
        {
            if root.len() > depth {
                found.clear();
                depth = root.len();
            }
            found.push((file, doc));
        }
    }
    found
}

impl Locked {
    fn id(&self, file: &str) -> String {
        key((
            "lock",
            file,
            &self.name,
            &self.version,
            &self.location,
            &self.slot,
        ))
    }
}

fn matches_version(eco: &str, version: &str, requested: Option<&str>) -> bool {
    let Some(req) = requested else { return true };
    if let Some(pin) = req.strip_prefix("==") {
        return pin == version;
    }
    if eco == JS && semver::Version::parse(req).is_ok() {
        return req == version;
    }
    match (
        semver::VersionReq::parse(req),
        semver::Version::parse(version),
    ) {
        (Ok(r), Ok(v)) if eco != PY => r.matches(&v),
        _ => true,
    }
}

fn local_products(
    docs: &BTreeMap<String, Document>,
    file: &str,
    eco: &str,
    dep: &Declaration,
) -> BTreeSet<String> {
    let mut products = BTreeSet::new();
    let Some(src) = dep.location.source.as_deref().filter(|_| dep.local) else {
        return products;
    };
    let owner = dep.inherited.as_deref().unwrap_or(file);
    let mut parts = Vec::new();
    for part in dir(owner).split('/').chain(src.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return products;
                }
            }
            other => parts.push(other),
        }
    }
    let target = parts.join("/");
    for (path, doc) in docs {
        if doc.eco != eco {
            continue;
        }
        let Some(name) = &doc.product else { continue };
        if doc
            .version
            .as_deref()
            .is_some_and(|version| !matches_version(eco, version, dep.requested.as_deref()))
        {
            continue;
        }
        if (src == "workspace" && name == &dep.name) || (src != "workspace" && dir(path) == target)
        {
            products.insert(key(("product", path)));
        }
    }
    products
}

fn targets(
    docs: &BTreeMap<String, Document>,
    file: &str,
    doc: &Document,
    dep: &Declaration,
) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    if dep.location.source.as_deref() == Some("workspace") || dep.local && doc.eco == JS {
        return ids;
    }
    for (path, lock) in nearest(docs, doc.eco, file, true) {
        let workspace = relative(dir(file), dir(path)).unwrap_or_default();
        let selected = lock
            .importers
            .get(&(workspace.to_owned(), dep.alias.clone()));
        if !lock.importers.is_empty() && selected.is_none() {
            continue;
        }
        let mut best = 0;
        let mut matches = BTreeSet::new();
        let Some(indices) = lock.by_name.get(&normalized(doc.eco, &dep.name)) else {
            continue;
        };
        for &i in indices {
            let package = &lock.packages[i];
            if !matches_version(doc.eco, &package.version, dep.requested.as_deref()) {
                continue;
            }
            if dep.local
                && package
                    .location
                    .source
                    .as_ref()
                    .is_some_and(|s| s.contains("://"))
            {
                continue;
            }
            if let Some(rev) = &dep.location.revision {
                if !package
                    .location
                    .revision
                    .as_ref()
                    .is_some_and(|s| s.starts_with(rev))
                {
                    continue;
                }
            }
            if let Some(src) = dep.location.source.as_deref().filter(|s| s.contains("://")) {
                if package
                    .location
                    .source
                    .as_deref()
                    .map(|s| s.trim_start_matches("git+"))
                    != Some(src.trim_start_matches("git+"))
                {
                    continue;
                }
            }
            if selected.is_some_and(|v| v != &package.version && v != &package.slot) {
                continue;
            }
            if !package.selectors.is_empty()
                && !dep
                    .requested
                    .as_ref()
                    .is_some_and(|r| package.selectors.contains(r))
            {
                continue;
            }
            let depth = if matches!(
                path.rsplit('/').next(),
                Some("package-lock.json" | "npm-shrinkwrap.json")
            ) {
                let prefix = package
                    .slot
                    .strip_suffix(&format!("node_modules/{}", dep.alias));
                let Some(parent) = prefix
                    .map(|s| s.trim_end_matches('/'))
                    .filter(|p| relative(workspace, p).is_some())
                else {
                    continue;
                };
                parent.len()
            } else {
                0
            };
            if depth < best {
                continue;
            }
            if depth > best {
                matches.clear();
                best = depth;
            }
            matches.insert(package.id(path));
        }
        ids.extend(matches);
    }
    ids
}

fn status(out: &mut Index, count: usize) -> &'static str {
    match count {
        0 => {
            out.gaps.insert("package_unresolved");
            "unresolved"
        }
        1 => "unique",
        _ => {
            out.gaps.insert("package_ambiguous");
            "ambiguous"
        }
    }
}

fn import_name<'a>(eco: &str, s: &'a str) -> &'a str {
    match eco {
        PY => s.split('.').next().unwrap_or(s),
        JS if s.starts_with('@') => s.match_indices('/').nth(1).map_or(s, |(i, _)| &s[..i]),
        _ => s.split('/').next().unwrap_or(s),
    }
}

fn maps(eco: &str, module: &str, alias: &str) -> bool {
    normalized(eco, module) == normalized(eco, alias)
        || eco == PY
            && matches!(
                (module, normalized(PY, alias).as_str()),
                ("PIL", "pillow")
                    | ("yaml", "pyyaml")
                    | ("bs4", "beautifulsoup4")
                    | (
                        "cv2",
                        "opencv-python" | "opencv-python-headless" | "opencv-contrib-python"
                    )
            )
}

fn declaration_id(file: &str, dep: &Declaration) -> String {
    key((
        "declaration",
        file,
        dep.scope,
        &dep.alias,
        &dep.name,
        &dep.location,
        &dep.requested,
        dep.optional,
    ))
}

pub(super) fn extend(graph: &SemanticGraph, out: &mut Index) {
    let docs = documents(graph, out);
    for (file, doc) in &docs {
        let eco = doc.eco;
        if let Some(name) = &doc.product {
            out.rows.insert(
                key(("product", file)),
                json!({
                    "type":"product","file":file,"ecosystem":eco,"name":name,"version":doc.version
                }),
            );
        }
        for p in &doc.packages {
            out.rows.insert(
                p.id(file),
                json!({
                    "type":"resolution","file":file,"ecosystem":eco,"name":p.name,
                    "resolved":p.version,"source":p.location.source,"revision":p.location.revision,
                    "dependencies":p.children
                }),
            );
        }
        for d in &doc.declarations {
            let candidates = targets(&docs, file, doc, d);
            let products = local_products(&docs, file, eco, d);
            let state = status(out, candidates.len().max(products.len()));
            out.rows.insert(declaration_id(file,d),json!({
                "type":"declaration","file":file,"ecosystem":eco,"name":d.name,
                "alias":d.alias,"scope":d.scope,"optional":d.optional,"requested":d.requested,
                "source":d.location.source,"revision":d.location.revision,"inheritedFrom":d.inherited,
                "resolutions":candidates,"products":products,"status":state
            }));
        }
    }
    if docs.is_empty() {
        return;
    }
    for n in graph
        .nodes
        .values()
        .filter(|n| !n.external_imports.is_empty())
    {
        let Some(path) = n.file_path.as_deref() else {
            continue;
        };
        let eco = match path.rsplit('.').next() {
            Some("rs") => RS,
            Some("py" | "pyi") => PY,
            Some("ts" | "js" | "jsx" | "tsx" | "mjs" | "cjs" | "mts" | "cts") => JS,
            _ => continue,
        };
        let owners = nearest(&docs, eco, path, false);
        for import in &n.external_imports {
            let s = &import.specifier;
            if eco == RS && matches!(s.as_str(), "mod" | "inner_attr") {
                continue;
            }
            let external = external_id(&super::entity_id(&n.id), s, import.is_type_only);
            if !out.rows.contains_key(&external) {
                continue;
            }
            let module = import_name(eco, s);
            let mut declarations = BTreeSet::new();
            for (file, doc) in &owners {
                for d in &doc.declarations {
                    if maps(eco, module, &d.alias) {
                        declarations.insert(declaration_id(file, d));
                    }
                }
            }
            let state = status(out, declarations.len());
            out.rows.insert(key(("usage",&external)),json!({
                "type":"packageImport","external":external,"declarations":declarations,"status":state
            }));
        }
    }
}
