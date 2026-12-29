//! Format readers retain only explicitly supported fields.
use super::{
    constraint, name_ok, source, Declaration, Document, Locked, Source, Value, JS, PY, RS,
};

pub(super) fn recognized(leaf: &str) -> bool {
    matches!(
        leaf,
        "package.json"
            | "package-lock.json"
            | "npm-shrinkwrap.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "Cargo.toml"
            | "Cargo.lock"
            | "pyproject.toml"
            | "uv.lock"
            | "poetry.lock"
            | "bun.lock"
            | "bun.lockb"
            | "Pipfile.lock"
    ) || leaf.starts_with("requirements")
        && std::path::Path::new(leaf)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
}

fn pairs(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}
fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}
fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn declaration(alias: &str, spec: &str, scope: &'static str) -> Declaration {
    let (name, req) = spec
        .strip_prefix("npm:")
        .and_then(|s| s.rsplit_once('@'))
        .unwrap_or((alias, spec));
    let mut dep = Declaration {
        name: name.into(),
        alias: alias.into(),
        scope,
        optional: scope == "optional",
        ..Declaration::default()
    };
    if let Some(path) = req
        .strip_prefix("file:")
        .or_else(|| req.strip_prefix("link:"))
    {
        dep.location = source(path);
        dep.local = true;
    } else if let Some(workspace) = req.strip_prefix("workspace:") {
        dep.location = source("workspace");
        dep.local = true;
        dep.requested = constraint(workspace);
    } else if req.contains("://") || req.starts_with('.') {
        dep.location = source(req);
        dep.local = req.starts_with('.');
    } else {
        dep.requested = constraint(req);
    }
    dep
}

const GROUPS: [(&str, &str); 4] = [
    ("dependencies", "runtime"),
    ("devDependencies", "development"),
    ("optionalDependencies", "optional"),
    ("peerDependencies", "peer"),
];

fn npm(doc: &mut Document, v: &Value) -> Option<()> {
    if !matches!(v["lockfileVersion"].as_u64(), Some(2 | 3)) || !v["packages"].is_object() {
        return None;
    }
    for (slot, p) in pairs(&v["packages"]) {
        if !slot.contains("node_modules/") || p["link"] == true {
            continue;
        }
        let name = p["name"]
            .as_str()
            .unwrap_or_else(|| slot.rsplit("node_modules/").next().unwrap_or_default());
        doc.packages.push(Locked {
            name: name.into(),
            version: text(&p["version"]).into(),
            location: source(text(&p["resolved"])),
            slot: slot.clone(),
            selectors: Vec::new(),
            children: pairs(&p["dependencies"]).map(|(k, _)| k.clone()).collect(),
        });
    }
    Some(())
}

fn pnpm(doc: &mut Document, v: &Value) -> Option<()> {
    if v["lockfileVersion"] != "9.0" && v["lockfileVersion"] != 9.0 {
        return None;
    }
    for (path, owner) in pairs(&v["importers"]) {
        for (group, _) in GROUPS {
            for (alias, entry) in pairs(&owner[group]) {
                let version = entry["version"].as_str().or_else(|| entry.as_str())?;
                let root = if path == "." { "" } else { path };
                doc.importers.insert(
                    (root.into(), alias.clone()),
                    version.split('(').next()?.to_owned(),
                );
            }
        }
    }
    for (slot, p) in pairs(&v["packages"]) {
        let (name, version) = slot.rsplit_once('@')?;
        let resolution = &p["resolution"];
        let location = if let Some(repo) = resolution["repo"].as_str() {
            source(&format!("{repo}#{}", text(&resolution["commit"])))
        } else {
            source(text(&resolution["tarball"]))
        };
        doc.packages.push(Locked {
            name: name.into(),
            version: version.into(),
            location,
            slot: slot.clone(),
            selectors: vec![],
            children: pairs(&v["snapshots"][slot]["dependencies"])
                .map(|(k, _)| k.clone())
                .collect(),
        });
    }
    Some(())
}

fn yarn(doc: &mut Document, body: &str) -> Option<()> {
    if !body.lines().any(|s| s.trim() == "# yarn lockfile v1") {
        return None;
    }
    let mut current: Option<&mut Locked> = None;
    let mut children = false;
    for line in body
        .lines()
        .map(str::trim_end)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        if line.starts_with(' ') {
            let p = current.as_deref_mut()?;
            let body = line.trim();
            if line.starts_with("    ") && children {
                p.children
                    .push(body.split_whitespace().next()?.trim_matches('"').into());
            } else {
                children = body == "dependencies:" || body == "optionalDependencies:";
                if let Some(s) = body.strip_prefix("version ") {
                    p.version = s.trim_matches('"').into();
                }
                if let Some(s) = body.strip_prefix("resolved ") {
                    let raw = s.trim_matches('"');
                    p.location = source(raw);
                    if !raw.starts_with("git") && !raw.contains(".git#") {
                        p.location.revision = None;
                    }
                }
            }
        } else {
            let mut selectors = Vec::new();
            let mut package = "";
            for selector in line.strip_suffix(':')?.split(", ") {
                let selector = selector.trim_matches('"');
                let i = selector.get(1..)?.find('@')? + 1;
                package = &selector[..i];
                selectors.push(selector[i + 1..].to_owned());
            }
            doc.packages.push(Locked {
                name: package.into(),
                selectors,
                version: String::new(),
                location: Source::default(),
                slot: String::new(),
                children: vec![],
            });
            current = doc.packages.last_mut();
        }
    }
    Some(())
}

fn cargo_groups(doc: &mut Document, v: &Value) {
    for (group, scope) in [
        ("dependencies", "runtime"),
        ("dev-dependencies", "development"),
        ("build-dependencies", "build"),
    ] {
        for (alias, entry) in pairs(&v[group]) {
            let mut dep = declaration(
                alias,
                entry.as_str().unwrap_or_else(|| text(&entry["version"])),
                scope,
            );
            entry["package"]
                .as_str()
                .unwrap_or(alias)
                .clone_into(&mut dep.name);
            dep.optional = entry["optional"] == true;
            if let Some(git) = entry["git"].as_str() {
                dep.location = source(&format!("{git}#{}", text(&entry["rev"])));
            } else if let Some(path) = entry["path"]
                .as_str()
                .or_else(|| entry["registry"].as_str())
            {
                dep.location = source(path);
                dep.local = entry["path"].is_string();
            } else if entry["workspace"] == true {
                dep.location = source("workspace");
            }
            doc.declarations.push(dep);
        }
    }
}

fn requirement(doc: &mut Document, line: &str, scope: &'static str) {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return;
    }
    let line = line
        .split(" #")
        .next()
        .unwrap_or_default()
        .split(';')
        .next()
        .unwrap_or_default();
    let i = line
        .find(|c: char| !c.is_ascii_alphanumeric() && !"._-".contains(c))
        .unwrap_or(line.len());
    let (name, rest) = line.split_at(i);
    if name.starts_with('-') || name.is_empty() {
        doc.partial = true;
        return;
    }
    let spec = rest
        .split_once(']')
        .map_or(rest, |(_, tail)| tail)
        .trim()
        .trim_start_matches('@')
        .trim();
    let mut dep = declaration(name, spec, scope);
    if spec.starts_with("git+") {
        if let Some((url, pin)) = spec.rsplit_once('@').filter(|(url, _)| {
            url.rsplit_once("://")
                .is_some_and(|(_, path)| path.contains('/'))
        }) {
            dep.location = source(&format!("{url}#{pin}"));
        }
    }
    doc.declarations.push(dep);
}

fn toml_lock(doc: &mut Document, v: &Value) -> Option<()> {
    for p in v["package"].as_array()? {
        let src = &p["source"];
        let raw = src
            .as_str()
            .or_else(|| {
                ["registry", "url", "git", "directory", "editable", "virtual"]
                    .iter()
                    .find_map(|k| src[*k].as_str())
            })
            .unwrap_or_default();
        let mut location = source(raw);
        if let Some(rev) = src["resolved_reference"].as_str() {
            location.revision = source(&format!("x#{rev}")).revision;
        }
        let children = items(&p["dependencies"])
            .filter_map(|c| c.as_str().or_else(|| c["name"].as_str()))
            .filter_map(|s| s.split_whitespace().next())
            .map(str::to_owned)
            .chain(pairs(&p["dependencies"]).map(|(k, _)| k.clone()))
            .collect();
        doc.packages.push(Locked {
            name: text(&p["name"]).into(),
            version: text(&p["version"]).into(),
            location,
            slot: String::new(),
            selectors: vec![],
            children,
        });
    }
    Some(())
}

pub(super) fn parse(leaf: &str, body: &str) -> Option<Document> {
    let mut doc = Document {
        eco: JS,
        lock: true,
        ..Document::default()
    };
    match leaf {
        "package.json" => {
            let v: Value = serde_json::from_str(body).ok()?;
            v.as_object()?;
            doc.lock = false;
            doc.product = v["name"].as_str().map(str::to_owned);
            doc.version = constraint(text(&v["version"]));
            for (group, scope) in GROUPS {
                if !v[group].is_null() && !v[group].is_object() {
                    doc.partial = true;
                }
                for (alias, value) in pairs(&v[group]) {
                    let mut dep = declaration(alias, value.as_str()?, scope);
                    if dep.location.source.is_none() && dep.requested.is_none() {
                        doc.partial = true;
                    }
                    dep.optional |=
                        scope == "peer" && v["peerDependenciesMeta"][alias]["optional"] == true;
                    doc.declarations.push(dep);
                }
            }
        }
        "package-lock.json" | "npm-shrinkwrap.json" => {
            npm(&mut doc, &serde_json::from_str(body).ok()?)?;
        }
        "pnpm-lock.yaml" => pnpm(&mut doc, &serde_yaml_ng::from_str(body).ok()?)?,
        "yarn.lock" => yarn(&mut doc, body)?,
        "Cargo.toml" | "Cargo.lock" | "pyproject.toml" | "uv.lock" | "poetry.lock" => {
            let v: Value = toml::from_str(body).ok()?;
            doc.eco = if leaf.starts_with("Cargo") { RS } else { PY };
            doc.lock = matches!(leaf, "Cargo.lock" | "uv.lock" | "poetry.lock");
            if doc.lock {
                match leaf {
                    "Cargo.lock" if !matches!(v["version"].as_u64(), Some(3 | 4)) => return None,
                    "uv.lock" if v["version"] != 1 => return None,
                    "poetry.lock" if !text(&v["metadata"]["lock-version"]).starts_with("2.") => {
                        return None
                    }
                    _ => toml_lock(&mut doc, &v)?,
                }
            } else {
                let project = if doc.eco == RS {
                    &v["package"]
                } else {
                    &v["project"]
                };
                doc.product = project["name"].as_str().map(str::to_owned);
                doc.version = constraint(text(&project["version"]));
                if doc.eco == RS {
                    if v["workspace"].is_object() {
                        cargo_groups(&mut doc, &v["workspace"]);
                        doc.workspace = Some(std::mem::take(&mut doc.declarations));
                    }
                    cargo_groups(&mut doc, &v);
                    for (_, target) in pairs(&v["target"]) {
                        cargo_groups(&mut doc, target);
                    }
                } else {
                    for (deps, scope) in [
                        (&project["dependencies"], "runtime"),
                        (&v["build-system"]["requires"], "build"),
                        (&v["dependency-groups"]["dev"], "development"),
                    ] {
                        for dep in items(deps) {
                            requirement(&mut doc, text(dep), scope);
                        }
                    }
                    for (_, group) in pairs(&project["optional-dependencies"]) {
                        for dep in items(group) {
                            requirement(&mut doc, text(dep), "optional");
                        }
                    }
                    if !project.is_object() && v["tool"]["poetry"].is_object() {
                        doc.partial = true;
                    }
                }
            }
        }
        _ if leaf.starts_with("requirements") => {
            doc.eco = PY;
            doc.lock = false;
            for line in body.lines() {
                requirement(
                    &mut doc,
                    line,
                    if leaf.contains("dev") {
                        "development"
                    } else {
                        "runtime"
                    },
                );
            }
        }
        _ => return None,
    }
    if doc.product.as_deref().is_some_and(|name| !name_ok(name)) {
        doc.product = None;
        doc.partial = true;
    }
    for declarations in std::iter::once(&mut doc.declarations).chain(doc.workspace.iter_mut()) {
        declarations.retain(|d| {
            let valid = name_ok(&d.name) && name_ok(&d.alias);
            doc.partial |= !valid;
            valid
        });
    }
    doc.packages.retain_mut(|p| {
        p.children.retain(|s| name_ok(s));
        p.children.sort();
        p.children.dedup();
        let valid = name_ok(&p.name) && constraint(&p.version).is_some();
        doc.partial |= !valid;
        valid
    });
    Some(doc)
}
