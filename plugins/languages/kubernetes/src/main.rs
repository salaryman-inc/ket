//! Offline manifest evidence. Template sources are never rendered.
#[path = "../../evidence.rs"]
mod evidence;
use evidence::{documents, list, name, Files, Graph};
use serde_json::{json, Value};
use std::collections::BTreeMap;

struct Resource {
    id: String,
    namespace: String,
    kind: String,
    key: String,
    doc: Value,
}

impl Resource {
    fn pod(&self) -> Option<&Value> {
        match self.kind.as_str() {
            "Pod" => Some(&self.doc),
            "Deployment" | "StatefulSet" | "DaemonSet" | "Job" | "ReplicaSet" => {
                Some(&self.doc["spec"]["template"])
            }
            "CronJob" => Some(&self.doc["spec"]["jobTemplate"]["spec"]["template"]),
            _ => None,
        }
    }
    fn reference(
        &self,
        g: &mut Graph,
        resources: &[Self],
        kind: &str,
        key: &Value,
        relation: &str,
    ) {
        if key.is_null() {
            return;
        }
        let Some(key) = key.as_str().filter(|s| name(s)) else {
            g.unknown(&self.id, "unresolved_reference");
            return;
        };
        let mut count = 0;
        for r in resources
            .iter()
            .filter(|r| r.namespace == self.namespace && r.kind == kind && r.key == key)
        {
            count += 1;
            if kind == "Service" {
                g.edge(&r.id, relation, &self.id);
            } else {
                g.edge(&self.id, relation, &r.id);
            }
        }
        if count == 0 {
            let id = g.node("", 0, &self.namespace, kind, key);
            g.unknown(&id, "missing_declaration");
            if kind == "Service" {
                g.edge(&id, relation, &self.id);
            } else {
                g.edge(&self.id, relation, &id);
            }
        } else if count > 1 {
            g.unknown(&self.id, "ambiguous_reference");
        }
    }
    fn analyze(&self, g: &mut Graph, resources: &[Self]) {
        let id = &self.id;
        let mut ports = Vec::new();
        let reference =
            |g: &mut Graph, kind, key| self.reference(g, resources, kind, key, "references");
        if let Some(pod) = self.pod() {
            let spec = &pod["spec"];
            reference(g, "ServiceAccount", &spec["serviceAccountName"]);
            for pull in list(&spec["imagePullSecrets"]) {
                reference(g, "Secret", &pull["name"]);
            }
            for volume in list(&spec["volumes"]) {
                if let Some(key) = volume["name"].as_str().filter(|s| name(s)) {
                    let row = g.rows.get_mut(id).unwrap();
                    if row["volumes"].is_null() {
                        row["volumes"] = json!([]);
                    }
                    row["volumes"].as_array_mut().unwrap().push(json!(key));
                }
                reference(g, "ConfigMap", &volume["configMap"]["name"]);
                reference(g, "Secret", &volume["secret"]["secretName"]);
                reference(
                    g,
                    "PersistentVolumeClaim",
                    &volume["persistentVolumeClaim"]["claimName"],
                );
            }
            if !spec["containers"].is_array() {
                g.unknown(id, "unresolved_reference");
            }
            for c in list(&spec["containers"]).chain(list(&spec["initContainers"])) {
                g.image(id, c["image"].as_str().unwrap_or(""), "workload_image");
                for p in list(&c["ports"]) {
                    ports.push(json!({"port":port(&p["containerPort"]),"name":port(&p["name"])}));
                }
                for e in list(&c["env"]) {
                    reference(g, "ConfigMap", &e["valueFrom"]["configMapKeyRef"]["name"]);
                    reference(g, "Secret", &e["valueFrom"]["secretKeyRef"]["name"]);
                }
                for e in list(&c["envFrom"]) {
                    reference(g, "ConfigMap", &e["configMapRef"]["name"]);
                    reference(g, "Secret", &e["secretRef"]["name"]);
                }
            }
        } else if self.kind == "Service" {
            let spec = &self.doc["spec"];
            for p in list(&spec["ports"]) {
                ports.push(json!({"name":port(&p["name"]),"port":port(&p["port"]),"target":port(&p["targetPort"])}));
            }
            let mut matches = 0;
            if let Some(selector) = spec["selector"].as_object().filter(|s| !s.is_empty()) {
                for r in resources.iter().filter(|r| r.namespace == self.namespace) {
                    if let Some(pod) = r.pod() {
                        let labels = &pod["metadata"]["labels"];
                        if selector
                            .iter()
                            .all(|(k, v)| v.is_string() && labels[k] == *v)
                        {
                            g.edge(&r.id, "selected_by", id);
                            matches += 1;
                        }
                    }
                }
            }
            match matches {
                0 => g.unknown(id, "unresolved_selector"),
                1 => {}
                _ => g.unknown(id, "ambiguous_selector"),
            }
        } else if self.kind == "Ingress" {
            let spec = &self.doc["spec"];
            for tls in list(&spec["tls"]) {
                reference(g, "Secret", &tls["secretName"]);
            }
            for backend in spec.get("defaultBackend").into_iter().chain(
                list(&spec["rules"]).flat_map(|r| list(&r["http"]["paths"]).map(|p| &p["backend"])),
            ) {
                let service = &backend["service"];
                if service["name"].is_null() {
                    g.unknown(id, "unresolved_reference");
                    continue;
                }
                self.reference(g, resources, "Service", &service["name"], "ingress_backend");
                ports.push(json!({"service":port(&service["name"]),"port":port(service["port"].get("name").unwrap_or_else(|| &service["port"]["number"]))}));
            }
        }
        if !ports.is_empty() {
            g.rows.get_mut(id).unwrap()["ports"] = json!(ports);
        }
    }
}

fn port(v: &Value) -> Option<&Value> {
    (v.as_u64().is_some_and(|n| n <= 65535) || v.as_str().is_some_and(name)).then_some(v)
}

fn source(doc: &str) -> Option<&str> {
    doc.lines()
        .take_while(|s| s.is_empty() || s.starts_with('#'))
        .find_map(|s| s.strip_prefix("# Source: "))
        .filter(|s| {
            s.len() <= 512
                && s.contains("/templates/")
                && s.split('/').all(|p| name(p) && p != ".." && p != ".")
        })
}

fn analyze(files: &Files) -> Graph {
    let mut graph = Graph::default();
    let mut resources = Vec::new();
    let mut templates = BTreeMap::new();
    for (file, text) in files {
        let leaf = file.rsplit('/').next().unwrap();
        let kind = match leaf {
            "Chart.yaml" | "Chart.yml" => "Chart",
            "values.yaml" | "values.yml" => "Values",
            _ if file.starts_with("templates/") || file.contains("/templates/") => "Template",
            _ => continue,
        };
        let id = graph.node(file, 0, "", kind, leaf);
        if kind == "Template" {
            templates.insert(file.as_str(), id.clone());
            if text.contains("{{") {
                graph.unknown(
                    &id,
                    if text.contains(".Values") {
                        "helm_value"
                    } else {
                        "template"
                    },
                );
            }
        }
    }
    for (file, id) in &templates {
        let root = file.split_once("templates/").unwrap().0;
        for (leaf, kind, relation) in [
            ("Chart.yaml", "Chart", "chart_template"),
            ("values.yaml", "Values", "values_source"),
            ("Chart.yml", "Chart", "chart_template"),
            ("values.yml", "Values", "values_source"),
        ] {
            let path = format!("{root}{leaf}");
            if files.contains_key(&path) {
                let parent = graph.node(&path, 0, "", kind, leaf);
                graph.edge(&parent, relation, id);
            }
        }
    }
    for (file, text) in files {
        if templates.contains_key(file.as_str())
            || matches!(
                file.rsplit('/').next(),
                Some("Chart.yaml" | "Chart.yml" | "values.yaml" | "values.yml")
            )
        {
            continue;
        }
        let normalized = text.replace("\r\n", "\n");
        for (index, part) in normalized
            .strip_prefix("---\n")
            .unwrap_or(&normalized)
            .split("\n---\n")
            .enumerate()
        {
            for doc in documents(part) {
                let Ok(doc) = doc else {
                    graph.incomplete = true;
                    break;
                };
                if doc.is_null() {
                    continue;
                }
                let kind = doc["kind"].as_str().unwrap_or("");
                let meta = &doc["metadata"];
                let key = meta["name"].as_str().unwrap_or("");
                let ns = meta
                    .get("namespace")
                    .map_or("default", |n| n.as_str().unwrap_or(""));
                let expected = match kind {
                    "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" => "apps/v1",
                    "Job" | "CronJob" => "batch/v1",
                    "Ingress" => "networking.k8s.io/v1",
                    "Pod"
                    | "Service"
                    | "Secret"
                    | "ServiceAccount"
                    | "PersistentVolumeClaim"
                    | "ConfigMap" => "v1",
                    _ => {
                        graph.incomplete = true;
                        continue;
                    }
                };
                if !name(key) || !name(ns) || doc["apiVersion"] != expected {
                    graph.incomplete = true;
                    continue;
                }
                if resources.len() >= 2048 {
                    graph.incomplete = true;
                    break;
                }
                let id = graph.node(file, index, ns, kind, key);
                if let Some(path) = source(part) {
                    graph.rows.get_mut(&id).unwrap()["template"] = json!(path);
                    for (template, tid) in &templates {
                        if *template == path || template.ends_with(&format!("/{path}")) {
                            graph.edge(tid, "rendered_from", &id);
                        }
                    }
                }
                resources.push(Resource {
                    id,
                    namespace: ns.into(),
                    kind: kind.into(),
                    key: key.into(),
                    doc,
                });
            }
        }
    }
    for resource in &resources {
        if graph.rows.len() >= 20000 {
            graph.incomplete = true;
            break;
        }
        resource.analyze(&mut graph, &resources);
    }
    graph
}
fn main() -> std::io::Result<()> {
    evidence::serve("kubernetes", &[".yaml", ".yml"], analyze)
}
