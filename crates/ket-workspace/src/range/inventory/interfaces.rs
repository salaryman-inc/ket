//! Read-only interface observations. Never add nodes, edges or assumptions.
use super::{entity_id, field, safe, Index, SemanticGraph, SemanticNode};
use ket_core::{EdgeKind, NodeKind};
use ket_lang::{normalize_route_path, sha512_hex};
use regex_automata::meta::Regex;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

static TOKENS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?x)
    //[^\n]* | /\*(?s:.*?)\*/ | \x23[^\n]*
    | "(?:\\.|[^"\\])*" | '(?:\\.|[^'\\])*' | `(?:\\.|[^`\\])*`
    | \b(?:fetch|(?:axios|client|Client|api|http|requests|httpx|app|router|Router|server)\.(?:get|post|put|patch|delete|head|options)
    | (?:query|execute|graphql|gql|publish|subscribe|getObject|putObject)|grpc\.unary|unary_unary|get_object|put_object)\s*\(
    | \bgql\b
"#).expect("interface tokens")
});
static SQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(select\s+[*\w.,\s]+?\s+from|insert\s+into|update|delete\s+from)\s+([a-z_][a-z0-9_.]*)(?:\s|\(|;|$)").unwrap()
});
static GRAPHQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(query|mutation|subscription)\s+([A-Za-z_]\w*)\b[^{]*\{\s*([A-Za-z_]\w*)\b")
        .unwrap()
});

#[derive(Default)]
struct Observation {
    protocol: &'static str,
    direction: &'static str,
    method: Option<String>,
    resource: Option<String>,
    service: Option<String>,
    config: Option<String>,
    root_field: Option<String>,
    local_key: Option<String>,
}

fn literal(input: &str) -> Option<(&str, &str)> {
    let quote = input
        .chars()
        .next()
        .filter(|q| matches!(q, '\'' | '"' | '`'))?;
    let (value, tail) = input[1..].split_once(quote)?;
    (!value.contains('\\')).then_some((value, tail.trim_start()))
}

fn config(input: &str) -> Option<String> {
    let name = input.strip_prefix("process.env.")?;
    (safe(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
    .then(|| name.to_owned())
}

fn http(call: &str, arg: &str) -> Observation {
    let (receiver, verb) = call.split_once('.').unwrap_or(("", "get"));
    let provider = matches!(receiver, "app" | "router" | "Router" | "server");
    let mut o = Observation {
        protocol: "http",
        direction: if provider { "provide" } else { "call" },
        method: Some(verb.to_ascii_uppercase()),
        ..Observation::default()
    };
    let (raw, tail) = literal(arg).unwrap_or_else(|| {
        let end = arg.find([',', ')']).unwrap_or(arg.len());
        o.config = config(arg[..end].trim());
        ("", &arg[end..])
    });
    if !tail.starts_with([',', ')']) {
        return o;
    }
    if call == "fetch" {
        if let Some(options) = tail
            .strip_prefix(',')
            .and_then(|s| s.trim_start().strip_prefix('{'))
        {
            let options = options.split('}').next().unwrap_or_default();
            if let Some((_, value)) = options
                .trim_start()
                .strip_prefix("method")
                .and_then(|s| s.split_once(':'))
            {
                o.method = literal(value.trim_start())
                    .map(|(v, _)| v.to_ascii_uppercase())
                    .filter(|s| {
                        matches!(
                            s.as_str(),
                            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
                        )
                    });
            }
        }
    }
    let raw = raw.split(['?', '#']).next().unwrap_or_default();
    let path = if let Some(rest) = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
    {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let host = authority.rsplit('@').next().unwrap_or_default();
        if host.is_empty()
            || host.contains(['$', '{'])
            || super::redact_secret_patterns(host) != host
        {
            return o;
        }
        let Ok(url) = url::Url::parse(raw) else {
            return o;
        };
        let origin = url.origin().ascii_serialization();
        if origin.len() <= 512 && super::redact_secret_patterns(&origin) == origin {
            o.service = Some(origin);
        }
        normalize_route_path(path)
    } else if let Some((expr, path)) = raw.strip_prefix("${").and_then(|v| v.split_once('}')) {
        o.config = config(expr);
        if !path.starts_with('/') {
            return o;
        }
        normalize_route_path(path)
    } else if raw.starts_with('/') && !raw.starts_with("//") {
        let path = normalize_route_path(raw);
        if let Some(method) = &o.method {
            o.local_key = Some(format!("{method} {path}"));
        }
        path
    } else {
        return o;
    };
    if path.len() <= 512 && safe(&path.replace("{param}", "x")) && !path.contains('$') {
        o.resource = Some(path);
    } else {
        o.local_key = None;
    }
    o
}

fn statement(value: &str) -> Option<Observation> {
    for re in [&*SQL, &*GRAPHQL] {
        let mut captures = re.create_captures();
        re.captures(value, &mut captures);
        if !captures.is_match() {
            continue;
        }
        let group = |i| &value[captures.get_group(i).unwrap().range()];
        let method = group(1).split_whitespace().next()?.to_ascii_lowercase();
        let name = field(group(2))?.to_owned();
        let (protocol, direction, key) = if captures.get_group(3).is_some() {
            let root = match method.as_str() {
                "query" => "Query",
                "mutation" => "Mutation",
                _ => "Subscription",
            };
            ("graphql", "call", format!("{root}.{}", group(3)))
        } else {
            (
                "sql",
                if method == "select" { "read" } else { "write" },
                name.clone(),
            )
        };
        return Some(Observation {
            protocol,
            direction,
            resource: Some(name),
            method: Some(method),
            root_field: captures
                .get_group(3)
                .and_then(|m| field(&value[m.range()]))
                .map(str::to_owned),
            local_key: Some(key),
            ..Observation::default()
        });
    }
    None
}

fn observe(call: &str, arg: &str) -> Option<Observation> {
    let (protocol, direction) = match call {
        "query" | "execute" | "graphql" | "gql" => return statement(literal(arg)?.0),
        "publish" => ("message", "publish"),
        "subscribe" => ("message", "subscribe"),
        "getObject" | "get_object" => ("storage", "read"),
        "putObject" | "put_object" => ("storage", "write"),
        "grpc.unary" | "unary_unary" => ("grpc", "call"),
        _ => return Some(http(call, arg)),
    };
    let mut o = Observation {
        protocol,
        direction,
        ..Observation::default()
    };
    let arg = if protocol == "storage" {
        let bucket = arg.strip_prefix('{').unwrap_or(arg).trim_start();
        bucket
            .strip_prefix("Bucket")
            .and_then(|v| v.trim_start().strip_prefix([':', '=']))
            .map_or(arg, str::trim_start)
    } else {
        arg
    };
    if let Some((name, tail)) = literal(arg) {
        if tail.starts_with([',', ')', '}']) && safe(name) && !name.contains('$') {
            if protocol == "grpc" {
                let (service, method) = name.strip_prefix('/')?.split_once('/')?;
                if method.contains('/') {
                    return None;
                }
                o.service = Some(field(service)?.to_owned());
                o.method = Some(field(method)?.to_owned());
                o.resource = Some(name.to_owned());
            } else if !name.contains('/') {
                o.resource = Some(name.to_owned());
            }
        }
    } else {
        o.config = config(arg.split([',', ')']).next()?.trim());
    }
    Some(o)
}

type Routes = BTreeMap<String, BTreeSet<String>>;

fn candidates(
    graph: &SemanticGraph,
    node: &SemanticNode,
    routes: &Routes,
    o: &Observation,
) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let Some(key) = &o.local_key else { return ids };
    if o.direction == "call" && o.protocol == "http" {
        if let Some(handlers) = routes.get(key) {
            ids.extend(handlers.iter().cloned());
        }
    }
    for edge in &node.edges {
        if !matches!(edge.kind, EdgeKind::UsesResource | EdgeKind::Implements) {
            continue;
        }
        let Some(target) = graph.get_node(&edge.to) else {
            continue;
        };
        let matched = match (&target.kind, o.protocol) {
            (NodeKind::HttpRoute, "http") => target
                .name
                .split_once(' ')
                .is_some_and(|(m, p)| format!("{m} {}", normalize_route_path(p)) == *key),
            (NodeKind::DbTable, "sql") => target.name.eq_ignore_ascii_case(key),
            (NodeKind::GraphQlOperation, "graphql") => target.name == *key,
            _ => false,
        };
        if matched {
            ids.insert(entity_id(&target.id));
        }
    }
    ids
}

pub(super) fn extend(graph: &SemanticGraph, out: &mut Index) {
    let mut routes = Routes::new();
    let mut observations = Vec::new();
    for node in graph.nodes.values().filter(|n| {
        !n.kind.is_polyglot_resource() && n.kind != NodeKind::Asset && !n.kind.is_secret()
    }) {
        let body = &node.body;
        for token in TOKENS.find_iter(body) {
            let head = &body[token.range()];
            if head.starts_with(['/', '#']) || (!head.ends_with('(') && head != "gql") {
                continue;
            }
            let call = head.trim_end_matches('(').trim_end();
            let start = token.start();
            let offset = token.end();
            let window = &body[offset..];
            let arg = window[..window.floor_char_boundary(window.len().min(4096))].trim_start();
            let Some(o) = observe(call, arg) else {
                continue;
            };
            if o.direction == "provide" {
                if let Some(key) = &o.local_key {
                    routes
                        .entry(key.clone())
                        .or_default()
                        .insert(entity_id(&node.id));
                }
            }
            observations.push((node, start, offset, o));
        }
    }
    for (node, start, end, o) in observations {
        let local = candidates(graph, node, &routes, &o);
        let status = match local.len() {
            0 if o.direction == "provide" => "provided",
            0 => "unresolved",
            1 => "local",
            _ => "ambiguous",
        };
        let mut unresolved = Vec::new();
        if o.resource.is_none() {
            unresolved.push("resource");
        }
        if o.protocol == "http" && o.method.is_none() {
            unresolved.push("method");
        }
        if status == "unresolved" || status == "ambiguous" {
            unresolved.push("target");
        }
        let source = entity_id(&node.id);
        let id = sha512_hex(format!("interface:{source}:{start}").as_bytes());
        out.rows.insert(format!("i-{id}"),json!({
            "type":"interface","source":source,"origin":"derived","span":{"start":start,"end":end},
            "protocol":o.protocol,"direction":o.direction,"method":o.method,"resource":o.resource,
            "service":o.service,"config":o.config,"rootField":o.root_field,"status":status,"candidates":local,"unresolved":unresolved
        }));
    }
}
