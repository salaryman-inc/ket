//! Shared wire format and exact artifact identities for offline deployment evidence.
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, Write},
};

pub(crate) type Files = BTreeMap<String, String>;

pub(crate) fn serve(id: &str, extensions: &[&str], analyze: fn(&Files) -> Graph) -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let msg: Value = serde_json::from_str(&line?)?;
        let result = match msg["method"].as_str() {
            Some("plugin/capabilities") => {
                json!({"protocol":"ket.plugin/v2","id":id,"extensions":extensions})
            }
            Some("plugin/analyze") => {
                let graph = analyze(&serde_json::from_value(msg["params"]["files"].clone())?);
                json!({"rows":graph.rows,"incomplete":graph.incomplete})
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

pub(crate) fn documents(
    text: &str,
) -> impl Iterator<Item = Result<Value, serde_yaml_ng::Error>> + '_ {
    serde_yaml_ng::Deserializer::from_str(text).map(Value::deserialize)
}

pub(crate) fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

pub(crate) fn list(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

#[derive(Default)]
pub(crate) struct Graph {
    pub(crate) rows: BTreeMap<String, Value>,
    pub(crate) incomplete: bool,
}

impl Graph {
    pub(crate) fn node(
        &mut self,
        file: &str,
        doc: usize,
        namespace: &str,
        kind: &str,
        key: &str,
    ) -> String {
        let id = format!(
            "n-{:x}",
            Sha512::digest(format!(
                "ket/deployment/v1/{file}:{doc}:{namespace}:{kind}:{key}"
            ))
        );
        self.rows.entry(id.clone()).or_insert_with(||json!({
            "type":"deployment","kind":kind,"name":key,"namespace":namespace,"file":file,
            "document":doc,"origin":"derived","unknown":[],
            "handler":if kind=="Image" {"artifact"} else {env!("CARGO_PKG_NAME").trim_start_matches("ket-lang-")},
            "version":env!("CARGO_PKG_VERSION")
        }));
        id
    }

    pub(crate) fn edge(&mut self, source: &str, kind: &str, target: &str) {
        let key = format!(
            "r-{:x}",
            Sha512::digest(format!("{source}/{kind}/{target}"))
        );
        self.rows.insert(key,json!({"type":"relationship","source":source,"target":target,"kind":kind,"origin":"derived"}));
    }

    pub(crate) fn unknown(&mut self, id: &str, reason: &str) {
        self.incomplete = true;
        let reasons = self.rows.get_mut(id).unwrap()["unknown"]
            .as_array_mut()
            .unwrap();
        if !reasons.iter().any(|v| v == reason) {
            reasons.push(json!(reason));
        }
    }

    pub(crate) fn image(&mut self, owner: &str, raw: &str, relation: &str) {
        let (base, digest) = raw
            .split_once('@')
            .map_or((raw, None), |(b, d)| (b, Some(d)));
        let (repo, tag) = base
            .rsplit_once(':')
            .filter(|(_, t)| !t.contains('/'))
            .map_or((base, None), |(r, t)| (r, Some(t)));
        let valid = raw.len() <= 512
            && repo.split('/').enumerate().all(|(i, part)| {
                name(part)
                    || (i == 0
                        && repo.contains('/')
                        && part
                            .split_once(':')
                            .is_some_and(|(host, p)| name(host) && p.parse::<u16>().is_ok()))
            })
            && tag.is_none_or(name)
            && digest.is_none_or(|d| {
                d.strip_prefix("sha256:")
                    .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            });
        if !valid {
            self.unknown(
                owner,
                if raw.contains('$') {
                    "build_argument"
                } else {
                    "invalid_image"
                },
            );
            return;
        }
        let id = self.node("", 0, "", "Image", raw);
        let row = self.rows.get_mut(&id).unwrap();
        row["repository"] = json!(repo);
        row["tag"] = json!(tag);
        row["digest"] = json!(digest);
        row["mutable"] = json!(digest.is_none());
        if relation == "compose_image" {
            self.edge(owner, relation, &id);
        } else {
            self.edge(&id, relation, owner);
        }
    }
}
