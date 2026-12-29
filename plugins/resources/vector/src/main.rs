include!("../../partition.rs");
use serde_json::value::RawValue;
use std::collections::BTreeMap;

const EXTENSIONS: &[&str] = &[".svg", ".gltf"];
const OPERATIONS: &[&str] = &["ingest", "bind", "inspect", "verify", "contracts"];
const FIXTURE: &str = r#"<svg viewBox="0 0 1 1"><symbol id="ok"/></svg>"#;
fn sparse_read(_: &str, _: &Value, _: &[u8], size: usize) -> Result<Option<Value>, String> {
    if size > 1 << 20 {
        return Err("Vector exceeds bounded input".into());
    }
    Ok(None)
}
const fn read_limit(_: &str, size: usize) -> usize {
    size
}

type Parts<'a> = Vec<(String, &'a str, bool)>;

fn svg<'a>(s: &'a str, parts: &mut Parts<'a>, links: &mut Vec<Value>) -> Result<Value, String> {
    let doc = roxmltree::Document::parse_with_options(
        s,
        roxmltree::ParsingOptions {
            nodes_limit: 32768,
            ..Default::default()
        },
    )
    .map_err(|e| e.to_string())?;
    let root = doc.root_element();
    if !root.has_tag_name("svg") {
        return Err("Expected SVG".into());
    }
    let mut groups = vec![];
    let mut symbols = vec![];
    for n in doc.descendants().filter(roxmltree::Node::is_element) {
        if let Some(id) = n.attribute("id") {
            let tag = n.tag_name().name();
            if tag == "symbol" {
                symbols.push(id);
            }
            if tag == "g" {
                groups.push(id);
            }
            let range = n.range();
            let end = if n
                .descendants()
                .skip(1)
                .any(|child| child.attribute("id").is_some())
            {
                n.children().next().map_or(range.end, |c| c.range().start)
            } else {
                range.end
            };
            parts.push((format!("id:{id}"), &s[range.start..end], false));
        }
        if n.has_tag_name("use") {
            if let Some(id) = n
                .attributes()
                .find(|a| a.name() == "href")
                .and_then(|a| a.value().strip_prefix('#'))
            {
                links.push(
                    json!({"key":format!("id:{id}"),"relation":"use","offset":n.range().start}),
                );
            }
        }
    }
    Ok(
        json!({"format":"svg","viewBox":root.attribute("viewBox"),"symbols":symbols,"groups":groups}),
    )
}

fn gltf<'a>(s: &'a str, parts: &mut Parts<'a>) -> Result<Value, String> {
    let doc: BTreeMap<&str, &RawValue> = serde_json::from_str(s).map_err(|e| e.to_string())?;
    let asset: Value = serde_json::from_str(doc.get("asset").ok_or("Missing asset")?.get())
        .map_err(|e| e.to_string())?;
    if asset["version"] != "2.0" {
        return Err("Expected glTF 2.0".into());
    }
    let mut meta = json!({"format":"gltf"});
    for key in ["meshes", "materials", "animations", "buffers"] {
        let Some(raw) = doc.get(key) else { continue };
        let items: Vec<&RawValue> = serde_json::from_str(raw.get()).map_err(|e| e.to_string())?;
        let mut names = vec![];
        for (i, item) in items.iter().enumerate() {
            let v: Value = serde_json::from_str(item.get()).map_err(|e| e.to_string())?;
            if key == "buffers" {
                if let Some(uri) = v["uri"].as_str().filter(|u| u.starts_with("data:")) {
                    let data = uri.split_once(";base64,").ok_or("Unsupported buffer")?.1;
                    if Some(STANDARD.decode(data).map_err(|e| e.to_string())?.len() as u64)
                        != v["byteLength"].as_u64()
                    {
                        return Err("Buffer length mismatch".into());
                    }
                    parts.push((format!("buffer:{i}"), item.get(), true));
                }
            } else if let Some(name) = v["name"].as_str() {
                parts.push((format!("{key}:{name}"), item.get(), false));
                names.push(name.to_owned());
            }
        }
        meta[key] = json!(names);
    }
    Ok(meta)
}

fn respond(method: &str, p: &Value, data: &[u8], size: usize) -> Result<Value, String> {
    let path = p["path"].as_str().ok_or("Missing path")?;
    let s = std::str::from_utf8(data).map_err(|e| e.to_string())?;
    let mut spans = vec![];
    let mut links = vec![];
    let mut meta = if path.rsplit('.').next() == Some("svg") {
        svg(s, &mut spans, &mut links)?
    } else {
        gltf(s, &mut spans)?
    };
    meta["byte_len"] = json!(size);
    spans.sort_by_key(|(_, v, _)| v.as_ptr());
    let mut parts = vec![];
    let mut end = 0;
    for (key, part, blob) in spans {
        let start = part.as_ptr() as usize - s.as_ptr() as usize;
        if start > end {
            parts.push(json!({"key":format!("before:{key}"),"end":start}));
        }
        end = start + part.len();
        parts.push(json!({"key":key,"end":end,"blob":blob}));
    }
    if end < size {
        parts.push(json!({"key":"tail","end":size}));
    }
    for link in &mut links {
        let offset = link
            .as_object_mut()
            .unwrap()
            .remove("offset")
            .unwrap()
            .as_u64();
        let from = parts
            .iter()
            .find(|v| v["end"].as_u64() > offset)
            .ok_or("Invalid use")?;
        link["from"] = from["key"].clone();
        link["path"] = json!(path);
    }
    Ok(match method {
        "resource/inspect" => meta,
        "resource/contracts" => json!({"links":links}),
        "resource/verify" => json!({"passed":true}),
        _ => json!({"parts":parts,"metadata":{"format":meta["format"],"viewBox":meta["viewBox"]}}),
    })
}
