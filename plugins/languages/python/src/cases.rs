use std::collections::BTreeMap;
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
pub(super) struct PythonCaseDef {
    decorators: String,
    body: String,
}

fn leading_indent(line: &str) -> usize {
    line.bytes()
        .take_while(|b| matches!(b, b' ' | b'\t'))
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn paren_delta(line: &str) -> isize {
    let mut delta = 0isize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && (in_single || in_double) {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        if ch == '#' {
            break;
        }
        match ch {
            '(' | '[' | '{' => delta += 1,
            ')' | ']' | '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn parse_py_def_name(trimmed: &str) -> Option<&str> {
    let rest = trimmed
        .strip_prefix("async def ")
        .or_else(|| trimmed.strip_prefix("def "))?;
    let name = rest.split(['(', ' ', ':']).next()?.trim();
    (!name.is_empty()).then_some(name)
}

fn parse_py_class_name(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix("class ")?;
    let name = rest.split(['(', ':', ' ']).next()?.trim();
    (!name.is_empty()).then_some(name)
}

pub(super) fn extract_python_cases(source: &str) -> BTreeMap<String, PythonCaseDef> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = BTreeMap::new();
    let mut class_stack: Vec<(usize, String)> = Vec::new();
    let mut pending_decorators: Vec<(usize, String)> = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }

        let indent = leading_indent(line);
        while class_stack
            .last()
            .is_some_and(|(cls_indent, _)| indent <= *cls_indent)
        {
            class_stack.pop();
        }
        if pending_decorators
            .last()
            .is_some_and(|(dec_indent, _)| indent != *dec_indent)
        {
            pending_decorators.clear();
        }

        if trimmed.starts_with('@') {
            let mut dec = trimmed.to_owned();
            let mut depth = paren_delta(trimmed);
            i += 1;
            while depth > 0 && i < lines.len() {
                let next_trimmed = lines[i].trim();
                dec.push('\n');
                dec.push_str(next_trimmed);
                depth += paren_delta(next_trimmed);
                i += 1;
            }
            pending_decorators.push((indent, dec));
            continue;
        }

        if let Some(cls_name) = parse_py_class_name(trimmed) {
            pending_decorators.clear();
            class_stack.push((indent, cls_name.to_owned()));
            i += 1;
            continue;
        }

        if let Some(fn_name) = parse_py_def_name(trimmed) {
            let decorators = std::mem::take(&mut pending_decorators)
                .into_iter()
                .map(|(_, d)| d)
                .collect::<Vec<_>>()
                .join("\n");
            let start = i;
            let mut sig_depth = paren_delta(trimmed);
            i += 1;
            while sig_depth > 0 && i < lines.len() {
                sig_depth += paren_delta(lines[i].trim());
                i += 1;
            }
            while i < lines.len() {
                let body_line = lines[i];
                let body_trimmed = body_line.trim();
                if body_trimmed.is_empty() || body_trimmed.starts_with('#') {
                    i += 1;
                    continue;
                }
                if leading_indent(body_line) <= indent {
                    break;
                }
                i += 1;
            }
            let body = lines[start..i]
                .iter()
                .map(|l| l.trim_end())
                .collect::<Vec<_>>()
                .join("\n")
                .trim_end()
                .to_owned();

            let key = if class_stack.is_empty() {
                fn_name.to_owned()
            } else {
                let prefix = class_stack
                    .iter()
                    .map(|(_, name)| name.as_str())
                    .collect::<Vec<_>>()
                    .join("::");
                format!("{prefix}::{fn_name}")
            };
            out.insert(key, PythonCaseDef { decorators, body });
            continue;
        }

        pending_decorators.clear();
        i += 1;
    }

    out
}
