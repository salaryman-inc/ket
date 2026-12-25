//! Workspace-wide lint rule enforcing self-documenting code:
//! Plain code comments (`// ...`, `/* ... */`) are forbidden in `crates/**/*.rs`.
//! Only rustdoc API documentation (`///`, `//!`, `/**`, `/*!`) and explicit
//! functional tool/lint directives (`// clippy:...`, `// rustfmt:...`, `// ket-lint:...`)
//! are permitted.

use std::fs;
use std::path::{Path, PathBuf};

const ALLOWED_DIRECTIVE_PREFIXES: &[&str] = &[
    "// clippy:",
    "// rustfmt:",
    "// ket-lint:",
    "// nolint",
    "// allow(",
    "// expect(",
    "// deny(",
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn is_allowed_line_comment(comment: &str) -> bool {
    if comment.starts_with("///") && !comment.starts_with("////") {
        return true;
    }
    if comment.starts_with("//!") {
        return true;
    }
    let lowered = comment.trim().to_ascii_lowercase();
    ALLOWED_DIRECTIVE_PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(prefix))
}

fn is_allowed_block_comment(comment: &str) -> bool {
    (comment.starts_with("/**") && !comment.starts_with("/***")) || comment.starts_with("/*!")
}

fn find_forbidden_comments(source: &str) -> Vec<(usize, String)> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut violations = Vec::new();

    while i < len {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }

        if b == b'r'
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let mut p = i + 1;
            let mut hashes = 0usize;
            while p < len && bytes[p] == b'#' {
                hashes += 1;
                p += 1;
            }
            if p < len && bytes[p] == b'"' {
                p += 1;
                while p < len {
                    if bytes[p] == b'\n' {
                        line += 1;
                    }
                    if bytes[p] == b'"' {
                        let mut matched = 0;
                        while matched < hashes
                            && p + 1 + matched < len
                            && bytes[p + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            p += 1 + hashes;
                            break;
                        }
                    }
                    p += 1;
                }
                i = p;
                continue;
            }
        }

        if b == b'"' {
            i += 1;
            while i < len {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }

        if b == b'\'' {
            if i + 2 < len && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if i + 3 < len && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
        }

        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let start = i;
            let comment_line = line;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            let text = source[start..i].trim_end();
            if !is_allowed_line_comment(text) {
                violations.push((comment_line, text.to_string()));
            }
            continue;
        }

        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let start = i;
            let comment_line = line;
            let mut depth = 1usize;
            i += 2;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'\n' {
                    line += 1;
                }
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let text = source[start..i].trim();
            if !is_allowed_block_comment(text) {
                let preview = text.lines().next().unwrap_or(text).to_string();
                violations.push((comment_line, preview));
            }
            continue;
        }

        i += 1;
    }

    violations
}

#[test]
fn forbid_non_doc_code_comments_across_workspace() {
    let crates_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    collect_rs_files(&crates_dir, &mut files);
    files.sort();
    assert!(!files.is_empty(), "Expected Rust source files under crates/");

    let mut all_violations = Vec::new();
    for file in files {
        let content = fs::read_to_string(&file).expect("read .rs source");
        for (line_no, snippet) in find_forbidden_comments(&content) {
            let rel = file
                .strip_prefix(&crates_dir)
                .unwrap_or(&file)
                .display();
            all_violations.push(format!("crates/{rel}:{line_no}: {snippet}"));
        }
    }

    assert!(
        all_violations.is_empty(),
        "Forbidden non-doc code comments detected (use self-documenting code, `///`/`//!` rustdoc API comments, or functional lint directives):\n{}",
        all_violations.join("\n")
    );
}
