//! Lens-local equivalents of the shared asset and ignore helpers planned for #43.
use base64::{engine::general_purpose::STANDARD, Engine};
use ket_core::{Contract, NodeKind, SemanticNode};
use sha2::{Digest, Sha384};

const BLOB: &str = "\0ket-blob:sha384:";

/// Keep stable path IDs and the legacy escaping for text. Binary and large payloads
/// travel inline in patches.
pub(super) fn asset_node(relative: &str, bytes: &[u8]) -> SemanticNode {
    let body = match std::str::from_utf8(bytes) {
        Ok(text) if bytes.len() < 1024 * 1024 && !bytes.contains(&0) => text.replace("@{", "@@{"),
        _ => format!(
            "{BLOB}{}:{}",
            hex::encode(Sha384::digest(bytes)),
            STANDARD.encode(bytes)
        ),
    };
    SemanticNode {
        id: format!("asset_{}", &hex::encode(Sha384::digest(relative))[..10]),
        module: "__assets__".into(),
        kind: NodeKind::Asset,
        name: relative.into(),
        language: "asset".into(),
        file_path: Some(relative.into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: vec![],
        exported: false,
        is_default_export: false,
        contract: Contract {
            signature: "asset".into(),
            behavior_tags: vec!["opaque_asset".into()],
        },
        body,
        edges: vec![],
        external_imports: vec![],
    }
}

pub(super) fn binary_asset_digest(node: &SemanticNode) -> Option<&str> {
    if node.kind != NodeKind::Asset {
        return None;
    }
    let body = node.body.strip_prefix(BLOB)?;
    Some(body.split_once(':').map_or(body, |(hash, _)| hash))
}

pub(super) fn asset_bytes(node: &SemanticNode) -> Result<Vec<u8>, String> {
    if node.kind != NodeKind::Asset {
        return Err(format!("{} is not an asset", node.id));
    }
    if let Some(hash) = binary_asset_digest(node) {
        let (_, content) = node.body.rsplit_once(':').ok_or("Missing asset payload")?;
        let bytes = STANDARD.decode(content).map_err(|e| e.to_string())?;
        if hex::encode(Sha384::digest(&bytes)) != hash {
            return Err(format!("Asset digest mismatch for {}", node.name));
        }
        return Ok(bytes);
    }
    Ok(node.body.replace("@@{", "@{").into_bytes())
}

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

const SKIP: &[&str] = &[
    "node_modules",
    ".git",
    ".ket",
    ".ket-lens",
    ".next",
    ".svelte-kit",
    "dist",
    "target",
    "__pycache__",
    ".venv",
];

/// Nested Git-style rules for existing files and proposed writes or deletions.
#[derive(Debug)]
pub(super) struct ProjectIgnores {
    root: PathBuf,
    rules: BTreeMap<PathBuf, Gitignore>,
}

impl ProjectIgnores {
    pub(super) fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            rules: BTreeMap::new(),
        }
    }

    fn rules_at(&mut self, dir: &Path) -> Result<&Gitignore, String> {
        if !self.rules.contains_key(dir) {
            let mut builder = GitignoreBuilder::new(dir);
            for name in [".gitignore", ".ketignore"] {
                let file = dir.join(name);
                if file.is_file() && !file.is_symlink() {
                    if let Some(err) = builder.add(file) {
                        return Err(err.to_string());
                    }
                }
            }
            self.rules
                .insert(dir.to_owned(), builder.build().map_err(|e| e.to_string())?);
        }
        Ok(&self.rules[dir])
    }

    pub(super) fn ignored(&mut self, relative: &Path, is_dir: bool) -> Result<bool, String> {
        let mut parent = self.root.clone();
        let mut parts = relative.components().peekable();
        while let Some(part) = parts.next() {
            let Component::Normal(name) = part else {
                return Err(format!("Invalid project path {}", relative.display()));
            };
            let path = parent.join(name);
            if SKIP.iter().any(|skip| name.eq_ignore_ascii_case(skip)) || path.is_symlink() {
                return Ok(true);
            }
            let directory = is_dir || parts.peek().is_some();
            for dir in parent.ancestors() {
                let matched = self.rules_at(dir)?.matched(&path, directory);
                if matched.is_ignore() {
                    return Ok(true);
                }
                if matched.is_whitelist() || dir == self.root {
                    break;
                }
            }
            parent = path;
        }
        Ok(false)
    }
}

pub(super) fn project_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut ignores = ProjectIgnores::new(root);
    let mut dirs = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|e| e.to_string())?;
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            if ignores.ignored(rel, kind.is_dir())? {
                continue;
            }
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}
