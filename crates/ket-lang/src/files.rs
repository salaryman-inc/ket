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
pub struct ProjectIgnores {
    root: PathBuf,
    rules: BTreeMap<PathBuf, Gitignore>,
}

impl ProjectIgnores {
    pub fn new(root: &Path) -> Self {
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

    pub fn ignored(&mut self, relative: &Path, is_dir: bool) -> Result<bool, String> {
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

pub fn project_files(root: &Path) -> Result<Vec<PathBuf>, String> {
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

pub(crate) fn source_extension(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    // Standalone test files stay byte-exact, including fixture imports and registration calls.
    if name.ends_with(".d.ts") || crate::suites::standalone_test(name) {
        return None;
    }
    Some(path.extension()?.to_str()?.to_ascii_lowercase())
}

pub(crate) fn is_text(path: &Path) -> Result<bool, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(!bytes.contains(&0) && std::str::from_utf8(&bytes).is_ok())
}

pub(crate) fn output_path(dir: &Path, relative: &str) -> Result<PathBuf, String> {
    let mut path = dir.to_owned();
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err(format!("Invalid export path {relative}"));
        };
        path.push(name);
        if SKIP.iter().any(|skip| name.eq_ignore_ascii_case(skip)) || path.is_symlink() {
            return Err(format!("Unsafe export path {relative}"));
        }
    }
    Ok(path)
}
