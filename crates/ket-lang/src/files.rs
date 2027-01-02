use ignore::gitignore::{Gitignore, GitignoreBuilder};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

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
    ".cargo",
];

const IGNORED_LOCAL_FILES: &[&str] = &[
    ".claude/settings.local.json",
    ".cursor/hooks.json",
    ".codex/hooks.json",
];

fn is_transient_ket_fs_file(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("tmp"))
        && (name.starts_with(crate::filesystem::STAGING_FILE_PREFIX)
            || name.starts_with(crate::filesystem::PROBE_FILE_PREFIX))
}

fn is_ignored_local_file(relative: &Path) -> bool {
    let mut parts = relative.components();
    let (Some(Component::Normal(first)), Some(Component::Normal(second)), None) =
        (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let (Some(dir), Some(file)) = (first.to_str(), second.to_str()) else {
        return false;
    };
    IGNORED_LOCAL_FILES.iter().any(|ignored| {
        ignored
            .split_once('/')
            .is_some_and(|(d, f)| dir.eq_ignore_ascii_case(d) && file.eq_ignore_ascii_case(f))
    })
}

#[allow(clippy::missing_const_for_fn)]
fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if !rest.starts_with("UNC\\") {
                return PathBuf::from(rest);
            }
        }
    }
    path
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
}

fn verify_existing_ancestor_within_root(root: &Path, target: &Path) -> Result<(), String> {
    if !root.exists() {
        return Ok(());
    }
    let canon_root =
        strip_verbatim(fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?);
    if is_symlink_path(target) {
        return Err(format!("Refusing symlink path {}", target.display()));
    }
    for ancestor in target.ancestors() {
        if ancestor.exists() {
            let canon_ancestor = strip_verbatim(
                fs::canonicalize(ancestor).map_err(|e| format!("{}: {e}", ancestor.display()))?,
            );
            if !canon_ancestor.starts_with(&canon_root) {
                return Err(format!(
                    "Path escapes root {}: {}",
                    root.display(),
                    target.display()
                ));
            }
            break;
        }
        if ancestor == root {
            break;
        }
    }
    Ok(())
}

/// Verify that `target`'s canonical parent directory (and `target` itself if present)
/// remains inside canonical `root` and is not a symlink.
pub fn verify_canonical_parent_within_root(root: &Path, target: &Path) -> Result<(), String> {
    let canon_root =
        strip_verbatim(fs::canonicalize(root).map_err(|e| format!("{}: {e}", root.display()))?);
    let parent = target
        .parent()
        .ok_or_else(|| format!("Missing parent directory for {}", target.display()))?;
    let canon_parent = strip_verbatim(
        fs::canonicalize(parent).map_err(|e| format!("{}: {e}", parent.display()))?,
    );
    if !canon_parent.starts_with(&canon_root) {
        return Err(format!(
            "Path escapes root {}: {}",
            root.display(),
            target.display()
        ));
    }
    if is_symlink_path(target) {
        return Err(format!("Refusing symlink path {}", target.display()));
    }
    if target.exists() {
        let canon_target = strip_verbatim(
            fs::canonicalize(target).map_err(|e| format!("{}: {e}", target.display()))?,
        );
        if !canon_target.starts_with(&canon_root) {
            return Err(format!(
                "Path escapes root {}: {}",
                root.display(),
                target.display()
            ));
        }
    }
    Ok(())
}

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
        if parts.peek().is_none() {
            return Err("Invalid empty project path".into());
        }
        if !is_dir && is_ignored_local_file(relative) {
            return Ok(true);
        }
        while let Some(part) = parts.next() {
            let Component::Normal(name) = part else {
                return Err(format!("Invalid project path {}", relative.display()));
            };
            let Some(name_str) = name.to_str() else {
                return Err(format!(
                    "Invalid non-UTF-8 project path {}",
                    relative.display()
                ));
            };
            let path = parent.join(name);
            if SKIP.iter().any(|skip| name_str.eq_ignore_ascii_case(skip)) || is_symlink_path(&path)
            {
                return Ok(true);
            }
            if let Err(reason) = ket_core::validate_path_component(name_str) {
                return Err(format!(
                    "Unsafe project path {}: {reason}",
                    relative.display()
                ));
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

struct RuleNode {
    matcher: Gitignore,
    parent: Option<Arc<Self>>,
}

fn matched_in_chain(chain: Option<&Arc<RuleNode>>, path: &Path, is_dir: bool) -> bool {
    let mut cur = chain;
    while let Some(node) = cur {
        let matched = node.matcher.matched(path, is_dir);
        if matched.is_ignore() {
            return true;
        }
        if matched.is_whitelist() {
            return false;
        }
        cur = node.parent.as_ref();
    }
    false
}

fn build_dir_gitignore(
    dir: &Path,
    has_gitignore: bool,
    has_ketignore: bool,
) -> Result<Option<Gitignore>, String> {
    if !has_gitignore && !has_ketignore {
        return Ok(None);
    }
    let mut builder = GitignoreBuilder::new(dir);
    if has_gitignore {
        if let Some(err) = builder.add(dir.join(".gitignore")) {
            return Err(err.to_string());
        }
    }
    if has_ketignore {
        if let Some(err) = builder.add(dir.join(".ketignore")) {
            return Err(err.to_string());
        }
    }
    builder.build().map(Some).map_err(|e| e.to_string())
}

fn scan_project_dir(
    root: &Path,
    dir: &Path,
    parent_chain: Option<Arc<RuleNode>>,
    out_files: &mut Vec<PathBuf>,
    out_subdirs: &mut Vec<(PathBuf, Option<Arc<RuleNode>>)>,
) -> Result<(), String> {
    let mut entries = Vec::new();
    let mut has_gitignore = false;
    let mut has_ketignore = false;

    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let kind = entry.file_type().map_err(|e| e.to_string())?;
        let file_name = entry.file_name();
        if kind.is_file() && !kind.is_symlink() {
            if file_name == ".gitignore" {
                has_gitignore = true;
            } else if file_name == ".ketignore" {
                has_ketignore = true;
            }
        }
        entries.push((entry.path(), file_name, kind));
    }

    let mut active_chain = parent_chain;
    let mut rules_loaded = false;

    for (path, file_name, kind) in entries {
        let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
        let is_dir = kind.is_dir();
        if !is_dir && is_ignored_local_file(rel) {
            continue;
        }
        let Some(name_str) = file_name.to_str() else {
            return Err(format!(
                "Invalid non-UTF-8 project path {}",
                rel.display()
            ));
        };
        if SKIP.iter().any(|skip| name_str.eq_ignore_ascii_case(skip))
            || kind.is_symlink()
            || (!is_dir && is_transient_ket_fs_file(name_str))
        {
            continue;
        }
        if let Err(reason) = ket_core::validate_path_component(name_str) {
            return Err(format!("Unsafe project path {}: {reason}", rel.display()));
        }
        if !rules_loaded {
            rules_loaded = true;
            if let Some(matcher) = build_dir_gitignore(dir, has_gitignore, has_ketignore)? {
                active_chain = Some(Arc::new(RuleNode {
                    matcher,
                    parent: active_chain,
                }));
            }
        }
        if matched_in_chain(active_chain.as_ref(), &path, is_dir) {
            continue;
        }
        if is_dir {
            out_subdirs.push((path, active_chain.clone()));
        } else if kind.is_file() {
            out_files.push(path);
        }
    }
    Ok(())
}

struct ParallelWalkState {
    queue: Vec<(PathBuf, Option<Arc<RuleNode>>)>,
    active: usize,
    error: Option<String>,
}

pub fn project_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut initial_dirs = Vec::new();
    scan_project_dir(root, root, None, &mut files, &mut initial_dirs)?;

    if initial_dirs.is_empty() {
        files.sort();
        return Ok(files);
    }

    let worker_count = thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(8);

    if worker_count <= 1 || initial_dirs.len() == 1 {
        let mut stack = initial_dirs;
        while let Some((dir, chain)) = stack.pop() {
            scan_project_dir(root, &dir, chain, &mut files, &mut stack)?;
        }
        files.sort();
        return Ok(files);
    }

    let state = Mutex::new(ParallelWalkState {
        queue: initial_dirs,
        active: 0,
        error: None,
    });
    let condvar = Condvar::new();
    let all_files = Mutex::new(files);

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let state_ref = &state;
            let cv_ref = &condvar;
            let files_ref = &all_files;
            scope.spawn(move || {
                let mut local_files = Vec::new();
                let mut local_dirs = Vec::new();
                loop {
                    let task = {
                        let mut guard = state_ref.lock().unwrap();
                        loop {
                            if guard.error.is_some() {
                                return;
                            }
                            if let Some(item) = guard.queue.pop() {
                                guard.active += 1;
                                break Some(item);
                            }
                            if guard.active == 0 {
                                cv_ref.notify_all();
                                break None;
                            }
                            guard = cv_ref.wait(guard).unwrap();
                        }
                    };
                    let Some((dir, chain)) = task else {
                        break;
                    };
                    local_dirs.clear();
                    let res = scan_project_dir(root, &dir, chain, &mut local_files, &mut local_dirs);
                    let mut guard = state_ref.lock().unwrap();
                    guard.active -= 1;
                    match res {
                        Ok(()) => {
                            if !local_dirs.is_empty() {
                                guard.queue.append(&mut local_dirs);
                                cv_ref.notify_all();
                            } else if guard.queue.is_empty() && guard.active == 0 {
                                cv_ref.notify_all();
                            }
                        }
                        Err(e) => {
                            if guard.error.is_none() {
                                guard.error = Some(e);
                            }
                            cv_ref.notify_all();
                            return;
                        }
                    }
                }
                if !local_files.is_empty() {
                    files_ref.lock().unwrap().append(&mut local_files);
                }
            });
        }
    });

    if let Some(err) = state.into_inner().unwrap().error {
        return Err(err);
    }
    let mut files = all_files.into_inner().unwrap();
    files.sort();
    Ok(files)
}

pub(crate) fn source_extension(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    if name.ends_with(".d.ts") || crate::suites::standalone_test(name) {
        return None;
    }
    Some(path.extension()?.to_str()?.to_ascii_lowercase())
}

pub(crate) fn is_text(path: &Path) -> Result<bool, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(!bytes.contains(&0) && std::str::from_utf8(&bytes).is_ok())
}

/// Validate `relative` against cross-platform and Windows NTFS bypasses and resolve
/// it safely under `dir`, ensuring no skipped directory, symlink, or root escape.
pub fn output_path(dir: &Path, relative: &str) -> Result<PathBuf, String> {
    ket_core::validate_relative_path(relative)
        .map_err(|e| format!("Unsafe export path {relative}: {e}"))?;
    let mut path = dir.to_owned();
    for part in Path::new(relative).components() {
        let Component::Normal(name) = part else {
            return Err(format!("Invalid export path {relative}"));
        };
        let Some(name_str) = name.to_str() else {
            return Err(format!("Invalid export path {relative}"));
        };
        path.push(name);
        if SKIP
            .iter()
            .any(|skip| name_str.trim_end_matches([' ', '.']).eq_ignore_ascii_case(skip))
            || is_symlink_path(&path)
        {
            return Err(format!("Unsafe export path {relative}"));
        }
    }
    verify_existing_ancestor_within_root(dir, &path)?;
    Ok(path)
}

/// Resolve an existing or candidate projected file path under `dir` with full path safety
/// and canonical containment verification.
pub fn resolve_output_file(dir: &Path, relative: &str) -> Result<PathBuf, String> {
    let dest = output_path(dir, relative)?;
    if dest.exists() {
        verify_canonical_parent_within_root(dir, &dest)?;
    }
    Ok(dest)
}

/// Validate `relative`, create parent directories under `dir`, verify the canonical parent
/// stays within canonical `dir`, and write `bytes`.
pub fn write_output_file(
    dir: &Path,
    relative: &str,
    bytes: impl AsRef<[u8]>,
) -> Result<PathBuf, String> {
    let dest = output_path(dir, relative)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    verify_canonical_parent_within_root(dir, &dest)?;
    fs::write(&dest, bytes).map_err(|e| format!("{}: {e}", dest.display()))?;
    Ok(dest)
}
