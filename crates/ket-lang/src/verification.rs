use crate::files::write_output_file;
use crate::sandbox::SandboxPolicy;
use ket_core::{NodeKind, ProjectedModule, SemanticGraph};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

/// The overlay contains graph state, never a copy of stale source files from the checkout.
/// Only dependency directories are linked, after projection has finished.
pub(crate) struct Workspace {
    _temp: tempfile::TempDir,
    pub(crate) root: PathBuf,
    pub(crate) sources: PathBuf,
    pub(crate) original: Option<PathBuf>,
    pub(crate) linked_dep_paths: BTreeSet<PathBuf>,
}

fn overlay_roots(
    graph: &SemanticGraph,
    markers: &[&str],
) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let key = if markers.contains(&"package.json") {
        "npm"
    } else if markers.contains(&"pyproject.toml") {
        "python"
    } else {
        "cargo"
    };
    if let Some(root) = graph.dependency_root(key) {
        // A staged environment is a boundary even for an empty or nested-only workspace.
        return Ok(Some((root.to_owned(), root.to_owned())));
    }
    let Some(root) = graph.project_root() else {
        return Ok(None);
    };
    let source = std::path::absolute(root).map_err(|e| e.to_string())?;
    let project = resolve_project_dir(&source, markers);
    Ok(Some((source, project)))
}

impl Workspace {
    pub(crate) fn new(graph: &SemanticGraph, markers: &[&str]) -> Result<Self, String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let root = temp.path().to_owned();
        let (sources, original, _) = Self::prepare_overlay(&root, graph, markers)?;
        for node in graph.nodes.values().filter(|n| n.kind == NodeKind::Asset) {
            crate::assets::write_asset_for_graph(&sources, graph, node, true)?;
        }
        Ok(Self {
            _temp: temp,
            root,
            sources,
            original,
            linked_dep_paths: BTreeSet::new(),
        })
    }

    pub(crate) fn prepare_overlay(
        root: &Path,
        graph: &SemanticGraph,
        markers: &[&str],
    ) -> Result<(PathBuf, Option<PathBuf>, String), String> {
        let mut sources = root.to_owned();
        let mut original = None;
        let mut hasher = Sha256::new();
        if let Some((source, project)) = overlay_roots(graph, markers)? {
            let prefix = source.strip_prefix(&project).map_err(|e| e.to_string())?;
            sources = root.join(prefix);
            original = Some(project.clone());
            hasher.update(project.to_string_lossy().as_bytes());
            hasher.update([0]);
            hasher.update(source.to_string_lossy().as_bytes());
            if project != source {
                for file in crate::project_files(&project)? {
                    if !file.starts_with(&source) {
                        let rel = file.strip_prefix(&project).map_err(|e| e.to_string())?;
                        let dest = root.join(rel);
                        copy_file(&file, &dest)?;
                        record_file_metadata(&mut hasher, rel, &file)?;
                    }
                }
            }
        }
        fs::create_dir_all(&sources).map_err(|e| e.to_string())?;
        Ok((sources, original, hex::encode(hasher.finalize())))
    }

    pub(crate) fn project_fingerprint(
        graph: &SemanticGraph,
        markers: &[&str],
    ) -> Result<String, String> {
        let mut hasher = Sha256::new();
        if let Some((source, project)) = overlay_roots(graph, markers)? {
            hasher.update(project.to_string_lossy().as_bytes());
            hasher.update([0]);
            hasher.update(source.to_string_lossy().as_bytes());
            if project != source {
                for file in crate::project_files(&project)? {
                    if !file.starts_with(&source) {
                        let rel = file.strip_prefix(&project).map_err(|e| e.to_string())?;
                        record_file_metadata(&mut hasher, rel, &file)?;
                    }
                }
            }
        }
        Ok(hex::encode(hasher.finalize()))
    }

    pub(crate) fn write(&self, modules: &[ProjectedModule]) -> Result<Vec<PathBuf>, String> {
        let mut files = vec![];
        let mut written_paths = BTreeSet::new();
        for module in modules {
            let rel = module.file_path.as_deref().unwrap_or(&module.file_name);
            let path = write_output_file(&self.sources, rel, &module.code)?;
            written_paths.insert(rel.to_string());
            files.push(path);
        }
        for module in modules {
            let rel = module.file_path.as_deref().unwrap_or(&module.file_name);
            if let Some(stem) = rel.strip_suffix(".pyi") {
                let runtime_rel = format!("{stem}.py");
                if !written_paths.contains(&runtime_rel) {
                    let _ = write_output_file(&self.sources, &runtime_rel, &module.code)?;
                }
            }
        }
        Ok(files)
    }

    pub(crate) fn ancestors<'a>(&'a self, file: &'a Path) -> impl Iterator<Item = &'a Path> {
        ancestors_in(&self.root, file)
    }

    pub(crate) fn configs(&self, files: &[PathBuf], name: &str) -> BTreeSet<PathBuf> {
        configs_in(&self.root, files, name)
    }

    pub(crate) fn link_dependencies(&mut self, files: &[PathBuf]) -> Result<(), String> {
        let mut linked = BTreeSet::new();
        let mut dep_links = BTreeMap::new();
        link_dependencies_in(
            &self.root,
            self.original.as_deref(),
            files,
            &mut linked,
            &mut self.linked_dep_paths,
            &mut dep_links,
        )
    }

    pub(crate) fn policy_with_deps(&self, policy: &SandboxPolicy) -> SandboxPolicy {
        policy
            .clone()
            .with_extra_read_paths(self.linked_dep_paths.iter().cloned())
    }
}

pub(crate) fn resolve_project_dir(source: &Path, markers: &[&str]) -> PathBuf {
    source
        .ancestors()
        .find(|dir| {
            markers.iter().any(|marker| dir.join(marker).exists()) || dir.join(".git").exists()
        })
        .filter(|dir| markers.iter().any(|marker| dir.join(marker).exists()))
        .unwrap_or(source)
        .to_owned()
}

pub(crate) fn ancestors_in<'a>(root: &'a Path, file: &'a Path) -> impl Iterator<Item = &'a Path> {
    file.ancestors()
        .skip(1)
        .take_while(move |p| p.starts_with(root))
}

pub(crate) fn configs_in(root: &Path, files: &[PathBuf], name: &str) -> BTreeSet<PathBuf> {
    files
        .iter()
        .filter_map(|file| {
            ancestors_in(root, file)
                .map(|dir| dir.join(name))
                .find(|config| config.is_file())
        })
        .collect()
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

/// Validate that a project dependency directory (`node_modules`, `.svelte-kit`, `.next`)
/// is a real directory whose canonical path stays strictly inside the canonical project root.
///
/// Refuses any symlink or junction pointing outside the project root (or to the root itself).
pub fn validate_project_dep_dir(project: &Path, candidate: &Path) -> Option<PathBuf> {
    let canon_project = strip_verbatim(fs::canonicalize(project).ok()?);
    let meta = fs::symlink_metadata(candidate).ok()?;
    if meta.file_type().is_symlink() {
        let canon_target = strip_verbatim(fs::canonicalize(candidate).ok()?);
        if canon_target.is_dir()
            && canon_target.starts_with(&canon_project)
            && canon_target != canon_project
        {
            return Some(canon_target);
        }
        return None;
    }
    if !meta.is_dir() {
        return None;
    }
    let canon_candidate = strip_verbatim(fs::canonicalize(candidate).ok()?);
    if canon_candidate.starts_with(&canon_project) && canon_candidate != canon_project {
        Some(canon_candidate)
    } else {
        None
    }
}

pub(crate) fn create_dir_link(src: &Path, dest: &Path) -> Result<(), String> {
    if dest.exists() || dest.symlink_metadata().is_ok() {
        return Ok(());
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    let result = junction::create(src, dest);
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(src, dest);
    result.map_err(|e| format!("Linking {}: {e}", src.display()))
}

pub(crate) fn link_dependencies_in(
    root: &Path,
    original: Option<&Path>,
    files: &[PathBuf],
    already_linked: &mut BTreeSet<PathBuf>,
    validated_read_paths: &mut BTreeSet<PathBuf>,
    dep_links: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<(), String> {
    let Some(project) = original else {
        return Ok(());
    };
    let dirs: BTreeSet<PathBuf> = files
        .iter()
        .flat_map(|file| ancestors_in(root, file))
        .map(Path::to_path_buf)
        .collect();
    for dir in dirs {
        if !already_linked.insert(dir.clone()) {
            continue;
        }
        let rel = dir.strip_prefix(root).map_err(|e| e.to_string())?;
        for name in ["node_modules", ".svelte-kit", ".next"] {
            let src = project.join(rel).join(name);
            let Some(validated_src) = validate_project_dep_dir(project, &src) else {
                continue;
            };
            let dest = dir.join(name);
            let rel_dest = rel.join(name);
            create_dir_link(&validated_src, &dest)?;
            validated_read_paths.insert(validated_src.clone());
            dep_links.insert(rel_dest, validated_src);
        }
    }
    Ok(())
}

/// Clone regular files from a persistent warm overlay into a fresh ephemeral witness directory,
/// skipping symlinks and build caches, then re-linking ONLY previously validated project
/// dependency directories.
pub(crate) fn clone_overlay_for_witness(
    src_root: &Path,
    src_sources: &Path,
    dst_root: &Path,
    dep_links: &BTreeMap<PathBuf, PathBuf>,
) -> Result<PathBuf, String> {
    let skip_link_paths: BTreeSet<PathBuf> = dep_links.keys().map(|rel| src_root.join(rel)).collect();
    let mut stack = vec![src_root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if skip_link_paths.contains(&path) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if matches!(
                name,
                "target"
                    | "__ket_rustc_inc__"
                    | "__ket_standalone_src__"
                    | ".ket_warm.tsbuildinfo"
                    | "node_modules"
                    | ".svelte-kit"
                    | ".next"
            ) {
                continue;
            }
            let rel = path.strip_prefix(src_root).map_err(|e| e.to_string())?;
            let dest = dst_root.join(rel);
            if meta.is_dir() {
                fs::create_dir_all(&dest).map_err(|e| e.to_string())?;
                stack.push(path);
            } else if meta.is_file() {
                copy_file(&path, &dest)?;
            }
        }
    }
    for (rel_dest, target) in dep_links {
        create_dir_link(target, &dst_root.join(rel_dest))?;
    }
    let rel_sources = src_sources
        .strip_prefix(src_root)
        .map_err(|e| e.to_string())?;
    let dst_sources = dst_root.join(rel_sources);
    fs::create_dir_all(&dst_sources).map_err(|e| e.to_string())?;
    Ok(dst_sources)
}

fn record_file_metadata(hasher: &mut Sha256, rel: &Path, abs: &Path) -> Result<(), String> {
    let meta = fs::metadata(abs).map_err(|e| format!("{}: {e}", abs.display()))?;
    hasher.update(rel.to_string_lossy().as_bytes());
    hasher.update([0]);
    hasher.update(meta.len().to_be_bytes());
    if let Ok(modified) = meta.modified() {
        if let Ok(dur) = modified.duration_since(UNIX_EPOCH) {
            hasher.update(dur.as_secs().to_be_bytes());
            hasher.update(dur.subsec_nanos().to_be_bytes());
        }
    }
    Ok(())
}

fn copy_file(source: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::copy(source, dest).map_err(|e| format!("{}: {e}", source.display()))?;
    Ok(())
}
