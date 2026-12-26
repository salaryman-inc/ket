use crate::files::output_path;
use ket_core::{NodeKind, ProjectedModule, SemanticGraph};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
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
}

impl Workspace {
    pub(crate) fn new(graph: &SemanticGraph, markers: &[&str]) -> Result<Self, String> {
        let temp = tempfile::tempdir().map_err(|e| e.to_string())?;
        let root = temp.path().to_owned();
        let (sources, original, _) = Self::prepare_overlay(&root, graph, markers)?;
        for node in graph.nodes.values().filter(|n| n.kind == NodeKind::Asset) {
            crate::assets::write_asset(&sources, node)?;
        }
        Ok(Self {
            _temp: temp,
            root,
            sources,
            original,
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
        if let Some(source) = graph.project_root() {
            let source = std::path::absolute(source).map_err(|e| e.to_string())?;
            let project = resolve_project_dir(&source, markers);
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
        if let Some(source) = graph.project_root() {
            let source = std::path::absolute(source).map_err(|e| e.to_string())?;
            let project = resolve_project_dir(&source, markers);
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
        for module in modules {
            let path = output_path(
                &self.sources,
                module.file_path.as_deref().unwrap_or(&module.file_name),
            )?;
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&path, &module.code).map_err(|e| e.to_string())?;
            files.push(path);
        }
        Ok(files)
    }

    pub(crate) fn ancestors<'a>(&'a self, file: &'a Path) -> impl Iterator<Item = &'a Path> {
        ancestors_in(&self.root, file)
    }

    pub(crate) fn configs(&self, files: &[PathBuf], name: &str) -> BTreeSet<PathBuf> {
        configs_in(&self.root, files, name)
    }

    pub(crate) fn link_dependencies(&self, files: &[PathBuf]) -> Result<(), String> {
        let mut linked = BTreeSet::new();
        link_dependencies_in(&self.root, self.original.as_deref(), files, &mut linked)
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

pub(crate) fn link_dependencies_in(
    root: &Path,
    original: Option<&Path>,
    files: &[PathBuf],
    already_linked: &mut BTreeSet<PathBuf>,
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
            if src.is_dir() {
                let dest = dir.join(name);
                if dest.exists() || dest.symlink_metadata().is_ok() {
                    continue;
                }
                #[cfg(windows)]
                let result = junction::create(&src, &dest);
                #[cfg(unix)]
                let result = std::os::unix::fs::symlink(&src, &dest);
                result.map_err(|e| format!("Linking {}: {e}", src.display()))?;
            }
        }
    }
    Ok(())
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
