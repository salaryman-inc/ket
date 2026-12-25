use crate::files::output_path;
use ket_core::{NodeKind, ProjectedModule, SemanticGraph};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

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
        let mut sources = root.clone();
        let mut original = None;
        if let Some(source) = graph.project_root() {
            let source = std::path::absolute(source).map_err(|e| e.to_string())?;
            let project = source
                .ancestors()
                .find(|dir| {
                    markers.iter().any(|marker| dir.join(marker).exists())
                        || dir.join(".git").exists()
                })
                .filter(|dir| markers.iter().any(|marker| dir.join(marker).exists()))
                .unwrap_or(&source);
            let prefix = source.strip_prefix(project).map_err(|e| e.to_string())?;
            sources = root.join(prefix);
            original = Some(project.to_owned());
            if project != source {
                for file in crate::project_files(project)? {
                    if !file.starts_with(&source) {
                        let dest =
                            root.join(file.strip_prefix(project).map_err(|e| e.to_string())?);
                        copy_file(&file, &dest)?;
                    }
                }
            }
        }
        fs::create_dir_all(&sources).map_err(|e| e.to_string())?;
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
        file.ancestors()
            .skip(1)
            .take_while(|p| p.starts_with(&self.root))
    }

    pub(crate) fn configs(&self, files: &[PathBuf], name: &str) -> BTreeSet<PathBuf> {
        files
            .iter()
            .filter_map(|file| {
                self.ancestors(file)
                    .map(|dir| dir.join(name))
                    .find(|config| config.is_file())
            })
            .collect()
    }

    pub(crate) fn link_dependencies(&self, files: &[PathBuf]) -> Result<(), String> {
        let Some(project) = &self.original else {
            return Ok(());
        };
        let dirs: BTreeSet<_> = files.iter().flat_map(|file| self.ancestors(file)).collect();
        for dir in dirs {
            let rel = dir.strip_prefix(&self.root).map_err(|e| e.to_string())?;
            for name in ["node_modules", ".svelte-kit", ".next"] {
                let src = project.join(rel).join(name);
                if src.is_dir() {
                    let dest = dir.join(name);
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
}

fn copy_file(source: &Path, dest: &Path) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::copy(source, dest).map_err(|e| format!("{}: {e}", source.display()))?;
    Ok(())
}
