//! Offline dependency snapshots of untrusted local sources.
mod git;

use super::{protected, Access, Filter, Index, Page, FILE, VERSION};
use ket_lang::{create_default_language_registry, official, LanguageRegistry, ProjectIgnores};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum Report {
    Complete(Snapshot),
    Partial(Snapshot),
    Fatal { error: &'static str },
}

impl Report {
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal { .. })
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub input: Input,
    pub analysis_version: &'static str,
    pub formats: BTreeMap<String, Coverage>,
    pub skipped: BTreeMap<&'static str, usize>,
    pub pages: Vec<Page>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Input {
    Directory {
        sha256: String,
    },
    Git {
        commit: Option<String>,
        tree: String,
        sha256: String,
    },
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Coverage {
    pub files: usize,
    pub binary_files: usize,
    pub handler: Option<String>,
    pub worker_sha512: Option<String>,
    pub scope: &'static str,
}

type Counts = BTreeMap<&'static str, usize>;

fn skip(counts: &mut Counts, reason: &'static str) {
    *counts.entry(reason).or_default() += 1;
}

fn excluded(path: &str, counts: &mut Counts) -> bool {
    let reason = if path.split('/').any(|part| {
        matches!(
            part.to_ascii_lowercase().as_str(),
            ".git" | ".ket" | ".ket-lens"
        )
    }) {
        "metadata"
    } else if ket_core::validate_relative_path(path).is_err() {
        "unsafe_path"
    } else if path.split('/').any(|part| part.eq_ignore_ascii_case(FILE)) {
        "plugin_request"
    } else if path.split('/').any(|part| {
        let name = part.to_ascii_lowercase();
        matches!(
            name.as_str(),
            ".terraform" | "terraform.tfstate.d" | "tfplan"
        ) || name.contains(".tfstate")
            || name.ends_with(".tfplan")
            || protected(&name)
            || matches!(
                name.as_str(),
                ".ssh"
                    | ".aws"
                    | ".npmrc"
                    | ".netrc"
                    | ".pypirc"
                    | "id_rsa"
                    | "id_ed25519"
                    | "credentials.json"
                    | "secrets.json"
                    | "__opaque__"
                    | "__private_lens__"
                    | ".ket-private-lens"
            )
            || matches!(name.rsplit_once('.'), Some((_, "p12" | "pfx")))
    }) {
        "sensitive"
    } else {
        return false;
    };
    skip(counts, reason);
    true
}

fn stage(root: &Path, path: &str, mut input: impl Read) -> io::Result<()> {
    let dest = root.join(path);
    fs::create_dir_all(dest.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    io::copy(&mut input, &mut fs::File::create_new(dest)?)?;
    Ok(())
}

fn directory(source: &Path, root: &Path, counts: &mut Counts) -> io::Result<()> {
    let mut dirs = vec![source.to_owned()];
    let mut ignores = ProjectIgnores::new(source);
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let rel = path.strip_prefix(source).map_err(io::Error::other)?;
            let Some(name) = rel.to_str() else {
                skip(counts, "invalid_encoding");
                continue;
            };
            let name = name.replace(std::path::MAIN_SEPARATOR, "/");
            let kind = entry.file_type()?;
            if kind.is_symlink() || !(kind.is_dir() || kind.is_file()) {
                skip(counts, "link_or_special");
            } else if !excluded(&name, counts) {
                if ignores
                    .ignored(rel, kind.is_dir())
                    .map_err(io::Error::other)?
                {
                    skip(counts, "ignored");
                } else if !path.canonicalize()?.starts_with(source) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                } else if kind.is_dir() {
                    dirs.push(path);
                } else {
                    stage(root, &name, fs::File::open(path)?)?;
                }
            }
        }
    }
    Ok(())
}

fn coverage(registry: &LanguageRegistry, path: &str, worker: Option<&str>) -> Coverage {
    if let Some(id) = worker {
        let digest = official::evidence_worker(id)
            .ok()
            .map(|w| w.pin().expected_sha512.clone());
        return Coverage {
            files: 0,
            binary_files: 0,
            handler: Some(id.into()),
            scope: if digest.is_some() {
                "static"
            } else {
                "worker_unavailable"
            },
            worker_sha512: digest,
        };
    }
    let handler = registry.language_for_path(path);
    let worker_sha512 = handler
        .filter(|&id| id != "blood")
        .and_then(|id| official::bundled_digest(id).ok());
    let scope = match handler {
        None => "asset_only",
        Some("blood") => "static",
        Some(_) if worker_sha512.is_none() => "worker_unavailable",
        Some(_) => "static",
    };
    Coverage {
        files: 0,
        binary_files: 0,
        handler: handler.map(str::to_owned),
        worker_sha512,
        scope,
    }
}

fn analyze(
    root: &Path,
    git: Option<(Option<String>, String)>,
    mut skipped: Counts,
) -> Result<Report, &'static str> {
    let registry = create_default_language_registry();
    let mut formats = BTreeMap::new();
    let mut manifest = BTreeMap::new();
    for path in ket_lang::project_files(root).map_err(|_| "invalid_project")? {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| "invalid_path")?
            .to_str()
            .ok_or("invalid_path")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let bytes = fs::read(&path).map_err(|_| "scratch_read")?;
        manifest.insert(rel.clone(), hex::encode(Sha256::digest(&bytes)));
        let format = path
            .extension()
            .and_then(|e| e.to_str())
            .filter(|e| e.len() <= 16 && super::safe(e))
            .unwrap_or("other")
            .to_ascii_lowercase();
        let worker =
            super::evidence::handler(&rel, std::str::from_utf8(&bytes).unwrap_or_default());
        let format = if let Some(id @ ("container" | "kubernetes")) = worker {
            format!(
                "{}/{}",
                id,
                if matches!(format.as_str(), "yaml" | "yml") {
                    &format
                } else {
                    "dockerfile"
                }
            )
        } else if registry.language_for_path(&rel).is_none() && worker.is_none() {
            format!("asset/{format}")
        } else {
            format
        };
        let entry = formats
            .entry(format)
            .or_insert_with(|| coverage(&registry, &rel, worker));
        entry.files += 1;
        let binary = bytes.contains(&0) || std::str::from_utf8(&bytes).is_err();
        if binary || entry.scope == "worker_unavailable" {
            if binary {
                entry.binary_files += 1;
                skip(&mut skipped, "binary");
            } else {
                skip(&mut skipped, entry.scope);
            }
            fs::remove_file(path).map_err(|_| "scratch_write")?;
        }
    }
    let sha256 = hex::encode(Sha256::digest(
        serde_json::to_vec(&manifest).map_err(|_| "invalid_path")?,
    ));
    let input = match git {
        Some((commit, tree)) => Input::Git {
            commit,
            tree,
            sha256,
        },
        None => Input::Directory { sha256 },
    };
    let graph = registry
        .ingest_polyglot_repo(root)
        .map_err(|_| "ingest_failed")?
        .graph;
    let access = Access {
        key: &[],
        namespace: "offline",
        actor: "local",
        policy: &ket_crypto::CapabilityPolicy::default(),
        current: &graph,
        opaque: &|_| false,
    };
    let mut filter = Filter::default();
    for node in graph.nodes.values() {
        filter.inspect(node, &access);
    }
    let index = Index::build(&graph, &BTreeMap::new(), &filter, None, &registry);
    let pin = ket_lang::sha512_hex(
        &serde_json::to_vec(&(
            "ket/offline",
            VERSION,
            env!("CARGO_PKG_VERSION"),
            &input,
            &formats,
            &skipped,
            &index.rows,
            &index.gaps,
        ))
        .map_err(|_| "invalid_inventory")?,
    );
    let mut pages = Vec::new();
    let mut rows = index
        .rows
        .into_iter()
        .map(|(id, value)| json!({"op":"put","id":id,"value":value}))
        .peekable();
    loop {
        pages.push(Page {
            schema_version: VERSION,
            pin: pin.clone(),
            base_pin: None,
            gaps: index.gaps.clone(),
            changes: rows.by_ref().take(500).collect(),
            next_cursor: None,
        });
        if rows.peek().is_none() {
            break;
        }
    }
    let partial = !index.gaps.is_empty()
        || formats.values().any(|c| c.scope != "static")
        || skipped
            .keys()
            .any(|&k| !matches!(k, "ignored" | "metadata"));
    let snapshot = Snapshot {
        input,
        analysis_version: env!("CARGO_PKG_VERSION"),
        formats,
        skipped,
        pages,
    };
    Ok(if partial {
        Report::Partial(snapshot)
    } else {
        Report::Complete(snapshot)
    })
}

fn run(source: &Path, rev: Option<&str>) -> Result<Report, &'static str> {
    if source.is_symlink() || !source.is_dir() {
        return Err("invalid_directory");
    }
    let source = source.canonicalize().map_err(|_| "invalid_directory")?;
    let temp = std::env::temp_dir()
        .canonicalize()
        .map_err(|_| "scratch_unavailable")?;
    if temp.starts_with(&source) {
        return Err("scratch_inside_source");
    }
    let scratch = tempfile::tempdir_in(temp).map_err(|_| "scratch_unavailable")?;
    let root = scratch.path().join("isolated/config/source");
    fs::create_dir_all(&root).map_err(|_| "scratch_unavailable")?;
    let mut skipped = Counts::new();
    let git = if let Some(rev) = rev {
        Some(
            git::export(&source, rev, &root, scratch.path(), &mut skipped)
                .map_err(|_| "git_unavailable")?,
        )
    } else {
        directory(&source, &root, &mut skipped).map_err(|_| "directory_unavailable")?;
        None
    };
    analyze(&root, git, skipped)
}

/// Scan current directory bytes or an explicit local commit. No workspace is opened.
pub fn scan(source: &Path, rev: Option<&str>) -> Report {
    run(source, rev).unwrap_or_else(|error| Report::Fatal { error })
}
