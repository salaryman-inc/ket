use super::{language, merge, LocalLensManifest};
use ket_core::{FrontierId, NodeId, SemanticGraph};
use ket_lang::ProjectIgnores;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Schema version for `.ket-lens/reads.json`.
pub const LENS_READS_SCHEMA_VERSION: u32 = 1;

/// Default maximum number of recorded read entries persisted in `.ket-lens/reads.json`
/// and attached to a landed lens patch.
pub const DEFAULT_MAX_LENS_READ_ENTRIES: usize = 256;

/// Maximum number of symbols recorded from a single whole-file read.
pub const MAX_PER_FILE_READ_ENTRIES: usize = 64;

const LENS_READS_FILE: &str = ".ket-lens/reads.json";

/// Compact read-observation entry recorded inside `<lens_root>/.ket-lens/reads.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensReadEntry {
    pub node_id: NodeId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub file: String,
    pub base_frontier: FrontierId,
    pub recorded_at_unix_secs: u64,
}

/// Bounded append/merge log of local lens file/symbol reads persisted in `.ket-lens/reads.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensReadsLog {
    pub schema_version: u32,
    pub updated_at_unix_secs: u64,
    #[serde(default)]
    pub entries: Vec<LensReadEntry>,
}

/// Result returned by [`record_lens_file_read`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensRecordReadReport {
    pub ok: bool,
    pub file: String,
    pub base_frontier: FrontierId,
    #[serde(default)]
    pub recorded: Vec<LensReadEntry>,
    pub total_tracked: usize,
    pub truncated: bool,
    pub ignored: bool,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn ensure_reads_path_safe(lens_root: &Path) -> Result<std::path::PathBuf, String> {
    if lens_root.join(".ket-lens").is_symlink() {
        return Err("Refusing to access through a .ket-lens symlink".into());
    }
    let path = lens_root.join(LENS_READS_FILE);
    if path.is_symlink() {
        return Err("Refusing to access through a .ket-lens/reads.json symlink".into());
    }
    Ok(path)
}

/// Load `<lens_root>/.ket-lens/reads.json` if present without acquiring any `.ket/` locks.
pub fn load_lens_reads(lens_root: &Path) -> Result<Option<LensReadsLog>, String> {
    let path = ensure_reads_path_safe(lens_root)?;
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let log: LensReadsLog =
        serde_json::from_slice(&bytes).map_err(|e| format!("Invalid {}: {e}", path.display()))?;
    Ok(Some(log))
}

/// Persist `<lens_root>/.ket-lens/reads.json` atomically.
pub fn save_lens_reads(lens_root: &Path, log: &LensReadsLog) -> Result<(), String> {
    let path = ensure_reads_path_safe(lens_root)?;
    let encoded = serde_json::to_vec_pretty(log).map_err(|e| e.to_string())?;
    crate::write_atomic(&path, &encoded)
}

/// Remove `<lens_root>/.ket-lens/reads.json` after a successful lens landing.
pub fn clear_lens_reads(lens_root: &Path) -> Result<bool, String> {
    let path = ensure_reads_path_safe(lens_root)?;
    match fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("Remove {}: {e}", path.display())),
    }
}

fn symbol_matches_filter(node_id: &str, symbol_name: Option<&str>, filter: &str) -> bool {
    let trimmed = filter.trim();
    if trimmed.is_empty() {
        return true;
    }
    if node_id == trimmed {
        return true;
    }
    let bare = trimmed
        .rsplit_once("::")
        .map_or(trimmed, |(_, suffix)| suffix);
    if let Some(name) = symbol_name {
        if name == trimmed || name == bare {
            return true;
        }
    }
    node_id
        .strip_suffix(bare)
        .is_some_and(|prefix| prefix.ends_with('_'))
}

fn match_symbol_via_local_parse(
    root: &Path,
    lens_root: &Path,
    rel_path: &str,
    tracked_nodes: &BTreeMap<NodeId, String>,
    filter: &str,
) -> Vec<(NodeId, Option<String>)> {
    let Ok(registry) = super::offline_registry(root) else {
        return vec![];
    };
    let Some(lang) = language(&registry, rel_path) else {
        return Vec::new();
    };
    let Ok(full_path) = ket_lang::resolve_output_file(lens_root, rel_path) else {
        return Vec::new();
    };
    let Ok(source) = fs::read_to_string(&full_path) else {
        return Vec::new();
    };
    let Some(decls) = merge::hashes(&registry, lang, &source) else {
        return Vec::new();
    };
    let trimmed = filter.trim();
    let bare = trimmed
        .rsplit_once("::")
        .map_or(trimmed, |(_, suffix)| suffix);
    if !decls.contains_key(bare) {
        return Vec::new();
    }
    tracked_nodes
        .keys()
        .filter(|id| {
            id.as_str() == bare
                || id
                    .strip_suffix(bare)
                    .is_some_and(|prefix| prefix.ends_with('_'))
        })
        .map(|id| (id.clone(), Some(bare.to_owned())))
        .collect()
}

/// Record a local lens file or symbol read into `<lens_root>/.ket-lens/reads.json`.
///
/// Uses only `.ket-lens/manifest.json` (plus an optional local single-file parse for
/// `--symbol`), acquiring zero workspace `.ket/lock` locks.
pub fn record_lens_file_read(
    lens_root: &Path,
    manifest: &LocalLensManifest,
    rel_path: &str,
    symbol_filter: Option<&str>,
    max_entries: usize,
) -> Result<LensRecordReadReport, String> {
    let rel = Path::new(rel_path);
    if rel_path.is_empty()
        || !rel
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(format!("Unsafe lens path {rel_path}"));
    }
    let eff_file_base = manifest.effective_file_base_frontier(rel_path).to_owned();
    let mut ignores = ProjectIgnores::new(lens_root);
    if ignores.ignored(rel, false)? {
        let existing_len = load_lens_reads(lens_root)?.map_or(0, |l| l.entries.len());
        return Ok(LensRecordReadReport {
            ok: true,
            file: rel_path.to_owned(),
            base_frontier: eff_file_base,
            recorded: Vec::new(),
            total_tracked: existing_len,
            truncated: false,
            ignored: true,
        });
    }
    ket_core::validate_relative_path(rel_path)
        .map_err(|e| format!("Unsafe lens path {rel_path}: {e}"))?;

    let tracked_nodes = manifest.effective_file_nodes(rel_path);
    let known_names = manifest.base_node_names.get(rel_path);
    let mut candidates: Vec<(NodeId, Option<String>)> = tracked_nodes
        .keys()
        .map(|node_id| {
            let name = manifest
                .preserved_node_bases
                .get(node_id)
                .and_then(|pb| pb.declaration_name.clone())
                .or_else(|| known_names.and_then(|m| m.get(node_id).cloned()));
            (node_id.clone(), name)
        })
        .collect();

    if let Some(filter) = symbol_filter.map(str::trim).filter(|s| !s.is_empty()) {
        let mut matched: Vec<(NodeId, Option<String>)> = candidates
            .into_iter()
            .filter(|(nid, name)| symbol_matches_filter(nid, name.as_deref(), filter))
            .collect();
        if matched.is_empty() && !tracked_nodes.is_empty() {
            matched = match_symbol_via_local_parse(
                manifest.store_root.as_deref().unwrap_or(lens_root),
                lens_root,
                rel_path,
                &tracked_nodes,
                filter,
            );
        }
        candidates = matched;
    }

    let effective_max = max_entries.max(1);
    let per_file_cap = MAX_PER_FILE_READ_ENTRIES.min(effective_max);
    let truncated = candidates.len() > per_file_cap;
    candidates.truncate(per_file_cap);

    let now = unix_now();
    let recorded: Vec<LensReadEntry> = candidates
        .into_iter()
        .map(|(node_id, symbol)| {
            let base_frontier = manifest
                .effective_node_base_frontier(&node_id, rel_path)
                .to_owned();
            LensReadEntry {
                node_id,
                symbol,
                file: rel_path.to_owned(),
                base_frontier,
                recorded_at_unix_secs: now,
            }
        })
        .collect();

    let mut log = load_lens_reads(lens_root)?.unwrap_or_else(|| LensReadsLog {
        schema_version: LENS_READS_SCHEMA_VERSION,
        updated_at_unix_secs: now,
        entries: Vec::new(),
    });
    if !recorded.is_empty() {
        log.schema_version = LENS_READS_SCHEMA_VERSION;
        log.updated_at_unix_secs = now;
        for entry in &recorded {
            log.entries.retain(|old| old.node_id != entry.node_id);
            log.entries.push(entry.clone());
        }
        if log.entries.len() > effective_max {
            let overflow = log.entries.len() - effective_max;
            log.entries.drain(0..overflow);
        }
        save_lens_reads(lens_root, &log)?;
    }

    Ok(LensRecordReadReport {
        ok: true,
        file: rel_path.to_owned(),
        base_frontier: eff_file_base,
        recorded,
        total_tracked: log.entries.len(),
        truncated,
        ignored: false,
    })
}

/// Filter, deduplicate, and deterministically cap recorded reads for inclusion in a lens patch.
pub(super) fn select_read_deps_for_patch(
    lens_root: &Path,
    reads: &LensReadsLog,
    excluded_node_ids: &BTreeSet<&str>,
    frontier_graphs: &BTreeMap<FrontierId, SemanticGraph>,
    fallback_graph: &SemanticGraph,
    max_deps: usize,
) -> Result<Vec<LensReadEntry>, String> {
    if reads.entries.is_empty() || max_deps == 0 {
        return Ok(Vec::new());
    }
    let mut ignores = ProjectIgnores::new(lens_root);
    let mut ordered_by_recency: Vec<LensReadEntry> = Vec::new();
    let mut seen: BTreeSet<NodeId> = BTreeSet::new();

    for entry in reads.entries.iter().rev() {
        if excluded_node_ids.contains(entry.node_id.as_str()) {
            continue;
        }
        if !seen.insert(entry.node_id.clone()) {
            continue;
        }
        if ket_core::validate_relative_path(&entry.file).is_err() {
            continue;
        }
        if ignores.ignored(Path::new(&entry.file), false)? {
            continue;
        }
        let base_graph = frontier_graphs
            .get(&entry.base_frontier)
            .unwrap_or(fallback_graph);
        if base_graph.get_node(&entry.node_id).is_none() {
            continue;
        }
        ordered_by_recency.push(entry.clone());
        if ordered_by_recency.len() >= max_deps {
            break;
        }
    }

    ordered_by_recency.sort_by(|a, b| a.node_id.cmp(&b.node_id));
    Ok(ordered_by_recency)
}
