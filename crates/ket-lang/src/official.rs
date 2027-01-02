//! Compatibility handles for standalone language workers in the installed distribution.
use crate::{ExternalLanguagePluginPin, ExternalPluginAdapter, SandboxPolicy};
use crate::{LanguageAdapter, LanguageRegistry};
use ket_core::SemanticGraph;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};

thread_local! {
 static ACTIVE:std::cell::RefCell<Vec<Arc<ExternalPluginAdapter>>>=const{std::cell::RefCell::new(Vec::new())};
}

/// Scope host compiler and suite callbacks to the verified workers for this operation.
pub(crate) struct Scope(usize, std::marker::PhantomData<std::rc::Rc<()>>);
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|stack| stack.truncate(self.0));
    }
}
impl Scope {
    pub(crate) fn enter(
        registry: &LanguageRegistry,
        graph: &SemanticGraph,
    ) -> Result<Self, String> {
        let scope = Self(ACTIVE.with_borrow(Vec::len), std::marker::PhantomData);
        for &(id, _, _) in LANGUAGES {
            if registry.is_package(id)
                && graph.nodes.values().any(|n| {
                    n.language == id
                        || n.file_path.as_deref().is_some_and(|path| {
                            crate::suites::standalone_test(path)
                                && extensions(id).iter().any(|e| path.ends_with(e))
                        })
                })
            {
                let w = registry
                    .get_adapter(id)?
                    .source_worker()
                    .ok_or("Missing signed source worker")?;
                ACTIVE.with_borrow_mut(|stack| stack.push(w));
            }
        }
        Ok(scope)
    }
    pub(crate) fn enter_for_languages(
        registry: &LanguageRegistry,
        languages: &std::collections::BTreeSet<String>,
    ) -> Result<Self, String> {
        let scope = Self(ACTIVE.with_borrow(Vec::len), std::marker::PhantomData);
        for &(id, _, _) in LANGUAGES {
            if registry.is_package(id) && languages.contains(id) {
                let w = registry
                    .get_adapter(id)?
                    .source_worker()
                    .ok_or("Missing signed source worker")?;
                ACTIVE.with_borrow_mut(|stack| stack.push(w));
            }
        }
        Ok(scope)
    }
    pub(crate) fn single(worker: ExternalPluginAdapter) -> Self {
        let i = ACTIVE.with_borrow_mut(|stack| {
            let i = stack.len();
            stack.push(Arc::new(worker));
            i
        });
        Self(i, std::marker::PhantomData)
    }
}

pub(crate) fn host(id: &str) -> Option<&'static dyn LanguageAdapter> {
    match id {
        "blood" => Some(&crate::BloodLanguageAdapter),
        "ts" => Some(&crate::TypeScriptLanguageAdapter),
        "rs" => Some(&crate::RustLanguageAdapter),
        "py" => Some(&crate::PythonLanguageAdapter),
        "svelte" => Some(&crate::SvelteLanguageAdapter),
        _ => None,
    }
}

pub fn matches_package(id: &str, ext: &[String]) -> bool {
    let expected = extensions(id);
    !expected.is_empty()
        && expected.len() == ext.len()
        && expected.iter().all(|e| ext.iter().any(|v| v == e))
}

pub const LANGUAGES: &[(&str, &str, &[&str])] = &[
    ("ts", "ts", &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]),
    ("blood", "blood", &[".blood"]),
    ("py", "python", &[".py"]),
    ("rs", "rust", &[".rs"]),
    ("svelte", "svelte", &[".svelte"]),
];

pub fn extensions(id: &str) -> &'static [&'static str] {
    LANGUAGES.iter().find(|v| v.0 == id).map_or(&[], |v| v.2)
}

static WORKERS: [OnceLock<Arc<ExternalPluginAdapter>>; LANGUAGES.len()] =
    [const { OnceLock::new() }; LANGUAGES.len()];
static EVIDENCE_HCL: OnceLock<ExternalPluginAdapter> = OnceLock::new();
static EVIDENCE_CONTAINER: OnceLock<ExternalPluginAdapter> = OnceLock::new();
static EVIDENCE_KUBERNETES: OnceLock<ExternalPluginAdapter> = OnceLock::new();

/// Retire any idle bundled language or evidence worker processes without disturbing
/// workers currently handling an active request.
pub fn retire_idle_workers() -> usize {
    let mut retired = 0usize;
    for slot in &WORKERS {
        if let Some(worker) = slot.get() {
            if worker.retire_idle_worker() {
                retired += 1;
            }
        }
    }
    for slot in [&EVIDENCE_HCL, &EVIDENCE_CONTAINER, &EVIDENCE_KUBERNETES] {
        if let Some(worker) = slot.get() {
            if worker.retire_idle_worker() {
                retired += 1;
            }
        }
    }
    retired
}

pub(crate) fn retire_idle_worker_by_id(id: &str) -> bool {
    if let Some(w) = ACTIVE.with_borrow(|stack| stack.iter().rev().find(|w| w.id() == id).cloned())
    {
        return w.retire_idle_worker();
    }
    LANGUAGES
        .iter()
        .enumerate()
        .find(|(_, v)| v.0 == id)
        .and_then(|(i, _)| WORKERS[i].get())
        .is_some_and(|w| w.retire_idle_worker())
}

/// Report whether the bundled language or evidence worker for `id` currently has a live
/// child process, without spawning one.
pub fn has_live_worker(id: &str) -> bool {
    if let Some((i, _)) = LANGUAGES.iter().enumerate().find(|(_, v)| v.0 == id) {
        return WORKERS[i]
            .get()
            .is_some_and(|w| w.has_live_worker());
    }
    match id {
        "hcl" => EVIDENCE_HCL.get().is_some_and(ExternalPluginAdapter::has_live_worker),
        "container" => EVIDENCE_CONTAINER
            .get()
            .is_some_and(ExternalPluginAdapter::has_live_worker),
        "kubernetes" => EVIDENCE_KUBERNETES
            .get()
            .is_some_and(ExternalPluginAdapter::has_live_worker),
        _ => false,
    }
}
/// Identify the installed distribution worker without accepting scoped repository workers.
pub fn bundled_digest(id: &str) -> Result<String, String> {
    Ok(bundled_pin(id)?.expected_sha512)
}

/// Return the verified companion pin, independent of repository assignments.
pub fn bundled_pin(id: &str) -> Result<ExternalLanguagePluginPin, String> {
    if ACTIVE.with_borrow(|stack| !stack.is_empty()) {
        return Err("Repository worker scope active".into());
    }
    Ok(worker(id)?.pin().clone())
}

pub(crate) fn worker(id: &str) -> Result<Arc<ExternalPluginAdapter>, String> {
    if let Some(w) = ACTIVE.with_borrow(|stack| stack.iter().rev().find(|w| w.id() == id).cloned())
    {
        return Ok(w);
    }

    let (i, (_, name, ext)) = LANGUAGES
        .iter()
        .enumerate()
        .find(|(_, v)| v.0 == id)
        .ok_or("Unknown language")?;
    let slot = &WORKERS[i];
    if let Some(w) = slot.get() {
        return Ok(Arc::clone(w));
    }
    let adapter = companion(id, name, ext)?;
    if adapter.capabilities()?.source_model.as_deref() != Some("ket.source/v1") {
        return Err("Source model mismatch".into());
    }
    Ok(Arc::clone(slot.get_or_init(|| Arc::new(adapter))))
}

fn companion(id: &str, name: &str, ext: &[&str]) -> Result<ExternalPluginAdapter, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut dir = exe.parent().ok_or("Missing executable directory")?;
    if dir.ends_with("deps") {
        dir = dir.parent().ok_or("Missing cargo target directory")?;
    }
    if dir.ends_with("out") && dir.ancestors().nth(3).is_some_and(|p| p.ends_with("build")) {
        dir = dir
            .ancestors()
            .nth(4)
            .ok_or("Missing cargo build directory")?;
    }
    let path = dir.join(format!("ket-lang-{name}{}", std::env::consts::EXE_SUFFIX));
    let bytes = std::fs::read(&path).map_err(|e| {
        format!(
            "Missing language worker {}: {e}. Install the signed plugin or build the workspace",
            path.display()
        )
    })?;
    let digest = crate::sha512_hex(&bytes);
    let bundled = option_env!("KET_BUNDLED_LANGUAGE_DIGESTS").unwrap_or_default();
    if !cfg!(debug_assertions)
        && !bundled
            .split_whitespace()
            .any(|entry| entry == format!("{name}={digest}"))
    {
        return Err(format!(
            "Unpinned language worker {name}. Install a signed plugin or a matching distribution"
        ));
    }
    let adapter = ExternalPluginAdapter::new(
        ExternalLanguagePluginPin {
            id: id.into(),
            extensions: ext.iter().map(|s| (*s).into()).collect(),
            entry_path: path.display().to_string(),
            expected_sha512: digest,
        },
        SandboxPolicy::default(),
    )?;
    Ok(adapter)
}

/// Installed distribution evidence worker. Repository assignments never select this executable.
pub fn hcl_worker() -> Result<&'static ExternalPluginAdapter, String> {
    evidence_worker("hcl")
}

/// Only distribution companions can supply offline infrastructure evidence.
pub fn evidence_worker(id: &str) -> Result<&'static ExternalPluginAdapter, String> {
    let (slot, extensions): (_, &[&str]) = match id {
        "hcl" => (&EVIDENCE_HCL, &[".tf", ".tofu", ".hcl"]),
        "container" => (&EVIDENCE_CONTAINER, &[".dockerfile", ".yaml", ".yml"]),
        "kubernetes" => (&EVIDENCE_KUBERNETES, &[".yaml", ".yml"]),
        _ => return Err("Unknown evidence worker".into()),
    };
    if let Some(worker) = slot.get() {
        return Ok(worker);
    }
    let adapter = companion(id, id, extensions)?;
    if adapter.capabilities()?.protocol != "ket.plugin/v2" {
        return Err("Invalid evidence protocol".into());
    }
    Ok(slot.get_or_init(|| adapter))
}

/// Analyze only the in-memory snapshot selected by inventory access checks.
pub fn hcl_evidence(files: &std::collections::BTreeMap<String, String>) -> Result<Value, String> {
    evidence("hcl", files)
}

/// Send authorized assets to a pinned analysis worker.
pub fn evidence(
    id: &str,
    files: &std::collections::BTreeMap<String, String>,
) -> Result<Value, String> {
    Ok(evidence_worker(id)?
        .invoke_rpc("plugin/analyze", &json!({"files":files}), None)?
        .0)
}

pub(crate) fn request<T: DeserializeOwned>(
    id: &str,
    method: &str,
    params: &Value,
) -> Result<T, String> {
    serde_json::from_value(worker(id)?.invoke_rpc(method, params, None)?.0)
        .map_err(|e| e.to_string())
}

pub(crate) fn request_typed<P: serde::Serialize, T: DeserializeOwned>(
    id: &str,
    method: &str,
    params: &P,
) -> Result<T, String> {
    worker(id)?.invoke_rpc_typed(method, params)
}
pub(crate) fn analyze<T: DeserializeOwned>(
    id: &str,
    kind: &str,
    path: &str,
    source: &str,
) -> Result<T, String> {
    let method = if kind == "cases" {
        "plugin/discover_tests"
    } else {
        "plugin/analyze"
    };
    request(
        id,
        method,
        &json!({"kind":kind,"path":path,"source":source}),
    )
}

macro_rules! proxy {
    ($id:literal) => {
        fn id(&self) -> &'static str {
            $id
        }
        fn extensions(&self) -> Vec<&str> {
            crate::official::extensions($id).to_vec()
        }
        fn ingest(&self, root: &Path) -> Result<LanguageIngestOutput, String> {
            crate::registry::ingest_adapter(self, root)
        }
        fn ingest_files(
            &self,
            root: &Path,
            files: &[std::path::PathBuf],
        ) -> Result<LanguageIngestOutput, String> {
            crate::official::worker($id)?.ingest_files(root, files)
        }
        fn ingest_files_nodes(
            &self,
            root: &Path,
            files: &[std::path::PathBuf],
        ) -> Result<crate::registry::LanguageIngestNodes, String> {
            crate::official::worker($id)?.ingest_files_nodes(root, files)
        }
        fn ingest_files_arcs(
            &self,
            root: &Path,
            files: &[std::path::PathBuf],
        ) -> Result<crate::registry::LanguageIngestArcs, String> {
            crate::official::worker($id)?.ingest_files_arcs(root, files)
        }
        fn ingest_candidate_files_arcs(
            &self,
            root: &Path,
            files: &[std::path::PathBuf],
        ) -> Result<crate::registry::LanguageIngestArcs, String> {
            crate::official::worker($id)?.ingest_candidate_files_arcs(root, files)
        }
        fn ingest_files_streaming_with_budget(
            &self,
            root: &Path,
            files: &[std::path::PathBuf],
            skip_non_text: bool,
            budget: &ket_core::IngestBudgetConfig,
            gate: &ket_core::ByteBudgetGate,
            cancel: Option<&std::sync::atomic::AtomicBool>,
            on_node: &mut dyn FnMut(ket_core::SemanticNode) -> Result<(), String>,
        ) -> Result<crate::registry::LanguageIngestStreamStats, String> {
            crate::official::worker($id)?.ingest_files_streaming_with_budget(
                root,
                files,
                skip_non_text,
                budget,
                gate,
                cancel,
                on_node,
            )
        }
        fn has_resource_extractor(&self) -> bool {
            $id == "blood"
        }
        fn retire_idle_worker(&self) -> bool {
            crate::official::retire_idle_worker_by_id($id)
        }
        fn bind_edit(
            &self,
            g: &SemanticGraph,
            input: &LanguageBindRequest,
        ) -> Result<LanguageBindResult, String> {
            crate::official::worker($id)?.bind_edit(g, input)
        }
        fn bind_edit_for_path(
            &self,
            g: &SemanticGraph,
            input: &LanguageBindRequest,
            file_path: Option<&str>,
        ) -> Result<LanguageBindResult, String> {
            crate::official::worker($id)?.bind_edit_for_path(g, input, file_path)
        }
        fn project(&self, g: &SemanticGraph) -> Result<Vec<ProjectedModule>, String> {
            self.project_modules(g, &g.get_modules().into_iter().collect())
        }
        fn project_modules(
            &self,
            g: &SemanticGraph,
            m: &BTreeSet<ModuleName>,
        ) -> Result<Vec<ProjectedModule>, String> {
            if m.is_empty() {
                return Ok(vec![]);
            }
            crate::official::worker($id)?.project_modules(g, m)
        }
        fn propose_merge(
            &self,
            base: &str,
            writers: &[&str],
        ) -> Result<Option<crate::source_merge::Proposal>, String> {
            crate::official::worker($id)?.propose_merge(base, writers)
        }
        fn verifier_fingerprint_identity(&self) -> Option<String> {
            crate::official::worker($id)
                .ok()?
                .verifier_fingerprint_identity()
        }
        fn verifier_fingerprint_identity_checked(
            &self,
        ) -> Result<Option<String>, ket_core::EvidenceReason> {
            crate::official::worker($id)
                .map_err(|_| ket_core::EvidenceReason::UnknownInput)?
                .verifier_fingerprint_identity_checked()
        }
    };
}
pub(crate) use proxy;

/// The original schema maps repository-relative paths to stable module names.
pub fn module(id: &str, path: &str) -> Option<String> {
    let stem = extensions(id)
        .iter()
        .find_map(|ext| path.strip_suffix(ext))?;
    let stem = if id == "blood" {
        stem.strip_prefix("src/").unwrap_or(stem)
    } else if id == "rs" {
        stem.strip_prefix("src-tauri/src/")
            .or_else(|| stem.strip_prefix("src/"))
            .unwrap_or(stem)
    } else {
        stem
    };
    let clean = stem
        .replace('/', "__")
        .chars()
        .map(|c| {
            if id == "py"
                || c.is_ascii_alphanumeric()
                || c == '_'
                || (c == '-' && !matches!(id, "rs" | "blood"))
            {
                c
            } else {
                '_'
            }
        })
        .collect::<String>();
    Some(if id == "svelte" {
        format!("svelte__{clean}")
    } else {
        clean
    })
}
pub fn default_path(id: &str, module: &str) -> String {
    match id {
        "rs" => format!("src/{module}.rs"),
        "svelte" => format!("{module}.svelte"),
        _ => format!("{}.{}", module.replace("__", "/"), id),
    }
}
