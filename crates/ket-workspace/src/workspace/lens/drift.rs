use super::{KetWorkspaceServer, LocalLensManifest};
use ket_core::FrontierId;
use serde::{Deserialize, Serialize};

/// Classification of a local lens baseline relative to the local workspace Frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LensDriftState {
    UpToDate,
    Behind,
    PreservedBehind,
    Diverged,
}

/// Purely local drift report comparing a lens baseline and preserved symbol/file bases
/// against the current local workspace Frontier without mutating files or fetching remotes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LensDriftReport {
    pub state: LensDriftState,
    pub drifted: bool,
    pub baseline_frontier: FrontierId,
    pub local_frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub behind_frontiers: Option<usize>,
    pub incoming_changes_available: bool,
    pub preserved_node_count: usize,
    pub preserved_file_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_preserved_base: Option<FrontierId>,
    pub excision_predates_base: bool,
}

impl LensDriftReport {
    /// Format a concise single-line human summary of local lens drift.
    pub fn format_human(&self) -> String {
        match self.state {
            LensDriftState::UpToDate => {
                format!("Drift: up to date with local frontier {}", self.local_frontier)
            }
            LensDriftState::Behind => {
                let delta = self.behind_frontiers.map_or_else(String::new, |n| {
                    let noun = if n == 1 { "frontier" } else { "frontiers" };
                    format!(" by {n} {noun}")
                });
                format!(
                    "Drift: behind local frontier{delta} (baseline {} -> local {}; working files unchanged until ket sync)",
                    self.baseline_frontier, self.local_frontier
                )
            }
            LensDriftState::PreservedBehind => {
                let oldest = self
                    .oldest_preserved_base
                    .as_deref()
                    .unwrap_or(&self.baseline_frontier);
                format!(
                    "Drift: preserved local edits anchored at older baseline {} (local {}; {} symbol(s), {} file(s))",
                    oldest,
                    self.local_frontier,
                    self.preserved_node_count,
                    self.preserved_file_count
                )
            }
            LensDriftState::Diverged => {
                if self.excision_predates_base {
                    format!(
                        "Drift: diverged (baseline {} predates excision; local {}; run ket sync)",
                        self.baseline_frontier, self.local_frontier
                    )
                } else {
                    format!(
                        "Drift: diverged (baseline {} vs local {}; run ket sync)",
                        self.baseline_frontier, self.local_frontier
                    )
                }
            }
        }
    }
}

/// Non-authoritative upstream Frontier notification previously observed by a running local daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObservedUpstreamFrontier {
    pub remote: String,
    pub frontier: FrontierId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub diverged: bool,
}

/// Known remote freshness classification derived strictly from local state without implicit fetching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteFreshnessState {
    Unconfigured,
    Unknown,
    Unverified,
    Ahead,
    Behind,
    Diverged,
}

/// Locally known freshness metadata for a single configured remote without fetching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteEndpointFreshness {
    pub name: String,
    pub url: String,
    pub state: RemoteFreshnessState,
    pub fetched: bool,
    pub up_to_date_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_frontier: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_synced_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_remote_frontier: Option<FrontierId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_upstream_frontier: Option<FrontierId>,
    pub local_ahead_entries: usize,
    pub local_diverged_from_last_sync: bool,
}

impl RemoteEndpointFreshness {
    /// Format a concise human summary distinguishing offline/unknown/unverified state from up-to-date.
    pub fn format_human(&self) -> String {
        match self.state {
            RemoteFreshnessState::Unconfigured => {
                format!("Remote {}: unconfigured (not fetched)", self.name)
            }
            RemoteFreshnessState::Unknown => {
                format!(
                    "Remote {} ({}): unknown (never synced; offline or not fetched — not confirmed up-to-date)",
                    self.name, self.url
                )
            }
            RemoteFreshnessState::Unverified => {
                let last = self
                    .last_synced_frontier
                    .as_deref()
                    .or(self.known_remote_frontier.as_deref())
                    .unwrap_or("unknown");
                format!(
                    "Remote {} ({}): unverified (last synced {}; remote not fetched — not confirmed up-to-date)",
                    self.name, self.url, last
                )
            }
            RemoteFreshnessState::Ahead => {
                let last = self.last_synced_frontier.as_deref().unwrap_or("unknown");
                let noun = if self.local_ahead_entries == 1 {
                    "entry"
                } else {
                    "entries"
                };
                format!(
                    "Remote {} ({}): ahead (+{} local {} since last sync {}; remote not fetched)",
                    self.name, self.url, self.local_ahead_entries, noun, last
                )
            }
            RemoteFreshnessState::Behind => {
                let known = self
                    .observed_upstream_frontier
                    .as_deref()
                    .or(self.known_remote_frontier.as_deref())
                    .unwrap_or("unknown");
                format!(
                    "Remote {} ({}): behind (known remote {}; run ket sync)",
                    self.name, self.url, known
                )
            }
            RemoteFreshnessState::Diverged => {
                let known = self
                    .observed_upstream_frontier
                    .as_deref()
                    .or(self.known_remote_frontier.as_deref())
                    .unwrap_or("unknown");
                format!(
                    "Remote {} ({}): diverged (+{} local entries vs known remote {}; run ket sync)",
                    self.name, self.url, self.local_ahead_entries, known
                )
            }
        }
    }
}

/// Workspace-level known remote freshness report computed strictly from local metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteFreshnessReport {
    pub state: RemoteFreshnessState,
    pub fetched: bool,
    pub up_to_date_confirmed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remotes: Vec<RemoteEndpointFreshness>,
}

impl RemoteFreshnessReport {
    /// Format concise human-readable lines summarizing remote freshness without implicit fetching.
    pub fn format_human_lines(&self) -> Vec<String> {
        if self.remotes.is_empty() {
            return vec!["Remote: none configured (local-only; offline)".to_string()];
        }
        self.remotes
            .iter()
            .map(RemoteEndpointFreshness::format_human)
            .collect()
    }
}

fn parse_frontier_index(frontier: &str) -> Option<usize> {
    frontier.strip_prefix('F')?.parse::<usize>().ok()
}

fn compare_frontiers(a: &str, b: &str) -> std::cmp::Ordering {
    match (parse_frontier_index(a), parse_frontier_index(b)) {
        (Some(ai), Some(bi)) => ai.cmp(&bi),
        _ => a.cmp(b),
    }
}

/// Compute local lens drift from a loaded manifest and the workspace's current local Frontier.
pub fn compute_lens_drift(
    manifest: &LocalLensManifest,
    local_frontier: &str,
    excision_predates_base: bool,
) -> LensDriftReport {
    let preserved_node_count = manifest.preserved_node_bases.len();
    let preserved_file_count = manifest.preserved_file_bases.len();
    let oldest_preserved_base = manifest
        .preserved_node_bases
        .values()
        .chain(manifest.preserved_file_bases.values())
        .map(|pb| pb.base_frontier.as_str())
        .filter(|fid| *fid != local_frontier)
        .min_by(|a, b| compare_frontiers(a, b))
        .map(str::to_owned);

    let behind_frontiers = if excision_predates_base {
        None
    } else {
        parse_frontier_index(&manifest.base_frontier)
            .zip(parse_frontier_index(local_frontier))
            .and_then(|(base_idx, local_idx)| local_idx.checked_sub(base_idx))
    };

    let state = if excision_predates_base {
        LensDriftState::Diverged
    } else if manifest.base_frontier != local_frontier {
        if behind_frontiers.is_some() {
            LensDriftState::Behind
        } else {
            LensDriftState::Diverged
        }
    } else if oldest_preserved_base.is_some() {
        LensDriftState::PreservedBehind
    } else {
        LensDriftState::UpToDate
    };

    LensDriftReport {
        state,
        drifted: state != LensDriftState::UpToDate,
        baseline_frontier: manifest.base_frontier.clone(),
        local_frontier: local_frontier.to_owned(),
        behind_frontiers,
        incoming_changes_available: manifest.base_frontier != local_frontier
            || excision_predates_base,
        preserved_node_count,
        preserved_file_count,
        oldest_preserved_base,
        excision_predates_base,
    }
}

const fn state_severity(state: RemoteFreshnessState) -> u8 {
    match state {
        RemoteFreshnessState::Unconfigured => 0,
        RemoteFreshnessState::Unverified => 1,
        RemoteFreshnessState::Unknown => 2,
        RemoteFreshnessState::Ahead => 3,
        RemoteFreshnessState::Behind => 4,
        RemoteFreshnessState::Diverged => 5,
    }
}

/// Compute known remote freshness purely from local workspace metadata and an optional
/// already-observed upstream event. Never performs implicit fetching or network I/O.
pub fn compute_remote_freshness(
    ws: &KetWorkspaceServer,
    observed_upstream: Option<&ObservedUpstreamFrontier>,
) -> Result<RemoteFreshnessReport, String> {
    let slice = observed_upstream.map_or(&[][..], std::slice::from_ref);
    compute_remote_freshness_multi(ws, slice)
}

/// Compute known remote freshness from local metadata and already-observed upstream frontiers.
///
/// Supports multiple enrolled `KetKeep` remotes and never performs implicit fetching or network I/O.
pub fn compute_remote_freshness_multi(
    ws: &KetWorkspaceServer,
    observed_upstreams: &[ObservedUpstreamFrontier],
) -> Result<RemoteFreshnessReport, String> {
    if ws.remotes.is_empty() {
        return Ok(RemoteFreshnessReport {
            state: RemoteFreshnessState::Unconfigured,
            fetched: false,
            up_to_date_confirmed: false,
            remotes: Vec::new(),
        });
    }

    let local_audit = crate::remote::local_audit_hashes_readonly(ws)?;
    let local_frontier = ws.repo.frontier_id();
    let local_excision_epoch = ws.excision_records.last().map_or(0, |r| r.epoch);
    let mut remotes = Vec::with_capacity(ws.remotes.len());

    for (name, cfg) in &ws.remotes {
        let anchor_key = crate::remote::remote_anchor_key(&cfg.url);
        let anchor = ws.remote_sync_anchors.get(&anchor_key);
        let observed = observed_upstreams.iter().find(|u| u.remote == *name);
        let observed_frontier = observed.map(|u| u.frontier.clone());

        let endpoint = match anchor {
            None => {
                let (state, known_remote_frontier) = match observed {
                    Some(obs) => {
                        let state = if obs.diverged {
                            RemoteFreshnessState::Diverged
                        } else if obs.frontier == local_frontier {
                            RemoteFreshnessState::Unverified
                        } else if local_audit.is_empty() {
                            RemoteFreshnessState::Behind
                        } else {
                            RemoteFreshnessState::Diverged
                        };
                        (state, Some(obs.frontier.clone()))
                    }
                    None => (RemoteFreshnessState::Unknown, None),
                };
                RemoteEndpointFreshness {
                    name: name.clone(),
                    url: cfg.url.clone(),
                    state,
                    fetched: false,
                    up_to_date_confirmed: false,
                    last_synced_frontier: None,
                    last_synced_at_unix: None,
                    known_remote_frontier,
                    observed_upstream_frontier: observed_frontier,
                    local_ahead_entries: local_audit.len(),
                    local_diverged_from_last_sync: false,
                }
            }
            Some(a) => {
                let local_diverged_from_last_sync =
                    !local_audit.starts_with(&a.audit) || local_excision_epoch < a.excision_epoch;
                let local_ahead_entries = if local_diverged_from_last_sync {
                    local_audit.len()
                } else {
                    local_audit.len().saturating_sub(a.audit.len())
                };
                let local_excision_ahead =
                    !local_diverged_from_last_sync && local_excision_epoch > a.excision_epoch;
                let has_local_unpushed = local_ahead_entries > 0 || local_excision_ahead;
                let remote_moved = observed.is_some_and(|obs| {
                    a.frontier
                        .as_deref()
                        .map_or(obs.frontier != local_frontier, |sf| obs.frontier != sf)
                        && obs.frontier != local_frontier
                });
                let observed_diverged = observed.is_some_and(|obs| obs.diverged);
                let state = if local_diverged_from_last_sync
                    || observed_diverged
                    || (has_local_unpushed && remote_moved)
                {
                    RemoteFreshnessState::Diverged
                } else if remote_moved {
                    RemoteFreshnessState::Behind
                } else if has_local_unpushed {
                    RemoteFreshnessState::Ahead
                } else {
                    RemoteFreshnessState::Unverified
                };
                let known_remote_frontier = observed_frontier.clone().or_else(|| a.frontier.clone());
                RemoteEndpointFreshness {
                    name: name.clone(),
                    url: cfg.url.clone(),
                    state,
                    fetched: false,
                    up_to_date_confirmed: false,
                    last_synced_frontier: a.frontier.clone(),
                    last_synced_at_unix: a.synced_at_unix,
                    known_remote_frontier,
                    observed_upstream_frontier: observed_frontier,
                    local_ahead_entries,
                    local_diverged_from_last_sync,
                }
            }
        };
        remotes.push(endpoint);
    }

    let summary_state = remotes
        .iter()
        .map(|r| r.state)
        .max_by_key(|s| state_severity(*s))
        .unwrap_or(RemoteFreshnessState::Unconfigured);

    Ok(RemoteFreshnessReport {
        state: summary_state,
        fetched: false,
        up_to_date_confirmed: false,
        remotes,
    })
}
