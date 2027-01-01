use super::{
    allows_pattern, json, unix_now_secs, BTreeMap, BTreeSet, Deserialize, GraphOp,
    KetWorkspaceServer, Serialize, Value,
};
use ket_core::{CausalPatch, FinalityState};

pub type GoalRegistry = BTreeMap<String, GoalRecord>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Completion {
    action: String,
    actor: String,
    frontier: String,
    target: Value,
    nonce: String,
    timestamp: u64,
    signature: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GoalStatus {
    Open,
    Complete,
    Degraded,
    Aborted,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Integration {
    destination: String,
    patch_ids: Vec<String>,
    frontier: String,
    timestamp: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GoalRecord {
    pub goal_id: String,
    pub title: String,
    description: Option<String>,
    metadata: Value,
    pub status: GoalStatus,
    created_by: String,
    created_at: u64,
    target_tracks: Vec<String>,
    pub patch_ids: Vec<String>,
    excised: BTreeSet<String>,
    repair_required: bool,
    authors: BTreeSet<String>,
    affected_modules: BTreeSet<String>,
    integration_history: Vec<Integration>,
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    completion: Option<Completion>,
}

pub fn valid(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

impl GoalRecord {
    fn new(id: &str, actor: &str, base: String) -> Self {
        Self {
            goal_id: id.into(),
            title: id.into(),
            description: None,
            metadata: Value::Null,
            status: GoalStatus::Open,
            created_by: actor.into(),
            created_at: unix_now_secs(),
            target_tracks: vec![base],
            patch_ids: vec![],
            excised: BTreeSet::new(),
            repair_required: false,
            authors: BTreeSet::new(),
            affected_modules: BTreeSet::new(),
            integration_history: vec![],
            version: 1,
            completion: None,
        }
    }

    pub fn view(&self, heads: &BTreeMap<String, Vec<String>>, proposals: &[String]) -> Value {
        let mut data = json!(self);
        data.as_object_mut().unwrap().remove("completion");
        let inclusion: BTreeMap<_, _> = heads
            .iter()
            .map(|(name, ids)| {
                let present: Vec<_> = self
                    .patch_ids
                    .iter()
                    .filter(|id| ids.contains(id))
                    .collect();
                let included = !present.is_empty() && present.len() == self.patch_ids.len();
                (name, json!({"included": included, "patchIds": present}))
            })
            .collect();
        data["tracks"] = json!(inclusion);
        data["proposalSlugs"] = json!(proposals);
        data["tentativeCount"] = json!(0);
        data["openSuperpositions"] = json!([]);
        data
    }

    pub(crate) fn completion_actor(&self) -> Option<&str> {
        self.completion.as_ref().map(|proof| proof.actor.as_str())
    }

    pub fn matches(&self, status: Option<&str>, query: Option<&str>) -> bool {
        status.is_none_or(|s| json!(self.status) == s)
            && query.is_none_or(|q| {
                format!(
                    "{} {} {} {}",
                    self.goal_id,
                    self.title,
                    self.description.as_deref().unwrap_or_default(),
                    self.metadata
                )
                .to_lowercase()
                .contains(&q.to_lowercase())
            })
    }
}

impl KetWorkspaceServer {
    pub fn set_goal_policy(&mut self, explicit: bool) -> Result<(), String> {
        let actor = self.local_signer()?.actor_id;
        if !self
            .effective_actor_policy(&actor)
            .is_some_and(|p| p.can_manage_policy)
        {
            return Err("Missing policy authority".into());
        }
        self.mutate(false, |ws| {
            ws.require_explicit_goals = explicit;
            Ok(())
        })
    }

    pub(crate) fn install_goal(&mut self, goal: GoalRecord) {
        let id = &goal.goal_id;
        if let Some(old) = self.goals.get(id) {
            if old.patch_ids != goal.patch_ids || old.status != goal.status {
                for p in self
                    .tracks
                    .proposals
                    .values_mut()
                    .filter(|p| p.patch_ids.iter().any(|pid| old.patch_ids.contains(pid)))
                {
                    p.clear_approvals();
                    if let Some(h) = self.proposal_journal.get_mut(&p.slug) {
                        h.invalidate_goal();
                    }
                }
            }
        }
        self.goals.insert(id.clone(), goal);
    }

    fn unsettled(&self, id: &str) -> bool {
        self.finality
            .records
            .get(id)
            .is_some_and(|r| r.state != FinalityState::Settled)
            || self.restrictions.held.contains_key(id)
    }
    fn conflicts_for(&self, g: &str) -> Vec<&str> {
        self.repo
            .active_superpositions
            .iter()
            .filter(|s| s.variants.iter().any(|v| v.goal_id.as_deref() == Some(g)))
            .map(|s| s.node_id.as_str())
            .collect()
    }
    pub fn goal_views(&self, status: Option<&str>, query: Option<&str>) -> Vec<Value> {
        if self.goals.is_empty() {
            return Vec::new();
        }
        let heads = self
            .tracks
            .tracks
            .iter()
            .map(|(n, t)| (n.clone(), t.patch_ids.clone()))
            .collect();
        self.goals
            .values()
            .filter(|g| g.matches(status, query))
            .map(|g| {
                let slugs: Vec<_> = self
                    .tracks
                    .proposals
                    .values()
                    .filter(|p| p.patch_ids.iter().any(|id| g.patch_ids.contains(id)))
                    .map(|p| p.slug.clone())
                    .collect();
                let mut data = g.view(&heads, &slugs);
                data["tentativeCount"] =
                    json!(g.patch_ids.iter().filter(|id| self.unsettled(id)).count());
                data["openSuperpositions"] = json!(self.conflicts_for(&g.goal_id));
                data
            })
            .collect()
    }

    pub(crate) fn refresh_goals(&mut self) {
        let has_mixed_goals = self.mixed_audit_entries.iter().any(|entry| match entry {
            ket_crypto::change_set::AuditLogEntry::V1(v1) => v1.patch.goal_id.is_some(),
            ket_crypto::change_set::AuditLogEntry::V2(v2) => {
                v2.envelope.header.goal_id.is_some()
                    || v2.members.iter().any(|m| m.goal_id.is_some())
            }
            ket_crypto::change_set::AuditLogEntry::V2Shredded(s) => {
                s.envelope.header.goal_id.is_some()
                    || s.retained_members.iter().any(|(_, m)| m.goal_id.is_some())
            }
        });
        if self.goals.is_empty()
            && !has_mixed_goals
            && self
                .log
                .entries
                .suffix()
                .iter()
                .all(|e| e.patch.goal_id.is_none())
            && (self.log.entries.prefix_len() == 0
                || self
                    .tracks
                    .patch_catalog
                    .values()
                    .all(|p| p.goal_id.is_none()))
        {
            return;
        }
        let base = self.default_proposal_base();
        let owned_patches: Vec<CausalPatch> = if self.mixed_audit_entries.is_empty() {
            self.log.entries.iter().map(|e| e.patch.clone()).collect()
        } else {
            self.mixed_audit_entries
                .iter()
                .flat_map(ket_crypto::change_set::AuditLogEntry::causal_patches)
                .collect()
        };
        let mut members: BTreeMap<&str, Vec<&CausalPatch>> = BTreeMap::new();
        for patch in &owned_patches {
            if let Some(id) = patch.goal_id.as_deref() {
                members.entry(id).or_default().push(patch);
            }
        }
        for (id, patches) in members {
            let g = self
                .goals
                .entry(id.into())
                .or_insert_with(|| GoalRecord::new(id, &patches[0].author, base.clone()));
            let (removed, live): (Vec<_>, Vec<_>) = patches
                .into_iter()
                .partition(|p| self.excised_patch_ids.contains(&p.id));
            let excised = removed.iter().map(|p| p.id.clone()).collect();
            let ids: Vec<_> = live.iter().map(|p| p.id.clone()).collect();
            if g.excised == excised && g.patch_ids == ids {
                continue;
            }
            if g.status != GoalStatus::Aborted {
                if g.excised != excised {
                    g.status = GoalStatus::Degraded;
                    g.repair_required = true;
                } else if g.status == GoalStatus::Complete {
                    g.status = GoalStatus::Open;
                } else if ids.iter().any(|p| !g.patch_ids.contains(p)) {
                    g.repair_required = false;
                }
            }
            for p in self
                .tracks
                .proposals
                .values_mut()
                .filter(|p| p.patch_ids.iter().any(|pid| g.patch_ids.contains(pid)))
            {
                p.clear_approvals();
                if let Some(h) = self.proposal_journal.get_mut(&p.slug) {
                    h.invalidate_goal();
                }
            }
            g.version += 1;
            g.completion = None;
            g.patch_ids = ids;
            g.excised = excised;
            g.authors = live.iter().map(|p| p.author.clone()).collect();
            g.affected_modules = live
                .iter()
                .flat_map(|p| &p.mutates)
                .filter_map(|op| match op {
                    GraphOp::AddNode { node } => Some(node.module.to_string()),
                    _ => self
                        .repo
                        .graph
                        .get_node(op.target_node_id())
                        .or_else(|| self.genesis_graph.get_node(op.target_node_id()))
                        .map(|n| n.module.to_string()),
                })
                .collect();
        }
    }

    fn ready(&self, id: &str) -> Result<(), String> {
        let g = self
            .goals
            .get(id)
            .ok_or_else(|| format!("Unknown Goal {id}"))?;
        if g.status == GoalStatus::Aborted
            || g.repair_required
            || g.patch_ids.is_empty()
            || g.patch_ids
                .iter()
                .any(|pid| self.unsettled(pid) || self.excised_patch_ids.contains(pid))
            || self
                .repo
                .pending_patches
                .iter()
                .any(|p| p.goal_id.as_deref() == Some(id))
            || !self.conflicts_for(id).is_empty()
        {
            return Err(format!(
                "Goal {id} requires settled patches and repair of excised work"
            ));
        }
        Ok(())
    }

    pub(super) fn signable_members(&self, id: &str, target: &mut Value) -> Result<(), String> {
        let g = self.goals.get(id).ok_or("Unknown Goal")?;
        let members: BTreeMap<_, _> = g
            .patch_ids
            .iter()
            .map(|pid| {
                Ok((
                    pid,
                    ket_crypto::patch_digest_sha512(
                        self.tracks
                            .patch_catalog
                            .get(pid)
                            .ok_or("Unknown Goal patch")?,
                    )?,
                ))
            })
            .collect::<Result<_, String>>()?;
        target["goalMembers"] = json!(members);
        Ok(())
    }

    pub(super) fn record_completion(
        &mut self,
        id: &str,
        action: &str,
        actor: &str,
        target: Value,
        args: &Value,
    ) -> Result<(), String> {
        self.complete_goal(id)?;
        self.goals.get_mut(id).unwrap().completion = Some(Completion {
            action: action.into(),
            actor: actor.into(),
            frontier: self.repo.frontier_id(),
            target,
            nonce: args["nonce"].as_str().unwrap_or_default().trim().into(),
            timestamp: args["timestamp"].as_u64().unwrap_or_default(),
            signature: args["signature"]
                .as_str()
                .or_else(|| args["clientSignature"].as_str())
                .unwrap_or_default()
                .trim()
                .into(),
        });
        Ok(())
    }

    pub(super) fn complete_goal(&mut self, id: &str) -> Result<(), String> {
        self.ready(id)?;
        let goal = self.goals.get_mut(id).unwrap();
        goal.status = GoalStatus::Complete;
        goal.version += 1;
        Ok(())
    }

    pub(super) fn guard_goals(
        &self,
        ids: &[String],
        track: &str,
        completing: Option<&str>,
    ) -> Result<(), String> {
        let dest = self
            .tracks
            .tracks
            .get(track)
            .ok_or("Unknown destination Track")?;
        for id in ids
            .iter()
            .filter_map(|id| self.tracks.patch_catalog.get(id)?.goal_id.as_deref())
            .collect::<BTreeSet<_>>()
        {
            self.ready(id)?;
        }
        if ids.is_empty() || self.goals.is_empty() {
            return Ok(());
        }
        let live: Vec<_> = self
            .log
            .entries
            .iter()
            .map(|e| &e.patch)
            .filter(|p| !self.excised_patch_ids.contains(&p.id))
            .collect();
        guard_membership(
            &self.goals,
            ids,
            &dest.patch_ids,
            &live,
            &self.genesis_graph,
            completing,
        )
    }

    pub(super) fn record_integration(&mut self, track: &str, ids: &[String]) {
        let dest = &self.tracks.tracks[track];
        for g in self
            .goals
            .values_mut()
            .filter(|g| g.patch_ids.iter().any(|p| ids.contains(p)))
        {
            g.integration_history.push(Integration {
                destination: track.into(),
                patch_ids: g.patch_ids.clone(),
                frontier: dest.frontier_label(),
                timestamp: unix_now_secs(),
            });
            g.version += 1;
        }
    }

    pub(super) fn goal_action(&mut self, name: &str, args: &Value) -> Result<Value, String> {
        let id = args["goalId"]
            .as_str()
            .filter(|s| valid(s))
            .ok_or("Invalid Goal slug")?;
        let actor = args["actorId"].as_str().ok_or("actorId required")?;
        let (key, eff) = match self.actor_credentials(actor, args) {
            Ok(v) => v,
            Err(v) => return Ok(v),
        };
        let scope = eff.cert.as_ref().and_then(|c| c.scope.as_ref());
        if scope
            .and_then(|s| s.pinned_goal_id.as_deref())
            .is_some_and(|pin| pin != id)
        {
            return Err("Outside pinned Goal".into());
        }
        let mut target = json!({"goalId":id});
        for field in ["title", "description", "metadata", "targetTracks", "track"] {
            if !args[field].is_null() {
                target[field] = args[field].clone();
            }
        }
        if name == "ket_goal_complete" {
            self.ready(id)?;
            if self.goals[id].patch_ids.iter().any(|pid| {
                self.tracks
                    .patch_catalog
                    .get(pid)
                    .is_none_or(|patch| !eff.covers_patch_modules(self, patch))
            }) {
                return Err("Goal outside certificate module scope".into());
            }
            self.signable_members(id, &mut target)?;
        }
        if let Some(prep) = match self.prepare_or_verify_rpc_action(
            name,
            actor,
            &key,
            &target,
            args,
            args["signature"].as_str(),
        ) {
            Ok(v) => v,
            Err(v) => return Ok(v),
        } {
            return Ok(prep);
        }
        match name {
            "ket_goal_create" => {
                if self.goals.contains_key(id) {
                    return Err("Goal already exists".into());
                }
                let mut g = GoalRecord::new(id, actor, self.default_proposal_base());
                g.title = args["title"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or("title required")?
                    .into();
                g.description = args["description"].as_str().map(String::from);
                if !args["metadata"].is_null() && !args["metadata"].is_object() {
                    return Err("Expected Goal metadata object".into());
                }
                g.metadata = args["metadata"].clone();
                if !args["targetTracks"].is_null() {
                    g.target_tracks = serde_json::from_value(args["targetTracks"].clone())
                        .map_err(|_| "Invalid targetTracks")?;
                    if g.target_tracks
                        .iter()
                        .any(|t| !self.tracks.tracks.contains_key(t))
                    {
                        return Err("Unknown target Track".into());
                    }
                }
                self.goals.insert(id.into(), g);
            }
            "ket_goal_revert" => {
                let track = args["track"].as_str().ok_or("track required")?;
                if !allows_pattern(&eff.policy.can_approve_tracks, track)
                    || scope.is_some_and(|s| !allows_pattern(&s.allowed_tracks, track))
                {
                    return Err("Missing Track authority".into());
                }
                let g = self.goals.get(id).ok_or("Unknown Goal")?;
                let dest = self.tracks.tracks.get(track).ok_or("Unknown Track")?;
                if dest.require_approval || track == self.default_landing_track() {
                    return Err("Revert requires an unprotected destination Track".into());
                }
                let keep: Vec<_> = dest
                    .patch_ids
                    .iter()
                    .filter(|p| !g.patch_ids.contains(p))
                    .cloned()
                    .collect();
                if keep.len() == dest.patch_ids.len() {
                    return Err("Goal absent from Track".into());
                }
                let patches: Vec<_> = dest
                    .patch_ids
                    .iter()
                    .map(|id| &self.tracks.patch_catalog[id])
                    .collect();
                if !ket_crypto::partition_selected(
                    &self.genesis_graph,
                    &patches,
                    &g.patch_ids.iter().cloned().collect(),
                )
                .tainted
                .is_empty()
                {
                    return Err("Revert dependent work first".into());
                }
                let (verification, unavailable) =
                    self.verify_track_transition_for_track(&dest.patch_ids, &keep, Some(track))?;
                if unavailable || !verification.ok {
                    return Err("Goal revert failed verification".into());
                }
                self.attestation_gate(track, &keep, None, Some(&verification))?;
                let dest = self.tracks.tracks.get_mut(track).unwrap();
                dest.patch_ids = keep;
                dest.frontier_index += 1;
                self.tracks.refresh_all_proposals();
                self.goals.get_mut(id).unwrap().version += 1;
            }
            _ => self.record_completion(id, name, actor, target, args)?,
        }
        let mut goal = json!(self.goals[id]);
        goal.as_object_mut().unwrap().remove("completion");
        Ok(json!({"ok":true,"goal":goal}))
    }
}

fn goal_priority_rank(status: Option<&str>) -> u8 {
    match status {
        Some("open") => 0,
        Some("degraded") => 1,
        Some("complete") => 2,
        Some("aborted") => 3,
        _ => 4,
    }
}

fn cmp_goal_recency(a: &Value, b: &Value) -> std::cmp::Ordering {
    goal_priority_rank(a["status"].as_str())
        .cmp(&goal_priority_rank(b["status"].as_str()))
        .then_with(|| b["createdAt"].as_u64().cmp(&a["createdAt"].as_u64()))
        .then_with(|| b["goalId"].as_str().cmp(&a["goalId"].as_str()))
}

fn compact_goal_view(goal: &Value, max_items: usize, include_details: bool) -> (Value, bool) {
    if include_details {
        return (goal.clone(), false);
    }
    let mut out = goal.clone();
    let mut compacted = false;
    let Some(obj) = out.as_object_mut() else {
        return (out, false);
    };
    if let Some(arr) = obj.get("patchIds").and_then(Value::as_array) {
        let total = arr.len();
        if total > max_items {
            let tail = arr[total - max_items..].to_vec();
            obj.insert("patchIds".to_string(), Value::Array(tail));
            obj.insert("patchCount".to_string(), json!(total));
            obj.insert("patchIdsTruncated".to_string(), json!(true));
            compacted = true;
        }
    }
    if let Some(tracks_obj) = obj.get_mut("tracks").and_then(Value::as_object_mut) {
        for track_val in tracks_obj.values_mut() {
            if let Some(tobj) = track_val.as_object_mut() {
                if let Some(arr) = tobj.get("patchIds").and_then(Value::as_array) {
                    let total = arr.len();
                    if total > max_items {
                        let tail = arr[total - max_items..].to_vec();
                        tobj.insert("patchIds".to_string(), Value::Array(tail));
                        tobj.insert("patchCount".to_string(), json!(total));
                        tobj.insert("patchIdsTruncated".to_string(), json!(true));
                        compacted = true;
                    }
                }
            }
        }
    }
    if let Some(history) = obj.get("integrationHistory").and_then(Value::as_array) {
        let total = history.len();
        let slice = if total > max_items {
            compacted = true;
            &history[total - max_items..]
        } else {
            history.as_slice()
        };
        let mut bounded_history = Vec::with_capacity(slice.len());
        for entry in slice {
            let mut item = entry.clone();
            if let Some(iobj) = item.as_object_mut() {
                if let Some(pids) = iobj.get("patchIds").and_then(Value::as_array) {
                    let ptotal = pids.len();
                    if ptotal > max_items {
                        let tail = pids[ptotal - max_items..].to_vec();
                        iobj.insert("patchIds".to_string(), Value::Array(tail));
                        iobj.insert("patchCount".to_string(), json!(ptotal));
                        iobj.insert("patchIdsTruncated".to_string(), json!(true));
                        compacted = true;
                    }
                }
            }
            bounded_history.push(item);
        }
        if total > max_items {
            obj.insert(
                "integrationHistory".to_string(),
                Value::Array(bounded_history),
            );
            obj.insert("integrationHistoryCount".to_string(), json!(total));
            obj.insert("integrationHistoryTruncated".to_string(), json!(true));
        } else if compacted {
            obj.insert(
                "integrationHistory".to_string(),
                Value::Array(bounded_history),
            );
        }
    }
    (out, compacted)
}

fn parse_goal_limit(args: &Value) -> Result<Option<usize>, String> {
    match args.get("goalLimit") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let n = v
                .as_u64()
                .ok_or_else(|| "goalLimit must be a positive integer".to_string())?;
            if n == 0 {
                return Err("goalLimit must be at least 1".to_string());
            }
            Ok(Some((n as usize).min(super::discovery::MAX_STATUS_NODE_LIMIT)))
        }
    }
}

fn parse_goal_cursor(args: &Value) -> Result<Option<usize>, String> {
    match args.get("goalCursor") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let num_str = trimmed.strip_prefix("offset:").unwrap_or(trimmed);
            let parsed = num_str
                .parse::<usize>()
                .map_err(|_| format!("Invalid goalCursor '{trimmed}': expected 'offset:<n>'"))?;
            Ok(Some(parsed))
        }
        Some(_) => Err("goalCursor must be a string".to_string()),
    }
}

/// Attach bounded, capability-filtered Goal records onto a `ket_explore` payload.
///
/// Goals are omitted when `policy` restricts read modules. Matching goals are prioritized
/// (`open`, `degraded`, `complete`, `aborted`, newest first) and bounded to
/// [`super::discovery::DEFAULT_STATUS_HISTORY_LIMIT`] unless `includeDetails: true` or explicit
/// `goalLimit` / `goalCursor` pagination is requested.
pub fn add_goals_bounded(
    result: &mut Value,
    goals: &Value,
    policy: Option<&super::CapabilityPolicy>,
    args: &Value,
) -> Result<(), String> {
    if policy.is_some_and(|p| !p.allowed_read_modules.iter().any(|m| m == "*")) {
        return Ok(());
    }
    let include_details = super::discovery::parse_optional_bool(args, "includeDetails")?.unwrap_or(false);
    let goal_limit = parse_goal_limit(args)?;
    let goal_cursor = parse_goal_cursor(args)?;
    let query = args["goalQuery"]
        .as_str()
        .unwrap_or_default()
        .to_lowercase();
    let status_filter = args["goalStatus"].as_str();

    let mut matching: Vec<&Value> = goals
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| {
            status_filter.is_none_or(|s| g["status"] == s)
                && (query.is_empty() || g.to_string().to_lowercase().contains(&query))
        })
        .collect();
    if matching.len() > 1 {
        matching.sort_by(|a, b| cmp_goal_recency(a, b));
    }
    let total = matching.len();
    let offset = goal_cursor.unwrap_or(0);
    let page_limit = goal_limit.unwrap_or_else(|| {
        if include_details {
            total.max(1)
        } else {
            super::discovery::DEFAULT_STATUS_HISTORY_LIMIT
        }
    });
    let (slice, list_truncated, next_cursor) =
        super::discovery::paginate_slice(&matching, offset, page_limit);
    let mut any_compacted = false;
    let bounded: Vec<Value> = slice
        .iter()
        .map(|g| {
            let (item, compacted) = compact_goal_view(
                g,
                super::discovery::DEFAULT_STATUS_HISTORY_LIMIT,
                include_details,
            );
            any_compacted |= compacted;
            item
        })
        .collect();
    let goals_truncated = list_truncated || any_compacted;
    result["goals"] = Value::Array(bounded);
    result["goalCount"] = json!(total);
    result["goalsTruncated"] = json!(goals_truncated);
    if list_truncated || goal_cursor.is_some() || goal_limit.is_some() {
        result["goalsNextCursor"] = json!(next_cursor);
    }
    if goals_truncated && result.get("historyTruncated").is_some() {
        result["historyTruncated"] = json!(true);
    }
    Ok(())
}

pub fn add_goals(
    result: &mut Value,
    goals: &Value,
    policy: Option<&super::CapabilityPolicy>,
    args: &Value,
) {
    let _ = add_goals_bounded(result, goals, policy, args);
}

/// Build a bounded/paginated, capability-filtered `ket://goals` MCP resource payload.
///
/// Preserves the legacy JSON array shape on default reads when the number of visible goals fits
/// within [`super::discovery::DEFAULT_STATUS_HISTORY_LIMIT`]. Larger histories or explicit
/// `limit`/`cursor`/`includeDetails`/`status`/`query` requests return a bounded structured
/// pagination envelope (`goals`, `goalCount`, `returnedCount`, `truncated`, `nextCursor`).
pub fn build_goals_resource_response(
    goals: &Value,
    policy: Option<&super::CapabilityPolicy>,
    args: &Value,
) -> Result<Value, String> {
    let limit = super::discovery::parse_positive_limit(args, super::discovery::MAX_STATUS_NODE_LIMIT)?;
    let cursor = super::discovery::parse_cursor(args)?;
    let include_details = super::discovery::parse_optional_bool(args, "includeDetails")?.unwrap_or(false);
    let status_filter = args["status"]
        .as_str()
        .or_else(|| args["goalStatus"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let query_filter = args["query"]
        .as_str()
        .or_else(|| args["goalQuery"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let restricted_modules =
        policy.filter(|p| !p.allowed_read_modules.iter().any(|m| m == "*"));

    let mut acl_filtered = false;
    let mut matching: Vec<&Value> = Vec::new();
    for g in goals.as_array().into_iter().flatten() {
        if let Some(pol) = restricted_modules {
            let allowed = g["affectedModules"].as_array().is_some_and(|mods| {
                !mods.is_empty()
                    && mods
                        .iter()
                        .all(|m| m.as_str().is_some_and(|s| pol.allows_read_module(s)))
            });
            if !allowed {
                acl_filtered = true;
                continue;
            }
        }
        if let Some(st) = status_filter {
            if g["status"].as_str() != Some(st) {
                continue;
            }
        }
        if let Some(ref q) = query_filter {
            if !g.to_string().to_lowercase().contains(q) {
                continue;
            }
        }
        matching.push(g);
    }

    if matching.len() > 1 {
        matching.sort_by(|a, b| cmp_goal_recency(a, b));
    }
    let total = matching.len();
    let offset = cursor.unwrap_or(0);
    let page_limit = limit.unwrap_or_else(|| {
        if include_details {
            total.max(1)
        } else {
            super::discovery::DEFAULT_STATUS_HISTORY_LIMIT
        }
    });
    let (slice, list_truncated, next_cursor) =
        super::discovery::paginate_slice(&matching, offset, page_limit);

    let mut any_compacted = false;
    let bounded: Vec<Value> = slice
        .iter()
        .map(|g| {
            let (item, compacted) = compact_goal_view(
                g,
                super::discovery::DEFAULT_STATUS_HISTORY_LIMIT,
                include_details,
            );
            any_compacted |= compacted;
            item
        })
        .collect();

    let explicit_envelope = limit.is_some()
        || cursor.is_some()
        || include_details
        || status_filter.is_some()
        || query_filter.is_some();

    if !explicit_envelope && !list_truncated {
        return Ok(Value::Array(bounded));
    }

    let mut out = json!({
        "goals": bounded,
        "goalCount": total,
        "returnedCount": slice.len(),
        "historyLimit": super::discovery::DEFAULT_STATUS_HISTORY_LIMIT,
        "goalsTruncated": list_truncated || any_compacted,
        "truncated": list_truncated,
        "nextCursor": next_cursor,
    });
    if acl_filtered {
        out["filtered"] = json!(true);
    }
    Ok(out)
}

impl GoalRecord {
    pub fn succeeds(&self, old: &Self) -> bool {
        self == old
            || (self.version > old.version
                && self.title == old.title
                && self.metadata == old.metadata
                && self.description == old.description
                && self.target_tracks == old.target_tracks
                && self
                    .integration_history
                    .starts_with(&old.integration_history)
                && self.created_by == old.created_by
                && self.created_at == old.created_at
                && (old.status != GoalStatus::Aborted || self.status == GoalStatus::Aborted))
    }
}

impl crate::remote::SyncInventory {
    pub fn validate_goals(
        &self,
        catalog: &BTreeMap<String, CausalPatch>,
        removed: &BTreeSet<String>,
        keys: &ket_crypto::KeyRegistry,
        genesis: &str,
    ) -> Result<(), String> {
        validate_registry(
            &self.goals,
            catalog,
            removed,
            keys,
            genesis,
            &self.track_heads,
            self.tracks
                .as_ref()
                .and_then(|t| t.default_landing.as_deref()),
        )
    }

    pub fn guard_selection(
        &self,
        ids: &[String],
        dest: &str,
        patches: &[&CausalPatch],
        base: &ket_core::SemanticGraph,
    ) -> Result<(), String> {
        let included = self.track_heads.get(dest).map_or(&[][..], Vec::as_slice);
        guard_membership(&self.goals, ids, included, patches, base, None)
    }
}

/// Validate the contributor's signed audit in its own namespace. Only patch identities
/// already established by the destination count as promoted dependencies.
pub fn external_selection(
    source: &GoalRegistry,
    ids: &[String],
    included: &[String],
    patches: &[&CausalPatch],
    base: &ket_core::SemanticGraph,
) -> Result<Vec<CausalPatch>, String> {
    guard_membership(source, ids, included, patches, base, None)?;
    let omitted = patches
        .iter()
        .filter(|p| !included.contains(&p.id) && !ids.contains(&p.id))
        .map(|p| p.id.clone())
        .collect();
    if ket_crypto::partition_selected(base, patches, &omitted)
        .tainted
        .iter()
        .any(|pid| ids.contains(pid))
    {
        return Err("Missing contributor dependency".into());
    }
    let selected: Vec<_> = patches
        .iter()
        .filter(|p| ids.contains(&p.id))
        .map(|p| {
            let mut patch = (*p).clone();
            patch.goal_id = None;
            patch.signature = None;
            patch.authorization = None;
            patch.co_signed = false;
            patch
        })
        .collect();
    if selected.len() != ids.len() {
        return Err("Unknown or duplicate contributor patch".into());
    }
    Ok(selected)
}

fn guard_membership(
    registry: &GoalRegistry,
    ids: &[String],
    included: &[String],
    live: &[&CausalPatch],
    base: &ket_core::SemanticGraph,
    completing: Option<&str>,
) -> Result<(), String> {
    let selected: BTreeSet<_> = ids.iter().collect();
    let goals: BTreeSet<_> = live
        .iter()
        .filter(|p| selected.contains(&p.id))
        .filter_map(|p| p.goal_id.as_deref())
        .collect();
    for id in &goals {
        let g = registry
            .get(*id)
            .ok_or_else(|| format!("Unknown Goal {id}"))?;
        if g.status != GoalStatus::Complete && Some(*id) != completing {
            return Err(format!("Goal {id} is not complete"));
        }
        if !g.patch_ids.iter().all(|pid| selected.contains(pid))
            || live
                .iter()
                .any(|p| p.goal_id.as_deref() == Some(*id) && !selected.contains(&p.id))
        {
            return Err(format!("Partial selection of Goal {id}"));
        }
    }
    let omitted: BTreeSet<_> = live
        .iter()
        .filter(|p| !selected.contains(&p.id) && !included.contains(&p.id))
        .map(|p| p.id.clone())
        .collect();
    if omitted.is_empty() {
        return Ok(());
    }
    let blocks = |seeds: &BTreeSet<String>| {
        ket_crypto::partition_selected(base, live, seeds)
            .tainted
            .iter()
            .any(|pid| selected.contains(pid))
    };
    if blocks(&omitted) {
        for g in registry.values() {
            let seeds = g
                .patch_ids
                .iter()
                .filter(|p| omitted.contains(*p))
                .cloned()
                .collect::<BTreeSet<_>>();
            if !seeds.is_empty() && blocks(&seeds) {
                return Err(format!("Depends on unpromoted Goal {} ({seeds:?}). Promote it first or select both Goals",g.goal_id));
            }
        }
        if !goals.is_empty() {
            return Err("Include the Goal's missing patch dependencies".into());
        }
    }
    Ok(())
}

pub(super) fn validate_registry(
    goals: &GoalRegistry,
    catalog: &BTreeMap<String, CausalPatch>,
    removed: &BTreeSet<String>,
    keys: &ket_crypto::KeyRegistry,
    genesis: &str,
    heads: &BTreeMap<String, Vec<String>>,
    landing: Option<&str>,
) -> Result<(), String> {
    if catalog
        .values()
        .filter_map(|p| p.goal_id.as_ref())
        .any(|id| !goals.contains_key(id))
    {
        return Err("Missing synced Goal record".into());
    }
    for (id, g) in goals {
        let removed_members: BTreeSet<_> = removed
            .iter()
            .filter(|pid| catalog.get(*pid).and_then(|p| p.goal_id.as_ref()) == Some(id))
            .cloned()
            .collect();
        if removed_members != g.excised
            || g.integration_history.iter().any(|event| {
                event.patch_ids.is_empty()
                    || event
                        .patch_ids
                        .iter()
                        .any(|pid| catalog.get(pid).and_then(|p| p.goal_id.as_ref()) != Some(id))
            })
        {
            return Err(format!("Invalid history for Goal {id}"));
        }
        let members: BTreeSet<_> = catalog
            .values()
            .filter(|p| p.goal_id.as_ref() == Some(id) && !removed.contains(&p.id))
            .map(|p| &p.id)
            .collect();
        for (track, head) in heads {
            let promoted = members.iter().any(|pid| {
                head.contains(pid)
                    && catalog[*pid]
                        .authorization
                        .as_ref()
                        .map(|a| a.target_track.as_str())
                        .or(landing)
                        != Some(track)
            });
            if promoted
                && !g.integration_history.iter().any(|event| {
                    event.destination == *track
                        && event
                            .patch_ids
                            .iter()
                            .all(|pid| removed.contains(pid) || head.contains(pid))
                        && members.iter().filter(|pid| head.contains(pid)).all(|pid| {
                            event.patch_ids.contains(pid)
                                || catalog[*pid]
                                    .authorization
                                    .as_ref()
                                    .is_some_and(|a| a.target_track == *track)
                        })
                })
            {
                return Err(format!(
                    "Partial or unrecorded integration of Goal {id} on {track}"
                ));
            }
        }
        if g.status == GoalStatus::Complete {
            let proof = g
                .completion
                .as_ref()
                .ok_or("Missing signed Goal completion")?;
            let signer = keys.get(&proof.actor).ok_or("Untrusted Goal signer")?;
            let payload = ket_crypto::canonical_rpc_action_payload(
                &proof.action,
                &format!("ket-ws-v1:{genesis}"),
                &proof.frontier,
                &proof.actor,
                &proof.target,
                &proof.nonce,
                proof.timestamp,
            )?;
            let digests: BTreeMap<_, _> = members
                .iter()
                .map(|pid| Ok((*pid, ket_crypto::patch_digest_sha512(&catalog[*pid])?)))
                .collect::<Result<_, String>>()?;
            if proof.target["goalId"] != *id
                || proof.target["goalMembers"] != json!(digests)
                || !(proof.action == "ket_goal_complete"
                    || proof.action == "ket_proposal_create" && proof.target["complete"] == true)
                || !signer.verify_bytes(&payload, &proof.signature)
            {
                return Err(format!("Invalid signed completion for Goal {id}"));
            }
        }
        if !valid(id)
            || g.goal_id != *id
            || members.len() != g.patch_ids.len()
            || members != g.patch_ids.iter().collect()
            || g.status == GoalStatus::Complete && (members.is_empty() || g.repair_required)
            || g.status == GoalStatus::Aborted && !members.is_empty()
        {
            return Err(format!("Invalid synced Goal {id}"));
        }
    }
    Ok(())
}

impl GoalRecord {
    pub(super) fn portable(&self) -> Self {
        let mut proof = Self::new(&self.goal_id, "", String::new());
        proof.created_at = 0;
        proof.status = self.status;
        proof.patch_ids.clone_from(&self.patch_ids);
        proof.completion.clone_from(&self.completion);
        proof
    }
}
