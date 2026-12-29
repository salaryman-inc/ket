//! Resumable scoped MCP subscription consumer with explicit stale-state tracking,
//! event deduplication, and authorized snapshot reconciliation.

use crate::client::{AgentClient, CONNECTION_NOTIFICATION_METHOD};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_SEEN_EVENT_IDS: usize = 4096;
const MAX_RECONCILE_RETRIES: usize = 5;

/// Target scope watched by a [`ScopedConsumer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionScope {
    Goal(String),
    Track(String),
    Symbol(String),
    Symbols(Vec<String>),
    Module(String),
    Workspace,
}

impl SubscriptionScope {
    /// MCP resource URI(s) to subscribe to for push notifications on this scope.
    pub fn resource_uris(&self) -> Vec<String> {
        match self {
            Self::Goal(id) => vec![format!("ket://goal/{id}")],
            Self::Track(name) => vec![format!("ket://track/{name}")],
            Self::Symbol(sym) => vec![format!("ket://symbol/{sym}")],
            Self::Symbols(syms) => syms.iter().map(|s| format!("ket://symbol/{s}")).collect(),
            Self::Module(_) | Self::Workspace => {
                vec!["ket://frontier".to_owned(), "ket://status".to_owned()]
            }
        }
    }

    fn apply_args(&self, args: &mut serde_json::Map<String, Value>) {
        match self {
            Self::Goal(id) => {
                args.insert("goalId".to_owned(), json!(id));
            }
            Self::Track(name) => {
                args.insert("track".to_owned(), json!(name));
            }
            Self::Symbol(sym) => {
                args.insert("symbol".to_owned(), json!(sym));
            }
            Self::Symbols(syms) => {
                args.insert("symbols".to_owned(), json!(syms));
            }
            Self::Module(module) => {
                args.insert("module".to_owned(), json!(module));
            }
            Self::Workspace => {}
        }
    }
}

/// Observable freshness and authorization state of a [`ScopedConsumer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumerState {
    Uninitialized,
    Synchronized,
    Stale { reason: String },
    Revoked { reason: String },
}

impl ConsumerState {
    /// Returns `true` whenever the consumer's local view must not be treated as authoritative.
    pub const fn is_stale(&self) -> bool {
        !matches!(self, Self::Synchronized)
    }

    /// Returns `true` when the consumer failed an authority recheck (revoked or expired credentials).
    pub const fn is_revoked(&self) -> bool {
        matches!(self, Self::Revoked { .. })
    }
}

/// Result of one [`ScopedConsumer::catch_up`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatchUpOutcome {
    Delta {
        frontier_changed: bool,
        changed_nodes: usize,
        removed_nodes: usize,
        verification_changes: usize,
        proposal_changes: usize,
        events_applied: usize,
    },
    ResetRequired {
        reason: String,
    },
    Revoked {
        reason: String,
    },
}

/// Deterministic canonical projection of a consumer's permitted view for parity comparisons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalScopedView {
    pub frontier: String,
    pub merkle_root: String,
    pub nodes: BTreeMap<String, Value>,
    pub finality: BTreeMap<String, Value>,
    pub proposals: BTreeMap<String, Value>,
    pub active_superpositions: Vec<Value>,
    pub goal: Option<Value>,
    pub track: Option<Value>,
}

fn normalize_node_for_view(node: &Value) -> Value {
    let mut copy = node.clone();
    if let Some(obj) = copy.as_object_mut() {
        obj.remove("changeKind");
    }
    copy
}

/// Resumable incremental consumer backed by scoped MCP resource subscriptions and `ket_changes`.
#[derive(Debug, Clone)]
pub struct ScopedConsumer {
    scope: SubscriptionScope,
    state: ConsumerState,
    cursor: Option<String>,
    cursor_seq: u64,
    stream_epoch: Option<String>,
    frontier: Option<String>,
    merkle_root: Option<String>,
    nodes: BTreeMap<String, Value>,
    finality: BTreeMap<String, Value>,
    proposals: BTreeMap<String, Value>,
    active_superpositions: Vec<Value>,
    goal: Option<Value>,
    track: Option<Value>,
    seen_event_order: VecDeque<String>,
    seen_event_ids: BTreeSet<String>,
    limit: usize,
    max_bytes: usize,
    stale_reasons: Vec<String>,
    reconcile_count: usize,
    delta_count: usize,
    duplicate_events_ignored: usize,
}

impl ScopedConsumer {
    /// Construct a new uninitialized consumer watching `scope`.
    pub const fn new(scope: SubscriptionScope) -> Self {
        Self {
            scope,
            state: ConsumerState::Uninitialized,
            cursor: None,
            cursor_seq: 0,
            stream_epoch: None,
            frontier: None,
            merkle_root: None,
            nodes: BTreeMap::new(),
            finality: BTreeMap::new(),
            proposals: BTreeMap::new(),
            active_superpositions: Vec::new(),
            goal: None,
            track: None,
            seen_event_order: VecDeque::new(),
            seen_event_ids: BTreeSet::new(),
            limit: 32,
            max_bytes: 65_536,
            stale_reasons: Vec::new(),
            reconcile_count: 0,
            delta_count: 0,
            duplicate_events_ignored: 0,
        }
    }

    /// Override per-page item limit and byte budget for bounded pagination.
    #[must_use]
    pub fn with_pagination(mut self, limit: usize, max_bytes: usize) -> Self {
        self.limit = limit.clamp(1, 200);
        self.max_bytes = max_bytes.clamp(512, 262_144);
        self
    }

    /// Current freshness/authorization state.
    pub const fn state(&self) -> &ConsumerState {
        &self.state
    }

    /// Current opaque event cursor (`evt:v1:<streamEpoch>:<policyHash>:<seq>`).
    pub fn cursor(&self) -> Option<&str> {
        self.cursor.as_deref()
    }

    /// Current numeric event cursor sequence number.
    pub const fn cursor_seq(&self) -> u64 {
        self.cursor_seq
    }

    /// Current stream epoch identifier.
    pub fn stream_epoch(&self) -> Option<&str> {
        self.stream_epoch.as_deref()
    }

    /// Current semantic Frontier ID.
    pub fn frontier(&self) -> Option<&str> {
        self.frontier.as_deref()
    }

    /// Current semantic graph Merkle root.
    pub fn merkle_root(&self) -> Option<&str> {
        self.merkle_root.as_deref()
    }

    /// Recorded stale transition reasons in chronological order.
    pub fn stale_reasons(&self) -> &[String] {
        &self.stale_reasons
    }

    /// Number of full authorized snapshot reconciliations completed.
    pub const fn reconcile_count(&self) -> usize {
        self.reconcile_count
    }

    /// Number of incremental delta catch-up cycles completed.
    pub const fn delta_count(&self) -> usize {
        self.delta_count
    }

    /// Number of duplicate events safely ignored by `eventId` / sequence deduplication.
    pub const fn duplicate_events_ignored(&self) -> usize {
        self.duplicate_events_ignored
    }

    /// Export a canonical view suitable for parity assertions against a clean reload.
    pub fn canonical_view(&self) -> CanonicalScopedView {
        CanonicalScopedView {
            frontier: self.frontier.clone().unwrap_or_default(),
            merkle_root: self.merkle_root.clone().unwrap_or_default(),
            nodes: self.nodes.clone(),
            finality: self.finality.clone(),
            proposals: self.proposals.clone(),
            active_superpositions: self.active_superpositions.clone(),
            goal: self.goal.clone(),
            track: self.track.clone(),
        }
    }

    /// Mark this consumer explicitly stale until a subsequent delta or reconciliation succeeds.
    pub fn mark_stale(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        self.stale_reasons.push(reason.clone());
        self.state = ConsumerState::Stale { reason };
    }

    /// Replace the stored event cursor (for testing expired/incompatible/corrupt cursor recovery).
    pub fn override_cursor(&mut self, cursor: String) {
        self.cursor = Some(cursor);
    }

    fn clear_sensitive_view(&mut self) {
        self.nodes.clear();
        self.finality.clear();
        self.proposals.clear();
        self.active_superpositions.clear();
        self.goal = None;
        self.track = None;
    }

    fn record_event_id(&mut self, event_id: &str) -> bool {
        if !self.seen_event_ids.insert(event_id.to_owned()) {
            self.duplicate_events_ignored = self.duplicate_events_ignored.saturating_add(1);
            return false;
        }
        self.seen_event_order.push_back(event_id.to_owned());
        while self.seen_event_order.len() > MAX_SEEN_EVENT_IDS {
            if let Some(old) = self.seen_event_order.pop_front() {
                self.seen_event_ids.remove(&old);
            }
        }
        true
    }

    fn apply_status_object(&mut self, status: &Value) {
        if let Some(fin_map) = status["finality"].as_object() {
            self.finality = fin_map
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
        }
        if let Some(prop_map) = status["proposals"].as_object() {
            self.proposals = prop_map
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
        }
        if let Some(sups) = status["activeSuperpositions"].as_array() {
            self.active_superpositions.clone_from(sups);
        }
        self.goal = status.get("goal").filter(|v| !v.is_null()).cloned();
        self.track = status.get("track").filter(|v| !v.is_null()).cloned();
    }

    /// Subscribe to the scoped MCP resource URI(s) on `client`.
    pub fn subscribe(&self, client: &mut AgentClient) -> Result<(), String> {
        for (idx, uri) in self.scope.resource_uris().into_iter().enumerate() {
            let resp = client.request(json!({
                "jsonrpc": "2.0",
                "id": format!("sub_{idx}"),
                "method": "resources/subscribe",
                "params": { "uri": uri }
            }))?;
            if let Some(err) = resp.get("error") {
                return Err(format!("resources/subscribe failed for {uri}: {err}"));
            }
        }
        Ok(())
    }

    /// Process an incoming MCP SSE notification, updating stale state when disconnect,
    /// reconnect, lag, excision, or access changes are signaled. Returns `true` when the
    /// caller should run [`Self::catch_up`] or [`Self::catch_up_or_reconcile`].
    pub fn handle_notification(&mut self, notification: &Value) -> bool {
        let method = notification["method"].as_str().unwrap_or_default();
        if method == CONNECTION_NOTIFICATION_METHOD {
            let state_str = notification["params"]["state"].as_str().unwrap_or_default();
            if matches!(state_str, "reconnecting" | "disconnected") {
                self.mark_stale(format!("connection_{state_str}"));
                return false;
            }
            if state_str == "connected"
                && (notification["params"]["reconnected"] == true
                    || notification["params"]["refreshRequired"] == true)
            {
                self.mark_stale("reconnected");
                return true;
            }
            return false;
        }
        if method == "notifications/resources/updated" {
            let params = &notification["params"];
            let uri = params["uri"].as_str().unwrap_or_default();
            let watched = self.scope.resource_uris();
            if !watched.iter().any(|u| u == uri) {
                return false;
            }
            if params["stale"] == true
                || params["resetRequired"] == true
                || params["reason"].as_str() == Some("reconnected")
            {
                let reason = params["reason"]
                    .as_str()
                    .unwrap_or("notification_reset")
                    .to_owned();
                self.mark_stale(reason);
            }
            return true;
        }
        false
    }

    /// Bootstrap or recover the consumer by loading a complete, bounded, paginated authorized
    /// snapshot of the watched scope at one consistent Frontier and event cursor.
    pub fn reconcile(&mut self, client: &mut AgentClient, reason: &str) -> Result<(), String> {
        self.mark_stale(reason);
        for _attempt in 0..MAX_RECONCILE_RETRIES {
            let mut next_nodes = BTreeMap::new();
            let mut page_cursor: Option<String> = None;
            let mut final_meta: Option<Value> = None;
            let mut retry_needed = false;

            loop {
                let mut args = serde_json::Map::new();
                self.scope.apply_args(&mut args);
                args.insert("includeSnapshot".to_owned(), json!(true));
                args.insert("includeCode".to_owned(), json!(true));
                args.insert("limit".to_owned(), json!(self.limit));
                args.insert("maxBytes".to_owned(), json!(self.max_bytes));
                if let Some(ref pc) = page_cursor {
                    args.insert("pageCursor".to_owned(), json!(pc));
                }
                let raw = client.request(json!({
                    "jsonrpc": "2.0",
                    "id": "ket_changes_snapshot",
                    "method": "tools/call",
                    "params": {
                        "name": "ket_changes",
                        "arguments": Value::Object(args),
                    }
                }))?;
                if let Some(err) = raw.get("error") {
                    let msg = err["message"]
                        .as_str()
                        .unwrap_or("ket_changes_failed")
                        .to_owned();
                    if msg.contains("revoked") || msg.contains("expired") {
                        self.clear_sensitive_view();
                        self.state = ConsumerState::Revoked {
                            reason: msg.clone(),
                        };
                    }
                    return Err(msg);
                }
                let payload = crate::tool_result(&raw)?;
                if payload["ok"] == false {
                    let reason = payload["reason"]
                        .as_str()
                        .unwrap_or("security_rejected")
                        .to_owned();
                    self.clear_sensitive_view();
                    self.state = ConsumerState::Revoked {
                        reason: reason.clone(),
                    };
                    return Err(format!("Authorized snapshot failed: {reason}"));
                }
                if payload["resetRequired"] == true {
                    retry_needed = true;
                    break;
                }
                if let Some(nodes) = payload["nodes"].as_array() {
                    for node in nodes {
                        if let Some(nid) = node["nodeId"].as_str() {
                            next_nodes.insert(nid.to_owned(), normalize_node_for_view(node));
                        }
                    }
                }
                page_cursor = payload["nextPageCursor"].as_str().map(str::to_owned);
                let has_more = payload["hasMore"].as_bool().unwrap_or(false);
                final_meta = Some(payload);
                if !has_more || page_cursor.is_none() {
                    break;
                }
            }

            if retry_needed {
                continue;
            }
            if let Some(meta) = final_meta {
                self.nodes = next_nodes;
                self.cursor = meta["cursor"].as_str().map(str::to_owned);
                self.cursor_seq = meta["cursorSeq"].as_u64().unwrap_or(0);
                self.stream_epoch = meta["streamEpoch"].as_str().map(str::to_owned);
                self.frontier = meta["frontier"].as_str().map(str::to_owned);
                self.merkle_root = meta["merkleRoot"].as_str().map(str::to_owned);
                self.apply_status_object(&meta["status"]);
                self.reconcile_count = self.reconcile_count.saturating_add(1);
                self.state = ConsumerState::Synchronized;
                return Ok(());
            }
        }
        Err("Snapshot reconciliation exceeded retry budget under concurrent writes".into())
    }

    /// Apply a single already-fetched `ket_changes` delta payload directly (useful for testing
    /// duplicate delivery and deterministic replay semantics).
    pub fn apply_delta_payload(&mut self, payload: &Value) -> CatchUpOutcome {
        if payload["ok"] == false {
            let reason = payload["reason"]
                .as_str()
                .unwrap_or("security_rejected")
                .to_owned();
            self.clear_sensitive_view();
            self.state = ConsumerState::Revoked {
                reason: reason.clone(),
            };
            return CatchUpOutcome::Revoked { reason };
        }
        if payload["resetRequired"] == true {
            let reason = payload["resetReason"]
                .as_str()
                .unwrap_or("reset_required")
                .to_owned();
            self.mark_stale(reason.clone());
            return CatchUpOutcome::ResetRequired { reason };
        }
        let mut events_applied = 0usize;
        let mut verification_changes = 0usize;
        let mut proposal_changes = 0usize;
        if let Some(events) = payload["events"].as_array() {
            for ev in events {
                let Some(eid) = ev["eventId"].as_str() else {
                    continue;
                };
                if !self.record_event_id(eid) {
                    continue;
                }
                events_applied += 1;
                let et = ev["type"].as_str().unwrap_or_default();
                if et.starts_with("finality.")
                    || et == "proposal.verification"
                    || et.starts_with("attestation.")
                {
                    verification_changes += 1;
                }
                if et.starts_with("proposal.") {
                    proposal_changes += 1;
                }
            }
        }
        let mut removed_nodes = 0usize;
        if let Some(removed) = payload["removedNodeIds"].as_array() {
            for nid in removed.iter().filter_map(Value::as_str) {
                if self.nodes.remove(nid).is_some() {
                    removed_nodes += 1;
                }
            }
        }
        let mut changed_nodes = 0usize;
        if let Some(changed) = payload["changedNodes"].as_array() {
            for node in changed {
                if let Some(nid) = node["nodeId"].as_str() {
                    self.nodes
                        .insert(nid.to_owned(), normalize_node_for_view(node));
                    changed_nodes += 1;
                }
            }
        }
        if payload.get("status").is_some_and(Value::is_object) {
            self.apply_status_object(&payload["status"]);
        }
        let next_seq = payload["cursorSeq"].as_u64().unwrap_or(self.cursor_seq);
        if next_seq >= self.cursor_seq {
            if let Some(c) = payload["cursor"].as_str() {
                self.cursor = Some(c.to_owned());
            }
            self.cursor_seq = next_seq;
            if let Some(ep) = payload["streamEpoch"].as_str() {
                self.stream_epoch = Some(ep.to_owned());
            }
            if let Some(f) = payload["frontier"].as_str() {
                self.frontier = Some(f.to_owned());
            }
            if let Some(mr) = payload["merkleRoot"].as_str() {
                self.merkle_root = Some(mr.to_owned());
            }
        }
        self.delta_count = self.delta_count.saturating_add(1);
        self.state = ConsumerState::Synchronized;
        CatchUpOutcome::Delta {
            frontier_changed: payload["frontierChanged"].as_bool().unwrap_or(false),
            changed_nodes,
            removed_nodes,
            verification_changes,
            proposal_changes,
            events_applied,
        }
    }

    /// Fetch bounded paginated deltas since the consumer's last event cursor and semantic Frontier.
    /// Does not automatically reconcile on `ResetRequired` so callers can observe stale state first.
    pub fn catch_up(&mut self, client: &mut AgentClient) -> Result<CatchUpOutcome, String> {
        if self.cursor.is_none() && self.frontier.is_none() {
            self.mark_stale("uninitialized");
            return Ok(CatchUpOutcome::ResetRequired {
                reason: "uninitialized".to_owned(),
            });
        }
        let mut page_cursor: Option<String> = None;
        let mut total_changed = 0usize;
        let mut total_removed = 0usize;
        let mut total_ver = 0usize;
        let mut total_prop = 0usize;
        let mut total_events = 0usize;
        let mut any_frontier_changed = false;
        let mut pending_pages = Vec::new();

        loop {
            let mut args = serde_json::Map::new();
            self.scope.apply_args(&mut args);
            if let Some(ref c) = self.cursor {
                args.insert("sinceCursor".to_owned(), json!(c));
            }
            if let Some(ref f) = self.frontier {
                args.insert("sinceFrontier".to_owned(), json!(f));
            }
            if let Some(ref mr) = self.merkle_root {
                args.insert("sinceMerkleRoot".to_owned(), json!(mr));
            }
            args.insert("includeCode".to_owned(), json!(true));
            args.insert("includeEvents".to_owned(), json!(true));
            args.insert("limit".to_owned(), json!(self.limit));
            args.insert("maxBytes".to_owned(), json!(self.max_bytes));
            if let Some(ref pc) = page_cursor {
                args.insert("pageCursor".to_owned(), json!(pc));
            }
            let raw = client.request(json!({
                "jsonrpc": "2.0",
                "id": "ket_changes_delta",
                "method": "tools/call",
                "params": {
                    "name": "ket_changes",
                    "arguments": Value::Object(args),
                }
            }))?;
            if let Some(err) = raw.get("error") {
                let msg = err["message"]
                    .as_str()
                    .unwrap_or("ket_changes_failed")
                    .to_owned();
                self.clear_sensitive_view();
                self.state = ConsumerState::Revoked {
                    reason: msg.clone(),
                };
                return Ok(CatchUpOutcome::Revoked { reason: msg });
            }
            let payload = crate::tool_result(&raw)?;
            if payload["ok"] == false {
                return Ok(self.apply_delta_payload(&payload));
            }
            if payload["resetRequired"] == true {
                return Ok(self.apply_delta_payload(&payload));
            }
            let has_more = payload["hasMore"].as_bool().unwrap_or(false);
            page_cursor = payload["nextPageCursor"].as_str().map(str::to_owned);
            pending_pages.push(payload);
            if !has_more || page_cursor.is_none() {
                break;
            }
        }

        for page in &pending_pages {
            if let CatchUpOutcome::Delta {
                frontier_changed,
                changed_nodes,
                removed_nodes,
                verification_changes,
                proposal_changes,
                events_applied,
            } = self.apply_delta_payload(page)
            {
                any_frontier_changed |= frontier_changed;
                total_changed += changed_nodes;
                total_removed += removed_nodes;
                total_ver += verification_changes;
                total_prop += proposal_changes;
                total_events += events_applied;
            }
        }
        Ok(CatchUpOutcome::Delta {
            frontier_changed: any_frontier_changed,
            changed_nodes: total_changed,
            removed_nodes: total_removed,
            verification_changes: total_ver,
            proposal_changes: total_prop,
            events_applied: total_events,
        })
    }

    /// Run [`Self::catch_up`], exposing stale state to `on_stale` and automatically running
    /// [`Self::reconcile`] whenever a reset is required.
    pub fn catch_up_or_reconcile(
        &mut self,
        client: &mut AgentClient,
        mut on_stale: impl FnMut(&ConsumerState),
    ) -> Result<CatchUpOutcome, String> {
        let outcome = self.catch_up(client)?;
        if let CatchUpOutcome::ResetRequired { ref reason } = outcome {
            on_stale(self.state());
            self.reconcile(client, reason)?;
        }
        Ok(outcome)
    }
}
