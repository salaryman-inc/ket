//! Store-, epoch-, actor-, and scope-bound subscription cursors for resumable event streams.
//!
//! Binds every cursor to its canonical workspace identity, service fencing epoch, stream epoch,
//! authenticated actor identity, and effective capability scope digest. Within the same service
//! epoch, cursors are integrity-protected with HMAC-SHA256 (`ring::hmac`); across `#409` service
//! restarts or upgrades, cursors remain identity- and workspace-verified and produce an explicit
//! reset plan with a fresh cursor bound to the new epoch.

use super::auth::validate_hex_token;
use super::routing::{validate_caller_id, validate_workspace_id};
use crate::workspace::valid_goal_id;
use crate::{WorkspaceError, WorkspaceResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine as _;
use ket_core::{EventReplayBuffer, FrontierId, ReplayPlan};
use ket_crypto::{canonical_domain_payload, fast_sha256};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;

/// Wire schema version for [`BoundSubscriptionCursor`].
pub const SUBSCRIPTION_CURSOR_SCHEMA_VERSION: u32 = 1;

/// Maximum number of target entries permitted in any single [`SubscriptionFilter`] list.
pub const MAX_SUBSCRIPTION_FILTER_ITEMS: usize = 64;

/// Maximum character length permitted for any single [`SubscriptionFilter`] string entry.
pub const MAX_SUBSCRIPTION_FILTER_PATTERN_LEN: usize = 256;

const CURSOR_TOKEN_PREFIX: &str = "ket-cur-v1.";
const CURSOR_MAC_DOMAIN: &[u8] = b"ket-ipc-cursor-v1:";

/// High-level semantic event categories exposed through scoped local-service subscriptions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticEventCategory {
    /// Committed symbol additions, modifications, renames, moves, or removals (`symbol.*`).
    Symbol,
    /// Committed semantic graph edge, external import, or dependency manifest changes (`dependency.*`).
    Dependency,
    /// Committed finality transitions, witness/probe verifications, quarantines, and attestations.
    Verification,
    /// Committed proposal lifecycle updates (`proposal.*`).
    Proposal,
    /// Registered lens baseline drift transitions (`lens.drift`).
    LensDrift,
    /// Committed workspace Frontier advances and pending patch changes (`frontier.*`).
    Frontier,
    /// Superposition open/update/resolve/escalation transitions (`superposition.*`).
    Superposition,
    /// Goal metadata or policy transitions (`goal.*`).
    Goal,
    /// Track metadata or topology transitions (`track.*`, `tracks`).
    Track,
    /// Signed release creation or withdrawal (`release.*`).
    Release,
    /// Authorized security, excision, and access-policy change signals (`security.*`, `crl.*`).
    Security,
}

impl SemanticEventCategory {
    /// Return the canonical `snake_case` identifier for this semantic event category.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Symbol => "symbol",
            Self::Dependency => "dependency",
            Self::Verification => "verification",
            Self::Proposal => "proposal",
            Self::LensDrift => "lens_drift",
            Self::Frontier => "frontier",
            Self::Superposition => "superposition",
            Self::Goal => "goal",
            Self::Track => "track",
            Self::Release => "release",
            Self::Security => "security",
        }
    }

    /// Derive the primary [`SemanticEventCategory`] for a canonical dot-separated event type.
    pub fn from_event_type(event_type: &str) -> Option<Self> {
        match event_type {
            t if t.starts_with("symbol.") => Some(Self::Symbol),
            t if t.starts_with("dependency.") => Some(Self::Dependency),
            t if t.starts_with("verification.")
                || t.starts_with("finality.")
                || t.starts_with("attestation.")
                || t == "proposal.verification" =>
            {
                Some(Self::Verification)
            }
            t if t.starts_with("proposal.") => Some(Self::Proposal),
            t if t.starts_with("lens.") => Some(Self::LensDrift),
            t if t.starts_with("frontier.") => Some(Self::Frontier),
            t if t.starts_with("superposition.") || t == "superposition_escalated" => {
                Some(Self::Superposition)
            }
            t if t.starts_with("goal.") => Some(Self::Goal),
            t if t.starts_with("track.") || t == "tracks" => Some(Self::Track),
            t if t.starts_with("release.") => Some(Self::Release),
            t if t.starts_with("security.") || t.starts_with("crl.") => Some(Self::Security),
            _ => None,
        }
    }

    /// Return `true` when `event_type` belongs to this semantic event category.
    ///
    /// Note that `proposal.verification` matches both [`Self::Verification`] and
    /// [`Self::Proposal`] so subscribers watching either verification or proposal events observe it.
    pub fn matches_event_type(self, event_type: &str) -> bool {
        if event_type == "proposal.verification" {
            return matches!(self, Self::Verification | Self::Proposal);
        }
        Self::from_event_type(event_type) == Some(self)
    }
}

/// Scoped filter selecting authorized semantic events on a per-user service subscription.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionFilter {
    /// Optional module path or glob pattern (compatible with legacy `moduleFilter`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Optional set of module path patterns (matches if any pattern matches).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub modules: BTreeSet<String>,
    /// Optional set of symbol aliases (`module::name` or `name`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub symbols: BTreeSet<String>,
    /// Optional set of semantic node IDs.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub node_ids: BTreeSet<String>,
    /// Optional Goal ID filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_id: Option<String>,
    /// Optional Track name filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub track: Option<String>,
    /// Optional opaque lens identifier (`lens_<hex>`) for scoped lens drift events.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lens_id: Option<String>,
    /// Optional semantic event categories to include (empty means all authorized categories).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub categories: BTreeSet<SemanticEventCategory>,
    /// Optional exact event type names or glob patterns (for example `"proposal.*"`, `"lens.drift"`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub event_types: BTreeSet<String>,
}

fn validate_filter_token(field: &str, value: &str) -> WorkspaceResult<()> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_SUBSCRIPTION_FILTER_PATTERN_LEN
        || trimmed.chars().any(char::is_control)
        || trimmed.contains("..")
    {
        return Err(WorkspaceError::invalid_invocation(format!(
            "Invalid subscription filter field '{field}'"
        ))
        .with_details(json!({
            "kind": "invalid_subscription_filter",
            "field": field,
        })));
    }
    Ok(())
}

impl SubscriptionFilter {
    /// Merge an optional [`SubscriptionFilter`] with the legacy `module_filter` parameter.
    pub fn effective_with_legacy_module(
        filter: Option<&Self>,
        module_filter: Option<&str>,
    ) -> Self {
        let mut out = filter.cloned().unwrap_or_default();
        if let Some(legacy) = module_filter.map(str::trim).filter(|s| !s.is_empty()) {
            if out.module.is_none() {
                out.module = Some(legacy.to_owned());
            } else if out.module.as_deref() != Some(legacy) {
                out.modules.insert(legacy.to_owned());
            }
        }
        out
    }

    /// Return `true` when no filter constraints are configured.
    pub const fn is_empty(&self) -> bool {
        self.module.is_none()
            && self.modules.is_empty()
            && self.symbols.is_empty()
            && self.node_ids.is_empty()
            && self.goal_id.is_none()
            && self.track.is_none()
            && self.lens_id.is_none()
            && self.categories.is_empty()
            && self.event_types.is_empty()
    }

    /// Return `true` when this filter contains only the optional legacy `module` field.
    pub const fn is_legacy_module_only(&self) -> bool {
        self.modules.is_empty()
            && self.symbols.is_empty()
            && self.node_ids.is_empty()
            && self.goal_id.is_none()
            && self.track.is_none()
            && self.lens_id.is_none()
            && self.categories.is_empty()
            && self.event_types.is_empty()
    }

    /// Return all module patterns configured on this filter (combining `module` and `modules`).
    pub fn all_module_patterns(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(ref m) = self.module {
            out.push(m.as_str());
        }
        for m in &self.modules {
            if !out.contains(&m.as_str()) {
                out.push(m.as_str());
            }
        }
        out
    }

    /// Validate structural bounds and token syntax fail-closed.
    pub fn validate(&self) -> WorkspaceResult<()> {
        if let Some(ref m) = self.module {
            validate_filter_token("module", m)?;
        }
        if let Some(ref gid) = self.goal_id {
            validate_filter_token("goalId", gid)?;
            if !valid_goal_id(gid.trim()) {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "Invalid subscription filter goalId '{gid}'"
                )));
            }
        }
        if let Some(ref track) = self.track {
            validate_filter_token("track", track)?;
        }
        if let Some(ref lens_id) = self.lens_id {
            validate_filter_token("lensId", lens_id)?;
            if lens_id.contains('/') || lens_id.contains('\\') {
                return Err(WorkspaceError::invalid_invocation(
                    "Subscription filter lensId must be an opaque lens identifier, not a filesystem path",
                ));
            }
        }
        for (field, set) in [
            ("modules", &self.modules),
            ("symbols", &self.symbols),
            ("nodeIds", &self.node_ids),
            ("eventTypes", &self.event_types),
        ] {
            if set.len() > MAX_SUBSCRIPTION_FILTER_ITEMS {
                return Err(WorkspaceError::invalid_invocation(format!(
                    "Subscription filter '{field}' exceeds max {MAX_SUBSCRIPTION_FILTER_ITEMS} entries"
                )));
            }
            for item in set {
                validate_filter_token(field, item)?;
            }
        }
        Ok(())
    }

    /// Return `true` when `event_type` matches this filter's `categories` and `event_types` rules.
    pub fn matches_event_type(&self, event_type: &str) -> bool {
        if !self.categories.is_empty()
            && !self
                .categories
                .iter()
                .any(|cat| cat.matches_event_type(event_type))
        {
            return false;
        }
        if !self.event_types.is_empty() {
            let patterns: Vec<String> = self.event_types.iter().cloned().collect();
            if !ket_crypto::allows_pattern(&patterns, event_type) {
                return false;
            }
        }
        true
    }
}

/// Compute a deterministic SHA-256 scope digest binding subscription filters and effective
/// agent policy fingerprint so capability changes trigger clean re-snapshotting on reconnect.
pub fn compute_subscription_scope_digest(
    workspace_id: &str,
    actor_id: &str,
    policy_fingerprint: &str,
    module_filter: Option<&str>,
) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(b"ket-ipc-sub-scope-v1:");
    input.extend_from_slice(workspace_id.as_bytes());
    input.push(0);
    input.extend_from_slice(actor_id.as_bytes());
    input.push(0);
    input.extend_from_slice(policy_fingerprint.as_bytes());
    input.push(0);
    if let Some(filter) = module_filter {
        input.extend_from_slice(filter.as_bytes());
    }
    hex::encode(fast_sha256(&input))
}

/// Compute a deterministic SHA-256 scope digest binding a full [`SubscriptionFilter`] and
/// effective caller policy fingerprint.
///
/// Produces the exact same digest as [`compute_subscription_scope_digest`] whenever `filter`
/// contains at most a legacy `module` filter.
pub fn compute_subscription_scope_digest_for_filter(
    workspace_id: &str,
    actor_id: &str,
    policy_fingerprint: &str,
    filter: &SubscriptionFilter,
) -> WorkspaceResult<String> {
    if filter.is_legacy_module_only() {
        return Ok(compute_subscription_scope_digest(
            workspace_id,
            actor_id,
            policy_fingerprint,
            filter.module.as_deref(),
        ));
    }
    let body = json!({
        "workspaceId": workspace_id,
        "actorId": actor_id,
        "policyFingerprint": policy_fingerprint,
        "filter": filter,
    });
    let canonical = canonical_domain_payload(b"ket-ipc-sub-scope-v2:", &body)
        .map_err(WorkspaceError::integrity_error)?;
    Ok(hex::encode(fast_sha256(&canonical)))
}

/// Cryptographically integrity-tagged cursor binding an event subscription to its store,
/// service epoch, stream epoch, actor identity, and authorized capability scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoundSubscriptionCursor {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Canonical workspace ID (`ket-ws-v1:<hex>`).
    pub workspace_id: String,
    /// Service fencing epoch when this cursor was issued.
    pub service_epoch: u64,
    /// Per-instance event hub stream epoch.
    pub stream_epoch: String,
    /// Authenticated actor ID authorized to resume this cursor.
    pub actor_id: String,
    /// SHA-256 digest of the subscriber's authorized capability policy and filter scope.
    pub scope_digest_sha256: String,
    /// Monotonic event sequence number in `EventReplayBuffer`.
    pub seq: u64,
    /// Workspace frontier observed at `seq`.
    pub frontier: FrontierId,
    /// HMAC-SHA256 integrity tag computed by the issuing service instance.
    pub mac_hex: String,
}

impl BoundSubscriptionCursor {
    /// Issue and HMAC-SHA256-tag a new [`BoundSubscriptionCursor`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        mac_key: &[u8; 32],
        workspace_id: impl Into<String>,
        service_epoch: u64,
        stream_epoch: impl Into<String>,
        actor_id: impl Into<String>,
        scope_digest_sha256: impl Into<String>,
        seq: u64,
        frontier: FrontierId,
    ) -> WorkspaceResult<Self> {
        let workspace_id = workspace_id.into();
        let stream_epoch = stream_epoch.into();
        let actor_id = actor_id.into();
        let scope_digest_sha256 = scope_digest_sha256.into();
        validate_workspace_id(&workspace_id)?;
        validate_caller_id(&actor_id)?;
        if service_epoch == 0 || stream_epoch.trim().is_empty() {
            return Err(WorkspaceError::invalid_invocation(
                "Cursor serviceEpoch must be >= 1 and streamEpoch must be non-empty",
            ));
        }
        let _ = validate_hex_token("scopeDigestSha256", &scope_digest_sha256, 32)?;

        let mut cursor = Self {
            schema_version: SUBSCRIPTION_CURSOR_SCHEMA_VERSION,
            workspace_id,
            service_epoch,
            stream_epoch,
            actor_id,
            scope_digest_sha256,
            seq,
            frontier,
            mac_hex: String::new(),
        };
        let payload = cursor.canonical_mac_payload()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
        cursor.mac_hex = hex::encode(hmac::sign(&key, &payload).as_ref());
        Ok(cursor)
    }

    fn canonical_mac_payload(&self) -> WorkspaceResult<Vec<u8>> {
        let body = json!({
            "schemaVersion": self.schema_version,
            "workspaceId": self.workspace_id,
            "serviceEpoch": self.service_epoch,
            "streamEpoch": self.stream_epoch,
            "actorId": self.actor_id,
            "scopeDigestSha256": self.scope_digest_sha256,
            "seq": self.seq,
            "frontier": self.frontier,
        });
        canonical_domain_payload(CURSOR_MAC_DOMAIN, &body).map_err(WorkspaceError::integrity_error)
    }

    /// Encode this cursor as an opaque URL-safe wire token (`ket-cur-v1.<base64url>`).
    pub fn encode_token(&self) -> WorkspaceResult<String> {
        let raw = serde_json::to_vec(self)
            .map_err(|e| WorkspaceError::general(format!("Encode subscription cursor: {e}")))?;
        Ok(format!("{CURSOR_TOKEN_PREFIX}{}", B64_URL.encode(raw)))
    }

    /// Decode an opaque wire cursor token (`ket-cur-v1.<base64url>`) and validate structural fields.
    pub fn decode_token(token: &str) -> WorkspaceResult<Self> {
        let Some(encoded) = token.trim().strip_prefix(CURSOR_TOKEN_PREFIX) else {
            return Err(WorkspaceError::invalid_invocation(
                "Malformed subscription cursor token: missing 'ket-cur-v1.' prefix",
            ));
        };
        let bytes = B64_URL.decode(encoded).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Malformed subscription cursor base64: {e}"))
        })?;
        let cursor: Self = serde_json::from_slice(&bytes).map_err(|e| {
            WorkspaceError::invalid_invocation(format!("Malformed subscription cursor JSON: {e}"))
        })?;
        cursor.validate_structure()?;
        Ok(cursor)
    }

    /// Verify non-cryptographic structural invariants on a decoded cursor.
    pub fn validate_structure(&self) -> WorkspaceResult<()> {
        if self.schema_version != SUBSCRIPTION_CURSOR_SCHEMA_VERSION {
            return Err(WorkspaceError::invalid_invocation(format!(
                "Unsupported subscription cursor schemaVersion {}",
                self.schema_version
            )));
        }
        validate_workspace_id(&self.workspace_id)?;
        validate_caller_id(&self.actor_id)?;
        if self.service_epoch == 0 || self.stream_epoch.trim().is_empty() {
            return Err(WorkspaceError::invalid_invocation(
                "Invalid subscription cursor epoch fields",
            ));
        }
        let _ = validate_hex_token("scopeDigestSha256", &self.scope_digest_sha256, 32)?;
        let _ = validate_hex_token("macHex", &self.mac_hex, 32)?;
        Ok(())
    }

    /// Verify the HMAC-SHA256 integrity tag against `mac_key` in constant time.
    pub fn verify_mac(&self, mac_key: &[u8; 32]) -> WorkspaceResult<()> {
        let tag = validate_hex_token("macHex", &self.mac_hex, 32)?;
        let payload = self.canonical_mac_payload()?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
        hmac::verify(&key, &payload, &tag).map_err(|_| {
            WorkspaceError::integrity_error(
                "Subscription cursor integrity verification failed; cursor was tampered or forged",
            )
            .with_details(json!({ "kind": "cursor_mac_invalid" }))
        })
    }
}

/// Reason why a resumed subscription requires a clean snapshot reset instead of incremental replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CursorResetReason {
    /// Service restarted or upgraded (`#409`), advancing the fencing or stream epoch.
    EpochRolledOver {
        #[serde(rename = "previousServiceEpoch")]
        previous_service_epoch: u64,
        #[serde(rename = "currentServiceEpoch")]
        current_service_epoch: u64,
        #[serde(rename = "previousStreamEpoch")]
        previous_stream_epoch: String,
        #[serde(rename = "currentStreamEpoch")]
        current_stream_epoch: String,
        #[serde(rename = "previousFrontier")]
        previous_frontier: FrontierId,
    },
    /// Requested sequence number fell behind the bounded replay window or exceeded `latest_seq`.
    WindowEvicted {
        #[serde(rename = "requestedSeq")]
        requested_seq: u64,
        #[serde(rename = "earliestAvailableSeq")]
        earliest_available_seq: u64,
        #[serde(rename = "latestSeq")]
        latest_seq: u64,
    },
    /// Subscriber's effective capability policy or filter scope changed since the cursor was issued.
    ScopeChanged,
    /// Workspace history was rewritten by actor or probe excision; subscriber must reconcile cleanly.
    HistoryExcised,
}

/// Result of validating a [`BoundSubscriptionCursor`] and planning resumption against a replay buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorResumeDecision<T> {
    /// Gap-free incremental replay is safe; deliver `events` and advance to `next_cursor`.
    Replay {
        /// Ordered events strictly after the requested cursor sequence.
        events: Vec<T>,
        /// Next cursor bound to the latest delivered sequence.
        next_cursor: BoundSubscriptionCursor,
    },
    /// Subscriber must re-snapshot at `current_frontier` and continue from `fresh_cursor`.
    ResetRequired {
        /// Structured reason for the reset.
        reason: CursorResetReason,
        /// Current authoritative frontier of the workspace.
        current_frontier: FrontierId,
        /// Earliest sequence currently retained in the replay buffer.
        earliest_available_seq: u64,
        /// Latest sequence currently published in the replay buffer.
        latest_seq: u64,
        /// Fresh HMAC-tagged cursor bound to the current epoch and scope.
        fresh_cursor: BoundSubscriptionCursor,
    },
}

/// Current live stream context passed to [`plan_bound_cursor_resume`].
#[derive(Debug, Clone)]
pub struct CursorResumeContext<'a> {
    /// Live service cursor HMAC key.
    pub mac_key: &'a [u8; 32],
    /// Canonical workspace ID of the target store.
    pub workspace_id: &'a str,
    /// Active service fencing epoch.
    pub service_epoch: u64,
    /// Active per-store event stream epoch.
    pub stream_epoch: &'a str,
    /// Authenticated caller / agent actor ID (already verified live for revocation and expiry).
    pub authenticated_actor_id: &'a str,
    /// Current effective scope digest computed from live Ket authority.
    pub current_scope_digest_sha256: &'a str,
    /// Current authoritative frontier of the workspace.
    pub current_frontier: FrontierId,
}

/// Validate `cursor` against `ctx` and plan incremental replay or explicit epoch/scope reset.
///
/// Fails closed with `E_PERMISSION_DENIED` on workspace mismatch or actor identity confusion,
/// and `E_INTEGRITY_ERROR` on future-epoch forgery or same-epoch MAC tampering.
pub fn plan_bound_cursor_resume<T: Clone>(
    cursor: &BoundSubscriptionCursor,
    ctx: &CursorResumeContext<'_>,
    replay_buffer: &EventReplayBuffer<T>,
) -> WorkspaceResult<CursorResumeDecision<T>> {
    cursor.validate_structure()?;
    validate_workspace_id(ctx.workspace_id)?;
    validate_caller_id(ctx.authenticated_actor_id)?;

    if cursor.actor_id != ctx.authenticated_actor_id {
        return Err(WorkspaceError::permission_denied(format!(
            "Subscription cursor belongs to actor '{}', not authenticated actor '{}'",
            cursor.actor_id, ctx.authenticated_actor_id
        ))
        .with_details(json!({
            "kind": "cursor_actor_mismatch",
            "cursorActorId": cursor.actor_id,
            "authenticatedActorId": ctx.authenticated_actor_id,
        })));
    }
    if cursor.workspace_id != ctx.workspace_id {
        return Err(WorkspaceError::permission_denied(format!(
            "Subscription cursor belongs to workspace '{}', not target workspace '{}'",
            cursor.workspace_id, ctx.workspace_id
        ))
        .with_details(json!({
            "kind": "cursor_workspace_mismatch",
            "cursorWorkspaceId": cursor.workspace_id,
            "targetWorkspaceId": ctx.workspace_id,
        })));
    }
    if cursor.service_epoch > ctx.service_epoch {
        return Err(WorkspaceError::integrity_error(format!(
            "Subscription cursor claims future serviceEpoch {} (active epoch is {})",
            cursor.service_epoch, ctx.service_epoch
        ))
        .with_details(json!({
            "kind": "cursor_future_epoch",
            "cursorEpoch": cursor.service_epoch,
            "activeEpoch": ctx.service_epoch,
        })));
    }

    let earliest = replay_buffer.earliest_available_seq();
    let latest = replay_buffer.latest_seq();

    if cursor.service_epoch < ctx.service_epoch || cursor.stream_epoch != ctx.stream_epoch {
        let fresh_cursor = BoundSubscriptionCursor::issue(
            ctx.mac_key,
            ctx.workspace_id,
            ctx.service_epoch,
            ctx.stream_epoch,
            ctx.authenticated_actor_id,
            ctx.current_scope_digest_sha256,
            latest,
            ctx.current_frontier.clone(),
        )?;
        return Ok(CursorResumeDecision::ResetRequired {
            reason: CursorResetReason::EpochRolledOver {
                previous_service_epoch: cursor.service_epoch,
                current_service_epoch: ctx.service_epoch,
                previous_stream_epoch: cursor.stream_epoch.clone(),
                current_stream_epoch: ctx.stream_epoch.to_owned(),
                previous_frontier: cursor.frontier.clone(),
            },
            current_frontier: ctx.current_frontier.clone(),
            earliest_available_seq: earliest,
            latest_seq: latest,
            fresh_cursor,
        });
    }

    cursor.verify_mac(ctx.mac_key)?;

    if cursor.scope_digest_sha256 != ctx.current_scope_digest_sha256 {
        let fresh_cursor = BoundSubscriptionCursor::issue(
            ctx.mac_key,
            ctx.workspace_id,
            ctx.service_epoch,
            ctx.stream_epoch,
            ctx.authenticated_actor_id,
            ctx.current_scope_digest_sha256,
            latest,
            ctx.current_frontier.clone(),
        )?;
        return Ok(CursorResumeDecision::ResetRequired {
            reason: CursorResetReason::ScopeChanged,
            current_frontier: ctx.current_frontier.clone(),
            earliest_available_seq: earliest,
            latest_seq: latest,
            fresh_cursor,
        });
    }

    match replay_buffer.plan_replay(cursor.seq) {
        ReplayPlan::Replay {
            events,
            resume_after_seq,
        } => {
            let next_cursor = BoundSubscriptionCursor::issue(
                ctx.mac_key,
                ctx.workspace_id,
                ctx.service_epoch,
                ctx.stream_epoch,
                ctx.authenticated_actor_id,
                ctx.current_scope_digest_sha256,
                resume_after_seq,
                ctx.current_frontier.clone(),
            )?;
            Ok(CursorResumeDecision::Replay {
                events,
                next_cursor,
            })
        }
        ReplayPlan::Reset(reset) => {
            let fresh_cursor = BoundSubscriptionCursor::issue(
                ctx.mac_key,
                ctx.workspace_id,
                ctx.service_epoch,
                ctx.stream_epoch,
                ctx.authenticated_actor_id,
                ctx.current_scope_digest_sha256,
                reset.latest_seq,
                ctx.current_frontier.clone(),
            )?;
            Ok(CursorResumeDecision::ResetRequired {
                reason: CursorResetReason::WindowEvicted {
                    requested_seq: cursor.seq,
                    earliest_available_seq: reset.earliest_available_seq,
                    latest_seq: reset.latest_seq,
                },
                current_frontier: ctx.current_frontier.clone(),
                earliest_available_seq: reset.earliest_available_seq,
                latest_seq: reset.latest_seq,
                fresh_cursor,
            })
        }
    }
}
