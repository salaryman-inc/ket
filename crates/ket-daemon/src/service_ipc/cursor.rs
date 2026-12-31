//! Store-, epoch-, actor-, and scope-bound subscription cursors for resumable event streams.
//!
//! Binds every cursor to its canonical workspace identity, service fencing epoch, stream epoch,
//! authenticated actor identity, and effective capability scope digest. Within the same service
//! epoch, cursors are integrity-protected with HMAC-SHA256 (`ring::hmac`); across `#409` service
//! restarts or upgrades, cursors remain identity- and workspace-verified and produce an explicit
//! reset plan with a fresh cursor bound to the new epoch.

use super::auth::validate_hex_token;
use super::routing::{validate_caller_id, validate_workspace_id};
use crate::{WorkspaceError, WorkspaceResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine as _;
use ket_core::{EventReplayBuffer, FrontierId, ReplayPlan};
use ket_crypto::{canonical_domain_payload, fast_sha256};
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::json;

/// Wire schema version for [`BoundSubscriptionCursor`].
pub const SUBSCRIPTION_CURSOR_SCHEMA_VERSION: u32 = 1;

const CURSOR_TOKEN_PREFIX: &str = "ket-cur-v1.";
const CURSOR_MAC_DOMAIN: &[u8] = b"ket-ipc-cursor-v1:";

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
