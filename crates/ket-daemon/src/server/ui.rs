//! Offline interactive Web Review UI and zero-trust prepare/sign/submit HTTP API.

use super::state::{Dispatcher, Snapshot};
use crate::workspace::{filter_ui_state_for_policy, KetWorkspaceServer};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, LandingAuthorization};
use ket_crypto::{canonical_landing_approval_payload, canonical_patch_payload, CapabilityPolicy};
use serde_json::{json, Value};
use std::sync::Arc;

mod media;
const INDEX_HTML: &str = include_str!("ui/index.html");
const STYLE_CSS: &str = include_str!("ui/style.css");
const APP_JS: &str = concat!(include_str!("ui/media.js"), "\n", include_str!("ui/app.js"));
const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' blob:; media-src blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

type Shared = Arc<Dispatcher>;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/", get(dashboard))
        .route("/ui/style.css", get(style_css))
        .route("/ui/app.js", get(app_js))
        .route("/api/ui/state", get(ui_state))
        .route("/api/ui/media/{id}/{index}", get(media::preview))
        .route("/api/ui/superpositions", get(ui_superpositions))
        .route("/api/ui/story/{goal_id}", get(ui_story))
        .route("/api/ui/taint-preview", post(ui_taint_preview))
        .route("/api/ui/check", post(ui_check))
        .route("/api/ui/prepare-resolve", post(ui_prepare_resolve))
        .route("/api/ui/prepare-approve", post(ui_prepare_approve))
        .route("/api/ui/submit-signed", post(ui_submit_signed))
}

fn security_error(reason: impl Into<String>) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "ok": false,
            "status": "security_rejected",
            "reason": reason.into(),
        })),
    )
        .into_response()
}

fn bad_request(reason: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({
            "ok": false,
            "status": "bad_request",
            "reason": reason.into(),
        })),
    )
        .into_response()
}

fn not_found(reason: impl Into<String>) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "ok": false,
            "status": "not_found",
            "reason": reason.into(),
        })),
    )
        .into_response()
}

fn signing_command(payload_b64: &str) -> String {
    format!("ket sign --payload-b64 {payload_b64}")
}

fn non_empty_str<'a>(body: &'a Value, key: &str) -> Option<&'a str> {
    body[key].as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn ui_asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CONTENT_SECURITY_POLICY, UI_CSP),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::REFERRER_POLICY, "no-referrer"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

async fn dashboard() -> Response {
    ui_asset_response("text/html; charset=utf-8", INDEX_HTML)
}

async fn style_css() -> Response {
    ui_asset_response("text/css; charset=utf-8", STYLE_CSS)
}

async fn app_js() -> Response {
    ui_asset_response("text/javascript; charset=utf-8", APP_JS)
}

fn query_param(uri: &Uri, key: &str) -> Option<String> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key && !v.trim().is_empty() {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

pub(super) fn resolve_ui_read_policy(
    view: &Snapshot,
    uri: &Uri,
    headers: &HeaderMap,
) -> Result<Option<CapabilityPolicy>, Box<Response>> {
    let actor_from_query = query_param(uri, "actorId");
    let actor_id = actor_from_query
        .as_deref()
        .or_else(|| headers.get("x-ket-actor").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(actor) = actor_id else {
        return Ok(None);
    };
    let cert_from_query = query_param(uri, "certB64");
    let cert_b64 = cert_from_query
        .as_deref()
        .or_else(|| headers.get("x-ket-cert").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cert_val = if let Some(b64) = cert_b64 {
        let raw = B64
            .decode(b64)
            .map_err(|_| Box::new(security_error("Invalid base64 certificate header")))?;
        serde_json::from_slice::<Value>(&raw)
            .map_err(|_| Box::new(security_error("Invalid JSON certificate header")))?
    } else {
        Value::Null
    };
    view.resolve_actor_policy(actor, &cert_val)
        .map(|(_, policy)| Some(policy))
        .map_err(|(reason, _)| Box::new(security_error(reason)))
}

fn default_ui_state_for_anonymous(view: &Snapshot, raw_ui: &Value) -> Value {
    let has_opaque = view.graph.has_restricted_nodes();
    if !has_opaque {
        return raw_ui.clone();
    }
    let anon = CapabilityPolicy::default();
    filter_ui_state_for_policy(raw_ui, &view.graph, &anon)
}

async fn ui_state(State(state): State<Shared>, uri: Uri, headers: HeaderMap) -> Response {
    let view = match state.ensure_snapshot().await {
        Ok(view) => view,
        Err(err) => return (StatusCode::SERVICE_UNAVAILABLE, err).into_response(),
    };
    let raw_ui = match state.ui_state_for(&view).await {
        Ok(val) => val,
        Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
    };
    match resolve_ui_read_policy(&view, &uri, &headers) {
        Ok(Some(policy)) => {
            let mut filtered = filter_ui_state_for_policy(&raw_ui, &view.graph, &policy);
            if policy.allowed_read_modules.iter().any(|s| s == "*")
                && policy.allowed_nodes.iter().any(|s| s == "*")
            {
                filtered["advisoryLeases"] = json!(crate::advisory::cached(&view.store_root));
            }
            (StatusCode::OK, Json(filtered)).into_response()
        }
        Ok(None) => {
            let mut data = default_ui_state_for_anonymous(&view, &raw_ui);
            if !view.graph.has_restricted_nodes() {
                data["advisoryLeases"] = json!(crate::advisory::cached(&view.store_root));
            }
            (StatusCode::OK, Json(data)).into_response()
        }
        Err(resp) => *resp,
    }
}

async fn ui_superpositions(State(state): State<Shared>, uri: Uri, headers: HeaderMap) -> Response {
    let view = match state.ensure_snapshot().await {
        Ok(view) => view,
        Err(err) => return (StatusCode::SERVICE_UNAVAILABLE, err).into_response(),
    };
    let raw_ui = match state.ui_state_for(&view).await {
        Ok(val) => val,
        Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
    };
    let ui_state = match resolve_ui_read_policy(&view, &uri, &headers) {
        Ok(Some(policy)) => filter_ui_state_for_policy(&raw_ui, &view.graph, &policy),
        Ok(None) => default_ui_state_for_anonymous(&view, &raw_ui),
        Err(resp) => return *resp,
    };
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "frontier": view.frontier,
            "superpositions": ui_state["superpositions"],
            "causalConflicts": ui_state["causalConflicts"],
        })),
    )
        .into_response()
}

async fn ui_story(
    State(state): State<Shared>,
    AxumPath(goal_id): AxumPath<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Response {
    let view = match state.ensure_snapshot().await {
        Ok(view) => view,
        Err(err) => return (StatusCode::SERVICE_UNAVAILABLE, err).into_response(),
    };
    let raw_ui = match state.ui_state_for(&view).await {
        Ok(val) => val,
        Err(err) => return (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
    };
    let ui_state = match resolve_ui_read_policy(&view, &uri, &headers) {
        Ok(Some(policy)) => filter_ui_state_for_policy(&raw_ui, &view.graph, &policy),
        Ok(None) => default_ui_state_for_anonymous(&view, &raw_ui),
        Err(resp) => return *resp,
    };
    let entries = ui_state["narrative"]["goals"]
        .get(&goal_id)
        .cloned()
        .unwrap_or_else(|| json!([]));
    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "goalId": goal_id,
            "entries": entries,
        })),
    )
        .into_response()
}

async fn ui_taint_preview(State(state): State<Shared>, Json(mut body): Json<Value>) -> Response {
    body["dryRun"] = json!(true);
    match state
        .write(move |ws| ws.call_tool("ket_excise_actor", &body))
        .await
    {
        Ok(mut val) if val["ok"] == true => {
            if let Some(payload) = val["canonicalPayloadB64"].as_str() {
                val["signingCommand"] = json!(signing_command(payload));
            }
            (StatusCode::OK, Json(val)).into_response()
        }
        Ok(val) => (StatusCode::FORBIDDEN, Json(val)).into_response(),
        Err(err) => bad_request(err),
    }
}

async fn ui_check(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    if non_empty_str(&body, "code").is_none() {
        return bad_request("code is required");
    }
    match state.check(body).await {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => bad_request(err),
    }
}

async fn ui_prepare_resolve(State(state): State<Shared>, Json(mut body): Json<Value>) -> Response {
    if non_empty_str(&body, "actorId").is_none() {
        return security_error("actorId is required");
    }
    if non_empty_str(&body, "code").is_none() && body["take"].as_u64().is_none() {
        return bad_request("code is required");
    }
    if non_empty_str(&body, "nodeId").is_none() && non_empty_str(&body, "symbol").is_none() {
        return bad_request("nodeId or symbol is required");
    }
    body["prepareOnly"] = json!(true);
    let cosigner_id = body["cosignerId"]
        .as_str()
        .or_else(|| body["humanCoSignerId"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);

    match state
        .query(move |ws| ws.call_tool_locked("ket_resolve", &body))
        .await
    {
        Ok(mut prepared) => {
            if prepared["ok"] != true {
                let status = if prepared["status"] == "security_rejected" {
                    StatusCode::FORBIDDEN
                } else {
                    StatusCode::BAD_REQUEST
                };
                return (status, Json(prepared)).into_response();
            }
            let Ok(patch) = serde_json::from_value::<CausalPatch>(prepared["unsignedPatch"].clone())
            else {
                return bad_request("Failed to decode prepared unsignedPatch");
            };
            let Ok(patch_payload) = canonical_patch_payload(&patch) else {
                return bad_request("Failed to serialize canonical patch payload");
            };
            let patch_b64 = B64.encode(patch_payload);
            prepared["canonicalPayloadB64"] = json!(patch_b64);
            prepared["signingCommand"] = json!(signing_command(&patch_b64));

            if let Some(cid) = cosigner_id {
                if let Ok(auth) =
                    serde_json::from_value::<LandingAuthorization>(prepared["authorization"].clone())
                {
                    let Ok(cosign_payload) = canonical_landing_approval_payload(&auth, &cid) else {
                        return bad_request("Failed to serialize canonical landing approval payload");
                    };
                    let cosign_b64 = B64.encode(cosign_payload);
                    prepared["cosignCanonicalPayloadB64"] = json!(cosign_b64);
                    prepared["cosignSigningCommand"] = json!(signing_command(&cosign_b64));
                }
            }
            (StatusCode::OK, Json(prepared)).into_response()
        }
        Err(err) => bad_request(err),
    }
}

fn prepare_proposal_approve(
    ws: &mut KetWorkspaceServer,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let Some(slug) = non_empty_str(body, "slug") else {
        return Ok((
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        ));
    };
    let Some(approver) = non_empty_str(body, "approverId") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "approverId is required"}),
        ));
    };
    if !ws.tracks.proposals.contains_key(slug) {
        return Ok((
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown proposal: {slug}")}),
        ));
    }
    let mut tool_args = json!({
        "slug": slug,
        "approverId": approver,
        "prepareOnly": true,
    });
    if let Some(revision) = body.get("expectedRevision") {
        tool_args["expectedRevision"] = revision.clone();
    }
    if let Some(target_track) = non_empty_str(body, "targetTrack") {
        tool_args["targetTrack"] = json!(target_track);
    }
    if !body["approverCert"].is_null() {
        tool_args["approverCert"] = body["approverCert"].clone();
    }
    let mut prepared = ws.call_tool_locked("ket_proposal_approve", &tool_args)?;
    if prepared["ok"] != true {
        return Ok((StatusCode::FORBIDDEN, prepared));
    }
    let payload_b64 = prepared["canonicalPayloadB64"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    prepared["kind"] = json!("proposal_approve");
    prepared["slug"] = json!(slug);
    prepared["approverId"] = json!(approver);
    prepared["targetTrack"] = prepared["target"]["targetTrack"].clone();
    prepared["baseFrontier"] = prepared["target"]["baseFrontier"].clone();
    prepared["patchIdsDigest"] = prepared["target"]["patchIdsDigest"].clone();
    prepared["signingCommand"] = json!(signing_command(&payload_b64));
    Ok((StatusCode::OK, prepared))
}

fn prepare_integrate_proposal(
    ws: &mut KetWorkspaceServer,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let Some(slug) = non_empty_str(body, "slug") else {
        return Ok((
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        ));
    };
    let Some(actor_id) = non_empty_str(body, "actorId") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "actorId is required"}),
        ));
    };
    let Some(prop) = ws.tracks.proposals.get(slug) else {
        return Ok((
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown proposal: {slug}")}),
        ));
    };
    let to_track =
        non_empty_str(body, "toTrack").map_or_else(|| prop.base_track.clone(), String::from);
    let mut tool_args = json!({
        "proposalSlug": slug,
        "toTrack": to_track,
        "integratedBy": actor_id,
        "prepareOnly": true,
    });
    if !body["cert"].is_null() {
        tool_args["cert"] = body["cert"].clone();
    }
    let mut prepared = ws.call_tool_locked("ket_integrate", &tool_args)?;
    if prepared["ok"] != true {
        return Ok((StatusCode::FORBIDDEN, prepared));
    }
    let payload_b64 = prepared["canonicalPayloadB64"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    prepared["kind"] = json!("integrate_proposal");
    prepared["slug"] = json!(slug);
    prepared["toTrack"] = json!(to_track);
    prepared["actorId"] = json!(actor_id);
    prepared["signingCommand"] = json!(signing_command(&payload_b64));
    Ok((StatusCode::OK, prepared))
}

fn prepare_excise_actor(
    ws: &mut KetWorkspaceServer,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let Some(bad_actor) = non_empty_str(body, "badActorId") else {
        return Ok((
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "badActorId is required"}),
        ));
    };
    let Some(requester) = non_empty_str(body, "requesterId") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "requesterId is required"}),
        ));
    };
    let mut tool_args = json!({
        "actorId": bad_actor,
        "requesterId": requester,
        "prepareOnly": true,
    });
    if !body["requesterCert"].is_null() {
        tool_args["requesterCert"] = body["requesterCert"].clone();
    }
    let mut prepared = ws.call_tool_locked("ket_excise_actor", &tool_args)?;
    if prepared["ok"] != true {
        return Ok((StatusCode::FORBIDDEN, prepared));
    }

    let payload_b64 = prepared["canonicalPayloadB64"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    prepared["kind"] = json!("excise_actor");
    prepared["badActorId"] = json!(bad_actor);
    prepared["requesterId"] = json!(requester);

    prepared["signingCommand"] = json!(signing_command(&payload_b64));
    Ok((StatusCode::OK, prepared))
}

async fn ui_prepare_approve(State(state): State<Shared>, Json(mut body): Json<Value>) -> Response {
    let kind = non_empty_str(&body, "kind")
        .unwrap_or("proposal_approve")
        .to_string();
    match kind.as_str() {
        "proposal_approve" => match state
            .query(move |ws| prepare_proposal_approve(ws, &body))
            .await
        {
            Ok((status, val)) => (status, Json(val)).into_response(),
            Err(err) => bad_request(err),
        },
        "integrate_proposal" => match state
            .query(move |ws| prepare_integrate_proposal(ws, &body))
            .await
        {
            Ok((status, val)) => (status, Json(val)).into_response(),
            Err(err) => bad_request(err),
        },
        "excise_actor" => match state.query(move |ws| prepare_excise_actor(ws, &body)).await {
            Ok((status, val)) => (status, Json(val)).into_response(),
            Err(err) => bad_request(err),
        },
        "effect_cosign" | "landing_cosign" => {
            if non_empty_str(&body, "actorId").is_none()
                || non_empty_str(&body, "cosignerId").is_none()
            {
                return security_error("actorId and independent cosignerId are required");
            }
            if non_empty_str(&body, "code").is_none() {
                return bad_request("code is required");
            }
            let cosigner_id = body["cosignerId"].as_str().unwrap_or_default().trim().to_string();
            body["prepareOnly"] = json!(true);
            match state
                .query(move |ws| ws.call_tool_locked("ket_land", &body))
                .await
            {
                Ok(mut prepared) => {
                    if prepared["ok"] != true {
                        let status = if prepared["status"] == "security_rejected" {
                            StatusCode::FORBIDDEN
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        return (status, Json(prepared)).into_response();
                    }
                    let Ok(patch) =
                        serde_json::from_value::<CausalPatch>(prepared["unsignedPatch"].clone())
                    else {
                        return bad_request("Failed to decode prepared unsignedPatch");
                    };
                    let Ok(auth) = serde_json::from_value::<LandingAuthorization>(
                        prepared["authorization"].clone(),
                    ) else {
                        return bad_request("Failed to decode prepared authorization");
                    };
                    let Ok(patch_payload) = canonical_patch_payload(&patch) else {
                        return bad_request("Failed to serialize canonical patch payload");
                    };
                    let Ok(cosign_payload) =
                        canonical_landing_approval_payload(&auth, &cosigner_id)
                    else {
                        return bad_request("Failed to serialize canonical landing approval payload");
                    };
                    let patch_b64 = B64.encode(patch_payload);
                    let cosign_b64 = B64.encode(cosign_payload);
                    prepared["kind"] = json!("effect_cosign");
                    prepared["canonicalPayloadB64"] = json!(patch_b64);
                    prepared["signingCommand"] = json!(signing_command(&patch_b64));
                    prepared["cosignCanonicalPayloadB64"] = json!(cosign_b64);
                    prepared["cosignSigningCommand"] = json!(signing_command(&cosign_b64));
                    (StatusCode::OK, Json(prepared)).into_response()
                }
                Err(err) => bad_request(err),
            }
        }
        other => bad_request(format!("Unsupported prepare-approve kind: {other}")),
    }
}

fn submit_resolve_superposition(
    ws: &mut KetWorkspaceServer,
    mut body: Value,
) -> Result<(StatusCode, Value), String> {
    if non_empty_str(&body, "actorId").is_none() {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "actorId is required"}),
        ));
    }
    if non_empty_str(&body, "clientSignature").is_none() {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Missing ML-DSA-87 clientSignature: the daemon never signs on behalf of clients",
            }),
        ));
    }
    body["prepareOnly"] = json!(false);
    let result = ws.call_tool("ket_resolve", &body)?;
    if result["ok"] == true {
        Ok((StatusCode::OK, result))
    } else if result["status"] == "security_rejected" {
        Ok((StatusCode::FORBIDDEN, result))
    } else {
        Ok((StatusCode::CONFLICT, result))
    }
}

fn submit_proposal_approve(
    ws: &mut KetWorkspaceServer,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let Some(slug) = non_empty_str(body, "slug") else {
        return Ok((
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        ));
    };
    let Some(approver) = non_empty_str(body, "approverId") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "approverId is required"}),
        ));
    };
    let Some(sig) = non_empty_str(body, "approverSignature") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Missing ML-DSA-87 approverSignature: client-side signature is mandatory",
            }),
        ));
    };
    if !ws.tracks.proposals.contains_key(slug) {
        return Ok((
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown proposal: {slug}")}),
        ));
    }
    let mut tool_args = json!({
        "slug": slug,
        "approverId": approver,
        "approverSignature": sig,
        "nonce": body["nonce"],
        "timestamp": body["timestamp"],
    });
    if let Some(revision) = body.get("expectedRevision") {
        tool_args["expectedRevision"] = revision.clone();
    }
    if let Some(target_track) = non_empty_str(body, "targetTrack") {
        tool_args["targetTrack"] = json!(target_track);
    }
    if !body["approverCert"].is_null() {
        tool_args["approverCert"] = body["approverCert"].clone();
    }
    let result = ws.call_tool("ket_proposal_approve", &tool_args)?;
    if result["ok"] == true {
        Ok((StatusCode::OK, result))
    } else {
        Ok((StatusCode::FORBIDDEN, result))
    }
}

fn submit_integrate_proposal(ws: &mut KetWorkspaceServer, body: &Value) -> (StatusCode, Value) {
    let Some(slug) = non_empty_str(body, "slug") else {
        return (
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        );
    };
    let Some(actor_id) = non_empty_str(body, "actorId") else {
        return (
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "actorId is required"}),
        );
    };
    let Some(sig) = non_empty_str(body, "signature") else {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Missing ML-DSA-87 integration signature",
            }),
        );
    };
    let Some(prop) = ws.tracks.proposals.get(slug) else {
        return (
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown proposal: {slug}")}),
        );
    };
    let to_track =
        non_empty_str(body, "toTrack").map_or_else(|| prop.base_track.clone(), String::from);
    let mut tool_args = json!({
        "proposalSlug": slug,
        "toTrack": to_track,
        "integratedBy": actor_id,
        "signature": sig,
        "nonce": body["nonce"],
        "timestamp": body["timestamp"],
    });
    if !body["cert"].is_null() {
        tool_args["cert"] = body["cert"].clone();
    }
    match ws.call_tool("ket_integrate", &tool_args) {
        Ok(result) if result["ok"] == true => (StatusCode::OK, result),
        Ok(result) if result["status"] == "security_rejected" => (StatusCode::FORBIDDEN, result),
        Ok(result) => (StatusCode::CONFLICT, result),
        Err(reason) => (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": reason,
            }),
        ),
    }
}

fn submit_land_cosigned(
    ws: &mut KetWorkspaceServer,
    mut body: Value,
) -> Result<(StatusCode, Value), String> {
    let Some(actor_id) = non_empty_str(&body, "actorId") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "actorId is required"}),
        ));
    };
    let Some(cosigner_id) = body["cosignerId"]
        .as_str()
        .or_else(|| body["humanCoSignerId"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "Independent cosignerId is required"}),
        ));
    };
    if actor_id == cosigner_id {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "Actor cannot self-cosign its own patch"}),
        ));
    }
    if non_empty_str(&body, "clientSignature").is_none() {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Missing ML-DSA-87 clientSignature: the daemon never signs on behalf of clients",
            }),
        ));
    }
    let has_cosig = body["cosignature"]
        .as_str()
        .or_else(|| body["humanCoSignature"].as_str())
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    if !has_cosig {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Missing ML-DSA-87 cosignature",
            }),
        ));
    }
    body["prepareOnly"] = json!(false);
    let result = ws.call_tool("ket_land", &body)?;
    if result["ok"] == true {
        Ok((StatusCode::OK, result))
    } else if result["status"] == "security_rejected" {
        Ok((StatusCode::FORBIDDEN, result))
    } else {
        Ok((StatusCode::CONFLICT, result))
    }
}

fn submit_excise_actor(
    ws: &mut KetWorkspaceServer,
    body: &Value,
) -> Result<(StatusCode, Value), String> {
    let Some(bad_actor) = non_empty_str(body, "badActorId") else {
        return Ok((
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "badActorId is required"}),
        ));
    };
    let Some(requester) = non_empty_str(body, "requesterId") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "requesterId is required"}),
        ));
    };
    let Some(sig) = non_empty_str(body, "signature") else {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Missing ML-DSA-87 excision signature",
            }),
        ));
    };
    let mut tool_args = json!({
        "actorId": bad_actor,
        "requesterId": requester,
        "requesterSignature": sig,
        "nonce": body["nonce"],
        "timestamp": body["timestamp"],
    });
    if !body["requesterCert"].is_null() {
        tool_args["requesterCert"] = body["requesterCert"].clone();
    }
    let result = ws.call_tool("ket_excise_actor", &tool_args)?;
    if result["ok"] == true {
        Ok((StatusCode::OK, result))
    } else {
        Ok((StatusCode::FORBIDDEN, result))
    }
}

async fn ui_submit_signed(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let Some(kind) = non_empty_str(&body, "kind").map(String::from) else {
        return bad_request("kind is required");
    };
    let outcome = state
        .write(move |ws| match kind.as_str() {
            "resolve_superposition" => submit_resolve_superposition(ws, body),
            "proposal_approve" => submit_proposal_approve(ws, &body),
            "integrate_proposal" => Ok(submit_integrate_proposal(ws, &body)),
            "land_cosigned" => submit_land_cosigned(ws, body),
            "excise_actor" => submit_excise_actor(ws, &body),
            other => Ok((
                StatusCode::BAD_REQUEST,
                json!({"ok": false, "reason": format!("Unsupported submit-signed kind: {other}")}),
            )),
        })
        .await;
    match outcome {
        Ok((status, val)) => (status, Json(val)).into_response(),
        Err(err) => {
            if err.contains("Unknown proposal") || err.contains("No active superposition") {
                not_found(err)
            } else {
                bad_request(err)
            }
        }
    }
}
