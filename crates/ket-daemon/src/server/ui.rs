//! Offline interactive Web Review UI and zero-trust prepare/sign/submit HTTP API.

use super::state::Dispatcher;
use crate::workspace::{
    canonical_excise_payload, canonical_preview_approval_payload, canonical_promote_payload,
    KetWorkspaceServer,
};
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{CausalPatch, LandingAuthorization};
use ket_crypto::{
    allows_pattern, canonical_landing_approval_payload, canonical_patch_payload,
    partition_for_excision,
};
use serde_json::{json, Value};
use std::sync::Arc;

const INDEX_HTML: &str = include_str!("ui/index.html");
const STYLE_CSS: &str = include_str!("ui/style.css");
const APP_JS: &str = include_str!("ui/app.js");
const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

type Shared = Arc<Dispatcher>;

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/", get(dashboard))
        .route("/ui/style.css", get(style_css))
        .route("/ui/app.js", get(app_js))
        .route("/api/ui/state", get(ui_state))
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

async fn ui_state(State(state): State<Shared>) -> Json<Value> {
    Json(state.snapshot().ui_state.clone())
}

async fn ui_superpositions(State(state): State<Shared>) -> Json<Value> {
    let view = state.snapshot();
    Json(json!({
        "ok": true,
        "frontier": view.frontier,
        "superpositions": view.ui_state["superpositions"],
        "causalConflicts": view.ui_state["causalConflicts"],
    }))
}

async fn ui_story(State(state): State<Shared>, AxumPath(goal_id): AxumPath<String>) -> Json<Value> {
    let view = state.snapshot();
    let entries = view.ui_state["narrative"]["goals"]
        .get(&goal_id)
        .cloned()
        .unwrap_or_else(|| json!([]));
    Json(json!({
        "ok": true,
        "goalId": goal_id,
        "entries": entries,
    }))
}

async fn ui_taint_preview(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    let Some(actor_id) = non_empty_str(&body, "actorId").map(String::from) else {
        return bad_request("actorId is required");
    };
    let actor_for_query = actor_id.clone();
    match state
        .query(move |ws| {
            let all_patches: Vec<CausalPatch> = ws
                .log
                .entries
                .try_as_slice()?
                .iter()
                .map(|e| e.patch.clone())
                .collect();
            let partition = partition_for_excision(&all_patches, &actor_for_query);
            Ok(json!({
                "ok": true,
                "actorId": actor_for_query,
                "partition": partition,
            }))
        })
        .await
    {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => bad_request(err),
    }
}

async fn ui_check(State(state): State<Shared>, Json(body): Json<Value>) -> Response {
    if non_empty_str(&body, "code").is_none() {
        return bad_request("code is required");
    }
    match state
        .query(move |ws| ws.call_tool_locked("ket_check", &body))
        .await
    {
        Ok(val) => (StatusCode::OK, Json(val)).into_response(),
        Err(err) => bad_request(err),
    }
}

async fn ui_prepare_resolve(State(state): State<Shared>, Json(mut body): Json<Value>) -> Response {
    if non_empty_str(&body, "actorId").is_none() {
        return security_error("actorId is required");
    }
    if non_empty_str(&body, "code").is_none() {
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
            let patch_b64 = B64.encode(canonical_patch_payload(&patch));
            prepared["canonicalPayloadB64"] = json!(patch_b64);
            prepared["signingCommand"] = json!(signing_command(&patch_b64));

            if let Some(cid) = cosigner_id {
                if let Ok(auth) =
                    serde_json::from_value::<LandingAuthorization>(prepared["authorization"].clone())
                {
                    let cosign_b64 =
                        B64.encode(canonical_landing_approval_payload(&auth, &cid));
                    prepared["cosignCanonicalPayloadB64"] = json!(cosign_b64);
                    prepared["cosignSigningCommand"] = json!(signing_command(&cosign_b64));
                }
            }
            (StatusCode::OK, Json(prepared)).into_response()
        }
        Err(err) => bad_request(err),
    }
}

fn prepare_preview_approve(ws: &KetWorkspaceServer, body: &Value) -> (StatusCode, Value) {
    let Some(slug) = non_empty_str(body, "slug") else {
        return (
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        );
    };
    let Some(approver) = non_empty_str(body, "approverId") else {
        return (
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "approverId is required"}),
        );
    };
    let Some(preview) = ws.envs.previews.get(slug) else {
        return (
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown preview: {slug}")}),
        );
    };
    if preview.author == approver {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Author cannot self-approve preview (separation of duties)"
            }),
        );
    }
    let (_, eff) = match ws.resolve_actor_authority(approver, &body["approverCert"]) {
        Ok(ok) => ok,
        Err((reason, cert_decision)) => {
            return (
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": format!("Approver {approver} is not authorized ({reason})"),
                    "certDecision": cert_decision,
                }),
            );
        }
    };
    if !eff.policy.can_approve_previews {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {approver} lacks canApprovePreviews capability"),
            }),
        );
    }
    let target_env = non_empty_str(body, "targetEnv").unwrap_or(&preview.base_env);
    if !allows_pattern(&eff.policy.can_approve_envs, target_env) {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {approver} is not authorized to approve previews targeting {target_env}"),
            }),
        );
    }
    let payload = canonical_preview_approval_payload(slug, approver);
    let payload_b64 = B64.encode(&payload);
    (
        StatusCode::OK,
        json!({
            "ok": true,
            "kind": "preview_approve",
            "slug": slug,
            "approverId": approver,
            "targetEnv": target_env,
            "canonicalPayload": String::from_utf8_lossy(&payload),
            "canonicalPayloadB64": payload_b64,
            "signingCommand": signing_command(&payload_b64),
        }),
    )
}

fn prepare_promote_preview(ws: &KetWorkspaceServer, body: &Value) -> (StatusCode, Value) {
    let Some(slug) = non_empty_str(body, "slug") else {
        return (
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        );
    };
    let to_env = non_empty_str(body, "toEnv").unwrap_or("prod");
    let Some(actor_id) = non_empty_str(body, "actorId") else {
        return (
            StatusCode::FORBIDDEN,
            json!({"ok": false, "status": "security_rejected", "reason": "actorId is required"}),
        );
    };
    if !ws.envs.previews.contains_key(slug) {
        return (
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown preview: {slug}")}),
        );
    }
    let (_, eff) = match ws.resolve_actor_authority(actor_id, &body["cert"]) {
        Ok(ok) => ok,
        Err((reason, cert_decision)) => {
            return (
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": format!("Principal {actor_id} is not authorized ({reason})"),
                    "certDecision": cert_decision,
                }),
            );
        }
    };
    if ws
        .envs
        .environments
        .get(to_env)
        .is_some_and(|e| e.require_approval)
        && !allows_pattern(&eff.policy.can_approve_envs, to_env)
    {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {actor_id} lacks promotion authorization for {to_env}"),
            }),
        );
    }
    let payload = canonical_promote_payload(slug, to_env, actor_id);
    let payload_b64 = B64.encode(&payload);
    (
        StatusCode::OK,
        json!({
            "ok": true,
            "kind": "promote_preview",
            "slug": slug,
            "toEnv": to_env,
            "actorId": actor_id,
            "canonicalPayload": String::from_utf8_lossy(&payload),
            "canonicalPayloadB64": payload_b64,
            "signingCommand": signing_command(&payload_b64),
        }),
    )
}

fn prepare_excise_actor(
    ws: &KetWorkspaceServer,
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
    let (_, eff) = match ws.resolve_actor_authority(requester, &body["requesterCert"]) {
        Ok(ok) => ok,
        Err((reason, cert_decision)) => {
            return Ok((
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": format!("Requester {requester} is not authorized ({reason})"),
                    "certDecision": cert_decision,
                }),
            ));
        }
    };
    if !eff.policy.can_excise_actors {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {requester} lacks canExciseActors capability"),
            }),
        ));
    }
    let all_patches: Vec<CausalPatch> = ws
        .log
        .entries
        .try_as_slice()?
        .iter()
        .map(|e| e.patch.clone())
        .collect();
    let partition = partition_for_excision(&all_patches, bad_actor);
    let payload = canonical_excise_payload(bad_actor, requester);
    let payload_b64 = B64.encode(&payload);
    Ok((
        StatusCode::OK,
        json!({
            "ok": true,
            "kind": "excise_actor",
            "badActorId": bad_actor,
            "requesterId": requester,
            "partition": partition,
            "canonicalPayload": String::from_utf8_lossy(&payload),
            "canonicalPayloadB64": payload_b64,
            "signingCommand": signing_command(&payload_b64),
        }),
    ))
}

async fn ui_prepare_approve(State(state): State<Shared>, Json(mut body): Json<Value>) -> Response {
    let kind = non_empty_str(&body, "kind")
        .unwrap_or("preview_approve")
        .to_string();
    match kind.as_str() {
        "preview_approve" => match state
            .query(move |ws| Ok(prepare_preview_approve(ws, &body)))
            .await
        {
            Ok((status, val)) => (status, Json(val)).into_response(),
            Err(err) => bad_request(err),
        },
        "promote_preview" => match state
            .query(move |ws| Ok(prepare_promote_preview(ws, &body)))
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
                    let patch_b64 = B64.encode(canonical_patch_payload(&patch));
                    let cosign_b64 =
                        B64.encode(canonical_landing_approval_payload(&auth, &cosigner_id));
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

fn submit_preview_approve(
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
    let (preview_author, base_env) = {
        let Some(pv) = ws.envs.previews.get(slug) else {
            return Ok((
                StatusCode::NOT_FOUND,
                json!({"ok": false, "reason": format!("Unknown preview: {slug}")}),
            ));
        };
        (pv.author.clone(), pv.base_env.clone())
    };
    if preview_author == approver {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Author cannot self-approve preview (separation of duties)",
            }),
        ));
    }
    let (kp, eff) = match ws.resolve_actor_authority(approver, &body["approverCert"]) {
        Ok(ok) => ok,
        Err((reason, cert_decision)) => {
            return Ok((
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": format!("Approver {approver} is not authorized ({reason})"),
                    "certDecision": cert_decision,
                }),
            ));
        }
    };
    if !eff.policy.can_approve_previews {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {approver} lacks canApprovePreviews capability"),
            }),
        ));
    }
    let target_env = non_empty_str(body, "targetEnv").unwrap_or(&base_env);
    if !allows_pattern(&eff.policy.can_approve_envs, target_env) {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {approver} is not authorized to approve previews targeting {target_env}"),
            }),
        ));
    }
    let payload = canonical_preview_approval_payload(slug, approver);
    if !kp.verify_bytes(&payload, sig) {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Invalid ML-DSA-87 approverSignature",
            }),
        ));
    }
    let mut tool_args = json!({
        "slug": slug,
        "approverId": approver,
        "approverSignature": sig,
    });
    if !body["approverCert"].is_null() {
        tool_args["approverCert"] = body["approverCert"].clone();
    }
    let result = ws.call_tool("ket_preview_approve", &tool_args)?;
    if result["ok"] == true {
        Ok((StatusCode::OK, result))
    } else {
        Ok((StatusCode::FORBIDDEN, result))
    }
}

fn submit_promote_preview(ws: &mut KetWorkspaceServer, body: &Value) -> (StatusCode, Value) {
    let Some(slug) = non_empty_str(body, "slug") else {
        return (
            StatusCode::BAD_REQUEST,
            json!({"ok": false, "reason": "slug is required"}),
        );
    };
    let to_env = non_empty_str(body, "toEnv").unwrap_or("prod");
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
                "reason": "Missing ML-DSA-87 promotion signature",
            }),
        );
    };
    if !ws.envs.previews.contains_key(slug) {
        return (
            StatusCode::NOT_FOUND,
            json!({"ok": false, "reason": format!("Unknown preview: {slug}")}),
        );
    }
    let (kp, eff) = match ws.resolve_actor_authority(actor_id, &body["cert"]) {
        Ok(ok) => ok,
        Err((reason, cert_decision)) => {
            return (
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": format!("Principal {actor_id} is not authorized ({reason})"),
                    "certDecision": cert_decision,
                }),
            );
        }
    };
    if ws
        .envs
        .environments
        .get(to_env)
        .is_some_and(|e| e.require_approval)
        && !allows_pattern(&eff.policy.can_approve_envs, to_env)
    {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {actor_id} lacks promotion authorization for {to_env}"),
            }),
        );
    }
    let payload = canonical_promote_payload(slug, to_env, actor_id);
    if !kp.verify_bytes(&payload, sig) {
        return (
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Invalid ML-DSA-87 promotion signature",
            }),
        );
    }
    match ws.call_tool(
        "ket_promote",
        &json!({
            "previewSlug": slug,
            "toEnv": to_env,
            "promotedBy": actor_id,
        }),
    ) {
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
    let (kp, eff) = match ws.resolve_actor_authority(requester, &body["requesterCert"]) {
        Ok(ok) => ok,
        Err((reason, cert_decision)) => {
            return Ok((
                StatusCode::FORBIDDEN,
                json!({
                    "ok": false,
                    "status": "security_rejected",
                    "reason": format!("Requester {requester} is not authorized ({reason})"),
                    "certDecision": cert_decision,
                }),
            ));
        }
    };
    if !eff.policy.can_excise_actors {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": format!("Principal {requester} lacks canExciseActors capability"),
            }),
        ));
    }
    let payload = canonical_excise_payload(bad_actor, requester);
    if !kp.verify_bytes(&payload, sig) {
        return Ok((
            StatusCode::FORBIDDEN,
            json!({
                "ok": false,
                "status": "security_rejected",
                "reason": "Invalid ML-DSA-87 excision signature",
            }),
        ));
    }
    let mut tool_args = json!({
        "actorId": bad_actor,
        "requesterId": requester,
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
            "preview_approve" => submit_preview_approve(ws, &body),
            "promote_preview" => Ok(submit_promote_preview(ws, &body)),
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
            if err.contains("Unknown preview") || err.contains("No active superposition") {
                not_found(err)
            } else {
                bad_request(err)
            }
        }
    }
}
