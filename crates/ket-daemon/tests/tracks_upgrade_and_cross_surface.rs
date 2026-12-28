//! Cross-surface Track/Integrate verification across MCP, SSE `KetEvent`, Web UI,
//! signed historical record compatibility, and fail-closed rejection of unsupported
//! legacy policy/config data.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{
    ActorType, CausalPatch, GraphOp, LandingAuthorization, Principal, TrackDefinition, TracksConfig,
};
use ket_crypto::{
    canonical_domain_payload, patch_digest_sha512, schema, sign_landing_approval, sign_patch,
    verify_landing_approval, verify_patch_signature, ActorKeyPair, CapabilityPolicy, CertScope,
    KeyRegistry, LogEntry, OrgCapabilityPolicy, OrgTrackPolicyRule, PatchLogStore,
    RepoCapabilityOverride,
};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_with_options, InitKeyMode, KetHttpDaemon, KetWorkspaceServer, McpProfile,
    PersistedKetConfig,
};
use ket_lang::BehavioralProbeConfig;
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(15)))
        .build()
        .into()
}

fn attach_fast_ts_verifier(ws: &mut KetWorkspaceServer) {
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        ket_lang::verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
}

fn rpc_request(daemon: &KetHttpDaemon, method: &str, params: &Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    });
    http_agent()
        .post(format!("{}/rpc", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .send_json(request)
        .unwrap()
        .body_mut()
        .read_json()
        .unwrap()
}

fn rpc_tool(daemon: &KetHttpDaemon, name: &str, arguments: &Value) -> Value {
    let resp = rpc_request(
        daemon,
        "tools/call",
        &json!({ "name": name, "arguments": arguments }),
    );
    if let Some(err) = resp.get("error") {
        return json!({
            "ok": false,
            "rpcError": err,
        });
    }
    serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
}

fn signed_rpc_tool(
    daemon: &KetHttpDaemon,
    name: &str,
    mut args: Value,
    key: &ActorKeyPair,
) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = rpc_tool(daemon, name, &args);
    if prep["ok"] != true {
        return prep;
    }
    args["prepareOnly"] = json!(false);
    if prep["unsignedPatch"].is_null() {
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        if name == "ket_proposal_approve" {
            args["approverSignature"] = json!(key.sign_bytes(&payload).unwrap());
        } else {
            args["signature"] = json!(key.sign_bytes(&payload).unwrap());
        }
    } else {
        let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
        args["clientSignature"] = json!(sign_patch(&mut patch, key).unwrap());
    }
    rpc_tool(daemon, name, &args)
}

fn open_sse(daemon: &KetHttpDaemon) -> impl BufRead {
    let resp = http_agent()
        .get(format!("{}/events", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    BufReader::new(resp.into_body().into_reader())
}

fn next_sse(reader: &mut impl BufRead) -> String {
    let mut buf = String::new();
    while !buf.ends_with("\n\n") {
        assert!(reader.read_line(&mut buf).unwrap() > 0, "SSE stream closed");
    }
    buf
}

fn wait_for_sse_event_type(reader: &mut impl BufRead, wanted: &str) -> Value {
    for _ in 0..32 {
        let frame = next_sse(reader);
        for line in frame.lines() {
            if let Some(raw) = line.strip_prefix("data: ") {
                if let Ok(val) = serde_json::from_str::<Value>(raw) {
                    if val["type"] == wanted {
                        return val;
                    }
                }
            }
        }
    }
    panic!("Did not receive SSE KetEvent type '{wanted}'");
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Pre211LandingAuth<'a> {
    version: u32,
    patch_digest_sha512: &'a str,
    workspace_id: &'a str,
    target_env: &'a str,
    solve_mode: &'a str,
    #[serde(rename = "humanCosignerId", skip_serializing_if = "Option::is_none")]
    cosigner_id: Option<&'a str>,
    #[serde(rename = "humanCosignature", skip_serializing_if = "Option::is_none")]
    cosignature: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Pre211CausalPatch<'a> {
    id: &'a str,
    author: &'a str,
    intent: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    goal_id: Option<&'a str>,
    base_frontier: &'a str,
    parents: &'a [String],
    assumes: &'a [ket_core::Assumption],
    mutates: &'a [GraphOp],
    witnesses: &'a [ket_core::Witness],
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<&'a Principal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<&'a str>,
    read_deps: &'a [String],
    removed_witnesses: &'a [String],
    #[serde(rename = "humanCoSigned")]
    co_signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization: Option<Pre211LandingAuth<'a>>,
}

#[test]
fn pre_track_signed_history_with_target_env_verifies_offline_and_rejects_tampering() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("calc.ts"),
        "export function add(a: number, b: number): number { return a + b; }\n",
    )
    .unwrap();
    init_ket_workspace_with_options(
        &root,
        Some("operator"),
        Some(&home),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    let author = ActorKeyPair::generate("author-legacy").unwrap();
    let cosigner = ActorKeyPair::generate("reviewer-legacy").unwrap();
    ws.register_public_key_agent(
        "author-legacy",
        &author.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "reviewer-legacy",
        &cosigner.public_key_b64,
        CapabilityPolicy {
            can_approve_tracks: vec!["prod".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();
    let workspace_id = format!("ket-ws-v1:{}", ws.repo.graph.nodes.merkle_root_hex());
    let target_node = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.name == "add")
        .unwrap()
        .clone();
    drop(ws);

    let mut base_patch = CausalPatch {
        metadata: std::collections::BTreeMap::new(),
        id: "p_legacy_1".to_string(),
        author: "author-legacy".to_string(),
        intent: "legacy pre-211 signed edit".to_string(),
        goal_id: None,
        base_frontier: "F0".to_string(),
        parents: vec![],
        assumes: vec![],
        mutates: vec![GraphOp::MutateBody {
            node_id: target_node.id.clone(),
            new_body: "export function add(a: number, b: number): number { return (a + b) | 0; }"
                .to_string(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        witnesses: vec![],
        principal: Some(Principal {
            actor_id: "author-legacy".to_string(),
            actor_type: ActorType::Agent,
            delegated_by: "operator".to_string(),
            session_id: None,
        }),
        signature: None,
        read_deps: vec![target_node.id],
        removed_witnesses: vec![],
        co_signed: true,
        authorization: None,
    };
    let digest = patch_digest_sha512(&base_patch).unwrap();

    let legacy_unsigned = Pre211CausalPatch {
        id: &base_patch.id,
        author: &base_patch.author,
        intent: &base_patch.intent,
        goal_id: base_patch.goal_id.as_deref(),
        base_frontier: &base_patch.base_frontier,
        parents: &base_patch.parents,
        assumes: &base_patch.assumes,
        mutates: &base_patch.mutates,
        witnesses: &base_patch.witnesses,
        principal: base_patch.principal.as_ref(),
        signature: None,
        read_deps: &base_patch.read_deps,
        removed_witnesses: &base_patch.removed_witnesses,
        co_signed: true,
        authorization: Some(Pre211LandingAuth {
            version: 1,
            patch_digest_sha512: &digest,
            workspace_id: &workspace_id,
            target_env: "prod",
            solve_mode: "immediate",
            cosigner_id: None,
            cosignature: None,
        }),
    };
    let legacy_patch_payload =
        canonical_domain_payload(b"ket-patch-v1:", &legacy_unsigned).unwrap();
    let author_sig = author.sign_bytes(&legacy_patch_payload).unwrap();

    let legacy_cosign_body = json!({
        "version": 1,
        "patchDigestSha512": digest,
        "workspaceId": workspace_id,
        "targetEnv": "prod",
        "solveMode": "immediate",
        "humanCosignerId": "reviewer-legacy",
    });
    let legacy_cosign_payload =
        canonical_domain_payload(b"ket-landing-approval-v1:", &legacy_cosign_body).unwrap();
    let cosigner_sig = cosigner.sign_bytes(&legacy_cosign_payload).unwrap();

    let legacy_signed = Pre211CausalPatch {
        signature: Some(&author_sig),
        authorization: Some(Pre211LandingAuth {
            version: 1,
            patch_digest_sha512: &digest,
            workspace_id: &workspace_id,
            target_env: "prod",
            solve_mode: "immediate",
            cosigner_id: Some("reviewer-legacy"),
            cosignature: Some(&cosigner_sig),
        }),
        ..legacy_unsigned
    };
    let legacy_patch_bytes = serde_json::to_vec(&legacy_signed).unwrap();
    let prev_hash = PatchLogStore::genesis_hash();
    let mut hasher = <sha2::Sha512 as sha2::Digest>::new();
    sha2::Digest::update(&mut hasher, b"ket-log-entry-v1:");
    sha2::Digest::update(&mut hasher, prev_hash.as_bytes());
    sha2::Digest::update(&mut hasher, b"|");
    sha2::Digest::update(&mut hasher, &legacy_patch_bytes);
    let legacy_entry_hash = hex::encode(sha2::Digest::finalize(hasher));

    let raw_log_line = serde_json::to_string(&json!({
        "schemaVersion": 1,
        "index": 0,
        "prevHash": prev_hash,
        "entryHash": legacy_entry_hash,
        "patch": serde_json::from_slice::<Value>(&legacy_patch_bytes).unwrap(),
    }))
    .unwrap();
    let decoded_entry: LogEntry = schema::decode(raw_log_line.as_bytes()).unwrap();
    assert_eq!(
        decoded_entry
            .patch
            .authorization
            .as_ref()
            .unwrap()
            .target_track,
        "prod"
    );

    let mut registry = KeyRegistry::default();
    registry.register_public_key("author-legacy", &author.public_key_b64);
    registry.register_public_key("reviewer-legacy", &cosigner.public_key_b64);

    assert!(verify_patch_signature(
        &decoded_entry.patch,
        &author.public_only()
    ));
    assert!(verify_landing_approval(
        decoded_entry.patch.authorization.as_ref().unwrap(),
        &cosigner.public_only()
    ));
    let log_store =
        PatchLogStore::from_entries(dir.path().join("legacy.jsonl"), vec![decoded_entry.clone()]);
    let report = log_store.verify_integrity(Some(&registry));
    assert!(report.ok, "legacy log must verify: {:?}", report.errors);

    assert!(decoded_entry.patch.metadata.is_empty());
    let mut injected = decoded_entry.clone();
    injected
        .patch
        .metadata
        .insert("run".into(), "forged".into());
    assert!(!verify_patch_signature(
        &injected.patch,
        &author.public_only()
    ));
    let forged = PatchLogStore::from_entries(dir.path().join("injected.jsonl"), vec![injected]);
    assert!(!forged.verify_integrity(None).ok);

    let mut tampered = decoded_entry.patch.clone();
    tampered.authorization.as_mut().unwrap().target_track = "dev".to_string();
    assert!(
        !verify_patch_signature(&tampered, &author.public_only()),
        "changing targetTrack on legacy signed patch must fail verification"
    );
    assert!(
        !verify_landing_approval(
            tampered.authorization.as_ref().unwrap(),
            &cosigner.public_only()
        ),
        "changing targetTrack on legacy co-signature must fail verification"
    );
    let mut tampered_entry = decoded_entry;
    tampered_entry.patch = tampered;
    let tampered_store =
        PatchLogStore::from_entries(dir.path().join("tampered.jsonl"), vec![tampered_entry]);
    assert!(
        !tampered_store.verify_integrity(Some(&registry)).ok,
        "tampered legacy log entry must fail integrity verification"
    );

    let mut fresh_auth = LandingAuthorization {
        version: 1,
        patch_digest_sha512: digest,
        workspace_id,
        target_track: "prod".to_string(),
        solve_mode: "immediate".to_string(),
        cosigner_id: None,
        cosignature: None,
    };
    base_patch.authorization = Some(fresh_auth.clone());
    sign_patch(&mut base_patch, &author).unwrap();
    sign_landing_approval(&mut fresh_auth, &cosigner).unwrap();
    base_patch.authorization = Some(fresh_auth);
    let fresh_json = serde_json::to_string(&base_patch).unwrap();
    assert!(
        fresh_json.contains("\"targetTrack\":\"prod\""),
        "{fresh_json}"
    );
    assert!(!fresh_json.contains("targetEnv"), "{fresh_json}");
    assert!(verify_patch_signature(&base_patch, &author.public_only()));
    assert!(verify_landing_approval(
        base_patch.authorization.as_ref().unwrap(),
        &cosigner.public_only()
    ));

    let fsck_ok = fsck(&root, false, None);
    assert!(fsck_ok.is_ok(), "{fsck_ok:?}");
}

#[test]
fn unsupported_legacy_policy_and_config_fields_fail_closed() {
    let legacy_policy_err = serde_json::from_value::<CapabilityPolicy>(json!({
        "allowedNodes": ["*"],
        "allowNewNetworkEffect": false,
        "allowNewDbEffect": false,
        "canApproveEnvs": ["prod"]
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_policy_err.contains("canApproveEnvs"),
        "expected explicit rejection of legacy canApproveEnvs: {legacy_policy_err}"
    );

    let legacy_scope_err = serde_json::from_value::<CertScope>(json!({
        "allowedModules": ["pricing"],
        "allowedEnvs": ["dev"],
        "allowedTracks": ["dev"],
        "allowNetworkEffects": false,
        "allowDbEffects": false
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_scope_err.contains("allowedEnvs"),
        "expected explicit rejection of legacy CertScope.allowedEnvs: {legacy_scope_err}"
    );

    let legacy_scope_approve_err = serde_json::from_value::<CertScope>(json!({
        "allowedModules": ["pricing"],
        "allowedTracks": ["dev"],
        "allowNetworkEffects": false,
        "allowDbEffects": false,
        "canApproveEnvs": ["prod"]
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_scope_approve_err.contains("canApproveEnvs"),
        "{legacy_scope_approve_err}"
    );

    let legacy_track_def_err = serde_json::from_value::<TrackDefinition>(json!({
        "promotesFrom": ["staging"],
        "requireApproval": true
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_track_def_err.contains("promotesFrom"),
        "expected explicit rejection of legacy promotesFrom: {legacy_track_def_err}"
    );

    let legacy_tracks_cfg_err = serde_json::from_value::<TracksConfig>(json!({
        "defaultEnv": "dev",
        "definitions": {}
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_tracks_cfg_err.contains("defaultEnv"),
        "{legacy_tracks_cfg_err}"
    );

    let legacy_org_err = serde_json::from_value::<OrgCapabilityPolicy>(json!({
        "orgId": "acme",
        "baseline": CapabilityPolicy::default(),
        "allowedEnvs": ["dev"]
    }))
    .unwrap_err()
    .to_string();
    assert!(legacy_org_err.contains("allowedEnvs"), "{legacy_org_err}");

    let legacy_org_rule_err = serde_json::from_value::<OrgTrackPolicyRule>(json!({
        "trackPattern": "*-prod",
        "requiredPromoteFrom": ["staging"]
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_org_rule_err.contains("requiredPromoteFrom"),
        "{legacy_org_rule_err}"
    );

    let legacy_override_err = serde_json::from_value::<RepoCapabilityOverride>(json!({
        "canApproveEnvs": ["prod"]
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_override_err.contains("canApproveEnvs"),
        "{legacy_override_err}"
    );

    let legacy_probe_err = serde_json::from_value::<BehavioralProbeConfig>(json!({
        "id": "p1",
        "kind": "command",
        "command": ["echo", "ok"],
        "requireOnPromoteEnvs": ["prod"]
    }))
    .unwrap_err()
    .to_string();
    assert!(
        legacy_probe_err.contains("requireOnPromoteEnvs"),
        "{legacy_probe_err}"
    );

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("app.ts"),
        "export function x(): number { return 1; }\n",
    )
    .unwrap();
    init_ket_workspace_with_options(
        &root,
        Some("op"),
        Some(&home),
        &InitKeyMode::NewIdentity,
        None,
    )
    .unwrap();

    let cfg_path = root.join(".ket/config.json");
    let orig_cfg = fs::read_to_string(&cfg_path).unwrap();
    let mut legacy_cfg: Value = serde_json::from_str(&orig_cfg).unwrap();
    legacy_cfg["environments"] = json!({
        "definitions": {
            "prod": { "requireApproval": true }
        }
    });
    fs::write(
        &cfg_path,
        serde_json::to_string_pretty(&legacy_cfg).unwrap(),
    )
    .unwrap();
    let decode_err = schema::read::<PersistedKetConfig>(&cfg_path).unwrap_err();
    assert!(
        decode_err.contains("environments"),
        "PersistedKetConfig must fail closed on legacy environments key: {decode_err}"
    );
    let open_err =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .expect_err("opening workspace with legacy environments config must fail closed");
    assert!(open_err.contains("environments"), "{open_err}");

    fs::write(&cfg_path, orig_cfg).unwrap();
    let valid_ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    valid_ws.persist_all().unwrap();
    drop(valid_ws);

    let state_path = root.join(".ket/state.json");
    let mut legacy_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    legacy_state.as_object_mut().unwrap().remove("tracks");
    legacy_state["environments"] = json!({});
    fs::write(
        &state_path,
        serde_json::to_string_pretty(&legacy_state).unwrap(),
    )
    .unwrap();
    let state_err =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home))
            .expect_err("opening workspace with legacy state.json environments must fail closed");
    assert!(
        state_err.contains("environments") || state_err.contains("tracks"),
        "{state_err}"
    );

    let cyclic = TracksConfig::validate(
        &serde_json::from_value(json!({
            "defaultLanding": "a",
            "defaultProposalBase": "b",
            "definitions": {
                "a": { "integrateFrom": ["b"] },
                "b": { "integrateFrom": ["a"] }
            }
        }))
        .unwrap(),
    );
    assert!(cyclic.is_err());

    let bad_prefix = TracksConfig::from_track_names(&["proposal:oops"], false);
    assert!(bad_prefix.is_err());
}

#[test]
fn staged_tracks_mcp_resources_sse_proposal_integrated_and_web_ui_have_no_stale_names() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&root).unwrap();
    fs::write(
        root.join("pricing.ts"),
        "export function tax(n: number): number { return n * 0.1; }\nexport function banner(): string { return 'v1'; }\n",
    )
    .unwrap();

    let staged = TracksConfig::from_track_names(&["dev", "qa", "prod"], true).unwrap();
    init_ket_workspace_with_options(
        &root,
        Some("operator"),
        Some(&home),
        &InitKeyMode::NewIdentity,
        Some(staged),
    )
    .unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    attach_fast_ts_verifier(&mut ws);

    let coder = ActorKeyPair::generate("coder-1").unwrap();
    let qa_reviewer = ActorKeyPair::generate("qa-reviewer").unwrap();
    let prod_reviewer = ActorKeyPair::generate("prod-reviewer").unwrap();
    let prod_maintainer = ActorKeyPair::generate("prod-maintainer").unwrap();

    ws.register_public_key_agent(
        "coder-1",
        &coder.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "qa-reviewer",
        &qa_reviewer.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["qa".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "prod-reviewer",
        &prod_reviewer.public_key_b64,
        CapabilityPolicy {
            can_approve_proposals: true,
            can_approve_tracks: vec!["prod".to_string()],
            ..CapabilityPolicy::default()
        },
    );
    ws.register_public_key_agent(
        "prod-maintainer",
        &prod_maintainer.public_key_b64,
        CapabilityPolicy::operator_full(),
    );
    ws.persist_all().unwrap();

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(ws)), 0).unwrap();

    let tools_full = rpc_request(&daemon, "tools/list", &json!({}));
    let tools_text = serde_json::to_string(&tools_full).unwrap();
    for forbidden in [
        "ket_env",
        "ket_promote",
        "targetEnv",
        "baseEnv",
        "canApproveEnvs",
        "allowedEnvs",
    ] {
        assert!(
            !tools_text.contains(forbidden),
            "MCP tools/list leaked stale token '{forbidden}'"
        );
    }
    assert!(tools_text.contains("\"ket_tracks\""));
    assert!(tools_text.contains("\"ket_integrate\""));

    let res_list = rpc_request(&daemon, "resources/list", &json!({}));
    let uris: Vec<&str> = res_list["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["uri"].as_str())
        .collect();
    assert!(uris.contains(&"ket://tracks"), "{uris:?}");
    assert!(!uris.contains(&"ket://envs"), "{uris:?}");
    assert!(!uris.contains(&"ket://environments"), "{uris:?}");

    let bad_uri = rpc_request(&daemon, "resources/read", &json!({ "uri": "ket://envs" }));
    assert!(bad_uri.get("error").is_some(), "{bad_uri}");
    let tracks_res = rpc_request(&daemon, "resources/read", &json!({ "uri": "ket://tracks" }));
    assert!(tracks_res.get("error").is_none(), "{tracks_res}");

    let html = http_agent()
        .get(format!("{}/", daemon.addr))
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert!(html.contains("Frontier &amp; Tracks"));
    assert!(html.contains("Approve Tracks"));
    assert!(html.contains("tracks-list"));
    for forbidden in [
        "Frontier &amp; Environments",
        "Environments (dev / staging / prod)",
        "Approve Envs",
        "envs-list",
        "promotion candidates",
    ] {
        assert!(
            !html.contains(forbidden),
            "Web UI HTML leaked '{forbidden}'"
        );
    }

    let mut sse = open_sse(&daemon);
    let _ = wait_for_sse_event_type(&mut sse, "stream.connected");

    let dev_land = signed_rpc_tool(
        &daemon,
        "ket_edit",
        json!({
            "actorId": "coder-1",
            "symbol": "tax",
            "code": "export function tax(n: number): number { return n * 0.15; }",
            "targetTrack": "dev",
            "intent": "raise tax rate on dev"
        }),
        &coder,
    );
    assert_eq!(dev_land["ok"], true, "{dev_land}");
    let dev_pid = dev_land["patchId"].as_str().unwrap().to_string();

    let prod_only_prep = rpc_tool(
        &daemon,
        "ket_edit",
        &json!({
            "actorId": "prod-maintainer",
            "symbol": "banner",
            "code": "export function banner(): string { return 'prod-only-v2'; }",
            "targetTrack": "prod",
            "cosignerId": "prod-reviewer",
            "intent": "prod-only banner hotfix",
            "prepareOnly": true
        }),
    );
    assert_eq!(prod_only_prep["ok"], true, "{prod_only_prep}");
    let mut prod_patch: CausalPatch =
        serde_json::from_value(prod_only_prep["unsignedPatch"].clone()).unwrap();
    let mut prod_auth: LandingAuthorization =
        serde_json::from_value(prod_only_prep["authorization"].clone()).unwrap();
    let prod_sig = sign_patch(&mut prod_patch, &prod_maintainer).unwrap();
    let prod_cosig = sign_landing_approval(&mut prod_auth, &prod_reviewer).unwrap();
    let prod_only = rpc_tool(
        &daemon,
        "ket_edit",
        &json!({
            "actorId": "prod-maintainer",
            "symbol": "banner",
            "code": "export function banner(): string { return 'prod-only-v2'; }",
            "targetTrack": "prod",
            "cosignerId": "prod-reviewer",
            "cosignature": prod_cosig,
            "clientSignature": prod_sig,
            "intent": "prod-only banner hotfix"
        }),
    );
    assert_eq!(prod_only["ok"], true, "{prod_only}");
    let prod_only_pid = prod_only["patchId"].as_str().unwrap().to_string();

    let skip_direct = signed_rpc_tool(
        &daemon,
        "ket_integrate",
        json!({
            "fromTrack": "dev",
            "toTrack": "prod",
            "integratedBy": "prod-reviewer"
        }),
        &prod_reviewer,
    );
    assert_eq!(
        skip_direct["ok"], false,
        "dev -> prod must be blocked by integrateFrom=['qa']: {skip_direct}"
    );

    let int_qa = signed_rpc_tool(
        &daemon,
        "ket_integrate",
        json!({
            "fromTrack": "dev",
            "toTrack": "qa",
            "integratedBy": "qa-reviewer"
        }),
        &qa_reviewer,
    );
    assert_eq!(int_qa["ok"], true, "{int_qa}");

    let prop_create = signed_rpc_tool(
        &daemon,
        "ket_proposal_create",
        json!({
            "slug": "tax-release",
            "actorId": "coder-1",
            "baseTrack": "prod",
            "patchIds": [dev_pid]
        }),
        &coder,
    );
    assert_eq!(prop_create["ok"], true, "{prop_create}");
    let _ = wait_for_sse_event_type(&mut sse, "proposal.created");

    let wrong_approver = signed_rpc_tool(
        &daemon,
        "ket_proposal_approve",
        json!({
            "slug": "tax-release",
            "approverId": "qa-reviewer",
            "targetTrack": "prod"
        }),
        &qa_reviewer,
    );
    assert_eq!(
        wrong_approver["ok"], false,
        "qa-reviewer without prod in canApproveTracks must not approve prod proposal"
    );

    let self_approve = signed_rpc_tool(
        &daemon,
        "ket_proposal_approve",
        json!({
            "slug": "tax-release",
            "approverId": "coder-1",
            "targetTrack": "prod"
        }),
        &coder,
    );
    assert_eq!(self_approve["ok"], false, "author must not self-approve");

    let approve_ok = signed_rpc_tool(
        &daemon,
        "ket_proposal_approve",
        json!({
            "slug": "tax-release",
            "approverId": "prod-reviewer",
            "targetTrack": "prod"
        }),
        &prod_reviewer,
    );
    assert_eq!(approve_ok["ok"], true, "{approve_ok}");
    let _ = wait_for_sse_event_type(&mut sse, "proposal.approved");

    let integrated_ev = wait_for_sse_event_type(&mut sse, "proposal.integrated");
    assert_eq!(integrated_ev["schemaVersion"], 1);
    assert_eq!(integrated_ev["type"], "proposal.integrated");
    assert_eq!(integrated_ev["payload"]["slug"], "tax-release");
    assert_eq!(integrated_ev["payload"]["baseTrack"], "prod");

    let tracks_after = rpc_tool(&daemon, "ket_tracks", &json!({}));
    let prod_track = tracks_after["tracks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "prod")
        .unwrap();
    let prod_patches: Vec<&str> = prod_track["patchIds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        prod_patches.contains(&prod_only_pid.as_str()) && prod_patches.contains(&dev_pid.as_str()),
        "integrating into prod must preserve prod-only patch: {prod_patches:?}"
    );

    let reverse_direct = signed_rpc_tool(
        &daemon,
        "ket_integrate",
        json!({
            "fromTrack": "prod",
            "toTrack": "qa",
            "integratedBy": "qa-reviewer"
        }),
        &qa_reviewer,
    );
    assert_eq!(
        reverse_direct["ok"], false,
        "direct reverse prod -> qa must remain blocked by qa.integrateFrom=['dev']"
    );

    let reverse_prop = signed_rpc_tool(
        &daemon,
        "ket_proposal_create",
        json!({
            "slug": "reverse-banner",
            "actorId": "prod-maintainer",
            "baseTrack": "qa",
            "patchIds": [prod_only_pid]
        }),
        &prod_maintainer,
    );
    assert_eq!(reverse_prop["ok"], true, "{reverse_prop}");
    let reverse_approve = signed_rpc_tool(
        &daemon,
        "ket_proposal_approve",
        json!({
            "slug": "reverse-banner",
            "approverId": "qa-reviewer",
            "targetTrack": "qa"
        }),
        &qa_reviewer,
    );
    assert_eq!(reverse_approve["ok"], true, "{reverse_approve}");
    let reverse_prop_int = signed_rpc_tool(
        &daemon,
        "ket_integrate",
        json!({
            "proposalSlug": "reverse-banner",
            "toTrack": "qa",
            "integratedBy": "qa-reviewer"
        }),
        &qa_reviewer,
    );
    assert_eq!(
        reverse_prop_int["ok"], false,
        "proposal reverse prod -> qa must also be blocked by qa.integrateFrom=['dev']: {reverse_prop_int}"
    );
}
