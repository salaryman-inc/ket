//! Engine, lens, and MCP parity tests for Issue #401: shared candidate preparation,
//! conflict solving, authority/policy preflight, `--local` / `--fresh`, incremental
//! changed-path planning, and non-mutating `ket check` vs `ket land`.

use ket_core::{
    SemanticGraph, TracksConfig, VerificationResult, VerificationTimings, Witness,
};
use ket_crypto::{
    issue_signed_cert, sign_cert, sign_patch, ActorKeyPair, CapabilityPolicy, CertScope,
    ShortLivedCert,
};
use ket_daemon::workspace::ActorRole;
use ket_daemon::{
    dry_check_human_lens_with_options, init_ket_workspace_in, init_ket_workspace_with_options,
    land_human_lens_detailed, land_human_lens_with_options, load_lens_reads, open_human_lens,
    open_human_lens_with_mode, record_lens_file_read, sign_read_args, sync_human_lens,
    CandidateScopeMode, InitKeyMode, KetWorkspaceServer, LensCheckOptions, LensLandOptions,
    LensLandStatus, LensMaterializationMode, LocalLensManifest, McpProfile,
    DEFAULT_MAX_LENS_READ_ENTRIES,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

fn ok_verification() -> VerificationResult {
    VerificationResult {
        ok: true,
        type_errors: Vec::new(),
        witness_results: Vec::new(),
        timings: VerificationTimings::default(),
        sandbox: None,
    }
}

fn snapshot_dir(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(dir, dir, &mut map);
    map
}

fn snapshot_authoritative_ket(ket_dir: &Path) -> BTreeMap<String, Vec<u8>> {
    snapshot_dir(ket_dir)
        .into_iter()
        .filter(|(rel, _)| rel != "lock" && !rel.starts_with("cache/"))
        .collect()
}

fn setup_workspace(files: &[(&str, &str)]) -> (TempDir, PathBuf, PathBuf, KetWorkspaceServer) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    for (rel, body) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
        .unwrap();
    (tmp, root, home, ws)
}

fn open_lens(ws: &KetWorkspaceServer) -> TempDir {
    let dir = tempfile::tempdir().unwrap();
    let mut manifest =
        open_human_lens(&ws.registry, &ws.repo.graph, dir.path(), &ws.repo.frontier_id()).unwrap();
    manifest.store_root = Some(ws.store_root.clone());
    manifest.source_dir = Some(ws.source_dir.clone());
    manifest.save(dir.path()).unwrap();
    dir
}

fn signed_mcp_land(ws: &mut KetWorkspaceServer, args: Value, signer: &ActorKeyPair) -> Value {
    let mut prep_args = args.clone();
    prep_args["prepareOnly"] = json!(true);
    let prepared = ws.call_tool("ket_land", &prep_args).unwrap();
    assert_eq!(prepared["ok"], true, "prepareOnly failed: {prepared}");
    let mut patch: ket_core::CausalPatch =
        serde_json::from_value(prepared["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    let mut commit_args = args;
    commit_args["prepareOnly"] = json!(false);
    commit_args["clientSignature"] = json!(sig);
    ws.call_tool("ket_land", &commit_args).unwrap()
}

fn extract_return_int(body: &str) -> Option<i64> {
    body.split("return")
        .nth(1)
        .and_then(|rest| rest.trim().split(|c: char| !c.is_ascii_digit() && c != '-').next())
        .and_then(|tok| tok.parse::<i64>().ok())
}

fn attach_combined_sum_verifier(ws: &mut KetWorkspaceServer, limit: i64) {
    ws.set_custom_verifier_fingerprint(format!("combined-sum-limit-{limit}"));
    ws.set_custom_verifier(Some(Arc::new(
        move |graph: &SemanticGraph, _witnesses: &[Witness]| {
            let a_val = graph
                .nodes
                .values()
                .find(|n| n.name == "base_val")
                .and_then(|n| extract_return_int(&n.body))
                .unwrap_or(0);
            let b_val = graph
                .nodes
                .values()
                .find(|n| n.name == "extra_val")
                .and_then(|n| extract_return_int(&n.body))
                .unwrap_or(0);
            if a_val + b_val > limit {
                VerificationResult {
                    ok: false,
                    type_errors: vec![format!(
                        "combined invariant failed: base_val({a_val}) + extra_val({b_val}) > {limit}"
                    )],
                    witness_results: Vec::new(),
                    timings: VerificationTimings::default(),
                    sandbox: None,
                }
            } else {
                ok_verification()
            }
        },
    )));
}

#[test]
fn lens_concurrent_compatible_edits_whose_combination_fails_verification_and_local_only_passes() {
    let (_tmp, root, _home, mut ws) = setup_workspace(&[
        ("a.py", "def base_val():\n    return 1\n"),
        ("b.py", "def extra_val():\n    return 2\n"),
    ]);
    attach_combined_sum_verifier(&mut ws, 5);

    let lens_a = open_lens(&ws);
    let lens_b = open_lens(&ws);

    fs::write(lens_a.path().join("a.py"), "def base_val():\n    return 3\n").unwrap();
    let land_a = land_human_lens_detailed(lens_a.path(), &mut ws, "dev", "Set base_val to 3")
        .unwrap();
    assert!(land_a.ok, "lens A should land cleanly: {land_a:?}");
    assert_eq!(ws.repo.frontier_id(), "F1");

    fs::write(lens_b.path().join("b.py"), "def extra_val():\n    return 3\n").unwrap();
    let m_b = LocalLensManifest::load(lens_b.path()).unwrap();
    record_lens_file_read(
        lens_b.path(),
        &m_b,
        "b.py",
        Some("extra_val"),
        DEFAULT_MAX_LENS_READ_ENTRIES,
    )
    .unwrap();

    let ket_before = snapshot_authoritative_ket(&root.join(".ket"));
    let lens_before = snapshot_dir(lens_b.path());
    let log_len_before = ws.log.entries.len();

    let frontier_check = dry_check_human_lens_with_options(
        lens_b.path(),
        &ws,
        &LensCheckOptions {
            scope: CandidateScopeMode::Frontier,
            actor_id: Some("dev".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(
        !frontier_check.ok,
        "reconciled candidate (3 + 3 > 5) must fail frontier ket check: {frontier_check:?}"
    );
    assert!(frontier_check.checked_against_frontier);
    assert!(!frontier_check.has_conflicts(), "{frontier_check:?}");
    assert!(
        frontier_check
            .verification
            .type_errors
            .iter()
            .any(|e| e.contains("base_val(3) + extra_val(3) > 5")),
        "expected combined failure diagnostics: {:?}",
        frontier_check.verification.type_errors
    );
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert_eq!(ws.log.entries.len(), log_len_before);
    assert_eq!(snapshot_authoritative_ket(&root.join(".ket")), ket_before);
    assert_eq!(snapshot_dir(lens_b.path()), lens_before);
    assert!(load_lens_reads(lens_b.path()).unwrap().is_some());

    let local_check = dry_check_human_lens_with_options(
        lens_b.path(),
        &ws,
        &LensCheckOptions {
            scope: CandidateScopeMode::LocalOnly,
            actor_id: Some("dev".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(
        local_check.ok,
        "local-only check against F0 base (1 + 3 <= 5) must pass: {local_check:?}"
    );
    assert!(!local_check.checked_against_frontier);
    assert_eq!(snapshot_authoritative_ket(&root.join(".ket")), ket_before);
    assert_eq!(snapshot_dir(lens_b.path()), lens_before);

    let land_b =
        land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "Set extra_val to 3").unwrap();
    assert!(!land_b.ok, "land must fail identically to frontier check: {land_b:?}");
    assert_eq!(land_b.status, LensLandStatus::VerificationFailed);
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert!(
        land_b
            .verification_failures
            .iter()
            .flat_map(|vf| vf.type_errors.iter())
            .any(|e| e.contains("base_val(3) + extra_val(3) > 5")),
        "{land_b:?}"
    );
}

#[test]
fn mcp_concurrent_compatible_edits_and_queued_patches_match_between_check_and_land() {
    let (_tmp, _root, _home, mut ws) = setup_workspace(&[
        ("a.py", "def base_val():\n    return 1\n"),
        ("b.py", "def extra_val():\n    return 2\n"),
    ]);
    attach_combined_sum_verifier(&mut ws, 5);

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let read_a = sign_read_args(&alice, json!({ "file": "b.py" }), None).unwrap();
    assert_eq!(ws.call_tool("ket_read", &read_a).unwrap()["ok"], true);

    let land_bob = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "bob",
            "file": "a.py",
            "code": "def base_val():\n    return 3\n",
            "intent": "Bob raises base_val to 3"
        }),
        &bob,
    );
    assert_eq!(land_bob["ok"], true, "{land_bob}");
    assert_eq!(ws.repo.frontier_id(), "F1");

    let frontier_before = ws.repo.frontier_id();
    let log_before = ws.log.entries.len();

    let check_alice = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "file": "b.py",
                "code": "def extra_val():\n    return 3\n",
                "intent": "Alice raises extra_val to 3"
            }),
        )
        .unwrap();
    assert_eq!(check_alice["ok"], false, "MCP ket_check must catch combined failure: {check_alice}");
    assert_eq!(check_alice["baseFrontier"], "F0");
    assert_eq!(check_alice["frontier"], "F1");
    assert!(
        check_alice["verification"]["typeErrors"]
            .to_string()
            .contains("base_val(3) + extra_val(3) > 5"),
        "{check_alice}"
    );
    assert_eq!(ws.repo.frontier_id(), frontier_before);
    assert_eq!(ws.log.entries.len(), log_before);

    let land_alice = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "file": "b.py",
            "code": "def extra_val():\n    return 3\n",
            "intent": "Alice raises extra_val to 3"
        }),
        &alice,
    );
    assert_eq!(land_alice["ok"], false, "MCP ket_land must match ket_check failure: {land_alice}");
    assert!(
        land_alice["verification"]["typeErrors"]
            .to_string()
            .contains("base_val(3) + extra_val(3) > 5"),
        "{land_alice}"
    );
    assert_eq!(ws.repo.frontier_id(), "F1");

    let (_tmp_q, _root_q, _home_q, mut ws_q) = setup_workspace(&[
        ("a.py", "def base_val():\n    return 1\n"),
        ("b.py", "def extra_val():\n    return 2\n"),
    ]);
    attach_combined_sum_verifier(&mut ws_q, 5);
    ws_q.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws_q.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());
    let queued_bob = signed_mcp_land(
        &mut ws_q,
        json!({
            "actorId": "bob",
            "file": "a.py",
            "code": "def base_val():\n    return 3\n",
            "solveMode": "queue",
            "intent": "Bob queues base_val = 3"
        }),
        &bob,
    );
    assert_eq!(queued_bob["status"], "queued", "{queued_bob}");
    let check_with_queued = ws_q
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "file": "b.py",
                "code": "def extra_val():\n    return 3\n",
                "intent": "Alice checks against queued patch"
            }),
        )
        .unwrap();
    assert_eq!(
        check_with_queued["ok"], false,
        "ket_check must verify combined state with queued pending patches: {check_with_queued}"
    );
    assert_eq!(ws_q.repo.frontier_id(), "F0");
}

#[test]
fn lens_and_mcp_conflicts_superposition_causal_and_structural_match_between_check_and_land() {
    let (_tmp, _root, _home, mut ws) = setup_workspace(&[
        ("m.ts", "export function a(): number { return 1; }\nexport function b(): number { return a() + 1; }\n"),
    ]);
    ws.set_custom_verifier(Some(Arc::new(|_, _| ok_verification())));

    let alice = ActorKeyPair::generate("alice").unwrap();
    let bob = ActorKeyPair::generate("bob").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());
    ws.register_public_key_agent("bob", &bob.public_key_b64, CapabilityPolicy::default());

    let read_a = sign_read_args(&alice, json!({ "symbol": "m::a" }), None).unwrap();
    assert_eq!(ws.call_tool("ket_read", &read_a).unwrap()["ok"], true);

    let land_bob = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "bob",
            "symbol": "m::a",
            "code": "export function a(): number { return 10; }",
            "intent": "Bob edits a"
        }),
        &bob,
    );
    assert_eq!(land_bob["ok"], true, "{land_bob}");
    assert_eq!(ws.repo.frontier_id(), "F1");

    let check_sup = ws
        .call_tool(
            "ket_check",
            &json!({
                "actorId": "alice",
                "symbol": "m::a",
                "code": "export function a(): number { return 20; }",
                "intent": "Alice concurrently edits a"
            }),
        )
        .unwrap();
    assert_eq!(check_sup["ok"], false, "{check_sup}");
    assert_eq!(check_sup["baseFrontier"], "F0");
    assert!(
        !check_sup["superpositions"].as_array().unwrap().is_empty(),
        "MCP ket_check must detect tracked-read superposition against F1: {check_sup}"
    );
    assert!(ws.repo.active_superpositions.is_empty());

    let land_sup = signed_mcp_land(
        &mut ws,
        json!({
            "actorId": "alice",
            "symbol": "m::a",
            "code": "export function a(): number { return 20; }",
            "intent": "Alice concurrently edits a"
        }),
        &alice,
    );
    assert_eq!(land_sup["ok"], false, "{land_sup}");
    assert_eq!(land_sup["status"], "superposition");

    let (_tmp2, _root2, _home2, mut ws2) = setup_workspace(&[
        ("m.ts", "export function target(): number { return 1; }\nexport function keep(): number { return 2; }\n"),
    ]);
    ws2.set_custom_verifier(Some(Arc::new(|_, _| ok_verification())));
    let lens_a = open_lens(&ws2);
    let lens_b = open_lens(&ws2);

    fs::write(
        lens_a.path().join("m.ts"),
        "export function keep(): number { return 2; }\n",
    )
    .unwrap();
    let del_land = land_human_lens_detailed(lens_a.path(), &mut ws2, "dev", "Delete target").unwrap();
    assert!(del_land.ok, "{del_land:?}");
    assert_eq!(ws2.repo.frontier_id(), "F1");

    fs::write(
        lens_b.path().join("m.ts"),
        "export function target(): number { return 99; }\nexport function keep(): number { return 2; }\n",
    )
    .unwrap();
    let check_struct = dry_check_human_lens_with_options(
        lens_b.path(),
        &ws2,
        &LensCheckOptions {
            scope: CandidateScopeMode::Frontier,
            actor_id: Some("dev".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!check_struct.ok, "{check_struct:?}");
    assert!(
        !check_struct.structural_conflicts.is_empty(),
        "expected DeleteVsModify structural conflict in ket check: {check_struct:?}"
    );

    let land_struct =
        land_human_lens_detailed(lens_b.path(), &mut ws2, "dev", "Modify deleted target").unwrap();
    assert!(!land_struct.ok, "{land_struct:?}");
    assert_eq!(land_struct.status, LensLandStatus::StructuralConflict);
    assert!(!land_struct.structural_conflicts.is_empty());
}

#[test]
fn lens_authority_and_policy_preflight_matches_between_check_and_land() {
    let (_tmp, root, _home, mut ws) = setup_workspace(&[
        ("allowed.py", "def ok_fn():\n    return 1\n"),
        ("restricted.py", "def secret_fn():\n    return 2\n"),
    ]);
    ws.set_custom_verifier(Some(Arc::new(|_, _| ok_verification())));

    let no_lens_agent = ActorKeyPair::generate("no-lens-agent").unwrap();
    let no_lens_policy = CapabilityPolicy {
        can_land_lens: false,
        ..CapabilityPolicy::default()
    };
    ws.register_public_key_agent(
        "no-lens-agent",
        &no_lens_agent.public_key_b64,
        no_lens_policy,
    );

    let scoped_human = ActorKeyPair::generate("scoped-human").unwrap();
    let mut scoped_policy = CapabilityPolicy::operator_enrolled();
    scoped_policy.allowed_read_modules = vec!["allowed".to_string()];
    ws.register_public_key_agent("scoped-human", &scoped_human.public_key_b64, scoped_policy);

    let revoked_human = ActorKeyPair::generate("revoked-human").unwrap();
    ws.enroll_actor(&revoked_human, ActorRole::Human).unwrap();
    ws.access
        .revoked_actors
        .insert("revoked-human".to_string(), ActorRole::Human);
    ws.persist_all().unwrap();

    let ca_key = ws.local_signer().unwrap();
    ws.add_trusted_ca(&ca_key);
    ws.persist_all().unwrap();
    let expired_cert = issue_signed_cert(
        &ca_key,
        "cert-expired-1",
        "scoped-human",
        &scoped_human.public_key_b64,
        1,
        2,
        vec!["*".to_string()],
    )
    .unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let wrong_module_cert = sign_cert(
        &ca_key,
        ShortLivedCert {
            cert_id: "cert-wrong-mod-1".to_string(),
            actor_id: "scoped-human".to_string(),
            issuer_id: ca_key.actor_id.clone(),
            not_before: now.saturating_sub(60),
            not_after: now + 3600,
            subject_public_key_b64: scoped_human.public_key_b64.clone(),
            allowed_nodes: vec!["*".to_string()],
            scope: Some(CertScope {
                allowed_modules: vec!["other_only".to_string()],
                allowed_tracks: vec!["dev".to_string()],
                can_land_lens: true,
                ..CertScope::default()
            }),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let lens = open_lens(&ws);
    fs::write(
        lens.path().join("restricted.py"),
        "def secret_fn():\n    return 99\n",
    )
    .unwrap();

    let ket_before = snapshot_dir(&root.join(".ket"));

    let unknown_check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("ghost".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!unknown_check.ok);
    assert_eq!(unknown_check.status.as_deref(), Some("security_rejected"));
    assert!(unknown_check
        .policy_denial
        .as_deref()
        .unwrap_or_default()
        .contains("Unknown actor ghost"));

    let no_cap_check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("no-lens-agent".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!no_cap_check.ok);
    assert_eq!(no_cap_check.status.as_deref(), Some("security_rejected"));
    assert!(no_cap_check
        .policy_denial
        .as_deref()
        .unwrap_or_default()
        .contains("canLandLens"));
    let no_cap_land = land_human_lens_with_options(
        lens.path(),
        &mut ws,
        "no-lens-agent",
        "try without canLandLens",
        None,
        &LensLandOptions {
            signer: Some(no_lens_agent),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(no_cap_land.contains("canLandLens"), "{no_cap_land}");

    let revoked_check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("revoked-human".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!revoked_check.ok);
    assert_eq!(revoked_check.status.as_deref(), Some("security_rejected"));
    assert!(revoked_check
        .policy_denial
        .as_deref()
        .unwrap_or_default()
        .contains("revoked"));
    let revoked_land = land_human_lens_with_options(
        lens.path(),
        &mut ws,
        "revoked-human",
        "try revoked",
        None,
        &LensLandOptions {
            signer: Some(revoked_human),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(revoked_land.contains("revoked"), "{revoked_land}");

    let module_check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("scoped-human".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!module_check.ok, "{module_check:?}");
    assert_eq!(module_check.status.as_deref(), Some("security_rejected"));
    let module_land = land_human_lens_with_options(
        lens.path(),
        &mut ws,
        "scoped-human",
        "try restricted module",
        None,
        &LensLandOptions {
            signer: Some(scoped_human.clone()),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(
        module_land.contains("lacks read access") || module_land.contains("Security policy"),
        "{module_land}"
    );

    let expired_check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("scoped-human".to_string()),
            cert: Some(expired_cert.clone()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!expired_check.ok);
    assert_eq!(expired_check.status.as_deref(), Some("security_rejected"));
    assert!(expired_check
        .policy_denial
        .as_deref()
        .unwrap_or_default()
        .contains("Certificate rejected"));
    let expired_land = land_human_lens_with_options(
        lens.path(),
        &mut ws,
        "scoped-human",
        "try expired cert",
        None,
        &LensLandOptions {
            signer: Some(scoped_human.clone()),
            cert: Some(expired_cert),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(expired_land.contains("Certificate rejected"), "{expired_land}");

    fs::write(
        lens.path().join("restricted.py"),
        "def secret_fn():\n    return 2\n",
    )
    .unwrap();
    fs::write(
        lens.path().join("allowed.py"),
        "def ok_fn():\n    return 42\n",
    )
    .unwrap();
    let scope_cert_check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("scoped-human".to_string()),
            cert: Some(wrong_module_cert.clone()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(!scope_cert_check.ok);
    assert_eq!(
        scope_cert_check.status.as_deref(),
        Some("security_rejected")
    );
    let scope_cert_land = land_human_lens_with_options(
        lens.path(),
        &mut ws,
        "scoped-human",
        "try out-of-scope cert",
        None,
        &LensLandOptions {
            signer: Some(scoped_human),
            cert: Some(wrong_module_cert),
            ..LensLandOptions::default()
        },
    )
    .unwrap_err();
    assert!(scope_cert_land.contains("Security policy"), "{scope_cert_land}");

    assert_eq!(ws.repo.frontier_id(), "F0");
    assert_eq!(snapshot_dir(&root.join(".ket")), ket_before);
}

#[test]
fn mcp_approval_required_track_rejects_identically_in_check_and_land() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("app.py"), "def run():\n    return 1\n").unwrap();
    let mut tracks = TracksConfig::from_track_names(&["dev", "prod"], true).unwrap();
    tracks
        .definitions
        .get_mut("prod")
        .unwrap()
        .require_approval = true;
    init_ket_workspace_with_options(
        &root,
        Some("dev"),
        Some(&home),
        &InitKeyMode::Default,
        Some(tracks),
    )
    .unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|_, _| ok_verification())));

    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());

    let edit_args = json!({
        "actorId": "alice",
        "file": "app.py",
        "code": "def run():\n    return 2\n",
        "targetTrack": "prod",
        "intent": "Direct edit to gated track"
    });
    let check_resp = ws.call_tool("ket_check", &edit_args).unwrap();
    assert_eq!(check_resp["ok"], false, "{check_resp}");
    assert_eq!(check_resp["status"], "security_rejected");
    assert!(
        check_resp["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("requires independent approval"),
        "{check_resp}"
    );

    let mut land_args = edit_args;
    land_args["prepareOnly"] = json!(true);
    let land_resp = ws.call_tool("ket_land", &land_args).unwrap();
    assert_eq!(land_resp["ok"], false, "{land_resp}");
    assert_eq!(land_resp["status"], "security_rejected");
    assert_eq!(land_resp["reason"], check_resp["reason"]);
}

#[test]
fn fresh_flag_bypasses_verification_cache_in_lens_and_mcp_check_and_land() {
    let (_tmp, _root, _home, mut ws) =
        setup_workspace(&[("m.py", "def value():\n    return 1\n")]);
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    ws.set_custom_verifier_fingerprint("counting-verifier-v1");
    ws.set_custom_verifier(Some(Arc::new(move |_, _| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        ok_verification()
    })));

    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.register_public_key_agent("alice", &alice.public_key_b64, CapabilityPolicy::default());

    let on_demand_1 = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(on_demand_1["ok"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let on_demand_cached = ws.call_tool("ket_check", &json!({})).unwrap();
    assert_eq!(on_demand_cached["ok"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let on_demand_fresh = ws.call_tool("ket_check", &json!({ "fresh": true })).unwrap();
    assert_eq!(on_demand_fresh["ok"], true);
    assert_eq!(on_demand_fresh["fresh"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "MCP on-demand ket_check fresh:true must bypass VerificationCache"
    );

    let edit_args = json!({
        "actorId": "alice",
        "file": "m.py",
        "code": "def value():\n    return 2\n",
        "intent": "Update value to 2"
    });
    let edit_check_1 = ws.call_tool("ket_check", &edit_args).unwrap();
    assert_eq!(edit_check_1["ok"], true, "{edit_check_1}");
    let after_edit_1 = calls.load(Ordering::SeqCst);
    assert_eq!(after_edit_1, 3);

    let edit_check_cached = ws.call_tool("ket_check", &edit_args).unwrap();
    assert_eq!(edit_check_cached["ok"], true);
    assert_eq!(calls.load(Ordering::SeqCst), 3);

    let mut fresh_edit_args = edit_args.clone();
    fresh_edit_args["fresh"] = json!(true);
    let edit_check_fresh = ws.call_tool("ket_check", &fresh_edit_args).unwrap();
    assert_eq!(edit_check_fresh["ok"], true);
    assert_eq!(edit_check_fresh["fresh"], true);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        4,
        "MCP edit ket_check fresh:true must bypass VerificationCache"
    );

    let landed_fresh = signed_mcp_land(&mut ws, fresh_edit_args, &alice);
    assert_eq!(landed_fresh["ok"], true, "{landed_fresh}");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        5,
        "MCP ket_land fresh:true must bypass VerificationCache"
    );

    let lens = open_lens(&ws);
    fs::write(lens.path().join("m.py"), "def value():\n    return 3\n").unwrap();

    let lens_check_1 = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("dev".to_string()),
            fresh: false,
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(lens_check_1.ok);
    let after_lens_1 = calls.load(Ordering::SeqCst);
    assert_eq!(after_lens_1, 6);

    let lens_check_cached = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("dev".to_string()),
            fresh: false,
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(lens_check_cached.ok);
    assert_eq!(calls.load(Ordering::SeqCst), 6);

    let lens_check_fresh = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("dev".to_string()),
            fresh: true,
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(lens_check_fresh.ok);
    assert!(lens_check_fresh.fresh);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        7,
        "lens dry_check fresh:true must bypass VerificationCache"
    );

    let lens_land_fresh = land_human_lens_with_options(
        lens.path(),
        &mut ws,
        "dev",
        "Fresh lens land",
        None,
        &LensLandOptions {
            fresh: true,
            ..LensLandOptions::default()
        },
    )
    .unwrap();
    assert!(lens_land_fresh.ok);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        8,
        "lens land fresh:true must bypass VerificationCache"
    );
    assert_eq!(
        lens_check_fresh
            .candidate
            .as_ref()
            .map(|c| &c.candidate_merkle_root),
        lens_land_fresh
            .candidate
            .as_ref()
            .map(|c| &c.candidate_merkle_root),
        "check and land must verify the exact same candidate Merkle root"
    );
}

#[test]
fn lens_check_avoids_full_reingestion_preserves_lazy_assets_and_leaves_state_untouched() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("app.py"), "def run():\n    return 1\n").unwrap();
    let payload = vec![0x5Au8; ket_lang::BINARY_INLINE_THRESHOLD + 64];
    fs::write(root.join("weights.bin"), &payload).unwrap();
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    ws.set_custom_verifier(Some(Arc::new(|graph: &SemanticGraph, _| {
        let has_asset = graph.find_asset_by_path("weights.bin").is_some();
        if has_asset {
            ok_verification()
        } else {
            VerificationResult {
                ok: false,
                type_errors: vec!["lazy asset weights.bin disappeared during check".to_string()],
                witness_results: Vec::new(),
                timings: VerificationTimings::default(),
                sandbox: None,
            }
        }
    })));

    let lens = tempfile::tempdir().unwrap();
    let mut manifest = open_human_lens_with_mode(
        &ws.registry,
        &ws.repo.graph,
        lens.path(),
        &ws.repo.frontier_id(),
        &LensMaterializationMode::Selective {
            hydrate_node_ids: BTreeSet::new(),
            hydrate_paths: BTreeSet::new(),
        },
    )
    .unwrap();
    manifest.store_root = Some(ws.store_root.clone());
    manifest.source_dir = Some(ws.source_dir.clone());
    manifest.save(lens.path()).unwrap();

    assert!(
        !lens.path().join("weights.bin").exists(),
        "lazy asset must not be materialized on disk"
    );
    fs::write(lens.path().join("app.py"), "def run():\n    return 2\n").unwrap();

    let ket_before = snapshot_authoritative_ket(&root.join(".ket"));
    let lens_before = snapshot_dir(lens.path());

    let check = dry_check_human_lens_with_options(
        lens.path(),
        &ws,
        &LensCheckOptions {
            actor_id: Some("dev".to_string()),
            ..LensCheckOptions::default()
        },
    )
    .unwrap();
    assert!(
        check.ok,
        "changed-path planning must preserve unmaterialized lazy assets without full reingestion: {check:?}"
    );
    assert_eq!(check.files, vec!["app.py".to_string()]);
    assert_eq!(snapshot_authoritative_ket(&root.join(".ket")), ket_before);
    assert_eq!(snapshot_dir(lens.path()), lens_before);

    let direct_lens = open_lens(&ws);
    fs::write(
        direct_lens.path().join("app.py"),
        "def run():\n    return 9\n",
    )
    .unwrap();
    let direct_land =
        land_human_lens_detailed(direct_lens.path(), &mut ws, "dev", "Direct land without check")
            .unwrap();
    assert!(direct_land.ok, "{direct_land:?}");
    assert_eq!(ws.repo.frontier_id(), "F1");
    assert!(direct_land.candidate.is_some());
    let unchanged =
        land_human_lens_detailed(direct_lens.path(), &mut ws, "dev", "No further changes").unwrap();
    assert!(unchanged.landed_patches.is_empty());
    let candidate = unchanged.candidate.unwrap();
    assert_eq!(candidate.live_frontier, "F1");
    assert!(candidate.patch_digests.is_empty());
    let _ = sync_human_lens(&ws.registry, &ws.repo.graph, lens.path(), &ws.repo.frontier_id())
        .unwrap();
}
