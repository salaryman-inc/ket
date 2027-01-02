//! Regression tests for repeated alternating signed MCP edits and human lens landings
//! across resident and reopened workspaces (issue #507).

use ket_core::CausalPatch;
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{
    dry_check_human_lens, init_ket_workspace_in, land_human_lens_detailed, open_human_lens,
    run_local_gc, sign_read_args, sync_human_lens, GcOptions, KetWorkspaceServer, LensLandStatus,
    McpProfile,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

fn seed_rust_repo(dir: &Path, module_count: usize) {
    for i in 0..module_count {
        let mut src = String::new();
        let _ = writeln!(src, "pub fn m{i}_a(v: i32) -> i32 {{ v + {i} }}");
        let _ = writeln!(src, "pub fn m{i}_b(v: i32) -> i32 {{ v + {} }}", i + 10);
        fs::write(dir.join(format!("mod{i}.rs")), src).unwrap();
    }
}

fn signed_mcp_edit(ws: &mut KetWorkspaceServer, mut args: Value, signer: &ActorKeyPair) -> Value {
    args["prepareOnly"] = json!(true);
    let prep = ws.call_tool("ket_edit", &args).unwrap();
    if prep["ok"] != true {
        return prep;
    }
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, signer).unwrap();
    args["prepareOnly"] = json!(false);
    args["clientSignature"] = json!(sig);
    ws.call_tool("ket_edit", &args).unwrap()
}

struct HandoffOutcome {
    frontier: String,
    merkle_root: String,
    log_entries: usize,
    files: BTreeMap<String, String>,
    fsck_ok: bool,
    integrity_ok: bool,
}

fn run_alternating_handoff_rounds(
    reopen_before_lens: bool,
    sync_before_lens: bool,
    rounds: usize,
) -> HandoffOutcome {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).unwrap();
    seed_rust_repo(&root, 5);
    init_ket_workspace_in(&root, "lens-human", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();
    let mcp_kp = ActorKeyPair::generate("mcp-partner").unwrap();
    ws.register_public_key_agent(
        "mcp-partner",
        &mcp_kp.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.persist_all().unwrap();

    for r in 0..rounds {
        let res = signed_mcp_edit(
            &mut ws,
            json!({
                "actorId": "mcp-partner",
                "intent": format!("Handoff step A (MCP) round {r}"),
                "changes": [
                    {
                        "symbol": "mod0::m0_a",
                        "code": format!("pub fn m0_a(v: i32) -> i32 {{ v + {} }}", (r + 1) * 400),
                    },
                    {
                        "symbol": "mod1::m1_a",
                        "code": format!("pub fn m1_a(v: i32) -> i32 {{ v + {} }}", (r + 1) * 400 + 1),
                    }
                ]
            }),
            &mcp_kp,
        );
        assert_eq!(
            res["ok"], true,
            "reopen={reopen_before_lens} sync={sync_before_lens} round {r} MCP edit failed: {res}"
        );

        if reopen_before_lens {
            drop(ws);
            ws = KetWorkspaceServer::new_with_key_home(
                &root,
                None,
                McpProfile::Full,
                Some(home.clone()),
            )
            .unwrap();
        }
        if sync_before_lens {
            sync_human_lens(
                &ws.registry,
                &ws.repo.graph,
                &root,
                &ws.repo.frontier_id(),
            )
            .unwrap();
        }
        for m in 2..5 {
            let content = format!(
                "pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}\npub fn m{m}_b(v: i32) -> i32 {{ v + {} }}\n",
                (r + 1) * 500 + m,
                m + 10
            );
            fs::write(root.join(format!("mod{m}.rs")), content).unwrap();
        }
        let detail = land_human_lens_detailed(
            &root,
            &mut ws,
            "lens-human",
            &format!("Handoff step B (lens) round {r}"),
        )
        .unwrap();
        assert!(
            detail.ok && detail.status == LensLandStatus::Landed,
            "reopen={reopen_before_lens} sync={sync_before_lens} round {r} lens land failed: status={:?} frontier={} superpositions={:?}",
            detail.status,
            detail.frontier,
            detail.superpositions
        );
        assert!(ws.repo.active_superpositions.is_empty());
        assert!(ws.repo.active_causal_conflicts.is_empty());
    }

    sync_human_lens(
        &ws.registry,
        &ws.repo.graph,
        &root,
        &ws.repo.frontier_id(),
    )
    .unwrap();
    let frontier = ws.repo.frontier_id();
    let merkle_root = ws.repo.graph.merkle_root_hex();
    let log_entries = ws.log.entries.len();
    let integrity_ok = ws.log.verify_integrity(Some(&ws.keys)).ok;
    let mut files = BTreeMap::new();
    for m in 0..5 {
        let rel = format!("mod{m}.rs");
        files.insert(rel.clone(), fs::read_to_string(root.join(rel)).unwrap());
    }
    drop(ws);
    let _ = run_local_gc(
        &root,
        &GcOptions {
            compact: true,
            grace_secs: 0,
            ..GcOptions::default()
        },
    )
    .unwrap();
    let fsck_ok = fsck(&root, false, None).is_ok();
    HandoffOutcome {
        frontier,
        merkle_root,
        log_entries,
        files,
        fsck_ok,
        integrity_ok,
    }
}

#[test]
fn repeated_alternating_mcp_and_lens_handoff_matches_resident_and_reopened() {
    let reopened = run_alternating_handoff_rounds(true, true, 5);
    let resident_synced = run_alternating_handoff_rounds(false, true, 5);
    let resident_unsynced = run_alternating_handoff_rounds(false, false, 5);

    assert!(reopened.fsck_ok && reopened.integrity_ok);
    assert!(resident_synced.fsck_ok && resident_synced.integrity_ok);
    assert!(resident_unsynced.fsck_ok && resident_unsynced.integrity_ok);

    assert_eq!(resident_synced.frontier, reopened.frontier);
    assert_eq!(resident_synced.merkle_root, reopened.merkle_root);
    assert_eq!(resident_synced.log_entries, reopened.log_entries);
    assert_eq!(resident_synced.files, reopened.files);

    assert_eq!(resident_unsynced.frontier, reopened.frontier);
    assert_eq!(resident_unsynced.merkle_root, reopened.merkle_root);
    assert_eq!(resident_unsynced.log_entries, reopened.log_entries);
    assert_eq!(resident_unsynced.files, reopened.files);
}

#[test]
fn branched_f5_state_matches_across_reopen_dry_check_binding_context_and_auth() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).unwrap();
    seed_rust_repo(&root, 5);
    init_ket_workspace_in(&root, "lens-human", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home.clone()))
            .unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();
    let mcp_kp = ActorKeyPair::generate("mcp-partner").unwrap();
    let restricted_kp = ActorKeyPair::generate("restricted-bot").unwrap();
    ws.register_public_key_agent(
        "mcp-partner",
        &mcp_kp.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.register_public_key_agent(
        "restricted-bot",
        &restricted_kp.public_key_b64,
        CapabilityPolicy {
            allowed_read_modules: vec!["mod0".into()],
            ..CapabilityPolicy::default()
        },
    );
    ws.persist_all().unwrap();

    let r0_mcp = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "mcp-partner",
            "intent": "round 0 mcp",
            "changes": [
                { "symbol": "mod0::m0_a", "code": "pub fn m0_a(v: i32) -> i32 { v + 400 }" },
                { "symbol": "mod1::m1_a", "code": "pub fn m1_a(v: i32) -> i32 { v + 401 }" }
            ]
        }),
        &mcp_kp,
    );
    assert_eq!(r0_mcp["ok"], true, "{r0_mcp}");
    assert_eq!(ws.repo.frontier_id(), "F1");

    sync_human_lens(&ws.registry, &ws.repo.graph, &root, "F1").unwrap();
    for m in 2..5 {
        fs::write(
            root.join(format!("mod{m}.rs")),
            format!(
                "pub fn m{m}_a(v: i32) -> i32 {{ v + {} }}\npub fn m{m}_b(v: i32) -> i32 {{ v + {} }}\n",
                500 + m,
                m + 10
            ),
        )
        .unwrap();
    }
    let r0_lens = land_human_lens_detailed(&root, &mut ws, "lens-human", "round 0 lens").unwrap();
    assert!(r0_lens.ok && r0_lens.status == LensLandStatus::Landed);
    assert_eq!(ws.repo.frontier_id(), "F4");

    let r1_mcp = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "mcp-partner",
            "intent": "round 1 mcp",
            "changes": [
                { "symbol": "mod0::m0_a", "code": "pub fn m0_a(v: i32) -> i32 { v + 800 }" },
                { "symbol": "mod1::m1_a", "code": "pub fn m1_a(v: i32) -> i32 { v + 801 }" }
            ]
        }),
        &mcp_kp,
    );
    assert_eq!(r1_mcp["ok"], true, "{r1_mcp}");
    assert_eq!(ws.repo.frontier_id(), "F5");

    let expected_heads = vec![
        "p_4_lens-human".to_string(),
        "p_5_mcp-partner".to_string(),
    ];
    assert_eq!(ws.repo.tip_patch_ids_at("F5"), vec!["p_5_mcp-partner"]);
    assert_eq!(ws.repo.causal_heads_at("F5"), expected_heads);

    let prep_ctx = ws
        .call_tool(
            "ket_edit",
            &json!({
                "actorId": "mcp-partner",
                "intent": "check binding context at F5",
                "baseFrontier": "F5",
                "prepareOnly": true,
                "includeBindingContext": true,
                "symbol": "mod2::m2_a",
                "code": "pub fn m2_a(v: i32) -> i32 { v + 999 }"
            }),
        )
        .unwrap();
    assert_eq!(prep_ctx["ok"], true, "{prep_ctx}");
    let ctx_tips: Vec<String> = serde_json::from_value(prep_ctx["tips"].clone()).unwrap();
    let prep_patch: CausalPatch =
        serde_json::from_value(prep_ctx["unsignedPatch"].clone()).unwrap();
    assert_eq!(ctx_tips, expected_heads);
    assert_eq!(prep_patch.parents, expected_heads);

    let tampered = ws
        .call_tool(
            "ket_edit",
            &json!({
                "actorId": "mcp-partner",
                "intent": "check binding context at F5",
                "baseFrontier": "F5",
                "prepareOnly": false,
                "symbol": "mod2::m2_a",
                "code": "pub fn m2_a(v: i32) -> i32 { v + 999 }",
                "clientSignature": "invalid-signature-payload"
            }),
        )
        .unwrap();
    assert_eq!(tampered["ok"], false, "{tampered}");
    assert_eq!(tampered["status"], "security_rejected");

    let denied = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "restricted-bot",
            "intent": "unauthorized edit on mod2",
            "baseFrontier": "F5",
            "symbol": "mod2::m2_a",
            "code": "pub fn m2_a(v: i32) -> i32 { v + 999 }"
        }),
        &restricted_kp,
    );
    assert_eq!(denied["ok"], false, "{denied}");
    assert_eq!(denied["status"], "security_rejected");

    let stale_explicit_parents = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "mcp-partner",
            "intent": "stale explicit parents omitting p_4_lens-human",
            "baseFrontier": "F5",
            "parents": ["p_5_mcp-partner"],
            "symbol": "mod2::m2_a",
            "code": "pub fn m2_a(v: i32) -> i32 { v + 777 }"
        }),
        &mcp_kp,
    );
    assert_eq!(stale_explicit_parents["ok"], false, "{stale_explicit_parents}");
    assert_eq!(stale_explicit_parents["status"], "superposition");
    let stale_patch_id = stale_explicit_parents["patchId"].as_str().unwrap();
    ws.repo.withdraw_patch(stale_patch_id);
    ws.repo.active_superpositions.clear();
    ws.persist_all().unwrap();

    drop(ws);
    let mut reopened =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    assert_eq!(reopened.repo.frontier_id(), "F5");
    assert_eq!(reopened.repo.causal_heads_at("F5"), expected_heads);

    sync_human_lens(&reopened.registry, &reopened.repo.graph, &root, "F5").unwrap();
    fs::write(
        root.join("mod2.rs"),
        "pub fn m2_a(v: i32) -> i32 { v + 1002 }\npub fn m2_b(v: i32) -> i32 { v + 12 }\n",
    )
    .unwrap();
    let check = dry_check_human_lens(&root, &reopened, Some("lens-human"), true).unwrap();
    assert!(check.ok, "dry_check failed after reopen at F5: {check:?}");
    assert!(check.prospective_superpositions.is_empty());
    assert!(!check.has_conflicts());

    let landed =
        land_human_lens_detailed(&root, &mut reopened, "lens-human", "round 1 mod2 after reopen")
            .unwrap();
    assert!(
        landed.ok && landed.status == LensLandStatus::Landed,
        "{landed:?}"
    );
    assert_eq!(reopened.repo.frontier_id(), "F6");
    assert_eq!(reopened.repo.causal_heads_at("F6").len(), 1);
    assert!(fsck(&root, false, None).is_ok());
}

#[test]
fn genuine_conflicts_remain_detected_in_resident_workspace() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&root).unwrap();
    seed_rust_repo(&root, 3);
    init_ket_workspace_in(&root, "lens-human", Some(&home)).unwrap();

    let mut ws =
        KetWorkspaceServer::new_with_key_home(&root, None, McpProfile::Full, Some(home)).unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, &root, "F0").unwrap();
    let mcp_kp = ActorKeyPair::generate("mcp-partner").unwrap();
    ws.register_public_key_agent(
        "mcp-partner",
        &mcp_kp.public_key_b64,
        CapabilityPolicy::default(),
    );
    ws.persist_all().unwrap();

    let r0 = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "mcp-partner",
            "intent": "mcp edits mod0",
            "symbol": "mod0::m0_a",
            "code": "pub fn m0_a(v: i32) -> i32 { v + 100 }"
        }),
        &mcp_kp,
    );
    assert_eq!(r0["ok"], true, "{r0}");

    sync_human_lens(&ws.registry, &ws.repo.graph, &root, "F1").unwrap();
    fs::write(
        root.join("mod0.rs"),
        "pub fn m0_a(v: i32) -> i32 { v + 200 }\npub fn m0_b(v: i32) -> i32 { v + 10 }\n",
    )
    .unwrap();
    let lens_conflict_setup =
        land_human_lens_detailed(&root, &mut ws, "lens-human", "human also edits mod0").unwrap();
    assert!(lens_conflict_setup.ok);
    assert_eq!(ws.repo.frontier_id(), "F2");

    let stale_mcp = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "mcp-partner",
            "intent": "stale resident mcp edit on mod0 without re-reading",
            "symbol": "mod0::m0_a",
            "code": "pub fn m0_a(v: i32) -> i32 { v + 300 }"
        }),
        &mcp_kp,
    );
    assert_eq!(stale_mcp["ok"], false, "{stale_mcp}");
    assert_eq!(stale_mcp["status"], "superposition");
    let sup_patch = stale_mcp["patchId"].as_str().unwrap();
    ws.repo.withdraw_patch(sup_patch);
    ws.repo.active_superpositions.clear();

    let signed_read = sign_read_args(&mcp_kp, json!({ "symbol": "mod2::m2_a" }), None).unwrap();
    let read_res = ws.call_tool("ket_read", &signed_read).unwrap();
    assert_eq!(read_res["ok"], true, "{read_res}");

    fs::write(
        root.join("mod2.rs"),
        "pub fn m2_a(v: i32, extra: i32) -> i32 { v + extra }\npub fn m2_b(v: i32) -> i32 { v + 12 }\n",
    )
    .unwrap();
    let contract_change =
        land_human_lens_detailed(&root, &mut ws, "lens-human", "change mod2::m2_a signature")
            .unwrap();
    assert!(contract_change.ok);

    let causal_conflict = signed_mcp_edit(
        &mut ws,
        json!({
            "actorId": "mcp-partner",
            "intent": "edit mod1 with stale read of mod2::m2_a",
            "baseFrontier": "F2",
            "symbol": "mod1::m1_a",
            "code": "pub fn m1_a(v: i32) -> i32 { v + 555 }"
        }),
        &mcp_kp,
    );
    assert_eq!(causal_conflict["ok"], false, "{causal_conflict}");
    assert!(
        !causal_conflict["activeCausalConflicts"]
            .as_array()
            .unwrap()
            .is_empty(),
        "expected CausalConflict after contract break: {causal_conflict}"
    );
}
