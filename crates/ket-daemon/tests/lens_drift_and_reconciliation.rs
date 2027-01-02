use ket_core::{StructuralConflictKind, VerificationTimings};
use ket_daemon::remote::{self, remote_config};
use ket_daemon::{
    compute_lens_drift, compute_remote_freshness, dry_check_human_lens, init_ket_workspace_in,
    land_human_lens_detailed, open_human_lens, sync_human_lens, KetWorkspaceServer, LensDriftState,
    LensLandStatus, LocalLensManifest, McpProfile, ObservedUpstreamFrontier, RemoteFreshnessState,
};
use ket_lang::verify_ts_syntax_and_witnesses;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::{tempdir, TempDir};

fn ts_server(dir: &Path) -> KetWorkspaceServer {
    let mut ws = KetWorkspaceServer::new(dir.join("project"), None, McpProfile::Full)
        .unwrap()
        .with_key_home(dir.join("ket-home"));
    ws.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        verify_ts_syntax_and_witnesses(graph, witnesses).unwrap()
    })));
    ws
}

fn setup_ts_project(files: &[(&str, &str)]) -> (TempDir, KetWorkspaceServer) {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("ket-home");
    fs::create_dir_all(&root).unwrap();
    for (rel, body) in files {
        let dest = root.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(dest, body).unwrap();
    }
    init_ket_workspace_in(&root, "dev", Some(&home)).unwrap();
    let ws = ts_server(tmp.path());
    (tmp, ws)
}

fn open_lens(ws: &KetWorkspaceServer) -> TempDir {
    let lens = tempdir().unwrap();
    open_human_lens(
        &ws.registry,
        &ws.repo.graph,
        lens.path(),
        &ws.repo.frontier_id(),
    )
    .unwrap();
    lens
}

fn load_manifest(lens: &TempDir) -> LocalLensManifest {
    LocalLensManifest::load(lens.path()).unwrap()
}

#[test]
fn two_lens_disjoint_changes_keep_files_stable_and_reconcile_on_demand() {
    let math_v0 = "export function alpha() { return 1; }\n\nexport function beta() { return 2; }\n";
    let util_v0 = "export function label() { return \"v0\"; }\n";
    let (_tmp, mut ws) = setup_ts_project(&[("math.ts", math_v0), ("util.ts", util_v0)]);
    let lens_a = open_lens(&ws);
    let lens_b = open_lens(&ws);

    fs::write(
        lens_a.path().join("math.ts"),
        math_v0.replace("return 1", "return 10"),
    )
    .unwrap();
    fs::write(
        lens_a.path().join("util.ts"),
        util_v0.replace("\"v0\"", "\"v1\""),
    )
    .unwrap();
    let land_a = land_human_lens_detailed(lens_a.path(), &mut ws, "dev", "lens A edits").unwrap();
    assert!(land_a.ok, "{land_a:?}");
    let f1 = ws.repo.frontier_id();
    assert_ne!(f1, "F0");

    assert_eq!(
        fs::read_to_string(lens_b.path().join("math.ts")).unwrap(),
        math_v0
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("util.ts")).unwrap(),
        util_v0
    );
    let manifest_b_before = fs::read(lens_b.path().join(".ket-lens/manifest.json")).unwrap();

    let math_b = math_v0.replace("return 2", "return 20");
    fs::write(lens_b.path().join("math.ts"), &math_b).unwrap();

    let drift_before_sync = compute_lens_drift(&load_manifest(&lens_b), &f1, false);
    assert_eq!(drift_before_sync.state, LensDriftState::Behind);
    assert!(drift_before_sync.drifted);
    assert_eq!(drift_before_sync.baseline_frontier, "F0");
    assert_eq!(drift_before_sync.local_frontier, f1);
    assert!(drift_before_sync.behind_frontiers.unwrap() >= 1);
    assert!(drift_before_sync.incoming_changes_available);

    let check = dry_check_human_lens(lens_b.path(), &ws, Some("dev"), true).unwrap();
    assert!(check.ok, "{check:?}");
    assert!(check.checked_against_frontier);
    assert_eq!(check.working_base.as_deref(), Some("F0"));
    assert_eq!(check.frontier, f1);
    assert_eq!(
        check.drift.as_ref().map(|d| d.state),
        Some(LensDriftState::Behind)
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("math.ts")).unwrap(),
        math_b
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("util.ts")).unwrap(),
        util_v0
    );
    assert_eq!(
        fs::read(lens_b.path().join(".ket-lens/manifest.json")).unwrap(),
        manifest_b_before
    );
    assert_eq!(ws.repo.frontier_id(), f1);

    let (updated, preserved) =
        sync_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), &f1).unwrap();
    assert!(updated.contains(&"util.ts".to_string()), "{updated:?}");
    assert!(preserved.contains(&"math.ts".to_string()), "{preserved:?}");
    let synced_math = fs::read_to_string(lens_b.path().join("math.ts")).unwrap();
    assert!(synced_math.contains("return 10"), "{synced_math}");
    assert!(synced_math.contains("return 20"), "{synced_math}");
    assert_eq!(
        fs::read_to_string(lens_b.path().join("util.ts")).unwrap(),
        util_v0.replace("\"v0\"", "\"v1\"")
    );

    let drift_after_sync = compute_lens_drift(&load_manifest(&lens_b), &f1, false);
    assert_eq!(drift_after_sync.state, LensDriftState::PreservedBehind);
    assert!(drift_after_sync.drifted);
    assert_eq!(drift_after_sync.baseline_frontier, f1);
    assert_eq!(drift_after_sync.oldest_preserved_base.as_deref(), Some("F0"));
    assert!(drift_after_sync.preserved_node_count >= 1);

    let land_b = land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "lens B edits").unwrap();
    assert!(land_b.ok, "{land_b:?}");
    let f2 = ws.repo.frontier_id();
    assert_ne!(f2, f1);
    assert!(ws.repo.graph.get_node("fn_math_alpha").unwrap().body.contains("return 10"));
    assert!(ws.repo.graph.get_node("fn_math_beta").unwrap().body.contains("return 20"));

    let drift_after_land = compute_lens_drift(&load_manifest(&lens_b), &f2, false);
    assert_eq!(drift_after_land.state, LensDriftState::UpToDate);
    assert!(!drift_after_land.drifted);
}

#[test]
fn two_lens_overlapping_changes_preserve_edits_and_retain_conflict_diagnostics() {
    let pricing_v0 = "export function price(x: number) {\n  return x + 1;\n}\n";
    let clean_v0 = "export function tag() { return 1; }\n";
    let notes_v0 = "line one\nline two\n";
    let (_tmp, mut ws) = setup_ts_project(&[
        ("pricing.ts", pricing_v0),
        ("clean.ts", clean_v0),
        ("notes.txt", notes_v0),
    ]);
    let lens_a = open_lens(&ws);
    let lens_b = open_lens(&ws);

    fs::write(
        lens_a.path().join("pricing.ts"),
        "export function price(x: number) {\n  return x * 2;\n}\n",
    )
    .unwrap();
    fs::write(
        lens_a.path().join("clean.ts"),
        "export function tag() { return 2; }\n",
    )
    .unwrap();
    fs::write(lens_a.path().join("notes.txt"), "line one A\nline two\n").unwrap();
    let land_a = land_human_lens_detailed(lens_a.path(), &mut ws, "dev", "lens A overlap").unwrap();
    assert!(land_a.ok, "{land_a:?}");
    let f1 = ws.repo.frontier_id();

    let pricing_b = "export function price(x: number) {\n  return x * 3;\n}\n";
    let notes_b = "line one B\nline two\n";
    fs::write(lens_b.path().join("pricing.ts"), pricing_b).unwrap();
    fs::write(lens_b.path().join("notes.txt"), notes_b).unwrap();
    let manifest_b_before = fs::read(lens_b.path().join(".ket-lens/manifest.json")).unwrap();

    let check = dry_check_human_lens(lens_b.path(), &ws, Some("dev"), true).unwrap();
    assert!(!check.ok);
    assert!(check.has_conflicts());
    assert!(
        check
            .prospective_superpositions
            .iter()
            .any(|s| s.node_id == "fn_pricing_price"),
        "{check:?}"
    );
    assert!(check.format_conflicts_human().contains("price"));
    assert_eq!(
        fs::read_to_string(lens_b.path().join("pricing.ts")).unwrap(),
        pricing_b
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("clean.ts")).unwrap(),
        clean_v0
    );
    assert_eq!(
        fs::read(lens_b.path().join(".ket-lens/manifest.json")).unwrap(),
        manifest_b_before
    );

    let (updated, preserved) =
        sync_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), &f1).unwrap();
    assert!(updated.contains(&"clean.ts".to_string()), "{updated:?}");
    assert!(preserved.contains(&"pricing.ts".to_string()), "{preserved:?}");
    assert!(preserved.contains(&"notes.txt".to_string()), "{preserved:?}");
    assert_eq!(
        fs::read_to_string(lens_b.path().join("pricing.ts")).unwrap(),
        pricing_b
    );
    assert_eq!(
        fs::read_to_string(lens_b.path().join("notes.txt")).unwrap(),
        notes_b
    );
    assert!(fs::read_to_string(lens_b.path().join("clean.ts"))
        .unwrap()
        .contains("return 2"));

    let drift = compute_lens_drift(&load_manifest(&lens_b), &f1, false);
    assert_eq!(drift.state, LensDriftState::PreservedBehind);
    assert_eq!(drift.oldest_preserved_base.as_deref(), Some("F0"));

    let land_b = land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "lens B overlap").unwrap();
    assert!(!land_b.ok);
    assert_eq!(land_b.status, LensLandStatus::Superposition);
    assert!(
        land_b
            .superpositions
            .iter()
            .any(|s| s.node_id == "fn_pricing_price" && s.variants.len() >= 2),
        "{land_b:?}"
    );
    let human = land_b.format_human();
    assert!(human.contains("Superposition"), "{human}");
    assert!(human.contains("ket diff"), "{human}");
    assert!(human.contains("ket resolve"), "{human}");
    assert_eq!(
        fs::read_to_string(lens_b.path().join("pricing.ts")).unwrap(),
        pricing_b
    );
}

#[test]
fn two_lens_moved_symbols_reconcile_body_edit_and_detect_concurrent_move() {
    let source_mod_v0 =
        "export function helper(x: number) { return x + 1; }\n\nexport function keep() { return 0; }\n";
    let dest_mod_v0 = "export function target() { return 10; }\n";
    let alt_mod_v0 = "export function other() { return 20; }\n";

    let (_tmp1, mut ws1) = setup_ts_project(&[
        ("mod_a.ts", source_mod_v0),
        ("mod_b.ts", dest_mod_v0),
        ("mod_c.ts", alt_mod_v0),
    ]);
    let lens_a = open_lens(&ws1);
    let lens_b = open_lens(&ws1);
    let lens_c = open_lens(&ws1);

    fs::write(
        lens_a.path().join("mod_a.ts"),
        "export function keep() { return 0; }\n",
    )
    .unwrap();
    fs::write(
        lens_a.path().join("mod_b.ts"),
        "export function target() { return 10; }\n\nexport function helper(x: number) { return x + 1; }\n",
    )
    .unwrap();
    let land_a = land_human_lens_detailed(lens_a.path(), &mut ws1, "dev", "move helper").unwrap();
    assert!(land_a.ok, "{land_a:?}");
    let f1 = ws1.repo.frontier_id();
    assert_eq!(
        ws1.repo.graph.get_node("fn_mod_a_helper").unwrap().module,
        "mod_b"
    );

    let edited_a = source_mod_v0.replace("return x + 1", "return x + 100");
    fs::write(lens_b.path().join("mod_a.ts"), &edited_a).unwrap();
    let check_b = dry_check_human_lens(lens_b.path(), &ws1, Some("dev"), true).unwrap();
    assert!(check_b.ok, "{check_b:?}");
    assert_eq!(
        fs::read_to_string(lens_b.path().join("mod_a.ts")).unwrap(),
        edited_a
    );

    let land_b =
        land_human_lens_detailed(lens_b.path(), &mut ws1, "dev", "edit moved helper").unwrap();
    assert!(land_b.ok, "{land_b:?}");
    let moved_node = ws1.repo.graph.get_node("fn_mod_a_helper").unwrap();
    assert_eq!(moved_node.module, "mod_b");
    assert!(moved_node.body.contains("return x + 100"), "{moved_node:?}");
    assert!(!fs::read_to_string(lens_b.path().join("mod_a.ts"))
        .unwrap()
        .contains("function helper"));
    assert!(fs::read_to_string(lens_b.path().join("mod_b.ts"))
        .unwrap()
        .contains("return x + 100"));

    fs::write(
        lens_c.path().join("mod_a.ts"),
        "export function keep() { return 0; }\n",
    )
    .unwrap();
    fs::write(
        lens_c.path().join("mod_c.ts"),
        "export function other() { return 20; }\n\nexport function helper(x: number) { return x + 1; }\n",
    )
    .unwrap();
    let check_c = dry_check_human_lens(lens_c.path(), &ws1, Some("dev"), true).unwrap();
    assert!(!check_c.ok, "{check_c:?}");
    assert!(
        check_c
            .structural_conflicts
            .iter()
            .any(|sc| sc.kind == StructuralConflictKind::ConcurrentMove),
        "{check_c:?}"
    );
    let land_c =
        land_human_lens_detailed(lens_c.path(), &mut ws1, "dev", "concurrent move helper").unwrap();
    assert!(!land_c.ok);
    assert_eq!(land_c.status, LensLandStatus::StructuralConflict);
    assert!(
        land_c
            .structural_conflicts
            .iter()
            .any(|sc| sc.kind == StructuralConflictKind::ConcurrentMove),
        "{land_c:?}"
    );
    assert_ne!(ws1.repo.frontier_id(), f1);
    assert_eq!(
        ws1.repo.graph.get_node("fn_mod_a_helper").unwrap().module,
        "mod_b"
    );
}

#[test]
fn drift_between_check_and_land_revalidates_contracts_and_combined_invariants() {
    let api_v0 = "export function fee(x: number): number { return x + 1; }\n";
    let caller_v0 =
        "import { fee } from './api';\nexport function total(x: number): number { return fee(x); }\n";
    let (_tmp1, mut ws_contract) =
        setup_ts_project(&[("api.ts", api_v0), ("caller.ts", caller_v0)]);
    let lens_a = open_lens(&ws_contract);
    let lens_b = open_lens(&ws_contract);

    fs::write(
        lens_b.path().join("caller.ts"),
        "import { fee } from './api';\nexport function total(x: number): number { return fee(x) + 5; }\n",
    )
    .unwrap();
    let check_at_f0 =
        dry_check_human_lens(lens_b.path(), &ws_contract, Some("dev"), true).unwrap();
    assert!(check_at_f0.ok, "{check_at_f0:?}");
    assert_eq!(check_at_f0.frontier, "F0");

    fs::write(
        lens_a.path().join("api.ts"),
        "export function fee(x: number, rate: number): number { return x * rate; }\n",
    )
    .unwrap();
    let land_a =
        land_human_lens_detailed(lens_a.path(), &mut ws_contract, "dev", "change fee signature")
            .unwrap();
    assert!(land_a.ok, "{land_a:?}");
    let f1 = ws_contract.repo.frontier_id();

    let land_b =
        land_human_lens_detailed(lens_b.path(), &mut ws_contract, "dev", "stale caller land")
            .unwrap();
    assert!(!land_b.ok);
    assert_eq!(land_b.status, LensLandStatus::CausalConflict);
    assert!(!land_b.causal_conflicts.is_empty(), "{land_b:?}");
    assert_eq!(ws_contract.repo.frontier_id(), f1);

    let budget_v0 = "export function left() { return 2; }\n\nexport function right() { return 2; }\n";
    let (_tmp2, mut ws_inv) = setup_ts_project(&[("budget.ts", budget_v0)]);
    ws_inv.set_custom_verifier(Some(Arc::new(|graph, witnesses| {
        let mut res = verify_ts_syntax_and_witnesses(graph, witnesses).unwrap();
        let parse_ret = |id: &str| -> i64 {
            graph
                .get_node(id)
                .and_then(|n| n.body.split("return ").nth(1))
                .and_then(|s| s.split(';').next())
                .and_then(|s| s.trim().parse::<i64>().ok())
                .unwrap_or(0)
        };
        let sum = parse_ret("fn_budget_left") + parse_ret("fn_budget_right");
        if sum > 10 {
            res.ok = false;
            res.type_errors
                .push(format!("combined budget invariant violated: {sum} > 10"));
            res.timings = VerificationTimings::default();
        }
        res
    })));
    let inv_a = open_lens(&ws_inv);
    let inv_b = open_lens(&ws_inv);

    let b_edit = budget_v0.replace(
        "export function right() { return 2; }",
        "export function right() { return 7; }",
    );
    fs::write(inv_b.path().join("budget.ts"), &b_edit).unwrap();
    let check_b_f0 = dry_check_human_lens(inv_b.path(), &ws_inv, Some("dev"), true).unwrap();
    assert!(check_b_f0.ok, "{check_b_f0:?}");

    fs::write(
        inv_a.path().join("budget.ts"),
        budget_v0.replace(
            "export function left() { return 2; }",
            "export function left() { return 7; }",
        ),
    )
    .unwrap();
    let land_inv_a =
        land_human_lens_detailed(inv_a.path(), &mut ws_inv, "dev", "raise left to 7").unwrap();
    assert!(land_inv_a.ok, "{land_inv_a:?}");
    let inv_f1 = ws_inv.repo.frontier_id();

    let land_inv_b =
        land_human_lens_detailed(inv_b.path(), &mut ws_inv, "dev", "raise right to 7").unwrap();
    assert!(!land_inv_b.ok);
    assert_eq!(land_inv_b.status, LensLandStatus::VerificationFailed);
    assert!(
        land_inv_b
            .verification_failures
            .iter()
            .any(|vf| vf.type_errors.iter().any(|e| e.contains("budget invariant"))),
        "{land_inv_b:?}"
    );
    assert_eq!(ws_inv.repo.frontier_id(), inv_f1);
    assert_eq!(
        fs::read_to_string(inv_b.path().join("budget.ts")).unwrap(),
        b_edit
    );
}

#[test]
fn remote_freshness_distinguishes_offline_unknown_unverified_ahead_behind_and_diverged() {
    let (_tmp, mut ws) = setup_ts_project(&[("app.ts", "export function run() { return 1; }\n")]);

    let unconfigured = compute_remote_freshness(&ws, None).unwrap();
    assert_eq!(unconfigured.state, RemoteFreshnessState::Unconfigured);
    assert!(!unconfigured.fetched);
    assert!(!unconfigured.up_to_date_confirmed);
    assert!(unconfigured.remotes.is_empty());

    ws.remotes.insert(
        "origin".into(),
        remote_config("http://127.0.0.1:1/v1/repos/acme/app".into()).unwrap(),
    );
    let unknown = compute_remote_freshness(&ws, None).unwrap();
    assert_eq!(unknown.state, RemoteFreshnessState::Unknown);
    assert!(!unknown.fetched);
    assert!(!unknown.up_to_date_confirmed);
    assert_eq!(unknown.remotes[0].state, RemoteFreshnessState::Unknown);
    assert!(unknown.remotes[0].last_synced_frontier.is_none());

    let fs_remote = tempdir().unwrap();
    let remote_path = fs_remote.path().to_string_lossy().into_owned();
    ws.remotes.clear();
    ws.remotes
        .insert("origin".into(), remote_config(remote_path).unwrap());
    ws.persist_all().unwrap();

    remote::sync(&mut ws, fs_remote.path()).unwrap();
    drop(fs_remote);

    let unverified = compute_remote_freshness(&ws, None).unwrap();
    assert_eq!(unverified.state, RemoteFreshnessState::Unverified);
    assert!(!unverified.fetched);
    assert!(!unverified.up_to_date_confirmed);
    assert_eq!(unverified.remotes[0].state, RemoteFreshnessState::Unverified);
    assert_eq!(
        unverified.remotes[0].last_synced_frontier.as_deref(),
        Some("F0")
    );
    assert!(unverified.remotes[0].last_synced_at_unix.is_some());
    assert_eq!(unverified.remotes[0].local_ahead_entries, 0);

    let observed_behind = ObservedUpstreamFrontier {
        remote: "origin".into(),
        frontier: "F4".into(),
        seq: Some(12),
        diverged: false,
    };
    let behind = compute_remote_freshness(&ws, Some(&observed_behind)).unwrap();
    assert_eq!(behind.state, RemoteFreshnessState::Behind);
    assert!(!behind.fetched);
    assert!(!behind.up_to_date_confirmed);
    assert_eq!(
        behind.remotes[0].known_remote_frontier.as_deref(),
        Some("F4")
    );

    let lens = open_lens(&ws);
    fs::write(
        lens.path().join("app.ts"),
        "export function run() { return 2; }\n",
    )
    .unwrap();
    let landed = land_human_lens_detailed(lens.path(), &mut ws, "dev", "offline edit").unwrap();
    assert!(landed.ok, "{landed:?}");

    let ahead = compute_remote_freshness(&ws, None).unwrap();
    assert_eq!(ahead.state, RemoteFreshnessState::Ahead);
    assert!(!ahead.fetched);
    assert!(!ahead.up_to_date_confirmed);
    assert_eq!(ahead.remotes[0].local_ahead_entries, 1);
    assert_eq!(ahead.remotes[0].last_synced_frontier.as_deref(), Some("F0"));

    let diverged = compute_remote_freshness(&ws, Some(&observed_behind)).unwrap();
    assert_eq!(diverged.state, RemoteFreshnessState::Diverged);
    assert!(!diverged.fetched);
    assert!(!diverged.up_to_date_confirmed);
    assert_eq!(diverged.remotes[0].local_ahead_entries, 1);
    assert_eq!(
        diverged.remotes[0].known_remote_frontier.as_deref(),
        Some("F4")
    );
}

#[test]
fn moved_symbol_survives_intermediate_sync_before_land() {
    let source_mod_v0 =
        "export function helper(x: number) { return x + 1; }\n\nexport function keep() { return 0; }\n";
    let dest_mod_v0 = "export function target() { return 10; }\n";
    let (_tmp, mut ws) = setup_ts_project(&[("mod_a.ts", source_mod_v0), ("mod_b.ts", dest_mod_v0)]);
    let lens_a = open_lens(&ws);
    let lens_b = open_lens(&ws);

    fs::write(
        lens_a.path().join("mod_a.ts"),
        "export function keep() { return 0; }\n",
    )
    .unwrap();
    fs::write(
        lens_a.path().join("mod_b.ts"),
        "export function target() { return 10; }\n\nexport function helper(x: number) { return x + 1; }\n",
    )
    .unwrap();
    let land_a = land_human_lens_detailed(lens_a.path(), &mut ws, "dev", "move helper").unwrap();
    assert!(land_a.ok, "{land_a:?}");
    let f1 = ws.repo.frontier_id();

    let edited_a = source_mod_v0.replace("return x + 1", "return x + 77");
    fs::write(lens_b.path().join("mod_a.ts"), &edited_a).unwrap();

    let (_updated, preserved) =
        sync_human_lens(&ws.registry, &ws.repo.graph, lens_b.path(), &f1).unwrap();
    assert!(preserved.contains(&"mod_a.ts".to_string()), "{preserved:?}");
    assert!(fs::read_to_string(lens_b.path().join("mod_a.ts"))
        .unwrap()
        .contains("return x + 77"));

    let land_b =
        land_human_lens_detailed(lens_b.path(), &mut ws, "dev", "land synced moved helper")
            .unwrap();
    assert!(land_b.ok, "{land_b:?}");
    let moved_node = ws.repo.graph.get_node("fn_mod_a_helper").unwrap();
    assert_eq!(moved_node.module, "mod_b");
    assert!(moved_node.body.contains("return x + 77"), "{moved_node:?}");
    assert!(!fs::read_to_string(lens_b.path().join("mod_a.ts"))
        .unwrap()
        .contains("function helper"));
    assert!(fs::read_to_string(lens_b.path().join("mod_b.ts"))
        .unwrap()
        .contains("return x + 77"));
}
