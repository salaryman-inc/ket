//! Deterministic CI accounting, `#387` vector alignment, Base64-vs-raw storage, correctness,
//! and smoke tests for `#388` (`ket bench --suite change-set-signing`).
//!
//! Enforces exact structural accounting, real `ML-DSA-87` signing/verification, `#387`
//! (`d6848f3`) `JCS-Ket-v1` + RFC 9162 Merkle vector parity, Base64 wire/JSONL vs raw-signature
//! `KETL2` savings, singleton overhead and break-even bounds, selective revert and actor
//! excision parity with envelope preservation, execution-mode parity with `#402` evidence reuse
//! isolated separately, measured-vs-modeled separation, and privacy-preserving distributions.

use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

#[test]
fn change_set_signing_ci_fixture_verifies_accounting_workflows_modes_and_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_DAEMON_TOKEN")
        .env_remove("KET_SERVICE_MODE")
        .args([
            "bench",
            "--suite",
            "change-set-signing",
            "--ci-fixture",
            "--workflow-rounds",
            "2",
            "--out",
            "results",
            "--json",
            "--check-regressions",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "ket bench --suite change-set-signing --ci-fixture failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let json_text = fs::read_to_string(dir.path().join("results/bench.json")).unwrap();
    let md_text = fs::read_to_string(dir.path().join("results/bench.md")).unwrap();
    assert!(md_text.contains("## Suite Change-Set Signing"), "{md_text}");

    let report: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["options"]["suite"], "change-set-signing");

    let details = &report["change_set_details"];
    assert_eq!(details["issue"], "salaryman-inc/ket#388");
    assert_eq!(details["all_correctness_gates_passed"], true, "{details}");
    assert_eq!(details["cross_mode_source_parity_ok"], true, "{details}");
    assert!(
        details["opt_in_dogfooding"].is_null(),
        "Default run must not include opt-in dogfooding data"
    );

    let assumptions = &details["encoding_assumptions"];
    assert_eq!(
        assumptions["spec_status"],
        "aligned-with-387-spec-v1-d6848f3"
    );
    assert_eq!(assumptions["spec_commit"], "d6848f3");
    assert_eq!(assumptions["protocol"], "ket-change-set-v1");
    assert_eq!(assumptions["signature_algorithm"], "ML-DSA-87");
    assert_eq!(assumptions["ml_dsa_87_raw_sig_bytes"], 4627);
    assert_eq!(assumptions["ml_dsa_87_b64_sig_bytes"], 6172);
    assert_eq!(assumptions["ml_dsa_87_b64_inflation_bytes"], 1545);
    assert_eq!(assumptions["compacted_change_set_magic"], "KETL2");
    assert_eq!(assumptions["v1_contract_unchanged"], true);
    assert_eq!(assumptions["successor_envelope_target_bytes"], 5120);
    assert_eq!(assumptions["successor_envelope_ceiling_bytes"], 6144);
    assert_eq!(assumptions["successor_small_patch_target_bytes"], 512);
    assert_eq!(assumptions["successor_small_patch_ceiling_bytes"], 1024);

    let sweep = details["patch_count_sweep"].as_array().unwrap();
    let seen_counts: Vec<u64> = sweep
        .iter()
        .map(|c| c["patches_per_landing"].as_u64().unwrap())
        .collect();
    assert_eq!(seen_counts, vec![1, 5, 10, 20, 100]);

    for case in sweep {
        let k = case["patches_per_landing"].as_u64().unwrap();
        assert_eq!(case["measurement_kind"], "measured");
        assert_eq!(case["data_provenance"], "representative_fixture");
        assert_eq!(case["identical_output_ok"], true, "k={k}");
        assert_eq!(case["full_historical_verification_ok"], true, "k={k}");

        let rev = &case["revert_and_excision"];
        assert_eq!(rev["spec_v1_vectors_aligned_ok"], true, "k={k}: {rev}");
        assert_eq!(rev["selective_revert_ok"], true, "k={k}: {rev}");
        assert_eq!(
            rev["selective_revert_envelope_preserved_post_compact"],
            true,
            "k={k}: {rev}"
        );
        assert_eq!(rev["actor_excision_ok"], true, "k={k}: {rev}");
        assert_eq!(
            rev["actor_excision_envelope_preserved_post_compact"],
            true,
            "k={k}: {rev}"
        );
        assert_eq!(rev["tamper_fail_closed_ok"], true, "k={k}: {rev}");

        let total = case["post_compact_change_set_bytes"].as_u64().unwrap();
        let env_total = case["cs_envelope_total_bytes"].as_u64().unwrap();
        let mem_total = case["cs_member_total_bytes_excluding_envelope"]
            .as_u64()
            .unwrap();
        assert_eq!(
            total,
            env_total + mem_total,
            "KETL2 byte accounting must sum exactly for k={k}"
        );

        let b64_env = case["pre_compact_base64_envelope_bytes_per_change_set"]
            .as_f64()
            .unwrap();
        let raw_env = case["cs_envelope_bytes_per_change_set"].as_f64().unwrap();
        assert!(
            b64_env > 6144.0,
            "Base64 JCS envelope ({b64_env} B) must exceed 6 KiB due to 6,172 B signatureB64 at k={k}"
        );
        assert!(
            raw_env <= 6144.0,
            "Compacted KETL2 raw-sig envelope ({raw_env} B) exceeded 6 KiB ceiling at k={k}"
        );
        assert!(
            case["base64_vs_raw_envelope_savings_bytes"]
                .as_f64()
                .unwrap()
                >= 1545.0,
            "KETL2 must save at least the 1,545 B Base64 ML-DSA-87 inflation per envelope at k={k}"
        );
        assert_eq!(
            case["base64_signature_inflation_per_patch_bytes"]
                .as_u64()
                .unwrap(),
            1545 * k
        );
        assert_eq!(
            case["base64_signature_inflation_change_set_bytes"]
                .as_u64()
                .unwrap(),
            1545
        );

        let pp_total = case["post_compact_per_patch_bytes"].as_u64().unwrap();
        let pp_raw_sig = case["per_patch_raw_sig_bytes"].as_u64().unwrap();
        let cs_raw_sig = case["cs_raw_envelope_sig_bytes"].as_u64().unwrap();
        assert_eq!(pp_raw_sig, 4627 * k, "per-patch ML-DSA-87 floor at k={k}");
        assert_eq!(cs_raw_sig, 4627, "change-set ML-DSA-87 floor at k={k}");

        let mem_per_patch = case["cs_member_bytes_per_patch_excluding_envelope"]
            .as_f64()
            .unwrap();
        assert!(
            mem_per_patch <= 1024.0,
            "Small-patch member bytes ({mem_per_patch}) exceeded 1 KiB ceiling at k={k}"
        );

        if k == 1 {
            assert!(
                total > pp_total,
                "Singleton k=1 must exhibit positive envelope/index overhead ({total} vs {pp_total})"
            );
            assert_eq!(case["merkle_tree_depth"], 0);
            assert_eq!(case["single_member_compact_proof_bytes"], 8);
            assert!(case["single_member_json_proof_bytes"].as_u64().unwrap() > 150);
        } else {
            assert!(
                total < pp_total,
                "Multi-patch k={k} must save post-compaction bytes ({total} vs {pp_total})"
            );
            assert!(
                case["network_full_sync_change_set_zstd_bytes"]
                    .as_u64()
                    .unwrap()
                    < case["network_full_sync_per_patch_zstd_bytes"]
                        .as_u64()
                        .unwrap(),
                "Multi-patch k={k} must save compressed network transfer bytes"
            );
            assert!(
                case["single_member_compact_proof_bytes"].as_u64().unwrap() >= 8 + 65,
                "Multi-patch k={k} must include at least one 65 B side+SHA-512 sibling"
            );
            assert!(
                case["single_member_json_proof_bytes"].as_u64().unwrap()
                    > case["single_member_compact_proof_bytes"].as_u64().unwrap(),
                "Canonical JSON proof must be larger than compact binary proof at k={k}"
            );
        }
    }

    let sbe = &details["singleton_and_break_even"];
    assert!(sbe["singleton_overhead_bytes"].as_i64().unwrap() > 0);
    assert_eq!(sbe["measured_break_even_patches_per_landing"], 5);
    let exact_k = sbe["modeled_break_even_patches_exact"].as_f64().unwrap();
    assert!(
        exact_k > 1.0 && exact_k < 2.0,
        "Expected break-even between 1 and 2 patches/landing, got {exact_k}"
    );

    let sensitivity = details["modeled_encoding_sensitivity"].as_array().unwrap();
    assert_eq!(sensitivity.len(), 5);
    for row in sensitivity {
        assert_eq!(row["measurement_kind"], "modeled");
    }

    let workflows = details["workflows"].as_array().unwrap();
    let wf_slugs: BTreeSet<&str> = workflows
        .iter()
        .filter_map(|w| w["workflow_slug"].as_str())
        .collect();
    for expected in [
        "pure-mcp-batched",
        "pure-mcp-fine-grained",
        "filesystem-lens",
        "mixed-agent-handoff",
        "review-correction",
    ] {
        assert!(
            wf_slugs.contains(expected),
            "Missing workflow {expected}; saw {wf_slugs:?}"
        );
    }
    for wf in workflows {
        assert_eq!(wf["measurement_kind"], "measured");
        assert_eq!(wf["data_provenance"], "representative_fixture");
        assert_eq!(wf["verification_failures"], 0, "{wf}");
        assert_eq!(wf["identical_output_ok"], true, "{wf}");
        assert_eq!(wf["full_historical_verification_ok"], true, "{wf}");
        assert_eq!(wf["fsck_ok"], true, "{wf}");
        assert_eq!(wf["cross_author_batching_prevented"], true, "{wf}");
        assert!(
            wf["base64_vs_raw_envelope_savings_bytes"].as_f64().unwrap() >= 1545.0,
            "Workflow {} must quantify Base64->raw savings",
            wf["workflow_slug"]
        );
        if wf["workflow_slug"] == "pure-mcp-batched" {
            assert_eq!(
                wf["patches_per_landing"]["max"], 1.0,
                "Pure MCP atomic batch path should already emit 1 patch per landing"
            );
            assert!(
                wf["operations_per_patch"]["mean"].as_f64().unwrap() >= 5.0,
                "Pure MCP atomic batch should carry multiple ops in one patch"
            );
        }
        if wf["workflow_slug"] == "mixed-agent-handoff" {
            assert_eq!(
                wf["landings"], 4,
                "Two resident handoff rounds should record 2 MCP + 2 lens landings"
            );
            assert_eq!(
                wf["total_patches"], 8,
                "Two resident handoff rounds should emit 2 MCP + 6 lens patches"
            );
            assert_eq!(wf["patches_per_landing"]["min"], 1.0);
            assert_eq!(wf["patches_per_landing"]["max"], 3.0);
            assert_eq!(wf["patches_per_landing"]["mean"], 2.0);
            assert_eq!(wf["operations_per_patch"]["mean"], 1.25);
        }
        if wf["workflow_slug"] == "review-correction" {
            assert_eq!(
                wf["total_cs_signatures"].as_u64().unwrap(),
                wf["total_change_sets"].as_u64().unwrap() * 2,
                "Review correction workflow must include independent ML-DSA-87 cosignatures"
            );
        }
    }

    let modes = details["execution_modes"].as_array().unwrap();
    let mode_names: BTreeSet<&str> = modes.iter().filter_map(|m| m["mode"].as_str()).collect();
    for expected in ["standalone", "foreground_mcp", "service"] {
        assert!(
            mode_names.contains(expected),
            "Missing execution mode {expected}; saw {mode_names:?}"
        );
    }
    for mode in modes {
        assert_eq!(mode["measurement_kind"], "measured");
        assert_eq!(mode["daemon_artifacts_absent_ok"], true, "{mode}");
        assert_eq!(mode["fsck_ok"], true, "{mode}");
        assert_eq!(mode["projected_source_parity_ok"], true, "{mode}");
        if mode["mode"] == "service" {
            let status = mode["evidence_402_status"].as_str().unwrap_or("");
            assert!(
                matches!(status, "reused" | "unreported_by_transport"),
                "Unexpected service mode #402 status: {mode}"
            );
        } else {
            assert_eq!(
                mode["evidence_402_status"], "reused",
                "Expected #402 evidence reuse on check->land arm in mode {}",
                mode["mode"]
            );
            assert_eq!(mode["evidence_402_reuse_observed"], true, "{mode}");
        }
        assert!(
            mode["pre_compact_base64_change_set_bytes"].as_u64().unwrap()
                > mode["change_set_compacted_log_bytes"].as_u64().unwrap(),
            "Base64 JSONL must exceed KETL2 compacted bytes in mode {}",
            mode["mode"]
        );
        if mode["mode"] == "foreground_mcp" {
            assert_eq!(mode["patches_emitted_fresh_arm"], 1);
        } else {
            assert_eq!(mode["patches_emitted_fresh_arm"], 3);
            assert!(mode["storage_savings_bytes"].as_i64().unwrap() > 0);
        }
    }
}

#[test]
fn opt_in_dogfooding_extractor_emits_only_privacy_preserving_distributions() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let repo = dir.path().join("synthetic-dogfood-repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("secret_module_name_sentinel.rs"),
        "pub fn unique_secret_fn_sentinel() -> i32 { 1 }\n",
    )
    .unwrap();

    let init = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&repo)
        .env("KET_HOME", home.path())
        .args(["init", "--actor", "unique-actor-sentinel"])
        .output()
        .unwrap();
    assert!(init.status.success(), "{init:?}");

    fs::write(
        repo.join("secret_module_name_sentinel.rs"),
        "pub fn unique_secret_fn_sentinel() -> i32 { 2 }\n",
    )
    .unwrap();
    let land = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(&repo)
        .env("KET_HOME", home.path())
        .args(["land", "-m", "unique-intent-sentinel"])
        .output()
        .unwrap();
    assert!(land.status.success(), "{land:?}");

    let out_dir = dir.path().join("out");
    let bench = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir.path())
        .env("KET_HOME", home.path())
        .args([
            "bench",
            "--suite",
            "change-set-signing",
            "--ci-fixture",
            "--patch-counts",
            "1,5",
            "--skip-modes",
            "--dogfood-store",
            repo.join(".ket").to_str().unwrap(),
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        bench.status.success(),
        "dogfood extractor failed: {}",
        String::from_utf8_lossy(&bench.stderr)
    );

    let report: Value =
        serde_json::from_str(&fs::read_to_string(out_dir.join("bench.json")).unwrap()).unwrap();
    let dogfood = &report["change_set_details"]["opt_in_dogfooding"];
    assert_eq!(dogfood["data_provenance"], "opt_in_dogfooding");
    assert_eq!(dogfood["total_patches"], 1);
    assert_eq!(dogfood["inferred_landings"], 1);

    let dogfood_json = serde_json::to_string(dogfood).unwrap();
    for forbidden in [
        "secret_module_name_sentinel",
        "unique_secret_fn_sentinel",
        "unique-actor-sentinel",
        "unique-intent-sentinel",
    ] {
        assert!(
            !dogfood_json.contains(forbidden),
            "Privacy leak in opt_in_dogfooding report: found '{forbidden}' in {dogfood_json}"
        );
    }
}
