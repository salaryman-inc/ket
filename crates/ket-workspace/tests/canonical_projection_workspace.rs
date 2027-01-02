//! End-to-end workspace tests for deterministic canonical projection (`#323`):
//! - `.ket/config.json` `canonicalProjection` persistence with trust-anchor MAC verification
//! - confidentiality boundaries (`OpaqueScope`, `BodyOnly`, secrets) in canonical `git-export`
//!   and authorized decrypted canonical lenses (plus disk-cache confidentiality isolation)
//! - canonical lens open, clean status, no-op land, and focused semantic edit round trip
//! - preserved-mode isolation and semantic test selection invariance across formatter upgrades

use ket_core::{
    BodyOnlyExportPolicy, CanonicalProjectionConfig, CanonicalProjectionOptions,
    CanonicalVisibilityContext, GraphOp, IndentStyle, LineEnding, ProjectionMode, SemanticNode,
    Witness,
};
use ket_crypto::{
    encrypt_body_only_node, encrypt_opaque_node, ActorEncryptionKeyPair, CapabilityPolicy,
    KeyringManifest,
};
use ket_lang::filter_witnesses_for_semantic_diff;
use ket_workspace::git::{self, GitExportOptions};
use ket_workspace::{
    human_lens_status, init_ket_workspace_in, land_human_lens, open_human_lens_with_options,
    open_lens_for_actor_with_options, KetWorkspaceServer, LensMaterializationMode,
    LensMaterializeOptions, LensProjectionMode, McpProfile,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const RAW_RS: &str = "pub fn compute(a:i32,b:i32)->i32{let s=a+b;if s>10{return s*2;}s}\n";
const RAW_TS: &str = "export function compute(a:number,b:number):number{if(a>b){return a*2+b}return b*2+a}\n";

fn setup_workspace() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf, KetWorkspaceServer) {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    let store = tmp.path().join("store");
    let home = tmp.path().join("home");
    fs::create_dir_all(src.join("src")).unwrap();
    fs::create_dir_all(&store).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(src.join("src/math.rs"), RAW_RS).unwrap();
    fs::write(src.join("src/math.ts"), RAW_TS).unwrap();

    init_ket_workspace_in(&store, "dev", Some(&home)).unwrap();
    let ws = KetWorkspaceServer::new_with_key_home(
        &src,
        Some(store.clone()),
        McpProfile::Full,
        Some(home.clone()),
    )
    .unwrap();
    (tmp, src, store, home, ws)
}

fn git_show(repo: &Path, spec: &str) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(["show", spec])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git show {spec} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn canonical_config_persists_with_trust_anchor_and_preserves_git_default_and_test_selection() {
    let (tmp, src, store, home, mut ws) = setup_workspace();

    let mut cfg = CanonicalProjectionConfig::default();
    cfg.rust.indent_width = 2;
    cfg.typescript.indent_width = 4;
    ws.set_canonical_projection_config(Some(cfg.clone())).unwrap();

    let reopened = KetWorkspaceServer::new_with_key_home(
        &src,
        Some(store.clone()),
        McpProfile::Full,
        Some(home),
    )
    .unwrap();
    assert_eq!(reopened.canonical_projection.as_ref(), Some(&cfg));

    let merkle_before = reopened.repo.graph.merkle_root_hex();

    let preserved_git = tmp.path().join("git_preserved");
    let preserved_opts = GitExportOptions::from_policy(reopened.git_export_policy.clone());
    git::export_with_options(&reopened, &preserved_git, &preserved_opts).unwrap();
    assert_eq!(git_show(&preserved_git, "HEAD:src/math.rs"), RAW_RS);
    assert_eq!(git_show(&preserved_git, "HEAD:src/math.ts"), RAW_TS);

    let canonical_git = tmp.path().join("git_canonical");
    let canonical_opts = GitExportOptions::from_policy(reopened.git_export_policy.clone())
        .with_projection_mode(ProjectionMode::Canonical);
    git::export_with_options(&reopened, &canonical_git, &canonical_opts).unwrap();
    let exported_rust = git_show(&canonical_git, "HEAD:src/math.rs");
    let exported_typescript = git_show(&canonical_git, "HEAD:src/math.ts");
    assert!(exported_rust.contains("  let s = a + b;\n"), "{exported_rust}");
    assert!(exported_typescript.contains("    if (a > b) {\n"), "{exported_typescript}");

    assert_eq!(reopened.repo.graph.merkle_root_hex(), merkle_before);
    assert!(
        store.join(".ket/cache/canonical-projection.json").is_file(),
        "Public canonical export should populate workspace canonical cache"
    );

    let mut upgraded = cfg;
    upgraded.rust.indent_style = IndentStyle::Tabs;
    upgraded.rust.line_ending = LineEnding::Crlf;
    let upgraded_out = tmp.path().join("upgraded_out");
    reopened
        .registry
        .export_polyglot_graph_with_options(
            &reopened.repo.graph,
            &upgraded_out,
            &CanonicalProjectionOptions::canonical(
                upgraded,
                CanonicalVisibilityContext::checkout_standard(),
            )
            .unwrap(),
        )
        .unwrap();
    let reingested = reopened
        .registry
        .ingest_polyglot_repo(&upgraded_out)
        .unwrap()
        .graph;
    let rs_node = reopened
        .repo
        .graph
        .find_by_module_and_name("math", "compute")
        .unwrap();
    let witnesses = vec![Witness {
        id: "w_rs_compute".to_owned(),
        description: "verify compute".to_owned(),
        target_nodes: vec![rs_node.id.clone()],
        code: "assert_eq!(compute(6, 6), 24);".to_owned(),
    }];
    let changed_ids = BTreeSet::from([rs_node.id.clone()]);
    let selected = filter_witnesses_for_semantic_diff(
        &reopened.registry,
        &reopened.repo.graph,
        &reingested,
        &witnesses,
        &changed_ids,
    );
    assert!(
        selected.is_empty(),
        "Formatting config change alone must leave semantic test selection empty: {selected:?}"
    );
}

#[test]
fn canonical_export_and_authorized_lens_enforce_confidentiality_boundaries_and_cache_isolation() {
    let (tmp, _src, store, _home, mut ws) = setup_workspace();

    let signer = ws.local_signer().unwrap();
    let enc_kp = ActorEncryptionKeyPair::generate_bound(&signer).unwrap();
    let mut keyring = KeyringManifest::new(ws.workspace_id(), 1_767_225_600);
    keyring
        .register_encryption_key(&enc_kp.public_only(), &signer.public_only())
        .unwrap();
    let (dek_epoch, dek) = keyring
        .create_or_rotate_scope(
            "secret-scope",
            std::slice::from_ref(&signer.actor_id),
            Vec::new(),
            &signer.actor_id,
            1_767_225_600,
            &ws.keys,
        )
        .unwrap();
    keyring.sign(&signer).unwrap();
    fs::write(
        ws.keyring_path(),
        ket_crypto::schema::encode(&keyring).unwrap(),
    )
    .unwrap();

    let secret_body_node = SemanticNode {
        id: "rs_fn_vault_decrypt_secret".to_owned(),
        module: "vault".into(),
        kind: ket_core::NodeKind::Function,
        name: "decrypt_secret".to_owned(),
        language: "rs".into(),
        file_path: Some("src/vault.rs".into()),
        directive: None,
        order_rank: Some(1),
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: ket_core::Contract {
            signature: "pub fn decrypt_secret(k: i32) -> i32".to_owned(),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: "pub fn decrypt_secret(k:i32)->i32{let proprietary_secret_token=9001;k+proprietary_secret_token}".to_owned(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: true,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };
    let encrypted_body_only = encrypt_body_only_node(
        &secret_body_node,
        &dek,
        &ws.workspace_id(),
        "p_body_only",
        "secret-scope",
        dek_epoch,
        &signer,
        1_767_225_600,
    )
    .unwrap();

    let opaque_node = SemanticNode {
        id: "rs_fn_hidden_algo_secret_formula".to_owned(),
        module: "hidden_algo".into(),
        kind: ket_core::NodeKind::Function,
        name: "secret_formula".to_owned(),
        language: "rs".into(),
        file_path: Some("src/hidden_algo.rs".into()),
        directive: None,
        order_rank: Some(1),
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: ket_core::Contract {
            signature: "pub fn secret_formula() -> i32".to_owned(),
            behavior_tags: Vec::new(),
            signature_spans: Vec::new(),
        },
        body: "pub fn secret_formula()->i32{1337}".to_owned(),
        edges: Vec::new(),
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: true,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    };
    let encrypted_opaque = encrypt_opaque_node(
        &opaque_node,
        None,
        &dek,
        &ws.workspace_id(),
        "p_opaque",
        "secret-scope",
        dek_epoch,
        &signer,
        1_767_225_600,
    )
    .unwrap();

    ws.repo
        .graph
        .apply_op(&GraphOp::AddNode {
            node: encrypted_body_only,
        })
        .unwrap();
    ws.repo
        .graph
        .apply_op(&GraphOp::AddNode {
            node: encrypted_opaque,
        })
        .unwrap();

    let pub_git_stubs = tmp.path().join("git_pub_stubs");
    let opts_stubs = GitExportOptions::from_policy(ws.git_export_policy.clone())
        .with_projection_mode(ProjectionMode::Canonical);
    git::export_with_options(&ws, &pub_git_stubs, &opts_stubs).unwrap();

    let vault_stub = git_show(&pub_git_stubs, "HEAD:src/vault.rs");
    assert!(vault_stub.contains("pub fn decrypt_secret"));
    assert!(!vault_stub.contains("proprietary_secret_token"));
    assert!(!pub_git_stubs.join("src/hidden_algo.rs").exists());

    let mut omit_policy = ws.git_export_policy.clone();
    omit_policy.body_only_policy = BodyOnlyExportPolicy::Omit;
    let pub_git_omit = tmp.path().join("git_pub_omit");
    let opts_omit =
        GitExportOptions::from_policy(omit_policy).with_projection_mode(ProjectionMode::Canonical);
    git::export_with_options(&ws, &pub_git_omit, &opts_omit).unwrap();
    assert!(!pub_git_omit.join("src/vault.rs").exists());
    assert!(!pub_git_omit.join("src/hidden_algo.rs").exists());

    let auth_lens = tmp.path().join("auth_lens");
    let policy = CapabilityPolicy {
        allowed_nodes: vec!["*".to_owned()],
        allowed_read_modules: vec!["*".to_owned()],
        allowed_secret_scopes: vec!["secret-scope".to_owned()],
        ..CapabilityPolicy::default()
    };
    let mut lens_opts = LensMaterializeOptions::from_env();
    lens_opts.projection_mode = LensProjectionMode::Canonical;
    open_lens_for_actor_with_options(
        &ws,
        &auth_lens,
        &policy,
        Some(&enc_kp),
        &LensMaterializationMode::Eager,
        &lens_opts,
    )
    .unwrap();

    let auth_vault = fs::read_to_string(auth_lens.join("src/vault.rs")).unwrap();
    assert!(
        auth_vault.contains("let proprietary_secret_token = 9001;\n"),
        "Authorized canonical lens must format the decrypted body:\n{auth_vault}"
    );
    let auth_hidden = fs::read_to_string(auth_lens.join("src/hidden_algo.rs")).unwrap();
    assert!(
        auth_hidden.contains("pub fn secret_formula() -> i32 {\n    1337\n}\n"),
        "Authorized canonical lens must format decrypted OpaqueScope module:\n{auth_hidden}"
    );

    let disk_cache_path = store.join(".ket/cache/canonical-projection.json");
    if disk_cache_path.exists() {
        let disk_cache = fs::read_to_string(&disk_cache_path).unwrap();
        assert!(
            !disk_cache.contains("proprietary_secret_token")
                && !disk_cache.contains("secret_formula"),
            "Confidential canonical outputs must NEVER be written to shared disk cache"
        );
    }
}

#[test]
fn canonical_lens_open_clean_status_noop_land_and_focused_semantic_edit() {
    let (tmp, _src, _store, _home, mut ws) = setup_workspace();
    let lens_dir = tmp.path().join("canonical_lens");
    let mut opts = LensMaterializeOptions::from_env();
    opts.projection_mode = LensProjectionMode::Canonical;
    opts.source_dir = Some(ws.source_dir.clone());
    opts.store_root = Some(ws.store_root.clone());

    let (manifest, _) = open_human_lens_with_options(
        &ws.registry,
        &ws.repo.graph,
        &lens_dir,
        &ws.repo.frontier_id(),
        &LensMaterializationMode::Eager,
        &opts,
    )
    .unwrap();
    assert_eq!(manifest.projection_mode, LensProjectionMode::Canonical);

    let disk_rust = fs::read_to_string(lens_dir.join("src/math.rs")).unwrap();
    let disk_typescript = fs::read_to_string(lens_dir.join("src/math.ts")).unwrap();
    assert!(disk_rust.contains("    let s = a + b;\n"), "{disk_rust}");
    assert!(disk_typescript.contains("  if (a > b) {\n"), "{disk_typescript}");

    let (_, dirty) = human_lens_status(&lens_dir).unwrap();
    assert!(
        dirty.is_empty(),
        "Fresh canonical lens must report clean working tree: {dirty:?}"
    );

    let root_before = ws.repo.graph.merkle_root_hex();
    let (noop_patches, _, _) =
        land_human_lens(&lens_dir, &mut ws, "dev", "noop canonical save").unwrap();
    assert!(
        noop_patches.is_empty(),
        "No-op land from canonical lens must emit zero patches"
    );
    assert_eq!(ws.repo.graph.merkle_root_hex(), root_before);

    let edited_rs = disk_rust.replace("return s * 2;", "return s * 3;");
    fs::write(lens_dir.join("src/math.rs"), &edited_rs).unwrap();
    let (edit_patches, _, _) =
        land_human_lens(&lens_dir, &mut ws, "dev", "multiply by 3").unwrap();
    assert!(
        !edit_patches.is_empty(),
        "Substantive edit in canonical lens must land"
    );
    assert_ne!(ws.repo.graph.merkle_root_hex(), root_before);
    let updated_ts_body = ws
        .repo
        .graph
        .nodes
        .values()
        .find(|n| n.language == "ts" && n.name == "compute")
        .unwrap()
        .body
        .clone();
    assert_eq!(
        updated_ts_body.trim(),
        RAW_TS.trim(),
        "Untouched TS node stored bytes must remain completely unmodified"
    );
    let _check_set: BTreeSet<String> = BTreeSet::new();
}
