//! Workspace-level live authority, cache re-validation, write gating, committed patch collision,
//! and authorized partial read tests for `ket-change-set-v1` (`#389`).

use ket_core::{
    ActorType, CausalPatch, Contract, GraphOp, NodeKind, Principal, SemanticNode,
    SharedExternalImports,
};
use ket_crypto::change_set::{
    sign_change_set, ApplicationConstraints, AuthorizationContext,
    BoundedChangeSetVerificationCache, ChangeSetBuildParams, ChangeSetErrorCode,
    ChangeSetReplayGuard, MemberPatchPayload, MemberReadScope, PartialAuthorizationKind,
    PROTOCOL_VERSION,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_workspace::{KetWorkspaceServer, McpProfile, WorkspaceChangeSetVerifyOptions};
use std::collections::BTreeMap;
use tempfile::tempdir;

fn make_temp_workspace() -> (tempfile::TempDir, KetWorkspaceServer) {
    let dir = tempdir().expect("tempdir");
    let ws = KetWorkspaceServer::new(dir.path(), None, McpProfile::Full).expect("init workspace");
    (dir, ws)
}

fn sample_node(id: &str, module: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_owned(),
        module: module.into(),
        kind: NodeKind::Function,
        name: id.to_owned(),
        language: "ts".into(),
        file_path: Some(format!("{module}.ts").into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        previous_names: Vec::new(),
        exported: true,
        is_default_export: false,
        contract: Contract::default(),
        body: format!("export function {id}() {{ return 1; }}"),
        edges: Vec::new(),
        external_imports: SharedExternalImports::default(),
        symbol_spans: Vec::new(),
        span_indexed: false,
        assumptions: Vec::new(),
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

fn make_add_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    node_id: &str,
    module: &str,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: Vec::new(),
        author: author.to_owned(),
        base_frontier: base_frontier.to_owned(),
        co_signed: false,
        goal_id: None,
        intent: format!("Add {node_id}"),
        metadata: BTreeMap::new(),
        mutates: vec![GraphOp::AddNode {
            node: sample_node(node_id, module),
        }],
        parents: Vec::new(),
        patch_id: patch_id.to_owned(),
        principal: Some(Principal {
            actor_id: author.to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "ket-operator".to_owned(),
            session_id: None,
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: Vec::new(),
        removed_witnesses: Vec::new(),
        witnesses: Vec::new(),
    }
}

#[test]
fn workspace_keeps_writes_gated_and_rechecks_live_authority_even_on_cache_hit() {
    let (_dir, mut ws) = make_temp_workspace();
    assert!(!ws.change_set_write_gate().is_enabled());
    assert_eq!(
        ws.change_set_write_gate()
            .require_writes_enabled()
            .unwrap_err()
            .code,
        ChangeSetErrorCode::WriteGated
    );

    let alice = ActorKeyPair::generate("alice").unwrap();
    ws.keys.register_public_key("alice", &alice.public_key_b64);
    ws.policies.insert("alice".to_owned(), CapabilityPolicy::default());

    let repo_binding = ws.repository_binding().unwrap();
    let base_frontier = ws.repo.frontier_id();
    let default_track = ws.default_landing_track();

    let params = ChangeSetBuildParams {
        repository: repo_binding,
        author: "alice".to_owned(),
        principal: Some(Principal {
            actor_id: "alice".to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "ket-operator".to_owned(),
            session_id: None,
        }),
        base_frontier: base_frontier.clone(),
        parents: Vec::new(),
        intent: "Workspace live verification test".to_owned(),
        goal_id: None,
        metadata: BTreeMap::new(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: default_track.clone(),
        },
        application_constraints: ApplicationConstraints::atomic_default(false),
    };
    let members = vec![make_add_member(
        "p_1_alice",
        "alice",
        &base_frontier,
        "fn_greet",
        "app",
    )];
    let signed = sign_change_set(&alice, &params, members).unwrap();

    let cache = BoundedChangeSetVerificationCache::new(16);
    let replay_guard = ChangeSetReplayGuard::default();
    let empty_certs = BTreeMap::new();
    let mut opts = WorkspaceChangeSetVerifyOptions::new(&empty_certs);
    opts.expected_target_track = Some(&default_track);
    opts.expected_base_frontier = Some(&base_frontier);

    let first = ws
        .verify_change_set_for_landing(&signed, &opts, &replay_guard, Some(&cache))
        .unwrap();
    assert!(!first.crypto_cache_hit);

    let second = ws
        .verify_change_set_for_landing(&signed, &opts, &replay_guard, Some(&cache))
        .unwrap();
    assert!(second.crypto_cache_hit);

    ws.policies.insert(
        "alice".to_owned(),
        CapabilityPolicy {
            allowed_nodes: vec!["nonexistent_node".to_owned()],
            ..CapabilityPolicy::default()
        },
    );
    let policy_err = ws
        .verify_change_set_for_landing(&signed, &opts, &replay_guard, Some(&cache))
        .unwrap_err();
    assert_eq!(policy_err.code, ChangeSetErrorCode::PolicyViolation);

    ws.policies.insert("alice".to_owned(), CapabilityPolicy::default());
    ws.access
        .revoked_actors
        .insert("alice".to_owned(), ket_workspace::workspace::ActorRole::Agent);
    let revoked_err = ws
        .verify_change_set_for_landing(&signed, &opts, &replay_guard, Some(&cache))
        .unwrap_err();
    assert_eq!(revoked_err.code, ChangeSetErrorCode::CredentialRejected);

    ws.access.revoked_actors.remove("alice");
    let mut legacy_patch = CausalPatch {
        id: "p_1_alice".to_owned(),
        author: "alice".to_owned(),
        intent: "Already committed legacy v1 patch".to_owned(),
        goal_id: None,
        base_frontier: base_frontier.clone(),
        parents: Vec::new(),
        assumes: Vec::new(),
        mutates: vec![GraphOp::AddNode {
            node: sample_node("fn_legacy", "app"),
        }],
        witnesses: Vec::new(),
        principal: None,
        signature: None,
        read_deps: Vec::new(),
        removed_witnesses: Vec::new(),
        co_signed: false,
        authorization: None,
        metadata: BTreeMap::new(),
    };
    sign_patch(&mut legacy_patch, &alice).unwrap();
    ws.log.append(legacy_patch).unwrap();

    let dup_err = ws
        .verify_change_set_for_landing(&signed, &opts, &replay_guard, Some(&cache))
        .unwrap_err();
    assert_eq!(dup_err.code, ChangeSetErrorCode::DuplicatePatchId);
}

#[test]
fn workspace_generates_and_verifies_authorized_partial_reads_per_reader_policy() {
    let (_dir, mut ws) = make_temp_workspace();
    let alice = ActorKeyPair::generate("alice").unwrap();
    let reader = ActorKeyPair::generate("reader-public").unwrap();
    ws.keys.register_public_key("alice", &alice.public_key_b64);
    ws.policies.insert("alice".to_owned(), CapabilityPolicy::default());
    ws.keys.register_public_key("reader-public", &reader.public_key_b64);
    ws.policies.insert(
        "reader-public".to_owned(),
        CapabilityPolicy {
            allowed_read_modules: vec!["public/*".to_owned()],
            allowed_secret_scopes: Vec::new(),
            ..CapabilityPolicy::default()
        },
    );

    let repo_binding = ws.repository_binding().unwrap();
    let base_frontier = ws.repo.frontier_id();
    let default_track = ws.default_landing_track();
    let params = ChangeSetBuildParams {
        repository: repo_binding,
        author: "alice".to_owned(),
        principal: Some(Principal {
            actor_id: "alice".to_owned(),
            actor_type: ActorType::Agent,
            delegated_by: "ket-operator".to_owned(),
            session_id: None,
        }),
        base_frontier: base_frontier.clone(),
        parents: Vec::new(),
        intent: "Mixed visibility change set".to_owned(),
        goal_id: None,
        metadata: BTreeMap::new(),
        authorization_context: AuthorizationContext {
            cert_digest_sha256: None,
            cert_id: None,
            policy_context_digest_sha512: None,
            solve_mode: "immediate".to_owned(),
            target_track: default_track,
        },
        application_constraints: ApplicationConstraints::atomic_default(false),
    };
    let members = vec![
        make_add_member("p_1_alice", "alice", &base_frontier, "fn_pub", "public/api"),
        make_add_member("p_2_alice", "alice", &base_frontier, "fn_priv", "private/vault"),
    ];
    let signed = sign_change_set(&alice, &params, members).unwrap();

    let scopes = vec![
        MemberReadScope {
            modules: vec!["public/api".to_owned()],
            secret_scopes: Vec::new(),
        },
        MemberReadScope {
            modules: vec!["private/vault".to_owned()],
            secret_scopes: vec!["vault".to_owned()],
        },
    ];

    let mislabeled = vec![scopes[0].clone(), scopes[0].clone()];
    let err = ws.generate_authorized_partial_change_set_read(
        &signed, "reader-public", None, &mislabeled,
    ).unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::UnauthorizedPartialRead);

    let bundle = ws
        .generate_authorized_partial_change_set_read(&signed, "reader-public", None, &scopes)
        .unwrap();
    assert_eq!(bundle.retained_members.len(), 1);
    assert_eq!(bundle.omitted_member_count, 1);
    assert_eq!(bundle.retained_members[0].member.patch_id, "p_1_alice");

    let empty_certs = BTreeMap::new();
    let mut wrong_scope = scopes[0].clone();
    wrong_scope.modules = vec!["public/other".to_owned()];
    let err = ws.verify_authorized_partial_change_set_read(
        &bundle, "reader-public", None, &[wrong_scope], None, &empty_certs, None,
    ).unwrap_err();
    assert_eq!(err.code, ChangeSetErrorCode::UnauthorizedPartialRead);
    let verified = ws
        .verify_authorized_partial_change_set_read(
            &bundle,
            "reader-public",
            None,
            &scopes[..1],
            None,
            &empty_certs,
            None,
        )
        .unwrap();
    assert_eq!(verified.authorization_kind, PartialAuthorizationKind::AuthorizedRead);
    assert_eq!(verified.verified_members.len(), 1);
}

#[test]
fn matches_lean4_oracle_on_format_activation_ratchet() {
    use ket_crypto::change_set::{
        sign_format_activation, FormatActivationPayload, FormatActivationRecord,
    };
    use ket_workspace::remote::verify_format_activation_ratchet;
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    type RatchetCase<'a> = (
        Option<u32>,
        Option<&'a FormatActivationRecord>,
        u32,
        Option<&'a FormatActivationRecord>,
    );

    let oracle = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../../spec/.lake/build/bin/spec-oracle{}",
        std::env::consts::EXE_SUFFIX
    ));
    if !oracle.exists() {
        if std::env::var_os("KET_REQUIRE_LEAN_ORACLE")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        {
            panic!(
                "Compiled Lean 4 oracle missing at {} (KET_REQUIRE_LEAN_ORACLE is set; run `cd spec && lake build`)",
                oracle.display()
            );
        }
        return;
    }

    let op = ActorKeyPair::generate("operator").unwrap();
    let mk_act = |min_ver: u32, act_idx: u64| -> FormatActivationRecord {
        sign_format_activation(
            &op,
            FormatActivationPayload {
                activation_log_index: act_idx,
                authorized_by: "operator".to_owned(),
                min_write_protocol_version: min_ver,
                prev_tip_hash_sha512: "a".repeat(128),
                protocol_version: PROTOCOL_VERSION,
                repository_workspace_id: format!("ket-ws-v1:{}", "b".repeat(128)),
                timestamp: 1_767_225_600,
            },
        )
        .unwrap()
    };

    let act_v2_10 = mk_act(2, 10);
    let act_v2_10_same = mk_act(2, 10);
    let act_v2_8_earlier = mk_act(2, 8);
    let act_v2_12_later = mk_act(2, 12);
    let act_v3_10_stronger = mk_act(3, 10);
    let mut act_v1_10_weaker = mk_act(2, 10);
    act_v1_10_weaker.payload.min_write_protocol_version = 1;

    let cases: [RatchetCase<'_>; 17] = [
        (None, None, 1, None),
        (None, None, 2, None),
        (None, None, 2, Some(&act_v2_10)),
        (None, None, 1, Some(&act_v2_10)),
        (Some(1), None, 1, None),
        (Some(1), None, 2, Some(&act_v2_10)),
        (Some(2), Some(&act_v2_10), 1, None),
        (Some(2), Some(&act_v2_10), 1, Some(&act_v2_10)),
        (Some(2), Some(&act_v2_10), 2, None),
        (Some(2), Some(&act_v2_10), 2, Some(&act_v2_10_same)),
        (Some(2), Some(&act_v2_10), 2, Some(&act_v2_8_earlier)),
        (Some(2), Some(&act_v2_10), 2, Some(&act_v2_12_later)),
        (Some(2), Some(&act_v2_10), 2, Some(&act_v3_10_stronger)),
        (Some(2), Some(&act_v3_10_stronger), 2, Some(&act_v2_10)),
        (Some(2), Some(&act_v2_10), 2, Some(&act_v1_10_weaker)),
        (Some(2), Some(&act_v2_10), 0, None),
        (Some(2), Some(&act_v2_10), 3, Some(&act_v2_10)),
    ];

    let fmt_act = |a: Option<&FormatActivationRecord>| match a {
        None => "_".to_owned(),
        Some(r) => format!(
            "{},{}",
            r.payload.min_write_protocol_version, r.payload.activation_log_index
        ),
    };

    let mut lines = Vec::new();
    let mut rust_ans = Vec::new();
    for (prev_v, prev_a, new_v, new_a) in cases {
        lines.push(format!(
            "cs-ratchet|{}|{}|{}|{}",
            prev_v.map_or_else(|| "_".to_owned(), |v| v.to_string()),
            fmt_act(prev_a),
            new_v,
            fmt_act(new_a),
        ));
        let res = verify_format_activation_ratchet(prev_v, prev_a, new_v, new_a);
        let ans = match res {
            Ok(()) => "ok".to_owned(),
            Err(e) if e.starts_with("UNSUPPORTED_PROTOCOL_VERSION:") => {
                "error:UNSUPPORTED_PROTOCOL_VERSION".to_owned()
            }
            Err(e) if e.starts_with("PROTOCOL_DOWNGRADE_FORBIDDEN:") => {
                "error:PROTOCOL_DOWNGRADE_FORBIDDEN".to_owned()
            }
            Err(other) => format!("error:{other}"),
        };
        rust_ans.push(ans);
    }

    let mut child = Command::new(&oracle)
        .arg("batch-oracle")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn spec-oracle");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(lines.join("\n").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let lean_ans: Vec<String> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(rust_ans.len(), lean_ans.len());
    for (i, (rust, lean)) in rust_ans.iter().zip(lean_ans.iter()).enumerate() {
        assert_eq!(
            rust, lean,
            "Ratchet differential mismatch at {i} (`{}`): rust={rust:?} vs lean={lean:?}",
            lines[i]
        );
    }
}
