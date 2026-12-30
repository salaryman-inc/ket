//! Unit and integration tests for Issue #167 granular read capabilities,
//! strict monotonic attenuation, separation-of-duties scope management, and
//! `BodyOnly` / `OpaqueScope` confidentiality envelopes.

use ket_core::{
    ConfidentialityMode, Contract, NodeKind, SemanticGraph, SemanticNode, OPAQUE_SCOPE_LANGUAGE,
    OPAQUE_SCOPE_MODULE,
};
use ket_crypto::{
    authorize_dek_rotation, authorize_scope_management, decrypt_body_only_node, decrypt_opaque_node,
    encrypt_body_only_node, encrypt_opaque_node, intersect_capability_policies, sign_cert,
    verify_cert_attenuation, verify_confidential_node_envelope, ActorKeyPair, CapabilityPolicy,
    CertScope, KeyRegistry, OrgCapabilityPolicy, RepoCapabilityOverride, ScopeDek, ShortLivedCert,
};

fn sample_code_node(id: &str, module: &str, name: &str, body: &str) -> SemanticNode {
    SemanticNode {
        id: id.to_string(),
        kind: NodeKind::Function,
        module: module.into(),
        name: name.to_string(),
        previous_names: vec![],
        language: "ts".into(),
        file_path: Some(format!("{module}.ts").into()),
        directive: None,
        order_rank: None,
        leading_trivia: None,
        exported: true,
        is_default_export: false,
        contract: Contract {
            signature: format!("export function {name}(x: number): number"),
            behavior_tags: vec!["pure".to_string()],
            signature_spans: vec![],
        },
        body: body.to_string(),
        edges: vec![],
        external_imports: ket_core::SharedExternalImports::default(),
        symbol_spans: vec![],
        span_indexed: false,
        assumptions: vec![],
        blob_ref: None,
        secret_metadata: None,
        confidentiality: None,
        source_layout: None,
    }
}

#[test]
fn capability_defaults_are_backward_compatible_and_helpers_enforce_bounds() {
    let default_pol = CapabilityPolicy::default();
    assert_eq!(default_pol.allowed_read_modules, vec!["*".to_string()]);
    assert!(default_pol.allowed_secret_scopes.is_empty());
    assert!(!default_pol.can_manage_scopes);
    assert!(!default_pol.can_rotate_deks);
    assert!(default_pol.allows_read_module("any_module"));
    assert!(!default_pol.allows_secret_scope("secrets/prod"));

    let legacy_json =
        r#"{"allowedNodes":["*"],"allowNewNetworkEffect":false,"allowNewDbEffect":false}"#;
    let parsed: CapabilityPolicy = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.allowed_read_modules, vec!["*".to_string()]);
    assert!(parsed.allowed_secret_scopes.is_empty());
    assert!(!parsed.can_manage_scopes);
    assert!(!parsed.can_rotate_deks);

    let op = CapabilityPolicy::operator_full();
    assert!(op.allows_read_module("billing"));
    assert!(op.allows_secret_scope("secrets/prod"));
    assert!(op.can_manage_scopes);
    assert!(op.can_rotate_deks);

    let scoped = CapabilityPolicy {
        allowed_read_modules: vec!["public/*".to_string(), "shared".to_string()],
        allowed_secret_scopes: vec!["secrets/dev/*".to_string()],
        ..CapabilityPolicy::default()
    };
    assert!(scoped.allows_read_module("public/api"));
    assert!(scoped.allows_read_module("shared"));
    assert!(!scoped.allows_read_module("private/billing"));
    assert!(scoped.allows_secret_scope("secrets/dev/db"));
    assert!(!scoped.allows_secret_scope("secrets/prod/db"));
}

#[test]
fn org_repo_override_and_sub_delegation_reject_read_and_scope_escalations() {
    let baseline = CapabilityPolicy {
        allowed_read_modules: vec!["public/*".to_string(), "billing".to_string()],
        allowed_secret_scopes: vec!["secrets/dev/*".to_string()],
        can_manage_scopes: true,
        can_rotate_deks: false,
        can_issue_certs: true,
        ..CapabilityPolicy::default()
    };
    let mut org = OrgCapabilityPolicy::new("acme", baseline);
    org.allowed_tracks = vec!["dev".to_string()];

    let escalating_read_override = RepoCapabilityOverride {
        allowed_read_modules: Some(vec!["*".to_string()]),
        ..RepoCapabilityOverride::default()
    };
    let err = org
        .merge_repo_override("app", &escalating_read_override)
        .unwrap_err();
    assert!(err.contains("allowedReadModules"), "{err}");

    let escalating_secret_override = RepoCapabilityOverride {
        allowed_secret_scopes: Some(vec!["secrets/prod/*".to_string()]),
        ..RepoCapabilityOverride::default()
    };
    let err = org
        .merge_repo_override("app", &escalating_secret_override)
        .unwrap_err();
    assert!(err.contains("allowedSecretScopes"), "{err}");

    let escalating_dek_override = RepoCapabilityOverride {
        can_rotate_deks: Some(true),
        ..RepoCapabilityOverride::default()
    };
    let err = org
        .merge_repo_override("app", &escalating_dek_override)
        .unwrap_err();
    assert!(err.contains("canRotateDeks"), "{err}");

    let valid_attenuation = RepoCapabilityOverride {
        allowed_read_modules: Some(vec!["public/api".to_string()]),
        allowed_secret_scopes: Some(vec!["secrets/dev/api".to_string()]),
        can_manage_scopes: Some(false),
        can_rotate_deks: Some(false),
        ..RepoCapabilityOverride::default()
    };
    let (merged, _) = org
        .merge_repo_override("app", &valid_attenuation)
        .unwrap();
    assert_eq!(merged.allowed_read_modules, vec!["public/api".to_string()]);
    assert_eq!(
        merged.allowed_secret_scopes,
        vec!["secrets/dev/api".to_string()]
    );
    assert!(!merged.can_manage_scopes);
    assert!(!merged.can_rotate_deks);

    let ca = ActorKeyPair::generate("ca").unwrap();
    let parent_kp = ActorKeyPair::generate("lead").unwrap();
    let child_kp = ActorKeyPair::generate("agent").unwrap();
    let now = 1_770_000_000;

    let parent_scope = CertScope {
        allowed_repos: vec!["acme/app".to_string()],
        allowed_tracks: vec!["dev".to_string()],
        allowed_modules: vec!["public_api".to_string()],
        allowed_read_modules: vec!["public_api".to_string()],
        allowed_secret_scopes: vec!["secrets/dev/api".to_string()],
        can_issue_certs: true,
        can_manage_scopes: false,
        can_rotate_deks: false,
        ..CertScope::default()
    };
    let parent_cert = sign_cert(
        &ca,
        ShortLivedCert {
            cert_id: "parent-cert".to_string(),
            actor_id: parent_kp.actor_id.clone(),
            issuer_id: ca.actor_id.clone(),
            not_before: now - 10,
            not_after: now + 600,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: parent_kp.public_key_b64.clone(),
            scope: Some(parent_scope.clone()),
            issuer_cert_id: None,
            issuer_signature: None,
        },
    )
    .unwrap();

    let mut escalated_scope = parent_scope.clone();
    escalated_scope.allowed_read_modules = vec!["*".to_string()];
    let bad_child = sign_cert(
        &parent_kp,
        ShortLivedCert {
            cert_id: "child-bad-read".to_string(),
            actor_id: child_kp.actor_id.clone(),
            issuer_id: parent_kp.actor_id.clone(),
            not_before: now,
            not_after: now + 300,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: child_kp.public_key_b64.clone(),
            scope: Some(escalated_scope),
            issuer_cert_id: Some(parent_cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    assert!(verify_cert_attenuation(
        &CapabilityPolicy::operator_full(),
        false,
        Some(&parent_cert),
        &bad_child
    )
    .is_err());

    let mut escalated_secret = parent_scope.clone();
    escalated_secret.allowed_secret_scopes = vec!["secrets/prod/api".to_string()];
    let bad_child_secret = sign_cert(
        &parent_kp,
        ShortLivedCert {
            cert_id: "child-bad-secret".to_string(),
            actor_id: child_kp.actor_id.clone(),
            issuer_id: parent_kp.actor_id.clone(),
            not_before: now,
            not_after: now + 300,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: child_kp.public_key_b64.clone(),
            scope: Some(escalated_secret),
            issuer_cert_id: Some(parent_cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    assert!(verify_cert_attenuation(
        &CapabilityPolicy::operator_full(),
        false,
        Some(&parent_cert),
        &bad_child_secret
    )
    .is_err());

    let mut escalated_manage = parent_scope.clone();
    escalated_manage.can_manage_scopes = true;
    let bad_child_manage = sign_cert(
        &parent_kp,
        ShortLivedCert {
            cert_id: "child-bad-manage".to_string(),
            actor_id: child_kp.actor_id.clone(),
            issuer_id: parent_kp.actor_id.clone(),
            not_before: now,
            not_after: now + 300,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: child_kp.public_key_b64.clone(),
            scope: Some(escalated_manage),
            issuer_cert_id: Some(parent_cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    assert!(verify_cert_attenuation(
        &CapabilityPolicy::operator_full(),
        false,
        Some(&parent_cert),
        &bad_child_manage
    )
    .is_err());

    let mut valid_child_scope = parent_scope;
    valid_child_scope.can_issue_certs = false;
    valid_child_scope.allowed_secret_scopes = vec![];
    let good_child = sign_cert(
        &parent_kp,
        ShortLivedCert {
            cert_id: "child-good".to_string(),
            actor_id: child_kp.actor_id,
            issuer_id: parent_kp.actor_id.clone(),
            not_before: now,
            not_after: now + 300,
            allowed_nodes: vec!["*".to_string()],
            subject_public_key_b64: child_kp.public_key_b64,
            scope: Some(valid_child_scope),
            issuer_cert_id: Some(parent_cert.cert_id.clone()),
            issuer_signature: None,
        },
    )
    .unwrap();
    verify_cert_attenuation(
        &CapabilityPolicy::operator_full(),
        false,
        Some(&parent_cert),
        &good_child,
    )
    .unwrap();

    let intersected = intersect_capability_policies(&org.baseline, &merged);
    assert!(intersected.attenuates_from(&org.baseline));
    assert!(intersected.attenuates_from(&merged));
}

#[test]
fn separation_of_duties_cosign_for_scope_management_and_dek_rotation() {
    let unprivileged = CapabilityPolicy::default();
    let scope_admin = CapabilityPolicy {
        can_manage_scopes: true,
        ..CapabilityPolicy::default()
    };
    let dek_admin = CapabilityPolicy {
        can_rotate_deks: true,
        ..CapabilityPolicy::default()
    };

    assert!(authorize_scope_management("agent", &unprivileged, None).is_err());
    assert!(
        authorize_scope_management("agent", &unprivileged, Some(("agent", &scope_admin))).is_err()
    );
    assert!(
        authorize_scope_management("agent", &unprivileged, Some(("admin", &scope_admin))).is_ok()
    );

    assert!(authorize_dek_rotation("agent", &unprivileged, None).is_err());
    assert!(authorize_dek_rotation("agent", &unprivileged, Some(("agent", &dek_admin))).is_err());
    assert!(authorize_dek_rotation("agent", &unprivileged, Some(("rotator", &dek_admin))).is_ok());
}

#[test]
fn body_only_and_opaque_scope_envelopes_bind_merkle_and_verify_with_zero_keys() {
    let alice = ActorKeyPair::generate("alice").unwrap();
    let mut keys = KeyRegistry::default();
    keys.keys.insert(alice.actor_id.clone(), alice.public_only());

    let dek = ScopeDek::generate().unwrap();
    let wrong_dek = ScopeDek::generate().unwrap();
    let ws_id = "ket-ws-v1:test-workspace";

    let plain = sample_code_node(
        "fn_billing_margin",
        "billing",
        "computeMargin",
        "export function computeMargin(x: number): number { return x * 0.421337; }",
    );
    let body_only = encrypt_body_only_node(
        &plain,
        &dek,
        ws_id,
        "p_1",
        "code/billing",
        1,
        &alice,
        1_770_000_000,
    )
    .unwrap();
    assert_eq!(body_only.confidentiality_mode(), ConfidentialityMode::BodyOnly);
    assert_eq!(body_only.contract, plain.contract);
    assert!(!body_only.body.contains("0.421337"));
    verify_confidential_node_envelope(&body_only, Some(ws_id), &keys).unwrap();

    let decrypted =
        decrypt_body_only_node(&body_only, &dek, ws_id, Some(&alice.public_only())).unwrap();
    assert_eq!(decrypted.body, plain.body);
    assert_eq!(decrypted.confidentiality, None);
    assert!(
        decrypt_body_only_node(&body_only, &wrong_dek, ws_id, Some(&alice.public_only())).is_err()
    );

    let mut tampered_contract = body_only.clone();
    tampered_contract.contract.signature =
        "export function computeMargin(x: string): string".into();
    assert!(verify_confidential_node_envelope(&tampered_contract, Some(ws_id), &keys).is_err());
    assert_ne!(
        SemanticGraph::new(vec![body_only]).merkle_root_hex(),
        SemanticGraph::new(vec![tampered_contract]).merkle_root_hex()
    );

    let stealth_plain = sample_code_node(
        "fn_stealth_kernel",
        "stealth_algo",
        "secretKernel",
        "export function secretKernel(x: number): number { return x ^ 0xdeadbeef; }",
    );
    let opaque = encrypt_opaque_node(
        &stealth_plain,
        None,
        &dek,
        ws_id,
        "p_2",
        "code/stealth",
        1,
        &alice,
        1_770_000_001,
    )
    .unwrap();
    assert_eq!(
        opaque.confidentiality_mode(),
        ConfidentialityMode::OpaqueScope
    );
    assert_eq!(opaque.module, OPAQUE_SCOPE_MODULE);
    assert_eq!(opaque.language, OPAQUE_SCOPE_LANGUAGE);
    assert!(opaque.file_path.is_none());
    assert!(!opaque.name.contains("secretKernel"));
    assert!(!opaque.contract.signature.contains("secretKernel"));
    assert!(!opaque.body.contains("deadbeef"));

    verify_confidential_node_envelope(&opaque, Some(ws_id), &keys).unwrap();

    let restored =
        decrypt_opaque_node(&opaque, &dek, ws_id, Some(&alice.public_only())).unwrap();
    assert_eq!(restored.id, "fn_stealth_kernel");
    assert_eq!(restored.module, "stealth_algo");
    assert_eq!(restored.name, "secretKernel");
    assert_eq!(restored.file_path.as_deref(), Some("stealth_algo.ts"));
    assert_eq!(restored.body, stealth_plain.body);
    assert!(decrypt_opaque_node(&opaque, &wrong_dek, ws_id, Some(&alice.public_only())).is_err());
}
