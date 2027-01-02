//! Server-side plan-bound authorization, redaction, and concurrency tests for
//! destructive `ket-server` administrative operations (#434).

use ket_crypto::{
    ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, CertScope, KeyRegistry,
    KeyringManifest, LmsReleaseKeyPair, OrgCapabilityPolicy, ReleaseTrustRoot,
    RepoCapabilityOverride, SignedCrl,
};
use ket_lang::sha512_hex;
use ket_server::{
    open_metadata_store_from_url, Ed25519OidcSigner, KetServerConfig, KetServerHandle,
    LocalFsObjectStore, LocalJsonMetadataStore, MetadataStore, OidcIssueRequest, OidcIssueResponse,
    OidcProviderConfig, OidcProviderKind, RepoRetentionQuotaOverride, RetentionQuotaPolicy,
    RevokeCertRequest, ServerGcRequest, StaticJwksProvider, StorageError,
};
use ket_workspace::remote::build_remote_http_agent;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;

fn start_server(use_sqlite: bool, admin_token: &str) -> (tempfile::TempDir, KetServerHandle) {
    let dir = tempdir().unwrap();
    let cfg = if use_sqlite {
        let db_url = format!("sqlite://{}", dir.path().join("meta.sqlite").display());
        let ca_key = ActorKeyPair::generate("ket-plan-test-ca").unwrap();
        KetServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ca_id: ca_key.actor_id.clone(),
            admin_token: admin_token.to_string(),
            object_store: Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap()),
            metadata_store: open_metadata_store_from_url(&db_url).unwrap(),
            ca_keys: ca_key,
            oidc_providers: vec![],
            telemetry: ket_core::TelemetryCollector::new("ket-server-plan-sqlite-test"),
            tls: None,
            worker_threads: Some(4),
            max_blocking_tasks: Some(32),
            mcp_session_ttl_secs: 3600,
            max_mcp_sessions: 64,
        }
    } else {
        KetServerConfig::local(dir.path(), "127.0.0.1:0", admin_token).unwrap()
    };
    let handle = KetServerHandle::start(cfg).unwrap();
    (dir, handle)
}

fn setup_repo_fixture(handle: &KetServerHandle) -> (ActorKeyPair, ActorEncryptionKeyPair) {
    let dev = ActorKeyPair::generate("alice").unwrap();
    let dev_enc = ActorEncryptionKeyPair::generate_bound(&dev).unwrap();
    handle
        .manager
        .create_or_update_org(
            "acme",
            "Acme Corp",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    handle
        .manager
        .create_repo("acme", "app", RepoCapabilityOverride::default())
        .unwrap();
    handle
        .manager
        .enroll_repo_actor(
            "acme",
            "app",
            "alice",
            &dev.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    (dev, dev_enc)
}

fn build_signed_keyring(
    dev: &ActorKeyPair,
    dev_enc: &ActorEncryptionKeyPair,
    scope_id: &str,
) -> Vec<u8> {
    let mut reg = KeyRegistry::default();
    reg.register_public_key(&dev.actor_id, &dev.public_key_b64);
    let mut keyring = KeyringManifest::new("ket-tenant-v1:acme/app", 1_900_000_000);
    keyring
        .register_encryption_key(&dev_enc.public_only(), &dev.public_only())
        .unwrap();
    keyring
        .create_or_rotate_scope(
            scope_id,
            std::slice::from_ref(&dev.actor_id),
            vec![],
            &dev.actor_id,
            1_900_000_000,
            &reg,
        )
        .unwrap();
    keyring.sign(dev).unwrap();
    serde_json::to_vec(&keyring).unwrap()
}

#[test]
fn server_gc_plan_preview_confirmation_and_stale_rejection() {
    let admin_token = "ket_admin_plan_gc_secret_98765";
    let (_dir, mut handle) = start_server(false, admin_token);
    let (dev, dev_enc) = setup_repo_fixture(&handle);

    let keyring_bytes = build_signed_keyring(&dev, &dev_enc, "secrets/billing");
    handle
        .manager
        .objects
        .put_object("acme/app", "keyring.json", &keyring_bytes)
        .unwrap();
    let orphan_bytes = vec![0xA5u8; 1024];
    let orphan_key = format!("chunk-{}.bin", sha512_hex(&orphan_bytes));
    handle
        .manager
        .objects
        .put_object("acme/app", &orphan_key, &orphan_bytes)
        .unwrap();

    let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
    let gc_url = format!("{}/v1/repos/acme/app/gc", handle.addr);

    let mut dry1 = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: true,
            grace_secs: Some(0),
            shred_scopes: vec!["secrets/billing".to_string()],
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(dry1.status().as_u16(), 200);
    let dry1_json: Value = dry1.body_mut().read_json().unwrap();
    let plan1 = dry1_json["planId"].as_str().unwrap().to_string();
    assert!(plan1.starts_with("plan:"));

    let mut dry2 = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: true,
            grace_secs: Some(0),
            shred_scopes: vec!["secrets/billing".to_string()],
            now_unix: Some(dry1_json["evaluatedAtUnix"].as_u64().unwrap() + 10),
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(dry2.status().as_u16(), 200);
    let dry2_json: Value = dry2.body_mut().read_json().unwrap();
    assert_eq!(dry2_json["planId"].as_str().unwrap(), plan1);

    let both_flags = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: true,
            grace_secs: Some(0),
            plan_id: Some(plan1.clone()),
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(both_flags.status().as_u16(), 400);

    let mut unconfirmed = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: false,
            grace_secs: Some(0),
            shred_scopes: vec!["secrets/billing".to_string()],
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(unconfirmed.status().as_u16(), 428);
    let unconfirmed_json: Value = unconfirmed.body_mut().read_json().unwrap();
    assert_eq!(unconfirmed_json["code"], "E_CONFIRMATION_REQUIRED");
    assert_eq!(unconfirmed_json["details"]["planId"], plan1);
    assert!(handle.manager.objects.has_object("acme/app", &orphan_key).unwrap());

    let extra_orphan = vec![0x5Au8; 512];
    let extra_key = format!("chunk-{}.bin", sha512_hex(&extra_orphan));
    handle
        .manager
        .objects
        .put_object("acme/app", &extra_key, &extra_orphan)
        .unwrap();

    let mut stale = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: false,
            grace_secs: Some(0),
            shred_scopes: vec!["secrets/billing".to_string()],
            plan_id: Some(plan1.clone()),
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(stale.status().as_u16(), 409);
    let stale_json: Value = stale.body_mut().read_json().unwrap();
    assert_eq!(stale_json["code"], "E_STALE_PLAN");
    assert_eq!(stale_json["details"]["suppliedPlanId"], plan1);
    let fresh_plan = stale_json["details"]["currentPlanId"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(fresh_plan, plan1);
    assert!(handle.manager.objects.has_object("acme/app", &orphan_key).unwrap());
    let kr_raw = handle
        .manager
        .objects
        .get_object("acme/app", "keyring.json")
        .unwrap()
        .unwrap();
    let kr: KeyringManifest = serde_json::from_slice(&kr_raw).unwrap();
    assert!(!kr.is_scope_shredded("secrets/billing"));

    let mut applied = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: false,
            grace_secs: Some(0),
            shred_scopes: vec!["secrets/billing".to_string()],
            shred_reason: Some("approved shred".to_string()),
            plan_id: Some(fresh_plan.clone()),
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(applied.status().as_u16(), 200);
    let applied_json: Value = applied.body_mut().read_json().unwrap();
    assert_eq!(applied_json["planId"], fresh_plan);
    assert_eq!(applied_json["sweptObjects"], 2);
    assert_eq!(applied_json["shreddedScopes"][0]["scopeId"], "secrets/billing");

    let mut replay = agent
        .post(&gc_url)
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: false,
            grace_secs: Some(0),
            shred_scopes: vec!["secrets/billing".to_string()],
            plan_id: Some(fresh_plan),
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(replay.status().as_u16(), 409);
    let replay_json: Value = replay.body_mut().read_json().unwrap();
    assert_eq!(replay_json["code"], "E_STALE_PLAN");

    handle.stop();
}

#[test]
fn server_admin_revocations_plan_bound_and_redacted() {
    let admin_token = "ket_admin_revocations_secret_54321";
    let (_dir, mut handle) = start_server(true, admin_token);
    let (_dev, _enc) = setup_repo_fixture(&handle);
    let issued = handle
        .manager
        .issue_tenant_token_with_options("acme", "app", "alice", true, false, 3600)
        .unwrap();
    let lms = LmsReleaseKeyPair::generate("root-2026").unwrap();
    let trust_root =
        ReleaseTrustRoot::active_from_public(&lms.public, 1_700_000_000, None).unwrap();
    handle
        .manager
        .pin_release_trust_root("acme", "app", trust_root)
        .unwrap();

    let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));

    let mut tok_preview_id = agent
        .delete(&format!(
            "{}/v1/repos/acme/app/tokens/{}?dryRun=true",
            handle.addr, issued.token_id
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(tok_preview_id.status().as_u16(), 200);
    let tok_preview_id_json: Value = tok_preview_id.body_mut().read_json().unwrap();

    let mut tok_preview_val = agent
        .post(&format!("{}/v1/repos/acme/app/tokens/revoke", handle.addr))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "token": issued.token, "dryRun": true }))
        .unwrap();
    assert_eq!(tok_preview_val.status().as_u16(), 200);
    let tok_preview_val_text = tok_preview_val.body_mut().read_to_string().unwrap();
    assert!(
        !tok_preview_val_text.contains(&issued.token),
        "raw bearer token must never appear in dry-run preview"
    );
    let tok_preview_val_json: Value = serde_json::from_str(&tok_preview_val_text).unwrap();
    assert_eq!(tok_preview_id_json["planId"], tok_preview_val_json["planId"]);
    let stale_tok_plan = tok_preview_id_json["planId"].as_str().unwrap().to_string();

    let mut actor_preview = agent
        .delete(&format!(
            "{}/v1/repos/acme/app/actors/alice?dryRun=true",
            handle.addr
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(actor_preview.status().as_u16(), 200);
    let actor_preview_json: Value = actor_preview.body_mut().read_json().unwrap();
    assert_eq!(actor_preview_json["activeTokenCount"], 1);
    let stale_actor_plan = actor_preview_json["planId"].as_str().unwrap().to_string();

    let mut root_preview = agent
        .post(&format!(
            "{}/v1/repos/acme/app/release-roots/root-2026/revoke",
            handle.addr
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "dryRun": true }))
        .unwrap();
    assert_eq!(root_preview.status().as_u16(), 200);
    let root_preview_json: Value = root_preview.body_mut().read_json().unwrap();
    let stale_root_plan = root_preview_json["planId"].as_str().unwrap().to_string();

    handle
        .manager
        .create_or_update_org(
            "acme",
            "Acme Corp",
            OrgCapabilityPolicy::new(
                "acme",
                CapabilityPolicy {
                    can_sync_remote: true,
                    ..CapabilityPolicy::default()
                },
            ),
        )
        .unwrap();

    let mut stale_tok_resp = agent
        .post(&format!("{}/v1/repos/acme/app/tokens/revoke", handle.addr))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "token": issued.token, "planId": stale_tok_plan }))
        .unwrap();
    assert_eq!(stale_tok_resp.status().as_u16(), 409);
    let stale_tok_text = stale_tok_resp.body_mut().read_to_string().unwrap();
    assert!(!stale_tok_text.contains(&issued.token));
    let stale_tok_json: Value = serde_json::from_str(&stale_tok_text).unwrap();
    assert_eq!(stale_tok_json["code"], "E_STALE_PLAN");
    let fresh_tok_plan = stale_tok_json["details"]["currentPlanId"]
        .as_str()
        .unwrap()
        .to_string();

    let mut stale_actor_resp = agent
        .delete(&format!(
            "{}/v1/repos/acme/app/actors/alice?planId={stale_actor_plan}",
            handle.addr
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(stale_actor_resp.status().as_u16(), 409);
    let stale_actor_json: Value = stale_actor_resp.body_mut().read_json().unwrap();
    assert_eq!(stale_actor_json["code"], "E_STALE_PLAN");

    let mut stale_root_resp = agent
        .post(&format!(
            "{}/v1/repos/acme/app/release-roots/root-2026/revoke",
            handle.addr
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "planId": stale_root_plan }))
        .unwrap();
    assert_eq!(stale_root_resp.status().as_u16(), 409);
    let stale_root_json: Value = stale_root_resp.body_mut().read_json().unwrap();
    assert_eq!(stale_root_json["code"], "E_STALE_PLAN");

    let mut ok_tok = agent
        .delete(&format!(
            "{}/v1/repos/acme/app/tokens/{}?planId={fresh_tok_plan}",
            handle.addr, issued.token_id
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(ok_tok.status().as_u16(), 200);
    let ok_tok_json: Value = ok_tok.body_mut().read_json().unwrap();
    assert_eq!(ok_tok_json["revoked"], true);
    assert_eq!(ok_tok_json["planId"], fresh_tok_plan);

    let mut replay_tok = agent
        .delete(&format!(
            "{}/v1/repos/acme/app/tokens/{}?planId={fresh_tok_plan}",
            handle.addr, issued.token_id
        ))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(replay_tok.status().as_u16(), 409);
    let replay_tok_json: Value = replay_tok.body_mut().read_json().unwrap();
    assert_eq!(replay_tok_json["code"], "E_STALE_PLAN");

    handle.stop();
}

fn assert_concurrent_single_winner(use_sqlite: bool) {
    const WORKERS: usize = 6;
    let admin_token = "ket_admin_concurrency_token_777";
    let (_dir, mut handle) = start_server(use_sqlite, admin_token);
    let (dev, dev_enc) = setup_repo_fixture(&handle);
    let issued = handle
        .manager
        .issue_tenant_token_with_options("acme", "app", "alice", true, false, 3600)
        .unwrap();
    let lms = LmsReleaseKeyPair::generate("root-concurrent").unwrap();
    let trust_root =
        ReleaseTrustRoot::active_from_public(&lms.public, 1_700_000_000, None).unwrap();
    handle
        .manager
        .pin_release_trust_root("acme", "app", trust_root)
        .unwrap();
    let keyring_bytes = build_signed_keyring(&dev, &dev_enc, "secrets/concurrent");
    handle
        .manager
        .objects
        .put_object("acme/app", "keyring.json", &keyring_bytes)
        .unwrap();

    let token_plan = handle
        .manager
        .preview_revoke_tenant_token("acme", "app", &issued.token_id)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut joins = Vec::new();
    for _ in 0..WORKERS {
        let b = barrier.clone();
        let url = format!(
            "{}/v1/repos/acme/app/tokens/{}?planId={token_plan}",
            handle.addr, issued.token_id
        );
        let auth = format!("Bearer {admin_token}");
        joins.push(thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = agent.delete(&url).header("Authorization", &auth).call().unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let results: Vec<(u16, Value)> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        WORKERS - 1
    );

    let root_plan = handle
        .manager
        .preview_revoke_release_trust_root("acme", "app", "root-concurrent")
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut joins = Vec::new();
    for _ in 0..WORKERS {
        let b = barrier.clone();
        let url = format!(
            "{}/v1/repos/acme/app/release-roots/root-concurrent/revoke",
            handle.addr
        );
        let auth = format!("Bearer {admin_token}");
        let pid = root_plan.clone();
        joins.push(thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = agent
                .post(&url)
                .header("Authorization", &auth)
                .send_json(json!({ "planId": pid }))
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let results: Vec<(u16, Value)> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        WORKERS - 1
    );

    let actor_plan = handle
        .manager
        .preview_revoke_repo_actor("acme", "app", "alice")
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut joins = Vec::new();
    for _ in 0..WORKERS {
        let b = barrier.clone();
        let url = format!(
            "{}/v1/repos/acme/app/actors/alice?planId={actor_plan}",
            handle.addr
        );
        let auth = format!("Bearer {admin_token}");
        joins.push(thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = agent.delete(&url).header("Authorization", &auth).call().unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let results: Vec<(u16, Value)> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        WORKERS - 1
    );

    let gc_plan = handle
        .manager
        .run_repo_gc(
            "acme",
            "app",
            &ServerGcRequest {
                dry_run: true,
                grace_secs: Some(0),
                shred_scopes: vec!["secrets/concurrent".to_string()],
                ..ServerGcRequest::default()
            },
        )
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(WORKERS));
    let mut joins = Vec::new();
    for _ in 0..WORKERS {
        let b = barrier.clone();
        let url = format!("{}/v1/repos/acme/app/gc", handle.addr);
        let auth = format!("Bearer {admin_token}");
        let pid = gc_plan.clone();
        joins.push(thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = agent
                .post(&url)
                .header("Authorization", &auth)
                .send_json(ServerGcRequest {
                    dry_run: false,
                    grace_secs: Some(0),
                    shred_scopes: vec!["secrets/concurrent".to_string()],
                    plan_id: Some(pid),
                    ..ServerGcRequest::default()
                })
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let results: Vec<(u16, Value)> = joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        WORKERS - 1
    );

    let bob = ActorKeyPair::generate("bob").unwrap();
    for round in 0..10u64 {
        let actor_name = format!("racer-{round}");
        handle
            .manager
            .enroll_repo_actor(
                "acme",
                "app",
                &actor_name,
                &bob.public_key_b64,
                Some(CapabilityPolicy::operator_full()),
            )
            .unwrap();
        let plan = handle
            .manager
            .preview_revoke_repo_actor("acme", "app", &actor_name)
            .unwrap()
            .plan_id;
        let b = Arc::new(Barrier::new(2));
        let b1 = b.clone();
        let b2 = b;
        let revoke_url = format!(
            "{}/v1/repos/acme/app/actors/{actor_name}?planId={plan}",
            handle.addr
        );
        let policy_url = format!("{}/v1/repos/acme/app/policy", handle.addr);
        let auth = format!("Bearer {admin_token}");
        let auth2 = auth.clone();
        let t_revoke = thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b1.wait();
            let mut resp = agent
                .delete(&revoke_url)
                .header("Authorization", &auth)
                .call()
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        });
        let t_mutate = thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b2.wait();
            let mut resp = agent
                .put(&policy_url)
                .header("Authorization", &auth2)
                .send_json(RepoCapabilityOverride {
                    require_approval: Some(round % 2 == 0),
                    ..RepoCapabilityOverride::default()
                })
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            let _: Value = resp.body_mut().read_json().unwrap();
        });
        let (revoke_status, revoke_body) = t_revoke.join().unwrap();
        t_mutate.join().unwrap();
        let repo_after = handle.manager.metadata.get_repo("acme", "app").unwrap().unwrap();
        if revoke_status == 200 {
            assert!(!repo_after.enrolled_keys.contains_key(&actor_name));
        } else {
            assert_eq!(revoke_status, 409);
            assert_eq!(revoke_body["code"], "E_STALE_PLAN");
            assert!(repo_after.enrolled_keys.contains_key(&actor_name));
        }
    }

    handle.stop();
}

#[test]
fn concurrent_server_plan_execution_allows_exactly_one_winner_json_store() {
    assert_concurrent_single_winner(false);
}

#[test]
fn concurrent_server_plan_execution_allows_exactly_one_winner_sqlite_store() {
    assert_concurrent_single_winner(true);
}

#[test]
fn two_uncoordinated_sqlite_replicas_reject_stale_plans_atomically() {
    let dir = tempdir().unwrap();
    let admin_token = "ket_admin_two_replica_secret_888";
    let db_url = format!("sqlite://{}", dir.path().join("shared.sqlite").display());
    let ca_key = ActorKeyPair::generate("ket-replica-ca").unwrap();
    let make_replica = |name: &str| {
        KetServerHandle::start(KetServerConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            ca_id: ca_key.actor_id.clone(),
            admin_token: admin_token.to_string(),
            object_store: Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap()),
            metadata_store: open_metadata_store_from_url(&db_url).unwrap(),
            ca_keys: ca_key.clone(),
            oidc_providers: vec![],
            telemetry: ket_core::TelemetryCollector::new(name),
            tls: None,
            worker_threads: Some(2),
            max_blocking_tasks: Some(16),
            mcp_session_ttl_secs: 3600,
            max_mcp_sessions: 64,
        })
        .unwrap()
    };
    let mut srv_a = make_replica("replica-a");
    let mut srv_b = make_replica("replica-b");
    let (dev, dev_enc) = setup_repo_fixture(&srv_a);
    let issued = srv_a
        .manager
        .issue_tenant_token_with_options("acme", "app", "alice", true, false, 3600)
        .unwrap();
    let keyring_bytes = build_signed_keyring(&dev, &dev_enc, "secrets/replica-shred");
    srv_a
        .manager
        .objects
        .put_object("acme/app", "keyring.json", &keyring_bytes)
        .unwrap();

    let gc_plan = srv_a
        .manager
        .run_repo_gc(
            "acme",
            "app",
            &ServerGcRequest {
                dry_run: true,
                grace_secs: Some(0),
                shred_scopes: vec!["secrets/replica-shred".to_string()],
                ..ServerGcRequest::default()
            },
        )
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let mut gc_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let pid = gc_plan.clone();
        let auth = format!("Bearer {admin_token}");
        gc_joins.push(thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = agent
                .post(&format!("{addr}/v1/repos/acme/app/gc"))
                .header("Authorization", &auth)
                .send_json(ServerGcRequest {
                    dry_run: false,
                    grace_secs: Some(0),
                    shred_scopes: vec!["secrets/replica-shred".to_string()],
                    plan_id: Some(pid),
                    ..ServerGcRequest::default()
                })
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let gc_results: Vec<(u16, Value)> = gc_joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(gc_results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        gc_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );

    let tok_plan = srv_a
        .manager
        .preview_revoke_tenant_token("acme", "app", &issued.token_id)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let mut tok_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let url = format!(
            "{addr}/v1/repos/acme/app/tokens/{}?planId={tok_plan}",
            issued.token_id
        );
        let auth = format!("Bearer {admin_token}");
        tok_joins.push(thread::spawn(move || {
            let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = agent.delete(&url).header("Authorization", &auth).call().unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let tok_results: Vec<(u16, Value)> = tok_joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(tok_results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        tok_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );

    srv_a.stop();
    srv_b.stop();
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn make_okta_idp_and_provider() -> (Ed25519OidcSigner, OidcProviderConfig) {
    let idp = Ed25519OidcSigner::generate("plan-oidc-k1").unwrap();
    let provider = OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "acme-okta".to_string(),
        kind: OidcProviderKind::OktaSso,
        issuer: "https://acme.okta.com/oauth2/default".to_string(),
        audience: "ket-server".to_string(),
        default_org: "acme".to_string(),
        default_policy_ceiling: CapabilityPolicy::operator_full(),
        default_require_approval: false,
        allowed_repos: vec!["acme/app".to_string()],
        allowed_repository_owner_ids: vec![],
        repo_id_bindings: BTreeMap::new(),
        claim_rules: vec![],
        clock_skew_secs: 30,
        jwks_provider: Arc::new(StaticJwksProvider::new(idp.jwks())),
    };
    (idp, provider)
}

#[test]
fn org_and_repo_policy_and_retention_plan_preview_revalidation_and_stale_rejection() {
    let admin_token = "ket_admin_policy_plan_secret_488";
    let (_dir, mut handle) = start_server(true, admin_token);
    let _ = setup_repo_fixture(&handle);
    let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
    let auth = format!("Bearer {admin_token}");

    let initial_org = handle.manager.metadata.get_org("acme").unwrap().unwrap();
    assert_eq!(initial_org.version, 1);

    let mut proposed_org_policy =
        OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    proposed_org_policy.max_cert_ttl_secs = 900;
    let org_policy_url = format!("{}/v1/orgs/acme/policy", handle.addr);

    let mut org_pol_dry1 = agent
        .put(&format!("{org_policy_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&proposed_org_policy)
        .unwrap();
    assert_eq!(org_pol_dry1.status().as_u16(), 200);
    let org_pol_dry1_json: Value = org_pol_dry1.body_mut().read_json().unwrap();
    let org_pol_plan = org_pol_dry1_json["planId"].as_str().unwrap().to_string();
    assert!(org_pol_plan.starts_with("plan:"));
    assert_eq!(org_pol_dry1_json["dryRun"], true);
    assert_eq!(org_pol_dry1_json["orgVersion"], 1);
    assert_eq!(org_pol_dry1_json["affectedRepoCount"], 1);
    assert_eq!(
        handle.manager.metadata.get_org("acme").unwrap().unwrap().version,
        1
    );

    let mut org_pol_dry2 = agent
        .put(&format!("{org_policy_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&proposed_org_policy)
        .unwrap();
    assert_eq!(org_pol_dry2.status().as_u16(), 200);
    assert_eq!(
        org_pol_dry2.body_mut().read_json::<Value>().unwrap()["planId"],
        org_pol_plan
    );

    let both_flags = agent
        .put(&format!("{org_policy_url}?dryRun=true&planId={org_pol_plan}"))
        .header("Authorization", &auth)
        .send_json(&proposed_org_policy)
        .unwrap();
    assert_eq!(both_flags.status().as_u16(), 400);

    let mut altered_org_policy = proposed_org_policy.clone();
    altered_org_policy.max_cert_ttl_secs = 600;
    let mut wrong_payload = agent
        .put(&format!("{org_policy_url}?planId={org_pol_plan}"))
        .header("Authorization", &auth)
        .send_json(&altered_org_policy)
        .unwrap();
    assert_eq!(wrong_payload.status().as_u16(), 409);
    let wrong_payload_json: Value = wrong_payload.body_mut().read_json().unwrap();
    assert_eq!(wrong_payload_json["code"], "E_STALE_PLAN");
    assert_eq!(wrong_payload_json["details"]["suppliedPlanId"], org_pol_plan);

    let mut org_pol_applied = agent
        .put(&format!("{org_policy_url}?planId={org_pol_plan}"))
        .header("Authorization", &auth)
        .send_json(&proposed_org_policy)
        .unwrap();
    assert_eq!(org_pol_applied.status().as_u16(), 200);
    let org_pol_applied_json: Value = org_pol_applied.body_mut().read_json().unwrap();
    assert_eq!(org_pol_applied_json["version"], 2);
    assert_eq!(org_pol_applied_json["planId"], org_pol_plan);

    let mut org_pol_replay = agent
        .put(&format!("{org_policy_url}?planId={org_pol_plan}"))
        .header("Authorization", &auth)
        .send_json(&proposed_org_policy)
        .unwrap();
    assert_eq!(org_pol_replay.status().as_u16(), 409);
    assert_eq!(
        org_pol_replay.body_mut().read_json::<Value>().unwrap()["code"],
        "E_STALE_PLAN"
    );

    let repo_policy_url = format!("{}/v1/repos/acme/app/policy", handle.addr);
    let repo_override = RepoCapabilityOverride {
        can_sync_remote: Some(true),
        require_approval: Some(true),
        ..RepoCapabilityOverride::default()
    };
    let mut repo_pol_dry = agent
        .put(&format!("{repo_policy_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&repo_override)
        .unwrap();
    assert_eq!(repo_pol_dry.status().as_u16(), 200);
    let repo_pol_dry_json: Value = repo_pol_dry.body_mut().read_json().unwrap();
    let repo_pol_plan = repo_pol_dry_json["planId"].as_str().unwrap().to_string();
    assert_eq!(repo_pol_dry_json["orgVersion"], 2);

    let mut tightened_baseline = CapabilityPolicy::operator_full();
    tightened_baseline.can_sync_remote = false;
    let tightened_org_policy = OrgCapabilityPolicy::new("acme", tightened_baseline);
    let tighten_resp = agent
        .put(&org_policy_url)
        .header("Authorization", &auth)
        .send_json(&tightened_org_policy)
        .unwrap();
    assert_eq!(tighten_resp.status().as_u16(), 200);

    let mut repo_pol_revalidated = agent
        .put(&format!("{repo_policy_url}?planId={repo_pol_plan}"))
        .header("Authorization", &auth)
        .send_json(&repo_override)
        .unwrap();
    assert_eq!(repo_pol_revalidated.status().as_u16(), 403);
    let reval_json: Value = repo_pol_revalidated.body_mut().read_json().unwrap();
    assert_ne!(reval_json["code"], "E_STALE_PLAN");
    assert_eq!(
        handle
            .manager
            .metadata
            .get_repo("acme", "app")
            .unwrap()
            .unwrap()
            .repo_override
            .can_sync_remote,
        None
    );

    let compatible_repo_override = RepoCapabilityOverride {
        require_approval: Some(true),
        ..RepoCapabilityOverride::default()
    };
    let mut repo_pol_dry_ok = agent
        .put(&format!("{repo_policy_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&compatible_repo_override)
        .unwrap();
    assert_eq!(repo_pol_dry_ok.status().as_u16(), 200);
    let repo_pol_plan_ok = repo_pol_dry_ok.body_mut().read_json::<Value>().unwrap()["planId"]
        .as_str()
        .unwrap()
        .to_string();

    let org_ret_policy = RetentionQuotaPolicy {
        max_storage_bytes: Some(10_000),
        gc_grace_secs: 600,
        ..RetentionQuotaPolicy::default()
    };
    let org_ret_url = format!("{}/v1/orgs/acme/retention", handle.addr);
    let mut org_ret_dry = agent
        .put(&format!("{org_ret_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&org_ret_policy)
        .unwrap();
    assert_eq!(org_ret_dry.status().as_u16(), 200);
    let org_ret_dry_json: Value = org_ret_dry.body_mut().read_json().unwrap();
    let org_ret_plan = org_ret_dry_json["planId"].as_str().unwrap().to_string();
    assert_eq!(org_ret_dry_json["orgVersion"], 3);

    let mut org_ret_apply = agent
        .put(&format!("{org_ret_url}?planId={org_ret_plan}"))
        .header("Authorization", &auth)
        .send_json(&org_ret_policy)
        .unwrap();
    assert_eq!(org_ret_apply.status().as_u16(), 200);
    let org_ret_apply_json: Value = org_ret_apply.body_mut().read_json().unwrap();
    assert_eq!(org_ret_apply_json["version"], 4);
    assert_eq!(org_ret_apply_json["planId"], org_ret_plan);

    let mut repo_pol_stale_after_org = agent
        .put(&format!("{repo_policy_url}?planId={repo_pol_plan_ok}"))
        .header("Authorization", &auth)
        .send_json(&compatible_repo_override)
        .unwrap();
    assert_eq!(repo_pol_stale_after_org.status().as_u16(), 409);
    assert_eq!(
        repo_pol_stale_after_org
            .body_mut()
            .read_json::<Value>()
            .unwrap()["code"],
        "E_STALE_PLAN"
    );

    let repo_ret_url = format!("{}/v1/repos/acme/app/retention", handle.addr);
    let repo_ret_override = RepoRetentionQuotaOverride {
        max_storage_bytes: Some(8_000),
        gc_grace_secs: Some(300),
        ..RepoRetentionQuotaOverride::default()
    };
    let mut repo_ret_dry = agent
        .put(&format!("{repo_ret_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&repo_ret_override)
        .unwrap();
    assert_eq!(repo_ret_dry.status().as_u16(), 200);
    let repo_ret_plan = repo_ret_dry.body_mut().read_json::<Value>().unwrap()["planId"]
        .as_str()
        .unwrap()
        .to_string();

    let mut tighter_org_ret = org_ret_policy;
    tighter_org_ret.max_storage_bytes = Some(4_000);
    assert_eq!(
        agent
            .put(&org_ret_url)
            .header("Authorization", &auth)
            .send_json(&tighter_org_ret)
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let repo_ret_escalated = agent
        .put(&format!("{repo_ret_url}?planId={repo_ret_plan}"))
        .header("Authorization", &auth)
        .send_json(&repo_ret_override)
        .unwrap();
    assert_eq!(repo_ret_escalated.status().as_u16(), 403);

    let valid_repo_ret = RepoRetentionQuotaOverride {
        max_storage_bytes: Some(3_000),
        gc_grace_secs: Some(120),
        ..RepoRetentionQuotaOverride::default()
    };
    let mut valid_repo_ret_dry = agent
        .put(&format!("{repo_ret_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(&valid_repo_ret)
        .unwrap();
    assert_eq!(valid_repo_ret_dry.status().as_u16(), 200);
    let valid_repo_ret_plan = valid_repo_ret_dry
        .body_mut()
        .read_json::<Value>()
        .unwrap()["planId"]
        .as_str()
        .unwrap()
        .to_string();
    let mut valid_repo_ret_apply = agent
        .put(&format!("{repo_ret_url}?planId={valid_repo_ret_plan}"))
        .header("Authorization", &auth)
        .send_json(&valid_repo_ret)
        .unwrap();
    assert_eq!(valid_repo_ret_apply.status().as_u16(), 200);
    let valid_repo_ret_apply_json: Value = valid_repo_ret_apply.body_mut().read_json().unwrap();
    assert_eq!(valid_repo_ret_apply_json["planId"], valid_repo_ret_plan);
    assert_eq!(
        valid_repo_ret_apply_json["effectivePolicy"]["maxStorageBytes"],
        3_000
    );

    let mut repo_ret_replay = agent
        .put(&format!("{repo_ret_url}?planId={valid_repo_ret_plan}"))
        .header("Authorization", &auth)
        .send_json(&valid_repo_ret)
        .unwrap();
    assert_eq!(repo_ret_replay.status().as_u16(), 409);
    assert_eq!(
        repo_ret_replay.body_mut().read_json::<Value>().unwrap()["code"],
        "E_STALE_PLAN"
    );

    handle.stop();
}

#[test]
fn ca_revoke_plan_preview_stale_rejection_and_payload_binding() {
    let dir = tempdir().unwrap();
    let admin_token = "ket_admin_ca_plan_secret_488";
    let (idp, provider) = make_okta_idp_and_provider();
    let ca_key = ActorKeyPair::generate("ket-ca-plan-root").unwrap();
    let db_url = format!("sqlite://{}", dir.path().join("ca-plan.sqlite").display());
    let mut handle = KetServerHandle::start(KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin_token.to_string(),
        object_store: Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap()),
        metadata_store: open_metadata_store_from_url(&db_url).unwrap(),
        ca_keys: ca_key,
        oidc_providers: vec![provider],
        telemetry: ket_core::TelemetryCollector::new("ket-ca-plan-test"),
        tls: None,
        worker_threads: Some(4),
        max_blocking_tasks: Some(32),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 64,
    })
    .unwrap();
    let _ = setup_repo_fixture(&handle);

    let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
    let auth = format!("Bearer {admin_token}");
    let subject = ActorKeyPair::generate("okta:alice@acme.dev").unwrap();
    let now = unix_now_secs();
    let jwt = idp
        .sign_jwt(&json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "ket-server",
            "sub": "00u-plan-1",
            "preferred_username": "alice@acme.dev",
            "exp": now + 600,
        }))
        .unwrap();
    let mut issue_resp = agent
        .post(&format!("{}/v1/ca/issue", handle.addr))
        .send_json(OidcIssueRequest {
            id_token: jwt,
            subject_public_key_b64: subject.public_key_b64,
            org: "acme".to_string(),
            repo: "app".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                can_sync_remote: true,
                require_approval: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(issue_resp.status().as_u16(), 200);
    let issued: OidcIssueResponse = issue_resp.body_mut().read_json().unwrap();
    let revoke_url = format!("{}/v1/ca/revoke", handle.addr);

    let mut dry1 = agent
        .post(&revoke_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "certId": issued.cert.cert_id,
            "actorId": issued.cert.actor_id,
            "org": "acme",
            "reason": "compromised_runner",
            "exciseHistory": false,
            "dryRun": true,
        }))
        .unwrap();
    assert_eq!(dry1.status().as_u16(), 200);
    let dry1_json: Value = dry1.body_mut().read_json().unwrap();
    let plan1 = dry1_json["planId"].as_str().unwrap().to_string();
    assert!(plan1.starts_with("plan:"));
    assert_eq!(dry1_json["knownCertificate"], true);
    assert_eq!(dry1_json["alreadyRevoked"], false);
    assert_eq!(dry1_json["crlSequence"], issued.crl.sequence);
    assert_eq!(dry1_json["affectedRepos"], json!(["acme/app"]));
    assert_eq!(
        handle.manager.ca.current_crl().sequence,
        issued.crl.sequence
    );

    let mut dry2 = agent
        .post(&format!("{revoke_url}?dryRun=true"))
        .header("Authorization", &auth)
        .send_json(RevokeCertRequest {
            cert_id: issued.cert.cert_id.clone(),
            actor_id: Some(issued.cert.actor_id.clone()),
            reason: "compromised_runner".to_string(),
            org: Some("acme".to_string()),
            expires_at: None,
            excise_history: false,
        })
        .unwrap();
    assert_eq!(dry2.status().as_u16(), 200);
    assert_eq!(
        dry2.body_mut().read_json::<Value>().unwrap()["planId"],
        plan1
    );

    let both = agent
        .post(&revoke_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "certId": issued.cert.cert_id,
            "dryRun": true,
            "planId": plan1,
        }))
        .unwrap();
    assert_eq!(both.status().as_u16(), 400);

    let wrong_org = agent
        .post(&revoke_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "certId": issued.cert.cert_id,
            "org": "otherorg",
            "dryRun": true,
        }))
        .unwrap();
    assert_eq!(wrong_org.status().as_u16(), 400);

    let mut widened = agent
        .post(&revoke_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "certId": issued.cert.cert_id,
            "actorId": issued.cert.actor_id,
            "org": "acme",
            "reason": "compromised_runner",
            "exciseHistory": true,
            "planId": plan1,
        }))
        .unwrap();
    assert_eq!(widened.status().as_u16(), 409);
    let widened_json: Value = widened.body_mut().read_json().unwrap();
    assert_eq!(widened_json["code"], "E_STALE_PLAN");
    assert_eq!(widened_json["details"]["suppliedPlanId"], plan1);
    assert_eq!(
        handle.manager.ca.current_crl().sequence,
        issued.crl.sequence
    );

    let mut applied = agent
        .post(&revoke_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "certId": issued.cert.cert_id,
            "actorId": issued.cert.actor_id,
            "org": "acme",
            "reason": "compromised_runner",
            "exciseHistory": false,
            "planId": plan1,
        }))
        .unwrap();
    assert_eq!(applied.status().as_u16(), 200);
    let applied_json: Value = applied.body_mut().read_json().unwrap();
    assert_eq!(applied_json["planId"], plan1);
    let applied_crl: SignedCrl = serde_json::from_value(applied_json).unwrap();
    assert_eq!(applied_crl.sequence, issued.crl.sequence + 1);
    assert!(applied_crl
        .entries
        .iter()
        .any(|e| e.cert_id == issued.cert.cert_id));

    let mut replay = agent
        .post(&revoke_url)
        .header("Authorization", &auth)
        .send_json(json!({
            "certId": issued.cert.cert_id,
            "actorId": issued.cert.actor_id,
            "org": "acme",
            "reason": "compromised_runner",
            "exciseHistory": false,
            "planId": plan1,
        }))
        .unwrap();
    assert_eq!(replay.status().as_u16(), 409);
    let replay_json: Value = replay.body_mut().read_json().unwrap();
    assert_eq!(replay_json["code"], "E_STALE_PLAN");
    assert_ne!(replay_json["details"]["currentPlanId"], plan1);

    handle.stop();
}

fn assert_deterministic_create_repo_and_org_cas_interleavings(
    meta_a: &dyn MetadataStore,
    meta_b: &dyn MetadataStore,
) {
    let org0 = ket_server::OrgRecord {
        org_id: "interleave".to_string(),
        display_name: "Interleave Org".to_string(),
        version: 0,
        policy: OrgCapabilityPolicy::new("interleave", CapabilityPolicy::operator_full()),
        retention_policy: RetentionQuotaPolicy::default(),
        created_at: 100,
    };
    assert!(meta_a.create_org_if_absent(org0).unwrap());

    let org_read_by_b = meta_b.get_org("interleave").unwrap().unwrap();
    assert_eq!(org_read_by_b.version, 0);
    assert!(meta_b.list_repos("interleave").unwrap().is_empty());

    let template_repo = |name: &str, repo_override: RepoCapabilityOverride| {
        let mut r = meta_a.get_repo("acme", "app").unwrap().unwrap();
        r.org = "interleave".to_string();
        r.repo = name.to_string();
        r.version = 0;
        r.repo_override = repo_override;
        r.retention_override = RepoRetentionQuotaOverride::default();
        r.enrolled_keys.clear();
        r.enrolled_policies.clear();
        r
    };

    let created_repo = template_repo(
        "created-between",
        RepoCapabilityOverride {
            can_sync_remote: Some(true),
            ..RepoCapabilityOverride::default()
        },
    );
    assert!(meta_a
        .create_repo_if_absent_with_org_cas(0, created_repo.clone())
        .unwrap());
    assert_eq!(meta_a.get_org("interleave").unwrap().unwrap().version, 1);
    assert_eq!(meta_b.get_org("interleave").unwrap().unwrap().version, 1);

    assert!(!meta_b
        .create_repo_if_absent_with_org_cas(1, created_repo)
        .unwrap());
    assert_eq!(
        meta_b.get_org("interleave").unwrap().unwrap().version,
        1,
        "failed duplicate repo create must not advance org version"
    );

    let mut stale_org_update = org_read_by_b;
    let mut tightened_baseline = CapabilityPolicy::operator_full();
    tightened_baseline.can_sync_remote = false;
    stale_org_update.policy = OrgCapabilityPolicy::new("interleave", tightened_baseline.clone());
    assert!(matches!(
        meta_b.compare_and_swap_org_with_repo_checks_and_events(
            0,
            stale_org_update,
            &[],
            Vec::new(),
            ket_server::OutboxRetention::default(),
        ),
        Err(StorageError::Conflict(_))
    ));
    let org_after_interleaving_1 = meta_a.get_org("interleave").unwrap().unwrap();
    assert_eq!(org_after_interleaving_1.version, 1);
    assert!(org_after_interleaving_1.policy.baseline.can_sync_remote);

    let org_read_by_a = meta_a.get_org("interleave").unwrap().unwrap();
    assert_eq!(org_read_by_a.version, 1);
    let mut org_v2 = org_read_by_a;
    org_v2.policy = OrgCapabilityPolicy::new("interleave", tightened_baseline);
    let committed_v2 = meta_b.compare_and_swap_org(1, org_v2).unwrap();
    assert_eq!(committed_v2.version, 2);

    let stale_create_repo = template_repo(
        "stale-create",
        RepoCapabilityOverride {
            can_sync_remote: Some(true),
            ..RepoCapabilityOverride::default()
        },
    );
    assert!(matches!(
        meta_a.create_repo_if_absent_with_org_cas(1, stale_create_repo),
        Err(StorageError::Conflict(_))
    ));
    assert!(
        meta_a
            .get_repo("interleave", "stale-create")
            .unwrap()
            .is_none(),
        "stale create_repo must not publish against stale org ceilings"
    );
    assert_eq!(meta_a.get_org("interleave").unwrap().unwrap().version, 2);
}

fn run_two_replica_org_policy_retention_and_ca_concurrency(
    meta_a: Arc<dyn MetadataStore>,
    meta_b: Arc<dyn MetadataStore>,
    objects: Arc<dyn ket_server::ObjectStore>,
) {
    let admin_token = "ket_admin_488_replica_secret";
    let ca_key = ActorKeyPair::generate("ket-488-replica-ca").unwrap();
    let (idp, provider_a) = make_okta_idp_and_provider();
    let provider_b = provider_a.clone();

    let mut srv_a = KetServerHandle::start(KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin_token.to_string(),
        object_store: objects.clone(),
        metadata_store: meta_a,
        ca_keys: ca_key.clone(),
        oidc_providers: vec![provider_a],
        telemetry: ket_core::TelemetryCollector::new("replica-a-488"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 64,
    })
    .unwrap();
    let mut srv_b = KetServerHandle::start(KetServerConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        ca_id: ca_key.actor_id.clone(),
        admin_token: admin_token.to_string(),
        object_store: objects,
        metadata_store: meta_b,
        ca_keys: ca_key,
        oidc_providers: vec![provider_b],
        telemetry: ket_core::TelemetryCollector::new("replica-b-488"),
        tls: None,
        worker_threads: Some(2),
        max_blocking_tasks: Some(16),
        mcp_session_ttl_secs: 3600,
        max_mcp_sessions: 64,
    })
    .unwrap();

    let _ = setup_repo_fixture(&srv_a);
    assert_deterministic_create_repo_and_org_cas_interleavings(
        srv_a.manager.metadata.as_ref(),
        srv_b.manager.metadata.as_ref(),
    );
    let auth = format!("Bearer {admin_token}");
    let agent = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));

    let mut org_pol = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
    org_pol.max_cert_ttl_secs = 1200;
    let org_pol_plan = srv_a
        .manager
        .preview_update_org_policy("acme", &org_pol)
        .unwrap()
        .plan_id;
    assert_eq!(
        srv_b
            .manager
            .preview_update_org_policy("acme", &org_pol)
            .unwrap()
            .plan_id,
        org_pol_plan
    );

    let barrier = Arc::new(Barrier::new(2));
    let mut org_pol_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let auth_hdr = auth.clone();
        let pol = org_pol.clone();
        let pid = org_pol_plan.clone();
        org_pol_joins.push(thread::spawn(move || {
            let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = client
                .put(&format!("{addr}/v1/orgs/acme/policy?planId={pid}"))
                .header("Authorization", &auth_hdr)
                .send_json(&pol)
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let org_pol_results: Vec<(u16, Value)> =
        org_pol_joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(org_pol_results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        org_pol_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );
    assert_eq!(
        srv_b.manager.metadata.get_org("acme").unwrap().unwrap().version,
        2
    );

    let org_ret = RetentionQuotaPolicy {
        max_storage_bytes: Some(50_000),
        gc_grace_secs: 900,
        ..RetentionQuotaPolicy::default()
    };
    let org_ret_plan = srv_b
        .manager
        .preview_update_org_retention_policy("acme", &org_ret)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let mut org_ret_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let auth_hdr = auth.clone();
        let ret = org_ret.clone();
        let pid = org_ret_plan.clone();
        org_ret_joins.push(thread::spawn(move || {
            let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = client
                .put(&format!("{addr}/v1/orgs/acme/retention?planId={pid}"))
                .header("Authorization", &auth_hdr)
                .send_json(&ret)
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let org_ret_results: Vec<(u16, Value)> =
        org_ret_joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(org_ret_results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        org_ret_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );
    assert_eq!(
        srv_a.manager.metadata.get_org("acme").unwrap().unwrap().version,
        3
    );

    let repo_pol = RepoCapabilityOverride {
        require_approval: Some(true),
        ..RepoCapabilityOverride::default()
    };
    let repo_pol_plan = srv_a
        .manager
        .preview_update_repo_policy("acme", "app", &repo_pol)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let mut repo_pol_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let auth_hdr = auth.clone();
        let ov = repo_pol.clone();
        let pid = repo_pol_plan.clone();
        repo_pol_joins.push(thread::spawn(move || {
            let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = client
                .put(&format!("{addr}/v1/repos/acme/app/policy?planId={pid}"))
                .header("Authorization", &auth_hdr)
                .send_json(&ov)
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let repo_pol_results: Vec<(u16, Value)> = repo_pol_joins
        .into_iter()
        .map(|j| j.join().unwrap())
        .collect();
    assert_eq!(
        repo_pol_results.iter().filter(|(s, _)| *s == 200).count(),
        1
    );
    assert_eq!(
        repo_pol_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );

    let repo_ret = RepoRetentionQuotaOverride {
        max_storage_bytes: Some(25_000),
        gc_grace_secs: Some(300),
        ..RepoRetentionQuotaOverride::default()
    };
    let repo_ret_plan = srv_b
        .manager
        .preview_update_repo_retention_override("acme", "app", &repo_ret)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let mut repo_ret_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let auth_hdr = auth.clone();
        let ov = repo_ret.clone();
        let pid = repo_ret_plan.clone();
        repo_ret_joins.push(thread::spawn(move || {
            let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = client
                .put(&format!("{addr}/v1/repos/acme/app/retention?planId={pid}"))
                .header("Authorization", &auth_hdr)
                .send_json(&ov)
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let repo_ret_results: Vec<(u16, Value)> = repo_ret_joins
        .into_iter()
        .map(|j| j.join().unwrap())
        .collect();
    assert_eq!(
        repo_ret_results.iter().filter(|(s, _)| *s == 200).count(),
        1
    );
    assert_eq!(
        repo_ret_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );

    let subject = ActorKeyPair::generate("okta:racer@acme.dev").unwrap();
    let now = unix_now_secs();
    let jwt = idp
        .sign_jwt(&json!({
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "ket-server",
            "sub": "00u-racer-1",
            "preferred_username": "racer@acme.dev",
            "exp": now + 600,
        }))
        .unwrap();
    let mut issue_resp = agent
        .post(&format!("{}/v1/ca/issue", srv_a.addr))
        .send_json(OidcIssueRequest {
            id_token: jwt,
            subject_public_key_b64: subject.public_key_b64,
            org: "acme".to_string(),
            repo: "app".to_string(),
            ttl_secs: 600,
            allowed_nodes: vec!["*".to_string()],
            requested_scope: CertScope {
                can_sync_remote: true,
                require_approval: true,
                ..CertScope::default()
            },
            actor_id_hint: None,
        })
        .unwrap();
    assert_eq!(issue_resp.status().as_u16(), 200);
    let issued: OidcIssueResponse = issue_resp.body_mut().read_json().unwrap();
    let crl_seq_before = issued.crl.sequence;

    let ca_req = RevokeCertRequest {
        cert_id: issued.cert.cert_id.clone(),
        actor_id: Some(issued.cert.actor_id.clone()),
        reason: "replica_race_revoke".to_string(),
        org: Some("acme".to_string()),
        expires_at: None,
        excise_history: false,
    };
    let ca_plan_a = srv_a.manager.preview_revoke_cert(&ca_req).unwrap().plan_id;
    let ca_plan_b = srv_b.manager.preview_revoke_cert(&ca_req).unwrap().plan_id;
    assert_eq!(ca_plan_a, ca_plan_b);

    let barrier = Arc::new(Barrier::new(2));
    let mut ca_joins = Vec::new();
    for addr in [srv_a.addr.clone(), srv_b.addr.clone()] {
        let b = barrier.clone();
        let auth_hdr = auth.clone();
        let cert_id = issued.cert.cert_id.clone();
        let actor_id = issued.cert.actor_id.clone();
        let pid = ca_plan_a.clone();
        ca_joins.push(thread::spawn(move || {
            let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
            b.wait();
            let mut resp = client
                .post(&format!("{addr}/v1/ca/revoke"))
                .header("Authorization", &auth_hdr)
                .send_json(json!({
                    "certId": cert_id,
                    "actorId": actor_id,
                    "org": "acme",
                    "reason": "replica_race_revoke",
                    "exciseHistory": false,
                    "planId": pid,
                }))
                .unwrap();
            let status = resp.status().as_u16();
            let body: Value = resp.body_mut().read_json().unwrap();
            (status, body)
        }));
    }
    let ca_results: Vec<(u16, Value)> = ca_joins.into_iter().map(|j| j.join().unwrap()).collect();
    assert_eq!(ca_results.iter().filter(|(s, _)| *s == 200).count(), 1);
    assert_eq!(
        ca_results
            .iter()
            .filter(|(s, b)| *s == 409 && b["code"] == "E_STALE_PLAN")
            .count(),
        1
    );
    assert_eq!(srv_a.manager.ca.current_crl().sequence, crl_seq_before + 1);
    assert_eq!(srv_b.manager.ca.current_crl().sequence, crl_seq_before + 1);

    let mut tightened_org_baseline = CapabilityPolicy::operator_full();
    tightened_org_baseline.can_sync_remote = false;
    let tightened_org = OrgCapabilityPolicy::new("acme", tightened_org_baseline);
    let org_ret_next = RetentionQuotaPolicy {
        max_storage_bytes: Some(40_000),
        gc_grace_secs: 600,
        ..RetentionQuotaPolicy::default()
    };
    let ret_plan_before_create = srv_a
        .manager
        .preview_update_org_retention_policy("acme", &org_ret_next)
        .unwrap()
        .plan_id;
    let org_ver_before_create = srv_a.manager.metadata.get_org("acme").unwrap().unwrap().version;
    let create_compat = agent
        .post(&format!("{}/v1/orgs/acme/repos", srv_b.addr))
        .header("Authorization", &auth)
        .send_json(json!({ "repo": "compat-new" }))
        .unwrap();
    assert_eq!(create_compat.status().as_u16(), 201);
    assert_eq!(
        srv_a.manager.metadata.get_org("acme").unwrap().unwrap().version,
        org_ver_before_create + 1
    );
    let dup_compat = agent
        .post(&format!("{}/v1/orgs/acme/repos", srv_a.addr))
        .header("Authorization", &auth)
        .send_json(json!({ "repo": "compat-new" }))
        .unwrap();
    assert_eq!(dup_compat.status().as_u16(), 409);
    assert_eq!(
        srv_a.manager.metadata.get_org("acme").unwrap().unwrap().version,
        org_ver_before_create + 1
    );
    let mut stale_ret_after_create = agent
        .put(&format!(
            "{}/v1/orgs/acme/retention?planId={ret_plan_before_create}",
            srv_a.addr
        ))
        .header("Authorization", &auth)
        .send_json(&org_ret_next)
        .unwrap();
    assert_eq!(stale_ret_after_create.status().as_u16(), 409);
    assert_eq!(
        stale_ret_after_create
            .body_mut()
            .read_json::<Value>()
            .unwrap()["code"],
        "E_STALE_PLAN"
    );

    let tighten_plan_before_sync_repo = srv_a
        .manager
        .preview_update_org_policy("acme", &tightened_org)
        .unwrap()
        .plan_id;
    let create_sync_repo = agent
        .post(&format!("{}/v1/orgs/acme/repos", srv_b.addr))
        .header("Authorization", &auth)
        .send_json(json!({
            "repo": "sync-blocker",
            "repoOverride": RepoCapabilityOverride {
                can_sync_remote: Some(true),
                ..RepoCapabilityOverride::default()
            }
        }))
        .unwrap();
    assert_eq!(create_sync_repo.status().as_u16(), 201);
    let tighten_revalidated = agent
        .put(&format!(
            "{}/v1/orgs/acme/policy?planId={tighten_plan_before_sync_repo}",
            srv_a.addr
        ))
        .header("Authorization", &auth)
        .send_json(&tightened_org)
        .unwrap();
    assert_eq!(tighten_revalidated.status().as_u16(), 403);

    assert_eq!(
        agent
            .put(&format!("{}/v1/repos/acme/sync-blocker/policy", srv_b.addr))
            .header("Authorization", &auth)
            .send_json(RepoCapabilityOverride::default())
            .unwrap()
            .status()
            .as_u16(),
        200
    );

    let escalating_repo = RepoCapabilityOverride {
        can_sync_remote: Some(true),
        ..RepoCapabilityOverride::default()
    };
    let org_tighten_plan = srv_a
        .manager
        .preview_update_org_policy("acme", &tightened_org)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier;
    let addr_a = srv_a.addr.clone();
    let addr_b = srv_b.addr.clone();
    let auth_a = auth.clone();
    let auth_b = auth.clone();
    let tightened_for_race = tightened_org.clone();
    let escalating_for_race = escalating_repo.clone();
    let t_org_create_race = thread::spawn(move || {
        let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
        b1.wait();
        let mut resp = client
            .put(&format!(
                "{addr_a}/v1/orgs/acme/policy?planId={org_tighten_plan}"
            ))
            .header("Authorization", &auth_a)
            .send_json(&tightened_for_race)
            .unwrap();
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().unwrap();
        (status, body)
    });
    let t_create_race = thread::spawn(move || {
        let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
        b2.wait();
        let mut resp = client
            .post(&format!("{addr_b}/v1/orgs/acme/repos"))
            .header("Authorization", &auth_b)
            .send_json(json!({
                "repo": "raced-create",
                "repoOverride": escalating_for_race,
            }))
            .unwrap();
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().unwrap();
        (status, body)
    });
    let (org_create_status, _) = t_org_create_race.join().unwrap();
    let (create_race_status, _) = t_create_race.join().unwrap();
    assert_ne!(
        (org_create_status, create_race_status),
        (200, 201),
        "incompatible cross-replica org tightening and create_repo must never both commit"
    );
    let org_after_create_race = srv_a.manager.metadata.get_org("acme").unwrap().unwrap();
    if let Some(created) = srv_a
        .manager
        .metadata
        .get_repo("acme", "raced-create")
        .unwrap()
    {
        assert!(
            org_after_create_race
                .policy
                .merge_repo_override("raced-create", &created.repo_override)
                .is_ok(),
            "persisted org/new-repo pair must remain invariant-consistent after create_repo race"
        );
    }

    if !org_after_create_race.policy.baseline.can_sync_remote {
        let restored = OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full());
        assert_eq!(
            agent
                .put(&format!("{}/v1/orgs/acme/policy", srv_a.addr))
                .header("Authorization", &auth)
                .send_json(&restored)
                .unwrap()
                .status()
                .as_u16(),
            200
        );
    } else if srv_a
        .manager
        .metadata
        .get_repo("acme", "raced-create")
        .unwrap()
        .is_some()
    {
        assert_eq!(
            agent
                .put(&format!("{}/v1/repos/acme/raced-create/policy", srv_b.addr))
                .header("Authorization", &auth)
                .send_json(RepoCapabilityOverride::default())
                .unwrap()
                .status()
                .as_u16(),
            200
        );
    }

    let org_tighten_plan_2 = srv_a
        .manager
        .preview_update_org_policy("acme", &tightened_org)
        .unwrap()
        .plan_id;
    let repo_sync_plan = srv_b
        .manager
        .preview_update_repo_policy("acme", "app", &escalating_repo)
        .unwrap()
        .plan_id;
    let barrier = Arc::new(Barrier::new(2));
    let b1 = barrier.clone();
    let b2 = barrier;
    let addr_a = srv_a.addr.clone();
    let addr_b = srv_b.addr.clone();
    let auth_a = auth.clone();
    let auth_b = auth;
    let t_org = thread::spawn(move || {
        let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
        b1.wait();
        let mut resp = client
            .put(&format!(
                "{addr_a}/v1/orgs/acme/policy?planId={org_tighten_plan_2}"
            ))
            .header("Authorization", &auth_a)
            .send_json(&tightened_org)
            .unwrap();
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().unwrap();
        (status, body)
    });
    let t_repo = thread::spawn(move || {
        let client = build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(20));
        b2.wait();
        let mut resp = client
            .put(&format!(
                "{addr_b}/v1/repos/acme/app/policy?planId={repo_sync_plan}"
            ))
            .header("Authorization", &auth_b)
            .send_json(&escalating_repo)
            .unwrap();
        let status = resp.status().as_u16();
        let body: Value = resp.body_mut().read_json().unwrap();
        (status, body)
    });
    let (org_status, _) = t_org.join().unwrap();
    let (repo_status, _) = t_repo.join().unwrap();
    assert_ne!(
        (org_status, repo_status),
        (200, 200),
        "incompatible cross-replica org tightening and repo override must never both commit"
    );
    let final_org = srv_a.manager.metadata.get_org("acme").unwrap().unwrap();
    let final_repo = srv_a
        .manager
        .metadata
        .get_repo("acme", "app")
        .unwrap()
        .unwrap();
    assert!(
        final_org
            .policy
            .merge_repo_override("app", &final_repo.repo_override)
            .is_ok(),
        "persisted org/repo policy pair must remain invariant-consistent after cross-replica race"
    );

    srv_a.stop();
    srv_b.stop();
}

#[test]
fn two_uncoordinated_json_replicas_enforce_org_policy_retention_and_ca_revoke_cas() {
    let dir = tempdir().unwrap();
    let meta_a: Arc<dyn MetadataStore> =
        Arc::new(LocalJsonMetadataStore::open(dir.path().join("meta")).unwrap());
    let meta_b: Arc<dyn MetadataStore> =
        Arc::new(LocalJsonMetadataStore::open(dir.path().join("meta")).unwrap());
    let objects: Arc<dyn ket_server::ObjectStore> =
        Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap());
    run_two_replica_org_policy_retention_and_ca_concurrency(meta_a, meta_b, objects);
}

#[test]
fn two_uncoordinated_sqlite_replicas_enforce_org_policy_retention_and_ca_revoke_cas() {
    let dir = tempdir().unwrap();
    let db_url = format!("sqlite://{}", dir.path().join("shared-488.sqlite").display());
    let meta_a = open_metadata_store_from_url(&db_url).unwrap();
    let meta_b = open_metadata_store_from_url(&db_url).unwrap();
    let objects: Arc<dyn ket_server::ObjectStore> =
        Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap());
    run_two_replica_org_policy_retention_and_ca_concurrency(meta_a, meta_b, objects);
}

#[test]
fn two_uncoordinated_postgres_replicas_enforce_org_policy_retention_and_ca_revoke_cas() {
    let Ok(pg_url) = std::env::var("KET_TEST_POSTGRES_URL") else {
        return;
    };
    let mut admin_client = ket_server::PostgresSqlBackend::connect(&pg_url)
        .unwrap()
        .session()
        .unwrap();
    let schema = format!(
        "ket_{}",
        ket_workspace::workspace::generate_action_nonce()
            .unwrap()
            .replace('-', "_")
    );
    admin_client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .unwrap();
    let separator = if pg_url.contains('?') { '&' } else { '?' };
    let scoped_url = format!("{pg_url}{separator}options=-csearch_path%3D{schema}");

    let result = std::panic::catch_unwind(|| {
        let dir = tempdir().unwrap();
        let meta_a = open_metadata_store_from_url(&scoped_url).unwrap();
        let meta_b = open_metadata_store_from_url(&scoped_url).unwrap();
        let objects: Arc<dyn ket_server::ObjectStore> =
            Arc::new(LocalFsObjectStore::open(dir.path().join("objects")).unwrap());
        run_two_replica_org_policy_retention_and_ca_concurrency(meta_a.clone(), meta_b, objects);

        let live_org = meta_a.get_org("acme").unwrap().unwrap();
        let mut stale = live_org.clone();
        stale.display_name = "Stale Postgres Org".to_string();
        assert!(matches!(
            meta_a.compare_and_swap_org(live_org.version.saturating_sub(1), stale),
            Err(StorageError::Conflict(_))
        ));

        let pg_backend = ket_server::PostgresSqlBackend::connect(&scoped_url).unwrap();
        let legacy_pg_json = json!({
            "orgId": "legacy_pg",
            "displayName": "Legacy Postgres Org",
            "policy": OrgCapabilityPolicy::new("legacy_pg", CapabilityPolicy::operator_full()),
            "createdAt": 88
        })
        .to_string();
        ket_server::SqlTableBackend::upsert_row(
            &pg_backend,
            "orgs",
            "legacy_pg",
            &legacy_pg_json,
        )
        .unwrap();
        let pg_store = ket_server::StructuredSqlMetadataStore::new(pg_backend);
        let legacy_loaded = pg_store.get_org("legacy_pg").unwrap().unwrap();
        assert_eq!(legacy_loaded.version, 0);
        let mut legacy_next = legacy_loaded.clone();
        legacy_next.display_name = "Legacy Postgres Org v1".to_string();
        let legacy_swapped = pg_store.compare_and_swap_org(0, legacy_next).unwrap();
        assert_eq!(legacy_swapped.version, 1);
        assert!(matches!(
            pg_store.compare_and_swap_org(0, legacy_loaded),
            Err(StorageError::Conflict(_))
        ));
    });

    let _ = admin_client.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"));
    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}
