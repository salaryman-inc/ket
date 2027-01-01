//! Server-side plan-bound authorization, redaction, and concurrency tests for
//! destructive `ket-server` administrative operations (#434).

use ket_crypto::{
    ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, KeyRegistry, KeyringManifest,
    LmsReleaseKeyPair, OrgCapabilityPolicy, ReleaseTrustRoot, RepoCapabilityOverride,
};
use ket_lang::sha512_hex;
use ket_server::{
    open_metadata_store_from_url, KetServerConfig, KetServerHandle, LocalFsObjectStore,
    ServerGcRequest,
};
use ket_workspace::remote::build_remote_http_agent;
use serde_json::{json, Value};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;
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
