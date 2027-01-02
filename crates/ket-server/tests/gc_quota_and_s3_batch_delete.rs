//! Integration tests for `ket-server` Issue #171:
//! - RFC 1321 MD5 + S3 `DeleteObjects` batch delete HTTP/XML/SigV4 conformance,
//! - Reachability-based two-phase GC & dry-run categorized reporting,
//! - Per-org and per-repo retention & storage quota enforcement (HTTP 507 `QuotaExceeded`),
//! - Immediate server-side DEK crypto-shredding & physical ciphertext removal,
//! - Prometheus `/v1/metrics` storage usage & GC sweep exposition,
//! - Concurrent HTTP `ket push` + `ket-server` GC stress test with zero lost chunks.

use ket_crypto::{
    ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, KeyRegistry, KeyringManifest,
    OrgCapabilityPolicy, RepoCapabilityOverride,
};
use ket_workspace::remote::{self, RemoteAuth};
use ket_workspace::workspace::maintenance::fsck;
use ket_workspace::{
    init_ket_workspace_in, land_human_lens, open_human_lens, KetWorkspaceServer, McpProfile,
};
use ket_lang::sha512_hex;
use ket_server::{
    content_md5_b64, md5_digest, AcquireUploadLeaseRequest, InMemoryObjectStore, KetServerConfig,
    KetServerHandle, LocalFsObjectStore, ObjectStore, RetentionQuotaPolicy, S3Config,
    S3ObjectStore, ServerGcRequest, ServerShredScopeRequest,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let b = s.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    out
}

fn start_server(
    dev_key: &ActorKeyPair,
) -> (KetServerHandle, String, String, String, tempfile::TempDir) {
    let srv_dir = tempfile::tempdir().unwrap();
    let admin_token = "admin-gc-test-token".to_string();
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", &admin_token).unwrap();
    let handle = KetServerHandle::start(cfg).unwrap();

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
        .create_repo("acme", "assets", RepoCapabilityOverride::default())
        .unwrap();
    handle
        .manager
        .enroll_repo_actor(
            "acme",
            "assets",
            "dev",
            &dev_key.public_key_b64,
            Some(CapabilityPolicy::operator_full()),
        )
        .unwrap();
    let token = handle
        .manager
        .issue_tenant_token("acme", "assets", "dev", true)
        .unwrap();
    let repo_url = format!("{}/v1/repos/acme/assets", handle.addr);
    (handle, repo_url, token, admin_token, srv_dir)
}

#[test]
fn md5_matches_rfc1321_vectors_and_s3_batch_delete_conformance() {
    assert_eq!(
        hex::encode(md5_digest(b"")),
        "d41d8cd98f00b204e9800998ecf8427e"
    );
    assert_eq!(
        hex::encode(md5_digest(b"a")),
        "0cc175b9c0f1b6a831c399e269772661"
    );
    assert_eq!(
        hex::encode(md5_digest(b"abc")),
        "900150983cd24fb0d6963f7d28e17f72"
    );
    assert_eq!(
        hex::encode(md5_digest(b"message digest")),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
    assert_eq!(
        hex::encode(md5_digest(b"abcdefghijklmnopqrstuvwxyz")),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );

    let mem = InMemoryObjectStore::default();
    mem.put_object("acme/repo", "a.bin", b"111").unwrap();
    mem.put_object("acme/repo", "b.bin", b"2222").unwrap();
    mem.put_object("acme/repo", "c.bin", b"33333").unwrap();
    let mem_res = mem
        .delete_objects("acme/repo", &["a.bin".into(), "b.bin".into()])
        .unwrap();
    assert_eq!(mem_res.deleted.len(), 2);
    assert!(mem_res.errors.is_empty());
    assert!(!mem.has_object("acme/repo", "a.bin").unwrap());
    assert!(mem.has_object("acme/repo", "c.bin").unwrap());

    let fs_dir = tempfile::tempdir().unwrap();
    let fs_store = LocalFsObjectStore::open(fs_dir.path()).unwrap();
    fs_store.put_object("acme/repo", "a.bin", b"111").unwrap();
    fs_store.put_object("acme/repo", "b.bin", b"2222").unwrap();
    fs_store.put_object("acme/repo", "c.bin", b"33333").unwrap();
    let fs_res = fs_store
        .delete_objects("acme/repo", &["a.bin".into(), "b.bin".into()])
        .unwrap();
    assert_eq!(fs_res.deleted.len(), 2);
    assert!(fs_res.errors.is_empty());
    assert_eq!(
        fs_store.list_objects_with_sizes("acme/repo", "").unwrap(),
        vec![("c.bin".to_string(), 5)]
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let state_srv: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let delete_requests_seen = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let del_seen_srv = delete_requests_seen.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = stop.clone();

    let server_thread = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stop_srv.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut expected_total: Option<usize> = None;
            while let Ok(n) = stream.read(&mut buf) {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if expected_total.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head_str = String::from_utf8_lossy(&raw[..pos]);
                        let content_len = head_str
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + content_len);
                    }
                }
                if expected_total.is_some_and(|total| raw.len() >= total) {
                    break;
                }
            }
            let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head_str = String::from_utf8_lossy(&raw[..pos]).to_string();
            let body = raw[pos + 4..].to_vec();
            let first_line = head_str.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let header_val = |name: &str| -> Option<String> {
                head_str.lines().skip(1).find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case(name).then(|| v.trim().to_string())
                })
            };

            let (status, resp_body) = if method == "PUT" {
                let key = target.trim_start_matches("/ket-bucket/").to_string();
                state_srv.lock().unwrap().insert(key, body);
                ("200 OK", String::new())
            } else if method == "GET" && target.contains("list-type=2") {
                let map = state_srv.lock().unwrap();
                let mut xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated>",
                );
                for (k, v) in map.iter() {
                    let _ = write!(
                        xml,
                        "<Contents><Key>{k}</Key><Size>{}</Size></Contents>",
                        v.len()
                    );
                }
                xml.push_str("</ListBucketResult>");
                ("200 OK", xml)
            } else if method == "POST" && target.contains("?delete") {
                let auth = header_val("authorization").unwrap_or_default();
                let md5_hdr = header_val("content-md5").unwrap_or_default();
                assert!(
                    auth.contains("AWS4-HMAC-SHA256") && auth.contains("content-md5"),
                    "SigV4 must sign content-md5 header: {auth}"
                );
                assert_eq!(
                    md5_hdr,
                    content_md5_b64(&body),
                    "Content-MD5 must match RFC 1864 MD5 of XML body"
                );
                let body_str = String::from_utf8_lossy(&body).to_string();
                del_seen_srv.lock().unwrap().push((md5_hdr, body_str.clone()));

                let mut deleted_xml = String::from(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><DeleteResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
                );
                let mut rest = body_str.as_str();
                while let Some(s) = rest.find("<Key>") {
                    let after = &rest[s + 5..];
                    if let Some(e) = after.find("</Key>") {
                        let k = &after[..e];
                        state_srv.lock().unwrap().remove(k);
                        let _ = write!(deleted_xml, "<Deleted><Key>{k}</Key></Deleted>");
                        rest = &after[e + 6..];
                    } else {
                        break;
                    }
                }
                deleted_xml.push_str("</DeleteResult>");
                ("200 OK", deleted_xml)
            } else {
                ("404 Not Found", String::new())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let s3 = S3ObjectStore::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "us-east-1".to_string(),
        bucket: "ket-bucket".to_string(),
        prefix: "ket".to_string(),
        access_key_id: "AKIA_TEST".to_string(),
        secret_access_key: "SECRET_TEST".to_string(),
        session_token: None,
        path_style: true,
    });

    s3.put_object("acme/app", "k1.bin", b"alpha").unwrap();
    s3.put_object("acme/app", "k2.bin", b"beta12").unwrap();
    s3.put_object("acme/app", "k3.bin", b"gamma789").unwrap();
    let listed = s3.list_objects_with_sizes("acme/app", "").unwrap();
    assert_eq!(
        listed,
        vec![
            ("k1.bin".to_string(), 5),
            ("k2.bin".to_string(), 6),
            ("k3.bin".to_string(), 8),
        ]
    );

    let batch = s3
        .delete_objects("acme/app", &["k1.bin".into(), "k2.bin".into()])
        .unwrap();
    assert_eq!(
        batch.deleted,
        vec!["k1.bin".to_string(), "k2.bin".to_string()]
    );
    assert!(batch.errors.is_empty());
    assert_eq!(
        s3.list_objects_with_sizes("acme/app", "").unwrap(),
        vec![("k3.bin".to_string(), 8)]
    );
    assert_eq!(delete_requests_seen.lock().unwrap().len(), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = server_thread.join();
}

#[test]
fn server_gc_quota_shredding_and_prometheus_metrics_e2e() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) =
        init_ket_workspace_in(src_dir.path(), "dev", Some(key_home.path())).unwrap();
    let (handle, repo_url, bearer_token, admin_token, _srv_dir) = start_server(&dev_key);
    let auth = RemoteAuth::bearer(bearer_token.clone());

    let live_payload = pseudo_random(64 * 1024, 1111);
    fs::write(src_dir.path().join("model.bin"), &live_payload).unwrap();
    let ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let agent = remote::build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(30));

    let org_ret_resp = agent
        .put(&format!("{}/v1/orgs/acme/retention", handle.addr))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({
            "maxStorageBytes": 200_000u64,
            "abandonedUploadTtlSecs": 120u64,
            "gcGraceSecs": 60u64,
            "retiredProposalRetentionSecs": 300u64
        }))
        .unwrap();
    assert_eq!(org_ret_resp.status().as_u16(), 200);

    let escalation_resp = agent
        .put(&format!("{repo_url}/retention"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "maxStorageBytes": 500_000u64 }))
        .unwrap();
    assert_eq!(
        escalation_resp.status().as_u16(),
        403,
        "repo override exceeding org maxStorageBytes ceiling must fail closed"
    );

    let repo_ret_resp = agent
        .put(&format!("{repo_url}/retention"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(json!({ "maxStorageBytes": 160_000u64 }))
        .unwrap();
    assert_eq!(repo_ret_resp.status().as_u16(), 200);

    let oversized = pseudo_random(150_000, 2222);
    let oversized_hash = sha512_hex(&oversized);
    let mut quota_resp = agent
        .put(&format!("{repo_url}/sync/chunks/{oversized_hash}"))
        .header("Authorization", &format!("Bearer {bearer_token}"))
        .header("Content-Type", "application/octet-stream")
        .send(&oversized[..])
        .unwrap();
    assert_eq!(quota_resp.status().as_u16(), 507);
    let quota_json: Value = quota_resp.body_mut().read_json().unwrap();
    assert_eq!(quota_json["code"], "QuotaExceeded");

    let lease_chunk = pseudo_random(8192, 3333);
    let lease_hash = sha512_hex(&lease_chunk);
    let put_leased = agent
        .put(&format!("{repo_url}/sync/chunks/{lease_hash}"))
        .header("Authorization", &format!("Bearer {bearer_token}"))
        .header("Content-Type", "application/octet-stream")
        .send(&lease_chunk[..])
        .unwrap();
    assert_eq!(put_leased.status().as_u16(), 200);

    let mut lease_resp = agent
        .post(&format!("{repo_url}/sync/leases"))
        .header("Authorization", &format!("Bearer {bearer_token}"))
        .send_json(AcquireUploadLeaseRequest {
            lease_id: Some("active_upload_1".to_string()),
            ttl_secs: Some(600),
            keys: vec![],
            chunks: vec![lease_hash.clone()],
            manifests: vec![],
            now_unix: Some(1_900_000_000),
        })
        .unwrap();
    assert_eq!(lease_resp.status().as_u16(), 201);
    let lease_json: Value = lease_resp.body_mut().read_json().unwrap();
    assert_eq!(lease_json["leaseId"], "active_upload_1");

    let orphan_chunk = pseudo_random(10_000, 4444);
    let orphan_hash = sha512_hex(&orphan_chunk);
    let orphan_key = format!("chunk-{orphan_hash}.bin");
    handle
        .manager
        .objects
        .put_object("acme/assets", &orphan_key, &orphan_chunk)
        .unwrap();

    let scope_ct_chunk = pseudo_random(12_000, 5555);
    let scope_ct_hash = sha512_hex(&scope_ct_chunk);
    let scope_ct_key = format!("chunk-{scope_ct_hash}.bin");
    handle
        .manager
        .objects
        .put_object("acme/assets", &scope_ct_key, &scope_ct_chunk)
        .unwrap();
    let mut reg = KeyRegistry::default();
    reg.register_public_key("dev", &dev_key.public_key_b64);
    let dev_enc = ActorEncryptionKeyPair::generate_bound(&dev_key).unwrap();
    let mut keyring = KeyringManifest::new("ket-tenant-v1:acme/assets", 1_900_000_000);
    keyring
        .register_encryption_key(&dev_enc.public_only(), &dev_key.public_only())
        .unwrap();
    keyring
        .create_or_rotate_scope(
            "secrets/private-lens",
            &["dev".to_string()],
            vec![],
            "dev",
            1_900_000_000,
            &reg,
        )
        .unwrap();
    keyring.sign(&dev_key).unwrap();
    handle
        .manager
        .objects
        .put_object(
            "acme/assets",
            "keyring.json",
            &serde_json::to_vec(&keyring).unwrap(),
        )
        .unwrap();

    let mut dry_resp = agent
        .post(&format!("{repo_url}/gc"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerGcRequest {
            dry_run: true,
            grace_secs: Some(60),
            now_unix: Some(1_900_000_050),
            ..ServerGcRequest::default()
        })
        .unwrap();
    assert_eq!(dry_resp.status().as_u16(), 200);
    let dry_json: Value = dry_resp.body_mut().read_json().unwrap();
    assert_eq!(dry_json["dryRun"], true);
    assert_eq!(dry_json["sweptObjects"], 0);
    assert!(dry_json["reclaimable"]["orphanedChunks"]["objects"].as_u64().unwrap() >= 2);
    assert!(handle
        .manager
        .objects
        .has_object("acme/assets", &orphan_key)
        .unwrap());

    let mut shred_unconfirmed = agent
        .post(&format!("{repo_url}/gc/shred-scope"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerShredScopeRequest {
            scope_id: "secrets/private-lens".to_string(),
            reason: Some("private lens promoted & retired".to_string()),
            actor_id: Some("admin".to_string()),
            sweep_immediately: true,
            ciphertext_keys: vec![scope_ct_key.clone()],
            now_unix: Some(1_900_000_060),
            dry_run: false,
            plan_id: None,
        })
        .unwrap();
    assert_eq!(shred_unconfirmed.status().as_u16(), 428);
    let unconfirmed_json: Value = shred_unconfirmed.body_mut().read_json().unwrap();
    assert_eq!(unconfirmed_json["code"], "E_CONFIRMATION_REQUIRED");
    assert!(handle
        .manager
        .objects
        .has_object("acme/assets", &scope_ct_key)
        .unwrap());

    let mut shred_preview_resp = agent
        .post(&format!("{repo_url}/gc/shred-scope"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerShredScopeRequest {
            scope_id: "secrets/private-lens".to_string(),
            reason: Some("private lens promoted & retired".to_string()),
            actor_id: Some("admin".to_string()),
            sweep_immediately: true,
            ciphertext_keys: vec![scope_ct_key.clone()],
            now_unix: Some(1_900_000_060),
            dry_run: true,
            plan_id: None,
        })
        .unwrap();
    assert_eq!(shred_preview_resp.status().as_u16(), 200);
    let shred_preview: Value = shred_preview_resp.body_mut().read_json().unwrap();
    assert_eq!(shred_preview["dryRun"], true);
    let shred_plan_id = shred_preview["planId"].as_str().unwrap().to_string();
    assert!(shred_plan_id.starts_with("plan:"));

    let mut shred_stale_resp = agent
        .post(&format!("{repo_url}/gc/shred-scope"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerShredScopeRequest {
            scope_id: "secrets/private-lens".to_string(),
            reason: Some("private lens promoted & retired".to_string()),
            actor_id: Some("admin".to_string()),
            sweep_immediately: true,
            ciphertext_keys: vec![scope_ct_key.clone()],
            now_unix: Some(1_900_000_060),
            dry_run: false,
            plan_id: Some("plan:000000000000000000000000".to_string()),
        })
        .unwrap();
    assert_eq!(shred_stale_resp.status().as_u16(), 409);
    let stale_json: Value = shred_stale_resp.body_mut().read_json().unwrap();
    assert_eq!(stale_json["code"], "E_STALE_PLAN");

    let mut shred_resp = agent
        .post(&format!("{repo_url}/gc/shred-scope"))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .send_json(ServerShredScopeRequest {
            scope_id: "secrets/private-lens".to_string(),
            reason: Some("private lens promoted & retired".to_string()),
            actor_id: Some("admin".to_string()),
            sweep_immediately: true,
            ciphertext_keys: vec![scope_ct_key.clone()],
            now_unix: Some(1_900_000_060),
            dry_run: false,
            plan_id: Some(shred_plan_id),
        })
        .unwrap();
    assert_eq!(shred_resp.status().as_u16(), 200);
    let shred_json: Value = shred_resp.body_mut().read_json().unwrap();
    assert_eq!(shred_json["keyringDeksDestroyed"], true);
    assert!(!handle
        .manager
        .objects
        .has_object("acme/assets", &scope_ct_key)
        .unwrap());
    assert!(
        handle
            .manager
            .objects
            .has_object("acme/assets", &format!("chunk-{lease_hash}.bin"))
            .unwrap(),
        "active upload lease chunk must survive immediate sweep"
    );

    let shredded_keyring_raw = handle
        .manager
        .objects
        .get_object("acme/assets", "keyring.json")
        .unwrap()
        .unwrap();
    let shredded_keyring: KeyringManifest = serde_json::from_slice(&shredded_keyring_raw).unwrap();
    assert!(shredded_keyring.is_scope_shredded("secrets/private-lens"));
    assert!(shredded_keyring
        .unwrap_dek("secrets/private-lens", 1, &dev_enc)
        .is_err());

    let mut metrics_resp = agent
        .get(&format!("{}/v1/metrics?format=prometheus", handle.addr))
        .header("Authorization", &format!("Bearer {admin_token}"))
        .call()
        .unwrap();
    assert_eq!(metrics_resp.status().as_u16(), 200);
    let prom_text = metrics_resp.body_mut().read_to_string().unwrap();
    assert!(prom_text.contains("ket_storage_used_bytes{tenant=\"acme/assets\"}"));
    assert!(prom_text.contains("ket_storage_quota_bytes{tenant=\"acme/assets\"} 160000"));
    assert!(prom_text.contains("ket_gc_sweeps_total{tenant=\"acme/assets\"}"));
    assert!(prom_text.contains("ket_gc_reclaimed_bytes_total{tenant=\"acme/assets\"}"));
    assert!(prom_text.contains("ket_gc_shredded_scopes_total{tenant=\"acme/assets\"}"));
    assert!(prom_text.contains("ket_security_denials_total{category=\"quota_exceeded\"}"));

    let replica_dir = tempfile::tempdir().unwrap();
    let mut replica =
        KetWorkspaceServer::new(replica_dir.path(), None, McpProfile::Full).unwrap();
    replica
        .keys
        .register_public_key("dev", &dev_key.public_key_b64);
    replica
        .policies
        .insert("dev".into(), CapabilityPolicy::operator_full());
    remote::pull_url(&mut replica, &repo_url, Some(&auth)).unwrap();
    let pulled_node = replica.repo.graph.find_asset_by_path("model.bin").unwrap();
    assert_eq!(
        sha512_hex(&replica.read_asset_bytes(pulled_node).unwrap()),
        sha512_hex(&live_payload)
    );
    drop(replica);
    assert!(fsck(replica_dir.path(), false, None).unwrap().starts_with("OK."));
    drop(handle);
}

#[test]
fn concurrent_http_push_and_server_gc_stress_preserves_every_chunk_and_fsck() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) =
        init_ket_workspace_in(src_dir.path(), "dev", Some(key_home.path())).unwrap();
    let (handle, repo_url, bearer_token, admin_token, _srv_dir) = start_server(&dev_key);
    let auth = RemoteAuth::bearer(bearer_token);

    handle
        .manager
        .update_org_retention_policy(
            "acme",
            RetentionQuotaPolicy {
                max_storage_bytes: None,
                abandoned_upload_ttl_secs: 600,
                gc_grace_secs: 0,
                retired_proposal_retention_secs: 60,
                retained_audit_entries: None,
                checkpoint_compaction_interval_secs: None,
            },
        )
        .unwrap();

    fs::write(src_dir.path().join("stream.bin"), pseudo_random(96 * 1024, 7000)).unwrap();
    let mut ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

    let lens_dir = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens_dir.path(), "F0").unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let done_gc = done.clone();
    let gc_url = format!("{repo_url}/gc");
    let gc_admin = admin_token;
    let gc_thread = thread::spawn(move || {
        let agent =
            remote::build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(30));
        let mut sweeps = 0usize;
        while !done_gc.load(Ordering::Relaxed) {
            let resp = agent
                .post(&gc_url)
                .header("Authorization", &format!("Bearer {gc_admin}"))
                .send_json(json!({ "dryRun": false, "graceSecs": 0 }))
                .unwrap();
            assert_eq!(resp.status().as_u16(), 200);
            sweeps += 1;
            thread::sleep(Duration::from_millis(5));
        }
        sweeps
    });

    let mut last_payload = Vec::new();
    for round in 0..6u64 {
        let orphan = pseudo_random(4096, 88_000 + round);
        let orphan_key = format!("chunk-{}.bin", sha512_hex(&orphan));
        handle
            .manager
            .objects
            .put_object("acme/assets", &orphan_key, &orphan)
            .unwrap();

        let payload = pseudo_random(128 * 1024, 7100 + round);
        fs::write(lens_dir.path().join("stream.bin"), &payload).unwrap();
        land_human_lens(
            lens_dir.path(),
            &mut ws,
            "dev",
            &format!("stress push {round}"),
        )
        .unwrap();
        remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();
        last_payload = payload;
    }

    done.store(true, Ordering::Relaxed);
    let sweeps = gc_thread.join().unwrap();
    assert!(sweeps >= 1, "expected concurrent server GC sweeps");

    let replica_dir = tempfile::tempdir().unwrap();
    let mut replica =
        KetWorkspaceServer::new(replica_dir.path(), None, McpProfile::Full).unwrap();
    replica
        .keys
        .register_public_key("dev", &dev_key.public_key_b64);
    replica
        .policies
        .insert("dev".into(), CapabilityPolicy::operator_full());
    remote::pull_url(&mut replica, &repo_url, Some(&auth)).unwrap();
    let pulled = replica.repo.graph.find_asset_by_path("stream.bin").unwrap();
    assert_eq!(
        sha512_hex(&replica.read_asset_bytes(pulled).unwrap()),
        sha512_hex(&last_payload)
    );

    drop(ws);
    drop(replica);
    assert!(fsck(src_dir.path(), false, None).unwrap().starts_with("OK."));
    assert!(fsck(replica_dir.path(), false, None).unwrap().starts_with("OK."));
    drop(handle);
}
