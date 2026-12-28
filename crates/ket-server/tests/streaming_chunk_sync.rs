//! End-to-end tests for `ket-server` resumable streaming chunk sync:
//! - Pushing and pulling a >32 MiB binary (34 MiB) cleanly without raising the 32 MiB JSON RPC body limit,
//! - Resuming an interrupted push by skipping already-uploaded chunks via `/sync/chunks/missing`,
//! - Incremental push/pull of a small edit in a multi-MB binary transferring only affected chunks,
//! - Streaming blob download (`/sync/blobs/{manifest}`) and partial `Range` chunk downloads.

use ket_crypto::{ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_daemon::remote::{self, RemoteAuth};
use ket_daemon::workspace::maintenance::fsck;
use ket_daemon::{
    init_ket_workspace_in, land_human_lens, open_human_lens, KetWorkspaceServer, McpProfile,
};
use ket_lang::sha512_hex;
use ket_server::{KetServerConfig, KetServerHandle};
use sha2::{Digest, Sha512};
use std::fs::{self, File};
use std::io::Write;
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

fn start_server(dev_key: &ActorKeyPair) -> (KetServerHandle, String, String, tempfile::TempDir) {
    let srv_dir = tempfile::tempdir().unwrap();
    let admin_token = "admin-chunk-sync-test";
    let cfg = KetServerConfig::local(srv_dir.path(), "127.0.0.1:0", admin_token).unwrap();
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
    (handle, repo_url, token, srv_dir)
}

#[test]
fn streaming_chunk_sync_transfers_over_32_mib_binary_resumably_and_incrementally() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) =
        init_ket_workspace_in(src_dir.path(), "dev", Some(key_home.path())).unwrap();
    let (handle, repo_url, bearer_token, _srv_dir) = start_server(&dev_key);
    let auth = RemoteAuth::bearer(bearer_token.clone());

    let big_path = src_dir.path().join("dataset_34mib.bin");
    let page_base = pseudo_random(1024 * 1024, 4242);
    let mut f = File::create(&big_path).unwrap();
    let mut expected_hasher = Sha512::new();
    for i in 0..34u8 {
        let mut page = page_base.clone();
        page[0] = i;
        page[123_456] = i.wrapping_mul(13);
        f.write_all(&page).unwrap();
        expected_hasher.update(&page);
    }
    drop(f);
    let expected_sha512 = hex::encode(expected_hasher.finalize());

    let ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    let asset = ws.repo.graph.find_asset_by_path("dataset_34mib.bin").unwrap();
    let blob_ref = asset.blob_ref.as_ref().unwrap().clone();
    assert_eq!(blob_ref.byte_len, 34 * 1024 * 1024);
    assert_eq!(blob_ref.sha512, expected_sha512);

    let (_, all_chunks) = ws
        .object_store
        .chunk_store()
        .collect_closure_for_blob_ref(&blob_ref)
        .unwrap();
    assert!(all_chunks.len() >= 34);
    let preupload_count = all_chunks.len() / 2;
    let agent = remote::build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(60));
    for ch in &all_chunks[..preupload_count] {
        let bytes = ws
            .object_store
            .chunk_store()
            .get_chunk_verified(ch)
            .unwrap();
        let url = format!("{repo_url}/sync/chunks/{ch}");
        let resp = agent
            .put(&url)
            .header("Authorization", &format!("Bearer {bearer_token}"))
            .header("Content-Type", "application/octet-stream")
            .send(&bytes[..])
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    let resumed_push = remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();
    assert_eq!(
        resumed_push.uploaded_chunks,
        all_chunks.len() - preupload_count,
        "resumed push must skip already-uploaded chunks via /sync/chunks/missing"
    );

    let first_chunk = &all_chunks[0];
    let range_url = format!("{repo_url}/sync/chunks/{first_chunk}");
    let mut range_resp = agent
        .get(&range_url)
        .header("Authorization", &format!("Bearer {bearer_token}"))
        .header("Range", "bytes=0-63")
        .call()
        .unwrap();
    assert_eq!(range_resp.status().as_u16(), 206);
    let partial = range_resp.body_mut().read_to_vec().unwrap();
    assert_eq!(partial.len(), 64);

    let manifest_hash = blob_ref.chunk_manifest.as_deref().unwrap();
    let stream_url = format!("{repo_url}/sync/blobs/{manifest_hash}");
    let mut stream_resp = agent
        .get(&stream_url)
        .header("Authorization", &format!("Bearer {bearer_token}"))
        .call()
        .unwrap();
    assert_eq!(stream_resp.status().as_u16(), 200);
    let mut streamed_hasher = Sha512::new();
    let mut reader = stream_resp.body_mut().as_reader();
    let streamed_len = std::io::copy(&mut reader, &mut streamed_hasher).unwrap();
    assert_eq!(streamed_len, 34 * 1024 * 1024);
    assert_eq!(hex::encode(streamed_hasher.finalize()), expected_sha512);

    let replica_dir = tempfile::tempdir().unwrap();
    let mut replica =
        KetWorkspaceServer::new(replica_dir.path(), None, McpProfile::Full).unwrap();
    replica
        .keys
        .register_public_key("dev", &dev_key.public_key_b64);
    replica
        .policies
        .insert("dev".into(), CapabilityPolicy::operator_full());
    let pulled = remote::pull_url(&mut replica, &repo_url, Some(&auth)).unwrap();
    assert_eq!(pulled.downloaded_chunks, all_chunks.len());

    let pulled_asset = replica
        .repo
        .graph
        .find_asset_by_path("dataset_34mib.bin")
        .unwrap();
    let pulled_out = replica_dir.path().join("verified_34mib.bin");
    replica
        .object_store
        .chunk_store()
        .write_blob_to_file(
            pulled_asset.blob_ref.as_ref().unwrap(),
            &pulled_out,
            &ket_lang::StorageCodecRegistry::default(),
        )
        .unwrap();
    let mut f_out = File::open(&pulled_out).unwrap();
    let mut out_hasher = Sha512::new();
    std::io::copy(&mut f_out, &mut out_hasher).unwrap();
    assert_eq!(hex::encode(out_hasher.finalize()), expected_sha512);

    drop(ws);
    drop(replica);
    assert!(fsck(src_dir.path(), false, None).unwrap().starts_with("OK."));
    assert!(fsck(replica_dir.path(), false, None).unwrap().starts_with("OK."));
    drop(handle);
}

#[test]
fn hosted_server_small_edit_in_multimb_binary_transfers_only_affected_chunks() {
    let src_dir = tempfile::tempdir().unwrap();
    let key_home = tempfile::tempdir().unwrap();
    let (_, _, dev_key) =
        init_ket_workspace_in(src_dir.path(), "dev", Some(key_home.path())).unwrap();
    let (handle, repo_url, bearer_token, _srv_dir) = start_server(&dev_key);
    let auth = RemoteAuth::bearer(bearer_token);

    let mut payload = pseudo_random(4 * 1024 * 1024, 9001);
    fs::write(src_dir.path().join("model.onnx"), &payload).unwrap();
    let mut ws = KetWorkspaceServer::new(src_dir.path(), None, McpProfile::Full)
        .unwrap()
        .with_key_home(key_home.path().to_path_buf());
    remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();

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

    let lens = tempfile::tempdir().unwrap();
    open_human_lens(&ws.registry, &ws.repo.graph, lens.path(), "F0").unwrap();
    let mid = payload.len() / 2;
    for b in &mut payload[mid..mid + 128] {
        *b ^= 0x3C;
    }
    fs::write(lens.path().join("model.onnx"), &payload).unwrap();
    land_human_lens(lens.path(), &mut ws, "dev", "tweak 128 bytes").unwrap();

    let inc_push = remote::push_url(&ws, &repo_url, Some(&auth)).unwrap();
    assert!(
        inc_push.uploaded_chunks <= 2,
        "expected <= 2 uploaded chunks over HTTP, got {}",
        inc_push.uploaded_chunks
    );
    assert!(
        inc_push.transferred_chunk_bytes < 1_500_000,
        "expected compact HTTP chunk transfer, got {} bytes",
        inc_push.transferred_chunk_bytes
    );

    let inc_pull = remote::pull_url(&mut replica, &repo_url, Some(&auth)).unwrap();
    assert!(
        inc_pull.downloaded_chunks <= 2,
        "expected <= 2 downloaded chunks over HTTP, got {}",
        inc_pull.downloaded_chunks
    );
    let pulled_asset = replica
        .repo
        .graph
        .find_asset_by_path("model.onnx")
        .unwrap();
    let restored = replica.read_asset_bytes(pulled_asset).unwrap();
    assert_eq!(sha512_hex(&restored), sha512_hex(&payload));
    drop(handle);
}
