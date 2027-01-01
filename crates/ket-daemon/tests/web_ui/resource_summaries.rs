use super::*;
use ket_core::ConfidentialityMode;
use ket_crypto::ActorEncryptionKeyPair;
use ket_daemon::init_ket_workspace_in;
use ket_lang::{
    create_default_language_registry, create_default_resource_registry,
    plugin::resource::Handler, sha512_hex, ExternalLanguagePluginPin, ExternalPluginAdapter,
    SandboxPolicy,
};
use std::path::Path;

const HEADER_WORKER: &str = include_str!("../../../../plugins/resources/header.py");

fn attach_header_viewer(ws: &mut KetWorkspaceServer, script_dir: &Path) {
    let script = script_dir.join("header_worker.py");
    fs::write(&script, HEADER_WORKER).unwrap();
    let pin = ExternalLanguagePluginPin {
        id: "header".into(),
        extensions: vec![".hdr".into()],
        entry_path: script.display().to_string(),
        expected_sha512: sha512_hex(HEADER_WORKER.as_bytes()),
    };
    let worker = ExternalPluginAdapter::new_resource(
        pin,
        SandboxPolicy::for_timeout(Duration::from_secs(5)),
    )
    .unwrap();
    let handler = Arc::new(
        Handler::new(
            worker,
            1,
            1,
            &["resource.diff".into(), "resource.inspect".into()].into(),
        )
        .unwrap(),
    );
    let mut resources = create_default_resource_registry();
    resources.register_plugin(
        "header".into(),
        false,
        |path, _| path.to_ascii_lowercase().ends_with(".hdr"),
        move || Ok(Arc::clone(&handler)),
    );
    let mut lang = create_default_language_registry();
    lang.set_resource_registry(Arc::new(resources));
    lang.set_opaque_paths(&ws.superposition_policy.opaque_paths);
    ws.registry = Arc::new(lang);
}

fn land_asset_edit(
    ws: &mut KetWorkspaceServer,
    key: &ActorKeyPair,
    file_name: &str,
    content: &str,
) {
    let node_id = ws
        .repo
        .graph
        .find_asset_by_path(file_name)
        .unwrap_or_else(|| panic!("missing asset {file_name}"))
        .id
        .clone();
    let prep = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": key.actor_id,
                "nodeId": node_id,
                "intent": format!("Update {file_name}"),
                "code": content,
                "prepareOnly": true,
            }),
        )
        .unwrap();
    assert_eq!(prep["ok"], true, "{prep}");
    let mut patch: CausalPatch = serde_json::from_value(prep["unsignedPatch"].clone()).unwrap();
    let sig = sign_patch(&mut patch, key).unwrap();
    let res = ws
        .call_tool(
            "ket_land",
            &json!({
                "actorId": key.actor_id,
                "nodeId": node_id,
                "intent": format!("Update {file_name}"),
                "code": content,
                "prepareOnly": false,
                "clientSignature": sig,
            }),
        )
        .unwrap();
    assert_eq!(res["status"], "collapsed", "{res}");
}

fn fetch_ui_state(daemon: &KetHttpDaemon, query: &str) -> Value {
    let mut resp = agent()
        .get(format!("{}/api/ui/state{query}", daemon.addr))
        .header("Authorization", format!("Bearer {}", daemon.token()))
        .call()
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    resp.body_mut().read_json().unwrap()
}

#[test]
fn reopened_audit_log_preserves_multi_frontier_resource_summaries_acls_and_cache_bounds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let home = tmp.path().join("ket-home");
    fs::create_dir(&root).unwrap();
    for (name, body) in [
        ("alpha.hdr", "KET1alpha"),
        ("beta.hdr", "KET1beta"),
        ("gamma.hdr", "KET1gamma"),
        ("opaque.hdr", "KET1opaque"),
    ] {
        fs::write(root.join(name), body).unwrap();
    }

    let (_, _, owner_kp) = init_ket_workspace_in(&root, "owner", Some(&home)).unwrap();
    let owner_enc = ActorEncryptionKeyPair::generate_bound(&owner_kp).unwrap();
    let writer = ActorKeyPair::generate("writer").unwrap();
    let restricted = ActorKeyPair::generate("restricted").unwrap();
    let alpha_id;
    let beta_id;
    let gamma_id;
    let secret_id;
    {
        let mut ws = KetWorkspaceServer::new(&root, Some(root.clone()), McpProfile::Full)
            .unwrap()
            .with_key_home(&home);
        ws.register_public_key_agent(
            "writer",
            &writer.public_key_b64,
            CapabilityPolicy::operator_enrolled(),
        );
        alpha_id = ws
            .repo
            .graph
            .find_asset_by_path("alpha.hdr")
            .unwrap()
            .id
            .clone();
        beta_id = ws
            .repo
            .graph
            .find_asset_by_path("beta.hdr")
            .unwrap()
            .id
            .clone();
        gamma_id = ws
            .repo
            .graph
            .find_asset_by_path("gamma.hdr")
            .unwrap()
            .id
            .clone();

        ws.register_public_key_agent(
            "restricted",
            &restricted.public_key_b64,
            CapabilityPolicy {
                allowed_nodes: vec!["*".to_string()],
                allowed_read_modules: vec!["public_only".to_string()],
                ..CapabilityPolicy::default()
            },
        );
        ws.superposition_policy
            .opaque_paths
            .insert("opaque.hdr".to_string());
        let secret_node = ket_lang::asset_node("secret.hdr", b"KET1secret");
        let rep = ws
            .add_confidential_node(
                "secret/hdr",
                &secret_node,
                ConfidentialityMode::OpaqueScope,
                Some(&owner_kp),
                Some(&owner_enc),
            )
            .unwrap();
        secret_id = rep.encrypted_node_ids[0].clone();

        land_asset_edit(&mut ws, &writer, "alpha.hdr", "KET2alpha");
        land_asset_edit(&mut ws, &writer, "beta.hdr", "KET2beta");
        land_asset_edit(&mut ws, &writer, "gamma.hdr", "KET2gamma");
        land_asset_edit(&mut ws, &writer, "opaque.hdr", "KET2opaque");
        ws.persist_all().unwrap();
    }

    let mut reopened = KetWorkspaceServer::new(&root, Some(root.clone()), McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    assert!(reopened.repo.frontier_snapshots.contains_key("F0"));
    assert!(reopened.repo.frontier_snapshots.contains_key("F5"));
    assert!(!reopened.repo.frontier_snapshots.contains_key("F1"));
    assert!(!reopened.repo.frontier_snapshots.contains_key("F2"));
    assert!(!reopened.repo.frontier_snapshots.contains_key("F3"));
    assert!(!reopened.repo.frontier_snapshots.contains_key("F4"));
    attach_header_viewer(&mut reopened, tmp.path());

    let shared = Arc::new(Mutex::new(reopened));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();

    let full = fetch_ui_state(&daemon, "?actorId=writer");
    let entries = full["auditLog"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 5);
    assert!(entries[0]["resourceSummaries"]
        .as_object()
        .unwrap()
        .is_empty());
    assert_eq!(
        entries[1]["resourceSummaries"][&alpha_id],
        "alpha.hdr — Header 4b455431 -> 4b455432"
    );
    assert_eq!(
        entries[2]["resourceSummaries"][&beta_id],
        "beta.hdr — Header 4b455431 -> 4b455432"
    );
    assert_eq!(
        entries[3]["resourceSummaries"][&gamma_id],
        "gamma.hdr — Header 4b455431 -> 4b455432"
    );
    assert!(
        entries[4]["resourceSummaries"]
            .as_object()
            .unwrap()
            .is_empty(),
        "opaque asset must not be summarized: {}",
        entries[4]
    );
    assert!(
        !entries
            .iter()
            .any(|e| e["resourceSummaries"].get(&secret_id).is_some()),
        "confidential asset must never be summarized"
    );

    let scoped = fetch_ui_state(&daemon, "?actorId=restricted");
    assert_eq!(scoped["filtered"], true);
    assert!(
        scoped["auditLog"]["entries"]
            .as_array()
            .unwrap()
            .is_empty(),
        "actor restricted from __assets__ must not see asset audit entries or resourceSummaries: {scoped}"
    );

    let anonymous = fetch_ui_state(&daemon, "");
    assert_eq!(anonymous["filtered"], true);
    let anon_entries = anonymous["auditLog"]["entries"].as_array().unwrap();
    assert_eq!(anon_entries.len(), 4);
    assert!(
        !anon_entries
            .iter()
            .any(|e| e["mutatedNodes"].as_array().unwrap().iter().any(|id| id == &secret_id)),
        "anonymous view must hide opaque-scope audit entry"
    );

    let guard = shared.lock().unwrap();
    assert!(!guard.repo.frontier_snapshots.contains_key("F1"));
    assert!(!guard.repo.frontier_snapshots.contains_key("F2"));
    assert!(!guard.repo.frontier_snapshots.contains_key("F3"));
    assert!(!guard.repo.frontier_snapshots.contains_key("F4"));
}

#[test]
fn reopened_audit_log_enforces_review_budget_and_tail_window() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    for i in 0..10 {
        fs::write(root.join(format!("item_{i}.hdr")), format!("KET0item{i}")).unwrap();
    }

    let writer = ActorKeyPair::generate("writer").unwrap();
    {
        let mut ws = KetWorkspaceServer::new(&root, Some(root.clone()), McpProfile::Full).unwrap();
        ws.register_public_key_agent(
            "writer",
            &writer.public_key_b64,
            CapabilityPolicy::operator_enrolled(),
        );
        for i in 0..10 {
            land_asset_edit(
                &mut ws,
                &writer,
                &format!("item_{i}.hdr"),
                &format!("KET1item{i}"),
            );
        }
        ws.persist_all().unwrap();
    }

    let mut reopened =
        KetWorkspaceServer::new(&root, Some(root.clone()), McpProfile::Full).unwrap();
    assert!(!reopened.repo.frontier_snapshots.contains_key("F5"));
    attach_header_viewer(&mut reopened, tmp.path());

    let daemon = KetHttpDaemon::start(Arc::new(Mutex::new(reopened)), 0).unwrap();
    let state = fetch_ui_state(&daemon, "");
    let entries = state["auditLog"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 10);
    for entry in &entries[..2] {
        assert!(
            entry["resourceSummaries"]
                .as_object()
                .unwrap()
                .is_empty(),
            "entries outside the 8-entry review window must remain unsummarized: {entry}"
        );
    }
    for (offset, entry) in entries[2..].iter().enumerate() {
        let summaries = entry["resourceSummaries"].as_object().unwrap();
        assert_eq!(summaries.len(), 1, "entry {} missing summary: {entry}", offset + 2);
        let text = summaries.values().next().unwrap().as_str().unwrap();
        assert!(
            text.contains(&format!("item_{}.hdr — Header 4b455430 -> 4b455431", offset + 2)),
            "{text}"
        );
    }
}

#[test]
fn reopened_audit_log_degrades_cleanly_without_viewer() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    for (name, body) in [("first.hdr", "KET1a"), ("second.hdr", "KET1b")] {
        fs::write(root.join(name), body).unwrap();
    }

    let writer = ActorKeyPair::generate("writer").unwrap();
    {
        let mut ws = KetWorkspaceServer::new(&root, Some(root.clone()), McpProfile::Full).unwrap();
        ws.register_public_key_agent(
            "writer",
            &writer.public_key_b64,
            CapabilityPolicy::operator_enrolled(),
        );
        land_asset_edit(&mut ws, &writer, "first.hdr", "KET2a");
        land_asset_edit(&mut ws, &writer, "second.hdr", "KET2b");
        ws.persist_all().unwrap();
    }

    let reopened = KetWorkspaceServer::new(&root, Some(root.clone()), McpProfile::Full).unwrap();
    assert!(!reopened.repo.frontier_snapshots.contains_key("F1"));
    let shared = Arc::new(Mutex::new(reopened));
    let daemon = KetHttpDaemon::start(shared.clone(), 0).unwrap();

    let state = fetch_ui_state(&daemon, "");
    let entries = state["auditLog"]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries
        .iter()
        .all(|e| e["resourceSummaries"].as_object().unwrap().is_empty()));
    let guard = shared.lock().unwrap();
    assert!(!guard.repo.frontier_snapshots.contains_key("F1"));
}
