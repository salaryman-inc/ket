//! Integration tests for `#525`: authenticated mixed-history conflict attribution in lens
//! check-edit sidecars (both snapshot and direct paths, plus offline and engine paths) across
//! legacy v1, mixed v1+v2, v2-only, compacted (`KETL1`/`KETL2`), excised, and tampered histories.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ket_core::{ActorType, CausalPatch, GraphOp, Principal};
use ket_crypto::change_set::{
    sign_change_set, sign_format_activation, ApplicationConstraints, AuthorizationContext,
    ChangeSetBuildParams, ChangeSetReplayGuard, ChangeSetWriteGate, FormatActivationPayload,
    MemberPatchPayload, MIN_WRITE_PROTOCOL_VERSION_V2, PROTOCOL_VERSION,
};
use ket_crypto::{sign_patch, ActorKeyPair, CapabilityPolicy};
use ket_workspace::gc::{run_local_gc, GcOptions};
use ket_workspace::log_pack::{log_pack_path, LogPackIndex};
use ket_workspace::log_pack_v2::LogPackV2Index;
use ket_workspace::{
    capture_conflicts_sidecar_snapshot_locked, check_lens_edit_offline, init_ket_workspace_in,
    load_lens_conflicts_sidecar, open_human_lens, refresh_lens_conflicts_sidecar,
    refresh_lens_conflicts_sidecar_from_snapshot, KetWorkspaceServer, LensCheckEditRequest,
    LensConflictsSidecar, LocalLensManifest, McpProfile, NodeChangeProvenance,
    WorkspaceChangeSetPublishOptions, WorkspaceReconciliationApi,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn write_py_repo(src: &Path) {
    fs::create_dir_all(src).unwrap();
    fs::write(src.join("mod_a.py"), "def alpha():\n    return 1\n").unwrap();
    fs::write(src.join("mod_b.py"), "def beta():\n    return 2\n").unwrap();
    fs::write(src.join("mod_c.py"), "def gamma():\n    return 3\n").unwrap();
}

struct SidecarEnv {
    root_dir: tempfile::TempDir,
    src: PathBuf,
    store: PathBuf,
    key_home: PathBuf,
    ws: KetWorkspaceServer,
    operator: ActorKeyPair,
    alice: ActorKeyPair,
    bob: ActorKeyPair,
    carol: ActorKeyPair,
}

impl SidecarEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        let store = src.clone();
        let key_home = dir.path().join("ket-home");
        write_py_repo(&src);

        let (_, _, operator) = init_ket_workspace_in(&src, "operator", Some(&key_home)).unwrap();
        let mut ws = KetWorkspaceServer::new_with_key_home(
            &src,
            None,
            McpProfile::Full,
            Some(key_home.clone()),
        )
        .unwrap();

        let alice = ActorKeyPair::generate("alice").unwrap();
        let bob = ActorKeyPair::generate("bob").unwrap();
        let carol = ActorKeyPair::generate("carol").unwrap();
        for kp in [&alice, &bob, &carol] {
            ws.keys.register_public_key(&kp.actor_id, &kp.public_key_b64);
            ws.policies
                .insert(kp.actor_id.clone(), CapabilityPolicy::operator_full());
            ws.human_actors.insert(kp.actor_id.clone());
        }
        ws.persist_all().unwrap();

        Self {
            root_dir: dir,
            src,
            store,
            key_home,
            ws,
            operator,
            alice,
            bob,
            carol,
        }
    }

    fn reopen(&mut self) {
        self.ws = KetWorkspaceServer::new_with_key_home(
            &self.src,
            None,
            McpProfile::Full,
            Some(self.key_home.clone()),
        )
        .unwrap();
    }

    fn activate_v2(&mut self) {
        let activation = sign_format_activation(
            &self.operator,
            FormatActivationPayload {
                activation_log_index: self.ws.audit_entry_count() as u64,
                authorized_by: self.operator.actor_id.clone(),
                min_write_protocol_version: MIN_WRITE_PROTOCOL_VERSION_V2,
                prev_tip_hash_sha512: self.ws.audit_tip_hash(),
                protocol_version: PROTOCOL_VERSION,
                repository_workspace_id: self.ws.workspace_id(),
                timestamp: 1_767_225_600,
            },
        )
        .unwrap();
        self.ws
            .activate_change_set_format_with_gate(
                ChangeSetWriteGate::with_writes_enabled(true),
                activation,
                Some(1_767_225_600),
            )
            .unwrap();
    }

    fn node_id(&self, module: &str, name: &str) -> String {
        self.ws
            .repo
            .graph
            .nodes
            .values()
            .find(|n| n.module == module && n.name == name)
            .unwrap_or_else(|| panic!("missing node {module}::{name}"))
            .id
            .clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_v1(
        &mut self,
        signer: &ActorKeyPair,
        patch_id: &str,
        intent: &str,
        goal_id: Option<&str>,
        session_id: Option<&str>,
        parents: Vec<String>,
        mutations: Vec<(String, String)>,
    ) {
        let base_frontier = self.ws.repo.frontier_id();
        let read_deps: Vec<String> = mutations.iter().map(|(nid, _)| nid.clone()).collect();
        let mutates: Vec<GraphOp> = mutations
            .into_iter()
            .map(|(node_id, new_body)| GraphOp::MutateBody {
                node_id,
                new_body,
                new_edges: vec![],
                new_symbol_spans: None,
                new_blob_ref: None,
            })
            .collect();
        let mut patch = CausalPatch {
            id: patch_id.into(),
            author: signer.actor_id.clone(),
            intent: intent.into(),
            goal_id: goal_id.map(str::to_owned),
            base_frontier,
            parents,
            assumes: vec![],
            mutates,
            witnesses: vec![],
            principal: Some(Principal {
                actor_id: signer.actor_id.clone(),
                actor_type: ActorType::Human,
                delegated_by: signer.actor_id.clone(),
                session_id: session_id.map(str::to_owned),
            }),
            signature: None,
            read_deps,
            removed_witnesses: vec![],
            co_signed: false,
            authorization: None,
            metadata: BTreeMap::from([("patchTag".into(), patch_id.into())]),
        };
        sign_patch(&mut patch, signer).unwrap();
        let default_track = self.ws.default_landing_track();
        self.ws
            .tracks
            .land_in_track_with(&default_track, patch.clone(), |_, _| Ok(()))
            .unwrap();
        ket_lang::replay_frontier_batch_on_repo(
            &self.ws.registry,
            &mut self.ws.repo,
            std::slice::from_ref(&patch),
        )
        .unwrap();
        self.ws.log.stage(patch).unwrap();
        self.ws.persist_all().unwrap();
    }

    fn publish_v2(
        &mut self,
        signer: &ActorKeyPair,
        external_parents: Vec<String>,
        members: Vec<MemberPatchPayload>,
    ) {
        let base_frontier = self.ws.repo.frontier_id();
        let default_track = self.ws.default_landing_track();
        let params = ChangeSetBuildParams {
            repository: self.ws.repository_binding().unwrap(),
            author: signer.actor_id.clone(),
            principal: Some(Principal {
                actor_id: signer.actor_id.clone(),
                actor_type: ActorType::Human,
                delegated_by: signer.actor_id.clone(),
                session_id: members
                    .first()
                    .and_then(|m| m.principal.as_ref().and_then(|p| p.session_id.clone())),
            }),
            base_frontier: base_frontier.clone(),
            parents: external_parents,
            intent: format!("change set by {}", signer.actor_id),
            goal_id: None,
            metadata: BTreeMap::new(),
            authorization_context: AuthorizationContext {
                cert_digest_sha256: None,
                cert_id: None,
                policy_context_digest_sha512: None,
                solve_mode: "immediate".into(),
                target_track: default_track.clone(),
            },
            application_constraints: ApplicationConstraints::atomic_default(false),
        };
        let change_set = sign_change_set(signer, &params, members).unwrap();
        let cosigner_certs = BTreeMap::new();
        let mut opts = WorkspaceChangeSetPublishOptions::new(&cosigner_certs);
        opts.verify.expected_target_track = Some(&default_track);
        opts.verify.expected_base_frontier = Some(&base_frontier);
        let replay_guard = ChangeSetReplayGuard::default();
        self.ws
            .publish_signed_change_set_with_gate(
                ChangeSetWriteGate::with_writes_enabled(true),
                &change_set,
                &opts,
                &replay_guard,
                None,
            )
            .unwrap();
    }

    fn excise_patches(&mut self, patch_ids: &[&str]) {
        let mut args = json!({
            "requesterId": self.operator.actor_id,
            "patchIds": patch_ids,
            "reason": "excise test edit",
            "dryRun": false,
            "prepareOnly": true,
        });
        let prep = self.ws.call_tool("ket_excise_actor", &args).unwrap();
        assert_eq!(prep["ok"], true, "{prep}");
        let payload = B64
            .decode(prep["canonicalPayloadB64"].as_str().unwrap())
            .unwrap();
        let sig = self.operator.sign_bytes(&payload).unwrap();
        args["prepareOnly"] = json!(false);
        args["nonce"] = prep["nonce"].clone();
        args["timestamp"] = prep["timestamp"].clone();
        args["requesterSignature"] = json!(sig);
        let resp = self.ws.call_tool("ket_excise_actor", &args).unwrap();
        assert_eq!(resp["ok"], true, "{resp}");
    }

    fn open_lens(&self, name: &str) -> PathBuf {
        let dir = self.root_dir.path().join(name);
        open_human_lens(
            &self.ws.registry,
            &self.ws.repo.graph,
            &dir,
            &self.ws.repo.frontier_id(),
        )
        .unwrap();
        dir
    }
}

#[allow(clippy::too_many_arguments)]
fn make_v2_member(
    patch_id: &str,
    author: &str,
    base_frontier: &str,
    parents: Vec<String>,
    node_id: &str,
    new_body: &str,
    intent: &str,
    goal_id: Option<&str>,
    session_id: Option<&str>,
) -> MemberPatchPayload {
    MemberPatchPayload {
        assumes: vec![],
        author: author.into(),
        base_frontier: base_frontier.into(),
        co_signed: false,
        goal_id: goal_id.map(str::to_owned),
        intent: intent.into(),
        metadata: BTreeMap::from([("memberTag".into(), patch_id.into())]),
        mutates: vec![GraphOp::MutateBody {
            node_id: node_id.into(),
            new_body: new_body.into(),
            new_edges: vec![],
            new_symbol_spans: None,
            new_blob_ref: None,
        }],
        parents,
        patch_id: patch_id.into(),
        principal: Some(Principal {
            actor_id: author.into(),
            actor_type: ActorType::Human,
            delegated_by: author.into(),
            session_id: session_id.map(str::to_owned),
        }),
        protocol_version: PROTOCOL_VERSION,
        read_deps: vec![node_id.into()],
        removed_witnesses: vec![],
        witnesses: vec![],
    }
}

fn competing_patch_for<'a>(
    sidecar: &'a LensConflictsSidecar,
    file: &str,
    node_id: &str,
) -> Option<&'a NodeChangeProvenance> {
    sidecar
        .files
        .get(file)?
        .concurrent_modifications
        .iter()
        .find(|w| w.node_id == node_id)
        .and_then(|w| w.competing_patch.as_ref())
}

#[allow(clippy::too_many_arguments)]
fn assert_all_paths_attribute(
    ws: &KetWorkspaceServer,
    store: &Path,
    lens_dir: &Path,
    file: &str,
    node_id: &str,
    expected_patch_id: &str,
    expected_author: &str,
    expected_intent: &str,
    expected_frontier: &str,
) {
    let snap = capture_conflicts_sidecar_snapshot_locked(ws).unwrap();
    let snap_sidecar = refresh_lens_conflicts_sidecar_from_snapshot(&snap, lens_dir).unwrap();
    let direct_sidecar = refresh_lens_conflicts_sidecar(ws, lens_dir).unwrap();
    let manifest = LocalLensManifest::load(lens_dir).unwrap();
    let req = LensCheckEditRequest::from_lens_file(lens_dir, &manifest, file).unwrap();
    let offline_report = check_lens_edit_offline(store, &req).unwrap();
    let engine_report = ws.check_lens_edit(&req).unwrap();

    for (label, prov) in [
        ("snapshot", competing_patch_for(&snap_sidecar, file, node_id)),
        ("direct", competing_patch_for(&direct_sidecar, file, node_id)),
        (
            "offline",
            offline_report
                .concurrent_modifications
                .iter()
                .find(|w| w.node_id == node_id)
                .and_then(|w| w.competing_patch.as_ref()),
        ),
        (
            "engine",
            engine_report
                .concurrent_modifications
                .iter()
                .find(|w| w.node_id == node_id)
                .and_then(|w| w.competing_patch.as_ref()),
        ),
    ] {
        let prov = prov.unwrap_or_else(|| {
            panic!("{label}: missing competing_patch for {file}:{node_id}")
        });
        assert_eq!(prov.patch_id, expected_patch_id, "{label} patch_id");
        assert_eq!(prov.author, expected_author, "{label} author");
        assert_eq!(prov.intent, expected_intent, "{label} intent");
        assert_eq!(
            prov.frontier.as_deref(),
            Some(expected_frontier),
            "{label} frontier"
        );
    }
}

#[test]
fn legacy_v1_and_compacted_ketl1_sidecar_snapshot_direct_and_offline() {
    let mut env = SidecarEnv::new();
    let id_a = env.node_id("mod_a", "alpha");
    let id_b = env.node_id("mod_b", "beta");

    let lens_f0 = env.open_lens("lens_f0");
    let alice = env.alice.clone();
    let bob = env.bob.clone();

    env.commit_v1(
        &alice,
        "p_v1_alice",
        "alice updates alpha",
        Some("goal-a"),
        Some("sess-a"),
        vec![],
        vec![(id_a.clone(), "def alpha():\n    return 11\n".into())],
    );
    let lens_f1 = env.open_lens("lens_f1");

    env.commit_v1(
        &bob,
        "p_v1_bob",
        "bob updates beta",
        Some("goal-b"),
        Some("sess-b"),
        vec![],
        vec![(id_b.clone(), "def beta():\n    return 22\n".into())],
    );

    fs::write(lens_f0.join("mod_a.py"), "def alpha():\n    return 100\n").unwrap();
    fs::write(lens_f0.join("mod_b.py"), "def beta():\n    return 200\n").unwrap();
    fs::write(lens_f1.join("mod_b.py"), "def beta():\n    return 201\n").unwrap();

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_a.py",
        &id_a,
        "p_v1_alice",
        "alice",
        "alice updates alpha",
        "F1",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_b.py",
        &id_b,
        "p_v1_bob",
        "bob",
        "bob updates beta",
        "F2",
    );

    let gc = run_local_gc(
        &env.store,
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(gc.sealed_log_entries >= 2);
    assert!(LogPackIndex::open(&log_pack_path(&env.store.join(".ket"))).is_ok());

    env.reopen();
    assert!(
        !env.ws.repo.frontier_snapshots.contains_key("F1"),
        "reopened compacted repo must replay F1 from KETL1 rather than cache"
    );

    let carol = env.carol.clone();
    env.commit_v1(
        &carol,
        "p_v1_carol_tail",
        "carol updates beta post-compact",
        None,
        None,
        vec!["p_v1_bob".into()],
        vec![(id_b.clone(), "def beta():\n    return 33\n".into())],
    );

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_a.py",
        &id_a,
        "p_v1_alice",
        "alice",
        "alice updates alpha",
        "F1",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f1,
        "mod_b.py",
        &id_b,
        "p_v1_carol_tail",
        "carol",
        "carol updates beta post-compact",
        "F3",
    );
}

#[test]
fn mixed_v1_v2_excision_and_compacted_ketl2_preserve_v2_member_authors() {
    let mut env = SidecarEnv::new();
    let id_a = env.node_id("mod_a", "alpha");
    let id_b = env.node_id("mod_b", "beta");
    let id_c = env.node_id("mod_c", "gamma");
    let alice = env.alice.clone();
    let bob = env.bob.clone();
    let carol = env.carol.clone();

    let lens_f0 = env.open_lens("lens_f0");

    env.commit_v1(
        &alice,
        "p_v1_alice",
        "alice legacy alpha and beta",
        Some("goal-legacy"),
        Some("sess-alice"),
        vec![],
        vec![
            (id_a.clone(), "def alpha():\n    return 10\n".into()),
            (id_b.clone(), "def beta():\n    return 20\n".into()),
        ],
    );
    let lens_f1 = env.open_lens("lens_f1");

    env.activate_v2();

    let f1 = env.ws.repo.frontier_id();
    env.publish_v2(
        &bob,
        vec!["p_v1_alice".into()],
        vec![
            make_v2_member(
                "p_v2_bob_alpha",
                "bob",
                &f1,
                vec!["p_v1_alice".into()],
                &id_a,
                "def alpha():\n    return 100\n",
                "bob v2 alpha member",
                Some("goal-bob-alpha"),
                Some("sess-bob"),
            ),
            make_v2_member(
                "p_v2_bob_gamma",
                "bob",
                &f1,
                vec![],
                &id_c,
                "def gamma():\n    return 300\n",
                "bob v2 gamma member",
                Some("goal-bob-gamma"),
                Some("sess-bob"),
            ),
        ],
    );

    let f2 = env.ws.repo.frontier_id();
    env.publish_v2(
        &carol,
        vec!["p_v2_bob_alpha".into()],
        vec![make_v2_member(
            "p_v2_carol_alpha",
            "carol",
            &f2,
            vec!["p_v2_bob_alpha".into()],
            &id_a,
            "def alpha():\n    return 1000\n",
            "carol v2 alpha member",
            Some("goal-carol-alpha"),
            Some("sess-carol"),
        )],
    );

    fs::write(lens_f0.join("mod_a.py"), "def alpha():\n    return 777\n").unwrap();
    fs::write(lens_f0.join("mod_b.py"), "def beta():\n    return 888\n").unwrap();
    fs::write(lens_f0.join("mod_c.py"), "def gamma():\n    return 999\n").unwrap();
    fs::write(lens_f1.join("mod_a.py"), "def alpha():\n    return 778\n").unwrap();
    fs::write(lens_f1.join("mod_b.py"), "def beta():\n    return 889\n").unwrap();
    fs::write(lens_f1.join("mod_c.py"), "def gamma():\n    return 998\n").unwrap();

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_a.py",
        &id_a,
        "p_v2_carol_alpha",
        "carol",
        "carol v2 alpha member",
        "F3",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_b.py",
        &id_b,
        "p_v1_alice",
        "alice",
        "alice legacy alpha and beta",
        "F1",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_c.py",
        &id_c,
        "p_v2_bob_gamma",
        "bob",
        "bob v2 gamma member",
        "F2",
    );

    let snap = capture_conflicts_sidecar_snapshot_locked(&env.ws).unwrap();
    let alpha_prov = snap.provenance.get(&id_a).unwrap();
    assert_eq!(alpha_prov.goal_id.as_deref(), Some("goal-carol-alpha"));
    assert_eq!(alpha_prov.session_id.as_deref(), Some("sess-carol"));
    assert_eq!(
        alpha_prov.metadata.get("memberTag").map(String::as_str),
        Some("p_v2_carol_alpha")
    );

    env.excise_patches(&["p_v2_carol_alpha", "p_v2_bob_gamma"]);

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_a.py",
        &id_a,
        "p_v2_bob_alpha",
        "bob",
        "bob v2 alpha member",
        "F2",
    );
    let snap_after_excise = capture_conflicts_sidecar_snapshot_locked(&env.ws).unwrap();
    assert!(
        !snap_after_excise.provenance.contains_key(&id_c),
        "excised v2 member p_v2_bob_gamma must be excluded from provenance"
    );
    let direct_after_excise = refresh_lens_conflicts_sidecar(&env.ws, &lens_f0).unwrap();
    assert!(
        !direct_after_excise.files.contains_key("mod_c.py"),
        "excised sole edit on gamma must not report a concurrent modification"
    );

    let gc = run_local_gc(
        &env.store,
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(gc.sealed_log_entries >= 3);
    assert!(LogPackV2Index::open(&log_pack_path(&env.store.join(".ket"))).is_ok());

    env.reopen();
    assert!(
        env.ws.log.entries.is_empty(),
        "reopened KETL2 workspace has empty legacy PatchLogStore"
    );
    assert!(
        !env.ws.repo.frontier_snapshots.contains_key("F1"),
        "reopened KETL2 workspace must replay F1 from mixed history"
    );

    let live_f = env.ws.repo.frontier_id();
    env.publish_v2(
        &carol,
        vec!["p_v1_alice".into()],
        vec![make_v2_member(
            "p_v2_carol_beta_tail",
            "carol",
            &live_f,
            vec!["p_v1_alice".into()],
            &id_b,
            "def beta():\n    return 222\n",
            "carol post-compact v2 beta",
            Some("goal-carol-beta"),
            Some("sess-carol-tail"),
        )],
    );

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f1,
        "mod_a.py",
        &id_a,
        "p_v2_bob_alpha",
        "bob",
        "bob v2 alpha member",
        "F2",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f1,
        "mod_b.py",
        &id_b,
        "p_v2_carol_beta_tail",
        "carol",
        "carol post-compact v2 beta",
        "F3",
    );
}

#[test]
fn v2_only_excision_and_compacted_ketl2_sidecar_snapshot_direct_and_offline() {
    let mut env = SidecarEnv::new();
    let id_a = env.node_id("mod_a", "alpha");
    let id_b = env.node_id("mod_b", "beta");
    let alice = env.alice.clone();
    let bob = env.bob.clone();

    env.activate_v2();
    let lens_f0 = env.open_lens("lens_f0");

    env.publish_v2(
        &alice,
        vec![],
        vec![
            make_v2_member(
                "p_v2_alice_a",
                "alice",
                "F0",
                vec![],
                &id_a,
                "def alpha():\n    return 12\n",
                "alice v2 alpha",
                Some("goal-a1"),
                Some("sess-a1"),
            ),
            make_v2_member(
                "p_v2_alice_b",
                "alice",
                "F0",
                vec![],
                &id_b,
                "def beta():\n    return 24\n",
                "alice v2 beta",
                Some("goal-b1"),
                Some("sess-a1"),
            ),
        ],
    );
    let lens_f1 = env.open_lens("lens_f1");

    env.publish_v2(
        &bob,
        vec!["p_v2_alice_a".into()],
        vec![make_v2_member(
            "p_v2_bob_a",
            "bob",
            "F1",
            vec!["p_v2_alice_a".into()],
            &id_a,
            "def alpha():\n    return 48\n",
            "bob v2 alpha override",
            Some("goal-a2"),
            Some("sess-b2"),
        )],
    );

    assert!(env.ws.log.entries.is_empty());
    fs::write(lens_f0.join("mod_a.py"), "def alpha():\n    return 500\n").unwrap();
    fs::write(lens_f0.join("mod_b.py"), "def beta():\n    return 600\n").unwrap();
    fs::write(lens_f1.join("mod_a.py"), "def alpha():\n    return 501\n").unwrap();

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_a.py",
        &id_a,
        "p_v2_bob_a",
        "bob",
        "bob v2 alpha override",
        "F2",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_b.py",
        &id_b,
        "p_v2_alice_b",
        "alice",
        "alice v2 beta",
        "F1",
    );
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f1,
        "mod_a.py",
        &id_a,
        "p_v2_bob_a",
        "bob",
        "bob v2 alpha override",
        "F2",
    );

    let gc = run_local_gc(
        &env.store,
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(gc.sealed_log_entries >= 2);
    assert!(LogPackV2Index::open(&log_pack_path(&env.store.join(".ket"))).is_ok());
    env.reopen();

    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f1,
        "mod_a.py",
        &id_a,
        "p_v2_bob_a",
        "bob",
        "bob v2 alpha override",
        "F2",
    );

    env.excise_patches(&["p_v2_bob_a"]);
    assert_all_paths_attribute(
        &env.ws,
        &env.store,
        &lens_f0,
        "mod_a.py",
        &id_a,
        "p_v2_alice_a",
        "alice",
        "alice v2 alpha",
        "F1",
    );
}

#[test]
fn integrity_failures_fail_closed_without_silent_fallback() {
    let mut env = SidecarEnv::new();
    let id_a = env.node_id("mod_a", "alpha");
    let alice = env.alice.clone();
    let bob = env.bob.clone();

    let lens_f0 = env.open_lens("lens_f0");
    env.commit_v1(
        &alice,
        "p_v1_alice",
        "alice legacy alpha",
        None,
        None,
        vec![],
        vec![(id_a.clone(), "def alpha():\n    return 10\n".into())],
    );
    env.activate_v2();
    env.publish_v2(
        &bob,
        vec!["p_v1_alice".into()],
        vec![make_v2_member(
            "p_v2_bob",
            "bob",
            "F1",
            vec!["p_v1_alice".into()],
            &id_a,
            "def alpha():\n    return 20\n",
            "bob v2 alpha",
            None,
            None,
        )],
    );
    fs::write(lens_f0.join("mod_a.py"), "def alpha():\n    return 999\n").unwrap();
    let manifest = LocalLensManifest::load(&lens_f0).unwrap();
    let req = LensCheckEditRequest::from_lens_file(&lens_f0, &manifest, "mod_a.py").unwrap();

    let bogus_bob = ActorKeyPair::generate("bob").unwrap();
    env.ws
        .keys
        .register_public_key("bob", &bogus_bob.public_key_b64);

    let snap_err = capture_conflicts_sidecar_snapshot_locked(&env.ws).unwrap_err();
    assert!(
        snap_err.contains("Audit verification failed"),
        "snapshot path must fail closed on signature verification error: {snap_err}"
    );
    let direct_err = refresh_lens_conflicts_sidecar(&env.ws, &lens_f0).unwrap_err();
    assert!(
        direct_err.contains("Audit verification failed"),
        "direct path must fail closed on signature verification error: {direct_err}"
    );
    let engine_err = env.ws.check_lens_edit(&req).unwrap_err();
    assert!(
        engine_err.contains("Audit verification failed"),
        "engine check_lens_edit must fail closed on signature verification error: {engine_err}"
    );
    assert!(
        load_lens_conflicts_sidecar(&lens_f0).unwrap().is_none(),
        "failed direct refresh must not write a sidecar"
    );

    env.ws.keys.register_public_key("bob", &bob.public_key_b64);

    let state_path = env.store.join(".ket").join("state.json");
    let orig_state = fs::read_to_string(&state_path).unwrap();
    let mut tampered_state: Value = serde_json::from_str(&orig_state).unwrap();
    tampered_state["logTip"] = json!("0".repeat(128));
    fs::write(
        &state_path,
        serde_json::to_vec_pretty(&tampered_state).unwrap(),
    )
    .unwrap();
    let state_tip_err = check_lens_edit_offline(&env.store, &req).unwrap_err();
    assert!(
        state_tip_err.contains("log tip or entry count mismatch"),
        "offline check_edit must reject state.json logTip mismatch: {state_tip_err}"
    );
    fs::write(&state_path, &orig_state).unwrap();

    let log_path = env.store.join(".ket").join("log.jsonl");
    let orig_log = fs::read_to_string(&log_path).unwrap();
    let tampered_log = orig_log.replacen("bob v2 alpha", "tampered v2 alpha", 1);
    assert_ne!(orig_log, tampered_log);
    fs::write(&log_path, &tampered_log).unwrap();
    let offline_log_err = check_lens_edit_offline(&env.store, &req).unwrap_err();
    assert!(
        offline_log_err.contains("Audit verification failed"),
        "offline check_edit must reject tampered log.jsonl: {offline_log_err}"
    );
    fs::write(&log_path, &orig_log).unwrap();

    let gc = run_local_gc(
        &env.store,
        &GcOptions {
            compact: true,
            ..GcOptions::default()
        },
    )
    .unwrap();
    assert!(gc.sealed_log_entries >= 2);
    let pack_path = log_pack_path(&env.store.join(".ket"));
    let mut pack_bytes = fs::read(&pack_path).unwrap();
    let last_idx = pack_bytes.len() - 1;
    pack_bytes[last_idx] ^= 0xFF;
    fs::write(&pack_path, &pack_bytes).unwrap();
    assert!(
        check_lens_edit_offline(&env.store, &req).is_err(),
        "offline check_edit must reject corrupted KETL2 archive"
    );
}
