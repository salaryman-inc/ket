//! Real hosted private checkpoints, client verification, signed integration and retirement.
use ket_crypto::{ActorEncryptionKeyPair, ActorKeyPair, CapabilityPolicy, OrgCapabilityPolicy};
use ket_workspace::{
    init_ket_workspace_in,
    remote::{self, sync_private_lenses, RemoteAuth},
    workspace::{private_lens::PrivateDraft, ActorRole},
    KetWorkspaceServer, McpProfile,
};
use ket_server::{KetServerConfig, KetServerHandle};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, sync::Arc};
use tempfile::tempdir;

fn draft(value: &str) -> PrivateDraft {
    PrivateDraft {
        name: "embargo-name".into(),
        intent: "private-note".into(),
        changes: vec![
            json!({"file":"a.ts","code":format!("export function price(): number {{ return {value}; }}\n")}),
        ],
    }
}

#[test]
fn hosted_private_proposal() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().join("project");
    let home = tmp.path().join("home");
    fs::create_dir(&root).unwrap();
    fs::write(
        root.join("a.ts"),
        "export function price(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        root.join("b.ts"),
        "export function count(): number { return 1; }\n",
    )
    .unwrap();
    let (_, _, alice) = init_ket_workspace_in(&root, "alice", Some(&home)).unwrap();
    let mut ws = KetWorkspaceServer::new(&root, None, McpProfile::Full)
        .unwrap()
        .with_key_home(&home);
    ws.set_custom_verifier(Some(Arc::new(|g, w| {
        ket_lang::verify_ts_syntax_and_witnesses(g, w).unwrap()
    })));
    let bob = ActorKeyPair::generate("bob").unwrap();
    let bot = ActorKeyPair::generate("qa").unwrap();
    let eve = ActorKeyPair::generate("eve").unwrap();
    ws.enroll_actor(&bob, ActorRole::Human).unwrap();
    ws.enroll_actor(&bot, ActorRole::Agent).unwrap();
    ws.enroll_actor(&eve, ActorRole::Agent).unwrap();
    ws.update_policy("qa", |policy, _| {
        policy.allowed_read_modules = vec!["a".into()];
    })
    .unwrap();
    let a = ActorEncryptionKeyPair::generate_bound(&alice).unwrap();
    let b = ActorEncryptionKeyPair::generate_bound(&bob).unwrap();
    let q = ActorEncryptionKeyPair::generate_bound(&bot).unwrap();
    let e = ActorEncryptionKeyPair::generate_bound(&eve).unwrap();
    let admin = "synthetic-private-test-admin";
    let mut server = KetServerHandle::start(
        KetServerConfig::local(tmp.path().join("host"), "127.0.0.1:0", admin).unwrap(),
    )
    .unwrap();
    let url = format!("{}/v1/repos/acme/app", server.addr);
    let post = |path: &str, v: Value| -> Value {
        ureq::post(format!("{}{path}", server.addr))
            .header("Authorization", format!("Bearer {admin}"))
            .send_json(v)
            .unwrap()
            .body_mut()
            .read_json()
            .unwrap()
    };
    post(
        "/v1/orgs",
        json!({"orgId":"acme","displayName":"Acme","policy":OrgCapabilityPolicy::new("acme",CapabilityPolicy::operator_full())}),
    );
    post("/v1/orgs/acme/repos", json!({"repo":"app"}));
    let enroll = |k: &ActorKeyPair| {
        post(
            "/v1/repos/acme/app/actors",
            json!({"actorId":k.actor_id,"publicKeyB64":k.public_key_b64,"policy":ws.policies[&k.actor_id]}),
        );
        let token = post(
            "/v1/repos/acme/app/tokens",
            json!({"actorId":k.actor_id,"canWrite":k.actor_id!="qa"}),
        );
        RemoteAuth::bearer(token["token"].as_str().unwrap())
    };
    let aa = enroll(&alice);
    let ba = enroll(&bob);
    let qa = enroll(&bot);
    let ea = enroll(&eve);
    remote::push_url(&ws, &url, Some(&aa)).unwrap();
    let tenant = "ket-tenant-v1:acme/app";
    let recipients = [a.public_only(), b.public_only(), q.public_only()];
    let grants = BTreeMap::from([("qa".into(), 600)]);
    let lens = ws
        .create_private_lens(tenant, &alice, &recipients, &grants, draft("838383"))
        .unwrap();
    let wire = serde_json::to_string(&lens).unwrap();
    for s in [
        "embargo-name",
        "private-note",
        "a.ts",
        "price",
        "838383",
        "decapsulationKeyB64",
    ] {
        assert!(!wire.contains(s));
    }
    assert!(lens.open(tenant, &e, &ws.keys).is_err());
    assert!(lens.open("other", &q, &ws.keys).is_err());
    assert!(!lens.certificate.permits("qa", u64::MAX));
    let other = ws
        .create_private_lens(
            tenant,
            &alice,
            &recipients[..2],
            &BTreeMap::new(),
            draft("4"),
        )
        .unwrap();
    assert!(other
        .certificate
        .ring
        .unwrap_dek(&other.certificate.scope, 1, &q)
        .is_err());
    let mut secrets = ket_crypto::KeyringManifest::new("unrelated", 1);
    secrets.register_encryption_key(&a, &alice).unwrap();
    secrets
        .create_or_rotate_scope(
            "secrets/prod",
            &["alice".into()],
            vec![],
            "alice",
            1,
            &ws.keys,
        )
        .unwrap();
    assert!(secrets.unwrap_dek("secrets/prod", 1, &q).is_err());
    let mut widened = lens.clone();
    widened.certificate.expires.clear();
    assert!(sync_private_lenses(&url, &aa, Some(&widened)).is_err());
    let mut bad = lens.clone();
    bad.revisions[0].ciphertext_b64.push('a');
    assert!(sync_private_lenses(&url, &aa, Some(&bad)).is_err());
    sync_private_lenses(&url, &aa, Some(&lens)).unwrap();
    let reuse = ws
        .create_private_lens(tenant, &alice, &recipients, &grants, draft("77"))
        .unwrap();
    assert!(sync_private_lenses(&url, &aa, Some(&reuse)).is_err());
    assert!(sync_private_lenses(&url, &ea, None).unwrap().is_empty());
    assert!(sync_private_lenses(&url, &ea, Some(&lens)).is_err());
    let public = ureq::get(format!("{url}/proposals"))
        .header(
            "Authorization",
            format!("Bearer {}", ea.bearer_token.as_ref().unwrap()),
        )
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert_eq!(public, "[]");
    let mut current = sync_private_lenses(&url, &qa, None).unwrap().pop().unwrap();
    let view = tmp.path().join("agent-view");
    ws.checkout_private_lens(tenant, &current, &q, &view)
        .unwrap();
    assert!(fs::read_to_string(view.join("a.ts"))
        .unwrap()
        .contains("838383"));
    assert!(!view.join("b.ts").exists());
    assert!(view.join("b.d.ts").exists());
    assert_eq!(
        current.open(tenant, &q, &ws.keys).unwrap().intent,
        "private-note"
    );
    assert!(ws
        .rebase_private_lens(tenant, &mut current, &bot, &q, Some(draft(")")))
        .is_err());
    ws.rebase_private_lens(tenant, &mut current, &bot, &q, Some(draft("42")))
        .unwrap();
    sync_private_lenses(&url, &qa, Some(&current)).unwrap();
    assert!(sync_private_lenses(&url, &qa, Some(&current)).is_err());
    let mut current = sync_private_lenses(&url, &ba, None).unwrap().pop().unwrap();
    for n in [2, 3] {
        let code = format!("export function count(): number {{ return {n}; }}\n");
        let args = json!({"file":"b.ts","code":code});
        let specs = ket_lang::surgical::parse_change_specs(&args, "ket_check").unwrap();
        let edit =
            ket_lang::surgical::compile_change_specs(&ws.registry, &ws.repo.graph, &specs, None)
                .unwrap();
        ws.land_ops_patch_with_signer(
            "alice",
            "public",
            ws.repo.frontier_id(),
            edit.assumes,
            edit.ops,
            Some(&alice),
        )
        .unwrap()
        .unwrap();
        remote::push_url(&ws, &url, Some(&aa)).unwrap();
    }
    assert!(ws
        .declassify_private_lens(tenant, &current, &alice, &a, None, true)
        .is_err());
    ws.rebase_private_lens(tenant, &mut current, &bob, &b, None)
        .unwrap();
    sync_private_lenses(&url, &ba, Some(&current)).unwrap();
    assert!(ws
        .declassify_private_lens(tenant, &current, &bob, &b, None, true)
        .is_err());
    ws.update_policy("alice", |_, approval| *approval = true)
        .unwrap();
    assert!(ws
        .declassify_private_lens(tenant, &current, &alice, &a, None, true)
        .is_err());
    assert!(ws
        .declassify_private_lens(tenant, &current, &alice, &a, Some(&alice), true)
        .is_err());
    let ids = ws
        .declassify_private_lens(tenant, &current, &alice, &a, Some(&bob), true)
        .unwrap();
    assert_eq!(ids.len(), 1);
    assert!(ws
        .rebase_private_lens(tenant, &mut current, &bot, &q, None)
        .is_err());
    let patch = &ws.log.entries.last().unwrap().patch;
    assert!(ket_crypto::verify_patch_signature(patch, &alice));
    assert!(ket_crypto::verify_landing_approval(
        patch.authorization.as_ref().unwrap(),
        &bob
    ));
    let audit = serde_json::to_string(&ws.log.entries[..]).unwrap();
    for s in ["embargo-name", "private-note", "838383"] {
        assert!(!audit.contains(s));
    }
    assert!(audit.contains("return 42"));
    let set_host_policy = |allow| {
        let policy = CapabilityPolicy {
            can_declassify: allow,
            ..CapabilityPolicy::operator_full()
        };
        let record = post(
            "/v1/repos/acme/app/actors",
            json!({"actorId":"alice","publicKeyB64":alice.public_key_b64,"policy":policy}),
        );
        assert!(record.get("privateLenses").is_none());
    };
    set_host_policy(false);
    assert!(remote::push_url(&ws, &url, Some(&aa)).is_err());
    assert_eq!(sync_private_lenses(&url, &qa, None).unwrap().len(), 1);
    set_host_policy(true);
    remote::push_url(&ws, &url, Some(&aa)).unwrap();
    assert!(sync_private_lenses(&url, &qa, None).unwrap().is_empty());
    assert_eq!(sync_private_lenses(&url, &aa, None).unwrap().len(), 1);
    server.stop();
}
