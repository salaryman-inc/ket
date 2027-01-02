use ket_crypto::{CapabilityPolicy, CertScope, OrgCapabilityPolicy, RepoCapabilityOverride};
use ket_workspace::{
    remote::{self, RemoteAuth},
    KetWorkspaceServer, McpProfile,
};
use ket_server::{
    Ed25519OidcSigner, HttpJwksProvider, KetServerConfig, KetServerHandle, OidcIssueResponse,
    OidcProviderConfig, OidcProviderKind,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn run(dir: &Path, home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(dir)
        .env("KET_HOME", home)
        .env("KET_UNSAFE_UNSANDBOXED_WITNESSES", "1")
        .env_remove("KET_REMOTE_TOKEN")
        .env_remove("KET_OIDC_TOKEN")
        .env_remove("KET_REMOTE_KEY")
        .env_remove("KET_REMOTE_CERT")
        .env("KET_DAEMON_IDLE_TIMEOUT_SECS", "5")
        .args(args)
        .output()
        .unwrap()
}

fn ok(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = run(dir, home, args);
    assert!(out.status.success(), "{args:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn seed(dir: &Path, home: &Path, actor: &str) -> KetWorkspaceServer {
    fs::create_dir(dir).unwrap();
    fs::write(dir.join("app.py"), "def cost():\n    return 1\n").unwrap();
    ok(dir, home, &["init", "--actor", actor, "--tracks", "main"]);
    fs::write(dir.join("app.py"), "def cost():\n    return 2\n").unwrap();
    ok(dir, home, &["land"]);
    KetWorkspaceServer::new_with_key_home(dir, None, McpProfile::Full, Some(home.into())).unwrap()
}

fn edit(dir: &Path, home: &Path) {
    assert!(dir.join(".ket-lens/manifest.json").is_file());
    assert!(ok(dir, home, &["track", "list"]).contains("landing=main"));
    assert!(fs::read_to_string(dir.join("app.py"))
        .unwrap()
        .contains("return 2"));
    ok(dir, home, &["status"]);
    fs::write(dir.join("app.py"), "def cost():\n    return 3\n").unwrap();
    assert!(ok(dir, home, &["diff"]).contains("app.py"));
    ok(dir, home, &["land"]);
    assert!(ok(dir, home, &["sync"]).contains("F2"));
}

#[test]
fn filesystem_clone_and_failures() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let ws = seed(&root.join("src"), &root.join("seed-home"), "alice");
    remote::push(&ws, &root.join("shared")).unwrap();
    ok(
        root,
        &root.join("seed-home"),
        &["clone", "shared", "local-copy"],
    );
    fs::write(
        root.join("alice.json"),
        serde_json::to_vec(&ws.local_signer().unwrap().public_only()).unwrap(),
    )
    .unwrap();
    assert!(!run(root, &home, &["clone", "shared", "checkout"])
        .status
        .success());
    assert!(!root.join("checkout").exists());
    assert!(!run(root, &home, &["clone", "shared", "src"])
        .status
        .success());
    assert!(!run(
        root,
        &home,
        &["login", "http://example.com", "--repo", "a/b"]
    )
    .status
    .success());
    ok(
        root,
        &home,
        &["clone", "shared", "checkout", "--trusted-key", "alice.json"],
    );
    let checkout = root.join("checkout");
    assert!(ok(&checkout, &home, &["remote", "list"]).contains("origin"));
    edit(&checkout, &home);
    remote::pull(
        &mut KetWorkspaceServer::new_with_key_home(&checkout, None, McpProfile::Full, Some(home))
            .unwrap(),
        &root.join("shared"),
    )
    .unwrap();
}

#[test]
fn clone_requires_locally_verified_plugin() {
    use sha2::{Digest, Sha512};
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let mut ws = seed(&root.join("src"), &home, "alice");
    let script = root.join("example.js");
    fs::write(&script, "example").unwrap();
    let pin = ket_lang::ExternalLanguagePluginPin {
        id: "example".into(),
        extensions: vec![".custom".into()],
        entry_path: script.to_str().unwrap().into(),
        expected_sha512: hex::encode(Sha512::digest(b"example")),
    };
    fs::write(root.join("pin.json"), serde_json::to_vec(&pin).unwrap()).unwrap();
    ws.external_plugins.push(pin);
    ws.persist_all().unwrap();
    remote::push(&ws, &root.join("shared")).unwrap();
    let failure = run(root, &home, &["clone", "shared", "checkout"]);
    assert!(String::from_utf8_lossy(&failure.stderr).contains("Required plugin"));
    let args = ["clone", "shared", "checkout", "--plugin-pin", "pin.json"];
    fs::write(&script, "tampered").unwrap();
    assert!(!run(root, &home, &args).status.success());
    assert!(!root.join("checkout").exists());
    fs::write(&script, "example").unwrap();
    ok(root, &home, &args);
}

fn provider(listener: &TcpListener, issuer: &str, jwks: &Value, jwt: &str) {
    let mut polls = 0;
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let mut reader = BufReader::new(&stream);
        let mut request = String::new();
        reader.read_line(&mut request).unwrap();
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                length = n.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let body = String::from_utf8(body).unwrap();
        let mut status = "200 OK";
        let value = match request.split_whitespace().nth(1).unwrap() {
            "/.well-known/openid-configuration" => {
                json!({"issuer":issuer,"device_authorization_endpoint":format!("{issuer}/device"),"token_endpoint":format!("{issuer}/token")})
            }
            "/device" => {
                assert!(body.contains("client_id=ket-ca"));
                json!({"user_code":"ABCD","verification_uri":format!("{issuer}/verify"),"device_code":"private-device","interval":1,"expires_in":60})
            }
            "/token" => {
                polls += 1;
                if polls < 3 {
                    assert!(body.contains("device_code=private-device"));
                } else {
                    assert!(body.contains("refresh_token=private-refresh"));
                }
                if polls == 1 {
                    status = "400 Bad Request";
                    json!({"error":"authorization_pending"})
                } else {
                    json!({"id_token":jwt,"refresh_token":"private-refresh"})
                }
            }
            "/jwks" => jwks.clone(),
            other => panic!("unexpected endpoint {other}"),
        };
        let reply = value.to_string();
        write!(stream,"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",reply.len()).unwrap();
        if polls >= 3 {
            break;
        }
    }
}

#[test]
fn device_login_hosted_clone_renew_and_logout() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let server = KetServerHandle::start(
        KetServerConfig::local(root.join("server"), "127.0.0.1:0", "admin").unwrap(),
    )
    .unwrap();
    server
        .manager
        .create_or_update_org(
            "acme",
            "Acme",
            OrgCapabilityPolicy::new("acme", CapabilityPolicy::operator_full()),
        )
        .unwrap();
    server
        .manager
        .create_repo("acme", "app", RepoCapabilityOverride::default())
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let signer = Ed25519OidcSigner::generate("test").unwrap();
    server.manager.ca.register_provider(OidcProviderConfig {
        allowed_subjects: None,
        provider_id: "test".into(),
        kind: OidcProviderKind::GenericOidc,
        issuer: issuer.clone(),
        audience: "ket-ca".into(),
        default_org: "acme".into(),
        default_policy_ceiling: CapabilityPolicy::operator_full(),
        default_require_approval: false,
        allowed_repos: vec!["acme/*".into()],
        allowed_repository_owner_ids: vec![],
        repo_id_bindings: BTreeMap::new(),
        claim_rules: vec![],
        clock_skew_secs: 60,
        jwks_provider: Arc::new(
            HttpJwksProvider::new(format!("{issuer}/jwks"), 300).with_allow_loopback_http(true),
        ),
    });
    let token = |sub: &str| {
        signer.sign_jwt(&json!({"iss":issuer,"sub":sub,"aud":"ket-ca","exp":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()+300})).unwrap()
    };
    let bob = token("bob");
    let idp = issuer.clone();
    let jwt = bob.clone();
    let jwks = serde_json::to_value(signer.jwks()).unwrap();
    let provider_thread = std::thread::spawn(move || provider(&listener, &idp, &jwks, &jwt));
    let url = format!("{}/v1/repos/acme/app", server.addr);
    let mut ws = seed(&root.join("src"), &root.join("seed-home"), "oidc:alice");
    let key = ws.local_signer().unwrap();
    let grant: OidcIssueResponse = ureq::post(format!("{}/v1/ca/issue",server.addr))
        .send_json(json!({
            "org":"acme", "repo":"app", "idToken":token("alice"),
            "subjectPublicKeyB64":key.public_key_b64,
            "requestedScope":CertScope{can_sync_remote:true,can_land_lens:true,..CertScope::default()}
        })).unwrap().body_mut().read_json().unwrap();
    ws.add_trusted_ca(&grant.ca_public_key);
    ws.persist_all().unwrap();
    remote::push_url(&ws, &url, Some(&RemoteAuth::with_cert(grant.cert, key))).unwrap();
    let login = run(
        root,
        &home,
        &[
            "login",
            &server.addr,
            "--repo",
            "acme/app",
            "--issuer",
            &issuer,
            "--client-id",
            "ket-ca",
            "--ttl-secs",
            "4",
        ],
    );
    assert!(login.status.success(), "{login:?}");
    assert!(String::from_utf8_lossy(&login.stderr).contains("ABCD"));
    let identity_dir = fs::read_dir(home.join("identities"))
        .unwrap()
        .flatten()
        .find(|entry| entry.path().is_dir())
        .unwrap()
        .path();
    let identity = identity_dir.join("identity.json");
    let session = identity_dir.join("session.json");
    let original = fs::read(&identity).unwrap();
    assert!(!fs::read_to_string(&session).unwrap().contains(&bob));
    #[cfg(unix)]
    for file in [&identity, &session] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&session, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!run(root, &home, &["whoami"]).status.success());
        fs::set_permissions(&session, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let saved = fs::read(&session).unwrap();
    let mut corrupted: Value = serde_json::from_slice(&saved).unwrap();
    corrupted["cert"]["issuerSignature"] = json!("invalid");
    fs::write(&session, serde_json::to_vec(&corrupted).unwrap()).unwrap();
    assert!(!run(root, &home, &["clone", &url, "corrupt"])
        .status
        .success());
    assert!(!root.join("corrupt").exists());
    fs::write(&session, saved).unwrap();
    let who = ok(root, &home, &["whoami"]);
    assert!(
        who.contains("oidc:bob")
            && who.contains("expiresAt")
            && who.contains("acme/app")
            && who.contains(&server.addr)
    );
    assert!(!who.contains("private-refresh") && !who.contains(&bob));
    assert!(!run(
        root,
        &home,
        &["clone", &format!("{}/v1/repos/acme/other", server.addr)]
    )
    .status
    .success());
    std::thread::sleep(Duration::from_secs(4));
    ok(root, &home, &["clone", &url]);
    provider_thread.join().unwrap();
    let checkout = root.join("app");
    let config = fs::read_to_string(checkout.join(".ket/config.json")).unwrap();
    assert!(
        config.contains(&url)
            && !config.contains("private-refresh")
            && !config.contains("privateKeyB64")
    );
    fs::write(root.join("token"), &bob).unwrap();
    ok(root, &home, &["login", &url, "--token-file", "token"]);
    ok(&checkout, &home, &["agent-proxy"]);
    edit(&checkout, &home);
    ok(root, &home, &["clone", &url, "reclone"]);
    assert!(fs::read_to_string(root.join("reclone/app.py"))
        .unwrap()
        .contains("return 3"));
    ok(root, &home, &["logout", &server.addr]);
    assert!(!session.exists());
    assert_eq!(fs::read(&identity).unwrap(), original);
    assert!(!run(root, &home, &["whoami", &server.addr]).status.success());
    assert!(!run(root, &home, &["clone", &url, "after"]).status.success());
    let invalid = "invalid-oidc-secret";
    fs::write(root.join("token"), invalid).unwrap();
    let failure = run(root, &home, &["login", &url, "--token-file", "token"]);
    assert!(!failure.status.success());
    assert!(!String::from_utf8_lossy(&failure.stderr).contains(invalid));
    assert!(!session.exists());
    let ci_login = Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .env("KET_HOME", &home)
        .env("KET_OIDC_TOKEN", &bob)
        .env("KET_REPO", "acme/app")
        .args(["login", &server.addr])
        .output()
        .unwrap();
    assert!(ci_login.status.success(), "{ci_login:?}");
    assert!(!fs::read_to_string(&session).unwrap().contains(&bob));
    ok(&checkout, &home, &["sync"]);
}

#[test]
fn clone_signed_release_with_independent_actor_and_release_pins() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = root.join("src");
    let home = root.join("seed-home");
    let ws = seed(&src, &home, "alice");
    fs::write(
        root.join("alice.json"),
        serde_json::to_vec(&ws.local_signer().unwrap().public_only()).unwrap(),
    )
    .unwrap();
    ok(
        &src,
        &home,
        &[
            "release",
            "keygen",
            "--levels",
            "1",
            "--heights",
            "5",
            "--pin",
            "--out",
            "../release.pub",
        ],
    );
    ok(
        &src,
        &home,
        &[
            "release",
            "create",
            "pre-release",
            "--track",
            "main",
            "--allow-ephemeral-dryrun",
        ],
    );
    let ws =
        KetWorkspaceServer::new_with_key_home(&src, None, McpProfile::Full, Some(home)).unwrap();
    remote::push(&ws, &root.join("shared")).unwrap();
    let fresh = root.join("fresh");
    ok(
        root,
        &fresh,
        &[
            "clone",
            "shared",
            "checkout",
            "--trusted-key",
            "alice.json",
            "--release-root",
            "release.pub",
        ],
    );
    fs::remove_dir_all(root.join("shared")).unwrap();
    let copy = root.join("checkout");
    ok(&copy, &fresh, &["release", "verify", "pre-release"]);
    ok(
        &copy,
        &fresh,
        &["checkout", "pre-release", "--out", "../offline"],
    );
    assert!(fs::read_to_string(root.join("offline/app.py"))
        .unwrap()
        .contains("return 2"));
}
