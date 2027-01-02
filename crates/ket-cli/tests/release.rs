//! End-to-end CLI tests for RFC 8554 / NIST SP 800-208 LMS/HSS release keygen,
//! status, signing, offline verification against out-of-band and pinned trust roots,
//! WAL crash recovery, fail-closed signing & rotation, revocation, low-leaf warnings,
//! exhaustion, and multi-level subtree rotation.

use ket_crypto::{
    canonical_release_root_recovery_bytes, verify_release_rotation_attestation, ActorKeyPair,
    LmsReleaseAttestation, ReleaseRootRecoveryAuthorization, ReleaseRootRecoveryPayload,
    ReleaseRotationAttestation,
};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

fn ket_cmd(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("private"))
        .env_remove("KET_SIGNING_KEY")
        .env_remove("GITHUB_ACTIONS");
    cmd
}

fn run_out(root: &Path, args: &[&str], expect_ok: bool) -> (String, String) {
    let output = ket_cmd(root).args(args).output().unwrap();
    assert_eq!(output.status.success(), expect_ok, "{args:?}: {output:?}");
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

fn ket(root: &Path, args: &[&str]) -> String {
    run_out(root, args, true).0
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn init_workspace() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("m.py"), "def pay():\n    return 1\n").unwrap();
    ket(&root, &["init", "--actor", "release-bot"]);
    tmp
}

#[test]
fn release_keygen_pin_status_sign_verify_rotate_and_revoke_lifecycle() {
    let tmp = init_workspace();
    let root = tmp.path().join("project");

    let keygen_out = ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "rel-root-v1",
            "--levels",
            "2",
            "--heights",
            "5,5",
            "--lmots",
            "w4",
            "--hash",
            "sha256",
            "--out",
            "pub-v1.json",
            "--pin",
        ],
    );
    assert!(keygen_out.contains("rel-root-v1"), "{keygen_out}");
    assert!(keygen_out.contains("1024 leaves"), "{keygen_out}");

    let cfg = read_json(&root.join(".ket/config.json"));
    let roots = cfg["releaseTrustRoots"].as_array().unwrap();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0]["keyId"], "rel-root-v1");
    assert_eq!(roots[0]["status"], "active");
    assert_eq!(roots[0]["levels"], 2);
    assert_eq!(roots[0]["totalCapacity"], 1024);
    assert_eq!(roots[0]["hssPublicKeyHex"].as_str().unwrap().len(), 120);

    let status_json: Value =
        serde_json::from_str(&ket(&root, &["release", "status", ".", "--json"])).unwrap();
    assert_eq!(status_json["localKey"]["keyId"], "rel-root-v1");
    assert_eq!(status_json["localKey"]["totalCapacity"], 1024);
    assert_eq!(status_json["localKey"]["usedLeaves"], 0);
    assert_eq!(status_json["localKey"]["remainingLeaves"], 1024);
    assert!(status_json["warnings"].as_array().unwrap().is_empty());

    let sums_path = root.join("SHA512SUMS");
    fs::write(&sums_path, format!("{}  ket-v1.0.0.tar.gz\n", "a".repeat(128))).unwrap();

    let (sign_stdout, sign_stderr) = run_out(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "v1.0.0",
            "--sha512sums",
            "SHA512SUMS",
            "--out",
            "rel-v1.json",
        ],
        true,
    );
    assert!(sign_stdout.contains("leaf #0"), "{sign_stdout}");
    assert!(sign_stdout.contains("remaining=1023/1024"), "{sign_stdout}");
    assert!(sign_stderr.is_empty(), "{sign_stderr}");

    let (_, self_ref_err) = run_out(&root, &["release", "verify", "rel-v1.json"], false);
    assert!(
        self_ref_err.contains("Refusing self-referential trust-root lookup"),
        "{self_ref_err}"
    );

    let (verify_pinned, pinned_warn) = run_out(
        &root,
        &[
            "release",
            "verify",
            "rel-v1.json",
            "--allow-repo-trust-roots",
        ],
        true,
    );
    assert!(verify_pinned.contains("VERIFIED OK"), "{verify_pinned}");
    assert!(
        verify_pinned.contains("pinned trust root rel-root-v1 [active]"),
        "{verify_pinned}"
    );
    assert!(pinned_warn.contains("WARNING"), "{pinned_warn}");

    let verify_explicit = ket(
        &root,
        &[
            "release",
            "verify",
            "rel-v1.json",
            "--pubkey",
            "pub-v1.json",
            "--sha512sums",
            "SHA512SUMS",
            "--expected-tag",
            "v1.0.0",
        ],
    );
    assert!(verify_explicit.contains("VERIFIED OK"), "{verify_explicit}");

    let external_roots = tmp.path().join("external-trust-roots.json");
    fs::write(
        &external_roots,
        serde_json::to_vec_pretty(&cfg["releaseTrustRoots"]).unwrap(),
    )
    .unwrap();
    let verify_external = ket(
        &root,
        &[
            "release",
            "verify",
            "rel-v1.json",
            "--trust-roots",
            external_roots.to_str().unwrap(),
            "--sha512sums",
            "SHA512SUMS",
        ],
    );
    assert!(
        verify_external.contains("external trust root rel-root-v1 [active]"),
        "{verify_external}"
    );

    let tampered_sums = root.join("SHA512SUMS.tampered");
    fs::write(
        &tampered_sums,
        format!("{}  ket-v1.0.0.tar.gz\n", "b".repeat(128)),
    )
    .unwrap();
    let (_, sums_err) = run_out(
        &root,
        &[
            "release",
            "verify",
            "rel-v1.json",
            "--pubkey",
            "pub-v1.json",
            "--sha512sums",
            "SHA512SUMS.tampered",
        ],
        false,
    );
    assert!(sums_err.contains("SHA512SUMS digest mismatch"), "{sums_err}");

    let mut tampered: Value = read_json(&root.join("rel-v1.json"));
    tampered["manifest"]["releaseTag"] = Value::String("v1.0.0-tampered".to_string());
    fs::write(
        root.join("rel-v1-tampered.json"),
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let (_, tamper_err) = run_out(
        &root,
        &[
            "release",
            "verify",
            "rel-v1-tampered.json",
            "--allow-repo-trust-roots",
        ],
        false,
    );
    assert!(tamper_err.contains("verification failed"), "{tamper_err}");

    ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "untrusted-key",
            "--levels",
            "1",
            "--heights",
            "5",
            "--key-file",
            "../untrusted.json",
        ],
    );
    ket(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "v0.0.0-untrusted",
            "--key-file",
            "../untrusted.json",
            "--out",
            "rel-untrusted.json",
        ],
    );
    let (_, untrusted_err) = run_out(
        &root,
        &[
            "release",
            "verify",
            "rel-untrusted.json",
            "--allow-repo-trust-roots",
        ],
        false,
    );
    assert!(
        untrusted_err.contains("Untrusted release key"),
        "{untrusted_err}"
    );

    let (_, forged_rot_err) = run_out(
        &root,
        &[
            "release",
            "rotate",
            ".",
            "--key-id",
            "forged-v2",
            "--levels",
            "1",
            "--heights",
            "5",
            "--old-key-file",
            "../untrusted.json",
            "--key-file",
            "../forged-v2.json",
        ],
        false,
    );
    assert!(
        forged_rot_err.contains("does not match any currently pinned active release trust root"),
        "{forged_rot_err}"
    );
    assert!(!tmp.path().join("forged-v2.json").exists());

    let rot_out = ket(
        &root,
        &[
            "release",
            "rotate",
            ".",
            "--key-id",
            "rel-root-v2",
            "--levels",
            "2",
            "--heights",
            "5,5",
            "--lmots",
            "w4",
            "--hash",
            "shake256",
            "--out",
            "pub-v2.json",
            "--attestation-out",
            "rot-v1-to-v2.json",
        ],
    );
    assert!(rot_out.contains("rel-root-v2"), "{rot_out}");
    assert!(
        rot_out.contains("signed by predecessor 'rel-root-v1'"),
        "{rot_out}"
    );

    let rot_att: ReleaseRotationAttestation =
        serde_json::from_value(read_json(&root.join("rot-v1-to-v2.json"))).unwrap();
    let pub_v1 = read_json(&root.join("pub-v1.json"));
    assert!(verify_release_rotation_attestation(
        pub_v1["hssPublicKeyHex"].as_str().unwrap(),
        &rot_att
    ));

    let cfg_after_rot = read_json(&root.join(".ket/config.json"));
    let roots_after = cfg_after_rot["releaseTrustRoots"].as_array().unwrap();
    assert_eq!(roots_after.len(), 2);
    assert_eq!(roots_after[0]["keyId"], "rel-root-v1");
    assert_eq!(roots_after[0]["status"], "archived");
    assert_eq!(roots_after[0]["supersededBy"], "rel-root-v2");
    assert_eq!(roots_after[1]["keyId"], "rel-root-v2");
    assert_eq!(roots_after[1]["status"], "active");

    let verify_old_after_rot = ket(
        &root,
        &[
            "release",
            "verify",
            "rel-v1.json",
            "--allow-repo-trust-roots",
        ],
    );
    assert!(
        verify_old_after_rot.contains("pinned trust root rel-root-v1 [archived]"),
        "{verify_old_after_rot}"
    );

    ket(
        &root,
        &["release", "sign", ".", "--tag", "v2.0.0", "--out", "rel-v2.json"],
    );
    let verify_new = ket(
        &root,
        &[
            "release",
            "verify",
            "rel-v2.json",
            "--allow-repo-trust-roots",
        ],
    );
    assert!(
        verify_new.contains("pinned trust root rel-root-v2 [active]"),
        "{verify_new}"
    );

    ket(&root, &["release", "revoke", "rel-root-v1", "."]);
    let (_, rev_err) = run_out(
        &root,
        &[
            "release",
            "verify",
            "rel-v1.json",
            "--allow-repo-trust-roots",
        ],
        false,
    );
    assert!(rev_err.contains("REVOKED"), "{rev_err}");
    ket(
        &root,
        &[
            "release",
            "verify",
            "rel-v2.json",
            "--allow-repo-trust-roots",
        ],
    );
}

#[test]
fn release_sign_fails_closed_when_key_missing_and_reconciles_wal_after_crash() {
    let tmp = init_workspace();
    let root = tmp.path().join("project");
    let key_path = tmp.path().join("missing-key.json");

    let (_, missing_err) = run_out(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "v1.0.0",
            "--key-file",
            key_path.to_str().unwrap(),
            "--out",
            "missing.json",
        ],
        false,
    );
    assert!(
        missing_err.contains("Release signing key does not exist"),
        "{missing_err}"
    );
    assert!(!key_path.exists());

    ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "wal-cli-key",
            "--levels",
            "1",
            "--heights",
            "5",
            "--lmots",
            "w4",
            "--key-file",
            key_path.to_str().unwrap(),
            "--pin",
        ],
    );
    ket(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "v1.0.0",
            "--key-file",
            key_path.to_str().unwrap(),
            "--out",
            "att-0.json",
        ],
    );
    let key_json = read_json(&key_path);
    let hss_pub_hex = key_json["public"]["hssPublicKeyHex"].as_str().unwrap();
    let lock_path = tmp.path().join("missing-key.json.lock");
    let mut lock_file = fs::OpenOptions::new().append(true).open(&lock_path).unwrap();
    writeln!(lock_file, "{hss_pub_hex} 6").unwrap();
    lock_file.sync_all().unwrap();
    drop(lock_file);

    let status_after_crash: Value = serde_json::from_str(&ket(
        &root,
        &[
            "release",
            "status",
            ".",
            "--key-file",
            key_path.to_str().unwrap(),
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(status_after_crash["localKey"]["usedLeaves"], 6);
    assert_eq!(status_after_crash["localKey"]["remainingLeaves"], 26);

    ket(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "v1.0.1",
            "--key-file",
            key_path.to_str().unwrap(),
            "--out",
            "att-6.json",
        ],
    );
    let att6: LmsReleaseAttestation =
        serde_json::from_value(read_json(&root.join("att-6.json"))).unwrap();
    assert_eq!(att6.leaf_index, 6);

    let ci_guard = ket_cmd(&root)
        .env("GITHUB_ACTIONS", "true")
        .args([
            "release",
            "sign",
            ".",
            "--tag",
            "v1.0.2",
            "--key-file",
            key_path.to_str().unwrap(),
            "--out",
            "att-blocked.json",
        ])
        .output()
        .unwrap();
    assert!(!ci_guard.status.success());
    let ci_err = String::from_utf8(ci_guard.stderr).unwrap();
    assert!(
        ci_err.contains("ephemeral CI temp path"),
        "expected ephemeral CI temp path guard error, got: {ci_err}"
    );
}

#[test]
fn release_rotate_supports_dual_signed_capability_recovery_when_key_missing() {
    let tmp = init_workspace();
    let root = tmp.path().join("project");
    let old_key = tmp.path().join("old-root.json");

    ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "root-v1",
            "--levels",
            "1",
            "--heights",
            "5",
            "--key-file",
            old_key.to_str().unwrap(),
            "--pin",
        ],
    );
    fs::remove_file(&old_key).unwrap();

    let (_, no_key_err) = run_out(
        &root,
        &[
            "release",
            "rotate",
            ".",
            "--key-id",
            "root-v2",
            "--levels",
            "1",
            "--heights",
            "5",
            "--old-key-file",
            old_key.to_str().unwrap(),
            "--key-file",
            tmp.path().join("new-root.json").to_str().unwrap(),
        ],
        false,
    );
    assert!(no_key_err.contains("was not found"), "{no_key_err}");

    let author_key_file = tmp.path().join("author.key");
    let author_pub_file = tmp.path().join("author.pub");
    let approver_key_file = tmp.path().join("approver.key");
    let approver_pub_file = tmp.path().join("approver.pub");
    ket(
        &root,
        &[
            "actor",
            "keygen",
            "sec-author",
            "--key",
            author_key_file.to_str().unwrap(),
            "--public-out",
            author_pub_file.to_str().unwrap(),
        ],
    );
    ket(
        &root,
        &[
            "actor",
            "keygen",
            "sec-approver",
            "--key",
            approver_key_file.to_str().unwrap(),
            "--public-out",
            approver_pub_file.to_str().unwrap(),
        ],
    );
    ket(
        &root,
        &[
            "actor",
            "add",
            "sec-author",
            "--role",
            "human",
            "--public-key",
            author_pub_file.to_str().unwrap(),
        ],
    );
    ket(
        &root,
        &[
            "actor",
            "add",
            "sec-approver",
            "--role",
            "human",
            "--public-key",
            approver_pub_file.to_str().unwrap(),
        ],
    );
    let author_kp: ActorKeyPair =
        serde_json::from_slice(&fs::read(&author_key_file).unwrap()).unwrap();
    let approver_kp: ActorKeyPair =
        serde_json::from_slice(&fs::read(&approver_key_file).unwrap()).unwrap();

    let new_key_file = tmp.path().join("recovered.json");
    let new_pub_file = tmp.path().join("recovered.pub");
    ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "root-v2",
            "--levels",
            "1",
            "--heights",
            "5",
            "--key-file",
            new_key_file.to_str().unwrap(),
            "--out",
            new_pub_file.to_str().unwrap(),
        ],
    );
    let new_pub_json = read_json(&new_pub_file);
    let recovery_payload = ReleaseRootRecoveryPayload {
        superseded_key_ids: vec!["root-v1".to_string()],
        new_key_id: "root-v2".to_string(),
        new_hss_public_key_hex: new_pub_json["hssPublicKeyHex"]
            .as_str()
            .unwrap()
            .to_string(),
        reason: "hardware token failure".to_string(),
        rotated_at_unix: 1_766_650_900,
        author_id: "sec-author".to_string(),
        approver_id: "sec-approver".to_string(),
    };
    let canonical = canonical_release_root_recovery_bytes(&recovery_payload).unwrap();
    let recovery_auth = ReleaseRootRecoveryAuthorization {
        payload: recovery_payload,
        author_signature_b64: author_kp.sign_bytes(&canonical).unwrap(),
        approver_signature_b64: approver_kp.sign_bytes(&canonical).unwrap(),
    };
    let mut ws =
        ket_workspace::KetWorkspaceServer::new(&root, None, ket_workspace::McpProfile::Full).unwrap();
    let parsed_pub: ket_crypto::LmsReleasePublicKey = serde_json::from_value(new_pub_json).unwrap();
    let recovered = ws
        .recover_release_trust_root(&parsed_pub, &recovery_auth)
        .unwrap();
    assert_eq!(recovered.key_id, "root-v2");
}

#[test]
fn release_cli_warns_on_low_leaves_fails_closed_on_exhaustion_and_rotates_hss_subtrees() {
    let tmp = init_workspace();
    let root = tmp.path().join("project");

    ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "small-h5",
            "--levels",
            "1",
            "--heights",
            "5",
            "--lmots",
            "w4",
            "--hash",
            "sha256",
            "--key-file",
            "../small-h5.json",
            "--pin",
        ],
    );

    let mut saw_warning = false;
    for i in 0..32u32 {
        let out_file = format!("s-{i}.json");
        let (_, stderr) = run_out(
            &root,
            &[
                "release",
                "sign",
                ".",
                "--tag",
                &format!("s-{i}"),
                "--key-file",
                "../small-h5.json",
                "--warn-threshold",
                "4",
                "--warn-percent",
                "10",
                "--out",
                &out_file,
            ],
            true,
        );
        if i >= 28 {
            assert!(
                stderr.contains("WARNING") || stderr.contains("EXHAUSTED"),
                "Expected low-leaf warning at leaf {i}, stderr={stderr}"
            );
            saw_warning = true;
        }
    }
    assert!(saw_warning);

    let (_, exhausted_err) = run_out(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "s-32",
            "--key-file",
            "../small-h5.json",
            "--out",
            "s-32.json",
        ],
        false,
    );
    assert!(exhausted_err.contains("exhausted"), "{exhausted_err}");

    let status_exhausted: Value = serde_json::from_str(&ket(
        &root,
        &[
            "release",
            "status",
            ".",
            "--key-file",
            "../small-h5.json",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(status_exhausted["localKey"]["exhausted"], true);
    assert_eq!(status_exhausted["localKey"]["remainingLeaves"], 0);
    assert!(status_exhausted["warnings"][0]
        .as_str()
        .unwrap()
        .contains("EXHAUSTED"));

    ket(
        &root,
        &[
            "release",
            "keygen",
            ".",
            "--key-id",
            "hss-l2-boundary",
            "--levels",
            "2",
            "--heights",
            "5,5",
            "--lmots",
            "w4",
            "--hash",
            "sha256",
            "--key-file",
            "../l2.json",
            "--pin",
        ],
    );
    let mut state: Value = read_json(&tmp.path().join("l2.json"));
    state["nextLeafIndex"] = Value::from(31u64);
    fs::write(
        tmp.path().join("l2.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();

    ket(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "b-31",
            "--key-file",
            "../l2.json",
            "--out",
            "b-31.json",
        ],
    );
    ket(
        &root,
        &[
            "release",
            "sign",
            ".",
            "--tag",
            "b-32",
            "--key-file",
            "../l2.json",
            "--out",
            "b-32.json",
        ],
    );

    let att31: LmsReleaseAttestation =
        serde_json::from_value(read_json(&root.join("b-31.json"))).unwrap();
    let att32: LmsReleaseAttestation =
        serde_json::from_value(read_json(&root.join("b-32.json"))).unwrap();
    assert_eq!(att31.leaf_index, 31);
    assert_eq!(att32.leaf_index, 32);

    ket(
        &root,
        &[
            "release",
            "verify",
            "b-31.json",
            "--allow-repo-trust-roots",
        ],
    );
    ket(
        &root,
        &[
            "release",
            "verify",
            "b-32.json",
            "--allow-repo-trust-roots",
        ],
    );
}

#[test]
fn immutable_registry_and_withdrawal() {
    let tmp = init_workspace();
    let root = &tmp.path().join("project");
    ket(
        root,
        &[
            "release",
            "keygen",
            "--pin",
            "--heights",
            "5",
            "--levels",
            "1",
        ],
    );
    fs::write(root.join("SHA512SUMS"), "checksum").unwrap();
    ket(
        root,
        &[
            "release",
            "create",
            "dev",
            "--track",
            "dev",
            "--sha512sums",
            "SHA512SUMS",
            "--title",
            "Preview",
        ],
    );
    run_out(root, &["checkout", "dev"], false);
    ket(root, &["checkout", "release:dev"]);
    let inventory = |at: &str| -> Value {
        serde_json::from_str(&ket(root, &["inventory", "--at", at])).unwrap()
    };
    let page = inventory("release:dev");
    assert_eq!(page["schemaVersion"], 1);
    assert_eq!(page["changes"], inventory("track:dev")["changes"]);
    ket(
        root,
        &["release", "verify", "dev", "--sha512sums", "SHA512SUMS"],
    );
    fs::write(root.join("SHA512SUMS"), "tampered").unwrap();
    run_out(
        root,
        &["release", "verify", "dev", "--sha512sums", "SHA512SUMS"],
        false,
    );
    ket(
        root,
        &["release", "create", "winter-preview", "--frontier", "F0"],
    );
    ket(root, &["diff", "release:dev..winter-preview", "--json"]);
    ket(root, &["track", "create", "lts", "--from", "release:dev"]);
    ket(
        root,
        &["release", "withdraw", "dev", "--reason", "bad build"],
    );
    run_out(root, &["release", "create", "dev"], false);
    run_out(
        root,
        &["release", "withdraw", "dev", "--reason", "again"],
        false,
    );
    let verified: Value = serde_json::from_str(&ket(root, &["release", "verify", "dev"])).unwrap();
    assert_eq!(verified["withdrawn"], true);
    assert_eq!(verified["signatureValid"], true);
    let shown: Value = serde_json::from_str(&ket(root, &["release", "show", "dev"])).unwrap();
    assert_eq!(shown["record"]["withdrawal"]["reason"], "bad build");
    let list: Value = serde_json::from_str(&ket(root, &["release", "list"])).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 2);
}
