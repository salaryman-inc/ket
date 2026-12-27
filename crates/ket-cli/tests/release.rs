//! End-to-end CLI tests for RFC 8554 / NIST SP 800-208 LMS/HSS release keygen,
//! status, signing, offline verification against pinned trust roots, rotation,
//! revocation, low-leaf warnings, exhaustion, and multi-level subtree rotation.

use ket_crypto::{
    verify_release_rotation_attestation, LmsReleaseAttestation, ReleaseRotationAttestation,
};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn ket_cmd(root: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(root)
        .env("KET_HOME", root.parent().unwrap().join("private"))
        .env_remove("KET_SIGNING_KEY");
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

    let (sign_stdout, sign_stderr) = run_out(
        &root,
        &["release", "sign", ".", "--tag", "v1.0.0", "--out", "rel-v1.json"],
        true,
    );
    assert!(sign_stdout.contains("leaf #0"), "{sign_stdout}");
    assert!(sign_stdout.contains("remaining=1023/1024"), "{sign_stdout}");
    assert!(sign_stderr.is_empty(), "{sign_stderr}");

    let verify_pinned = ket(&root, &["release", "verify", "rel-v1.json"]);
    assert!(verify_pinned.contains("VERIFIED OK"), "{verify_pinned}");
    assert!(verify_pinned.contains("pinned trust root rel-root-v1 [active]"), "{verify_pinned}");

    let verify_explicit = ket(
        &root,
        &["release", "verify", "rel-v1.json", "--pubkey", "pub-v1.json"],
    );
    assert!(verify_explicit.contains("VERIFIED OK"), "{verify_explicit}");

    let mut tampered: Value = read_json(&root.join("rel-v1.json"));
    tampered["manifest"]["releaseTag"] = Value::String("v1.0.0-tampered".to_string());
    fs::write(
        root.join("rel-v1-tampered.json"),
        serde_json::to_vec_pretty(&tampered).unwrap(),
    )
    .unwrap();
    let (_, tamper_err) = run_out(&root, &["release", "verify", "rel-v1-tampered.json"], false);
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
    let (_, untrusted_err) = run_out(&root, &["release", "verify", "rel-untrusted.json"], false);
    assert!(untrusted_err.contains("Untrusted release key"), "{untrusted_err}");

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
    assert!(rot_out.contains("signed by predecessor 'rel-root-v1'"), "{rot_out}");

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

    let verify_old_after_rot = ket(&root, &["release", "verify", "rel-v1.json"]);
    assert!(
        verify_old_after_rot.contains("pinned trust root rel-root-v1 [archived]"),
        "{verify_old_after_rot}"
    );

    ket(
        &root,
        &["release", "sign", ".", "--tag", "v2.0.0", "--out", "rel-v2.json"],
    );
    let verify_new = ket(&root, &["release", "verify", "rel-v2.json"]);
    assert!(
        verify_new.contains("pinned trust root rel-root-v2 [active]"),
        "{verify_new}"
    );

    ket(&root, &["release", "revoke", "rel-root-v1", "."]);
    let (_, rev_err) = run_out(&root, &["release", "verify", "rel-v1.json"], false);
    assert!(rev_err.contains("REVOKED"), "{rev_err}");
    ket(&root, &["release", "verify", "rel-v2.json"]);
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

    ket(&root, &["release", "verify", "b-31.json"]);
    ket(&root, &["release", "verify", "b-32.json"]);
}
