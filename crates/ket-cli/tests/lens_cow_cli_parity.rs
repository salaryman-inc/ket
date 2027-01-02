//! End-to-end CLI tests for `#355`: `ket open`, `ket lens spawn`, `ket sync`, `ket land`,
//! and `ket lens close` copy-on-write and selective materialization, forced-copy fallback,
//! formatting byte coordination, and standalone vs enabled per-user service parity.

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
    let mut s = seed ^ 0x517c_c1b7_2722_0a95;
    let mut buf = vec![0u8; len];
    for chunk in buf.chunks_mut(8) {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let b = s.to_le_bytes();
        chunk.copy_from_slice(&b[..chunk.len()]);
    }
    buf
}

fn ket_cmd(cwd: &Path, ket_home: &Path, extra_env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ket"));
    cmd.current_dir(cwd)
        .env("KET_HOME", ket_home)
        .env_remove("KET_SIGNING_KEY")
        .env_remove("KET_LENS_FS_FORCE_COPY")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn ket_ok(cwd: &Path, ket_home: &Path, extra_env: &[(&str, &str)], args: &[&str]) -> String {
    let out = ket_cmd(cwd, ket_home, extra_env, args);
    assert!(
        out.status.success(),
        "ket {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn cli_open_spawn_sync_land_close_support_full_default_selective_lazy_and_force_copy_standalone() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let ket_home = tmp.path().join("ket-home");
    let lenses = tmp.path().join("lenses");
    fs::create_dir_all(repo.join("assets")).unwrap();
    fs::create_dir_all(&lenses).unwrap();

    let py_v0 = "def compute(x):\n    return x + 1\n";
    let asset_a = pseudo_random(180 * 1024, 11);
    let asset_b = pseudo_random(180 * 1024, 22);
    fs::write(repo.join("compute.py"), py_v0).unwrap();
    fs::write(repo.join("assets/a.bin"), &asset_a).unwrap();
    fs::write(repo.join("assets/b.bin"), &asset_b).unwrap();

    ket_ok(&repo, &ket_home, &[], &["init", "--actor", "operator"]);

    let default_open_dir = lenses.join("open-default");
    let open_default: Value = serde_json::from_str(&ket_ok(
        &repo,
        &ket_home,
        &[],
        &[
            "open",
            ".",
            default_open_dir.to_str().unwrap(),
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(open_default["ok"], true);
    assert!(default_open_dir.join("compute.py").is_file());
    assert!(default_open_dir.join("assets/a.bin").is_file());
    assert!(default_open_dir.join("assets/b.bin").is_file());
    assert_eq!(open_default["materialization"]["dehydratedAssets"], 0);
    assert!(open_default["materialization"]["logicalBytes"].as_u64().unwrap() >= 360 * 1024);

    let lazy_spawn_dir = lenses.join("spawn-lazy");
    let spawn_lazy: Value = serde_json::from_str(&ket_ok(
        &repo,
        &ket_home,
        &[],
        &[
            "lens",
            "spawn",
            "agent-lazy",
            lazy_spawn_dir.to_str().unwrap(),
            "--lazy-assets",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(spawn_lazy["ok"], true);
    assert!(lazy_spawn_dir.join("compute.py").is_file());
    assert!(!lazy_spawn_dir.join("assets/a.bin").exists());
    assert!(!lazy_spawn_dir.join("assets/b.bin").exists());
    assert_eq!(spawn_lazy["materialization"]["dehydratedAssets"], 2);
    assert_eq!(
        spawn_lazy["materialization"]["dehydratedAssetBytes"],
        360 * 1024
    );

    let sel_spawn_dir = lenses.join("spawn-selective");
    let spawn_sel: Value = serde_json::from_str(&ket_ok(
        &repo,
        &ket_home,
        &[("KET_LENS_FS_FORCE_COPY", "1")],
        &[
            "lens",
            "spawn",
            "agent-sel",
            sel_spawn_dir.to_str().unwrap(),
            "--hydrate-assets",
            "assets/a.bin",
            "--json",
        ],
    ))
    .unwrap();
    assert_eq!(spawn_sel["ok"], true);
    assert!(sel_spawn_dir.join("compute.py").is_file());
    assert!(sel_spawn_dir.join("assets/a.bin").is_file());
    assert!(!sel_spawn_dir.join("assets/b.bin").exists());
    assert_eq!(spawn_sel["materialization"]["nativeCopyOnWriteFiles"], 0);
    assert_eq!(spawn_sel["materialization"]["dehydratedAssets"], 1);
    let reasons = spawn_sel["materialization"]["fallbackReasons"]
        .as_array()
        .unwrap();
    assert!(
        reasons
            .iter()
            .any(|v| v.as_str() == Some("forced_copy_policy")),
        "expected forced_copy_policy reason: {spawn_sel}"
    );

    let key_path = PathBuf::from(spawn_sel["keyFile"].as_str().unwrap());
    assert!(!key_path.starts_with(&sel_spawn_dir));
    assert!(!key_path.starts_with(&repo));

    fs::write(
        sel_spawn_dir.join("compute.py"),
        "def compute(x):\n    return x + 42\n",
    )
    .unwrap();
    assert_eq!(fs::read_to_string(repo.join("compute.py")).unwrap(), py_v0);
    assert_eq!(
        fs::read_to_string(lazy_spawn_dir.join("compute.py")).unwrap(),
        py_v0
    );

    ket_ok(
        &sel_spawn_dir,
        &ket_home,
        &[],
        &["land", "-m", "update compute from selective lens"],
    );

    assert_eq!(
        fs::read_to_string(lazy_spawn_dir.join("compute.py")).unwrap(),
        py_v0,
        "sibling lens must stay stable until explicit ket sync"
    );

    let sync_json: Value = serde_json::from_str(&ket_ok(
        &lazy_spawn_dir,
        &ket_home,
        &[("KET_LENS_FS_FORCE_COPY", "1")],
        &["sync", "--json"],
    ))
    .unwrap();
    assert_eq!(sync_json["ok"], true);
    assert_eq!(sync_json["frontier"], "F1");
    assert!(sync_json["materialization"].is_object());
    assert!(fs::read_to_string(lazy_spawn_dir.join("compute.py"))
        .unwrap()
        .contains("return x + 42"));
    assert!(
        !lazy_spawn_dir.join("assets/a.bin").exists()
            && !lazy_spawn_dir.join("assets/b.bin").exists(),
        "explicit sync must preserve dehydrated lazy asset state"
    );

    for name in ["daemon.json", "daemon.lock", "daemon.start.lock", "daemon.log"] {
        assert!(
            !repo.join(".ket").join(name).exists(),
            "standalone CLI flow must not start a daemon (.ket/{name})"
        );
    }

    ket_ok(
        &repo,
        &ket_home,
        &[],
        &[
            "lens",
            "close",
            lazy_spawn_dir.to_str().unwrap(),
            "--revoke",
        ],
    );
    assert!(!lazy_spawn_dir.exists());
    assert_eq!(fs::read(repo.join("assets/a.bin")).unwrap(), asset_a);
    assert_eq!(fs::read(sel_spawn_dir.join("assets/a.bin")).unwrap(), asset_a);
}
