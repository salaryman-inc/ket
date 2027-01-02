#![cfg(unix)]

use ket_workspace::{KetWorkspaceServer, McpProfile};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(root: &Path, args: &[&str], trusted: bool) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ket"))
        .current_dir(root)
        .args(args)
        .env("KET_HOME", root.parent().unwrap().join("home"))
        .env("KET_TRUST_PROJECT_RUNNERS", if trusted { "1" } else { "0" })
        .env("KET_FORMAT_SECRET", "hidden")
        .env_remove("KET_SIGNING_KEY")
        .output()
        .unwrap()
}

fn ket(root: &Path, args: &[&str]) -> String {
    let out = run(root, args, true);
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn configure(root: &Path, script: &str) {
    let path = root.join(".ket/config.json");
    let mut cfg: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    cfg["formatters"] =
        json!({"commands":{"py":["/bin/sh","-ec",script,"fmt"]},"timeoutSeconds":1});
    fs::write(path, serde_json::to_vec(&cfg).unwrap()).unwrap();
}

fn project() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("a.py"), "def a():\n    return 1\n").unwrap();
    fs::write(src.join("b.py"), "def b():\n    return 3\n").unwrap();
    fs::write(src.join("ruff.toml"), "line-length = 88\n").unwrap();
    ket(&src, &["init", "--actor", "dev"]);
    tmp
}

fn merkle(src: &Path) -> String {
    KetWorkspaceServer::new_with_key_home(
        src,
        None,
        McpProfile::Full,
        Some(src.parent().unwrap().join("home")),
    )
    .unwrap()
    .repo
    .graph
    .merkle_root_hex()
}

#[test]
fn failures_leave_the_lens_unpublished() {
    let tmp = project();
    let src = tmp.path().join("src");
    let args = ["open", ".", "../lens"];
    for (trusted, script, diagnostic) in [
        (false, "exit 0", "KET_TRUST_PROJECT_RUNNERS"),
        (true, "exit 17", "failed"),
        (true, "sleep 4", "timed out"),
    ] {
        configure(&src, script);
        let out = run(&src, &args, trusted);
        assert!(!out.status.success());
        let msg = String::from_utf8_lossy(&out.stderr);
        if trusted && !ket_lang::probe_sandbox_capabilities().full_isolation() {
            assert!(msg.contains("sandbox unavailable"), "{msg}");
            return;
        }
        assert!(msg.contains(diagnostic) && msg.contains("a.py"), "{msg}");
        assert!(!tmp.path().join("lens/a.py").exists());
        assert!(!tmp.path().join("lens/.ket-lens/manifest.json").exists());
    }
}

#[test]
fn formatted_lens_and_git_are_clean_and_only_changed_files_run() {
    if !ket_lang::probe_sandbox_capabilities().full_isolation() {
        return;
    }
    let tmp = project();
    let src = tmp.path().join("src");
    let lens = tmp.path().join("lens");
    let repo = tmp.path().join("git");
    let root = merkle(&src);
    ket(&src, &["open", ".", "../plain"]);
    configure(
        &src,
        r#"test -z "$KET_FORMAT_SECRET"; test -f ruff.toml; test ! -e .ket; printf '\n# styled\n' >> "$1"; echo ignored > other.py"#,
    );
    ket(&src, &["open", ".", "../lens"]);
    ket(&src, &["git-export", ".", "../git"]);
    let read = |dir: &Path, file: &str| fs::read_to_string(dir.join(file)).unwrap();
    assert_eq!(merkle(&src), root);
    assert!(!read(&tmp.path().join("plain"), "a.py").contains("styled"));
    let untouched = read(&lens, "b.py");
    assert!(untouched.contains("styled"));
    assert_eq!(read(&repo, "b.py"), untouched);
    assert!(!lens.join("other.py").exists());
    configure(&src, "exit 9");
    ket(&src, &["sync", ".", "../lens"]);
    ket(&src, &["open", ".", "../lens"]);
    ket(&src, &["git-export", ".", "../git"]);
    assert!(ket(&lens, &["status"]).contains("Working tree clean"));
    assert!(!ket(&lens, &["diff"]).contains("a.py"));
    let no_op: Value =
        serde_json::from_str(&ket(&lens, &["land", "--actor", "dev", "--json"])).unwrap();
    assert_eq!(no_op["landedPatches"], json!([]));
    assert_eq!(merkle(&src), root);
    configure(
        &src,
        r#"test "$1" = ./a.py; printf '\n# updated\n' >> "$1""#,
    );
    let plain = tmp.path().join("plain");
    fs::write(plain.join("a.py"), "def a():\n    return 2\n").unwrap();
    ket(&plain, &["land", "--actor", "dev"]);
    assert!(read(&plain, "a.py").contains("updated"));
    let changed = merkle(&src);
    assert_ne!(changed, root);
    ket(&src, &["sync", ".", "../lens"]);
    ket(&src, &["git-export", ".", "../git"]);
    for dir in [&repo, &lens] {
        assert!(read(dir, "a.py").contains("updated"));
        assert_eq!(read(dir, "b.py"), untouched);
    }
    assert!(ket(&lens, &["status"]).contains("Working tree clean"));
    assert_eq!(merkle(&src), changed);
    configure(&src, "exit 9");
    let local = untouched.replace("return 3", "return 5");
    fs::write(lens.join("b.py"), &local).unwrap();
    ket(&src, &["sync", ".", "../lens"]);
    assert_eq!(read(&lens, "b.py"), local);
    let diff = ket(&lens, &["diff"]);
    assert!(
        diff.contains("return 5") && !diff.contains("+# styled"),
        "{diff}"
    );
}

fn git(dir: &Path, args: &[&str]) -> String {
    let result = Command::new("git")
        .current_dir(dir)
        .args(["-c", "user.name=dev", "-c", "user.email=dev@example.org"])
        .args(args)
        .output()
        .unwrap();
    assert!(result.status.success(), "{args:?}: {result:?}");
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn git_sync_preserves_unchanged_formatted_files_across_remote_commits() {
    if !ket_lang::probe_sandbox_capabilities().full_isolation() {
        return;
    }
    let tmp = project();
    let src = tmp.path().join("src");
    let repo = tmp.path().join("git");
    configure(&src, r#"printf '\n# original\n' >> "$1""#);
    ket(&src, &["git-export", ".", "../git"]);
    git(&repo, &["init", "--bare", "../remote"]);
    git(&repo, &["remote", "add", "origin", "../remote"]);
    git(&repo, &["push", "origin", "HEAD:main"]);
    let before = merkle(&src);
    git(&repo, &["commit", "--allow-empty", "-m", "advance tip"]);
    git(&repo, &["push", "origin", "HEAD:main"]);
    configure(&src, "exit 9");
    ket(&src, &["git-sync", ".", "../git"]);
    assert_eq!(merkle(&src), before);
    configure(&src, r#"test "$1" = ./a.py; printf '\n# new\n' >> "$1""#);
    fs::write(src.join("a.py"), "def a():\n    return 4\n").unwrap();
    ket(&src, &["land", "--actor", "dev"]);
    let after = merkle(&src);
    ket(&src, &["git-sync", ".", "../git"]);
    let remote = tmp.path().join("remote");
    assert!(git(&remote, &["show", "main:a.py"]).contains("# new"));
    assert!(git(&remote, &["show", "main:b.py"]).contains("# original"));
    configure(&src, "exit 9");
    ket(&src, &["git-sync", ".", "../git"]);
    assert_eq!(merkle(&src), after);
}
