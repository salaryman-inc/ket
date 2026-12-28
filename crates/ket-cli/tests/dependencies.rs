use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

struct Project {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Project {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("package.json"), "{}").unwrap();
        fs::write(root.join("hello.py"), "def hello(): return 1\n").unwrap();
        let project = Self { _tmp: tmp, root };
        project.ok(&["init", "--actor", "alice"]);
        project
    }

    fn run(&self, args: &[&str], trust: bool) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ket"));
        let compiler = self.root.parent().unwrap().join("tsc-test");
        if compiler.exists() {
            command.env("KET_TSC_CMD", compiler);
        }
        command
            .current_dir(&self.root)
            .env("KET_HOME", self.root.parent().unwrap().join("home"))
            .env_remove("KET_SIGNING_KEY")
            .env("KET_TRUST_PROJECT_RUNNERS", if trust { "1" } else { "0" })
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let output = self.run(args, true);
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn status(&self) -> Value {
        serde_json::from_str(&self.ok(&["deps", "status"])).unwrap()
    }

    #[cfg(unix)]
    fn configure(&self, config: &Value) {
        let file = self.root.join(".ket/config.json");
        let mut cfg: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
        cfg["deps"] = config.clone();
        fs::write(file, serde_json::to_vec(&cfg).unwrap()).unwrap();
    }

    fn state(&self) -> PathBuf {
        self.root.join(".ket/deps-state.json")
    }
}

fn write(root: &Path, name: &str, content: &str) {
    fs::write(root.join(name), content).unwrap();
}

#[test]
fn status_tracks_nested_manifests_and_deletion_and_disabled_checks_fail_early() {
    let p = Project::new();
    let initial = p.status();
    assert_eq!(initial["frontier"], initial["working"]);
    assert_eq!(initial["frontier"]["npm"].as_str().unwrap().len(), 96);
    fs::create_dir(p.root.join("nested")).unwrap();
    for (name, key) in [
        ("package.json", "npm"),
        ("package-lock.json", "npm"),
        ("pnpm-lock.yaml", "npm"),
        ("bun.lock", "npm"),
        ("Cargo.toml", "cargo"),
        ("Cargo.lock", "cargo"),
        ("pyproject.toml", "python"),
        ("uv.lock", "python"),
        ("requirements.txt", "python"),
        ("requirements-dev.txt", "python"),
    ] {
        let file = p.root.join("nested").join(name);
        fs::write(&file, "abc").unwrap();
        let status = p.status();
        assert_eq!(status["missing"], json!([key]), "{name}: {status}");
        assert_eq!(status["frontierSynced"], true);
        fs::remove_file(file).unwrap();
    }
    fs::remove_file(p.root.join("package.json")).unwrap();
    assert_eq!(p.status()["missing"], json!(["npm"]));
    write(&p.root, "package.json", r#"{"version":"2.0.0"}"#);
    for action in ["check", "land"] {
        let output = p.run(&[action, "--json"], true);
        assert!(!output.status.success(), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&text).unwrap()["status"],
            "deps_changed"
        );
        assert!(
            text.contains("deps_changed") && text.contains("ket deps sync"),
            "{text}"
        );
    }
    assert!(!p.state().exists());
}

#[cfg(unix)]
#[test]
fn source_edits_skip_commands_and_authorized_refresh_is_reused_offline() {
    use std::os::unix::fs::PermissionsExt;
    let p = Project::new();
    p.configure(&json!({"commands":{"npm":["/bin/sh","-c","exit 9"]},"autoUpdateOnCheck":true}));
    write(&p.root, "hello.py", "def hello(): return 2\n");
    p.ok(&["check"]);
    p.ok(&["land"]);
    assert!(!p.root.join(".ket/deps").exists());
    assert!(!p.state().exists());

    // Make successful verification depend on the newly staged node_modules.
    let compiler = p.root.parent().unwrap().join("tsc-test");
    fs::write(
        &compiler,
        "#!/bin/sh\ntest -f node_modules/marker || exit 12\n",
    )
    .unwrap();
    fs::set_permissions(compiler, fs::Permissions::from_mode(0o755)).unwrap();
    write(
        &p.root,
        "app.ts",
        "export function hello() { return 123; }\n",
    );
    write(&p.root, "package.json", r#"{"name":"updated"}"#);
    p.configure(&json!({"commands":{"npm":["/bin/sh","-c","test ! -e hello.py && test ! -e .ket && mkdir node_modules && cp package.json node_modules/marker"]},"autoUpdateOnCheck":true}));
    let denied = p.run(&["check"], false);
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("KET_TRUST_PROJECT_RUNNERS"));
    assert!(!p.state().exists());
    let report: Value = serde_json::from_str(&p.ok(&["check", "--json"])).unwrap();
    assert_eq!(report["verification"]["sandbox"]["networkIsolated"], true);
    let state = fs::read(p.state()).unwrap();
    let status = p.status();
    assert_eq!(status["status"], "synced");
    let cache: Value = serde_json::from_slice(&state).unwrap();
    let hash = status["working"]["npm"].as_str().unwrap();
    let env = p
        .root
        .join(".ket/deps")
        .join(cache["installations"][hash].as_str().unwrap());
    assert_eq!(
        fs::read(env.join("node_modules/marker")).unwrap(),
        fs::read(p.root.join("package.json")).unwrap()
    );
    assert!(!p.root.join("node_modules").exists());
    p.configure(&json!({"commands":{"npm":["/bin/sh","-c","exit 8"]},"autoUpdateOnCheck":true}));
    p.ok(&["check"]);
    p.ok(&["land"]);
    assert_eq!(fs::read(p.state()).unwrap(), state);
    assert_eq!(p.status()["frontier"], status["working"]);
}

#[cfg(unix)]
#[test]
fn explicit_sync_and_timeout_preserve_previous_environment() {
    let p = Project::new();
    write(&p.root, "requirements-dev.txt", "example==1");
    p.configure(&json!({"commands":{"python":["/bin/sh","-c","test -f requirements-dev.txt && python3 -m venv --without-pip .venv"],"npm":["/bin/sh","-c","mkdir node_modules"]}}));
    assert!(!p.run(&["deps", "sync"], false).status.success());
    p.ok(&["deps", "sync"]);
    p.ok(&["check"]);
    let previous = fs::read(p.state()).unwrap();
    write(&p.root, "requirements-dev.txt", "example==2");
    p.configure(&json!({"commands":{"python":["/bin/sh","-c","sleep 10"]},"autoUpdateOnCheck":true,"timeoutSeconds":1}));
    let output = p.run(&["check"], true);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("timed out"),
        "{output:?}"
    );
    assert_eq!(fs::read(p.state()).unwrap(), previous);
}

#[cfg(unix)]
#[test]
fn cargo_fetch_sees_the_complete_candidate_and_lands_it_once() {
    let p = Project::new();
    fs::create_dir(p.root.join("src")).unwrap();
    write(&p.root, "src/lib.rs", "pub fn answer() -> u32 { 42 }\n");
    write(
        &p.root,
        "Cargo.toml",
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &p.root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    );
    p.configure(&json!({"commands":{"cargo":["cargo","fetch","--locked","--offline"]},"autoUpdateOnCheck":true}));
    let report: Value = serde_json::from_str(&p.ok(&["land", "--json"])).unwrap();
    assert_eq!(report["landedPatches"].as_array().unwrap().len(), 1);
    assert_eq!(p.status()["frontierSynced"], true);
    p.ok(&["check"]);
}
