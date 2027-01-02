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

#[cfg(unix)]
#[test]
fn three_simultaneous_lenses_diverge_and_converge_to_shared_environment_without_service() {
    use std::os::unix::fs::PermissionsExt;

    let p = Project::new();
    let initial = p.status();
    assert_eq!(initial["status"], "synced");
    assert_eq!(initial["certified"], false);
    assert_eq!(initial["hostCompatibilityFallback"], true);
    assert_eq!(initial["ecosystems"]["npm"]["hostUnverified"], true);
    assert!(!p.root.parent().unwrap().join("home/service").exists());

    let lens_a = p.root.parent().unwrap().join("lens-a");
    let lens_b = p.root.parent().unwrap().join("lens-b");
    let lens_c = p.root.parent().unwrap().join("lens-c");
    for lens in [&lens_a, &lens_b, &lens_c] {
        p.ok(&["open", ".", lens.to_str().unwrap()]);
    }

    p.configure(&json!({
        "commands": { "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/marker"] },
        "autoUpdateOnCheck": false
    }));

    let run_in = |dir: &Path, args: &[&str], trust: bool, extra_env: &[(&str, &str)]| -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ket"));
        let compiler = p.root.parent().unwrap().join("tsc-test");
        if compiler.exists() {
            command.env("KET_TSC_CMD", compiler);
        }
        command
            .current_dir(dir)
            .env("KET_HOME", p.root.parent().unwrap().join("home"))
            .env_remove("KET_SIGNING_KEY")
            .env("KET_TRUST_PROJECT_RUNNERS", if trust { "1" } else { "0" })
            .args(args);
        for (k, v) in extra_env {
            command.env(k, v);
        }
        command.output().unwrap()
    };

    write(&lens_a, "package.json", r#"{"name":"app","dependencies":{"alpha":"1.0.0"}}"#);
    write(&lens_b, "package.json", r#"{"name":"app","dependencies":{"alpha":"2.0.0-breaking"}}"#);
    fs::remove_file(lens_c.join("package.json")).unwrap();

    let first_sync_out = run_in(&lens_a, &["deps", "sync"], true, &[]);
    assert!(first_sync_out.status.success(), "{first_sync_out:?}");
    let sync_a: Value = serde_json::from_slice(&first_sync_out.stdout).unwrap();
    let fp_a = sync_a["working"]["npm"].as_str().unwrap().to_owned();
    let gen_a = sync_a["lens"]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(sync_a["certified"], true);
    assert_eq!(sync_a["hostCompatibilityFallback"], false);
    assert_eq!(sync_a["lens"]["ecosystems"]["npm"]["active"], fp_a);

    let second_sync_out = run_in(&lens_b, &["deps", "sync"], true, &[]);
    assert!(second_sync_out.status.success(), "{second_sync_out:?}");
    let sync_b: Value = serde_json::from_slice(&second_sync_out.stdout).unwrap();
    let fp_b = sync_b["working"]["npm"].as_str().unwrap().to_owned();
    let gen_b = sync_b["lens"]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(fp_a, fp_b);
    assert_ne!(gen_a, gen_b);

    let third_sync_out = run_in(&lens_c, &["deps", "sync"], true, &[]);
    assert!(third_sync_out.status.success(), "{third_sync_out:?}");
    let sync_c: Value = serde_json::from_slice(&third_sync_out.stdout).unwrap();
    let fp_c = sync_c["working"]["npm"].as_str().unwrap().to_owned();
    let gen_c = sync_c["lens"]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(fp_c, fp_a);
    assert_ne!(fp_c, fp_b);
    assert_eq!(sync_c["lens"]["ecosystems"]["npm"]["origin"], "empty_verified");
    assert_eq!(sync_c["certified"], true);

    let published_after_diverge = fs::read_dir(p.root.join(".ket/deps"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .count();
    assert_eq!(published_after_diverge, 3);

    let compiler = p.root.parent().unwrap().join("tsc-test");
    fs::write(
        &compiler,
        "#!/bin/sh\ntest -f node_modules/marker && grep -q \"$KET_EXPECT_DEP\" node_modules/marker || exit 19\n",
    )
    .unwrap();
    fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();
    write(&lens_a, "app.ts", "export const v = 1;\n");
    write(&lens_b, "app.ts", "export const v = 2;\n");

    let check_a = run_in(&lens_a, &["check", "--json"], false, &[("KET_EXPECT_DEP", "1.0.0")]);
    assert!(check_a.status.success(), "{check_a:?}");
    let check_b = run_in(
        &lens_b,
        &["check", "--json"],
        false,
        &[("KET_EXPECT_DEP", "2.0.0-breaking")],
    );
    assert!(check_b.status.success(), "{check_b:?}");

    let converged_pkg = r#"{"name":"app","dependencies":{"shared":"3.0.0"}}"#;
    for lens in [&lens_a, &lens_b, &lens_c] {
        write(lens, "package.json", converged_pkg);
    }

    let conv_a_out = run_in(&lens_a, &["deps", "sync"], true, &[]);
    assert!(conv_a_out.status.success(), "{conv_a_out:?}");
    let conv_a: Value = serde_json::from_slice(&conv_a_out.stdout).unwrap();
    let fp_shared = conv_a["working"]["npm"].as_str().unwrap().to_owned();
    let gen_shared = conv_a["lens"]["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(gen_shared, gen_a);
    assert_ne!(gen_shared, gen_b);
    assert_ne!(gen_shared, gen_c);
    let published_after_converge = fs::read_dir(p.root.join(".ket/deps"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .count();
    assert_eq!(published_after_converge, 4);

    p.configure(&json!({
        "commands": { "npm": ["/bin/sh", "-c", "exit 42"] },
        "autoUpdateOnCheck": false
    }));

    for lens in [&lens_b, &lens_c] {
        let out = run_in(lens, &["deps", "sync", "--offline"], false, &[]);
        assert!(out.status.success(), "{out:?}");
        let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["status"], "synced");
        assert_eq!(doc["certified"], true);
        assert_eq!(doc["lens"]["ecosystems"]["npm"]["active"], fp_shared);
        assert_eq!(
            doc["lens"]["ecosystems"]["npm"]["activeGeneration"],
            gen_shared
        );
    }
    let published_final = fs::read_dir(p.root.join(".ket/deps"))
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .count();
    assert_eq!(published_final, 4);

    write(
        &lens_c,
        "package.json",
        r#"{"name":"app","dependencies":{"uncached-offline":"9.9.9"}}"#,
    );
    let offline_missing = run_in(&lens_c, &["deps", "sync", "--offline"], true, &[]);
    assert!(
        !offline_missing.status.success(),
        "uncached drifted manifest sync must fail closed in offline mode"
    );
    assert!(
        String::from_utf8_lossy(&offline_missing.stderr).contains("offline"),
        "{offline_missing:?}"
    );
    write(&lens_c, "package.json", converged_pkg);
    p.configure(&json!({
        "commands": { "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/marker"] },
        "autoUpdateOnCheck": false
    }));
    let frontier_online = p.run(&["deps", "sync", "--frontier"], true);
    assert!(frontier_online.status.success(), "{frontier_online:?}");
    let frontier_offline_cached = p.run(&["deps", "sync", "--frontier", "--offline"], false);
    assert!(
        frontier_offline_cached.status.success(),
        "{frontier_offline_cached:?}"
    );
    assert!(!p.root.parent().unwrap().join("home/service").exists());
}

#[cfg(unix)]
#[test]
fn polyglot_changes_invalidate_only_affected_ecosystem() {
    let p = Project::new();
    fs::create_dir(p.root.join("src")).unwrap();
    write(&p.root, "src/lib.rs", "pub fn answer() -> u32 { 7 }\n");
    write(
        &p.root,
        "Cargo.toml",
        "[package]\nname = \"poly\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(
        &p.root,
        "Cargo.lock",
        "version = 4\n\n[[package]]\nname = \"poly\"\nversion = \"0.1.0\"\n",
    );
    write(&p.root, "requirements.txt", "demo==1.0\n");
    write(&p.root, "package.json", r#"{"name":"poly","version":"1.0.0"}"#);

    p.configure(&json!({
        "commands": {
            "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/m"],
            "python": ["/bin/sh", "-c", "mkdir -p .venv && cp requirements.txt .venv/m"],
            "cargo": ["/bin/sh", "-c", "mkdir -p .cargo-home && cp Cargo.toml .cargo-home/m"]
        }
    }));

    let synced_all: Value = serde_json::from_str(&p.ok(&["deps", "sync"])).unwrap();
    assert_eq!(synced_all["status"], "synced");
    assert_eq!(synced_all["certified"], true);
    let npm_gen_1 = synced_all["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let py_gen_1 = synced_all["ecosystems"]["python"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let cargo_gen_1 = synced_all["ecosystems"]["cargo"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(synced_all["environments"].as_object().unwrap().len(), 3);

    p.configure(&json!({
        "commands": {
            "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/m"],
            "python": ["/bin/sh", "-c", "exit 91"],
            "cargo": ["/bin/sh", "-c", "exit 92"]
        }
    }));
    write(&p.root, "package.json", r#"{"name":"poly","version":"2.0.0"}"#);
    let drifted = p.status();
    assert_eq!(drifted["missing"], json!(["npm"]));
    assert_eq!(drifted["ecosystems"]["npm"]["drifted"], true);
    assert_eq!(drifted["ecosystems"]["python"]["drifted"], false);
    assert_eq!(drifted["ecosystems"]["cargo"]["drifted"], false);

    let after_npm: Value = serde_json::from_str(&p.ok(&["deps", "sync"])).unwrap();
    let npm_gen_2 = after_npm["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(npm_gen_2, npm_gen_1);
    assert_eq!(
        after_npm["ecosystems"]["python"]["activeGeneration"]
            .as_str()
            .unwrap(),
        py_gen_1
    );
    assert_eq!(
        after_npm["ecosystems"]["cargo"]["activeGeneration"]
            .as_str()
            .unwrap(),
        cargo_gen_1
    );
    assert_eq!(after_npm["environments"].as_object().unwrap().len(), 4);

    p.configure(&json!({
        "commands": {
            "npm": ["/bin/sh", "-c", "exit 93"],
            "python": ["/bin/sh", "-c", "mkdir -p .venv && cp requirements.txt .venv/m"],
            "cargo": ["/bin/sh", "-c", "exit 94"]
        }
    }));
    write(&p.root, "requirements.txt", "demo==2.0\n");
    let after_py: Value = serde_json::from_str(&p.ok(&["deps", "sync"])).unwrap();
    assert_ne!(
        after_py["ecosystems"]["python"]["activeGeneration"]
            .as_str()
            .unwrap(),
        py_gen_1
    );
    assert_eq!(
        after_py["ecosystems"]["npm"]["activeGeneration"]
            .as_str()
            .unwrap(),
        npm_gen_2
    );
    assert_eq!(
        after_py["ecosystems"]["cargo"]["activeGeneration"]
            .as_str()
            .unwrap(),
        cargo_gen_1
    );
    assert_eq!(after_py["environments"].as_object().unwrap().len(), 5);
}

#[cfg(unix)]
#[test]
fn validation_failure_rolls_back_active_generation_and_never_persists_raw_secrets() {
    let p = Project::new();
    p.configure(&json!({
        "commands": { "npm": ["/bin/sh", "-c", "mkdir -p node_modules && cp package.json node_modules/marker"] }
    }));
    let initial_sync: Value = serde_json::from_str(&p.ok(&["deps", "sync"])).unwrap();
    let gen_1 = initial_sync["ecosystems"]["npm"]["activeGeneration"]
        .as_str()
        .unwrap()
        .to_owned();
    let fp_1 = initial_sync["ecosystems"]["npm"]["active"]
        .as_str()
        .unwrap()
        .to_owned();
    let state_before = fs::read(p.state()).unwrap();

    let raw_secret = "npm_SuperSecretRegistryToken987654321";
    let raw_url_pass = "UltraSecretPass42";
    write(
        &p.root,
        ".npmrc",
        &format!("//registry.internal/:_authToken={raw_secret}\n"),
    );
    write(
        &p.root,
        "package.json",
        r#"{"name":"demo","dependencies":{"broken":"1.0.0"}}"#,
    );
    p.configure(&json!({
        "commands": {
            "npm": [
                "/bin/sh",
                "-c",
                format!("echo 'auth failed for https://bot:{raw_url_pass}@registry.internal Bearer {raw_secret}' >&2; exit 7")
            ]
        }
    }));

    let failed = p.run(&["deps", "sync"], true);
    assert!(!failed.status.success());
    assert_eq!(fs::read(p.state()).unwrap(), state_before);

    let status_after_fail = p.status();
    assert_eq!(status_after_fail["status"], "deps_changed");
    assert_eq!(status_after_fail["ecosystems"]["npm"]["active"], fp_1);
    assert_eq!(
        status_after_fail["ecosystems"]["npm"]["activeGeneration"],
        gen_1
    );
    assert_eq!(status_after_fail["ecosystems"]["npm"]["drifted"], true);
    assert_eq!(
        status_after_fail["provisioningFailures"][0]["rolledBack"],
        true
    );

    let dumped_status = serde_json::to_string(&status_after_fail).unwrap();
    assert!(!dumped_status.contains(raw_secret));
    assert!(!dumped_status.contains(raw_url_pass));
    let state_text = String::from_utf8_lossy(&fs::read(p.state()).unwrap()).into_owned();
    assert!(!state_text.contains(raw_secret));
    assert!(!state_text.contains(raw_url_pass));
    let failures_text =
        fs::read_to_string(p.root.join(".ket/deps-runtime/failures.json")).unwrap();
    assert!(!failures_text.contains(raw_secret));
    assert!(!failures_text.contains(raw_url_pass));

    p.configure(&json!({
        "commands": { "npm": ["/bin/sh", "-c", "true"] }
    }));
    let incomplete = p.run(&["deps", "sync"], true);
    assert!(!incomplete.status.success());
    assert!(
        String::from_utf8_lossy(&incomplete.stderr).contains("validation failed"),
        "{incomplete:?}"
    );
    assert_eq!(fs::read(p.state()).unwrap(), state_before);

    p.configure(&json!({
        "commands": { "npm": ["/bin/sh", "-c", "mkdir -p node_modules && ln -s /etc/hosts node_modules/escape"] }
    }));
    let escape = p.run(&["deps", "sync"], true);
    assert!(!escape.status.success());
    assert!(
        String::from_utf8_lossy(&escape.stderr).contains("symlink escape"),
        "{escape:?}"
    );
    assert_eq!(fs::read(p.state()).unwrap(), state_before);
}
