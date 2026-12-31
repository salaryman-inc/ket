//! Comprehensive tests for layered configuration precedence, policy authority,
//! malformed inputs, existing configurations, untrusted repositories, and redaction.

use ket_core::{
    resolve_config_strict_with, resolve_config_with, set_scoped_config_with,
    unset_scoped_config_with, ConfigPaths, ConfigScope, ConfigValue, LayerStatus, PolicyAuthority,
    REDACTED_RESTRICTED_PATH_MARKER, REDACTED_SECRET_MARKER,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "ket_cfg_test_{}_{}_{}",
            std::process::id(),
            seq,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn env_lookup(map: &BTreeMap<String, String>) -> impl Fn(&str) -> Option<String> + '_ {
    move |k| map.get(k).cloned()
}

fn write_json(path: &Path, val: &serde_json::Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, serde_json::to_vec_pretty(val).unwrap()).unwrap();
}

#[test]
fn ordinary_use_is_configuration_free_with_consistent_defaults() {
    let tmp = TempDir::new();
    let paths = ConfigPaths {
        machine_config: Some(tmp.path().join("missing-machine.json")),
        user_settings: Some(tmp.path().join("missing-user.json")),
        repository_root: None,
        lens_root: None,
    };
    let env = BTreeMap::new();
    let report = resolve_config_strict_with(&paths, env_lookup(&env), &[]).unwrap();
    assert!(report.is_valid());
    assert!(!report.repository_detected);
    assert!(!report.repository_trusted);
    assert!(!report.lens_detected);
    assert_eq!(
        report.value("output.format"),
        Some(&ConfigValue::String("human".into()))
    );
    assert_eq!(
        report.value("sandbox.requireIsolation"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        report.value("sandbox.allowUnsandboxed"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        report.value("policy.requireSignedPatches"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        report.value("cache.totalBudgetBytes"),
        Some(&ConfigValue::U64(
            ket_core::WorkspaceCacheBudgets::default().total_memory_budget_bytes() as u64
        ))
    );
    assert!(report
        .settings
        .iter()
        .all(|s| s.effective_scope == ConfigScope::Default && s.effective_source == "default"));
}

#[test]
fn personal_output_preferences_precedence_and_repo_rejection() {
    let tmp = TempDir::new();
    let machine = tmp.path().join("machine.json");
    let user = tmp.path().join("user.json");
    let repo = tmp.path().join("repo");
    let lens = tmp.path().join("lens");

    write_json(&machine, &json!({ "output": { "format": "human", "color": "always" } }));
    write_json(&user, &json!({ "schemaVersion": 1, "settings": { "output.format": "json", "output.quiet": true } }));
    write_json(&lens.join(".ket-lens/settings.json"), &json!({ "output.verbosity": "compact" }));

    let mut env = BTreeMap::new();
    env.insert("NO_COLOR".into(), "1".into());
    env.insert("KET_VERBOSITY".into(), "verbose".into());

    let paths = ConfigPaths {
        machine_config: Some(machine),
        user_settings: Some(user),
        repository_root: Some(repo.clone()),
        lens_root: Some(lens),
    };

    let flags = vec![(
        "output.format".to_string(),
        "--jsonl".to_string(),
        ConfigValue::String("jsonl".to_string()),
    )];
    let report = resolve_config_strict_with(&paths, env_lookup(&env), &flags).unwrap();
    assert_eq!(
        report.value("output.format"),
        Some(&ConfigValue::String("jsonl".into()))
    );
    assert_eq!(
        report.get("output.format").unwrap().effective_source,
        "flag:--jsonl"
    );
    assert_eq!(
        report.value("output.color"),
        Some(&ConfigValue::String("never".into()))
    );
    assert_eq!(
        report.get("output.color").unwrap().effective_source,
        "env:NO_COLOR"
    );
    assert_eq!(report.value("output.quiet"), Some(&ConfigValue::Bool(true)));
    assert_eq!(
        report.value("output.verbosity"),
        Some(&ConfigValue::String("verbose".into()))
    );

    write_json(&repo.join(".ket/settings.json"), &json!({ "output.format": "human" }));
    let diag = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap();
    assert!(!diag.is_valid());
    let fmt = diag.get("output.format").unwrap();
    assert_eq!(fmt.effective_value, ConfigValue::String("json".into()));
    assert!(fmt.violations.iter().any(|v| v.code == "scope_not_authorized"));
    assert!(fmt
        .layers
        .iter()
        .any(|l| l.scope == ConfigScope::Repository && l.status == LayerStatus::Rejected));

    let strict_err = resolve_config_strict_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(strict_err.contains("scope_not_authorized"));
    assert!(strict_err.contains("output.format"));
}

#[test]
fn machine_resource_caps_allow_tightening_and_reject_escalation() {
    let tmp = TempDir::new();
    let machine = tmp.path().join("machine.json");
    let user = tmp.path().join("user.json");
    write_json(
        &machine,
        &json!({
            "schemaVersion": 1,
            "settings": {
                "cache.totalBudgetBytes": "128MiB",
                "daemon.idleTimeoutSecs": 600,
                "daemon.pressureUtilization": 0.75,
                "service.mode": "embedded",
                "service.aggregateCacheBytes": "512MiB"
            }
        }),
    );
    write_json(
        &user,
        &json!({
            "schemaVersion": 1,
            "settings": {
                "cache.totalBudgetBytes": "64MiB",
                "daemon.idleTimeoutSecs": 300
            }
        }),
    );
    let paths = ConfigPaths {
        machine_config: Some(machine),
        user_settings: Some(user),
        repository_root: None,
        lens_root: None,
    };
    let env = BTreeMap::new();
    let ok = resolve_config_strict_with(&paths, env_lookup(&env), &[]).unwrap();
    assert_eq!(
        ok.value("cache.totalBudgetBytes"),
        Some(&ConfigValue::U64(64 * 1024 * 1024))
    );
    assert_eq!(
        ok.value("daemon.idleTimeoutSecs"),
        Some(&ConfigValue::U64(300))
    );
    assert!(!ok.get("cache.totalBudgetBytes").unwrap().constraints.is_empty());

    let mut bad_env = BTreeMap::new();
    bad_env.insert("KET_WORKSPACE_CACHE_BUDGET_BYTES".into(), "256MiB".into());
    bad_env.insert("KET_DAEMON_IDLE_TIMEOUT_SECS".into(), "0".into());
    bad_env.insert("KET_DAEMON_PRESSURE_UTILIZATION".into(), "0.95".into());
    bad_env.insert("KET_SERVICE_MODE".into(), "service".into());
    bad_env.insert("KET_SERVICE_AGGREGATE_CACHE_BYTES".into(), "1GiB".into());

    let diag = resolve_config_with(&paths, env_lookup(&bad_env), &[]).unwrap();
    assert_eq!(diag.violations.len(), 5);
    assert_eq!(
        diag.value("cache.totalBudgetBytes"),
        Some(&ConfigValue::U64(64 * 1024 * 1024))
    );
    assert_eq!(
        diag.value("daemon.idleTimeoutSecs"),
        Some(&ConfigValue::U64(300))
    );
    assert_eq!(
        diag.value("daemon.pressureUtilization"),
        Some(&ConfigValue::F64(0.75))
    );
    assert_eq!(
        diag.value("service.mode"),
        Some(&ConfigValue::String("embedded".into()))
    );
    assert_eq!(
        diag.value("service.aggregateCacheBytes"),
        Some(&ConfigValue::U64(512 * 1024 * 1024))
    );

    let err = resolve_config_strict_with(&paths, env_lookup(&bad_env), &[]).unwrap_err();
    assert!(err.contains("machine_cap_exceeded"));
    assert!(err.contains("machine_policy_locked"));
}

#[test]
fn sandbox_restrictions_fail_closed_across_scopes() {
    let tmp = TempDir::new();
    let machine = tmp.path().join("machine.json");
    let user = tmp.path().join("user.json");
    write_json(
        &machine,
        &json!({
            "schemaVersion": 1,
            "settings": {
                "sandbox.requireIsolation": true,
                "sandbox.maxMemoryBytes": "512MiB",
                "sandbox.timeoutSecs": 15
            }
        }),
    );
    let paths = ConfigPaths {
        machine_config: Some(machine),
        user_settings: Some(user),
        repository_root: None,
        lens_root: None,
    };

    let mut env = BTreeMap::new();
    env.insert("KET_UNSAFE_UNSANDBOXED_WITNESSES".into(), "1".into());
    env.insert("KET_SANDBOX_MAX_MEMORY_BYTES".into(), "1GiB".into());
    env.insert("KET_SANDBOX_TIMEOUT_SECS".into(), "30".into());

    let flags = vec![(
        "sandbox.allowUnsandboxed".to_string(),
        "--unsafe-unsandboxed-witnesses".to_string(),
        ConfigValue::Bool(true),
    )];

    let diag = resolve_config_with(&paths, env_lookup(&env), &flags).unwrap();
    assert_eq!(
        diag.value("sandbox.allowUnsandboxed"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        diag.value("sandbox.maxMemoryBytes"),
        Some(&ConfigValue::U64(512 * 1024 * 1024))
    );
    assert_eq!(diag.value("sandbox.timeoutSecs"), Some(&ConfigValue::U64(15)));
    assert!(diag
        .get("sandbox.allowUnsandboxed")
        .unwrap()
        .violations
        .iter()
        .all(|v| v.code == "sandbox_restriction_violation"));
    assert!(resolve_config_strict_with(&paths, env_lookup(&env), &flags).is_err());

    let unlocked_paths = ConfigPaths {
        machine_config: Some(tmp.path().join("no-machine.json")),
        user_settings: Some(tmp.path().join("no-user.json")),
        repository_root: None,
        lens_root: None,
    };
    let mut opt_in_env = BTreeMap::new();
    opt_in_env.insert("KET_UNSAFE_UNSANDBOXED_WITNESSES".into(), "1".into());
    let opt_in = resolve_config_strict_with(&unlocked_paths, env_lookup(&opt_in_env), &[]).unwrap();
    assert_eq!(
        opt_in.value("sandbox.allowUnsandboxed"),
        Some(&ConfigValue::Bool(true))
    );
}

#[test]
fn existing_repo_and_lens_configs_enforce_checks_and_approval_policies_without_leaks() {
    let tmp = TempDir::new();
    let repo = tmp.path().join("repo");
    let lens = tmp.path().join("lens");

    let secret_webhook = "https://hooks.example.test/secret/ghp_1234567890abcdefghijklmnop1234567890";
    let secret_key_path = "/home/alice/.ket/keys/alice-private.key";
    let secret_cert_path = "/home/alice/.ket/certs/alice.cert.json";
    let opaque_secret_path = "secrets/internal-vault/master.ts";

    write_json(
        &repo.join(".ket/config.json"),
        &json!({
            "version": 1,
            "domain": "ket.test",
            "requireExplicitGoals": true,
            "policies": {},
            "publicKeys": { "alice": "BASE64_PUBLIC_KEY_MATERIAL" },
            "webhookUrls": [secret_webhook],
            "tracks": {
                "defaultLanding": "dev",
                "defaultProposalBase": "prod",
                "definitions": {
                    "dev": { "protected": false, "requireApproval": false },
                    "prod": {
                        "protected": true,
                        "requireApproval": true,
                        "minVerificationTier": "runner_attested"
                    }
                }
            },
            "tests": {
                "runners": { "rust": ["cargo", "test"] },
                "redToGreen": true,
                "probes": []
            },
            "formatters": {
                "rust": { "command": ["rustfmt"] }
            },
            "gitExport": {
                "bodyOnlyPolicy": "omit",
                "blobPolicy": {
                    "maxBlobBytes": 10_485_760,
                    "oversizedMode": "fail-closed"
                }
            },
            "superposition": {
                "escalationTimeoutSecs": 1800,
                "maxFailedAttempts": 2,
                "opaquePaths": [opaque_secret_path]
            },
            "trustAnchorMac": "deadbeefcafe0123456789"
        }),
    );

    write_json(
        &lens.join(".ket-lens/manifest.json"),
        &json!({
            "baseFrontier": "F1",
            "fileHashes": {},
            "actorId": "agent-reviewer",
            "goalId": "goal-424",
            "sessionId": "sess-99",
            "keyFile": secret_key_path,
            "certFile": secret_cert_path,
            "storeRoot": "/home/alice/work/repo",
            "sourceDir": "/home/alice/work/repo"
        }),
    );

    let paths = ConfigPaths {
        machine_config: Some(tmp.path().join("no-machine.json")),
        user_settings: Some(tmp.path().join("no-user.json")),
        repository_root: Some(repo),
        lens_root: Some(lens),
    };
    let env = BTreeMap::new();
    let report = resolve_config_strict_with(&paths, env_lookup(&env), &[]).unwrap();

    assert_eq!(
        report.value("repo.requireExplicitGoals"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        report.value("repo.requireTests"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        report.value("repo.requireFormatters"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        report.value("tracks.defaultLanding"),
        Some(&ConfigValue::String("dev".into()))
    );
    assert_eq!(
        report.value("tracks.defaultProposalBase"),
        Some(&ConfigValue::String("prod".into()))
    );
    assert_eq!(
        report.value("policy.requireIndependentApproval"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        report.value("policy.minVerificationTier"),
        Some(&ConfigValue::String("runner_attested".into()))
    );
    assert_eq!(
        report.value("policy.superpositionEscalationTimeoutSecs"),
        Some(&ConfigValue::U64(1800))
    );
    assert_eq!(
        report.value("policy.superpositionMaxFailedAttempts"),
        Some(&ConfigValue::U64(2))
    );
    assert_eq!(
        report.value("gitExport.bodyOnlyPolicy"),
        Some(&ConfigValue::String("omit".into()))
    );
    assert_eq!(
        report.value("gitExport.maxBlobBytes"),
        Some(&ConfigValue::U64(10_485_760))
    );
    assert_eq!(
        report.value("lens.actorId"),
        Some(&ConfigValue::String("agent-reviewer".into()))
    );
    assert_eq!(
        report.value("lens.goalId"),
        Some(&ConfigValue::String("goal-424".into()))
    );

    let serialized = serde_json::to_string(&report).unwrap();
    for forbidden in [
        secret_webhook,
        secret_key_path,
        secret_cert_path,
        opaque_secret_path,
        "BASE64_PUBLIC_KEY_MATERIAL",
        "deadbeefcafe0123456789",
        "/home/alice",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "EffectiveConfigReport leaked sensitive data: {forbidden}"
        );
    }

    let weaken_flags = vec![
        (
            "policy.requireIndependentApproval".to_string(),
            "--no-approval".to_string(),
            ConfigValue::Bool(false),
        ),
        (
            "policy.minVerificationTier".to_string(),
            "--tier".to_string(),
            ConfigValue::String("self_attested".into()),
        ),
        (
            "policy.requireSignedPatches".to_string(),
            "--unsigned".to_string(),
            ConfigValue::Bool(false),
        ),
        (
            "repo.requireExplicitGoals".to_string(),
            "--no-goals".to_string(),
            ConfigValue::Bool(false),
        ),
        (
            "gitExport.bodyOnlyPolicy".to_string(),
            "--body-only-policy".to_string(),
            ConfigValue::String("contract-stubs".into()),
        ),
        (
            "gitExport.maxBlobBytes".to_string(),
            "--max-blob-bytes".to_string(),
            ConfigValue::U64(20_000_000),
        ),
        (
            "gitExport.oversizedBlobMode".to_string(),
            "--oversized-blob-mode".to_string(),
            ConfigValue::String("skip-with-manifest".into()),
        ),
        (
            "policy.superpositionEscalationTimeoutSecs".to_string(),
            "--escalation".to_string(),
            ConfigValue::U64(7200),
        ),
    ];

    let weakened = resolve_config_with(&paths, env_lookup(&env), &weaken_flags).unwrap();
    assert_eq!(weakened.violations.len(), weaken_flags.len());
    assert_eq!(
        weakened.value("policy.requireIndependentApproval"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        weakened.value("policy.minVerificationTier"),
        Some(&ConfigValue::String("runner_attested".into()))
    );
    assert_eq!(
        weakened.value("policy.requireSignedPatches"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(
        weakened.value("gitExport.bodyOnlyPolicy"),
        Some(&ConfigValue::String("omit".into()))
    );
    assert_eq!(
        weakened.value("gitExport.maxBlobBytes"),
        Some(&ConfigValue::U64(10_485_760))
    );
    assert!(resolve_config_strict_with(&paths, env_lookup(&env), &weaken_flags).is_err());

    let tighten_flags = vec![
        (
            "gitExport.maxBlobBytes".to_string(),
            "--max-blob-bytes".to_string(),
            ConfigValue::U64(5_000_000),
        ),
        (
            "policy.superpositionEscalationTimeoutSecs".to_string(),
            "--escalation".to_string(),
            ConfigValue::U64(900),
        ),
    ];
    let tightened = resolve_config_strict_with(&paths, env_lookup(&env), &tighten_flags).unwrap();
    assert_eq!(
        tightened.value("gitExport.maxBlobBytes"),
        Some(&ConfigValue::U64(5_000_000))
    );
    assert_eq!(
        tightened.value("policy.superpositionEscalationTimeoutSecs"),
        Some(&ConfigValue::U64(900))
    );
}

#[test]
fn untrusted_repository_cannot_trust_itself_or_raise_caps() {
    let tmp = TempDir::new();
    let repo = tmp.path().join("untrusted-repo");
    write_json(
        &repo.join(".ket/settings.json"),
        &json!({
            "schemaVersion": 1,
            "settings": {
                "trust.projectRunners": true,
                "plugins.autoInstall": true,
                "sandbox.allowUnsandboxed": true,
                "sandbox.allowNetwork": true,
                "cache.totalBudgetBytes": "512MiB",
                "sandbox.maxMemoryBytes": "4GiB",
                "check.againstFrontier": true
            }
        }),
    );

    let paths = ConfigPaths {
        machine_config: Some(tmp.path().join("no-machine.json")),
        user_settings: Some(tmp.path().join("no-user.json")),
        repository_root: Some(repo),
        lens_root: None,
    };
    let env = BTreeMap::new();
    let report = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap();
    assert!(!report.repository_trusted);
    assert_eq!(
        report.value("trust.projectRunners"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        report.value("plugins.autoInstall"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        report.value("sandbox.allowUnsandboxed"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        report.value("sandbox.allowNetwork"),
        Some(&ConfigValue::Bool(false))
    );
    assert_eq!(
        report.value("cache.totalBudgetBytes"),
        Some(&ConfigValue::U64(
            ket_core::WorkspaceCacheBudgets::default().total_memory_budget_bytes() as u64
        ))
    );
    assert_eq!(
        report.value("sandbox.maxMemoryBytes"),
        Some(&ConfigValue::U64(1024 * 1024 * 1024))
    );
    assert_eq!(
        report.value("check.againstFrontier"),
        Some(&ConfigValue::Bool(true))
    );
    assert_eq!(report.violations.len(), 6);
    assert!(report
        .get("cache.totalBudgetBytes")
        .unwrap()
        .violations
        .iter()
        .any(|v| v.code == "untrusted_repository_override"));
}

#[test]
fn malformed_inputs_and_forbidden_secret_keys_fail_closed() {
    let tmp = TempDir::new();
    let bad_user = tmp.path().join("bad-user.json");
    fs::write(&bad_user, b"{ not valid json").unwrap();
    let paths = ConfigPaths {
        machine_config: Some(tmp.path().join("no-machine.json")),
        user_settings: Some(bad_user.clone()),
        repository_root: None,
        lens_root: None,
    };
    let env = BTreeMap::new();
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("Malformed JSON"));

    write_json(&bad_user, &json!({ "schemaVersion": 99, "settings": {} }));
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("Unsupported schemaVersion 99"));

    write_json(&bad_user, &json!({ "output.unknownKey": "foo" }));
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("Unknown configuration setting"));

    write_json(&bad_user, &json!({ "output.format": "xml" }));
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("Expected one of: human, json, jsonl"));

    write_json(&bad_user, &json!({ "daemon.pressureUtilization": 1.5 }));
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("within [0.00, 1.00]"));

    let clean_paths = ConfigPaths {
        machine_config: Some(tmp.path().join("no-machine.json")),
        user_settings: Some(tmp.path().join("clean-user.json")),
        repository_root: None,
        lens_root: None,
    };
    let secret_err = set_scoped_config_with(
        &clean_paths,
        ConfigScope::User,
        "auth.remoteToken",
        "super-secret",
        env_lookup(&env),
    )
    .unwrap_err();
    assert!(secret_err.contains("secret or key material"));

    let path_err = set_scoped_config_with(
        &clean_paths,
        ConfigScope::User,
        "lens.actorId",
        "/home/alice/.ket/keys/id.key",
        env_lookup(&env),
    )
    .unwrap_err();
    assert!(path_err.contains("restricted path"));

    let token_val_err = set_scoped_config_with(
        &clean_paths,
        ConfigScope::User,
        "lens.actorId",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        env_lookup(&env),
    )
    .unwrap_err();
    assert!(token_val_err.contains("secret or credential"));

    assert_eq!(
        ket_core::sanitize_display_string("/home/alice/.ket/keys/id.key"),
        REDACTED_RESTRICTED_PATH_MARKER
    );
    assert_eq!(
        ket_core::sanitize_display_string("ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
        REDACTED_SECRET_MARKER
    );
}

#[test]
fn set_and_unset_validate_constraints_before_persisting() {
    let tmp = TempDir::new();
    let machine = tmp.path().join("machine.json");
    let user = tmp.path().join("user.json");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".ket")).unwrap();

    write_json(
        &machine,
        &json!({
            "schemaVersion": 1,
            "settings": { "cache.totalBudgetBytes": "64MiB" }
        }),
    );

    let paths = ConfigPaths {
        machine_config: Some(machine),
        user_settings: Some(user.clone()),
        repository_root: Some(repo),
        lens_root: None,
    };
    let env = BTreeMap::new();

    let err = set_scoped_config_with(
        &paths,
        ConfigScope::User,
        "cache.totalBudgetBytes",
        "128MiB",
        env_lookup(&env),
    )
    .unwrap_err();
    assert!(err.contains("machine_cap_exceeded"));
    assert!(!user.exists(), "rejected set must not persist to disk");

    let saved = set_scoped_config_with(
        &paths,
        ConfigScope::User,
        "cache.totalBudgetBytes",
        "32MiB",
        env_lookup(&env),
    )
    .unwrap();
    assert_eq!(saved.effective_value, ConfigValue::U64(32 * 1024 * 1024));
    assert_eq!(saved.effective_scope, ConfigScope::User);
    assert_eq!(saved.authority, PolicyAuthority::MachineCapped);
    assert!(user.exists());

    let (changed, after_unset) = unset_scoped_config_with(
        &paths,
        ConfigScope::User,
        "cache.totalBudgetBytes",
        env_lookup(&env),
    )
    .unwrap();
    assert!(changed);
    assert_eq!(
        after_unset.effective_value,
        ConfigValue::U64(64 * 1024 * 1024)
    );
    assert_eq!(after_unset.effective_scope, ConfigScope::Machine);

    let trust_anchor_err = set_scoped_config_with(
        &paths,
        ConfigScope::Repository,
        "policy.requireIndependentApproval",
        "true",
        env_lookup(&env),
    )
    .unwrap_err();
    assert!(trust_anchor_err.contains(".ket/config.json"));
}

#[test]
fn large_lens_manifest_projects_identity_without_config_size_limit() {
    let tmp = TempDir::new();
    let lens = tmp.path().join("lens");
    let file_hashes: serde_json::Map<String, serde_json::Value> = (0..12_000)
        .map(|i| {
            (
                format!("compiler/rustc_mod_{i:05}/src/lib.rs"),
                json!("a".repeat(128)),
            )
        })
        .collect();
    write_json(
        &lens.join(".ket-lens/manifest.json"),
        &json!({
            "baseFrontier": "F1",
            "fileHashes": file_hashes,
            "actorId": "agent-large",
            "goalId": "goal-397",
            "sessionId": 42,
        }),
    );
    let size = fs::metadata(lens.join(".ket-lens/manifest.json")).unwrap().len();
    assert!(size > 1024 * 1024, "fixture must exceed the config file limit: {size}");

    let paths = ConfigPaths {
        machine_config: Some(tmp.path().join("no-machine.json")),
        user_settings: Some(tmp.path().join("no-user.json")),
        repository_root: None,
        lens_root: Some(lens.clone()),
    };
    let env = BTreeMap::new();
    let report = resolve_config_strict_with(&paths, env_lookup(&env), &[]).unwrap();
    assert!(report.lens_detected);
    assert_eq!(
        report.value("lens.actorId"),
        Some(&ConfigValue::String("agent-large".into()))
    );
    assert_eq!(
        report.value("lens.goalId"),
        Some(&ConfigValue::String("goal-397".into()))
    );
    assert_eq!(
        report.value("lens.sessionId"),
        Some(&ConfigValue::Null),
        "non-string identity fields are ignored"
    );

    fs::write(lens.join(".ket-lens/manifest.json"), b"[\"actorId\"]").unwrap();
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("expected a top-level JSON object"), "{err}");

    fs::write(lens.join(".ket-lens/manifest.json"), b"{\"actorId\": ").unwrap();
    let err = resolve_config_with(&paths, env_lookup(&env), &[]).unwrap_err();
    assert!(err.contains("Malformed JSON"), "{err}");
}
