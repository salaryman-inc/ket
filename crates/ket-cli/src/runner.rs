//! Outbound-only reference implementation of ket.verifier/v1.
use ket_crypto::{
    verification::{digest, Checks, Statement, VerificationAttestation},
    ActorKeyPair,
};
use ket_workspace::{remote, verifier::Job};
use ket_lang::{SandboxPolicy, VerificationCache, WarmVerificationPool};
use serde_json::{json, Value};
use std::{path::PathBuf, time::Duration};

#[derive(clap::Args)]
pub(crate) struct Runner {
    /// Repository URL. Authenticate with `KET_RUNNER_TOKEN`.
    #[arg(long, required_unless_present = "job", conflicts_with = "job")]
    remote: Option<String>,
    /// Process a trusted upstream .job and write its sibling .proof
    #[arg(long)]
    job: Option<PathBuf>,
    #[arg(long)]
    key: PathBuf,
    #[arg(long)]
    builder_id: String,
    /// Immutable build image or toolchain inventory identifier
    #[arg(long)]
    toolchain: String,
    /// Trusted worker-side JSON plugin pins
    #[arg(long)]
    plugins: Option<PathBuf>,
    /// Locally approved workspace with a signed package lock
    #[arg(long)]
    plugin_root: Option<PathBuf>,
    /// Trusted worker-side JSON formatter commands
    #[arg(long)]
    formatters: Option<PathBuf>,
    /// Read-only preinstalled dependency trees named by their Ket dependency fingerprints
    #[arg(long)]
    dependencies: Option<PathBuf>,
    /// Process at most one lease
    #[arg(long)]
    once: bool,
}

struct Worker {
    pool: WarmVerificationPool,
    cache: VerificationCache,
    registry: ket_lang::LanguageRegistry,
    formatters: Option<ket_lang::ProjectionFormatters>,
}

impl Worker {
    fn check(&self, j: &Job) -> Result<Checks, String> {
        j.validate()?;
        if !ket_lang::sandbox::probe_sandbox_capabilities().full_isolation() {
            return Err("OS isolation unavailable".into());
        }
        let policy = SandboxPolicy::default()
            .with_unsafe_allow_unsandboxed(false)
            .with_allow_network(false);
        let portable = ket_workspace::plugins::verification_registry(&j.base, &j.graph)?;
        let registry = portable.as_ref().unwrap_or(&self.registry);
        let mut r = registry.verify_polyglot_graph_cached_with_sandbox(
            &self.pool,
            &j.subject.repository,
            None,
            false,
            &j.graph,
            &j.witnesses,
            &self.cache,
            &policy,
        )?;
        let unavailable = r
            .type_errors
            .iter()
            .any(|e| e.contains("fail-closed") || e.contains("unavailable"));
        if r.ok
            && j.witnesses.iter().any(|w| {
                !r.witness_results
                    .iter()
                    .any(|v| v.passed && v.witness_id == w.id)
            })
        {
            return Err("Missing witness evidence".into());
        }
        if !r.ok || unavailable {
            return Ok(Checks::from_result(&r, unavailable));
        }
        j.tests.verify_suites_cached_with_sandbox(
            registry,
            &j.base,
            &j.base,
            &j.graph,
            Some(&self.cache),
            &policy,
            &mut r,
        )?;
        let transition = (j.tests.red_to_green
            && (j.tests.has_configured_runners() || registry.has_external_plugins()))
        .then_some(r.ok);
        if r.ok {
            j.tests.verify_integration_probes_cached_with_sandbox(
                registry,
                &j.graph,
                &j.track,
                Some(&self.cache),
                &policy,
                &mut r,
            )?;
        }
        let mut checks = Checks::from_result(&r, false);
        checks.red_to_green = transition;
        if checks.success() && j.tests.has_background_probes() {
            let failure = j.tests.probe_observed(registry, &j.graph, &policy, |t| {
                checks.violations.extend_from_slice(&t.violations);
            })?;
            checks.loop2 = Some(failure.is_none());
            if let Some(failed) = failure {
                checks.first_failure = Some(failed.probe_id);
                checks.passed = false;
            }
        }
        if let Some(fmt) = self.formatters.as_ref().filter(|_| checks.success()) {
            for lang in fmt.commands.keys() {
                if j.graph.nodes.values().any(|n| n.language == *lang) {
                    for module in registry.get_adapter(lang)?.project(&j.graph)? {
                        let path = module.file_path.as_deref().unwrap_or(&module.file_name);
                        if fmt.format(None, lang, path, module.code.as_bytes(), |_| None)?
                            != module.code.as_bytes()
                        {
                            checks.first_failure = Some(format!("formatter:{path}"));
                            checks.passed = false;
                            return Ok(checks);
                        }
                        checks.witness_ids.insert(format!("formatter:{path}"));
                    }
                }
            }
        }
        Ok(checks)
    }
}

impl Runner {
    pub(crate) fn run(self) -> Result<(), String> {
        let key: ActorKeyPair =
            serde_json::from_slice(&std::fs::read(&self.key).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        key.validate_public()?;
        if self.toolchain.is_empty() || self.builder_id.is_empty() {
            return Err("Builder and toolchain required".into());
        }
        let mut registry = ket_lang::create_default_language_registry();
        let mut tools = self.toolchain.clone();
        if let Some(path) = &self.plugins {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            tools.push_str(&digest(&bytes)?);
            let pins: Vec<ket_lang::ExternalLanguagePluginPin> =
                serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
            for pin in pins {
                if registry.has_adapter(&pin.id) {
                    return Err("Duplicate verifier plugin".into());
                }
                registry.register_external_plugin(
                    pin,
                    SandboxPolicy::default().with_unsafe_allow_unsandboxed(false),
                )?;
            }
        }
        if let Some(root) = &self.plugin_root {
            let lock = ket_workspace::plugins::Lock::read(root)?;
            tools.push_str(&digest(&lock)?);
            ket_workspace::plugins::register_lock(
                &mut registry,
                &lock,
                ket_workspace::plugins::offline(),
            )?;
        }
        let formatters = if let Some(path) = &self.formatters {
            let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
            tools.push_str(&digest(&bytes)?);
            Some(serde_json::from_slice(&bytes).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let worker = Worker {
            pool: WarmVerificationPool::new(),
            cache: VerificationCache::in_memory(ket_lang::VerificationCacheConfig::default()),
            registry,
            formatters,
        };
        let execute = |mut job: Job| -> Result<VerificationAttestation, String> {
            let env = ket_workspace::verifier::environment(&job.graph, &tools)?;
            if let Some(dir) = &self.dependencies {
                for graph in [&mut job.graph, &mut job.base] {
                    for (ecosystem, hash) in ket_workspace::workspace::dependency_fingerprints(graph) {
                        if let Some(root) = ket_lang::validate_project_dep_dir(dir, &dir.join(hash))
                        {
                            *graph = std::mem::take(graph).with_dependency_root(&ecosystem, &root);
                        }
                    }
                }
            }
            worker.cache.set_fingerprint_salt(Some(env.clone()));
            let verification_result = worker.check(&job).unwrap_or_else(|error| {
                eprintln!("Runner verification unavailable: {error}");
                Checks {
                    passed: false,
                    typecheck: false,
                    first_failure: Some("infrastructure".into()),
                    witness_ids: std::collections::BTreeSet::new(),
                    loop2: None,
                    red_to_green: None,
                    violations: vec![],
                    infrastructure_unavailable: true,
                }
            });
            Statement {
                subject: job.subject,
                verifier: key.actor_id.clone(),
                builder_id: self.builder_id.clone(),
                env_fingerprint: env,
                sandbox_mode: "os_network_denied".into(),
                verification_result,
                lease: job.lease,
            }
            .sign(&key)
        };
        if let Some(path) = self.job {
            let mut job: Job =
                serde_json::from_slice(&std::fs::read(&path).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            job.lease.clear();
            job.lease = digest(&job)?;
            let a = execute(job)?;
            ket_workspace::write_atomic(
                &path.with_extension("proof"),
                &serde_json::to_vec(&a).map_err(|e| e.to_string())?,
            )?;
            return if a.statement.verification_result.success() {
                Ok(())
            } else {
                Err("Verification did not pass".into())
            };
        }
        let url = self.remote.ok_or("Missing remote")?;
        remote::validate_remote_http_url(&url, false)?;
        let token = std::env::var("KET_RUNNER_TOKEN").map_err(|_| "KET_RUNNER_TOKEN required")?;
        let agent =
            remote::build_remote_http_agent(Duration::from_secs(10), Duration::from_secs(60));
        let post = |action: &str, data: &Value| -> Result<Value, String> {
            let mut r = agent
                .post(format!(
                    "{}/verifier/v1/{action}",
                    url.trim_end_matches('/')
                ))
                .header("Authorization", format!("Bearer {token}"))
                .send_json(data)
                .map_err(|e| e.to_string())?;
            if !r.status().is_success() {
                return Err(format!("Verifier {action} failed ({})", r.status()));
            }
            r.body_mut()
                .with_config()
                .limit(64 * 1024 * 1024)
                .read_json()
                .map_err(|e| e.to_string())
        };
        post("register", &json!({}))?;
        loop {
            post("heartbeat", &json!({}))?;
            let claim = post("claim", &json!({}))?;
            if !claim["job"].is_null() {
                let job: Job =
                    serde_json::from_value(claim["job"].clone()).map_err(|e| e.to_string())?;
                let proof = execute(job)?;
                post("submit", &json!({"id":claim["id"],"proof":proof}))?;
            }
            if self.once {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(3));
        }
    }
}
