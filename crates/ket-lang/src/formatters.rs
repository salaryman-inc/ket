//! Optional presentation-only transforms. Call only at a lens or Git write boundary.
use crate::{
    resolve_output_file, run_sandboxed_witness_with_policy, write_output_file, SandboxPolicy,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::Path, time::Duration};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectionFormatters {
    pub commands: BTreeMap<String, Vec<String>>,
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
}

const fn default_timeout() -> u64 {
    30
}

impl ProjectionFormatters {
    /// Stage a single file plus projected configuration in a disposable sandbox.
    /// Only the original target is read back, even if a tool writes other files.
    pub fn format<'a>(
        &self,
        project: Option<&Path>,
        lang: &str,
        rel: &str,
        bytes: &[u8],
        lookup: impl Fn(&str) -> Option<&'a [u8]>,
    ) -> Result<Vec<u8>, String> {
        if std::env::var_os("KET_TRUST_PROJECT_RUNNERS").as_deref() != Some("1".as_ref()) {
            return Err(format!("Formatter disabled for {rel}. Review the project and .ket/config.json before setting KET_TRUST_PROJECT_RUNNERS=1"));
        }
        let (program, args) = self
            .commands
            .get(lang)
            .and_then(|cmd| cmd.split_first())
            .filter(|(p, _)| !p.trim().is_empty())
            .ok_or_else(|| format!("Empty formatter command for {lang} ({rel})"))?;
        if !(1..=300).contains(&self.timeout_seconds) {
            return Err("formatters.timeoutSeconds must be between 1 and 300".into());
        }
        let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
        for parent in Path::new(rel).ancestors().skip(1) {
            for name in [
                ".editorconfig",
                ".prettierrc",
                ".prettierrc.json",
                ".prettierrc.yaml",
                ".prettierrc.yml",
                ".prettierrc.js",
                ".prettierrc.cjs",
                ".prettierrc.mjs",
                "prettier.config.js",
                "prettier.config.cjs",
                "prettier.config.mjs",
                ".prettierrc.toml",
                ".prettierignore",
                "package.json",
                "biome.json",
                "biome.jsonc",
                "rustfmt.toml",
                ".rustfmt.toml",
                "pyproject.toml",
                "ruff.toml",
                ".ruff.toml",
            ] {
                let path = parent.join(name).to_string_lossy().replace('\\', "/");
                if let Some(config) = lookup(&path) {
                    write_output_file(dir.path(), &path, config)?;
                }
            }
        }
        write_output_file(dir.path(), rel, bytes)?;
        let mut policy = SandboxPolicy::for_timeout(Duration::from_secs(self.timeout_seconds))
            .with_unsafe_allow_unsandboxed(false)
            .with_extra_env("npm_config_offline", "true");
        if let Some(root) = project.filter(|_| matches!(lang, "ts" | "svelte")) {
            if let Some(deps) = crate::validate_project_dep_dir(root, &root.join("node_modules")) {
                crate::verification::create_dir_link(&deps, &dir.path().join("node_modules"))?;
                policy = policy.with_extra_read_path(deps);
            }
        }
        let target = format!("./{rel}");
        let mut arguments: Vec<_> = args.iter().map(String::as_str).collect();
        arguments.push(&target);
        let label = format!("Formatter {program} for {rel}");
        let out = run_sandboxed_witness_with_policy(program, &arguments, dir.path(), &policy)
            .map_err(|e| format!("{label}: {e}"))?;
        if out.timed_out {
            return Err(format!("{label} timed out after {}s", self.timeout_seconds));
        }
        if !out.success {
            return Err(format!("{label} failed: {}", out.status_desc));
        }
        let path = resolve_output_file(dir.path(), rel)?;
        if !path.is_file() {
            return Err(format!("{label} did not leave a regular file"));
        }
        fs::read_to_string(path)
            .map(String::into_bytes)
            .map_err(|e| format!("{label}: {e}"))
    }
}
